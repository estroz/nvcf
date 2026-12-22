/*
SPDX-FileCopyrightText: Copyright (c) NVIDIA CORPORATION & AFFILIATES. All rights reserved.
SPDX-License-Identifier: Apache-2.0

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
*/

package controller

import (
	"context"
	"fmt"
	"time"

	"k8s.io/apimachinery/pkg/api/meta"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/builder"
	"sigs.k8s.io/controller-runtime/pkg/event"
	"sigs.k8s.io/controller-runtime/pkg/handler"
	"sigs.k8s.io/controller-runtime/pkg/source"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	ctrl "sigs.k8s.io/controller-runtime"

	pylonv1alpha1 "github.com/NVIDIA/nvcf/src/compute-plane-services/pylon-operator/api/v1alpha1"
	"github.com/NVIDIA/nvcf/src/compute-plane-services/pylon-operator/internal/membership"
	"github.com/NVIDIA/nvcf/src/compute-plane-services/pylon-operator/internal/transport"
)

// firstReadRequeue is the requeue delay while an endpoint's first membership
// read is still running. The read's completion enqueues the endpoint too.
const firstReadRequeue = time.Second

// MembershipReader gives the L2 membership of an endpoint's relay pods from
// their l2_relay_* metrics without waiting on the network.
// membership.Poller implements it; tests use a fake metrics source.
type MembershipReader interface {
	// Latest returns the latest completed snapshot of key's relay t and
	// when its read began; ok is false before the first. It starts a new
	// read in the background when the last began maxAge ago or longer.
	Latest(ctx context.Context, key types.NamespacedName, t membership.Target, maxAge time.Duration) (snap membership.Snapshot, at time.Time, ok bool)
	// NextScrape returns the delay to the next scrape for interval, with
	// jitter.
	NextScrape(interval time.Duration) time.Duration
	// Forget drops what the reader knows about an endpoint that is gone.
	Forget(key types.NamespacedName)
	// Invalidate drops key's snapshot, and the result of any read begun
	// before the call: pool.json was just removed, so no reading from
	// before counts.
	Invalidate(key types.NamespacedName)
}

// membershipStep is the membership observer: L2Routable, L2Coverage and the
// membership part of status.l2 from the relay pods' metrics (D-PRL-09:
// membership is the relay's).
type membershipStep struct {
	reader         MembershipReader
	redeclarations *redeclarations
}

func (s *membershipStep) Name() string { return StepMembership }

// D-DEP-12 (SRD MDL-16, MDL-02, OBS-11): L2Routable and L2Coverage from
// the relay's l2_relay_stargate_replicas and withdrawal gauges, refreshed
// every scrape interval.
//
// Run leaves both conditions to a fast negative of the transport step.
// Otherwise it takes the latest snapshot of the relay pods and asks for
// the next reconcile within the scrape interval, with jitter, so status
// follows membership while the endpoint exists. Refusal codes the pods
// report are named in L2Routable and, while it is True, in L2Accepted.
// Before the first read completes it leaves the conditions as they are.
func (s *membershipStep) Run(ctx context.Context, rc *ReconcileContext) error {
	if _, ok := rc.TransportFastNegative(); ok {
		return nil
	}
	ep := rc.Endpoint
	st := transport.State{
		DeploymentName: transport.DeploymentName(ep), PodLabels: transport.PodLabels(ep),
		RelayDeploymentName: transport.RelayName(ep), RelayPodLabels: transport.RelayPodLabels(ep),
	}
	if rc.Transport != nil {
		st = *rc.Transport
	}
	snap, _, ok := s.reader.Latest(ctx, endpointKey(ep), relayTarget(ep), rc.Config.ScrapeInterval)
	var window redeclared
	inWindow := false
	if s.redeclarations != nil {
		window, inWindow = s.redeclarations.get(ep.UID, rc.Now())
	}
	if !ok {
		if inWindow && !meta.IsStatusConditionTrue(ep.Status.Conditions, string(pylonv1alpha1.ConditionL2Routable)) {
			pending(rc, window, "no read of the relay pods' metrics has completed since then")
		}
		rc.RequeueAfter(firstReadRequeue)
		return nil
	}
	routable := membership.Routable(snap, st, rc.Now())
	// D-DEP-12 (SRD MDL-16, MDL-02): a gap in the proxy part shorter than the
	// hold-down keeps the persisted L2Routable, with no event.
	routable, held := membership.HoldProxyPart(snap, rc.Condition(pylonv1alpha1.ConditionL2Routable), routable, rc.Now())
	if inWindow {
		switch {
		case routable.Status == metav1.ConditionTrue, snap.ConfigurationRefused():
			// A member, or Stargate saying no for a configuration reason:
			// conclusive, reported at once. The same holds after a first
			// declaration.
			s.redeclarations.close(ep.UID)
		case routable.Status == metav1.ConditionUnknown, routable.Reason == pylonv1alpha1.L2RoutableReasonPoolWithdrawnByStargate:
		default:
			pending(rc, window, fmt.Sprintf("the latest read does not show the pool routable (%s: %s)", routable.Reason, routable.Message))
			s.setCounts(ep, snap)
			rc.RequeueAfter(min(s.reader.NextScrape(rc.Config.ScrapeInterval), window.at.Add(RedeclarationGrace).Sub(rc.Now())))
			return nil
		}
	}
	coverage := membership.Coverage(snap, routable)
	rc.SetL2Routable(routable.Status, routable.Reason, routable.Message)
	rc.SetL2Coverage(coverage.Status, coverage.Reason, coverage.Message)
	// D-DEP-12 (SRD MDL-16, MDL-02, OBS-11): an accepted declaration whose
	// announcements Stargate refuses names the refusal codes.
	if accepted := rc.Condition(pylonv1alpha1.ConditionL2Accepted); accepted != nil && accepted.Status == metav1.ConditionTrue {
		if refusals := snap.RefusalMessage(); refusals != "" {
			rc.SetL2Accepted(metav1.ConditionTrue, pylonv1alpha1.L2AcceptedReason(accepted.Reason), accepted.Message+"; "+refusals)
		}
	}
	s.setCounts(ep, snap)
	next := s.reader.NextScrape(rc.Config.ScrapeInterval)
	if !held.IsZero() {
		// The hold-down ends at a set time.
		next = min(next, max(held.Sub(rc.Now()), time.Second))
	}
	rc.RequeueAfter(next)
	return nil
}

// setCounts writes the membership part of status.l2.
func (s *membershipStep) setCounts(ep *pylonv1alpha1.InferenceEndpoint, snap membership.Snapshot) {
	if ep.Status.L2 == nil {
		ep.Status.L2 = &pylonv1alpha1.L2Status{}
	}
	ep.Status.L2.Stargates = int32(snap.Members())
	ep.Status.L2.Replicas = snap.Replicas()
}

// D-DEP-12 (SRD MDL-16, MDL-02, OBS-11): right after a re-declaration
// L2Routable and L2Coverage are Unknown, not False: no Warning event for a
// pool Stargate may already serve again.
//
// pending reports L2Routable and L2Coverage as Unknown with reason Pending
// for the declaration window w; why says what the latest read shows.
func pending(rc *ReconcileContext, w redeclared, why string) {
	declared := "declared again"
	if w.first {
		declared = "declared"
	}
	rc.SetL2Routable(metav1.ConditionUnknown, pylonv1alpha1.L2RoutableReasonPending,
		fmt.Sprintf("The pool was %s at generation %d at %s; %s. L2Routable reports what the pods show once a read shows a member, at the latest at %s",
			declared, w.generation, w.at.UTC().Format(time.RFC3339), why, w.at.Add(RedeclarationGrace).UTC().Format(time.RFC3339)))
	rc.SetL2Coverage(metav1.ConditionUnknown, pylonv1alpha1.L2CoverageReasonPending,
		fmt.Sprintf("L2Routable is Unknown with reason %s", pylonv1alpha1.L2RoutableReasonPending))
}

// SetupWithManager runs a membership.Poller with the manager and enqueues an
// endpoint whenever a read of its relay completes.
func (s *membershipStep) SetupWithManager(_ context.Context, mgr ctrl.Manager, b *builder.Builder) error {
	p, ok := s.reader.(*membership.Poller)
	if !ok {
		return nil
	}
	if err := mgr.Add(p); err != nil {
		return err
	}
	b.WatchesRawSource(source.Channel(completedReads(p), &handler.EnqueueRequestForObject{}))
	return nil
}

// completedReadsBuffer is the number of completed reads waiting to be
// enqueued.
const completedReadsBuffer = 1024

// completedReads makes p send the endpoint of every completed read on the
// returned channel. When the channel is full the endpoint is dropped: its
// periodic requeue picks the snapshot up instead.
func completedReads(p *membership.Poller) <-chan event.GenericEvent {
	events := make(chan event.GenericEvent, completedReadsBuffer)
	p.Notify = func(key types.NamespacedName) {
		ep := &pylonv1alpha1.InferenceEndpoint{ObjectMeta: metav1.ObjectMeta{Namespace: key.Namespace, Name: key.Name}}
		select {
		case events <- event.GenericEvent{Object: ep}:
		default:
		}
	}
	return events
}

func endpointKey(ep *pylonv1alpha1.InferenceEndpoint) types.NamespacedName {
	return types.NamespacedName{Namespace: ep.Namespace, Name: ep.Name}
}

// relayTarget names ep's relay for the membership observer: only pods of the
// Deployment that ep controls are observed.
func relayTarget(ep *pylonv1alpha1.InferenceEndpoint) membership.Target {
	return membership.Target{
		Namespace:      ep.Namespace,
		DeploymentName: transport.RelayName(ep),
		PodLabels:      transport.RelayPodLabels(ep),
		OwnerUID:       ep.UID,
	}
}
