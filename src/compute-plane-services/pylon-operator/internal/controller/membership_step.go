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
	"time"

	"k8s.io/apimachinery/pkg/api/meta"

	pylonv1alpha1 "github.com/NVIDIA/nvcf/src/compute-plane-services/pylon-operator/api/v1alpha1"
	"github.com/NVIDIA/nvcf/src/compute-plane-services/pylon-operator/internal/membership"
	"github.com/NVIDIA/nvcf/src/compute-plane-services/pylon-operator/internal/transport"
)

// MembershipReader reads the L2 membership of an endpoint's transport pods
// from their Pylon metrics. membership.Observer implements it; tests use a
// fake metrics source.
type MembershipReader interface {
	// Read scrapes the pods of the transport t names.
	Read(ctx context.Context, t membership.Target) (membership.Snapshot, error)
	// NextScrape returns the delay to the next scrape for interval, with
	// jitter.
	NextScrape(interval time.Duration) time.Duration
}

// membershipStep is the membership observer: L2Routable, L2Coverage and the
// membership part of status.l2 from the transport pods' metrics.
type membershipStep struct {
	reader MembershipReader
}

func (s *membershipStep) Name() string { return StepMembership }

// D-DEP-12 (SRD MDL-15, MDL-02, OBS-11): L2Routable and L2Coverage from
// pylon_l2_stargate_member, refreshed every scrape interval.
//
// Run leaves both conditions to a fast negative of the transport step.
// Otherwise it scrapes the transport pods and asks for the next reconcile
// within the scrape interval, with jitter, so status follows membership
// while the endpoint exists.
func (s *membershipStep) Run(ctx context.Context, rc *ReconcileContext) error {
	if _, ok := rc.TransportFastNegative(); ok {
		return nil
	}
	ep := rc.Endpoint
	st := transport.State{DeploymentName: transport.DeploymentName(ep), PodLabels: transport.PodLabels(ep)}
	if rc.Transport != nil {
		st = *rc.Transport
	}
	snap, err := s.reader.Read(ctx, transportTarget(ep, st.DeploymentName, st.PodLabels))
	if err != nil {
		return err
	}
	ready := meta.IsStatusConditionTrue(ep.Status.Conditions, string(pylonv1alpha1.ConditionReady))
	routable := membership.Routable(snap, ready, st)
	coverage := membership.Coverage(snap, routable)
	rc.SetL2Routable(routable.Status, routable.Reason, routable.Message)
	rc.SetL2Coverage(coverage.Status, coverage.Reason, coverage.Message)
	if ep.Status.L2 == nil {
		ep.Status.L2 = &pylonv1alpha1.L2Status{}
	}
	ep.Status.L2.Stargates = int32(len(snap.Members()))
	ep.Status.L2.Replicas = snap.Replicas()
	rc.RequeueAfter(s.reader.NextScrape(rc.Config.ScrapeInterval))
	return nil
}

// transportTarget names ep's transport for the membership observer: only pods
// of the Deployment that ep controls are observed.
func transportTarget(ep *pylonv1alpha1.InferenceEndpoint, deployment string, podLabels map[string]string) membership.Target {
	return membership.Target{
		Namespace:      ep.Namespace,
		DeploymentName: deployment,
		PodLabels:      podLabels,
		OwnerUID:       ep.UID,
	}
}
