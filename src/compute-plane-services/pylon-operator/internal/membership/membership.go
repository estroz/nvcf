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

// Package membership is the L2 membership observer. It scrapes Pylon's
// /metrics on every transport pod of an InferenceEndpoint and derives the
// L2Routable and L2Coverage conditions and status.l2's membership counts
// from pylon_l2_stargate_member{stargate}, one series per Stargate replica
// the pod's relay role knows: 1 while that replica counts the pod a member.
// It never contacts Stargate.
//
// Implements SDD 5, D-DEP-12 (SRD MDL-15, MDL-02, OBS-11): status read from
// the proxies' membership metrics, the way the operator scraped Pylon's
// registration metrics before L2. The removal finalizer (D-DEP-13) uses the
// same snapshot to see when no transport pod is a member any longer.
//
// Design note: "every listed Stargate replica" (L2Coverage) is every
// Stargate replica some transport pod reports a series for. A replica that
// no transport pod ever opened a control stream with has no series, so it is
// not counted: Pylon exports no metric for replicas it could not reach.
//
// Design note: D-DEP-12 asks for a refused announcement to show Stargate's
// reason. Pylon keeps the reason in its relay role (pool-link's
// MemberState::NotMember) and logs it, but exports no metric with it, so the
// NotMember message points at the transport pods' logs instead.
package membership

import (
	"context"
	"errors"
	"fmt"
	"math/rand/v2"
	"net"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/log"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	pylonv1alpha1 "github.com/NVIDIA/nvcf/src/compute-plane-services/pylon-operator/api/v1alpha1"
	"github.com/NVIDIA/nvcf/src/compute-plane-services/pylon-operator/internal/metrics"
	"github.com/NVIDIA/nvcf/src/compute-plane-services/pylon-operator/internal/transport"
)

const (
	// MetricsPath is Pylon's metrics path on transport.MetricsPort.
	MetricsPath = "/metrics"
	// DefaultTimeout bounds each scrape.
	DefaultTimeout = 2 * time.Second
	// JitterFraction is the largest fraction of the scrape interval added to
	// or removed from each requeue, so the scrapes of many endpoints spread
	// out.
	JitterFraction = 0.1

	// maxListed caps the Stargate replicas quoted in a message.
	maxListed = 3
)

// Pod is one transport pod as observed.
type Pod struct {
	// Name is the pod name, which is also its L2 replica ID.
	Name string
	// Running is true in phase Running.
	Running bool
	// Scraped is true when the pod's metrics were read; Sample is empty
	// otherwise.
	Scraped bool
	// Sample is what the scrape reported.
	Sample Sample
}

// Snapshot is the L2 membership of one endpoint's transport pods.
type Snapshot struct {
	// Pods are the transport pods not in a terminal phase, sorted by name.
	Pods []Pod
}

// Running is the number of running pods.
func (s Snapshot) Running() int {
	n := 0
	for _, p := range s.Pods {
		if p.Running {
			n++
		}
	}
	return n
}

// Unscraped is the number of running pods whose metrics could not be read.
func (s Snapshot) Unscraped() int {
	n := 0
	for _, p := range s.Pods {
		if p.Running && !p.Scraped {
			n++
		}
	}
	return n
}

// MemberPods is the number of pods that are a member of at least one
// Stargate replica.
func (s Snapshot) MemberPods() int {
	n := 0
	for _, p := range s.Pods {
		if len(p.Sample.MemberOf()) > 0 {
			n++
		}
	}
	return n
}

// Members are the Stargate replicas that count at least one pod a member,
// sorted.
func (s Snapshot) Members() []string {
	set := map[string]struct{}{}
	for _, p := range s.Pods {
		for _, id := range p.Sample.MemberOf() {
			set[id] = struct{}{}
		}
	}
	return sortedKeys(set)
}

// Listed are the Stargate replicas any pod reports, member or not, sorted.
func (s Snapshot) Listed() []string {
	set := map[string]struct{}{}
	for _, p := range s.Pods {
		for id := range p.Sample.Stargates {
			set[id] = struct{}{}
		}
	}
	return sortedKeys(set)
}

// Replicas is status.l2.replicas: one entry per pod, sorted by pod name.
func (s Snapshot) Replicas() []pylonv1alpha1.L2ReplicaStatus {
	if len(s.Pods) == 0 {
		return nil
	}
	out := make([]pylonv1alpha1.L2ReplicaStatus, 0, len(s.Pods))
	for _, p := range s.Pods {
		out = append(out, pylonv1alpha1.L2ReplicaStatus{
			Pod:       p.Name,
			MemberOf:  int32(len(p.Sample.MemberOf())),
			Stargates: int32(len(p.Sample.Stargates)),
		})
	}
	return out
}

// Observer scrapes transport pods. Reader, Client, MetricsURL, Timeout and
// Rand are injectable for tests.
type Observer struct {
	// Reader lists transport pods.
	Reader client.Reader
	// Client sends the scrapes.
	Client *http.Client
	// MetricsURL returns the metrics URL of a pod with an IP.
	MetricsURL func(*corev1.Pod) string
	// Timeout bounds each scrape.
	Timeout time.Duration
	// Metrics records scrape failures. Nil disables recording.
	Metrics *metrics.Metrics
	// Rand returns a number in [0, 1) for the requeue jitter.
	Rand func() float64
}

// New returns an Observer that scrapes pods by IP on transport.MetricsPort.
func New(reader client.Reader, m *metrics.Metrics) *Observer {
	return &Observer{
		Reader:     reader,
		Client:     &http.Client{},
		MetricsURL: PodMetricsURL,
		Timeout:    DefaultTimeout,
		Metrics:    m,
		Rand:       rand.Float64,
	}
}

// PodMetricsURL is http://<pod IP>:<transport.MetricsPort>/metrics.
func PodMetricsURL(pod *corev1.Pod) string {
	return "http://" + net.JoinHostPort(pod.Status.PodIP, strconv.Itoa(int(transport.MetricsPort))) + MetricsPath
}

// NextScrape returns interval moved by up to JitterFraction of it in either
// direction, or zero when interval is not positive.
func (o *Observer) NextScrape(interval time.Duration) time.Duration {
	if interval <= 0 {
		return 0
	}
	r := rand.Float64
	if o.Rand != nil {
		r = o.Rand
	}
	return interval + time.Duration((2*r()-1)*JitterFraction*float64(interval))
}

func (o *Observer) timeout() time.Duration {
	if o.Timeout > 0 {
		return o.Timeout
	}
	return DefaultTimeout
}

// Read lists the transport pods in namespace selected by podLabels and
// scrapes every running pod with an IP, concurrently, so one call waits at
// most one timeout. A pod that cannot be scraped counts as a member of no
// Stargate replica; the failure is counted and logged at V(1).
func (o *Observer) Read(ctx context.Context, namespace string, podLabels map[string]string) (Snapshot, error) {
	var list corev1.PodList
	if err := o.Reader.List(ctx, &list, client.InNamespace(namespace), client.MatchingLabels(podLabels)); err != nil {
		return Snapshot{}, fmt.Errorf("listing transport pods: %w", err)
	}
	items := make([]corev1.Pod, 0, len(list.Items))
	for _, p := range list.Items {
		// A Deployment leaves pods in a terminal phase behind after an
		// eviction.
		if p.Status.Phase != corev1.PodSucceeded && p.Status.Phase != corev1.PodFailed {
			items = append(items, p)
		}
	}
	sort.Slice(items, func(i, j int) bool { return items[i].Name < items[j].Name })

	pods := make([]Pod, len(items))
	var wg sync.WaitGroup
	for i := range items {
		pod := &items[i]
		pods[i] = Pod{Name: pod.Name, Running: pod.Status.Phase == corev1.PodRunning}
		if !pods[i].Running || pod.Status.PodIP == "" {
			continue
		}
		wg.Add(1)
		go func(i int, pod *corev1.Pod) {
			defer wg.Done()
			url := o.MetricsURL(pod)
			s, err := o.scrape(ctx, url)
			if err != nil {
				reason := metrics.ScrapeFailureConnect
				var se *ScrapeError
				if errors.As(err, &se) {
					reason = se.Reason
				}
				o.Metrics.IncScrapeFailure(reason)
				log.FromContext(ctx).V(1).Info("Scraping a transport pod failed; counting it as a member of no Stargate replica",
					"pod", pod.Name, "url", url, "reason", string(reason), "error", err.Error())
				return
			}
			pods[i].Scraped, pods[i].Sample = true, s
		}(i, pod)
	}
	wg.Wait()
	return Snapshot{Pods: pods}, nil
}

// Verdict is the computed value of one condition.
type Verdict[R ~string] struct {
	Status  metav1.ConditionStatus
	Reason  R
	Message string
}

// D-DEP-12 (SRD MDL-15, MDL-02): routable means at least one replica is a
// member of at least one Stargate replica.
//
// Routable applies the reasons of L2Routable in order: Member when any pod
// is a member of any Stargate replica, whatever the backend does (Ready
// False with L2Routable True is the shape of a backend outage);
// TransportPodsNotRunning when no pod runs; WaitingForUpstream while Ready is
// not True, since Pylon waits for the backend before it joins; Pending while
// no pod reports a Stargate replica; NotMember otherwise. st is the
// transport step's State and ready is whether Ready is True.
func Routable(s Snapshot, ready bool, st transport.State) Verdict[pylonv1alpha1.L2RoutableReason] {
	members := s.Members()
	switch {
	case len(members) > 0:
		return Verdict[pylonv1alpha1.L2RoutableReason]{
			Status: metav1.ConditionTrue,
			Reason: pylonv1alpha1.L2RoutableReasonMember,
			Message: fmt.Sprintf("%d of %d transport pods are members of %s",
				s.MemberPods(), len(s.Pods), describe(members)),
		}
	case s.Running() == 0:
		return Verdict[pylonv1alpha1.L2RoutableReason]{
			Status: metav1.ConditionFalse,
			Reason: pylonv1alpha1.L2RoutableReasonTransportPodsNotRunning,
			Message: fmt.Sprintf("Transport Deployment %q has no running pods (%d desired)",
				st.DeploymentName, st.DesiredReplicas),
		}
	case !ready:
		return Verdict[pylonv1alpha1.L2RoutableReason]{
			Status:  metav1.ConditionFalse,
			Reason:  pylonv1alpha1.L2RoutableReasonWaitingForUpstream,
			Message: "Ready is False, so Pylon waits for the backend to answer its health probe before it joins L2" + unscrapedNote(s),
		}
	}
	listed := s.Listed()
	if len(listed) == 0 {
		return Verdict[pylonv1alpha1.L2RoutableReason]{
			Status: metav1.ConditionFalse,
			Reason: pylonv1alpha1.L2RoutableReasonPending,
			Message: "No transport pod reports a Stargate replica yet; Pylon is starting or dialing. " +
				"If this lasts, check the L2 seed and that Stargate's QUIC ingress is reachable from the transport pods" + unscrapedNote(s),
		}
	}
	return Verdict[pylonv1alpha1.L2RoutableReason]{
		Status: metav1.ConditionFalse,
		Reason: pylonv1alpha1.L2RoutableReasonNotMember,
		Message: fmt.Sprintf("The transport pods report %s, but none counts a pod a member: the announcement is pending or Stargate refused it. "+
			"Stargate's reason is in the transport pods' logs; check the namespace's routing key, model and service account in Stargate's issuer registry%s",
			describe(listed), unscrapedNote(s)),
	}
}

// D-DEP-12 (SRD MDL-15, OBS-11): coverage means every listed Stargate
// replica has a member.
//
// Coverage is True when every Stargate replica a transport pod reports
// counts at least one transport pod a member. routable is the L2Routable
// verdict of the same observation; while it is not True, coverage is False
// with reason NotRoutable.
func Coverage(s Snapshot, routable Verdict[pylonv1alpha1.L2RoutableReason]) Verdict[pylonv1alpha1.L2CoverageReason] {
	if routable.Status != metav1.ConditionTrue {
		return Verdict[pylonv1alpha1.L2CoverageReason]{
			Status:  metav1.ConditionFalse,
			Reason:  pylonv1alpha1.L2CoverageReasonNotRoutable,
			Message: fmt.Sprintf("L2Routable is False with reason %s", routable.Reason),
		}
	}
	members := map[string]struct{}{}
	for _, id := range s.Members() {
		members[id] = struct{}{}
	}
	listed := s.Listed()
	var missing []string
	for _, id := range listed {
		if _, ok := members[id]; !ok {
			missing = append(missing, id)
		}
	}
	if len(missing) == 0 {
		return Verdict[pylonv1alpha1.L2CoverageReason]{
			Status:  metav1.ConditionTrue,
			Reason:  pylonv1alpha1.L2CoverageReasonAllStargates,
			Message: fmt.Sprintf("Every Stargate replica the transport pods report counts one of them a member: %s", describe(listed)),
		}
	}
	return Verdict[pylonv1alpha1.L2CoverageReason]{
		Status: metav1.ConditionFalse,
		Reason: pylonv1alpha1.L2CoverageReasonPartial,
		Message: fmt.Sprintf("Members of %d of %d Stargate replicas; no transport pod is a member of %s",
			len(listed)-len(missing), len(listed), describe(missing)),
	}
}

func unscrapedNote(s Snapshot) string {
	n := s.Unscraped()
	if n == 0 {
		return ""
	}
	return fmt.Sprintf(" (%d of %d running pods could not be scraped on port %d)", n, s.Running(), transport.MetricsPort)
}

// describe names Stargate replicas: "2 Stargate replicas (\"a\", \"b\")".
func describe(ids []string) string {
	noun := "Stargate replicas"
	if len(ids) == 1 {
		noun = "Stargate replica"
	}
	quoted := make([]string, 0, len(ids))
	for _, id := range ids {
		quoted = append(quoted, strconv.Quote(id))
	}
	if len(quoted) > maxListed {
		quoted = append(quoted[:maxListed], fmt.Sprintf("and %d more", len(ids)-maxListed))
	}
	return fmt.Sprintf("%d %s (%s)", len(ids), noun, strings.Join(quoted, ", "))
}

func sortedKeys(m map[string]struct{}) []string {
	if len(m) == 0 {
		return nil
	}
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
