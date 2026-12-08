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
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/utils/ptr"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	pylonv1alpha1 "github.com/NVIDIA/nvcf/src/compute-plane-services/pylon-operator/api/v1alpha1"
	"github.com/NVIDIA/nvcf/src/compute-plane-services/pylon-operator/internal/config"
	"github.com/NVIDIA/nvcf/src/compute-plane-services/pylon-operator/internal/membership"
	"github.com/NVIDIA/nvcf/src/compute-plane-services/pylon-operator/internal/transport"
)

// replicaSetUID is the UID of transportReplicaSet.
const replicaSetUID = types.UID("uid-transport-rs")

func transportLabels() map[string]string {
	labels := transport.PodLabels(inferenceEndpoint(1))
	labels[config.ManagedByLabel] = config.ManagedBy
	return labels
}

// transportReplicaSet is the ReplicaSet of readyTransport, as the
// Deployment controller creates it.
func transportReplicaSet() *appsv1.ReplicaSet {
	return &appsv1.ReplicaSet{ObjectMeta: metav1.ObjectMeta{
		Name: "pylon-llama-6d5f", Namespace: testNamespace, UID: replicaSetUID, Labels: transportLabels(),
		OwnerReferences: []metav1.OwnerReference{{APIVersion: "apps/v1", Kind: "Deployment", Name: "pylon-llama", UID: transportUID, Controller: ptr.To(true)}},
	}}
}

// transportPod is a running transport pod of the test endpoint's transport,
// with its ReplicaSet, visible to the observer.
func transportPod(name string) []client.Object {
	return []client.Object{transportReplicaSet(), &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Name: name, Namespace: testNamespace, UID: types.UID("uid-" + name), Labels: transportLabels(),
			OwnerReferences: []metav1.OwnerReference{{APIVersion: "apps/v1", Kind: "ReplicaSet", Name: "pylon-llama-6d5f", UID: replicaSetUID, Controller: ptr.To(true)}},
		},
		Status: corev1.PodStatus{Phase: corev1.PodRunning, PodIP: "10.0.0.5"},
	}}
}

// fakeMembership is a fake metrics source: it returns the snapshots it is
// given, the last one again once they run out, and counts its calls. Each
// read began at now, the fixture's clock, unless startedAt is set. Like the
// Poller, it reports no snapshot after Invalidate until the clock moves on,
// and none whose read began before the last Invalidate.
type fakeMembership struct {
	mu        sync.Mutex
	snapshots []membership.Snapshot
	// unread: no read has completed yet.
	unread    bool
	startedAt time.Time
	now       func() time.Time
	calls     int
	forgotten []types.NamespacedName
	// invalidatedAt is the clock at the last Invalidate.
	invalidatedAt time.Time
	invalidations int
}

func (m *fakeMembership) Latest(_ context.Context, key types.NamespacedName, t membership.Target, _ time.Duration) (membership.Snapshot, time.Time, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.calls++
	if key != testKey || t.Namespace != testNamespace || t.DeploymentName != "pylon-llama" || t.PodLabels[transport.EndpointLabel] != testName || t.OwnerUID != testUID {
		panic(fmt.Sprintf("unexpected target %v %+v", key, t))
	}
	if m.unread {
		return membership.Snapshot{}, time.Time{}, false
	}
	at := m.startedAt
	if at.IsZero() {
		at = m.now()
	}
	if !m.invalidatedAt.IsZero() && !at.After(m.invalidatedAt) {
		return membership.Snapshot{}, time.Time{}, false
	}
	if len(m.snapshots) == 0 {
		return membership.Snapshot{}, at, true
	}
	s := m.snapshots[0]
	if len(m.snapshots) > 1 {
		m.snapshots = m.snapshots[1:]
	}
	return s, at, true
}

func (m *fakeMembership) NextScrape(interval time.Duration) time.Duration { return interval }

func (m *fakeMembership) Invalidate(key types.NamespacedName) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if key != testKey {
		panic(fmt.Sprintf("unexpected key %v", key))
	}
	m.invalidatedAt = m.now()
	m.invalidations++
}

func (m *fakeMembership) Forget(key types.NamespacedName) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.forgotten = append(m.forgotten, key)
}

func (m *fakeMembership) set(snapshots ...membership.Snapshot) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.snapshots = snapshots
}

// members is a snapshot of one running, scraped pod of a Pylon without the
// withdrawal gauges, with the given membership per Stargate replica.
func members(stargates map[string]bool) membership.Snapshot {
	return membership.Snapshot{Pods: []membership.Pod{{
		Name: "pylon-llama-a", Running: true, Scraped: true, Sample: membership.Sample{Stargates: stargates, Proxy: true},
	}}}
}

// withdrawn is a snapshot of one running, scraped pod of a Pylon with the
// withdrawal gauges, withdrawn for cause at generation (cause "" while
// announced), a member of the Stargate replicas in member.
func withdrawn(cause string, generation int64, member ...string) membership.Snapshot {
	stargates := map[string]bool{"sg-0": false}
	for _, id := range member {
		stargates[id] = true
	}
	return membership.Snapshot{Pods: []membership.Pod{{
		Name: "pylon-llama-a", Running: true, Scraped: true, Sample: membership.Sample{Stargates: stargates, Proxy: true,
			Withdrawal: &membership.Withdrawal{Cause: cause, Generation: generation}},
	}}}
}

// l2RoutableGauge returns nvcf_pylon_operator_l2_routable for endpoint.
func (f *fixture) l2RoutableGauge(endpoint string) (float64, bool) {
	f.t.Helper()
	families, err := f.registry.Gather()
	require.NoError(f.t, err)
	for _, fam := range families {
		if fam.GetName() != "nvcf_pylon_operator_l2_routable" {
			continue
		}
		for _, m := range fam.GetMetric() {
			if m.GetLabel()[0].GetValue() == endpoint {
				return m.GetGauge().GetValue(), true
			}
		}
	}
	return 0, false
}

// D-DEP-12 (SRD MDL-16, MDL-02, OBS-11): L2Routable, L2Coverage and
// status.l2 from Pylon's pylon_l2_stargate_member, scraped from the
// transport pod.
func TestMembershipStepFromPylonMetrics(t *testing.T) {
	f := newFixture(t, withObjects(append(healthyObjects(), transportPod("pylon-llama-abc12")...)...))
	f.pylon.set("# TYPE pylon_l2_stargate_member gauge\n" +
		"pylon_l2_stargate_member{stargate=\"region-a/sg-0\"} 1\n" +
		"pylon_l2_stargate_member{stargate=\"region-b/sg-0\"} 1\n" +
		"pylon_l2_joined 1\n")
	res := f.mustReconcile()
	assert.Equal(t, reconcile.Result{RequeueAfter: scrapeInterval}, res, "requeued within the scrape interval")
	f.assertCondition(pylonv1alpha1.ConditionL2Routable, metav1.ConditionTrue, "Member",
		`1 of 1 transport pods are members of 2 Stargate replicas ("region-a/sg-0", "region-b/sg-0")`)
	f.assertCondition(pylonv1alpha1.ConditionL2Coverage, metav1.ConditionTrue, "AllStargates", "")
	got := f.endpoint().Status.L2
	assert.Equal(t, int32(2), got.Stargates)
	assert.Equal(t, []pylonv1alpha1.L2ReplicaStatus{{Pod: "pylon-llama-abc12", MemberOf: 2, Stargates: 2}}, got.Replicas)
	gauge, ok := f.l2RoutableGauge("models/llama")
	require.True(t, ok)
	assert.Equal(t, 1.0, gauge)

	// One Stargate replica drops the pod: routable, not covering.
	f.pylon.set("pylon_l2_stargate_member{stargate=\"region-a/sg-0\"} 1\npylon_l2_stargate_member{stargate=\"region-b/sg-0\"} 0\n")
	f.mustReconcile()
	f.assertCondition(pylonv1alpha1.ConditionL2Routable, metav1.ConditionTrue, "Member", "")
	f.assertCondition(pylonv1alpha1.ConditionL2Coverage, metav1.ConditionFalse, "Partial",
		`Members of 1 of 2 Stargate replicas; no transport pod is a member of 1 Stargate replica ("region-b/sg-0")`)
	assert.Equal(t, int32(1), f.endpoint().Status.L2.Stargates)

	// Refused everywhere.
	f.pylon.set("pylon_l2_stargate_member{stargate=\"region-a/sg-0\"} 0\n")
	f.mustReconcile()
	f.assertCondition(pylonv1alpha1.ConditionL2Routable, metav1.ConditionFalse, "NotMember", "")
	f.assertCondition(pylonv1alpha1.ConditionL2Coverage, metav1.ConditionFalse, "NotRoutable", "L2Routable is False with reason NotMember")
	gauge, _ = f.l2RoutableGauge("models/llama")
	assert.Equal(t, 0.0, gauge)

	// The backend fails and the pod is no member: Pylon waits for it.
	f.backend.health.Store(503)
	f.mustReconcile()
	f.assertCondition(pylonv1alpha1.ConditionL2Routable, metav1.ConditionFalse, "WaitingForUpstream", "")
}

// D-DEP-12 (SRD MDL-16, MDL-02, OBS-11): pool-link's replica-list seed
// refusal, reported under the relay-status key "replica-list seed", is not a
// Stargate replica: L2Routable is NotMember with its not_authorized code,
// and neither coverage nor status.l2 counts it.
func TestMembershipStepSeedRefusal(t *testing.T) {
	f := newFixture(t, withObjects(append(healthyObjects(), transportPod("pylon-llama-abc12")...)...))
	f.pylon.set("# TYPE pylon_l2_stargate_member gauge\n" +
		"pylon_l2_stargate_member{refusal=\"not_authorized\",stargate=\"replica-list seed\"} 0\n" +
		"pylon_l2_joined 0\n")
	f.mustReconcile()
	f.assertCondition(pylonv1alpha1.ConditionL2Routable, metav1.ConditionFalse, "NotMember",
		"No transport pod reports a Stargate replica; the replica-list seed refused the pool's credential, so no Stargate replica is listed: "+
			"not_authorized (1). Check the pool's service account and namespace in Stargate's issuer registry")
	f.assertCondition(pylonv1alpha1.ConditionL2Coverage, metav1.ConditionFalse, "NotRoutable", "L2Routable is False with reason NotMember")
	got := f.endpoint().Status.L2
	assert.Zero(t, got.Stargates)
	assert.Equal(t, []pylonv1alpha1.L2ReplicaStatus{{Pod: "pylon-llama-abc12"}}, got.Replicas)
	assert.NotEmpty(t, conditionEvents(f.events(), "NotMember"))

	// A replica is listed and the pod joins it: the seed's entry is gone
	// (pool-link forgets it), and it would not count if it stayed.
	f.pylon.set("pylon_l2_stargate_member{stargate=\"region-a/sg-0\"} 1\n" +
		"pylon_l2_stargate_member{refusal=\"not_authorized\",stargate=\"replica-list seed\"} 0\n")
	f.mustReconcile()
	f.assertCondition(pylonv1alpha1.ConditionL2Routable, metav1.ConditionTrue, "Member", "")
	f.assertCondition(pylonv1alpha1.ConditionL2Coverage, metav1.ConditionTrue, "AllStargates", "")
	got = f.endpoint().Status.L2
	assert.Equal(t, int32(1), got.Stargates)
	assert.Equal(t, []pylonv1alpha1.L2ReplicaStatus{{Pod: "pylon-llama-abc12", MemberOf: 1, Stargates: 1}}, got.Replicas)
}

// D-DEP-12 (SRD MDL-16, MDL-02, OBS-11): while no transport pod reports a
// Stargate replica, both conditions are Unknown with reason Pending for
// three minutes after the generation was declared, also while Ready is
// False; then L2Routable is False with reason NotMember, naming the seed
// and Stargate's ingress, with exactly one Warning. Once a replica is
// listed, WaitingForUpstream applies again.
func TestNoStargateReplicaIsPendingForTheGrace(t *testing.T) {
	m := &fakeMembership{}
	f := newFixture(t, withObjects(healthyObjects()...), withMembership(m))
	m.set(members(map[string]bool{}))
	f.mustReconcile()
	declaredAt := f.endpoint().Status.L2.DeclaredAt
	require.NotNil(t, declaredAt)
	until := declaredAt.Add(membership.NotAppliedGrace)
	f.assertCondition(pylonv1alpha1.ConditionL2Routable, metav1.ConditionUnknown, "Pending", "")
	f.assertCondition(pylonv1alpha1.ConditionL2Coverage, metav1.ConditionUnknown, "Pending", "L2Routable is Unknown with reason Pending")

	// Past the first declaration's window, inside the grace.
	f.now = declaredAt.Add(RedeclarationGrace)
	f.mustReconcile()
	f.assertCondition(pylonv1alpha1.ConditionL2Routable, metav1.ConditionUnknown, "Pending",
		"No transport pod reports a Stargate replica yet; Pylon is dialing. L2Routable is False with reason NotMember if none does by "+
			until.UTC().Format(time.RFC3339))
	f.now = until.Add(-time.Second)
	f.mustReconcile()
	f.assertCondition(pylonv1alpha1.ConditionL2Routable, metav1.ConditionUnknown, "Pending", "")
	f.assertCondition(pylonv1alpha1.ConditionL2Coverage, metav1.ConditionUnknown, "Pending", "")
	assert.Empty(t, conditionEvents(f.events(), "Pending", "NotMember", "NotRoutable"), "no event for Unknown")

	// After it: False with NotMember and one Warning, however often it is
	// reconciled.
	f.now = until
	f.mustReconcile()
	msg := fmt.Sprintf("No transport pod reports a Stargate replica 3m0s after generation %d was declared (%s), so Pylon reaches no Stargate replica. "+
		"Check the L2 discovery seed https://stargate.l2.example:443 (--l2-discovery-seed) and that Stargate's QUIC ingress is reachable from the transport pods "+
		"(for example a NetworkPolicy or firewall); the transport pods' logs show the dial errors", testGeneration, declaredAt.UTC().Format(time.RFC3339))
	f.assertCondition(pylonv1alpha1.ConditionL2Routable, metav1.ConditionFalse, "NotMember", msg)
	f.assertCondition(pylonv1alpha1.ConditionL2Coverage, metav1.ConditionFalse, "NotRoutable", "L2Routable is False with reason NotMember")
	for range 3 {
		f.now = f.now.Add(time.Minute)
		f.mustReconcile()
		f.assertCondition(pylonv1alpha1.ConditionL2Routable, metav1.ConditionFalse, "NotMember", "")
	}
	events := f.events()
	assert.Equal(t, []string{"Warning NotMember L2Routable is False: " + msg}, conditionEvents(events, "NotMember"))
	assert.Len(t, conditionEvents(events, "NotRoutable"), 1)

	// A replica is listed while Ready is False: WaitingForUpstream, as
	// before.
	f.backend.health.Store(503)
	m.set(members(map[string]bool{"sg-0": false}))
	f.now = f.now.Add(time.Second)
	f.mustReconcile()
	f.assertCondition(pylonv1alpha1.ConditionL2Routable, metav1.ConditionFalse, "WaitingForUpstream", "")
	f.backend.health.Store(200)
	m.set(members(map[string]bool{"sg-0": true}))
	f.now = f.now.Add(time.Second)
	f.mustReconcile()
	f.assertCondition(pylonv1alpha1.ConditionL2Routable, metav1.ConditionTrue, "Member", "")

	// Within the grace, past the first window, a listed replica gives
	// WaitingForUpstream too.
	g := newFixture(t, withObjects(healthyObjects()...), withMembership(m))
	g.backend.health.Store(503)
	m.set(members(map[string]bool{"sg-0": false}))
	g.mustReconcile()
	g.now = g.now.Add(RedeclarationGrace)
	g.mustReconcile()
	g.assertCondition(pylonv1alpha1.ConditionL2Routable, metav1.ConditionFalse, "WaitingForUpstream", "")

	// With Ready False the grace runs from the declaration alone.
	h := newFixture(t, withObjects(healthyObjects()...), withMembership(&fakeMembership{snapshots: []membership.Snapshot{members(map[string]bool{})}}))
	h.backend.health.Store(503)
	h.mustReconcile()
	h.now = h.now.Add(membership.NotAppliedGrace - time.Second)
	h.mustReconcile()
	assert.Equal(t, metav1.ConditionFalse, h.condition(pylonv1alpha1.ConditionReady).Status)
	h.assertCondition(pylonv1alpha1.ConditionL2Routable, metav1.ConditionUnknown, "Pending", "")
	h.now = h.now.Add(time.Second)
	h.mustReconcile()
	h.assertCondition(pylonv1alpha1.ConditionL2Routable, metav1.ConditionFalse, "NotMember", "")
}

// D-DEP-12 (SRD MDL-16, OBS-11): a Pylon waiting for its backend's health
// check exports no L2 metrics: its pool proxy has not started. That is
// reported from readiness, never as a connectivity failure: WaitingForUpstream
// while Ready is False, however long; with Ready True, Pending for three
// minutes after Ready became True, then ProxyNotStarted with one Warning.
// Read through the real scrape.
func TestPoolProxyNotStarted(t *testing.T) {
	f := newFixture(t, withObjects(append(healthyObjects(), transportPod("pylon-llama-abc12")...)...))
	f.pylon.set("# TYPE pylon_http_requests_total counter\npylon_http_requests_total 0\n")
	f.backend.health.Store(503)
	f.mustReconcile()
	declaredAt := f.endpoint().Status.L2.DeclaredAt
	require.NotNil(t, declaredAt)

	f.now = declaredAt.Add(time.Hour)
	f.mustReconcile()
	f.assertCondition(pylonv1alpha1.ConditionL2Routable, metav1.ConditionFalse, "WaitingForUpstream",
		"Ready is False and no transport pod has started its pool proxy: Pylon starts it, and joins L2, once the backend answers its health check")
	f.assertCondition(pylonv1alpha1.ConditionL2Coverage, metav1.ConditionFalse, "NotRoutable", "")
	f.events()

	// The backend answers an hour after the pods started: a fresh grace.
	f.backend.health.Store(200)
	f.now = f.now.Add(time.Second)
	readyAt := f.now
	f.mustReconcile()
	f.assertCondition(pylonv1alpha1.ConditionL2Routable, metav1.ConditionUnknown, "Pending",
		"No transport pod has started its pool proxy yet (they export no L2 metrics): Pylon starts it once the backend answers Pylon's own health check. "+
			"L2Routable is False with reason ProxyNotStarted if none has by "+readyAt.Add(membership.NotAppliedGrace).UTC().Format(time.RFC3339))
	f.now = readyAt.Add(membership.NotAppliedGrace - time.Second)
	f.mustReconcile()
	f.assertCondition(pylonv1alpha1.ConditionL2Routable, metav1.ConditionUnknown, "Pending", "")
	assert.Empty(t, conditionEvents(f.events(), "NotMember", "ProxyNotStarted"))

	// Still no proxy: ProxyNotStarted, one Warning, never NotMember.
	f.now = readyAt.Add(membership.NotAppliedGrace)
	f.mustReconcile()
	f.assertCondition(pylonv1alpha1.ConditionL2Routable, metav1.ConditionFalse, "ProxyNotStarted", "")
	assert.Contains(t, f.condition(pylonv1alpha1.ConditionL2Routable).Message, "a NetworkPolicy lets the transport pods reach the backend")
	f.assertCondition(pylonv1alpha1.ConditionL2Coverage, metav1.ConditionFalse, "NotRoutable", "L2Routable is False with reason ProxyNotStarted")
	f.now = f.now.Add(time.Hour)
	f.mustReconcile()
	events := f.events()
	assert.Len(t, conditionEvents(events, "ProxyNotStarted"), 1)
	assert.Empty(t, conditionEvents(events, "NotMember"), "never a connectivity failure")

	// The proxy starts and joins.
	f.pylon.set("pylon_l2_stargate_member{stargate=\"region-a/sg-0\"} 1\n")
	f.now = f.now.Add(time.Second)
	f.mustReconcile()
	f.assertCondition(pylonv1alpha1.ConditionL2Routable, metav1.ConditionTrue, "Member", "")
}

// D-DEP-12 (SRD MDL-16, OBS-11): the no-replica grace counts from the later
// of the declaration and the earliest start of a running pod whose proxy
// runs, so a routine restart long after the declaration is a fresh start,
// while a set with an old pod listing nothing still fires.
func TestNoStargateReplicaAfterARestart(t *testing.T) {
	m := &fakeMembership{}
	f := newFixture(t, withObjects(healthyObjects()...), withMembership(m))
	m.set(members(map[string]bool{"sg-0": true}))
	f.mustReconcile()
	f.assertCondition(pylonv1alpha1.ConditionL2Routable, metav1.ConditionTrue, "Member", "")
	f.events()

	dialing := func(name string, started time.Time) membership.Pod {
		return membership.Pod{Name: name, Running: true, Scraped: true, Started: started,
			Sample: membership.Sample{Proxy: true, Stargates: map[string]bool{}}}
	}
	// A day later the pod restarts.
	f.now = f.now.Add(24 * time.Hour)
	restarted := f.now
	m.set(membership.Snapshot{Pods: []membership.Pod{dialing("pylon-llama-a", restarted)}})
	f.mustReconcile()
	f.assertCondition(pylonv1alpha1.ConditionL2Routable, metav1.ConditionUnknown, "Pending", "")
	f.now = restarted.Add(membership.NotAppliedGrace - time.Second)
	f.mustReconcile()
	f.assertCondition(pylonv1alpha1.ConditionL2Routable, metav1.ConditionUnknown, "Pending", "")
	assert.Empty(t, conditionEvents(f.events(), "NotMember", "Pending", "NotRoutable"), "a restart is no Warning")
	f.now = restarted.Add(membership.NotAppliedGrace)
	f.mustReconcile()
	f.assertCondition(pylonv1alpha1.ConditionL2Routable, metav1.ConditionFalse, "NotMember", "")
	assert.Contains(t, f.condition(pylonv1alpha1.ConditionL2Routable).Message, "3m0s after the earliest running transport pod started")
	assert.Len(t, conditionEvents(f.events(), "NotMember"), 1)

	// A second pod, new, beside the old one listing nothing: still fired.
	m.set(membership.Snapshot{Pods: []membership.Pod{dialing("pylon-llama-a", restarted), dialing("pylon-llama-b", f.now)}})
	f.now = f.now.Add(time.Second)
	f.mustReconcile()
	f.assertCondition(pylonv1alpha1.ConditionL2Routable, metav1.ConditionFalse, "NotMember", "")
	assert.Empty(t, conditionEvents(f.events(), "NotMember"))
}

// D-DEP-12 (SRD MDL-16, OBS-11): a pool whose Stargate replicas are all
// still joining is starting: Pending for the grace, without the NotMember
// Warning it used to raise at every start; then NotMember. Read through the
// real scrape.
func TestStartupJoiningIsPending(t *testing.T) {
	f := newFixture(t, withObjects(append(healthyObjects(), transportPod("pylon-llama-abc12")...)...))
	joining := "pylon_l2_stargate_member{refusal=\"\",stargate=\"region-a/sg-0\"} 0\n" +
		"pylon_l2_stargate_replicas{refusal=\"\",state=\"joining\"} 1\n" +
		"pylon_l2_stargate_replicas{refusal=\"\",state=\"member\"} 0\n"
	f.pylon.set(joining)
	f.mustReconcile()
	declaredAt := f.endpoint().Status.L2.DeclaredAt
	require.NotNil(t, declaredAt)
	f.now = declaredAt.Add(RedeclarationGrace)
	f.mustReconcile()
	f.assertCondition(pylonv1alpha1.ConditionL2Routable, metav1.ConditionUnknown, "Pending",
		`Every Stargate replica the transport pods report (1 Stargate replica ("region-a/sg-0")) is still joining: `+
			"Stargate has not answered the announcement yet. L2Routable is False if it has not by "+declaredAt.Add(membership.NotAppliedGrace).UTC().Format(time.RFC3339))
	f.assertCondition(pylonv1alpha1.ConditionL2Coverage, metav1.ConditionUnknown, "Pending", "")

	// It joins inside the grace: True, and no Warning on the way.
	f.pylon.set("pylon_l2_stargate_member{refusal=\"\",stargate=\"region-a/sg-0\"} 1\n" +
		"pylon_l2_stargate_replicas{refusal=\"\",state=\"joining\"} 0\n" +
		"pylon_l2_stargate_replicas{refusal=\"\",state=\"member\"} 1\n")
	f.now = f.now.Add(time.Second)
	f.mustReconcile()
	f.assertCondition(pylonv1alpha1.ConditionL2Routable, metav1.ConditionTrue, "Member", "")
	events := f.events()
	assert.Empty(t, conditionEvents(events, "NotMember", "NotRoutable", "Pending"), "no startup Warning")
	assert.Len(t, conditionEvents(events, "Member"), 1)

	// Still joining past the grace: NotMember, once.
	g := newFixture(t, withObjects(append(healthyObjects(), transportPod("pylon-llama-abc12")...)...))
	g.pylon.set(joining)
	g.mustReconcile()
	g.now = g.now.Add(membership.NotAppliedGrace)
	g.mustReconcile()
	g.assertCondition(pylonv1alpha1.ConditionL2Routable, metav1.ConditionFalse, "NotMember", "")
	assert.Contains(t, g.condition(pylonv1alpha1.ConditionL2Routable).Message, "is still joining 3m0s after the pool could start")
	g.now = g.now.Add(time.Minute)
	g.mustReconcile()
	assert.Len(t, conditionEvents(g.events(), "NotMember"), 1)
}

// D-DEP-12 (SRD MDL-16, OBS-11): a new endpoint's first declaration opens
// the same window as a re-declaration: no Warning while its first pods
// start, ended by a member reading or a configuration refusal, at most
// RedeclarationGrace; a tuning write opens none.
func TestFirstDeclarationIsPending(t *testing.T) {
	m := &fakeMembership{}
	f := newFixture(t, withObjects(healthyObjects()...), withMembership(m))
	m.set(membership.Snapshot{Pods: []membership.Pod{{Name: "pylon-llama-a"}}})
	f.mustReconcile()
	declaredAt := f.endpoint().Status.L2.DeclaredAt
	require.NotNil(t, declaredAt)
	f.assertCondition(pylonv1alpha1.ConditionL2Routable, metav1.ConditionUnknown, "Pending",
		fmt.Sprintf("The pool was declared at generation %d at %s; the transport pods have not rejoined in the latest read (TransportPodsNotRunning: "+
			"Transport Deployment \"pylon-llama\" has no running pods (1 desired)). L2Routable reports what the pods show once a read shows a member, at the latest at %s",
			testGeneration, declaredAt.UTC().Format(time.RFC3339), declaredAt.Add(RedeclarationGrace).UTC().Format(time.RFC3339)))
	f.assertCondition(pylonv1alpha1.ConditionL2Coverage, metav1.ConditionUnknown, "Pending", "")
	assert.Zero(t, m.invalidations, "nothing to drop")
	f.now = f.now.Add(RedeclarationGrace - time.Second)
	f.mustReconcile()
	f.assertCondition(pylonv1alpha1.ConditionL2Routable, metav1.ConditionUnknown, "Pending", "")
	assert.Empty(t, conditionEvents(f.events(), "TransportPodsNotRunning", "NotRoutable", "Pending"), "no Warning while the first pods start")

	// A member ends it: True, with a Normal event.
	m.set(members(map[string]bool{"sg-0": true}))
	f.now = f.now.Add(time.Millisecond)
	f.mustReconcile()
	f.assertCondition(pylonv1alpha1.ConditionL2Routable, metav1.ConditionTrue, "Member", "")
	assert.Len(t, conditionEvents(f.events(), "Member"), 1)

	// A configuration refusal ends it at once, with its Warning.
	g := newFixture(t, withObjects(healthyObjects()...), withMembership(&fakeMembership{snapshots: []membership.Snapshot{
		{Pods: []membership.Pod{{Name: "pylon-llama-a", Running: true, Scraped: true, Sample: membership.Sample{Proxy: true,
			Stargates: map[string]bool{"sg-0": false}, Refusals: map[string]string{"sg-0": membership.RefusalNotAuthorized}}}}},
	}}))
	g.mustReconcile()
	g.assertCondition(pylonv1alpha1.ConditionL2Routable, metav1.ConditionFalse, "NotMember", "")
	assert.Len(t, conditionEvents(g.events(), "NotMember"), 1)

	// Without a member the window ends after RedeclarationGrace.
	h := newFixture(t, withObjects(healthyObjects()...), withMembership(&fakeMembership{snapshots: []membership.Snapshot{{Pods: []membership.Pod{{Name: "pylon-llama-a"}}}}}))
	h.mustReconcile()
	h.now = h.now.Add(RedeclarationGrace)
	h.mustReconcile()
	h.assertCondition(pylonv1alpha1.ConditionL2Routable, metav1.ConditionFalse, "TransportPodsNotRunning", "")
	assert.Len(t, conditionEvents(h.events(), "TransportPodsNotRunning"), 1)
}

// D-DEP-12 (SRD MDL-16, OBS-11): with a Problem (here the L2 CA missing)
// on a declared pool, the grace still counts from the generation's
// declaration on record: the bound is not lost.
func TestProblemKeepsTheDeclarationTime(t *testing.T) {
	m := &fakeMembership{}
	f := newFixture(t, withObjects(healthyObjects()...), withMembership(m))
	m.set(members(map[string]bool{}))
	f.mustReconcile()
	declaredAt := f.endpoint().Status.L2.DeclaredAt
	require.NotNil(t, declaredAt)
	require.NoError(t, f.client.Delete(context.Background(), caSource()))
	f.now = declaredAt.Add(membership.NotAppliedGrace)
	f.mustReconcile()
	f.assertCondition(pylonv1alpha1.ConditionL2Accepted, metav1.ConditionFalse, "CABundleMissing", "")
	f.assertCondition(pylonv1alpha1.ConditionL2Routable, metav1.ConditionFalse, "NotMember", "")
	assert.Contains(t, f.condition(pylonv1alpha1.ConditionL2Routable).Message,
		fmt.Sprintf("3m0s after generation %d was declared (%s)", testGeneration, declaredAt.UTC().Format(time.RFC3339)))
}

// D-DEP-12 (SRD MDL-16, OBS-11): a backend that takes an hour to load is a
// fresh start once Pylon's proxy is seen starting; once the proxy runs, a
// flapping backend neither restarts the grace nor repeats the Warning.
// Read through the real scrape.
func TestRunningProxyGraceIgnoresAFlappingBackend(t *testing.T) {
	f := newFixture(t, withObjects(append(healthyObjects(), transportPod("pylon-llama-abc12")...)...))
	f.pylon.set("# TYPE pylon_http_requests_total counter\npylon_http_requests_total 0\n")
	f.backend.health.Store(503)
	f.mustReconcile()
	f.now = f.now.Add(time.Hour)
	f.mustReconcile()
	f.assertCondition(pylonv1alpha1.ConditionL2Routable, metav1.ConditionFalse, "WaitingForUpstream", "")

	// The backend answers and the proxy starts, but reaches no Stargate.
	f.backend.health.Store(200)
	f.pylon.set("# TYPE pylon_l2_joined gauge\npylon_l2_joined 0\n")
	f.now = f.now.Add(time.Second)
	proxySeen := f.now
	f.mustReconcile()
	f.assertCondition(pylonv1alpha1.ConditionL2Routable, metav1.ConditionUnknown, "Pending",
		"No transport pod reports a Stargate replica yet; Pylon is dialing. L2Routable is False with reason NotMember if none does by "+
			proxySeen.Add(membership.NotAppliedGrace).UTC().Format(time.RFC3339))
	f.events()
	f.now = proxySeen.Add(membership.NotAppliedGrace)
	f.mustReconcile()
	f.assertCondition(pylonv1alpha1.ConditionL2Routable, metav1.ConditionFalse, "NotMember", "")
	assert.Contains(t, f.condition(pylonv1alpha1.ConditionL2Routable).Message, "3m0s after the earliest pool proxy was seen running")

	// The backend flaps: Ready True for two minutes, False for ten seconds.
	for range 4 {
		f.backend.health.Store(503)
		f.now = f.now.Add(10 * time.Second)
		f.mustReconcile()
		f.assertCondition(pylonv1alpha1.ConditionL2Routable, metav1.ConditionFalse, "NotMember", "")
		f.backend.health.Store(200)
		f.now = f.now.Add(time.Second)
		f.mustReconcile()
		f.assertCondition(pylonv1alpha1.ConditionL2Routable, metav1.ConditionFalse, "NotMember", "")
		f.now = f.now.Add(2 * time.Minute)
		f.mustReconcile()
		f.assertCondition(pylonv1alpha1.ConditionL2Routable, metav1.ConditionFalse, "NotMember", "")
	}
	events := f.events()
	assert.Len(t, conditionEvents(events, "NotMember"), 1, "exactly one Warning")
	assert.Empty(t, conditionEvents(events, "Pending"))
}

func TestMembershipStepWithAFakeSource(t *testing.T) {
	m := &fakeMembership{}
	f := newFixture(t, withObjects(healthyObjects()...), withMembership(m))
	m.set(members(map[string]bool{}))
	f.mustReconcile()
	// D-DEP-12 (SRD MDL-16, OBS-11): Pending is always Unknown, for both
	// conditions, and emits no event.
	f.assertCondition(pylonv1alpha1.ConditionL2Routable, metav1.ConditionUnknown, "Pending", "")
	f.assertCondition(pylonv1alpha1.ConditionL2Coverage, metav1.ConditionUnknown, "Pending", "L2Routable is Unknown with reason Pending")
	assert.Empty(t, conditionEvents(f.events(), "Pending", "NotRoutable"))
	// Above WaitingForUpstream, which is inferred from Ready.
	f.backend.health.Store(503)
	f.mustReconcile()
	assert.Equal(t, metav1.ConditionFalse, f.condition(pylonv1alpha1.ConditionReady).Status)
	f.assertCondition(pylonv1alpha1.ConditionL2Routable, metav1.ConditionUnknown, "Pending", "")
	f.assertCondition(pylonv1alpha1.ConditionL2Coverage, metav1.ConditionUnknown, "Pending", "")
	f.backend.health.Store(200)

	m.set(members(map[string]bool{"sg-0": true}))
	f.mustReconcile()
	f.assertCondition(pylonv1alpha1.ConditionL2Routable, metav1.ConditionTrue, "Member", "")
	f.assertCondition(pylonv1alpha1.ConditionL2Coverage, metav1.ConditionTrue, "AllStargates", "")

	// The transport's fast negative skips the scrape.
	calls := m.calls
	f.backend.setModels("other")
	f.mustReconcile()
	assert.Equal(t, calls, m.calls)
	f.assertCondition(pylonv1alpha1.ConditionL2Routable, metav1.ConditionFalse, "ScaledToZero", "")
	assert.Zero(t, f.endpoint().Status.L2.Stargates)
	assert.Empty(t, f.endpoint().Status.L2.Replicas)

	// Before the first read completes the conditions stay as they are and
	// the endpoint is looked at again within a second.
	f.backend.setModels(testModel)
	f.mustReconcile()
	f.assertCondition(pylonv1alpha1.ConditionL2Routable, metav1.ConditionTrue, "Member", "")
	m.unread = true
	assert.Equal(t, reconcile.Result{RequeueAfter: firstReadRequeue}, f.mustReconcile())
	f.assertCondition(pylonv1alpha1.ConditionL2Routable, metav1.ConditionTrue, "Member", "")
}

// D-DEP-12 (SRD MDL-16, MDL-02): a failed scrape is not "not a member". A
// single replica whose scrapes fail every other time stays L2Routable with
// no Event; metrics unreadable for longer than the reuse window make the
// conditions Unknown, which emits no Warning, and a good scrape restores
// them.
func TestMembershipStepToleratesFailedScrapes(t *testing.T) {
	f := newFixture(t, withObjects(append(healthyObjects(), transportPod("pylon-llama-abc12")...)...))
	f.observer.MaxReuse = 3 * scrapeInterval
	f.pylon.set("pylon_l2_stargate_member{stargate=\"sg-0\"} 1\n")
	f.mustReconcile()
	f.assertCondition(pylonv1alpha1.ConditionL2Routable, metav1.ConditionTrue, "Member", "")
	f.events()

	for i := range 8 {
		f.pylon.failing.Store(i%2 == 0)
		f.now = f.now.Add(scrapeInterval)
		f.mustReconcile()
		f.assertCondition(pylonv1alpha1.ConditionL2Routable, metav1.ConditionTrue, "Member", "")
		f.assertCondition(pylonv1alpha1.ConditionL2Coverage, metav1.ConditionTrue, "AllStargates", "")
	}
	assert.Empty(t, f.events(), "no flapping")

	// Unreadable for longer than the reuse window: Unknown, not False.
	f.pylon.failing.Store(true)
	for range 4 {
		f.now = f.now.Add(scrapeInterval)
		f.mustReconcile()
	}
	f.assertCondition(pylonv1alpha1.ConditionL2Routable, metav1.ConditionUnknown, "MetricsUnavailable", "")
	f.assertCondition(pylonv1alpha1.ConditionL2Coverage, metav1.ConditionUnknown, "MetricsUnavailable", "L2Routable is Unknown with reason MetricsUnavailable")
	assert.Empty(t, f.events(), "no Warning for Unknown")
	assert.Equal(t, 1.0, f.endpointsGauge(pylonv1alpha1.ConditionL2Routable, metav1.ConditionUnknown))

	f.pylon.failing.Store(false)
	f.now = f.now.Add(scrapeInterval)
	f.mustReconcile()
	f.assertCondition(pylonv1alpha1.ConditionL2Routable, metav1.ConditionTrue, "Member", "")
}

// D-DEP-14 (SRD MDL-18): a pod that only carries the transport's labels does
// not count, however it reports itself.
func TestMembershipStepIgnoresPodsOutsideTheTransport(t *testing.T) {
	impostor := transportPod("pylon-llama-impostor")[1].(*corev1.Pod)
	impostor.OwnerReferences = nil
	f := newFixture(t, withObjects(append(healthyObjects(), impostor)...))
	f.pylon.set("pylon_l2_stargate_member{stargate=\"sg-0\"} 1\n")
	f.mustReconcile()
	f.assertCondition(pylonv1alpha1.ConditionL2Routable, metav1.ConditionUnknown, "Pending", "")
	f.now = f.now.Add(RedeclarationGrace)
	f.mustReconcile()
	f.assertCondition(pylonv1alpha1.ConditionL2Routable, metav1.ConditionFalse, "TransportPodsNotRunning", "")
	assert.Empty(t, f.endpoint().Status.L2.Replicas)
}

// A completed read enqueues its endpoint; a full queue drops it without
// blocking the Poller.
func TestCompletedReads(t *testing.T) {
	p := membership.NewPoller(nil)
	events := completedReads(p)
	p.Notify(testKey)
	e := <-events
	assert.Equal(t, testKey, client.ObjectKeyFromObject(e.Object))
	for range completedReadsBuffer + 1 {
		p.Notify(testKey)
	}
	assert.Len(t, events, completedReadsBuffer)

	// Only a Poller runs with the manager.
	assert.NoError(t, (&membershipStep{reader: &fakeMembership{}}).SetupWithManager(context.Background(), nil, nil))
}
