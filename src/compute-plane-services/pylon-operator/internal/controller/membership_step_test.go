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

// relayReplicaSetUID is the UID of relayReplicaSet.
const relayReplicaSetUID = types.UID("uid-relay-rs")

func relayLabels() map[string]string {
	labels := transport.RelayPodLabels(inferenceEndpoint(1))
	labels[config.ManagedByLabel] = config.ManagedBy
	return labels
}

// relayReplicaSet is the ReplicaSet of readyRelay, as the Deployment
// controller creates it.
func relayReplicaSet() *appsv1.ReplicaSet {
	return &appsv1.ReplicaSet{ObjectMeta: metav1.ObjectMeta{
		Name: "pylon-llama-l2-relay-6d5f", Namespace: testNamespace, UID: relayReplicaSetUID, Labels: relayLabels(),
		OwnerReferences: []metav1.OwnerReference{{APIVersion: "apps/v1", Kind: "Deployment", Name: "pylon-llama-l2-relay", UID: relayUID, Controller: ptr.To(true)}},
	}}
}

// relayPod is a running relay pod of the test endpoint's relay, with its
// ReplicaSet, visible to the observer.
func relayPod(name string) []client.Object {
	return []client.Object{relayReplicaSet(), &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Name: name, Namespace: testNamespace, UID: types.UID("uid-" + name), Labels: relayLabels(),
			OwnerReferences: []metav1.OwnerReference{{APIVersion: "apps/v1", Kind: "ReplicaSet", Name: "pylon-llama-l2-relay-6d5f", UID: relayReplicaSetUID, Controller: ptr.To(true)}},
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
	if key != testKey || t.Namespace != testNamespace || t.DeploymentName != "pylon-llama-l2-relay" || t.PodLabels[transport.EndpointLabel] != testName || t.OwnerUID != testUID {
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

// sample counts stargates by what they make of the relay: a member for true,
// a not-member (no refusal code) for false.
func sample(stargates map[string]bool) membership.Sample {
	out := membership.Sample{Relay: true}
	for _, member := range stargates {
		if member {
			out.Member++
		} else {
			out.NotMember++
		}
	}
	return out
}

// members is a snapshot of one running, scraped relay pod without the
// withdrawal gauges, with the given membership per Stargate replica (the relay
// counts them; the names only say how many).
func members(stargates map[string]bool) membership.Snapshot {
	return membership.Snapshot{Pods: []membership.Pod{{
		Name: "pylon-llama-a", Running: true, Scraped: true, Sample: sample(stargates),
	}}}
}

// withdrawn is a snapshot of one running, scraped relay pod with the
// withdrawal gauges, withdrawn for cause at generation (cause "" while
// announced), a member of the Stargate replicas in member and a not-member of
// one more.
func withdrawn(cause string, generation int64, member ...string) membership.Snapshot {
	stargates := map[string]bool{"sg-0": false}
	for _, id := range member {
		stargates[id] = true
	}
	s := sample(stargates)
	s.Withdrawal = &membership.Withdrawal{Cause: cause, Generation: generation}
	return membership.Snapshot{Pods: []membership.Pod{{Name: "pylon-llama-a", Running: true, Scraped: true, Sample: s}}}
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

// relayBody is a relay's exposition: member Stargate replicas count it a
// member, joining are still answering the announcement, and the not-member
// ones refused it with the codes in refused (a code "" is a refusal without
// one). listed < 0 leaves out the replica list's size (a single-replica seed).
func relayBody(member, joining int, refused map[string]int, listed int) string {
	body := "# TYPE l2_relay_stargate_replicas gauge\n" +
		fmt.Sprintf("l2_relay_stargate_replicas{refusal=\"\",state=\"member\"} %d\n", member) +
		fmt.Sprintf("l2_relay_stargate_replicas{refusal=\"\",state=\"joining\"} %d\n", joining)
	for code, n := range refused {
		body += fmt.Sprintf("l2_relay_stargate_replicas{refusal=%q,state=\"not_member\"} %d\n", code, n)
	}
	if listed >= 0 {
		body += fmt.Sprintf("# TYPE l2_relay_discovery_listed_replicas gauge\nl2_relay_discovery_listed_replicas %d\n", listed)
	}
	return body
}

// feedBody is the relay's l2_relay_proxies: expected Pylons in the roster,
// connected of them connected (and fresh), ready of them ready for the model.
func feedBody(expected, connected, ready int) string {
	return "# TYPE l2_relay_proxies gauge\n" +
		fmt.Sprintf("l2_relay_proxies{state=\"expected\"} %d\n", expected) +
		fmt.Sprintf("l2_relay_proxies{state=\"connected\"} %d\n", connected) +
		fmt.Sprintf("l2_relay_proxies{state=\"fresh\"} %d\n", connected) +
		fmt.Sprintf("l2_relay_proxies{state=\"ready\"} %d\n", ready)
}

// D-DEP-12 (SRD MDL-16, MDL-02): a member relay is not enough: L2Routable is
// True only once a Pylon is connected to the relay's feed and ready for the
// model. A starting pool reads Pending, without a Warning, for the grace;
// then ProxyNotConnected or ModelNotReady with one Warning each. Read
// through the real scrape.
func TestMembershipStepNeedsAConnectedReadyPylon(t *testing.T) {
	f := newFixture(t, withObjects(append(healthyObjects(), relayPod("pylon-llama-l2-relay-abc12")...)...))
	f.pylon.set(relayBody(1, 0, nil, 1) + feedBody(2, 0, 0))
	f.mustReconcile()
	declaredAt := f.endpoint().Status.L2.DeclaredAt
	require.NotNil(t, declaredAt)

	f.now = declaredAt.Add(RedeclarationGrace)
	f.mustReconcile()
	f.assertCondition(pylonv1alpha1.ConditionL2Routable, metav1.ConditionUnknown, "Pending", "")
	assert.Contains(t, f.condition(pylonv1alpha1.ConditionL2Routable).Message,
		"none of the 2 Pylon pods in the relay's roster is connected to its feed")
	assert.Contains(t, f.condition(pylonv1alpha1.ConditionL2Routable).Message,
		"L2Routable is False with reason ProxyNotConnected if none is by "+declaredAt.Add(membership.NotAppliedGrace).UTC().Format(time.RFC3339))
	f.assertCondition(pylonv1alpha1.ConditionL2Coverage, metav1.ConditionUnknown, "Pending", "")
	assert.Empty(t, conditionEvents(f.events(), "ProxyNotConnected"))

	f.now = declaredAt.Add(membership.NotAppliedGrace)
	f.mustReconcile()
	f.assertCondition(pylonv1alpha1.ConditionL2Routable, metav1.ConditionFalse, "ProxyNotConnected", "")
	assert.Contains(t, f.condition(pylonv1alpha1.ConditionL2Routable).Message, "The relay is a member, but none of the 2 Pylon pods")
	f.assertCondition(pylonv1alpha1.ConditionL2Coverage, metav1.ConditionFalse, "NotRoutable", "L2Routable is False with reason ProxyNotConnected")
	assert.Len(t, conditionEvents(f.events(), "ProxyNotConnected"), 1)
	gauge, _ := f.l2RoutableGauge("models/llama")
	assert.Equal(t, 0.0, gauge)

	// A Pylon connects, but its engine does not serve the model yet.
	f.pylon.set(relayBody(1, 0, nil, 1) + feedBody(2, 1, 0))
	f.now = f.now.Add(time.Second)
	f.mustReconcile()
	f.assertCondition(pylonv1alpha1.ConditionL2Routable, metav1.ConditionFalse, "ModelNotReady", "")
	assert.Contains(t, f.condition(pylonv1alpha1.ConditionL2Routable).Message, "1 of 2 Pylon pods are connected to the relay's feed, but none reports the model ready")
	assert.Len(t, conditionEvents(f.events(), "ModelNotReady"), 1)

	// It serves the model: routable.
	f.pylon.set(relayBody(1, 0, nil, 1) + feedBody(2, 1, 1))
	f.now = f.now.Add(time.Second)
	f.mustReconcile()
	f.assertCondition(pylonv1alpha1.ConditionL2Routable, metav1.ConditionTrue, "Member",
		"1 of 1 relay pods are members of at least one Stargate replica (the best is a member of 1); "+
			"the relay's feed reads 1 of 2 expected Pylon pods connected, 1 fresh, 1 ready for the model")
	f.assertCondition(pylonv1alpha1.ConditionL2Coverage, metav1.ConditionTrue, "AllStargates", "")
	gauge, _ = f.l2RoutableGauge("models/llama")
	assert.Equal(t, 1.0, gauge)
}

// D-DEP-12 (SRD MDL-16, MDL-02): a single 15 s gap in the proxy part neither
// flips L2Routable nor emits an event; a gap longer than the hold-down does,
// with one Warning; recovery is at once. Read through the real scrape.
func TestMembershipStepHoldsAShortProxyGap(t *testing.T) {
	f := newFixture(t, withObjects(append(healthyObjects(), relayPod("pylon-llama-l2-relay-abc12")...)...))
	ready, gap := relayBody(1, 0, nil, 1)+feedBody(1, 1, 1), relayBody(1, 0, nil, 1)+feedBody(1, 0, 0)
	f.pylon.set(ready)
	f.mustReconcile()
	f.now = f.endpoint().Status.L2.DeclaredAt.Add(time.Hour)
	f.mustReconcile()
	f.assertCondition(pylonv1alpha1.ConditionL2Routable, metav1.ConditionTrue, "Member", "")
	f.events()

	// One read without a connected Pylon, then a ready one.
	f.pylon.set(gap)
	f.now = f.now.Add(15 * time.Second)
	res := f.mustReconcile()
	f.assertCondition(pylonv1alpha1.ConditionL2Routable, metav1.ConditionTrue, "Member", "")
	assert.LessOrEqual(t, res.RequeueAfter, membership.ProxyHoldDown, "requeued within the hold-down")
	f.pylon.set(ready)
	f.now = f.now.Add(15 * time.Second)
	f.mustReconcile()
	f.assertCondition(pylonv1alpha1.ConditionL2Routable, metav1.ConditionTrue, "Member", "")
	assert.Empty(t, conditionEvents(f.events(), "ProxyNotConnected", "Member", "NotRoutable"), "no flip, no event")

	// A gap that outlasts the hold-down.
	f.pylon.set(gap)
	start := f.now.Add(15 * time.Second)
	for f.now = start; f.now.Before(start.Add(membership.ProxyHoldDown)); f.now = f.now.Add(15 * time.Second) {
		f.mustReconcile()
		f.assertCondition(pylonv1alpha1.ConditionL2Routable, metav1.ConditionTrue, "Member", "")
	}
	assert.Empty(t, conditionEvents(f.events(), "ProxyNotConnected"))
	f.mustReconcile()
	f.assertCondition(pylonv1alpha1.ConditionL2Routable, metav1.ConditionFalse, "ProxyNotConnected", "")
	assert.Len(t, conditionEvents(f.events(), "ProxyNotConnected"), 1)

	// Recovery is at once.
	f.pylon.set(ready)
	f.now = f.now.Add(15 * time.Second)
	f.mustReconcile()
	f.assertCondition(pylonv1alpha1.ConditionL2Routable, metav1.ConditionTrue, "Member", "")
	assert.Len(t, conditionEvents(f.events(), "Member"), 1)
}

// D-DEP-12 (SRD MDL-16, MDL-02, OBS-11): L2Routable, L2Coverage and
// status.l2 from the relay's l2_relay_stargate_replicas, scraped from the
// relay pod (membership is the relay's, D-PRL-09).
func TestMembershipStepFromRelayMetrics(t *testing.T) {
	f := newFixture(t, withObjects(append(healthyObjects(), relayPod("pylon-llama-l2-relay-abc12")...)...))
	f.pylon.set(relayBody(2, 0, nil, 2) + feedBody(1, 1, 1))
	res := f.mustReconcile()
	assert.Equal(t, reconcile.Result{RequeueAfter: scrapeInterval}, res, "requeued within the scrape interval")
	f.assertCondition(pylonv1alpha1.ConditionL2Routable, metav1.ConditionTrue, "Member",
		"1 of 1 relay pods are members of at least one Stargate replica (the best is a member of 2); "+
			"the relay's feed reads 1 of 1 expected Pylon pods connected, 1 fresh, 1 ready for the model")
	f.assertCondition(pylonv1alpha1.ConditionL2Coverage, metav1.ConditionTrue, "AllStargates",
		"Relay pod pylon-llama-l2-relay-abc12 is a member of all 2 Stargate replicas it tracks")
	got := f.endpoint().Status.L2
	assert.Equal(t, int32(2), got.Stargates)
	assert.Equal(t, []pylonv1alpha1.L2ReplicaStatus{{Pod: "pylon-llama-l2-relay-abc12", MemberOf: 2, Stargates: 2}}, got.Replicas)
	gauge, ok := f.l2RoutableGauge("models/llama")
	require.True(t, ok)
	assert.Equal(t, 1.0, gauge)

	// One Stargate replica refuses the relay: routable, not covering.
	f.pylon.set(relayBody(1, 0, map[string]int{"": 1}, 2))
	f.mustReconcile()
	f.assertCondition(pylonv1alpha1.ConditionL2Routable, metav1.ConditionTrue, "Member", "")
	f.assertCondition(pylonv1alpha1.ConditionL2Coverage, metav1.ConditionFalse, "Partial",
		"No relay pod is a member of every Stargate replica; the best is a member of 1 of 2. "+
			"The relay's metrics count Stargate replicas without naming them, so the missing ones cannot be named here; "+
			"the relay's logs name each replica's state, and Stargate's pool members name the replicas that count the pool")
	assert.Equal(t, int32(1), f.endpoint().Status.L2.Stargates)

	// Refused everywhere, and the backend is down too: the relay's membership
	// does not wait for the backend, so the reason is not WaitingForUpstream
	// (which is gone) but what Stargate says.
	f.backend.health.Store(503)
	f.pylon.set(relayBody(0, 0, map[string]int{RefusalCode: 1}, 1))
	f.mustReconcile()
	f.assertCondition(pylonv1alpha1.ConditionL2Routable, metav1.ConditionFalse, "NotMember",
		"No relay pod is a member of a Stargate replica (joining: 0, unresponsive: 0); Stargate replicas refused 1 announcements: stale_incarnation (1). "+
			"Stargate's reason is in the relay pods' logs; check the namespace's routing key, the pool's model and the relay's service account "+
			"(publishes_for the Pylons' account) in Stargate's issuer registry")
	f.assertCondition(pylonv1alpha1.ConditionL2Coverage, metav1.ConditionFalse, "NotRoutable", "L2Routable is False with reason NotMember")
	gauge, _ = f.l2RoutableGauge("models/llama")
	assert.Equal(t, 0.0, gauge)

	// A member again while Ready is False: a backend outage is the shape
	// Ready False with L2Routable True.
	f.pylon.set(relayBody(1, 0, nil, -1))
	f.mustReconcile()
	assert.Equal(t, metav1.ConditionFalse, f.condition(pylonv1alpha1.ConditionReady).Status)
	f.assertCondition(pylonv1alpha1.ConditionL2Routable, metav1.ConditionTrue, "Member", "")
	f.assertCondition(pylonv1alpha1.ConditionL2Coverage, metav1.ConditionTrue, "AllStargates", "")
}

// RefusalCode is a transient refusal code, which is not a configuration
// refusal: the relay may still be admitted.
const RefusalCode = membership.RefusalStaleIncarnation

// D-DEP-12 (SRD MDL-16, MDL-02, OBS-11): with an empty replica list, the
// relay's not-member answer is the list seed's refusing its credential: no
// Stargate replica, so L2Routable is NotMember with the code and neither
// coverage nor status.l2 counts a replica.
func TestMembershipStepSeedRefusal(t *testing.T) {
	f := newFixture(t, withObjects(append(healthyObjects(), relayPod("pylon-llama-l2-relay-abc12")...)...))
	f.pylon.set(relayBody(0, 0, map[string]int{membership.RefusalNotAuthorized: 1}, 0))
	f.mustReconcile()
	f.assertCondition(pylonv1alpha1.ConditionL2Routable, metav1.ConditionFalse, "NotMember",
		"No relay pod is a member of a Stargate replica (joining: 0, unresponsive: 0); Stargate replicas refused 1 announcements: not_authorized (1); "+
			"no Stargate replica is listed, so the replica-list seed refused the pool's credential. "+
			"Stargate's reason is in the relay pods' logs; check the namespace's routing key, the pool's model and the relay's service account "+
			"(publishes_for the Pylons' account) in Stargate's issuer registry")
	f.assertCondition(pylonv1alpha1.ConditionL2Coverage, metav1.ConditionFalse, "NotRoutable", "L2Routable is False with reason NotMember")
	got := f.endpoint().Status.L2
	assert.Zero(t, got.Stargates)
	assert.Equal(t, []pylonv1alpha1.L2ReplicaStatus{{Pod: "pylon-llama-l2-relay-abc12", Stargates: 1}}, got.Replicas)
	assert.NotEmpty(t, conditionEvents(f.events(), "NotMember"))

	// A replica is listed and the relay joins it.
	f.pylon.set(relayBody(1, 0, nil, 1))
	f.mustReconcile()
	f.assertCondition(pylonv1alpha1.ConditionL2Routable, metav1.ConditionTrue, "Member", "")
	f.assertCondition(pylonv1alpha1.ConditionL2Coverage, metav1.ConditionTrue, "AllStargates", "")
	got = f.endpoint().Status.L2
	assert.Equal(t, int32(1), got.Stargates)
	assert.Equal(t, []pylonv1alpha1.L2ReplicaStatus{{Pod: "pylon-llama-l2-relay-abc12", MemberOf: 1, Stargates: 1}}, got.Replicas)
}

// D-DEP-12 (SRD MDL-16, OBS-11): while no relay pod reports a Stargate
// replica, both conditions are Unknown with reason Pending for three minutes
// after the generation was declared (the first declaration's window is one
// minute); then L2Routable is False with reason NotMember, naming the seed
// and Stargate's ingress, with exactly one Warning. Ready does not matter: the
// relay announces the pool whatever the backend does.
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
		"No relay pod reports a Stargate replica yet; the relay is starting or dialing. L2Routable is False with reason NotMember if no pod is a member by "+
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
	msg := fmt.Sprintf("No relay pod reports a Stargate replica yet; the relay is starting or dialing, and no relay pod is a member 3m0s after %s "+
		"(the later of the declaration and the earliest relay start), so the relay reaches no Stargate replica. "+
		"Check the L2 discovery seed https://stargate.l2.example:443 (--l2-discovery-seed) and that Stargate's QUIC ingress is reachable from the relay pods "+
		"(for example a NetworkPolicy or firewall); the relay pods' logs show the dial errors", declaredAt.UTC().Format(time.RFC3339))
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

	// A replica is tracked and refuses, with the backend down: still NotMember
	// (the backend is not the reason). Then it counts the relay a member.
	f.backend.health.Store(503)
	m.set(members(map[string]bool{"sg-0": false}))
	f.now = f.now.Add(time.Second)
	f.mustReconcile()
	f.assertCondition(pylonv1alpha1.ConditionL2Routable, metav1.ConditionFalse, "NotMember", "")
	f.backend.health.Store(200)
	m.set(members(map[string]bool{"sg-0": true}))
	f.now = f.now.Add(time.Second)
	f.mustReconcile()
	f.assertCondition(pylonv1alpha1.ConditionL2Routable, metav1.ConditionTrue, "Member", "")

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

// D-DEP-12 (SRD MDL-16, OBS-11): a relay container that serves metrics without
// the l2_relay_* series does not run pylon-relay. That is no Stargate problem:
// Pending for three minutes after the generation was declared, then
// ProxyNotRunning with one Warning, never NotMember. Read through the real
// scrape.
func TestRelayWithoutSeries(t *testing.T) {
	f := newFixture(t, withObjects(append(healthyObjects(), relayPod("pylon-llama-l2-relay-abc12")...)...))
	f.pylon.set("# TYPE pylon_http_requests_total counter\npylon_http_requests_total 0\n")
	f.mustReconcile()
	declaredAt := f.endpoint().Status.L2.DeclaredAt
	require.NotNil(t, declaredAt)

	f.now = declaredAt.Add(RedeclarationGrace)
	f.mustReconcile()
	f.assertCondition(pylonv1alpha1.ConditionL2Routable, metav1.ConditionUnknown, "Pending",
		"No relay pod exports the l2_relay_* series yet. L2Routable is False with reason ProxyNotRunning if none does by "+
			declaredAt.Add(membership.NotAppliedGrace).UTC().Format(time.RFC3339))
	f.assertCondition(pylonv1alpha1.ConditionL2Coverage, metav1.ConditionUnknown, "Pending", "")
	assert.Empty(t, conditionEvents(f.events(), "NotMember", "ProxyNotRunning"))

	f.now = declaredAt.Add(membership.NotAppliedGrace)
	f.mustReconcile()
	f.assertCondition(pylonv1alpha1.ConditionL2Routable, metav1.ConditionFalse, "ProxyNotRunning", "")
	assert.Contains(t, f.condition(pylonv1alpha1.ConditionL2Routable).Message, `runs "pylon-relay", but serves no relay metrics on port 8080`)
	f.assertCondition(pylonv1alpha1.ConditionL2Coverage, metav1.ConditionFalse, "NotRoutable", "L2Routable is False with reason ProxyNotRunning")
	f.now = f.now.Add(time.Hour)
	f.mustReconcile()
	events := f.events()
	assert.Len(t, conditionEvents(events, "ProxyNotRunning"), 1)
	assert.Empty(t, conditionEvents(events, "NotMember"), "never blamed on Stargate")

	// The right image rolls out and the relay joins.
	f.pylon.set(relayBody(1, 0, nil, -1))
	f.now = f.now.Add(time.Second)
	f.mustReconcile()
	f.assertCondition(pylonv1alpha1.ConditionL2Routable, metav1.ConditionTrue, "Member", "")
}

// D-DEP-12 (SRD MDL-16, OBS-11): the no-replica grace counts from the later
// of the declaration and the earliest start of a running relay pod, so a
// routine restart long after the declaration is a fresh start, while a set
// with an old pod listing nothing still fires.
func TestNoStargateReplicaAfterARestart(t *testing.T) {
	m := &fakeMembership{}
	f := newFixture(t, withObjects(healthyObjects()...), withMembership(m))
	m.set(members(map[string]bool{"sg-0": true}))
	f.mustReconcile()
	f.assertCondition(pylonv1alpha1.ConditionL2Routable, metav1.ConditionTrue, "Member", "")
	f.events()

	dialing := func(name string, started time.Time) membership.Pod {
		return membership.Pod{Name: name, Running: true, Scraped: true, Started: started, Sample: membership.Sample{Relay: true}}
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
	assert.Contains(t, f.condition(pylonv1alpha1.ConditionL2Routable).Message, "3m0s after "+restarted.UTC().Format(time.RFC3339))
	assert.Len(t, conditionEvents(f.events(), "NotMember"), 1)

	// A second pod, new, beside the old one listing nothing: still fired.
	m.set(membership.Snapshot{Pods: []membership.Pod{dialing("pylon-llama-a", restarted), dialing("pylon-llama-b", f.now)}})
	f.now = f.now.Add(time.Second)
	f.mustReconcile()
	f.assertCondition(pylonv1alpha1.ConditionL2Routable, metav1.ConditionFalse, "NotMember", "")
	assert.Empty(t, conditionEvents(f.events(), "NotMember"))
}

// D-DEP-12 (SRD MDL-16, OBS-11): a pool whose Stargate replicas are all
// still joining is starting: Pending for the grace, without a Warning at
// every start; then NotMember. Read through the real scrape.
func TestStartupJoiningIsPending(t *testing.T) {
	f := newFixture(t, withObjects(append(healthyObjects(), relayPod("pylon-llama-l2-relay-abc12")...)...))
	joining := relayBody(0, 1, nil, 1)
	f.pylon.set(joining)
	f.mustReconcile()
	declaredAt := f.endpoint().Status.L2.DeclaredAt
	require.NotNil(t, declaredAt)
	f.now = declaredAt.Add(RedeclarationGrace)
	f.mustReconcile()
	f.assertCondition(pylonv1alpha1.ConditionL2Routable, metav1.ConditionUnknown, "Pending",
		"Every Stargate replica the relay pods track (1) is still joining: Stargate has not answered the announcement yet. "+
			"L2Routable is False with reason NotMember if no pod is a member by "+declaredAt.Add(membership.NotAppliedGrace).UTC().Format(time.RFC3339))
	f.assertCondition(pylonv1alpha1.ConditionL2Coverage, metav1.ConditionUnknown, "Pending", "")

	// It joins inside the grace: True, and no Warning on the way.
	f.pylon.set(relayBody(1, 0, nil, 1))
	f.now = f.now.Add(time.Second)
	f.mustReconcile()
	f.assertCondition(pylonv1alpha1.ConditionL2Routable, metav1.ConditionTrue, "Member", "")
	events := f.events()
	assert.Empty(t, conditionEvents(events, "NotMember", "NotRoutable", "Pending"), "no startup Warning")
	assert.Len(t, conditionEvents(events, "Member"), 1)

	// Still joining past the grace: NotMember, once.
	g := newFixture(t, withObjects(append(healthyObjects(), relayPod("pylon-llama-l2-relay-abc12")...)...))
	g.pylon.set(joining)
	g.mustReconcile()
	g.now = g.now.Add(membership.NotAppliedGrace)
	g.mustReconcile()
	g.assertCondition(pylonv1alpha1.ConditionL2Routable, metav1.ConditionFalse, "NotMember", "")
	assert.Contains(t, g.condition(pylonv1alpha1.ConditionL2Routable).Message, "Every Stargate replica the relay pods track (1) is still joining")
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
		fmt.Sprintf("The pool was declared at generation %d at %s; the latest read does not show the pool routable (NoReplicas: "+
			"Relay Deployment \"pylon-llama-l2-relay\" has no running pods (2 desired), so nothing announces the pool; check its pods and events). "+
			"L2Routable reports what the pods show once a read shows a member, at the latest at %s",
			testGeneration, declaredAt.UTC().Format(time.RFC3339), declaredAt.Add(RedeclarationGrace).UTC().Format(time.RFC3339)))
	f.assertCondition(pylonv1alpha1.ConditionL2Coverage, metav1.ConditionUnknown, "Pending", "")
	assert.Zero(t, m.invalidations, "nothing to drop")
	f.now = f.now.Add(RedeclarationGrace - time.Second)
	f.mustReconcile()
	f.assertCondition(pylonv1alpha1.ConditionL2Routable, metav1.ConditionUnknown, "Pending", "")
	assert.Empty(t, conditionEvents(f.events(), "NoReplicas", "NotRoutable", "Pending"), "no Warning while the first pods start")

	// A member ends it: True, with a Normal event.
	m.set(members(map[string]bool{"sg-0": true}))
	f.now = f.now.Add(time.Millisecond)
	f.mustReconcile()
	f.assertCondition(pylonv1alpha1.ConditionL2Routable, metav1.ConditionTrue, "Member", "")
	assert.Len(t, conditionEvents(f.events(), "Member"), 1)

	// A configuration refusal ends it at once, with its Warning.
	refused := sample(map[string]bool{"sg-0": false})
	refused.Refusals = map[string]int64{membership.RefusalNotAuthorized: 1}
	g := newFixture(t, withObjects(healthyObjects()...), withMembership(&fakeMembership{snapshots: []membership.Snapshot{
		{Pods: []membership.Pod{{Name: "pylon-llama-a", Running: true, Scraped: true, Sample: refused}}},
	}}))
	g.mustReconcile()
	g.assertCondition(pylonv1alpha1.ConditionL2Routable, metav1.ConditionFalse, "NotMember", "")
	assert.Len(t, conditionEvents(g.events(), "NotMember"), 1)

	// Without a member the window ends after RedeclarationGrace.
	h := newFixture(t, withObjects(healthyObjects()...), withMembership(&fakeMembership{snapshots: []membership.Snapshot{{Pods: []membership.Pod{{Name: "pylon-llama-a"}}}}}))
	h.mustReconcile()
	h.now = h.now.Add(RedeclarationGrace)
	h.mustReconcile()
	h.assertCondition(pylonv1alpha1.ConditionL2Routable, metav1.ConditionFalse, "NoReplicas", "")
	assert.Len(t, conditionEvents(h.events(), "NoReplicas"), 1)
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
		fmt.Sprintf("3m0s after %s", declaredAt.UTC().Format(time.RFC3339)))
}

// D-DEP-12 (SRD MDL-16, OBS-11): the backend's readiness is not the relay's
// membership: a flapping backend neither changes L2Routable nor repeats its
// Warning. Read through the real scrape.
func TestFlappingBackendDoesNotMoveMembership(t *testing.T) {
	f := newFixture(t, withObjects(append(healthyObjects(), relayPod("pylon-llama-l2-relay-abc12")...)...))
	f.pylon.set(relayBody(0, 0, map[string]int{"": 1}, 1))
	f.mustReconcile()
	f.now = f.now.Add(membership.NotAppliedGrace)
	f.mustReconcile()
	f.assertCondition(pylonv1alpha1.ConditionL2Routable, metav1.ConditionFalse, "NotMember", "")
	f.events()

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
	}
	events := f.events()
	assert.Empty(t, conditionEvents(events, "NotMember"), "the Warning came with the first verdict, and does not repeat")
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
	// Ready does not move it: membership is the relay's.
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
	f := newFixture(t, withObjects(append(healthyObjects(), relayPod("pylon-llama-abc12")...)...))
	f.observer.MaxReuse = 3 * scrapeInterval
	f.pylon.set(relayBody(1, 0, nil, -1))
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

// D-DEP-14 (SRD MDL-18): a pod that only carries the relay's labels does not
// count, however it reports itself.
func TestMembershipStepIgnoresPodsOutsideTheRelay(t *testing.T) {
	impostor := relayPod("pylon-llama-impostor")[1].(*corev1.Pod)
	impostor.OwnerReferences = nil
	f := newFixture(t, withObjects(append(healthyObjects(), impostor)...))
	f.pylon.set(relayBody(1, 0, nil, -1))
	f.mustReconcile()
	f.assertCondition(pylonv1alpha1.ConditionL2Routable, metav1.ConditionUnknown, "Pending", "")
	f.now = f.now.Add(RedeclarationGrace)
	f.mustReconcile()
	f.assertCondition(pylonv1alpha1.ConditionL2Routable, metav1.ConditionFalse, "NoReplicas", "")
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
