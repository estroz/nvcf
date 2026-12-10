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

package membership

import (
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"k8s.io/utils/ptr"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	pylonv1alpha1 "github.com/NVIDIA/nvcf/src/compute-plane-services/pylon-operator/api/v1alpha1"
	"github.com/NVIDIA/nvcf/src/compute-plane-services/pylon-operator/internal/transport"
)

func snapshot(pods ...Pod) Snapshot { return Snapshot{Pods: pods} }

// relay is a running relay pod whose scrape succeeded and reported sample.
func relay(name string, sample Sample) Pod {
	sample.Relay = true
	return Pod{Name: name, Running: true, Scraped: true, Sample: sample}
}

// unknownRelay is a running pod whose metrics could not be read.
func unknownRelay(name string) Pod { return Pod{Name: name, Running: true} }

var (
	declaredAt = time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC)
	state      = transport.State{
		DeploymentName: "pylon-llama", DesiredReplicas: 2,
		RelayDeploymentName: "pylon-llama-l2-relay", RelayDesiredReplicas: 2,
		Generation: 1000, DeclaredAt: declaredAt, Seed: "the L2 discovery seed https://stargate:443 (--l2-discovery-seed)",
	}
	// long after the declaration, so no Pending grace is left.
	later = declaredAt.Add(time.Hour)
)

func verdict(status metav1.ConditionStatus, reason pylonv1alpha1.L2RoutableReason, msg string) Verdict[pylonv1alpha1.L2RoutableReason] {
	return Verdict[pylonv1alpha1.L2RoutableReason]{Status: status, Reason: reason, Message: msg}
}

// D-DEP-12 (SRD MDL-16, MDL-02): each L2Routable reason, in the order both
// operators share.
func TestRoutable(t *testing.T) {
	const notMember = "No relay pod is a member of a Stargate replica"
	const hint = ". Stargate's reason is in the relay pods' logs; check the namespace's routing key, the pool's model and the relay's service account " +
		"(publishes_for the Pylons' account) in Stargate's issuer registry"
	tests := []struct {
		name string
		snap Snapshot
		want Verdict[pylonv1alpha1.L2RoutableReason]
	}{
		{
			name: "member, whatever the backend does",
			snap: snapshot(relay("a", Sample{Member: 2, NotMember: 1}), relay("b", Sample{NotMember: 3})),
			want: verdict(metav1.ConditionTrue, pylonv1alpha1.L2RoutableReasonMember,
				"1 of 2 relay pods are members of at least one Stargate replica (the best is a member of 2); Stargate replicas refused 4 announcements: without a refusal code (4)"),
		},
		{
			name: "a member settles it while another pod is unknown, which the message says",
			snap: snapshot(relay("a", Sample{Member: 1}), unknownRelay("b")),
			want: verdict(metav1.ConditionTrue, pylonv1alpha1.L2RoutableReasonMember,
				"1 of 2 relay pods are members of at least one Stargate replica (the best is a member of 1); the membership of 1 is unknown"),
		},
		{
			name: "the feed's coverage is reported",
			snap: snapshot(relay("a", Sample{Member: 1, Feed: &Feed{Expected: 3, Connected: 3, Fresh: 2}}), relay("b", Sample{Member: 1, Feed: &Feed{Expected: 3, Fresh: 1}})),
			want: verdict(metav1.ConditionTrue, pylonv1alpha1.L2RoutableReasonMember,
				"2 of 2 relay pods are members of at least one Stargate replica (the best is a member of 1); the relay's feed reads 2 of 3 expected Pylon pods fresh"),
		},
		{
			name: "no relay pod runs",
			snap: snapshot(Pod{Name: "a"}),
			want: verdict(metav1.ConditionFalse, pylonv1alpha1.L2RoutableReasonRelayPodsNotRunning,
				`Relay Deployment "pylon-llama-l2-relay" has no running pods (2 desired), so nothing announces the pool; check its pods and events`),
		},
		{
			name: "no pod at all",
			snap: Snapshot{},
			want: verdict(metav1.ConditionFalse, pylonv1alpha1.L2RoutableReasonRelayPodsNotRunning,
				`Relay Deployment "pylon-llama-l2-relay" has no running pods (2 desired), so nothing announces the pool; check its pods and events`),
		},
		{
			name: "membership unknown",
			snap: snapshot(relay("a", Sample{NotMember: 1}), unknownRelay("b")),
			want: verdict(metav1.ConditionUnknown, pylonv1alpha1.L2RoutableReasonMetricsUnavailable,
				"the metrics of 1 of 2 running relay pods (b) could not be read on port 8080 for several scrape intervals, so their L2 membership is unknown; "+
					"check that the operator can reach the pods (for example a NetworkPolicy) and the pods' logs"),
		},
		{
			name: "tracked, member of none, no code",
			snap: snapshot(relay("a", Sample{NotMember: 2, Joining: 1})),
			want: verdict(metav1.ConditionFalse, pylonv1alpha1.L2RoutableReasonNotMember,
				notMember+" (joining: 1, unresponsive: 0); Stargate replicas refused 2 announcements: without a refusal code (2)"+hint),
		},
		{
			name: "a configuration refusal is conclusive and ranks above Pending",
			snap: snapshot(relay("a", Sample{NotMember: 1, Refusals: map[string]int64{RefusalNotAuthorized: 1}, Withdrawal: &Withdrawal{Cause: WithdrawalUndeclared}})),
			want: verdict(metav1.ConditionFalse, pylonv1alpha1.L2RoutableReasonNotMember,
				notMember+" (joining: 0, unresponsive: 0); Stargate replicas refused 1 announcements: not_authorized (1)"+hint),
		},
		{
			name: "a transient refusal, tracked, is not conclusive but still not a member",
			snap: snapshot(relay("a", Sample{NotMember: 1, Refusals: map[string]int64{RefusalStaleIncarnation: 1}})),
			want: verdict(metav1.ConditionFalse, pylonv1alpha1.L2RoutableReasonNotMember,
				notMember+" (joining: 0, unresponsive: 0); Stargate replicas refused 1 announcements: stale_incarnation (1)"+hint),
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, Routable(tt.snap, state, later))
		})
	}
}

// D-DEP-03 (SRD MDL-01), D-DEP-12 (SRD MDL-16): relay pods that withdrew
// because Stargate refused the declared generation are reported, never
// answered by raising it.
func TestRoutableWithdrawnByStargate(t *testing.T) {
	refused := func(generation int64) Pod {
		return relay("a", Sample{NotMember: 1, Withdrawal: &Withdrawal{Cause: WithdrawalRefused, Generation: generation}})
	}
	got := Routable(snapshot(refused(1000), relay("b", Sample{Member: 1})), state, later)
	assert.Equal(t, metav1.ConditionFalse, got.Status)
	assert.Equal(t, pylonv1alpha1.L2RoutableReasonPoolWithdrawnByStargate, got.Reason, "ranks above Member")
	assert.Contains(t, got.Message, "Relay pods a withdrew the pool because Stargate refused generation 1000 as withdrawn")

	// At another generation it is not a withdrawal of the declared one.
	assert.NotEqual(t, pylonv1alpha1.L2RoutableReasonPoolWithdrawnByStargate, Routable(snapshot(refused(999)), state, later).Reason)
	// An unknown reading is no evidence.
	p := refused(1000)
	p.Scraped = false
	assert.NotEqual(t, pylonv1alpha1.L2RoutableReasonPoolWithdrawnByStargate, Routable(snapshot(p), state, later).Reason)
	noGeneration := state
	noGeneration.Generation = 0
	assert.Empty(t, snapshot(refused(1000)).RefusedAt(noGeneration.Generation))
}

// D-DEP-12 (SRD MDL-16, OBS-11): a relay pod that has not applied the
// declaration reads Pending for the grace after it was declared, then False;
// pods being deleted are not counted, and a member settles it.
func TestRoutableDeclarationNotApplied(t *testing.T) {
	old := relay("a", Sample{NotMember: 1, Withdrawal: &Withdrawal{Cause: WithdrawalDeleted, Generation: 900}})
	undeclared := relay("b", Sample{Withdrawal: &Withdrawal{Cause: WithdrawalUndeclared}})

	pending := Routable(snapshot(old, undeclared), state, declaredAt.Add(time.Minute))
	assert.Equal(t, metav1.ConditionUnknown, pending.Status)
	assert.Equal(t, pylonv1alpha1.L2RoutableReasonPending, pending.Reason)
	assert.Contains(t, pending.Message, "Relay pods a, b have not applied the declaration at generation 1000 yet")
	assert.Contains(t, pending.Message, "False with reason DeclarationNotApplied if they have not by "+declaredAt.Add(NotAppliedGrace).Format(time.RFC3339))

	// The bound is the grace after the declaration, exactly.
	assert.Equal(t, metav1.ConditionUnknown, Routable(snapshot(old), state, declaredAt.Add(NotAppliedGrace-time.Second)).Status)
	failed := Routable(snapshot(old, undeclared), state, declaredAt.Add(NotAppliedGrace))
	assert.Equal(t, metav1.ConditionFalse, failed.Status)
	assert.Equal(t, pylonv1alpha1.L2RoutableReasonDeclarationNotApplied, failed.Reason)
	assert.Contains(t, failed.Message, "declared at "+declaredAt.Format(time.RFC3339))

	// No declaration time known: Pending with no bound.
	noTime := state
	noTime.DeclaredAt = time.Time{}
	got := Routable(snapshot(old), noTime, later)
	assert.Equal(t, pylonv1alpha1.L2RoutableReasonPending, got.Reason)
	assert.NotContains(t, got.Message, "if they have not by")

	// A pod being deleted leaves whatever it reports.
	draining := old
	draining.Terminating = true
	assert.Empty(t, snapshot(draining).NotApplied(1000))
	assert.Equal(t, []string{"a", "b"}, snapshot(old, undeclared).NotApplied(1000))
	assert.Empty(t, snapshot(old).NotApplied(0), "no declared generation")
	assert.Empty(t, snapshot(relay("c", Sample{NotMember: 1, Withdrawal: &Withdrawal{Cause: WithdrawalRefused, Generation: 1000}})).NotApplied(1000), "at the declared generation")

	// A sibling that is a member settles L2Routable; the message names the pod.
	member := Routable(snapshot(old, relay("m", Sample{Member: 1})), state, later)
	assert.Equal(t, pylonv1alpha1.L2RoutableReasonMember, member.Reason)
	assert.Contains(t, member.Message, "relay pods a have not applied the declaration at generation 1000")
}

// D-DEP-12 (SRD MDL-16, OBS-11): a relay that tracks no Stargate replica, or
// whose every tracked replica is still joining, is Pending for the grace from
// the later of the declaration and the earliest relay start, then NotMember
// naming the seed. Pending is never False.
func TestRoutableDialing(t *testing.T) {
	started := func(p Pod, at time.Time) Pod { p.Started = at; return p }
	nothing := relay("a", Sample{})
	joining := relay("a", Sample{Joining: 2})

	for _, tt := range []struct {
		name string
		pod  Pod
		what string
	}{
		{"nothing reported", nothing, "No relay pod reports a Stargate replica yet; the relay is starting or dialing"},
		{"all joining", joining, "Every Stargate replica the relay pods track (2) is still joining: Stargate has not answered the announcement yet"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			pending := Routable(snapshot(tt.pod), state, declaredAt.Add(time.Minute))
			assert.Equal(t, metav1.ConditionUnknown, pending.Status, "never False while starting")
			assert.Equal(t, pylonv1alpha1.L2RoutableReasonPending, pending.Reason)
			assert.Equal(t, tt.what+". L2Routable is False with reason NotMember if no pod is a member by "+declaredAt.Add(NotAppliedGrace).Format(time.RFC3339), pending.Message)

			failed := Routable(snapshot(tt.pod), state, declaredAt.Add(NotAppliedGrace))
			assert.Equal(t, metav1.ConditionFalse, failed.Status)
			assert.Equal(t, pylonv1alpha1.L2RoutableReasonNotMember, failed.Reason)
			assert.Contains(t, failed.Message, tt.what)
			assert.Contains(t, failed.Message, "the L2 discovery seed https://stargate:443 (--l2-discovery-seed)")
			assert.Contains(t, failed.Message, "Stargate's QUIC ingress is reachable from the relay pods")
		})
	}

	// A routine restart is a fresh start: the grace counts from it.
	restarted := started(nothing, declaredAt.Add(time.Hour))
	got := Routable(snapshot(restarted), state, declaredAt.Add(time.Hour+time.Minute))
	assert.Equal(t, pylonv1alpha1.L2RoutableReasonPending, got.Reason)
	assert.Equal(t, pylonv1alpha1.L2RoutableReasonNotMember, Routable(snapshot(restarted), state, declaredAt.Add(time.Hour+NotAppliedGrace)).Reason)
	// An older pod still counts: the earliest start among the pods.
	older := started(relay("b", Sample{}), declaredAt.Add(time.Minute))
	assert.Equal(t, pylonv1alpha1.L2RoutableReasonNotMember,
		Routable(snapshot(restarted, older), state, declaredAt.Add(time.Minute+NotAppliedGrace)).Reason)

	// With no time known at all, no bound applies.
	none := state
	none.DeclaredAt = time.Time{}
	assert.Equal(t, pylonv1alpha1.L2RoutableReasonPending, Routable(snapshot(nothing), none, later).Reason)

	// Anything but joining ends the dialing: a refusal, a member, unresponsive.
	assert.True(t, snapshot(nothing, joining).Dialing())
	assert.False(t, snapshot(relay("a", Sample{Joining: 1, Unresponsive: 1})).Dialing())
	assert.False(t, snapshot(relay("a", Sample{NotMember: 1})).Dialing())
	assert.False(t, snapshot(relay("a", Sample{Member: 1})).Dialing())
	assert.True(t, snapshot(Pod{Name: "x", Running: true}).Dialing(), "no reading says nothing")
}

// D-DEP-12 (SRD MDL-16, OBS-11): a relay pod that exports no l2_relay_* series
// is not a Stargate problem: Pending for the grace, then ProxyNotStarted
// naming the image.
func TestRoutableNoSeries(t *testing.T) {
	bare := relay("a", Sample{})
	bare.Sample.Relay = false
	pending := Routable(snapshot(bare), state, declaredAt.Add(time.Minute))
	assert.Equal(t, metav1.ConditionUnknown, pending.Status)
	assert.Equal(t, pylonv1alpha1.L2RoutableReasonPending, pending.Reason)
	assert.Contains(t, pending.Message, "No relay pod exports the l2_relay_* series yet")
	failed := Routable(snapshot(bare), state, declaredAt.Add(NotAppliedGrace))
	assert.Equal(t, metav1.ConditionFalse, failed.Status)
	assert.Equal(t, pylonv1alpha1.L2RoutableReasonProxyNotStarted, failed.Reason)
	assert.Contains(t, failed.Message, `runs "pylon-relay", but serves no relay metrics on port 8080`)
	assert.Contains(t, failed.Message, "the Pylon image contains pylon-relay")

	none := state
	none.DeclaredAt = time.Time{}
	assert.Equal(t, pylonv1alpha1.L2RoutableReasonPending, Routable(snapshot(bare), none, later).Reason)
	// One relay that exports them is enough to judge by.
	assert.Equal(t, pylonv1alpha1.L2RoutableReasonNotMember, Routable(snapshot(bare, relay("b", Sample{NotMember: 1})), state, later).Reason)
}

// D-DEP-12 (SRD MDL-16, OBS-11): with an empty replica list the not-member
// answer is the list seed's refusing the relay's credential, no Stargate
// replica.
func TestSeedRefusal(t *testing.T) {
	seed := relay("a", Sample{NotMember: 1, Refusals: map[string]int64{RefusalNotAuthorized: 1}, Listed: ptr.To[int64](0)})
	s := snapshot(seed)
	assert.True(t, s.ConfigurationRefused(), "a credential refusal does not pass on its own")
	assert.Contains(t, s.RefusalMessage(), "not_authorized (1); no Stargate replica is listed, so the replica-list seed refused the pool's credential")
	assert.False(t, seed.Sample.listsReplicas())
	assert.False(t, seed.Sample.covers())
	got := Routable(s, state, later)
	assert.Equal(t, pylonv1alpha1.L2RoutableReasonNotMember, got.Reason)

	// It never makes coverage Partial: nothing is listed to be covered.
	routable := verdict(metav1.ConditionTrue, pylonv1alpha1.L2RoutableReasonMember, "")
	cov := Coverage(s, routable)
	assert.Equal(t, metav1.ConditionUnknown, cov.Status)
	assert.Equal(t, pylonv1alpha1.L2CoverageReasonPending, cov.Reason)
}

// D-DEP-12 (SRD MDL-16, OBS-11): refusal codes are counted, bounded, and
// quoted by code.
func TestRefusalMessage(t *testing.T) {
	assert.Empty(t, snapshot(relay("a", Sample{Member: 1})).RefusalMessage())
	s := snapshot(
		relay("a", Sample{NotMember: 3, Refusals: map[string]int64{RefusalRoutingKeyConflict: 2, RefusalNotAuthorized: 1}}),
		relay("b", Sample{NotMember: 1, Refusals: map[string]int64{RefusalNotAuthorized: 1}}),
		unknownRelay("c"),
	)
	assert.Equal(t, "Stargate replicas refused 4 announcements: not_authorized (2), routing_key_conflict (2)", s.RefusalMessage())
	assert.True(t, s.ConfigurationRefused())
	assert.False(t, snapshot(relay("a", Sample{NotMember: 1, Refusals: map[string]int64{RefusalPoolWithdrawn: 1, RefusalOther: 1}})).ConfigurationRefused())
	// An unread pod's old numbers are not counted.
	assert.False(t, snapshot(Pod{Name: "x", Running: true, Sample: Sample{NotMember: 1, Refusals: map[string]int64{RefusalNotAuthorized: 1}}}).ConfigurationRefused())
}

// D-DEP-13 (SRD MDL-17, PRL-02): a relay pod has left the pool withdrawn at a
// generation by its withdrawal gauges where it exports them.
func TestLeft(t *testing.T) {
	w := func(cause string, generation int64) Sample {
		return Sample{Relay: true, NotMember: 1, Withdrawal: &Withdrawal{Cause: cause, Generation: generation}}
	}
	tests := []struct {
		name   string
		sample Sample
		want   bool
	}{
		{"no relay series", Sample{}, true},
		{"deleted at the generation", w(WithdrawalDeleted, 1000), true},
		{"refused at the generation counts like deleted", w(WithdrawalRefused, 1000), true},
		{"deleted at another generation", w(WithdrawalDeleted, 999), false},
		{"withdrawn without a generation", w(WithdrawalDeleted, 0), false},
		{"never declared", w(WithdrawalUndeclared, 0), true},
		{"announced", Sample{Relay: true, Member: 1, Withdrawal: &Withdrawal{}}, false},
		{"without the gauges, a member", Sample{Relay: true, Member: 1}, false},
		{"without the gauges, a joining replica may still accept", Sample{Relay: true, Joining: 1}, false},
		{"without the gauges, an unresponsive replica may answer again", Sample{Relay: true, Unresponsive: 1}, false},
		{"without the gauges, a member of none", Sample{Relay: true, NotMember: 2}, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, tt.sample.Left(1000))
		})
	}
	assert.False(t, w(WithdrawalDeleted, 1000).Left(0), "an unknown generation is never matched")

	// NotLeft counts running pods read in this observation only.
	s := snapshot(
		relay("a", Sample{Member: 1}),
		relay("b", w(WithdrawalDeleted, 1000)),
		Pod{Name: "c", Running: true, Reused: true, Sample: Sample{Relay: true, Member: 1}},
		unknownRelay("d"),
		Pod{Name: "e", Sample: Sample{Relay: true, Member: 1}},
	)
	assert.Equal(t, []string{"a"}, s.NotLeft(1000), "a reused reading proves nothing and is not scraped")
	assert.Equal(t, 2, s.Unscraped())
}

// D-DEP-12 (SRD MDL-16, OBS-11): coverage is a relay pod that is a member of
// every Stargate replica it tracks, and of as many as its list names.
func TestCoverage(t *testing.T) {
	member := verdict(metav1.ConditionTrue, pylonv1alpha1.L2RoutableReasonMember, "")

	full := snapshot(relay("a", Sample{Member: 3, Listed: ptr.To[int64](3)}), relay("b", Sample{Member: 1, Listed: ptr.To[int64](3), Joining: 2}))
	assert.Equal(t, Verdict[pylonv1alpha1.L2CoverageReason]{
		Status: metav1.ConditionTrue, Reason: pylonv1alpha1.L2CoverageReasonAllStargates,
		Message: "Relay pod a is a member of all 3 Stargate replicas it tracks",
	}, Coverage(full, member))

	// One pod that does not track every listed replica does not cover them.
	short := snapshot(relay("a", Sample{Member: 2, Listed: ptr.To[int64](3)}))
	got := Coverage(short, member)
	assert.Equal(t, metav1.ConditionFalse, got.Status)
	assert.Equal(t, pylonv1alpha1.L2CoverageReasonPartial, got.Reason)
	assert.Equal(t, "No relay pod is a member of every Stargate replica; the best is a member of 2 of 3. "+
		"The relay's metrics count Stargate replicas without naming them, so the missing ones cannot be named here; "+
		"the relay's logs name each replica's state, and Stargate's pool members name the replicas that count the pool", got.Message)

	// A single-replica seed lists nothing: member of everything it tracks.
	assert.Equal(t, pylonv1alpha1.L2CoverageReasonAllStargates, Coverage(snapshot(relay("a", Sample{Member: 1})), member).Reason)
	// Partial: tracked replicas that refuse.
	assert.Equal(t, pylonv1alpha1.L2CoverageReasonPartial, Coverage(snapshot(relay("a", Sample{Member: 1, NotMember: 1})), member).Reason)

	// The pod whose metrics are unknown may be the member everywhere.
	unknown := Coverage(snapshot(relay("a", Sample{Member: 1, NotMember: 1}), unknownRelay("b")), member)
	assert.Equal(t, metav1.ConditionUnknown, unknown.Status)
	assert.Equal(t, pylonv1alpha1.L2CoverageReasonMetricsUnavailable, unknown.Reason)
	assert.True(t, strings.HasPrefix(unknown.Message, "No known relay pod is a member of every Stargate replica; the metrics of 1 of 2 running relay pods (b)"), unknown.Message)

	// An empty list is judged once a replica is listed.
	empty := Coverage(snapshot(relay("a", Sample{Member: 1, Listed: ptr.To[int64](0)})), member)
	assert.Equal(t, metav1.ConditionUnknown, empty.Status)
	assert.Equal(t, pylonv1alpha1.L2CoverageReasonPending, empty.Reason)

	notRoutable := verdict(metav1.ConditionFalse, pylonv1alpha1.L2RoutableReasonPending, "")
	assert.Equal(t, Verdict[pylonv1alpha1.L2CoverageReason]{
		Status: metav1.ConditionFalse, Reason: pylonv1alpha1.L2CoverageReasonNotRoutable,
		Message: "L2Routable is False with reason Pending",
	}, Coverage(full, notRoutable))

	pendingRoutable := verdict(metav1.ConditionUnknown, pylonv1alpha1.L2RoutableReasonPending, "")
	assert.Equal(t, Verdict[pylonv1alpha1.L2CoverageReason]{
		Status: metav1.ConditionUnknown, Reason: pylonv1alpha1.L2CoverageReasonPending,
		Message: "L2Routable is Unknown with reason Pending",
	}, Coverage(full, pendingRoutable))
	unknownRoutable := verdict(metav1.ConditionUnknown, pylonv1alpha1.L2RoutableReasonMetricsUnavailable, "")
	assert.Equal(t, Verdict[pylonv1alpha1.L2CoverageReason]{
		Status: metav1.ConditionUnknown, Reason: pylonv1alpha1.L2CoverageReasonMetricsUnavailable,
		Message: "L2Routable is Unknown with reason MetricsUnavailable",
	}, Coverage(full, unknownRoutable))
}

// D-DEP-12: pod names in a message are bounded.
func TestNamesAreBounded(t *testing.T) {
	assert.Equal(t, "a, b, c and 2 more", names([]string{"a", "b", "c", "d", "e"}))
	assert.Equal(t, "a, b", names([]string{"a", "b"}))
}
