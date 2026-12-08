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
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	pylonv1alpha1 "github.com/NVIDIA/nvcf/src/compute-plane-services/pylon-operator/api/v1alpha1"
	"github.com/NVIDIA/nvcf/src/compute-plane-services/pylon-operator/internal/transport"
)

// declared is a declaration generation in the fixtures.
const declared = int64(1796083200000)

// newShape is Pylon's pool-path exposition with the refusal codes and the
// withdrawal gauges (pylon-lib l2/metrics.rs): one member series per
// Stargate replica with its refusal, the ten replicas series, the three
// causes and the withdrawn generation. cause is the one at 1 (none when
// empty) and generation the withdrawn generation.
func newShape(member, refusal map[string]string, cause string, generation float64) string {
	var b strings.Builder
	b.WriteString("# HELP pylon_l2_stargate_member Binary gauge, L2 pool path: 1 when the Stargate replica counts this pool proxy replica a member\n")
	b.WriteString("# TYPE pylon_l2_stargate_member gauge\n")
	states := map[string]int{}
	codes := map[string]int{}
	for id, v := range member {
		fmt.Fprintf(&b, "pylon_l2_stargate_member{refusal=%q,stargate=%q} %s\n", refusal[id], id, v)
		switch {
		case v == "1":
			states["member"]++
		case refusal[id] != "":
			codes[refusal[id]]++
		default:
			states["joining"]++
		}
	}
	b.WriteString("# TYPE pylon_l2_stargate_replicas gauge\n")
	for _, state := range []string{"joining", "member", "unresponsive"} {
		fmt.Fprintf(&b, "pylon_l2_stargate_replicas{refusal=\"\",state=%q} %d\n", state, states[state])
	}
	for _, code := range []string{"pool_withdrawn", "not_authorized", "routing_key_conflict", "stale_incarnation", "registration_conflict", "invalid_announcement", "other"} {
		fmt.Fprintf(&b, "pylon_l2_stargate_replicas{refusal=%q,state=\"not_member\"} %d\n", code, codes[code])
	}
	b.WriteString("# TYPE pylon_l2_joined gauge\npylon_l2_joined 1\n# TYPE pylon_l2_withdrawn gauge\n")
	for _, c := range []string{"deleted", "refused", "undeclared"} {
		v := 0
		if c == cause {
			v = 1
		}
		fmt.Fprintf(&b, "pylon_l2_withdrawn{cause=%q} %d\n", c, v)
	}
	fmt.Fprintf(&b, "# TYPE pylon_l2_withdrawn_generation gauge\npylon_l2_withdrawn_generation %g\n", generation)
	return b.String()
}

// D-DEP-12 (SRD MDL-16, MDL-02, OBS-11): both shapes of Pylon's series read
// alike; the newer one adds refusal codes, the replica states and the
// withdrawal.
func TestParseBothShapes(t *testing.T) {
	old, err := Parse(strings.NewReader(pylonText))
	require.NoError(t, err)
	assert.Nil(t, old.Refusals)
	assert.Nil(t, old.Withdrawal, "no withdrawal gauges")
	assert.True(t, old.Proxy)

	text := newShape(map[string]string{"region-a/sg-0": "1", "region-a/sg-1": "0", "region-a/sg-2": "0", "region-a/sg-3": "0"},
		map[string]string{"region-a/sg-2": "routing_key_conflict", "region-a/sg-3": "made_up_code"}, "", 0)
	s, err := Parse(strings.NewReader(text))
	require.NoError(t, err)
	assert.Equal(t, Sample{
		Stargates:  map[string]bool{"region-a/sg-0": true, "region-a/sg-1": false, "region-a/sg-2": false, "region-a/sg-3": false},
		Refusals:   map[string]string{"region-a/sg-2": "routing_key_conflict", "region-a/sg-3": "other"},
		Joined:     true,
		Proxy:      true,
		Joining:    1,
		Aggregate:  true,
		Withdrawal: &Withdrawal{},
	}, s)
	assert.False(t, old.Aggregate)
	assert.Equal(t, []string{"region-a/stargate-0", "region-b/stargate-0"}, old.MemberOf())
	assert.Equal(t, []string{"region-a/sg-0"}, s.MemberOf(), "a query by stargate is unchanged")

	for cause, gen := range map[string]float64{"deleted": float64(declared), "refused": float64(declared), "undeclared": 0} {
		s, err := Parse(strings.NewReader(newShape(map[string]string{}, nil, cause, gen)))
		require.NoError(t, err)
		assert.Equal(t, &Withdrawal{Cause: cause, Generation: int64(gen)}, s.Withdrawal, cause)
	}
}

func TestParseWithdrawalEdges(t *testing.T) {
	tests := []struct {
		name string
		text string
		want *Withdrawal
	}{
		{name: "the intermediate shape: a generation gauge alone, -1 for none", text: "pylon_l2_withdrawn_generation -1\n"},
		{name: "a cause without the generation gauge", text: "pylon_l2_withdrawn{cause=\"deleted\"} 1\n", want: &Withdrawal{Cause: "deleted"}},
		{name: "an unknown cause is not withdrawn", text: "pylon_l2_withdrawn{cause=\"evicted\"} 1\npylon_l2_withdrawn_generation 7\n", want: &Withdrawal{Generation: 7}},
		{name: "a negative generation is none", text: "pylon_l2_withdrawn{cause=\"refused\"} 1\npylon_l2_withdrawn_generation -5\n", want: &Withdrawal{Cause: "refused"}},
		{name: "NaN is none", text: "pylon_l2_withdrawn{cause=\"refused\"} 1\npylon_l2_withdrawn_generation NaN\n", want: &Withdrawal{Cause: "refused"}},
		{name: "beyond int64 is none", text: "pylon_l2_withdrawn{cause=\"refused\"} 1\npylon_l2_withdrawn_generation 1e19\n", want: &Withdrawal{Cause: "refused"}},
		{name: "two causes: the first in pool-link's order", text: "pylon_l2_withdrawn{cause=\"refused\"} 1\npylon_l2_withdrawn{cause=\"deleted\"} 1\n", want: &Withdrawal{Cause: "deleted"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s, err := Parse(strings.NewReader(tt.text))
			require.NoError(t, err)
			assert.True(t, s.Proxy)
			assert.Equal(t, tt.want, s.Withdrawal)
		})
	}
	s, err := Parse(strings.NewReader("pylon_l2_stargate_replicas{state=\"joining\"} NaN\npylon_l2_stargate_replicas{state=\"unresponsive\"} 1e300\n"))
	require.NoError(t, err)
	assert.Zero(t, s.Joining)
	assert.Equal(t, int64(maxCount), s.Unresponsive, "hostile counts are capped")
}

// D-DEP-13 (SRD MDL-17, PRL-02): a pod has left the pool withdrawn at a
// generation: from the withdrawal gauges where present, else when it is a
// member of nothing.
func TestLeft(t *testing.T) {
	withdrawn := func(cause string, gen int64) Sample {
		return Sample{Proxy: true, Stargates: map[string]bool{"sg-0": false}, Withdrawal: &Withdrawal{Cause: cause, Generation: gen}}
	}
	tests := []struct {
		name string
		s    Sample
		want bool
	}{
		{name: "no pool proxy", s: Sample{}, want: true},
		{name: "older Pylon, a member of nothing", s: Sample{Proxy: true, Stargates: map[string]bool{"sg-0": false}}, want: true},
		{name: "older Pylon, still a member", s: Sample{Proxy: true, Stargates: map[string]bool{"sg-0": true}}},
		{name: "deleted at the generation", s: withdrawn("deleted", declared), want: true},
		{name: "refused at the generation", s: withdrawn("refused", declared), want: true},
		{name: "undeclared", s: withdrawn("undeclared", 0), want: true},
		{name: "deleted at another generation", s: withdrawn("deleted", declared-1)},
		{name: "refused without a generation", s: withdrawn("refused", 0)},
		{name: "not withdrawn although a member of nothing", s: withdrawn("", 0)},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, tt.s.Left(declared))
		})
	}
	assert.False(t, withdrawn("deleted", 0).Left(0), "an unknown generation never matches")
}

func TestNotLeftRefusedAtAndRefusals(t *testing.T) {
	left := Pod{Name: "a", Running: true, Scraped: true, Sample: Sample{Proxy: true, Withdrawal: &Withdrawal{Cause: "deleted", Generation: declared}}}
	member := Pod{Name: "b", Running: true, Scraped: true, Sample: Sample{Proxy: true, Stargates: map[string]bool{"sg-0": true}}}
	refused := Pod{Name: "c", Running: true, Reused: true, Sample: Sample{Proxy: true, Withdrawal: &Withdrawal{Cause: "refused", Generation: declared},
		Stargates: map[string]bool{"sg-0": false, "sg-1": false}, Refusals: map[string]string{"sg-0": "pool_withdrawn", "sg-1": "pool_withdrawn"}}}
	codes := Pod{Name: "d", Running: true, Scraped: true, Sample: Sample{Proxy: true, Withdrawal: &Withdrawal{},
		Stargates: map[string]bool{"sg-0": false}, Refusals: map[string]string{"sg-0": "not_authorized"}}}
	stopped := Pod{Name: "e", Sample: Sample{Proxy: true, Withdrawal: &Withdrawal{Cause: "refused", Generation: declared}}}
	s := snapshot(left, member, refused, codes, stopped)
	assert.Equal(t, []string{"b", "d"}, s.NotLeft(declared), "c was not scraped in this read")
	assert.Equal(t, []string{"c"}, s.RefusedAt(declared))
	assert.Empty(t, s.RefusedAt(0))
	assert.Empty(t, s.RefusedAt(declared+1))
	assert.Equal(t, "Stargate replicas refused 3 announcements: not_authorized (1), pool_withdrawn (2)", s.RefusalMessage())
	assert.Empty(t, snapshot(left, member).RefusalMessage())
	assert.Equal(t, "Stargate replicas refused 1 announcement: not_authorized (1)", snapshot(codes).RefusalMessage())

	// Configuration refusals end a re-declaration window; pool_withdrawn,
	// stale_incarnation and other may pass.
	assert.True(t, s.ConfigurationRefused())
	assert.False(t, snapshot(left, member, refused).ConfigurationRefused())
	for code, want := range map[string]bool{
		"not_authorized": true, "routing_key_conflict": true, "invalid_announcement": true, "registration_conflict": true,
		"pool_withdrawn": false, "stale_incarnation": false, "other": false,
	} {
		p := codes
		p.Sample.Refusals = map[string]string{"sg-0": code}
		assert.Equal(t, want, snapshot(p).ConfigurationRefused(), code)
		p.Scraped = false
		assert.False(t, snapshot(p).ConfigurationRefused(), "an unknown reading proves nothing: %s", code)
	}
}

// D-DEP-12 (SRD MDL-16, MDL-02, OBS-11), D-DEP-03 (SRD MDL-01): a pod
// withdrawn because Stargate refused the declared generation is reported,
// before Member; refusal codes are named in the messages.
func TestRoutableRefusals(t *testing.T) {
	st := transport.State{DeploymentName: "pylon-llama", DesiredReplicas: 2, Generation: declared}
	refusedPod := Pod{Name: "pylon-llama-a", Running: true, Scraped: true, Sample: Sample{Proxy: true,
		Stargates: map[string]bool{"sg-0": false}, Refusals: map[string]string{"sg-0": "pool_withdrawn"},
		Withdrawal: &Withdrawal{Cause: "refused", Generation: declared}}}
	memberPod := Pod{Name: "pylon-llama-b", Running: true, Scraped: true, Sample: Sample{Proxy: true,
		Stargates: map[string]bool{"sg-0": true, "sg-1": false}, Refusals: map[string]string{"sg-1": "routing_key_conflict"}, Withdrawal: &Withdrawal{}}}

	v := Routable(snapshot(refusedPod, memberPod), true, st, time.Time{})
	assert.Equal(t, metav1.ConditionFalse, v.Status)
	assert.Equal(t, pylonv1alpha1.L2RoutableReasonPoolWithdrawnByStargate, v.Reason)
	assert.Equal(t, "Transport pods pylon-llama-a withdrew the pool because Stargate refused generation 1796083200000 as withdrawn "+
		"(it holds a withdrawal of this generation); no pod rejoins until a higher generation is declared, which the operator does when "+
		"the namespace's routing key label is removed and, once the withdrawal finished, restored, or when the InferenceEndpoint is recreated", v.Message)
	assert.Equal(t, pylonv1alpha1.L2CoverageReasonNotRoutable, Coverage(snapshot(refusedPod, memberPod), v).Reason)

	// Without a declared generation, or at another one: not reported.
	undeclared := st
	undeclared.Generation = 0
	assert.Equal(t, pylonv1alpha1.L2RoutableReasonMember, Routable(snapshot(refusedPod, memberPod), true, undeclared, time.Time{}).Reason)
	redeclared := st
	redeclared.Generation = declared + 1
	v = Routable(snapshot(refusedPod, memberPod), true, redeclared, time.Time{})
	assert.Equal(t, pylonv1alpha1.L2RoutableReasonMember, v.Reason)
	assert.Equal(t, `1 of 2 transport pods are members of 1 Stargate replica ("sg-0"); `+
		"Stargate replicas refused 2 announcements: pool_withdrawn (1), routing_key_conflict (1); "+
		"transport pods pylon-llama-a have not applied the declaration at generation 1796083200001", v.Message,
		"a pod withdrawn at the generation before is named while a sibling is a member")

	// No member: the codes replace the pointer to the logs.
	notMember := memberPod
	notMember.Sample.Stargates = map[string]bool{"sg-1": false}
	v = Routable(snapshot(notMember), true, st, time.Time{})
	assert.Equal(t, pylonv1alpha1.L2RoutableReasonNotMember, v.Reason)
	assert.Equal(t, `The transport pods report 1 Stargate replica ("sg-1"), but none counts a pod a member; `+
		"Stargate replicas refused 1 announcement: routing_key_conflict (1). Check the namespace's routing key, model and service account in Stargate's issuer registry", v.Message)

	// Many refused pods are named up to the cap.
	var pods []Pod
	for i := range 5 {
		p := refusedPod
		p.Name = fmt.Sprintf("pylon-llama-%d", i)
		pods = append(pods, p)
	}
	assert.Contains(t, Routable(snapshot(pods...), true, st, time.Time{}).Message, "Transport pods pylon-llama-0, pylon-llama-1, pylon-llama-2 and 2 more withdrew")
}

// D-DEP-12 (SRD MDL-16, MDL-02, OBS-11): a pod that has not applied the
// declared generation reads Pending for NotAppliedGrace after the
// generation was declared, then DeclarationNotApplied; configuration
// refusals rank above it; a Pylon without the withdrawal gauges is
// unaffected.
func TestRoutableDeclarationNotApplied(t *testing.T) {
	written := time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC)
	st := transport.State{DeploymentName: "pylon-llama", DesiredReplicas: 2, Generation: declared, DeclaredAt: written}
	pod := func(name string, w *Withdrawal, refusals map[string]string) Pod {
		stargates := map[string]bool{}
		for id := range refusals {
			stargates[id] = false
		}
		return Pod{Name: name, Running: true, Scraped: true, Sample: Sample{Proxy: true, Stargates: stargates, Refusals: refusals, Withdrawal: w}}
	}
	older := pod("pylon-llama-a", &Withdrawal{Cause: WithdrawalDeleted, Generation: declared - 1}, nil)
	undeclared := pod("pylon-llama-b", &Withdrawal{Cause: WithdrawalUndeclared}, nil)

	assert.Equal(t, []string{"pylon-llama-a", "pylon-llama-b"}, snapshot(older, undeclared).NotApplied(declared))
	assert.Empty(t, snapshot(older, undeclared).NotApplied(0), "no declaration")
	assert.Empty(t, snapshot(pod("c", &Withdrawal{Cause: WithdrawalDeleted, Generation: declared}, nil)).NotApplied(declared), "withdrawn at the generation")
	assert.Empty(t, snapshot(pod("c", &Withdrawal{}, nil)).NotApplied(declared), "announced")
	oldPylon := Pod{Name: "pylon-llama-c", Running: true, Scraped: true, Sample: Sample{Proxy: true, Stargates: map[string]bool{"sg-0": false}}}
	assert.Empty(t, snapshot(oldPylon).NotApplied(declared), "no gauges")

	v := Routable(snapshot(older, undeclared), true, st, written.Add(2*time.Minute))
	assert.Equal(t, metav1.ConditionUnknown, v.Status)
	assert.Equal(t, pylonv1alpha1.L2RoutableReasonPending, v.Reason)
	assert.Equal(t, "Transport pods pylon-llama-a, pylon-llama-b have not applied the declaration at generation 1796083200000 yet: they are withdrawn at an earlier generation "+
		"or started without a declaration. L2Routable is False with reason DeclarationNotApplied if they have not by 2026-12-07T12:03:00Z", v.Message)
	c := Coverage(snapshot(older, undeclared), v)
	assert.Equal(t, metav1.ConditionUnknown, c.Status)
	assert.Equal(t, pylonv1alpha1.L2CoverageReasonPending, c.Reason)

	v = Routable(snapshot(older, undeclared), true, st, written.Add(NotAppliedGrace))
	assert.Equal(t, metav1.ConditionFalse, v.Status)
	assert.Equal(t, pylonv1alpha1.L2RoutableReasonDeclarationNotApplied, v.Reason)
	assert.Contains(t, v.Message, "have not applied the declaration at generation 1796083200000, declared at 2026-12-07T12:00:00Z")
	assert.Equal(t, pylonv1alpha1.L2CoverageReasonNotRoutable, Coverage(snapshot(older), v).Reason)

	unknownWritten := st
	unknownWritten.DeclaredAt = time.Time{}
	assert.Equal(t, pylonv1alpha1.L2RoutableReasonPending, Routable(snapshot(older), true, unknownWritten, written.Add(time.Hour)).Reason, "an unknown write time counts from now")

	// Above: a member, and a withdrawal Stargate refused at the generation.
	member := pod("pylon-llama-m", &Withdrawal{}, nil)
	member.Sample.Stargates = map[string]bool{"sg-0": true}
	assert.Equal(t, pylonv1alpha1.L2RoutableReasonMember, Routable(snapshot(older, member), true, st, written.Add(time.Hour)).Reason)
	refused := pod("pylon-llama-r", &Withdrawal{Cause: WithdrawalRefused, Generation: declared}, nil)
	assert.Equal(t, pylonv1alpha1.L2RoutableReasonPoolWithdrawnByStargate, Routable(snapshot(older, refused), true, st, written).Reason)

	// A configuration refusal ranks above Pending; a transient one does not.
	conflict := pod("pylon-llama-k", &Withdrawal{}, map[string]string{"sg-0": RefusalRoutingKeyConflict})
	v = Routable(snapshot(older, conflict), true, st, written.Add(time.Minute))
	assert.Equal(t, metav1.ConditionFalse, v.Status)
	assert.Equal(t, pylonv1alpha1.L2RoutableReasonNotMember, v.Reason)
	assert.Contains(t, v.Message, "routing_key_conflict (1)")
	tombstone := pod("pylon-llama-t", &Withdrawal{}, map[string]string{"sg-0": RefusalPoolWithdrawn})
	assert.Equal(t, pylonv1alpha1.L2RoutableReasonPending, Routable(snapshot(older, tombstone), true, st, written.Add(time.Minute)).Reason)

	// The pods' own L2 state ranks above WaitingForUpstream, which is
	// inferred from Ready.
	assert.Equal(t, pylonv1alpha1.L2RoutableReasonNotMember, Routable(snapshot(conflict), false, st, written).Reason)
	assert.Equal(t, pylonv1alpha1.L2RoutableReasonPending, Routable(snapshot(older), false, st, written).Reason)
	assert.Equal(t, pylonv1alpha1.L2RoutableReasonWaitingForUpstream, Routable(snapshot(oldPylon), false, st, written).Reason)

	// No declared generation: nothing to apply.
	noGeneration := st
	noGeneration.Generation = 0
	v = Routable(snapshot(older), true, noGeneration, written)
	assert.Equal(t, pylonv1alpha1.L2RoutableReasonPending, v.Reason)
	assert.NotContains(t, v.Message, "have not applied")

	// An older Pylon reads as before.
	v = Routable(snapshot(oldPylon), true, st, written.Add(time.Hour))
	assert.Equal(t, pylonv1alpha1.L2RoutableReasonNotMember, v.Reason)
	assert.Contains(t, v.Message, "Stargate's reason is in the transport pods' logs")
	nothing := snapshot(Pod{Name: "x", Running: true, Scraped: true, Sample: Sample{Proxy: true, Stargates: map[string]bool{}}})
	v = Routable(nothing, true, st, written.Add(time.Minute))
	assert.Equal(t, metav1.ConditionUnknown, v.Status, "no Stargate replica yet: Unknown, never False")
	assert.Equal(t, pylonv1alpha1.L2RoutableReasonPending, v.Reason)
	assert.Equal(t, pylonv1alpha1.L2RoutableReasonNotMember, Routable(nothing, true, st, written.Add(time.Hour)).Reason, "bounded")
}

// D-DEP-12 (SRD MDL-16, MDL-02, OBS-11): the replica-list seed's credential
// refusal (pool-link's SEED_STATUS_KEY) is not a Stargate replica: it is
// left out of the listed replicas, coverage and status.l2.replicas, and its
// not_authorized still surfaces in L2Routable.
func TestSeedRefusalIsNotAStargateReplica(t *testing.T) {
	text := `# TYPE pylon_l2_stargate_member gauge
pylon_l2_stargate_member{refusal="not_authorized",stargate="replica-list seed"} 0
pylon_l2_joined 0
pylon_l2_withdrawn{cause="deleted"} 0
pylon_l2_withdrawn{cause="refused"} 0
pylon_l2_withdrawn{cause="undeclared"} 0
pylon_l2_withdrawn_generation 0
`
	sample, err := Parse(strings.NewReader(text))
	require.NoError(t, err)
	assert.Empty(t, sample.Stargates)
	assert.Nil(t, sample.Refusals)
	assert.Equal(t, RefusalNotAuthorized, sample.SeedRefusal)

	pod := Pod{Name: "pylon-llama-a", Running: true, Scraped: true, Sample: sample}
	snap := snapshot(pod)
	assert.Empty(t, snap.Listed())
	assert.True(t, snap.ConfigurationRefused())
	assert.Equal(t, []pylonv1alpha1.L2ReplicaStatus{{Pod: "pylon-llama-a"}}, snap.Replicas())
	st := transport.State{DeploymentName: "pylon-llama", DesiredReplicas: 1, Generation: declared}
	v := Routable(snap, true, st, time.Time{})
	assert.Equal(t, metav1.ConditionFalse, v.Status)
	assert.Equal(t, pylonv1alpha1.L2RoutableReasonNotMember, v.Reason)
	assert.Equal(t, "No transport pod reports a Stargate replica; the replica-list seed refused the pool's credential, so no Stargate replica is listed: "+
		"not_authorized (1). Check the pool's service account and namespace in Stargate's issuer registry", v.Message)
	assert.Equal(t, pylonv1alpha1.L2RoutableReasonNotMember, Routable(snap, false, st, time.Time{}).Reason, "above WaitingForUpstream")

	// Should the seed's entry stand beside listed replicas, they alone
	// decide coverage.
	pod.Sample.Stargates = map[string]bool{"region-a/sg-0": true}
	snap = snapshot(pod)
	assert.Equal(t, []string{"region-a/sg-0"}, snap.Listed())
	routable := Routable(snap, true, st, time.Time{})
	assert.Equal(t, pylonv1alpha1.L2RoutableReasonMember, routable.Reason)
	assert.Contains(t, routable.Message, "the replica-list seed refused the pool's credential")
	assert.Equal(t, pylonv1alpha1.L2CoverageReasonAllStargates, Coverage(snap, routable).Reason)
	assert.Equal(t, []pylonv1alpha1.L2ReplicaStatus{{Pod: "pylon-llama-a", MemberOf: 1, Stargates: 1}}, snap.Replicas())

	// Both: the Stargate replicas' refusals, then the seed's.
	pod.Sample.Stargates = map[string]bool{"region-a/sg-0": false}
	pod.Sample.Refusals = map[string]string{"region-a/sg-0": RefusalNotAuthorized}
	assert.Equal(t, "Stargate replicas refused 1 announcement: not_authorized (1); "+
		"the replica-list seed refused the pool's credential, so no Stargate replica is listed: not_authorized (1)", snapshot(pod).RefusalMessage())
}

// D-DEP-12 (SRD MDL-16, MDL-02, OBS-11): pods being deleted are not counted
// for DeclarationNotApplied, and a pod that has not applied the declaration
// is named in the Member message while a sibling is a member.
func TestNotAppliedTerminatingAndNamed(t *testing.T) {
	written := time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC)
	st := transport.State{DeploymentName: "pylon-llama", DesiredReplicas: 2, Generation: declared, DeclaredAt: written}
	older := Pod{Name: "pylon-llama-a", Running: true, Scraped: true, Sample: Sample{Proxy: true, Stargates: map[string]bool{},
		Withdrawal: &Withdrawal{Cause: WithdrawalDeleted, Generation: declared - 1}}}
	terminating := older
	terminating.Terminating = true
	assert.Empty(t, snapshot(terminating).NotApplied(declared))
	assert.NotEqual(t, pylonv1alpha1.L2RoutableReasonDeclarationNotApplied, Routable(snapshot(terminating), true, st, written.Add(time.Hour)).Reason)

	member := Pod{Name: "pylon-llama-b", Running: true, Scraped: true, Sample: Sample{Proxy: true, Stargates: map[string]bool{"sg-0": true}, Withdrawal: &Withdrawal{}}}
	v := Routable(snapshot(older, member), true, st, written.Add(time.Hour))
	assert.Equal(t, pylonv1alpha1.L2RoutableReasonMember, v.Reason)
	assert.Equal(t, `1 of 2 transport pods are members of 1 Stargate replica ("sg-0"); transport pods pylon-llama-a have not applied the declaration at generation 1796083200000`, v.Message)
	assert.NotContains(t, Routable(snapshot(terminating, member), true, st, written.Add(time.Hour)).Message, "have not applied", "a pod being deleted")
	undeclared := st
	undeclared.Generation = 0
	assert.NotContains(t, Routable(snapshot(older, member), true, undeclared, written).Message, "have not applied", "no declared generation")
}

// D-DEP-12 (SRD MDL-16, OBS-11): while no pod reports a Stargate replica, a
// pod whose pool proxy has not started (no L2 series: Pylon waits for its
// backend's health check) is reported from readiness and never bounded;
// pods whose proxies run are Pending for NotAppliedGrace from the later of
// the declaration and the earliest start of a running proxy pod, then
// NotMember.
func TestUnlisted(t *testing.T) {
	declaredAt := time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC)
	st := transport.State{DeploymentName: "pylon-llama", DesiredReplicas: 2, Generation: declared, DeclaredAt: declaredAt,
		Seed: "the L2 discovery seed https://seed.example (--l2-discovery-seed)"}
	later := declaredAt.Add(24 * time.Hour)
	noProxy := Pod{Name: "pylon-llama-a", Running: true, Scraped: true, Started: declaredAt, Sample: Sample{Stargates: map[string]bool{}}}
	dialing := func(name string, started time.Time) Pod {
		return Pod{Name: name, Running: true, Scraped: true, Started: started, Sample: Sample{Proxy: true, Stargates: map[string]bool{}, Withdrawal: &Withdrawal{}}}
	}

	// The pool proxy has not started: never NotMember. While Ready is not
	// True, WaitingForUpstream without a bound.
	v := Routable(snapshot(noProxy), false, st, later)
	assert.Equal(t, metav1.ConditionFalse, v.Status)
	assert.Equal(t, pylonv1alpha1.L2RoutableReasonWaitingForUpstream, v.Reason)
	// Ready: Pending for the grace from the latest of the declaration, the
	// earliest pod start and Ready becoming True, then ProxyNotStarted.
	readySince := st
	readySince.ReadySince = later.Add(-time.Minute)
	v = Routable(snapshot(noProxy), true, readySince, later)
	assert.Equal(t, metav1.ConditionUnknown, v.Status)
	assert.Equal(t, pylonv1alpha1.L2RoutableReasonPending, v.Reason)
	assert.Equal(t, "No transport pod has started its pool proxy yet (they export no L2 metrics): Pylon starts it once the backend answers Pylon's own health check. "+
		"L2Routable is False with reason ProxyNotStarted if none has by 2026-12-08T12:02:00Z", v.Message)
	v = Routable(snapshot(noProxy), true, readySince, later.Add(2*time.Minute))
	assert.Equal(t, metav1.ConditionFalse, v.Status)
	assert.Equal(t, pylonv1alpha1.L2RoutableReasonProxyNotStarted, v.Reason)
	assert.Equal(t, "Ready is True, but no transport pod has started its pool proxy (they export no L2 metrics) 3m0s after Ready became True (2026-12-08T11:59:00Z). "+
		"Pylon starts it once the backend answers Pylon's own health check from the transport pod, so Pylon does not reach the backend although the operator does: "+
		"check the transport pods' logs, and that a NetworkPolicy lets the transport pods reach the backend", v.Message)
	assert.NotContains(t, v.Message, "Stargate", "not a connectivity failure toward Stargate")
	v = Routable(snapshot(noProxy), true, st, declaredAt.Add(NotAppliedGrace))
	assert.Equal(t, pylonv1alpha1.L2RoutableReasonProxyNotStarted, v.Reason)
	assert.Contains(t, v.Message, "3m0s after generation 1796083200000 was declared (2026-12-07T12:00:00Z)")
	assert.Equal(t, pylonv1alpha1.L2RoutableReasonPending, Routable(snapshot(noProxy), true, st, declaredAt.Add(NotAppliedGrace-time.Second)).Reason)
	assert.Equal(t, pylonv1alpha1.L2RoutableReasonWaitingForUpstream, Routable(snapshot(noProxy), false, readySince, later.Add(time.Hour)).Reason,
		"Ready not True: its last transition does not count")

	// Dialing from the declaration on: Pending for the grace, then NotMember.
	pod := dialing("pylon-llama-a", declaredAt.Add(-time.Hour))
	assert.Equal(t, pylonv1alpha1.L2RoutableReasonPending, Routable(snapshot(pod), false, st, declaredAt.Add(NotAppliedGrace-time.Second)).Reason)
	v = Routable(snapshot(pod), false, st, declaredAt.Add(NotAppliedGrace))
	assert.Equal(t, metav1.ConditionFalse, v.Status)
	assert.Equal(t, pylonv1alpha1.L2RoutableReasonNotMember, v.Reason)
	assert.Equal(t, "No transport pod reports a Stargate replica 3m0s after generation 1796083200000 was declared (2026-12-07T12:00:00Z), "+
		"so Pylon reaches no Stargate replica. Check the L2 discovery seed https://seed.example (--l2-discovery-seed) and that Stargate's QUIC ingress "+
		"is reachable from the transport pods (for example a NetworkPolicy or firewall); the transport pods' logs show the dial errors", v.Message)

	// A routine restart long after the declaration is a fresh start.
	restarted := later.Add(-time.Minute)
	pod = dialing("pylon-llama-a", restarted)
	assert.Equal(t, pylonv1alpha1.L2RoutableReasonPending, Routable(snapshot(pod), true, st, later).Reason)
	v = Routable(snapshot(pod), true, st, restarted.Add(NotAppliedGrace))
	assert.Equal(t, pylonv1alpha1.L2RoutableReasonNotMember, v.Reason)
	assert.Contains(t, v.Message, "3m0s after the earliest running transport pod started (2026-12-08T11:59:00Z)")

	// A set that includes an old pod listing nothing is not starting.
	old := dialing("pylon-llama-b", declaredAt.Add(time.Hour))
	assert.Equal(t, pylonv1alpha1.L2RoutableReasonNotMember, Routable(snapshot(pod, old), true, st, later).Reason)
	// A pod whose proxy has not started does not anchor the clock, however
	// long it has run.
	waiting := noProxy
	waiting.Name = "pylon-llama-c"
	assert.Equal(t, pylonv1alpha1.L2RoutableReasonPending, Routable(snapshot(pod, waiting), true, st, later).Reason)
	// A proxy seen starting long after its container (a slow backend) is a
	// fresh start; Ready's time is not counted once a proxy runs, so a
	// flapping backend does not restart the grace.
	slow := dialing("pylon-llama-a", declaredAt)
	slow.ProxySince = later.Add(-time.Minute)
	v = Routable(snapshot(slow), true, st, later)
	assert.Equal(t, pylonv1alpha1.L2RoutableReasonPending, v.Reason)
	assert.Contains(t, v.Message, "by 2026-12-08T12:02:00Z")
	v = Routable(snapshot(slow), true, st, later.Add(2*time.Minute))
	assert.Equal(t, pylonv1alpha1.L2RoutableReasonNotMember, v.Reason)
	assert.Contains(t, v.Message, "3m0s after the earliest pool proxy was seen running (2026-12-08T11:59:00Z)")
	flapped := st
	flapped.ReadySince = later.Add(time.Minute)
	assert.Equal(t, pylonv1alpha1.L2RoutableReasonNotMember, Routable(snapshot(dialing("pylon-llama-a", declaredAt)), true, flapped, later.Add(2*time.Minute)).Reason,
		"Ready's time does not count once a proxy runs")
	// Unknown values are left out: an unknown start leaves the declaration;
	// an unknown declaration leaves the start; with neither, no bound.
	unknown := dialing("pylon-llama-a", time.Time{})
	assert.Equal(t, pylonv1alpha1.L2RoutableReasonNotMember, Routable(snapshot(unknown), true, st, later).Reason)
	noDeclaredAt := st
	noDeclaredAt.DeclaredAt = time.Time{}
	assert.Equal(t, pylonv1alpha1.L2RoutableReasonNotMember, Routable(snapshot(dialing("pylon-llama-a", declaredAt)), true, noDeclaredAt, later).Reason)
	v = Routable(snapshot(unknown), true, noDeclaredAt, later)
	assert.Equal(t, pylonv1alpha1.L2RoutableReasonPending, v.Reason)
	assert.Equal(t, "No transport pod reports a Stargate replica yet; Pylon is dialing", v.Message, "no deadline to name")
	waitingUnknown := noProxy
	waitingUnknown.Started = time.Time{}
	assert.Equal(t, pylonv1alpha1.L2RoutableReasonPending, Routable(snapshot(waitingUnknown), true, noDeclaredAt, later).Reason)
}

// D-DEP-12 (SRD MDL-16, OBS-11): while every Stargate replica the running
// proxies track is still joining, the pool is starting: Pending for the
// grace, then the usual reasons (WaitingForUpstream while Ready is not
// True, else NotMember). A Pylon without pylon_l2_stargate_replicas never
// reads as joining.
func TestAllJoining(t *testing.T) {
	declaredAt := time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC)
	st := transport.State{DeploymentName: "pylon-llama", DesiredReplicas: 1, Generation: declared, DeclaredAt: declaredAt}
	joiningPod := func(name string, joining int64, stargates map[string]bool) Pod {
		return Pod{Name: name, Running: true, Scraped: true, Started: declaredAt,
			Sample: Sample{Proxy: true, Stargates: stargates, Joining: joining, Aggregate: true, Withdrawal: &Withdrawal{}}}
	}
	both := map[string]bool{"region-a/sg-0": false, "region-a/sg-1": false}
	a := joiningPod("pylon-llama-a", 2, both)
	assert.True(t, snapshot(a).AllJoining())
	v := Routable(snapshot(a), true, st, declaredAt.Add(time.Minute))
	assert.Equal(t, metav1.ConditionUnknown, v.Status)
	assert.Equal(t, pylonv1alpha1.L2RoutableReasonPending, v.Reason)
	assert.Equal(t, `Every Stargate replica the transport pods report (2 Stargate replicas ("region-a/sg-0", "region-a/sg-1")) is still joining: `+
		"Stargate has not answered the announcement yet. L2Routable is False if it has not by 2026-12-07T12:03:00Z", v.Message)
	assert.Equal(t, pylonv1alpha1.L2CoverageReasonPending, Coverage(snapshot(a), v).Reason)
	assert.Equal(t, pylonv1alpha1.L2RoutableReasonPending, Routable(snapshot(a), false, st, declaredAt.Add(time.Minute)).Reason, "above WaitingForUpstream")

	// After the grace: the usual reasons.
	v = Routable(snapshot(a), true, st, declaredAt.Add(NotAppliedGrace))
	assert.Equal(t, metav1.ConditionFalse, v.Status)
	assert.Equal(t, pylonv1alpha1.L2RoutableReasonNotMember, v.Reason)
	assert.Contains(t, v.Message, "is still joining 3m0s after the pool could start: Stargate has not answered the announcement")
	assert.Equal(t, pylonv1alpha1.L2RoutableReasonWaitingForUpstream, Routable(snapshot(a), false, st, declaredAt.Add(NotAppliedGrace)).Reason)

	// Not all joining: one refuses, one is unresponsive, a pod is a member,
	// or a Pylon without the aggregate series.
	refused := joiningPod("pylon-llama-a", 1, both)
	refused.Sample.Refusals = map[string]string{"region-a/sg-1": RefusalOther}
	unresponsive := joiningPod("pylon-llama-a", 1, both)
	unresponsive.Sample.Unresponsive = 1
	old := joiningPod("pylon-llama-a", 0, both)
	old.Sample.Aggregate = false
	oldSibling := joiningPod("pylon-llama-b", 0, map[string]bool{"region-a/sg-0": false})
	oldSibling.Sample.Aggregate = false
	for name, pods := range map[string][]Pod{
		"refused":       {refused},
		"unresponsive":  {unresponsive},
		"old Pylon":     {old},
		"another lists": {a, oldSibling},
	} {
		assert.False(t, snapshot(pods...).AllJoining(), name)
		assert.Equal(t, pylonv1alpha1.L2RoutableReasonNotMember, Routable(snapshot(pods...), true, st, declaredAt.Add(time.Minute)).Reason, name)
	}
	// A pod that lists nothing beside joining ones does not change it.
	assert.True(t, snapshot(a, joiningPod("pylon-llama-b", 0, map[string]bool{})).AllJoining())
	// The aggregate caught between Pylon's updates (one joining counted, two
	// listed): still joining, not NotMember for a read.
	between := joiningPod("pylon-llama-a", 1, both)
	assert.True(t, snapshot(between).AllJoining())
	assert.Equal(t, pylonv1alpha1.L2RoutableReasonPending, Routable(snapshot(between), true, st, declaredAt.Add(time.Minute)).Reason)
	// A restart is a fresh start here too.
	restarted := a
	restarted.Started = declaredAt.Add(time.Hour)
	assert.Equal(t, pylonv1alpha1.L2RoutableReasonPending, Routable(snapshot(restarted), true, st, declaredAt.Add(time.Hour+time.Minute)).Reason)
}
