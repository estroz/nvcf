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

// D-DEP-12 (SRD MDL-15, MDL-02, OBS-11): both shapes of Pylon's series read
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
		Withdrawal: &Withdrawal{},
	}, s)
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

// D-DEP-13 (SRD MDL-16, PRL-02): a pod has left the pool withdrawn at a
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

// D-DEP-12 (SRD MDL-15, MDL-02, OBS-11), D-DEP-03 (SRD MDL-01): a pod
// withdrawn because Stargate refused the declared generation is reported,
// before Member; refusal codes are named in the messages.
func TestRoutableRefusals(t *testing.T) {
	st := transport.State{DeploymentName: "pylon-llama", DesiredReplicas: 2, Generation: declared}
	refusedPod := Pod{Name: "pylon-llama-a", Running: true, Scraped: true, Sample: Sample{Proxy: true,
		Stargates: map[string]bool{"sg-0": false}, Refusals: map[string]string{"sg-0": "pool_withdrawn"},
		Withdrawal: &Withdrawal{Cause: "refused", Generation: declared}}}
	memberPod := Pod{Name: "pylon-llama-b", Running: true, Scraped: true, Sample: Sample{Proxy: true,
		Stargates: map[string]bool{"sg-0": true, "sg-1": false}, Refusals: map[string]string{"sg-1": "routing_key_conflict"}, Withdrawal: &Withdrawal{}}}

	v := Routable(snapshot(refusedPod, memberPod), true, st)
	assert.Equal(t, metav1.ConditionFalse, v.Status)
	assert.Equal(t, pylonv1alpha1.L2RoutableReasonPoolWithdrawnByStargate, v.Reason)
	assert.Equal(t, "Transport pods pylon-llama-a withdrew the pool because Stargate refused generation 1796083200000 as withdrawn "+
		"(it holds a withdrawal of this generation); no pod rejoins until a higher generation is declared, which the operator does when "+
		"the namespace's routing key label is removed and, once the withdrawal finished, restored, or when the InferenceEndpoint is recreated", v.Message)
	assert.Equal(t, pylonv1alpha1.L2CoverageReasonNotRoutable, Coverage(snapshot(refusedPod, memberPod), v).Reason)

	// Withdrawing, or at another generation: not reported.
	withdrawing := st
	withdrawing.Withdrawing = true
	assert.Equal(t, pylonv1alpha1.L2RoutableReasonMember, Routable(snapshot(refusedPod, memberPod), true, withdrawing).Reason)
	redeclared := st
	redeclared.Generation = declared + 1
	v = Routable(snapshot(refusedPod, memberPod), true, redeclared)
	assert.Equal(t, pylonv1alpha1.L2RoutableReasonMember, v.Reason)
	assert.Equal(t, `1 of 2 transport pods are members of 1 Stargate replica ("sg-0"); `+
		"Stargate replicas refused 2 announcements: pool_withdrawn (1), routing_key_conflict (1)", v.Message)

	// No member: the codes replace the pointer to the logs.
	notMember := memberPod
	notMember.Sample.Stargates = map[string]bool{"sg-1": false}
	v = Routable(snapshot(notMember), true, st)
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
	assert.Contains(t, Routable(snapshot(pods...), true, st).Message, "Transport pods pylon-llama-0, pylon-llama-1, pylon-llama-2 and 2 more withdrew")
}
