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

package l2

import (
	"bytes"
	"encoding/json"
	"math"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"k8s.io/utils/ptr"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	pylonv1alpha1 "github.com/NVIDIA/nvcf/src/compute-plane-services/pylon-operator/api/v1alpha1"
)

// created is the creation time of the test endpoint: 2026-12-04T00:00:00Z.
var created = time.Date(2026, 12, 4, 0, 0, 0, 0, time.UTC)

func endpoint() *pylonv1alpha1.InferenceEndpoint {
	return &pylonv1alpha1.InferenceEndpoint{
		ObjectMeta: metav1.ObjectMeta{Name: "llama", Namespace: "team-a", CreationTimestamp: metav1.NewTime(created)},
		Spec: pylonv1alpha1.InferenceEndpointSpec{
			ModelName:          "meta/llama-3.1-8b-instruct",
			InferenceAPIFormat: pylonv1alpha1.InferenceAPIFormat{Type: pylonv1alpha1.InferenceAPIFormatChat},
			Service:            pylonv1alpha1.ServiceReference{Name: "llama-nim", Port: 8000},
			Health:             pylonv1alpha1.HealthCheck{Path: "/v1/health/ready"},
		},
	}
}

var teamA = map[string]string{RoutingKeyLabel: "tenant-a", "kubernetes.io/metadata.name": "team-a"}

// D-DEP-16 (SRD BKD-05, BKD-07, UC-7): supported x platform-allowed x
// owner-requested, and every drop is named with its reason.
func TestFeatures(t *testing.T) {
	all := []string{FeatureKVAwareSelection, FeatureTokenInput, FeatureMidStreamMigration, FeatureStatefulResponses, FeatureRenderedRequests}
	tests := []struct {
		name        string
		requested   []string
		allowed     []string
		wantEnabled []string
		wantDropped []DroppedFeature
	}{
		{name: "nothing requested is nothing on", allowed: all, wantEnabled: []string{}},
		{name: "nothing allowed drops every request", requested: []string{FeatureKVAwareSelection},
			wantEnabled: []string{}, wantDropped: []DroppedFeature{{FeatureKVAwareSelection, DropNotAllowed}}},
		{
			name:        "all three sets",
			requested:   []string{FeatureMidStreamMigration, FeatureTokenInput, "from_the_future", FeatureKVAwareSelection, FeatureMidStreamMigration},
			allowed:     []string{FeatureKVAwareSelection, FeatureTokenInput},
			wantEnabled: []string{FeatureKVAwareSelection},
			wantDropped: []DroppedFeature{
				{FeatureMidStreamMigration, DropUnsupported},
				{FeatureTokenInput, DropUnsupported},
				{"from_the_future", DropUnknown},
			},
		},
		{
			name:        "not allowed by the platform",
			requested:   []string{FeatureKVAwareSelection},
			allowed:     []string{FeatureTokenInput},
			wantEnabled: []string{},
			wantDropped: []DroppedFeature{{FeatureKVAwareSelection, DropNotAllowed}},
		},
		{
			// Coordinator decision: Pylon reaches its engine through a
			// ClusterIP Service, so it cannot keep Responses state on one
			// engine replica (SDD Q-10).
			name:        "stateful_responses is not supported behind a ClusterIP Service",
			requested:   []string{FeatureStatefulResponses},
			allowed:     all,
			wantEnabled: []string{},
			wantDropped: []DroppedFeature{{FeatureStatefulResponses, DropUnsupported}},
		},
		{
			name:        "a feature requested twice is announced once",
			requested:   []string{FeatureKVAwareSelection, FeatureKVAwareSelection},
			allowed:     all,
			wantEnabled: []string{FeatureKVAwareSelection},
		},
		{
			name:        "P2 features are supported by no openai_http pool",
			requested:   []string{FeatureMidStreamMigration, FeatureRenderedRequests},
			allowed:     all,
			wantEnabled: []string{},
			wantDropped: []DroppedFeature{{FeatureMidStreamMigration, DropUnsupported}, {FeatureRenderedRequests, DropUnsupported}},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			enabled, dropped := Features(tt.requested, tt.allowed)
			assert.Equal(t, tt.wantEnabled, enabled)
			assert.Equal(t, tt.wantDropped, dropped)
		})
	}
	assert.Equal(t, "token_input (not supported by backend kind openai_http)", DroppedFeature{FeatureTokenInput, DropUnsupported}.String())
	for _, f := range all {
		assert.True(t, KnownFeature(f), f)
	}
	assert.False(t, KnownFeature("kv-aware-selection"))
}

// D-PRL-02 (SRD PRL-02, DSC-07), D-DEP-03 (SRD MDL-01): the lowest
// generation is the creation time in Unix milliseconds, not
// metadata.generation, and it rises across a delete and recreate.
func TestCreationGeneration(t *testing.T) {
	ep := endpoint()
	ep.Generation = 7
	got, err := CreationGeneration(ep)
	require.NoError(t, err)
	assert.Equal(t, created.UnixMilli(), got)
	assert.Equal(t, int64(1796342400000), got)

	recreated := endpoint()
	recreated.Generation = 1
	recreated.CreationTimestamp = metav1.NewTime(created.Add(time.Second))
	again, err := CreationGeneration(recreated)
	require.NoError(t, err)
	assert.Greater(t, again, got, "a recreated endpoint has a higher floor although metadata.generation restarted")

	_, err = CreationGeneration(&pylonv1alpha1.InferenceEndpoint{ObjectMeta: metav1.ObjectMeta{Name: "x", Namespace: "y"}})
	assert.EqualError(t, err, "InferenceEndpoint y/x has no creation time")
}

// D-DEP-03 (SRD MDL-01), D-PRL-02 (SRD PRL-02, DSC-07): a first declaration
// takes now, never below the creation time; a declared pool keeps its
// generation; a re-declaration after an in-place withdrawal rises to now,
// strictly above the last one; nothing goes down or wraps around.
func TestNextGeneration(t *testing.T) {
	ep := endpoint()
	base := created.UnixMilli()
	later := created.Add(time.Hour)
	old := later.Add(-time.Minute).UnixMilli()
	tests := []struct {
		name      string
		recorded  int64
		withdrawn bool
		now       time.Time
		want      int64
	}{
		{name: "first declaration: now", now: later, want: later.UnixMilli()},
		{name: "first declaration, clock behind the creation: the creation time", now: created.Add(-time.Hour), want: base},
		{name: "both lost: a first declaration again, above the old generation", now: later, want: later.UnixMilli()},
		{name: "declared: kept", recorded: old, now: later, want: old},
		{name: "a raised generation is kept", recorded: later.UnixMilli() + 5000, now: later, want: later.UnixMilli() + 5000},
		{name: "a record below the creation time is raised to it", recorded: 1, now: later, want: base},
		{name: "after a withdrawal: now", recorded: old, withdrawn: true, now: later, want: later.UnixMilli()},
		{name: "after a withdrawal, status and ConfigMap lost: now", withdrawn: true, now: later, want: later.UnixMilli()},
		{name: "after a withdrawal, clock behind: one above", recorded: later.UnixMilli(), withdrawn: true, now: created, want: later.UnixMilli() + 1},
		{name: "after a withdrawal, same millisecond: one above", recorded: later.UnixMilli(), withdrawn: true, now: later, want: later.UnixMilli() + 1},
		{name: "saturates: never wraps around", recorded: math.MaxInt64, withdrawn: true, now: later, want: math.MaxInt64},
		{name: "one below the maximum: rises to it", recorded: math.MaxInt64 - 1, withdrawn: true, now: later, want: math.MaxInt64},
		{name: "the maximum, declared", recorded: math.MaxInt64, now: later, want: math.MaxInt64},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, NextGeneration(ep, tt.recorded, tt.withdrawn, tt.now))
		})
	}
	assert.Zero(t, NextGeneration(&pylonv1alpha1.InferenceEndpoint{}, 7, true, later), "no creation time")
	assert.Zero(t, NextGeneration(&pylonv1alpha1.InferenceEndpoint{}, 0, false, later), "no creation time")
}

// D-DEP-03 (SRD MDL-01): the floor is the higher of status and pool.json,
// each left out when more than MaxGenerationLead ahead of the clock.
func TestGenerationFloor(t *testing.T) {
	now := created.Add(time.Hour)
	ms := now.UnixMilli()
	lead := MaxGenerationLead.Milliseconds()
	tests := []struct {
		name             string
		status, declared int64
		want             Floor
	}{
		{name: "both lost", want: Floor{}},
		{name: "status only", status: ms, want: Floor{Generation: ms}},
		{name: "pool.json only", declared: ms, want: Floor{Generation: ms}},
		{name: "the higher", status: ms, declared: ms + 5, want: Floor{Generation: ms + 5}},
		{name: "a lower pool.json", status: ms, declared: ms - 5, want: Floor{Generation: ms}},
		{name: "at the lead", status: ms, declared: ms + lead, want: Floor{Generation: ms + lead}},
		{name: "pool.json beyond the lead", status: ms, declared: ms + lead + 1, want: Floor{Generation: ms, IgnoredDeclared: ms + lead + 1}},
		{name: "pool.json at MaxInt64", status: ms, declared: math.MaxInt64, want: Floor{Generation: ms, IgnoredDeclared: math.MaxInt64}},
		{name: "status beyond the lead", status: ms + lead + 1, declared: ms, want: Floor{Generation: ms, IgnoredStatus: ms + lead + 1}},
		{name: "status at MaxInt64", status: math.MaxInt64, declared: ms, want: Floor{Generation: ms, IgnoredStatus: math.MaxInt64}},
		{name: "both implausible: a first declaration", status: math.MaxInt64, declared: math.MaxInt64,
			want: Floor{IgnoredStatus: math.MaxInt64, IgnoredDeclared: math.MaxInt64}},
		{name: "a negative pool.json is no floor", status: ms, declared: -1, want: Floor{Generation: ms}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, GenerationFloor(tt.status, tt.declared, now))
		})
	}
	floor := GenerationFloor(math.MaxInt64, math.MaxInt64, now)
	assert.Equal(t, now.UnixMilli(), NextGeneration(endpoint(), floor.Generation, true, now), "both implausible: now")
}

// RenderAt writes the given generation; Render uses the creation time.
func TestRenderAt(t *testing.T) {
	ep := endpoint()
	got, refusal := RenderAt(ep, teamA, nil, created.UnixMilli()+42)
	require.Nil(t, refusal)
	assert.Equal(t, created.UnixMilli()+42, got.Declaration.Generation)
	assert.Contains(t, got.JSON, `"generation":1796342400042}`)

	for _, gen := range []int64{0, -1} {
		got, refusal = RenderAt(ep, teamA, nil, gen)
		assert.Nil(t, got)
		require.NotNil(t, refusal)
		assert.Equal(t, pylonv1alpha1.L2AcceptedReasonInvalidDeclaration, refusal.Reason)
	}
	// The routing key is checked first.
	_, refusal = RenderAt(ep, nil, nil, 0)
	require.NotNil(t, refusal)
	assert.Equal(t, pylonv1alpha1.L2AcceptedReasonNoRoutingKey, refusal.Reason)
}

// D-DEP-08 (SRD MDL-12, MDL-13), D-DEP-16 (SRD BKD-05): the rendered
// declaration, byte for byte.
func TestRenderGolden(t *testing.T) {
	ep := endpoint()
	ep.Spec.ModelName = "meta/llama-3.1-8b-instruct<&>"
	ep.Spec.L2 = &pylonv1alpha1.L2Spec{Features: []string{FeatureStatefulResponses, FeatureKVAwareSelection, FeatureTokenInput}, Weight: ptr.To[int32](40)}
	got, refusal := Render(ep, teamA, []string{FeatureKVAwareSelection, FeatureStatefulResponses})
	require.Nil(t, refusal)
	want := `{"backend_kind":"openai_http","features":["kv_aware_selection"],"routing_key":"tenant-a",` +
		`"models":[{"name":"meta/llama-3.1-8b-instruct<&>"}],"weight":40,"generation":1796342400000}` + "\n"
	assert.Equal(t, want, got.JSON)
	assert.Equal(t, []DroppedFeature{{FeatureStatefulResponses, DropUnsupported}, {FeatureTokenInput, DropUnsupported}}, got.Dropped)
	assert.Equal(t, Declaration{
		BackendKind: "openai_http",
		Features:    []string{FeatureKVAwareSelection},
		RoutingKey:  "tenant-a",
		Models:      []Model{{Name: "meta/llama-3.1-8b-instruct<&>"}},
		Weight:      ptr.To[int32](40),
		Generation:  1796342400000,
	}, got.Declaration)

	// Without spec.l2: no features, and no weight, which Stargate reads as 100.
	minimal, refusal := Render(endpoint(), teamA, nil)
	require.Nil(t, refusal)
	assert.Equal(t, `{"backend_kind":"openai_http","features":[],"routing_key":"tenant-a",`+
		`"models":[{"name":"meta/llama-3.1-8b-instruct"}],"generation":1796342400000}`+"\n", minimal.JSON)
	assert.Empty(t, minimal.Dropped)

	// Weight 0 is a weight, not an absent one.
	zero := endpoint()
	zero.Spec.L2 = &pylonv1alpha1.L2Spec{Weight: ptr.To[int32](0)}
	z, refusal := Render(zero, teamA, nil)
	require.Nil(t, refusal)
	assert.Contains(t, z.JSON, `"weight":0,`)
}

// D-SG-23 (SRD MDL-07, DSC-11): drains are managed top-down by Stargate, so
// the declaration carries no desired state and no drain keys.
func TestRenderedDeclarationHasNoDesiredState(t *testing.T) {
	for name, ep := range map[string]*pylonv1alpha1.InferenceEndpoint{
		"no spec.l2": endpoint(),
		"tuned": func() *pylonv1alpha1.InferenceEndpoint {
			e := endpoint()
			e.Spec.L2 = &pylonv1alpha1.L2Spec{Features: []string{FeatureKVAwareSelection}, Weight: ptr.To[int32](40)}
			return e
		}(),
	} {
		t.Run(name, func(t *testing.T) {
			got, refusal := Render(ep, teamA, []string{FeatureKVAwareSelection})
			require.Nil(t, refusal)
			assert.NotContains(t, got.JSON, "desired_state")
			assert.NotContains(t, got.JSON, "drain_")
		})
	}
}

// D-DEP-08 (SRD MDL-13): without the namespace's routing key label no pool is
// rendered.
func TestRenderRefusesWithoutRoutingKey(t *testing.T) {
	for name, labels := range map[string]map[string]string{
		"no labels":   nil,
		"no label":    {"kubernetes.io/metadata.name": "team-a"},
		"empty label": {RoutingKeyLabel: ""},
	} {
		t.Run(name, func(t *testing.T) {
			got, refusal := Render(endpoint(), labels, nil)
			assert.Nil(t, got)
			require.NotNil(t, refusal)
			assert.Equal(t, pylonv1alpha1.L2AcceptedReasonNoRoutingKey, refusal.Reason)
			assert.Equal(t, `Namespace "team-a" has no l2.nvidia.com/routing-key label, so the pool has no routing key; the platform sets it, and no pool is rendered until it does`, refusal.Message)
		})
	}
}

// D-DEP-08 (SRD MDL-13): what pool-link's reader would refuse is refused
// before it is written.
func TestRenderRefusesInvalidDeclarations(t *testing.T) {
	tests := []struct {
		name   string
		mutate func(*pylonv1alpha1.InferenceEndpoint)
		want   string
	}{
		{name: "blank model", mutate: func(e *pylonv1alpha1.InferenceEndpoint) { e.Spec.ModelName = "  " }, want: "spec.modelName is blank"},
		{name: "no creation time", mutate: func(e *pylonv1alpha1.InferenceEndpoint) { e.CreationTimestamp = metav1.Time{} }, want: "has no creation time"},
		{name: "weight above 100", mutate: func(e *pylonv1alpha1.InferenceEndpoint) {
			e.Spec.L2 = &pylonv1alpha1.L2Spec{Weight: ptr.To[int32](101)}
		}, want: "spec.l2.weight 101 is outside 0 to 100"},
		{name: "negative weight", mutate: func(e *pylonv1alpha1.InferenceEndpoint) {
			e.Spec.L2 = &pylonv1alpha1.L2Spec{Weight: ptr.To[int32](-1)}
		}, want: "spec.l2.weight -1 is outside 0 to 100"},
		{name: "too large", mutate: func(e *pylonv1alpha1.InferenceEndpoint) { e.Spec.ModelName = strings.Repeat("m", MaxDeclarationBytes) }, want: "more than the 65536"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ep := endpoint()
			tt.mutate(ep)
			got, refusal := Render(ep, teamA, nil)
			assert.Nil(t, got)
			require.NotNil(t, refusal)
			assert.Equal(t, pylonv1alpha1.L2AcceptedReasonInvalidDeclaration, refusal.Reason)
			assert.Contains(t, refusal.Message, tt.want)
		})
	}
}

// D-DEP-08 (SRD MDL-13): an owner cannot set an operator-owned field. The
// API type has no field for the routing key, generation, desired state,
// backend kind, identity, token, seed or CA, so a strict decoder (the API
// server's strict field validation, kubectl's default) refuses them, and a
// lenient one drops them: the declaration still takes them from the
// namespace, the creation time and the operator.
func TestOwnerCannotSetOperatorOwnedFields(t *testing.T) {
	manifest := `{"apiVersion":"pylon.nvidia.com/v1alpha1","kind":"InferenceEndpoint",
		"metadata":{"name":"llama","namespace":"team-a"},
		"spec":{"modelName":"m","inferenceAPIFormat":{"type":"chat"},"service":{"name":"s","port":8000},"health":{"path":"/h"},
		"l2":{"features":["kv_aware_selection"],"weight":10,%s}}}`
	for _, field := range []string{
		`"routingKey":"tenant-b"`, `"routing_key":"tenant-b"`, `"generation":99`, `"desiredState":"draining"`,
		`"desired_state":"draining"`, `"backendKind":"dynamo"`, `"serviceAccount":"other"`, `"token":"x"`,
		`"discoverySeed":"https://evil"`, `"caConfigMap":"x"`, `"models":[{"name":"other"}]`,
	} {
		t.Run(field, func(t *testing.T) {
			text := strings.Replace(manifest, "%s", field, 1)
			strict := json.NewDecoder(bytes.NewReader([]byte(text)))
			strict.DisallowUnknownFields()
			var refused pylonv1alpha1.InferenceEndpoint
			err := strict.Decode(&refused)
			require.Error(t, err)
			assert.Contains(t, err.Error(), "unknown field")

			var ep pylonv1alpha1.InferenceEndpoint
			require.NoError(t, json.Unmarshal([]byte(text), &ep))
			ep.CreationTimestamp = metav1.NewTime(created)
			got, refusal := Render(&ep, teamA, []string{FeatureKVAwareSelection})
			require.Nil(t, refusal)
			assert.Equal(t, "tenant-a", got.Declaration.RoutingKey)
			assert.Equal(t, created.UnixMilli(), got.Declaration.Generation)
			assert.NotContains(t, got.JSON, "desired_state", "the declaration carries no desired state")
			assert.NotContains(t, got.JSON, "draining")
			assert.Equal(t, "openai_http", got.Declaration.BackendKind)
			assert.Equal(t, []Model{{Name: "m"}}, got.Declaration.Models)
		})
	}
}

func TestPoolID(t *testing.T) {
	assert.Equal(t, "spark-berlin/team-a/pylon-llama", PoolID("spark-berlin", "team-a", "pylon-llama"))
}
