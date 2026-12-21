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
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"k8s.io/utils/ptr"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	pylonv1alpha1 "github.com/NVIDIA/nvcf/src/compute-plane-services/pylon-operator/api/v1alpha1"
)

// This file checks that pool.json parses under pool-link's declaration rules.
// The operator cannot link pool-link (Rust), so poolLinkParse is a Go copy of
// PoolDeclaration::parse and validate in ai-dynamo/dynamo
// lib/global/pool-link/src/control/declaration.rs (branch l2-sdd-poc), and the
// fixtures below are copied verbatim from its tests
// (declaration_file_parses_every_field, declaration_file_rejects_each_broken_rule)
// and from Pylon's (nvcf pylon-lib src/l2/proxy.rs,
// pylon_reads_every_field_of_the_shared_format, pylon_refuses_each_broken_rule).
// The copy is proven against those fixtures first, then every declaration the
// operator renders is parsed with it.
//
// D-SG-23 (SRD MDL-07, DSC-11): drains are managed top-down by Stargate, so
// pool-link accepts the keys desired_state, drain_started_unix_ms and
// drain_deadline_unix_ms only as deprecated input and drops them fully: any
// JSON value is accepted, including null and a wrong type. The copy does no
// type check and applies no rule to them.
// pool-link's own fixtures with "draining" stay valid input.
//
// Not copied: serde's refusal of a duplicate key (encoding/json keeps the last
// one; the operator never writes one) and the poolHello size check, which
// MaxDeclarationBytes bounds well below.

// poolLinkFeatures is pool-link's Feature::ALL, in order. It still has
// stateful_responses, which the operator no longer knows (D-SG-06, l2.go):
// pool-link parses the name in existing declarations and ignores it, so the
// copy keeps pool-link's list rather than the operator's.
var poolLinkFeatures = []string{
	FeatureKVAwareSelection,
	FeatureTokenInput,
	FeatureMidStreamMigration,
	poolLinkFeatureStatefulResponses,
	FeatureRenderedRequests,
}

// poolLinkFeatureStatefulResponses is pool-link's name, kept here only so the
// copy parses existing declarations as pool-link does.
const poolLinkFeatureStatefulResponses = "stateful_responses"

func poolLinkKnownFeature(name string) bool { return contains(poolLinkFeatures, name) }

// Wire limits from pool-link's wire/control.rs.
const (
	poolLinkMaxModels           = 1024
	poolLinkMaxMetadataPerModel = 64
	poolLinkMaxWeight           = 100
)

type poolLinkFile struct {
	BackendKind *string              `json:"backend_kind"`
	Features    []string             `json:"features"`
	RoutingKey  *string              `json:"routing_key"`
	Models      *[]poolLinkFileModel `json:"models"`
	// Deprecated and ignored: already-rendered files carry desired_state.
	DesiredState        json.RawMessage `json:"desired_state"`
	DrainStartedUnixMs  json.RawMessage `json:"drain_started_unix_ms"`
	DrainDeadlineUnixMs json.RawMessage `json:"drain_deadline_unix_ms"`
	Weight              *uint8          `json:"weight"`
	Generation          *uint64         `json:"generation"`
}

type poolLinkFileModel struct {
	Name     *string           `json:"name"`
	Metadata map[string]string `json:"metadata"`
}

// poolLinkParsed is what pool-link keeps of a valid declaration.
type poolLinkParsed struct {
	BackendKind     string
	Features        []string
	UnknownFeatures []string
	RoutingKey      *string
	Models          []string
	Weight          *uint8
	Generation      *uint64
}

// poolLinkParse applies PoolDeclaration::parse(json, backendKind). Error
// messages contain the phrases pool-link's tests look for, including serde's
// "unknown field", "invalid type" and "invalid value".
func poolLinkParse(text, backendKind string) (poolLinkParsed, error) {
	dec := json.NewDecoder(bytes.NewReader([]byte(text)))
	dec.DisallowUnknownFields()
	var f poolLinkFile
	if err := dec.Decode(&f); err != nil {
		var te *json.UnmarshalTypeError
		if errors.As(err, &te) {
			if strings.HasPrefix(te.Value, "number ") {
				return poolLinkParsed{}, fmt.Errorf("invalid value: %v", err)
			}
			return poolLinkParsed{}, fmt.Errorf("invalid type: %v", err)
		}
		return poolLinkParsed{}, err
	}
	if dec.More() {
		return poolLinkParsed{}, errors.New("trailing characters")
	}
	kind := backendKind
	if f.BackendKind != nil {
		switch *f.BackendKind {
		case "dynamo", "openai_http":
			kind = *f.BackendKind
		default:
			return poolLinkParsed{}, fmt.Errorf("unknown backend kind %q", *f.BackendKind)
		}
	}
	if kind != backendKind {
		return poolLinkParsed{}, fmt.Errorf("backend_kind %s is not served by this pool proxy; expected %s", kind, backendKind)
	}
	if f.Models == nil {
		return poolLinkParsed{}, errors.New("missing field `models`")
	}
	if len(*f.Models) == 0 {
		return poolLinkParsed{}, errors.New("models must list at least one model")
	}
	p := poolLinkParsed{BackendKind: kind, RoutingKey: f.RoutingKey, Weight: f.Weight, Generation: f.Generation}
	seen := map[string]bool{}
	for _, m := range *f.Models {
		if m.Name == nil {
			return poolLinkParsed{}, errors.New("missing field `name`")
		}
		if strings.TrimSpace(*m.Name) == "" {
			return poolLinkParsed{}, errors.New("model names must not be empty")
		}
		if seen[*m.Name] {
			return poolLinkParsed{}, fmt.Errorf("model %q is declared twice", *m.Name)
		}
		seen[*m.Name] = true
		if len(m.Metadata) > poolLinkMaxMetadataPerModel {
			return poolLinkParsed{}, fmt.Errorf("model %q has more than %d metadata entries", *m.Name, poolLinkMaxMetadataPerModel)
		}
		p.Models = append(p.Models, *m.Name)
	}
	for _, name := range f.Features {
		if poolLinkKnownFeature(name) {
			if !contains(p.Features, name) {
				p.Features = append(p.Features, name)
			}
		} else if !contains(p.UnknownFeatures, name) {
			p.UnknownFeatures = append(p.UnknownFeatures, name)
		}
	}
	var ordered []string
	for _, k := range poolLinkFeatures {
		if contains(p.Features, k) {
			ordered = append(ordered, k)
		}
	}
	p.Features = ordered
	// PoolDeclaration::validate.
	if f.RoutingKey != nil && *f.RoutingKey == "" {
		return poolLinkParsed{}, errors.New("routing_key must not be empty")
	}
	if len(p.Models) > poolLinkMaxModels {
		return poolLinkParsed{}, fmt.Errorf("%d models exceed the limit of %d", len(p.Models), poolLinkMaxModels)
	}
	if f.Weight != nil && *f.Weight > poolLinkMaxWeight {
		return poolLinkParsed{}, fmt.Errorf("weight must be at most %d", poolLinkMaxWeight)
	}
	if f.Generation != nil && *f.Generation == 0 {
		return poolLinkParsed{}, errors.New("generation must be at least 1")
	}
	return p, nil
}

func contains(list []string, s string) bool {
	for _, v := range list {
		if v == s {
			return true
		}
	}
	return false
}

// The copy accepts what pool-link and Pylon accept.
func TestPoolLinkCopyAcceptsTheFixtures(t *testing.T) {
	// pool-link declaration_file_parses_every_field.
	every, err := poolLinkParse(`{
                "backend_kind": "dynamo",
                "features": ["stateful_responses", "kv_aware_selection", "from_the_future"],
                "routing_key": "team-a",
                "models": [
                    {"name": "model-a", "metadata": {"z": "1", "a": "2"}},
                    {"name": "model-b"}
                ],
                "desired_state": "draining",
                "drain_started_unix_ms": 1000,
                "weight": 40,
                "generation": 1796083200000
            }`, "dynamo")
	require.NoError(t, err)
	assert.Equal(t, poolLinkParsed{
		BackendKind:     "dynamo",
		Features:        []string{FeatureKVAwareSelection, poolLinkFeatureStatefulResponses},
		UnknownFeatures: []string{"from_the_future"},
		RoutingKey:      ptr.To("team-a"),
		Models:          []string{"model-a", "model-b"},
		Weight:          ptr.To[uint8](40),
		Generation:      ptr.To[uint64](1_796_083_200_000),
	}, every)

	const minimal = `{"models": [{"name": "model-a"}]}`
	m, err := poolLinkParse(minimal, "dynamo")
	require.NoError(t, err)
	assert.Equal(t, poolLinkParsed{BackendKind: "dynamo", Models: []string{"model-a"}}, m)
	// The kind defaults to the reader's.
	m, err = poolLinkParse(minimal, BackendKind)
	require.NoError(t, err)
	assert.Equal(t, BackendKind, m.BackendKind)

	// Pylon pylon_reads_every_field_of_the_shared_format.
	pylon, err := poolLinkParse(`{
                "backend_kind": "openai_http",
                "features": ["stateful_responses", "kv_aware_selection", "from_the_future"],
                "routing_key": "team-a",
                "models": [
                    {"name": "model-a", "metadata": {"z": "1", "a": "2"}},
                    {"name": "model-b"}
                ],
                "desired_state": "draining",
                "drain_started_unix_ms": 1000,
                "weight": 40
            }`, BackendKind)
	require.NoError(t, err)
	assert.Equal(t, []string{FeatureKVAwareSelection, poolLinkFeatureStatefulResponses}, pylon.Features)
	assert.Nil(t, pylon.Generation)

	// The deprecated drain keys are accepted and ignored, alone or together:
	// the result is the same as without them.
	plain, err := poolLinkParse(`{"models": [{"name": "a"}]}`, "dynamo")
	require.NoError(t, err)
	for _, text := range []string{
		`{"desired_state": "draining", "models": [{"name": "a"}]}`,
		`{"drain_deadline_unix_ms": 5, "models": [{"name": "a"}]}`,
		`{"desired_state": "active", "drain_started_unix_ms": 1, "models": [{"name": "a"}]}`,
		`{"desired_state": "draining", "drain_started_unix_ms": 1000, "drain_deadline_unix_ms": 2000, "models": [{"name": "a"}]}`,
		// Odd values are dropped too: no type check on the deprecated keys.
		`{"desired_state": 7, "drain_deadline_unix_ms": "x", "models": [{"name": "a"}]}`,
		`{"desired_state": null, "drain_started_unix_ms": -1, "drain_deadline_unix_ms": {"a": [1]}, "models": [{"name": "a"}]}`,
	} {
		got, err := poolLinkParse(text, "dynamo")
		require.NoError(t, err, text)
		assert.Equal(t, plain, got, text)
	}
}

// The copy refuses what pool-link and Pylon refuse, for the same reason.
func TestPoolLinkCopyRefusesTheFixtures(t *testing.T) {
	// pool-link declaration_file_rejects_each_broken_rule, read as dynamo.
	for _, tt := range []struct{ json, want string }{
		{`{"models": []}`, "at least one model"},
		{`{"models": [{"name": ""}]}`, "must not be empty"},
		{`{"models": [{"name": "  "}]}`, "must not be empty"},
		{`{"models": [{"name": "a"}, {"name": "a"}]}`, "declared twice"},
		{`{"backend_kind": "openai_http", "models": [{"name": "a"}]}`, "expected dynamo"},
		{`{"backend_kind": "triton", "models": [{"name": "a"}]}`, "unknown backend kind"},
		{`{"routing_key": "", "models": [{"name": "a"}]}`, "routing_key"},
		{`{"weight": 101, "models": [{"name": "a"}]}`, "weight"},
		{`{"generation": 0, "models": [{"name": "a"}]}`, "generation must be at least 1"},
		{`{"generation": -1, "models": [{"name": "a"}]}`, "invalid value"},
		{`{"models": [{"name": "a"}], "extra": 1}`, "unknown field"},
		{`{"models": [{"name": "a", "metadata": {"k": 1}}]}`, "invalid type"},
	} {
		_, err := poolLinkParse(tt.json, "dynamo")
		if assert.Error(t, err, tt.json) {
			assert.Contains(t, err.Error(), tt.want, tt.json)
		}
	}
	// Pylon pylon_refuses_each_broken_rule, read as openai_http.
	for _, tt := range []struct{ json, want string }{
		{`{"backend_kind": "dynamo", "models": [{"name": "a"}]}`, "expected openai_http"},
		{`{"models": [{"name": "a"}], "extra": 1}`, "unknown field"},
	} {
		_, err := poolLinkParse(tt.json, BackendKind)
		if assert.Error(t, err, tt.json) {
			assert.Contains(t, err.Error(), tt.want, tt.json)
		}
	}
}

// D-DEP-09 (SRD MDL-14), D-PRL-02 (SRD PRL-02): every declaration the
// operator renders parses under pool-link's rules for Pylon's backend kind,
// with every field as rendered.
func TestRenderedDeclarationsParseWithPoolLinkRules(t *testing.T) {
	allowAll := append([]string(nil), knownFeatures...)
	variants := map[string]func(*pylonv1alpha1.InferenceEndpoint){
		"no spec.l2": func(*pylonv1alpha1.InferenceEndpoint) {},
		"every tunable": func(e *pylonv1alpha1.InferenceEndpoint) {
			e.Spec.L2 = &pylonv1alpha1.L2Spec{Features: append([]string{"from_the_future"}, knownFeatures...), Weight: ptr.To[int32](100)}
		},
		"weight zero": func(e *pylonv1alpha1.InferenceEndpoint) { e.Spec.L2 = &pylonv1alpha1.L2Spec{Weight: ptr.To[int32](0)} },
		"odd model name": func(e *pylonv1alpha1.InferenceEndpoint) {
			e.Spec.ModelName = "org/\"quoted\" <model> \u00e9 $(HOME)"
		},
		"recent creation time": func(e *pylonv1alpha1.InferenceEndpoint) {
			e.CreationTimestamp = metav1.NewTime(created.AddDate(30, 0, 0))
		},
	}
	for name, mutate := range variants {
		t.Run(name, func(t *testing.T) {
			ep := endpoint()
			mutate(ep)
			got, refusal := Render(ep, teamA, allowAll)
			require.Nil(t, refusal)
			parsed, err := poolLinkParse(got.JSON, BackendKind)
			require.NoError(t, err, got.JSON)
			assert.Equal(t, BackendKind, parsed.BackendKind)
			assert.Equal(t, got.Declaration.Features, append([]string{}, parsed.Features...))
			assert.Empty(t, parsed.UnknownFeatures, "the operator announces only known features")
			assert.Equal(t, ptr.To("tenant-a"), parsed.RoutingKey)
			assert.Equal(t, []string{ep.Spec.ModelName}, parsed.Models)
			assert.NotContains(t, got.JSON, "desired_state")
			if assert.NotNil(t, parsed.Generation) {
				assert.Equal(t, uint64(ep.CreationTimestamp.UnixMilli()), *parsed.Generation)
			}
			if got.Declaration.Weight == nil {
				assert.Nil(t, parsed.Weight)
			} else if assert.NotNil(t, parsed.Weight) {
				assert.Equal(t, uint8(*got.Declaration.Weight), *parsed.Weight)
			}
		})
	}
}
