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

// Package l2 renders the L2 pool declaration of an InferenceEndpoint: the
// pool.json file every transport pod of the endpoint mounts and Pylon reads
// with pool-link's declaration reader.
//
// Every InferenceEndpoint is an L2 pool of backend kind openai_http whose
// pool proxy is Pylon (SDD 5, D-DEP-03, D-DEP-08, D-DEP-09). This package
// decides what the declaration says; the transport package writes it into
// the operator-owned ConfigMap pylon-<name>-l2 and mounts it.
//
// Implements:
//   - SDD 5, D-DEP-08 (SRD MDL-12, MDL-13, UC-2, UC-4): the owner writes only
//     spec.l2.features, spec.l2.weight and spec.l2.sessionHeader. The routing
//     key comes from the namespace label l2.nvidia.com/routing-key; without
//     it no pool is rendered (NoRoutingKey).
//   - SDD 3.5, D-PXY-08 (SRD PXY-14): the session header is not in the
//     declaration (see the design note below); RenderAt only checks it, so a
//     name Pylon would refuse at startup refuses the declaration instead of
//     crash-looping the transport (SessionHeader).
//   - SDD 5, D-DEP-03 (SRD MDL-01, SVC-06) and SDD 3.6, D-PRL-02 (SRD PRL-02,
//     DSC-07): the declaration's generation is the time of the pool's first
//     declaration in Unix milliseconds, never below the endpoint's creation
//     time, so it rises across a delete and recreate where
//     metadata.generation restarts at 1; it rises again on every
//     re-declaration after an in-place withdrawal (NextGeneration).
//   - SDD 5, D-DEP-16 (SRD BKD-05, BKD-07, UC-7): the announced features are
//     the intersection of what openai_http pools support (a static table),
//     what the platform allows (operator configuration) and what the owner
//     requested; every requested feature that is dropped is reported.
//
// Compatibility kept: the JSON is pool-link's declaration file format
// (ai-dynamo/dynamo lib/global/pool-link/src/control/declaration.rs,
// PoolDeclaration::parse), field for field, the same format the l2-pool
// chart of deploy/stacks/l2-e2e and the Dynamo operator write. Feature and
// backend kind names are pool-link's names.rs wire names.
//
// Design note: generations come from the operator's clock. A recreated
// endpoint's first declaration is stamped after the old endpoint's removal
// finished (the finalizer, D-DEP-13), so it is above the old generation
// unless the clock went back; the creation time, in whole seconds, is a
// floor that does not depend on the operator's clock.
//
// Design note: D-DEP-16 asks for what the platform allows "for the model";
// the allow-list here is one list for every endpoint the operator serves.
// A per-model allow-list would be a map in the same configuration.
//
// Design note (D-PXY-08): the SDD names session_header a declaration field.
// pool-link's declaration format refuses unknown keys, the Dynamo operator
// writes the same format, and only Pylon reads the header (it is announced
// to nobody), so the operator renders it as Pylon's PYLON_L2_SESSION_HEADER
// instead, as pylon-lib's l2/session.rs documents. Changing it rolls the
// transport pods, where a declaration field would reach them through the
// file watch (D-DEP-11).
//
// Design note: the declaration carries no desired state. Drains are managed
// top-down by Stargate (SDD D-SG-23), which holds the drain state and enforces
// it whatever the pool reports. pool-link still accepts the keys
// desired_state, drain_started_unix_ms and drain_deadline_unix_ms as
// deprecated input and ignores them, so the operator no longer writes them.
package l2

import (
	"bytes"
	"encoding/json"
	"fmt"
	"math"
	"strings"
	"time"

	pylonv1alpha1 "github.com/NVIDIA/nvcf/src/compute-plane-services/pylon-operator/api/v1alpha1"
)

const (
	// BackendKind is the pool-link backend kind of every InferenceEndpoint:
	// an OpenAI-compatible HTTP engine behind Pylon.
	BackendKind = "openai_http"
	// DeclarationKey is the only key of the declaration ConfigMap and the
	// file name Pylon reads (--l2-pool-config).
	DeclarationKey = "pool.json"
	// RoutingKeyLabel on the endpoint's namespace carries the pool's routing
	// key. The platform sets it; owners cannot change namespace labels.
	RoutingKeyLabel = "l2.nvidia.com/routing-key"
	// Finalizer holds an endpoint's deletion until its pool has left L2
	// (D-DEP-13).
	Finalizer = "l2.nvidia.com/pool"
	// TokenAudience is the audience of the transport pods' projected service
	// account token, the one Stargate's issuer registry accepts for pools.
	TokenAudience = "stargate"

	// MaxDeclarationBytes bounds the rendered pool.json. pool-link refuses a
	// declaration that does not fit one 256 KiB poolHello frame together with
	// 256 connected Stargate IDs of 128 bytes; 64 KiB always fits.
	MaxDeclarationBytes = 64 << 10
	// MaxGenerationLead is how far a generation read back from pool.json may
	// be ahead of the operator's clock and still count as a floor. The
	// operator writes at most now, or one millisecond above the last
	// generation.
	MaxGenerationLead = time.Hour
)

// Feature names, pool-link's names.rs wire names, in its Feature::ALL order.
//
// D-SG-06 (SRD ING-12): stateful_responses is not an L2 feature in Phase 2:
// Stargate refuses every request that needs stored state and no pool declares
// state, so the operator no longer knows the name. pool-link still parses it
// in existing pool.json files, and Stargate does not use it;
// an InferenceEndpoint that still requests it reconciles as before, with the
// name dropped as not a known L2 feature.
const (
	FeatureKVAwareSelection   = "kv_aware_selection"
	FeatureTokenInput         = "token_input"
	FeatureMidStreamMigration = "mid_stream_migration"
	FeatureRenderedRequests   = "rendered_requests"
)

// knownFeatures is pool-link's Feature::ALL, in order, without
// stateful_responses (see above). The declaration lists features in this
// order.
var knownFeatures = []string{
	FeatureKVAwareSelection,
	FeatureTokenInput,
	FeatureMidStreamMigration,
	FeatureRenderedRequests,
}

// D-DEP-16 (SRD BKD-05, BKD-07, UC-7): what the components of an openai_http
// pool support, the first of the three sets.
//
// supportedFeatures is the static support table of backend kind openai_http
// with Pylon as its pool proxy:
//   - kv_aware_selection: Stargate keeps a conversation on the pool that
//     served its first turn. That works at pool level, whatever the pool does
//     inside, and any engine with a prefix cache benefits from it.
//
// Not supported:
//   - token_input: needs the Dynamo frontend's nvext token_data handling.
//   - mid_stream_migration and rendered_requests: P2, implemented by no pool
//     proxy.
var supportedFeatures = map[string]bool{
	FeatureKVAwareSelection: true,
}

// KnownFeature reports whether name is one of pool-link's feature names.
func KnownFeature(name string) bool {
	for _, f := range knownFeatures {
		if f == name {
			return true
		}
	}
	return false
}

// DropReason says why a requested feature is not announced.
type DropReason string

const (
	// DropUnknown: the name is not one of pool-link's features.
	DropUnknown DropReason = "not a known L2 feature"
	// DropUnsupported: backend kind openai_http does not support it.
	DropUnsupported DropReason = "not supported by backend kind " + BackendKind
	// DropNotAllowed: the platform's allow-list does not include it.
	DropNotAllowed DropReason = "not allowed by the platform"
)

// DroppedFeature is a requested feature the declaration does not announce.
type DroppedFeature struct {
	Name   string
	Reason DropReason
}

func (d DroppedFeature) String() string { return d.Name + " (" + string(d.Reason) + ")" }

// D-DEP-16 (SRD BKD-05, BKD-07, UC-7): supported x platform-allowed x
// owner-requested.
//
// Features returns the features to announce, in pool-link order, and every
// requested feature that is dropped, in request order and once each. A
// feature is announced only when it is known, supported by openai_http,
// allowed by the platform and requested; with nothing requested nothing is
// announced, so every feature stays off by default (SRD BKD-07).
func Features(requested, allowed []string) (enabled []string, dropped []DroppedFeature) {
	allow := map[string]bool{}
	for _, a := range allowed {
		allow[a] = true
	}
	want := map[string]bool{}
	for _, r := range requested {
		if want[r] {
			continue
		}
		want[r] = true
		switch {
		case !KnownFeature(r):
			dropped = append(dropped, DroppedFeature{Name: r, Reason: DropUnknown})
		case !supportedFeatures[r]:
			dropped = append(dropped, DroppedFeature{Name: r, Reason: DropUnsupported})
		case !allow[r]:
			dropped = append(dropped, DroppedFeature{Name: r, Reason: DropNotAllowed})
		}
	}
	enabled = []string{}
	for _, f := range knownFeatures {
		if want[f] && supportedFeatures[f] && allow[f] {
			enabled = append(enabled, f)
		}
	}
	return enabled, dropped
}

// Model is one entry of the declaration's models. Pylon publishes no model
// metadata, so the entry is the name alone.
type Model struct {
	Name string `json:"name"`
}

// Declaration is pool.json, field for field pool-link's DeclarationFile, less
// the deprecated keys desired_state, drain_started_unix_ms and
// drain_deadline_unix_ms, which the operator never writes (SDD D-SG-23:
// drains are managed top-down by Stargate, so the declaration carries no
// desired state).
type Declaration struct {
	BackendKind string   `json:"backend_kind"`
	Features    []string `json:"features"`
	RoutingKey  string   `json:"routing_key"`
	Models      []Model  `json:"models"`
	// Weight is omitted when the owner sets none; Stargate then reads 100.
	Weight     *int32 `json:"weight,omitempty"`
	Generation int64  `json:"generation"`
}

// Rendered is a declaration ready to be written.
type Rendered struct {
	// Declaration is what pool.json says.
	Declaration Declaration
	// JSON is the content of pool.json.
	JSON string
	// Dropped lists the requested features the declaration does not
	// announce.
	Dropped []DroppedFeature
}

// Refusal is why no declaration is rendered.
type Refusal struct {
	Reason  pylonv1alpha1.L2AcceptedReason
	Message string
}

// D-DEP-03 (SRD MDL-01, SVC-06), D-PRL-02 (SRD PRL-02, DSC-07): the
// withdrawal fence's generation never goes below the creation time.
//
// CreationGeneration is the lowest generation a declaration of ep carries:
// its creation time in Unix milliseconds. It rises whenever the endpoint is
// recreated, while metadata.generation restarts at 1. It fails for an
// endpoint without a creation time, which the API server always sets.
func CreationGeneration(ep *pylonv1alpha1.InferenceEndpoint) (int64, error) {
	ms := ep.CreationTimestamp.UnixMilli()
	if ep.CreationTimestamp.IsZero() || ms < 1 {
		return 0, fmt.Errorf("InferenceEndpoint %s/%s has no creation time", ep.Namespace, ep.Name)
	}
	return ms, nil
}

// D-DEP-03 (SRD MDL-01), D-PRL-02 (SRD PRL-02, DSC-07): the first
// declaration takes the current time, and every re-declaration after an
// in-place withdrawal rises above the last.
//
// NextGeneration is the generation of ep's next declaration, never below
// the creation time (CreationGeneration). recorded is the floor of what the
// operator declared before: the higher of status.l2.generation and the
// generation in the ConfigMap's pool.json (GenerationFloor).
//   - Without a record (recorded 0) the declaration is a first declaration:
//     the pool's first, or one whose status and ConfigMap were both lost.
//     It takes now in Unix milliseconds, which is above any tombstone of
//     the old pool, so no replica waits for a restart.
//   - A pool still declared keeps recorded.
//   - When the pool was withdrawn in place since (withdrawn), it rises to
//     now, and at least one above recorded, so Stargate's tombstone for the
//     withdrawn generation lets the replicas rejoin at once.
//
// The arithmetic saturates: at math.MaxInt64 the generation stays, it never
// wraps around to a lower one. It is 0 for an endpoint without a creation
// time, which RenderAt refuses.
func NextGeneration(ep *pylonv1alpha1.InferenceEndpoint, recorded int64, withdrawn bool, now time.Time) int64 {
	created, err := CreationGeneration(ep)
	if err != nil {
		return 0
	}
	switch {
	case recorded <= 0:
		return max(now.UnixMilli(), created)
	case !withdrawn:
		return max(recorded, created)
	}
	above := recorded
	if recorded < math.MaxInt64 {
		above = recorded + 1
	}
	return max(now.UnixMilli(), above, created)
}

// Floor is the recorded argument of NextGeneration and the values left out
// of it.
type Floor struct {
	// Generation is the floor: the higher of the plausible values, 0 when
	// there is none.
	Generation int64
	// IgnoredStatus and IgnoredDeclared are the status and pool.json
	// generations left out as implausible; 0 when taken or absent.
	IgnoredStatus, IgnoredDeclared int64
}

// D-DEP-03 (SRD MDL-01): the generation's floor never adopts a value the
// operator did not write.
//
// GenerationFloor is the recorded argument of NextGeneration: the higher of
// status (status.l2.generation) and declared (the generation read back from
// pool.json), 0 when both are lost. A value more than MaxGenerationLead
// ahead of now is one the operator never writes: the ConfigMap is writable
// in the tenant's namespace, and the status is writable by whoever has
// inferenceendpoints/status. It is left out and reported in the Floor; with
// both left out the next declaration is a first declaration.
func GenerationFloor(status, declared int64, now time.Time) Floor {
	limit := now.Add(MaxGenerationLead).UnixMilli()
	var f Floor
	if status > limit {
		f.IgnoredStatus, status = status, 0
	}
	if declared > limit {
		f.IgnoredDeclared, declared = declared, 0
	}
	f.Generation = max(status, declared, 0)
	return f
}

// PoolID is the pool's identity at Stargate: <cluster>/<namespace>/<service
// account>, which Stargate derives from the pool token (D-SEC-05).
func PoolID(clusterID, namespace, serviceAccount string) string {
	return clusterID + "/" + namespace + "/" + serviceAccount
}

// D-DEP-08 (SRD MDL-12, MDL-13, UC-2, UC-4), D-DEP-09 (SRD MDL-01, MDL-14):
// the declaration from the owner's resource, the namespace and the platform.
//
// Render builds the declaration of ep. namespaceLabels are the labels of
// ep's namespace; allowed is the platform's feature allow-list. It refuses
// with NoRoutingKey when the namespace has no non-empty routing key label
// (no pool is rendered, D-DEP-08), and with InvalidDeclaration when the
// declaration would break a rule pool-link's reader enforces: a blank model
// name, no generation, a weight outside 0 to 100, or more than
// MaxDeclarationBytes; or a session header Pylon would refuse. Its generation is CreationGeneration; the operator
// renders with RenderAt and NextGeneration.
func Render(ep *pylonv1alpha1.InferenceEndpoint, namespaceLabels map[string]string, allowed []string) (*Rendered, *Refusal) {
	generation, err := CreationGeneration(ep)
	if err != nil {
		generation = 0
	}
	return RenderAt(ep, namespaceLabels, allowed, generation)
}

// RenderAt is Render with the declaration's generation given, as
// NextGeneration computes it. A generation below 1 refuses the declaration
// as InvalidDeclaration: the endpoint has no creation time.
func RenderAt(ep *pylonv1alpha1.InferenceEndpoint, namespaceLabels map[string]string, allowed []string, generation int64) (*Rendered, *Refusal) {
	routingKey, ok := namespaceLabels[RoutingKeyLabel]
	if !ok || routingKey == "" {
		return nil, &Refusal{
			Reason: pylonv1alpha1.L2AcceptedReasonNoRoutingKey,
			Message: fmt.Sprintf("Namespace %q has no %s label, so the pool has no routing key; the platform sets it, and no pool is rendered until it does",
				ep.Namespace, RoutingKeyLabel),
		}
	}
	invalid := func(format string, args ...any) (*Rendered, *Refusal) {
		return nil, &Refusal{Reason: pylonv1alpha1.L2AcceptedReasonInvalidDeclaration, Message: fmt.Sprintf(format, args...)}
	}
	if strings.TrimSpace(ep.Spec.ModelName) == "" {
		return invalid("spec.modelName is blank; a pool declaration needs a model name")
	}
	if generation < 1 {
		return invalid("InferenceEndpoint %s/%s has no creation time", ep.Namespace, ep.Name)
	}
	var requested []string
	var weight *int32
	if ep.Spec.L2 != nil {
		// D-PXY-08 (SRD PXY-14): checked here, rendered into the pod by the
		// transport package.
		if _, err := SessionHeader(ep.Spec.L2.SessionHeader); err != nil {
			return invalid("spec.l2.sessionHeader: %v", err)
		}
		requested = ep.Spec.L2.Features
		if w := ep.Spec.L2.Weight; w != nil {
			if *w < 0 || *w > 100 {
				return invalid("spec.l2.weight %d is outside 0 to 100", *w)
			}
			weight = new(int32)
			*weight = *w
		}
	}
	enabled, dropped := Features(requested, allowed)
	d := Declaration{
		BackendKind: BackendKind,
		Features:    enabled,
		RoutingKey:  routingKey,
		Models:      []Model{{Name: ep.Spec.ModelName}},
		Weight:      weight,
		Generation:  generation,
	}
	text, err := Marshal(d)
	if err != nil {
		return invalid("encoding pool.json: %v", err)
	}
	if len(text) > MaxDeclarationBytes {
		return invalid("pool.json would be %d bytes, more than the %d a declaration may have", len(text), MaxDeclarationBytes)
	}
	return &Rendered{Declaration: d, JSON: text, Dropped: dropped}, nil
}

// Marshal encodes d as pool.json: one JSON object and a newline, without
// HTML escaping, so a model name reads as written.
func Marshal(d Declaration) (string, error) {
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(d); err != nil {
		return "", err
	}
	return b.String(), nil
}
