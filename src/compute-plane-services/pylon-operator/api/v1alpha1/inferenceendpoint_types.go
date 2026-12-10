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

package v1alpha1

import (
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// InferenceAPIFormatType names the inference API surface a backend serves.
// +kubebuilder:validation:Enum=chat
type InferenceAPIFormatType string

const (
	// InferenceAPIFormatChat is POST /v1/chat/completions with the model
	// listing at GET /v1/models.
	InferenceAPIFormatChat InferenceAPIFormatType = "chat"
)

// InferenceAPIFormat describes the inference API the backend serves.
type InferenceAPIFormat struct {
	// Type selects the API surface. chat is the only value in v1alpha1.
	// +required
	Type InferenceAPIFormatType `json:"type"`
}

// ServiceReference names the ClusterIP Service in the endpoint's namespace
// that serves the inference API.
type ServiceReference struct {
	// Name of the Service in the same namespace as the InferenceEndpoint.
	// +kubebuilder:validation:MinLength=1
	// +required
	Name string `json:"name"`

	// Port is the Service port that serves the inference API.
	// +kubebuilder:validation:Minimum=1
	// +kubebuilder:validation:Maximum=65535
	// +required
	Port int32 `json:"port"`
}

// HealthCheck describes the backend health endpoint.
type HealthCheck struct {
	// Path is the HTTP path probed on service.port, for example
	// /v1/health/ready. Pylon and the router probe the same path.
	// The path may not contain a comma: the pool relay takes the health paths
	// as a comma-separated list (L2_RELAY_ENGINE_HEALTH_PATHS).
	// +kubebuilder:validation:Pattern=`^/[^,]*$`
	// +required
	Path string `json:"path"`
}

// GPUSpec carries an explicit GPU type for status.gpu.
type GPUSpec struct {
	// Product is the GPU product name reported in status.gpu, for example
	// NVIDIA-GB10. When empty, the operator derives it from the
	// nvidia.com/gpu.product label of the nodes behind the Service.
	// +optional
	Product string `json:"product,omitempty"`
}

// InferenceEndpointSpec is the desired state of an InferenceEndpoint.
type InferenceEndpointSpec struct {
	// ModelName is the exact string clients send in the OpenAI model field.
	// +kubebuilder:validation:MinLength=1
	// +required
	ModelName string `json:"modelName"`

	// InferenceAPIFormat selects the inference API surface.
	// +required
	InferenceAPIFormat InferenceAPIFormat `json:"inferenceAPIFormat"`

	// Service is the Service that fronts the backend.
	// +required
	Service ServiceReference `json:"service"`

	// Health is the backend health endpoint, served on service.port.
	// +required
	Health HealthCheck `json:"health"`

	// MaxEngineConcurrency is a concurrency hint for Pylon's queue estimate.
	// +kubebuilder:validation:Minimum=1
	// +optional
	MaxEngineConcurrency *int32 `json:"maxEngineConcurrency,omitempty"`

	// GPU optionally overrides the GPU type derived from node labels.
	// +optional
	GPU *GPUSpec `json:"gpu,omitempty"`

	// L2 is the owner's L2 tuning of this endpoint's pool. Every
	// InferenceEndpoint is an L2 pool of backend kind openai_http, so the
	// section is optional and only tunes it.
	// +optional
	L2 *L2Spec `json:"l2,omitempty"`
}

// L2Spec is what a model owner may tune in the endpoint's L2 pool
// declaration.
//
// D-DEP-08 (SRD MDL-12, MDL-13), D-PXY-08 (SRD PXY-14): the owner writes only
// features, weight and the session header its backend expects. The operator
// supplies everything else in the declaration and the pod: the
// identity, token, discovery seed, CA, routing key (from the namespace label
// l2.nvidia.com/routing-key), generation, desired state, supported features
// and component versions. The schema has no field for any of them, so the
// API server prunes such a field, and refuses it under strict field
// validation (the kubectl default).
type L2Spec struct {
	// Features lists the L2 optimization features to turn on, by their
	// pool-link names, for example kv_aware_selection. The pool announces a
	// feature only when the backend kind supports it and the platform allows
	// it as well; L2Accepted names every requested feature that is dropped.
	// +kubebuilder:validation:MaxItems=16
	// +kubebuilder:validation:items:Pattern=`^[a-z][a-z0-9_]{0,62}$`
	// +listType=set
	// +optional
	Features []string `json:"features,omitempty"`

	// Weight is the pool's traffic weight in percent, 0 to 100, for a gradual
	// ramp. Unset means Stargate's default, 100.
	// +kubebuilder:validation:Minimum=0
	// +kubebuilder:validation:Maximum=100
	// +optional
	Weight *int32 `json:"weight,omitempty"`

	// SessionHeader is the HTTP header in which Pylon hands the session key
	// to the backend's own router (SDD D-PXY-08; the SDD calls the field
	// session_header). Pylon never picks an engine replica: with a header set
	// it adds the caller's session key (or Stargate's conversation key) in
	// it, for a router that routes by session (vLLM production-stack's
	// session router, Dynamo's x-dynamo-session-id); a router that works from
	// the request body needs none. Unset means no header is added. The
	// operator passes it to Pylon as PYLON_L2_SESSION_HEADER, so changing it
	// rolls the transport pods. A name Pylon refuses (an internal x-stargate-*
	// header, a hop-by-hop header, a credential or a header the tunnel
	// contract uses) makes L2Accepted False with reason InvalidDeclaration.
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=128
	// +kubebuilder:validation:Pattern=`^[A-Za-z0-9][A-Za-z0-9._-]*$`
	// +optional
	SessionHeader string `json:"sessionHeader,omitempty"`
}

// GPUSource records where status.gpu.product came from.
// +kubebuilder:validation:Enum=Spec;NodeLabels;Unknown
type GPUSource string

const (
	// GPUSourceSpec means spec.gpu.product was set.
	GPUSourceSpec GPUSource = "Spec"
	// GPUSourceNodeLabels means the product was derived from node labels.
	GPUSourceNodeLabels GPUSource = "NodeLabels"
	// GPUSourceUnknown means no endpoint has a node yet or no node carries
	// the nvidia.com/gpu.product label.
	GPUSourceUnknown GPUSource = "Unknown"
)

// GPUStatus is the effective GPU type of the endpoint. It is informational
// and never affects conditions.
type GPUStatus struct {
	// Product is the effective GPU product. Derived values from several
	// nodes are sorted and comma-joined.
	// +optional
	Product string `json:"product,omitempty"`

	// Source records where Product came from.
	// +optional
	Source GPUSource `json:"source,omitempty"`

	// NodeProducts lists the distinct nvidia.com/gpu.product label values of
	// the nodes behind the Service, sorted.
	// +listType=atomic
	// +optional
	NodeProducts []string `json:"nodeProducts,omitempty"`
}

// L2Status is the endpoint's L2 pool as the operator rendered it and as the
// relay pods report it.
type L2Status struct {
	// PoolID is the pool's identity at Stargate,
	// <clusterId>/<namespace>/<service account>, derived from the Pylon
	// pods' service account (the relay's token names it as the pool it
	// publishes for).
	// +optional
	PoolID string `json:"poolId,omitempty"`

	// RoutingKey is the routing key the declaration carries, from the
	// namespace label l2.nvidia.com/routing-key.
	// +optional
	RoutingKey string `json:"routingKey,omitempty"`

	// Generation is the generation the operator last declared, in Unix
	// milliseconds. The first declaration takes the current time, never
	// below the endpoint's creation time; a declaration after an in-place
	// withdrawal rises to the current time, at least one above the last.
	// It never goes down, and it is kept while the pool is withdrawn.
	// +optional
	Generation int64 `json:"generation,omitempty"`

	// WithdrawnAt is when the operator started withdrawing the pool in place,
	// in whole seconds: the declaration was refused (for example the
	// namespace lost its routing key label) while the endpoint lives. It
	// starts the bound after which the transport is scaled to zero, and
	// stands while removing pool.json keeps failing; a value from before
	// declaredAt belongs to an earlier withdrawal and is restarted. The next
	// declaration raises the generation and clears it.
	// +optional
	WithdrawnAt *metav1.Time `json:"withdrawnAt,omitempty"`

	// DeclaredAt is when the operator declared the current generation: the
	// pool's first declaration, or its declaration after a withdrawal, in
	// whole seconds. A tuning write (features, weight) does not move it. A
	// relay pod that has not applied the declaration three minutes
	// after it makes L2Routable False with reason DeclarationNotApplied.
	// +optional
	DeclaredAt *metav1.Time `json:"declaredAt,omitempty"`

	// FeedCertificate is true while the pods are rendered with their
	// accounting-feed settings (D-PXY-15): the Secret
	// pylon-<name>-l2-feed-tls existed at the operator's last read, or went
	// missing less than two minutes ago. A pool wired before is never left
	// with pods that wait for a Secret that is missing: once the Secret has been
	// missing for two minutes the pods are rendered without the feed (they
	// start and keep serving, degraded: the relay publishes no pool totals) and
	// roll again when the Secret exists. A pool never wired is refused
	// (L2Accepted False, reason FeedCertificateMissing) instead.
	// +optional
	FeedCertificate bool `json:"feedCertificate,omitempty"`

	// FeedCertificateMissingSince is when the operator first found the feed
	// certificate Secret missing, in whole seconds, while its pods were
	// rendered with the feed. It starts the two-minute grace; absent while the
	// Secret exists.
	// +optional
	FeedCertificateMissingSince *metav1.Time `json:"feedCertificateMissingSince,omitempty"`

	// Features are the features the declaration announces: supported by the
	// backend kind, allowed by the platform and requested in spec.l2.
	// +listType=atomic
	// +optional
	Features []string `json:"features,omitempty"`

	// Stargates is the largest number of Stargate replicas that count one
	// relay pod a member. The relay's metrics count Stargate replicas without
	// naming them, so replicas that count different relay pods are not told
	// apart: with both relay pods members of every replica it is the number
	// of replicas.
	// +optional
	Stargates int32 `json:"stargates"`

	// Replicas has one entry per relay pod, sorted by pod name.
	// +listType=map
	// +listMapKey=pod
	// +optional
	Replicas []L2ReplicaStatus `json:"replicas,omitempty"`
}

// L2ReplicaStatus is one relay pod's L2 membership, from its l2_relay_*
// metrics.
type L2ReplicaStatus struct {
	// Pod is the relay pod name.
	// +required
	Pod string `json:"pod"`

	// MemberOf is the number of Stargate replicas that count this relay pod
	// a member.
	// +optional
	MemberOf int32 `json:"memberOf"`

	// Stargates is the number of Stargate replicas this relay pod tracks
	// (joining, member, refusing or unresponsive).
	// +optional
	Stargates int32 `json:"stargates"`
}

// InferenceEndpointStatus is the observed state of an InferenceEndpoint.
type InferenceEndpointStatus struct {
	// ObservedGeneration is the metadata.generation this status reflects.
	// +optional
	ObservedGeneration int64 `json:"observedGeneration,omitempty"`

	// Conditions are Ready, L2Accepted, L2Routable and L2Coverage, the last
	// two read from the pool relay's metrics.
	// +listType=map
	// +listMapKey=type
	// +optional
	Conditions []metav1.Condition `json:"conditions,omitempty"`

	// GPU is the effective GPU type.
	// +optional
	GPU *GPUStatus `json:"gpu,omitempty"`

	// L2 is the endpoint's L2 pool.
	// +optional
	L2 *L2Status `json:"l2,omitempty"`
}

// InferenceEndpoint publishes a model served by a Service in this namespace
// to L2 as a pool of backend kind openai_http, with Pylon as its pool proxy.
// +kubebuilder:object:root=true
// +kubebuilder:subresource:status
// +kubebuilder:resource:scope=Namespaced
// +kubebuilder:printcolumn:name="Model",type=string,JSONPath=`.spec.modelName`
// +kubebuilder:printcolumn:name="GPU",type=string,JSONPath=`.status.gpu.product`
// +kubebuilder:printcolumn:name="Ready",type=string,JSONPath=`.status.conditions[?(@.type=="Ready")].status`
// +kubebuilder:printcolumn:name="Routable",type=string,JSONPath=`.status.conditions[?(@.type=="L2Routable")].status`
// +kubebuilder:printcolumn:name="Stargates",type=integer,JSONPath=`.status.l2.stargates`,description="Stargate replicas that count a relay pod a member"
// +kubebuilder:printcolumn:name="Age",type=date,JSONPath=`.metadata.creationTimestamp`
type InferenceEndpoint struct {
	metav1.TypeMeta   `json:",inline"`
	metav1.ObjectMeta `json:"metadata,omitempty"`

	// +required
	Spec InferenceEndpointSpec `json:"spec"`

	// +optional
	Status InferenceEndpointStatus `json:"status,omitempty"`
}

// InferenceEndpointList is a list of InferenceEndpoint.
// +kubebuilder:object:root=true
type InferenceEndpointList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitempty"`
	Items           []InferenceEndpoint `json:"items"`
}

func init() {
	SchemeBuilder.Register(&InferenceEndpoint{}, &InferenceEndpointList{})
}
