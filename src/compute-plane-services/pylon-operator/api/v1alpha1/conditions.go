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

// ConditionType names a condition in InferenceEndpoint status.
type ConditionType string

const (
	// ConditionReady is True when the Service has ready endpoints and answers
	// health.path on service.port with the expected model.
	ConditionReady ConditionType = "Ready"

	// D-DEP-12 (SRD MDL-16, MDL-02, OBS-11): the three L2 conditions on the
	// owner's resource.

	// ConditionL2Accepted is True when the pool declaration is valid and
	// rendered: the ServiceAccount, the declaration ConfigMap and the
	// transport Deployment are in place. Its message names every requested
	// feature that the pool does not announce.
	ConditionL2Accepted ConditionType = "L2Accepted"
	// ConditionL2Routable is True when at least one transport pod is a member
	// of at least one Stargate replica, read from Pylon's
	// pylon_l2_stargate_member metric.
	ConditionL2Routable ConditionType = "L2Routable"
	// ConditionL2Coverage is True when every Stargate replica the transport
	// pods report counts at least one of them a member.
	ConditionL2Coverage ConditionType = "L2Coverage"
)

// ConditionTypes lists every condition the operator writes, in display order.
func ConditionTypes() []ConditionType {
	return []ConditionType{ConditionReady, ConditionL2Accepted, ConditionL2Routable, ConditionL2Coverage}
}

// ReadyReason is a reason for the Ready condition.
type ReadyReason string

const (
	// ReadyReasonHealthProbeSucceeded: the Service has ready endpoints, the
	// health probe returned 2xx and the model listing, when parseable,
	// contains spec.modelName.
	ReadyReasonHealthProbeSucceeded ReadyReason = "HealthProbeSucceeded"
	// ReadyReasonServiceNotFound: spec.service.name does not exist.
	ReadyReasonServiceNotFound ReadyReason = "ServiceNotFound"
	// ReadyReasonNoReadyEndpoints: the Service has no ready endpoint.
	ReadyReasonNoReadyEndpoints ReadyReason = "NoReadyEndpoints"
	// ReadyReasonHealthProbeFailed: the health probe failed, timed out or
	// returned a non-2xx status.
	ReadyReasonHealthProbeFailed ReadyReason = "HealthProbeFailed"
	// ReadyReasonModelNameMismatch: the backend's model listing does not
	// contain spec.modelName.
	ReadyReasonModelNameMismatch ReadyReason = "ModelNameMismatch"
)

// ReadyFailureReasons lists every reason that sets Ready to False.
func ReadyFailureReasons() []ReadyReason {
	return []ReadyReason{
		ReadyReasonServiceNotFound,
		ReadyReasonNoReadyEndpoints,
		ReadyReasonHealthProbeFailed,
		ReadyReasonModelNameMismatch,
	}
}

// L2AcceptedReason is a reason for the L2Accepted condition.
type L2AcceptedReason string

const (
	// L2AcceptedReasonAccepted: the declaration is rendered and announces
	// every requested feature.
	L2AcceptedReasonAccepted L2AcceptedReason = "Accepted"
	// L2AcceptedReasonFeaturesDropped: the declaration is rendered, but a
	// requested feature is not supported by the backend kind, not allowed by
	// the platform or not a known feature; the message names each one.
	L2AcceptedReasonFeaturesDropped L2AcceptedReason = "FeaturesDropped"
	// L2AcceptedReasonNoRoutingKey: the namespace has no
	// l2.nvidia.com/routing-key label, or an empty one. No pool is rendered
	// and an existing transport is scaled to zero.
	L2AcceptedReasonNoRoutingKey L2AcceptedReason = "NoRoutingKey"
	// L2AcceptedReasonInvalidDeclaration: the declaration would break a rule
	// of the pool-link declaration format. No pool is rendered.
	L2AcceptedReasonInvalidDeclaration L2AcceptedReason = "InvalidDeclaration"
	// L2AcceptedReasonObjectConflict: an object the pool needs exists under
	// the same name but is not the operator's.
	L2AcceptedReasonObjectConflict L2AcceptedReason = "ObjectConflict"
	// L2AcceptedReasonCABundleMissing: the L2 CA ConfigMap is missing from
	// the operator namespace or has no ca.crt key, so the transport
	// Deployment is not created or updated.
	L2AcceptedReasonCABundleMissing L2AcceptedReason = "CABundleMissing"
	// L2AcceptedReasonWithdrawing: the endpoint is being deleted; pool.json
	// is removed and the operator waits for the pool to leave L2.
	L2AcceptedReasonWithdrawing L2AcceptedReason = "Withdrawing"
)

// L2RoutableReason is a reason for the L2Routable condition.
type L2RoutableReason string

const (
	// L2RoutableReasonMember: at least one transport pod is a member of at
	// least one Stargate replica.
	L2RoutableReasonMember L2RoutableReason = "Member"
	// L2RoutableReasonPoolWithdrawnByStargate: a running transport pod
	// withdrew the pool because a Stargate replica refused the declared
	// generation as withdrawn (it holds a withdrawal of it). No pod rejoins
	// until a higher generation is declared; the operator reports it and
	// does not raise the generation on its own.
	L2RoutableReasonPoolWithdrawnByStargate L2RoutableReason = "PoolWithdrawnByStargate"
	// L2RoutableReasonNotAccepted: L2Accepted is False: the declaration is
	// refused, so no pool runs. It stays while the pool is withdrawn in place
	// and after, whatever the pods still report, and the condition is never
	// removed.
	L2RoutableReasonNotAccepted L2RoutableReason = "NotAccepted"
	// L2RoutableReasonScaledToZero: the transport is scaled to zero because
	// of a model name mismatch. NotAccepted ranks above it.
	L2RoutableReasonScaledToZero L2RoutableReason = "ScaledToZero"
	// L2RoutableReasonTransportPodsNotRunning: no transport pod runs.
	L2RoutableReasonTransportPodsNotRunning L2RoutableReason = "TransportPodsNotRunning"
	// L2RoutableReasonWaitingForUpstream: Ready is False and no pod is a
	// member: Pylon waits for the backend before it joins L2. It starts its
	// pool proxy only once the backend answers its health check, so its pods
	// may export no L2 metrics yet.
	L2RoutableReasonWaitingForUpstream L2RoutableReason = "WaitingForUpstream"
	// L2RoutableReasonProxyNotStarted: Ready is True, but no transport pod
	// has started its pool proxy (they export no L2 metrics) three minutes
	// after the pool could start: Pylon does not reach the backend from the
	// transport pods although the operator does.
	L2RoutableReasonProxyNotStarted L2RoutableReason = "ProxyNotStarted"
	// L2RoutableReasonPending: always status Unknown, never False: Ready is
	// True but Pylon has not started its pool proxy yet; the pods' proxies
	// report no Stargate replica yet, or every one they track is still
	// joining; each for at most three minutes from the latest of the
	// generation's declaration and the earliest start of a running transport
	// pod (of its pool proxy, once seen starting) and, before any proxy runs,
	// Ready becoming True; the pool was declared for the first time,
	// or again, a moment ago and no read shows a transport pod a member yet;
	// or a pod has not applied the declared generation yet.
	L2RoutableReasonPending L2RoutableReason = "Pending"
	// L2RoutableReasonDeclarationNotApplied: a transport pod has not applied
	// the declared generation (withdrawn at an earlier one, or started
	// without a declaration) three minutes after it was declared.
	L2RoutableReasonDeclarationNotApplied L2RoutableReason = "DeclarationNotApplied"
	// L2RoutableReasonNotMember: the transport pods report Stargate replicas,
	// but none counts a pod a member, for example because Stargate refused
	// the announcement; or Stargate refused the pool for a configuration
	// reason; or the pods' proxies have reported no Stargate replica for
	// three minutes (see Pending).
	L2RoutableReasonNotMember L2RoutableReason = "NotMember"
	// L2RoutableReasonMetricsUnavailable: status Unknown. No pod is known to
	// be a member, and the metrics of a running transport pod could not be
	// read for longer than the operator reuses a pod's last reading, so its
	// membership is unknown.
	L2RoutableReasonMetricsUnavailable L2RoutableReason = "MetricsUnavailable"
)

// L2CoverageReason is a reason for the L2Coverage condition.
type L2CoverageReason string

const (
	// L2CoverageReasonAllStargates: every Stargate replica the transport
	// pods report counts at least one of them a member.
	L2CoverageReasonAllStargates L2CoverageReason = "AllStargates"
	// L2CoverageReasonPartial: some reported Stargate replica counts no
	// transport pod a member.
	L2CoverageReasonPartial L2CoverageReason = "Partial"
	// L2CoverageReasonNotRoutable: L2Routable is False. With NotAccepted it
	// stays while the pool is withdrawn in place and after.
	L2CoverageReasonNotRoutable L2CoverageReason = "NotRoutable"
	// L2CoverageReasonPending: status Unknown, L2Routable is Unknown with
	// reason Pending.
	L2CoverageReasonPending L2CoverageReason = "Pending"
	// L2CoverageReasonMetricsUnavailable: status Unknown. A transport pod
	// whose metrics cannot be read may be the member a Stargate replica
	// lacks, or L2Routable is Unknown.
	L2CoverageReasonMetricsUnavailable L2CoverageReason = "MetricsUnavailable"
)
