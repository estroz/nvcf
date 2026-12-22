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
	// rendered: the ServiceAccounts, the declaration ConfigMap, the feed
	// objects and the transport and relay Deployments are in place. Its
	// message names every requested feature that the pool does not announce.
	ConditionL2Accepted ConditionType = "L2Accepted"
	// ConditionL2Routable is True when at least one relay pod is a member of
	// at least one Stargate replica and at least one Pylon is connected to
	// the relay's feed and ready for the model, read from the relay pods'
	// l2_relay_stargate_replicas and l2_relay_proxies metrics (D-PRL-09:
	// announcement and membership are the relay's; D-DEP-12).
	ConditionL2Routable ConditionType = "L2Routable"
	// ConditionL2Coverage is True when one relay pod is a member of every
	// Stargate replica it tracks.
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
	// L2AcceptedReasonCABundleMissing: the L2 CA ConfigMap or the feed CA
	// ConfigMap is missing from the operator namespace or has no ca.crt key,
	// so the transport and relay Deployments are not created or updated.
	L2AcceptedReasonCABundleMissing L2AcceptedReason = "CABundleMissing"
	// L2AcceptedReasonFeedCertificateMissing: the Secret pylon-<name>-l2-feed-tls
	// (keys tls.crt and tls.key, a certificate for pylon-<name>.<namespace>.svc
	// from the feed CA) does not exist, and the pool was never wired. The
	// platform or cert-manager provides it; the operator never creates it.
	// Neither Deployment is created until it exists. For a pool already wired
	// L2Accepted stays True and its message names the Secret (the Pylons run
	// without their feed after a grace, see status.l2.feedCertificate), as in
	// the Dynamo operator.
	L2AcceptedReasonFeedCertificateMissing L2AcceptedReason = "FeedCertificateMissing"
	// L2AcceptedReasonWithdrawing: the endpoint is being deleted; pool.json
	// is removed and the operator waits for the pool to leave L2.
	L2AcceptedReasonWithdrawing L2AcceptedReason = "Withdrawing"
)

// L2RoutableReason is a reason for the L2Routable condition.
type L2RoutableReason string

const (
	// L2RoutableReasonMember: at least one relay pod is a member of at least
	// one Stargate replica, and at least one Pylon is connected to the
	// relay's feed and ready for the model (or the relay cannot tell, which
	// the message says: a relay from before the l2_relay_proxies series, or
	// Pylons rendered without their feed).
	L2RoutableReasonMember L2RoutableReason = "Member"
	// L2RoutableReasonProxyNotConnected: a relay pod is a member, but no
	// Pylon is connected to the relay's feed (none in its roster, or none
	// reachable), three minutes after the pool could start (Pending before).
	// Shared with the Dynamo operator.
	L2RoutableReasonProxyNotConnected L2RoutableReason = "ProxyNotConnected"
	// L2RoutableReasonModelNotReady: a relay pod is a member and Pylons are
	// connected to its feed, but none reports the model ready (or the
	// relay's pool-wide readiness says not ready), with the same grace as
	// ProxyNotConnected. Shared with the Dynamo operator. ProxyNotConnected
	// and ModelNotReady replace a True L2Routable only after the gap lasted
	// one minute.
	L2RoutableReasonModelNotReady L2RoutableReason = "ModelNotReady"
	// L2RoutableReasonPoolWithdrawnByStargate: a running relay pod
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
	// L2RoutableReasonNoReplicas: no relay pod runs, for example after an
	// image pull failure or a crash loop, so nothing announces the pool. The
	// Dynamo operator's reason for the same state (this replaces
	// TransportPodsNotRunning).
	L2RoutableReasonNoReplicas L2RoutableReason = "NoReplicas"
	// L2RoutableReasonProxyNotRunning: no running relay pod exports the
	// l2_relay_* series three minutes after the pool could start: the relay
	// container does not run pylon-relay (the Pylon image lacks it), or it
	// does not serve its metrics. The Dynamo operator's reason for the same
	// state, which it reports at once; this operator reads Pending for the
	// three minutes first (this replaces ProxyNotStarted).
	L2RoutableReasonProxyNotRunning L2RoutableReason = "ProxyNotRunning"
	// L2RoutableReasonPending: always status Unknown, never False: the relay
	// pods report no Stargate replica yet, or every one they track is still
	// joining, for at most three minutes from the later of the generation's
	// declaration and the earliest start of a running relay pod; the relay
	// pods have not exported their series yet (the same bound); the pool was
	// declared for the first time, or again, a moment ago and no read shows
	// a relay pod a member yet; or a relay pod has not applied the declared
	// generation yet.
	L2RoutableReasonPending L2RoutableReason = "Pending"
	// L2RoutableReasonDeclarationNotApplied: a relay pod has not applied
	// the declared generation (withdrawn at an earlier one, or started
	// without a declaration) three minutes after it was declared.
	L2RoutableReasonDeclarationNotApplied L2RoutableReason = "DeclarationNotApplied"
	// L2RoutableReasonNotMember: the relay pods track Stargate replicas, but
	// none counts one a member, for example because Stargate refused the
	// announcement; or Stargate refused the pool for a configuration reason;
	// or the relay pods have reported no Stargate replica for three minutes
	// (see Pending).
	L2RoutableReasonNotMember L2RoutableReason = "NotMember"
	// L2RoutableReasonMetricsUnavailable: status Unknown. No pod is known to
	// be a member, and the metrics of a running relay pod could not be
	// read for longer than the operator reuses a pod's last reading, so its
	// membership is unknown.
	L2RoutableReasonMetricsUnavailable L2RoutableReason = "MetricsUnavailable"
)

// L2CoverageReason is a reason for the L2Coverage condition.
type L2CoverageReason string

const (
	// L2CoverageReasonAllStargates: one relay pod is a member of every
	// Stargate replica it tracks (and of every listed replica).
	L2CoverageReasonAllStargates L2CoverageReason = "AllStargates"
	// L2CoverageReasonPartial: no relay pod is a member of every Stargate
	// replica it tracks.
	L2CoverageReasonPartial L2CoverageReason = "Partial"
	// L2CoverageReasonNotRoutable: L2Routable is False. With NotAccepted it
	// stays while the pool is withdrawn in place and after.
	L2CoverageReasonNotRoutable L2CoverageReason = "NotRoutable"
	// L2CoverageReasonPending: status Unknown, L2Routable is Unknown with
	// reason Pending.
	L2CoverageReasonPending L2CoverageReason = "Pending"
	// L2CoverageReasonMetricsUnavailable: status Unknown. A relay pod
	// whose metrics cannot be read may be the member a Stargate replica
	// lacks, or L2Routable is Unknown.
	L2CoverageReasonMetricsUnavailable L2CoverageReason = "MetricsUnavailable"
)
