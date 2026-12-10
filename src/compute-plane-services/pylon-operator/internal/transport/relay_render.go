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

package transport

import (
	"crypto/sha256"
	"encoding/hex"
	"path"
	"strconv"
	"strings"

	"k8s.io/apimachinery/pkg/api/resource"
	"k8s.io/apimachinery/pkg/util/intstr"
	"k8s.io/utils/ptr"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	pylonv1alpha1 "github.com/NVIDIA/nvcf/src/compute-plane-services/pylon-operator/api/v1alpha1"
	"github.com/NVIDIA/nvcf/src/compute-plane-services/pylon-operator/internal/config"
	"github.com/NVIDIA/nvcf/src/compute-plane-services/pylon-operator/internal/l2"
)

// This file renders the pool's separate relay (SDD 3.6, D-PRL-09; SDD 5,
// D-DEP-09 applying D-DEP-10) and the Pylons' side of the accounting feed
// (D-PXY-15): the objects around Pylon that the relay and the TokenReview
// check need. Every name below is the relay's contract
// (`crates/pylon-relay/src/lib.rs`, "Deployment: what the pylon-operator
// renders"; src/libraries/rust/stargate/docs/pylon-relay.md). The functions
// are pure: they take the endpoint and the platform configuration and return
// objects, and never read the cluster. Writing them is relay.go.

const (
	// RelayCommand is the relay binary every relay container runs. It is built
	// into the Pylon image (`cargo build --release -p pylon-relay`).
	RelayCommand = "pylon-relay"
	// RelayContainerName is the relay container.
	RelayContainerName = "pylon-relay"
	// RelayReplicas is the number of relay replicas: active-active, no leader
	// election, so a rollout or a node loss leaves one replica serving.
	RelayReplicas int32 = 2
	// RelayHTTPPort is the relay's only listener: /health (readiness, sticky
	// once the relay read a declaration and is a member of a Stargate replica),
	// /live and /metrics (l2_relay_*, which the membership observer reads).
	RelayHTTPPort int32 = 8080
	// RelayHTTPPortName names RelayHTTPPort in the pod spec.
	RelayHTTPPortName = "http"
	// RelayMetricsPath is the relay's metrics path on RelayHTTPPort.
	RelayMetricsPath = "/metrics"
	// RelayNameLabelValue is the NameLabel value of the relay pods. It differs
	// from NameLabelValue, so no selector of the Pylon pods (the Deployment's,
	// the Service's, the NetworkPolicy's) takes a relay pod for a Pylon.
	RelayNameLabelValue = "pylon-relay"

	// FeedTokenAudience is the audience of the relay's feed token, which every
	// Pylon validates with the TokenReview API (D-PXY-15, D-SEC-03).
	FeedTokenAudience = "l2-feed"
	// FeedCAMountPath is where the feed CA ConfigMap is mounted in the relay.
	FeedCAMountPath = "/etc/pylon/l2-feed-ca"
	// RelayTokenMountPath is where the relay's two projected tokens are
	// mounted.
	RelayTokenMountPath = "/var/run/secrets/l2-relay"
	// RelayStargateTokenFile and RelayFeedTokenFile are the tokens' file names
	// under RelayTokenMountPath.
	RelayStargateTokenFile = "stargate-token"
	// RelayFeedTokenFile is the feed token's file name.
	RelayFeedTokenFile = "feed-token"

	// AuthDelegatorClusterRole is the ClusterRole that grants TokenReview and
	// SubjectAccessReview.
	AuthDelegatorClusterRole = "system:auth-delegator"

	// Annotations on the ClusterRoleBinding, which cannot carry an owner
	// reference: which InferenceEndpoint it belongs to (annotations, not labels:
	// an endpoint name may be longer than a label value may be).
	// AnnotationOwnerUID is that endpoint's UID, so a binding left by an
	// earlier endpoint of the same name is replaced, never adopted silently.
	AnnotationOwnerName = "l2.nvidia.com/owner-name"
	// AnnotationOwnerNamespace is the owning endpoint's namespace.
	AnnotationOwnerNamespace = "l2.nvidia.com/owner-namespace"
	// AnnotationOwnerUID is the owning endpoint's UID.
	AnnotationOwnerUID = "l2.nvidia.com/owner-uid"

	relayDeclarationSuffix = "-l2-relay"
	feedCertSuffix         = "-l2-feed-tls"
	feedPolicySuffix       = "-l2-feed"
	feedBindingPrefix      = "pylon-l2-feed-"
	relayTerminationGrace  = int64(30)
	feedCAVolume           = "l2-feed-ca"
	relayTokenVolume       = "l2-relay-tokens"
)

// Relay environment (pylon-relay src/config.rs). The names are the Dynamo
// relay's, so both operators render the shared settings alike.
const (
	EnvRelayDeclaration      = "L2_RELAY_DECLARATION"
	EnvRelaySeed             = "L2_RELAY_SEED"
	EnvRelayStargate         = "L2_RELAY_STARGATE"
	EnvRelayStargateName     = "L2_RELAY_STARGATE_SERVER_NAME"
	EnvRelayStargateCA       = "L2_RELAY_STARGATE_CA"
	EnvRelayStargateInsecure = "L2_RELAY_STARGATE_INSECURE"
	EnvRelayStargateToken    = "L2_RELAY_STARGATE_TOKEN"
	EnvRelayFeedToken        = "L2_RELAY_FEED_TOKEN"
	EnvRelayFeedCA           = "L2_RELAY_FEED_CA"
	EnvRelayFeedInsecure     = "L2_RELAY_FEED_INSECURE"
	EnvRelayProxyService     = "L2_RELAY_PROXY_SERVICE"
	EnvRelayFeedPort         = "L2_RELAY_FEED_PORT"
	EnvRelayEngineURL        = "L2_RELAY_ENGINE_URL"
	EnvRelayEngineHealth     = "L2_RELAY_ENGINE_HEALTH_PATHS"
	EnvRelayProduction       = "L2_RELAY_PRODUCTION_CONFIG_CHECK"
	EnvPodNamespace          = "POD_NAMESPACE"
)

// D-DEP-10 (SRD MDL-01, MDL-14, PSA-08): the relay's identity, its own, with
// only the publish right at Stargate.
//
// RelayName is the relay's Deployment, ServiceAccount, Role and RoleBinding:
// pylon-<endpoint name>-l2-relay. The ServiceAccount is the identity Stargate's
// issuer registry maps to the pool (publishes_for: pylon-<endpoint name>) with
// the publish right only; the Pylons' account keeps serve only.
func RelayName(ep *pylonv1alpha1.InferenceEndpoint) string {
	return DeploymentName(ep) + relayDeclarationSuffix
}

// RelayAccount is the relay's identity as every Pylon's feed checks it:
// <namespace>/pylon-<endpoint name>-l2-relay (PYLON_L2_FEED_RELAY_ACCOUNT).
func RelayAccount(ep *pylonv1alpha1.InferenceEndpoint) string {
	return ep.Namespace + "/" + RelayName(ep)
}

// ServiceName is the Pylon Service pylon-<endpoint name>: it selects the Pylon
// pods and lists the feed port, so its EndpointSlices are the relay's roster
// of expected Pylons, and its DNS name (<name>.<namespace>.svc) is the name on
// the feed certificate (D-PXY-15).
func ServiceName(ep *pylonv1alpha1.InferenceEndpoint) string {
	return DeploymentName(ep)
}

// FeedCertificateSecretName is the Secret pylon-<endpoint name>-l2-feed-tls that
// holds the Pylons' feed certificate (tls.crt, tls.key), a certificate for the
// Pylon Service's DNS name issued by the feed CA. It is a prerequisite the
// platform or cert-manager provides: the operator has no cert-manager
// dependency and never creates it (it reads only its metadata, to see that it
// exists).
func FeedCertificateSecretName(ep *pylonv1alpha1.InferenceEndpoint) string {
	return DeploymentName(ep) + feedCertSuffix
}

// FeedCertificateSecretSuffix ends the name of every feed certificate Secret.
const FeedCertificateSecretSuffix = feedCertSuffix

// FeedNetworkPolicyName is the NetworkPolicy pylon-<endpoint name>-l2-feed that
// limits the feed port to the relay pods.
func FeedNetworkPolicyName(ep *pylonv1alpha1.InferenceEndpoint) string {
	return DeploymentName(ep) + feedPolicySuffix
}

// FeedClusterRoleBindingName is the ClusterRoleBinding that grants the Pylons'
// ServiceAccount TokenReview: pylon-l2-feed-<hash>, the hash being of
// <namespace>/<endpoint name> (a join of the two names is ambiguous across
// namespaces, and an endpoint name may be long). It is cluster-scoped, so it
// carries no owner reference; the finalizer flow deletes it (D-DEP-13).
func FeedClusterRoleBindingName(ep *pylonv1alpha1.InferenceEndpoint) string {
	sum := sha256.Sum256([]byte(ep.Namespace + "/" + ep.Name))
	return feedBindingPrefix + hex.EncodeToString(sum[:10])
}

// RelayPodLabels are the labels of the relay pods of ep, the relay
// Deployment's selector, the feed NetworkPolicy's source and what the
// membership observer lists. They deliberately differ from PodLabels in the
// name, so no Pylon selector takes a relay pod for a Pylon.
func RelayPodLabels(ep *pylonv1alpha1.InferenceEndpoint) map[string]string {
	labels := PodLabels(ep)
	labels[NameLabel] = RelayNameLabelValue
	return labels
}

// relayObjectLabels are the labels of every object of the relay and the
// feed's access control.
func relayObjectLabels(ep *pylonv1alpha1.InferenceEndpoint) map[string]string {
	l := RelayPodLabels(ep)
	l[config.ManagedByLabel] = config.ManagedBy
	return l
}

// relayMeta is the metadata of an object the endpoint controls, named name,
// with the relay's labels.
func relayMeta(ep *pylonv1alpha1.InferenceEndpoint, name string) metav1.ObjectMeta {
	m := objectMeta(ep, name)
	m.Labels = relayObjectLabels(ep)
	return m
}

// RelayServiceAccount renders the relay's ServiceAccount. Its API token is
// mounted: the relay watches the Pylon Service's EndpointSlices.
func RelayServiceAccount(ep *pylonv1alpha1.InferenceEndpoint) *corev1.ServiceAccount {
	return &corev1.ServiceAccount{
		ObjectMeta:                   relayMeta(ep, RelayName(ep)),
		AutomountServiceAccountToken: ptr.To(true),
	}
}

// D-PXY-15 (SRD PXY-07, PRL-07): the Pylon Service is the relay's roster.
//
// Service renders the Service pylon-<endpoint name>: it selects the Pylon pods
// and lists FeedPort/UDP only. Pylon reaches Stargate through its tunnel and
// takes no inbound request, so the Service carries no request traffic; it
// exists for its EndpointSlices (the relay's expected roster, which carry each
// pod's UID as targetRef.uid) and its DNS name (the feed certificate's name).
func Service(ep *pylonv1alpha1.InferenceEndpoint) *corev1.Service {
	return &corev1.Service{
		ObjectMeta: objectMeta(ep, ServiceName(ep)),
		Spec: corev1.ServiceSpec{
			Type:     corev1.ServiceTypeClusterIP,
			Selector: PodLabels(ep),
			Ports: []corev1.ServicePort{{
				Name:     FeedPortName,
				Protocol: corev1.ProtocolUDP,
				Port:     FeedPort,
				// A number, not the container port's name: a pod rendered without
				// the feed (see DeploymentWithFeed) has no such port, and a named
				// target would take it out of the relay's roster.
				TargetPort: intstr.FromInt32(FeedPort),
			}},
		},
	}
}

// D-DEP-10 (SRD MDL-14), D-PRL-09 (SRD PRL-01): exactly the read the relay
// makes in the endpoint's namespace, the Pylon Service's roster, and nothing
// else.
//
// RelayRole renders the Role pylon-<endpoint name>-l2-relay: get, list and
// watch on EndpointSlices.
func RelayRole(ep *pylonv1alpha1.InferenceEndpoint) *rbacv1.Role {
	return &rbacv1.Role{
		ObjectMeta: relayMeta(ep, RelayName(ep)),
		Rules: []rbacv1.PolicyRule{{
			APIGroups: []string{"discovery.k8s.io"},
			Resources: []string{"endpointslices"},
			Verbs:     []string{"get", "list", "watch"},
		}},
	}
}

// RelayRoleBinding renders the RoleBinding of the relay ServiceAccount to its
// Role.
func RelayRoleBinding(ep *pylonv1alpha1.InferenceEndpoint) *rbacv1.RoleBinding {
	return &rbacv1.RoleBinding{
		ObjectMeta: relayMeta(ep, RelayName(ep)),
		Subjects: []rbacv1.Subject{{
			Kind:      rbacv1.ServiceAccountKind,
			Name:      RelayName(ep),
			Namespace: ep.Namespace,
		}},
		RoleRef: rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: "Role", Name: RelayName(ep)},
	}
}

// D-PXY-15 (SRD PXY-07, PRL-10), D-SEC-03 (SRD PSA-02): every Pylon validates
// the relay's feed token with the TokenReview API, which needs this grant.
//
// FeedClusterRoleBinding renders the ClusterRoleBinding of the Pylons'
// ServiceAccount to system:auth-delegator. It is cluster-scoped, so it has no
// owner reference: it carries the endpoint's namespace, name and UID as
// annotations, and the finalizer flow deletes it (D-DEP-13).
func FeedClusterRoleBinding(ep *pylonv1alpha1.InferenceEndpoint) *rbacv1.ClusterRoleBinding {
	return &rbacv1.ClusterRoleBinding{
		ObjectMeta: metav1.ObjectMeta{
			Name:   FeedClusterRoleBindingName(ep),
			Labels: map[string]string{config.ManagedByLabel: config.ManagedBy},
			Annotations: map[string]string{
				AnnotationOwnerName:      ep.Name,
				AnnotationOwnerNamespace: ep.Namespace,
				AnnotationOwnerUID:       string(ep.UID),
			},
		},
		Subjects: []rbacv1.Subject{{
			Kind:      rbacv1.ServiceAccountKind,
			Name:      ServiceAccountName(ep),
			Namespace: ep.Namespace,
		}},
		RoleRef: rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: "ClusterRole", Name: AuthDelegatorClusterRole},
	}
}

// D-PXY-15 (SRD PXY-07, PRL-07), D-SEC-03 (SRD PSA-02): UDP 4434 reaches the
// Pylons only from the relay pods. Defence in depth: the feed's protection is
// TLS plus the TokenReview check of the relay's token.
//
// FeedNetworkPolicy renders the NetworkPolicy pylon-<endpoint name>-l2-feed on
// the Pylon pods, which the platform turns on with --l2-feed-network-policy
// (off by default). It has one ingress rule: UDP FeedPort from the relay pods.
// Design note: a NetworkPolicy that selects a pod isolates it for ingress, so
// every other ingress to the Pylon pods (the metrics and readiness port for
// the metrics scraper, anything else that reached them) must be allowed by
// the platform already, for example by another policy in the namespace. The
// operator renders no catch-all rule to compensate, since that would widen
// access in a namespace with a default-deny policy. Egress policies (the relay
// to the Pylons' feed port, to Stargate, the seed, the engine Service and the
// API server) are the platform's too.
func FeedNetworkPolicy(ep *pylonv1alpha1.InferenceEndpoint) *networkingv1.NetworkPolicy {
	udp := corev1.ProtocolUDP
	return &networkingv1.NetworkPolicy{
		ObjectMeta: relayMeta(ep, FeedNetworkPolicyName(ep)),
		Spec: networkingv1.NetworkPolicySpec{
			PodSelector: metav1.LabelSelector{MatchLabels: PodLabels(ep)},
			PolicyTypes: []networkingv1.PolicyType{networkingv1.PolicyTypeIngress},
			Ingress: []networkingv1.NetworkPolicyIngressRule{{
				From:  []networkingv1.NetworkPolicyPeer{{PodSelector: &metav1.LabelSelector{MatchLabels: RelayPodLabels(ep)}}},
				Ports: []networkingv1.NetworkPolicyPort{{Protocol: &udp, Port: ptr.To(intstr.FromInt32(FeedPort))}},
			}},
		},
	}
}

// downward is an environment variable from a pod field.
func downward(name, fieldPath string) corev1.EnvVar {
	return corev1.EnvVar{Name: name, ValueFrom: &corev1.EnvVarSource{
		FieldRef: &corev1.ObjectFieldSelector{APIVersion: "v1", FieldPath: fieldPath},
	}}
}

// RelayEnv is the relay's environment, in order. cfg gives the platform
// settings the Pylons dial with: the seed (or one fixed replica, which the
// relay takes as L2_RELAY_STARGATE), the trust in Stargate's certificates and
// the trust in the Pylons' feed certificates. The engine is the one the
// Pylons forward to (their --upstream-http-base-url), and its health path the
// endpoint's. The production configuration check follows the platform
// setting (config.L2Config.ProductionConfigCheck, on by default).
func RelayEnv(ep *pylonv1alpha1.InferenceEndpoint, cfg config.Config) []corev1.EnvVar {
	env := []corev1.EnvVar{{Name: EnvRelayDeclaration, Value: path.Join(DeclarationMountPath, l2.DeclarationKey)}}
	if cfg.L2.DiscoverySeed != "" {
		env = append(env, corev1.EnvVar{Name: EnvRelaySeed, Value: cfg.L2.DiscoverySeed})
	}
	for _, seed := range cfg.L2.PylonSeeds() {
		// config validation allows one fixed replica, HOST:PORT[=SERVER_NAME].
		addr, name, named := strings.Cut(seed, "=")
		env = append(env, corev1.EnvVar{Name: EnvRelayStargate, Value: addr})
		if named {
			env = append(env, corev1.EnvVar{Name: EnvRelayStargateName, Value: name})
		}
	}
	if cfg.L2.TLSInsecure {
		env = append(env, corev1.EnvVar{Name: EnvRelayStargateInsecure, Value: "true"})
	} else {
		env = append(env, corev1.EnvVar{Name: EnvRelayStargateCA, Value: path.Join(CAMountPath, CAKey)})
	}
	env = append(env,
		corev1.EnvVar{Name: EnvRelayStargateToken, Value: path.Join(RelayTokenMountPath, RelayStargateTokenFile)},
		corev1.EnvVar{Name: EnvRelayFeedToken, Value: path.Join(RelayTokenMountPath, RelayFeedTokenFile)},
	)
	if cfg.L2.FeedTLSInsecure {
		env = append(env, corev1.EnvVar{Name: EnvRelayFeedInsecure, Value: "true"})
	} else {
		env = append(env, corev1.EnvVar{Name: EnvRelayFeedCA, Value: path.Join(FeedCAMountPath, CAKey)})
	}
	env = append(env,
		corev1.EnvVar{Name: EnvRelayProxyService, Value: ServiceName(ep)},
		corev1.EnvVar{Name: EnvRelayFeedPort, Value: strconv.Itoa(int(FeedPort))},
		corev1.EnvVar{Name: EnvRelayEngineURL, Value: UpstreamURL(ep)},
		corev1.EnvVar{Name: EnvRelayEngineHealth, Value: ep.Spec.Health.Path},
	)
	if cfg.L2.ProductionConfigCheck {
		env = append(env, corev1.EnvVar{Name: EnvRelayProduction, Value: "true"})
	}
	return append(env,
		downward(EnvPodUID, "metadata.uid"),
		downward(EnvPodNamespace, "metadata.namespace"),
	)
}

// D-PRL-09 (SRD PRL-01, PRL-03, PRL-07, PRL-10, PSA-10), D-DEP-10 (SRD MDL-01,
// MDL-14, PSA-08), D-DEP-11 (SRD MDL-15): one relay Deployment per pool, two
// replicas, active-active.
//
// RelayDeployment renders the Deployment pylon-<endpoint name>-l2-relay:
// replicas replicas of the Pylon image running RelayCommand, RollingUpdate with
// maxUnavailable 0 and maxSurge 1, the environment RelayEnv, port
// RelayHTTPPort and its probes (readiness /health, liveness /live), the
// declaration ConfigMap as a directory without subPath (by name only, so a
// declaration change never restarts a relay), the L2 CA and the feed CA, and
// two projected ServiceAccount tokens: audience stargate (the publish right)
// and audience l2-feed. The relay keeps the default API token, which its
// roster watch uses. Like the transport, the template carries SpecHashAnnotation
// and replicas are not part of the hash.
func RelayDeployment(ep *pylonv1alpha1.InferenceEndpoint, cfg config.Config, replicas int32) *appsv1.Deployment {
	template := relayPodTemplate(ep, cfg)
	template.Annotations = map[string]string{SpecHashAnnotation: specHash(template)}
	return &appsv1.Deployment{
		ObjectMeta: relayMeta(ep, RelayName(ep)),
		Spec: appsv1.DeploymentSpec{
			Replicas: ptr.To(replicas),
			Selector: &metav1.LabelSelector{MatchLabels: RelayPodLabels(ep)},
			Strategy: appsv1.DeploymentStrategy{
				Type: appsv1.RollingUpdateDeploymentStrategyType,
				RollingUpdate: &appsv1.RollingUpdateDeployment{
					MaxUnavailable: ptr.To(intstr.FromInt32(0)),
					MaxSurge:       ptr.To(intstr.FromInt32(1)),
				},
			},
			Template: template,
		},
	}
}

func relayPodTemplate(ep *pylonv1alpha1.InferenceEndpoint, cfg config.Config) corev1.PodTemplateSpec {
	httpProbe := func(probePath string) corev1.ProbeHandler {
		return corev1.ProbeHandler{HTTPGet: &corev1.HTTPGetAction{Path: probePath, Port: intstr.FromString(RelayHTTPPortName)}}
	}
	mounts := []corev1.VolumeMount{
		// No subPath, as for the Pylons: a removed key removes the file, which
		// withdraws the pool (D-DEP-13).
		{Name: declarationVolume, MountPath: DeclarationMountPath, ReadOnly: true},
		{Name: relayTokenVolume, MountPath: RelayTokenMountPath, ReadOnly: true},
	}
	volumes := []corev1.Volume{
		{
			Name: declarationVolume,
			VolumeSource: corev1.VolumeSource{ConfigMap: &corev1.ConfigMapVolumeSource{
				LocalObjectReference: corev1.LocalObjectReference{Name: DeclarationConfigMapName(ep)},
				DefaultMode:          ptr.To(readOnlyFileMode),
			}},
		},
		{
			// D-SEC-03 (SRD PSA-02, PSA-06): two short-lived projected tokens:
			// the publish identity for Stargate and, separately, the identity
			// the Pylons' feed checks.
			Name: relayTokenVolume,
			VolumeSource: corev1.VolumeSource{Projected: &corev1.ProjectedVolumeSource{
				Sources: []corev1.VolumeProjection{
					{ServiceAccountToken: &corev1.ServiceAccountTokenProjection{
						Audience: l2.TokenAudience, ExpirationSeconds: ptr.To(TokenExpirationSeconds), Path: RelayStargateTokenFile,
					}},
					{ServiceAccountToken: &corev1.ServiceAccountTokenProjection{
						Audience: FeedTokenAudience, ExpirationSeconds: ptr.To(TokenExpirationSeconds), Path: RelayFeedTokenFile,
					}},
				},
			}},
		},
	}
	caVolumes := []struct{ volume, configMap, path string }{
		{caVolume, cfg.L2.CAConfigMap, CAMountPath},
		{feedCAVolume, cfg.L2.FeedCAConfigMap, FeedCAMountPath},
	}
	for _, ca := range caVolumes {
		if ca.configMap == "" {
			continue
		}
		mounts = append(mounts, corev1.VolumeMount{Name: ca.volume, MountPath: ca.path, ReadOnly: true})
		volumes = append(volumes, corev1.Volume{
			Name: ca.volume,
			VolumeSource: corev1.VolumeSource{ConfigMap: &corev1.ConfigMapVolumeSource{
				LocalObjectReference: corev1.LocalObjectReference{Name: ca.configMap},
				DefaultMode:          ptr.To(readOnlyFileMode),
			}},
		})
	}
	return corev1.PodTemplateSpec{
		ObjectMeta: metav1.ObjectMeta{Labels: relayObjectLabels(ep)},
		Spec: corev1.PodSpec{
			ServiceAccountName: RelayName(ep),
			// The relay's roster is an EndpointSlice watch: its API token is
			// mounted. No Service environment variables that could shadow the
			// L2_RELAY_* variables.
			AutomountServiceAccountToken:  ptr.To(true),
			EnableServiceLinks:            ptr.To(false),
			TerminationGracePeriodSeconds: ptr.To(relayTerminationGrace),
			SecurityContext: &corev1.PodSecurityContext{
				RunAsNonRoot:   ptr.To(true),
				RunAsUser:      ptr.To(transportUser),
				RunAsGroup:     ptr.To(transportUser),
				SeccompProfile: &corev1.SeccompProfile{Type: corev1.SeccompProfileTypeRuntimeDefault},
			},
			// Spread the replicas over nodes when the cluster can; never block a
			// small one.
			Affinity: &corev1.Affinity{PodAntiAffinity: &corev1.PodAntiAffinity{
				PreferredDuringSchedulingIgnoredDuringExecution: []corev1.WeightedPodAffinityTerm{{
					Weight: 100,
					PodAffinityTerm: corev1.PodAffinityTerm{
						LabelSelector: &metav1.LabelSelector{MatchLabels: RelayPodLabels(ep)},
						TopologyKey:   "kubernetes.io/hostname",
					},
				}},
			}},
			Containers: []corev1.Container{{
				Name:            RelayContainerName,
				Image:           cfg.PylonImage,
				ImagePullPolicy: corev1.PullPolicy(cfg.PylonImagePullPolicy),
				Command:         []string{RelayCommand},
				Env:             RelayEnv(ep, cfg),
				Ports:           []corev1.ContainerPort{{Name: RelayHTTPPortName, ContainerPort: RelayHTTPPort, Protocol: corev1.ProtocolTCP}},
				// Readiness turns true once a Stargate replica counted the relay
				// a member (sticky); liveness only says the process runs.
				ReadinessProbe: &corev1.Probe{ProbeHandler: httpProbe("/health"), PeriodSeconds: 5, TimeoutSeconds: 2, FailureThreshold: 3},
				LivenessProbe:  &corev1.Probe{ProbeHandler: httpProbe("/live"), InitialDelaySeconds: 5, PeriodSeconds: 10, TimeoutSeconds: 2, FailureThreshold: 3},
				Resources: corev1.ResourceRequirements{Requests: corev1.ResourceList{
					corev1.ResourceCPU:    resource.MustParse("100m"),
					corev1.ResourceMemory: resource.MustParse("128Mi"),
				}},
				SecurityContext: &corev1.SecurityContext{
					RunAsNonRoot:             ptr.To(true),
					ReadOnlyRootFilesystem:   ptr.To(true),
					AllowPrivilegeEscalation: ptr.To(false),
					Capabilities:             &corev1.Capabilities{Drop: []corev1.Capability{"ALL"}},
					SeccompProfile:           &corev1.SeccompProfile{Type: corev1.SeccompProfileTypeRuntimeDefault},
				},
				VolumeMounts: mounts,
			}},
			Volumes: volumes,
		},
	}
}
