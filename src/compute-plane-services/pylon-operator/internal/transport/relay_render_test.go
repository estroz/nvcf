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
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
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
)

func env(vars []corev1.EnvVar) map[string]string {
	out := map[string]string{}
	for _, v := range vars {
		out[v.Name] = v.Value
	}
	return out
}

func owner() []metav1.OwnerReference {
	return []metav1.OwnerReference{{
		APIVersion: "pylon.nvidia.com/v1alpha1", Kind: "InferenceEndpoint", Name: testName, UID: testUID,
		Controller: ptr.To(true), BlockOwnerDeletion: ptr.To(true),
	}}
}

var relayLabels = map[string]string{
	"app.kubernetes.io/name":       "pylon-relay",
	"app.kubernetes.io/managed-by": "pylon-operator",
	"pylon.nvidia.com/endpoint":    "llama",
}

// D-DEP-09 (SRD MDL-01, MDL-14, PSA-08), D-PRL-09 (SRD PRL-01): the names of
// the relay and of what surrounds Pylon.
func TestRelayNames(t *testing.T) {
	ep := endpoint()
	assert.Equal(t, "pylon-llama-l2-relay", RelayName(ep))
	assert.Equal(t, "models/pylon-llama-l2-relay", RelayAccount(ep), "PYLON_L2_FEED_RELAY_ACCOUNT")
	assert.Equal(t, "pylon-llama", ServiceName(ep), "the Service is the Pylons' DNS name on the feed certificate")
	assert.Equal(t, "pylon-llama-l2-feed-tls", FeedCertificateSecretName(ep))
	assert.Equal(t, "pylon-llama-l2-feed", FeedNetworkPolicyName(ep))
	assert.Equal(t, "pylon-l2-feed-models-pylon-llama", FeedClusterRoleBindingName(ep), "the namespace is in the cluster-scoped name")
	other := endpointNamed("other", testName, "u2")
	assert.NotEqual(t, FeedClusterRoleBindingName(ep), FeedClusterRoleBindingName(other), "same name, other namespace")
	// No Pylon selector may take a relay pod for a Pylon.
	assert.NotEqual(t, PodLabels(ep), RelayPodLabels(ep))
	for k, v := range PodLabels(ep) {
		if k == NameLabel {
			assert.NotEqual(t, v, RelayPodLabels(ep)[k])
		}
	}
}

// D-DEP-10 (SRD MDL-01, MDL-14), D-PRL-09 (SRD PRL-01), D-PXY-15 (SRD PXY-07):
// the whole relay Deployment, pinned.
func TestRelayDeploymentGolden(t *testing.T) {
	ep := endpoint()
	cfg := testConfig()
	cfg.PylonImagePullPolicy = "IfNotPresent"
	got := RelayDeployment(ep, cfg, 2)
	hash := got.Spec.Template.Annotations[SpecHashAnnotation]
	assert.Len(t, hash, 16)

	want := &appsv1.Deployment{
		ObjectMeta: metav1.ObjectMeta{Name: "pylon-llama-l2-relay", Namespace: testNamespace, Labels: relayLabels, OwnerReferences: owner()},
		Spec: appsv1.DeploymentSpec{
			Replicas: ptr.To[int32](2),
			Selector: &metav1.LabelSelector{MatchLabels: map[string]string{
				"app.kubernetes.io/name": "pylon-relay", "pylon.nvidia.com/endpoint": "llama",
			}},
			Strategy: appsv1.DeploymentStrategy{
				Type: appsv1.RollingUpdateDeploymentStrategyType,
				RollingUpdate: &appsv1.RollingUpdateDeployment{
					MaxUnavailable: ptr.To(intstr.FromInt32(0)),
					MaxSurge:       ptr.To(intstr.FromInt32(1)),
				},
			},
			Template: corev1.PodTemplateSpec{
				ObjectMeta: metav1.ObjectMeta{Labels: relayLabels, Annotations: map[string]string{SpecHashAnnotation: hash}},
				Spec: corev1.PodSpec{
					ServiceAccountName:            "pylon-llama-l2-relay",
					AutomountServiceAccountToken:  ptr.To(true),
					EnableServiceLinks:            ptr.To(false),
					TerminationGracePeriodSeconds: ptr.To[int64](30),
					SecurityContext: &corev1.PodSecurityContext{
						RunAsNonRoot:   ptr.To(true),
						RunAsUser:      ptr.To[int64](65532),
						RunAsGroup:     ptr.To[int64](65532),
						SeccompProfile: &corev1.SeccompProfile{Type: corev1.SeccompProfileTypeRuntimeDefault},
					},
					Affinity: &corev1.Affinity{PodAntiAffinity: &corev1.PodAntiAffinity{
						PreferredDuringSchedulingIgnoredDuringExecution: []corev1.WeightedPodAffinityTerm{{
							Weight: 100,
							PodAffinityTerm: corev1.PodAffinityTerm{
								LabelSelector: &metav1.LabelSelector{MatchLabels: map[string]string{
									"app.kubernetes.io/name": "pylon-relay", "pylon.nvidia.com/endpoint": "llama",
								}},
								TopologyKey: "kubernetes.io/hostname",
							},
						}},
					}},
					Containers: []corev1.Container{{
						Name:            "pylon-relay",
						Image:           testImage,
						ImagePullPolicy: corev1.PullIfNotPresent,
						Command:         []string{"pylon-relay"},
						Env: []corev1.EnvVar{
							{Name: "L2_RELAY_DECLARATION", Value: "/etc/pylon/l2/pool.json"},
							{Name: "L2_RELAY_SEED", Value: testSeed},
							{Name: "L2_RELAY_STARGATE_CA", Value: "/etc/pylon/l2-ca/ca.crt"},
							{Name: "L2_RELAY_STARGATE_TOKEN", Value: "/var/run/secrets/l2-relay/stargate-token"},
							{Name: "L2_RELAY_FEED_TOKEN", Value: "/var/run/secrets/l2-relay/feed-token"},
							{Name: "L2_RELAY_FEED_CA", Value: "/etc/pylon/l2-feed-ca/ca.crt"},
							{Name: "L2_RELAY_PROXY_SERVICE", Value: "pylon-llama"},
							{Name: "L2_RELAY_FEED_PORT", Value: "4434"},
							{Name: "L2_RELAY_ENGINE_URL", Value: "http://llama-nim.models.svc.cluster.local:8000"},
							{Name: "L2_RELAY_ENGINE_HEALTH_PATHS", Value: testHealthPath},
							{Name: "L2_RELAY_PRODUCTION_CONFIG_CHECK", Value: "true"},
							{Name: "POD_UID", ValueFrom: &corev1.EnvVarSource{FieldRef: &corev1.ObjectFieldSelector{APIVersion: "v1", FieldPath: "metadata.uid"}}},
							{Name: "POD_NAMESPACE", ValueFrom: &corev1.EnvVarSource{FieldRef: &corev1.ObjectFieldSelector{APIVersion: "v1", FieldPath: "metadata.namespace"}}},
						},
						Ports: []corev1.ContainerPort{{Name: "http", ContainerPort: 8080, Protocol: corev1.ProtocolTCP}},
						ReadinessProbe: &corev1.Probe{
							ProbeHandler:     corev1.ProbeHandler{HTTPGet: &corev1.HTTPGetAction{Path: "/health", Port: intstr.FromString("http")}},
							PeriodSeconds:    5,
							TimeoutSeconds:   2,
							FailureThreshold: 3,
						},
						LivenessProbe: &corev1.Probe{
							ProbeHandler:        corev1.ProbeHandler{HTTPGet: &corev1.HTTPGetAction{Path: "/live", Port: intstr.FromString("http")}},
							InitialDelaySeconds: 5,
							PeriodSeconds:       10,
							TimeoutSeconds:      2,
							FailureThreshold:    3,
						},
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
						VolumeMounts: []corev1.VolumeMount{
							{Name: "l2-declaration", MountPath: "/etc/pylon/l2", ReadOnly: true},
							{Name: "l2-relay-tokens", MountPath: "/var/run/secrets/l2-relay", ReadOnly: true},
							{Name: "l2-ca", MountPath: "/etc/pylon/l2-ca", ReadOnly: true},
							{Name: "l2-feed-ca", MountPath: "/etc/pylon/l2-feed-ca", ReadOnly: true},
						},
					}},
					Volumes: []corev1.Volume{
						{Name: "l2-declaration", VolumeSource: corev1.VolumeSource{ConfigMap: &corev1.ConfigMapVolumeSource{
							LocalObjectReference: corev1.LocalObjectReference{Name: "pylon-llama-l2"},
							DefaultMode:          ptr.To[int32](0o444),
						}}},
						{Name: "l2-relay-tokens", VolumeSource: corev1.VolumeSource{Projected: &corev1.ProjectedVolumeSource{
							Sources: []corev1.VolumeProjection{
								{ServiceAccountToken: &corev1.ServiceAccountTokenProjection{Audience: "stargate", ExpirationSeconds: ptr.To[int64](3600), Path: "stargate-token"}},
								{ServiceAccountToken: &corev1.ServiceAccountTokenProjection{Audience: "l2-feed", ExpirationSeconds: ptr.To[int64](3600), Path: "feed-token"}},
							},
						}}},
						{Name: "l2-ca", VolumeSource: corev1.VolumeSource{ConfigMap: &corev1.ConfigMapVolumeSource{
							LocalObjectReference: corev1.LocalObjectReference{Name: "l2-ca"},
							DefaultMode:          ptr.To[int32](0o444),
						}}},
						{Name: "l2-feed-ca", VolumeSource: corev1.VolumeSource{ConfigMap: &corev1.ConfigMapVolumeSource{
							LocalObjectReference: corev1.LocalObjectReference{Name: "l2-ca"},
							DefaultMode:          ptr.To[int32](0o444),
						}}},
					},
				},
			},
		},
	}
	assert.Equal(t, want, got)

	// The declaration is a directory mount by name only: tuning never restarts a relay.
	for _, m := range got.Spec.Template.Spec.Containers[0].VolumeMounts {
		assert.Empty(t, m.SubPath, m.Name)
	}
	assert.Nil(t, got.Spec.Template.Spec.Volumes[0].ConfigMap.Optional)
	assert.Empty(t, got.Spec.Template.Spec.Volumes[0].ConfigMap.Items)
}

// D-PRL-09 (SRD PRL-01), D-SEC-02 (SRD SEC-L2-02): the relay's settings follow
// the platform's: one fixed replica, local trust and the production check.
func TestRelayEnvFollowsThePlatform(t *testing.T) {
	tests := []struct {
		name   string
		mutate func(*config.Config)
		want   map[string]string
		absent []string
	}{
		{
			name:   "discovery seed and CA bundles",
			want:   map[string]string{"L2_RELAY_SEED": testSeed, "L2_RELAY_STARGATE_CA": "/etc/pylon/l2-ca/ca.crt", "L2_RELAY_FEED_CA": "/etc/pylon/l2-feed-ca/ca.crt", "L2_RELAY_PRODUCTION_CONFIG_CHECK": "true"},
			absent: []string{"L2_RELAY_STARGATE", "L2_RELAY_STARGATE_INSECURE", "L2_RELAY_FEED_INSECURE"},
		},
		{
			name: "one fixed replica with a server name, local trust, no production check",
			mutate: func(c *config.Config) {
				c.L2.DiscoverySeed, c.L2.Seeds, c.L2.TLSServerName = "", []string{"stargate-0.l2.svc:50072"}, "stargate.l2.test"
				c.L2.CAConfigMap, c.L2.TLSInsecure = "", true
				c.L2.FeedCAConfigMap, c.L2.FeedTLSInsecure = "", true
				c.L2.ProductionConfigCheck = false
			},
			want:   map[string]string{"L2_RELAY_STARGATE": "stargate-0.l2.svc:50072", "L2_RELAY_STARGATE_SERVER_NAME": "stargate.l2.test", "L2_RELAY_STARGATE_INSECURE": "true", "L2_RELAY_FEED_INSECURE": "true"},
			absent: []string{"L2_RELAY_SEED", "L2_RELAY_STARGATE_CA", "L2_RELAY_FEED_CA", "L2_RELAY_PRODUCTION_CONFIG_CHECK"},
		},
		{
			name: "a fixed replica without a server name",
			mutate: func(c *config.Config) {
				c.L2.DiscoverySeed, c.L2.Seeds = "", []string{"10.0.0.9:50072"}
			},
			want:   map[string]string{"L2_RELAY_STARGATE": "10.0.0.9:50072"},
			absent: []string{"L2_RELAY_SEED", "L2_RELAY_STARGATE_SERVER_NAME"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := testConfig()
			if tt.mutate != nil {
				tt.mutate(&cfg)
			}
			got := env(RelayEnv(endpoint(), cfg))
			for k, v := range tt.want {
				assert.Equal(t, v, got[k], k)
			}
			for _, k := range tt.absent {
				assert.NotContains(t, got, k)
			}
			// Local trust mounts no bundle; the rest is unchanged.
			spec := RelayDeployment(endpoint(), cfg, 2).Spec.Template.Spec
			for _, v := range spec.Volumes {
				if cfg.L2.FeedTLSInsecure {
					assert.NotEqual(t, "l2-feed-ca", v.Name)
				}
			}
		})
	}
}

// D-PXY-08 (SRD PXY-14), D-PXY-15 (SRD PXY-07), D-SEC-02 (SRD SEC-L2-02):
// Pylon's feed and production settings, and the session header only when set.
func TestPylonEnv(t *testing.T) {
	ep, cfg := endpoint(), testConfig()
	got := env(Env(ep, cfg))
	assert.Equal(t, map[string]string{
		"POD_UID":                       "",
		"PYLON_L2_FEED_LISTEN":          "4434",
		"PYLON_L2_FEED_CERT_PATH":       "/etc/pylon/l2-feed/tls.crt",
		"PYLON_L2_FEED_KEY_PATH":        "/etc/pylon/l2-feed/tls.key",
		"PYLON_L2_FEED_RELAY_ACCOUNT":   "models/pylon-llama-l2-relay",
		"PYLON_PRODUCTION_CONFIG_CHECK": "true",
	}, got, "no session header unless the owner declares one")
	assert.Equal(t, "metadata.uid", Env(ep, cfg)[0].ValueFrom.FieldRef.FieldPath, "the replica ID is the pod UID")

	ep.Spec.L2 = &pylonv1alpha1.L2Spec{SessionHeader: "X-Session-Id"}
	assert.Equal(t, "x-session-id", env(Env(ep, cfg))["PYLON_L2_SESSION_HEADER"], "lower case, as Pylon reads it")

	ep.Spec.L2.SessionHeader = "authorization"
	assert.NotContains(t, env(Env(ep, cfg)), "PYLON_L2_SESSION_HEADER", "a name Pylon refuses is never rendered (the declaration is refused first)")

	cfg.L2.ProductionConfigCheck = false
	assert.NotContains(t, env(Env(ep, cfg)), "PYLON_PRODUCTION_CONFIG_CHECK")
}

// D-PXY-15 (SRD PXY-07, PRL-07): the Service is the relay's roster and lists
// the feed port; the Pylons keep no request port on it.
func TestService(t *testing.T) {
	ep := endpoint()
	svc := Service(ep)
	assert.Equal(t, "pylon-llama", svc.Name)
	assert.Equal(t, PodLabels(ep), svc.Spec.Selector, "selects the Pylons, not the relay")
	assert.Equal(t, []corev1.ServicePort{{
		Name: "l2-feed", Protocol: corev1.ProtocolUDP, Port: 4434, TargetPort: intstr.FromString("l2-feed"),
	}}, svc.Spec.Ports)
	assert.True(t, metav1.IsControlledBy(svc, ep))
	assert.Equal(t, objectLabels(ep), svc.Labels)
}

// D-DEP-10 (SRD MDL-14), D-PRL-09 (SRD PRL-01): the relay reads EndpointSlices
// and nothing else.
func TestRelayRoleAndBinding(t *testing.T) {
	ep := endpoint()
	role := RelayRole(ep)
	assert.Equal(t, []rbacv1.PolicyRule{{
		APIGroups: []string{"discovery.k8s.io"}, Resources: []string{"endpointslices"}, Verbs: []string{"get", "list", "watch"},
	}}, role.Rules)
	binding := RelayRoleBinding(ep)
	assert.Equal(t, rbacv1.RoleRef{APIGroup: "rbac.authorization.k8s.io", Kind: "Role", Name: "pylon-llama-l2-relay"}, binding.RoleRef)
	assert.Equal(t, []rbacv1.Subject{{Kind: "ServiceAccount", Name: "pylon-llama-l2-relay", Namespace: testNamespace}}, binding.Subjects)
	sa := RelayServiceAccount(ep)
	assert.Equal(t, "pylon-llama-l2-relay", sa.Name)
	assert.Equal(t, ptr.To(true), sa.AutomountServiceAccountToken)
	for _, obj := range []metav1.Object{role, binding, sa} {
		assert.True(t, metav1.IsControlledBy(obj, ep))
		assert.Equal(t, relayObjectLabels(ep), obj.GetLabels())
	}
}

// D-PXY-15 (SRD PXY-07), D-SEC-03 (SRD PSA-02), D-DEP-13: the cluster-scoped
// binding has no owner reference and says whose it is.
func TestFeedClusterRoleBinding(t *testing.T) {
	ep := endpoint()
	crb := FeedClusterRoleBinding(ep)
	assert.Empty(t, crb.OwnerReferences, "a namespaced owner cannot own a cluster-scoped object")
	assert.Empty(t, crb.Namespace)
	assert.Equal(t, map[string]string{
		"app.kubernetes.io/managed-by":  "pylon-operator",
		"l2.nvidia.com/owner-name":      "llama",
		"l2.nvidia.com/owner-namespace": testNamespace,
	}, crb.Labels)
	assert.Equal(t, map[string]string{"l2.nvidia.com/owner-uid": string(testUID)}, crb.Annotations)
	assert.Equal(t, rbacv1.RoleRef{APIGroup: "rbac.authorization.k8s.io", Kind: "ClusterRole", Name: "system:auth-delegator"}, crb.RoleRef)
	assert.Equal(t, []rbacv1.Subject{{Kind: "ServiceAccount", Name: "pylon-llama", Namespace: testNamespace}}, crb.Subjects,
		"the Pylons' account, which TokenReviews the relay's token")
	assert.True(t, isFeedBindingOf(crb, ep))
	assert.False(t, isFeedBindingOf(crb, endpointNamed("other", testName, "u")))
}

// D-PXY-15 (SRD PXY-07, PRL-07): UDP 4434 from the relay pods only, and no
// catch-all rule that would widen access in a default-deny namespace.
func TestFeedNetworkPolicy(t *testing.T) {
	ep := endpoint()
	np := FeedNetworkPolicy(ep)
	udp := corev1.ProtocolUDP
	assert.Equal(t, networkingv1.NetworkPolicySpec{
		PodSelector: metav1.LabelSelector{MatchLabels: PodLabels(ep)},
		PolicyTypes: []networkingv1.PolicyType{networkingv1.PolicyTypeIngress},
		Ingress: []networkingv1.NetworkPolicyIngressRule{{
			From:  []networkingv1.NetworkPolicyPeer{{PodSelector: &metav1.LabelSelector{MatchLabels: RelayPodLabels(ep)}}},
			Ports: []networkingv1.NetworkPolicyPort{{Protocol: &udp, Port: ptr.To(intstr.FromInt32(4434))}},
		}},
	}, np.Spec)
	require.Len(t, np.Spec.Ingress, 1, "no catch-all rule")
	require.Len(t, np.Spec.Ingress[0].From, 1, "no rule without a source")
	assert.True(t, metav1.IsControlledBy(np, ep))
}
