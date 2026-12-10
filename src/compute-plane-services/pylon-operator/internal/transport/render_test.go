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
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"k8s.io/apimachinery/pkg/api/resource"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/util/intstr"
	"k8s.io/apimachinery/pkg/util/validation"
	"k8s.io/utils/ptr"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	pylonv1alpha1 "github.com/NVIDIA/nvcf/src/compute-plane-services/pylon-operator/api/v1alpha1"
	"github.com/NVIDIA/nvcf/src/compute-plane-services/pylon-operator/internal/config"
)

const (
	testNamespace     = "models"
	testName          = "llama"
	testUID           = types.UID("5f0c1e3a-llama")
	testService       = "llama-nim"
	testModel         = "meta/llama-3.1-8b-instruct"
	testHealthPath    = "/v1/health/ready"
	testImage         = "nvcr.io/nvidia/pylon:0.15.2"
	testSeed          = "https://stargate.l2.example:443"
	testCAConfigMap   = "l2-ca"
	operatorNamespace = "pylon-operator"
)

var testCreated = metav1.NewTime(time.Date(2026, 12, 4, 0, 0, 0, 0, time.UTC))

func testConfig() config.Config {
	return config.Config{
		ClusterID:         "spark-berlin",
		PylonImage:        testImage,
		TransportReplicas: 1,
		OperatorNamespace: operatorNamespace,
		// The flag's default; config.Validate requires at least 1.
		TransportTerminationGracePeriodSeconds: config.DefaultTransportTerminationGracePeriodSeconds,
		L2: config.L2Config{
			DiscoverySeed: testSeed,
			CAConfigMap:   testCAConfigMap,
			// One bundle verifies both Stargate's and the feed's certificates.
			FeedCAConfigMap:       testCAConfigMap,
			ProductionConfigCheck: true,
			InputTPSCapacity:      config.DefaultInputTPSCapacity,
			RemovalTimeout:        config.DefaultRemovalTimeout,
		},
	}
}

func endpoint() *pylonv1alpha1.InferenceEndpoint {
	return endpointNamed(testNamespace, testName, testUID)
}

func endpointNamed(namespace, name string, uid types.UID) *pylonv1alpha1.InferenceEndpoint {
	return &pylonv1alpha1.InferenceEndpoint{
		ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: namespace, UID: uid, Generation: 1, CreationTimestamp: testCreated},
		Spec: pylonv1alpha1.InferenceEndpointSpec{
			ModelName:          testModel,
			InferenceAPIFormat: pylonv1alpha1.InferenceAPIFormat{Type: pylonv1alpha1.InferenceAPIFormatChat},
			Service:            pylonv1alpha1.ServiceReference{Name: testService, Port: 8000},
			Health:             pylonv1alpha1.HealthCheck{Path: testHealthPath},
		},
	}
}

var minimalArgs = []string{
	"--upstream-http-base-url=http://llama-nim.models.svc.cluster.local:8000",
	"--model-name=meta/llama-3.1-8b-instruct",
	"--upstream-health-path=/v1/health/ready",
	"--upstream-health-wait-ms=86400000",
	"--l2-pool-config=/etc/pylon/l2/pool.json",
	"--l2-token-file=/var/run/secrets/l2/token",
	"--l2-discovery-seed=https://stargate.l2.example:443",
	"--tls-cert-path=/etc/pylon/l2-ca/ca.crt",
	"--initial-input-tps=100",
}

// D-DEP-09 (SRD MDL-01, MDL-14, PXY-03): Pylon on the pool path only, with
// the platform's settings; the replica ID is the POD_UID variable, not an
// argument.
func TestArgs(t *testing.T) {
	tests := []struct {
		name   string
		mutate func(*pylonv1alpha1.InferenceEndpoint, *config.Config)
		want   []string
	}{
		{name: "discovery seed and CA", want: minimalArgs},
		{
			name: "fixed seeds, server name, insecure, concurrency and capacity",
			mutate: func(ep *pylonv1alpha1.InferenceEndpoint, cfg *config.Config) {
				ep.Spec.MaxEngineConcurrency = ptr.To[int32](8)
				cfg.L2.DiscoverySeed = ""
				cfg.L2.Seeds = []string{"stargate-0.l2.svc:50072", "10.0.0.9:50072=stargate-1"}
				cfg.L2.TLSServerName = "stargate.l2.test"
				cfg.L2.CAConfigMap = ""
				cfg.L2.TLSInsecure = true
				cfg.L2.InputTPSCapacity = 2200.5
			},
			want: append(append([]string{}, minimalArgs[:6]...),
				"--l2-seed=stargate-0.l2.svc:50072=stargate.l2.test",
				"--l2-seed=10.0.0.9:50072=stargate-1",
				"--quic-insecure",
				"--max-engine-concurrency=8",
				"--initial-input-tps=2200.5",
			),
		},
		{
			name: "neither the GPU type nor the L2 tuning is an argument",
			mutate: func(ep *pylonv1alpha1.InferenceEndpoint, _ *config.Config) {
				ep.Status.GPU = &pylonv1alpha1.GPUStatus{Product: "NVIDIA-GB10", Source: pylonv1alpha1.GPUSourceNodeLabels}
				ep.Spec.L2 = &pylonv1alpha1.L2Spec{Features: []string{"kv_aware_selection"}, Weight: ptr.To[int32](10)}
			},
			want: minimalArgs,
		},
		{
			name: "dollar signs are escaped from $(VAR) expansion",
			mutate: func(ep *pylonv1alpha1.InferenceEndpoint, _ *config.Config) {
				ep.Spec.ModelName = "org/$(HOME)-model"
				ep.Spec.Health.Path = "/health$"
			},
			want: func() []string {
				a := append([]string{}, minimalArgs...)
				a[1] = "--model-name=org/$$(HOME)-model"
				a[2] = "--upstream-health-path=/health$$"
				return a
			}(),
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ep, cfg := endpoint(), testConfig()
			if tt.mutate != nil {
				tt.mutate(ep, &cfg)
			}
			got := Args(ep, cfg)
			assert.Equal(t, tt.want, got)
			for _, a := range got {
				for _, legacy := range []string{"--auth-token", "--stargate-address", "--backend-connectivity", "--cluster-id", "--inference-server-id", "--l2-replica-id"} {
					assert.False(t, strings.HasPrefix(a, legacy), "no legacy registration flag: %s", a)
				}
			}
		})
	}
}

// TestDeploymentGolden pins the whole rendered object. D-DEP-09 (SRD MDL-14,
// PSA-08): the pool's ServiceAccount and projected token; D-DEP-11 (SRD
// MDL-15): the declaration ConfigMap mounted as a directory, by name only.
func TestDeploymentGolden(t *testing.T) {
	ep := endpoint()
	ep.Spec.MaxEngineConcurrency = ptr.To[int32](4)
	ep.Status.GPU = &pylonv1alpha1.GPUStatus{Product: "NVIDIA-GB10"}
	cfg := testConfig()
	cfg.PylonImagePullPolicy = "IfNotPresent"

	got := Deployment(ep, cfg, 2)
	hash := got.Spec.Template.Annotations[SpecHashAnnotation]
	assert.Len(t, hash, 16)
	assert.Empty(t, strings.Trim(hash, "0123456789abcdef"), "hex")

	labels := map[string]string{
		"app.kubernetes.io/name":       "pylon",
		"app.kubernetes.io/managed-by": "pylon-operator",
		"pylon.nvidia.com/endpoint":    "llama",
	}
	want := &appsv1.Deployment{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "pylon-llama",
			Namespace: testNamespace,
			Labels:    labels,
			OwnerReferences: []metav1.OwnerReference{{
				APIVersion:         "pylon.nvidia.com/v1alpha1",
				Kind:               "InferenceEndpoint",
				Name:               testName,
				UID:                testUID,
				Controller:         ptr.To(true),
				BlockOwnerDeletion: ptr.To(true),
			}},
		},
		Spec: appsv1.DeploymentSpec{
			Replicas: ptr.To[int32](2),
			Selector: &metav1.LabelSelector{MatchLabels: map[string]string{
				"app.kubernetes.io/name":    "pylon",
				"pylon.nvidia.com/endpoint": "llama",
			}},
			Template: corev1.PodTemplateSpec{
				ObjectMeta: metav1.ObjectMeta{
					Labels:      labels,
					Annotations: map[string]string{"pylon.nvidia.com/transport-spec-hash": hash},
				},
				Spec: corev1.PodSpec{
					ServiceAccountName:            "pylon-llama",
					AutomountServiceAccountToken:  ptr.To(true),
					EnableServiceLinks:            ptr.To(false),
					TerminationGracePeriodSeconds: ptr.To[int64](110),
					SecurityContext: &corev1.PodSecurityContext{
						RunAsNonRoot:   ptr.To(true),
						RunAsUser:      ptr.To[int64](65532),
						RunAsGroup:     ptr.To[int64](65532),
						FSGroup:        ptr.To[int64](65532),
						SeccompProfile: &corev1.SeccompProfile{Type: corev1.SeccompProfileTypeRuntimeDefault},
					},
					Containers: []corev1.Container{{
						Name:            "pylon",
						Image:           testImage,
						ImagePullPolicy: corev1.PullIfNotPresent,
						Args: append(append([]string{}, minimalArgs[:8]...),
							"--max-engine-concurrency=4",
							"--initial-input-tps=100",
						),
						Env: []corev1.EnvVar{
							// D-PXY-15, D-DEP-09: the pod UID is the replica ID, and the feed.
							{Name: "POD_UID", ValueFrom: &corev1.EnvVarSource{FieldRef: &corev1.ObjectFieldSelector{APIVersion: "v1", FieldPath: "metadata.uid"}}},
							{Name: "PYLON_L2_FEED_LISTEN", Value: "4434"},
							{Name: "PYLON_L2_FEED_CERT_PATH", Value: "/etc/pylon/l2-feed/tls.crt"},
							{Name: "PYLON_L2_FEED_KEY_PATH", Value: "/etc/pylon/l2-feed/tls.key"},
							{Name: "PYLON_L2_FEED_RELAY_ACCOUNT", Value: "models/pylon-llama-l2-relay"},
							{Name: "PYLON_PRODUCTION_CONFIG_CHECK", Value: "true"},
						},
						Ports: []corev1.ContainerPort{
							{Name: "metrics", ContainerPort: 9089, Protocol: corev1.ProtocolTCP},
							{Name: "l2-feed", ContainerPort: 4434, Protocol: corev1.ProtocolUDP},
						},
						ReadinessProbe: &corev1.Probe{
							ProbeHandler:  corev1.ProbeHandler{HTTPGet: &corev1.HTTPGetAction{Path: "/ready", Port: intstr.FromString("metrics")}},
							PeriodSeconds: 3,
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
							{Name: "l2-token", MountPath: "/var/run/secrets/l2", ReadOnly: true},
							{Name: "l2-declaration", MountPath: "/etc/pylon/l2", ReadOnly: true},
							{Name: "l2-feed-tls", MountPath: "/etc/pylon/l2-feed", ReadOnly: true},
							{Name: "l2-ca", MountPath: "/etc/pylon/l2-ca", ReadOnly: true},
						},
					}},
					Volumes: []corev1.Volume{
						{Name: "l2-token", VolumeSource: corev1.VolumeSource{Projected: &corev1.ProjectedVolumeSource{
							Sources: []corev1.VolumeProjection{{ServiceAccountToken: &corev1.ServiceAccountTokenProjection{
								Audience:          "stargate",
								ExpirationSeconds: ptr.To[int64](3600),
								Path:              "token",
							}}},
						}}},
						{Name: "l2-declaration", VolumeSource: corev1.VolumeSource{ConfigMap: &corev1.ConfigMapVolumeSource{
							LocalObjectReference: corev1.LocalObjectReference{Name: "pylon-llama-l2"},
							DefaultMode:          ptr.To[int32](0o444),
						}}},
						{Name: "l2-feed-tls", VolumeSource: corev1.VolumeSource{Secret: &corev1.SecretVolumeSource{
							SecretName:  "pylon-llama-l2-feed-tls",
							DefaultMode: ptr.To[int32](0o440),
						}}},
						{Name: "l2-ca", VolumeSource: corev1.VolumeSource{ConfigMap: &corev1.ConfigMapVolumeSource{
							LocalObjectReference: corev1.LocalObjectReference{Name: "l2-ca"},
							DefaultMode:          ptr.To[int32](0o444),
						}}},
					},
				},
			},
		},
	}
	assert.Equal(t, want, got)
}

// D-DEP-11 (SRD MDL-15, BKD-07): no mount uses subPath and the declaration
// volume projects every key, so removing pool.json removes the file.
func TestDeclarationMountedWithoutSubPath(t *testing.T) {
	spec := Deployment(endpoint(), testConfig(), 1).Spec.Template.Spec
	for _, m := range spec.Containers[0].VolumeMounts {
		assert.Empty(t, m.SubPath, m.Name)
		assert.Empty(t, m.SubPathExpr, m.Name)
	}
	for _, v := range spec.Volumes {
		if v.ConfigMap != nil {
			assert.Empty(t, v.ConfigMap.Items, "%s projects every key", v.Name)
			assert.Nil(t, v.ConfigMap.Optional, v.Name)
		}
	}
}

// D-DEP-09 (SRD MDL-01, PXY-03): the grace period outlasts Pylon's
// shutdown, about 100 s at worst; the default is 110 s. A change rolls the
// pods once.
func TestDeploymentTerminationGracePeriod(t *testing.T) {
	cfg := testConfig()
	d := Deployment(endpoint(), cfg, 1)
	assert.Equal(t, ptr.To[int64](110), d.Spec.Template.Spec.TerminationGracePeriodSeconds)
	before := d.Spec.Template.Annotations[SpecHashAnnotation]
	cfg.TransportTerminationGracePeriodSeconds = 120
	d = Deployment(endpoint(), cfg, 1)
	assert.Equal(t, ptr.To[int64](120), d.Spec.Template.Spec.TerminationGracePeriodSeconds)
	assert.NotEqual(t, before, d.Spec.Template.Annotations[SpecHashAnnotation])
}

func TestDeploymentWithoutCA(t *testing.T) {
	cfg := testConfig()
	cfg.L2.CAConfigMap = ""
	cfg.L2.TLSInsecure = true
	spec := Deployment(endpoint(), cfg, 1).Spec.Template.Spec
	c := spec.Containers[0]
	assert.NotContains(t, c.Args, "--tls-cert-path=/etc/pylon/l2-ca/ca.crt")
	assert.Contains(t, c.Args, "--quic-insecure")
	require.Len(t, spec.Volumes, 3)
	assert.Equal(t, []string{"l2-token", "l2-declaration", "l2-feed-tls"}, []string{spec.Volumes[0].Name, spec.Volumes[1].Name, spec.Volumes[2].Name})
	assert.Empty(t, c.ImagePullPolicy, "the Kubernetes default applies when no pull policy is configured")
}

func TestServiceAccountAndDeclarationConfigMap(t *testing.T) {
	ep := endpoint()
	sa := ServiceAccount(ep)
	assert.Equal(t, "pylon-llama", sa.Name)
	assert.Equal(t, testNamespace, sa.Namespace)
	assert.Equal(t, ptr.To(true), sa.AutomountServiceAccountToken, "Pylon calls TokenReview as this account")
	assert.Equal(t, objectLabels(ep), sa.Labels)
	require.Len(t, sa.OwnerReferences, 1)
	assert.True(t, metav1.IsControlledBy(sa, ep))

	cm := DeclarationConfigMap(ep, "{}\n")
	assert.Equal(t, "pylon-llama-l2", cm.Name)
	assert.Equal(t, map[string]string{"pool.json": "{}\n"}, cm.Data)
	assert.Equal(t, objectLabels(ep), cm.Labels)
	assert.True(t, metav1.IsControlledBy(cm, ep))
}

func TestNames(t *testing.T) {
	long := strings.Repeat("a", 60)
	tests := []struct {
		name       string
		endpoint   string
		wantName   string
		wantLabel  string
		wantHashed bool
	}{
		{name: "short", endpoint: "llama", wantName: "pylon-llama", wantLabel: "llama"},
		{name: "exactly 63 with the prefix", endpoint: strings.Repeat("b", 57), wantName: "pylon-" + strings.Repeat("b", 57), wantLabel: strings.Repeat("b", 57)},
		{name: "64 with the prefix", endpoint: strings.Repeat("c", 58), wantHashed: true, wantLabel: strings.Repeat("c", 58)},
		{name: "longer than a label value", endpoint: long + "-" + long, wantHashed: true},
		{name: "dots are not DNS labels", endpoint: "llama-3.1", wantHashed: true, wantLabel: "llama-3.1"},
		{name: "cut right after a dash", endpoint: strings.Repeat("d", 47) + "-" + strings.Repeat("e", 20), wantHashed: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ep := endpointNamed(testNamespace, tt.endpoint, testUID)
			name := DeploymentName(ep)
			label := PodLabels(ep)[EndpointLabel]
			assert.Empty(t, validation.IsDNS1123Label(name), name)
			assert.Empty(t, validation.IsValidLabelValue(label), label)
			assert.LessOrEqual(t, len(name), 63)
			assert.Equal(t, name, DeploymentName(endpointNamed("other", tt.endpoint, "other-uid")), "stable")
			assert.Equal(t, name, ServiceAccountName(ep), "one identity per pool, named like its transport")
			assert.Equal(t, name+"-l2", DeclarationConfigMapName(ep))
			assert.Empty(t, validation.IsDNS1123Subdomain(DeclarationConfigMapName(ep)))
			if tt.wantHashed {
				assert.True(t, strings.HasPrefix(name, "pylon-"), name)
				assert.Regexp(t, `-[0-9a-f]{8}$`, name)
				assert.NotContains(t, name, "--", "no double dash before the hash")
			} else {
				assert.Equal(t, tt.wantName, name)
			}
			if tt.wantLabel != "" {
				assert.Equal(t, tt.wantLabel, label)
			} else {
				assert.Len(t, label, 63)
				assert.Regexp(t, `-[0-9a-f]{8}$`, label)
			}
		})
	}

	a := DeploymentName(endpointNamed(testNamespace, long+"-one", testUID))
	b := DeploymentName(endpointNamed(testNamespace, long+"-two", testUID))
	assert.Len(t, a, 63)
	assert.NotEqual(t, a, b, "names sharing a long prefix stay distinct")
}

// D-DEP-11 (SRD MDL-15, BKD-07): what rolls the transport and what does not.
// The owner's L2 tuning, the routing key and the generation live in the
// declaration ConfigMap, outside the pod template hash.
func TestSpecHash(t *testing.T) {
	base := Deployment(endpoint(), testConfig(), 1).Spec.Template.Annotations[SpecHashAnnotation]
	assert.Equal(t, base, Deployment(endpoint(), testConfig(), 1).Spec.Template.Annotations[SpecHashAnnotation], "deterministic")

	rolls := []struct {
		name   string
		mutate func(*pylonv1alpha1.InferenceEndpoint, *config.Config)
	}{
		{"service", func(ep *pylonv1alpha1.InferenceEndpoint, _ *config.Config) { ep.Spec.Service.Name = "other" }},
		{"port", func(ep *pylonv1alpha1.InferenceEndpoint, _ *config.Config) { ep.Spec.Service.Port = 9000 }},
		{"model name", func(ep *pylonv1alpha1.InferenceEndpoint, _ *config.Config) { ep.Spec.ModelName = "other" }},
		{"health path", func(ep *pylonv1alpha1.InferenceEndpoint, _ *config.Config) { ep.Spec.Health.Path = "/health" }},
		{"max engine concurrency", func(ep *pylonv1alpha1.InferenceEndpoint, _ *config.Config) {
			ep.Spec.MaxEngineConcurrency = ptr.To[int32](2)
		}},
		{"image", func(_ *pylonv1alpha1.InferenceEndpoint, c *config.Config) { c.PylonImage = "pylon:next" }},
		{"image pull policy", func(_ *pylonv1alpha1.InferenceEndpoint, c *config.Config) { c.PylonImagePullPolicy = "Always" }},
		{"discovery seed", func(_ *pylonv1alpha1.InferenceEndpoint, c *config.Config) { c.L2.DiscoverySeed = "https://other:443" }},
		{"insecure TLS", func(_ *pylonv1alpha1.InferenceEndpoint, c *config.Config) {
			c.L2.CAConfigMap, c.L2.TLSInsecure = "", true
		}},
		{"input TPS capacity", func(_ *pylonv1alpha1.InferenceEndpoint, c *config.Config) { c.L2.InputTPSCapacity = 50 }},
		{"CA ConfigMap", func(_ *pylonv1alpha1.InferenceEndpoint, c *config.Config) { c.L2.CAConfigMap = "ca" }},
		// D-PXY-08 (SRD PXY-14), D-SEC-02: Pylon settings, so they roll the pods.
		{"session header", func(ep *pylonv1alpha1.InferenceEndpoint, _ *config.Config) {
			ep.Spec.L2 = &pylonv1alpha1.L2Spec{SessionHeader: "x-session-id"}
		}},
		{"production check", func(_ *pylonv1alpha1.InferenceEndpoint, c *config.Config) { c.L2.ProductionConfigCheck = false }},
	}
	for _, tt := range rolls {
		t.Run(tt.name+" rolls", func(t *testing.T) {
			ep, cfg := endpoint(), testConfig()
			tt.mutate(ep, &cfg)
			assert.NotEqual(t, base, Deployment(ep, cfg, 1).Spec.Template.Annotations[SpecHashAnnotation])
		})
	}

	keeps := []struct {
		name   string
		mutate func(*pylonv1alpha1.InferenceEndpoint, *config.Config) int32
	}{
		{"replicas", func(*pylonv1alpha1.InferenceEndpoint, *config.Config) int32 { return 0 }},
		{"conditions", func(ep *pylonv1alpha1.InferenceEndpoint, _ *config.Config) int32 {
			ep.Status.Conditions = []metav1.Condition{{Type: "Ready", Status: metav1.ConditionFalse, Reason: "X"}}
			return 1
		}},
		{"GPU type", func(ep *pylonv1alpha1.InferenceEndpoint, _ *config.Config) int32 {
			ep.Status.GPU = &pylonv1alpha1.GPUStatus{Product: "NVIDIA-GB10", Source: pylonv1alpha1.GPUSourceNodeLabels}
			return 1
		}},
		{"generation", func(ep *pylonv1alpha1.InferenceEndpoint, _ *config.Config) int32 { ep.Generation = 7; return 1 }},
		{"creation time", func(ep *pylonv1alpha1.InferenceEndpoint, _ *config.Config) int32 {
			ep.CreationTimestamp = metav1.NewTime(testCreated.Add(time.Hour))
			return 1
		}},
		{"L2 features", func(ep *pylonv1alpha1.InferenceEndpoint, _ *config.Config) int32 {
			ep.Spec.L2 = &pylonv1alpha1.L2Spec{Features: []string{"kv_aware_selection", "stateful_responses"}}
			return 1
		}},
		{"L2 weight", func(ep *pylonv1alpha1.InferenceEndpoint, _ *config.Config) int32 {
			ep.Spec.L2 = &pylonv1alpha1.L2Spec{Weight: ptr.To[int32](5)}
			return 1
		}},
		{"feature allow-list", func(_ *pylonv1alpha1.InferenceEndpoint, c *config.Config) int32 {
			c.L2.AllowedFeatures = []string{"kv_aware_selection"}
			return 1
		}},
		{"cluster id", func(_ *pylonv1alpha1.InferenceEndpoint, c *config.Config) int32 { c.ClusterID = "other"; return 1 }},
		// The relay and the feed network policy are not in the Pylons' template.
		{"feed network policy", func(_ *pylonv1alpha1.InferenceEndpoint, c *config.Config) int32 {
			c.L2.FeedNetworkPolicy = true
			return 1
		}},
		{"feed CA", func(_ *pylonv1alpha1.InferenceEndpoint, c *config.Config) int32 {
			c.L2.FeedCAConfigMap = "other-feed-ca"
			return 1
		}},
		{"removal timeout", func(_ *pylonv1alpha1.InferenceEndpoint, c *config.Config) int32 {
			c.L2.RemovalTimeout = time.Hour
			return 1
		}},
		{"probe interval", func(_ *pylonv1alpha1.InferenceEndpoint, c *config.Config) int32 { c.ProbeInterval = 99; return 1 }},
	}
	for _, tt := range keeps {
		t.Run(tt.name+" keeps", func(t *testing.T) {
			ep, cfg := endpoint(), testConfig()
			replicas := tt.mutate(ep, &cfg)
			assert.Equal(t, base, Deployment(ep, cfg, replicas).Spec.Template.Annotations[SpecHashAnnotation])
		})
	}
}
