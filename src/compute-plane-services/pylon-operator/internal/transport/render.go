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
	"encoding/json"
	"fmt"
	"path"
	"strconv"
	"strings"

	"k8s.io/apimachinery/pkg/api/resource"
	"k8s.io/apimachinery/pkg/util/intstr"
	"k8s.io/apimachinery/pkg/util/validation"
	"k8s.io/utils/ptr"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	pylonv1alpha1 "github.com/NVIDIA/nvcf/src/compute-plane-services/pylon-operator/api/v1alpha1"
	"github.com/NVIDIA/nvcf/src/compute-plane-services/pylon-operator/internal/config"
	"github.com/NVIDIA/nvcf/src/compute-plane-services/pylon-operator/internal/l2"
)

const (
	// ContainerName is the Pylon container of a transport pod.
	ContainerName = "pylon"
	// MetricsPort is the port of Pylon's /metrics and /ready on every
	// transport pod.
	MetricsPort int32 = 9089
	// MetricsPortName names MetricsPort in the pod spec.
	MetricsPortName = "metrics"
	// ReadyPath is Pylon's readiness endpoint on MetricsPort. On the pool
	// path it answers 200 once the replica was first a member of a Stargate
	// replica, so a rollout waits for each new replica to join (D-PXY-05).
	ReadyPath = "/ready"

	// TokenMountPath is where the projected pool token is mounted.
	TokenMountPath = "/var/run/secrets/l2"
	// TokenFile is the token's file name under TokenMountPath.
	TokenFile = "token"
	// TokenExpirationSeconds is the projected token's lifetime, the SDD's
	// Proposed 1 h (D-SEC-03). The kubelet refreshes it at 80 percent and
	// Pylon re-reads the file for every handshake and token refresh.
	TokenExpirationSeconds int64 = 3600
	// DeclarationMountPath is where the declaration ConfigMap is mounted, as
	// a directory: a subPath mount would never see an update.
	DeclarationMountPath = "/etc/pylon/l2"
	// CAMountPath is where the L2 CA ConfigMap is mounted.
	CAMountPath = "/etc/pylon/l2-ca"
	// CAKey is the CA bundle's key in the L2 CA ConfigMap.
	CAKey = "ca.crt"

	// EnvPodName carries the pod name from the downward API. The replica ID
	// refers to it as $(POD_NAME).
	EnvPodName = "POD_NAME"

	// NameLabel and NameLabelValue identify transport pods.
	NameLabel = "app.kubernetes.io/name"
	// NameLabelValue is the NameLabel value of transport pods.
	NameLabelValue = "pylon"
	// EndpointLabel carries the InferenceEndpoint name, shortened with a
	// hash suffix when it is longer than a label value may be.
	EndpointLabel = "pylon.nvidia.com/endpoint"
	// SpecHashAnnotation on the pod template is a hash of the rendered
	// template. The transport step rewrites the template only when it
	// differs, so an unchanged spec never rolls the pods.
	SpecHashAnnotation = "pylon.nvidia.com/transport-spec-hash"

	// UpstreamHealthWait is Pylon's --upstream-health-wait-ms: how long a
	// starting Pylon waits for the backend's health check before it exits.
	// The transport is created before the backend may exist, so it waits a
	// day rather than Pylon's default minute, which would put a slowly
	// loading model's transport into a crash loop.
	UpstreamHealthWait = 24 * 60 * 60 * 1000

	// transportUser is the UID and GID of the Pylon process, the distroless
	// nonroot user. It is set explicitly so runAsNonRoot holds whatever USER
	// the image declares.
	transportUser int64 = 65532
	// readOnlyFileMode is the mode of the mounted declaration and CA files.
	readOnlyFileMode int32 = 0o444

	endpointKind      = "InferenceEndpoint"
	tokenVolume       = "l2-token"
	declarationVolume = "l2-declaration"
	caVolume          = "l2-ca"
	namePrefix        = "pylon-"
	declarationSuffix = "-l2"
	nameHashLength    = 8
	specHashLength    = 16
)

// DeploymentName is pylon-<endpoint name>. When that is not a DNS label,
// because it is longer than 63 characters or contains a dot, dots become
// dashes, the name is cut to fit and a hash of the endpoint name is appended,
// so it stays unique and stable.
func DeploymentName(ep *pylonv1alpha1.InferenceEndpoint) string {
	return bounded(namePrefix+ep.Name, ep.Name, validation.IsDNS1123Label)
}

// D-DEP-09 (SRD MDL-13, PSA-08), D-SEC-05 (SRD PSA-08, PSA-09): one
// identity per pool.
//
// ServiceAccountName is the transport pods' ServiceAccount, the same name as
// the Deployment: pylon-<endpoint name>. One per endpoint, so the pool ID
// <cluster>/<namespace>/pylon-<name> Stargate derives from its token is
// distinct per pool and stable across pod restarts.
func ServiceAccountName(ep *pylonv1alpha1.InferenceEndpoint) string {
	return DeploymentName(ep)
}

// DeclarationConfigMapName is pylon-<endpoint name>-l2, the ConfigMap that
// holds pool.json.
func DeclarationConfigMapName(ep *pylonv1alpha1.InferenceEndpoint) string {
	return DeploymentName(ep) + declarationSuffix
}

// PodLabels are the labels of the transport pods of ep and the Deployment's
// selector. The membership observer lists the pods with them.
func PodLabels(ep *pylonv1alpha1.InferenceEndpoint) map[string]string {
	return map[string]string{
		NameLabel:     NameLabelValue,
		EndpointLabel: bounded(ep.Name, ep.Name, validation.IsValidLabelValue),
	}
}

// objectLabels are the labels of every object the transport step writes for
// ep and of its pods.
func objectLabels(ep *pylonv1alpha1.InferenceEndpoint) map[string]string {
	l := PodLabels(ep)
	l[config.ManagedByLabel] = config.ManagedBy
	return l
}

// bounded returns s when validate accepts it, and otherwise a shortened form
// with a hash of hashInput appended that fits a DNS label.
func bounded(s, hashInput string, validate func(string) []string) string {
	if len(validate(s)) == 0 {
		return s
	}
	sum := sha256.Sum256([]byte(hashInput))
	suffix := hex.EncodeToString(sum[:])[:nameHashLength]
	s = strings.ReplaceAll(s, ".", "-")
	if limit := validation.DNS1123LabelMaxLength - 1 - nameHashLength; len(s) > limit {
		s = s[:limit]
	}
	return strings.TrimRight(s, "-") + "-" + suffix
}

// UpstreamURL is the in-cluster URL of the endpoint's Service port.
func UpstreamURL(ep *pylonv1alpha1.InferenceEndpoint) string {
	return fmt.Sprintf("http://%s.%s.svc.cluster.local:%d", ep.Spec.Service.Name, ep.Namespace, ep.Spec.Service.Port)
}

// D-DEP-09 (SRD MDL-01, MDL-13, MDL-18, PXY-03): Pylon on the L2 pool path
// only.
//
// Args are Pylon's arguments. Pylon runs the projected-token pool path
// (docs/pylon-pool-path.md): --l2-pool-config and --l2-token-file choose it,
// and no legacy flag is passed (no worker token, no gRPC registration, no
// --stargate-address). The replica ID is the pod name, and the platform
// settings come from cfg.L2: --l2-discovery-seed or one --l2-seed per fixed
// replica, then --tls-cert-path (the L2 CA) or --quic-insecure.
// --max-engine-concurrency is passed when the spec sets it. Neither the
// declaration's content nor status.gpu is an argument, so tuning the pool or
// a GPU type change never rolls the transport (D-DEP-11).
func Args(ep *pylonv1alpha1.InferenceEndpoint, cfg config.Config) []string {
	args := []string{
		"--upstream-http-base-url=" + UpstreamURL(ep),
		"--model-name=" + escape(ep.Spec.ModelName),
		"--upstream-health-path=" + escape(ep.Spec.Health.Path),
		"--upstream-health-wait-ms=" + strconv.Itoa(UpstreamHealthWait),
		"--l2-pool-config=" + path.Join(DeclarationMountPath, l2.DeclarationKey),
		"--l2-token-file=" + path.Join(TokenMountPath, TokenFile),
		"--l2-replica-id=$(" + EnvPodName + ")",
	}
	if cfg.L2.DiscoverySeed != "" {
		args = append(args, "--l2-discovery-seed="+escape(cfg.L2.DiscoverySeed))
	}
	for _, seed := range cfg.L2.PylonSeeds() {
		args = append(args, "--l2-seed="+escape(seed))
	}
	if cfg.L2.TLSInsecure {
		args = append(args, "--quic-insecure")
	} else {
		args = append(args, "--tls-cert-path="+path.Join(CAMountPath, CAKey))
	}
	if ep.Spec.MaxEngineConcurrency != nil {
		args = append(args, fmt.Sprintf("--max-engine-concurrency=%d", *ep.Spec.MaxEngineConcurrency))
	}
	return append(args, "--initial-input-tps="+strconv.FormatFloat(cfg.L2.InputTPSCapacity, 'f', -1, 64))
}

// escape protects a literal value from Kubernetes' $(VAR) expansion in
// container arguments, where $$ stands for $.
func escape(s string) string {
	return strings.ReplaceAll(s, "$", "$$")
}

// Deployment renders the transport Deployment of ep with the given replica
// count. The pod template carries SpecHashAnnotation; replicas are not part
// of the hash, so scaling never rolls the pods.
func Deployment(ep *pylonv1alpha1.InferenceEndpoint, cfg config.Config, replicas int32) *appsv1.Deployment {
	template := podTemplate(ep, cfg)
	template.Annotations = map[string]string{SpecHashAnnotation: specHash(template)}
	return &appsv1.Deployment{
		ObjectMeta: objectMeta(ep, DeploymentName(ep)),
		Spec: appsv1.DeploymentSpec{
			Replicas: ptr.To(replicas),
			Selector: &metav1.LabelSelector{MatchLabels: PodLabels(ep)},
			Template: template,
		},
	}
}

// ServiceAccount renders the pool's ServiceAccount. Pylon never calls the
// Kubernetes API, so no API token is mounted from it; the pool token is a
// projected token of this account with audience stargate.
func ServiceAccount(ep *pylonv1alpha1.InferenceEndpoint) *corev1.ServiceAccount {
	return &corev1.ServiceAccount{
		ObjectMeta:                   objectMeta(ep, ServiceAccountName(ep)),
		AutomountServiceAccountToken: ptr.To(false),
	}
}

// D-DEP-11 (SRD MDL-14, BKD-07): the declaration lives in its own ConfigMap.
//
// DeclarationConfigMap renders the ConfigMap pylon-<name>-l2 with pool.json
// as its only key. The pod mounts it by name, so its content is not part of
// the pod template and a change reaches the pods through the kubelet's
// volume refresh and Pylon's file watch, never through a rollout.
func DeclarationConfigMap(ep *pylonv1alpha1.InferenceEndpoint, poolJSON string) *corev1.ConfigMap {
	return &corev1.ConfigMap{
		ObjectMeta: objectMeta(ep, DeclarationConfigMapName(ep)),
		Data:       map[string]string{l2.DeclarationKey: poolJSON},
	}
}

// objectMeta is the metadata of an object the endpoint controls, so deleting
// the endpoint garbage-collects it.
func objectMeta(ep *pylonv1alpha1.InferenceEndpoint, name string) metav1.ObjectMeta {
	return metav1.ObjectMeta{
		Name:            name,
		Namespace:       ep.Namespace,
		Labels:          objectLabels(ep),
		OwnerReferences: []metav1.OwnerReference{*controllerRef(ep)},
	}
}

// controllerRef makes ep the controller of an object, so deleting ep
// garbage-collects it.
func controllerRef(ep *pylonv1alpha1.InferenceEndpoint) *metav1.OwnerReference {
	return metav1.NewControllerRef(ep, pylonv1alpha1.GroupVersion.WithKind(endpointKind))
}

// D-DEP-09 (SRD MDL-13, PSA-08): the pool's identity and declaration in the
// pod; D-DEP-11 (SRD MDL-14, BKD-07): the declaration mounted as a
// directory.
func podTemplate(ep *pylonv1alpha1.InferenceEndpoint, cfg config.Config) corev1.PodTemplateSpec {
	env := []corev1.EnvVar{{
		Name: EnvPodName,
		ValueFrom: &corev1.EnvVarSource{
			FieldRef: &corev1.ObjectFieldSelector{APIVersion: "v1", FieldPath: "metadata.name"},
		},
	}}
	mounts := []corev1.VolumeMount{
		{Name: tokenVolume, MountPath: TokenMountPath, ReadOnly: true},
		// No subPath: the kubelet updates a ConfigMap volume in place only
		// when the whole directory is mounted, and a removed key then removes
		// the file, which withdraws the pool (D-DEP-13).
		{Name: declarationVolume, MountPath: DeclarationMountPath, ReadOnly: true},
	}
	volumes := []corev1.Volume{
		{
			Name: tokenVolume,
			VolumeSource: corev1.VolumeSource{Projected: &corev1.ProjectedVolumeSource{
				Sources: []corev1.VolumeProjection{{ServiceAccountToken: &corev1.ServiceAccountTokenProjection{
					Audience:          l2.TokenAudience,
					ExpirationSeconds: ptr.To(TokenExpirationSeconds),
					Path:              TokenFile,
				}}},
			}},
		},
		{
			Name: declarationVolume,
			VolumeSource: corev1.VolumeSource{ConfigMap: &corev1.ConfigMapVolumeSource{
				LocalObjectReference: corev1.LocalObjectReference{Name: DeclarationConfigMapName(ep)},
				DefaultMode:          ptr.To(readOnlyFileMode),
			}},
		},
	}
	if cfg.L2.CAConfigMap != "" {
		mounts = append(mounts, corev1.VolumeMount{Name: caVolume, MountPath: CAMountPath, ReadOnly: true})
		volumes = append(volumes, corev1.Volume{
			Name: caVolume,
			VolumeSource: corev1.VolumeSource{ConfigMap: &corev1.ConfigMapVolumeSource{
				LocalObjectReference: corev1.LocalObjectReference{Name: cfg.L2.CAConfigMap},
				DefaultMode:          ptr.To(readOnlyFileMode),
			}},
		})
	}

	return corev1.PodTemplateSpec{
		ObjectMeta: metav1.ObjectMeta{Labels: objectLabels(ep)},
		Spec: corev1.PodSpec{
			ServiceAccountName: ServiceAccountName(ep),
			// Pylon never calls the Kubernetes API: no API token, and no
			// Service environment variables that could shadow the variables
			// Pylon reads. The pool token is the projected volume above.
			AutomountServiceAccountToken: ptr.To(false),
			EnableServiceLinks:           ptr.To(false),
			// D-DEP-09 (SRD MDL-01, PXY-03): longer than Pylon's shutdown
			// drain, so in-flight requests finish on a rollout or scale-down.
			// 0 keeps the Kubernetes default.
			TerminationGracePeriodSeconds: terminationGracePeriod(cfg),
			SecurityContext: &corev1.PodSecurityContext{
				RunAsNonRoot:   ptr.To(true),
				RunAsUser:      ptr.To(transportUser),
				RunAsGroup:     ptr.To(transportUser),
				SeccompProfile: &corev1.SeccompProfile{Type: corev1.SeccompProfileTypeRuntimeDefault},
			},
			Containers: []corev1.Container{{
				Name:            ContainerName,
				Image:           cfg.PylonImage,
				ImagePullPolicy: corev1.PullPolicy(cfg.PylonImagePullPolicy),
				Args:            Args(ep, cfg),
				Env:             env,
				Ports:           []corev1.ContainerPort{{Name: MetricsPortName, ContainerPort: MetricsPort, Protocol: corev1.ProtocolTCP}},
				// D-PXY-05 (SRD PXY-08, MDL-02): unready until the replica
				// first joins a Stargate replica, so a rollout keeps the old
				// replicas until the new ones are routable.
				ReadinessProbe: &corev1.Probe{
					ProbeHandler: corev1.ProbeHandler{HTTPGet: &corev1.HTTPGetAction{
						Path: ReadyPath,
						Port: intstr.FromString(MetricsPortName),
					}},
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
				VolumeMounts: mounts,
			}},
			Volumes: volumes,
		},
	}
}

// specHash hashes the JSON form of the template. encoding/json writes struct
// fields in declaration order and map keys sorted, so equal templates hash
// equally.
func specHash(template corev1.PodTemplateSpec) string {
	h := sha256.New()
	// Encoding a PodTemplateSpec cannot fail: it has no channels, functions
	// or custom marshalers that return errors for valid values.
	_ = json.NewEncoder(h).Encode(template)
	return hex.EncodeToString(h.Sum(nil))[:specHashLength]
}

// terminationGracePeriod is the transport pods' terminationGracePeriodSeconds,
// nil for the Kubernetes default when the configuration sets none.
func terminationGracePeriod(cfg config.Config) *int64 {
	if cfg.TransportTerminationGracePeriodSeconds <= 0 {
		return nil
	}
	return ptr.To(cfg.TransportTerminationGracePeriodSeconds)
}
