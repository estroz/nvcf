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

	// EnvPodUID carries the pod UID from the downward API: Pylon's replica
	// ID, which the pool relay's roster keys on (the EndpointSlice endpoint's
	// targetRef.uid) and the accounting feed requires (D-PXY-15).
	EnvPodUID = "POD_UID"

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

	// FeedPort is the UDP port on which every Pylon serves the accounting feed
	// to the pool relay (PYLON_L2_FEED_LISTEN, D-PXY-15), and the relay dials
	// (L2_RELAY_FEED_PORT). The Pylon Service lists it.
	FeedPort int32 = 4434
	// FeedPortName names FeedPort in the pod spec and on the Service.
	FeedPortName = "l2-feed"
	// FeedCertMountPath is where the feed certificate Secret is mounted.
	FeedCertMountPath = "/etc/pylon/l2-feed"
	// FeedCertFile and FeedKeyFile are the Secret's keys (the kubernetes.io/tls
	// layout cert-manager writes).
	FeedCertFile = "tls.crt"
	// FeedKeyFile is the private key's key in the feed certificate Secret.
	FeedKeyFile = "tls.key"

	// Pylon's environment (pylon src/main.rs).
	// EnvFeedListen is the port of the accounting feed.
	EnvFeedListen = "PYLON_L2_FEED_LISTEN"
	// EnvFeedCertPath is the feed's certificate chain file.
	EnvFeedCertPath = "PYLON_L2_FEED_CERT_PATH"
	// EnvFeedKeyPath is the feed's private key file.
	EnvFeedKeyPath = "PYLON_L2_FEED_KEY_PATH"
	// EnvFeedRelayAccount is <namespace>/<service account> of the one identity
	// allowed to read the feed.
	EnvFeedRelayAccount = "PYLON_L2_FEED_RELAY_ACCOUNT"
	// EnvSessionHeader is the header Pylon hands the session key to the
	// backend's router in (D-PXY-08).
	EnvSessionHeader = "PYLON_L2_SESSION_HEADER"
	// EnvProductionConfigCheck makes Pylon refuse insecure settings at
	// startup (D-SEC-02).
	EnvProductionConfigCheck = "PYLON_PRODUCTION_CONFIG_CHECK"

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
	// secretFileMode is the mode of the mounted feed certificate and key:
	// readable by the pod's group (FSGroup) only, since the key is a secret.
	secretFileMode int32 = 0o440

	endpointKind      = "InferenceEndpoint"
	tokenVolume       = "l2-token"
	declarationVolume = "l2-declaration"
	caVolume          = "l2-ca"
	feedCertVolume    = "l2-feed-tls"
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

// D-DEP-09 (SRD MDL-14, PSA-08), D-SEC-05 (SRD PSA-08, PSA-09): one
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

// D-DEP-09 (SRD MDL-01, MDL-14, MDL-19, PXY-03): Pylon on the L2 pool path
// only.
//
// Args are Pylon's arguments. Pylon runs the projected-token pool path
// (docs/pylon-pool-path.md): --l2-pool-config and --l2-token-file choose it,
// and no legacy flag is passed (no worker token, no gRPC registration, no
// --stargate-address). The replica ID is not an argument: it is the pod UID,
// from the POD_UID variable (Env), which the accounting feed requires
// (D-PXY-15). The platform settings come from cfg.L2: --l2-discovery-seed or
// one --l2-seed per fixed replica, then --tls-cert-path (the L2 CA) or
// --quic-insecure. --max-engine-concurrency is passed when the spec sets it.
// Neither the declaration's content nor status.gpu is an argument, so tuning
// the pool or a GPU type change never rolls the transport (D-DEP-11). Pylon
// opens a serving tunnel only; announcing the pool is the relay's job
// (D-PRL-09).
func Args(ep *pylonv1alpha1.InferenceEndpoint, cfg config.Config) []string {
	args := []string{
		"--upstream-http-base-url=" + UpstreamURL(ep),
		"--model-name=" + escape(ep.Spec.ModelName),
		"--upstream-health-path=" + escape(ep.Spec.Health.Path),
		"--upstream-health-wait-ms=" + strconv.Itoa(UpstreamHealthWait),
		"--l2-pool-config=" + path.Join(DeclarationMountPath, l2.DeclarationKey),
		"--l2-token-file=" + path.Join(TokenMountPath, TokenFile),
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

// D-DEP-09 (SRD MDL-14, PSA-08), D-PXY-15 (SRD PXY-07), D-PXY-08 (SRD
// PXY-14), D-SEC-02 (SRD SEC-L2-02): the Pylons' environment.
//
// Env is Pylon's environment: POD_UID (the replica ID, see Args); with feed,
// the accounting feed, which Pylon serves to the pool relay: PYLON_L2_FEED_LISTEN
// (cfg.L2.FeedListenAddress), the certificate and key from the feed Secret
// (FeedCertificateSecretName) and PYLON_L2_FEED_RELAY_ACCOUNT, the one identity
// allowed to read it (the relay's, checked with the TokenReview API); without
// feed (the Secret is missing for a pool wired before, see Reconcile) none of
// them, and Pylon starts without a feed; PYLON_L2_SESSION_HEADER when
// spec.l2.sessionHeader names a header Pylon accepts; and
// PYLON_PRODUCTION_CONFIG_CHECK=true unless the platform turned it off
// (config.L2Config.ProductionConfigCheck, on by default, off for k3d), which
// makes Pylon refuse --quic-insecure and a plaintext seed at startup.
func Env(ep *pylonv1alpha1.InferenceEndpoint, cfg config.Config, feed bool) []corev1.EnvVar {
	env := []corev1.EnvVar{
		{Name: EnvPodUID, ValueFrom: &corev1.EnvVarSource{
			FieldRef: &corev1.ObjectFieldSelector{APIVersion: "v1", FieldPath: "metadata.uid"},
		}},
	}
	if feed {
		env = append(env,
			corev1.EnvVar{Name: EnvFeedListen, Value: cfg.L2.FeedListenAddress()},
			corev1.EnvVar{Name: EnvFeedCertPath, Value: path.Join(FeedCertMountPath, FeedCertFile)},
			corev1.EnvVar{Name: EnvFeedKeyPath, Value: path.Join(FeedCertMountPath, FeedKeyFile)},
			corev1.EnvVar{Name: EnvFeedRelayAccount, Value: RelayAccount(ep)},
		)
	}
	if ep.Spec.L2 != nil {
		// Validated by l2.RenderAt before a Deployment is written; a name Pylon
		// would refuse is left out here rather than rendered.
		if header, err := l2.SessionHeader(ep.Spec.L2.SessionHeader); err == nil && header != "" {
			env = append(env, corev1.EnvVar{Name: EnvSessionHeader, Value: header})
		}
	}
	if cfg.L2.ProductionConfigCheck {
		env = append(env, corev1.EnvVar{Name: EnvProductionConfigCheck, Value: "true"})
	}
	return env
}

// Deployment renders the transport Deployment of ep with the given replica
// count and the feed settings. The pod template carries SpecHashAnnotation;
// replicas are not part of the hash, so scaling never rolls the pods.
func Deployment(ep *pylonv1alpha1.InferenceEndpoint, cfg config.Config, replicas int32) *appsv1.Deployment {
	return DeploymentWithFeed(ep, cfg, replicas, true)
}

// D-PXY-15 (SRD PXY-07): a pod never waits for a Secret that is missing.
//
// DeploymentWithFeed is Deployment with or without the accounting feed: without
// it the template has no feed environment, port, certificate volume or mount,
// so a pod starts and serves while the feed certificate Secret is missing
// (degraded: the relay reads no feed from it, so it publishes no pool totals).
func DeploymentWithFeed(ep *pylonv1alpha1.InferenceEndpoint, cfg config.Config, replicas int32, feed bool) *appsv1.Deployment {
	template := podTemplate(ep, cfg, feed)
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

// ServiceAccount renders the pool's ServiceAccount, the Pylons' identity with
// the serve right only. Its API token is mounted: the accounting feed checks
// the relay's token with the TokenReview API, which Pylon calls as this
// account (D-PXY-15, FeedClusterRoleBinding). The pool token is a projected
// token of this account with audience stargate.
func ServiceAccount(ep *pylonv1alpha1.InferenceEndpoint) *corev1.ServiceAccount {
	return &corev1.ServiceAccount{
		ObjectMeta:                   objectMeta(ep, ServiceAccountName(ep)),
		AutomountServiceAccountToken: ptr.To(true),
	}
}

// D-DEP-11 (SRD MDL-15, BKD-07): the declaration lives in its own ConfigMap.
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

// D-DEP-09 (SRD MDL-14, PSA-08): the pool's identity and declaration in the
// pod; D-DEP-11 (SRD MDL-15, BKD-07): the declaration mounted as a
// directory.
func podTemplate(ep *pylonv1alpha1.InferenceEndpoint, cfg config.Config, feed bool) corev1.PodTemplateSpec {
	env := Env(ep, cfg, feed)
	mounts := []corev1.VolumeMount{
		{Name: tokenVolume, MountPath: TokenMountPath, ReadOnly: true},
		// No subPath: the kubelet updates a ConfigMap volume in place only
		// when the whole directory is mounted, and a removed key then removes
		// the file, which withdraws the pool (D-DEP-13).
		{Name: declarationVolume, MountPath: DeclarationMountPath, ReadOnly: true},
	}
	if feed {
		// D-PXY-15 (SRD PXY-07): the feed's certificate and key.
		mounts = append(mounts, corev1.VolumeMount{Name: feedCertVolume, MountPath: FeedCertMountPath, ReadOnly: true})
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
	if feed {
		// A prerequisite the platform or cert-manager provides
		// (FeedCertificateSecretName); only rendered while it exists. The key
		// is group readable for the pod's fsGroup only. Pylon loads the
		// certificate once, at startup: a renewal needs a restart.
		volumes = append(volumes, corev1.Volume{
			Name: feedCertVolume,
			VolumeSource: corev1.VolumeSource{Secret: &corev1.SecretVolumeSource{
				SecretName:  FeedCertificateSecretName(ep),
				DefaultMode: ptr.To(secretFileMode),
			}},
		})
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

	ports := []corev1.ContainerPort{{Name: MetricsPortName, ContainerPort: MetricsPort, Protocol: corev1.ProtocolTCP}}
	if feed {
		// D-PXY-15 (SRD PXY-07): the accounting feed the relay dials.
		ports = append(ports, corev1.ContainerPort{Name: FeedPortName, ContainerPort: FeedPort, Protocol: corev1.ProtocolUDP})
	}
	return corev1.PodTemplateSpec{
		ObjectMeta: metav1.ObjectMeta{Labels: objectLabels(ep)},
		Spec: corev1.PodSpec{
			ServiceAccountName: ServiceAccountName(ep),
			// D-PXY-15 (SRD PXY-07): Pylon validates the relay's feed token
			// with the TokenReview API, as its own account, so the pod's API
			// token and CA are mounted. No Service environment variables
			// that could shadow the variables Pylon reads. The pool token is
			// the projected volume above.
			AutomountServiceAccountToken: ptr.To(true),
			EnableServiceLinks:           ptr.To(false),
			// D-DEP-09 (SRD MDL-01, PXY-03): longer than Pylon's shutdown,
			// so in-flight requests finish on a rollout or scale-down.
			// config.Validate requires at least 1.
			TerminationGracePeriodSeconds: ptr.To(cfg.TransportTerminationGracePeriodSeconds),
			SecurityContext: &corev1.PodSecurityContext{
				RunAsNonRoot:   ptr.To(true),
				RunAsUser:      ptr.To(transportUser),
				RunAsGroup:     ptr.To(transportUser),
				FSGroup:        ptr.To(transportUser),
				SeccompProfile: &corev1.SeccompProfile{Type: corev1.SeccompProfileTypeRuntimeDefault},
			},
			Containers: []corev1.Container{{
				Name:            ContainerName,
				Image:           cfg.PylonImage,
				ImagePullPolicy: corev1.PullPolicy(cfg.PylonImagePullPolicy),
				Args:            Args(ep, cfg),
				Env:             env,
				Ports:           ports,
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
