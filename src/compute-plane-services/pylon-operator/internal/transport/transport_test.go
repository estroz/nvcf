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
	"context"
	"fmt"
	"math"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-logr/logr/funcr"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/utils/ptr"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"
	"sigs.k8s.io/controller-runtime/pkg/log"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"

	pylonv1alpha1 "github.com/NVIDIA/nvcf/src/compute-plane-services/pylon-operator/api/v1alpha1"
	"github.com/NVIDIA/nvcf/src/compute-plane-services/pylon-operator/internal/config"
	"github.com/NVIDIA/nvcf/src/compute-plane-services/pylon-operator/internal/l2"
)

const testCA = "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n"

// caSource is the L2 CA ConfigMap in the operator namespace.
func caSource() *corev1.ConfigMap {
	return &corev1.ConfigMap{
		ObjectMeta: metav1.ObjectMeta{Name: testCAConfigMap, Namespace: operatorNamespace},
		Data:       map[string]string{CAKey: testCA},
		BinaryData: map[string][]byte{"extra.der": {1, 2, 3}},
	}
}

// declare renders ep's declaration in a namespace with routing key tenant-a.
func declare(t *testing.T, ep *pylonv1alpha1.InferenceEndpoint) *l2.Rendered {
	t.Helper()
	d, refusal := l2.Render(ep, map[string]string{l2.RoutingKeyLabel: "tenant-a"}, []string{l2.FeatureKVAwareSelection})
	require.Nil(t, refusal)
	return d
}

// fixture runs the Reconciler against a fake client and records every
// write.
type fixture struct {
	t      *testing.T
	client client.WithWatch
	r      *Reconciler
	cfg    config.Config

	mu     sync.Mutex
	writes []string
	logs   strings.Builder
	// clock is the reconciler's clock (the feed certificate's grace).
	clock time.Time
	// fail injects an error for an operation ("get", "create", "update",
	// "patch", "delete") on an object kind in a namespace; nil passes
	// through.
	fail func(op, kind, namespace string) error
}

// feedSecret is the feed certificate Secret of an endpoint, a prerequisite the
// platform provides.
func feedSecret(ep *pylonv1alpha1.InferenceEndpoint) *corev1.Secret {
	return &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: ep.Namespace, Name: FeedCertificateSecretName(ep)}}
}

// newFixture returns a fixture with objs and the feed certificate Secrets of the
// test endpoints "llama" and "mistral"; newBareFixture has none.
func newFixture(t *testing.T, cfg config.Config, objs ...client.Object) *fixture {
	t.Helper()
	secrets := []client.Object{feedSecret(endpoint()), feedSecret(endpointNamed(testNamespace, "mistral", "uid-mistral"))}
	return newBareFixture(t, cfg, append(secrets, objs...)...)
}

func newBareFixture(t *testing.T, cfg config.Config, objs ...client.Object) *fixture {
	t.Helper()
	scheme := runtime.NewScheme()
	require.NoError(t, clientgoscheme.AddToScheme(scheme))
	require.NoError(t, pylonv1alpha1.AddToScheme(scheme))
	f := &fixture{t: t, cfg: cfg}
	f.client = fake.NewClientBuilder().
		WithScheme(scheme).
		WithObjects(objs...).
		WithInterceptorFuncs(interceptor.Funcs{
			Get: func(ctx context.Context, c client.WithWatch, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
				if err := f.hookIn("get", obj, key.Namespace, key.Name); err != nil {
					return err
				}
				return c.Get(ctx, key, obj, opts...)
			},
			Create: func(ctx context.Context, c client.WithWatch, obj client.Object, opts ...client.CreateOption) error {
				if err := f.hook("create", obj); err != nil {
					return err
				}
				return c.Create(ctx, obj, opts...)
			},
			Update: func(ctx context.Context, c client.WithWatch, obj client.Object, opts ...client.UpdateOption) error {
				if err := f.hook("update", obj); err != nil {
					return err
				}
				return c.Update(ctx, obj, opts...)
			},
			Patch: func(ctx context.Context, c client.WithWatch, obj client.Object, patch client.Patch, opts ...client.PatchOption) error {
				if err := f.hook("patch", obj); err != nil {
					return err
				}
				return c.Patch(ctx, obj, patch, opts...)
			},
			Delete: func(ctx context.Context, c client.WithWatch, obj client.Object, opts ...client.DeleteOption) error {
				if err := f.hook("delete", obj); err != nil {
					return err
				}
				return c.Delete(ctx, obj, opts...)
			},
		}).
		Build()
	f.clock = time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
	f.r = New(f.client, cfg)
	f.r.Now = func() time.Time { return f.clock }
	return f
}

func kindOf(obj client.Object) string {
	switch obj.(type) {
	case *appsv1.Deployment:
		return "Deployment"
	case *corev1.ServiceAccount:
		return "ServiceAccount"
	case *corev1.ConfigMap:
		return "ConfigMap"
	case *corev1.Service:
		return "Service"
	case *rbacv1.Role:
		return "Role"
	case *rbacv1.RoleBinding:
		return "RoleBinding"
	case *rbacv1.ClusterRoleBinding:
		return "ClusterRoleBinding"
	case *networkingv1.NetworkPolicy:
		return "NetworkPolicy"
	}
	return fmt.Sprintf("%T", obj)
}

func (f *fixture) hook(op string, obj client.Object) error {
	return f.hookIn(op, obj, obj.GetNamespace(), obj.GetName())
}

// hookIn fails the operation when f.fail says so. The kind of a ConfigMap
// is "Declaration" for a declaration ConfigMap, so the two kinds of
// ConfigMap can fail separately.
func (f *fixture) hookIn(op string, obj client.Object, namespace, name string) error {
	kind := kindOf(obj)
	failKind := kind
	if kind == "ConfigMap" && strings.HasSuffix(name, "-l2") {
		failKind = "Declaration"
	}
	if f.fail != nil {
		if err := f.fail(op, failKind, namespace); err != nil {
			return err
		}
	}
	if op != "get" {
		f.mu.Lock()
		f.writes = append(f.writes, fmt.Sprintf("%s %s %s/%s", op, kind, namespace, name))
		f.mu.Unlock()
	}
	return nil
}

// takeWrites returns and clears the recorded writes.
func (f *fixture) takeWrites() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	w := f.writes
	f.writes = nil
	return w
}

func (f *fixture) ctx() context.Context {
	logger := funcr.New(func(prefix, args string) {
		f.mu.Lock()
		defer f.mu.Unlock()
		f.logs.WriteString(prefix + " " + args + "\n")
	}, funcr.Options{Verbosity: 10})
	return log.IntoContext(context.Background(), logger)
}

// reconcile reconciles ep with its declaration.
func (f *fixture) reconcile(ep *pylonv1alpha1.InferenceEndpoint) State {
	f.t.Helper()
	return f.reconcileWith(ep, declare(f.t, ep))
}

func (f *fixture) reconcileWith(ep *pylonv1alpha1.InferenceEndpoint, decl *l2.Rendered) State {
	f.t.Helper()
	st, err := f.r.Reconcile(f.ctx(), ep, decl, false)
	require.NoError(f.t, err)
	return st
}

// reconcileWithdrawing reconciles ep without a declaration while its pool is
// withdrawn in place.
func (f *fixture) reconcileWithdrawing(ep *pylonv1alpha1.InferenceEndpoint) State {
	f.t.Helper()
	st, err := f.r.Reconcile(f.ctx(), ep, nil, true)
	require.NoError(f.t, err)
	return st
}

func (f *fixture) deployment(ep *pylonv1alpha1.InferenceEndpoint) *appsv1.Deployment {
	f.t.Helper()
	d := &appsv1.Deployment{}
	require.NoError(f.t, f.client.Get(context.Background(), client.ObjectKey{Namespace: ep.Namespace, Name: DeploymentName(ep)}, d))
	return d
}

func (f *fixture) relayDeployment(ep *pylonv1alpha1.InferenceEndpoint) *appsv1.Deployment {
	f.t.Helper()
	d := &appsv1.Deployment{}
	require.NoError(f.t, f.client.Get(context.Background(), client.ObjectKey{Namespace: ep.Namespace, Name: RelayName(ep)}, d))
	return d
}

func (f *fixture) noDeployment(ep *pylonv1alpha1.InferenceEndpoint) {
	f.t.Helper()
	err := f.client.Get(context.Background(), client.ObjectKey{Namespace: ep.Namespace, Name: DeploymentName(ep)}, &appsv1.Deployment{})
	assert.True(f.t, apierrors.IsNotFound(err), "Deployment must not exist: %v", err)
}

func (f *fixture) configMap(namespace, name string) *corev1.ConfigMap {
	f.t.Helper()
	cm := &corev1.ConfigMap{}
	require.NoError(f.t, f.client.Get(context.Background(), client.ObjectKey{Namespace: namespace, Name: name}, cm))
	return cm
}

func (f *fixture) serviceAccount(ep *pylonv1alpha1.InferenceEndpoint) *corev1.ServiceAccount {
	f.t.Helper()
	sa := &corev1.ServiceAccount{}
	require.NoError(f.t, f.client.Get(context.Background(), client.ObjectKey{Namespace: ep.Namespace, Name: ServiceAccountName(ep)}, sa))
	return sa
}

// setReadyReplicas plays the Deployment controller.
func (f *fixture) setReadyReplicas(ep *pylonv1alpha1.InferenceEndpoint, n int32) {
	f.t.Helper()
	d := f.deployment(ep)
	d.Status.Replicas, d.Status.ReadyReplicas = n, n
	require.NoError(f.t, f.client.Status().Update(context.Background(), d))
}

func (f *fixture) assertNoCALogged() {
	f.t.Helper()
	f.mu.Lock()
	defer f.mu.Unlock()
	assert.NotContains(f.t, f.logs.String(), "MIIB", "log output")
}

func setReady(ep *pylonv1alpha1.InferenceEndpoint, status metav1.ConditionStatus, reason pylonv1alpha1.ReadyReason) {
	ep.Status.Conditions = []metav1.Condition{{
		Type: string(pylonv1alpha1.ConditionReady), Status: status, Reason: string(reason), Message: "m",
	}}
}

// D-DEP-09 (SRD MDL-01, MDL-14, PSA-08): the pool's objects, in the order a
// new pod needs them.
func TestReconcileCreatesThePool(t *testing.T) {
	f := newFixture(t, testConfig(), caSource())
	ep := endpoint()
	decl := declare(t, ep)

	st := f.reconcileWith(ep, decl)
	assert.Equal(t, State{
		DeploymentName:       "pylon-llama",
		PodLabels:            map[string]string{NameLabel: "pylon", EndpointLabel: "llama"},
		RelayDeploymentName:  "pylon-llama-l2-relay",
		RelayPodLabels:       map[string]string{NameLabel: "pylon-relay", EndpointLabel: "llama"},
		Seed:                 "the L2 discovery seed https://stargate.l2.example:443 (--l2-discovery-seed)",
		DesiredReplicas:      1,
		RelayDesiredReplicas: 2,
		FeedChecked:          true,
		FeedCertificate:      true,
		Generation:           decl.Declaration.Generation,
		DeclarationWritten:   true,
	}, st)
	assert.Equal(t, []string{
		"create ServiceAccount models/pylon-llama",
		"create ServiceAccount models/pylon-llama-l2-relay",
		"create ConfigMap models/pylon-llama-l2",
		"create ConfigMap models/l2-ca",
		"create Service models/pylon-llama",
		"create Role models/pylon-llama-l2-relay",
		"create RoleBinding models/pylon-llama-l2-relay",
		"create ClusterRoleBinding /" + FeedClusterRoleBindingName(endpoint()),
		"create Deployment models/pylon-llama",
		"create Deployment models/pylon-llama-l2-relay",
	}, f.takeWrites(), "identity, declaration, CA, roster and grants exist before the pods that need them; no NetworkPolicy unless the platform turns it on")

	relay := f.relayDeployment(ep)
	assert.Equal(t, RelayDeployment(ep, testConfig(), 2).Spec, relay.Spec)
	assert.True(t, metav1.IsControlledBy(relay, ep))
	svc := &corev1.Service{}
	require.NoError(t, f.client.Get(context.Background(), client.ObjectKey{Namespace: testNamespace, Name: "pylon-llama"}, svc))
	assert.Equal(t, Service(ep).Spec, svc.Spec)
	assert.True(t, metav1.IsControlledBy(svc, ep))
	crb := &rbacv1.ClusterRoleBinding{}
	require.NoError(t, f.client.Get(context.Background(), client.ObjectKey{Name: FeedClusterRoleBindingName(ep)}, crb))
	assert.Equal(t, FeedClusterRoleBinding(ep).Subjects, crb.Subjects)
	assert.Empty(t, crb.OwnerReferences)
	assert.Equal(t, string(testUID), crb.Annotations[AnnotationOwnerUID])

	want := Deployment(ep, testConfig(), 1)
	got := f.deployment(ep)
	assert.Equal(t, want.Labels, got.Labels)
	assert.Equal(t, want.OwnerReferences, got.OwnerReferences)
	assert.Equal(t, want.Spec, got.Spec)

	sa := f.serviceAccount(ep)
	assert.Equal(t, ptr.To(true), sa.AutomountServiceAccountToken)
	assert.Equal(t, objectLabels(ep), sa.Labels)
	assert.True(t, metav1.IsControlledBy(sa, ep))

	cm := f.configMap(testNamespace, "pylon-llama-l2")
	assert.Equal(t, map[string]string{"pool.json": decl.JSON}, cm.Data)
	assert.Contains(t, decl.JSON, `"routing_key":"tenant-a"`)
	assert.True(t, metav1.IsControlledBy(cm, ep))
	assert.Equal(t, objectLabels(ep), cm.Labels)

	replica := f.configMap(testNamespace, testCAConfigMap)
	assert.Equal(t, map[string]string{CAKey: testCA}, replica.Data)
	assert.Equal(t, map[string][]byte{"extra.der": {1, 2, 3}}, replica.BinaryData)
	assert.Equal(t, map[string]string{"app.kubernetes.io/managed-by": "pylon-operator"}, replica.Labels)
	assert.Equal(t, []metav1.OwnerReference{{
		APIVersion: "pylon.nvidia.com/v1alpha1", Kind: "InferenceEndpoint", Name: testName, UID: testUID,
	}}, replica.OwnerReferences, "an owner, not the controller")

	source := f.configMap(operatorNamespace, testCAConfigMap)
	assert.Empty(t, source.Labels, "the source is never modified")
	assert.Empty(t, source.OwnerReferences)
	f.assertNoCALogged()
}

// D-DEP-14 (SRD MDL-18): idempotent; nothing is written while nothing
// changed.
func TestReconcileWritesOnlyOnChange(t *testing.T) {
	f := newFixture(t, testConfig(), caSource())
	ep := endpoint()
	f.reconcile(ep)
	f.takeWrites()

	// The API server adds defaults to the stored template; they must not
	// look like a change.
	d := f.deployment(ep)
	d.Spec.Template.Spec.DNSPolicy = corev1.DNSClusterFirst
	d.Spec.Template.Spec.RestartPolicy = corev1.RestartPolicyAlways
	d.Spec.Template.Spec.Containers[0].TerminationMessagePath = "/dev/termination-log"
	d.Spec.Template.Spec.Containers[0].ImagePullPolicy = corev1.PullIfNotPresent
	d.Spec.RevisionHistoryLimit = ptr.To[int32](10)
	require.NoError(t, f.client.Update(context.Background(), d))
	f.takeWrites()
	f.setReadyReplicas(ep, 1)

	for range 3 {
		st := f.reconcile(ep)
		assert.Equal(t, int32(1), st.ReadyReplicas)
		_, negative := st.FastNegative()
		assert.False(t, negative)
	}
	assert.Empty(t, f.takeWrites(), "nothing changed, nothing written")
	assert.Equal(t, corev1.DNSClusterFirst, f.deployment(ep).Spec.Template.Spec.DNSPolicy)
}

// D-DEP-11 (SRD MDL-15, BKD-07): a tuning change rewrites the declaration
// ConfigMap only; the pod template hash stays and the pods are not rolled.
func TestReconcileTuningRewritesOnlyTheDeclaration(t *testing.T) {
	f := newFixture(t, testConfig(), caSource())
	ep := endpoint()
	f.reconcile(ep)
	f.setReadyReplicas(ep, 1)
	before := f.deployment(ep)
	f.takeWrites()

	for _, tuning := range []*pylonv1alpha1.L2Spec{
		{Weight: ptr.To[int32](10)},
		{Weight: ptr.To[int32](80), Features: []string{l2.FeatureKVAwareSelection}},
		nil,
	} {
		ep.Spec.L2 = tuning
		decl := declare(t, ep)
		f.reconcileWith(ep, decl)
		assert.Equal(t, []string{"update ConfigMap models/pylon-llama-l2"}, f.takeWrites(), "%+v", tuning)
		assert.Equal(t, decl.JSON, f.configMap(testNamespace, "pylon-llama-l2").Data[l2.DeclarationKey])
		after := f.deployment(ep)
		assert.Equal(t, before.Spec.Template.Annotations[SpecHashAnnotation], after.Spec.Template.Annotations[SpecHashAnnotation])
		assert.Equal(t, before.ResourceVersion, after.ResourceVersion, "the Deployment is not written")
	}
}

// D-DEP-11 (SRD MDL-15): what rolls the Pylons, and whether it rolls the relay
// too: the relay's environment carries the engine, the seed, the trust and
// the image, not the Pylons' capacity or session header.
func TestReconcileRollsOnRelevantChange(t *testing.T) {
	tests := []struct {
		name       string
		mutate     func(*pylonv1alpha1.InferenceEndpoint, *config.Config)
		wantArgs   []string
		relayRolls bool
	}{
		{
			name:       "service",
			mutate:     func(ep *pylonv1alpha1.InferenceEndpoint, _ *config.Config) { ep.Spec.Service.Name = "llama-v2" },
			wantArgs:   []string{"--upstream-http-base-url=http://llama-v2.models.svc.cluster.local:8000"},
			relayRolls: true,
		},
		{
			name:       "port",
			mutate:     func(ep *pylonv1alpha1.InferenceEndpoint, _ *config.Config) { ep.Spec.Service.Port = 8080 },
			wantArgs:   []string{"--upstream-http-base-url=http://llama-nim.models.svc.cluster.local:8080"},
			relayRolls: true,
		},
		{
			name:       "health path",
			mutate:     func(ep *pylonv1alpha1.InferenceEndpoint, _ *config.Config) { ep.Spec.Health.Path = "/health" },
			wantArgs:   []string{"--upstream-health-path=/health"},
			relayRolls: true,
		},
		{
			name: "image",
			mutate: func(_ *pylonv1alpha1.InferenceEndpoint, c *config.Config) {
				c.PylonImage = "nvcr.io/nvidia/pylon:0.16.0"
			},
			relayRolls: true,
		},
		{
			name: "seeds",
			mutate: func(_ *pylonv1alpha1.InferenceEndpoint, c *config.Config) {
				c.L2.DiscoverySeed, c.L2.Seeds = "", []string{"stargate:50072=stargate"}
			},
			wantArgs:   []string{"--l2-seed=stargate:50072=stargate"},
			relayRolls: true,
		},
		{
			name:     "capacity",
			mutate:   func(_ *pylonv1alpha1.InferenceEndpoint, c *config.Config) { c.L2.InputTPSCapacity = 1000 },
			wantArgs: []string{"--initial-input-tps=1000"},
		},
		{
			// D-PXY-08 (SRD PXY-14): a Pylon setting; the relay never reads it.
			name: "session header",
			mutate: func(ep *pylonv1alpha1.InferenceEndpoint, _ *config.Config) {
				ep.Spec.L2 = &pylonv1alpha1.L2Spec{SessionHeader: "x-session-id"}
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := testConfig()
			f := newFixture(t, cfg, caSource())
			ep := endpoint()
			f.reconcile(ep)
			f.setReadyReplicas(ep, 1)
			before := f.deployment(ep).Spec.Template.Annotations[SpecHashAnnotation]
			f.takeWrites()

			tt.mutate(ep, &cfg)
			f.r = New(f.client, cfg)
			st := f.reconcile(ep)

			wantWrites := []string{"patch Deployment models/pylon-llama"}
			if tt.relayRolls {
				wantWrites = append(wantWrites, "patch Deployment models/pylon-llama-l2-relay")
			}
			assert.Equal(t, wantWrites, f.takeWrites())
			d := f.deployment(ep)
			assert.NotEqual(t, before, d.Spec.Template.Annotations[SpecHashAnnotation], "rolled")
			assert.Equal(t, RelayDeployment(ep, cfg, RelayReplicas).Spec.Template, f.relayDeployment(ep).Spec.Template)
			assert.Equal(t, Deployment(ep, cfg, 1).Spec.Template, d.Spec.Template)
			for _, a := range tt.wantArgs {
				assert.Contains(t, d.Spec.Template.Spec.Containers[0].Args, a)
			}
			assert.Equal(t, int32(1), st.ReadyReplicas, "old pods count until they go")

			// Converged: a second pass writes nothing.
			f.reconcile(ep)
			assert.Empty(t, f.takeWrites())
		})
	}
}

// A model name change rolls the pods and rewrites the declaration's model.
func TestReconcileModelNameChange(t *testing.T) {
	f := newFixture(t, testConfig(), caSource())
	ep := endpoint()
	f.reconcile(ep)
	f.takeWrites()
	ep.Spec.ModelName = "meta/llama-3.3-70b"
	f.reconcile(ep)
	assert.Equal(t, []string{"update ConfigMap models/pylon-llama-l2", "patch Deployment models/pylon-llama"}, f.takeWrites())
	assert.Contains(t, f.configMap(testNamespace, "pylon-llama-l2").Data[l2.DeclarationKey], `"models":[{"name":"meta/llama-3.3-70b"}]`)
	assert.Contains(t, f.deployment(ep).Spec.Template.Spec.Containers[0].Args, "--model-name=meta/llama-3.3-70b")
}

// A GPU type change updates status.gpu only; the transport keeps its pods.
func TestReconcileKeepsPodsOnGPUTypeChange(t *testing.T) {
	f := newFixture(t, testConfig(), caSource())
	ep := endpoint()
	f.reconcile(ep)
	hash := f.deployment(ep).Spec.Template.Annotations[SpecHashAnnotation]
	f.takeWrites()

	for _, product := range []string{"NVIDIA-GB10", "NVIDIA-GB300"} {
		ep.Status.GPU = &pylonv1alpha1.GPUStatus{Product: product, Source: pylonv1alpha1.GPUSourceNodeLabels}
		f.reconcile(ep)
		assert.Empty(t, f.takeWrites(), product)
		assert.Equal(t, hash, f.deployment(ep).Spec.Template.Annotations[SpecHashAnnotation], product)
	}
}

func TestReconcileReplicasFromConfig(t *testing.T) {
	cfg := testConfig()
	cfg.TransportReplicas = 3
	f := newFixture(t, cfg, caSource())
	ep := endpoint()
	st := f.reconcile(ep)
	assert.Equal(t, int32(3), *f.deployment(ep).Spec.Replicas)
	assert.Equal(t, int32(3), st.DesiredReplicas)
	_, ok := st.FastNegative()
	assert.False(t, ok, "pods that have not joined yet are the observer's to judge")

	// A changed replica count is written without rolling the pods.
	hash := f.deployment(ep).Spec.Template.Annotations[SpecHashAnnotation]
	cfg.TransportReplicas = 2
	f.r = New(f.client, cfg)
	f.takeWrites()
	f.reconcile(ep)
	assert.Equal(t, []string{"patch Deployment models/pylon-llama"}, f.takeWrites())
	assert.Equal(t, int32(2), *f.deployment(ep).Spec.Replicas)
	assert.Equal(t, hash, f.deployment(ep).Spec.Template.Annotations[SpecHashAnnotation])
}

func TestReconcileScalesToZeroOnModelNameMismatch(t *testing.T) {
	cfg := testConfig()
	cfg.TransportReplicas = 2
	f := newFixture(t, cfg, caSource())
	ep := endpoint()
	setReady(ep, metav1.ConditionTrue, pylonv1alpha1.ReadyReasonHealthProbeSucceeded)
	f.reconcile(ep)
	f.setReadyReplicas(ep, 2)
	hash := f.deployment(ep).Spec.Template.Annotations[SpecHashAnnotation]

	// Mismatch: scale to zero without rolling and without a withdrawal: the
	// declaration stays.
	setReady(ep, metav1.ConditionFalse, pylonv1alpha1.ReadyReasonModelNameMismatch)
	f.takeWrites()
	st := f.reconcile(ep)
	assert.Equal(t, []string{"patch Deployment models/pylon-llama", "patch Deployment models/pylon-llama-l2-relay"}, f.takeWrites(), "the relay stops with the transport")
	assert.True(t, st.ScaledToZero)
	assert.Equal(t, int32(0), st.DesiredReplicas)
	assert.Equal(t, int32(0), st.RelayDesiredReplicas)
	assert.Equal(t, int32(0), *f.deployment(ep).Spec.Replicas)
	assert.Equal(t, int32(0), *f.relayDeployment(ep).Spec.Replicas)
	assert.Equal(t, hash, f.deployment(ep).Spec.Template.Annotations[SpecHashAnnotation])
	assert.Contains(t, f.configMap(testNamespace, "pylon-llama-l2").Data, l2.DeclarationKey)
	verdict, ok := st.FastNegative()
	require.True(t, ok)
	assert.Equal(t, FastNegative{
		Reason:  pylonv1alpha1.L2RoutableReasonScaledToZero,
		Message: `Transport Deployment "pylon-llama" and relay Deployment "pylon-llama-l2-relay" are scaled to zero while Ready is False with reason ModelNameMismatch`,
	}, verdict)

	// Still mismatched: nothing to write.
	f.reconcile(ep)
	assert.Empty(t, f.takeWrites())

	// Corrected (another Ready reason, or True): the count comes back.
	for _, reason := range []pylonv1alpha1.ReadyReason{pylonv1alpha1.ReadyReasonHealthProbeFailed, pylonv1alpha1.ReadyReasonHealthProbeSucceeded} {
		status := metav1.ConditionFalse
		if reason == pylonv1alpha1.ReadyReasonHealthProbeSucceeded {
			status = metav1.ConditionTrue
		}
		setReady(ep, metav1.ConditionFalse, pylonv1alpha1.ReadyReasonModelNameMismatch)
		f.reconcile(ep)
		setReady(ep, status, reason)
		st = f.reconcile(ep)
		assert.False(t, st.ScaledToZero, reason)
		assert.Equal(t, int32(2), *f.deployment(ep).Spec.Replicas, reason)
		assert.Equal(t, RelayReplicas, *f.relayDeployment(ep).Spec.Replicas, reason)
		assert.Equal(t, hash, f.deployment(ep).Spec.Template.Annotations[SpecHashAnnotation], reason)
		_, ok = st.FastNegative()
		assert.False(t, ok, reason)
	}
}

func TestReconcileCreatesScaledToZero(t *testing.T) {
	f := newFixture(t, testConfig(), caSource())
	ep := endpoint()
	setReady(ep, metav1.ConditionFalse, pylonv1alpha1.ReadyReasonModelNameMismatch)
	st := f.reconcile(ep)
	assert.Equal(t, int32(0), *f.deployment(ep).Spec.Replicas)
	assert.Equal(t, int32(0), *f.relayDeployment(ep).Spec.Replicas)
	assert.True(t, st.ScaledToZero)
}

// D-DEP-08 (SRD MDL-13): a refused declaration renders no pool; a transport
// rendered earlier is scaled to zero, and nothing else is written. The
// caller withdraws the pool first (TestRemoveDeclaration); this reconciler
// only holds the replicas while it does.
func TestReconcileWithoutDeclaration(t *testing.T) {
	f := newFixture(t, testConfig(), caSource())
	ep := endpoint()
	st := f.reconcileWith(ep, nil)
	assert.Empty(t, f.takeWrites(), "no pool is rendered")
	f.noDeployment(ep)
	assert.True(t, st.NotAccepted)
	verdict, ok := st.FastNegative()
	require.True(t, ok)
	assert.Equal(t, FastNegative{
		Reason:  pylonv1alpha1.L2RoutableReasonNotAccepted,
		Message: "L2Accepted is False, so the pool is not declared and the relay and the transport are scaled to zero",
	}, verdict)

	// Rendered, then refused (the routing key label was removed). While the
	// pool is withdrawn the relay, which carries the withdrawal, and the
	// transport keep running and nothing is written.
	f.reconcile(ep)
	f.setReadyReplicas(ep, 1)
	before := f.configMap(testNamespace, "pylon-llama-l2").Data
	f.takeWrites()
	st = f.reconcileWithdrawing(ep)
	assert.Empty(t, f.takeWrites())
	assert.Equal(t, int32(1), *f.deployment(ep).Spec.Replicas)
	assert.Equal(t, RelayReplicas, *f.relayDeployment(ep).Spec.Replicas, "D-DEP-13: the relay stays until its pool left L2")
	assert.Equal(t, RelayReplicas, st.RelayDesiredReplicas)
	assert.True(t, st.NotAccepted)
	assert.True(t, st.Withdrawing)
	assert.False(t, st.ScaledDown)
	verdict, ok = st.FastNegative()
	assert.True(t, ok, "NotAccepted while the pods withdraw, whatever they report")
	assert.Equal(t, pylonv1alpha1.L2RoutableReasonNotAccepted, verdict.Reason)

	// Withdrawn: scaled to zero once; the declaration is the caller's.
	st = f.reconcileWith(ep, nil)
	assert.Equal(t, []string{"patch Deployment models/pylon-llama", "patch Deployment models/pylon-llama-l2-relay"}, f.takeWrites(), "both are scaled to zero together")
	assert.Equal(t, int32(0), *f.deployment(ep).Spec.Replicas)
	assert.Equal(t, int32(0), *f.relayDeployment(ep).Spec.Replicas)
	assert.Equal(t, int32(1), st.ReadyReplicas)
	assert.True(t, st.ScaledDown)
	assert.False(t, st.Withdrawing)
	assert.Equal(t, before, f.configMap(testNamespace, "pylon-llama-l2").Data)
	st = f.reconcileWith(ep, nil)
	assert.Empty(t, f.takeWrites())
	assert.False(t, st.ScaledDown)

	// Withdrawing never scales a transport up.
	st = f.reconcileWithdrawing(ep)
	assert.Empty(t, f.takeWrites())
	assert.Equal(t, int32(0), *f.deployment(ep).Spec.Replicas)
	assert.False(t, st.Withdrawing)
	_, ok = st.FastNegative()
	assert.True(t, ok)

	// Accepted again: back to the configured count.
	st = f.reconcile(ep)
	assert.False(t, st.NotAccepted)
	assert.Equal(t, int32(1), *f.deployment(ep).Spec.Replicas)

	// A model name mismatch scales to zero even while withdrawing.
	setReady(ep, metav1.ConditionFalse, pylonv1alpha1.ReadyReasonModelNameMismatch)
	f.takeWrites()
	st = f.reconcileWithdrawing(ep)
	assert.Equal(t, []string{"patch Deployment models/pylon-llama", "patch Deployment models/pylon-llama-l2-relay"}, f.takeWrites())
	assert.Equal(t, int32(0), *f.deployment(ep).Spec.Replicas)
	assert.False(t, st.Withdrawing)
	assert.True(t, st.ScaledToZero)
}

// D-DEP-13 (SRD MDL-17): DeclarationWritten tells a written pool.json, which
// moves status.l2.declaredAt, from an unchanged one or a label repair.
func TestDeclarationWritten(t *testing.T) {
	f := newFixture(t, testConfig(), caSource())
	ep := endpoint()
	assert.True(t, f.reconcile(ep).DeclarationWritten, "created")
	assert.False(t, f.reconcile(ep).DeclarationWritten, "unchanged")
	cm := f.configMap(testNamespace, "pylon-llama-l2")
	delete(cm.Labels, config.ManagedByLabel)
	require.NoError(t, f.client.Update(context.Background(), cm))
	assert.False(t, f.reconcile(ep).DeclarationWritten, "a label repair only")
	ep.Spec.L2 = &pylonv1alpha1.L2Spec{Weight: ptr.To[int32](5)}
	assert.True(t, f.reconcile(ep).DeclarationWritten, "tuned")
	assert.False(t, f.reconcileWith(ep, nil).DeclarationWritten, "refused")
}

// D-DEP-03 (SRD MDL-01): Declaration reads back what the ConfigMap holds,
// the floor of the next generation.
func TestDeclaration(t *testing.T) {
	f := newFixture(t, testConfig(), caSource())
	ep := endpoint()
	got, err := f.r.Declaration(f.ctx(), ep)
	require.NoError(t, err)
	assert.Equal(t, Declared{}, got, "none yet")

	decl := declare(t, ep)
	f.reconcileWith(ep, decl)
	got, err = f.r.Declaration(f.ctx(), ep)
	require.NoError(t, err)
	assert.Equal(t, Declared{Exists: true, Declared: true, Generation: decl.Declaration.Generation}, got)

	_, err = f.r.RemoveDeclaration(f.ctx(), ep, nil)
	require.NoError(t, err)
	got, err = f.r.Declaration(f.ctx(), ep)
	require.NoError(t, err)
	assert.Equal(t, Declared{Exists: true}, got, "withdrawn in place")

	cm := f.configMap(testNamespace, "pylon-llama-l2")
	cm.Data = map[string]string{l2.DeclarationKey: "not json"}
	require.NoError(t, f.client.Update(context.Background(), cm))
	got, err = f.r.Declaration(f.ctx(), ep)
	require.NoError(t, err)
	assert.Equal(t, Declared{Exists: true, Declared: true}, got, "an unreadable generation is no floor")

	// D-DEP-03 (SRD MDL-01): a tenant's value above the int64 range
	// saturates, so the floor ignores it as implausible; a negative or
	// fractional one is none.
	for written, want := range map[string]int64{
		`{"generation":9223372036854775807}`: math.MaxInt64,
		`{"generation":9223372036854775808}`: math.MaxInt64,
		`{"generation":1e30}`:                math.MaxInt64,
		`{"generation":-5}`:                  0,
		`{"generation":1.5}`:                 0,
		`{"generation":"1796342400000"}`:     0,
		`{"generation":1796342400000,"x":1}`: 1796342400000,
	} {
		cm := f.configMap(testNamespace, "pylon-llama-l2")
		cm.Data = map[string]string{l2.DeclarationKey: written}
		require.NoError(t, f.client.Update(context.Background(), cm))
		got, err = f.r.Declaration(f.ctx(), ep)
		require.NoError(t, err)
		assert.Equal(t, Declared{Exists: true, Declared: true, Generation: want}, got, written)
	}

	other := endpointNamed(testNamespace, "mistral", "uid-mistral")
	foreign := &corev1.ConfigMap{
		ObjectMeta: metav1.ObjectMeta{Name: "pylon-mistral-l2", Namespace: testNamespace},
		Data:       map[string]string{l2.DeclarationKey: `{"generation":99}`},
	}
	require.NoError(t, f.client.Create(context.Background(), foreign))
	got, err = f.r.Declaration(f.ctx(), other)
	require.NoError(t, err)
	assert.Equal(t, Declared{}, got, "not the endpoint's")

	f.fail = func(o, kind, _ string) error {
		if o == "get" && kind == "Declaration" {
			return fmt.Errorf("apiserver says no")
		}
		return nil
	}
	_, err = f.r.Declaration(f.ctx(), ep)
	assert.ErrorContains(t, err, "apiserver says no")
}

// D-DEP-09 (SRD MDL-14), D-SEC-02 (SRD SEC-L2-02): the L2 CA comes from the
// platform and is copied next to every pool.
func TestReconcileCA(t *testing.T) {
	t.Run("missing", func(t *testing.T) {
		f := newFixture(t, testConfig())
		ep := endpoint()
		st := f.reconcile(ep)
		require.NotNil(t, st.Problem)
		assert.Equal(t, Problem{
			Reason:  pylonv1alpha1.L2AcceptedReasonCABundleMissing,
			Message: "L2 and feed CA ConfigMap pylon-operator/l2-ca not found; the transport and relay Deployments are not created or updated until it exists",
		}, *st.Problem)
		f.noDeployment(ep)
		_, ok := st.FastNegative()
		assert.False(t, ok)

		// The source arrives: the next reconcile creates the rest.
		require.NoError(t, f.client.Create(context.Background(), caSource()))
		f.takeWrites()
		st = f.reconcile(ep)
		assert.Nil(t, st.Problem)
		assert.Equal(t, []string{
			"create ConfigMap models/l2-ca",
			"create Service models/pylon-llama",
			"create Role models/pylon-llama-l2-relay",
			"create RoleBinding models/pylon-llama-l2-relay",
			"create ClusterRoleBinding /" + FeedClusterRoleBindingName(endpoint()),
			"create Deployment models/pylon-llama",
			"create Deployment models/pylon-llama-l2-relay",
		}, f.takeWrites())
	})

	t.Run("no ca.crt key", func(t *testing.T) {
		cm := caSource()
		cm.Data = map[string]string{"tls.crt": "x"}
		f := newFixture(t, testConfig(), cm)
		st := f.reconcile(endpoint())
		require.NotNil(t, st.Problem)
		assert.Equal(t, "L2 and feed CA ConfigMap pylon-operator/l2-ca has no ca.crt key; the transport and relay Deployments are not created or updated until it exists", st.Problem.Message)
	})

	t.Run("ca.crt as binary data", func(t *testing.T) {
		cm := caSource()
		cm.Data = nil
		cm.BinaryData = map[string][]byte{CAKey: []byte(testCA)}
		f := newFixture(t, testConfig(), cm)
		assert.Nil(t, f.reconcile(endpoint()).Problem)
	})

	t.Run("insecure needs none", func(t *testing.T) {
		cfg := testConfig()
		cfg.L2.CAConfigMap, cfg.L2.TLSInsecure = "", true
		cfg.L2.FeedCAConfigMap, cfg.L2.FeedTLSInsecure = "", true
		f := newFixture(t, cfg)
		assert.Nil(t, f.reconcile(endpoint()).Problem)
		assert.Equal(t, []string{
			"create ServiceAccount models/pylon-llama",
			"create ServiceAccount models/pylon-llama-l2-relay",
			"create ConfigMap models/pylon-llama-l2",
			"create Service models/pylon-llama",
			"create Role models/pylon-llama-l2-relay",
			"create RoleBinding models/pylon-llama-l2-relay",
			"create ClusterRoleBinding /" + FeedClusterRoleBindingName(endpoint()),
			"create Deployment models/pylon-llama",
			"create Deployment models/pylon-llama-l2-relay",
		}, f.takeWrites())
	})

	t.Run("rotated", func(t *testing.T) {
		f := newFixture(t, testConfig(), caSource())
		ep := endpoint()
		f.reconcile(ep)
		f.takeWrites()
		src := f.configMap(operatorNamespace, testCAConfigMap)
		src.Data[CAKey] = "rotated"
		src.BinaryData = nil
		require.NoError(t, f.client.Update(context.Background(), src))
		f.takeWrites()
		f.reconcile(ep)
		assert.Equal(t, []string{"update ConfigMap models/l2-ca"}, f.takeWrites(), "no Deployment roll")
		replica := f.configMap(testNamespace, testCAConfigMap)
		assert.Equal(t, "rotated", replica.Data[CAKey])
		assert.Empty(t, replica.BinaryData)
		f.assertNoCALogged()
	})

	t.Run("owned by every endpoint", func(t *testing.T) {
		f := newFixture(t, testConfig(), caSource())
		a := endpoint()
		b := endpointNamed(testNamespace, "mistral", "uid-mistral")
		for range 2 {
			f.reconcile(a)
			f.reconcile(b)
		}
		refs := f.configMap(testNamespace, testCAConfigMap).OwnerReferences
		require.Len(t, refs, 2)
		assert.Equal(t, testUID, refs[0].UID)
		assert.Equal(t, "mistral", refs[1].Name)
		for _, ref := range refs {
			assert.Nil(t, ref.Controller)
		}
	})

	t.Run("in the operator namespace the source is mounted", func(t *testing.T) {
		f := newFixture(t, testConfig(), caSource())
		ep := endpointNamed(operatorNamespace, testName, testUID)
		require.NoError(t, f.client.Create(context.Background(), feedSecret(ep)))
		assert.Nil(t, f.reconcile(ep).Problem)
		assert.NotContains(t, f.takeWrites(), "create ConfigMap pylon-operator/l2-ca")
		assert.Empty(t, f.configMap(operatorNamespace, testCAConfigMap).OwnerReferences)
	})

	t.Run("missing later keeps the Deployment but scales it to zero", func(t *testing.T) {
		f := newFixture(t, testConfig(), caSource())
		ep := endpoint()
		f.reconcile(ep)
		f.setReadyReplicas(ep, 1)
		require.NoError(t, f.client.Delete(context.Background(), caSource()))
		f.takeWrites()

		// A spec change is not applied to the Deployment while the CA is
		// missing; the declaration still follows the spec.
		ep.Spec.Health.Path = "/other"
		st := f.reconcile(ep)
		require.NotNil(t, st.Problem)
		assert.Empty(t, f.takeWrites())
		assert.Equal(t, int32(1), st.DesiredReplicas)
		assert.Equal(t, int32(1), st.ReadyReplicas)
		assert.NotContains(t, f.deployment(ep).Spec.Template.Spec.Containers[0].Args, "--upstream-health-path=/other")

		setReady(ep, metav1.ConditionFalse, pylonv1alpha1.ReadyReasonModelNameMismatch)
		st = f.reconcile(ep)
		assert.Equal(t, []string{"patch Deployment models/pylon-llama", "patch Deployment models/pylon-llama-l2-relay"}, f.takeWrites())
		assert.Equal(t, int32(0), *f.deployment(ep).Spec.Replicas)
		assert.Equal(t, int32(0), st.DesiredReplicas)
	})
}

// D-DEP-14 (SRD MDL-18): only objects carrying the managed-by label and the
// endpoint's owner reference are written; a same-named object that does not
// is reported and left alone.
func TestReconcileConflicts(t *testing.T) {
	foreignSA := &corev1.ServiceAccount{ObjectMeta: metav1.ObjectMeta{Name: "pylon-llama", Namespace: testNamespace}}
	foreignDecl := &corev1.ConfigMap{
		ObjectMeta: metav1.ObjectMeta{Name: "pylon-llama-l2", Namespace: testNamespace},
		Data:       map[string]string{"pool.json": "users-own"},
	}
	foreignCA := &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Name: testCAConfigMap, Namespace: testNamespace}}
	foreignDeployment := Deployment(endpoint(), testConfig(), 1)
	foreignDeployment.OwnerReferences[0].UID = "someone-else"
	foreignDeployment.OwnerReferences[0].Name = "someone-else"
	tests := []struct {
		name    string
		objects []client.Object
		wantMsg string
	}{
		{
			name:    "ServiceAccount not controlled by the endpoint",
			objects: []client.Object{foreignSA},
			wantMsg: `ServiceAccount "pylon-llama" exists and is not controlled by this InferenceEndpoint; the pool is not rendered until it is removed`,
		},
		{
			name:    "declaration ConfigMap not controlled by the endpoint",
			objects: []client.Object{foreignDecl},
			wantMsg: `ConfigMap "pylon-llama-l2" exists and is not controlled by this InferenceEndpoint; the pool is not rendered until it is removed`,
		},
		{
			name:    "CA ConfigMap not managed by the operator",
			objects: []client.Object{foreignCA},
			wantMsg: `ConfigMap "l2-ca" exists and is not managed by pylon-operator; the pool is not rendered until it is removed`,
		},
		{
			name:    "Deployment controlled by something else",
			objects: []client.Object{foreignDeployment},
			wantMsg: `Deployment "pylon-llama" exists and is not controlled by this InferenceEndpoint; the pool is not rendered until it is removed`,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := newFixture(t, testConfig(), append(tt.objects, caSource())...)
			st := f.reconcile(endpoint())
			require.NotNil(t, st.Problem)
			assert.Equal(t, Problem{Reason: pylonv1alpha1.L2AcceptedReasonObjectConflict, Message: tt.wantMsg}, *st.Problem)
			for _, w := range f.takeWrites() {
				assert.NotContains(t, w, "Deployment", "no Deployment write")
				assert.False(t, strings.HasPrefix(w, "update") || strings.HasPrefix(w, "patch"), "foreign objects are left alone: %s", w)
			}
			if tt.objects[0] == foreignDecl {
				assert.Equal(t, "users-own", f.configMap(testNamespace, "pylon-llama-l2").Data["pool.json"])
			}
		})
	}

	// Recreated under the same name before garbage collection removed the
	// previous endpoint's pool.
	previous := endpointNamed(testNamespace, testName, "uid-previous")
	for _, obj := range []client.Object{Deployment(previous, testConfig(), 1), ServiceAccount(previous), DeclarationConfigMap(previous, "{}")} {
		t.Run(kindOf(obj)+" of the previous endpoint", func(t *testing.T) {
			f := newFixture(t, testConfig(), caSource(), obj)
			st := f.reconcile(endpoint())
			require.NotNil(t, st.Problem)
			assert.Equal(t, pylonv1alpha1.L2AcceptedReasonObjectConflict, st.Problem.Reason)
			assert.Equal(t, fmt.Sprintf(`%s %q still belongs to a deleted InferenceEndpoint of the same name; the pool is rendered once garbage collection removes it`,
				kindOf(obj), obj.GetName()), st.Problem.Message)
		})
	}

	// D-DEP-14 (SRD MDL-18, SVC-04): a create that finds the name taken
	// although the cache had no such object reads it past the cache. The
	// endpoint's own object, created by its previous reconcile and not yet in
	// the cache, is retried, not reported; so is one deleted again since.
	// Another owner's is a conflict.
	ep := endpoint()
	owned := map[string]client.Object{
		"ServiceAccount": ServiceAccount(ep),
		"Declaration":    DeclarationConfigMap(ep, "{}"),
		"Deployment":     Deployment(ep, testConfig(), 1),
	}
	for _, kind := range []string{"ServiceAccount", "Declaration", "Deployment"} {
		alreadyExists := func(op, k, _ string) error {
			if op == "create" && k == kind {
				return apierrors.NewAlreadyExists(schema.GroupResource{Resource: kind}, "x")
			}
			return nil
		}
		t.Run(kind+" invisible to the cache, ours", func(t *testing.T) {
			f := newFixture(t, testConfig(), caSource())
			f.fail = alreadyExists
			f.r.APIReader = liveReader(t, owned[kind])
			st := f.reconcile(endpoint())
			assert.Nil(t, st.Problem)
			assert.Equal(t, RetryDelay, st.RetryAfter)
		})
		t.Run(kind+" invisible to the cache, deleted again", func(t *testing.T) {
			f := newFixture(t, testConfig(), caSource())
			f.fail = alreadyExists
			st := f.reconcile(endpoint())
			assert.Nil(t, st.Problem)
			assert.Equal(t, RetryDelay, st.RetryAfter)
		})
		t.Run(kind+" invisible to the cache, another owner's", func(t *testing.T) {
			f := newFixture(t, testConfig(), caSource())
			f.fail = alreadyExists
			foreign := owned[kind].DeepCopyObject().(client.Object)
			foreign.SetOwnerReferences([]metav1.OwnerReference{{APIVersion: "v1", Kind: "ConfigMap", Name: "someone-else", UID: "uid-else", Controller: ptr.To(true)}})
			f.r.APIReader = liveReader(t, foreign)
			st := f.reconcile(endpoint())
			require.NotNil(t, st.Problem)
			assert.Equal(t, pylonv1alpha1.L2AcceptedReasonObjectConflict, st.Problem.Reason)
			assert.Contains(t, st.Problem.Message, "is not controlled by this InferenceEndpoint")
			assert.Zero(t, st.RetryAfter)
			assert.Equal(t, int32(0), st.DesiredReplicas)
		})
		t.Run(kind+" invisible to the cache, live read fails", func(t *testing.T) {
			f := newFixture(t, testConfig(), caSource())
			f.fail = alreadyExists
			f.r.APIReader = failingReader(t)
			_, err := f.r.Reconcile(f.ctx(), endpoint(), declare(t, endpoint()), false)
			assert.ErrorContains(t, err, "apiserver says no")
		})
	}
}

// liveReader reads objs past the cache.
func liveReader(t *testing.T, objs ...client.Object) client.Reader {
	t.Helper()
	scheme := runtime.NewScheme()
	require.NoError(t, clientgoscheme.AddToScheme(scheme))
	require.NoError(t, pylonv1alpha1.AddToScheme(scheme))
	return fake.NewClientBuilder().WithScheme(scheme).WithObjects(objs...).Build()
}

// failingReader fails every read.
func failingReader(t *testing.T) client.Reader {
	t.Helper()
	scheme := runtime.NewScheme()
	require.NoError(t, clientgoscheme.AddToScheme(scheme))
	return fake.NewClientBuilder().WithScheme(scheme).WithInterceptorFuncs(interceptor.Funcs{
		Get: func(context.Context, client.WithWatch, client.ObjectKey, client.Object, ...client.GetOption) error {
			return fmt.Errorf("apiserver says no")
		},
	}).Build()
}

// D-DEP-14 (SRD MDL-18, SVC-04): endpoints of one namespace reconcile at
// once and share the L2 CA copy. Two created together both find no copy and
// both create it: the loser renders its transport anyway and retries the
// copy, which is never reported as a conflict.
func TestReplicaCreatedTogether(t *testing.T) {
	f := newFixture(t, testConfig(), caSource())
	eps := []*pylonv1alpha1.InferenceEndpoint{endpoint(), endpointNamed(testNamespace, "mistral", "uid-mistral")}
	decls := []*l2.Rendered{declare(t, eps[0]), declare(t, eps[1])}
	var creates atomic.Int32
	var bothFoundNone sync.WaitGroup
	bothFoundNone.Add(2)
	f.fail = func(op, kind, namespace string) error {
		if op == "create" && kind == "ConfigMap" && namespace == testNamespace && creates.Add(1) <= 2 {
			// Both reconciles found no copy; neither creates it before the
			// other has looked.
			bothFoundNone.Done()
			bothFoundNone.Wait()
		}
		return nil
	}
	states := make([]State, 2)
	errs := make([]error, 2)
	var done sync.WaitGroup
	for i := range eps {
		done.Add(1)
		go func(i int) {
			defer done.Done()
			states[i], errs[i] = f.r.Reconcile(f.ctx(), eps[i], decls[i], false)
		}(i)
	}
	done.Wait()
	f.fail = nil
	retried := 0
	for i := range eps {
		require.NoError(t, errs[i])
		assert.Nil(t, states[i].Problem, eps[i].Name)
		assert.Equal(t, int32(1), *f.deployment(eps[i]).Spec.Replicas, "rendered anyway: %s", eps[i].Name)
		if states[i].RetryAfter > 0 {
			assert.Equal(t, RetryDelay, states[i].RetryAfter)
			retried++
		}
	}
	assert.Equal(t, 1, retried, "the loser retries")
	assert.Len(t, f.configMap(testNamespace, testCAConfigMap).OwnerReferences, 1)

	// The retry adds the loser as an owner.
	for i := range eps {
		st := f.reconcileWith(eps[i], decls[i])
		assert.Zero(t, st.RetryAfter)
	}
	assert.Len(t, f.configMap(testNamespace, testCAConfigMap).OwnerReferences, 2)
}

// The live read after AlreadyExists tells another endpoint's copy from a
// foreign object; an update that conflicts with another reconcile retries.
func TestReplicaRaces(t *testing.T) {
	alreadyExists := func(op, kind, _ string) error {
		if op == "create" && kind == "ConfigMap" {
			return apierrors.NewAlreadyExists(schema.GroupResource{Resource: "configmaps"}, testCAConfigMap)
		}
		return nil
	}
	live := func(t *testing.T, objs ...client.Object) client.Reader {
		scheme := runtime.NewScheme()
		require.NoError(t, clientgoscheme.AddToScheme(scheme))
		return fake.NewClientBuilder().WithScheme(scheme).WithObjects(objs...).Build()
	}
	copyNamed := func(labels map[string]string) *corev1.ConfigMap {
		return &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Name: testCAConfigMap, Namespace: testNamespace, Labels: labels}}
	}

	t.Run("another endpoint's copy", func(t *testing.T) {
		f := newFixture(t, testConfig(), caSource())
		f.fail = alreadyExists
		f.r.APIReader = live(t, copyNamed(map[string]string{config.ManagedByLabel: config.ManagedBy}))
		st := f.reconcile(endpoint())
		assert.Nil(t, st.Problem)
		assert.Equal(t, RetryDelay, st.RetryAfter)
		assert.Equal(t, int32(1), st.DesiredReplicas)
	})

	t.Run("foreign object", func(t *testing.T) {
		f := newFixture(t, testConfig(), caSource())
		f.fail = alreadyExists
		f.r.APIReader = live(t, copyNamed(nil))
		st := f.reconcile(endpoint())
		require.NotNil(t, st.Problem)
		assert.Equal(t, pylonv1alpha1.L2AcceptedReasonObjectConflict, st.Problem.Reason)
		assert.Equal(t, `ConfigMap "l2-ca" exists and is not managed by pylon-operator; the pool is not rendered until it is removed`, st.Problem.Message)
		assert.Zero(t, st.RetryAfter)
		assert.Equal(t, int32(0), st.DesiredReplicas)
	})

	t.Run("deleted again", func(t *testing.T) {
		f := newFixture(t, testConfig(), caSource())
		f.fail = alreadyExists
		st := f.reconcile(endpoint())
		assert.Nil(t, st.Problem)
		assert.Equal(t, RetryDelay, st.RetryAfter)
	})

	t.Run("live read fails", func(t *testing.T) {
		f := newFixture(t, testConfig(), caSource())
		f.fail = alreadyExists
		scheme := runtime.NewScheme()
		require.NoError(t, clientgoscheme.AddToScheme(scheme))
		f.r.APIReader = fake.NewClientBuilder().WithScheme(scheme).WithInterceptorFuncs(interceptor.Funcs{
			Get: func(context.Context, client.WithWatch, client.ObjectKey, client.Object, ...client.GetOption) error {
				return fmt.Errorf("apiserver says no")
			},
		}).Build()
		_, err := f.r.Reconcile(f.ctx(), endpoint(), declare(t, endpoint()), false)
		assert.EqualError(t, err, `reading ConfigMap models/l2-ca: apiserver says no`)
	})

	t.Run("update conflict", func(t *testing.T) {
		f := newFixture(t, testConfig(), caSource())
		f.reconcile(endpoint())
		f.fail = func(op, kind, _ string) error {
			if op == "update" && kind == "ConfigMap" {
				return apierrors.NewConflict(schema.GroupResource{Resource: "configmaps"}, testCAConfigMap, fmt.Errorf("modified"))
			}
			return nil
		}
		other := endpointNamed(testNamespace, "mistral", "uid-mistral")
		st := f.reconcile(other)
		assert.Nil(t, st.Problem)
		assert.Equal(t, RetryDelay, st.RetryAfter)
		assert.Equal(t, int32(1), *f.deployment(other).Spec.Replicas)
	})
}

// D-DEP-14 (SRD MDL-18): owned objects that drift are restored.
func TestReconcileRestoresDrift(t *testing.T) {
	f := newFixture(t, testConfig(), caSource())
	ep := endpoint()
	f.reconcile(ep)
	f.takeWrites()

	sa := f.serviceAccount(ep)
	sa.Labels = map[string]string{"team": "a"}
	sa.AutomountServiceAccountToken = ptr.To(true)
	require.NoError(t, f.client.Update(context.Background(), sa))
	cm := f.configMap(testNamespace, "pylon-llama-l2")
	want := cm.Data[l2.DeclarationKey]
	cm.Data = map[string]string{l2.DeclarationKey: "{}", "stray": "x"}
	require.NoError(t, f.client.Update(context.Background(), cm))
	d := f.deployment(ep)
	d.Labels = map[string]string{config.ManagedByLabel: config.ManagedBy, "team": "a"}
	require.NoError(t, f.client.Update(context.Background(), d))
	f.takeWrites()

	f.reconcile(ep)
	assert.Equal(t, []string{
		"patch ServiceAccount models/pylon-llama",
		"update ConfigMap models/pylon-llama-l2",
		"patch Deployment models/pylon-llama",
	}, f.takeWrites())
	sa = f.serviceAccount(ep)
	assert.Equal(t, "a", sa.Labels["team"], "foreign labels stay")
	assert.Equal(t, config.ManagedBy, sa.Labels[config.ManagedByLabel])
	assert.Equal(t, ptr.To(true), sa.AutomountServiceAccountToken)
	assert.Equal(t, map[string]string{l2.DeclarationKey: want}, f.configMap(testNamespace, "pylon-llama-l2").Data)
	got := f.deployment(ep).Labels
	assert.Equal(t, "a", got["team"])
	assert.Equal(t, "llama", got[EndpointLabel])

	f.reconcile(ep)
	assert.Empty(t, f.takeWrites())
}

func TestReconcileReplacesDeploymentWithOtherSelector(t *testing.T) {
	old := Deployment(endpoint(), testConfig(), 1)
	old.Spec.Selector = &metav1.LabelSelector{MatchLabels: map[string]string{"app": "pylon-llama"}}
	old.Status.ReadyReplicas = 1
	f := newFixture(t, testConfig(), caSource(), old)
	ep := endpoint()
	st := f.reconcile(ep)
	assert.Equal(t, []string{
		"create ServiceAccount models/pylon-llama",
		"create ServiceAccount models/pylon-llama-l2-relay",
		"create ConfigMap models/pylon-llama-l2",
		"create ConfigMap models/l2-ca",
		"create Service models/pylon-llama",
		"create Role models/pylon-llama-l2-relay",
		"create RoleBinding models/pylon-llama-l2-relay",
		"create ClusterRoleBinding /" + FeedClusterRoleBindingName(endpoint()),
		"delete Deployment models/pylon-llama",
		"create Deployment models/pylon-llama-l2-relay",
	}, f.takeWrites(), "the relay does not wait for the transport's replacement")
	assert.Equal(t, int32(0), st.ReadyReplicas)
	f.noDeployment(ep)

	f.reconcile(ep)
	assert.Equal(t, []string{"create Deployment models/pylon-llama"}, f.takeWrites())
	assert.Equal(t, PodLabels(ep), f.deployment(ep).Spec.Selector.MatchLabels)
}

func TestReconcileErrors(t *testing.T) {
	boom := fmt.Errorf("apiserver says no")
	tests := []struct {
		name      string
		op        string
		kind      string
		namespace string
		setup     func(*fixture, *pylonv1alpha1.InferenceEndpoint)
		wantErr   string
	}{
		{name: "read Deployment", op: "get", kind: "Deployment", wantErr: `reading Deployment "pylon-llama": apiserver says no`},
		{name: "read ServiceAccount", op: "get", kind: "ServiceAccount", wantErr: `reading ServiceAccount "pylon-llama": apiserver says no`},
		{name: "read declaration", op: "get", kind: "Declaration", wantErr: `reading ConfigMap "pylon-llama-l2": apiserver says no`},
		{name: "read CA source", op: "get", kind: "ConfigMap", namespace: operatorNamespace, wantErr: "reading L2 and feed CA ConfigMap pylon-operator/l2-ca: apiserver says no"},
		{name: "read CA replica", op: "get", kind: "ConfigMap", namespace: testNamespace, wantErr: "reading ConfigMap models/l2-ca: apiserver says no"},
		{name: "create ServiceAccount", op: "create", kind: "ServiceAccount", wantErr: `creating ServiceAccount "pylon-llama": apiserver says no`},
		{name: "create declaration", op: "create", kind: "Declaration", wantErr: `creating ConfigMap "pylon-llama-l2": apiserver says no`},
		{name: "create CA replica", op: "create", kind: "ConfigMap", wantErr: "creating ConfigMap models/l2-ca: apiserver says no"},
		{name: "create Deployment", op: "create", kind: "Deployment", wantErr: `creating Deployment "pylon-llama": apiserver says no`},
		{
			name: "patch ServiceAccount", op: "patch", kind: "ServiceAccount",
			setup: func(f *fixture, ep *pylonv1alpha1.InferenceEndpoint) {
				f.reconcile(ep)
				sa := f.serviceAccount(ep)
				sa.AutomountServiceAccountToken = nil
				require.NoError(f.t, f.client.Update(context.Background(), sa))
			},
			wantErr: `updating ServiceAccount "pylon-llama": apiserver says no`,
		},
		{
			name: "update declaration", op: "update", kind: "Declaration",
			setup: func(f *fixture, ep *pylonv1alpha1.InferenceEndpoint) {
				f.reconcile(ep)
				ep.Spec.L2 = &pylonv1alpha1.L2Spec{Weight: ptr.To[int32](1)}
			},
			wantErr: `updating ConfigMap "pylon-llama-l2": apiserver says no`,
		},
		{
			name: "update CA replica", op: "update", kind: "ConfigMap",
			setup: func(f *fixture, ep *pylonv1alpha1.InferenceEndpoint) {
				f.reconcile(ep)
				src := f.configMap(operatorNamespace, testCAConfigMap)
				src.Data[CAKey] = "rotated"
				require.NoError(f.t, f.client.Update(context.Background(), src))
			},
			wantErr: "updating ConfigMap models/l2-ca: apiserver says no",
		},
		{
			name: "patch Deployment", op: "patch", kind: "Deployment",
			setup: func(f *fixture, ep *pylonv1alpha1.InferenceEndpoint) {
				f.reconcile(ep)
				ep.Spec.Health.Path = "/other"
			},
			wantErr: `updating Deployment "pylon-llama": apiserver says no`,
		},
		{
			name: "scale down while blocked", op: "patch", kind: "Deployment",
			setup: func(f *fixture, ep *pylonv1alpha1.InferenceEndpoint) {
				f.reconcile(ep)
				require.NoError(f.t, f.client.Delete(context.Background(), caSource()))
				setReady(ep, metav1.ConditionFalse, pylonv1alpha1.ReadyReasonModelNameMismatch)
			},
			wantErr: `updating Deployment "pylon-llama": apiserver says no`,
		},
		{
			name: "delete Deployment", op: "delete", kind: "Deployment",
			setup: func(f *fixture, ep *pylonv1alpha1.InferenceEndpoint) {
				f.reconcile(ep)
				d := f.deployment(ep)
				require.NoError(f.t, f.client.Delete(context.Background(), d))
				d.ResourceVersion = ""
				d.Spec.Selector = &metav1.LabelSelector{MatchLabels: map[string]string{"app": "old"}}
				require.NoError(f.t, f.client.Create(context.Background(), d))
			},
			wantErr: `deleting Deployment "pylon-llama" to change its selector: apiserver says no`,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := newFixture(t, testConfig(), caSource())
			ep := endpoint()
			if tt.setup != nil {
				tt.setup(f, ep)
			}
			f.fail = func(op, kind, namespace string) error {
				if op == tt.op && kind == tt.kind && (tt.namespace == "" || tt.namespace == namespace) {
					return boom
				}
				return nil
			}
			st, err := f.r.Reconcile(f.ctx(), ep, declare(t, ep), false)
			require.Error(t, err)
			assert.EqualError(t, err, tt.wantErr)
			assert.Equal(t, "pylon-llama", st.DeploymentName)
			f.assertNoCALogged()
		})
	}
}

// D-DEP-13 (SRD MDL-17, PRL-02): the key goes, the ConfigMap stays.
func TestRemoveDeclaration(t *testing.T) {
	f := newFixture(t, testConfig(), caSource())
	ep := endpoint()
	f.reconcile(ep)
	cm := f.configMap(testNamespace, "pylon-llama-l2")
	cm.Data["note"] = "kept"
	require.NoError(t, f.client.Update(context.Background(), cm))
	f.takeWrites()

	prior, err := f.r.RemoveDeclaration(f.ctx(), ep, nil)
	require.NoError(t, err)
	assert.Equal(t, Declared{Exists: true, Declared: true, Generation: declare(t, ep).Declaration.Generation}, prior, "removed by this call")
	assert.Equal(t, []string{"update ConfigMap models/pylon-llama-l2"}, f.takeWrites())
	cm = f.configMap(testNamespace, "pylon-llama-l2")
	assert.Equal(t, map[string]string{"note": "kept"}, cm.Data, "the ConfigMap stays; only pool.json goes")

	prior, err = f.r.RemoveDeclaration(f.ctx(), ep, nil)
	require.NoError(t, err)
	assert.Equal(t, Declared{Exists: true}, prior, "idempotent")
	assert.Empty(t, f.takeWrites())

	// Missing, or not the endpoint's: nothing to do.
	other := endpointNamed(testNamespace, "mistral", "uid-mistral")
	prior, err = f.r.RemoveDeclaration(f.ctx(), other, nil)
	require.NoError(t, err)
	assert.Equal(t, Declared{}, prior)
	foreign := &corev1.ConfigMap{
		ObjectMeta: metav1.ObjectMeta{Name: "pylon-mistral-l2", Namespace: testNamespace},
		Data:       map[string]string{l2.DeclarationKey: "users-own"},
	}
	require.NoError(t, f.client.Create(context.Background(), foreign))
	f.takeWrites()
	prior, err = f.r.RemoveDeclaration(f.ctx(), other, nil)
	require.NoError(t, err)
	assert.Equal(t, Declared{}, prior)
	assert.Empty(t, f.takeWrites())

	// Errors.
	f.reconcile(ep)
	for _, op := range []string{"get", "update"} {
		f.fail = func(o, kind, _ string) error {
			if o == op && kind == "Declaration" {
				return fmt.Errorf("apiserver says no")
			}
			return nil
		}
		_, err = f.r.RemoveDeclaration(f.ctx(), ep, nil)
		assert.ErrorContains(t, err, "apiserver says no", op)
	}
}

// D-DEP-12 (SRD MDL-16, OBS-11): the seed a NotMember message names.
func TestSeedNamesWhatThePodsDial(t *testing.T) {
	cfg := testConfig()
	assert.Equal(t, "the L2 discovery seed "+testSeed+" (--l2-discovery-seed)", seed(cfg))
	cfg.L2.DiscoverySeed = ""
	cfg.L2.Seeds = []string{"10.0.0.1:4433", "10.0.0.2:4433=sg-1.l2.example"}
	assert.Equal(t, "the L2 seeds 10.0.0.1:4433, 10.0.0.2:4433=sg-1.l2.example (--l2-seed)", seed(cfg))
}

func TestFastNegative(t *testing.T) {
	tests := []struct {
		name  string
		state State
		want  *FastNegative
	}{
		{name: "ready pods", state: State{DeploymentName: "d", DesiredReplicas: 1, ReadyReplicas: 1}},
		{name: "no ready pods is the observer's to judge", state: State{DeploymentName: "d", DesiredReplicas: 2}},
		{name: "a problem is the observer's to judge", state: State{DeploymentName: "d", Problem: &Problem{Message: "x"}}},
		{
			name:  "not accepted",
			state: State{DeploymentName: "d", NotAccepted: true},
			want:  &FastNegative{Reason: pylonv1alpha1.L2RoutableReasonNotAccepted, Message: "L2Accepted is False, so the pool is not declared and the relay and the transport are scaled to zero"},
		},
		{
			name:  "not accepted while withdrawing, whatever the pods report",
			state: State{DeploymentName: "d", NotAccepted: true, Withdrawing: true, DesiredReplicas: 1},
			want: &FastNegative{
				Reason: pylonv1alpha1.L2RoutableReasonNotAccepted,
				Message: "L2Accepted is False, so the pool is not declared; the relay and the transport keep running while the relay pods leave the pool, " +
					"as L2Accepted describes, then both are scaled to zero",
			},
		},
		{
			name:  "scaled to zero",
			state: State{DeploymentName: "d", RelayDeploymentName: "r", ScaledToZero: true},
			want: &FastNegative{
				Reason:  pylonv1alpha1.L2RoutableReasonScaledToZero,
				Message: `Transport Deployment "d" and relay Deployment "r" are scaled to zero while Ready is False with reason ModelNameMismatch`,
			},
		},
		{
			name:  "not accepted comes first",
			state: State{DeploymentName: "d", ScaledToZero: true, NotAccepted: true},
			want:  &FastNegative{Reason: pylonv1alpha1.L2RoutableReasonNotAccepted, Message: "L2Accepted is False, so the pool is not declared and the relay and the transport are scaled to zero"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, ok := tt.state.FastNegative()
			if tt.want == nil {
				assert.False(t, ok)
				assert.Equal(t, FastNegative{}, got)
				return
			}
			assert.True(t, ok)
			assert.Equal(t, *tt.want, got)
		})
	}
}

func TestConfigAccessor(t *testing.T) {
	cfg := testConfig()
	assert.Equal(t, cfg, New(nil, cfg).Config())
}
