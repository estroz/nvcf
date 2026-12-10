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

package controller

import (
	"context"
	"fmt"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/utils/ptr"
	"sigs.k8s.io/controller-runtime/pkg/builder"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"
	"sigs.k8s.io/controller-runtime/pkg/event"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	pylonv1alpha1 "github.com/NVIDIA/nvcf/src/compute-plane-services/pylon-operator/api/v1alpha1"
	"github.com/NVIDIA/nvcf/src/compute-plane-services/pylon-operator/internal/config"
	"github.com/NVIDIA/nvcf/src/compute-plane-services/pylon-operator/internal/l2"
	"github.com/NVIDIA/nvcf/src/compute-plane-services/pylon-operator/internal/transport"
)

// withoutReadyTransport drops the pre-made ready Deployment, so the
// transport step creates it.
func withoutReadyTransport(objs []client.Object) []client.Object {
	out := make([]client.Object, 0, len(objs))
	for _, o := range objs {
		if _, ok := o.(*appsv1.Deployment); !ok {
			out = append(out, o)
		}
	}
	return out
}

// withNamespace replaces the namespace of healthyObjects.
func withNamespace(objs []client.Object, ns *corev1.Namespace) []client.Object {
	out := make([]client.Object, 0, len(objs))
	for _, o := range objs {
		if _, ok := o.(*corev1.Namespace); !ok {
			out = append(out, o)
		}
	}
	if ns != nil {
		out = append(out, ns)
	}
	return out
}

func (f *fixture) deployment() *appsv1.Deployment {
	f.t.Helper()
	d := &appsv1.Deployment{}
	require.NoError(f.t, f.client.Get(context.Background(), client.ObjectKey{Namespace: testNamespace, Name: "pylon-llama"}, d))
	return d
}

func (f *fixture) declaration() string {
	f.t.Helper()
	cm := &corev1.ConfigMap{}
	require.NoError(f.t, f.client.Get(context.Background(), client.ObjectKey{Namespace: testNamespace, Name: "pylon-llama-l2"}, cm))
	return cm.Data[l2.DeclarationKey]
}

func (f *fixture) notFound(obj client.Object, name string) {
	f.t.Helper()
	err := f.client.Get(context.Background(), client.ObjectKey{Namespace: testNamespace, Name: name}, obj)
	assert.True(f.t, apierrors.IsNotFound(err), "%T %s must not exist: %v", obj, name, err)
}

// transportReplicasReady returns nvcf_pylon_operator_transport_replicas_ready
// for endpoint, and whether the series exists.
func (f *fixture) transportReplicasReady(endpoint string) (float64, bool) {
	f.t.Helper()
	families, err := f.registry.Gather()
	require.NoError(f.t, err)
	for _, fam := range families {
		if fam.GetName() != "nvcf_pylon_operator_transport_replicas_ready" {
			continue
		}
		for _, m := range fam.GetMetric() {
			if m.GetLabel()[0].GetValue() == endpoint {
				return m.GetGauge().GetValue(), true
			}
		}
	}
	return 0, false
}

func (f *fixture) assertCondition(ct pylonv1alpha1.ConditionType, status metav1.ConditionStatus, reason, message string) {
	f.t.Helper()
	c := f.condition(ct)
	assert.Equal(f.t, status, c.Status, ct)
	assert.Equal(f.t, reason, c.Reason, ct)
	if message != "" {
		assert.Equal(f.t, message, c.Message, ct)
	}
}

// D-DEP-09 (SRD MDL-01, MDL-14), D-DEP-12 (SRD MDL-16): the rendered pool,
// L2Accepted and the declaration part of status.l2.
func TestTransportStepRendersThePool(t *testing.T) {
	objs := withoutReadyTransport(healthyObjects())
	ep := inferenceEndpoint(1)
	ep.Spec.L2 = &pylonv1alpha1.L2Spec{Features: []string{l2.FeatureKVAwareSelection}, Weight: ptr.To[int32](40)}
	objs[0] = ep
	f := newFixture(t, withObjects(objs...))
	f.mustReconcile()

	assert.Equal(t, int32(1), *f.deployment().Spec.Replicas)
	assert.Equal(t, `{"backend_kind":"openai_http","features":["kv_aware_selection"],"routing_key":"tenant-a",`+
		`"models":[{"name":"meta/llama-3.1-8b-instruct"}],"weight":40,"generation":1796346000000}`+"\n", f.declaration())
	sa := &corev1.ServiceAccount{}
	require.NoError(t, f.client.Get(context.Background(), client.ObjectKey{Namespace: testNamespace, Name: "pylon-llama"}, sa))

	f.assertCondition(pylonv1alpha1.ConditionL2Accepted, metav1.ConditionTrue, "Accepted",
		`Pool spark-berlin/models/pylon-llama declared in ConfigMap "pylon-llama-l2", generation 1796346000000: `+
			`routing key "tenant-a", model "meta/llama-3.1-8b-instruct", features kv_aware_selection, weight 40`)
	got := f.endpoint().Status.L2
	require.NotNil(t, got)
	require.NotNil(t, got.DeclaredAt)
	assert.True(t, got.DeclaredAt.Time.Equal(f.now), "the first declaration")
	got.DeclaredAt = nil
	assert.Equal(t, pylonv1alpha1.L2Status{
		PoolID:          "spark-berlin/models/pylon-llama",
		RoutingKey:      testRoutingKey,
		Generation:      testGeneration,
		FeedCertificate: true,
		Features:        []string{l2.FeatureKVAwareSelection},
	}, *got)
	ready, ok := f.transportReplicasReady("models/llama")
	require.True(t, ok)
	assert.Equal(t, 0.0, ready)
	assert.Equal(t, 1.0, f.endpointsGauge(pylonv1alpha1.ConditionL2Accepted, metav1.ConditionTrue))

	// The endpoint goes away: its transport series goes with it.
	f.deleteEndpoint()
	f.releasedWithoutMembers()
	f.mustReconcile()
	_, ok = f.transportReplicasReady("models/llama")
	assert.False(t, ok)
}

// D-DEP-16 (SRD BKD-05, BKD-07, UC-7): a requested feature that is dropped is
// named in L2Accepted, with the reason.
func TestTransportStepNamesDroppedFeatures(t *testing.T) {
	objs := healthyObjects()
	ep := inferenceEndpoint(1)
	ep.Spec.L2 = &pylonv1alpha1.L2Spec{Features: []string{l2.FeatureStatefulResponses, l2.FeatureKVAwareSelection, l2.FeatureTokenInput, "from_the_future"}}
	objs[0] = ep
	f := newFixture(t, withObjects(objs...))
	f.mustReconcile()
	f.assertCondition(pylonv1alpha1.ConditionL2Accepted, metav1.ConditionTrue, "FeaturesDropped",
		`Pool spark-berlin/models/pylon-llama declared in ConfigMap "pylon-llama-l2", generation 1796346000000: `+
			`routing key "tenant-a", model "meta/llama-3.1-8b-instruct", features kv_aware_selection, weight unset (100); `+
			`requested features not turned on: stateful_responses (not supported by backend kind openai_http), `+
			`token_input (not supported by backend kind openai_http), from_the_future (not a known L2 feature)`)
	assert.Contains(t, f.declaration(), `"features":["kv_aware_selection"]`)
	assert.Equal(t, []string{l2.FeatureKVAwareSelection}, f.endpoint().Status.L2.Features)

	// The platform allows nothing: nothing is announced.
	f = newFixture(t, withObjects(objs...), withConfig(func(c *config.Config) { c.L2.AllowedFeatures = nil }))
	f.mustReconcile()
	assert.Contains(t, f.declaration(), `"features":[]`)
	assert.Contains(t, f.condition(pylonv1alpha1.ConditionL2Accepted).Message, "features none, weight unset (100); requested features not turned on: stateful_responses (not supported by backend kind openai_http), kv_aware_selection (not allowed by the platform)")
}

// D-DEP-08 (SRD MDL-13): without the namespace's routing key label, no pool
// is rendered; when the platform adds it, the pool is rendered without any
// change to the endpoint.
func TestTransportStepRoutingKeyRefusal(t *testing.T) {
	for name, ns := range map[string]*corev1.Namespace{
		"no label":           namespace(testNamespace, ""),
		"namespace not read": nil,
	} {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t, withObjects(withNamespace(withoutReadyTransport(healthyObjects()), ns)...))
			res := f.mustReconcile()
			assert.Equal(t, probeInterval, res.RequeueAfter, "no scrape without a pool")
			f.assertCondition(pylonv1alpha1.ConditionL2Accepted, metav1.ConditionFalse, "NoRoutingKey",
				`Namespace "models" has no l2.nvidia.com/routing-key label, so the pool has no routing key; the platform sets it, and no pool is rendered until it does`)
			f.assertCondition(pylonv1alpha1.ConditionL2Routable, metav1.ConditionFalse, "NotAccepted", "")
			f.assertCondition(pylonv1alpha1.ConditionL2Coverage, metav1.ConditionFalse, "NotRoutable", "L2Routable is False with reason NotAccepted")
			f.notFound(&appsv1.Deployment{}, "pylon-llama")
			f.notFound(&corev1.ServiceAccount{}, "pylon-llama")
			f.notFound(&corev1.ConfigMap{}, "pylon-llama-l2")
			assert.Equal(t, pylonv1alpha1.L2Status{PoolID: "spark-berlin/models/pylon-llama"}, *f.endpoint().Status.L2)
			assert.Contains(t, f.events(), `Warning NoRoutingKey L2Accepted is False: Namespace "models" has no l2.nvidia.com/routing-key label, so the pool has no routing key; the platform sets it, and no pool is rendered until it does`)

			if ns == nil {
				ns = namespace(testNamespace, testRoutingKey)
				require.NoError(t, f.client.Create(context.Background(), ns))
			} else {
				ns.Labels[l2.RoutingKeyLabel] = testRoutingKey
				require.NoError(t, f.client.Update(context.Background(), ns))
			}
			f.mustReconcile()
			f.assertCondition(pylonv1alpha1.ConditionL2Accepted, metav1.ConditionTrue, "Accepted", "")
			assert.Contains(t, f.declaration(), `"routing_key":"tenant-a"`)
			assert.Equal(t, int32(1), *f.deployment().Spec.Replicas)
		})
	}
}

// D-DEP-11 (SRD MDL-15): a tuning change on the endpoint rewrites the
// declaration and leaves the pod template hash alone.
func TestTransportStepTuningKeepsThePods(t *testing.T) {
	f := newFixture(t, withObjects(withoutReadyTransport(healthyObjects())...))
	f.mustReconcile()
	hash := f.deployment().Spec.Template.Annotations[transport.SpecHashAnnotation]

	ep := f.endpoint()
	ep.Spec.L2 = &pylonv1alpha1.L2Spec{Weight: ptr.To[int32](5), Features: []string{l2.FeatureKVAwareSelection}}
	ep.Generation = 2
	require.NoError(t, f.client.Update(context.Background(), ep))
	f.mustReconcile()
	assert.Contains(t, f.declaration(), `"weight":5,`)
	assert.Equal(t, hash, f.deployment().Spec.Template.Annotations[transport.SpecHashAnnotation])
	assert.Equal(t, testGeneration, f.endpoint().Status.L2.Generation, "the declaration generation is not metadata.generation")
}

func TestTransportStepCAMissing(t *testing.T) {
	f := newFixture(t, withoutCA(), withObjects(withoutReadyTransport(healthyObjects())...))
	msg := "L2 and feed CA ConfigMap pylon-operator/l2-ca not found; the transport and relay Deployments are not created or updated until it exists"
	f.mustReconcile()
	f.notFound(&appsv1.Deployment{}, "pylon-llama")
	f.assertCondition(pylonv1alpha1.ConditionL2Accepted, metav1.ConditionFalse, "CABundleMissing", msg)
	f.assertCondition(pylonv1alpha1.ConditionL2Routable, metav1.ConditionFalse, "NoReplicas", "")
	assert.Contains(t, f.events(), "Warning CABundleMissing L2Accepted is False: "+msg)
	for _, e := range f.events() {
		assert.NotContains(t, e, "MIIB")
	}

	// Still missing: the Warning is not repeated.
	f.mustReconcile()
	assert.Empty(t, f.events())

	// The ConfigMap arrives.
	require.NoError(t, f.client.Create(context.Background(), caSource()))
	f.mustReconcile()
	f.deployment()
	f.assertCondition(pylonv1alpha1.ConditionL2Accepted, metav1.ConditionTrue, "Accepted", "")
}

// D-DEP-14 (SRD MDL-18): a same-named object that is not the operator's
// keeps the pool from rendering and is reported.
func TestTransportStepConflict(t *testing.T) {
	foreign := &corev1.ServiceAccount{ObjectMeta: metav1.ObjectMeta{Name: "pylon-llama", Namespace: testNamespace}}
	f := newFixture(t, withObjects(append(withoutReadyTransport(healthyObjects()), foreign)...))
	f.mustReconcile()
	f.assertCondition(pylonv1alpha1.ConditionL2Accepted, metav1.ConditionFalse, "ObjectConflict",
		`ServiceAccount "pylon-llama" exists and is not controlled by this InferenceEndpoint; the pool is not rendered until it is removed`)
	f.notFound(&appsv1.Deployment{}, "pylon-llama")
}

// D-DEP-14 (SRD MDL-18, SVC-04): another endpoint's reconcile created the
// namespace's L2 CA copy a moment ago. The pool is rendered and accepted,
// and the endpoint is reconciled again within a second, not reported as a
// conflict.
func TestTransportStepCACopyCreatedMeanwhile(t *testing.T) {
	var raced bool
	f := newFixture(t, withObjects(withoutReadyTransport(healthyObjects())...), withInterceptors(interceptor.Funcs{
		Create: func(ctx context.Context, c client.WithWatch, obj client.Object, opts ...client.CreateOption) error {
			if cm, ok := obj.(*corev1.ConfigMap); ok && cm.Name == testCAConfigMap && cm.Namespace == testNamespace && !raced {
				raced = true
				other := cm.DeepCopy()
				other.OwnerReferences = nil
				if err := c.Create(ctx, other, opts...); err != nil {
					return err
				}
				return apierrors.NewAlreadyExists(schema.GroupResource{Resource: "configmaps"}, cm.Name)
			}
			return c.Create(ctx, obj, opts...)
		},
	}))
	assert.Equal(t, reconcile.Result{RequeueAfter: transport.RetryDelay}, f.mustReconcile())
	require.True(t, raced)
	f.assertCondition(pylonv1alpha1.ConditionL2Accepted, metav1.ConditionTrue, "Accepted", "")
	assert.Equal(t, int32(1), *f.deployment().Spec.Replicas)
	assert.NotContains(t, fmt.Sprint(f.events()), "ObjectConflict")
}

func TestTransportStepScaledToZero(t *testing.T) {
	f := newFixture(t, withObjects(healthyObjects()...))
	f.backend.setModels("mistral/mistral-7b")
	f.mustReconcile()
	assert.Equal(t, int32(0), *f.deployment().Spec.Replicas)
	f.assertCondition(pylonv1alpha1.ConditionL2Routable, metav1.ConditionFalse, "ScaledToZero",
		`Transport Deployment "pylon-llama" and relay Deployment "pylon-llama-l2-relay" are scaled to zero while Ready is False with reason ModelNameMismatch`)
	f.assertCondition(pylonv1alpha1.ConditionL2Coverage, metav1.ConditionFalse, "NotRoutable", "L2Routable is False with reason ScaledToZero")
	f.assertCondition(pylonv1alpha1.ConditionL2Accepted, metav1.ConditionTrue, "Accepted", "")
}

func TestTransportStepErrors(t *testing.T) {
	tests := []struct {
		name    string
		get     func(client.Object) error
		wantErr string
	}{
		{
			name: "Deployment read",
			get: func(obj client.Object) error {
				if _, ok := obj.(*appsv1.Deployment); ok {
					return fmt.Errorf("cache not synced")
				}
				return nil
			},
			wantErr: `step transport: reading Deployment "pylon-llama": cache not synced`,
		},
		{
			name: "Namespace read",
			get: func(obj client.Object) error {
				if m, ok := obj.(*metav1.PartialObjectMetadata); ok && m.Kind == "Namespace" {
					return fmt.Errorf("cache not synced")
				}
				return nil
			},
			wantErr: `step transport: reading Namespace "models": cache not synced`,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := newFixture(t, withObjects(healthyObjects()...), withInterceptors(interceptor.Funcs{
				Get: func(ctx context.Context, c client.WithWatch, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
					if err := tt.get(obj); err != nil {
						return err
					}
					return c.Get(ctx, key, obj, opts...)
				},
			}))
			_, err := f.reconcile()
			require.EqualError(t, err, tt.wantErr)
			assert.Equal(t, int64(0), f.endpoint().Status.ObservedGeneration)
			_, ok := f.transportReplicasReady("models/llama")
			assert.False(t, ok)
		})
	}
}

func TestTransportFastNegativeWithoutState(t *testing.T) {
	rc := newReconcileContext(inferenceEndpoint(1), testConfig())
	_, ok := rc.TransportFastNegative()
	assert.False(t, ok, "no transport state")
}

func TestEndpointsForWatchedObjects(t *testing.T) {
	objs := []client.Object{
		endpointNamed("models", "a", "svc"),
		endpointNamed("models", "b", "svc"),
		endpointNamed("team-b", "c", "svc"),
	}
	f := newFixture(t, withObjects(objs...))
	step := &transportStep{reconciler: transport.New(f.client, testConfig()), reader: f.client}
	mapCA := step.endpointsForCA(testCAConfigMap)
	ctx := context.Background()

	cm := func(ns, name string, managed bool) *corev1.ConfigMap {
		c := &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: name}}
		if managed {
			c.Labels = map[string]string{config.ManagedByLabel: config.ManagedBy}
		}
		return c
	}
	assert.ElementsMatch(t, requests("models/a", "models/b", "team-b/c"),
		mapCA(ctx, cm(operatorNamespace, testCAConfigMap, false)), "the source requeues every endpoint")
	assert.ElementsMatch(t, requests("team-b/c"), mapCA(ctx, cm("team-b", testCAConfigMap, true)), "a copy requeues its namespace")
	assert.Nil(t, mapCA(ctx, cm("team-b", testCAConfigMap, false)), "not ours")
	assert.Nil(t, mapCA(ctx, cm(operatorNamespace, "other", false)), "another ConfigMap")

	assert.ElementsMatch(t, requests("models/a", "models/b"), step.endpointsInNamespace(ctx, namespace("models", testRoutingKey)))
	assert.Empty(t, step.endpointsInNamespace(ctx, namespace("empty", testRoutingKey)))

	failing := newFixture(t, withObjects(objs...), withInterceptors(interceptor.Funcs{
		List: func(context.Context, client.WithWatch, client.ObjectList, ...client.ListOption) error {
			return fmt.Errorf("cache not synced")
		},
	}))
	step.reader = failing.client
	assert.Nil(t, mapCA(ctx, cm(operatorNamespace, testCAConfigMap, false)))
}

func TestRoutingKeyLabelChanged(t *testing.T) {
	p := RoutingKeyLabelChanged()
	ns := func(key string) client.Object { return namespace("models", key) }
	assert.False(t, p.Create(event.CreateEvent{Object: ns("a")}))
	assert.False(t, p.Delete(event.DeleteEvent{Object: ns("a")}))
	assert.False(t, p.Generic(event.GenericEvent{Object: ns("a")}))
	assert.False(t, p.Update(event.UpdateEvent{ObjectOld: ns("a"), ObjectNew: ns("a")}))
	assert.True(t, p.Update(event.UpdateEvent{ObjectOld: ns("a"), ObjectNew: ns("b")}))
	assert.True(t, p.Update(event.UpdateEvent{ObjectOld: ns(""), ObjectNew: ns("b")}))
	assert.True(t, p.Update(event.UpdateEvent{ObjectOld: ns("a"), ObjectNew: ns("")}))
	assert.False(t, p.Update(event.UpdateEvent{ObjectNew: ns("a")}))
}

func TestTransportStepSetupWithManager(t *testing.T) {
	for _, ca := range []string{"", testCAConfigMap} {
		cfg := testConfig()
		cfg.L2.CAConfigMap = ca
		step := &transportStep{reconciler: transport.New(nil, cfg)}
		var ms ManagerSetup = step
		assert.NoError(t, ms.SetupWithManager(context.Background(), nil, builder.ControllerManagedBy(nil)), ca)
	}
}
