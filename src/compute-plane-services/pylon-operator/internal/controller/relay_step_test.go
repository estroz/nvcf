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
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	pylonv1alpha1 "github.com/NVIDIA/nvcf/src/compute-plane-services/pylon-operator/api/v1alpha1"
	"github.com/NVIDIA/nvcf/src/compute-plane-services/pylon-operator/internal/config"
	"github.com/NVIDIA/nvcf/src/compute-plane-services/pylon-operator/internal/l2"
	"github.com/NVIDIA/nvcf/src/compute-plane-services/pylon-operator/internal/transport"
)

// withoutFeedSecret drops the feed certificate Secret from objs.
func withoutFeedSecret(objs []client.Object) []client.Object {
	out := make([]client.Object, 0, len(objs))
	for _, o := range objs {
		if _, ok := o.(*corev1.Secret); !ok {
			out = append(out, o)
		}
	}
	return out
}

func (f *fixture) relayDeployment() *appsv1.Deployment {
	f.t.Helper()
	d := &appsv1.Deployment{}
	require.NoError(f.t, f.client.Get(context.Background(), client.ObjectKey{Namespace: testNamespace, Name: "pylon-llama-l2-relay"}, d))
	return d
}

func (f *fixture) feedBindingExists() bool {
	f.t.Helper()
	err := f.client.Get(context.Background(), client.ObjectKey{Name: transport.FeedClusterRoleBindingName(inferenceEndpoint(1))}, &rbacv1.ClusterRoleBinding{})
	if apierrors.IsNotFound(err) {
		return false
	}
	require.NoError(f.t, err)
	return true
}

// D-DEP-09 (SRD MDL-01, MDL-14), D-PRL-09 (SRD PRL-01), D-PXY-15 (SRD PXY-07):
// the reconcile renders the relay and the feed's objects beside the Pylons.
func TestTransportStepRendersTheRelay(t *testing.T) {
	f := newFixture(t, withObjects(withoutReadyTransport(healthyObjects())...))
	f.mustReconcile()
	ep := inferenceEndpoint(1)
	assert.Equal(t, transport.RelayDeployment(ep, testConfig(), 2).Spec, f.relayDeployment().Spec)
	assert.Equal(t, transport.Deployment(ep, testConfig(), 1).Spec, f.deployment().Spec)
	for name, obj := range map[string]client.Object{
		"pylon-llama":          &corev1.Service{},
		"pylon-llama-l2-relay": &corev1.ServiceAccount{},
	} {
		require.NoError(t, f.client.Get(context.Background(), client.ObjectKey{Namespace: testNamespace, Name: name}, obj), name)
		assert.True(t, metav1.IsControlledBy(obj, f.endpoint()), name)
	}
	require.NoError(t, f.client.Get(context.Background(), client.ObjectKey{Namespace: testNamespace, Name: "pylon-llama-l2-relay"}, &rbacv1.Role{}))
	require.NoError(t, f.client.Get(context.Background(), client.ObjectKey{Namespace: testNamespace, Name: "pylon-llama-l2-relay"}, &rbacv1.RoleBinding{}))
	assert.True(t, f.feedBindingExists())
	// The platform did not turn the NetworkPolicy on.
	f.notFound(&networkingv1.NetworkPolicy{}, "pylon-llama-l2-feed")
	f.assertCondition(pylonv1alpha1.ConditionL2Accepted, metav1.ConditionTrue, "Accepted", "")
}

// D-PXY-15 (SRD PXY-07), D-SEC-03 (SRD PSA-02): the feed certificate is a
// prerequisite the platform provides; L2Accepted is False with reason
// FeedCertificateMissing while it does not exist, and True once it does.
func TestTransportStepFeedCertificateMissing(t *testing.T) {
	f := newFixture(t, withObjects(withoutFeedSecret(withoutReadyTransport(withoutRelay(healthyObjects())))...))
	f.mustReconcile()
	f.assertCondition(pylonv1alpha1.ConditionL2Accepted, metav1.ConditionFalse, "FeedCertificateMissing",
		`Secret "pylon-llama-l2-feed-tls" (keys tls.crt and tls.key, a certificate for pylon-llama.models.svc issued by the CA in the feed CA bundle) does not exist; `+
			"the platform or cert-manager provides it, and neither Deployment is created until it exists")
	f.notFound(&appsv1.Deployment{}, "pylon-llama")
	f.notFound(&appsv1.Deployment{}, "pylon-llama-l2-relay")
	events := f.events()
	assert.Len(t, conditionEvents(events, "FeedCertificateMissing"), 1)
	assert.Empty(t, conditionEvents(events, "Accepted"))

	require.NoError(t, f.client.Create(context.Background(), feedSecret()))
	f.mustReconcile()
	f.assertCondition(pylonv1alpha1.ConditionL2Accepted, metav1.ConditionTrue, "Accepted", "")
	f.relayDeployment()
	f.deployment()
}

// D-PXY-15 (SRD PXY-07): a pool wired before keeps L2Accepted True when its feed
// certificate goes missing, the message names the Secret and what the Pylons do,
// status.l2 records the grace, and after it the Pylons are rendered without the
// feed so no pod waits for the Secret; they roll again when it returns.
func TestTransportStepFeedCertificateLostAfterWiring(t *testing.T) {
	f := newFixture(t, withObjects(withoutReadyTransport(healthyObjects())...))
	f.mustReconcile()
	require.True(t, f.endpoint().Status.L2.FeedCertificate)
	f.events()
	require.NoError(t, f.client.Delete(context.Background(), feedSecret()))

	lost := f.now
	f.now = f.now.Add(time.Second)
	f.mustReconcile()
	got := f.endpoint().Status.L2
	assert.True(t, got.FeedCertificate, "the pods keep their feed within the grace")
	require.NotNil(t, got.FeedCertificateMissingSince)
	assert.True(t, got.FeedCertificateMissingSince.Time.Equal(lost.Add(time.Second)))
	f.assertCondition(pylonv1alpha1.ConditionL2Accepted, metav1.ConditionTrue, "Accepted", "")
	assert.Contains(t, f.condition(pylonv1alpha1.ConditionL2Accepted).Message,
		`; the feed certificate Secret "pylon-llama-l2-feed-tls" does not exist (missing since `+lost.Add(time.Second).UTC().Format(time.RFC3339)+
			`): the Pylons keep their accounting feed until `+lost.Add(time.Second+transport.FeedCertificateGrace).UTC().Format(time.RFC3339))
	assert.Equal(t, transport.Deployment(inferenceEndpoint(1), testConfig(), 1).Spec.Template, f.deployment().Spec.Template)

	// After the grace: rendered without the feed, still accepted.
	f.now = lost.Add(time.Second + transport.FeedCertificateGrace)
	f.mustReconcile()
	got = f.endpoint().Status.L2
	assert.False(t, got.FeedCertificate)
	f.assertCondition(pylonv1alpha1.ConditionL2Accepted, metav1.ConditionTrue, "Accepted", "")
	assert.Contains(t, f.condition(pylonv1alpha1.ConditionL2Accepted).Message,
		`the Pylons run without their accounting feed (degraded: the relay publishes no pool totals) until it exists, and roll again then`)
	assert.Equal(t, transport.DeploymentWithFeed(inferenceEndpoint(1), testConfig(), 1, false).Spec.Template, f.deployment().Spec.Template)
	for _, v := range f.deployment().Spec.Template.Spec.Volumes {
		assert.Nil(t, v.Secret, "no pod waits for the Secret")
	}
	assert.Empty(t, conditionEvents(f.events(), "FeedCertificateMissing"), "never refused")

	// The Secret returns: the feed is back, one more roll.
	require.NoError(t, f.client.Create(context.Background(), feedSecret()))
	f.now = f.now.Add(time.Second)
	f.mustReconcile()
	got = f.endpoint().Status.L2
	assert.True(t, got.FeedCertificate)
	assert.Nil(t, got.FeedCertificateMissingSince)
	assert.NotContains(t, f.condition(pylonv1alpha1.ConditionL2Accepted).Message, "feed certificate Secret")
	assert.Equal(t, transport.Deployment(inferenceEndpoint(1), testConfig(), 1).Spec.Template, f.deployment().Spec.Template)
}

// D-PXY-15: both CA bundles are watched, so a source created after the endpoint,
// or rotated, is picked up at once.
func TestEndpointsForBothCAs(t *testing.T) {
	cfg := testConfig()
	cfg.L2.FeedCAConfigMap = "feed-ca"
	assert.Equal(t, []string{testCAConfigMap, "feed-ca"}, caNames(cfg))
	cfg.L2.FeedCAConfigMap = testCAConfigMap
	assert.Equal(t, []string{testCAConfigMap}, caNames(cfg), "one ConfigMap, one name")
	cfg.L2.CAConfigMap = ""
	assert.Equal(t, []string{testCAConfigMap}, caNames(cfg))

	f := newFixture(t, withObjects(endpointNamed("models", "a", "svc")))
	step := &transportStep{reconciler: transport.New(f.client, testConfig()), reader: f.client}
	mapCA := step.endpointsForCA(testCAConfigMap, "feed-ca")
	cm := func(name string) client.Object {
		return &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Namespace: operatorNamespace, Name: name}}
	}
	assert.Equal(t, requests("models/a"), mapCA(context.Background(), cm("feed-ca")))
	assert.Equal(t, requests("models/a"), mapCA(context.Background(), cm(testCAConfigMap)))
	assert.Nil(t, mapCA(context.Background(), cm("other")))
}

// withoutRelay drops the pre-made relay Deployment, so the step creates it.
func withoutRelay(objs []client.Object) []client.Object {
	out := make([]client.Object, 0, len(objs))
	for _, o := range objs {
		if d, ok := o.(*appsv1.Deployment); ok && d.Name == "pylon-llama-l2-relay" {
			continue
		}
		out = append(out, o)
	}
	return out
}

// D-DEP-13 (SRD MDL-17), D-DEP-14 (SRD MDL-18): the finalizer is on the
// endpoint before the cluster-scoped binding (which no owner reference
// removes) is written.
func TestFinalizerBeforeTheFeedBinding(t *testing.T) {
	var mu sync.Mutex
	var order []string
	record := func(what string) {
		mu.Lock()
		defer mu.Unlock()
		order = append(order, what)
	}
	f := newFixture(t, withObjects(withoutReadyTransport(healthyObjects())...), withInterceptors(interceptor.Funcs{
		Patch: func(ctx context.Context, c client.WithWatch, obj client.Object, patch client.Patch, opts ...client.PatchOption) error {
			if ep, ok := obj.(*pylonv1alpha1.InferenceEndpoint); ok {
				for _, fin := range ep.Finalizers {
					if fin == l2.Finalizer {
						record("finalizer")
					}
				}
			}
			return c.Patch(ctx, obj, patch, opts...)
		},
		Create: func(ctx context.Context, c client.WithWatch, obj client.Object, opts ...client.CreateOption) error {
			if _, ok := obj.(*rbacv1.ClusterRoleBinding); ok {
				record("binding")
			}
			return c.Create(ctx, obj, opts...)
		},
	}))
	f.mustReconcile()
	assert.Equal(t, []string{"finalizer", "binding"}, order)
}

// D-DEP-13 (SRD MDL-17): the feed's ClusterRoleBinding has no owner
// reference, so the finalizer flow deletes it, after the pool left L2 and
// before the finalizer is released.
func TestRemovalDeletesTheFeedBinding(t *testing.T) {
	m := &fakeMembership{}
	f := newFixture(t, withObjects(healthyObjects()...), withMembership(m))
	m.set(members(map[string]bool{"sg-0": true}))
	f.deleted()
	require.True(t, f.feedBindingExists())

	// While a relay pod is a member the pool has not left: the grant stays,
	// since the relay carries the withdrawal.
	f.now = f.now.Add(time.Second)
	f.mustReconcile()
	assert.False(t, f.gone())
	assert.True(t, f.feedBindingExists(), "held with the finalizer")

	// The relay pod left: the binding goes, then the finalizer.
	m.set(members(map[string]bool{"sg-0": false}))
	f.now = f.now.Add(time.Second)
	assert.Equal(t, reconcile.Result{}, f.mustReconcile())
	assert.True(t, f.gone())
	assert.False(t, f.feedBindingExists())
	assert.Contains(t, f.events(), "Normal PoolWithdrawn Every relay pod has left the pool; released the finalizer l2.nvidia.com/pool")
}

// D-DEP-13 (SRD MDL-17): a binding that cannot be deleted holds the finalizer
// until the removal bound, then the finalizer is released with a Warning (the
// binding is inert without the ServiceAccount, and the next endpoint of that
// name takes it over).
func TestRemovalFeedBindingDeleteFails(t *testing.T) {
	var failing bool
	m := &fakeMembership{}
	f := newFixture(t, withObjects(healthyObjects()...), withMembership(m), withInterceptors(interceptor.Funcs{
		Delete: func(ctx context.Context, c client.WithWatch, obj client.Object, opts ...client.DeleteOption) error {
			if _, ok := obj.(*rbacv1.ClusterRoleBinding); ok && failing {
				return fmt.Errorf("forbidden")
			}
			return c.Delete(ctx, obj, opts...)
		},
	}))
	m.set(members(map[string]bool{"sg-0": false}))
	f.deleted()
	deletedAt := f.endpoint().DeletionTimestamp.Time
	failing = true
	f.now = deletedAt.Add(time.Second)
	_, err := f.reconcile()
	require.NoError(t, err, "the first reconcile removes pool.json and waits for a read")
	f.now = deletedAt.Add(2 * time.Second)
	_, err = f.reconcile()
	require.ErrorContains(t, err, `deleting ClusterRoleBinding "`+transport.FeedClusterRoleBindingName(inferenceEndpoint(1))+`": forbidden`)
	assert.False(t, f.gone(), "the finalizer is held before the bound")

	f.now = deletedAt.Add(2 * time.Minute)
	assert.Equal(t, reconcile.Result{}, f.mustReconcile())
	assert.True(t, f.gone(), "released at the bound")
	assert.True(t, f.feedBindingExists())
	events := f.events()
	require.Len(t, conditionEvents(events, "FeedBindingNotDeleted"), 1)
	assert.Contains(t, strings.Join(events, "\n"), `Warning FeedBindingNotDeleted Could not delete ClusterRoleBinding "`+transport.FeedClusterRoleBindingName(inferenceEndpoint(1))+`" within 2m0s of the deletion: `)
}

// D-DEP-14 (SRD MDL-18): the feed's objects are watched, so drift and the
// platform's certificate wake the endpoint.
func TestEndpointsForFeedObjects(t *testing.T) {
	objs := []client.Object{
		endpointNamed("models", "llama", "svc"),
		endpointNamed("models", "mistral", "svc"),
		endpointNamed("team-b", "llama", "svc"),
	}
	f := newFixture(t, withObjects(objs...))
	step := &transportStep{reconciler: transport.New(f.client, testConfig()), reader: f.client}
	ctx := context.Background()

	binding := transport.FeedClusterRoleBinding(inferenceEndpoint(1))
	assert.Equal(t, requests("models/llama"), step.endpointOfBinding(ctx, binding))
	foreign := binding.DeepCopy()
	foreign.Labels[config.ManagedByLabel] = "someone-else"
	assert.Nil(t, step.endpointOfBinding(ctx, foreign), "not the operator's")
	assert.Nil(t, step.endpointOfBinding(ctx, &rbacv1.ClusterRoleBinding{ObjectMeta: metav1.ObjectMeta{Labels: map[string]string{config.ManagedByLabel: config.ManagedBy}}}), "no owner labels")

	secret := func(ns, name string) client.Object {
		return &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: name}}
	}
	assert.Equal(t, requests("models/llama"), step.endpointOfFeedSecret(ctx, secret("models", "pylon-llama-l2-feed-tls")))
	assert.Equal(t, requests("team-b/llama"), step.endpointOfFeedSecret(ctx, secret("team-b", "pylon-llama-l2-feed-tls")))
	assert.Nil(t, step.endpointOfFeedSecret(ctx, secret("models", "pylon-other-l2-feed-tls")), "no endpoint of that name")
	assert.Nil(t, step.endpointOfFeedSecret(ctx, secret("models", "tls")), "not a feed certificate")
}
