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
	"encoding/json"
	"fmt"
	"math"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	pylonv1alpha1 "github.com/NVIDIA/nvcf/src/compute-plane-services/pylon-operator/api/v1alpha1"
	"github.com/NVIDIA/nvcf/src/compute-plane-services/pylon-operator/internal/l2"
	"github.com/NVIDIA/nvcf/src/compute-plane-services/pylon-operator/internal/membership"
)

const noRoutingKey = `Namespace "models" has no l2.nvidia.com/routing-key label, so the pool has no routing key; the platform sets it, and no pool is rendered until it does`

// setRoutingKey sets the namespace's routing key label; "" removes it.
func (f *fixture) setRoutingKey(key string) {
	f.t.Helper()
	ns := &corev1.Namespace{}
	require.NoError(f.t, f.client.Get(context.Background(), client.ObjectKey{Name: testNamespace}, ns))
	if key == "" {
		delete(ns.Labels, l2.RoutingKeyLabel)
	} else {
		ns.Labels[l2.RoutingKeyLabel] = key
	}
	require.NoError(f.t, f.client.Update(context.Background(), ns))
}

// declaredGeneration is the generation in pool.json.
func (f *fixture) declaredGeneration() int64 {
	f.t.Helper()
	var d l2.Declaration
	require.NoError(f.t, json.Unmarshal([]byte(f.declaration()), &d))
	return d.Generation
}

func (f *fixture) replicas() int32 {
	f.t.Helper()
	return *f.deployment().Spec.Replicas
}

// withdrawnInPlace declares the pool with one member pod, then removes the
// namespace's routing key label one minute later and reconciles: once to
// remove pool.json, and once a second later, when reads count. It returns
// the fixture and the time of the withdrawal.
func withdrawnInPlace(t *testing.T, m *fakeMembership) (*fixture, time.Time) {
	t.Helper()
	f := newFixture(t, withObjects(healthyObjects()...), withMembership(m))
	m.set(members(map[string]bool{"sg-0": true}))
	f.mustReconcile()
	require.Equal(t, testGeneration, f.declaredGeneration())
	f.events()

	f.setRoutingKey("")
	f.now = f.now.Add(time.Minute)
	withdrawnAt := f.now
	assert.Equal(t, reconcile.Result{RequeueAfter: firstReadRequeue}, f.mustReconcile())
	assert.Contains(t, f.condition(pylonv1alpha1.ConditionL2Accepted).Message,
		"at the latest until 2026-12-04T01:03:00Z: no read of the transport pods' metrics has completed since pool.json was removed")
	assert.Contains(t, f.events(), `Normal PoolWithdrawing Removed pool.json from ConfigMap "pylon-llama-l2": NoRoutingKey; waiting until no transport pod is a member of a Stargate replica, `+
		`at the latest until 2026-12-04T01:03:00Z, then scaling the transport to zero`)

	f.now = f.now.Add(time.Second)
	assert.Equal(t, reconcile.Result{RequeueAfter: scrapeInterval}, f.mustReconcile())
	assert.NotContains(t, f.declarationConfigMap().Data, l2.DeclarationKey, "the key is removed")
	assert.Equal(t, int32(1), f.replicas(), "the pods keep running to withdraw")
	st := f.endpoint().Status.L2
	assert.Equal(t, testGeneration, st.Generation, "kept while withdrawn")
	assert.Empty(t, st.RoutingKey)
	require.NotNil(t, st.WithdrawnAt)
	assert.True(t, st.WithdrawnAt.Time.Equal(withdrawnAt), st.WithdrawnAt)
	f.assertCondition(pylonv1alpha1.ConditionL2Accepted, metav1.ConditionFalse, "NoRoutingKey", noRoutingKey+
		`; pool.json was removed from ConfigMap "pylon-llama-l2" at 2026-12-04T01:01:00Z and the transport keeps running until no pod is a member of a Stargate replica, `+
		`at the latest until 2026-12-04T01:03:00Z: 1 of 1 transport pods are still members of 1 Stargate replicas, and the metrics of 0 running pods could not be read`)
	f.assertCondition(pylonv1alpha1.ConditionL2Routable, metav1.ConditionTrue, "Member", "")
	assert.Empty(t, f.events())
	return f, withdrawnAt
}

// D-DEP-03 (SRD MDL-01), D-DEP-13 (SRD MDL-16, PRL-02), D-PRL-02 (SRD PRL-02,
// DSC-07): removing the routing key label withdraws the pool in place
// (pool.json goes, then the transport is scaled to zero once no pod is a
// member), and restoring it declares the pool again with a strictly higher
// generation, whether the withdrawal had finished or not.
func TestRoutingKeyRemovalWithdrawsInPlace(t *testing.T) {
	t.Run("restored before the withdrawal finishes", func(t *testing.T) {
		m := &fakeMembership{}
		f, _ := withdrawnInPlace(t, m)

		f.setRoutingKey(testRoutingKey)
		f.now = f.now.Add(5 * time.Second)
		f.mustReconcile()
		gen := f.declaredGeneration()
		assert.Equal(t, f.now.UnixMilli(), gen)
		assert.Greater(t, gen, testGeneration)
		assert.Equal(t, int32(1), f.replicas(), "never scaled down")
		st := f.endpoint().Status.L2
		assert.Equal(t, gen, st.Generation)
		assert.Nil(t, st.WithdrawnAt)
		assert.Equal(t, testRoutingKey, st.RoutingKey)
		f.assertCondition(pylonv1alpha1.ConditionL2Accepted, metav1.ConditionTrue, "Accepted",
			fmt.Sprintf(`Pool spark-berlin/models/pylon-llama declared in ConfigMap "pylon-llama-l2", generation %d: `+
				`routing key "tenant-a", model "meta/llama-3.1-8b-instruct", features none, weight unset (100)`, gen))
		assert.Contains(t, f.events(), fmt.Sprintf(`Normal PoolRedeclared Declared the pool again in ConfigMap "pylon-llama-l2" with generation %d, `+
			`raised after the in-place withdrawal so that Stargate admits it at once`, gen))

		// The generation stays while the pool is declared.
		f.now = f.now.Add(time.Minute)
		f.mustReconcile()
		assert.Equal(t, gen, f.declaredGeneration())
		assert.NotContains(t, fmt.Sprint(f.events()), "PoolRedeclared")

		// Withdrawn and declared again without the clock moving past the
		// generation: still strictly higher.
		f.now = time.UnixMilli(gen)
		f.setRoutingKey("")
		f.mustReconcile()
		f.setRoutingKey(testRoutingKey)
		f.mustReconcile()
		assert.Equal(t, gen+1, f.declaredGeneration())
		assert.Equal(t, gen+1, f.endpoint().Status.L2.Generation)
	})

	t.Run("restored after the withdrawal finishes", func(t *testing.T) {
		m := &fakeMembership{}
		f, withdrawnAt := withdrawnInPlace(t, m)

		// No member left: scaled to zero.
		m.set(members(map[string]bool{"sg-0": false}))
		f.now = f.now.Add(10 * time.Second)
		f.mustReconcile()
		assert.Equal(t, int32(0), f.replicas())
		assert.Contains(t, f.events(), `Normal PoolWithdrawn No transport pod is a member of a Stargate replica; scaled the transport Deployment "pylon-llama" to zero`)
		f.assertCondition(pylonv1alpha1.ConditionL2Accepted, metav1.ConditionFalse, "NoRoutingKey", noRoutingKey+
			`; the pool was withdrawn at 2026-12-04T01:01:00Z (pool.json removed from ConfigMap "pylon-llama-l2") and the transport is scaled to zero`)
		f.assertCondition(pylonv1alpha1.ConditionL2Routable, metav1.ConditionFalse, "NotAccepted", "")
		assert.True(t, f.endpoint().Status.L2.WithdrawnAt.Time.Equal(withdrawnAt))

		// Nothing more happens while the label is missing, and a member
		// reading never scales the transport up again.
		m.set(members(map[string]bool{"sg-0": true}))
		f.now = f.now.Add(time.Minute)
		f.mustReconcile()
		assert.Equal(t, int32(0), f.replicas())
		assert.Empty(t, f.events())

		f.setRoutingKey(testRoutingKey)
		f.now = f.now.Add(time.Minute)
		f.mustReconcile()
		gen := f.declaredGeneration()
		assert.Equal(t, f.now.UnixMilli(), gen)
		assert.Greater(t, gen, testGeneration)
		assert.Equal(t, int32(1), f.replicas(), "back to the configured count")
		assert.Nil(t, f.endpoint().Status.L2.WithdrawnAt)
		assert.Equal(t, gen, f.endpoint().Status.L2.Generation)
	})

	t.Run("bound", func(t *testing.T) {
		m := &fakeMembership{}
		f, withdrawnAt := withdrawnInPlace(t, m)

		// A running pod whose metrics cannot be read may still be a member.
		m.set(membership.Snapshot{Pods: []membership.Pod{{Name: "pylon-llama-a", Running: true}}})
		f.now = withdrawnAt.Add(2*time.Minute - time.Second)
		assert.Equal(t, reconcile.Result{RequeueAfter: time.Second}, f.mustReconcile())
		assert.Equal(t, int32(1), f.replicas())
		assert.Contains(t, f.condition(pylonv1alpha1.ConditionL2Accepted).Message, "the metrics of 1 running pods could not be read")
		f.assertCondition(pylonv1alpha1.ConditionL2Routable, metav1.ConditionFalse, "NotAccepted",
			"L2Accepted is False and the pool is withdrawn; no transport pod is known to be a member, and the transport is scaled to zero once none may be")

		m.set(members(map[string]bool{"sg-0": true}))
		f.now = withdrawnAt.Add(2 * time.Minute)
		f.mustReconcile()
		assert.Equal(t, int32(0), f.replicas())
		assert.Contains(t, f.events(), `Warning PoolWithdrawalTimedOut 2m0s after the withdrawal, transport pods were still members of 1 Stargate replicas and the metrics of 0 running pods could not be read; `+
			`scaled the transport Deployment "pylon-llama" to zero, so the pool leaves L2 when the pods stop and Stargate's lease expires`)
	})

	t.Run("no fresh read", func(t *testing.T) {
		m := &fakeMembership{}
		f, withdrawnAt := withdrawnInPlace(t, m)
		m.set(members(map[string]bool{"sg-0": false}))
		f.now = withdrawnAt.Add(10 * time.Second)
		for _, began := range []time.Duration{-time.Second, 0, 999 * time.Millisecond} {
			m.startedAt = withdrawnAt.Add(began)
			assert.Equal(t, reconcile.Result{RequeueAfter: firstReadRequeue}, f.mustReconcile(), began)
			assert.Equal(t, int32(1), f.replicas(), "a reading from before the next second after the removal proves nothing: %s", began)
			assert.Contains(t, f.condition(pylonv1alpha1.ConditionL2Accepted).Message, "no read of the transport pods' metrics has completed since pool.json was removed")
		}

		m.unread = true
		f.now = withdrawnAt.Add(2 * time.Minute)
		f.mustReconcile()
		assert.Equal(t, int32(0), f.replicas())
		assert.Contains(t, f.events(), `Warning PoolWithdrawalTimedOut No read of the transport pods' membership completed within 2m0s of the withdrawal; `+
			`scaled the transport Deployment "pylon-llama" to zero, so the pool leaves L2 when the pods stop and Stargate's lease expires`)
	})

	t.Run("model name mismatch", func(t *testing.T) {
		m := &fakeMembership{}
		f, _ := withdrawnInPlace(t, m)
		f.backend.setModels("other")
		f.mustReconcile()
		assert.Equal(t, int32(0), f.replicas(), "a wrong model is never served")
		f.assertCondition(pylonv1alpha1.ConditionL2Routable, metav1.ConditionFalse, "ScaledToZero", "")
		assert.NotContains(t, fmt.Sprint(f.events()), "PoolWithdraw")
	})
}

// D-DEP-03 (SRD MDL-01): the generation never goes down. With the status
// lost, the ConfigMap's generation is the floor; with both lost, the next
// declaration is a first declaration again and takes the current time,
// above the old generation.
func TestGenerationNeverLowered(t *testing.T) {
	m := &fakeMembership{}
	f, _ := withdrawnInPlace(t, m)
	f.setRoutingKey(testRoutingKey)
	f.now = f.now.Add(time.Minute)
	f.mustReconcile()
	raised := f.declaredGeneration()
	require.Greater(t, raised, testGeneration)
	f.events()

	lose := func() {
		ep := f.endpoint()
		ep.Status.L2 = nil
		require.NoError(t, f.client.Status().Update(context.Background(), ep))
	}
	lose()
	f.now = f.now.Add(time.Minute)
	f.mustReconcile()
	assert.Equal(t, raised, f.declaredGeneration(), "the ConfigMap holds the floor")
	assert.Equal(t, raised, f.endpoint().Status.L2.Generation)
	assert.NotContains(t, fmt.Sprint(f.events()), "PoolRedeclared")

	// Lost while withdrawn: the ConfigMap without pool.json still says the
	// pool was withdrawn, so the next declaration is raised to now.
	f.setRoutingKey("")
	f.mustReconcile()
	lose()
	f.mustReconcile()
	require.NotNil(t, f.endpoint().Status.L2.WithdrawnAt, "the withdrawal is recorded again")
	f.setRoutingKey(testRoutingKey)
	f.now = f.now.Add(time.Minute)
	f.mustReconcile()
	assert.Equal(t, f.now.UnixMilli(), f.declaredGeneration())
	assert.Greater(t, f.declaredGeneration(), raised)
	again := f.declaredGeneration()

	// Both lost while declared: a first declaration again, at the current
	// time, above the old generation, so Stargate's tombstone of the old
	// pool refuses no replica.
	lose()
	require.NoError(t, f.client.Delete(context.Background(), f.declarationConfigMap()))
	f.events()
	f.now = f.now.Add(time.Minute)
	f.mustReconcile()
	assert.Equal(t, f.now.UnixMilli(), f.declaredGeneration())
	assert.Greater(t, f.declaredGeneration(), again)
	assert.Equal(t, f.declaredGeneration(), f.endpoint().Status.L2.Generation)
	assert.NotContains(t, fmt.Sprint(f.events()), "PoolRedeclared", "nothing was withdrawn in place")
	again = f.declaredGeneration()

	// Both lost while withdrawn: the same once the label returns.
	f.setRoutingKey("")
	f.mustReconcile()
	lose()
	require.NoError(t, f.client.Delete(context.Background(), f.declarationConfigMap()))
	f.mustReconcile()
	assert.Nil(t, f.endpoint().Status.L2.WithdrawnAt, "nothing left that shows a withdrawal")
	f.setRoutingKey(testRoutingKey)
	f.now = f.now.Add(time.Minute)
	f.mustReconcile()
	assert.Equal(t, f.now.UnixMilli(), f.declaredGeneration())
	assert.Greater(t, f.declaredGeneration(), again)
}

// D-DEP-03 (SRD MDL-01): the ConfigMap is writable in the tenant's
// namespace. A generation there far ahead of the clock, up to math.MaxInt64,
// is not taken as a floor, so it can neither wrap the next raise around nor
// pin it; one within MaxGenerationLead is.
func TestImplausibleGenerationInTheConfigMap(t *testing.T) {
	for name, tc := range map[string]struct {
		lead    func(now time.Time) int64
		ignored bool
	}{
		"MaxInt64":           {lead: func(time.Time) int64 { return math.MaxInt64 }, ignored: true},
		"two hours ahead":    {lead: func(now time.Time) int64 { return now.Add(2 * time.Hour).UnixMilli() }, ignored: true},
		"half an hour ahead": {lead: func(now time.Time) int64 { return now.Add(30 * time.Minute).UnixMilli() }},
	} {
		t.Run(name, func(t *testing.T) {
			m := &fakeMembership{}
			f := newFixture(t, withObjects(healthyObjects()...), withMembership(m))
			m.set(members(map[string]bool{"sg-0": false}))
			f.mustReconcile()
			f.events()
			written := tc.lead(f.now)
			cm := f.declarationConfigMap()
			cm.Data[l2.DeclarationKey] = strings.Replace(cm.Data[l2.DeclarationKey],
				fmt.Sprintf(`"generation":%d`, testGeneration), fmt.Sprintf(`"generation":%d`, written), 1)
			require.NoError(t, f.client.Update(context.Background(), cm))

			f.mustReconcile()
			events := fmt.Sprint(f.events())
			if !tc.ignored {
				assert.Equal(t, written, f.declaredGeneration(), "a floor")
				assert.Equal(t, written, f.endpoint().Status.L2.Generation)
				assert.NotContains(t, events, "ImplausibleGeneration")
				return
			}
			assert.Equal(t, testGeneration, f.declaredGeneration(), "rewritten at the operator's generation")
			assert.Equal(t, testGeneration, f.endpoint().Status.L2.Generation)
			assert.Contains(t, events, fmt.Sprintf(`Warning ImplausibleGeneration Generation %d in ConfigMap "pylon-llama-l2" is more than 1h0m0s ahead of the operator's clock, `+
				`so the operator did not write it; it is not taken as the floor of the next generation`, written))

			// Withdrawn and declared again: raised to now, above the
			// last generation the operator declared.
			f.setRoutingKey("")
			f.mustReconcile()
			f.now = f.now.Add(time.Second)
			f.mustReconcile()
			f.setRoutingKey(testRoutingKey)
			f.now = f.now.Add(time.Minute)
			f.mustReconcile()
			assert.Equal(t, f.now.UnixMilli(), f.declaredGeneration())
			assert.Greater(t, f.declaredGeneration(), testGeneration)
		})
	}
}

// A pool that was never declared has nothing to withdraw.
func TestRefusalWithoutAPool(t *testing.T) {
	m := &fakeMembership{}
	f := newFixture(t, withObjects(withNamespace(withoutReadyTransport(healthyObjects()), namespace(testNamespace, ""))...), withMembership(m))
	f.mustReconcile()
	f.assertCondition(pylonv1alpha1.ConditionL2Accepted, metav1.ConditionFalse, "NoRoutingKey", noRoutingKey)
	assert.Nil(t, f.endpoint().Status.L2.WithdrawnAt)
	assert.Zero(t, m.calls, "no membership read")

	f.setRoutingKey(testRoutingKey)
	f.mustReconcile()
	assert.Equal(t, f.now.UnixMilli(), f.declaredGeneration(), "the first declaration carries the current time")
	assert.NotContains(t, fmt.Sprint(f.events()), "PoolRedeclared")
}

// A namespace being deleted refuses new objects and deletes the endpoint
// next, so the transport step writes nothing there.
func TestTransportStepInANamespaceBeingDeleted(t *testing.T) {
	ns := namespace(testNamespace, testRoutingKey)
	ns.Finalizers = []string{"example.com/hold"}
	ns.DeletionTimestamp = &metav1.Time{Time: testCreated}
	f := newFixture(t, withObjects(withNamespace(withoutReadyTransport(healthyObjects()), ns)...))
	f.mustReconcile()
	f.notFound(&appsv1.Deployment{}, "pylon-llama")
	f.notFound(&corev1.ServiceAccount{}, "pylon-llama")
	f.notFound(&corev1.ConfigMap{}, "pylon-llama-l2")
	assert.Contains(t, f.endpoint().Finalizers, l2.Finalizer)

	// Its deletion then runs the removal flow, which creates nothing.
	f.deleteEndpoint()
	f.releasedWithoutMembers()
	assert.True(t, f.gone())
}

func TestInPlaceWithdrawalErrors(t *testing.T) {
	var failUpdate, failGet bool
	m := &fakeMembership{}
	f := newFixture(t, withObjects(healthyObjects()...), withMembership(m), withInterceptors(interceptor.Funcs{
		Update: func(ctx context.Context, c client.WithWatch, obj client.Object, opts ...client.UpdateOption) error {
			if _, ok := obj.(*corev1.ConfigMap); ok && failUpdate {
				return fmt.Errorf("denied by admission policy")
			}
			return c.Update(ctx, obj, opts...)
		},
		Get: func(ctx context.Context, c client.WithWatch, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
			if _, ok := obj.(*corev1.ConfigMap); ok && failGet && key.Name == "pylon-llama-l2" {
				return fmt.Errorf("cache not synced")
			}
			return c.Get(ctx, key, obj, opts...)
		},
	}))
	m.set(members(map[string]bool{"sg-0": true}))
	f.mustReconcile()
	f.setRoutingKey("")

	failUpdate = true
	_, err := f.reconcile()
	require.EqualError(t, err, `step transport: removing pool.json from ConfigMap "pylon-llama-l2": denied by admission policy`)
	assert.Equal(t, int32(1), f.replicas(), "not scaled down before the withdrawal")
	assert.Nil(t, f.endpoint().Status.L2.WithdrawnAt)

	failUpdate, failGet = false, true
	_, err = f.reconcile()
	require.EqualError(t, err, `step transport: reading ConfigMap "pylon-llama-l2": cache not synced`)
	assert.Equal(t, int32(1), f.replicas())
}
