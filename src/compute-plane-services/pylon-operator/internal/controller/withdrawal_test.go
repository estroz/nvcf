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
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/utils/ptr"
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
		"at the latest until 2026-12-04T01:03:00Z: no read of the relay pods' metrics has completed since the withdrawal began")
	events := f.events()
	assert.Contains(t, events, `Normal PoolWithdrawing Removed pool.json from ConfigMap "pylon-llama-l2": NoRoutingKey; waiting until every relay pod has left the pool, `+
		`at the latest until 2026-12-04T01:03:00Z, then scaling the relay and the transport to zero`)
	// D-DEP-12 (SRD MDL-16, OBS-11): NotAccepted from the refusal on,
	// whatever the pods still report; one Warning each.
	f.assertCondition(pylonv1alpha1.ConditionL2Routable, metav1.ConditionFalse, "NotAccepted", withdrawingNotAccepted)
	f.assertCondition(pylonv1alpha1.ConditionL2Coverage, metav1.ConditionFalse, "NotRoutable", "L2Routable is False with reason NotAccepted")
	assert.Equal(t, []string{"Warning NotAccepted L2Routable is False: " + withdrawingNotAccepted}, conditionEvents(events, "NotAccepted"))
	assert.Equal(t, []string{"Warning NotRoutable L2Coverage is False: L2Routable is False with reason NotAccepted"}, conditionEvents(events, "NotRoutable"))
	assert.Equal(t, 1, m.invalidations, "no reading from before the removal counts")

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
		`; the pool is withdrawn in place since 2026-12-04T01:01:00Z (pool.json removed from ConfigMap "pylon-llama-l2") and the relay and the transport keep running until every relay pod has left it, `+
		`at the latest until 2026-12-04T01:03:00Z: 1 of 1 running relay pods have not left the pool withdrawn at generation 1796346000000 (the best is a member of 1 Stargate replicas), `+
		`and the metrics of 0 running pods could not be read`)
	f.assertCondition(pylonv1alpha1.ConditionL2Routable, metav1.ConditionFalse, "NotAccepted", withdrawingNotAccepted)
	f.assertCondition(pylonv1alpha1.ConditionL2Coverage, metav1.ConditionFalse, "NotRoutable", "")
	assert.Equal(t, int32(1), st.Stargates, "what the pods withdrawing report")
	assert.Equal(t, []pylonv1alpha1.L2ReplicaStatus{{Pod: "pylon-llama-a", MemberOf: 1, Stargates: 1}}, st.Replicas)
	assert.Empty(t, f.events())
	return f, withdrawnAt
}

// withdrawingNotAccepted is the L2Routable message while a refused pool is
// withdrawn in place.
const withdrawingNotAccepted = "L2Accepted is False, so the pool is not declared; the relay and the transport keep running while the relay pods leave the pool, " +
	"as L2Accepted describes, then both are scaled to zero"

// D-DEP-03 (SRD MDL-01), D-DEP-13 (SRD MDL-17, PRL-02), D-PRL-02 (SRD PRL-02,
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
		assert.Contains(t, f.events(), `Normal PoolWithdrawn Every relay pod has left the pool; scaled the transport Deployment "pylon-llama" and the relay Deployment "pylon-llama-l2-relay" to zero`)
		f.assertCondition(pylonv1alpha1.ConditionL2Accepted, metav1.ConditionFalse, "NoRoutingKey", noRoutingKey+
			`; the pool was withdrawn in place at 2026-12-04T01:01:00Z (pool.json removed from ConfigMap "pylon-llama-l2") and the relay and the transport are scaled to zero`)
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
		f.assertCondition(pylonv1alpha1.ConditionL2Routable, metav1.ConditionFalse, "NotAccepted", withdrawingNotAccepted)
		assert.Equal(t, []pylonv1alpha1.L2ReplicaStatus{{Pod: "pylon-llama-a"}}, f.endpoint().Status.L2.Replicas)

		m.set(members(map[string]bool{"sg-0": true}))
		f.now = withdrawnAt.Add(2 * time.Minute)
		f.mustReconcile()
		assert.Equal(t, int32(0), f.replicas())
		assert.Contains(t, f.events(), `Warning PoolWithdrawalTimedOut 2m0s after the withdrawal, 1 running relay pods had not left the pool withdrawn at generation 1796346000000 `+
			`(the best is a member of 1 Stargate replicas) and the metrics of 0 running pods could not be read; `+
			`scaled the transport Deployment "pylon-llama" and the relay Deployment "pylon-llama-l2-relay" to zero, so the pool leaves L2 when the pods stop and Stargate's lease expires`)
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
			assert.Contains(t, f.condition(pylonv1alpha1.ConditionL2Accepted).Message, "no read of the relay pods' metrics has completed since the withdrawal began")
		}

		m.unread = true
		f.now = withdrawnAt.Add(2 * time.Minute)
		f.mustReconcile()
		assert.Equal(t, int32(0), f.replicas())
		assert.Contains(t, f.events(), `Warning PoolWithdrawalTimedOut No read of the relay pods' membership completed within 2m0s of the withdrawal; `+
			`scaled the transport Deployment "pylon-llama" and the relay Deployment "pylon-llama-l2-relay" to zero, so the pool leaves L2 when the pods stop and Stargate's lease expires`)
	})

	t.Run("model name mismatch", func(t *testing.T) {
		m := &fakeMembership{}
		f, _ := withdrawnInPlace(t, m)
		f.backend.setModels("other")
		f.mustReconcile()
		assert.Equal(t, int32(0), f.replicas(), "a wrong model is never served")
		// NotAccepted ranks above ScaledToZero: no reason change, no event.
		f.assertCondition(pylonv1alpha1.ConditionL2Routable, metav1.ConditionFalse, "NotAccepted", "")
		events := fmt.Sprint(f.events())
		assert.NotContains(t, events, "PoolWithdraw")
		assert.NotContains(t, events, "ScaledToZero")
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
			assert.Contains(t, events, fmt.Sprintf(`Warning ImplausibleGeneration Ignored generation %d in ConfigMap "pylon-llama-l2": more than 1h0m0s ahead of the operator's clock, `+
				`so the operator did not write it; declared generation %d`, written, testGeneration))

			// Reported once per write: the rewrite ended it.
			f.mustReconcile()
			assert.NotContains(t, fmt.Sprint(f.events()), "ImplausibleGeneration")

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

	failGet = true
	_, err := f.reconcile()
	require.EqualError(t, err, `step transport: reading ConfigMap "pylon-llama-l2": cache not synced`)
	assert.Equal(t, int32(1), f.replicas())
	assert.Nil(t, f.endpoint().Status.L2.WithdrawnAt)

	// D-DEP-13 (SRD MDL-17): a removal that keeps failing starts the bound
	// at the first attempt and holds the transport only until it passes.
	failUpdate, failGet = true, false
	start := f.now
	_, err = f.reconcile()
	require.EqualError(t, err, `step transport: removing pool.json from ConfigMap "pylon-llama-l2": denied by admission policy`)
	assert.Equal(t, int32(1), f.replicas(), "not scaled down before the bound")
	assert.Equal(t, 1, m.invalidations, "invalidated before the update, also when it fails")
	require.NotNil(t, f.endpoint().Status.L2.WithdrawnAt, "the bound starts at the first attempt")
	assert.True(t, f.endpoint().Status.L2.WithdrawnAt.Time.Equal(start))
	f.now = start.Add(time.Minute)
	_, err = f.reconcile()
	require.Error(t, err)
	assert.True(t, f.endpoint().Status.L2.WithdrawnAt.Time.Equal(start), "the bound stands while the removal fails")
	f.events()

	f.now = start.Add(2 * time.Minute)
	f.mustReconcile()
	assert.Equal(t, int32(0), f.replicas())
	assert.Contains(t, f.declarationConfigMap().Data, l2.DeclarationKey, "never removed")
	events := fmt.Sprint(f.events())
	assert.Contains(t, events, `Warning PoolDeclarationNotRemoved Could not remove pool.json from ConfigMap "pylon-llama-l2" within 2m0s of the withdrawal: `+
		`removing pool.json from ConfigMap "pylon-llama-l2": denied by admission policy; scaled the transport Deployment "pylon-llama" and the relay Deployment "pylon-llama-l2-relay" to zero`)
	assert.Contains(t, events, "Warning PoolWithdrawalTimedOut")
	f.mustReconcile()
	assert.NotContains(t, fmt.Sprint(f.events()), "PoolDeclarationNotRemoved", "once")
}

// D-DEP-12 (SRD MDL-16, MDL-02, OBS-11): while the declaration is refused,
// during its withdrawal and after it, L2Routable is False with NotAccepted
// and L2Coverage False with NotRoutable, whatever the pods report; the
// conditions are never removed, so the refusal emits one Warning each, not
// one each time they would reappear.
func TestRefusedDeclarationStaysNotAccepted(t *testing.T) {
	assertNotAccepted := func(t *testing.T, f *fixture, message string) {
		t.Helper()
		f.assertCondition(pylonv1alpha1.ConditionL2Accepted, metav1.ConditionFalse, "NoRoutingKey", "")
		f.assertCondition(pylonv1alpha1.ConditionL2Routable, metav1.ConditionFalse, "NotAccepted", message)
		f.assertCondition(pylonv1alpha1.ConditionL2Coverage, metav1.ConditionFalse, "NotRoutable", "L2Routable is False with reason NotAccepted")
		// Neutral: it does not claim a withdrawal finished.
		assert.NotContains(t, f.condition(pylonv1alpha1.ConditionL2Routable).Message, "withdrawn")
	}
	const scaledToZero = "L2Accepted is False, so the pool is not declared and the relay and the transport are scaled to zero"

	t.Run("withdrawn in place", func(t *testing.T) {
		m := &fakeMembership{}
		f, withdrawnAt := withdrawnInPlace(t, m)

		// Still withdrawing: whatever the pods report, NotAccepted.
		for _, snap := range []membership.Snapshot{
			members(map[string]bool{"sg-0": true}),
			withdrawn("", 0, "sg-0"),
			{Pods: []membership.Pod{{Name: "pylon-llama-a", Running: true}}},
			withdrawn("deleted", testGeneration-1),
			members(map[string]bool{"sg-0": true, "sg-1": false}),
		} {
			m.set(snap)
			f.now = f.now.Add(10 * time.Second)
			f.mustReconcile()
			assert.Equal(t, int32(1), f.replicas())
			assertNotAccepted(t, f, withdrawingNotAccepted)
		}

		// Settled: scaled to zero, same reasons, no new condition event.
		m.set(withdrawn("deleted", testGeneration))
		f.now = f.now.Add(10 * time.Second)
		f.mustReconcile()
		assert.Equal(t, int32(0), f.replicas())
		assertNotAccepted(t, f, scaledToZero)
		assert.Zero(t, f.endpoint().Status.L2.Stargates)
		assert.Empty(t, f.endpoint().Status.L2.Replicas)

		// After: past the bound, with any reading, they stay.
		for _, snap := range []membership.Snapshot{members(map[string]bool{"sg-0": true}), {}} {
			m.set(snap)
			f.now = withdrawnAt.Add(time.Hour)
			f.mustReconcile()
			assertNotAccepted(t, f, scaledToZero)
		}
		events := f.events()
		assert.Contains(t, fmt.Sprint(events), "Normal PoolWithdrawn")
		assert.Empty(t, conditionEvents(events, "NotAccepted", "NotRoutable", "Member", "Pending", "MetricsUnavailable"),
			"no condition event after the one when the withdrawal began")
	})

	t.Run("refused from the start", func(t *testing.T) {
		m := &fakeMembership{}
		f := newFixture(t, withObjects(healthyObjects()...), withMembership(m))
		f.setRoutingKey("")
		m.set(members(map[string]bool{"sg-0": true}))
		f.mustReconcile()
		assertNotAccepted(t, f, scaledToZero)
		events := f.events()
		assert.Len(t, conditionEvents(events, "NotAccepted"), 1)
		assert.Len(t, conditionEvents(events, "NotRoutable"), 1)
		for range 3 {
			f.now = f.now.Add(time.Minute)
			f.mustReconcile()
			assertNotAccepted(t, f, scaledToZero)
		}
		assert.Empty(t, conditionEvents(f.events(), "NotAccepted", "NotRoutable"))
		assert.Zero(t, m.calls, "nothing to read")
	})
}

// D-DEP-13 (SRD MDL-17): a withdrawnAt from before declaredAt belongs to an
// earlier withdrawal whose clearing status write was lost: the bound
// restarts. The Dynamo operator's declaredAt rule.
func TestInPlaceWithdrawalIgnoresAStaleStart(t *testing.T) {
	m := &fakeMembership{}
	f, first := withdrawnInPlace(t, m)
	f.setRoutingKey(testRoutingKey)
	f.now = f.now.Add(time.Minute)
	f.mustReconcile()
	declaredAt := f.endpoint().Status.L2.DeclaredAt
	require.NotNil(t, declaredAt)
	assert.True(t, declaredAt.Time.Equal(f.now))

	// The status write that cleared withdrawnAt was lost.
	ep := f.endpoint()
	ep.Status.L2.WithdrawnAt = &metav1.Time{Time: first}
	require.NoError(t, f.client.Status().Update(context.Background(), ep))

	f.setRoutingKey("")
	f.now = f.now.Add(5 * time.Minute)
	f.mustReconcile()
	got := f.endpoint().Status.L2.WithdrawnAt
	require.NotNil(t, got)
	assert.True(t, got.Time.Equal(f.now), "restarted, not %s", first)
	assert.Equal(t, int32(1), f.replicas(), "held: the bound runs from now")
}

// D-DEP-03 (SRD MDL-01): a status generation far ahead of the clock is not
// adopted either, and is replaced once.
func TestImplausibleGenerationInTheStatus(t *testing.T) {
	m := &fakeMembership{}
	f := newFixture(t, withObjects(healthyObjects()...), withMembership(m))
	m.set(members(map[string]bool{"sg-0": true}))
	f.mustReconcile()
	f.events()
	ep := f.endpoint()
	ep.Status.L2.Generation = math.MaxInt64
	require.NoError(t, f.client.Status().Update(context.Background(), ep))

	f.mustReconcile()
	assert.Equal(t, testGeneration, f.declaredGeneration())
	assert.Equal(t, testGeneration, f.endpoint().Status.L2.Generation)
	assert.Contains(t, fmt.Sprint(f.events()), fmt.Sprintf(`Warning ImplausibleGeneration Ignored generation %d in status.l2.generation: `+
		`more than 1h0m0s ahead of the operator's clock, so the operator did not write it; declared generation %d`, int64(math.MaxInt64), testGeneration))
	f.mustReconcile()
	assert.NotContains(t, fmt.Sprint(f.events()), "ImplausibleGeneration")

	// Withdrawn in place with an implausible status: the withdrawn
	// generation comes from pool.json, and the status takes it.
	ep = f.endpoint()
	ep.Status.L2.Generation = math.MaxInt64
	require.NoError(t, f.client.Status().Update(context.Background(), ep))
	f.setRoutingKey("")
	f.mustReconcile()
	assert.Equal(t, testGeneration, f.endpoint().Status.L2.Generation)
	assert.Contains(t, fmt.Sprint(f.events()), fmt.Sprintf(`Warning ImplausibleGeneration Ignored generation %d in status.l2.generation: `+
		`more than 1h0m0s ahead of the operator's clock, so the operator did not write it; withdrawing generation %d`, int64(math.MaxInt64), testGeneration))
	f.mustReconcile()
	assert.NotContains(t, fmt.Sprint(f.events()), "ImplausibleGeneration", "once")

	// The same on deletion.
	ep = f.endpoint()
	ep.Status.L2.Generation = math.MaxInt64
	require.NoError(t, f.client.Status().Update(context.Background(), ep))
	f.deleteEndpoint()
	f.mustReconcile()
	assert.Contains(t, fmt.Sprint(f.events()), "Warning ImplausibleGeneration Ignored generation 9223372036854775807 in status.l2.generation")
}

// D-DEP-13 (SRD MDL-17, PRL-02): the in-place withdrawal reads the
// withdrawal gauges like the removal: a pod withdrawn at another generation
// holds the transport, one withdrawn at the generation being withdrawn
// releases it.
func TestInPlaceWithdrawalReadsTheGauges(t *testing.T) {
	m := &fakeMembership{}
	f, _ := withdrawnInPlace(t, m)
	m.set(withdrawn("deleted", testGeneration-1))
	f.now = f.now.Add(time.Second)
	f.mustReconcile()
	assert.Equal(t, int32(1), f.replicas(), "withdrawn at another generation: held")
	f.assertCondition(pylonv1alpha1.ConditionL2Routable, metav1.ConditionFalse, "NotAccepted", "")
	f.events()

	m.set(withdrawn("deleted", testGeneration))
	f.now = f.now.Add(time.Second)
	f.mustReconcile()
	assert.Equal(t, int32(0), f.replicas())
	assert.Contains(t, f.events(), `Normal PoolWithdrawn Every relay pod has left the pool; scaled the transport Deployment "pylon-llama" and the relay Deployment "pylon-llama-l2-relay" to zero`)
}

// D-DEP-12 (SRD MDL-16, MDL-02, OBS-11), D-DEP-03 (SRD MDL-01): a pod that
// withdrew because Stargate refused the declared generation as withdrawn is
// reported as L2Routable False with reason PoolWithdrawnByStargate and one
// Warning Event, and the generation is not raised.
func TestPoolWithdrawnByStargate(t *testing.T) {
	m := &fakeMembership{}
	f := newFixture(t, withObjects(healthyObjects()...), withMembership(m))
	m.set(withdrawn("", 0, "sg-0"))
	f.mustReconcile()
	f.assertCondition(pylonv1alpha1.ConditionL2Routable, metav1.ConditionTrue, "Member", "")
	f.events()

	m.set(withdrawn("refused", testGeneration))
	f.now = f.now.Add(time.Second)
	f.mustReconcile()
	msg := "Relay pods pylon-llama-a withdrew the pool because Stargate refused generation 1796346000000 as withdrawn " +
		"(it holds a withdrawal of this generation); no pod rejoins until a higher generation is declared, which the operator does when " +
		"the namespace's routing key label is removed and, once the withdrawal finished, restored, or when the InferenceEndpoint is recreated"
	f.assertCondition(pylonv1alpha1.ConditionL2Routable, metav1.ConditionFalse, "PoolWithdrawnByStargate", msg)
	f.assertCondition(pylonv1alpha1.ConditionL2Coverage, metav1.ConditionFalse, "NotRoutable", "")
	f.assertCondition(pylonv1alpha1.ConditionL2Accepted, metav1.ConditionTrue, "Accepted", "")
	assert.Equal(t, testGeneration, f.declaredGeneration(), "reported, not raised")
	assert.Contains(t, f.events(), "Warning PoolWithdrawnByStargate L2Routable is False: "+msg)

	f.now = f.now.Add(time.Second)
	f.mustReconcile()
	assert.NotContains(t, fmt.Sprint(f.events()), "PoolWithdrawnByStargate", "one event")
	assert.Equal(t, testGeneration, f.declaredGeneration())

	// The pods restarted after Stargate's hold and rejoined at the same
	// generation.
	m.set(withdrawn("", 0, "sg-0"))
	f.now = f.now.Add(time.Second)
	f.mustReconcile()
	f.assertCondition(pylonv1alpha1.ConditionL2Routable, metav1.ConditionTrue, "Member", "")
}

// D-DEP-12 (SRD MDL-16, MDL-02, OBS-11): refusal codes are named in
// L2Routable and in an accepted L2Accepted.
func TestRefusalCodesInStatus(t *testing.T) {
	m := &fakeMembership{}
	f := newFixture(t, withObjects(healthyObjects()...), withMembership(m))
	snap := withdrawn("", 0, "sg-0")
	snap.Pods[0].Sample.NotMember++
	snap.Pods[0].Sample.Refusals = map[string]int64{"not_authorized": 1}
	m.set(snap)
	f.mustReconcile()
	assert.True(t, strings.HasSuffix(f.condition(pylonv1alpha1.ConditionL2Accepted).Message,
		"; Stargate replicas refused 1 announcements: not_authorized (1)"), f.condition(pylonv1alpha1.ConditionL2Accepted).Message)
	assert.True(t, strings.HasSuffix(f.condition(pylonv1alpha1.ConditionL2Routable).Message,
		"; Stargate replicas refused 1 announcements: not_authorized (1)"))
	f.assertCondition(pylonv1alpha1.ConditionL2Coverage, metav1.ConditionFalse, "Partial", "")
}

// conditionEvents returns the Events of condition transitions among events.
func conditionEvents(events []string, reasons ...string) []string {
	var out []string
	for _, e := range events {
		for _, r := range reasons {
			if strings.Contains(e, " "+r+" ") {
				out = append(out, e)
			}
		}
	}
	return out
}

// D-DEP-12 (SRD MDL-16, MDL-02, OBS-11): right after a re-declaration the
// readings from before are dropped, and until a read shows a member again
// L2Routable and L2Coverage are Unknown with reason Pending: no Warning for
// a pool Stargate may already serve. Member and PoolWithdrawnByStargate are
// reported at once; past RedeclarationGrace the pods' state is reported.
func TestRedeclarationIsPending(t *testing.T) {
	const pendingNoRead = "The pool was declared again at generation %d at %s; no read of the relay pods' metrics has completed since then. " +
		"L2Routable reports what the pods show once a read shows a member, at the latest at %s"

	t.Run("restored after the withdrawal finished", func(t *testing.T) {
		m := &fakeMembership{}
		f, _ := withdrawnInPlace(t, m)
		m.set(members(map[string]bool{"sg-0": false}))
		f.now = f.now.Add(10 * time.Second)
		f.mustReconcile()
		require.Equal(t, int32(0), f.replicas())
		f.assertCondition(pylonv1alpha1.ConditionL2Routable, metav1.ConditionFalse, "NotAccepted", "")
		f.events()

		// Declared again: the old readings go; nothing read yet.
		invalidations := m.invalidations
		f.setRoutingKey(testRoutingKey)
		f.now = f.now.Add(time.Minute)
		at := f.now
		assert.Equal(t, reconcile.Result{RequeueAfter: firstReadRequeue}, f.mustReconcile())
		gen := f.declaredGeneration()
		assert.Equal(t, invalidations+1, m.invalidations)
		f.assertCondition(pylonv1alpha1.ConditionL2Routable, metav1.ConditionUnknown, "Pending",
			fmt.Sprintf(pendingNoRead, gen, at.UTC().Format(time.RFC3339), at.Add(RedeclarationGrace).UTC().Format(time.RFC3339)))
		f.assertCondition(pylonv1alpha1.ConditionL2Coverage, metav1.ConditionUnknown, "Pending", "L2Routable is Unknown with reason Pending")

		// The pods are starting: still pending, no Warning.
		m.set(membership.Snapshot{})
		f.now = f.now.Add(time.Second)
		assert.Equal(t, reconcile.Result{RequeueAfter: scrapeInterval}, f.mustReconcile())
		f.assertCondition(pylonv1alpha1.ConditionL2Routable, metav1.ConditionUnknown, "Pending", "")
		assert.Contains(t, f.condition(pylonv1alpha1.ConditionL2Routable).Message, "the latest read does not show the pool routable (NoReplicas: ")
		m.set(withdrawn("", 0))
		f.now = f.now.Add(time.Second)
		f.mustReconcile()
		f.assertCondition(pylonv1alpha1.ConditionL2Routable, metav1.ConditionUnknown, "Pending", "")
		assert.Empty(t, conditionEvents(f.events(), "NoReplicas", "Pending", "NotMember", "NotRoutable"), "no Warning in the window")

		// A member: reported at once, and the window ends.
		m.set(withdrawn("", 0, "sg-0"))
		f.now = f.now.Add(time.Second)
		f.mustReconcile()
		f.assertCondition(pylonv1alpha1.ConditionL2Routable, metav1.ConditionTrue, "Member", "")
		f.assertCondition(pylonv1alpha1.ConditionL2Coverage, metav1.ConditionTrue, "AllStargates", "")
		m.set(withdrawn("", 0))
		f.now = f.now.Add(time.Second)
		f.mustReconcile()
		f.assertCondition(pylonv1alpha1.ConditionL2Routable, metav1.ConditionFalse, "NotMember", "")
		assert.NotEmpty(t, conditionEvents(f.events(), "NotMember"), "after the window, as before")
	})

	t.Run("restored before the withdrawal finished", func(t *testing.T) {
		m := &fakeMembership{}
		f, _ := withdrawnInPlace(t, m)
		f.assertCondition(pylonv1alpha1.ConditionL2Routable, metav1.ConditionFalse, "NotAccepted", "")
		f.setRoutingKey(testRoutingKey)
		f.now = f.now.Add(5 * time.Second)
		f.mustReconcile()
		f.assertCondition(pylonv1alpha1.ConditionL2Routable, metav1.ConditionUnknown, "Pending", "")
		f.assertCondition(pylonv1alpha1.ConditionL2Coverage, metav1.ConditionUnknown, "Pending", "")
		assert.Empty(t, conditionEvents(f.events(), "Member", "Pending", "NotRoutable"), "no event for Unknown")

		// The pods are still members: True at the first read.
		f.now = f.now.Add(time.Second)
		f.mustReconcile()
		f.assertCondition(pylonv1alpha1.ConditionL2Routable, metav1.ConditionTrue, "Member", "")
		assert.Len(t, conditionEvents(f.events(), "Member"), 1)
	})

	// A pool.json removed by someone else while L2Routable is True: the
	// re-declaration leaves True as it is until a read.
	t.Run("declaration lost while a member", func(t *testing.T) {
		m := &fakeMembership{}
		f := newFixture(t, withObjects(healthyObjects()...), withMembership(m))
		m.set(members(map[string]bool{"sg-0": true}))
		f.mustReconcile()
		f.assertCondition(pylonv1alpha1.ConditionL2Routable, metav1.ConditionTrue, "Member", "")
		cm := f.declarationConfigMap()
		delete(cm.Data, l2.DeclarationKey)
		require.NoError(t, f.client.Update(context.Background(), cm))
		f.events()

		f.now = f.now.Add(5 * time.Second)
		f.mustReconcile()
		assert.Greater(t, f.declaredGeneration(), testGeneration, "declared again with a raised generation")
		f.assertCondition(pylonv1alpha1.ConditionL2Routable, metav1.ConditionTrue, "Member", "")
		assert.Empty(t, conditionEvents(f.events(), "Member", "Pending"), "True is left as it is until a read")
	})

	t.Run("refused as withdrawn: at once", func(t *testing.T) {
		m := &fakeMembership{}
		f, _ := withdrawnInPlace(t, m)
		f.setRoutingKey(testRoutingKey)
		f.now = f.now.Add(5 * time.Second)
		f.mustReconcile()
		m.set(withdrawn("refused", f.declaredGeneration()))
		f.now = f.now.Add(time.Second)
		f.mustReconcile()
		f.assertCondition(pylonv1alpha1.ConditionL2Routable, metav1.ConditionFalse, "PoolWithdrawnByStargate", "")
	})

	// Stargate refusing the pool for a configuration reason is conclusive:
	// reported at once with its Warning, and the window ends. A pool_withdrawn
	// refusal (the old tombstone) stays pending.
	t.Run("configuration refusal: at once", func(t *testing.T) {
		m := &fakeMembership{}
		f, _ := withdrawnInPlace(t, m)
		m.set(members(map[string]bool{"sg-0": false}))
		f.now = f.now.Add(10 * time.Second)
		f.mustReconcile()
		f.setRoutingKey(testRoutingKey)
		f.now = f.now.Add(time.Minute)
		f.mustReconcile()
		f.events()

		refused := func(code string) membership.Snapshot {
			snap := withdrawn("", 0)
			snap.Pods[0].Sample.Refusals = map[string]int64{code: 1}
			return snap
		}
		m.set(refused("pool_withdrawn"))
		f.now = f.now.Add(time.Second)
		f.mustReconcile()
		f.assertCondition(pylonv1alpha1.ConditionL2Routable, metav1.ConditionUnknown, "Pending", "")

		m.set(refused("routing_key_conflict"))
		f.now = f.now.Add(time.Second)
		f.mustReconcile()
		f.assertCondition(pylonv1alpha1.ConditionL2Routable, metav1.ConditionFalse, "NotMember", "")
		assert.Contains(t, f.condition(pylonv1alpha1.ConditionL2Routable).Message, "routing_key_conflict (1)")
		f.assertCondition(pylonv1alpha1.ConditionL2Coverage, metav1.ConditionFalse, "NotRoutable", "")
		assert.NotEmpty(t, conditionEvents(f.events(), "NotMember"), "with its Warning")

		// The window is over: a later non-member read is reported as it is.
		m.set(withdrawn("", 0))
		f.now = f.now.Add(time.Second)
		f.mustReconcile()
		f.assertCondition(pylonv1alpha1.ConditionL2Routable, metav1.ConditionFalse, "NotMember", "")
	})

	t.Run("withdrawn again within the grace", func(t *testing.T) {
		m := &fakeMembership{}
		f, _ := withdrawnInPlace(t, m)
		m.set(members(map[string]bool{"sg-0": false}))
		f.now = f.now.Add(10 * time.Second)
		f.mustReconcile()
		f.setRoutingKey(testRoutingKey)
		f.now = f.now.Add(time.Minute)
		f.mustReconcile()
		m.set(withdrawn("", 0))
		f.now = f.now.Add(time.Second)
		f.mustReconcile()
		f.assertCondition(pylonv1alpha1.ConditionL2Routable, metav1.ConditionUnknown, "Pending", "")

		// The label goes again: no declaration, so no window; the hold
		// reports NotAccepted.
		f.setRoutingKey("")
		f.now = f.now.Add(time.Second)
		f.mustReconcile()
		f.now = f.now.Add(2 * time.Second)
		f.mustReconcile()
		f.assertCondition(pylonv1alpha1.ConditionL2Routable, metav1.ConditionFalse, "NotAccepted", "")
		f.assertCondition(pylonv1alpha1.ConditionL2Accepted, metav1.ConditionFalse, "NoRoutingKey", "")
	})

	t.Run("the grace passes", func(t *testing.T) {
		m := &fakeMembership{}
		f, _ := withdrawnInPlace(t, m)
		m.set(members(map[string]bool{"sg-0": false}))
		f.now = f.now.Add(10 * time.Second)
		f.mustReconcile()
		f.setRoutingKey(testRoutingKey)
		f.now = f.now.Add(time.Minute)
		at := f.now
		f.mustReconcile()
		m.set(withdrawn("", 0))
		f.now = at.Add(RedeclarationGrace - 2*time.Second)
		assert.Equal(t, reconcile.Result{RequeueAfter: 2 * time.Second}, f.mustReconcile(), "requeued at the end of the window")
		f.assertCondition(pylonv1alpha1.ConditionL2Routable, metav1.ConditionUnknown, "Pending", "")
		f.events()
		f.now = at.Add(RedeclarationGrace)
		f.mustReconcile()
		f.assertCondition(pylonv1alpha1.ConditionL2Routable, metav1.ConditionFalse, "NotMember", "")
		f.assertCondition(pylonv1alpha1.ConditionL2Coverage, metav1.ConditionFalse, "NotRoutable", "")
		assert.NotEmpty(t, conditionEvents(f.events(), "NotMember"))
	})

	t.Run("tuning opens no window", func(t *testing.T) {
		m := &fakeMembership{}
		f := newFixture(t, withObjects(healthyObjects()...), withMembership(m))
		m.set(withdrawn("", 0))
		f.mustReconcile()
		f.now = f.now.Add(RedeclarationGrace)
		f.mustReconcile()
		f.assertCondition(pylonv1alpha1.ConditionL2Routable, metav1.ConditionFalse, "NotMember", "")
		ep := f.endpoint()
		ep.Spec.L2 = &pylonv1alpha1.L2Spec{Weight: ptr.To[int32](5)}
		ep.Generation = 2
		require.NoError(t, f.client.Update(context.Background(), ep))
		f.now = f.now.Add(time.Second)
		f.mustReconcile()
		f.assertCondition(pylonv1alpha1.ConditionL2Routable, metav1.ConditionFalse, "NotMember", "")
		assert.Zero(t, m.invalidations)
	})
}

// The window belongs to an endpoint's UID: a same-named endpoint recreated
// within the grace starts without it.
func TestRedeclarationWindowFollowsTheUID(t *testing.T) {
	windows := newRedeclarations()
	windows.open("uid-old", testCreated.Add(time.Hour), testGeneration)
	step := &membershipStep{reader: snapshotReader{snap: withdrawn("", 0), at: testCreated.Add(time.Hour + time.Second)}, redeclarations: windows}
	run := func(uid types.UID) metav1.Condition {
		ep := inferenceEndpoint(1)
		ep.UID = uid
		rc := newReconcileContext(ep, testConfig())
		rc.clock = func() time.Time { return testCreated.Add(time.Hour + time.Second) }
		rc.SetReady(metav1.ConditionTrue, pylonv1alpha1.ReadyReasonHealthProbeSucceeded, "ok")
		require.NoError(t, step.Run(context.Background(), rc))
		return *rc.Condition(pylonv1alpha1.ConditionL2Routable)
	}
	assert.Equal(t, "Pending", run("uid-old").Reason, "the endpoint that was declared again")
	assert.Equal(t, "NotMember", run(testUID).Reason, "recreated under the same name")
}

// snapshotReader is a MembershipReader that always has snap, read at at.
type snapshotReader struct {
	snap membership.Snapshot
	at   time.Time
}

func (r snapshotReader) Latest(context.Context, types.NamespacedName, membership.Target, time.Duration) (membership.Snapshot, time.Time, bool) {
	return r.snap, r.at, true
}
func (snapshotReader) NextScrape(interval time.Duration) time.Duration { return interval }
func (snapshotReader) Forget(types.NamespacedName)                     {}
func (snapshotReader) Invalidate(types.NamespacedName)                 {}

func TestRedeclarations(t *testing.T) {
	r := newRedeclarations()
	now := testCreated
	a, b := types.UID("uid-a"), types.UID("uid-b")
	r.open(a, now, 7)
	w, ok := r.get(a, now.Add(RedeclarationGrace-time.Nanosecond))
	assert.True(t, ok)
	assert.Equal(t, redeclared{at: now, generation: 7}, w)
	_, ok = r.get(a, now.Add(RedeclarationGrace))
	assert.False(t, ok, "passed")
	r.open(a, now, 7)
	r.open(b, now.Add(RedeclarationGrace), 8)
	assert.Len(t, r.windows, 1, "a passed window is dropped when another opens")
	r.close(b)
	_, ok = r.get(b, now)
	assert.False(t, ok)
}

// D-DEP-12 (SRD MDL-16, MDL-02, OBS-11): a transport pod whose withdrawal
// gauges show it has not applied the declared generation reads Unknown with
// reason Pending, without an event, for three minutes after
// status.l2.declaredAt; then L2Routable is False with reason
// DeclarationNotApplied and a Warning. A configuration refusal is reported
// at once, and an older Pylon without the gauges reads as before.
func TestDeclarationNotApplied(t *testing.T) {
	m := &fakeMembership{}
	f := newFixture(t, withObjects(healthyObjects()...), withMembership(m))
	m.set(withdrawn("deleted", testGeneration-1))
	f.mustReconcile()
	declaredAt := f.endpoint().Status.L2.DeclaredAt
	require.NotNil(t, declaredAt)
	f.assertCondition(pylonv1alpha1.ConditionL2Routable, metav1.ConditionUnknown, "Pending", "")
	f.assertCondition(pylonv1alpha1.ConditionL2Coverage, metav1.ConditionUnknown, "Pending", "L2Routable is Unknown with reason Pending")
	assert.Contains(t, f.condition(pylonv1alpha1.ConditionL2Routable).Message, "Relay pods pylon-llama-a have not applied the declaration at generation 1796346000000 yet")
	assert.Empty(t, conditionEvents(f.events(), "Pending", "NotRoutable", "DeclarationNotApplied"), "no event for Unknown")

	f.now = declaredAt.Add(membership.NotAppliedGrace - time.Second)
	f.mustReconcile()
	f.assertCondition(pylonv1alpha1.ConditionL2Routable, metav1.ConditionUnknown, "Pending", "")
	f.now = declaredAt.Add(membership.NotAppliedGrace)
	f.mustReconcile()
	f.assertCondition(pylonv1alpha1.ConditionL2Routable, metav1.ConditionFalse, "DeclarationNotApplied", "")
	f.assertCondition(pylonv1alpha1.ConditionL2Coverage, metav1.ConditionFalse, "NotRoutable", "")
	events := f.events()
	assert.Len(t, conditionEvents(events, "DeclarationNotApplied"), 1)
	assert.True(t, strings.HasPrefix(conditionEvents(events, "DeclarationNotApplied")[0], "Warning DeclarationNotApplied L2Routable is False: "))

	// The pod applies it and joins: True, with a Normal event.
	m.set(withdrawn("", 0, "sg-0"))
	f.now = f.now.Add(time.Second)
	f.mustReconcile()
	f.assertCondition(pylonv1alpha1.ConditionL2Routable, metav1.ConditionTrue, "Member", "")
	assert.NotEmpty(t, conditionEvents(f.events(), "Member"))

	// A configuration refusal ranks above Pending.
	snap := withdrawn("undeclared", 0)
	snap.Pods = append(snap.Pods, withdrawn("", 0).Pods[0])
	snap.Pods[1].Name = "pylon-llama-b"
	snap.Pods[1].Sample.Refusals = map[string]int64{"not_authorized": 1}
	m.set(snap)
	f.now = f.now.Add(time.Second)
	f.mustReconcile()
	f.assertCondition(pylonv1alpha1.ConditionL2Routable, metav1.ConditionFalse, "NotMember", "")
	assert.Contains(t, f.condition(pylonv1alpha1.ConditionL2Routable).Message, "not_authorized (1)")

	// An older Pylon without the gauges: as before.
	m.set(members(map[string]bool{"sg-0": false}))
	f.now = f.now.Add(time.Second)
	f.mustReconcile()
	f.assertCondition(pylonv1alpha1.ConditionL2Routable, metav1.ConditionFalse, "NotMember", "")
}

// D-DEP-12 (SRD MDL-16, OBS-11), D-DEP-13 (SRD MDL-17): the three minutes
// count from when the current generation was declared (status.l2.declaredAt);
// a tuning write (features, weight) does not restart them. While a sibling
// is a member, the pod that has not applied the declaration is named in the
// Member message.
func TestDeclarationNotAppliedClockIgnoresTuning(t *testing.T) {
	m := &fakeMembership{}
	f := newFixture(t, withObjects(healthyObjects()...), withMembership(m))
	m.set(withdrawn("deleted", testGeneration-1))
	f.mustReconcile()
	declaredAt := f.endpoint().Status.L2.DeclaredAt
	require.NotNil(t, declaredAt)
	f.assertCondition(pylonv1alpha1.ConditionL2Routable, metav1.ConditionUnknown, "Pending", "")

	for i, weight := range []int32{40, 20} {
		ep := f.endpoint()
		ep.Spec.L2 = &pylonv1alpha1.L2Spec{Weight: ptr.To(weight)}
		ep.Generation = int64(i + 2)
		require.NoError(t, f.client.Update(context.Background(), ep))
		f.now = declaredAt.Add(time.Duration(i+1) * time.Minute)
		f.mustReconcile()
		assert.Contains(t, f.declaration(), fmt.Sprintf(`"weight":%d,`, weight))
		got := f.endpoint().Status.L2
		assert.Equal(t, testGeneration, got.Generation)
		require.NotNil(t, got.DeclaredAt)
		assert.True(t, got.DeclaredAt.Equal(declaredAt), "a tuning write does not move declaredAt")
		f.assertCondition(pylonv1alpha1.ConditionL2Routable, metav1.ConditionUnknown, "Pending", "")
	}
	f.now = declaredAt.Add(membership.NotAppliedGrace)
	f.mustReconcile()
	f.assertCondition(pylonv1alpha1.ConditionL2Routable, metav1.ConditionFalse, "DeclarationNotApplied", "")
	assert.Len(t, conditionEvents(f.events(), "DeclarationNotApplied"), 1)

	// A sibling joins: Member, naming the pod that still has not applied it.
	snap := withdrawn("deleted", testGeneration-1)
	snap.Pods = append(snap.Pods, withdrawn("", 0, "sg-0").Pods[0])
	snap.Pods[1].Name = "pylon-llama-b"
	m.set(snap)
	f.now = f.now.Add(time.Second)
	f.mustReconcile()
	f.assertCondition(pylonv1alpha1.ConditionL2Routable, metav1.ConditionTrue, "Member",
		fmt.Sprintf(`1 of 2 relay pods are members of at least one Stargate replica (the best is a member of 1); the relay does not report its Pylons (l2_relay_proxies), so whether a Pylon is connected and ready for the model is not known here; Stargate replicas refused 1 announcements: without a refusal code (1); relay pods pylon-llama-a have not applied the declaration at generation %d`, testGeneration))

	// Being deleted, it is not named.
	snap.Pods[0].Terminating = true
	m.set(snap)
	f.now = f.now.Add(time.Second)
	f.mustReconcile()
	f.assertCondition(pylonv1alpha1.ConditionL2Routable, metav1.ConditionTrue, "Member", `1 of 2 relay pods are members of at least one Stargate replica (the best is a member of 1); the relay does not report its Pylons (l2_relay_proxies), so whether a Pylon is connected and ready for the model is not known here; Stargate replicas refused 1 announcements: without a refusal code (1)`)
}
