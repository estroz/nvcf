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
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	pylonv1alpha1 "github.com/NVIDIA/nvcf/src/compute-plane-services/pylon-operator/api/v1alpha1"
	"github.com/NVIDIA/nvcf/src/compute-plane-services/pylon-operator/internal/l2"
	"github.com/NVIDIA/nvcf/src/compute-plane-services/pylon-operator/internal/membership"
)

// deleted reconciles the endpoint once, so the pool and the finalizer exist,
// then deletes it.
func (f *fixture) deleted() {
	f.t.Helper()
	f.mustReconcile()
	ep := f.endpoint()
	require.Contains(f.t, ep.Finalizers, l2.Finalizer)
	require.Contains(f.t, f.declaration(), `"generation":1796342400000`)
	f.deleteEndpoint()
	f.events()
}

// deleteEndpoint deletes the endpoint. The fake API server marks it deleted
// at the wall clock, so the fixture's clock moves there: membership reads
// then begin after the deletion.
func (f *fixture) deleteEndpoint() {
	f.t.Helper()
	require.NoError(f.t, f.client.Delete(context.Background(), f.endpoint()))
	ep := f.endpoint()
	require.False(f.t, ep.DeletionTimestamp.IsZero())
	f.now = ep.DeletionTimestamp.Time
}

func (f *fixture) gone() bool {
	f.t.Helper()
	err := f.client.Get(context.Background(), testKey, &pylonv1alpha1.InferenceEndpoint{})
	if apierrors.IsNotFound(err) {
		return true
	}
	require.NoError(f.t, err)
	return false
}

func (f *fixture) declarationConfigMap() *corev1.ConfigMap {
	f.t.Helper()
	cm := &corev1.ConfigMap{}
	require.NoError(f.t, f.client.Get(context.Background(), client.ObjectKey{Namespace: testNamespace, Name: "pylon-llama-l2"}, cm))
	return cm
}

// D-DEP-13 (SRD MDL-16, PRL-02): remove pool.json, keep the ConfigMap, wait
// until no transport pod is a member, then release the finalizer.
func TestRemovalWaitsForTheWithdrawal(t *testing.T) {
	m := &fakeMembership{}
	f := newFixture(t, withObjects(healthyObjects()...), withMembership(m))
	m.set(members(map[string]bool{"sg-0": true, "sg-1": true}))
	f.deleted()
	deletedAt := f.endpoint().DeletionTimestamp.Time
	f.now = deletedAt.Add(10 * time.Second)

	// 1. pool.json goes, the ConfigMap stays; both replicas are still
	// members.
	res := f.mustReconcile()
	assert.Equal(t, reconcile.Result{RequeueAfter: scrapeInterval}, res)
	cm := f.declarationConfigMap()
	assert.NotContains(t, cm.Data, l2.DeclarationKey, "the key is removed")
	assert.Contains(t, f.endpoint().Finalizers, l2.Finalizer, "held while a pod is a member")
	f.assertCondition(pylonv1alpha1.ConditionL2Accepted, metav1.ConditionFalse, "Withdrawing",
		"The InferenceEndpoint is being deleted and pool.json is removed; 1 of 1 transport pods are still members of 2 Stargate replicas, "+
			"and the metrics of 0 running pods could not be read. The finalizer l2.nvidia.com/pool is released when every pod is known to be a member of none, at the latest at "+
			deletedAt.Add(2*time.Minute).UTC().Format(time.RFC3339))
	assert.Equal(t, int32(2), f.endpoint().Status.L2.Stargates)
	events := f.events()
	require.Len(t, events, 1)
	assert.True(t, strings.HasPrefix(events[0], "Normal PoolWithdrawing Removed pool.json from ConfigMap \"pylon-llama-l2\"; waiting"), events[0])

	// 2. One Stargate replica answered the withdraw; still waiting, no
	// second PoolWithdrawing.
	m.set(members(map[string]bool{"sg-0": false, "sg-1": true}))
	f.mustReconcile()
	assert.False(t, f.gone())
	assert.Equal(t, int32(1), f.endpoint().Status.L2.Stargates)
	assert.Empty(t, f.events())

	// 3. No member left: the finalizer is released and the endpoint goes.
	// Its ConfigMap, ServiceAccount and Deployment carry owner references
	// for the garbage collector.
	m.set(members(map[string]bool{"sg-0": false, "sg-1": false}))
	assert.Equal(t, reconcile.Result{}, f.mustReconcile())
	assert.True(t, f.gone())
	assert.Equal(t, []string{"Normal PoolWithdrawn No transport pod is a member of a Stargate replica; released the finalizer l2.nvidia.com/pool"}, f.events())
	assert.True(t, metav1.IsControlledBy(f.declarationConfigMap(), inferenceEndpoint(1)))

	// The next reconcile finds nothing and forgets the endpoint.
	assert.Equal(t, reconcile.Result{}, f.mustReconcile())
	_, ok := f.l2RoutableGauge("models/llama")
	assert.False(t, ok)
}

// D-DEP-13 (SRD MDL-16): the wait is bounded.
func TestRemovalBound(t *testing.T) {
	m := &fakeMembership{}
	f := newFixture(t, withObjects(healthyObjects()...), withMembership(m))
	m.set(members(map[string]bool{"sg-0": true}))
	f.deleted()
	deletedAt := f.endpoint().DeletionTimestamp.Time

	// Two seconds before the bound, the requeue is capped at the bound.
	f.now = deletedAt.Add(2*time.Minute - 2*time.Second)
	assert.Equal(t, reconcile.Result{RequeueAfter: 2 * time.Second}, f.mustReconcile())
	f.events()

	// At the bound the finalizer goes although a pod is still a member.
	f.now = deletedAt.Add(2 * time.Minute)
	assert.Equal(t, reconcile.Result{}, f.mustReconcile())
	assert.True(t, f.gone())
	events := f.events()
	require.Len(t, events, 1)
	assert.True(t, strings.HasPrefix(events[0], "Warning PoolWithdrawalTimedOut 2m0s after the deletion, transport pods were still members of 1 Stargate replicas"), events[0])
}

// D-DEP-13 (SRD MDL-16, PRL-02): a pod whose metrics cannot be read may
// still be a member, so it holds the finalizer until the bound; an earlier
// reading does not prove it left. A pod that is not running counts as gone.
func TestRemovalWaitsForUnreadablePods(t *testing.T) {
	unreadable := membership.Pod{Name: "pylon-llama-a", Running: true}
	staleNonMember := membership.Pod{Name: "pylon-llama-a", Running: true, Reused: true,
		Sample: membership.Sample{Stargates: map[string]bool{"sg-0": false}}}
	for name, p := range map[string]membership.Pod{"unknown": unreadable, "only an earlier reading": staleNonMember} {
		t.Run(name, func(t *testing.T) {
			m := &fakeMembership{}
			f := newFixture(t, withObjects(healthyObjects()...), withMembership(m))
			m.set(membership.Snapshot{Pods: []membership.Pod{p}})
			f.deleted()
			deletedAt := f.endpoint().DeletionTimestamp.Time

			f.now = deletedAt.Add(time.Minute)
			assert.Equal(t, reconcile.Result{RequeueAfter: scrapeInterval}, f.mustReconcile())
			assert.False(t, f.gone())
			assert.Contains(t, f.condition(pylonv1alpha1.ConditionL2Accepted).Message, "the metrics of 1 running pods could not be read")
			f.events()

			f.now = deletedAt.Add(2 * time.Minute)
			assert.Equal(t, reconcile.Result{}, f.mustReconcile())
			assert.True(t, f.gone())
			events := f.events()
			require.Len(t, events, 1)
			assert.True(t, strings.HasPrefix(events[0], "Warning PoolWithdrawalTimedOut 2m0s after the deletion, transport pods were still members of 0 Stargate replicas and the metrics of 1 running pods could not be read"), events[0])
		})
	}

	t.Run("not running", func(t *testing.T) {
		m := &fakeMembership{}
		f := newFixture(t, withObjects(healthyObjects()...), withMembership(m))
		m.set(membership.Snapshot{Pods: []membership.Pod{{Name: "pylon-llama-a"}}})
		f.deleted()
		assert.Equal(t, reconcile.Result{}, f.mustReconcile())
		assert.True(t, f.gone())
	})
}

// The same with the real observer: the transport pod's metrics endpoint
// fails (for example a NetworkPolicy), so nothing proves the pod left.
func TestRemovalWithUnreachableMetrics(t *testing.T) {
	f := newFixture(t, withObjects(append(healthyObjects(), transportPod("pylon-llama-abc12")...)...))
	f.pylon.set("pylon_l2_stargate_member{stargate=\"sg-0\"} 1\n")
	f.deleted()
	deletedAt := f.endpoint().DeletionTimestamp.Time
	f.pylon.failing.Store(true)

	for _, after := range []time.Duration{time.Second, 30 * time.Second, 119 * time.Second} {
		f.now = deletedAt.Add(after)
		res := f.mustReconcile()
		assert.Positive(t, res.RequeueAfter, after)
		assert.False(t, f.gone(), "held at %s", after)
	}
	f.now = deletedAt.Add(2 * time.Minute)
	assert.Equal(t, reconcile.Result{}, f.mustReconcile())
	assert.True(t, f.gone())
}

// D-DEP-13 (SRD MDL-16): a pool.json removal that keeps failing does not
// hold the finalizer past the bound.
func TestRemovalBoundWhenTheDeclarationCannotBeRemoved(t *testing.T) {
	var failing bool
	f := newFixture(t, withObjects(healthyObjects()...), withInterceptors(interceptor.Funcs{
		Update: func(ctx context.Context, c client.WithWatch, obj client.Object, opts ...client.UpdateOption) error {
			if _, ok := obj.(*corev1.ConfigMap); ok && failing {
				return fmt.Errorf("denied by admission policy")
			}
			return c.Update(ctx, obj, opts...)
		},
	}))
	f.deleted()
	deletedAt := f.endpoint().DeletionTimestamp.Time
	failing = true

	f.now = deletedAt.Add(time.Minute)
	_, err := f.reconcile()
	require.EqualError(t, err, `removing pool.json from ConfigMap "pylon-llama-l2": denied by admission policy`)
	assert.False(t, f.gone())

	f.now = deletedAt.Add(2 * time.Minute)
	assert.Equal(t, reconcile.Result{}, f.mustReconcile())
	assert.True(t, f.gone())
	events := f.events()
	require.Len(t, events, 2)
	assert.True(t, strings.HasPrefix(events[0], `Warning PoolDeclarationNotRemoved Could not remove pool.json from ConfigMap "pylon-llama-l2" within 2m0s of the deletion: `+
		`removing pool.json from ConfigMap "pylon-llama-l2": denied by admission policy; released the finalizer`), events[0])
	assert.True(t, strings.HasPrefix(events[1], "Normal PoolWithdrawn"), events[1])
}

// D-DEP-13 (SRD MDL-16, PRL-02): only a read that began after the deletion
// counts, and none completing by the bound does not hold the finalizer.
func TestRemovalWaitsForAFreshRead(t *testing.T) {
	m := &fakeMembership{}
	f := newFixture(t, withObjects(healthyObjects()...), withMembership(m))
	f.deleted()
	deletedAt := f.endpoint().DeletionTimestamp.Time

	// A non-member reading from before the deletion proves nothing.
	m.startedAt = deletedAt.Add(-time.Second)
	f.now = deletedAt.Add(time.Second)
	assert.Equal(t, reconcile.Result{RequeueAfter: firstReadRequeue}, f.mustReconcile())
	assert.False(t, f.gone())
	f.assertCondition(pylonv1alpha1.ConditionL2Accepted, metav1.ConditionFalse, "Withdrawing",
		"The InferenceEndpoint is being deleted and pool.json is removed; no read of the transport pods' metrics has completed since the deletion. "+
			"The finalizer l2.nvidia.com/pool is released when every pod is known to be a member of none, at the latest at "+
			deletedAt.Add(2*time.Minute).UTC().Format(time.RFC3339))
	f.events()

	// No read completes at all: held until the bound, then released.
	m.unread = true
	f.now = deletedAt.Add(2*time.Minute - 500*time.Millisecond)
	assert.Equal(t, reconcile.Result{RequeueAfter: 500 * time.Millisecond}, f.mustReconcile())
	f.now = deletedAt.Add(2 * time.Minute)
	assert.Equal(t, reconcile.Result{}, f.mustReconcile())
	assert.True(t, f.gone())
	assert.Equal(t, []string{"Warning PoolWithdrawalTimedOut No read of the transport pods' membership completed within 2m0s of the deletion; " +
		"released the finalizer l2.nvidia.com/pool, so the pool leaves L2 when the pods stop and Stargate's lease expires"}, f.events())
}

// A pool that never ran is released at once, and so is one whose pods are
// gone; another controller's finalizer stays.
func TestRemovalWithoutMembers(t *testing.T) {
	ep := inferenceEndpoint(1)
	ep.Finalizers = []string{"example.com/keep"}
	objs := withNamespace(withoutReadyTransport(healthyObjects()), namespace(testNamespace, ""))
	objs[0] = ep
	f := newFixture(t, withObjects(objs...))
	f.mustReconcile()
	assert.Equal(t, []string{"example.com/keep", l2.Finalizer}, f.endpoint().Finalizers)
	f.deleteEndpoint()
	f.events()

	assert.Equal(t, reconcile.Result{}, f.mustReconcile())
	assert.Equal(t, []string{"example.com/keep"}, f.endpoint().Finalizers, "only the pool finalizer is released")
	assert.Equal(t, []string{"Normal PoolWithdrawn No transport pod is a member of a Stargate replica; released the finalizer l2.nvidia.com/pool"}, f.events())

	// Nothing left to do.
	assert.Equal(t, reconcile.Result{}, f.mustReconcile())
	assert.Empty(t, f.events())
}

func TestRemovalErrors(t *testing.T) {
	t.Run("declaration update", func(t *testing.T) {
		var failing bool
		f := newFixture(t, withObjects(healthyObjects()...), withInterceptors(interceptor.Funcs{
			Update: func(ctx context.Context, c client.WithWatch, obj client.Object, opts ...client.UpdateOption) error {
				if _, ok := obj.(*corev1.ConfigMap); ok && failing {
					return fmt.Errorf("apiserver says no")
				}
				return c.Update(ctx, obj, opts...)
			},
		}))
		f.deleted()
		failing = true
		_, err := f.reconcile()
		require.EqualError(t, err, `removing pool.json from ConfigMap "pylon-llama-l2": apiserver says no`)
		assert.Contains(t, f.endpoint().Finalizers, l2.Finalizer)
	})

	for name, patchErr := range map[string]error{"conflict": conflict(), "other": fmt.Errorf("etcd unavailable")} {
		t.Run("finalizer release "+name, func(t *testing.T) {
			var failing bool
			f := newFixture(t, withObjects(healthyObjects()...), withInterceptors(interceptor.Funcs{
				Patch: func(ctx context.Context, c client.WithWatch, obj client.Object, patch client.Patch, opts ...client.PatchOption) error {
					if _, ok := obj.(*pylonv1alpha1.InferenceEndpoint); ok && failing {
						return patchErr
					}
					return c.Patch(ctx, obj, patch, opts...)
				},
			}))
			f.deleted()
			failing = true
			res, err := f.reconcile()
			if name == "conflict" {
				require.NoError(t, err)
				assert.Equal(t, reconcile.Result{RequeueAfter: conflictRetryDelay}, res)
			} else {
				require.EqualError(t, err, "removing finalizer l2.nvidia.com/pool: etcd unavailable")
			}
			assert.False(t, f.gone())
		})
	}

	t.Run("status patch while waiting", func(t *testing.T) {
		m := &fakeMembership{}
		var failing bool
		f := newFixture(t, withObjects(healthyObjects()...), withMembership(m), withInterceptors(interceptor.Funcs{
			SubResourcePatch: func(ctx context.Context, c client.Client, sub string, obj client.Object, patch client.Patch, opts ...client.SubResourcePatchOption) error {
				if failing {
					return conflict()
				}
				return c.SubResource(sub).Patch(ctx, obj, patch, opts...)
			},
		}))
		m.set(members(map[string]bool{"sg-0": true}))
		f.deleted()
		failing = true
		res, err := f.reconcile()
		require.NoError(t, err)
		assert.Equal(t, reconcile.Result{RequeueAfter: conflictRetryDelay}, res)
	})
}

// Without a transport or membership source there is no pool to withdraw.
func TestRemovalWithoutAPool(t *testing.T) {
	ep := inferenceEndpoint(1)
	ep.Finalizers = []string{l2.Finalizer}
	f := newFixture(t, withObjects(ep), withSteps())
	f.reconciler.transport, f.reconciler.membership = nil, nil
	f.deleteEndpoint()
	assert.Equal(t, reconcile.Result{}, f.mustReconcile())
	assert.True(t, f.gone())
}

var _ MembershipReader = &membership.Poller{}
