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
	"time"

	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"
	"sigs.k8s.io/controller-runtime/pkg/log"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	ctrl "sigs.k8s.io/controller-runtime"

	pylonv1alpha1 "github.com/NVIDIA/nvcf/src/compute-plane-services/pylon-operator/api/v1alpha1"
	"github.com/NVIDIA/nvcf/src/compute-plane-services/pylon-operator/internal/l2"
	"github.com/NVIDIA/nvcf/src/compute-plane-services/pylon-operator/internal/transport"
)

// Event reasons of the removal flow.
const (
	// EventReasonPoolWithdrawing: pool.json was removed from the declaration
	// ConfigMap; the transport pods withdraw the pool.
	EventReasonPoolWithdrawing = "PoolWithdrawing"
	// EventReasonPoolWithdrawn: no transport pod is a member any longer; the
	// finalizer is released.
	EventReasonPoolWithdrawn = "PoolWithdrawn"
	// EventReasonPoolWithdrawalTimedOut: at the removal bound a transport
	// pod was still a member, or its membership could not be read; the
	// finalizer is released anyway and Stargate's lease ends the pool once
	// the pods are gone.
	EventReasonPoolWithdrawalTimedOut = "PoolWithdrawalTimedOut"
	// EventReasonPoolDeclarationNotRemoved: pool.json could not be removed
	// from the declaration ConfigMap until the removal bound; the finalizer
	// is released anyway.
	EventReasonPoolDeclarationNotRemoved = "PoolDeclarationNotRemoved"
)

// D-DEP-13 (SRD MDL-16, PRL-02): removal by finalizer: remove the
// declaration key, wait for the withdrawal, then let garbage collection
// remove the transport, ServiceAccount and ConfigMap.
//
// remove runs the removal of a deleted endpoint that still carries the
// l2.nvidia.com/pool finalizer:
//
//  1. It removes pool.json from the declaration ConfigMap, keeps the
//     ConfigMap, and records when in status.l2.withdrawnAt. Each transport pod sees the file go and sends withdraw with
//     the declaration's generation; Stargate's tombstone for that generation
//     keeps a sibling that has not seen the deletion yet from bringing the
//     pool back (D-PRL-02).
//  2. Until the bound (--l2-removal-timeout from the deletion) it requeues,
//     reporting L2Accepted False with reason Withdrawing, while any
//     transport pod may still be a member: no read of the pods' metrics has
//     begun since pool.json was removed (rounded up to the next second; the
//     deletion when there was none to remove), or the latest found a pod
//     that is a member, or a running pod whose metrics it could not get (an
//     earlier reading does not prove a pod left). The reads run in the
//     background (membership.Poller), so the wait never blocks a worker.
//  3. It releases the finalizer. Owner references then garbage-collect the
//     Deployment, the ServiceAccount and the ConfigMap.
//
// The transport is left running until the release, since only running pods
// can withdraw. A pod that is not running, or gone, counts as no member.
// The bound is measured from the deletionTimestamp and checked before
// anything else, so once it has passed nothing holds the finalizer: neither
// a member pod, nor unreadable metrics, nor a ConfigMap update that keeps
// failing (for example one an admission policy denies). The flow creates
// nothing, so a namespace being deleted, which refuses new objects, cannot
// stop it: a ConfigMap the namespace controller deleted first counts as
// withdrawn.
//
// Design note: the flow assumes background deletion, the kubectl and
// client-go default: the finalizer keeps the endpoint, so garbage collection
// leaves the pods up to withdraw. With foreground deletion
// (--cascade=foreground) garbage collection deletes the ConfigMap and the
// Deployment while the finalizer waits; the pods usually stop before the
// kubelet removes the file, so the pool leaves through the pods' drain and
// Stargate's lease, without a withdraw. That is safe, since no pod remains
// to bring the pool back. With orphan deletion (--cascade=orphan) the
// dependents lose their owner reference: a ConfigMap orphaned first is not
// the endpoint's any more and keeps pool.json, an orphaned Deployment is not
// observed, and its pods keep serving until someone deletes them.
func (r *Reconciler) remove(ctx context.Context, key types.NamespacedName, ep *pylonv1alpha1.InferenceEndpoint) (ctrl.Result, error) {
	if !controllerutil.ContainsFinalizer(ep, l2.Finalizer) {
		return ctrl.Result{}, nil
	}
	// The bound comes first and depends on nothing but the deletion: no
	// failing write and no unreadable pod can move it.
	deadline := ep.DeletionTimestamp.Add(r.config.L2.RemovalTimeout)
	now := r.now()
	expired := !now.Before(deadline)
	w := withdrawal{fresh: true}
	if r.transport != nil && r.membership != nil {
		original := ep.DeepCopy()
		prior, err := r.transport.RemoveDeclaration(ctx, ep)
		removed := err == nil && prior.Declared
		switch {
		case err != nil && !expired:
			return ctrl.Result{}, err
		case err != nil:
			log.FromContext(ctx).Error(err, "Removing the pool declaration failed until the removal bound; releasing the finalizer")
			r.recorder.Eventf(ep, corev1.EventTypeWarning, EventReasonPoolDeclarationNotRemoved,
				"Could not remove %s from ConfigMap %q within %s of the deletion: %v; released the finalizer %s, so the pool leaves L2 when the pods stop and Stargate's lease expires",
				l2.DeclarationKey, transport.DeclarationConfigMapName(ep), r.config.L2.RemovalTimeout, err, l2.Finalizer)
		case removed:
			r.recorder.Eventf(ep, corev1.EventTypeNormal, EventReasonPoolWithdrawing,
				"Removed %s from ConfigMap %q; waiting until no transport pod is a member of a Stargate replica, at the latest until %s",
				l2.DeclarationKey, transport.DeclarationConfigMapName(ep), deadline.UTC().Format(time.RFC3339))
		}
		if err == nil {
			recordRemoval(ep, prior, removed, now)
		}
		// Reads count from the removal of pool.json, or from the deletion
		// when the pool had none to remove.
		start, since := ep.DeletionTimestamp.Time, sinceDeletion
		if st := ep.Status.L2; st != nil && st.WithdrawnAt != nil {
			start, since = st.WithdrawnAt.Time, sincePoolRemoved
		}
		w = readWithdrawal(ctx, r.membership, ep, freshAfter(start), r.config.ScrapeInterval)
		if !expired && !w.settled() {
			rc := newReconcileContext(ep, r.config)
			rc.clock = r.now
			rc.SetL2Accepted(metav1.ConditionFalse, pylonv1alpha1.L2AcceptedReasonWithdrawing,
				fmt.Sprintf("The InferenceEndpoint is being deleted and %s is removed; %s. The finalizer %s is released when every pod is known to be a member of none, at the latest at %s",
					l2.DeclarationKey, w.progress(since), l2.Finalizer, deadline.UTC().Format(time.RFC3339)))
			if w.fresh {
				if ep.Status.L2 == nil {
					ep.Status.L2 = &pylonv1alpha1.L2Status{}
				}
				ep.Status.L2.Stargates = int32(len(w.members))
				ep.Status.L2.Replicas = w.snap.Replicas()
			}
			if err := r.patchStatus(ctx, original, ep); err != nil {
				return r.metadataPatchFailed(ctx, key, fmt.Errorf("patching status: %w", err))
			}
			r.metrics.SetEndpointConditions(key.String(), ep.Status.Conditions)
			return ctrl.Result{RequeueAfter: w.requeue(r.membership, r.config.ScrapeInterval, now, deadline)}, nil
		}
	}

	before := ep.DeepCopy()
	controllerutil.RemoveFinalizer(ep, l2.Finalizer)
	if err := r.client.Patch(ctx, ep, client.MergeFromWithOptions(before, client.MergeFromWithOptimisticLock{})); err != nil {
		return r.metadataPatchFailed(ctx, key, fmt.Errorf("removing finalizer %s: %w", l2.Finalizer, err))
	}
	switch {
	case !w.fresh:
		r.recorder.Eventf(ep, corev1.EventTypeWarning, EventReasonPoolWithdrawalTimedOut,
			"No read of the transport pods' membership completed within %s of the deletion; released the finalizer %s, so the pool leaves L2 when the pods stop and Stargate's lease expires",
			r.config.L2.RemovalTimeout, l2.Finalizer)
	case !w.settled():
		r.recorder.Eventf(ep, corev1.EventTypeWarning, EventReasonPoolWithdrawalTimedOut,
			"%s after the deletion, transport pods were still members of %d Stargate replicas and the metrics of %d running pods could not be read; "+
				"released the finalizer %s, so the pool leaves L2 when the pods stop and Stargate's lease expires",
			r.config.L2.RemovalTimeout, len(w.members), w.unscraped, l2.Finalizer)
	default:
		r.recorder.Eventf(ep, corev1.EventTypeNormal, EventReasonPoolWithdrawn,
			"No transport pod is a member of a Stargate replica; released the finalizer %s", l2.Finalizer)
	}
	log.FromContext(ctx).Info("Released the finalizer", "finalizer", l2.Finalizer, "freshRead", w.fresh, "stillMemberOf", len(w.members), "unscrapedPods", w.unscraped)
	return ctrl.Result{}, nil
}
