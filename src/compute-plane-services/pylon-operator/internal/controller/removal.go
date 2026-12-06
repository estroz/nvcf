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
	// EventReasonPoolWithdrawalTimedOut: transport pods were still members
	// when the removal bound expired; the finalizer is released anyway and
	// Stargate's lease ends the pool once the pods are gone.
	EventReasonPoolWithdrawalTimedOut = "PoolWithdrawalTimedOut"
)

// D-DEP-13 (SRD MDL-16, PRL-02): removal by finalizer: remove the
// declaration key, wait for the withdrawal, then let garbage collection
// remove the transport, ServiceAccount and ConfigMap.
//
// remove runs the removal of a deleted endpoint that still carries the
// l2.nvidia.com/pool finalizer:
//
//  1. It removes pool.json from the declaration ConfigMap and keeps the
//     ConfigMap. Each transport pod sees the file go and sends withdraw with
//     the declaration's generation; Stargate's tombstone for that generation
//     keeps a sibling that has not seen the deletion yet from bringing the
//     pool back (D-PRL-02).
//  2. While some transport pod is still a member of a Stargate replica, and
//     the bound (--l2-removal-timeout from the deletion) has not expired, it
//     reports L2Accepted False with reason Withdrawing and requeues.
//  3. It releases the finalizer. Owner references then garbage-collect the
//     Deployment, the ServiceAccount and the ConfigMap.
//
// The transport is left running until the release, since only running pods
// can withdraw. A pod that cannot be scraped counts as no member, so a pool
// whose pods are gone is released at once.
func (r *Reconciler) remove(ctx context.Context, key types.NamespacedName, ep *pylonv1alpha1.InferenceEndpoint) (ctrl.Result, error) {
	if !controllerutil.ContainsFinalizer(ep, l2.Finalizer) {
		return ctrl.Result{}, nil
	}
	var members []string
	if r.transport != nil && r.membership != nil {
		removed, err := r.transport.RemoveDeclaration(ctx, ep)
		if err != nil {
			return ctrl.Result{}, err
		}
		deadline := ep.DeletionTimestamp.Add(r.config.L2.RemovalTimeout)
		if removed {
			r.recorder.Eventf(ep, corev1.EventTypeNormal, EventReasonPoolWithdrawing,
				"Removed %s from ConfigMap %q; waiting until no transport pod is a member of a Stargate replica, at the latest until %s",
				l2.DeclarationKey, transport.DeclarationConfigMapName(ep), deadline.UTC().Format(time.RFC3339))
		}
		snap, err := r.membership.Read(ctx, ep.Namespace, transport.PodLabels(ep))
		if err != nil {
			return ctrl.Result{}, err
		}
		members = snap.Members()
		if now := r.now(); len(members) > 0 && now.Before(deadline) {
			original := ep.DeepCopy()
			rc := newReconcileContext(ep, r.config)
			rc.SetL2Accepted(metav1.ConditionFalse, pylonv1alpha1.L2AcceptedReasonWithdrawing,
				fmt.Sprintf("The InferenceEndpoint is being deleted and %s is removed; %d of %d transport pods are still members of %d Stargate replicas. "+
					"The finalizer %s is released when none is, at the latest at %s",
					l2.DeclarationKey, snap.MemberPods(), len(snap.Pods), len(members), l2.Finalizer, deadline.UTC().Format(time.RFC3339)))
			if ep.Status.L2 == nil {
				ep.Status.L2 = &pylonv1alpha1.L2Status{}
			}
			ep.Status.L2.Stargates = int32(len(members))
			ep.Status.L2.Replicas = snap.Replicas()
			if err := r.patchStatus(ctx, original, ep); err != nil {
				return r.metadataPatchFailed(ctx, key, fmt.Errorf("patching status: %w", err))
			}
			r.metrics.SetEndpointConditions(key.String(), ep.Status.Conditions)
			wait := r.membership.NextScrape(r.config.ScrapeInterval)
			if left := deadline.Sub(now); wait <= 0 || left < wait {
				wait = left
			}
			return ctrl.Result{RequeueAfter: wait}, nil
		}
	}

	before := ep.DeepCopy()
	controllerutil.RemoveFinalizer(ep, l2.Finalizer)
	if err := r.client.Patch(ctx, ep, client.MergeFromWithOptions(before, client.MergeFromWithOptimisticLock{})); err != nil {
		return r.metadataPatchFailed(ctx, key, fmt.Errorf("removing finalizer %s: %w", l2.Finalizer, err))
	}
	if len(members) > 0 {
		r.recorder.Eventf(ep, corev1.EventTypeWarning, EventReasonPoolWithdrawalTimedOut,
			"Transport pods were still members of %d Stargate replicas %s after the deletion; released the finalizer %s, so the pool leaves L2 when the pods stop and Stargate's lease expires",
			len(members), r.config.L2.RemovalTimeout, l2.Finalizer)
	} else {
		r.recorder.Eventf(ep, corev1.EventTypeNormal, EventReasonPoolWithdrawn,
			"No transport pod is a member of a Stargate replica; released the finalizer %s", l2.Finalizer)
	}
	log.FromContext(ctx).Info("Released the finalizer", "finalizer", l2.Finalizer, "stillMemberOf", len(members))
	return ctrl.Result{}, nil
}
