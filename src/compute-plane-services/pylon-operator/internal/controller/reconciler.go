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

// Package controller holds the InferenceEndpoint reconciler. A reconcile runs
// an ordered list of steps on a shared context and patches status once.
package controller

import (
	"context"
	"errors"
	"fmt"
	"time"

	"k8s.io/apimachinery/pkg/api/equality"
	"k8s.io/apimachinery/pkg/api/meta"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/tools/record"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"
	"sigs.k8s.io/controller-runtime/pkg/log"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	ctrl "sigs.k8s.io/controller-runtime"

	pylonv1alpha1 "github.com/NVIDIA/nvcf/src/compute-plane-services/pylon-operator/api/v1alpha1"
	"github.com/NVIDIA/nvcf/src/compute-plane-services/pylon-operator/internal/config"
	"github.com/NVIDIA/nvcf/src/compute-plane-services/pylon-operator/internal/l2"
	"github.com/NVIDIA/nvcf/src/compute-plane-services/pylon-operator/internal/metrics"
	"github.com/NVIDIA/nvcf/src/compute-plane-services/pylon-operator/internal/transport"
)

// conflictRetryDelay is the requeue delay after an optimistic-lock conflict
// on the status patch.
const conflictRetryDelay = time.Second

// Reconciler reconciles InferenceEndpoint objects.
type Reconciler struct {
	client     client.Client
	recorder   record.EventRecorder
	config     config.Config
	metrics    *metrics.Metrics
	steps      []Step
	transport  *transport.Reconciler
	membership MembershipReader
	now        func() time.Time
}

// Options configures NewReconciler.
type Options struct {
	// Client reads objects and patches status.
	Client client.Client
	// Recorder emits Kubernetes Events.
	Recorder record.EventRecorder
	// Config is the operator configuration.
	Config config.Config
	// Metrics records endpoint condition gauges. Nil disables recording.
	Metrics *metrics.Metrics
	// Steps is the reconcile pipeline, normally DefaultSteps.
	Steps []Step
	// Transport removes a deleted endpoint's declaration (D-DEP-13). Nil
	// releases the finalizer at once: without a transport no pool exists.
	Transport *transport.Reconciler
	// Membership tells when a deleted endpoint's pool has left L2. Nil
	// releases the finalizer at once.
	Membership MembershipReader
	// Now is the clock of the removal bound. Nil is time.Now.
	Now func() time.Time
}

// NewReconciler returns a Reconciler.
func NewReconciler(o Options) *Reconciler {
	now := o.Now
	if now == nil {
		now = time.Now
	}
	return &Reconciler{
		client:     o.Client,
		recorder:   o.Recorder,
		config:     o.Config,
		metrics:    o.Metrics,
		steps:      o.Steps,
		transport:  o.Transport,
		membership: o.Membership,
		now:        now,
	}
}

// D-DEP-14 (SRD MDL-18, SVC-06): least privilege. The rules cover exactly
// what the operator reads and renders; it reads Secrets as metadata only (to
// see that the feed certificate exists) and needs no serviceaccounts/token,
// since the pool token is a projected volume.
//
// Known broad grants, to narrow in productization (names are per endpoint, so
// resourceNames is not possible): get, list and watch on Secrets in every
// namespace (RBAC cannot limit a verb to metadata; the cache holds only
// metadata, the existence of one named Secret per endpoint is the only use,
// like the Dynamo operator's role; namespace-scoped Roles would narrow it);
// delete and patch on ClusterRoleBindings and delete on NetworkPolicies, of
// which the operator touches only its own (managed-by label and owner
// annotations; a ValidatingAdmissionPolicy could enforce it). `bind` is
// limited to ClusterRole system:auth-delegator, which also holds
// subjectaccessreviews that Pylon does not need.
//
// +kubebuilder:rbac:groups=pylon.nvidia.com,resources=inferenceendpoints,verbs=get;list;watch;patch
// +kubebuilder:rbac:groups=pylon.nvidia.com,resources=inferenceendpoints/status,verbs=get;patch
// +kubebuilder:rbac:groups=pylon.nvidia.com,resources=inferenceendpoints/finalizers,verbs=update
// +kubebuilder:rbac:groups="",resources=services,verbs=get;list;watch;create;patch
// +kubebuilder:rbac:groups=discovery.k8s.io,resources=endpointslices,verbs=get;list;watch
// +kubebuilder:rbac:groups="",resources=nodes,verbs=get;list;watch
// +kubebuilder:rbac:groups="",resources=namespaces,verbs=get;list;watch
// +kubebuilder:rbac:groups="",resources=pods,verbs=get;list;watch
// +kubebuilder:rbac:groups="",resources=events,verbs=create;patch
// +kubebuilder:rbac:groups=apps,resources=deployments,verbs=get;list;watch;create;patch;delete
// +kubebuilder:rbac:groups=apps,resources=replicasets,verbs=get;list;watch
// +kubebuilder:rbac:groups="",resources=serviceaccounts,verbs=get;list;watch;create;patch
// +kubebuilder:rbac:groups="",resources=configmaps,verbs=get;list;watch;create;update
// +kubebuilder:rbac:groups="",resources=secrets,verbs=get;list;watch
// +kubebuilder:rbac:groups=rbac.authorization.k8s.io,resources=roles,verbs=get;list;watch;create;patch
// +kubebuilder:rbac:groups=rbac.authorization.k8s.io,resources=rolebindings,verbs=get;list;watch;create;patch
// +kubebuilder:rbac:groups=rbac.authorization.k8s.io,resources=clusterrolebindings,verbs=get;list;watch;create;patch;delete
// +kubebuilder:rbac:groups=rbac.authorization.k8s.io,resources=clusterroles,verbs=bind,resourceNames="system:auth-delegator"
// +kubebuilder:rbac:groups=networking.k8s.io,resources=networkpolicies,verbs=get;list;watch;create;patch;delete

// The patch rule on inferenceendpoints adds and removes the l2.nvidia.com/pool
// finalizer. The finalizers rule lets owner references set
// blockOwnerDeletion where the OwnerReferencesPermissionEnforcement admission
// plugin is enabled. ReplicaSets are read to tie relay pods to the relay
// Deployment. The relay's Role grants endpointslices get, list and watch,
// which the operator holds itself, so it may create it; the binding of the
// Pylons' ServiceAccount to system:auth-delegator needs the bind verb on that
// ClusterRole, which only that name is granted (a ClusterRoleBinding, Role
// and RoleBinding are the feed's and relay's access control, D-PXY-15).
// Deployments, ReplicaSets, Pods, ServiceAccounts, Roles, RoleBindings,
// ClusterRoleBindings and NetworkPolicies are cached only with the managed-by
// label, and ConfigMaps only with it or in the operator namespace; see
// config.ManagerOptions.

// Reconcile runs the steps for one InferenceEndpoint, patches its status and
// emits Events for condition transitions. It requeues after the probe
// interval, or sooner when a step asks for it. It first puts the
// l2.nvidia.com/pool finalizer on the endpoint; a deleted endpoint runs the
// removal flow instead of the steps (D-DEP-13).
func (r *Reconciler) Reconcile(ctx context.Context, req ctrl.Request) (ctrl.Result, error) {
	logger := log.FromContext(ctx).WithValues("clusterId", r.config.ClusterID)
	ctx = log.IntoContext(ctx, logger)

	ep := &pylonv1alpha1.InferenceEndpoint{}
	if err := r.client.Get(ctx, req.NamespacedName, ep); err != nil {
		if apierrors.IsNotFound(err) {
			r.forget(req.NamespacedName)
			return ctrl.Result{}, nil
		}
		return ctrl.Result{}, fmt.Errorf("reading InferenceEndpoint: %w", err)
	}
	logger = logger.WithValues("model", ep.Spec.ModelName)
	ctx = log.IntoContext(ctx, logger)
	if !ep.DeletionTimestamp.IsZero() {
		return r.remove(ctx, req.NamespacedName, ep)
	}
	if err := r.addFinalizer(ctx, ep); err != nil {
		return r.metadataPatchFailed(ctx, req.NamespacedName, fmt.Errorf("adding finalizer %s: %w", l2.Finalizer, err))
	}

	original := ep.DeepCopy()
	rc := newReconcileContext(ep, r.config)
	rc.clock = r.now
	stepErr := r.runSteps(ctx, rc)
	if stepErr == nil {
		ep.Status.ObservedGeneration = ep.Generation
	}

	if err := r.patchStatus(ctx, original, ep); err != nil {
		switch {
		case apierrors.IsConflict(err):
			logger.V(1).Info("Status patch conflicted; retrying")
			return ctrl.Result{RequeueAfter: conflictRetryDelay}, nil
		case apierrors.IsNotFound(err):
			r.forget(req.NamespacedName)
			return ctrl.Result{}, nil
		}
		return ctrl.Result{}, errors.Join(stepErr, fmt.Errorf("patching status: %w", err))
	}

	r.emitConditionEvents(ep, original.Status.Conditions)
	for _, e := range rc.events {
		r.recorder.Event(ep, e.eventType, e.reason, e.message)
	}
	r.metrics.SetEndpointConditions(req.String(), ep.Status.Conditions)
	if rc.Transport != nil {
		r.metrics.SetTransportReplicasReady(req.String(), rc.Transport.ReadyReplicas)
	}

	if stepErr != nil {
		return ctrl.Result{}, stepErr
	}
	return ctrl.Result{RequeueAfter: rc.requeueAfter}, nil
}

// forget drops the metrics and the membership snapshots of an endpoint that
// no longer exists.
func (r *Reconciler) forget(key types.NamespacedName) {
	r.metrics.ForgetEndpoint(key.String())
	if r.membership != nil {
		r.membership.Forget(key)
	}
}

// D-DEP-13 (SRD MDL-17, PRL-02): the finalizer is on the endpoint before any
// pool object exists, so a deletion always withdraws the pool first.
//
// addFinalizer puts l2.nvidia.com/pool on ep. The patch carries the whole
// finalizers list, so it is sent with an optimistic lock and never drops
// another controller's finalizer.
func (r *Reconciler) addFinalizer(ctx context.Context, ep *pylonv1alpha1.InferenceEndpoint) error {
	if controllerutil.ContainsFinalizer(ep, l2.Finalizer) {
		return nil
	}
	before := ep.DeepCopy()
	controllerutil.AddFinalizer(ep, l2.Finalizer)
	return r.client.Patch(ctx, ep, client.MergeFromWithOptions(before, client.MergeFromWithOptimisticLock{}))
}

// metadataPatchFailed handles a failed finalizer patch: a conflict retries
// soon, a deleted endpoint is forgotten, any other error is returned.
func (r *Reconciler) metadataPatchFailed(ctx context.Context, key types.NamespacedName, err error) (ctrl.Result, error) {
	switch {
	case apierrors.IsConflict(err):
		log.FromContext(ctx).V(1).Info("Finalizer patch conflicted; retrying")
		return ctrl.Result{RequeueAfter: conflictRetryDelay}, nil
	case apierrors.IsNotFound(err):
		r.forget(key)
		return ctrl.Result{}, nil
	}
	return ctrl.Result{}, err
}

func (r *Reconciler) runSteps(ctx context.Context, rc *ReconcileContext) error {
	for _, s := range r.steps {
		if err := s.Run(ctx, rc); err != nil {
			return fmt.Errorf("step %s: %w", s.Name(), err)
		}
	}
	return nil
}

// patchStatus writes status through the status subresource. The merge patch
// carries the full conditions list, so it is sent with an optimistic lock:
// a concurrent writer causes a conflict and a retry instead of a lost update.
func (r *Reconciler) patchStatus(ctx context.Context, original, ep *pylonv1alpha1.InferenceEndpoint) error {
	if equality.Semantic.DeepEqual(original.Status, ep.Status) {
		return nil
	}
	patch := client.MergeFromWithOptions(original, client.MergeFromWithOptimisticLock{})
	return r.client.Status().Patch(ctx, ep, patch)
}

// emitConditionEvents emits a Normal Event when a condition becomes True and
// a Warning Event when it becomes False, including a change of reason while
// False. Transitions to Unknown emit nothing.
func (r *Reconciler) emitConditionEvents(ep *pylonv1alpha1.InferenceEndpoint, before []metav1.Condition) {
	for _, c := range ep.Status.Conditions {
		old := meta.FindStatusCondition(before, c.Type)
		if old != nil && old.Status == c.Status && old.Reason == c.Reason {
			continue
		}
		var eventType string
		switch c.Status {
		case metav1.ConditionTrue:
			eventType = corev1.EventTypeNormal
		case metav1.ConditionFalse:
			eventType = corev1.EventTypeWarning
		default:
			continue
		}
		r.recorder.Eventf(ep, eventType, c.Reason, "%s is %s: %s", c.Type, c.Status, c.Message)
	}
}
