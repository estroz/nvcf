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
	"strconv"
	"strings"
	"time"

	"sigs.k8s.io/controller-runtime/pkg/builder"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/event"
	"sigs.k8s.io/controller-runtime/pkg/handler"
	"sigs.k8s.io/controller-runtime/pkg/log"
	"sigs.k8s.io/controller-runtime/pkg/predicate"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	ctrl "sigs.k8s.io/controller-runtime"

	pylonv1alpha1 "github.com/NVIDIA/nvcf/src/compute-plane-services/pylon-operator/api/v1alpha1"
	"github.com/NVIDIA/nvcf/src/compute-plane-services/pylon-operator/internal/config"
	"github.com/NVIDIA/nvcf/src/compute-plane-services/pylon-operator/internal/l2"
	"github.com/NVIDIA/nvcf/src/compute-plane-services/pylon-operator/internal/transport"
)

// Event reasons of the transport step.
const (
	// EventReasonPoolRedeclared: a pool withdrawn in place was declared
	// again with a raised generation.
	EventReasonPoolRedeclared = "PoolRedeclared"
	// EventReasonImplausibleGeneration: the generation in pool.json is too
	// far ahead of the operator's clock to be the operator's, so it is not
	// taken as the floor of the next generation.
	EventReasonImplausibleGeneration = "ImplausibleGeneration"
)

// transportStep renders the endpoint's L2 pool: it builds the declaration,
// runs the transport reconciler, records its State on the ReconcileContext,
// sets L2Accepted and the declaration part of status.l2, and sets the fast
// negatives of L2Routable and L2Coverage. A refused declaration withdraws a
// declared pool in place. It owns the transport Deployments,
// ServiceAccounts and declaration ConfigMaps, and watches the L2 CA source
// and copies and the namespaces' routing key label.
type transportStep struct {
	reconciler *transport.Reconciler
	reader     client.Reader
	membership MembershipReader
}

func (s *transportStep) Name() string { return StepTransport }

// D-DEP-08 (SRD MDL-11, MDL-12), D-DEP-09 (SRD MDL-01, MDL-13, MDL-18,
// PSA-08, PXY-03), D-DEP-12 (SRD MDL-15): render the pool and report
// L2Accepted.
//
// D-DEP-03 (SRD MDL-01), D-PRL-02 (SRD PRL-02, DSC-07): the first
// declaration takes the current time in Unix milliseconds, never below the
// creation time; a declaration after an in-place withdrawal rises to the
// current time, at least one above the last; and the generation is never
// lowered: its floor is the larger of status.l2.generation and a plausible
// generation in the ConfigMap (l2.GenerationFloor). With both lost the next
// declaration is a first declaration again.
//
// Run renders the declaration and writes the pool. In a namespace being
// deleted it writes nothing: the namespace refuses new objects and deletes
// the endpoint, whose removal flow withdraws the pool.
func (s *transportStep) Run(ctx context.Context, rc *ReconcileContext) error {
	ep := rc.Endpoint
	ns, err := s.namespace(ctx, ep.Namespace)
	if err != nil {
		return err
	}
	if ns != nil && !ns.DeletionTimestamp.IsZero() {
		log.FromContext(ctx).V(1).Info("The namespace is being deleted; leaving the pool as it is")
		return nil
	}
	var labels map[string]string
	if ns != nil {
		labels = ns.Labels
	}
	status := ep.Status.L2
	if status == nil {
		status = &pylonv1alpha1.L2Status{}
		ep.Status.L2 = status
	}
	current, err := s.reconciler.Declaration(ctx, ep)
	if err != nil {
		return err
	}
	withdrawn := !current.Declared && (current.Exists || status.WithdrawnAt != nil)
	floor, ignored := l2.GenerationFloor(status.Generation, current.Generation, rc.Now())
	if ignored {
		log.FromContext(ctx).Info("Ignoring an implausible generation in the pool declaration",
			"configMap", transport.DeclarationConfigMapName(ep), "generation", current.Generation, "maxLead", l2.MaxGenerationLead.String())
		rc.Event(corev1.EventTypeWarning, EventReasonImplausibleGeneration,
			"Generation %d in ConfigMap %q is more than %s ahead of the operator's clock, so the operator did not write it; it is not taken as the floor of the next generation",
			current.Generation, transport.DeclarationConfigMapName(ep), l2.MaxGenerationLead)
	}
	generation := l2.NextGeneration(ep, floor, withdrawn, rc.Now())
	decl, refusal := l2.RenderAt(ep, labels, rc.Config.L2.AllowedFeatures, generation)

	var w *inPlaceWithdrawal
	if decl == nil {
		if w, err = s.withdraw(ctx, rc, current, refusal); err != nil {
			return err
		}
	}
	st, err := s.reconciler.Reconcile(ctx, ep, decl, w != nil && w.hold)
	if err != nil {
		return err
	}
	rc.Transport = &st
	rc.RequeueAfter(st.RetryAfter)

	status.PoolID = l2.PoolID(rc.Config.ClusterID, ep.Namespace, transport.ServiceAccountName(ep))
	switch {
	case decl == nil:
		// The generation stays: the next declaration rises above it.
		status.RoutingKey, status.Features = "", nil
	case st.Problem == nil:
		if withdrawn {
			rc.Event(corev1.EventTypeNormal, EventReasonPoolRedeclared,
				"Declared the pool again in ConfigMap %q with generation %d, raised after the in-place withdrawal so that Stargate admits it at once",
				transport.DeclarationConfigMapName(ep), decl.Declaration.Generation)
		}
		status.RoutingKey = decl.Declaration.RoutingKey
		status.Generation = decl.Declaration.Generation
		status.Features = append([]string(nil), decl.Declaration.Features...)
		status.WithdrawnAt = nil
	}

	switch {
	case refusal != nil:
		rc.SetL2Accepted(metav1.ConditionFalse, refusal.Reason, refusal.Message+w.describe(rc, st))
	case st.Problem != nil:
		rc.SetL2Accepted(metav1.ConditionFalse, st.Problem.Reason, st.Problem.Message)
	case len(decl.Dropped) > 0:
		rc.SetL2Accepted(metav1.ConditionTrue, pylonv1alpha1.L2AcceptedReasonFeaturesDropped, acceptedMessage(ep, status, decl))
	default:
		rc.SetL2Accepted(metav1.ConditionTrue, pylonv1alpha1.L2AcceptedReasonAccepted, acceptedMessage(ep, status, decl))
	}
	if w != nil {
		w.report(rc, st, s.membership)
	}
	if verdict, ok := st.FastNegative(); ok {
		rc.SetL2Routable(metav1.ConditionFalse, verdict.Reason, verdict.Message)
		rc.SetL2Coverage(metav1.ConditionFalse, pylonv1alpha1.L2CoverageReasonNotRoutable,
			fmt.Sprintf("L2Routable is False with reason %s", verdict.Reason))
		status.Stargates, status.Replicas = 0, nil
	}
	return nil
}

// inPlaceWithdrawal is the withdrawal of a pool whose declaration is refused
// while the endpoint lives.
type inPlaceWithdrawal struct {
	withdrawal
	start, deadline time.Time
	// removed is true when this reconcile removed pool.json.
	removed bool
	// hold keeps the transport running: the withdrawal has not settled and
	// the bound has not passed.
	hold bool
}

// D-DEP-13 (SRD MDL-16, PRL-02): a refused pool is withdrawn like a deleted
// one: remove pool.json, wait until no pod is a member or the bound, then
// scale the transport to zero.
//
// withdraw removes pool.json when the ConfigMap still holds it and records
// when in status.l2.withdrawnAt (recordRemoval). It returns nil when no pool
// was declared. The bound is --l2-removal-timeout from withdrawnAt; only a
// membership read that began after the removal counts.
func (s *transportStep) withdraw(ctx context.Context, rc *ReconcileContext, current transport.Declared, refusal *l2.Refusal) (*inPlaceWithdrawal, error) {
	ep := rc.Endpoint
	prior, removed := current, false
	if current.Declared {
		var err error
		if prior, err = s.reconciler.RemoveDeclaration(ctx, ep); err != nil {
			return nil, err
		}
		removed = prior.Declared
	}
	recordRemoval(ep, prior, removed, rc.Now())
	status := ep.Status.L2
	if status.WithdrawnAt == nil {
		return nil, nil
	}
	w := &inPlaceWithdrawal{start: status.WithdrawnAt.Time, removed: removed}
	w.deadline = w.start.Add(rc.Config.L2.RemovalTimeout)
	w.withdrawal = readWithdrawal(ctx, s.membership, ep, freshAfter(w.start), rc.Config.ScrapeInterval)
	w.hold = !w.settled() && rc.Now().Before(w.deadline)
	if removed {
		rc.Event(corev1.EventTypeNormal, EventReasonPoolWithdrawing,
			"Removed %s from ConfigMap %q: %s; waiting until no transport pod is a member of a Stargate replica, at the latest until %s, then scaling the transport to zero",
			l2.DeclarationKey, transport.DeclarationConfigMapName(ep), refusal.Reason, w.deadline.UTC().Format(time.RFC3339))
	}
	return w, nil
}

// describe completes the L2Accepted message of a refused declaration with
// the state of the withdrawal. It is empty when no pool was declared.
func (w *inPlaceWithdrawal) describe(rc *ReconcileContext, st transport.State) string {
	if w == nil {
		return ""
	}
	cm := transport.DeclarationConfigMapName(rc.Endpoint)
	if st.Withdrawing {
		return fmt.Sprintf("; %s was removed from ConfigMap %q at %s and the transport keeps running until no pod is a member of a Stargate replica, at the latest until %s: %s",
			l2.DeclarationKey, cm, w.start.UTC().Format(time.RFC3339), w.deadline.UTC().Format(time.RFC3339), w.progress(sincePoolRemoved))
	}
	return fmt.Sprintf("; the pool was withdrawn at %s (%s removed from ConfigMap %q) and the transport is scaled to zero",
		w.start.UTC().Format(time.RFC3339), l2.DeclarationKey, cm)
}

// report requeues a withdrawal that holds the transport, and emits an Event
// when this reconcile ended it by scaling the transport to zero.
func (w *inPlaceWithdrawal) report(rc *ReconcileContext, st transport.State, reader MembershipReader) {
	switch {
	case st.Withdrawing:
		rc.RequeueAfter(w.requeue(reader, rc.Config.ScrapeInterval, rc.Now(), w.deadline))
	case !st.ScaledDown || st.ScaledToZero:
	case w.settled():
		rc.Event(corev1.EventTypeNormal, EventReasonPoolWithdrawn,
			"No transport pod is a member of a Stargate replica; scaled the transport Deployment %q to zero", st.DeploymentName)
	case !w.fresh:
		rc.Event(corev1.EventTypeWarning, EventReasonPoolWithdrawalTimedOut,
			"No read of the transport pods' membership completed within %s of the withdrawal; scaled the transport Deployment %q to zero, "+
				"so the pool leaves L2 when the pods stop and Stargate's lease expires", rc.Config.L2.RemovalTimeout, st.DeploymentName)
	default:
		rc.Event(corev1.EventTypeWarning, EventReasonPoolWithdrawalTimedOut,
			"%s after the withdrawal, transport pods were still members of %d Stargate replicas and the metrics of %d running pods could not be read; "+
				"scaled the transport Deployment %q to zero, so the pool leaves L2 when the pods stop and Stargate's lease expires",
			rc.Config.L2.RemovalTimeout, len(w.members), w.unscraped, st.DeploymentName)
	}
}

// D-DEP-16 (SRD BKD-05, BKD-07, UC-7): a requested feature that is dropped
// is named in L2Accepted.
//
// acceptedMessage describes the rendered declaration and names every
// requested feature it does not announce, with the reason.
func acceptedMessage(ep *pylonv1alpha1.InferenceEndpoint, status *pylonv1alpha1.L2Status, decl *l2.Rendered) string {
	weight := "unset (100)"
	if w := decl.Declaration.Weight; w != nil {
		weight = strconv.Itoa(int(*w))
	}
	features := "none"
	if len(decl.Declaration.Features) > 0 {
		features = strings.Join(decl.Declaration.Features, ", ")
	}
	msg := fmt.Sprintf("Pool %s declared in ConfigMap %q, generation %d: routing key %q, model %q, features %s, weight %s",
		status.PoolID, transport.DeclarationConfigMapName(ep), decl.Declaration.Generation,
		decl.Declaration.RoutingKey, ep.Spec.ModelName, features, weight)
	if len(decl.Dropped) == 0 {
		return msg
	}
	dropped := make([]string, 0, len(decl.Dropped))
	for _, d := range decl.Dropped {
		dropped = append(dropped, d.String())
	}
	return msg + "; requested features not turned on: " + strings.Join(dropped, ", ")
}

// namespace reads the endpoint's namespace through the metadata cache. It is
// nil when the namespace is gone.
func (s *transportStep) namespace(ctx context.Context, name string) (*metav1.PartialObjectMetadata, error) {
	ns := &metav1.PartialObjectMetadata{}
	ns.SetGroupVersionKind(corev1.SchemeGroupVersion.WithKind("Namespace"))
	if err := s.reader.Get(ctx, client.ObjectKey{Name: name}, ns); err != nil {
		if apierrors.IsNotFound(err) {
			return nil, nil
		}
		return nil, fmt.Errorf("reading Namespace %q: %w", name, err)
	}
	return ns, nil
}

// D-DEP-14 (SRD MDL-17): continuous reconcile; owned objects are restored
// when they drift.
//
// SetupWithManager owns the transport Deployments, ServiceAccounts and
// declaration ConfigMaps, so a change to any of them requeues the endpoint.
// It watches the L2 CA ConfigMap by name, when configured, and the
// namespaces' routing key label, metadata only.
func (s *transportStep) SetupWithManager(_ context.Context, _ ctrl.Manager, b *builder.Builder) error {
	cfg := s.reconciler.Config()
	b.Owns(&appsv1.Deployment{}).
		Owns(&corev1.ServiceAccount{}).
		Owns(&corev1.ConfigMap{}).
		Watches(&corev1.Namespace{}, handler.EnqueueRequestsFromMapFunc(s.endpointsInNamespace),
			builder.OnlyMetadata, builder.WithPredicates(RoutingKeyLabelChanged()))
	if cfg.L2.CAConfigMap != "" {
		b.Watches(&corev1.ConfigMap{}, handler.EnqueueRequestsFromMapFunc(s.endpointsForCA(cfg.L2.CAConfigMap)))
	}
	return nil
}

// endpointsInNamespace maps a Namespace to the InferenceEndpoints in it.
func (s *transportStep) endpointsInNamespace(ctx context.Context, obj client.Object) []reconcile.Request {
	return s.listEndpoints(ctx, client.InNamespace(obj.GetName()))
}

// endpointsForCA maps the ConfigMap called name to InferenceEndpoints: a
// change of the source in the operator namespace requeues every endpoint, and
// a change of a copy the operator manages requeues the endpoints in the
// copy's namespace, which restore it.
func (s *transportStep) endpointsForCA(name string) handler.MapFunc {
	operatorNamespace := s.reconciler.Config().OperatorNamespace
	return func(ctx context.Context, obj client.Object) []reconcile.Request {
		if obj.GetName() != name {
			return nil
		}
		switch {
		case obj.GetNamespace() == operatorNamespace:
			return s.listEndpoints(ctx)
		case obj.GetLabels()[config.ManagedByLabel] == config.ManagedBy:
			return s.listEndpoints(ctx, client.InNamespace(obj.GetNamespace()))
		}
		return nil
	}
}

func (s *transportStep) listEndpoints(ctx context.Context, opts ...client.ListOption) []reconcile.Request {
	var list pylonv1alpha1.InferenceEndpointList
	if err := s.reader.List(ctx, &list, opts...); err != nil {
		log.FromContext(ctx).Error(err, "Listing InferenceEndpoints for a watched object failed")
		return nil
	}
	out := make([]reconcile.Request, 0, len(list.Items))
	for i := range list.Items {
		out = append(out, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(&list.Items[i])})
	}
	return out
}

// RoutingKeyLabelChanged passes Namespace updates that change the
// l2.nvidia.com/routing-key label. A new namespace has no endpoints yet, and
// a deleted one takes its endpoints with it.
func RoutingKeyLabelChanged() predicate.Predicate {
	return predicate.Funcs{
		CreateFunc:  func(event.CreateEvent) bool { return false },
		DeleteFunc:  func(event.DeleteEvent) bool { return false },
		GenericFunc: func(event.GenericEvent) bool { return false },
		UpdateFunc: func(e event.UpdateEvent) bool {
			if e.ObjectOld == nil || e.ObjectNew == nil {
				return false
			}
			return e.ObjectOld.GetLabels()[l2.RoutingKeyLabel] != e.ObjectNew.GetLabels()[l2.RoutingKeyLabel]
		},
	}
}
