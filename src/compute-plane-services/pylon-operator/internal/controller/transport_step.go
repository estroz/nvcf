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
	"slices"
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
	networkingv1 "k8s.io/api/networking/v1"
	rbacv1 "k8s.io/api/rbac/v1"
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
	reconciler     *transport.Reconciler
	reader         client.Reader
	membership     MembershipReader
	redeclarations *redeclarations
}

func (s *transportStep) Name() string { return StepTransport }

// D-DEP-08 (SRD MDL-12, MDL-13), D-DEP-09 (SRD MDL-01, MDL-14, MDL-19,
// PSA-08, PXY-03), D-DEP-12 (SRD MDL-16): render the pool and report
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
	floor := l2.GenerationFloor(status.Generation, current.Generation, rc.Now())
	if floor.IgnoredStatus > 0 || floor.IgnoredDeclared > 0 {
		log.FromContext(ctx).V(1).Info("Ignoring an implausible generation",
			"status", floor.IgnoredStatus, "configMap", floor.IgnoredDeclared, "maxLead", l2.MaxGenerationLead.String())
	}
	generation := l2.NextGeneration(ep, floor.Generation, withdrawn, rc.Now())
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
		// The generation stays: the next declaration rises above it. A
		// re-declaration window ends: the pool is not declared.
		status.RoutingKey, status.Features = "", nil
		if s.redeclarations != nil {
			s.redeclarations.close(ep.UID)
		}
	case st.Problem == nil:
		if withdrawn {
			rc.Event(corev1.EventTypeNormal, EventReasonPoolRedeclared,
				"Declared the pool again in ConfigMap %q with generation %d, raised after the in-place withdrawal so that Stargate admits it at once",
				transport.DeclarationConfigMapName(ep), decl.Declaration.Generation)
			// D-DEP-12 (SRD MDL-16, OBS-11): readings from before the
			// re-declaration show the withdrawn pool; status waits for a
			// newer one (redeclarations).
			s.membership.Invalidate(endpointKey(ep))
			if s.redeclarations != nil {
				s.redeclarations.open(ep.UID, rc.Now(), decl.Declaration.Generation)
			}
		}
		if floor.Generation <= 0 && s.redeclarations != nil {
			// D-DEP-12 (SRD MDL-16, OBS-11): a first declaration (no
			// generation on record) is a start too: no Warning while the
			// first pods start, until a member reading or a configuration
			// refusal, at most RedeclarationGrace.
			s.redeclarations.openFirst(ep.UID, rc.Now(), decl.Declaration.Generation)
		}
		reportImplausible(rc, floor, status.Generation, st.DeclarationWritten, decl.Declaration.Generation)
		// D-DEP-13 (SRD MDL-17), D-DEP-12 (SRD MDL-16, OBS-11): declaredAt
		// moves when the declared generation changes (a first declaration
		// or one after a withdrawal), and with a declaration whose earlier
		// status write was lost, so a withdrawnAt from before it is known as
		// stale; never on a tuning write, so tuning does not restart the
		// DeclarationNotApplied clock.
		if status.Generation != decl.Declaration.Generation || status.DeclaredAt == nil || status.WithdrawnAt != nil {
			at := metav1.NewTime(rc.Now().Truncate(time.Second))
			status.DeclaredAt = &at
		}
		status.RoutingKey = decl.Declaration.RoutingKey
		status.Generation = decl.Declaration.Generation
		status.Features = append([]string(nil), decl.Declaration.Features...)
		status.WithdrawnAt = nil
	}
	if decl != nil && st.FeedChecked {
		// D-PXY-15: what the pods are rendered with, kept in status so the
		// two-minute grace survives a restart of the operator.
		status.FeedCertificate = st.FeedCertificate
		status.FeedCertificateMissingSince = nil
		if !st.FeedMissingSince.IsZero() {
			at := metav1.NewTime(st.FeedMissingSince.Truncate(time.Second))
			status.FeedCertificateMissingSince = &at
		}
		if st.FeedCertificate && st.FeedSecretMissing {
			rc.RequeueAfter(st.FeedMissingSince.Add(transport.FeedCertificateGrace).Sub(rc.Now()))
		}
	}
	if status.DeclaredAt != nil && decl != nil && status.Generation == decl.Declaration.Generation {
		// Also with a Problem, while the generation on record is the one
		// rendered: when it was declared.
		st.DeclaredAt = status.DeclaredAt.Time
	}

	switch {
	case refusal != nil:
		rc.SetL2Accepted(metav1.ConditionFalse, refusal.Reason, refusal.Message+w.describe(rc, st))
	case st.Problem != nil:
		rc.SetL2Accepted(metav1.ConditionFalse, st.Problem.Reason, st.Problem.Message)
	case len(decl.Dropped) > 0:
		rc.SetL2Accepted(metav1.ConditionTrue, pylonv1alpha1.L2AcceptedReasonFeaturesDropped, acceptedMessage(ep, status, decl)+feedNote(ep, st, rc.Now()))
	default:
		rc.SetL2Accepted(metav1.ConditionTrue, pylonv1alpha1.L2AcceptedReasonAccepted, acceptedMessage(ep, status, decl)+feedNote(ep, st, rc.Now()))
	}
	if w != nil {
		w.report(rc, st, s.membership)
	}
	if verdict, ok := st.FastNegative(); ok {
		rc.SetL2Routable(metav1.ConditionFalse, verdict.Reason, verdict.Message)
		rc.SetL2Coverage(metav1.ConditionFalse, pylonv1alpha1.L2CoverageReasonNotRoutable,
			fmt.Sprintf("L2Routable is False with reason %s", verdict.Reason))
		switch {
		case !st.Withdrawing:
			status.Stargates, status.Replicas = 0, nil
		case w.fresh:
			// The pods withdrawing: what the latest read after the removal
			// shows, as on deletion.
			status.Stargates, status.Replicas = int32(w.members), w.snap.Replicas()
		}
	}
	return nil
}

// D-PXY-15 (SRD PXY-07): a pool wired before keeps L2Accepted True when its
// feed certificate goes missing, and the message says what the pods do.
//
// feedNote is the sentence that names the missing feed certificate Secret: while
// the Pylons still have their feed (within the grace) when they will be rendered
// without it; after that, that they run without it. Empty while the Secret
// exists.
func feedNote(ep *pylonv1alpha1.InferenceEndpoint, st transport.State, now time.Time) string {
	if !st.FeedChecked || !st.FeedSecretMissing {
		return ""
	}
	secret := transport.FeedCertificateSecretName(ep)
	if st.FeedCertificate {
		return fmt.Sprintf("; the feed certificate Secret %q does not exist (missing since %s): the Pylons keep their accounting feed until %s, "+
			"then restart without it (degraded: the relay publishes no pool totals) until it exists",
			secret, st.FeedMissingSince.UTC().Format(time.RFC3339), st.FeedMissingSince.Add(transport.FeedCertificateGrace).UTC().Format(time.RFC3339))
	}
	return fmt.Sprintf("; the feed certificate Secret %q does not exist: the Pylons run without their accounting feed (degraded: the relay publishes no pool totals) "+
		"until it exists, and roll again then", secret)
}

// D-DEP-03 (SRD MDL-01): a generation the operator did not write is never
// adopted, and reported once per write.
//
// reportImplausible emits ImplausibleGeneration when this reconcile
// replaced a generation left out of the floor as implausible: the one in
// pool.json when the declaration was written (wrote), the one in
// status.l2.generation (recorded, before this reconcile) when it differs from
// the declared one. Each is reported when it is replaced, so once per write.
func reportImplausible(rc *ReconcileContext, floor l2.Floor, recorded int64, wrote bool, declared int64) {
	cm := transport.DeclarationConfigMapName(rc.Endpoint)
	if floor.IgnoredDeclared > 0 && wrote {
		rc.Event(corev1.EventTypeWarning, EventReasonImplausibleGeneration,
			"Ignored generation %d in ConfigMap %q: more than %s ahead of the operator's clock, so the operator did not write it; declared generation %d",
			floor.IgnoredDeclared, cm, l2.MaxGenerationLead, declared)
	}
	if floor.IgnoredStatus > 0 && recorded == floor.IgnoredStatus && declared != recorded {
		rc.Event(corev1.EventTypeWarning, EventReasonImplausibleGeneration,
			"Ignored generation %d in status.l2.generation: more than %s ahead of the operator's clock, so the operator did not write it; declared generation %d",
			floor.IgnoredStatus, l2.MaxGenerationLead, declared)
	}
}

// inPlaceWithdrawal is the withdrawal of a pool whose declaration is refused
// while the endpoint lives.
type inPlaceWithdrawal struct {
	withdrawal
	start, deadline time.Time
	// removed is true when this reconcile removed pool.json.
	removed bool
	// notRemoved is why pool.json could not be removed by the bound; the
	// transport is scaled to zero anyway.
	notRemoved error
	// hold keeps the transport running: the withdrawal has not settled and
	// the bound has not passed.
	hold bool
}

// D-DEP-13 (SRD MDL-17, PRL-02): a refused pool is withdrawn like a deleted
// one: remove pool.json, wait until every pod has left it or the bound, then
// scale the transport to zero.
//
// withdraw starts or continues the in-place withdrawal of a declared pool,
// and returns nil when no pool was declared. The bound starts at
// status.l2.withdrawnAt, the first attempt, and stands while removing
// pool.json keeps failing; one from before status.l2.declaredAt belongs to
// an earlier withdrawal whose clearing status write was lost, and restarts
// now. Past the bound a removal that keeps failing no longer holds the
// transport. Only a membership read that began after the removal, and in the
// second after withdrawnAt or later, counts. The generation withdrawn is
// carried into status.l2.generation.
//
// Design note (D-DEP-13): the bound restarts while the status write that
// records withdrawnAt keeps failing (for example a status-validating
// webhook), as in the Dynamo operator; the transport is then held, its pods
// withdrawn, until the write lands.
func (s *transportStep) withdraw(ctx context.Context, rc *ReconcileContext, current transport.Declared, refusal *l2.Refusal) (*inPlaceWithdrawal, error) {
	ep := rc.Endpoint
	status := ep.Status.L2
	if !current.Exists && status.WithdrawnAt == nil {
		return nil, nil
	}
	now := rc.Now()
	generation, replaced := withdrawnGeneration(ep, current.Generation, now)
	if replaced > 0 {
		rc.Event(corev1.EventTypeWarning, EventReasonImplausibleGeneration, "%s", implausibleStatusMessage(replaced, generation))
	}
	start := now.Truncate(time.Second)
	if at := status.WithdrawnAt; at != nil && (status.DeclaredAt == nil || !at.Before(status.DeclaredAt)) {
		start = at.Time
	} else {
		at := metav1.NewTime(start)
		status.WithdrawnAt = &at
	}
	w := &inPlaceWithdrawal{start: start, deadline: start.Add(rc.Config.L2.RemovalTimeout)}
	expired := !now.Before(w.deadline)
	if current.Declared {
		prior, err := s.reconciler.RemoveDeclaration(ctx, ep, func() { s.membership.Invalidate(endpointKey(ep)) })
		switch {
		case err != nil && !expired:
			return nil, err
		case err != nil:
			log.FromContext(ctx).Error(err, "Removing the pool declaration failed until the withdrawal bound; scaling the transport to zero")
			w.notRemoved = err
		case prior.Declared:
			w.removed = true
			rc.Event(corev1.EventTypeNormal, EventReasonPoolWithdrawing,
				"Removed %s from ConfigMap %q: %s; waiting until every relay pod has left the pool, at the latest until %s, then scaling the relay and the transport to zero",
				l2.DeclarationKey, transport.DeclarationConfigMapName(ep), refusal.Reason, w.deadline.UTC().Format(time.RFC3339))
		}
	}
	w.withdrawal = readWithdrawal(ctx, s.membership, ep, freshAfter(w.start), rc.Config.ScrapeInterval, generation)
	w.hold = !w.settled() && !expired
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
		return fmt.Sprintf("; the pool is withdrawn in place since %s (%s removed from ConfigMap %q) and the relay and the transport keep running until every relay pod has left it, at the latest until %s: %s",
			w.start.UTC().Format(time.RFC3339), l2.DeclarationKey, cm, w.deadline.UTC().Format(time.RFC3339), w.progress(sinceWithdrawal))
	}
	return fmt.Sprintf("; the pool was withdrawn in place at %s (%s removed from ConfigMap %q) and the relay and the transport are scaled to zero",
		w.start.UTC().Format(time.RFC3339), l2.DeclarationKey, cm)
}

// report requeues a withdrawal that holds the transport, and emits an Event
// when this reconcile ended it by scaling the transport to zero.
func (w *inPlaceWithdrawal) report(rc *ReconcileContext, st transport.State, reader MembershipReader) {
	switch {
	case st.Withdrawing:
		rc.RequeueAfter(w.requeue(reader, rc.Config.ScrapeInterval, rc.Now(), w.deadline))
		return
	case !st.ScaledDown || st.ScaledToZero:
		return
	}
	if w.notRemoved != nil {
		rc.Event(corev1.EventTypeWarning, EventReasonPoolDeclarationNotRemoved,
			"Could not remove %s from ConfigMap %q within %s of the withdrawal: %v; scaled the transport Deployment %q and the relay Deployment %q to zero, "+
				"so the pool leaves L2 when the pods stop and Stargate's lease expires",
			l2.DeclarationKey, transport.DeclarationConfigMapName(rc.Endpoint), rc.Config.L2.RemovalTimeout, w.notRemoved, st.DeploymentName, st.RelayDeploymentName)
	}
	switch {
	case w.settled():
		rc.Event(corev1.EventTypeNormal, EventReasonPoolWithdrawn,
			"Every relay pod has left the pool; scaled the transport Deployment %q and the relay Deployment %q to zero", st.DeploymentName, st.RelayDeploymentName)
	case !w.fresh:
		rc.Event(corev1.EventTypeWarning, EventReasonPoolWithdrawalTimedOut,
			"No read of the relay pods' membership completed within %s of the withdrawal; scaled the transport Deployment %q and the relay Deployment %q to zero, "+
				"so the pool leaves L2 when the pods stop and Stargate's lease expires", rc.Config.L2.RemovalTimeout, st.DeploymentName, st.RelayDeploymentName)
	default:
		rc.Event(corev1.EventTypeWarning, EventReasonPoolWithdrawalTimedOut,
			"%s after the withdrawal, %d running relay pods had not left the pool withdrawn at generation %d (the best is a member of %d Stargate replicas) "+
				"and the metrics of %d running pods could not be read; scaled the transport Deployment %q and the relay Deployment %q to zero, "+
				"so the pool leaves L2 when the pods stop and Stargate's lease expires",
			rc.Config.L2.RemovalTimeout, len(w.notLeft), w.generation, w.members, w.unscraped, st.DeploymentName, st.RelayDeploymentName)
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

// D-DEP-14 (SRD MDL-18): continuous reconcile; owned objects are restored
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
		Owns(&corev1.Service{}).
		Owns(&rbacv1.Role{}).
		Owns(&rbacv1.RoleBinding{}).
		Owns(&networkingv1.NetworkPolicy{}).
		// D-PXY-15, D-DEP-14: the feed's ClusterRoleBinding has no owner
		// reference, so its drift is mapped through its owner labels.
		Watches(&rbacv1.ClusterRoleBinding{}, handler.EnqueueRequestsFromMapFunc(s.endpointOfBinding)).
		// The feed certificate Secret is a prerequisite the platform
		// provides: when it appears the endpoint is reconciled at once.
		// Metadata only; the operator never reads a Secret's content.
		Watches(&corev1.Secret{}, handler.EnqueueRequestsFromMapFunc(s.endpointOfFeedSecret), builder.OnlyMetadata).
		Watches(&corev1.Namespace{}, handler.EnqueueRequestsFromMapFunc(s.endpointsInNamespace),
			builder.OnlyMetadata, builder.WithPredicates(RoutingKeyLabelChanged()))
	if names := caNames(cfg); len(names) > 0 {
		b.Watches(&corev1.ConfigMap{}, handler.EnqueueRequestsFromMapFunc(s.endpointsForCA(names...)))
	}
	return nil
}

// endpointOfBinding maps the feed ClusterRoleBinding to its endpoint, by the
// owner annotations the operator wrote on it.
func (s *transportStep) endpointOfBinding(_ context.Context, obj client.Object) []reconcile.Request {
	a := obj.GetAnnotations()
	if obj.GetLabels()[config.ManagedByLabel] != config.ManagedBy || a[transport.AnnotationOwnerName] == "" || a[transport.AnnotationOwnerNamespace] == "" {
		return nil
	}
	return []reconcile.Request{{NamespacedName: client.ObjectKey{Namespace: a[transport.AnnotationOwnerNamespace], Name: a[transport.AnnotationOwnerName]}}}
}

// endpointOfFeedSecret maps a Secret named like a feed certificate
// (pylon-<name>-l2-feed-tls) to the endpoints of its namespace whose feed
// certificate it is.
func (s *transportStep) endpointOfFeedSecret(ctx context.Context, obj client.Object) []reconcile.Request {
	if !strings.HasSuffix(obj.GetName(), transport.FeedCertificateSecretSuffix) {
		return nil
	}
	var out []reconcile.Request
	for _, req := range s.listEndpoints(ctx, client.InNamespace(obj.GetNamespace())) {
		ep := &pylonv1alpha1.InferenceEndpoint{ObjectMeta: metav1.ObjectMeta{Namespace: req.Namespace, Name: req.Name}}
		if transport.FeedCertificateSecretName(ep) == obj.GetName() {
			out = append(out, req)
		}
	}
	return out
}

// endpointsInNamespace maps a Namespace to the InferenceEndpoints in it.
func (s *transportStep) endpointsInNamespace(ctx context.Context, obj client.Object) []reconcile.Request {
	return s.listEndpoints(ctx, client.InNamespace(obj.GetName()))
}

// caNames are the CA bundle ConfigMaps the pools use: the L2 CA and the feed CA,
// once each.
func caNames(cfg config.Config) []string {
	var names []string
	for _, name := range []string{cfg.L2.CAConfigMap, cfg.L2.FeedCAConfigMap} {
		if name != "" && !slices.Contains(names, name) {
			names = append(names, name)
		}
	}
	return names
}

// endpointsForCA maps a ConfigMap with one of the names to InferenceEndpoints: a
// change of the source in the operator namespace requeues every endpoint, and
// a change of a copy the operator manages requeues the endpoints in the
// copy's namespace, which restore it.
func (s *transportStep) endpointsForCA(names ...string) handler.MapFunc {
	operatorNamespace := s.reconciler.Config().OperatorNamespace
	return func(ctx context.Context, obj client.Object) []reconcile.Request {
		if !slices.Contains(names, obj.GetName()) {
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
