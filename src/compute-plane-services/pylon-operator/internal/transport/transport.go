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

// Package transport renders and reconciles the L2 pool of an
// InferenceEndpoint in the endpoint's namespace: the pool's ServiceAccount
// pylon-<name>, its declaration ConfigMap pylon-<name>-l2 holding pool.json,
// a copy of the L2 CA ConfigMap from the operator namespace, and the Pylon
// transport Deployment pylon-<name> that runs Pylon on the L2 pool path in
// front of the endpoint's Service. The endpoint controls every object but
// the CA copy, so deleting it garbage-collects them.
//
// Implements SDD 5:
//   - D-DEP-09 (SRD MDL-01, MDL-14, MDL-19, PSA-08, PXY-03): the pool path
//     only, with one ServiceAccount and a projected token (audience
//     stargate) per pool, the declaration ConfigMap, the seed and the CA.
//     The static cluster token and the gRPC registration of the pre-L2
//     transport are gone.
//   - D-DEP-11 (SRD MDL-15, BKD-07): the declaration is mounted without
//     subPath and is not part of the pod template, so tuning never rolls
//     the pods.
//   - D-DEP-13 (SRD MDL-17, PRL-02): RemoveDeclaration removes pool.json
//     from the ConfigMap and keeps the ConfigMap; a refused pool keeps its
//     transport running (withdrawing) until the pods have withdrawn.
//   - D-DEP-14 (SRD MDL-18, SVC-04, SVC-06): idempotent writes, only to
//     objects that carry the managed-by label and the endpoint's owner
//     reference; a same-named object that does not is reported, never
//     adopted.
package transport

import (
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"math"
	"strings"
	"time"

	"k8s.io/apimachinery/pkg/api/equality"
	"k8s.io/apimachinery/pkg/api/meta"
	"k8s.io/utils/ptr"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/log"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	pylonv1alpha1 "github.com/NVIDIA/nvcf/src/compute-plane-services/pylon-operator/api/v1alpha1"
	"github.com/NVIDIA/nvcf/src/compute-plane-services/pylon-operator/internal/config"
	"github.com/NVIDIA/nvcf/src/compute-plane-services/pylon-operator/internal/l2"
)

// Problem is why the transport step could not render the pool. It sets
// L2Accepted to False with Reason.
type Problem struct {
	// Reason is ObjectConflict or CABundleMissing.
	Reason pylonv1alpha1.L2AcceptedReason
	// Message names the object at fault.
	Message string
}

// State is what the transport step wrote and observed in one reconcile. The
// membership step reads it from the ReconcileContext.
type State struct {
	// DeploymentName names the transport Deployment in the endpoint's
	// namespace, whether or not it exists.
	DeploymentName string
	// PodLabels select the transport pods in the endpoint's namespace.
	PodLabels map[string]string
	// DesiredReplicas is spec.replicas of the Deployment after this
	// reconcile: the configured count, or zero when scaled to zero. It is
	// zero when no Deployment exists.
	DesiredReplicas int32
	// ReadyReplicas is status.readyReplicas of the Deployment as read at the
	// start of this reconcile, before any update. A transport pod is ready
	// once it joined a Stargate replica. Zero when no Deployment exists.
	ReadyReplicas int32
	// ScaledToZero is true while Ready is False with reason
	// ModelNameMismatch.
	ScaledToZero bool
	// NotAccepted is true when no declaration was rendered: no pool objects
	// are written and an existing transport is scaled to zero, unless
	// Withdrawing. L2Routable is then NotAccepted (FastNegative).
	NotAccepted bool
	// Withdrawing is true while a pool withdrawn in place keeps its
	// transport running, so its pods can withdraw before it is scaled to
	// zero.
	Withdrawing bool
	// ScaledDown is true when this reconcile scaled the transport to zero.
	ScaledDown bool
	// RetryAfter asks for the next reconcile this soon: an object of the
	// pool was created a moment ago, by this endpoint's previous reconcile or
	// by another endpoint's, and the cache has not seen it yet.
	RetryAfter time.Duration
	// Generation is the generation of the declaration rendered in this
	// reconcile; 0 without one.
	Generation int64
	// DeclaredAt is when the current generation was declared
	// (status.l2.declaredAt); zero when unknown. The transport step sets it.
	DeclaredAt time.Time
	// ReadySince is when Ready last became True; zero while it is not True
	// or unknown. The membership step sets it: Pylon starts its pool proxy
	// only once the backend answers, so it bounds ProxyNotStarted; once a
	// proxy runs, the proxy's own start counts instead.
	ReadySince time.Time
	// Seed names the Stargate replicas the transport pods dial, for
	// condition messages: the discovery seed or the fixed replicas.
	Seed string
	// DeclarationWritten is true when this reconcile wrote pool.json: it
	// created the declaration ConfigMap or changed its content.
	DeclarationWritten bool
	// Problem is set when the pool could not be rendered.
	Problem *Problem
}

// seed names the Stargate replicas cfg has the transport pods dial.
func seed(cfg config.Config) string {
	if cfg.L2.DiscoverySeed != "" {
		return fmt.Sprintf("the L2 discovery seed %s (--l2-discovery-seed)", cfg.L2.DiscoverySeed)
	}
	return fmt.Sprintf("the L2 seeds %s (--l2-seed)", strings.Join(cfg.L2.Seeds, ", "))
}

// FastNegative is an L2Routable verdict reached without scraping Pylon.
type FastNegative struct {
	Reason  pylonv1alpha1.L2RoutableReason
	Message string
}

// D-DEP-12 (SRD MDL-16, MDL-02, OBS-11): while the declaration is refused,
// during its withdrawal and after, L2Routable is False with NotAccepted (and
// L2Coverage False with NotRoutable); the conditions are never removed, so
// they emit no new Warning while the refusal lasts.
//
// FastNegative returns the L2Routable verdict that precedes any scrape:
// NotAccepted, also while a refused pool is withdrawn in place and its pods
// may still be members, then ScaledToZero. ok is false otherwise, and the
// membership observer decides from the pods' metrics.
func (s State) FastNegative() (verdict FastNegative, ok bool) {
	switch {
	case s.NotAccepted && s.Withdrawing:
		return FastNegative{
			Reason: pylonv1alpha1.L2RoutableReasonNotAccepted,
			Message: "L2Accepted is False, so the pool is not declared; the transport keeps running while its pods leave the pool, " +
				"as L2Accepted describes, then it is scaled to zero",
		}, true
	case s.NotAccepted:
		return FastNegative{
			Reason:  pylonv1alpha1.L2RoutableReasonNotAccepted,
			Message: "L2Accepted is False, so the pool is not declared and the transport is scaled to zero",
		}, true
	case s.ScaledToZero:
		return FastNegative{
			Reason: pylonv1alpha1.L2RoutableReasonScaledToZero,
			Message: fmt.Sprintf("Transport Deployment %q is scaled to zero while Ready is False with reason %s",
				s.DeploymentName, pylonv1alpha1.ReadyReasonModelNameMismatch),
		}, true
	}
	return FastNegative{}, false
}

// Reconciler renders the pool objects of an endpoint and replicates the L2
// CA they mount.
type Reconciler struct {
	client client.Client
	config config.Config
	// APIReader reads past the cache, to tell another endpoint's copy of the
	// L2 CA, created a moment ago, from a foreign object. Nil uses the
	// client.
	APIReader client.Reader
}

// New returns a Reconciler. In the operator c reads through the manager's
// cache, which config.ManagerOptions narrows to the objects read here.
func New(c client.Client, cfg config.Config) *Reconciler {
	return &Reconciler{client: c, config: cfg}
}

func (r *Reconciler) apiReader() client.Reader {
	if r.APIReader != nil {
		return r.APIReader
	}
	return r.client
}

// Config returns the configuration the Reconciler renders with.
func (r *Reconciler) Config() config.Config {
	return r.config
}

// Reconcile brings the pool of ep to its desired state and reports it. ep is
// the reconcile's working copy: the Ready condition is the one computed
// earlier in the same reconcile. decl is the rendered declaration, or nil
// when it was refused. withdrawing, with no declaration, keeps a running
// transport from being scaled to zero while the pool is withdrawn in place;
// it never scales one up.
//
// The objects are written in order: ServiceAccount, declaration ConfigMap,
// L2 CA copy, Deployment, so a new pod always finds its identity and
// declaration. The Deployment is created before the backend exists, since
// Pylon waits for the upstream. With no declaration nothing is created; the
// caller withdraws a rendered pool in place first (RemoveDeclaration, with
// withdrawing set until no pod is a member), and an existing Deployment is
// then scaled to zero. On a Problem the Deployment is neither created nor
// updated, except that it is still scaled to zero.
func (r *Reconciler) Reconcile(ctx context.Context, ep *pylonv1alpha1.InferenceEndpoint, decl *l2.Rendered, withdrawing bool) (State, error) {
	mismatch := scaledToZero(ep)
	holding := decl == nil && withdrawing && !mismatch
	replicas := r.config.TransportReplicas
	if mismatch || (decl == nil && !holding) {
		replicas = 0
	}
	desired := Deployment(ep, r.config, replicas)
	st := State{DeploymentName: desired.Name, PodLabels: PodLabels(ep), ScaledToZero: mismatch, NotAccepted: decl == nil, Seed: seed(r.config)}
	ctx = log.IntoContext(ctx, log.FromContext(ctx).WithValues("deployment", desired.Name))

	existing := &appsv1.Deployment{}
	if err := r.client.Get(ctx, client.ObjectKeyFromObject(desired), existing); err != nil {
		if !apierrors.IsNotFound(err) {
			return st, fmt.Errorf("reading Deployment %q: %w", desired.Name, err)
		}
		existing = nil
	}
	if existing != nil && !metav1.IsControlledBy(existing, ep) {
		st.Problem = notControlled("Deployment", existing, ep)
		return st, nil
	}

	if decl != nil {
		st.Generation = decl.Declaration.Generation
	}
	out, err := r.render(ctx, ep, decl)
	if err != nil {
		return st, err
	}
	st.DeclarationWritten = out.wrote
	if out.retry {
		st.RetryAfter = RetryDelay
	}
	if decl == nil || out.problem != nil {
		st.Problem = out.problem
		if existing != nil {
			st.ReadyReplicas = existing.Status.ReadyReplicas
			st.DesiredReplicas = ptr.Deref(existing.Spec.Replicas, 1)
			if replicas == 0 && st.DesiredReplicas != 0 {
				// Scaling down needs no other object, and neither a wrong
				// model nor a refused declaration may be served.
				scaledDown := existing.DeepCopy()
				scaledDown.Spec.Replicas = ptr.To[int32](0)
				if err := r.patch(ctx, existing, scaledDown); err != nil {
					return st, err
				}
				log.FromContext(ctx).Info("Scaled the transport Deployment to zero", "modelNameMismatch", mismatch, "declared", decl != nil)
				st.DesiredReplicas, st.ScaledDown = 0, true
			}
			st.Withdrawing = holding && st.DesiredReplicas > 0
		}
		return st, nil
	}

	if existing == nil {
		if err := r.client.Create(ctx, desired); err != nil {
			if apierrors.IsAlreadyExists(err) {
				live := &appsv1.Deployment{}
				problem, retry, err := r.createdMeanwhile(ctx, "Deployment", client.ObjectKeyFromObject(desired), live,
					func() bool { return metav1.IsControlledBy(live, ep) },
					func() *Problem { return notControlled("Deployment", live, ep) })
				if retry {
					st.RetryAfter = RetryDelay
				}
				st.Problem = problem
				return st, err
			}
			return st, fmt.Errorf("creating Deployment %q: %w", desired.Name, err)
		}
		log.FromContext(ctx).Info("Created the transport Deployment", "replicas", replicas)
		st.DesiredReplicas = replicas
		return st, nil
	}

	st.ReadyReplicas = existing.Status.ReadyReplicas
	st.DesiredReplicas = replicas
	if !equality.Semantic.DeepEqual(existing.Spec.Selector, desired.Spec.Selector) {
		// The selector is immutable, so the Deployment is replaced. Its
		// deletion requeues the endpoint through the owner watch.
		if err := r.client.Delete(ctx, existing, client.PropagationPolicy(metav1.DeletePropagationBackground)); client.IgnoreNotFound(err) != nil {
			return st, fmt.Errorf("deleting Deployment %q to change its selector: %w", desired.Name, err)
		}
		log.FromContext(ctx).Info("Deleted the transport Deployment to change its selector")
		st.ReadyReplicas = 0
		return st, nil
	}
	return st, r.update(ctx, existing, desired)
}

// rendered is the outcome of render.
type rendered struct {
	// problem stops the rendering.
	problem *Problem
	// retry: an object was created a moment ago and the cache has not seen
	// it; it exists, so the transport is rendered anyway.
	retry bool
	// wrote: pool.json was written.
	wrote bool
}

// render writes the ServiceAccount, the declaration and the CA copy. It
// writes nothing without a declaration and stops at the first Problem.
func (r *Reconciler) render(ctx context.Context, ep *pylonv1alpha1.InferenceEndpoint, decl *l2.Rendered) (rendered, error) {
	var out rendered
	if decl == nil {
		return out, nil
	}
	problem, retry, err := r.ensureServiceAccount(ctx, ep)
	if problem != nil || err != nil {
		return rendered{problem: problem}, err
	}
	out.retry = retry
	problem, retry, out.wrote, err = r.ensureDeclaration(ctx, ep, decl.JSON)
	if problem != nil || err != nil {
		return rendered{problem: problem, wrote: out.wrote}, err
	}
	out.retry = out.retry || retry
	if r.config.L2.CAConfigMap == "" {
		return out, nil
	}
	problem, retry, err = r.replicateCA(ctx, ep)
	out.problem, out.retry = problem, out.retry || retry
	return out, err
}

// conflict is the Problem of an object the pool needs whose name is taken.
func conflict(kind, name, why string) *Problem {
	return &Problem{
		Reason:  pylonv1alpha1.L2AcceptedReasonObjectConflict,
		Message: fmt.Sprintf("%s %q exists and %s; the pool is not rendered until it is removed", kind, name, why),
	}
}

// notControlled is the Problem of an object with the pool's name that ep
// does not control. When an endpoint of the same name controls it, that
// endpoint was deleted and this one recreated before garbage collection
// removed the old pool, which clears by itself.
func notControlled(kind string, obj metav1.Object, ep *pylonv1alpha1.InferenceEndpoint) *Problem {
	if ref := metav1.GetControllerOf(obj); ref != nil && ref.Kind == endpointKind && ref.Name == ep.Name && ref.UID != ep.UID {
		return &Problem{
			Reason: pylonv1alpha1.L2AcceptedReasonObjectConflict,
			Message: fmt.Sprintf("%s %q still belongs to a deleted InferenceEndpoint of the same name; the pool is rendered once garbage collection removes it",
				kind, obj.GetName()),
		}
	}
	return conflict(kind, obj.GetName(), "is not controlled by this InferenceEndpoint")
}

// D-DEP-09 (SRD PSA-08), D-DEP-14 (SRD MDL-18): the pool's identity, owned by
// the endpoint.
//
// ensureServiceAccount creates the pool's ServiceAccount, or restores the
// operator's labels and automount setting on it. A same-named account the
// endpoint does not control is a Problem: adopting it would give another
// owner's identity to this pool. One the endpoint created a moment ago,
// which the cache has not seen, is retried (createdMeanwhile).
func (r *Reconciler) ensureServiceAccount(ctx context.Context, ep *pylonv1alpha1.InferenceEndpoint) (problem *Problem, retry bool, err error) {
	desired := ServiceAccount(ep)
	existing := &corev1.ServiceAccount{}
	err = r.client.Get(ctx, client.ObjectKeyFromObject(desired), existing)
	switch {
	case apierrors.IsNotFound(err):
		if err := r.client.Create(ctx, desired); err != nil {
			if apierrors.IsAlreadyExists(err) {
				live := &corev1.ServiceAccount{}
				return r.createdMeanwhile(ctx, "ServiceAccount", client.ObjectKeyFromObject(desired), live,
					func() bool { return metav1.IsControlledBy(live, ep) },
					func() *Problem { return notControlled("ServiceAccount", live, ep) })
			}
			return nil, false, fmt.Errorf("creating ServiceAccount %q: %w", desired.Name, err)
		}
		log.FromContext(ctx).Info("Created the pool ServiceAccount", "serviceAccount", desired.Name)
		return nil, false, nil
	case err != nil:
		return nil, false, fmt.Errorf("reading ServiceAccount %q: %w", desired.Name, err)
	}
	if !metav1.IsControlledBy(existing, ep) {
		return notControlled("ServiceAccount", existing, ep), false, nil
	}
	updated := existing.DeepCopy()
	changed := mergeLabels(&updated.ObjectMeta, desired.Labels)
	if !equality.Semantic.DeepEqual(updated.AutomountServiceAccountToken, desired.AutomountServiceAccountToken) {
		updated.AutomountServiceAccountToken = desired.AutomountServiceAccountToken
		changed = true
	}
	if !changed {
		return nil, false, nil
	}
	if err := r.client.Patch(ctx, updated, client.MergeFrom(existing)); err != nil {
		return nil, false, fmt.Errorf("updating ServiceAccount %q: %w", desired.Name, err)
	}
	log.FromContext(ctx).Info("Restored the pool ServiceAccount", "serviceAccount", desired.Name)
	return nil, false, nil
}

// D-DEP-11 (SRD MDL-15, BKD-07): tuning rewrites the ConfigMap, never the
// pod template.
//
// ensureDeclaration creates the declaration ConfigMap, or makes pool.json its
// only key with content poolJSON. An unchanged declaration writes nothing;
// wrote is true when pool.json was written. One the endpoint created a
// moment ago, which the cache has not seen, is retried (createdMeanwhile).
func (r *Reconciler) ensureDeclaration(ctx context.Context, ep *pylonv1alpha1.InferenceEndpoint, poolJSON string) (problem *Problem, retry, wrote bool, err error) {
	desired := DeclarationConfigMap(ep, poolJSON)
	existing := &corev1.ConfigMap{}
	err = r.client.Get(ctx, client.ObjectKeyFromObject(desired), existing)
	switch {
	case apierrors.IsNotFound(err):
		if err := r.client.Create(ctx, desired); err != nil {
			if apierrors.IsAlreadyExists(err) {
				live := &corev1.ConfigMap{}
				problem, retry, err := r.createdMeanwhile(ctx, "ConfigMap", client.ObjectKeyFromObject(desired), live,
					func() bool { return metav1.IsControlledBy(live, ep) },
					func() *Problem { return notControlled("ConfigMap", live, ep) })
				return problem, retry, false, err
			}
			return nil, false, false, fmt.Errorf("creating ConfigMap %q: %w", desired.Name, err)
		}
		log.FromContext(ctx).Info("Created the pool declaration", "configMap", desired.Name)
		return nil, false, true, nil
	case err != nil:
		return nil, false, false, fmt.Errorf("reading ConfigMap %q: %w", desired.Name, err)
	}
	if !metav1.IsControlledBy(existing, ep) {
		return notControlled("ConfigMap", existing, ep), false, false, nil
	}
	updated := existing.DeepCopy()
	changed := mergeLabels(&updated.ObjectMeta, desired.Labels)
	declarationChanged := !maps.Equal(updated.Data, desired.Data) || len(updated.BinaryData) > 0
	if declarationChanged {
		updated.Data, updated.BinaryData = desired.Data, nil
	}
	if !changed && !declarationChanged {
		return nil, false, false, nil
	}
	if err := r.client.Update(ctx, updated); err != nil {
		return nil, false, false, fmt.Errorf("updating ConfigMap %q: %w", desired.Name, err)
	}
	log.FromContext(ctx).Info("Updated the pool declaration", "configMap", desired.Name)
	return nil, false, declarationChanged, nil
}

// Declared is what an endpoint's declaration ConfigMap holds.
type Declared struct {
	// Exists is true when the ConfigMap exists and the endpoint controls it.
	Exists bool
	// Declared is true when it holds pool.json. A ConfigMap without the key
	// is a pool withdrawn in place, or being removed.
	Declared bool
	// Generation is the generation in pool.json; 0 when there is none,
	// math.MaxInt64 for one above that range.
	Generation int64
}

// Declaration reads the endpoint's declaration ConfigMap. One the endpoint
// does not control counts as absent.
func (r *Reconciler) Declaration(ctx context.Context, ep *pylonv1alpha1.InferenceEndpoint) (Declared, error) {
	_, d, err := r.declarationConfigMap(ctx, ep)
	return d, err
}

// declarationConfigMap reads the endpoint's declaration ConfigMap and what it
// holds. cm is nil when it is missing or not the endpoint's.
func (r *Reconciler) declarationConfigMap(ctx context.Context, ep *pylonv1alpha1.InferenceEndpoint) (*corev1.ConfigMap, Declared, error) {
	cm := &corev1.ConfigMap{}
	if err := r.client.Get(ctx, client.ObjectKey{Namespace: ep.Namespace, Name: DeclarationConfigMapName(ep)}, cm); err != nil {
		if apierrors.IsNotFound(err) {
			return nil, Declared{}, nil
		}
		return nil, Declared{}, fmt.Errorf("reading ConfigMap %q: %w", DeclarationConfigMapName(ep), err)
	}
	if !metav1.IsControlledBy(cm, ep) {
		return nil, Declared{}, nil
	}
	d := Declared{Exists: true}
	data, ok := cm.Data[l2.DeclarationKey]
	if !ok {
		return cm, d, nil
	}
	d.Declared = true
	var decl struct {
		Generation json.RawMessage `json:"generation"`
	}
	if err := json.Unmarshal([]byte(data), &decl); err == nil {
		d.Generation = readGeneration(decl.Generation)
	}
	return cm, d, nil
}

// readGeneration reads a generation written to pool.json: anything but a
// non-negative integer (a string, a fraction, a negative number) is 0, and
// one above math.MaxInt64 (which the operator never writes) saturates there,
// so l2.GenerationFloor ignores it as implausible.
func readGeneration(raw json.RawMessage) int64 {
	var n json.Number
	if len(raw) == 0 || raw[0] == '"' || json.Unmarshal(raw, &n) != nil {
		return 0
	}
	if g, err := n.Int64(); err == nil {
		return max(g, 0)
	}
	if f, err := n.Float64(); err == nil && f >= math.MaxInt64 {
		return math.MaxInt64
	}
	return 0
}

// D-DEP-13 (SRD MDL-17, PRL-02): withdraw by removing the key, not the
// ConfigMap.
//
// RemoveDeclaration removes pool.json from the declaration ConfigMap of ep
// and keeps the ConfigMap: the kubelet then removes the file from every
// transport pod and Pylon withdraws the pool, while deleting the ConfigMap
// would leave the last mounted file in place. prior is what the ConfigMap
// held before the call: without an error, prior.Declared means this call
// removed the key. A missing ConfigMap, one without the key and one the
// endpoint does not control are left alone. beforeUpdate, when not nil, runs
// just before the update that removes the key, so it also runs for an update
// the API server applies although the client sees it fail.
func (r *Reconciler) RemoveDeclaration(ctx context.Context, ep *pylonv1alpha1.InferenceEndpoint, beforeUpdate func()) (prior Declared, err error) {
	cm, prior, err := r.declarationConfigMap(ctx, ep)
	if err != nil || !prior.Declared {
		return prior, err
	}
	if beforeUpdate != nil {
		beforeUpdate()
	}
	updated := cm.DeepCopy()
	delete(updated.Data, l2.DeclarationKey)
	if err := r.client.Update(ctx, updated); err != nil {
		return prior, fmt.Errorf("removing %s from ConfigMap %q: %w", l2.DeclarationKey, cm.Name, err)
	}
	log.FromContext(ctx).Info("Removed the pool declaration; the transport pods withdraw the pool", "configMap", cm.Name)
	return prior, nil
}

// mergeLabels sets every label of want on m and reports whether one changed.
// Labels the operator does not set are kept.
func mergeLabels(m *metav1.ObjectMeta, want map[string]string) bool {
	changed := false
	for k, v := range want {
		if m.Labels[k] != v {
			if m.Labels == nil {
				m.Labels = map[string]string{}
			}
			m.Labels[k] = v
			changed = true
		}
	}
	return changed
}

// update writes the parts of desired that differ from existing. The template
// is compared by SpecHashAnnotation only, so defaults the API server adds
// never cause a write, and an unchanged spec never rolls the pods.
func (r *Reconciler) update(ctx context.Context, existing, desired *appsv1.Deployment) error {
	d := existing.DeepCopy()
	var changed []string
	if d.Spec.Template.Annotations[SpecHashAnnotation] != desired.Spec.Template.Annotations[SpecHashAnnotation] {
		d.Spec.Template = *desired.Spec.Template.DeepCopy()
		changed = append(changed, "template")
	}
	if ptr.Deref(d.Spec.Replicas, 1) != *desired.Spec.Replicas {
		d.Spec.Replicas = ptr.To(*desired.Spec.Replicas)
		changed = append(changed, "replicas")
	}
	if mergeLabels(&d.ObjectMeta, desired.Labels) {
		changed = append(changed, "labels")
	}
	if len(changed) == 0 {
		return nil
	}
	if err := r.patch(ctx, existing, d); err != nil {
		return err
	}
	log.FromContext(ctx).Info("Updated the transport Deployment", "changed", changed, "replicas", *desired.Spec.Replicas)
	return nil
}

// patch sends the difference from base to modified as a merge patch. The
// patch carries no resourceVersion: it writes only fields the operator owns,
// so it does not conflict with the Deployment controller's status writes.
func (r *Reconciler) patch(ctx context.Context, base, modified *appsv1.Deployment) error {
	if err := r.client.Patch(ctx, modified, client.MergeFrom(base)); err != nil {
		return fmt.Errorf("updating Deployment %q: %w", base.Name, err)
	}
	return nil
}

// scaledToZero reports whether Ready is False with reason ModelNameMismatch.
func scaledToZero(ep *pylonv1alpha1.InferenceEndpoint) bool {
	c := meta.FindStatusCondition(ep.Status.Conditions, string(pylonv1alpha1.ConditionReady))
	return c != nil && c.Status == metav1.ConditionFalse && c.Reason == string(pylonv1alpha1.ReadyReasonModelNameMismatch)
}
