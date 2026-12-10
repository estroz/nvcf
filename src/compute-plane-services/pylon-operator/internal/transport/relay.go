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

package transport

import (
	"context"
	"fmt"
	"maps"
	"slices"
	"time"

	"k8s.io/apimachinery/pkg/api/equality"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/log"

	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	pylonv1alpha1 "github.com/NVIDIA/nvcf/src/compute-plane-services/pylon-operator/api/v1alpha1"
	"github.com/NVIDIA/nvcf/src/compute-plane-services/pylon-operator/internal/config"
)

// This file writes the relay's objects and the feed's access control (the
// pure renderers are in relay_render.go). Every object but the
// ClusterRoleBinding carries the endpoint as its controller, like the Pylons'
// own: D-DEP-14 (SRD MDL-18, SVC-04) writes only objects the operator owns, and
// an object of that name the endpoint does not control is a Problem, never
// adopted.

// ensureOwned creates desired, or brings the existing object up to date. merge
// copies the fields the operator owns from desired onto a copy of the existing
// object and reports whether it changed anything; labels are merged here. An
// object the endpoint does not control is a Problem. A create that finds the
// object already there is told apart from a name taken by someone else, as
// for the Pylons' objects (createdMeanwhile).
func ensureOwned[T client.Object](ctx context.Context, r *Reconciler, ep *pylonv1alpha1.InferenceEndpoint, kind string, desired T, empty func() T, merge func(existing, desired T) bool) (problem *Problem, retry bool, err error) {
	key := client.ObjectKeyFromObject(desired)
	existing := empty()
	err = r.client.Get(ctx, key, existing)
	switch {
	case apierrors.IsNotFound(err):
		if err := r.client.Create(ctx, desired); err != nil {
			if apierrors.IsAlreadyExists(err) {
				live := empty()
				return r.createdMeanwhile(ctx, kind, key, live,
					func() bool { return metav1.IsControlledBy(live, ep) },
					func() *Problem { return notControlled(kind, live, ep) })
			}
			return nil, false, fmt.Errorf("creating %s %q: %w", kind, key.Name, err)
		}
		log.FromContext(ctx).Info("Created the pool object", "kind", kind, "name", key.Name)
		return nil, false, nil
	case err != nil:
		return nil, false, fmt.Errorf("reading %s %q: %w", kind, key.Name, err)
	}
	if !metav1.IsControlledBy(existing, ep) {
		return notControlled(kind, existing, ep), false, nil
	}
	updated := existing.DeepCopyObject().(T)
	changed := false
	if mergeLabelsCopy(updated.GetLabels(), desired.GetLabels()) {
		labels := map[string]string{}
		maps.Copy(labels, updated.GetLabels())
		maps.Copy(labels, desired.GetLabels())
		updated.SetLabels(labels)
		changed = true
	}
	if merge(updated, desired) {
		changed = true
	}
	if !changed {
		return nil, false, nil
	}
	if err := r.client.Patch(ctx, updated, client.MergeFrom(existing)); err != nil {
		return nil, false, fmt.Errorf("updating %s %q: %w", kind, key.Name, err)
	}
	log.FromContext(ctx).Info("Restored the pool object", "kind", kind, "name", key.Name)
	return nil, false, nil
}

// D-PXY-15 (SRD PXY-07, PRL-07): the Service is the relay's roster.
//
// ensureService creates the Pylon Service, or restores its selector and ports.
// A same-named Service the endpoint does not control is a Problem (it may be
// the backend's own).
func (r *Reconciler) ensureService(ctx context.Context, ep *pylonv1alpha1.InferenceEndpoint) (*Problem, bool, error) {
	return ensureOwned(ctx, r, ep, "Service", Service(ep), func() *corev1.Service { return &corev1.Service{} },
		func(existing, desired *corev1.Service) bool {
			changed := false
			if !equality.Semantic.DeepEqual(existing.Spec.Selector, desired.Spec.Selector) {
				existing.Spec.Selector, changed = desired.Spec.Selector, true
			}
			if len(existing.Spec.Ports) != 1 || !servicePortEqual(existing.Spec.Ports[0], desired.Spec.Ports[0]) {
				existing.Spec.Ports, changed = desired.Spec.Ports, true
			}
			return changed
		})
}

// servicePortEqual compares the fields the operator sets; the API server adds
// defaults (a TargetPort, a NodePort for other types) that must not look like
// a change.
func servicePortEqual(a, b corev1.ServicePort) bool {
	return a.Name == b.Name && a.Protocol == b.Protocol && a.Port == b.Port && a.TargetPort == b.TargetPort
}

// ensureRelayRole creates the relay's Role, or restores its rules.
func (r *Reconciler) ensureRelayRole(ctx context.Context, ep *pylonv1alpha1.InferenceEndpoint) (*Problem, bool, error) {
	return ensureOwned(ctx, r, ep, "Role", RelayRole(ep), func() *rbacv1.Role { return &rbacv1.Role{} },
		func(existing, desired *rbacv1.Role) bool {
			if equality.Semantic.DeepEqual(existing.Rules, desired.Rules) {
				return false
			}
			existing.Rules = desired.Rules
			return true
		})
}

// ensureRelayRoleBinding creates the relay's RoleBinding, or restores its
// subjects. Its roleRef is immutable and the operator may not delete a
// RoleBinding (least privilege, D-DEP-14): a binding of the endpoint that names
// another Role is a Problem, whose message says to delete it.
func (r *Reconciler) ensureRelayRoleBinding(ctx context.Context, ep *pylonv1alpha1.InferenceEndpoint) (*Problem, bool, error) {
	desired := RelayRoleBinding(ep)
	existing := &rbacv1.RoleBinding{}
	if err := r.client.Get(ctx, client.ObjectKeyFromObject(desired), existing); err == nil &&
		metav1.IsControlledBy(existing, ep) && existing.RoleRef != desired.RoleRef {
		return conflict("RoleBinding", desired.Name, "has another roleRef, which cannot be changed; delete it and the operator creates it again"), false, nil
	}
	return ensureOwned(ctx, r, ep, "RoleBinding", desired, func() *rbacv1.RoleBinding { return &rbacv1.RoleBinding{} },
		func(existing, desired *rbacv1.RoleBinding) bool {
			if equality.Semantic.DeepEqual(existing.Subjects, desired.Subjects) {
				return false
			}
			existing.Subjects = desired.Subjects
			return true
		})
}

// ensureFeedNetworkPolicy creates the feed's NetworkPolicy, or restores its
// spec, when the platform turned it on (--l2-feed-network-policy); with it off
// the endpoint's policy, if an earlier setting wrote one, is deleted.
func (r *Reconciler) ensureFeedNetworkPolicy(ctx context.Context, ep *pylonv1alpha1.InferenceEndpoint) (*Problem, bool, error) {
	if !r.config.L2.FeedNetworkPolicy {
		existing := &networkingv1.NetworkPolicy{}
		err := r.client.Get(ctx, client.ObjectKey{Namespace: ep.Namespace, Name: FeedNetworkPolicyName(ep)}, existing)
		if err != nil {
			return nil, false, client.IgnoreNotFound(err)
		}
		if metav1.IsControlledBy(existing, ep) {
			if err := r.client.Delete(ctx, existing); client.IgnoreNotFound(err) != nil {
				return nil, false, fmt.Errorf("deleting NetworkPolicy %q: %w", existing.Name, err)
			}
			log.FromContext(ctx).Info("Deleted the feed NetworkPolicy; the platform turned it off", "name", existing.Name)
		}
		return nil, false, nil
	}
	return ensureOwned(ctx, r, ep, "NetworkPolicy", FeedNetworkPolicy(ep), func() *networkingv1.NetworkPolicy { return &networkingv1.NetworkPolicy{} },
		func(existing, desired *networkingv1.NetworkPolicy) bool {
			if equality.Semantic.DeepEqual(existing.Spec, desired.Spec) {
				return false
			}
			existing.Spec = desired.Spec
			return true
		})
}

// FeedCertificateGrace is how long a feed certificate Secret may be missing,
// for a pool whose pods are rendered with their feed, before the pods are
// rendered without it. A brief loss (a cert-manager Certificate recreated, a
// manual replace) then rolls nothing, twice.
const FeedCertificateGrace = 2 * time.Minute

// feedState is what Reconcile decided about the accounting feed.
type feedState struct {
	// checked is true when the Secret was looked for in this reconcile.
	checked bool
	// exists is true when the Secret exists.
	exists bool
	// render is true when the pods are rendered with their feed settings.
	render bool
	// missingSince is when the Secret was first found missing while the pods
	// were rendered with the feed; zero while it exists, or when the pods were
	// never rendered with it.
	missingSince time.Time
}

// D-PXY-15 (SRD PXY-07), D-SEC-03 (SRD PSA-02): the feed certificate is a
// prerequisite the platform provides, and a pod never waits for it.
//
// checkFeedCertificate looks for the Secret pylon-<name>-l2-feed-tls from a
// metadata-only read (the operator never reads the certificate or the key),
// and decides how the pods are rendered, recording it in fs:
//   - it exists: the pods are rendered with their feed;
//   - it is missing and the pool was never wired (no Deployment of the
//     endpoint exists): the FeedCertificateMissing Problem, and nothing is
//     created;
//   - it is missing and the pool is wired: the pods keep their feed for
//     FeedCertificateGrace after it was first found missing (status.l2.feedCertificate
//     and feedCertificateMissingSince, so a brief loss rolls nothing), then
//     they are rendered without it. They start and keep serving without a
//     feed (degraded: the relay publishes no pool totals) instead of waiting
//     in ContainerCreating for a Secret that is not there, and roll again when
//     the Secret exists. A pool wired by an operator before the feed has no
//     feed in its pods, so it is rendered without at once.
//
// A Secret that appears later wakes the endpoint through the controller's
// metadata watch on Secrets.
func (r *Reconciler) checkFeedCertificate(ctx context.Context, ep *pylonv1alpha1.InferenceEndpoint, wired bool, fs *feedState) (*Problem, bool, error) {
	secret := &metav1.PartialObjectMetadata{}
	secret.SetGroupVersionKind(corev1.SchemeGroupVersion.WithKind("Secret"))
	err := r.client.Get(ctx, client.ObjectKey{Namespace: ep.Namespace, Name: FeedCertificateSecretName(ep)}, secret)
	switch {
	case err == nil:
		*fs = feedState{checked: true, exists: true, render: true}
		return nil, false, nil
	case !apierrors.IsNotFound(err):
		return nil, false, fmt.Errorf("reading the feed certificate Secret %q: %w", FeedCertificateSecretName(ep), err)
	}
	fs.checked = true
	if !wired {
		return &Problem{
			Reason: pylonv1alpha1.L2AcceptedReasonFeedCertificateMissing,
			Message: fmt.Sprintf("Secret %q (keys %s and %s, a certificate for %s.%s.svc issued by the CA in the feed CA bundle) does not exist; "+
				"the platform or cert-manager provides it, and neither Deployment is created until it exists",
				FeedCertificateSecretName(ep), FeedCertFile, FeedKeyFile, ServiceName(ep), ep.Namespace),
		}, false, nil
	}
	status := ep.Status.L2
	if status == nil || !status.FeedCertificate {
		// The pods have no feed: nothing to keep.
		return nil, false, nil
	}
	now := r.now()
	fs.missingSince = now.Truncate(time.Second)
	if status.FeedCertificateMissingSince != nil {
		fs.missingSince = status.FeedCertificateMissingSince.Time
	}
	fs.render = now.Before(fs.missingSince.Add(FeedCertificateGrace))
	return nil, false, nil
}

// isFeedBindingOf reports whether b is the feed ClusterRoleBinding the
// operator wrote for an endpoint of ep's name and namespace, whichever
// endpoint (UID) it was written for.
func isFeedBindingOf(b *rbacv1.ClusterRoleBinding, ep *pylonv1alpha1.InferenceEndpoint) bool {
	a := b.GetAnnotations()
	return b.GetLabels()[config.ManagedByLabel] == config.ManagedBy && a[AnnotationOwnerName] == ep.Name && a[AnnotationOwnerNamespace] == ep.Namespace
}

// D-PXY-15 (SRD PXY-07), D-SEC-03 (SRD PSA-02), D-DEP-14 (SRD MDL-18): the
// grant that lets every Pylon check the relay's token.
//
// ensureFeedBinding creates the feed's ClusterRoleBinding of the Pylons'
// ServiceAccount to system:auth-delegator, or takes over one an earlier
// endpoint of the same name and namespace left behind (it carries the
// operator's labels; its UID annotation is replaced). A binding the operator
// did not write for this endpoint's name is a Problem, never adopted. A
// roleRef is immutable: a binding with another one is deleted and created by
// the next reconcile.
func (r *Reconciler) ensureFeedBinding(ctx context.Context, ep *pylonv1alpha1.InferenceEndpoint) (*Problem, bool, error) {
	desired := FeedClusterRoleBinding(ep)
	existing := &rbacv1.ClusterRoleBinding{}
	err := r.client.Get(ctx, client.ObjectKeyFromObject(desired), existing)
	switch {
	case apierrors.IsNotFound(err):
		if err := r.client.Create(ctx, desired); err != nil {
			if apierrors.IsAlreadyExists(err) {
				live := &rbacv1.ClusterRoleBinding{}
				return r.createdMeanwhile(ctx, "ClusterRoleBinding", client.ObjectKeyFromObject(desired), live,
					func() bool { return isFeedBindingOf(live, ep) },
					func() *Problem {
						return conflict("ClusterRoleBinding", live.Name, "was not written by this operator for this InferenceEndpoint's name and namespace")
					})
			}
			return nil, false, fmt.Errorf("creating ClusterRoleBinding %q: %w", desired.Name, err)
		}
		log.FromContext(ctx).Info("Created the feed ClusterRoleBinding", "clusterRoleBinding", desired.Name)
		return nil, false, nil
	case err != nil:
		return nil, false, fmt.Errorf("reading ClusterRoleBinding %q: %w", desired.Name, err)
	}
	if !isFeedBindingOf(existing, ep) {
		return conflict("ClusterRoleBinding", existing.Name, "was not written by this operator for this InferenceEndpoint's name and namespace"), false, nil
	}
	if existing.RoleRef != desired.RoleRef {
		if err := r.client.Delete(ctx, existing, client.Preconditions{UID: &existing.UID}); client.IgnoreNotFound(err) != nil {
			return nil, false, fmt.Errorf("deleting ClusterRoleBinding %q to change its roleRef: %w", desired.Name, err)
		}
		return nil, true, nil
	}
	if slices.EqualFunc(existing.Subjects, desired.Subjects, func(a, b rbacv1.Subject) bool { return a == b }) &&
		existing.Annotations[AnnotationOwnerUID] == string(ep.UID) && !mergeLabelsCopy(existing.Labels, desired.Labels) {
		return nil, false, nil
	}
	updated := existing.DeepCopy()
	updated.Subjects = desired.Subjects
	mergeLabels(&updated.ObjectMeta, desired.Labels)
	if updated.Annotations == nil {
		updated.Annotations = map[string]string{}
	}
	maps.Copy(updated.Annotations, desired.Annotations)
	if err := r.client.Patch(ctx, updated, client.MergeFrom(existing)); err != nil {
		return nil, false, fmt.Errorf("updating ClusterRoleBinding %q: %w", desired.Name, err)
	}
	log.FromContext(ctx).Info("Restored the feed ClusterRoleBinding", "clusterRoleBinding", desired.Name)
	return nil, false, nil
}

// mergeLabelsCopy reports whether setting every label of want on have would
// change it.
func mergeLabelsCopy(have, want map[string]string) bool {
	for k, v := range want {
		if have[k] != v {
			return true
		}
	}
	return false
}

// D-DEP-13 (SRD MDL-17): the feed's cluster-scoped grant goes with the pool.
//
// DeleteFeedBinding deletes the feed's ClusterRoleBinding of ep when the
// operator wrote it for an endpoint of ep's name and namespace; absent is
// success, and so is a binding that is not the operator's (it is left alone).
// The binding has no owner reference, so garbage collection never removes it:
// the removal flow calls this before it releases the finalizer, after the pool
// left L2. It reads past the cache, so a binding written a moment ago is found.
func (r *Reconciler) DeleteFeedBinding(ctx context.Context, ep *pylonv1alpha1.InferenceEndpoint) error {
	existing := &rbacv1.ClusterRoleBinding{}
	if err := r.apiReader().Get(ctx, client.ObjectKey{Name: FeedClusterRoleBindingName(ep)}, existing); err != nil {
		if apierrors.IsNotFound(err) {
			return nil
		}
		return fmt.Errorf("reading ClusterRoleBinding %q: %w", FeedClusterRoleBindingName(ep), err)
	}
	if !isFeedBindingOf(existing, ep) {
		return nil
	}
	if err := r.client.Delete(ctx, existing, client.Preconditions{UID: &existing.UID}); client.IgnoreNotFound(err) != nil {
		return fmt.Errorf("deleting ClusterRoleBinding %q: %w", existing.Name, err)
	}
	log.FromContext(ctx).Info("Deleted the feed ClusterRoleBinding", "clusterRoleBinding", existing.Name)
	return nil
}
