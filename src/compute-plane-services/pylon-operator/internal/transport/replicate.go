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
	"bytes"
	"context"
	"fmt"
	"maps"
	"time"

	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/log"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	pylonv1alpha1 "github.com/NVIDIA/nvcf/src/compute-plane-services/pylon-operator/api/v1alpha1"
	"github.com/NVIDIA/nvcf/src/compute-plane-services/pylon-operator/internal/config"
)

// notCreatedSuffix ends the message of a missing CA source.
const notCreatedSuffix = "; the transport and relay Deployments are not created or updated until it exists"

// RetryDelay is how soon an endpoint is reconciled again after an object of
// its pool was found created a moment ago, invisible to the cache (by its
// previous reconcile, or another endpoint's for the shared L2 CA copy), or
// after another reconcile updated the shared L2 CA copy at the same time.
const RetryDelay = time.Second

// caBundle is a CA bundle ConfigMap of the operator namespace that is copied
// into every pool namespace.
type caBundle struct {
	// name is the ConfigMap's name, which the copy keeps.
	name string
	// what names the bundle in messages: "L2 CA", "feed CA", or "L2 and feed CA"
	// when one ConfigMap serves both.
	what string
}

// caBundles are the CA ConfigMaps the pool's pods mount, each once: the L2 CA
// (Pylon's --tls-cert-path, and the relay's L2_RELAY_STARGATE_CA) and the feed
// CA (the relay's L2_RELAY_FEED_CA). Both may be one ConfigMap.
func (r *Reconciler) caBundles() []caBundle {
	l2CA, feedCA := r.config.L2.CAConfigMap, r.config.L2.FeedCAConfigMap
	var out []caBundle
	switch {
	case l2CA != "" && l2CA == feedCA:
		out = append(out, caBundle{name: l2CA, what: "L2 and feed CA"})
	default:
		if l2CA != "" {
			out = append(out, caBundle{name: l2CA, what: "L2 CA"})
		}
		if feedCA != "" {
			out = append(out, caBundle{name: feedCA, what: "feed CA"})
		}
	}
	return out
}

// D-DEP-09 (SRD MDL-14, PSA-08), D-DEP-08 (SRD MDL-13), D-SEC-02 (SRD SEC-L2-02, PSA-01),
// D-PXY-15 (SRD PXY-07): the L2 CA and the feed CA are platform configuration,
// copied next to every pool.
//
// replicateCA copies the CA ConfigMap ca from the operator namespace into the
// endpoint's namespace, where the pods mount it. It returns a Problem when the
// source or its ca.crt key is missing or the copy's name is taken, and retry
// when another endpoint's reconcile wrote the copy at the same time.
func (r *Reconciler) replicateCA(ctx context.Context, ep *pylonv1alpha1.InferenceEndpoint, ca caBundle) (problem *Problem, retry bool, err error) {
	key := client.ObjectKey{Namespace: r.config.OperatorNamespace, Name: ca.name}
	src := &corev1.ConfigMap{}
	if err := r.client.Get(ctx, key, src); err != nil {
		if apierrors.IsNotFound(err) {
			return &Problem{
				Reason:  pylonv1alpha1.L2AcceptedReasonCABundleMissing,
				Message: fmt.Sprintf("%s ConfigMap %s not found%s", ca.what, key, notCreatedSuffix),
			}, false, nil
		}
		return nil, false, fmt.Errorf("reading %s ConfigMap %s: %w", ca.what, key, err)
	}
	if src.Data[CAKey] == "" && len(src.BinaryData[CAKey]) == 0 {
		return &Problem{
			Reason:  pylonv1alpha1.L2AcceptedReasonCABundleMissing,
			Message: fmt.Sprintf("%s ConfigMap %s has no %s key%s", ca.what, key, CAKey, notCreatedSuffix),
		}, false, nil
	}
	if ep.Namespace == key.Namespace {
		// The pods mount the source itself.
		return nil, false, nil
	}
	replica := &corev1.ConfigMap{
		ObjectMeta: replicaMeta(ep, key.Name),
		Data:       maps.Clone(src.Data),
		BinaryData: maps.Clone(src.BinaryData),
	}
	return r.ensureReplica(ctx, ep, replica, src, ca.what)
}

// D-DEP-14 (SRD MDL-18, SVC-04): idempotent writes to a copy shared by the
// endpoints of a namespace, which reconcile concurrently.
//
// ensureReplica creates desired, or brings the existing copy up to date with
// src. Every endpoint that uses a copy is one of its owners and none is its
// controller, so the copy is garbage-collected with the last endpoint in its
// namespace. A same-named ConfigMap without the managed-by label is left
// alone and reported as a Problem. Endpoints of one namespace reconcile at
// once (--max-concurrent-reconciles), so a create can find the copy another
// endpoint created a moment ago, and an update can conflict with that
// endpoint's: either is retried after RetryDelay, not reported.
func (r *Reconciler) ensureReplica(ctx context.Context, ep *pylonv1alpha1.InferenceEndpoint, desired, src *corev1.ConfigMap, what string) (problem *Problem, retry bool, err error) {
	key := client.ObjectKeyFromObject(desired)
	logger := log.FromContext(ctx).WithValues("replica", key.String())
	existing := &corev1.ConfigMap{}
	err = r.client.Get(ctx, key, existing)
	switch {
	case apierrors.IsNotFound(err):
		desired.SetOwnerReferences([]metav1.OwnerReference{ownerRef(ep)})
		if err := r.client.Create(ctx, desired); err != nil {
			if apierrors.IsAlreadyExists(err) {
				live := &corev1.ConfigMap{}
				return r.createdMeanwhile(ctx, "ConfigMap", key, live,
					func() bool { return live.GetLabels()[config.ManagedByLabel] == config.ManagedBy },
					func() *Problem { return conflict("ConfigMap", key.Name, "is not managed by "+config.ManagedBy) })
			}
			return nil, false, fmt.Errorf("creating ConfigMap %s: %w", key, err)
		}
		logger.Info("Replicated the CA from the operator namespace", "bundle", what)
		return nil, false, nil
	case err != nil:
		return nil, false, fmt.Errorf("reading ConfigMap %s: %w", key, err)
	}
	if existing.GetLabels()[config.ManagedByLabel] != config.ManagedBy {
		return conflict("ConfigMap", key.Name, "is not managed by "+config.ManagedBy), false, nil
	}
	dataChanged := !maps.Equal(existing.Data, src.Data) || !maps.EqualFunc(existing.BinaryData, src.BinaryData, bytes.Equal)
	if dataChanged {
		existing.Data, existing.BinaryData = maps.Clone(src.Data), maps.Clone(src.BinaryData)
	}
	ownerAdded := !ownedBy(existing, ep)
	if ownerAdded {
		existing.SetOwnerReferences(append(existing.GetOwnerReferences(), ownerRef(ep)))
	}
	if !dataChanged && !ownerAdded {
		return nil, false, nil
	}
	if err := r.client.Update(ctx, existing); err != nil {
		if apierrors.IsConflict(err) {
			logger.V(1).Info("Another reconcile updated the CA replica first; retrying", "bundle", what)
			return nil, true, nil
		}
		return nil, false, fmt.Errorf("updating ConfigMap %s: %w", key, err)
	}
	logger.Info("Updated the CA replica", "bundle", what, "dataChanged", dataChanged, "ownerAdded", ownerAdded)
	return nil, false, nil
}

// D-DEP-14 (SRD MDL-18, SVC-04): a create that finds its object already there
// is told apart from a name taken by someone else.
//
// createdMeanwhile handles a create of kind that found key taken although the
// cache held no such object. It reads the object past the cache into live.
// One of the pool (ours) was created a moment ago, by the endpoint's
// previous reconcile or, for the shared L2 CA copy, by another endpoint's,
// and the cache has not seen it yet: the step is retried after RetryDelay,
// not reported. One deleted again since is retried too. Anything else is
// reported as foreign returns it.
func (r *Reconciler) createdMeanwhile(ctx context.Context, kind string, key client.ObjectKey, live client.Object, ours func() bool, foreign func() *Problem) (problem *Problem, retry bool, err error) {
	if err := r.apiReader().Get(ctx, key, live); err != nil {
		if apierrors.IsNotFound(err) {
			return nil, true, nil
		}
		return nil, false, fmt.Errorf("reading %s %s: %w", kind, key, err)
	}
	if !ours() {
		return foreign(), false, nil
	}
	log.FromContext(ctx).V(1).Info("The object was created a moment ago and the cache has not seen it; retrying", "kind", kind, "object", key.String())
	return nil, true, nil
}

// replicaMeta is the metadata of a copy in the endpoint's namespace.
func replicaMeta(ep *pylonv1alpha1.InferenceEndpoint, name string) metav1.ObjectMeta {
	return metav1.ObjectMeta{
		Name:      name,
		Namespace: ep.Namespace,
		Labels:    map[string]string{config.ManagedByLabel: config.ManagedBy},
	}
}

// ownerRef is a non-controller owner reference to ep.
func ownerRef(ep *pylonv1alpha1.InferenceEndpoint) metav1.OwnerReference {
	return metav1.OwnerReference{
		APIVersion: pylonv1alpha1.GroupVersion.String(),
		Kind:       endpointKind,
		Name:       ep.Name,
		UID:        ep.UID,
	}
}

func ownedBy(obj client.Object, ep *pylonv1alpha1.InferenceEndpoint) bool {
	for _, ref := range obj.GetOwnerReferences() {
		if ref.UID == ep.UID && ref.Kind == endpointKind {
			return true
		}
	}
	return false
}
