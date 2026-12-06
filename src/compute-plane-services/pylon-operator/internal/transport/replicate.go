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

	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/log"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	pylonv1alpha1 "github.com/NVIDIA/nvcf/src/compute-plane-services/pylon-operator/api/v1alpha1"
	"github.com/NVIDIA/nvcf/src/compute-plane-services/pylon-operator/internal/config"
)

// notCreatedSuffix ends the message of a missing CA source.
const notCreatedSuffix = "; the transport Deployment is not created or updated until it exists"

// D-DEP-09 (SRD MDL-13, PSA-08), D-DEP-08 (SRD MDL-12), D-SEC-02 (SRD SEC-L2-02, PSA-01):
// the L2 CA is platform configuration, copied next to every pool.
//
// replicateCA copies the L2 CA ConfigMap from the operator namespace into the
// endpoint's namespace, where the transport pods mount it. It returns a
// Problem when the source or its ca.crt key is missing or the copy's name is
// taken.
func (r *Reconciler) replicateCA(ctx context.Context, ep *pylonv1alpha1.InferenceEndpoint) (*Problem, error) {
	key := client.ObjectKey{Namespace: r.config.OperatorNamespace, Name: r.config.L2.CAConfigMap}
	src := &corev1.ConfigMap{}
	if err := r.client.Get(ctx, key, src); err != nil {
		if apierrors.IsNotFound(err) {
			return &Problem{
				Reason:  pylonv1alpha1.L2AcceptedReasonCABundleMissing,
				Message: fmt.Sprintf("L2 CA ConfigMap %s not found%s", key, notCreatedSuffix),
			}, nil
		}
		return nil, fmt.Errorf("reading L2 CA ConfigMap %s: %w", key, err)
	}
	if src.Data[CAKey] == "" && len(src.BinaryData[CAKey]) == 0 {
		return &Problem{
			Reason:  pylonv1alpha1.L2AcceptedReasonCABundleMissing,
			Message: fmt.Sprintf("L2 CA ConfigMap %s has no %s key%s", key, CAKey, notCreatedSuffix),
		}, nil
	}
	if ep.Namespace == key.Namespace {
		// The pods mount the source itself.
		return nil, nil
	}
	replica := &corev1.ConfigMap{
		ObjectMeta: replicaMeta(ep, key.Name),
		Data:       maps.Clone(src.Data),
		BinaryData: maps.Clone(src.BinaryData),
	}
	return r.ensureReplica(ctx, ep, replica, src)
}

// ensureReplica creates desired, or brings the existing copy up to date with
// src. Every endpoint that uses a copy is one of its owners and none is its
// controller, so the copy is garbage-collected with the last endpoint in its
// namespace. A same-named ConfigMap without the managed-by label is left
// alone and reported as a Problem.
func (r *Reconciler) ensureReplica(ctx context.Context, ep *pylonv1alpha1.InferenceEndpoint, desired, src *corev1.ConfigMap) (*Problem, error) {
	key := client.ObjectKeyFromObject(desired)
	logger := log.FromContext(ctx).WithValues("replica", key.String())
	existing := &corev1.ConfigMap{}
	err := r.client.Get(ctx, key, existing)
	switch {
	case apierrors.IsNotFound(err):
		desired.SetOwnerReferences([]metav1.OwnerReference{ownerRef(ep)})
		if err := r.client.Create(ctx, desired); err != nil {
			if apierrors.IsAlreadyExists(err) {
				// Invisible to the cache, so it lacks the managed-by label.
				return conflict("ConfigMap", key.Name, "is not managed by "+config.ManagedBy), nil
			}
			return nil, fmt.Errorf("creating ConfigMap %s: %w", key, err)
		}
		logger.Info("Replicated the L2 CA from the operator namespace")
		return nil, nil
	case err != nil:
		return nil, fmt.Errorf("reading ConfigMap %s: %w", key, err)
	}
	if existing.GetLabels()[config.ManagedByLabel] != config.ManagedBy {
		return conflict("ConfigMap", key.Name, "is not managed by "+config.ManagedBy), nil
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
		return nil, nil
	}
	if err := r.client.Update(ctx, existing); err != nil {
		return nil, fmt.Errorf("updating ConfigMap %s: %w", key, err)
	}
	logger.Info("Updated the L2 CA replica", "dataChanged", dataChanged, "ownerAdded", ownerAdded)
	return nil, nil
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
