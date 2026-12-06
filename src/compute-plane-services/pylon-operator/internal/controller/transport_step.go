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

// transportStep renders the endpoint's L2 pool: it builds the declaration,
// runs the transport reconciler, records its State on the ReconcileContext,
// sets L2Accepted and the declaration part of status.l2, and sets the fast
// negatives of L2Routable and L2Coverage. It owns the transport Deployments,
// ServiceAccounts and declaration ConfigMaps, and watches the L2 CA source
// and copies and the namespaces' routing key label.
type transportStep struct {
	reconciler *transport.Reconciler
	reader     client.Reader
}

func (s *transportStep) Name() string { return StepTransport }

// D-DEP-08 (SRD MDL-11, MDL-12), D-DEP-09 (SRD MDL-01, MDL-13, MDL-18,
// PSA-08, PXY-03), D-DEP-12 (SRD MDL-15): render the pool and report
// L2Accepted.
func (s *transportStep) Run(ctx context.Context, rc *ReconcileContext) error {
	ep := rc.Endpoint
	labels, err := s.namespaceLabels(ctx, ep.Namespace)
	if err != nil {
		return err
	}
	decl, refusal := l2.Render(ep, labels, rc.Config.L2.AllowedFeatures)
	st, err := s.reconciler.Reconcile(ctx, ep, decl)
	if err != nil {
		return err
	}
	rc.Transport = &st

	status := rc.Endpoint.Status.L2
	if status == nil {
		status = &pylonv1alpha1.L2Status{}
		rc.Endpoint.Status.L2 = status
	}
	status.PoolID = l2.PoolID(rc.Config.ClusterID, ep.Namespace, transport.ServiceAccountName(ep))
	status.RoutingKey, status.Generation, status.Features = "", 0, nil
	if decl != nil {
		status.RoutingKey = decl.Declaration.RoutingKey
		status.Generation = decl.Declaration.Generation
		status.Features = append([]string(nil), decl.Declaration.Features...)
	}

	switch {
	case refusal != nil:
		rc.SetL2Accepted(metav1.ConditionFalse, refusal.Reason, refusal.Message)
	case st.Problem != nil:
		rc.SetL2Accepted(metav1.ConditionFalse, st.Problem.Reason, st.Problem.Message)
	case len(decl.Dropped) > 0:
		rc.SetL2Accepted(metav1.ConditionTrue, pylonv1alpha1.L2AcceptedReasonFeaturesDropped, acceptedMessage(ep, status, decl))
	default:
		rc.SetL2Accepted(metav1.ConditionTrue, pylonv1alpha1.L2AcceptedReasonAccepted, acceptedMessage(ep, status, decl))
	}
	if verdict, ok := st.FastNegative(); ok {
		rc.SetL2Routable(metav1.ConditionFalse, verdict.Reason, verdict.Message)
		rc.SetL2Coverage(metav1.ConditionFalse, pylonv1alpha1.L2CoverageReasonNotRoutable,
			fmt.Sprintf("L2Routable is False with reason %s", verdict.Reason))
		status.Stargates, status.Replicas = 0, nil
	}
	return nil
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

// namespaceLabels reads the labels of the endpoint's namespace through the
// metadata cache. A namespace that is gone has none.
func (s *transportStep) namespaceLabels(ctx context.Context, name string) (map[string]string, error) {
	ns := &metav1.PartialObjectMetadata{}
	ns.SetGroupVersionKind(corev1.SchemeGroupVersion.WithKind("Namespace"))
	if err := s.reader.Get(ctx, client.ObjectKey{Name: name}, ns); err != nil {
		if apierrors.IsNotFound(err) {
			return nil, nil
		}
		return nil, fmt.Errorf("reading Namespace %q: %w", name, err)
	}
	return ns.GetLabels(), nil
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
