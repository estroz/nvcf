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
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"k8s.io/utils/ptr"
	"sigs.k8s.io/controller-runtime/pkg/client"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	pylonv1alpha1 "github.com/NVIDIA/nvcf/src/compute-plane-services/pylon-operator/api/v1alpha1"
)

func (f *fixture) get(obj client.Object, namespace, name string) error {
	return f.client.Get(context.Background(), client.ObjectKey{Namespace: namespace, Name: name}, obj)
}

func (f *fixture) missing(obj client.Object, namespace, name string) {
	f.t.Helper()
	err := f.get(obj, namespace, name)
	assert.True(f.t, apierrors.IsNotFound(err), "%T %s/%s must not exist: %v", obj, namespace, name, err)
}

// applyFeedStatus plays the controller: it records what Reconcile decided about
// the feed in the endpoint's status, as the transport step does.
func applyFeedStatus(ep *pylonv1alpha1.InferenceEndpoint, st State) {
	if ep.Status.L2 == nil {
		ep.Status.L2 = &pylonv1alpha1.L2Status{}
	}
	if !st.FeedChecked {
		return
	}
	ep.Status.L2.FeedCertificate = st.FeedCertificate
	ep.Status.L2.FeedCertificateMissingSince = nil
	if !st.FeedMissingSince.IsZero() {
		at := metav1.NewTime(st.FeedMissingSince)
		ep.Status.L2.FeedCertificateMissingSince = &at
	}
}

// D-PXY-15 (SRD PXY-07), D-SEC-03 (SRD PSA-02): the feed certificate is a
// prerequisite the platform provides, and a pod never waits for it. A pool
// never wired without it is refused and nothing is created. A pool wired before
// keeps its feed for a short grace (a brief loss rolls nothing), then its pods
// are rendered without the feed: they start and serve, degraded, instead of
// waiting in ContainerCreating, and roll again when the Secret returns.
func TestReconcileFeedCertificateMissing(t *testing.T) {
	t.Run("never wired: refused, nothing created", func(t *testing.T) {
		f := newBareFixture(t, testConfig(), caSource())
		ep := endpoint()
		st := f.reconcile(ep)
		require.NotNil(t, st.Problem)
		assert.Equal(t, pylonv1alpha1.L2AcceptedReasonFeedCertificateMissing, st.Problem.Reason)
		assert.Equal(t, `Secret "pylon-llama-l2-feed-tls" (keys tls.crt and tls.key, a certificate for pylon-llama.models.svc issued by the CA in the feed CA bundle) does not exist; `+
			"the platform or cert-manager provides it, and neither Deployment is created until it exists", st.Problem.Message)
		f.noDeployment(ep)
		f.missing(&appsv1.Deployment{}, testNamespace, RelayName(ep))
		// What the platform needs to issue and wire the certificate exists.
		assert.Equal(t, "pylon-llama", f.mustService(ep).Name)
		_, negative := st.FastNegative()
		assert.False(t, negative, "not a fast negative: L2Accepted reports it")
		assert.False(t, st.FeedCertificate)

		// The Secret arrives: the next reconcile creates both Deployments, with the feed.
		require.NoError(t, f.client.Create(context.Background(), feedSecret(ep)))
		f.takeWrites()
		st = f.reconcile(ep)
		assert.Nil(t, st.Problem)
		assert.True(t, st.FeedCertificate)
		assert.Equal(t, []string{"create Deployment models/pylon-llama", "create Deployment models/pylon-llama-l2-relay"}, f.takeWrites())
		assert.Equal(t, Deployment(ep, testConfig(), 1).Spec, f.deployment(ep).Spec)
	})

	t.Run("wired: a brief loss rolls nothing, a lasting one renders the pods without the feed", func(t *testing.T) {
		f := newFixture(t, testConfig(), caSource())
		ep := endpoint()
		st := f.reconcile(ep)
		require.True(t, st.FeedCertificate)
		applyFeedStatus(ep, st)
		f.setReadyReplicas(ep, 1)
		relayBefore := f.relayDeployment(ep).Spec.Template
		require.NoError(t, f.client.Delete(context.Background(), feedSecret(ep)))
		f.takeWrites()

		// Inside the grace: no Problem, the pods keep their feed, nothing is written.
		lost := f.clock
		st = f.reconcile(ep)
		assert.Nil(t, st.Problem, "the pool is accepted")
		assert.True(t, st.FeedChecked)
		assert.True(t, st.FeedSecretMissing)
		assert.True(t, st.FeedCertificate, "within the grace")
		assert.True(t, st.FeedMissingSince.Equal(lost))
		assert.Empty(t, f.takeWrites())
		applyFeedStatus(ep, st)
		f.clock = f.clock.Add(FeedCertificateGrace - time.Second)
		st = f.reconcile(ep)
		assert.True(t, st.FeedCertificate)
		assert.True(t, st.FeedMissingSince.Equal(lost), "from status: the grace does not restart")
		assert.Empty(t, f.takeWrites())

		// The grace is over: the pods are rendered without the feed (one roll).
		f.clock = f.clock.Add(time.Second)
		st = f.reconcile(ep)
		assert.Nil(t, st.Problem)
		assert.False(t, st.FeedCertificate)
		assert.True(t, st.FeedSecretMissing)
		assert.Equal(t, []string{"patch Deployment models/pylon-llama"}, f.takeWrites(), "only the Pylons roll")
		got := f.deployment(ep)
		assert.Equal(t, DeploymentWithFeed(ep, testConfig(), 1, false).Spec.Template, got.Spec.Template)
		for _, v := range got.Spec.Template.Spec.Volumes {
			assert.Nil(t, v.Secret, "no pod waits for the missing Secret")
		}
		assert.Equal(t, relayBefore, f.relayDeployment(ep).Spec.Template)
		assert.Equal(t, int32(1), st.ReadyReplicas)
		applyFeedStatus(ep, st)
		st = f.reconcile(ep)
		assert.False(t, st.FeedCertificate)
		assert.True(t, st.FeedMissingSince.IsZero())
		assert.Empty(t, f.takeWrites(), "converged, degraded")

		// Still scaled to zero when the model does not match.
		setReady(ep, metav1.ConditionFalse, pylonv1alpha1.ReadyReasonModelNameMismatch)
		f.reconcile(ep)
		assert.Equal(t, int32(0), *f.deployment(ep).Spec.Replicas)
		assert.Equal(t, int32(0), *f.relayDeployment(ep).Spec.Replicas)
		setReady(ep, metav1.ConditionTrue, pylonv1alpha1.ReadyReasonHealthProbeSucceeded)
		f.reconcile(ep)

		// The Secret returns: the pods roll once more, with the feed.
		require.NoError(t, f.client.Create(context.Background(), feedSecret(ep)))
		f.takeWrites()
		st = f.reconcile(ep)
		assert.True(t, st.FeedCertificate)
		assert.False(t, st.FeedSecretMissing)
		assert.Equal(t, []string{"patch Deployment models/pylon-llama"}, f.takeWrites())
		assert.Equal(t, Deployment(ep, testConfig(), 1).Spec.Template, f.deployment(ep).Spec.Template)
	})

	t.Run("a brief loss that ends inside the grace rolls nothing", func(t *testing.T) {
		f := newFixture(t, testConfig(), caSource())
		ep := endpoint()
		st := f.reconcile(ep)
		applyFeedStatus(ep, st)
		require.NoError(t, f.client.Delete(context.Background(), feedSecret(ep)))
		st = f.reconcile(ep)
		applyFeedStatus(ep, st)
		require.NoError(t, f.client.Create(context.Background(), feedSecret(ep)))
		f.takeWrites()
		f.clock = f.clock.Add(time.Minute)
		st = f.reconcile(ep)
		assert.True(t, st.FeedCertificate)
		assert.False(t, st.FeedSecretMissing)
		assert.True(t, st.FeedMissingSince.IsZero())
		assert.Empty(t, f.takeWrites(), "no roll, either way")
	})

	t.Run("wired before the feed existed: rendered without it at once", func(t *testing.T) {
		f := newFixture(t, testConfig(), caSource())
		ep := endpoint()
		st := f.reconcile(ep)
		require.True(t, st.FeedCertificate)
		// An operator from before the feed: the status knows nothing of it, and the
		// Secret is not there.
		ep.Status.L2 = &pylonv1alpha1.L2Status{}
		require.NoError(t, f.client.Delete(context.Background(), feedSecret(ep)))
		f.takeWrites()
		st = f.reconcile(ep)
		assert.Nil(t, st.Problem, "wired: not refused")
		assert.False(t, st.FeedCertificate, "no grace: its pods have no feed to keep")
		assert.True(t, st.FeedSecretMissing)
		assert.Equal(t, []string{"patch Deployment models/pylon-llama"}, f.takeWrites())
	})

	t.Run("a read error is an error", func(t *testing.T) {
		f := newFixture(t, testConfig(), caSource())
		f.fail = func(op, kind, _ string) error {
			if op == "get" && kind == "*v1.PartialObjectMetadata" {
				return fmt.Errorf("boom")
			}
			return nil
		}
		_, err := f.r.Reconcile(f.ctx(), endpoint(), declare(t, endpoint()), false)
		require.ErrorContains(t, err, `reading the feed certificate Secret "pylon-llama-l2-feed-tls": boom`)
	})
}

func (f *fixture) mustService(ep *pylonv1alpha1.InferenceEndpoint) *corev1.Service {
	f.t.Helper()
	svc := &corev1.Service{}
	require.NoError(f.t, f.get(svc, ep.Namespace, ServiceName(ep)))
	return svc
}

// D-DEP-14 (SRD MDL-18): the relay's and the feed's objects are written only
// when they are the endpoint's; a same-named object that is not is reported and
// left alone. The cluster-scoped binding is the operator's by its labels.
func TestReconcileRelayObjectConflicts(t *testing.T) {
	ns := testNamespace
	tests := []struct {
		name    string
		object  client.Object
		wantMsg string
	}{
		{
			name:    "relay ServiceAccount",
			object:  &corev1.ServiceAccount{ObjectMeta: metav1.ObjectMeta{Name: "pylon-llama-l2-relay", Namespace: ns}},
			wantMsg: `ServiceAccount "pylon-llama-l2-relay" exists and is not controlled by this InferenceEndpoint`,
		},
		{
			name:    "the Service, which may be the backend's own",
			object:  &corev1.Service{ObjectMeta: metav1.ObjectMeta{Name: "pylon-llama", Namespace: ns}},
			wantMsg: `Service "pylon-llama" exists and is not controlled by this InferenceEndpoint`,
		},
		{
			name:    "Role",
			object:  &rbacv1.Role{ObjectMeta: metav1.ObjectMeta{Name: "pylon-llama-l2-relay", Namespace: ns}},
			wantMsg: `Role "pylon-llama-l2-relay" exists and is not controlled by this InferenceEndpoint`,
		},
		{
			name:    "RoleBinding",
			object:  &rbacv1.RoleBinding{ObjectMeta: metav1.ObjectMeta{Name: "pylon-llama-l2-relay", Namespace: ns}},
			wantMsg: `RoleBinding "pylon-llama-l2-relay" exists and is not controlled by this InferenceEndpoint`,
		},
		{
			name: "relay Deployment",
			object: func() client.Object {
				d := RelayDeployment(endpoint(), testConfig(), 2)
				d.OwnerReferences = nil
				return d
			}(),
			wantMsg: `Deployment "pylon-llama-l2-relay" exists and is not controlled by this InferenceEndpoint`,
		},
		{
			name: "a ClusterRoleBinding the operator did not write",
			object: &rbacv1.ClusterRoleBinding{
				ObjectMeta: metav1.ObjectMeta{Name: FeedClusterRoleBindingName(endpoint())},
				RoleRef:    rbacv1.RoleRef{APIGroup: "rbac.authorization.k8s.io", Kind: "ClusterRole", Name: "cluster-admin"},
			},
			wantMsg: `exists and was not written by this operator for this InferenceEndpoint's name and namespace`,
		},
		{
			name: "a ClusterRoleBinding of another endpoint's name",
			object: func() client.Object {
				b := FeedClusterRoleBinding(endpoint())
				b.Annotations[AnnotationOwnerName] = "someone-else"
				return b
			}(),
			wantMsg: `exists and was not written by this operator`,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := newFixture(t, testConfig(), caSource(), tt.object)
			ep := endpoint()
			st := f.reconcile(ep)
			require.NotNil(t, st.Problem)
			assert.Equal(t, pylonv1alpha1.L2AcceptedReasonObjectConflict, st.Problem.Reason)
			assert.Contains(t, st.Problem.Message, tt.wantMsg)
			f.noDeployment(ep)
			// The foreign object is untouched.
			if _, cluster := tt.object.(*rbacv1.ClusterRoleBinding); !cluster {
				live := tt.object.DeepCopyObject().(client.Object)
				require.NoError(t, f.get(live, ns, tt.object.GetName()))
				assert.Equal(t, tt.object.GetOwnerReferences(), live.GetOwnerReferences())
			}
		})
	}
}

// D-DEP-14 (SRD MDL-18), D-PXY-15: a binding an earlier endpoint of the same
// name and namespace left behind is taken over, never adopted silently: the
// owner UID is replaced; one with another roleRef is replaced; subject drift
// is restored; nothing is written once it is right.
func TestReconcileFeedBinding(t *testing.T) {
	crbKey := client.ObjectKey{Name: FeedClusterRoleBindingName(endpoint())}
	get := func(f *fixture) *rbacv1.ClusterRoleBinding {
		crb := &rbacv1.ClusterRoleBinding{}
		require.NoError(t, f.client.Get(context.Background(), crbKey, crb))
		return crb
	}
	t.Run("left by an earlier endpoint", func(t *testing.T) {
		stale := FeedClusterRoleBinding(endpoint())
		stale.Annotations[AnnotationOwnerUID] = "uid-of-the-deleted-endpoint"
		f := newFixture(t, testConfig(), caSource(), stale)
		st := f.reconcile(endpoint())
		assert.Nil(t, st.Problem)
		assert.Equal(t, string(testUID), get(f).Annotations[AnnotationOwnerUID], "replaced, not adopted as it was")
		assert.Contains(t, f.takeWrites(), "patch ClusterRoleBinding /"+FeedClusterRoleBindingName(endpoint()))
		f.reconcile(endpoint())
		assert.Empty(t, f.takeWrites())
	})
	t.Run("subjects drift", func(t *testing.T) {
		f := newFixture(t, testConfig(), caSource())
		ep := endpoint()
		f.reconcile(ep)
		crb := get(f)
		crb.Subjects = append(crb.Subjects, rbacv1.Subject{Kind: "ServiceAccount", Name: "intruder", Namespace: "elsewhere"})
		require.NoError(t, f.client.Update(context.Background(), crb))
		f.takeWrites()
		f.reconcile(ep)
		assert.Equal(t, FeedClusterRoleBinding(ep).Subjects, get(f).Subjects)
	})
	t.Run("another roleRef is replaced", func(t *testing.T) {
		f := newFixture(t, testConfig(), caSource())
		ep := endpoint()
		f.reconcile(ep)
		require.NoError(t, f.client.Delete(context.Background(), get(f)))
		wrong := FeedClusterRoleBinding(ep)
		wrong.RoleRef.Name = "cluster-admin"
		require.NoError(t, f.client.Create(context.Background(), wrong))
		f.takeWrites()
		st := f.reconcile(ep)
		assert.Equal(t, RetryDelay, st.RetryAfter, "created again by the next reconcile")
		assert.Contains(t, f.takeWrites(), "delete ClusterRoleBinding /"+FeedClusterRoleBindingName(endpoint()))
		f.reconcile(ep)
		assert.Equal(t, AuthDelegatorClusterRole, get(f).RoleRef.Name)
	})
}

// D-DEP-13 (SRD MDL-17): DeleteFeedBinding removes the binding the operator
// wrote for the endpoint, and nothing else.
func TestDeleteFeedBinding(t *testing.T) {
	ep := endpoint()
	t.Run("deletes its own", func(t *testing.T) {
		f := newFixture(t, testConfig(), caSource())
		f.reconcile(ep)
		require.NoError(t, f.r.DeleteFeedBinding(f.ctx(), ep))
		f.missing(&rbacv1.ClusterRoleBinding{}, "", FeedClusterRoleBindingName(ep))
		require.NoError(t, f.r.DeleteFeedBinding(f.ctx(), ep), "absent is success")
	})
	t.Run("also one an earlier endpoint left", func(t *testing.T) {
		stale := FeedClusterRoleBinding(ep)
		stale.Annotations[AnnotationOwnerUID] = "old"
		f := newFixture(t, testConfig(), stale)
		require.NoError(t, f.r.DeleteFeedBinding(f.ctx(), ep))
		f.missing(&rbacv1.ClusterRoleBinding{}, "", FeedClusterRoleBindingName(ep))
	})
	t.Run("leaves a binding that is not the operator's", func(t *testing.T) {
		foreign := &rbacv1.ClusterRoleBinding{ObjectMeta: metav1.ObjectMeta{Name: FeedClusterRoleBindingName(ep)}}
		f := newFixture(t, testConfig(), foreign)
		require.NoError(t, f.r.DeleteFeedBinding(f.ctx(), ep))
		require.NoError(t, f.get(&rbacv1.ClusterRoleBinding{}, "", FeedClusterRoleBindingName(ep)))
		assert.Empty(t, f.takeWrites())
	})
	t.Run("leaves another namespace's", func(t *testing.T) {
		f := newFixture(t, testConfig(), caSource())
		other := endpointNamed("other", testName, "u2")
		f.reconcile(other)
		require.NoError(t, f.r.DeleteFeedBinding(f.ctx(), ep))
		require.NoError(t, f.get(&rbacv1.ClusterRoleBinding{}, "", FeedClusterRoleBindingName(other)))
	})
	t.Run("errors are returned", func(t *testing.T) {
		f := newFixture(t, testConfig(), caSource())
		f.reconcile(ep)
		f.fail = func(op, kind, _ string) error {
			if op == "delete" && kind == "ClusterRoleBinding" {
				return fmt.Errorf("forbidden")
			}
			return nil
		}
		require.ErrorContains(t, f.r.DeleteFeedBinding(f.ctx(), ep), `deleting ClusterRoleBinding "`+FeedClusterRoleBindingName(endpoint())+`": forbidden`)
	})
}

// D-DEP-14 (SRD MDL-18): continuous reconcile; drift in the relay's and the
// feed's objects is restored, and a converged pool writes nothing.
func TestReconcileRestoresRelayObjectDrift(t *testing.T) {
	cfg := testConfig()
	cfg.L2.FeedNetworkPolicy = true
	f := newFixture(t, cfg, caSource())
	ep := endpoint()
	f.reconcile(ep)
	f.takeWrites()
	f.reconcile(ep)
	assert.Empty(t, f.takeWrites(), "converged")

	ctx := context.Background()
	svc := f.mustService(ep)
	svc.Spec.Selector = map[string]string{"app": "other"}
	svc.Spec.Ports = []corev1.ServicePort{{Name: "http", Port: 80, Protocol: corev1.ProtocolTCP}}
	svc.Labels = map[string]string{"team": "a"}
	require.NoError(t, f.client.Update(ctx, svc))

	role := &rbacv1.Role{}
	require.NoError(t, f.get(role, testNamespace, RelayName(ep)))
	role.Rules = append(role.Rules, rbacv1.PolicyRule{APIGroups: []string{""}, Resources: []string{"secrets"}, Verbs: []string{"get"}})
	require.NoError(t, f.client.Update(ctx, role))

	rb := &rbacv1.RoleBinding{}
	require.NoError(t, f.get(rb, testNamespace, RelayName(ep)))
	rb.Subjects = nil
	require.NoError(t, f.client.Update(ctx, rb))

	np := &networkingv1.NetworkPolicy{}
	require.NoError(t, f.get(np, testNamespace, FeedNetworkPolicyName(ep)))
	np.Spec.Ingress = append(np.Spec.Ingress, networkingv1.NetworkPolicyIngressRule{})
	require.NoError(t, f.client.Update(ctx, np))

	sa := &corev1.ServiceAccount{}
	require.NoError(t, f.get(sa, testNamespace, RelayName(ep)))
	sa.AutomountServiceAccountToken = ptr.To(false)
	require.NoError(t, f.client.Update(ctx, sa))

	relay := f.relayDeployment(ep)
	relay.Spec.Replicas = ptr.To[int32](5)
	relay.Spec.Template.Annotations[SpecHashAnnotation] = "tampered"
	require.NoError(t, f.client.Update(ctx, relay))

	f.takeWrites()
	f.reconcile(ep)
	assert.ElementsMatch(t, []string{
		"patch Service models/pylon-llama",
		"patch Role models/pylon-llama-l2-relay",
		"patch RoleBinding models/pylon-llama-l2-relay",
		"patch NetworkPolicy models/pylon-llama-l2-feed",
		"patch ServiceAccount models/pylon-llama-l2-relay",
		"patch Deployment models/pylon-llama-l2-relay",
	}, f.takeWrites())

	got := f.mustService(ep)
	assert.Equal(t, Service(ep).Spec.Selector, got.Spec.Selector)
	assert.Equal(t, Service(ep).Spec.Ports, got.Spec.Ports)
	assert.Equal(t, "a", got.Labels["team"], "foreign labels stay")
	require.NoError(t, f.get(role, testNamespace, RelayName(ep)))
	assert.Equal(t, RelayRole(ep).Rules, role.Rules)
	require.NoError(t, f.get(rb, testNamespace, RelayName(ep)))
	assert.Equal(t, RelayRoleBinding(ep).Subjects, rb.Subjects)
	require.NoError(t, f.get(np, testNamespace, FeedNetworkPolicyName(ep)))
	assert.Equal(t, FeedNetworkPolicy(ep).Spec, np.Spec)
	assert.Equal(t, RelayDeployment(ep, cfg, RelayReplicas).Spec.Template, f.relayDeployment(ep).Spec.Template)
	assert.Equal(t, RelayReplicas, *f.relayDeployment(ep).Spec.Replicas)

	f.reconcile(ep)
	assert.Empty(t, f.takeWrites())
}

// D-PXY-15 (SRD PXY-07): the feed's NetworkPolicy is the platform's choice,
// off by default: a policy that selects the Pylons isolates all their
// ingress. Turning it off removes the endpoint's own policy and nothing else.
func TestFeedNetworkPolicyIsOptIn(t *testing.T) {
	ep := endpoint()
	f := newFixture(t, testConfig(), caSource())
	f.reconcile(ep)
	f.missing(&networkingv1.NetworkPolicy{}, testNamespace, FeedNetworkPolicyName(ep))

	cfg := testConfig()
	cfg.L2.FeedNetworkPolicy = true
	f.r = New(f.client, cfg)
	f.takeWrites()
	f.reconcile(ep)
	assert.Equal(t, []string{"create NetworkPolicy models/pylon-llama-l2-feed"}, f.takeWrites())
	require.NoError(t, f.get(&networkingv1.NetworkPolicy{}, testNamespace, FeedNetworkPolicyName(ep)))

	f.r = New(f.client, testConfig())
	f.reconcile(ep)
	assert.Equal(t, []string{"delete NetworkPolicy models/pylon-llama-l2-feed"}, f.takeWrites())
	f.missing(&networkingv1.NetworkPolicy{}, testNamespace, FeedNetworkPolicyName(ep))
	f.reconcile(ep)
	assert.Empty(t, f.takeWrites())

	// A same-named policy that is not the endpoint's is never deleted.
	foreign := &networkingv1.NetworkPolicy{ObjectMeta: metav1.ObjectMeta{Name: FeedNetworkPolicyName(ep), Namespace: testNamespace}}
	require.NoError(t, f.client.Create(context.Background(), foreign))
	f.takeWrites()
	f.reconcile(ep)
	assert.Empty(t, f.takeWrites())
	require.NoError(t, f.get(&networkingv1.NetworkPolicy{}, testNamespace, FeedNetworkPolicyName(ep)))
}

// D-PXY-15 (SRD PXY-07), D-SEC-02: the feed and relay CA bundles are copied
// like the L2 CA when they are separate ConfigMaps.
func TestReconcileSeparateFeedCA(t *testing.T) {
	cfg := testConfig()
	cfg.L2.FeedCAConfigMap = "feed-ca"
	feedSource := caSource()
	feedSource.Name = "feed-ca"
	f := newFixture(t, cfg, caSource(), feedSource)
	ep := endpoint()
	st := f.reconcile(ep)
	require.Nil(t, st.Problem)
	assert.Equal(t, map[string]string{CAKey: testCA}, f.configMap(testNamespace, "feed-ca").Data)
	assert.Equal(t, map[string]string{CAKey: testCA}, f.configMap(testNamespace, testCAConfigMap).Data)

	// A missing feed CA names the feed CA.
	require.NoError(t, f.client.Delete(context.Background(), feedSource))
	st = f.reconcile(ep)
	require.NotNil(t, st.Problem)
	assert.Equal(t, pylonv1alpha1.L2AcceptedReasonCABundleMissing, st.Problem.Reason)
	assert.Contains(t, st.Problem.Message, "feed CA ConfigMap pylon-operator/feed-ca not found")
	assert.NotContains(t, st.Problem.Message, "L2 CA")
}

// D-DEP-14 (SRD MDL-18): the operator may not delete a RoleBinding, so a
// binding of the endpoint with another roleRef (immutable) is reported, and
// restored once it is deleted.
func TestRelayRoleBindingWithAnotherRoleRef(t *testing.T) {
	f := newFixture(t, testConfig(), caSource())
	ep := endpoint()
	f.reconcile(ep)
	rb := &rbacv1.RoleBinding{}
	require.NoError(t, f.get(rb, testNamespace, RelayName(ep)))
	require.NoError(t, f.client.Delete(context.Background(), rb))
	wrong := RelayRoleBinding(ep)
	wrong.RoleRef.Name = "admin"
	require.NoError(t, f.client.Create(context.Background(), wrong))
	f.takeWrites()
	st := f.reconcile(ep)
	require.NotNil(t, st.Problem)
	assert.Equal(t, pylonv1alpha1.L2AcceptedReasonObjectConflict, st.Problem.Reason)
	assert.Contains(t, st.Problem.Message, "has another roleRef, which cannot be changed; delete it")
	assert.Empty(t, f.takeWrites(), "never deleted by the operator")
	require.NoError(t, f.client.Delete(context.Background(), wrong))
	assert.Nil(t, f.reconcile(ep).Problem)
	require.NoError(t, f.get(rb, testNamespace, RelayName(ep)))
	assert.Equal(t, RelayRoleBinding(ep).RoleRef, rb.RoleRef)
}
