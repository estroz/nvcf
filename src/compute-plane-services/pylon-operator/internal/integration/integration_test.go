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

// Package integration runs the operator against a real API server started by
// controller-runtime's envtest. The tests skip unless KUBEBUILDER_ASSETS
// points at kube-apiserver and etcd binaries; `make test-envtest` sets it.
//
// Beyond the unit tests, it checks what only an API server decides: the CRD's
// validation and pruning of operator-owned fields (D-DEP-08), the creation
// timestamp under the declaration generation (D-PRL-02), deletion with
// the pool finalizer (D-DEP-13), also of a whole namespace, the in-place
// withdrawal and re-declaration when the routing key label goes and comes
// back (D-DEP-03), and the watches and caches that requeue an endpoint
// (D-DEP-14).
package integration

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-logr/logr"
	"github.com/go-logr/logr/testr"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"k8s.io/apimachinery/pkg/api/meta"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/serializer"
	"k8s.io/client-go/rest"
	"k8s.io/utils/ptr"
	"sigs.k8s.io/controller-runtime/pkg/builder"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/envtest"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	discoveryv1 "k8s.io/api/discovery/v1"
	networkingv1 "k8s.io/api/networking/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	ctrl "sigs.k8s.io/controller-runtime"

	pylonv1alpha1 "github.com/NVIDIA/nvcf/src/compute-plane-services/pylon-operator/api/v1alpha1"
	"github.com/NVIDIA/nvcf/src/compute-plane-services/pylon-operator/internal/config"
	"github.com/NVIDIA/nvcf/src/compute-plane-services/pylon-operator/internal/controller"
	"github.com/NVIDIA/nvcf/src/compute-plane-services/pylon-operator/internal/gpu"
	"github.com/NVIDIA/nvcf/src/compute-plane-services/pylon-operator/internal/l2"
	"github.com/NVIDIA/nvcf/src/compute-plane-services/pylon-operator/internal/membership"
	"github.com/NVIDIA/nvcf/src/compute-plane-services/pylon-operator/internal/metrics"
	"github.com/NVIDIA/nvcf/src/compute-plane-services/pylon-operator/internal/prober"
	"github.com/NVIDIA/nvcf/src/compute-plane-services/pylon-operator/internal/transport"
)

const (
	testModel      = "meta/llama-3.1-8b-instruct"
	testHealthPath = "/v1/health/ready"
	testCA         = "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n"
	waitTimeout    = 30 * time.Second
	pollInterval   = 100 * time.Millisecond
)

var (
	restConfig *rest.Config
	scheme     *runtime.Scheme
	k8sClient  client.Client
)

func TestMain(m *testing.M) {
	os.Exit(run(m))
}

func run(m *testing.M) int {
	if os.Getenv("KUBEBUILDER_ASSETS") == "" {
		return m.Run()
	}
	ctrl.SetLogger(logr.Discard())

	env := &envtest.Environment{
		CRDDirectoryPaths:     []string{filepath.Join("..", "..", "config", "crd", "bases")},
		ErrorIfCRDPathMissing: true,
	}
	cfg, err := env.Start()
	if err != nil {
		fmt.Fprintf(os.Stderr, "starting envtest: %v\n", err)
		return 1
	}
	defer func() {
		if err := env.Stop(); err != nil {
			fmt.Fprintf(os.Stderr, "stopping envtest: %v\n", err)
		}
	}()

	s, err := controller.NewScheme()
	if err != nil {
		fmt.Fprintf(os.Stderr, "building scheme: %v\n", err)
		return 1
	}
	c, err := client.New(cfg, client.Options{Scheme: s})
	if err != nil {
		fmt.Fprintf(os.Stderr, "building client: %v\n", err)
		return 1
	}
	restConfig, scheme, k8sClient = cfg, s, c
	return m.Run()
}

func requireEnv(t *testing.T) {
	t.Helper()
	if k8sClient == nil {
		t.Skip("KUBEBUILDER_ASSETS is not set; skipping the envtest suite")
	}
}

// createNamespace creates a namespace, with the routing key label when
// routingKey is not empty.
func createNamespace(t *testing.T, routingKey string) *corev1.Namespace {
	t.Helper()
	ns := &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{GenerateName: "pylon-"}}
	if routingKey != "" {
		ns.Labels = map[string]string{l2.RoutingKeyLabel: routingKey}
	}
	require.NoError(t, k8sClient.Create(context.Background(), ns))
	return ns
}

func newEndpoint(namespace, name string) *pylonv1alpha1.InferenceEndpoint {
	return &pylonv1alpha1.InferenceEndpoint{
		ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: namespace},
		Spec: pylonv1alpha1.InferenceEndpointSpec{
			ModelName:          testModel,
			InferenceAPIFormat: pylonv1alpha1.InferenceAPIFormat{Type: pylonv1alpha1.InferenceAPIFormatChat},
			Service:            pylonv1alpha1.ServiceReference{Name: "llama-nim", Port: 8000},
			Health:             pylonv1alpha1.HealthCheck{Path: testHealthPath},
		},
	}
}

func TestCRDValidation(t *testing.T) {
	requireEnv(t)
	ctx := context.Background()
	ns := createNamespace(t, "").Name

	valid := newEndpoint(ns, "valid")
	valid.Spec.MaxEngineConcurrency = ptr.To[int32](8)
	valid.Spec.GPU = &pylonv1alpha1.GPUSpec{Product: "NVIDIA-GB10"}
	valid.Spec.L2 = &pylonv1alpha1.L2Spec{Features: []string{"kv_aware_selection", "from_the_future"}, Weight: ptr.To[int32](0), SessionHeader: "x-session-id"}
	require.NoError(t, k8sClient.Create(ctx, valid))

	tests := []struct {
		name   string
		mutate func(*pylonv1alpha1.InferenceEndpoint)
		field  string
	}{
		{name: "empty model name", mutate: func(e *pylonv1alpha1.InferenceEndpoint) { e.Spec.ModelName = "" }, field: "spec.modelName"},
		{name: "unknown API format", mutate: func(e *pylonv1alpha1.InferenceEndpoint) { e.Spec.InferenceAPIFormat.Type = "completions" }, field: "spec.inferenceAPIFormat.type"},
		{name: "empty service name", mutate: func(e *pylonv1alpha1.InferenceEndpoint) { e.Spec.Service.Name = "" }, field: "spec.service.name"},
		{name: "port zero", mutate: func(e *pylonv1alpha1.InferenceEndpoint) { e.Spec.Service.Port = 0 }, field: "spec.service.port"},
		{name: "port too large", mutate: func(e *pylonv1alpha1.InferenceEndpoint) { e.Spec.Service.Port = 65536 }, field: "spec.service.port"},
		{name: "relative health path", mutate: func(e *pylonv1alpha1.InferenceEndpoint) { e.Spec.Health.Path = "health" }, field: "spec.health.path"},
		{name: "empty health path", mutate: func(e *pylonv1alpha1.InferenceEndpoint) { e.Spec.Health.Path = "" }, field: "spec.health.path"},
		{name: "zero concurrency", mutate: func(e *pylonv1alpha1.InferenceEndpoint) { e.Spec.MaxEngineConcurrency = ptr.To[int32](0) }, field: "spec.maxEngineConcurrency"},
		// D-DEP-08 (SRD MDL-12): the owner's L2 tuning.
		{name: "weight above 100", mutate: func(e *pylonv1alpha1.InferenceEndpoint) {
			e.Spec.L2 = &pylonv1alpha1.L2Spec{Weight: ptr.To[int32](101)}
		}, field: "spec.l2.weight"},
		{name: "negative weight", mutate: func(e *pylonv1alpha1.InferenceEndpoint) {
			e.Spec.L2 = &pylonv1alpha1.L2Spec{Weight: ptr.To[int32](-1)}
		}, field: "spec.l2.weight"},
		{name: "feature name shape", mutate: func(e *pylonv1alpha1.InferenceEndpoint) {
			e.Spec.L2 = &pylonv1alpha1.L2Spec{Features: []string{"KV-Aware"}}
		}, field: "spec.l2.features[0]"},
		{name: "duplicate feature", mutate: func(e *pylonv1alpha1.InferenceEndpoint) {
			e.Spec.L2 = &pylonv1alpha1.L2Spec{Features: []string{"kv_aware_selection", "kv_aware_selection"}}
		}, field: "spec.l2.features[1]"},
		// D-PXY-08 (SRD PXY-14): the session header is a header name.
		{name: "session header with a space", mutate: func(e *pylonv1alpha1.InferenceEndpoint) {
			e.Spec.L2 = &pylonv1alpha1.L2Spec{SessionHeader: "x session"}
		}, field: "spec.l2.sessionHeader"},
		{name: "session header with a colon", mutate: func(e *pylonv1alpha1.InferenceEndpoint) {
			e.Spec.L2 = &pylonv1alpha1.L2Spec{SessionHeader: "x:session"}
		}, field: "spec.l2.sessionHeader"},
		{name: "session header too long", mutate: func(e *pylonv1alpha1.InferenceEndpoint) {
			e.Spec.L2 = &pylonv1alpha1.L2Spec{SessionHeader: strings.Repeat("a", 129)}
		}, field: "spec.l2.sessionHeader"},
		{name: "too many features", mutate: func(e *pylonv1alpha1.InferenceEndpoint) {
			var many []string
			for i := range 17 {
				many = append(many, fmt.Sprintf("f%d", i))
			}
			e.Spec.L2 = &pylonv1alpha1.L2Spec{Features: many}
		}, field: "spec.l2.features"},
	}
	for i, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ep := newEndpoint(ns, fmt.Sprintf("invalid-%d", i))
			tt.mutate(ep)
			err := k8sClient.Create(ctx, ep)
			require.Error(t, err)
			assert.True(t, apierrors.IsInvalid(err), err.Error())
			assert.Contains(t, err.Error(), tt.field)
		})
	}

	t.Run("status enum", func(t *testing.T) {
		ep := &pylonv1alpha1.InferenceEndpoint{}
		require.NoError(t, k8sClient.Get(ctx, client.ObjectKeyFromObject(valid), ep))
		patch := client.MergeFrom(ep.DeepCopy())
		ep.Status.GPU = &pylonv1alpha1.GPUStatus{Source: "Guessed"}
		err := k8sClient.Status().Patch(ctx, ep, patch)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "status.gpu.source")
	})
}

// D-DEP-08 (SRD MDL-13): the owner cannot set an operator-owned field. The
// schema has no field for the routing key, generation, desired state,
// backend kind, identity, token, seed or CA: strict field validation (the
// kubectl default) refuses them, and a lenient client's are pruned.
func TestOwnerCannotSetOperatorOwnedFields(t *testing.T) {
	requireEnv(t)
	ctx := context.Background()
	ns := createNamespace(t, "tenant-a").Name
	owned := map[string]any{
		"routingKey": "tenant-b", "routing_key": "tenant-b", "generation": int64(99), "desiredState": "draining",
		"backendKind": "dynamo", "serviceAccount": "other", "tokenFile": "/x", "discoverySeed": "https://elsewhere:443",
		"caConfigMap": "other",
	}
	manifest := func(name string) *unstructured.Unstructured {
		l2Section := map[string]any{"features": []any{"kv_aware_selection"}, "weight": int64(10)}
		for k, v := range owned {
			l2Section[k] = v
		}
		u := &unstructured.Unstructured{Object: map[string]any{
			"apiVersion": "pylon.nvidia.com/v1alpha1",
			"kind":       "InferenceEndpoint",
			"metadata":   map[string]any{"name": name, "namespace": ns},
			"spec": map[string]any{
				"modelName":          testModel,
				"inferenceAPIFormat": map[string]any{"type": "chat"},
				"service":            map[string]any{"name": "llama-nim", "port": int64(8000)},
				"health":             map[string]any{"path": testHealthPath},
				"l2":                 l2Section,
				"serviceAccountName": "someone-else",
			},
		}}
		return u
	}

	err := k8sClient.Create(ctx, manifest("strict"), client.FieldValidation(metav1.FieldValidationStrict))
	require.Error(t, err)
	assert.Contains(t, err.Error(), "unknown field")
	for _, field := range []string{"spec.l2.routingKey", "spec.l2.generation", "spec.l2.desiredState", "spec.serviceAccountName"} {
		assert.Contains(t, err.Error(), field)
	}

	lenient := manifest("lenient")
	require.NoError(t, k8sClient.Create(ctx, lenient, client.FieldValidation(metav1.FieldValidationIgnore)))
	stored := &pylonv1alpha1.InferenceEndpoint{}
	require.NoError(t, k8sClient.Get(ctx, client.ObjectKey{Namespace: ns, Name: "lenient"}, stored))
	assert.Equal(t, &pylonv1alpha1.L2Spec{Features: []string{"kv_aware_selection"}, Weight: ptr.To[int32](10)}, stored.Spec.L2)
	raw := &unstructured.Unstructured{}
	raw.SetGroupVersionKind(pylonv1alpha1.GroupVersion.WithKind("InferenceEndpoint"))
	require.NoError(t, k8sClient.Get(ctx, client.ObjectKey{Namespace: ns, Name: "lenient"}, raw))
	l2Stored, _, _ := unstructured.NestedMap(raw.Object, "spec", "l2")
	for k := range owned {
		assert.NotContains(t, l2Stored, k, "pruned")
	}
	_, found, _ := unstructured.NestedString(raw.Object, "spec", "serviceAccountName")
	assert.False(t, found, "pruned")
}

func TestStatusSubresourceAndPrinterColumns(t *testing.T) {
	requireEnv(t)
	ctx := context.Background()
	ns := createNamespace(t, "").Name

	ep := newEndpoint(ns, "llama")
	require.NoError(t, k8sClient.Create(ctx, ep))
	assert.Equal(t, int64(1), ep.Generation)

	// A spec change through the main resource ignores status.
	ep.Status.ObservedGeneration = 42
	ep.Spec.Health.Path = "/health"
	require.NoError(t, k8sClient.Update(ctx, ep))
	assert.Equal(t, int64(2), ep.Generation)
	assert.Zero(t, ep.Status.ObservedGeneration)

	patch := client.MergeFrom(ep.DeepCopy())
	now := metav1.NewTime(time.Now().Truncate(time.Second))
	ep.Status = pylonv1alpha1.InferenceEndpointStatus{
		ObservedGeneration: 2,
		Conditions: []metav1.Condition{
			{Type: "Ready", Status: metav1.ConditionTrue, Reason: "HealthProbeSucceeded", Message: "ok", LastTransitionTime: now, ObservedGeneration: 2},
			{Type: "L2Accepted", Status: metav1.ConditionTrue, Reason: "Accepted", Message: "rendered", LastTransitionTime: now, ObservedGeneration: 2},
			{Type: "L2Routable", Status: metav1.ConditionTrue, Reason: "Member", Message: "member", LastTransitionTime: now, ObservedGeneration: 2},
			{Type: "L2Coverage", Status: metav1.ConditionFalse, Reason: "Partial", Message: "partial", LastTransitionTime: now, ObservedGeneration: 2},
		},
		GPU: &pylonv1alpha1.GPUStatus{Product: "NVIDIA-GB10", Source: pylonv1alpha1.GPUSourceNodeLabels, NodeProducts: []string{"NVIDIA-GB10"}},
		L2: &pylonv1alpha1.L2Status{
			PoolID:     "spark-berlin/" + ns + "/pylon-llama",
			RoutingKey: "tenant-a",
			Generation: 1796342400000,
			Features:   []string{"kv_aware_selection"},
			Stargates:  2,
			Replicas:   []pylonv1alpha1.L2ReplicaStatus{{Pod: "pylon-llama-0", MemberOf: 2, Stargates: 3}},
		},
	}
	want := ep.Status.DeepCopy()
	require.NoError(t, k8sClient.Status().Patch(ctx, ep, patch))

	got := &pylonv1alpha1.InferenceEndpoint{}
	require.NoError(t, k8sClient.Get(ctx, client.ObjectKeyFromObject(ep), got))
	assert.Equal(t, int64(2), got.Generation, "a status patch does not bump generation")
	assert.Equal(t, "/health", got.Spec.Health.Path)
	assert.Equal(t, *want, got.Status)

	table := getTable(t, ns)
	var columns []string
	for _, c := range table.ColumnDefinitions {
		columns = append(columns, c.Name)
	}
	assert.Equal(t, []string{"Name", "Model", "GPU", "Ready", "Routable", "Stargates", "Age"}, columns)
	require.Len(t, table.Rows, 1)
	cells := table.Rows[0].Cells
	require.Len(t, cells, 7)
	assert.Equal(t, "llama", cells[0])
	assert.Equal(t, testModel, cells[1])
	assert.Equal(t, "NVIDIA-GB10", cells[2])
	assert.Equal(t, "True", cells[3])
	assert.Equal(t, "True", cells[4])
	assert.EqualValues(t, 2, cells[5])
}

// getTable lists InferenceEndpoints in namespace as a server-side Table, the
// representation kubectl get prints.
func getTable(t *testing.T, namespace string) *metav1.Table {
	t.Helper()
	cfg := rest.CopyConfig(restConfig)
	cfg.GroupVersion = &pylonv1alpha1.GroupVersion
	cfg.APIPath = "/apis"
	cfg.NegotiatedSerializer = serializer.NewCodecFactory(scheme).WithoutConversion()
	rc, err := rest.RESTClientFor(cfg)
	require.NoError(t, err)
	body, err := rc.Get().Namespace(namespace).Resource("inferenceendpoints").
		SetHeader("Accept", "application/json;as=Table;v=v1;g=meta.k8s.io").
		DoRaw(context.Background())
	require.NoError(t, err)
	table := &metav1.Table{}
	require.NoError(t, json.Unmarshal(body, table))
	return table
}

// setupRecorder is a step that records that the reconciler handed it the
// controller builder.
type setupRecorder struct {
	called atomic.Bool
}

func (s *setupRecorder) Name() string { return "setup-recorder" }

func (s *setupRecorder) Run(context.Context, *controller.ReconcileContext) error { return nil }

func (s *setupRecorder) SetupWithManager(_ context.Context, _ ctrl.Manager, b *builder.Builder) error {
	if b == nil {
		return fmt.Errorf("no builder")
	}
	s.called.Store(true)
	return nil
}

// pylonMetrics serves one relay exposition for every relay pod, or 503 while
// failing.
type pylonMetrics struct {
	*httptest.Server
	body    atomic.Pointer[string]
	failing atomic.Bool
}

func (p *pylonMetrics) set(body string) { p.body.Store(&body) }

// newPylonMetrics serves body for every relay pod, or 503 while failing.
func newPylonMetrics(t *testing.T, body string) *pylonMetrics {
	t.Helper()
	pylon := &pylonMetrics{}
	pylon.set(body)
	pylon.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if pylon.failing.Load() {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		_, _ = fmt.Fprint(w, *pylon.body.Load())
	}))
	t.Cleanup(pylon.Close)
	return pylon
}

// newBackend serves the health path and the endpoint's model.
func newBackend(t *testing.T) *httptest.Server {
	t.Helper()
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case testHealthPath:
		case prober.ModelsPath:
			_, _ = fmt.Fprintf(w, `{"object":"list","data":[{"id":%q}]}`, testModel)
		}
	}))
	t.Cleanup(backend.Close)
	return backend
}

// testConfig is the operator's configuration for a test that watches ns.
func testConfig(ns, operatorNS string) config.Config {
	return config.Config{
		ClusterID:                              "spark-berlin",
		PylonImage:                             "nvcr.io/nvidia/pylon:0.16.0",
		OperatorNamespace:                      operatorNS,
		WatchNamespaces:                        []string{ns},
		TransportReplicas:                      1,
		ProbeInterval:                          time.Hour,
		ScrapeInterval:                         time.Second,
		MaxConcurrentReconciles:                config.DefaultMaxConcurrentReconciles,
		TransportTerminationGracePeriodSeconds: config.DefaultTransportTerminationGracePeriodSeconds,
		MetricsBindAddress:                     "0",
		HealthProbeBindAddress:                 "0",
		L2: config.L2Config{
			DiscoverySeed:         "https://stargate.l2.example:443",
			CAConfigMap:           "l2-ca",
			FeedCAConfigMap:       "l2-ca",
			FeedNetworkPolicy:     true,
			ProductionConfigCheck: true,
			InputTPSCapacity:      config.DefaultInputTPSCapacity,
			AllowedFeatures:       []string{l2.FeatureKVAwareSelection},
			RemovalTimeout:        time.Minute,
		},
	}
}

// createFeedSecrets creates the feed certificate Secrets the platform
// provides (D-PXY-15), one per endpoint name, with no content: the operator
// reads their metadata only.
func createFeedSecrets(t *testing.T, namespace string, names ...string) {
	t.Helper()
	for _, name := range names {
		secret := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: "pylon-" + name + "-l2-feed-tls", Namespace: namespace}}
		require.NoError(t, k8sClient.Create(context.Background(), secret))
	}
}

// createCASource creates the L2 CA ConfigMap in the operator namespace.
func createCASource(t *testing.T, operatorNS string) *corev1.ConfigMap {
	t.Helper()
	source := &corev1.ConfigMap{
		ObjectMeta: metav1.ObjectMeta{Name: "l2-ca", Namespace: operatorNS},
		Data:       map[string]string{transport.CAKey: testCA},
	}
	require.NoError(t, k8sClient.Create(context.Background(), source))
	return source
}

// startOperator runs the operator's controller with cfg in a manager of its
// own until the test ends, wired as the binary wires it: membership reads run
// in a background membership.Poller, which the membership step adds to the
// manager. The prober reaches backendURL and the observer reaches pylonURL
// for every relay pod.
func startOperator(ctx context.Context, t *testing.T, cfg config.Config, backendURL, pylonURL string, extra ...controller.Step) {
	t.Helper()
	require.NoError(t, cfg.Validate())
	opts := cfg.ManagerOptions(scheme)
	opts.Logger = testr.New(t)
	// Each test runs a manager of its own in this process.
	opts.Controller.SkipNameValidation = ptr.To(true)
	mgr, err := ctrl.NewManager(restConfig, opts)
	require.NoError(t, err)

	m := metrics.New()
	require.NoError(t, m.Register(prometheus.NewRegistry()))
	p := prober.New(m)
	p.BaseURL = func(*pylonv1alpha1.InferenceEndpoint) string { return backendURL }
	o := membership.New(mgr.GetClient(), m)
	o.MetricsURL = func(*corev1.Pod) string { return pylonURL + membership.MetricsPath }
	poller := membership.NewPoller(o)
	tr := transport.New(mgr.GetClient(), cfg)
	tr.APIReader = mgr.GetAPIReader()
	steps := append(controller.DefaultSteps(mgr.GetClient(), p, &gpu.Resolver{Reader: mgr.GetClient()}, tr, poller), extra...)
	r := controller.NewReconciler(controller.Options{
		Client:     mgr.GetClient(),
		Recorder:   mgr.GetEventRecorderFor("pylon-operator"),
		Config:     cfg,
		Metrics:    m,
		Steps:      steps,
		Transport:  tr,
		Membership: poller,
	})
	require.NoError(t, r.SetupWithManager(ctx, mgr))

	ctx, cancel := context.WithCancel(ctx)
	done := make(chan error, 1)
	go func() { done <- mgr.Start(ctx) }()
	t.Cleanup(func() {
		cancel()
		require.NoError(t, <-done)
	})
}

// D-DEP-09, D-DEP-11, D-DEP-12, D-DEP-13, D-DEP-14, D-PRL-02: the operator
// against a real API server, through its watches and caches.
func TestControllerReconcilesThroughWatches(t *testing.T) {
	requireEnv(t)
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	nsObj := createNamespace(t, "tenant-a")
	ns := nsObj.Name
	otherNS := createNamespace(t, "tenant-a").Name
	operatorNS := createNamespace(t, "").Name

	source := createCASource(t, operatorNS)
	createFeedSecrets(t, ns, "llama")
	backend := newBackend(t)
	pylon := newPylonMetrics(t, "")
	extra := &setupRecorder{}
	startOperator(ctx, t, testConfig(ns, operatorNS), backend.URL, pylon.URL, extra)
	assert.True(t, extra.called.Load(), "ManagerSetup steps are set up with the controller")

	node := &corev1.Node{ObjectMeta: metav1.ObjectMeta{
		GenerateName: "spark-",
		Labels:       map[string]string{gpu.ProductLabel: "NVIDIA-GB10"},
	}}
	require.NoError(t, k8sClient.Create(ctx, node))
	t.Cleanup(func() { _ = k8sClient.Delete(context.Background(), node) })

	svc := &corev1.Service{
		ObjectMeta: metav1.ObjectMeta{Name: "llama-nim", Namespace: ns},
		Spec: corev1.ServiceSpec{
			Selector: map[string]string{"app": "llama"},
			Ports:    []corev1.ServicePort{{Name: "http", Port: 8000}},
		},
	}
	require.NoError(t, k8sClient.Create(ctx, svc))
	slice := &discoveryv1.EndpointSlice{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "llama-nim-abc",
			Namespace: ns,
			Labels:    map[string]string{discoveryv1.LabelServiceName: "llama-nim"},
		},
		AddressType: discoveryv1.AddressTypeIPv4,
		Ports:       []discoveryv1.EndpointPort{{Name: ptr.To("http"), Port: ptr.To[int32](8000)}},
		Endpoints: []discoveryv1.Endpoint{{
			Addresses:  []string{"10.0.0.1"},
			Conditions: discoveryv1.EndpointConditions{Ready: ptr.To(true)},
			NodeName:   ptr.To(node.Name),
		}},
	}
	require.NoError(t, k8sClient.Create(ctx, slice))

	ep := newEndpoint(ns, "llama")
	ep.Spec.L2 = &pylonv1alpha1.L2Spec{Features: []string{l2.FeatureKVAwareSelection, l2.FeatureTokenInput}}
	require.NoError(t, k8sClient.Create(ctx, ep))
	unwatched := newEndpoint(otherNS, "llama")
	require.NoError(t, k8sClient.Create(ctx, unwatched))

	// D-DEP-03 (SRD MDL-01), D-PRL-02 (SRD PRL-02): the first declaration
	// takes the current time in Unix milliseconds, never below the creation
	// time the API server set.
	created := ep.CreationTimestamp.UnixMilli()
	require.Positive(t, created)
	var generation int64
	// D-DEP-12 (SRD MDL-16, OBS-11): no transport pod runs yet, but right
	// after the first declaration both read Pending, without a Warning.
	waitFor(t, ep, "accepted, Ready True with the node's GPU, transport pods starting", func(c *assert.CollectT, got *pylonv1alpha1.InferenceEndpoint) {
		assertCondition(c, got, pylonv1alpha1.ConditionReady, metav1.ConditionTrue, string(pylonv1alpha1.ReadyReasonHealthProbeSucceeded))
		assertCondition(c, got, pylonv1alpha1.ConditionL2Accepted, metav1.ConditionTrue, string(pylonv1alpha1.L2AcceptedReasonFeaturesDropped))
		assertCondition(c, got, pylonv1alpha1.ConditionL2Routable, metav1.ConditionUnknown, string(pylonv1alpha1.L2RoutableReasonPending))
		assertCondition(c, got, pylonv1alpha1.ConditionL2Coverage, metav1.ConditionUnknown, string(pylonv1alpha1.L2CoverageReasonPending))
		assert.Equal(c, got.Generation, got.Status.ObservedGeneration)
		assert.Contains(c, got.Finalizers, l2.Finalizer)
		if assert.NotNil(c, got.Status.GPU) {
			assert.Equal(c, "NVIDIA-GB10", got.Status.GPU.Product)
		}
		if assert.NotNil(c, got.Status.L2) {
			assert.Equal(c, "spark-berlin/"+ns+"/pylon-llama", got.Status.L2.PoolID)
			assert.GreaterOrEqual(c, got.Status.L2.Generation, created)
			assert.Equal(c, []string{l2.FeatureKVAwareSelection}, got.Status.L2.Features)
			generation = got.Status.L2.Generation
		}
	})
	require.NoError(t, k8sClient.Get(ctx, client.ObjectKeyFromObject(ep), ep))
	assert.Contains(t, meta.FindStatusCondition(ep.Status.Conditions, string(pylonv1alpha1.ConditionL2Accepted)).Message,
		"token_input (not supported by backend kind openai_http)")

	// The API server accepted every rendered object, each owned by the
	// endpoint and labelled for the operator's caches: the Pylons' and the
	// relay's Deployments and ServiceAccounts, the declaration, the Pylon
	// Service that is the relay's roster, the relay's Role and RoleBinding,
	// and the feed's NetworkPolicy (D-PXY-15). The ClusterRoleBinding has no
	// owner reference, and says whose it is.
	deployKey := client.ObjectKey{Namespace: ns, Name: "pylon-llama"}
	relayKey := client.ObjectKey{Namespace: ns, Name: "pylon-llama-l2-relay"}
	deploy := &appsv1.Deployment{}
	require.NoError(t, k8sClient.Get(ctx, deployKey, deploy))
	relayDeploy := &appsv1.Deployment{}
	require.NoError(t, k8sClient.Get(ctx, relayKey, relayDeploy))
	sa := &corev1.ServiceAccount{}
	require.NoError(t, k8sClient.Get(ctx, deployKey, sa))
	relaySA := &corev1.ServiceAccount{}
	require.NoError(t, k8sClient.Get(ctx, relayKey, relaySA))
	decl := &corev1.ConfigMap{}
	declKey := client.ObjectKey{Namespace: ns, Name: "pylon-llama-l2"}
	require.NoError(t, k8sClient.Get(ctx, declKey, decl))
	pylonService := &corev1.Service{}
	require.NoError(t, k8sClient.Get(ctx, deployKey, pylonService))
	relayRole := &rbacv1.Role{}
	require.NoError(t, k8sClient.Get(ctx, relayKey, relayRole))
	relayBinding := &rbacv1.RoleBinding{}
	require.NoError(t, k8sClient.Get(ctx, relayKey, relayBinding))
	feedPolicy := &networkingv1.NetworkPolicy{}
	require.NoError(t, k8sClient.Get(ctx, client.ObjectKey{Namespace: ns, Name: "pylon-llama-l2-feed"}, feedPolicy))
	for _, obj := range []client.Object{deploy, relayDeploy, sa, relaySA, decl, pylonService, relayRole, relayBinding, feedPolicy} {
		assert.True(t, metav1.IsControlledBy(obj, ep), "%T", obj)
		assert.Equal(t, "pylon-operator", obj.GetLabels()["app.kubernetes.io/managed-by"], "%T", obj)
	}
	assert.Equal(t, int32(2), ptr.Deref(relayDeploy.Spec.Replicas, 0))
	assert.Equal(t, []string{"pylon-relay"}, relayDeploy.Spec.Template.Spec.Containers[0].Command)
	require.Len(t, pylonService.Spec.Ports, 1)
	assert.Equal(t, int32(4434), pylonService.Spec.Ports[0].Port)
	assert.Equal(t, corev1.ProtocolUDP, pylonService.Spec.Ports[0].Protocol)
	feedBinding := &rbacv1.ClusterRoleBinding{}
	require.NoError(t, k8sClient.Get(ctx, client.ObjectKey{Name: transport.FeedClusterRoleBindingName(ep)}, feedBinding))
	assert.Empty(t, feedBinding.OwnerReferences)
	assert.Equal(t, "system:auth-delegator", feedBinding.RoleRef.Name)
	assert.Equal(t, []rbacv1.Subject{{Kind: "ServiceAccount", Name: "pylon-llama", Namespace: ns}}, feedBinding.Subjects)
	assert.Equal(t, string(ep.UID), feedBinding.Annotations["l2.nvidia.com/owner-uid"])
	assert.Equal(t, ns, feedBinding.Annotations["l2.nvidia.com/owner-namespace"])
	assert.Equal(t, "llama", feedBinding.Annotations["l2.nvidia.com/owner-name"])
	assert.Equal(t, fmt.Sprintf(`{"backend_kind":"openai_http","features":["kv_aware_selection"],"routing_key":"tenant-a",`+
		`"models":[{"name":"meta/llama-3.1-8b-instruct"}],"generation":%d}`+"\n", generation),
		decl.Data[l2.DeclarationKey])
	assert.Equal(t, "pylon-llama", deploy.Spec.Template.Spec.ServiceAccountName)
	templateHash := deploy.Spec.Template.Annotations[transport.SpecHashAnnotation]
	assert.NotEmpty(t, templateHash)
	caCopy := &corev1.ConfigMap{}
	require.NoError(t, k8sClient.Get(ctx, client.ObjectKey{Namespace: ns, Name: "l2-ca"}, caCopy))
	assert.Equal(t, testCA, caCopy.Data[transport.CAKey])

	// A running relay pod reaches the observer through the Pod and
	// ReplicaSet caches, which hold only objects with the managed-by label,
	// and the scrape interval requeue. Only a pod of a ReplicaSet of the
	// endpoint's Deployment counts: a pod that carries every label but has
	// no such owner is ignored, although it reports membership too.
	pylon.set(relayExposition(2, 0, 2))
	podLabels := transport.RelayPodLabels(ep)
	podLabels[config.ManagedByLabel] = config.ManagedBy
	rs := transportReplicaSet(t, relayDeploy, podLabels)
	impostor := runningPod(t, ns, "pylon-llama-impostor", podLabels, nil)
	pod := runningPod(t, ns, "pylon-llama-abc12", podLabels, rs)
	waitFor(t, ep, "routable and covering through the relay pod's metrics", func(c *assert.CollectT, got *pylonv1alpha1.InferenceEndpoint) {
		assertCondition(c, got, pylonv1alpha1.ConditionL2Routable, metav1.ConditionTrue, string(pylonv1alpha1.L2RoutableReasonMember))
		assertCondition(c, got, pylonv1alpha1.ConditionL2Coverage, metav1.ConditionTrue, string(pylonv1alpha1.L2CoverageReasonAllStargates))
		if assert.NotNil(c, got.Status.L2) {
			assert.Equal(c, int32(2), got.Status.L2.Stargates)
			assert.Equal(c, []pylonv1alpha1.L2ReplicaStatus{{Pod: pod.Name, MemberOf: 2, Stargates: 2}}, got.Status.L2.Replicas, "not %s", impostor.Name)
		}
	})

	// D-DEP-11 (SRD MDL-15): tuning reaches the declaration, not the pod
	// template.
	require.NoError(t, k8sClient.Get(ctx, client.ObjectKeyFromObject(ep), ep))
	tune := client.MergeFrom(ep.DeepCopy())
	ep.Spec.L2.Weight = ptr.To[int32](25)
	require.NoError(t, k8sClient.Patch(ctx, ep, tune))
	require.EventuallyWithT(t, func(c *assert.CollectT) {
		got := &corev1.ConfigMap{}
		if assert.NoError(c, k8sClient.Get(ctx, declKey, got)) {
			assert.Contains(c, got.Data[l2.DeclarationKey], `"weight":25,`)
		}
	}, waitTimeout, pollInterval, "the declaration follows spec.l2")
	require.NoError(t, k8sClient.Get(ctx, deployKey, deploy))
	assert.Equal(t, templateHash, deploy.Spec.Template.Annotations[transport.SpecHashAnnotation], "tuning does not roll the transport")

	// A routing key label change reaches the endpoint through the Namespace
	// watch.
	nsPatch := client.MergeFrom(nsObj.DeepCopy())
	nsObj.Labels[l2.RoutingKeyLabel] = "tenant-b"
	require.NoError(t, k8sClient.Patch(ctx, nsObj, nsPatch))
	require.EventuallyWithT(t, func(c *assert.CollectT) {
		got := &corev1.ConfigMap{}
		if assert.NoError(c, k8sClient.Get(ctx, declKey, got)) {
			assert.Contains(c, got.Data[l2.DeclarationKey], `"routing_key":"tenant-b"`)
		}
	}, waitTimeout, pollInterval, "the declaration follows the namespace label")

	// D-DEP-03 (SRD MDL-01), D-DEP-13 (SRD MDL-17, PRL-02): without the
	// label the pool is withdrawn in place. pool.json goes and the transport
	// keeps running while its pod is a member; the label restored before
	// the withdrawal finishes declares the pool again with a higher
	// generation, and so does a label restored after it, when the transport
	// was scaled to zero in between.
	setRoutingKey := func(key string) {
		t.Helper()
		require.NoError(t, k8sClient.Get(ctx, client.ObjectKeyFromObject(nsObj), nsObj))
		patch := client.MergeFrom(nsObj.DeepCopy())
		if key == "" {
			delete(nsObj.Labels, l2.RoutingKeyLabel)
		} else {
			nsObj.Labels[l2.RoutingKeyLabel] = key
		}
		require.NoError(t, k8sClient.Patch(ctx, nsObj, patch))
	}
	declared := func(c *assert.CollectT) (string, bool) {
		got := &corev1.ConfigMap{}
		if !assert.NoError(c, k8sClient.Get(ctx, declKey, got)) {
			return "", false
		}
		data, ok := got.Data[l2.DeclarationKey]
		return data, ok
	}
	replicas := func(c *assert.CollectT) int32 {
		got := &appsv1.Deployment{}
		if !assert.NoError(c, k8sClient.Get(ctx, deployKey, got)) {
			return -1
		}
		return ptr.Deref(got.Spec.Replicas, 1)
	}
	redeclared := func(above int64) int64 {
		t.Helper()
		var gen int64
		waitFor(t, ep, "declared again above the last generation", func(c *assert.CollectT, got *pylonv1alpha1.InferenceEndpoint) {
			assertCondition(c, got, pylonv1alpha1.ConditionL2Accepted, metav1.ConditionTrue, string(pylonv1alpha1.L2AcceptedReasonFeaturesDropped))
			if assert.NotNil(c, got.Status.L2) {
				assert.Greater(c, got.Status.L2.Generation, above)
				assert.Nil(c, got.Status.L2.WithdrawnAt)
				gen = got.Status.L2.Generation
			}
		})
		require.EventuallyWithT(t, func(c *assert.CollectT) {
			data, ok := declared(c)
			assert.True(c, ok)
			assert.Contains(c, data, fmt.Sprintf(`"generation":%d}`, gen))
			assert.Equal(c, int32(1), replicas(c))
		}, waitTimeout, pollInterval)
		return gen
	}
	setRoutingKey("")
	// D-DEP-12 (SRD MDL-16, OBS-11): NotAccepted from the refusal on, while
	// the pod is still a member.
	waitFor(t, ep, "withdrawn in place while the pod is a member", func(c *assert.CollectT, got *pylonv1alpha1.InferenceEndpoint) {
		assertCondition(c, got, pylonv1alpha1.ConditionL2Accepted, metav1.ConditionFalse, string(pylonv1alpha1.L2AcceptedReasonNoRoutingKey))
		assertCondition(c, got, pylonv1alpha1.ConditionL2Routable, metav1.ConditionFalse, string(pylonv1alpha1.L2RoutableReasonNotAccepted))
		assertCondition(c, got, pylonv1alpha1.ConditionL2Coverage, metav1.ConditionFalse, string(pylonv1alpha1.L2CoverageReasonNotRoutable))
		if assert.NotNil(c, got.Status.L2) {
			assert.NotNil(c, got.Status.L2.WithdrawnAt)
			assert.Equal(c, generation, got.Status.L2.Generation, "kept while withdrawn")
		}
	})
	require.EventuallyWithT(t, func(c *assert.CollectT) {
		_, ok := declared(c)
		assert.False(c, ok, "pool.json is removed")
	}, waitTimeout, pollInterval)
	assert.Never(t, func() bool {
		d := &appsv1.Deployment{}
		return k8sClient.Get(ctx, deployKey, d) == nil && ptr.Deref(d.Spec.Replicas, 1) == 0
	}, 2*time.Second, 200*time.Millisecond, "the transport keeps running while its pod is a member")
	setRoutingKey("tenant-b")
	second := redeclared(generation)

	setRoutingKey("")
	require.EventuallyWithT(t, func(c *assert.CollectT) {
		_, ok := declared(c)
		assert.False(c, ok, "pool.json is removed")
	}, waitTimeout, pollInterval)
	pylon.set(relayExposition(0, 0, 2))
	require.EventuallyWithT(t, func(c *assert.CollectT) {
		assert.Equal(c, int32(0), replicas(c), "scaled to zero once no pod is a member")
	}, waitTimeout, pollInterval)
	waitFor(t, ep, "withdrawn", func(c *assert.CollectT, got *pylonv1alpha1.InferenceEndpoint) {
		assertCondition(c, got, pylonv1alpha1.ConditionL2Routable, metav1.ConditionFalse, string(pylonv1alpha1.L2RoutableReasonNotAccepted))
	})
	// D-DEP-12 (SRD MDL-16, OBS-11): declared again, the pool is pending,
	// not unroutable, until a read shows a member: no Warning event.
	unroutableWarnings := func() int32 {
		var events corev1.EventList
		require.NoError(t, k8sClient.List(ctx, &events, client.InNamespace(ns)))
		var n int32
		for _, e := range events.Items {
			switch e.Reason {
			case "NotMember", "Pending", "NoReplicas", "NotRoutable":
				if e.InvolvedObject.Name == ep.Name && e.Type == corev1.EventTypeWarning {
					n += e.Count
				}
			}
		}
		return n
	}
	before := unroutableWarnings()
	setRoutingKey("tenant-b")
	waitFor(t, ep, "pending after the re-declaration", func(c *assert.CollectT, got *pylonv1alpha1.InferenceEndpoint) {
		assertCondition(c, got, pylonv1alpha1.ConditionL2Routable, metav1.ConditionUnknown, string(pylonv1alpha1.L2RoutableReasonPending))
		assertCondition(c, got, pylonv1alpha1.ConditionL2Coverage, metav1.ConditionUnknown, string(pylonv1alpha1.L2CoverageReasonPending))
	})
	last := redeclared(second)
	pylon.set(relayExposition(2, 0, 2))
	waitFor(t, ep, "routable again", func(c *assert.CollectT, got *pylonv1alpha1.InferenceEndpoint) {
		assertCondition(c, got, pylonv1alpha1.ConditionL2Routable, metav1.ConditionTrue, string(pylonv1alpha1.L2RoutableReasonMember))
	})
	assert.Equal(t, before, unroutableWarnings(), "no Warning between the re-declaration and the member")

	// A rotated CA reaches the copy through the ConfigMap watch.
	sourcePatch := client.MergeFrom(source.DeepCopy())
	source.Data[transport.CAKey] = "rotated"
	require.NoError(t, k8sClient.Patch(ctx, source, sourcePatch))
	require.EventuallyWithT(t, func(c *assert.CollectT) {
		got := &corev1.ConfigMap{}
		if assert.NoError(c, k8sClient.Get(ctx, client.ObjectKeyFromObject(caCopy), got)) {
			assert.Equal(c, "rotated", got.Data[transport.CAKey])
		}
	}, waitTimeout, pollInterval, "the copy follows the source")

	// A removed owned object is restored through the owner watch (the Service
	// here), and drift in the feed's ClusterRoleBinding, which has no owner,
	// through its owner labels.
	require.NoError(t, k8sClient.Delete(ctx, pylonService))
	require.EventuallyWithT(t, func(c *assert.CollectT) {
		assert.NoError(c, k8sClient.Get(ctx, deployKey, &corev1.Service{}))
	}, waitTimeout, pollInterval, "the Pylon Service is restored")
	require.NoError(t, k8sClient.Delete(ctx, feedBinding))
	require.EventuallyWithT(t, func(c *assert.CollectT) {
		assert.NoError(c, k8sClient.Get(ctx, client.ObjectKeyFromObject(feedBinding), &rbacv1.ClusterRoleBinding{}))
	}, waitTimeout, pollInterval, "the feed binding is restored")

	// A removed declaration is restored through the owner watch.
	require.NoError(t, k8sClient.Get(ctx, declKey, decl))
	declPatch := client.MergeFrom(decl.DeepCopy())
	decl.Data = map[string]string{l2.DeclarationKey: "{}"}
	require.NoError(t, k8sClient.Patch(ctx, decl, declPatch))
	require.EventuallyWithT(t, func(c *assert.CollectT) {
		got := &corev1.ConfigMap{}
		if assert.NoError(c, k8sClient.Get(ctx, declKey, got)) {
			assert.Contains(c, got.Data[l2.DeclarationKey], `"backend_kind":"openai_http"`)
		}
	}, waitTimeout, pollInterval, "drift is restored")

	// A node label change reaches the endpoint through the Node watch. The GPU
	// type lives in status only, so the transport keeps its pods.
	nodePatch := client.MergeFrom(node.DeepCopy())
	node.Labels[gpu.ProductLabel] = "NVIDIA-GB300"
	require.NoError(t, k8sClient.Patch(ctx, node, nodePatch))
	waitFor(t, ep, "GPU follows the node label", func(c *assert.CollectT, got *pylonv1alpha1.InferenceEndpoint) {
		if assert.NotNil(c, got.Status.GPU) {
			assert.Equal(c, "NVIDIA-GB300", got.Status.GPU.Product)
		}
	})
	require.NoError(t, k8sClient.Get(ctx, deployKey, deploy))
	assert.Equal(t, templateHash, deploy.Spec.Template.Annotations[transport.SpecHashAnnotation], "a GPU type change does not roll the transport")

	// An EndpointSlice change reaches it through the EndpointSlice watch;
	// the pool stays routable through a backend outage.
	slicePatch := client.MergeFrom(slice.DeepCopy())
	slice.Endpoints[0].Conditions.Ready = ptr.To(false)
	require.NoError(t, k8sClient.Patch(ctx, slice, slicePatch))
	waitFor(t, ep, "NoReadyEndpoints, still routable", func(c *assert.CollectT, got *pylonv1alpha1.InferenceEndpoint) {
		assertCondition(c, got, pylonv1alpha1.ConditionReady, metav1.ConditionFalse, string(pylonv1alpha1.ReadyReasonNoReadyEndpoints))
		assertCondition(c, got, pylonv1alpha1.ConditionL2Routable, metav1.ConditionTrue, string(pylonv1alpha1.L2RoutableReasonMember))
	})

	require.EventuallyWithT(t, func(c *assert.CollectT) {
		var events corev1.EventList
		if !assert.NoError(c, k8sClient.List(ctx, &events, client.InNamespace(ns))) {
			return
		}
		reasons := map[string]string{}
		for _, e := range events.Items {
			if e.InvolvedObject.Name == ep.Name {
				reasons[e.Reason] = e.Type
			}
		}
		assert.Equal(c, corev1.EventTypeNormal, reasons["HealthProbeSucceeded"])
		assert.Equal(c, corev1.EventTypeNormal, reasons[controller.EventReasonGPUProductChanged])
		assert.Equal(c, corev1.EventTypeNormal, reasons["FeaturesDropped"])
		assert.NotContains(c, reasons, "NoReplicas", "no Warning while the first pods start")
		assert.Equal(c, corev1.EventTypeNormal, reasons["Member"])
		assert.Equal(c, corev1.EventTypeWarning, reasons["NoReadyEndpoints"])
		assert.Equal(c, corev1.EventTypeNormal, reasons[controller.EventReasonPoolWithdrawing])
		assert.Equal(c, corev1.EventTypeNormal, reasons[controller.EventReasonPoolWithdrawn])
		assert.Equal(c, corev1.EventTypeNormal, reasons[controller.EventReasonPoolRedeclared])
	}, waitTimeout, pollInterval)

	// The endpoint outside --watch-namespaces is never reconciled.
	got := &pylonv1alpha1.InferenceEndpoint{}
	require.NoError(t, k8sClient.Get(ctx, client.ObjectKeyFromObject(unwatched), got))
	assert.Empty(t, got.Status.Conditions)
	assert.Empty(t, got.Finalizers)
	err := k8sClient.Get(ctx, client.ObjectKey{Namespace: otherNS, Name: "pylon-llama"}, &appsv1.Deployment{})
	assert.True(t, apierrors.IsNotFound(err), "no transport outside --watch-namespaces")

	// D-DEP-13 (SRD MDL-17, PRL-02): deletion removes pool.json and waits
	// for the relay pod to leave L2 before the finalizer goes; the feed's
	// ClusterRoleBinding stays until then.
	require.NoError(t, k8sClient.Delete(ctx, ep))
	require.EventuallyWithT(t, func(c *assert.CollectT) {
		got := &corev1.ConfigMap{}
		if assert.NoError(c, k8sClient.Get(ctx, declKey, got)) {
			assert.NotContains(c, got.Data, l2.DeclarationKey, "the key goes, the ConfigMap stays")
		}
	}, waitTimeout, pollInterval)
	waitFor(t, ep, "withdrawing while a pod is a member", func(c *assert.CollectT, got *pylonv1alpha1.InferenceEndpoint) {
		assertCondition(c, got, pylonv1alpha1.ConditionL2Accepted, metav1.ConditionFalse, string(pylonv1alpha1.L2AcceptedReasonWithdrawing))
		assert.Contains(c, got.Finalizers, l2.Finalizer)
	})
	// Unreadable metrics do not prove the pod left: the finalizer holds.
	pylon.failing.Store(true)
	assert.Never(t, func() bool {
		err := k8sClient.Get(ctx, client.ObjectKeyFromObject(ep), &pylonv1alpha1.InferenceEndpoint{})
		return apierrors.IsNotFound(err)
	}, 4*time.Second, 200*time.Millisecond, "held while the pod's metrics cannot be read")
	assert.NoError(t, k8sClient.Get(ctx, client.ObjectKeyFromObject(feedBinding), &rbacv1.ClusterRoleBinding{}), "the grant stays while the relay carries the withdrawal")
	pylon.set(relayExposition(0, 0, 1))
	pylon.failing.Store(false)
	require.EventuallyWithT(t, func(c *assert.CollectT) {
		err := k8sClient.Get(ctx, client.ObjectKeyFromObject(ep), &pylonv1alpha1.InferenceEndpoint{})
		assert.True(c, apierrors.IsNotFound(err), "released once no pod is a member: %v", err)
	}, waitTimeout, pollInterval)

	// D-PRL-02 (SRD PRL-02): a recreated endpoint has metadata.generation 1
	// again, but its first declaration takes the current time, above every
	// generation of the old pool. envtest runs no garbage collector, so its
	// part is played here.
	// The feed's ClusterRoleBinding is not garbage-collected by owner: the
	// finalizer flow deleted it before it released the finalizer.
	err = k8sClient.Get(ctx, client.ObjectKeyFromObject(feedBinding), &rbacv1.ClusterRoleBinding{})
	assert.True(t, apierrors.IsNotFound(err), "the finalizer flow deletes the feed binding: %v", err)
	for _, obj := range []client.Object{deploy, relayDeploy, rs, sa, relaySA, decl, pod, impostor, pylonService, relayRole, relayBinding, feedPolicy} {
		require.NoError(t, client.IgnoreNotFound(k8sClient.Delete(ctx, obj)))
	}
	again := newEndpoint(ns, "llama")
	require.NoError(t, k8sClient.Create(ctx, again))
	assert.Equal(t, int64(1), again.Generation)
	var recreated int64
	waitFor(t, again, "the recreated pool's declaration", func(c *assert.CollectT, got *pylonv1alpha1.InferenceEndpoint) {
		assertCondition(c, got, pylonv1alpha1.ConditionL2Accepted, metav1.ConditionTrue, string(pylonv1alpha1.L2AcceptedReasonAccepted))
		if assert.NotNil(c, got.Status.L2) {
			assert.Greater(c, got.Status.L2.Generation, last)
			recreated = got.Status.L2.Generation
		}
	})
	require.EventuallyWithT(t, func(c *assert.CollectT) {
		got := &corev1.ConfigMap{}
		if assert.NoError(c, k8sClient.Get(ctx, declKey, got)) {
			assert.Contains(c, got.Data[l2.DeclarationKey], fmt.Sprintf(`"generation":%d}`, recreated))
		}
	}, waitTimeout, pollInterval)
}

// D-DEP-14 (SRD MDL-18, SVC-04): endpoints of one namespace created together
// reconcile at once and race to create the namespace's L2 CA copy; none of
// them reports the copy as a conflict, and every one becomes its owner.
func TestEndpointsCreatedTogether(t *testing.T) {
	requireEnv(t)
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	ns := createNamespace(t, "tenant-a").Name
	operatorNS := createNamespace(t, "").Name
	createCASource(t, operatorNS)
	for i := range 6 {
		createFeedSecrets(t, ns, fmt.Sprintf("model-%d", i))
	}
	backend := newBackend(t)
	pylon := newPylonMetrics(t, "")
	startOperator(ctx, t, testConfig(ns, operatorNS), backend.URL, pylon.URL)

	const n = 6
	var created sync.WaitGroup
	for i := range n {
		created.Add(1)
		go func(i int) {
			defer created.Done()
			assert.NoError(t, k8sClient.Create(ctx, newEndpoint(ns, fmt.Sprintf("model-%d", i))))
		}(i)
	}
	created.Wait()
	for i := range n {
		waitFor(t, newEndpoint(ns, fmt.Sprintf("model-%d", i)), "accepted", func(c *assert.CollectT, got *pylonv1alpha1.InferenceEndpoint) {
			assertCondition(c, got, pylonv1alpha1.ConditionL2Accepted, metav1.ConditionTrue, string(pylonv1alpha1.L2AcceptedReasonAccepted))
		})
	}
	require.EventuallyWithT(t, func(c *assert.CollectT) {
		caCopy := &corev1.ConfigMap{}
		if assert.NoError(c, k8sClient.Get(ctx, client.ObjectKey{Namespace: ns, Name: "l2-ca"}, caCopy)) {
			assert.Len(c, caCopy.OwnerReferences, n)
		}
	}, waitTimeout, pollInterval, "every endpoint owns the copy")
	var events corev1.EventList
	require.NoError(t, k8sClient.List(ctx, &events, client.InNamespace(ns)))
	for _, e := range events.Items {
		assert.NotEqual(t, string(pylonv1alpha1.L2AcceptedReasonObjectConflict), e.Reason, "%s: %s", e.InvolvedObject.Name, e.Message)
	}
}

// relayExposition is the relay's exposition: member Stargate replicas count it
// a member, joining are still answering, and listed is the replica list's
// size (negative: no list, a single-replica seed).
func relayExposition(member, joining, listed int) string {
	body := fmt.Sprintf("l2_relay_stargate_replicas{refusal=\"\",state=\"member\"} %d\nl2_relay_stargate_replicas{refusal=\"\",state=\"joining\"} %d\n", member, joining)
	if listed >= 0 {
		body += fmt.Sprintf("l2_relay_discovery_listed_replicas %d\n", listed)
	}
	return body
}

// relayGauges is the relay's exposition with the refusal codes and the
// withdrawal gauges: one Stargate replica, a member or not with refusal, and
// the pool withdrawn for cause at generation (cause "" while announced).
func relayGauges(member bool, refusal, cause string, generation int64) string {
	var b strings.Builder
	if member {
		b.WriteString("l2_relay_stargate_replicas{refusal=\"\",state=\"member\"} 1\n")
	} else {
		fmt.Fprintf(&b, "l2_relay_stargate_replicas{refusal=%q,state=\"not_member\"} 1\n", refusal)
	}
	for _, c := range []string{"deleted", "refused", "undeclared"} {
		v := 0
		if c == cause {
			v = 1
		}
		fmt.Fprintf(&b, "l2_relay_withdrawn{cause=%q} %d\n", c, v)
	}
	fmt.Fprintf(&b, "l2_relay_withdrawn_generation %d\n", generation)
	return b.String()
}

// D-DEP-12 (SRD MDL-16, MDL-02, OBS-11), D-DEP-13 (SRD MDL-17, PRL-02): the
// operator against a relay with the refusal codes and the withdrawal gauges.
// A pod withdrawn because Stargate refused the declared generation is
// reported, with one event, and the generation is not raised; on deletion a
// pod withdrawn at another generation holds the finalizer, one withdrawn at
// the declared generation releases it, well before the bound.
func TestWithdrawalGauges(t *testing.T) {
	requireEnv(t)
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	ns := createNamespace(t, "tenant-a").Name
	operatorNS := createNamespace(t, "").Name
	createCASource(t, operatorNS)
	createFeedSecrets(t, ns, "llama")
	backend := newBackend(t)
	pylon := newPylonMetrics(t, relayGauges(true, "", "", 0))
	startOperator(ctx, t, testConfig(ns, operatorNS), backend.URL, pylon.URL)

	ep := newEndpoint(ns, "llama")
	require.NoError(t, k8sClient.Create(ctx, ep))
	deploy := &appsv1.Deployment{}
	require.EventuallyWithT(t, func(c *assert.CollectT) {
		assert.NoError(c, k8sClient.Get(ctx, client.ObjectKey{Namespace: ns, Name: "pylon-llama-l2-relay"}, deploy))
	}, waitTimeout, pollInterval, "the pool is rendered")
	podLabels := transport.RelayPodLabels(ep)
	podLabels[config.ManagedByLabel] = config.ManagedBy
	runningPod(t, ns, "pylon-llama-l2-relay-abc12", podLabels, transportReplicaSet(t, deploy, podLabels))
	var generation int64
	waitFor(t, ep, "routable", func(c *assert.CollectT, got *pylonv1alpha1.InferenceEndpoint) {
		assertCondition(c, got, pylonv1alpha1.ConditionL2Routable, metav1.ConditionTrue, string(pylonv1alpha1.L2RoutableReasonMember))
		if assert.NotNil(c, got.Status.L2) {
			generation = got.Status.L2.Generation
		}
	})
	require.Positive(t, generation)

	// Withdrawn at an earlier generation while declared: the pod has not
	// applied the declaration yet, which reads Pending for three minutes.
	pylon.set(relayGauges(false, "", "deleted", generation-1))
	waitFor(t, ep, "not applied yet: Pending", func(c *assert.CollectT, got *pylonv1alpha1.InferenceEndpoint) {
		assertCondition(c, got, pylonv1alpha1.ConditionL2Routable, metav1.ConditionUnknown, string(pylonv1alpha1.L2RoutableReasonPending))
		assertCondition(c, got, pylonv1alpha1.ConditionL2Coverage, metav1.ConditionUnknown, string(pylonv1alpha1.L2CoverageReasonPending))
	})

	// The replica-list seed refuses the pool's credential, so no Stargate
	// replica is listed: NotMember with not_authorized, and the seed's key
	// is no Stargate replica.
	pylon.set("l2_relay_stargate_replicas{refusal=\"not_authorized\",state=\"not_member\"} 1\n" +
		"l2_relay_discovery_listed_replicas 0\nl2_relay_withdrawn{cause=\"deleted\"} 0\nl2_relay_withdrawn_generation 0\n")
	waitFor(t, ep, "the seed's refusal", func(c *assert.CollectT, got *pylonv1alpha1.InferenceEndpoint) {
		assertCondition(c, got, pylonv1alpha1.ConditionL2Routable, metav1.ConditionFalse, string(pylonv1alpha1.L2RoutableReasonNotMember))
		if cond := meta.FindStatusCondition(got.Status.Conditions, string(pylonv1alpha1.ConditionL2Routable)); assert.NotNil(c, cond) {
			assert.Contains(c, cond.Message, "no Stargate replica is listed, so the replica-list seed refused the pool's credential")
		}
		assert.Zero(c, got.Status.L2.Stargates)
		assert.Equal(c, []pylonv1alpha1.L2ReplicaStatus{{Pod: "pylon-llama-l2-relay-abc12", Stargates: 1}}, got.Status.L2.Replicas)
	})

	// Refused as withdrawn at the declared generation: reported, not raised.
	pylon.set(relayGauges(false, "pool_withdrawn", "refused", generation))
	waitFor(t, ep, "PoolWithdrawnByStargate", func(c *assert.CollectT, got *pylonv1alpha1.InferenceEndpoint) {
		assertCondition(c, got, pylonv1alpha1.ConditionL2Routable, metav1.ConditionFalse, string(pylonv1alpha1.L2RoutableReasonPoolWithdrawnByStargate))
		assert.Contains(c, meta.FindStatusCondition(got.Status.Conditions, string(pylonv1alpha1.ConditionL2Accepted)).Message,
			"Stargate replicas refused 1 announcements: pool_withdrawn (1)")
		assert.Equal(c, generation, got.Status.L2.Generation, "not raised")
	})
	require.EventuallyWithT(t, func(c *assert.CollectT) {
		var events corev1.EventList
		if !assert.NoError(c, k8sClient.List(ctx, &events, client.InNamespace(ns))) {
			return
		}
		n := 0
		for _, e := range events.Items {
			if e.Reason == string(pylonv1alpha1.L2RoutableReasonPoolWithdrawnByStargate) {
				n += int(e.Count)
				assert.Equal(c, corev1.EventTypeWarning, e.Type)
			}
		}
		assert.Equal(c, 1, n, "one event")
	}, waitTimeout, pollInterval)

	// Deleted: a pod withdrawn at another generation holds the finalizer.
	pylon.set(relayGauges(false, "", "deleted", generation-1))
	require.NoError(t, k8sClient.Delete(ctx, ep))
	waitFor(t, ep, "withdrawing", func(c *assert.CollectT, got *pylonv1alpha1.InferenceEndpoint) {
		assertCondition(c, got, pylonv1alpha1.ConditionL2Accepted, metav1.ConditionFalse, string(pylonv1alpha1.L2AcceptedReasonWithdrawing))
		assert.Contains(c, meta.FindStatusCondition(got.Status.Conditions, string(pylonv1alpha1.ConditionL2Accepted)).Message,
			fmt.Sprintf("1 of 1 running relay pods have not left the pool withdrawn at generation %d", generation))
	})
	assert.Never(t, func() bool {
		return apierrors.IsNotFound(k8sClient.Get(ctx, client.ObjectKeyFromObject(ep), &pylonv1alpha1.InferenceEndpoint{}))
	}, 2*time.Second, 200*time.Millisecond, "held while the pod withdrew another generation")

	pylon.set(relayGauges(false, "", "deleted", generation))
	require.EventuallyWithT(t, func(c *assert.CollectT) {
		err := k8sClient.Get(ctx, client.ObjectKeyFromObject(ep), &pylonv1alpha1.InferenceEndpoint{})
		assert.True(c, apierrors.IsNotFound(err), "released once the pod withdrew the declared generation: %v", err)
	}, waitTimeout, pollInterval)
}

// D-DEP-13 (SRD MDL-17): deleting the namespace never wedges the finalizer.
// The namespace refuses new objects while it terminates, and its controller
// deletes the endpoint and the declaration ConfigMap in any order; envtest
// runs no namespace controller, so its part is played here. The removal flow
// creates nothing, and its bound runs from the endpoint's deletionTimestamp:
// with a pod that stays a member, the finalizer goes at the bound.
func TestNamespaceDeletionReleasesTheFinalizer(t *testing.T) {
	requireEnv(t)
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	nsObj := createNamespace(t, "tenant-a")
	ns := nsObj.Name
	operatorNS := createNamespace(t, "").Name
	createCASource(t, operatorNS)
	createFeedSecrets(t, ns, "llama")
	backend := newBackend(t)
	pylon := newPylonMetrics(t, relayGauges(true, "", "", 0))
	cfg := testConfig(ns, operatorNS)
	cfg.L2.RemovalTimeout = 4 * time.Second
	startOperator(ctx, t, cfg, backend.URL, pylon.URL)

	ep := newEndpoint(ns, "llama")
	require.NoError(t, k8sClient.Create(ctx, ep))
	declKey := client.ObjectKey{Namespace: ns, Name: "pylon-llama-l2"}
	deploy := &appsv1.Deployment{}
	require.EventuallyWithT(t, func(c *assert.CollectT) {
		assert.NoError(c, k8sClient.Get(ctx, client.ObjectKey{Namespace: ns, Name: "pylon-llama-l2-relay"}, deploy))
		assert.NoError(c, k8sClient.Get(ctx, declKey, &corev1.ConfigMap{}))
	}, waitTimeout, pollInterval, "the pool is rendered")
	podLabels := transport.RelayPodLabels(ep)
	podLabels[config.ManagedByLabel] = config.ManagedBy
	runningPod(t, ns, "pylon-llama-l2-relay-abc12", podLabels, transportReplicaSet(t, deploy, podLabels))
	waitFor(t, ep, "routable", func(c *assert.CollectT, got *pylonv1alpha1.InferenceEndpoint) {
		assertCondition(c, got, pylonv1alpha1.ConditionL2Routable, metav1.ConditionTrue, string(pylonv1alpha1.L2RoutableReasonMember))
	})

	// The namespace terminates: new objects are refused there.
	require.NoError(t, k8sClient.Delete(ctx, nsObj))
	require.EventuallyWithT(t, func(c *assert.CollectT) {
		got := &corev1.Namespace{}
		if assert.NoError(c, k8sClient.Get(ctx, client.ObjectKeyFromObject(nsObj), got)) {
			assert.False(c, got.DeletionTimestamp.IsZero())
		}
	}, waitTimeout, pollInterval)
	refused := &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Name: "probe", Namespace: ns}}
	err := k8sClient.Create(ctx, refused)
	require.True(t, apierrors.HasStatusCause(err, corev1.NamespaceTerminatingCause), "%v", err)

	// Its controller deletes the declaration ConfigMap and the endpoint.
	require.NoError(t, k8sClient.Delete(ctx, &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Name: declKey.Name, Namespace: ns}}))
	require.NoError(t, k8sClient.Delete(ctx, ep))
	require.NoError(t, k8sClient.Get(ctx, client.ObjectKeyFromObject(ep), ep))
	deadline := ep.DeletionTimestamp.Add(cfg.L2.RemovalTimeout)
	waitFor(t, ep, "withdrawing while the pod is a member", func(c *assert.CollectT, got *pylonv1alpha1.InferenceEndpoint) {
		assertCondition(c, got, pylonv1alpha1.ConditionL2Accepted, metav1.ConditionFalse, string(pylonv1alpha1.L2AcceptedReasonWithdrawing))
	})
	require.EventuallyWithT(t, func(c *assert.CollectT) {
		err := k8sClient.Get(ctx, client.ObjectKeyFromObject(ep), &pylonv1alpha1.InferenceEndpoint{})
		assert.True(c, apierrors.IsNotFound(err), "released at the bound: %v", err)
	}, waitTimeout, pollInterval)
	assert.False(t, time.Now().Before(deadline), "not before the bound, since the pod stayed a member")
	err = k8sClient.Get(ctx, declKey, &corev1.ConfigMap{})
	assert.True(t, apierrors.IsNotFound(err), "nothing was recreated: %v", err)
}

// D-DEP-14 (SRD MDL-18): with every namespace watched, the manager's caches
// hold the labelled ConfigMaps of any namespace and every ConfigMap of the
// operator namespace, and nothing else.
func TestManagerCachesAllNamespaces(t *testing.T) {
	requireEnv(t)
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	operatorNS := createNamespace(t, "").Name
	poolNS := createNamespace(t, "tenant-a").Name
	managed := map[string]string{config.ManagedByLabel: config.ManagedBy}
	for _, cm := range []*corev1.ConfigMap{
		{ObjectMeta: metav1.ObjectMeta{Name: "l2-ca", Namespace: operatorNS}},
		{ObjectMeta: metav1.ObjectMeta{Name: "pylon-llama-l2", Namespace: poolNS, Labels: managed}},
		{ObjectMeta: metav1.ObjectMeta{Name: "unrelated", Namespace: poolNS}},
	} {
		require.NoError(t, k8sClient.Create(ctx, cm))
	}

	cfg := config.Config{OperatorNamespace: operatorNS, MetricsBindAddress: "0", HealthProbeBindAddress: "0"}
	opts := cfg.ManagerOptions(scheme)
	opts.Logger = testr.New(t)
	mgr, err := ctrl.NewManager(restConfig, opts)
	require.NoError(t, err)
	done := make(chan error, 1)
	go func() { done <- mgr.Start(ctx) }()
	t.Cleanup(func() {
		cancel()
		require.NoError(t, <-done)
	})
	require.True(t, mgr.GetCache().WaitForCacheSync(ctx))

	c := mgr.GetClient()
	require.EventuallyWithT(t, func(ct *assert.CollectT) {
		assert.NoError(ct, c.Get(ctx, client.ObjectKey{Namespace: operatorNS, Name: "l2-ca"}, &corev1.ConfigMap{}))
		assert.NoError(ct, c.Get(ctx, client.ObjectKey{Namespace: poolNS, Name: "pylon-llama-l2"}, &corev1.ConfigMap{}))
	}, waitTimeout, pollInterval)
	err = c.Get(ctx, client.ObjectKey{Namespace: poolNS, Name: "unrelated"}, &corev1.ConfigMap{})
	assert.True(t, apierrors.IsNotFound(err), "an unlabelled ConfigMap outside the operator namespace is not cached: %v", err)
	ns := &metav1.PartialObjectMetadata{}
	ns.SetGroupVersionKind(corev1.SchemeGroupVersion.WithKind("Namespace"))
	require.NoError(t, c.Get(ctx, client.ObjectKey{Name: poolNS}, ns))
	assert.Equal(t, "tenant-a", ns.GetLabels()[l2.RoutingKeyLabel])
}

// transportReplicaSet creates the ReplicaSet the Deployment controller
// would, controlled by deploy. envtest runs no controllers.
func transportReplicaSet(t *testing.T, deploy *appsv1.Deployment, labels map[string]string) *appsv1.ReplicaSet {
	t.Helper()
	rs := &appsv1.ReplicaSet{
		ObjectMeta: metav1.ObjectMeta{
			Name: deploy.Name + "-6d5f", Namespace: deploy.Namespace, Labels: labels,
			OwnerReferences: []metav1.OwnerReference{*metav1.NewControllerRef(deploy, appsv1.SchemeGroupVersion.WithKind("Deployment"))},
		},
		Spec: appsv1.ReplicaSetSpec{
			Selector: deploy.Spec.Selector,
			Template: corev1.PodTemplateSpec{
				ObjectMeta: metav1.ObjectMeta{Labels: labels},
				Spec:       corev1.PodSpec{Containers: []corev1.Container{{Name: "pylon", Image: "nvcr.io/nvidia/pylon:0.16.0"}}},
			},
		},
	}
	require.NoError(t, k8sClient.Create(context.Background(), rs))
	return rs
}

// runningPod creates a pod, controlled by owner when it is not nil, and
// reports it running and ready, as the kubelet would.
func runningPod(t *testing.T, namespace, name string, labels map[string]string, owner *appsv1.ReplicaSet) *corev1.Pod {
	t.Helper()
	ctx := context.Background()
	pod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: namespace, Labels: labels},
		Spec:       corev1.PodSpec{Containers: []corev1.Container{{Name: "pylon", Image: "nvcr.io/nvidia/pylon:0.16.0"}}},
	}
	if owner != nil {
		pod.OwnerReferences = []metav1.OwnerReference{*metav1.NewControllerRef(owner, appsv1.SchemeGroupVersion.WithKind("ReplicaSet"))}
	}
	require.NoError(t, k8sClient.Create(ctx, pod))
	now := metav1.Now()
	pod.Status = corev1.PodStatus{
		Phase:      corev1.PodRunning,
		PodIP:      "10.0.0.5",
		PodIPs:     []corev1.PodIP{{IP: "10.0.0.5"}},
		StartTime:  &now,
		Conditions: []corev1.PodCondition{{Type: corev1.PodReady, Status: corev1.ConditionTrue, LastTransitionTime: now}},
	}
	require.NoError(t, k8sClient.Status().Update(ctx, pod))
	return pod
}

func waitFor(t *testing.T, ep *pylonv1alpha1.InferenceEndpoint, what string, check func(*assert.CollectT, *pylonv1alpha1.InferenceEndpoint)) {
	t.Helper()
	require.EventuallyWithT(t, func(c *assert.CollectT) {
		got := &pylonv1alpha1.InferenceEndpoint{}
		if !assert.NoError(c, k8sClient.Get(context.Background(), client.ObjectKeyFromObject(ep), got)) {
			return
		}
		check(c, got)
	}, waitTimeout, pollInterval, what)
}

func assertCondition(c *assert.CollectT, ep *pylonv1alpha1.InferenceEndpoint, t pylonv1alpha1.ConditionType, status metav1.ConditionStatus, reason string) {
	cond := meta.FindStatusCondition(ep.Status.Conditions, string(t))
	if !assert.NotNil(c, cond, "condition %s", t) {
		return
	}
	assert.Equal(c, status, cond.Status, "condition %s status", t)
	assert.Equal(c, reason, cond.Reason, "condition %s reason", t)
}

// D-DEP-14 (SRD MDL-18): an InferenceEndpoint name may be up to 253 characters.
// The API server validates label values, so every object the operator writes for
// a long-named endpoint, the cluster-scoped feed binding included, must carry
// valid ones: the unit tests' fake client does not check them.
func TestLongEndpointName(t *testing.T) {
	requireEnv(t)
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	ns := createNamespace(t, "tenant-a").Name
	operatorNS := createNamespace(t, "").Name
	createCASource(t, operatorNS)
	backend := newBackend(t)
	pylon := newPylonMetrics(t, "")
	startOperator(ctx, t, testConfig(ns, operatorNS), backend.URL, pylon.URL)

	ep := newEndpoint(ns, strings.Repeat("l", 70))
	require.NoError(t, k8sClient.Create(ctx, &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: transport.FeedCertificateSecretName(ep), Namespace: ns}}))
	require.NoError(t, k8sClient.Create(ctx, ep))
	waitFor(t, ep, "accepted", func(c *assert.CollectT, got *pylonv1alpha1.InferenceEndpoint) {
		assertCondition(c, got, pylonv1alpha1.ConditionL2Accepted, metav1.ConditionTrue, string(pylonv1alpha1.L2AcceptedReasonAccepted))
	})
	require.EventuallyWithT(t, func(c *assert.CollectT) {
		binding := &rbacv1.ClusterRoleBinding{}
		if assert.NoError(c, k8sClient.Get(ctx, client.ObjectKey{Name: transport.FeedClusterRoleBindingName(ep)}, binding)) {
			assert.Equal(c, ep.Name, binding.Annotations["l2.nvidia.com/owner-name"])
		}
		assert.NoError(c, k8sClient.Get(ctx, client.ObjectKey{Namespace: ns, Name: transport.RelayName(ep)}, &appsv1.Deployment{}))
	}, waitTimeout, pollInterval)
}
