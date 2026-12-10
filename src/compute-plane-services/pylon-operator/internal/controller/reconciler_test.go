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
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/tools/record"
	"k8s.io/utils/ptr"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	discoveryv1 "k8s.io/api/discovery/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	pylonv1alpha1 "github.com/NVIDIA/nvcf/src/compute-plane-services/pylon-operator/api/v1alpha1"
	"github.com/NVIDIA/nvcf/src/compute-plane-services/pylon-operator/internal/config"
	"github.com/NVIDIA/nvcf/src/compute-plane-services/pylon-operator/internal/gpu"
	"github.com/NVIDIA/nvcf/src/compute-plane-services/pylon-operator/internal/l2"
	"github.com/NVIDIA/nvcf/src/compute-plane-services/pylon-operator/internal/membership"
	"github.com/NVIDIA/nvcf/src/compute-plane-services/pylon-operator/internal/metrics"
	"github.com/NVIDIA/nvcf/src/compute-plane-services/pylon-operator/internal/prober"
	"github.com/NVIDIA/nvcf/src/compute-plane-services/pylon-operator/internal/transport"
)

const (
	testNamespace     = "models"
	testName          = "llama"
	testUID           = types.UID("uid-llama")
	testService       = "llama-nim"
	testModel         = "meta/llama-3.1-8b-instruct"
	testHealthPath    = "/v1/health/ready"
	testGPU           = "NVIDIA-GB10"
	testRoutingKey    = "tenant-a"
	testCAConfigMap   = "l2-ca"
	operatorNamespace = "pylon-operator"
	probeInterval     = 10 * time.Second
	scrapeInterval    = 5 * time.Second
)

// testCreated is the test endpoint's creation time. The fixture's clock
// starts an hour later, so the pool's first declaration carries
// testGeneration, that time in Unix milliseconds (D-DEP-03).
var testCreated = time.Date(2026, 12, 4, 0, 0, 0, 0, time.UTC)

const testGeneration = int64(1796346000000)

func testConfig() config.Config {
	return config.Config{
		ClusterID:                              "spark-berlin",
		PylonImage:                             "nvcr.io/nvidia/pylon:0.15.2",
		TransportReplicas:                      1,
		TransportTerminationGracePeriodSeconds: config.DefaultTransportTerminationGracePeriodSeconds,
		ProbeInterval:                          probeInterval,
		ScrapeInterval:                         scrapeInterval,
		OperatorNamespace:                      operatorNamespace,
		L2: config.L2Config{
			DiscoverySeed:         "https://stargate.l2.example:443",
			CAConfigMap:           testCAConfigMap,
			FeedCAConfigMap:       testCAConfigMap,
			ProductionConfigCheck: true,
			InputTPSCapacity:      config.DefaultInputTPSCapacity,
			AllowedFeatures:       []string{l2.FeatureKVAwareSelection},
			RemovalTimeout:        config.DefaultRemovalTimeout,
		},
	}
}

var testKey = types.NamespacedName{Namespace: testNamespace, Name: testName}

// fakeBackend answers the health path with a configurable status and
// /v1/models with a configurable body.
type fakeBackend struct {
	*httptest.Server
	health atomic.Int32
	models atomic.Pointer[string]
}

func newFakeBackend(t *testing.T) *fakeBackend {
	t.Helper()
	b := &fakeBackend{}
	b.health.Store(http.StatusOK)
	b.setModels(testModel)
	b.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case testHealthPath:
			w.WriteHeader(int(b.health.Load()))
		case prober.ModelsPath:
			_, _ = w.Write([]byte(*b.models.Load()))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(b.Close)
	return b
}

func (b *fakeBackend) setModels(ids ...string) {
	quoted := make([]string, 0, len(ids))
	for _, id := range ids {
		quoted = append(quoted, fmt.Sprintf(`{"id":%q,"object":"model"}`, id))
	}
	body := `{"object":"list","data":[` + strings.Join(quoted, ",") + `]}`
	b.models.Store(&body)
}

// fakePylon serves one relay exposition for every relay pod.
type fakePylon struct {
	*httptest.Server
	body    atomic.Pointer[string]
	failing atomic.Bool
}

func newFakePylon(t *testing.T) *fakePylon {
	t.Helper()
	p := &fakePylon{}
	p.set("")
	p.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if p.failing.Load() {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		_, _ = w.Write([]byte(*p.body.Load()))
	}))
	t.Cleanup(p.Close)
	return p
}

func (p *fakePylon) set(body string) { p.body.Store(&body) }

type fixture struct {
	t          *testing.T
	client     client.Client
	recorder   *record.FakeRecorder
	metrics    *metrics.Metrics
	registry   *prometheus.Registry
	backend    *fakeBackend
	pylon      *fakePylon
	observer   *membership.Observer
	poller     *membership.Poller
	reconciler *Reconciler
	// now is the reconciler's clock.
	now time.Time
}

type fixtureOption func(*fixtureOptions)

type fixtureOptions struct {
	objects      []client.Object
	interceptors *interceptor.Funcs
	steps        func(client.Client, *prober.Prober) []Step
	config       func(*config.Config)
	withoutCA    bool
	membership   MembershipReader
}

func withConfig(mutate func(*config.Config)) fixtureOption {
	return func(o *fixtureOptions) { o.config = mutate }
}

// withoutCA leaves the L2 CA ConfigMap out of the operator namespace.
func withoutCA() fixtureOption {
	return func(o *fixtureOptions) { o.withoutCA = true }
}

// withMembership replaces the scraping observer with a fake metrics source.
func withMembership(m MembershipReader) fixtureOption {
	return func(o *fixtureOptions) { o.membership = m }
}

func withObjects(objs ...client.Object) fixtureOption {
	return func(o *fixtureOptions) { o.objects = append(o.objects, objs...) }
}

func withInterceptors(f interceptor.Funcs) fixtureOption {
	return func(o *fixtureOptions) { o.interceptors = &f }
}

func withSteps(steps ...Step) fixtureOption {
	return func(o *fixtureOptions) {
		o.steps = func(client.Client, *prober.Prober) []Step { return steps }
	}
}

func newFixture(t *testing.T, opts ...fixtureOption) *fixture {
	t.Helper()
	var o fixtureOptions
	for _, opt := range opts {
		opt(&o)
	}
	cfg := testConfig()
	if o.config != nil {
		o.config(&cfg)
	}
	if !o.withoutCA {
		o.objects = append(o.objects, caSource())
	}
	scheme, err := NewScheme()
	require.NoError(t, err)
	b := fake.NewClientBuilder().
		WithScheme(scheme).
		WithStatusSubresource(&pylonv1alpha1.InferenceEndpoint{}).
		WithIndex(&pylonv1alpha1.InferenceEndpoint{}, ServiceNameIndex, IndexServiceName).
		WithIndex(&discoveryv1.EndpointSlice{}, EndpointSliceNodeIndex, IndexEndpointSliceNodes).
		WithObjects(o.objects...)
	if o.interceptors != nil {
		b = b.WithInterceptorFuncs(*o.interceptors)
	}
	c := b.Build()

	f := &fixture{
		t:        t,
		client:   c,
		recorder: record.NewFakeRecorder(100),
		metrics:  metrics.New(),
		registry: prometheus.NewRegistry(),
		backend:  newFakeBackend(t),
		pylon:    newFakePylon(t),
		now:      testCreated.Add(time.Hour),
	}
	require.NoError(t, f.metrics.Register(f.registry))
	p := prober.New(f.metrics)
	p.BaseURL = func(*pylonv1alpha1.InferenceEndpoint) string { return f.backend.URL }
	f.observer = membership.New(c, f.metrics)
	f.observer.MetricsURL = func(*corev1.Pod) string { return f.pylon.URL + membership.MetricsPath }
	f.observer.Rand = func() float64 { return 0.5 }
	f.observer.Now = func() time.Time { return f.now }
	f.poller = membership.NewPoller(f.observer)
	f.poller.Sync = true
	var m MembershipReader = f.poller
	if o.membership != nil {
		m = o.membership
		if fm, ok := m.(*fakeMembership); ok && fm.now == nil {
			fm.now = func() time.Time { return f.now }
		}
	}
	t2 := transport.New(c, cfg)
	t2.Now = func() time.Time { return f.now }
	steps := DefaultSteps(c, p, &gpu.Resolver{Reader: c}, t2, m)
	if o.steps != nil {
		steps = o.steps(c, p)
	}
	f.reconciler = NewReconciler(Options{
		Client:     c,
		Recorder:   f.recorder,
		Config:     cfg,
		Metrics:    f.metrics,
		Steps:      steps,
		Transport:  t2,
		Membership: m,
		Now:        func() time.Time { return f.now },
	})
	return f
}

func (f *fixture) reconcile() (reconcile.Result, error) {
	f.t.Helper()
	return f.reconciler.Reconcile(context.Background(), reconcile.Request{NamespacedName: testKey})
}

func (f *fixture) mustReconcile() reconcile.Result {
	f.t.Helper()
	res, err := f.reconcile()
	require.NoError(f.t, err)
	return res
}

func (f *fixture) endpoint() *pylonv1alpha1.InferenceEndpoint {
	f.t.Helper()
	ep := &pylonv1alpha1.InferenceEndpoint{}
	require.NoError(f.t, f.client.Get(context.Background(), testKey, ep))
	return ep
}

func (f *fixture) condition(t pylonv1alpha1.ConditionType) metav1.Condition {
	f.t.Helper()
	for _, c := range f.endpoint().Status.Conditions {
		if c.Type == string(t) {
			return c
		}
	}
	f.t.Fatalf("condition %s not set", t)
	return metav1.Condition{}
}

// events drains the recorder.
func (f *fixture) events() []string {
	var out []string
	for {
		select {
		case e := <-f.recorder.Events:
			out = append(out, e)
		default:
			return out
		}
	}
}

// endpointsGauge returns nvcf_pylon_operator_endpoints{condition,status}.
func (f *fixture) endpointsGauge(condition pylonv1alpha1.ConditionType, status metav1.ConditionStatus) float64 {
	f.t.Helper()
	families, err := f.registry.Gather()
	require.NoError(f.t, err)
	for _, fam := range families {
		if fam.GetName() != "nvcf_pylon_operator_endpoints" {
			continue
		}
		for _, m := range fam.GetMetric() {
			labels := map[string]string{}
			for _, l := range m.GetLabel() {
				labels[l.GetName()] = l.GetValue()
			}
			if labels["condition"] == string(condition) && labels["status"] == string(status) {
				return m.GetGauge().GetValue()
			}
		}
	}
	f.t.Fatalf("no endpoints series for %s=%s", condition, status)
	return 0
}

func inferenceEndpoint(generation int64) *pylonv1alpha1.InferenceEndpoint {
	return &pylonv1alpha1.InferenceEndpoint{
		ObjectMeta: metav1.ObjectMeta{
			Name: testName, Namespace: testNamespace, Generation: generation, UID: testUID,
			CreationTimestamp: metav1.NewTime(testCreated),
		},
		Spec: pylonv1alpha1.InferenceEndpointSpec{
			ModelName:          testModel,
			InferenceAPIFormat: pylonv1alpha1.InferenceAPIFormat{Type: pylonv1alpha1.InferenceAPIFormatChat},
			Service:            pylonv1alpha1.ServiceReference{Name: testService, Port: 8000},
			Health:             pylonv1alpha1.HealthCheck{Path: testHealthPath},
		},
	}
}

func service(namespace, name string) *corev1.Service {
	return &corev1.Service{
		ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: namespace},
		Spec:       corev1.ServiceSpec{Ports: []corev1.ServicePort{{Name: "http", Port: 8000}}},
	}
}

func endpointSlice(namespace, name, svc, nodeName string, ready bool) *discoveryv1.EndpointSlice {
	s := &discoveryv1.EndpointSlice{
		ObjectMeta:  metav1.ObjectMeta{Name: name, Namespace: namespace},
		AddressType: discoveryv1.AddressTypeIPv4,
		Ports:       []discoveryv1.EndpointPort{{Name: ptr.To("http"), Port: ptr.To[int32](8000)}},
		Endpoints: []discoveryv1.Endpoint{{
			Addresses:  []string{"10.0.0.1"},
			Conditions: discoveryv1.EndpointConditions{Ready: ptr.To(ready)},
			NodeName:   ptr.To(nodeName),
		}},
	}
	if svc != "" {
		s.Labels = map[string]string{discoveryv1.LabelServiceName: svc}
	}
	return s
}

func node(name, product string) *corev1.Node {
	return &corev1.Node{ObjectMeta: metav1.ObjectMeta{Name: name, Labels: map[string]string{gpu.ProductLabel: product}}}
}

// caSource is the L2 CA ConfigMap in the operator namespace.
func caSource() *corev1.ConfigMap {
	return &corev1.ConfigMap{
		ObjectMeta: metav1.ObjectMeta{Name: testCAConfigMap, Namespace: operatorNamespace},
		Data:       map[string]string{transport.CAKey: "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n"},
	}
}

// namespace is a namespace with the routing key label, or without it for an
// empty key.
func namespace(name, routingKey string) *corev1.Namespace {
	ns := &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: name, Labels: map[string]string{"kubernetes.io/metadata.name": name}}}
	if routingKey != "" {
		ns.Labels[l2.RoutingKeyLabel] = routingKey
	}
	return ns
}

// readyTransport is the endpoint's transport Deployment with one ready pod.
// transportUID is the UID of readyTransport.
const transportUID = types.UID("uid-transport")

func readyTransport() *appsv1.Deployment {
	d := transport.Deployment(inferenceEndpoint(1), testConfig(), 1)
	d.UID = transportUID
	d.Status.Replicas, d.Status.ReadyReplicas = 1, 1
	return d
}

// relayUID is the UID of readyRelay.
const relayUID = types.UID("uid-relay")

// readyRelay is the endpoint's pool relay Deployment with two ready pods.
func readyRelay() *appsv1.Deployment {
	d := transport.RelayDeployment(inferenceEndpoint(1), testConfig(), transport.RelayReplicas)
	d.UID = relayUID
	d.Status.Replicas, d.Status.ReadyReplicas = transport.RelayReplicas, transport.RelayReplicas
	return d
}

// feedSecret is the feed certificate Secret of the test endpoint, a
// prerequisite the platform provides.
func feedSecret() *corev1.Secret {
	return &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: testNamespace, Name: transport.FeedCertificateSecretName(inferenceEndpoint(1))}}
}

func healthyObjects() []client.Object {
	return []client.Object{
		inferenceEndpoint(1),
		namespace(testNamespace, testRoutingKey),
		service(testNamespace, testService),
		endpointSlice(testNamespace, "llama-nim-abc", testService, "spark-1", true),
		node("spark-1", testGPU),
		readyTransport(),
		readyRelay(),
		feedSecret(),
	}
}

func TestReconcileReadyReasons(t *testing.T) {
	tests := []struct {
		name        string
		objects     []client.Object
		health      int
		models      []string
		wantStatus  metav1.ConditionStatus
		wantReason  pylonv1alpha1.ReadyReason
		wantMessage string
		wantGPU     pylonv1alpha1.GPUStatus
		wantEvents  []string
		// wantScaledToZero expects the transport's fast negative instead of
		// the membership observer's verdict.
		wantScaledToZero bool
	}{
		{
			name:        "service not found",
			objects:     []client.Object{inferenceEndpoint(1), namespace(testNamespace, testRoutingKey), readyTransport(), feedSecret()},
			wantStatus:  metav1.ConditionFalse,
			wantReason:  pylonv1alpha1.ReadyReasonServiceNotFound,
			wantMessage: `Service "llama-nim" not found in namespace "models"`,
			wantGPU:     pylonv1alpha1.GPUStatus{Source: pylonv1alpha1.GPUSourceUnknown},
			wantEvents: []string{
				`Warning ServiceNotFound Ready is False: Service "llama-nim" not found in namespace "models"`,
				"Normal Accepted L2Accepted is True: Pool spark-berlin/models/pylon-llama",
			},
		},
		{
			name: "no ready endpoints, GPU still derived from the scheduled pod",
			objects: []client.Object{
				inferenceEndpoint(1),
				namespace(testNamespace, testRoutingKey),
				service(testNamespace, testService),
				endpointSlice(testNamespace, "llama-nim-abc", testService, "spark-1", false),
				node("spark-1", testGPU),
				readyTransport(),
				feedSecret(),
			},
			wantStatus:  metav1.ConditionFalse,
			wantReason:  pylonv1alpha1.ReadyReasonNoReadyEndpoints,
			wantMessage: `Service "llama-nim" has no ready endpoints for port 8000`,
			wantGPU:     pylonv1alpha1.GPUStatus{Product: testGPU, Source: pylonv1alpha1.GPUSourceNodeLabels, NodeProducts: []string{testGPU}},
			wantEvents: []string{
				`Warning NoReadyEndpoints Ready is False: Service "llama-nim" has no ready endpoints for port 8000`,
				"Normal Accepted L2Accepted is True",
				`Normal GPUProductChanged Effective GPU product changed from "" to "NVIDIA-GB10" (source NodeLabels)`,
			},
		},
		{
			name:        "health probe failed",
			objects:     healthyObjects(),
			health:      http.StatusServiceUnavailable,
			wantStatus:  metav1.ConditionFalse,
			wantReason:  pylonv1alpha1.ReadyReasonHealthProbeFailed,
			wantMessage: testHealthPath + " returned HTTP 503",
			wantGPU:     pylonv1alpha1.GPUStatus{Product: testGPU, Source: pylonv1alpha1.GPUSourceNodeLabels, NodeProducts: []string{testGPU}},
		},
		{
			name:             "model name mismatch",
			objects:          healthyObjects(),
			models:           []string{"mistral/mistral-7b"},
			wantStatus:       metav1.ConditionFalse,
			wantReason:       pylonv1alpha1.ReadyReasonModelNameMismatch,
			wantMessage:      `backend does not serve model "meta/llama-3.1-8b-instruct"; GET /v1/models lists "mistral/mistral-7b"`,
			wantGPU:          pylonv1alpha1.GPUStatus{Product: testGPU, Source: pylonv1alpha1.GPUSourceNodeLabels, NodeProducts: []string{testGPU}},
			wantScaledToZero: true,
		},
		{
			name:        "health probe succeeded",
			objects:     healthyObjects(),
			wantStatus:  metav1.ConditionTrue,
			wantReason:  pylonv1alpha1.ReadyReasonHealthProbeSucceeded,
			wantMessage: testHealthPath + " returned HTTP 200",
			wantGPU:     pylonv1alpha1.GPUStatus{Product: testGPU, Source: pylonv1alpha1.GPUSourceNodeLabels, NodeProducts: []string{testGPU}},
			wantEvents: []string{
				"Normal HealthProbeSucceeded Ready is True: GET ",
				"Normal Accepted L2Accepted is True",
				`Normal GPUProductChanged Effective GPU product changed from "" to "NVIDIA-GB10" (source NodeLabels)`,
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := newFixture(t, withObjects(tt.objects...))
			if tt.health != 0 {
				f.backend.health.Store(int32(tt.health))
			}
			if tt.models != nil {
				f.backend.setModels(tt.models...)
			}

			res := f.mustReconcile()
			wantRequeue := scrapeInterval
			if tt.wantScaledToZero {
				wantRequeue = probeInterval
			}
			assert.Equal(t, reconcile.Result{RequeueAfter: wantRequeue}, res)

			ep := f.endpoint()
			assert.Equal(t, int64(1), ep.Status.ObservedGeneration)
			ready := f.condition(pylonv1alpha1.ConditionReady)
			assert.Equal(t, tt.wantStatus, ready.Status)
			assert.Equal(t, string(tt.wantReason), ready.Reason)
			assert.Contains(t, ready.Message, tt.wantMessage)
			assert.Equal(t, int64(1), ready.ObservedGeneration)
			require.NotNil(t, ep.Status.GPU)
			assert.Equal(t, tt.wantGPU, *ep.Status.GPU)
			assert.Equal(t, metav1.ConditionTrue, f.condition(pylonv1alpha1.ConditionL2Accepted).Status)

			// No transport pod exists yet: right after the first declaration
			// both read Pending, without a Warning (D-DEP-12).
			wantRoutable, wantCoverage, wantL2Status := "Pending", "Pending", metav1.ConditionUnknown
			if tt.wantScaledToZero {
				wantRoutable, wantCoverage, wantL2Status = "ScaledToZero", "NotRoutable", metav1.ConditionFalse
			}
			routable := f.condition(pylonv1alpha1.ConditionL2Routable)
			assert.Equal(t, wantL2Status, routable.Status)
			assert.Equal(t, wantRoutable, routable.Reason)
			coverage := f.condition(pylonv1alpha1.ConditionL2Coverage)
			assert.Equal(t, wantL2Status, coverage.Status)
			assert.Equal(t, wantCoverage, coverage.Reason)
			require.NotNil(t, ep.Status.L2)
			assert.Zero(t, ep.Status.L2.Stargates)
			assert.Empty(t, ep.Status.L2.Replicas)

			events := f.events()
			if tt.wantEvents != nil {
				require.Len(t, events, len(tt.wantEvents), events)
				for i, want := range tt.wantEvents {
					assert.True(t, strings.HasPrefix(events[i], want), "event %q does not start with %q", events[i], want)
				}
			}
			for _, e := range events {
				assert.NotContains(t, e, "Unknown", "no Events for Unknown conditions")
			}

			assert.Equal(t, 1.0, f.endpointsGauge(pylonv1alpha1.ConditionReady, tt.wantStatus))
			assert.Equal(t, 1.0, f.endpointsGauge(pylonv1alpha1.ConditionL2Routable, wantL2Status))
		})
	}
}

func TestReconcileEmitsEventsOnTransitionsOnly(t *testing.T) {
	var patches atomic.Int32
	f := newFixture(t, withObjects(healthyObjects()...), withInterceptors(interceptor.Funcs{
		SubResourcePatch: func(ctx context.Context, c client.Client, sub string, obj client.Object, patch client.Patch, opts ...client.SubResourcePatchOption) error {
			patches.Add(1)
			return c.SubResource(sub).Patch(ctx, obj, patch, opts...)
		},
	}))
	f.backend.health.Store(http.StatusServiceUnavailable)
	f.mustReconcile()
	events := f.events()
	require.Len(t, events, 3, "no Warning for L2Routable right after the first declaration")
	assert.True(t, strings.HasPrefix(events[0], "Warning HealthProbeFailed Ready is False"), events[0])
	assert.True(t, strings.HasPrefix(events[1], "Normal Accepted L2Accepted is True"), events[1])
	assert.Equal(t, int32(1), patches.Load())

	// The first declaration's window passes with no relay pod running.
	f.now = f.now.Add(RedeclarationGrace)
	f.mustReconcile()
	events = f.events()
	require.Len(t, events, 2)
	assert.True(t, strings.HasPrefix(events[0], "Warning NoReplicas L2Routable is False"), events[0])
	assert.True(t, strings.HasPrefix(events[1], "Warning NotRoutable L2Coverage is False"), events[1])
	assert.Equal(t, int32(2), patches.Load())

	// Nothing changed: no patch and no Events.
	f.mustReconcile()
	assert.Empty(t, f.events())
	assert.Equal(t, int32(2), patches.Load())

	// Backend recovers: one Normal Event.
	f.backend.health.Store(http.StatusOK)
	f.mustReconcile()
	events = f.events()
	require.Len(t, events, 1)
	assert.True(t, strings.HasPrefix(events[0], "Normal HealthProbeSucceeded Ready is True"), events[0])
	assert.Equal(t, int32(3), patches.Load())
	assert.Equal(t, 1.0, f.endpointsGauge(pylonv1alpha1.ConditionReady, metav1.ConditionTrue))
	assert.Equal(t, 0.0, f.endpointsGauge(pylonv1alpha1.ConditionReady, metav1.ConditionFalse))

	// A change of reason while False is a transition too. The mismatch
	// scales the transport to zero, which L2Routable reports; the next Ready
	// reason restores it and it returns to the observer.
	f.backend.setModels("other")
	f.mustReconcile()
	f.backend.health.Store(http.StatusInternalServerError)
	f.mustReconcile()
	events = f.events()
	require.Len(t, events, 4)
	assert.True(t, strings.HasPrefix(events[0], "Warning ModelNameMismatch"), events[0])
	assert.True(t, strings.HasPrefix(events[1], "Warning ScaledToZero L2Routable is False"), events[1])
	assert.True(t, strings.HasPrefix(events[2], "Warning HealthProbeFailed"), events[2])
	assert.True(t, strings.HasPrefix(events[3], "Warning NoReplicas L2Routable is False"), events[3])
}

func TestReconcileUpdatesObservedGeneration(t *testing.T) {
	f := newFixture(t, withObjects(healthyObjects()...))
	f.mustReconcile()
	assert.Equal(t, int64(1), f.endpoint().Status.ObservedGeneration)

	ep := f.endpoint()
	ep.Spec.Health.Path = "/health"
	ep.Generation = 2
	require.NoError(t, f.client.Update(context.Background(), ep))
	stored := f.endpoint().Generation
	require.NotEqual(t, int64(1), stored)

	f.mustReconcile()
	ep = f.endpoint()
	assert.Equal(t, stored, ep.Status.ObservedGeneration)
	for _, c := range ep.Status.Conditions {
		assert.Equal(t, stored, c.ObservedGeneration, c.Type)
	}
	// The new path is not served by the backend.
	assert.Equal(t, string(pylonv1alpha1.ReadyReasonHealthProbeFailed), f.condition(pylonv1alpha1.ConditionReady).Reason)
}

func TestReconcilePreservesOtherConditions(t *testing.T) {
	ep := inferenceEndpoint(1)
	ep.Status.Conditions = []metav1.Condition{{
		Type:               "Degraded",
		Status:             metav1.ConditionFalse,
		Reason:             "AsExpected",
		Message:            "written by another controller",
		LastTransitionTime: metav1.NewTime(time.Now().Add(-time.Hour).Truncate(time.Second)),
	}}
	objs := healthyObjects()
	objs[0] = ep
	f := newFixture(t, withObjects(objs...))
	f.mustReconcile()
	got := f.condition("Degraded")
	assert.Equal(t, "written by another controller", got.Message)
	assert.Len(t, f.endpoint().Status.Conditions, 5)
}

func TestReconcileSpecGPUWins(t *testing.T) {
	objs := healthyObjects()
	ep := inferenceEndpoint(1)
	ep.Spec.GPU = &pylonv1alpha1.GPUSpec{Product: "NVIDIA-H100"}
	objs[0] = ep
	f := newFixture(t, withObjects(objs...))
	f.mustReconcile()
	assert.Equal(t, &pylonv1alpha1.GPUStatus{
		Product:      "NVIDIA-H100",
		Source:       pylonv1alpha1.GPUSourceSpec,
		NodeProducts: []string{testGPU},
	}, f.endpoint().Status.GPU)
}

func TestReconcileGPUErrorKeepsPreviousValue(t *testing.T) {
	objs := healthyObjects()
	ep := inferenceEndpoint(1)
	previous := &pylonv1alpha1.GPUStatus{Product: "NVIDIA-A100", Source: pylonv1alpha1.GPUSourceNodeLabels, NodeProducts: []string{"NVIDIA-A100"}}
	ep.Status.GPU = previous.DeepCopy()
	objs[0] = ep
	f := newFixture(t, withObjects(objs...), withInterceptors(interceptor.Funcs{
		Get: func(ctx context.Context, c client.WithWatch, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
			if m, ok := obj.(*metav1.PartialObjectMetadata); ok && m.Kind == "Node" {
				return fmt.Errorf("node cache unavailable")
			}
			return c.Get(ctx, key, obj, opts...)
		},
	}))
	f.mustReconcile()
	assert.Equal(t, previous, f.endpoint().Status.GPU)
	assert.Equal(t, metav1.ConditionTrue, f.condition(pylonv1alpha1.ConditionReady).Status)
	for _, e := range f.events() {
		assert.NotContains(t, e, EventReasonGPUProductChanged)
	}
}

func TestReconcileNotFoundForgetsMetrics(t *testing.T) {
	f := newFixture(t, withObjects(healthyObjects()...))
	f.mustReconcile()
	assert.Equal(t, 1.0, f.endpointsGauge(pylonv1alpha1.ConditionReady, metav1.ConditionTrue))

	// The deletion runs the removal: no transport pod is a member, so the
	// finalizer goes at once and the endpoint with it.
	f.deleteEndpoint()
	f.releasedWithoutMembers()
	assert.Equal(t, reconcile.Result{}, f.mustReconcile())
	assert.Equal(t, 0.0, f.endpointsGauge(pylonv1alpha1.ConditionReady, metav1.ConditionTrue))
}

func TestReconcileGetError(t *testing.T) {
	f := newFixture(t, withObjects(healthyObjects()...), withInterceptors(interceptor.Funcs{
		Get: func(ctx context.Context, c client.WithWatch, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
			if _, ok := obj.(*pylonv1alpha1.InferenceEndpoint); ok {
				return fmt.Errorf("apiserver unavailable")
			}
			return c.Get(ctx, key, obj, opts...)
		},
	}))
	_, err := f.reconcile()
	require.Error(t, err)
	assert.Contains(t, err.Error(), "reading InferenceEndpoint: apiserver unavailable")
}

// A deleting endpoint without the pool finalizer runs no step and is left
// to its other finalizers.
func TestReconcileSkipsDeletingEndpointWithoutPoolFinalizer(t *testing.T) {
	ep := inferenceEndpoint(1)
	ep.Finalizers = []string{"example.com/keep"}
	ep.DeletionTimestamp = ptr.To(metav1.Now())
	f := newFixture(t, withObjects(ep))
	assert.Equal(t, reconcile.Result{}, f.mustReconcile())
	got := f.endpoint()
	assert.Empty(t, got.Status.Conditions)
	assert.Equal(t, []string{"example.com/keep"}, got.Finalizers)
}

// D-DEP-13 (SRD MDL-17): the pool finalizer is on the endpoint before any
// pool object exists, next to other controllers' finalizers.
func TestReconcileAddsThePoolFinalizer(t *testing.T) {
	ep := inferenceEndpoint(1)
	ep.Finalizers = []string{"example.com/keep"}
	objs := healthyObjects()
	objs[0] = ep
	var order []string
	f := newFixture(t, withObjects(objs...), withInterceptors(interceptor.Funcs{
		Patch: func(ctx context.Context, c client.WithWatch, obj client.Object, patch client.Patch, opts ...client.PatchOption) error {
			if _, ok := obj.(*pylonv1alpha1.InferenceEndpoint); ok {
				order = append(order, "finalizer")
				data, err := patch.Data(obj)
				require.NoError(t, err)
				assert.Contains(t, string(data), `"resourceVersion"`, "optimistic lock")
			}
			return c.Patch(ctx, obj, patch, opts...)
		},
		Create: func(ctx context.Context, c client.WithWatch, obj client.Object, opts ...client.CreateOption) error {
			order = append(order, fmt.Sprintf("create %T", obj))
			return c.Create(ctx, obj, opts...)
		},
	}))
	f.mustReconcile()
	assert.Equal(t, []string{"example.com/keep", l2.Finalizer}, f.endpoint().Finalizers)
	require.NotEmpty(t, order)
	assert.Equal(t, "finalizer", order[0], "before the first pool object")

	order = nil
	f.mustReconcile()
	assert.NotContains(t, order, "finalizer", "added once")
}

func TestReconcileFinalizerPatchErrors(t *testing.T) {
	tests := []struct {
		name       string
		err        error
		wantResult reconcile.Result
		wantErr    string
	}{
		{name: "conflict", err: conflict(), wantResult: reconcile.Result{RequeueAfter: conflictRetryDelay}},
		{name: "not found", err: notFound()},
		{name: "other", err: fmt.Errorf("etcd unavailable"), wantErr: "adding finalizer l2.nvidia.com/pool: etcd unavailable"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := newFixture(t, withObjects(healthyObjects()...), withInterceptors(interceptor.Funcs{
				Patch: func(context.Context, client.WithWatch, client.Object, client.Patch, ...client.PatchOption) error {
					return tt.err
				},
			}))
			res, err := f.reconcile()
			if tt.wantErr != "" {
				require.EqualError(t, err, tt.wantErr)
			} else {
				require.NoError(t, err)
			}
			assert.Equal(t, tt.wantResult, res)
			assert.Empty(t, f.endpoint().Status.Conditions, "no step runs before the finalizer is on")
		})
	}
}

func TestReconcileBackendStepErrors(t *testing.T) {
	tests := []struct {
		name    string
		funcs   interceptor.Funcs
		wantErr string
	}{
		{
			name: "service read fails",
			funcs: interceptor.Funcs{Get: func(ctx context.Context, c client.WithWatch, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
				if _, ok := obj.(*corev1.Service); ok {
					return fmt.Errorf("timeout")
				}
				return c.Get(ctx, key, obj, opts...)
			}},
			wantErr: `step backend: reading Service "llama-nim": timeout`,
		},
		{
			name: "endpointslice list fails",
			funcs: interceptor.Funcs{List: func(context.Context, client.WithWatch, client.ObjectList, ...client.ListOption) error {
				return fmt.Errorf("timeout")
			}},
			wantErr: `step backend: listing EndpointSlices of Service "llama-nim": timeout`,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := newFixture(t, withObjects(healthyObjects()...), withInterceptors(tt.funcs))
			_, err := f.reconcile()
			require.Error(t, err)
			assert.EqualError(t, err, tt.wantErr)
			assert.Equal(t, int64(0), f.endpoint().Status.ObservedGeneration)
		})
	}
}

// stepFunc adapts a function to Step.
type stepFunc struct {
	name string
	run  func(context.Context, *ReconcileContext) error
}

func (s stepFunc) Name() string                                        { return s.name }
func (s stepFunc) Run(ctx context.Context, rc *ReconcileContext) error { return s.run(ctx, rc) }

func TestReconcileStepErrorStillPatchesStatus(t *testing.T) {
	var ran bool
	f := newFixture(t, withObjects(inferenceEndpoint(3)), withSteps(
		stepFunc{name: "first", run: func(_ context.Context, rc *ReconcileContext) error {
			rc.SetL2Routable(metav1.ConditionUnknown, pylonv1alpha1.L2RoutableReasonPending, "set before the failure")
			return nil
		}},
		stepFunc{name: "boom", run: func(context.Context, *ReconcileContext) error { return fmt.Errorf("exploded") }},
		stepFunc{name: "after", run: func(context.Context, *ReconcileContext) error { ran = true; return nil }},
	))
	_, err := f.reconcile()
	require.EqualError(t, err, "step boom: exploded")
	assert.False(t, ran, "steps after a failure do not run")
	ep := f.endpoint()
	assert.Equal(t, int64(0), ep.Status.ObservedGeneration, "observedGeneration moves only after every step succeeds")
	assert.Equal(t, metav1.ConditionUnknown, f.condition(pylonv1alpha1.ConditionL2Routable).Status)
}

func TestReconcileStepsShapeRequeueAndEvents(t *testing.T) {
	f := newFixture(t, withObjects(inferenceEndpoint(1)), withSteps(
		stepFunc{name: "fast", run: func(_ context.Context, rc *ReconcileContext) error {
			rc.RequeueAfter(time.Minute)
			rc.RequeueAfter(2 * time.Second)
			rc.RequeueAfter(0)
			rc.Event(corev1.EventTypeNormal, "Custom", "step %s ran", "fast")
			rc.SetL2Accepted(metav1.ConditionTrue, pylonv1alpha1.L2AcceptedReasonAccepted, "rendered")
			rc.SetL2Routable(metav1.ConditionFalse, pylonv1alpha1.L2RoutableReasonNotMember, "refused")
			rc.SetL2Coverage(metav1.ConditionFalse, pylonv1alpha1.L2CoverageReasonNotRoutable, "not routable")
			require.NotNil(t, rc.Condition(pylonv1alpha1.ConditionL2Accepted))
			assert.Nil(t, rc.Condition(pylonv1alpha1.ConditionReady))
			return nil
		}},
	))
	res := f.mustReconcile()
	assert.Equal(t, 2*time.Second, res.RequeueAfter)
	assert.ElementsMatch(t, []string{
		"Normal Accepted L2Accepted is True: rendered",
		"Warning NotMember L2Routable is False: refused",
		"Warning NotRoutable L2Coverage is False: not routable",
		"Normal Custom step fast ran",
	}, f.events())
}

func TestReconcilePatchErrors(t *testing.T) {
	tests := []struct {
		name       string
		err        error
		wantResult reconcile.Result
		wantErr    string
	}{
		{name: "conflict", err: conflict(), wantResult: reconcile.Result{RequeueAfter: conflictRetryDelay}},
		{name: "not found", err: notFound()},
		{name: "other", err: fmt.Errorf("etcd unavailable"), wantErr: "patching status: etcd unavailable"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := newFixture(t, withObjects(healthyObjects()...), withInterceptors(interceptor.Funcs{
				SubResourcePatch: func(context.Context, client.Client, string, client.Object, client.Patch, ...client.SubResourcePatchOption) error {
					return tt.err
				},
			}))
			res, err := f.reconcile()
			if tt.wantErr != "" {
				require.Error(t, err)
				assert.Contains(t, err.Error(), tt.wantErr)
			} else {
				require.NoError(t, err)
			}
			assert.Equal(t, tt.wantResult, res)
			assert.Empty(t, f.events(), "no Events without a successful patch")
		})
	}
}

func TestReconcilePatchUsesOptimisticLock(t *testing.T) {
	f := newFixture(t, withObjects(healthyObjects()...), withInterceptors(interceptor.Funcs{
		SubResourcePatch: func(ctx context.Context, c client.Client, sub string, obj client.Object, patch client.Patch, opts ...client.SubResourcePatchOption) error {
			data, err := patch.Data(obj)
			require.NoError(t, err)
			assert.Contains(t, string(data), `"resourceVersion"`)
			return c.SubResource(sub).Patch(ctx, obj, patch, opts...)
		},
	}))
	f.mustReconcile()
}
