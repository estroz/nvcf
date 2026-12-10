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

package membership

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/utils/ptr"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"

	pylonv1alpha1 "github.com/NVIDIA/nvcf/src/compute-plane-services/pylon-operator/api/v1alpha1"
	"github.com/NVIDIA/nvcf/src/compute-plane-services/pylon-operator/internal/metrics"
	"github.com/NVIDIA/nvcf/src/compute-plane-services/pylon-operator/internal/transport"
)

const (
	testNamespace = "models"
	endpointUID   = types.UID("uid-endpoint")
	deployUID     = types.UID("uid-deploy")
	replicaSetUID = types.UID("uid-rs")
)

var podLabels = map[string]string{transport.NameLabel: transport.RelayNameLabelValue, transport.EndpointLabel: "llama"}

var target = Target{Namespace: testNamespace, DeploymentName: "pylon-llama-l2-relay", PodLabels: podLabels, OwnerUID: endpointUID}

// fakeRelays serves one exposition per pod name at /<pod>; a pod without
// one answers 503.
type fakeRelays struct {
	*httptest.Server
	mu    sync.Mutex
	texts map[string]string
}

func newFakeRelays(t *testing.T) *fakeRelays {
	t.Helper()
	p := &fakeRelays{texts: map[string]string{}}
	p.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p.mu.Lock()
		text, ok := p.texts[strings.TrimPrefix(r.URL.Path, "/")]
		p.mu.Unlock()
		if !ok {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		_, _ = w.Write([]byte(text))
	}))
	t.Cleanup(p.Close)
	return p
}

// relayText is a relay's exposition: member Stargate replicas that count it a
// member and refusing ones that do not (each a not_member series with the
// code, or without one when the code is empty), among families the observer
// ignores.
func relayText(member int, refusing map[string]int) string {
	var b strings.Builder
	b.WriteString("# TYPE l2_relay_stargate_replicas gauge\n")
	fmt.Fprintf(&b, "l2_relay_stargate_replicas{state=\"member\",refusal=\"\"} %d\n", member)
	for code, n := range refusing {
		fmt.Fprintf(&b, "l2_relay_stargate_replicas{state=\"not_member\",refusal=%q} %d\n", code, n)
	}
	return b.String()
}

// expose makes pod a relay that is a member of the Stargate replicas named
// true in members and a not-member of those named false (no refusal code).
func (p *fakeRelays) expose(pod string, members map[string]bool) {
	member, other := 0, 0
	for _, m := range members {
		if m {
			member++
		} else {
			other++
		}
	}
	text := relayText(member, nil)
	if other > 0 {
		text += fmt.Sprintf("l2_relay_stargate_replicas{state=\"not_member\",refusal=\"\"} %d\n", other)
	}
	p.mu.Lock()
	p.texts[pod] = text
	p.mu.Unlock()
}

// fail makes pod's metrics endpoint answer 503.
func (p *fakeRelays) fail(pod string) {
	p.mu.Lock()
	delete(p.texts, pod)
	p.mu.Unlock()
}

func controllerRef(kind, name string, uid types.UID) []metav1.OwnerReference {
	return []metav1.OwnerReference{{APIVersion: "apps/v1", Kind: kind, Name: name, UID: uid, Controller: ptr.To(true)}}
}

// deployment is the relay Deployment, controlled by the endpoint.
func deployment() *appsv1.Deployment {
	return &appsv1.Deployment{ObjectMeta: metav1.ObjectMeta{
		Name: "pylon-llama-l2-relay", Namespace: testNamespace, UID: deployUID, Labels: podLabels,
		OwnerReferences: []metav1.OwnerReference{{APIVersion: "pylon.nvidia.com/v1alpha1", Kind: "InferenceEndpoint", Name: "llama", UID: endpointUID, Controller: ptr.To(true)}},
	}}
}

// replicaSet is a ReplicaSet with the relay's labels controlled by the
// Deployment with UID owner.
func replicaSet(name string, uid, owner types.UID) *appsv1.ReplicaSet {
	return &appsv1.ReplicaSet{ObjectMeta: metav1.ObjectMeta{
		Name: name, Namespace: testNamespace, UID: uid, Labels: podLabels,
		OwnerReferences: controllerRef("Deployment", "pylon-llama-l2-relay", owner),
	}}
}

// pod is a relay pod of the relay's ReplicaSet.
func pod(name string, phase corev1.PodPhase, ip string) *corev1.Pod {
	return &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Name: name, Namespace: testNamespace, UID: types.UID("uid-" + name), Labels: podLabels,
			OwnerReferences: controllerRef("ReplicaSet", "pylon-llama-l2-relay-6d5f", replicaSetUID),
		},
		Status: corev1.PodStatus{Phase: phase, PodIP: ip},
	}
}

func relayObjects(pods ...client.Object) []client.Object {
	return append([]client.Object{deployment(), replicaSet("pylon-llama-l2-relay-6d5f", replicaSetUID, deployUID)}, pods...)
}

// clock is a settable clock for MaxReuse.
type clock struct{ now time.Time }

func (c *clock) Now() time.Time             { return c.now }
func (c *clock) advance(d time.Duration)    { c.now = c.now.Add(d) }
func newClock() *clock                      { return &clock{now: time.Date(2026, 12, 6, 0, 0, 0, 0, time.UTC)} }
func (c *clock) observe(o *Observer) *clock { o.Now = c.Now; return c }

func newObserver(t *testing.T, p *fakeRelays, m *metrics.Metrics, objs ...client.Object) *Observer {
	t.Helper()
	scheme := runtime.NewScheme()
	require.NoError(t, clientgoscheme.AddToScheme(scheme))
	c := fake.NewClientBuilder().WithScheme(scheme).WithObjects(objs...).Build()
	o := New(c, m)
	o.MetricsURL = func(pod *corev1.Pod) string { return p.URL + "/" + pod.Name }
	return o
}

// D-DEP-12 (SRD MDL-16, OBS-11): one scrape per running pod of the relay.
func TestRead(t *testing.T) {
	p := newFakeRelays(t)
	p.expose("pylon-llama-a", map[string]bool{"sg-0": true, "sg-1": false})
	p.expose("pylon-llama-b", map[string]bool{"sg-1": true})
	m := metrics.New()
	reg := prometheus.NewRegistry()
	require.NoError(t, m.Register(reg))
	o := newObserver(t, p, m, relayObjects(
		pod("pylon-llama-b", corev1.PodRunning, "10.0.0.2"),
		pod("pylon-llama-a", corev1.PodRunning, "10.0.0.1"),
		pod("pylon-llama-c", corev1.PodRunning, "10.0.0.3"),
		pod("pylon-llama-d", corev1.PodPending, ""),
		pod("pylon-llama-e", corev1.PodRunning, ""),
		pod("pylon-llama-old", corev1.PodFailed, "10.0.0.4"),
	)...)

	snap, err := o.Read(context.Background(), target)
	require.NoError(t, err)
	assert.Equal(t, []Pod{
		{Name: "pylon-llama-a", Running: true, Scraped: true, Sample: Sample{Relay: true, Member: 1, NotMember: 1}},
		{Name: "pylon-llama-b", Running: true, Scraped: true, Sample: Sample{Relay: true, Member: 1}},
		{Name: "pylon-llama-c", Running: true},
		{Name: "pylon-llama-d"},
		{Name: "pylon-llama-e", Running: true},
	}, snap.Pods)
	assert.Equal(t, 4, snap.Running())
	assert.Equal(t, 2, snap.Unscraped(), "c answered 503 and e has no IP")
	assert.Equal(t, 2, snap.Unknown(), "neither has an earlier reading")
	assert.Equal(t, 2, snap.MemberPods())
	assert.Equal(t, 1, snap.Members(), "the best count: the relay does not name the replicas")
	assert.Equal(t, []pylonv1alpha1.L2ReplicaStatus{
		{Pod: "pylon-llama-a", MemberOf: 1, Stargates: 2},
		{Pod: "pylon-llama-b", MemberOf: 1, Stargates: 1},
		{Pod: "pylon-llama-c"},
		{Pod: "pylon-llama-d"},
		{Pod: "pylon-llama-e"},
	}, snap.Replicas())

	families, err := reg.Gather()
	require.NoError(t, err)
	var failures float64
	for _, fam := range families {
		if fam.GetName() == "nvcf_pylon_operator_scrape_failures_total" {
			for _, mm := range fam.GetMetric() {
				failures += mm.GetCounter().GetValue()
			}
		}
	}
	assert.Equal(t, 1.0, failures)
}

// D-DEP-14 (SRD MDL-18): a pod counts only when its controller is a
// ReplicaSet the relay Deployment controls, and the endpoint controls
// that Deployment. A pod that merely carries the labels, and reports itself
// a member, is ignored.
func TestReadCountsOnlyTheRelaysPods(t *testing.T) {
	p := newFakeRelays(t)
	for _, name := range []string{"pylon-llama-a", "impostor-bare", "impostor-foreign-rs", "impostor-other-kind", "impostor-other-deploy"} {
		p.expose(name, map[string]bool{"sg-0": true})
	}
	bare := pod("impostor-bare", corev1.PodRunning, "10.0.0.8")
	bare.OwnerReferences = nil
	foreignRS := pod("impostor-foreign-rs", corev1.PodRunning, "10.0.0.8")
	foreignRS.OwnerReferences = controllerRef("ReplicaSet", "pylon-llama-l2-relay-6d5f", "uid-unknown-rs")
	otherKind := pod("impostor-other-kind", corev1.PodRunning, "10.0.0.8")
	otherKind.OwnerReferences = controllerRef("StatefulSet", "pylon-llama-l2-relay-6d5f", replicaSetUID)
	otherDeploy := pod("impostor-other-deploy", corev1.PodRunning, "10.0.0.8")
	otherDeploy.OwnerReferences = controllerRef("ReplicaSet", "rogue", "uid-rogue-rs")
	objs := relayObjects(pod("pylon-llama-a", corev1.PodRunning, "10.0.0.1"), bare, foreignRS, otherKind, otherDeploy,
		replicaSet("rogue", "uid-rogue-rs", "uid-rogue-deploy"))
	o := newObserver(t, p, nil, objs...)

	snap, err := o.Read(context.Background(), target)
	require.NoError(t, err)
	require.Len(t, snap.Pods, 1)
	assert.Equal(t, "pylon-llama-a", snap.Pods[0].Name)

	// A Deployment the endpoint does not control, or none, has no pods.
	foreign := deployment()
	foreign.OwnerReferences[0].UID = "uid-someone-else"
	for name, objs := range map[string][]client.Object{
		"not the endpoint's": append([]client.Object{foreign, replicaSet("pylon-llama-l2-relay-6d5f", replicaSetUID, deployUID)}, pod("pylon-llama-a", corev1.PodRunning, "10.0.0.1")),
		"no Deployment":      {replicaSet("pylon-llama-l2-relay-6d5f", replicaSetUID, deployUID), pod("pylon-llama-a", corev1.PodRunning, "10.0.0.1")},
	} {
		snap, err := newObserver(t, p, nil, objs...).Read(context.Background(), target)
		require.NoError(t, err, name)
		assert.Empty(t, snap.Pods, name)
	}
}

// A failed scrape is not "not a member": the pod's last good reading stands
// in for MaxReuse, then its membership is unknown.
func TestReadReusesTheLastReading(t *testing.T) {
	p := newFakeRelays(t)
	p.expose("pylon-llama-a", map[string]bool{"sg-0": true})
	o := newObserver(t, p, nil, relayObjects(pod("pylon-llama-a", corev1.PodRunning, "10.0.0.1"))...)
	c := newClock().observe(o)
	read := func() Pod {
		t.Helper()
		snap, err := o.Read(context.Background(), target)
		require.NoError(t, err)
		require.Len(t, snap.Pods, 1)
		return snap.Pods[0]
	}
	member := Sample{Relay: true, Member: 1}
	assert.Equal(t, Pod{Name: "pylon-llama-a", Running: true, Scraped: true, Sample: member}, read())

	p.fail("pylon-llama-a")
	c.advance(DefaultMaxReuse)
	got := read()
	assert.Equal(t, Pod{Name: "pylon-llama-a", Running: true, Reused: true, Sample: member}, got, "the reading of MaxReuse ago stands in")
	assert.True(t, got.Known())

	c.advance(time.Millisecond)
	got = read()
	assert.Equal(t, Pod{Name: "pylon-llama-a", Running: true}, got, "older than MaxReuse: unknown")
	assert.False(t, got.Known())

	// A fresh reading counts again, and starts a new window.
	p.expose("pylon-llama-a", map[string]bool{"sg-0": false})
	assert.True(t, read().Scraped)
	p.fail("pylon-llama-a")
	c.advance(time.Second)
	assert.Equal(t, Sample{Relay: true, NotMember: 1}, read().Sample)
}

// D-DEP-12 (SRD MDL-16): a single replica whose scrapes fail every other
// time stays routable; no flapping.
func TestFlappingSingleReplicaStaysRoutable(t *testing.T) {
	p := newFakeRelays(t)
	o := newObserver(t, p, nil, relayObjects(pod("pylon-llama-a", corev1.PodRunning, "10.0.0.1"))...)
	c := newClock().observe(o)
	st := transport.State{RelayDeploymentName: "pylon-llama-l2-relay", RelayDesiredReplicas: 2}
	for i := range 12 {
		if i%2 == 0 {
			p.expose("pylon-llama-a", map[string]bool{"sg-0": true, "sg-1": true})
		} else {
			p.fail("pylon-llama-a")
		}
		snap, err := o.Read(context.Background(), target)
		require.NoError(t, err)
		routable := Routable(snap, st, time.Time{})
		assert.Equal(t, metav1.ConditionTrue, routable.Status, "scrape %d", i)
		assert.Equal(t, metav1.ConditionTrue, Coverage(snap, routable).Status, "scrape %d", i)
		c.advance(5 * time.Second)
	}
}

func TestReadErrors(t *testing.T) {
	scheme := runtime.NewScheme()
	require.NoError(t, clientgoscheme.AddToScheme(scheme))
	for _, tt := range []struct {
		name    string
		funcs   interceptor.Funcs
		wantErr string
	}{
		{
			name: "Deployment",
			funcs: interceptor.Funcs{Get: func(context.Context, client.WithWatch, client.ObjectKey, client.Object, ...client.GetOption) error {
				return fmt.Errorf("cache not synced")
			}},
			wantErr: "reading the relay Deployment: cache not synced",
		},
		{
			name: "ReplicaSets",
			funcs: interceptor.Funcs{List: func(ctx context.Context, c client.WithWatch, list client.ObjectList, opts ...client.ListOption) error {
				if _, ok := list.(*appsv1.ReplicaSetList); ok {
					return fmt.Errorf("cache not synced")
				}
				return c.List(ctx, list, opts...)
			}},
			wantErr: "listing relay ReplicaSets: cache not synced",
		},
		{
			name: "pods",
			funcs: interceptor.Funcs{List: func(ctx context.Context, c client.WithWatch, list client.ObjectList, opts ...client.ListOption) error {
				if _, ok := list.(*corev1.PodList); ok {
					return fmt.Errorf("cache not synced")
				}
				return c.List(ctx, list, opts...)
			}},
			wantErr: "listing relay pods: cache not synced",
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			c := fake.NewClientBuilder().WithScheme(scheme).WithObjects(relayObjects()...).WithInterceptorFuncs(tt.funcs).Build()
			_, err := New(c, nil).Read(context.Background(), target)
			assert.EqualError(t, err, tt.wantErr)
		})
	}
}

func TestEmptySnapshot(t *testing.T) {
	var s Snapshot
	assert.Zero(t, s.Members())
	assert.Zero(t, s.MemberPods())
	assert.Nil(t, s.Replicas())
	assert.Zero(t, s.Running())
	assert.Zero(t, s.Unknown())
}

func TestNextScrapeJitterBounds(t *testing.T) {
	const interval = 5 * time.Second
	o := &Observer{}
	assert.Zero(t, o.NextScrape(0))
	assert.Zero(t, o.NextScrape(-time.Second))

	o.Rand = func() float64 { return 0 }
	assert.Equal(t, 4500*time.Millisecond, o.NextScrape(interval))
	o.Rand = func() float64 { return 0.5 }
	assert.Equal(t, interval, o.NextScrape(interval))
	o.Rand = func() float64 { return 0.999999 }
	assert.Less(t, o.NextScrape(interval), 5500*time.Millisecond)

	o = New(nil, nil)
	var got []time.Duration
	for range 1000 {
		d := o.NextScrape(interval)
		require.GreaterOrEqual(t, d, 4500*time.Millisecond)
		require.Less(t, d, 5500*time.Millisecond)
		got = append(got, d)
	}
	sort.Slice(got, func(i, j int) bool { return got[i] < got[j] })
	assert.Less(t, got[0], interval, "some requeues are earlier")
	assert.Greater(t, got[len(got)-1], interval, "some are later")
	assert.Positive(t, (&Observer{}).NextScrape(interval))
}

func TestDefaults(t *testing.T) {
	o := New(nil, nil)
	assert.Equal(t, DefaultTimeout, o.Timeout)
	assert.Equal(t, 15*time.Second, o.MaxReuse, "three default scrape intervals")
	assert.Equal(t, DefaultMaxParallel, o.MaxParallel)
	assert.Equal(t, 2*DefaultTimeout, o.Deadline)
	assert.Equal(t, DefaultMaxParallel, (&Observer{}).maxParallel())
	assert.Equal(t, DefaultDeadline, (&Observer{}).deadline())
	assert.Equal(t, DefaultMaxInFlight, NewPoller(o).MaxInFlight)
	assert.NotNil(t, o.Client)
	assert.WithinDuration(t, time.Now(), o.now(), time.Minute)
	assert.WithinDuration(t, time.Now(), (&Observer{}).now(), time.Minute)
	assert.Equal(t, "http://10.0.0.9:8080/metrics", o.MetricsURL(&corev1.Pod{Status: corev1.PodStatus{PodIP: "10.0.0.9"}}))
}

// newObserverWith is newObserver with a handler of its own for every pod.
func newObserverWith(t *testing.T, h http.Handler, objs ...client.Object) *Observer {
	t.Helper()
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	scheme := runtime.NewScheme()
	require.NoError(t, clientgoscheme.AddToScheme(scheme))
	o := New(fake.NewClientBuilder().WithScheme(scheme).WithObjects(objs...).Build(), nil)
	o.MetricsURL = func(pod *corev1.Pod) string { return srv.URL + "/" + pod.Name }
	return o
}

// The relay image is the tenant's, so a redirect is a failed scrape and is
// never followed.
func TestReadFollowsNoRedirect(t *testing.T) {
	var followed atomic.Bool
	elsewhere := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		followed.Store(true)
		_, _ = w.Write([]byte(relayText(1, nil)))
	}))
	t.Cleanup(elsewhere.Close)
	o := newObserverWith(t, http.RedirectHandler(elsewhere.URL+"/internal", http.StatusFound),
		relayObjects(pod("pylon-llama-a", corev1.PodRunning, "10.0.0.1"))...)
	snap, err := o.Read(context.Background(), target)
	require.NoError(t, err)
	require.Len(t, snap.Pods, 1)
	assert.False(t, snap.Pods[0].Scraped)
	assert.Equal(t, 1, snap.Unscraped())
	assert.False(t, followed.Load(), "the redirect is not followed")
}

// D-DEP-12 (SRD OBS-11): one relay's pods are scraped at most
// MaxParallel at once.
func TestReadBoundsParallelScrapes(t *testing.T) {
	var mu sync.Mutex
	inFlight, peak := 0, 0
	h := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		mu.Lock()
		inFlight++
		peak = max(peak, inFlight)
		mu.Unlock()
		time.Sleep(20 * time.Millisecond)
		mu.Lock()
		inFlight--
		mu.Unlock()
		_, _ = w.Write([]byte(relayText(1, nil)))
	})
	var pods []client.Object
	for i := range 12 {
		pods = append(pods, pod(fmt.Sprintf("pylon-llama-%02d", i), corev1.PodRunning, "10.0.0.1"))
	}
	o := newObserverWith(t, h, relayObjects(pods...)...)
	o.MaxParallel = 3
	snap, err := o.Read(context.Background(), target)
	require.NoError(t, err)
	assert.Equal(t, 12, snap.MemberPods())
	assert.LessOrEqual(t, peak, 3)
	assert.Positive(t, peak)
}

// D-DEP-12 (SRD OBS-11): one Read ends at its deadline however many pods
// hang; a pod not scraped by then is a failed scrape.
func TestReadDeadline(t *testing.T) {
	release := make(chan struct{})
	t.Cleanup(func() { close(release) })
	h := http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		select {
		case <-r.Context().Done():
		case <-release:
		}
	})
	var pods []client.Object
	for i := range 4 {
		pods = append(pods, pod(fmt.Sprintf("pylon-llama-%02d", i), corev1.PodRunning, "10.0.0.1"))
	}
	o := newObserverWith(t, h, relayObjects(pods...)...)
	m := metrics.New()
	o.Metrics = m
	o.MaxParallel = 1
	o.Timeout = time.Minute
	o.Deadline = 100 * time.Millisecond
	start := time.Now()
	snap, err := o.Read(context.Background(), target)
	require.NoError(t, err)
	assert.Less(t, time.Since(start), 5*time.Second)
	assert.Equal(t, 4, snap.Unscraped())
	reg := prometheus.NewRegistry()
	require.NoError(t, m.Register(reg))
	families, err := reg.Gather()
	require.NoError(t, err)
	var failures float64
	for _, f := range families {
		if f.GetName() == "nvcf_pylon_operator_scrape_failures_total" {
			for _, s := range f.GetMetric() {
				failures += s.GetCounter().GetValue()
			}
		}
	}
	assert.Equal(t, 4.0, failures, "each pod counts one failure")
}

// D-DEP-12 (SRD MDL-16, OBS-11): a pod being deleted is read as
// Terminating, so DeclarationNotApplied does not count it while it drains.
func TestReadMarksTerminatingPods(t *testing.T) {
	p := newFakeRelays(t)
	p.expose("pylon-llama-a", map[string]bool{"sg-0": true})
	p.expose("pylon-llama-b", map[string]bool{"sg-0": true})
	draining := pod("pylon-llama-b", corev1.PodRunning, "10.0.0.2")
	draining.DeletionTimestamp = ptr.To(metav1.NewTime(time.Date(2026, 12, 7, 0, 0, 0, 0, time.UTC)))
	draining.Finalizers = []string{"test.pylon.nvidia.com/hold"}
	o := newObserver(t, p, nil, relayObjects(pod("pylon-llama-a", corev1.PodRunning, "10.0.0.1"), draining)...)

	snap, err := o.Read(context.Background(), target)
	require.NoError(t, err)
	require.Len(t, snap.Pods, 2)
	assert.False(t, snap.Pods[0].Terminating)
	assert.True(t, snap.Pods[1].Terminating)
	assert.True(t, snap.Pods[1].Scraped, "a pod being deleted is still read")
	assert.Equal(t, 2, snap.MemberPods())
}

// D-DEP-12 (SRD MDL-16, OBS-11): a pod's start is its relay container's
// current start, which restarts the no-replica grace.
func TestReadRelayStart(t *testing.T) {
	p := newFakeRelays(t)
	p.expose("pylon-llama-a", map[string]bool{})
	p.expose("pylon-llama-b", map[string]bool{})
	started := time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC)
	a := pod("pylon-llama-a", corev1.PodRunning, "10.0.0.1")
	a.Status.ContainerStatuses = []corev1.ContainerStatus{
		{Name: "sidecar", State: corev1.ContainerState{Running: &corev1.ContainerStateRunning{StartedAt: metav1.NewTime(started.Add(time.Hour))}}},
		{Name: transport.RelayContainerName, State: corev1.ContainerState{Running: &corev1.ContainerStateRunning{StartedAt: metav1.NewTime(started)}}},
	}
	b := pod("pylon-llama-b", corev1.PodRunning, "10.0.0.2")
	b.Status.ContainerStatuses = []corev1.ContainerStatus{
		{Name: transport.RelayContainerName, State: corev1.ContainerState{Waiting: &corev1.ContainerStateWaiting{Reason: "CrashLoopBackOff"}}},
	}
	snap, err := newObserver(t, p, nil, relayObjects(a, b)...).Read(context.Background(), target)
	require.NoError(t, err)
	require.Len(t, snap.Pods, 2)
	assert.True(t, snap.Pods[0].Started.Equal(started), "the relay container, not the sidecar")
	assert.True(t, snap.Pods[1].Started.IsZero(), "not running")
}
