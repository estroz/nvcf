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

var podLabels = map[string]string{transport.NameLabel: transport.NameLabelValue, transport.EndpointLabel: "llama"}

var target = Target{Namespace: testNamespace, DeploymentName: "pylon-llama", PodLabels: podLabels, OwnerUID: endpointUID}

// fakePylons serves one exposition per pod name at /<pod>; a pod without
// one answers 503.
type fakePylons struct {
	*httptest.Server
	mu    sync.Mutex
	texts map[string]string
}

func newFakePylons(t *testing.T) *fakePylons {
	t.Helper()
	p := &fakePylons{texts: map[string]string{}}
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

func (p *fakePylons) expose(pod string, members map[string]bool) {
	var b strings.Builder
	b.WriteString("# TYPE pylon_l2_stargate_member gauge\n")
	for id, member := range members {
		v := 0
		if member {
			v = 1
		}
		fmt.Fprintf(&b, "pylon_l2_stargate_member{stargate=%q} %d\n", id, v)
	}
	p.mu.Lock()
	p.texts[pod] = b.String()
	p.mu.Unlock()
}

// fail makes pod's metrics endpoint answer 503.
func (p *fakePylons) fail(pod string) {
	p.mu.Lock()
	delete(p.texts, pod)
	p.mu.Unlock()
}

func controllerRef(kind, name string, uid types.UID) []metav1.OwnerReference {
	return []metav1.OwnerReference{{APIVersion: "apps/v1", Kind: kind, Name: name, UID: uid, Controller: ptr.To(true)}}
}

// deployment is the transport Deployment, controlled by the endpoint.
func deployment() *appsv1.Deployment {
	return &appsv1.Deployment{ObjectMeta: metav1.ObjectMeta{
		Name: "pylon-llama", Namespace: testNamespace, UID: deployUID, Labels: podLabels,
		OwnerReferences: []metav1.OwnerReference{{APIVersion: "pylon.nvidia.com/v1alpha1", Kind: "InferenceEndpoint", Name: "llama", UID: endpointUID, Controller: ptr.To(true)}},
	}}
}

// replicaSet is a ReplicaSet with the transport's labels controlled by the
// Deployment with UID owner.
func replicaSet(name string, uid, owner types.UID) *appsv1.ReplicaSet {
	return &appsv1.ReplicaSet{ObjectMeta: metav1.ObjectMeta{
		Name: name, Namespace: testNamespace, UID: uid, Labels: podLabels,
		OwnerReferences: controllerRef("Deployment", "pylon-llama", owner),
	}}
}

// pod is a transport pod of the transport's ReplicaSet.
func pod(name string, phase corev1.PodPhase, ip string) *corev1.Pod {
	return &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Name: name, Namespace: testNamespace, UID: types.UID("uid-" + name), Labels: podLabels,
			OwnerReferences: controllerRef("ReplicaSet", "pylon-llama-6d5f", replicaSetUID),
		},
		Status: corev1.PodStatus{Phase: phase, PodIP: ip},
	}
}

func transportObjects(pods ...client.Object) []client.Object {
	return append([]client.Object{deployment(), replicaSet("pylon-llama-6d5f", replicaSetUID, deployUID)}, pods...)
}

// clock is a settable clock for MaxReuse.
type clock struct{ now time.Time }

func (c *clock) Now() time.Time             { return c.now }
func (c *clock) advance(d time.Duration)    { c.now = c.now.Add(d) }
func newClock() *clock                      { return &clock{now: time.Date(2026, 12, 6, 0, 0, 0, 0, time.UTC)} }
func (c *clock) observe(o *Observer) *clock { o.Now = c.Now; return c }

func newObserver(t *testing.T, p *fakePylons, m *metrics.Metrics, objs ...client.Object) *Observer {
	t.Helper()
	scheme := runtime.NewScheme()
	require.NoError(t, clientgoscheme.AddToScheme(scheme))
	c := fake.NewClientBuilder().WithScheme(scheme).WithObjects(objs...).Build()
	o := New(c, m)
	o.MetricsURL = func(pod *corev1.Pod) string { return p.URL + "/" + pod.Name }
	return o
}

// D-DEP-12 (SRD MDL-15, OBS-11): one scrape per running pod of the
// transport.
func TestRead(t *testing.T) {
	p := newFakePylons(t)
	p.expose("pylon-llama-a", map[string]bool{"sg-0": true, "sg-1": false})
	p.expose("pylon-llama-b", map[string]bool{"sg-1": true})
	m := metrics.New()
	reg := prometheus.NewRegistry()
	require.NoError(t, m.Register(reg))
	o := newObserver(t, p, m, transportObjects(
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
		{Name: "pylon-llama-a", Running: true, Scraped: true, Sample: Sample{Stargates: map[string]bool{"sg-0": true, "sg-1": false}, Proxy: true}},
		{Name: "pylon-llama-b", Running: true, Scraped: true, Sample: Sample{Stargates: map[string]bool{"sg-1": true}, Proxy: true}},
		{Name: "pylon-llama-c", Running: true},
		{Name: "pylon-llama-d"},
		{Name: "pylon-llama-e", Running: true},
	}, snap.Pods)
	assert.Equal(t, 4, snap.Running())
	assert.Equal(t, 2, snap.Unscraped(), "c answered 503 and e has no IP")
	assert.Equal(t, 2, snap.Unknown(), "neither has an earlier reading")
	assert.Equal(t, 2, snap.MemberPods())
	assert.Equal(t, []string{"sg-0", "sg-1"}, snap.Members())
	assert.Equal(t, []string{"sg-0", "sg-1"}, snap.Listed())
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

// D-DEP-14 (SRD MDL-17): a pod counts only when its controller is a
// ReplicaSet the transport Deployment controls, and the endpoint controls
// that Deployment. A pod that merely carries the labels, and reports itself
// a member, is ignored.
func TestReadCountsOnlyTheTransportsPods(t *testing.T) {
	p := newFakePylons(t)
	for _, name := range []string{"pylon-llama-a", "impostor-bare", "impostor-foreign-rs", "impostor-other-kind", "impostor-other-deploy"} {
		p.expose(name, map[string]bool{"sg-0": true})
	}
	bare := pod("impostor-bare", corev1.PodRunning, "10.0.0.8")
	bare.OwnerReferences = nil
	foreignRS := pod("impostor-foreign-rs", corev1.PodRunning, "10.0.0.8")
	foreignRS.OwnerReferences = controllerRef("ReplicaSet", "pylon-llama-6d5f", "uid-unknown-rs")
	otherKind := pod("impostor-other-kind", corev1.PodRunning, "10.0.0.8")
	otherKind.OwnerReferences = controllerRef("StatefulSet", "pylon-llama-6d5f", replicaSetUID)
	otherDeploy := pod("impostor-other-deploy", corev1.PodRunning, "10.0.0.8")
	otherDeploy.OwnerReferences = controllerRef("ReplicaSet", "rogue", "uid-rogue-rs")
	objs := transportObjects(pod("pylon-llama-a", corev1.PodRunning, "10.0.0.1"), bare, foreignRS, otherKind, otherDeploy,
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
		"not the endpoint's": append([]client.Object{foreign, replicaSet("pylon-llama-6d5f", replicaSetUID, deployUID)}, pod("pylon-llama-a", corev1.PodRunning, "10.0.0.1")),
		"no Deployment":      {replicaSet("pylon-llama-6d5f", replicaSetUID, deployUID), pod("pylon-llama-a", corev1.PodRunning, "10.0.0.1")},
	} {
		snap, err := newObserver(t, p, nil, objs...).Read(context.Background(), target)
		require.NoError(t, err, name)
		assert.Empty(t, snap.Pods, name)
	}
}

// A failed scrape is not "not a member": the pod's last good reading stands
// in for MaxReuse, then its membership is unknown.
func TestReadReusesTheLastReading(t *testing.T) {
	p := newFakePylons(t)
	p.expose("pylon-llama-a", map[string]bool{"sg-0": true})
	o := newObserver(t, p, nil, transportObjects(pod("pylon-llama-a", corev1.PodRunning, "10.0.0.1"))...)
	c := newClock().observe(o)
	read := func() Pod {
		t.Helper()
		snap, err := o.Read(context.Background(), target)
		require.NoError(t, err)
		require.Len(t, snap.Pods, 1)
		return snap.Pods[0]
	}
	member := Sample{Stargates: map[string]bool{"sg-0": true}, Proxy: true}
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
	assert.Equal(t, Sample{Stargates: map[string]bool{"sg-0": false}, Proxy: true}, read().Sample)
}

// D-DEP-12 (SRD MDL-15): a single replica whose scrapes fail every other
// time stays routable; no flapping.
func TestFlappingSingleReplicaStaysRoutable(t *testing.T) {
	p := newFakePylons(t)
	o := newObserver(t, p, nil, transportObjects(pod("pylon-llama-a", corev1.PodRunning, "10.0.0.1"))...)
	c := newClock().observe(o)
	st := transport.State{DeploymentName: "pylon-llama", DesiredReplicas: 1}
	for i := range 12 {
		if i%2 == 0 {
			p.expose("pylon-llama-a", map[string]bool{"sg-0": true, "sg-1": true})
		} else {
			p.fail("pylon-llama-a")
		}
		snap, err := o.Read(context.Background(), target)
		require.NoError(t, err)
		routable := Routable(snap, true, st, time.Time{})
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
			wantErr: "reading the transport Deployment: cache not synced",
		},
		{
			name: "ReplicaSets",
			funcs: interceptor.Funcs{List: func(ctx context.Context, c client.WithWatch, list client.ObjectList, opts ...client.ListOption) error {
				if _, ok := list.(*appsv1.ReplicaSetList); ok {
					return fmt.Errorf("cache not synced")
				}
				return c.List(ctx, list, opts...)
			}},
			wantErr: "listing transport ReplicaSets: cache not synced",
		},
		{
			name: "pods",
			funcs: interceptor.Funcs{List: func(ctx context.Context, c client.WithWatch, list client.ObjectList, opts ...client.ListOption) error {
				if _, ok := list.(*corev1.PodList); ok {
					return fmt.Errorf("cache not synced")
				}
				return c.List(ctx, list, opts...)
			}},
			wantErr: "listing transport pods: cache not synced",
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			c := fake.NewClientBuilder().WithScheme(scheme).WithObjects(transportObjects()...).WithInterceptorFuncs(tt.funcs).Build()
			_, err := New(c, nil).Read(context.Background(), target)
			assert.EqualError(t, err, tt.wantErr)
		})
	}
}

func snapshot(pods ...Pod) Snapshot { return Snapshot{Pods: pods} }

func running(name string, members map[string]bool) Pod {
	return Pod{Name: name, Running: true, Scraped: members != nil, Sample: Sample{Stargates: members}}
}

var state = transport.State{DeploymentName: "pylon-llama", DesiredReplicas: 2}

// D-DEP-12 (SRD MDL-15, MDL-02): each L2Routable reason, in order.
func TestRoutable(t *testing.T) {
	tests := []struct {
		name   string
		snap   Snapshot
		ready  bool
		status metav1.ConditionStatus
		reason pylonv1alpha1.L2RoutableReason
		msg    string
	}{
		{
			name:   "member, while the backend is down too",
			snap:   snapshot(running("a", map[string]bool{"sg-0": true, "sg-1": false}), running("b", map[string]bool{"sg-1": false})),
			status: metav1.ConditionTrue, reason: pylonv1alpha1.L2RoutableReasonMember,
			msg: `1 of 2 transport pods are members of 1 Stargate replica ("sg-0")`,
		},
		{
			name:   "a member settles it while another pod is unknown",
			snap:   snapshot(running("a", map[string]bool{"sg-0": true}), running("b", nil)),
			ready:  true,
			status: metav1.ConditionTrue, reason: pylonv1alpha1.L2RoutableReasonMember,
			msg: `1 of 2 transport pods are members of 1 Stargate replica ("sg-0")`,
		},
		{
			name:   "no pod runs",
			snap:   snapshot(Pod{Name: "a"}),
			ready:  true,
			status: metav1.ConditionFalse, reason: pylonv1alpha1.L2RoutableReasonTransportPodsNotRunning,
			msg: `Transport Deployment "pylon-llama" has no running pods (2 desired)`,
		},
		{
			name:   "membership unknown",
			snap:   snapshot(running("a", map[string]bool{"sg-0": false}), running("b", nil)),
			ready:  true,
			status: metav1.ConditionUnknown, reason: pylonv1alpha1.L2RoutableReasonMetricsUnavailable,
			msg: "the metrics of 1 of 2 running transport pods could not be read on port 9089 for several scrape intervals, so their L2 membership is unknown; " +
				"check that the operator can reach the pods (for example a NetworkPolicy) and the pods' logs",
		},
		{
			name:   "waiting for the backend",
			snap:   snapshot(running("a", map[string]bool{"sg-0": false})),
			status: metav1.ConditionFalse, reason: pylonv1alpha1.L2RoutableReasonWaitingForUpstream,
			msg: "Ready is False, so Pylon waits for the backend to answer its health probe before it joins L2",
		},
		{
			name:   "no pool proxy yet, backend not ready",
			snap:   snapshot(running("a", map[string]bool{})),
			status: metav1.ConditionFalse, reason: pylonv1alpha1.L2RoutableReasonWaitingForUpstream,
			msg: "Ready is False and no transport pod has started its pool proxy: Pylon starts it, and joins L2, once the backend answers its health check",
		},
		{
			name:   "no pool proxy yet: Unknown, never False",
			snap:   snapshot(running("a", map[string]bool{}), Pod{Name: "b", Running: true, Reused: true, Sample: Sample{Stargates: map[string]bool{}}}),
			ready:  true,
			status: metav1.ConditionUnknown, reason: pylonv1alpha1.L2RoutableReasonPending,
			msg: "No transport pod has started its pool proxy yet (they export no L2 metrics): Pylon starts it once the backend answers Pylon's own health check",
		},
		{
			name:   "nothing reported yet: Unknown, above waiting for the backend",
			snap:   snapshot(Pod{Name: "a", Running: true, Scraped: true, Sample: Sample{Proxy: true, Stargates: map[string]bool{}}}),
			status: metav1.ConditionUnknown, reason: pylonv1alpha1.L2RoutableReasonPending,
			msg: "No transport pod reports a Stargate replica yet; Pylon is dialing",
		},
		{
			name:   "listed, member of none",
			snap:   snapshot(running("a", map[string]bool{"sg-0": false, "sg-1": false})),
			ready:  true,
			status: metav1.ConditionFalse, reason: pylonv1alpha1.L2RoutableReasonNotMember,
			msg: `The transport pods report 2 Stargate replicas ("sg-0", "sg-1"), but none counts a pod a member: the announcement is pending or Stargate refused it. ` +
				"Stargate's reason is in the transport pods' logs; check the namespace's routing key, model and service account in Stargate's issuer registry",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			v := Routable(tt.snap, tt.ready, state, time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC))
			assert.Equal(t, Verdict[pylonv1alpha1.L2RoutableReason]{Status: tt.status, Reason: tt.reason, Message: tt.msg}, v)
		})
	}
}

// D-DEP-12 (SRD MDL-15, OBS-11): coverage of every reported Stargate replica
// by some transport pod.
func TestCoverage(t *testing.T) {
	member := Verdict[pylonv1alpha1.L2RoutableReason]{Status: metav1.ConditionTrue, Reason: pylonv1alpha1.L2RoutableReasonMember}

	// Two pods split the replicas between them: covered.
	split := snapshot(running("a", map[string]bool{"sg-0": true, "sg-1": false}), running("b", map[string]bool{"sg-1": true}))
	assert.Equal(t, Verdict[pylonv1alpha1.L2CoverageReason]{
		Status: metav1.ConditionTrue, Reason: pylonv1alpha1.L2CoverageReasonAllStargates,
		Message: `Every Stargate replica the transport pods report counts one of them a member: 2 Stargate replicas ("sg-0", "sg-1")`,
	}, Coverage(split, member))

	partial := snapshot(running("a", map[string]bool{"sg-0": true, "sg-1": false, "sg-2": false, "sg-3": false, "sg-4": false, "sg-5": false}))
	assert.Equal(t, Verdict[pylonv1alpha1.L2CoverageReason]{
		Status: metav1.ConditionFalse, Reason: pylonv1alpha1.L2CoverageReasonPartial,
		Message: `Members of 1 of 6 Stargate replicas; no transport pod is a member of 5 Stargate replicas ("sg-1", "sg-2", "sg-3", and 2 more)`,
	}, Coverage(partial, member))

	// The pod whose metrics are unknown may be the missing member.
	unknown := snapshot(running("a", map[string]bool{"sg-0": true, "sg-1": false}), running("b", nil))
	got := Coverage(unknown, member)
	assert.Equal(t, metav1.ConditionUnknown, got.Status)
	assert.Equal(t, pylonv1alpha1.L2CoverageReasonMetricsUnavailable, got.Reason)
	assert.True(t, strings.HasPrefix(got.Message, `No transport pod is known to be a member of 1 Stargate replica ("sg-1"); the metrics of 1 of 2 running`), got.Message)

	notRoutable := Verdict[pylonv1alpha1.L2RoutableReason]{Status: metav1.ConditionFalse, Reason: pylonv1alpha1.L2RoutableReasonPending}
	assert.Equal(t, Verdict[pylonv1alpha1.L2CoverageReason]{
		Status: metav1.ConditionFalse, Reason: pylonv1alpha1.L2CoverageReasonNotRoutable,
		Message: "L2Routable is False with reason Pending",
	}, Coverage(split, notRoutable))

	unknownRoutable := Verdict[pylonv1alpha1.L2RoutableReason]{Status: metav1.ConditionUnknown, Reason: pylonv1alpha1.L2RoutableReasonMetricsUnavailable}
	assert.Equal(t, Verdict[pylonv1alpha1.L2CoverageReason]{
		Status: metav1.ConditionUnknown, Reason: pylonv1alpha1.L2CoverageReasonMetricsUnavailable,
		Message: "L2Routable is Unknown with reason MetricsUnavailable",
	}, Coverage(unknown, unknownRoutable))
}

func TestEmptySnapshot(t *testing.T) {
	var s Snapshot
	assert.Nil(t, s.Members())
	assert.Nil(t, s.Listed())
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
	assert.Equal(t, "http://10.0.0.9:9089/metrics", o.MetricsURL(&corev1.Pod{Status: corev1.PodStatus{PodIP: "10.0.0.9"}}))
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

// The tenant controls /metrics, so a redirect is a failed scrape and is
// never followed.
func TestReadFollowsNoRedirect(t *testing.T) {
	var followed atomic.Bool
	elsewhere := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		followed.Store(true)
		_, _ = w.Write([]byte("pylon_l2_stargate_member{stargate=\"sg-0\"} 1\n"))
	}))
	t.Cleanup(elsewhere.Close)
	o := newObserverWith(t, http.RedirectHandler(elsewhere.URL+"/internal", http.StatusFound),
		transportObjects(pod("pylon-llama-a", corev1.PodRunning, "10.0.0.1"))...)
	snap, err := o.Read(context.Background(), target)
	require.NoError(t, err)
	require.Len(t, snap.Pods, 1)
	assert.False(t, snap.Pods[0].Scraped)
	assert.Equal(t, 1, snap.Unscraped())
	assert.False(t, followed.Load(), "the redirect is not followed")
}

// D-DEP-12 (SRD OBS-11): one transport's pods are scraped at most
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
		_, _ = w.Write([]byte("pylon_l2_stargate_member{stargate=\"sg-0\"} 1\n"))
	})
	var pods []client.Object
	for i := range 12 {
		pods = append(pods, pod(fmt.Sprintf("pylon-llama-%02d", i), corev1.PodRunning, "10.0.0.1"))
	}
	o := newObserverWith(t, h, transportObjects(pods...)...)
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
	o := newObserverWith(t, h, transportObjects(pods...)...)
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

// Stargate IDs come from the tenant's /metrics: each quoted one is cut to
// maxIDRunes runes and escaped to ASCII, and at most maxListed are quoted.
func TestDescribeCapsStargateIDs(t *testing.T) {
	long := strings.Repeat("s", 10000)
	got := describe([]string{long, "region-a/sg-0", "caf\u00e9\n", "b", "c"})
	assert.Equal(t, `5 Stargate replicas ("`+strings.Repeat("s", maxIDRunes)+`"..., "region-a/sg-0", "caf\u00e9\n", and 2 more)`, got)
	assert.Equal(t, `1 Stargate replica ("`+strings.Repeat(`\u00e9`, maxIDRunes)+`"...)`, describe([]string{strings.Repeat("\u00e9", 1000)}))

	ids := make([]string, 1000)
	for i := range ids {
		ids[i] = fmt.Sprintf("%d-%s", i, long)
	}
	v := Coverage(snapshot(running("a", map[string]bool{ids[0]: true})), Routable(snapshot(running("a", map[string]bool{ids[0]: true})), true, state, time.Time{}))
	assert.Less(t, len(v.Message), 1024)
	for _, r := range describe(ids) {
		assert.Less(t, r, rune(128), "ASCII")
	}
	assert.Less(t, len(describe(ids)), 1024)
}

// D-DEP-12 (SRD MDL-15, OBS-11): a pod being deleted is read as
// Terminating, so DeclarationNotApplied does not count it while it drains.
func TestReadMarksTerminatingPods(t *testing.T) {
	p := newFakePylons(t)
	p.expose("pylon-llama-a", map[string]bool{"sg-0": true})
	p.expose("pylon-llama-b", map[string]bool{"sg-0": true})
	draining := pod("pylon-llama-b", corev1.PodRunning, "10.0.0.2")
	draining.DeletionTimestamp = ptr.To(metav1.NewTime(time.Date(2026, 12, 7, 0, 0, 0, 0, time.UTC)))
	draining.Finalizers = []string{"test.pylon.nvidia.com/hold"}
	o := newObserver(t, p, nil, transportObjects(pod("pylon-llama-a", corev1.PodRunning, "10.0.0.1"), draining)...)

	snap, err := o.Read(context.Background(), target)
	require.NoError(t, err)
	require.Len(t, snap.Pods, 2)
	assert.False(t, snap.Pods[0].Terminating)
	assert.True(t, snap.Pods[1].Terminating)
	assert.True(t, snap.Pods[1].Scraped, "a pod being deleted is still read")
	assert.Equal(t, 2, snap.MemberPods())
}

// D-DEP-12 (SRD MDL-15, OBS-11): a pod's start is its Pylon container's
// current start, which restarts the no-replica grace.
func TestReadPylonStart(t *testing.T) {
	p := newFakePylons(t)
	p.expose("pylon-llama-a", map[string]bool{})
	p.expose("pylon-llama-b", map[string]bool{})
	started := time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC)
	a := pod("pylon-llama-a", corev1.PodRunning, "10.0.0.1")
	a.Status.ContainerStatuses = []corev1.ContainerStatus{
		{Name: "sidecar", State: corev1.ContainerState{Running: &corev1.ContainerStateRunning{StartedAt: metav1.NewTime(started.Add(time.Hour))}}},
		{Name: transport.ContainerName, State: corev1.ContainerState{Running: &corev1.ContainerStateRunning{StartedAt: metav1.NewTime(started)}}},
	}
	b := pod("pylon-llama-b", corev1.PodRunning, "10.0.0.2")
	b.Status.ContainerStatuses = []corev1.ContainerStatus{
		{Name: transport.ContainerName, State: corev1.ContainerState{Waiting: &corev1.ContainerStateWaiting{Reason: "CrashLoopBackOff"}}},
	}
	snap, err := newObserver(t, p, nil, transportObjects(a, b)...).Read(context.Background(), target)
	require.NoError(t, err)
	require.Len(t, snap.Pods, 2)
	assert.True(t, snap.Pods[0].Started.Equal(started), "the Pylon container, not the sidecar")
	assert.True(t, snap.Pods[1].Started.IsZero(), "not running")
}

// D-DEP-12 (SRD MDL-15, OBS-11): a pod's pool proxy start is the first
// reading that shows it running after one that did not, for the same
// container; a restarted container, or a first reading that already shows
// it running, leaves it unknown.
func TestReadProxySince(t *testing.T) {
	p := newFakePylons(t)
	c := newClock()
	started := c.now.Add(-time.Hour)
	running := func(at time.Time) []corev1.ContainerStatus {
		return []corev1.ContainerStatus{{Name: transport.ContainerName, State: corev1.ContainerState{Running: &corev1.ContainerStateRunning{StartedAt: metav1.NewTime(at)}}}}
	}
	a := pod("pylon-llama-a", corev1.PodRunning, "10.0.0.1")
	a.Status.ContainerStatuses = running(started)
	b := pod("pylon-llama-b", corev1.PodRunning, "10.0.0.2")
	b.Status.ContainerStatuses = running(started)
	o := newObserver(t, p, nil, transportObjects(a, b)...)
	c.observe(o)
	waiting := func(name string) {
		p.mu.Lock()
		p.texts[name] = "# TYPE pylon_http_requests_total counter\npylon_http_requests_total 0\n"
		p.mu.Unlock()
	}
	waiting("pylon-llama-a")
	p.expose("pylon-llama-b", map[string]bool{"sg-0": false})
	read := func() Snapshot {
		t.Helper()
		snap, err := o.Read(context.Background(), target)
		require.NoError(t, err)
		require.Len(t, snap.Pods, 2)
		return snap
	}
	snap := read()
	assert.False(t, snap.Pods[0].Sample.Proxy)
	assert.True(t, snap.Pods[0].ProxySince.IsZero())
	assert.True(t, snap.Pods[1].ProxySince.IsZero(), "running at the first reading: unknown")

	c.advance(time.Minute)
	seen := c.now
	p.expose("pylon-llama-a", map[string]bool{"sg-0": false})
	snap = read()
	assert.True(t, snap.Pods[0].Sample.Proxy)
	assert.True(t, snap.Pods[0].ProxySince.Equal(seen), "seen starting")
	assert.True(t, snap.Pods[1].ProxySince.IsZero())

	c.advance(time.Minute)
	snap = read()
	assert.True(t, snap.Pods[0].ProxySince.Equal(seen), "kept while it runs")

	// A failed scrape reuses the reading, start included.
	p.fail("pylon-llama-a")
	c.advance(time.Second)
	snap = read()
	assert.True(t, snap.Pods[0].Reused)
	assert.True(t, snap.Pods[0].ProxySince.Equal(seen))

	// The container restarts and its first reading shows the proxy running:
	// unknown, so the container's own start counts.
	p.expose("pylon-llama-a", map[string]bool{"sg-0": false})
	cl, ok := o.Reader.(client.Client)
	require.True(t, ok)
	live := &corev1.Pod{}
	require.NoError(t, cl.Get(context.Background(), client.ObjectKeyFromObject(a), live))
	live.Status.ContainerStatuses = running(c.now)
	require.NoError(t, cl.Status().Update(context.Background(), live))
	c.advance(time.Second)
	snap = read()
	assert.True(t, snap.Pods[0].Started.Equal(c.now.Add(-time.Second)))
	assert.True(t, snap.Pods[0].ProxySince.IsZero(), "a new container")
}
