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
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"k8s.io/apimachinery/pkg/runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"

	pylonv1alpha1 "github.com/NVIDIA/nvcf/src/compute-plane-services/pylon-operator/api/v1alpha1"
	"github.com/NVIDIA/nvcf/src/compute-plane-services/pylon-operator/internal/metrics"
	"github.com/NVIDIA/nvcf/src/compute-plane-services/pylon-operator/internal/transport"
)

const testNamespace = "models"

var podLabels = map[string]string{transport.NameLabel: transport.NameLabelValue, transport.EndpointLabel: "llama"}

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

func pod(name string, phase corev1.PodPhase, ip string) *corev1.Pod {
	return &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: testNamespace, Labels: podLabels},
		Status:     corev1.PodStatus{Phase: phase, PodIP: ip},
	}
}

func newObserver(t *testing.T, p *fakePylons, m *metrics.Metrics, objs ...client.Object) *Observer {
	t.Helper()
	scheme := runtime.NewScheme()
	require.NoError(t, clientgoscheme.AddToScheme(scheme))
	c := fake.NewClientBuilder().WithScheme(scheme).WithObjects(objs...).Build()
	o := New(c, m)
	o.MetricsURL = func(pod *corev1.Pod) string { return p.URL + "/" + pod.Name }
	return o
}

// D-DEP-12 (SRD MDL-15, OBS-11): one scrape per running pod; a pod that
// cannot be scraped counts as a member of nothing and is counted.
func TestRead(t *testing.T) {
	p := newFakePylons(t)
	p.expose("pylon-llama-a", map[string]bool{"sg-0": true, "sg-1": false})
	p.expose("pylon-llama-b", map[string]bool{"sg-1": true})
	other := pod("pylon-mistral-a", corev1.PodRunning, "10.0.0.9")
	other.Labels = map[string]string{transport.NameLabel: transport.NameLabelValue, transport.EndpointLabel: "mistral"}
	m := metrics.New()
	reg := prometheus.NewRegistry()
	require.NoError(t, m.Register(reg))
	o := newObserver(t, p, m,
		pod("pylon-llama-b", corev1.PodRunning, "10.0.0.2"),
		pod("pylon-llama-a", corev1.PodRunning, "10.0.0.1"),
		pod("pylon-llama-c", corev1.PodRunning, "10.0.0.3"),
		pod("pylon-llama-d", corev1.PodPending, ""),
		pod("pylon-llama-e", corev1.PodRunning, ""),
		pod("pylon-llama-old", corev1.PodFailed, "10.0.0.4"),
		other,
	)

	snap, err := o.Read(context.Background(), testNamespace, podLabels)
	require.NoError(t, err)
	assert.Equal(t, []Pod{
		{Name: "pylon-llama-a", Running: true, Scraped: true, Sample: Sample{Stargates: map[string]bool{"sg-0": true, "sg-1": false}}},
		{Name: "pylon-llama-b", Running: true, Scraped: true, Sample: Sample{Stargates: map[string]bool{"sg-1": true}}},
		{Name: "pylon-llama-c", Running: true},
		{Name: "pylon-llama-d"},
		{Name: "pylon-llama-e", Running: true},
	}, snap.Pods)
	assert.Equal(t, 4, snap.Running())
	assert.Equal(t, 2, snap.Unscraped(), "c answered 503 and e has no IP")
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

func TestReadListError(t *testing.T) {
	scheme := runtime.NewScheme()
	require.NoError(t, clientgoscheme.AddToScheme(scheme))
	c := fake.NewClientBuilder().WithScheme(scheme).WithInterceptorFuncs(interceptor.Funcs{
		List: func(context.Context, client.WithWatch, client.ObjectList, ...client.ListOption) error {
			return fmt.Errorf("cache not synced")
		},
	}).Build()
	_, err := New(c, nil).Read(context.Background(), testNamespace, podLabels)
	assert.EqualError(t, err, "listing transport pods: cache not synced")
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
			name:   "no pod runs",
			snap:   snapshot(Pod{Name: "a"}),
			ready:  true,
			status: metav1.ConditionFalse, reason: pylonv1alpha1.L2RoutableReasonTransportPodsNotRunning,
			msg: `Transport Deployment "pylon-llama" has no running pods (2 desired)`,
		},
		{
			name:   "waiting for the backend",
			snap:   snapshot(running("a", map[string]bool{})),
			status: metav1.ConditionFalse, reason: pylonv1alpha1.L2RoutableReasonWaitingForUpstream,
			msg: "Ready is False, so Pylon waits for the backend to answer its health probe before it joins L2",
		},
		{
			name:   "nothing reported yet, one pod not scraped",
			snap:   snapshot(running("a", map[string]bool{}), running("b", nil)),
			ready:  true,
			status: metav1.ConditionFalse, reason: pylonv1alpha1.L2RoutableReasonPending,
			msg: "No transport pod reports a Stargate replica yet; Pylon is starting or dialing. If this lasts, check the L2 seed and that Stargate's QUIC ingress is reachable from the transport pods (1 of 2 running pods could not be scraped on port 9089)",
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
			v := Routable(tt.snap, tt.ready, state)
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

	notRoutable := Verdict[pylonv1alpha1.L2RoutableReason]{Status: metav1.ConditionFalse, Reason: pylonv1alpha1.L2RoutableReasonPending}
	assert.Equal(t, Verdict[pylonv1alpha1.L2CoverageReason]{
		Status: metav1.ConditionFalse, Reason: pylonv1alpha1.L2CoverageReasonNotRoutable,
		Message: "L2Routable is False with reason Pending",
	}, Coverage(split, notRoutable))
}

func TestEmptySnapshot(t *testing.T) {
	var s Snapshot
	assert.Nil(t, s.Members())
	assert.Nil(t, s.Listed())
	assert.Nil(t, s.Replicas())
	assert.Zero(t, s.Running())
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
	assert.NotNil(t, o.Client)
	assert.Equal(t, "http://10.0.0.9:9089/metrics", o.MetricsURL(&corev1.Pod{Status: corev1.PodStatus{PodIP: "10.0.0.9"}}))
}
