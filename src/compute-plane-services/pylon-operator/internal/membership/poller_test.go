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
	"sync/atomic"
	"testing"
	"time"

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
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"
)

var (
	llamaKey = types.NamespacedName{Namespace: testNamespace, Name: "llama"}
	otherKey = types.NamespacedName{Namespace: "other", Name: "mistral"}
	// otherTarget has no Deployment: its read completes at once with no pods.
	otherTarget = Target{Namespace: "other", DeploymentName: "pylon-mistral", OwnerUID: "uid-mistral"}
)

// gate is a metrics handler that holds every scrape until opened.
type gate struct {
	open    chan struct{}
	waiting atomic.Int32
}

func newGate(t *testing.T) *gate {
	g := &gate{open: make(chan struct{})}
	t.Cleanup(g.release)
	return g
}

func (g *gate) release() {
	select {
	case <-g.open:
	default:
		close(g.open)
	}
}

func (g *gate) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	g.waiting.Add(1)
	select {
	case <-g.open:
		_, _ = w.Write([]byte(relayText(1, nil)))
	case <-r.Context().Done():
	}
}

// notified collects the keys a Poller notifies.
type notified struct {
	ch chan types.NamespacedName
}

func newNotified() *notified { return &notified{ch: make(chan types.NamespacedName, 16)} }

func (n *notified) notify(key types.NamespacedName) { n.ch <- key }

func (n *notified) next(t *testing.T) types.NamespacedName {
	t.Helper()
	select {
	case key := <-n.ch:
		return key
	case <-time.After(5 * time.Second):
		t.Fatal("no read completed")
		return types.NamespacedName{}
	}
}

// startPoller runs p like the manager does, until the test ends.
func startPoller(t *testing.T, p *Poller) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = p.Start(ctx)
	}()
	t.Cleanup(func() { cancel(); <-done })
	require.Eventually(t, func() bool {
		p.mu.Lock()
		defer p.mu.Unlock()
		return p.ctx != nil
	}, 5*time.Second, time.Millisecond)
}

// D-DEP-12 (SRD MDL-16, OBS-11), D-DEP-14 (SRD MDL-18): a reconcile never
// waits on a transport pod's network. Latest returns at once, the read runs
// in the background and its completion is notified.
func TestPollerReadsInTheBackground(t *testing.T) {
	g := newGate(t)
	o := newObserverWith(t, g, relayObjects(pod("pylon-llama-a", corev1.PodRunning, "10.0.0.1"))...)
	c := newClock().observe(o)
	n := newNotified()
	p := NewPoller(o)
	p.Notify = n.notify
	startPoller(t, p)

	start := time.Now()
	_, _, ok := p.Latest(context.Background(), llamaKey, target, 5*time.Second)
	assert.False(t, ok, "no read has completed")
	require.Eventually(t, func() bool { return g.waiting.Load() == 1 }, 5*time.Second, time.Millisecond)
	_, _, ok = p.Latest(context.Background(), llamaKey, target, 5*time.Second)
	assert.False(t, ok)
	assert.Less(t, time.Since(start), time.Second, "Latest never waits for the scrape")
	assert.Equal(t, int32(1), g.waiting.Load(), "one read at a time per endpoint")

	// Another endpoint is not delayed by the hanging one.
	_, _, _ = p.Latest(context.Background(), otherKey, otherTarget, 5*time.Second)
	assert.Equal(t, otherKey, n.next(t))
	_, _, ok = p.Latest(context.Background(), otherKey, otherTarget, 5*time.Second)
	assert.True(t, ok)

	readAt := c.Now()
	c.advance(time.Second)
	g.release()
	assert.Equal(t, llamaKey, n.next(t))
	snap, at, ok := p.Latest(context.Background(), llamaKey, target, 5*time.Second)
	require.True(t, ok)
	assert.Equal(t, readAt, at, "the time the read began")
	assert.Equal(t, 1, snap.MemberPods())

	// Not due yet: no new read.
	c.advance(3 * time.Second)
	_, _, _ = p.Latest(context.Background(), llamaKey, target, 5*time.Second)
	select {
	case key := <-n.ch:
		t.Fatalf("unexpected read of %v", key)
	case <-time.After(50 * time.Millisecond):
	}

	// Due: a new read, which notifies again.
	c.advance(2 * time.Second)
	_, _, _ = p.Latest(context.Background(), llamaKey, target, 5*time.Second)
	assert.Equal(t, llamaKey, n.next(t))
	_, at, _ = p.Latest(context.Background(), llamaKey, target, 5*time.Second)
	assert.Equal(t, readAt.Add(6*time.Second), at)
}

// MaxInFlight bounds the reads across endpoints.
func TestPollerBoundsReadsInFlight(t *testing.T) {
	g := newGate(t)
	o := newObserverWith(t, g, relayObjects(pod("pylon-llama-a", corev1.PodRunning, "10.0.0.1"))...)
	n := newNotified()
	p := NewPoller(o)
	p.MaxInFlight = 1
	p.Notify = n.notify
	startPoller(t, p)

	_, _, _ = p.Latest(context.Background(), llamaKey, target, time.Second)
	require.Eventually(t, func() bool { return g.waiting.Load() == 1 }, 5*time.Second, time.Millisecond)
	_, _, _ = p.Latest(context.Background(), otherKey, otherTarget, time.Second)
	select {
	case key := <-n.ch:
		t.Fatalf("%v read beyond the bound", key)
	case <-time.After(50 * time.Millisecond):
	}
	g.release()
	got := map[types.NamespacedName]bool{n.next(t): true, n.next(t): true}
	assert.Equal(t, map[types.NamespacedName]bool{llamaKey: true, otherKey: true}, got)
}

// A failed read keeps the previous snapshot; a forgotten endpoint's read in
// flight is dropped.
func TestPollerFailuresAndForget(t *testing.T) {
	scheme := runtime.NewScheme()
	require.NoError(t, clientgoscheme.AddToScheme(scheme))
	var failing atomic.Bool
	c := fake.NewClientBuilder().WithScheme(scheme).WithObjects(relayObjects(pod("pylon-llama-a", corev1.PodRunning, "10.0.0.1"))...).
		WithInterceptorFuncs(interceptor.Funcs{List: func(ctx context.Context, c client.WithWatch, list client.ObjectList, opts ...client.ListOption) error {
			if _, ok := list.(*appsv1.ReplicaSetList); ok && failing.Load() {
				return fmt.Errorf("cache not synced")
			}
			return c.List(ctx, list, opts...)
		}}).Build()
	pylons := newFakeRelays(t)
	pylons.expose("pylon-llama-a", map[string]bool{"sg-0": true})
	o := New(c, nil)
	o.MetricsURL = func(pod *corev1.Pod) string { return pylons.URL + "/" + pod.Name }
	clk := newClock().observe(o)
	n := newNotified()
	p := NewPoller(o)
	p.Notify = n.notify
	startPoller(t, p)

	_, _, _ = p.Latest(context.Background(), llamaKey, target, time.Second)
	assert.Equal(t, llamaKey, n.next(t))
	snap, first, ok := p.Latest(context.Background(), llamaKey, target, time.Second)
	require.True(t, ok)
	require.Equal(t, 1, snap.MemberPods())

	failing.Store(true)
	clk.advance(time.Second)
	_, _, _ = p.Latest(context.Background(), llamaKey, target, time.Second)
	require.Eventually(t, func() bool {
		p.mu.Lock()
		defer p.mu.Unlock()
		return !p.targets[llamaKey].running
	}, 5*time.Second, time.Millisecond)
	snap, at, ok := p.Latest(context.Background(), llamaKey, target, time.Minute)
	assert.True(t, ok)
	assert.Equal(t, first, at, "the previous snapshot stays")
	assert.Equal(t, 1, snap.MemberPods())
	select {
	case key := <-n.ch:
		t.Fatalf("a failed read notified %v", key)
	default:
	}

	p.Forget(llamaKey)
	_, _, ok = p.Latest(context.Background(), llamaKey, target, time.Minute)
	assert.False(t, ok, "forgotten")
	p.Forget(llamaKey)
}

// Reads run before the manager starts the Poller too, and with a zero
// MaxInFlight the default bound applies.
func TestPollerWithoutStart(t *testing.T) {
	pylons := newFakeRelays(t)
	pylons.expose("pylon-llama-a", map[string]bool{"sg-0": true})
	n := newNotified()
	p := &Poller{Observer: newObserver(t, pylons, nil, relayObjects(pod("pylon-llama-a", corev1.PodRunning, "10.0.0.1"))...), Notify: n.notify}
	_, _, _ = p.Latest(context.Background(), llamaKey, target, time.Second)
	assert.Equal(t, llamaKey, n.next(t))
	snap, _, ok := p.Latest(context.Background(), llamaKey, target, time.Minute)
	require.True(t, ok)
	assert.Equal(t, 1, snap.MemberPods())
}

// D-DEP-13 (SRD MDL-17, PRL-02): after Invalidate no reading from before it
// counts: the snapshot is gone, a read running at the call is discarded, and
// the next Latest starts a new read at once.
func TestPollerInvalidate(t *testing.T) {
	pylons := newFakeRelays(t)
	pylons.expose("pylon-llama-a", map[string]bool{"sg-0": true})
	n := newNotified()
	p := NewPoller(newObserver(t, pylons, nil, relayObjects(pod("pylon-llama-a", corev1.PodRunning, "10.0.0.1"))...))
	p.Notify = n.notify
	startPoller(t, p)
	p.Invalidate(llamaKey) // nothing known yet: no-op

	_, _, _ = p.Latest(context.Background(), llamaKey, target, time.Minute)
	assert.Equal(t, llamaKey, n.next(t))
	_, _, ok := p.Latest(context.Background(), llamaKey, target, time.Minute)
	require.True(t, ok)

	p.Invalidate(llamaKey)
	_, _, ok = p.Latest(context.Background(), llamaKey, target, time.Minute)
	assert.False(t, ok, "the old snapshot is gone, although it is not due")
	assert.Equal(t, llamaKey, n.next(t), "a new read started at once")
	_, _, ok = p.Latest(context.Background(), llamaKey, target, time.Minute)
	assert.True(t, ok)

	// A read running at the call is discarded.
	g := newGate(t)
	p2 := NewPoller(newObserverWith(t, g, relayObjects(pod("pylon-llama-a", corev1.PodRunning, "10.0.0.1"))...))
	n2 := newNotified()
	p2.Notify = n2.notify
	startPoller(t, p2)
	_, _, _ = p2.Latest(context.Background(), llamaKey, target, time.Minute)
	require.Eventually(t, func() bool { return g.waiting.Load() == 1 }, 5*time.Second, time.Millisecond)
	p2.Invalidate(llamaKey)
	g.release()
	require.Eventually(t, func() bool {
		p2.mu.Lock()
		defer p2.mu.Unlock()
		return !p2.targets[llamaKey].running
	}, 5*time.Second, time.Millisecond)
	select {
	case key := <-n2.ch:
		t.Fatalf("a discarded read notified %v", key)
	default:
	}
	_, _, ok = p2.Latest(context.Background(), llamaKey, target, time.Minute)
	assert.False(t, ok, "the read begun before Invalidate is not recorded")
	assert.Equal(t, llamaKey, n2.next(t), "the next read records")
	_, _, ok = p2.Latest(context.Background(), llamaKey, target, time.Minute)
	assert.True(t, ok)
}

func TestPollerSync(t *testing.T) {
	p := NewPoller(newObserver(t, newFakeRelays(t), nil, relayObjects()...))
	p.Sync = true
	clk := newClock().observe(p.Observer)
	snap, at, ok := p.Latest(context.Background(), llamaKey, target, time.Minute)
	require.True(t, ok)
	assert.Equal(t, clk.Now(), at)
	assert.Empty(t, snap.Pods)
	p.Observer.Rand = func() float64 { return 0.5 }
	assert.Equal(t, p.Observer.NextScrape(5*time.Second), p.NextScrape(5*time.Second))

	scheme := runtime.NewScheme()
	require.NoError(t, clientgoscheme.AddToScheme(scheme))
	broken := fake.NewClientBuilder().WithScheme(scheme).WithInterceptorFuncs(interceptor.Funcs{
		Get: func(context.Context, client.WithWatch, client.ObjectKey, client.Object, ...client.GetOption) error {
			return fmt.Errorf("cache not synced")
		},
	}).Build()
	p = NewPoller(New(broken, nil))
	p.Sync = true
	_, _, ok = p.Latest(context.Background(), llamaKey, target, time.Minute)
	assert.False(t, ok)
}

// When the manager stops, a hanging read ends and a read queued behind the
// bound is dropped.
func TestPollerStop(t *testing.T) {
	g := newGate(t)
	o := newObserverWith(t, g, relayObjects(pod("pylon-llama-a", corev1.PodRunning, "10.0.0.1"))...)
	p := NewPoller(o)
	p.MaxInFlight = 1
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = p.Start(ctx)
	}()
	require.Eventually(t, func() bool {
		p.mu.Lock()
		defer p.mu.Unlock()
		return p.ctx != nil
	}, 5*time.Second, time.Millisecond)
	_, _, _ = p.Latest(context.Background(), llamaKey, target, time.Second)
	require.Eventually(t, func() bool { return g.waiting.Load() == 1 }, 5*time.Second, time.Millisecond)
	_, _, _ = p.Latest(context.Background(), otherKey, otherTarget, time.Second)
	cancel()
	<-done
	require.Eventually(t, func() bool {
		p.mu.Lock()
		defer p.mu.Unlock()
		return !p.targets[llamaKey].running
	}, 5*time.Second, time.Millisecond, "the manager's context ends the hanging read")
	require.Eventually(t, func() bool {
		p.mu.Lock()
		defer p.mu.Unlock()
		return !p.targets[otherKey].running
	}, 5*time.Second, time.Millisecond)
	_, _, ok := p.Latest(context.Background(), otherKey, otherTarget, time.Hour)
	assert.False(t, ok, "the queued read never ran")
}

// D-DEP-12 (SRD MDL-16, MDL-02): the gap in the proxy part counts from its
// first read and ends at a read that shows a ready Pylon; a read without a
// feed is no gap.
func TestPollerDatesTheProxyGap(t *testing.T) {
	read := func(connected, ready int64) Snapshot {
		return snapshot(relay("a", Sample{Member: 1, Feed: &Feed{Expected: 1, Connected: connected, Fresh: connected, Ready: ptr.To(ready)}}))
	}
	t0 := time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC)
	st := &polled{}
	at := func(snap Snapshot, offset time.Duration) time.Time {
		st.dateGap(&snap, t0.Add(offset))
		return snap.ProxyMissingSince
	}
	assert.True(t, at(read(1, 1), 0).IsZero())
	assert.Equal(t, t0.Add(15*time.Second), at(read(0, 0), 15*time.Second))
	assert.Equal(t, t0.Add(15*time.Second), at(read(1, 0), 30*time.Second), "the gap keeps its start")
	assert.True(t, at(read(1, 1), 45*time.Second).IsZero(), "a ready read ends it")
	assert.True(t, at(snapshot(relay("a", Sample{Member: 1})), time.Minute).IsZero(), "no feed is no gap")
	assert.Equal(t, t0.Add(75*time.Second), at(read(0, 0), 75*time.Second), "a new gap starts afresh")
}
