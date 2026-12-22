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
	"sync"
	"time"

	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/log"
)

// DefaultMaxInFlight bounds the transports a Poller scrapes at once.
const DefaultMaxInFlight = 16

// D-DEP-12 (SRD MDL-16, OBS-11), D-DEP-14 (SRD MDL-18): status from the
// proxies' metrics without blocking reconciles.
//
// Poller runs the Observer's reads in the background, so no reconcile ever
// waits on a relay pod's network: an endpoint whose pods' metrics cannot
// be reached (a NetworkPolicy, a dead node) delays nobody, not even itself.
// A reconcile takes the latest completed snapshot of its endpoint (Latest);
// when that is due, a new read starts in the background, at most
// MaxInFlight across all endpoints, and Notify enqueues the endpoint when it
// completes. The Poller is a manager Runnable: Start gives the reads the
// manager's lifetime.
type Poller struct {
	// Observer does the reads.
	Observer *Observer
	// MaxInFlight bounds the reads running at once.
	MaxInFlight int
	// Notify is called with an endpoint's key when a read of its transport
	// completes. Nil disables it.
	Notify func(types.NamespacedName)
	// Sync makes Latest read inline on every call, for tests.
	Sync bool

	mu      sync.Mutex
	ctx     context.Context
	slots   chan struct{}
	targets map[types.NamespacedName]*polled
}

// polled is what the Poller knows about one endpoint's transport.
type polled struct {
	snap    Snapshot
	at      time.Time
	ok      bool
	started time.Time
	running bool
	// epoch counts Invalidate calls; a read records its result only when no
	// Invalidate came since it began.
	epoch uint64
	// proxyMissingSince is Snapshot.ProxyMissingSince of the latest read.
	proxyMissingSince time.Time
}

// D-DEP-12 (SRD MDL-16, MDL-02): the gap in the proxy part counts from its
// first read, for the hold-down (HoldProxyPart).
//
// dateGap sets snap.ProxyMissingSince from st's last gap and the read begun
// at started, and remembers it. p.mu must be held.
func (st *polled) dateGap(snap *Snapshot, started time.Time) {
	switch {
	case !snap.ProxyMissing():
		st.proxyMissingSince = time.Time{}
	case st.proxyMissingSince.IsZero():
		st.proxyMissingSince = started
	}
	snap.ProxyMissingSince = st.proxyMissingSince
}

// NewPoller returns a Poller over o.
func NewPoller(o *Observer) *Poller {
	return &Poller{Observer: o, MaxInFlight: DefaultMaxInFlight}
}

// Start implements manager.Runnable: reads run under ctx, which ends with the
// manager.
func (p *Poller) Start(ctx context.Context) error {
	p.mu.Lock()
	p.ctx = ctx
	p.mu.Unlock()
	<-ctx.Done()
	return nil
}

// Latest returns the latest completed snapshot of key's transport t and when
// its read began; ok is false before the first completes. It never waits for
// the network. When no read of t is running and the last one began maxAge
// ago or longer, it starts one in the background. A read that fails (the
// cache could not list the pods) keeps the previous snapshot.
func (p *Poller) Latest(ctx context.Context, key types.NamespacedName, t Target, maxAge time.Duration) (Snapshot, time.Time, bool) {
	if p.Sync {
		at := p.Observer.now()
		snap, err := p.Observer.Read(ctx, t)
		if err != nil {
			log.FromContext(ctx).Error(err, "Reading the relay pods' membership failed")
			return Snapshot{}, time.Time{}, false
		}
		p.mu.Lock()
		p.target(key).dateGap(&snap, at)
		p.mu.Unlock()
		return snap, at, true
	}
	now := p.Observer.now()
	p.mu.Lock()
	defer p.mu.Unlock()
	st := p.target(key)
	if !st.running && (st.started.IsZero() || now.Sub(st.started) >= maxAge) {
		st.running, st.started = true, now
		go p.read(key, t, st, now, st.epoch)
	}
	return st.snap, st.at, st.ok
}

// target returns key's entry, created when missing. p.mu must be held.
func (p *Poller) target(key types.NamespacedName) *polled {
	if p.targets == nil {
		p.targets = map[types.NamespacedName]*polled{}
	}
	st := p.targets[key]
	if st == nil {
		st = &polled{}
		p.targets[key] = st
	}
	return st
}

// read runs one Observer read for key and records it, unless the endpoint
// was forgotten meanwhile.
func (p *Poller) read(key types.NamespacedName, t Target, st *polled, started time.Time, epoch uint64) {
	p.mu.Lock()
	ctx := p.ctx
	if p.slots == nil {
		n := p.MaxInFlight
		if n <= 0 {
			n = DefaultMaxInFlight
		}
		p.slots = make(chan struct{}, n)
	}
	slots := p.slots
	p.mu.Unlock()
	if ctx == nil {
		ctx = context.Background()
	}
	select {
	case slots <- struct{}{}:
	case <-ctx.Done():
		p.mu.Lock()
		st.running = false
		p.mu.Unlock()
		return
	}
	snap, err := p.Observer.Read(ctx, t)
	<-slots

	p.mu.Lock()
	st.running = false
	current := p.targets[key] == st && st.epoch == epoch
	if err == nil && current {
		st.dateGap(&snap, started)
		st.snap, st.at, st.ok = snap, started, true
	}
	notify := p.Notify
	p.mu.Unlock()
	if err != nil {
		log.FromContext(ctx).V(1).Info("Reading the relay pods' membership failed; keeping the previous snapshot",
			"endpoint", key.String(), "error", err.Error())
		return
	}
	if current && notify != nil {
		notify(key)
	}
}

// D-DEP-13 (SRD MDL-17, PRL-02): a reading taken before pool.json was
// removed never counts for the withdrawal.
//
// Invalidate drops key's snapshot and the result of a read of it that is
// running: Latest reports no snapshot until a read begun after the call
// completes, and the next Latest starts one. Reads of an endpoint start only
// from its own reconciles, which never run at once, so a read begun after
// the reconcile that removed pool.json began after the removal.
func (p *Poller) Invalidate(key types.NamespacedName) {
	p.mu.Lock()
	defer p.mu.Unlock()
	st := p.targets[key]
	if st == nil {
		return
	}
	st.epoch++
	st.snap, st.at, st.ok, st.started, st.proxyMissingSince = Snapshot{}, time.Time{}, false, time.Time{}, time.Time{}
}

// Forget drops what the Poller knows about an endpoint that is gone.
func (p *Poller) Forget(key types.NamespacedName) {
	p.mu.Lock()
	defer p.mu.Unlock()
	delete(p.targets, key)
}

// NextScrape is the Observer's jittered requeue delay.
func (p *Poller) NextScrape(interval time.Duration) time.Duration {
	return p.Observer.NextScrape(interval)
}
