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
	"sync"
	"time"

	"k8s.io/apimachinery/pkg/types"
)

// RedeclarationGrace bounds how long after a first declaration or a
// re-declaration L2Routable and L2Coverage stay Unknown with reason Pending
// while no read shows a transport pod a member. Past it the conditions
// report what the pods show, with Warning events.
const RedeclarationGrace = time.Minute

// redeclared is one endpoint's latest first declaration or re-declaration.
type redeclared struct {
	// at is when the operator declared the pool.
	at time.Time
	// generation is the generation it declared.
	generation int64
	// first is true for the pool's first declaration.
	first bool
}

// D-DEP-12 (SRD MDL-15, MDL-02, OBS-11): status does not report a pool as
// unroutable from readings taken before, or right after, it was declared
// again.
//
// redeclarations remembers, per endpoint UID, when this process last
// declared a pool for the first time, or again after an in-place
// withdrawal, for RedeclarationGrace. The transport step opens a window
// when it declares a first generation (openFirst), so a new endpoint's
// first pods start without Warnings, or a raised one (open), and then
// invalidates the endpoint's readings; it closes the window when it renders
// no declaration. The membership step reports
// L2Routable and L2Coverage as Unknown with reason Pending, which emits no
// event, until a read shows a transport pod a member or a configuration
// refusal (membership.Snapshot.ConfigurationRefused), Stargate refuses the
// declared generation as withdrawn, or the grace passes. Keyed by UID, a
// same-named endpoint recreated within the grace starts without a window.
// It is shared by the two steps and safe for concurrent reconciles.
//
// Design note: the window lives in memory. After an operator restart inside
// one, the conditions report what the pods show, as before.
type redeclarations struct {
	mu      sync.Mutex
	windows map[types.UID]redeclared
}

func newRedeclarations() *redeclarations {
	return &redeclarations{windows: map[types.UID]redeclared{}}
}

// open starts key's window at now for a re-declaration at generation, and
// drops windows that have passed.
func (r *redeclarations) open(key types.UID, now time.Time, generation int64) {
	r.start(key, redeclared{at: now, generation: generation})
}

// openFirst starts key's window at now for the pool's first declaration at
// generation.
func (r *redeclarations) openFirst(key types.UID, now time.Time, generation int64) {
	r.start(key, redeclared{at: now, generation: generation, first: true})
}

func (r *redeclarations) start(key types.UID, w redeclared) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for k, old := range r.windows {
		if !w.at.Before(old.at.Add(RedeclarationGrace)) {
			delete(r.windows, k)
		}
	}
	r.windows[key] = w
}

// get returns key's window while it lasts at now.
func (r *redeclarations) get(key types.UID, now time.Time) (redeclared, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	w, ok := r.windows[key]
	if ok && !now.Before(w.at.Add(RedeclarationGrace)) {
		delete(r.windows, key)
		return redeclared{}, false
	}
	return w, ok
}

// close ends key's window.
func (r *redeclarations) close(key types.UID) {
	r.mu.Lock()
	defer r.mu.Unlock()
	delete(r.windows, key)
}
