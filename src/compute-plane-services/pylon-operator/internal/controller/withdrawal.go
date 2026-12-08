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
	"time"

	pylonv1alpha1 "github.com/NVIDIA/nvcf/src/compute-plane-services/pylon-operator/api/v1alpha1"
	"github.com/NVIDIA/nvcf/src/compute-plane-services/pylon-operator/internal/l2"
	"github.com/NVIDIA/nvcf/src/compute-plane-services/pylon-operator/internal/membership"
	"github.com/NVIDIA/nvcf/src/compute-plane-services/pylon-operator/internal/transport"
)

// withdrawal is the progress of a pool's withdrawal, from the latest
// membership snapshot of its transport pods.
type withdrawal struct {
	snap membership.Snapshot
	// generation is the generation being withdrawn; 0 when unknown.
	generation int64
	// fresh is true when the snapshot's read began after the withdrawal
	// did; an older one proves nothing.
	fresh bool
	// notLeft are the running pods scraped in this read that have not left
	// the pool (membership.Sample.Left).
	notLeft []string
	// members are the Stargate replicas some pod is still a member of.
	members []string
	// unscraped is the number of running pods whose metrics this read could
	// not get; each may not have left.
	unscraped int
}

// D-DEP-13 (SRD MDL-17, PRL-02): a pool is withdrawn when every running
// transport pod is known, from a read after the withdrawal began, to have
// left it: withdrawn at the generation being withdrawn, or never declared,
// where it exports the withdrawal gauges; a member of no Stargate replica
// where it does not.
//
// settled reports whether the withdrawal is complete: a fresh read scraped
// every running pod and found each has left.
func (w withdrawal) settled() bool {
	return w.fresh && len(w.notLeft) == 0 && w.unscraped == 0
}

// Phrases for withdrawal.progress.
const (
	sinceWithdrawal = "the withdrawal began"
	sinceDeletion   = "the deletion"
)

// freshAfter is the moment from which a membership read counts for a
// withdrawal recorded at t in whole seconds: the next whole second, since
// the withdrawal came up to a second after t. Rounding down would let a
// read begun just before the withdrawal end it.
func freshAfter(t time.Time) time.Time {
	return t.Truncate(time.Second).Add(time.Second)
}

// readWithdrawal takes the latest snapshot of ep's transport pods for the
// withdrawal of generation, whose reads count from start. It never waits on
// the network. A read begun before pool.json was removed never reaches it:
// the removal invalidates the endpoint's snapshot just before its update
// (MembershipReader.Invalidate).
func readWithdrawal(ctx context.Context, reader MembershipReader, ep *pylonv1alpha1.InferenceEndpoint, start time.Time, interval time.Duration, generation int64) withdrawal {
	snap, at, ok := reader.Latest(ctx, endpointKey(ep), transportTarget(ep, transport.DeploymentName(ep), transport.PodLabels(ep)), interval)
	w := withdrawal{snap: snap, generation: generation, fresh: ok && !at.Before(start)}
	if w.fresh {
		w.notLeft, w.members, w.unscraped = snap.NotLeft(generation), snap.Members(), snap.Unscraped()
	}
	return w
}

// progress describes an unsettled withdrawal for a condition message; since
// names its start.
func (w withdrawal) progress(since string) string {
	if !w.fresh {
		return "no read of the transport pods' metrics has completed since " + since
	}
	return fmt.Sprintf("%d of %d running transport pods have not left the pool withdrawn at generation %d (members of %d Stargate replicas), "+
		"and the metrics of %d running pods could not be read",
		len(w.notLeft), w.snap.Running(), w.generation, len(w.members), w.unscraped)
}

// requeue is the delay to the next look at a withdrawal that ends at
// deadline: the next scrape, or a short wait for a first fresh read, and
// never past the deadline.
func (w withdrawal) requeue(reader MembershipReader, interval time.Duration, now, deadline time.Time) time.Duration {
	wait := reader.NextScrape(interval)
	if !w.fresh || wait <= 0 {
		wait = firstReadRequeue
	}
	if left := deadline.Sub(now); left < wait {
		wait = left
	}
	return wait
}

// withdrawnGeneration is the generation a pool is withdrawn at: the higher
// of status.l2.generation and the generation pool.json held (declared), each
// left out when implausible (l2.GenerationFloor). It carries the value into
// status, so it outlives the key; replaced is the implausible status value
// this replaced, 0 when none. generation is 0 when unknown: no pod's
// withdrawal then matches it, and the withdrawal waits for its bound.
func withdrawnGeneration(ep *pylonv1alpha1.InferenceEndpoint, declared int64, now time.Time) (generation, replaced int64) {
	if ep.Status.L2 == nil {
		ep.Status.L2 = &pylonv1alpha1.L2Status{}
	}
	floor := l2.GenerationFloor(ep.Status.L2.Generation, declared, now)
	if floor.IgnoredStatus > 0 || floor.Generation > ep.Status.L2.Generation {
		ep.Status.L2.Generation = floor.Generation
	}
	return floor.Generation, floor.IgnoredStatus
}

// implausibleStatusMessage is the ImplausibleGeneration message of a status
// generation replaced by a withdrawal.
func implausibleStatusMessage(replaced, generation int64) string {
	return fmt.Sprintf("Ignored generation %d in status.l2.generation: more than %s ahead of the operator's clock, so the operator did not write it; withdrawing generation %d",
		replaced, l2.MaxGenerationLead, generation)
}
