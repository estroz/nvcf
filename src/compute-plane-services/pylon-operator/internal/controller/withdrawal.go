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

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	pylonv1alpha1 "github.com/NVIDIA/nvcf/src/compute-plane-services/pylon-operator/api/v1alpha1"
	"github.com/NVIDIA/nvcf/src/compute-plane-services/pylon-operator/internal/membership"
	"github.com/NVIDIA/nvcf/src/compute-plane-services/pylon-operator/internal/transport"
)

// withdrawal is the progress of a pool's withdrawal, from the latest
// membership snapshot of its transport pods.
type withdrawal struct {
	snap membership.Snapshot
	// fresh is true when the snapshot's read began after the withdrawal
	// did; an older one proves nothing.
	fresh bool
	// members are the Stargate replicas some pod is still a member of.
	members []string
	// unscraped is the number of running pods whose metrics this read could
	// not get; each may still be a member.
	unscraped int
}

// D-DEP-13 (SRD MDL-16, PRL-02): a pool is withdrawn when every running
// transport pod is known, from a read after the withdrawal began, to be a
// member of no Stargate replica.
//
// settled reports whether the withdrawal is complete: a fresh read found no
// member and no running pod it could not scrape.
func (w withdrawal) settled() bool {
	return w.fresh && len(w.members) == 0 && w.unscraped == 0
}

// Phrases for withdrawal.progress.
const (
	sincePoolRemoved = "pool.json was removed"
	sinceDeletion    = "the deletion"
)

// D-DEP-13 (SRD MDL-16, PRL-02): a reading taken before pool.json was
// removed proves nothing.
//
// recordRemoval sets status.l2.withdrawnAt to now, in whole seconds, when
// this reconcile removed pool.json (removed), or when prior, the ConfigMap as
// found, has no pool.json and no time is recorded: the status was lost, or
// the patch after the removal failed, and counting from now is late, never
// early.
func recordRemoval(ep *pylonv1alpha1.InferenceEndpoint, prior transport.Declared, removed bool, now time.Time) {
	if ep.Status.L2 == nil {
		ep.Status.L2 = &pylonv1alpha1.L2Status{}
	}
	status := ep.Status.L2
	lost := prior.Exists && !prior.Declared && status.WithdrawnAt == nil
	if !removed && !lost {
		return
	}
	// metav1.Time keeps whole seconds; truncating keeps the bound the same in
	// every reconcile.
	at := metav1.NewTime(now.Truncate(time.Second))
	status.WithdrawnAt = &at
}

// freshAfter is the moment from which a membership read counts for a
// removal recorded at t in whole seconds: the next whole second, since the
// removal came up to a second after t. Rounding down would let a read begun
// just before the removal end the wait.
func freshAfter(t time.Time) time.Time {
	return t.Truncate(time.Second).Add(time.Second)
}

// readWithdrawal takes the latest snapshot of ep's transport pods for a
// withdrawal whose reads count from start. It never waits on the network.
func readWithdrawal(ctx context.Context, reader MembershipReader, ep *pylonv1alpha1.InferenceEndpoint, start time.Time, interval time.Duration) withdrawal {
	snap, at, ok := reader.Latest(ctx, endpointKey(ep), transportTarget(ep, transport.DeploymentName(ep), transport.PodLabels(ep)), interval)
	w := withdrawal{snap: snap, fresh: ok && !at.Before(start)}
	if w.fresh {
		w.members, w.unscraped = snap.Members(), snap.Unscraped()
	}
	return w
}

// progress describes an unsettled withdrawal for a condition message; since
// names its start.
func (w withdrawal) progress(since string) string {
	if !w.fresh {
		return "no read of the transport pods' metrics has completed since " + since
	}
	return fmt.Sprintf("%d of %d transport pods are still members of %d Stargate replicas, and the metrics of %d running pods could not be read",
		w.snap.MemberPods(), len(w.snap.Pods), len(w.members), w.unscraped)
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
