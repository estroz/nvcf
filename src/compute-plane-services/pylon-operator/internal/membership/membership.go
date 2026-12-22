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

// Package membership is the L2 membership observer. It scrapes the pool
// relay's /metrics on every relay pod of an InferenceEndpoint and derives the
// L2Routable and L2Coverage conditions and status.l2's membership counts from
// l2_relay_stargate_replicas{state,refusal}: the Stargate replicas by what
// they make of that relay pod (joining, member, not_member with Stargate's
// refusal code, unresponsive). It also reads the withdrawal gauges
// l2_relay_withdrawn{cause} and l2_relay_withdrawn_generation, the replica
// list's size and the feed's coverage (l2_relay_proxies). It never contacts
// Stargate.
//
// Implements SDD 5:
//   - D-DEP-12 (SRD MDL-16, MDL-02, OBS-11): status read from the relay's
//     membership metrics, since membership is the relay's (D-PRL-09): the
//     Pylons export tunnel connectivity only. A refused announcement surfaces
//     with Stargate's refusal code on L2Routable and L2Accepted, and a relay
//     pod withdrawn because Stargate refused the declared generation as
//     withdrawn sets L2Routable False with reason PoolWithdrawnByStargate.
//     The condition vocabulary is shared with the Dynamo operator, which
//     reads the same series from its relay.
//   - D-DEP-13 (SRD MDL-17, PRL-02): the removal and the in-place withdrawal
//     use the same snapshot for positive evidence that every relay pod has
//     left (Sample.Left): with the withdrawal gauges, withdrawn at the
//     generation being withdrawn, or never declared; from a relay without
//     them, a member of no Stargate replica.
//
// Only the pods of the endpoint's own relay are observed: pods whose
// controller is a ReplicaSet controlled by the relay Deployment, which the
// endpoint controls. A pod that merely carries the relay's labels is ignored,
// so it can neither make a pool look routable nor hold its removal.
//
// A failed scrape is not evidence that a pod left L2. The observer reuses a
// pod's last good reading for MaxReuse (a few scrape intervals); after that
// the pod's membership is unknown, and the conditions report Unknown rather
// than False when no other pod settles them. The removal waits for every
// running pod to be scraped and found to have left.
//
// Design note: the relay's metrics count Stargate replicas without naming
// them (the Pylons' per-replica pylon_l2_stargate_member series are gone from
// this path), so "every listed Stargate replica" (L2Coverage) is judged by
// counts: one relay pod is a member of every Stargate replica it tracks, and
// of at least as many as its replica list names. A Partial message gives the
// best count and cannot name the missing replicas, and status.l2.stargates
// is the largest number of replicas that count one relay pod a member.
//
// Design note (SDD 5, D-DEP-12): L2Routable is the relay's membership plus
// the proxy part: at least one Pylon connected to the relay's feed and ready
// for a declared model, from the member relay pods' l2_relay_proxies
// (connected, and ready: connected, a fresh report that gives a declared
// model active, the pool-wide readiness not "not ready" for it; per pod,
// connected stands in for a relay from before ready, then the largest across
// pods). Without it the reason is ProxyNotConnected or ModelNotReady, Pending
// for the same grace as the other bounded reasons; outside that grace a gap
// must last ProxyHoldDown before it replaces a True or Unknown L2Routable
// (HoldProxyPart), and recovery is at once. The declared models no Pylon is
// ready for (l2_relay_model_ready) are named. The relay sees its feed connections, not the Pylons'
// tunnels to Stargate, so "connected" is the feed's connection; a Pylon
// reports the model active only once it serves (D-PXY-05). A relay without
// the series (older than it) or Pylons rendered without their feed keep the
// membership-only meaning, which the Member message says (compatibility kept
// with relays from before the ready state: they are judged by the connected
// count alone). Ready reports the backend.
package membership

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"math/rand/v2"
	"net"
	"net/http"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/log"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/utils/ptr"

	pylonv1alpha1 "github.com/NVIDIA/nvcf/src/compute-plane-services/pylon-operator/api/v1alpha1"
	"github.com/NVIDIA/nvcf/src/compute-plane-services/pylon-operator/internal/metrics"
	"github.com/NVIDIA/nvcf/src/compute-plane-services/pylon-operator/internal/transport"
)

const (
	// MetricsPath is the relay's metrics path on transport.RelayHTTPPort.
	MetricsPath = transport.RelayMetricsPath
	// DefaultTimeout bounds each scrape.
	DefaultTimeout = 2 * time.Second
	// JitterFraction is the largest fraction of the scrape interval added to
	// or removed from each requeue, so the scrapes of many endpoints spread
	// out.
	JitterFraction = 0.1
	// ReuseIntervals is how many scrape intervals a pod's last good reading
	// stands in for failed scrapes.
	ReuseIntervals = 3
	// DefaultMaxReuse is MaxReuse for the default scrape interval.
	DefaultMaxReuse = ReuseIntervals * 5 * time.Second
	// DefaultMaxParallel bounds the pods of one relay scraped at once.
	DefaultMaxParallel = 8
	// DefaultDeadline bounds one Read: listing and every scrape. A pod not
	// scraped by then counts as a failed scrape.
	DefaultDeadline = 2 * DefaultTimeout

	// maxListed caps the pod names quoted in a message.
	maxListed = 3
)

// Target names the relay whose pods are observed.
type Target struct {
	// Namespace is the endpoint's namespace.
	Namespace string
	// DeploymentName is the relay Deployment.
	DeploymentName string
	// PodLabels select the relay pods.
	PodLabels map[string]string
	// OwnerUID is the InferenceEndpoint that must control the Deployment.
	OwnerUID types.UID
}

// Pod is one relay pod as observed.
type Pod struct {
	// Name is the pod name.
	Name string
	// Running is true in phase Running.
	Running bool
	// Terminating is true when the pod is being deleted (it has a
	// deletionTimestamp), still running through its shutdown.
	Terminating bool
	// Started is when the pod's relay container last started
	// (status.containerStatuses[].state.running.startedAt); zero when it is
	// not running or unknown.
	Started time.Time
	// Scraped is true when the pod's metrics were read in this observation.
	Scraped bool
	// Reused is true when this scrape failed and Sample is the pod's last
	// good reading, at most MaxReuse old.
	Reused bool
	// Sample is what the pod reported; empty when its membership is
	// unknown.
	Sample Sample
}

// Known reports whether the pod's membership is known, from this scrape or
// a recent one.
func (p Pod) Known() bool { return p.Scraped || p.Reused }

// Snapshot is the L2 membership of one endpoint's relay pods.
type Snapshot struct {
	// Pods are the relay pods not in a terminal phase, sorted by name.
	Pods []Pod
	// ProxyMissingSince is when the current gap in the proxy part began: the
	// start of the first read, of the reads since without a break, whose
	// member relay pods read no Pylon connected and ready (ProxyMissing).
	// Zero when this read shows one, or shows no feed. The Poller sets it;
	// HoldProxyPart reads it.
	ProxyMissingSince time.Time
}

// Running is the number of running pods.
func (s Snapshot) Running() int {
	return s.count(func(p Pod) bool { return p.Running })
}

// Unscraped is the number of running pods whose metrics could not be read
// in this observation, whether or not an earlier reading stands in.
func (s Snapshot) Unscraped() int {
	return s.count(func(p Pod) bool { return p.Running && !p.Scraped })
}

// Unknown is the number of running pods whose membership is unknown: their
// metrics could not be read, and no reading of the last MaxReuse stands in.
func (s Snapshot) Unknown() int {
	return s.count(func(p Pod) bool { return p.Running && !p.Known() })
}

// MemberPods is the number of pods with a known reading that are a member of
// at least one Stargate replica.
func (s Snapshot) MemberPods() int {
	return s.count(func(p Pod) bool { return p.Known() && p.Sample.Member > 0 })
}

func (s Snapshot) count(pred func(Pod) bool) int {
	n := 0
	for _, p := range s.Pods {
		if pred(p) {
			n++
		}
	}
	return n
}

// Members is the largest number of Stargate replicas that count one pod a
// member: the best count, since the relay does not name the replicas.
func (s Snapshot) Members() int {
	best := int64(0)
	for _, p := range s.Pods {
		if p.Known() {
			best = max(best, p.Sample.Member)
		}
	}
	return int(best)
}

// NotLeft returns the running pods scraped in this observation that have
// not left the pool withdrawn at generation (Sample.Left), by name.
func (s Snapshot) NotLeft(generation int64) []string {
	var out []string
	for _, p := range s.Pods {
		if p.Running && p.Scraped && !p.Sample.Left(generation) {
			out = append(out, p.Name)
		}
	}
	return out
}

// D-DEP-12 (SRD MDL-16, MDL-02, OBS-11), D-DEP-03 (SRD MDL-01): relay pods
// that withdrew because Stargate refused the declared generation as
// withdrawn.
//
// RefusedAt returns the running pods, with a known reading, whose relay
// withdrew the pool at generation because a Stargate replica refused it as
// withdrawn, by name. None when generation is 0 (no declared generation).
func (s Snapshot) RefusedAt(generation int64) []string {
	var out []string
	for _, p := range s.Pods {
		w := p.Sample.Withdrawal
		if generation > 0 && p.Running && p.Known() && w != nil && w.Cause == WithdrawalRefused && w.Generation == generation {
			out = append(out, p.Name)
		}
	}
	return out
}

// D-DEP-12 (SRD MDL-16, MDL-02, OBS-11): a relay pod that has not applied the
// declaration, from its withdrawal gauges.
//
// NotApplied returns the running pods, with a known reading, whose
// withdrawal gauges show they have not applied the declared generation:
// withdrawn (deleted or refused) at a lower generation, or undeclared. Pods
// being deleted are not counted: they leave whatever they report. None when
// generation is 0 (no declaration), or from a relay without the gauges.
func (s Snapshot) NotApplied(generation int64) []string {
	var out []string
	for _, p := range s.Pods {
		w := p.Sample.Withdrawal
		if generation <= 0 || !p.Running || p.Terminating || !p.Known() || w == nil {
			continue
		}
		switch w.Cause {
		case WithdrawalDeleted, WithdrawalRefused:
			if w.Generation < generation {
				out = append(out, p.Name)
			}
		case WithdrawalUndeclared:
			out = append(out, p.Name)
		}
	}
	return out
}

// ConfigurationRefused reports whether a pod with a known reading reports a
// configuration refusal (not_authorized, routing_key_conflict,
// invalid_announcement or registration_conflict): Stargate refuses the pool
// for a reason that does not pass on its own. With an empty replica list the
// refusal is the list seed's refusing the relay's credential.
func (s Snapshot) ConfigurationRefused() bool {
	for _, p := range s.Pods {
		if !p.Known() {
			continue
		}
		for code, n := range p.Sample.Refusals {
			if _, ok := configurationRefusals[code]; ok && n > 0 {
				return true
			}
		}
	}
	return false
}

// D-DEP-12 (SRD MDL-16, MDL-02, OBS-11): a refused announcement surfaces
// with Stargate's refusal code.
//
// RefusalMessage counts the not-member answers in every known pod's reading,
// by refusal code, the rest as without a code (a relay from before the label):
// "Stargate replicas refused 3 announcements: not_authorized (1),
// routing_key_conflict (2)". Empty when there is none. The codes are bounded,
// so the message is. With an empty replica list the answer is the list
// seed's refusing the relay's credential.
func (s Snapshot) RefusalMessage() string {
	var notMember, coded int64
	byCode := map[string]int64{}
	seed := false
	for _, p := range s.Pods {
		if !p.Known() {
			continue
		}
		notMember += p.Sample.NotMember
		for code, n := range p.Sample.Refusals {
			byCode[code] += n
			coded += n
		}
		seed = seed || (!p.Sample.listsReplicas() && p.Sample.NotMember > 0)
	}
	if notMember == 0 && coded == 0 {
		return ""
	}
	parts := []string{}
	for _, code := range slices.Sorted(maps.Keys(byCode)) {
		parts = append(parts, fmt.Sprintf("%s (%d)", code, byCode[code]))
	}
	if uncoded := notMember - coded; uncoded > 0 {
		parts = append(parts, fmt.Sprintf("without a refusal code (%d)", uncoded))
	}
	msg := fmt.Sprintf("Stargate replicas refused %d announcements: %s", max(notMember, coded), strings.Join(parts, ", "))
	if seed {
		msg += "; no Stargate replica is listed, so the replica-list seed refused the pool's credential"
	}
	return msg
}

// Dialing reports whether no pod with a known reading counts a Stargate
// replica as anything but joining: none is a member, refused it or ended it,
// or is unresponsive. It is true while the relay pods track no Stargate
// replica yet, and while every one they track is still joining.
func (s Snapshot) Dialing() bool {
	return s.count(func(p Pod) bool {
		return p.Running && p.Known() && (p.Sample.Member > 0 || p.Sample.NotMember > 0 || p.Sample.Unresponsive > 0)
	}) == 0
}

// joiningCount is the Stargate replicas the known running pods track that are
// still joining.
func (s Snapshot) joiningCount() int64 {
	var n int64
	for _, p := range s.Pods {
		if p.Running && p.Known() {
			n += p.Sample.Joining
		}
	}
	return n
}

// Replicas is status.l2.replicas: one entry per relay pod, sorted by pod
// name.
func (s Snapshot) Replicas() []pylonv1alpha1.L2ReplicaStatus {
	if len(s.Pods) == 0 {
		return nil
	}
	out := make([]pylonv1alpha1.L2ReplicaStatus, 0, len(s.Pods))
	for _, p := range s.Pods {
		out = append(out, pylonv1alpha1.L2ReplicaStatus{
			Pod:       p.Name,
			MemberOf:  int32(p.Sample.Member),
			Stargates: int32(p.Sample.Tracked()),
		})
	}
	return out
}

// reading is a pod's last good sample and when it was taken.
type reading struct {
	sample Sample
	at     time.Time
	// started is the relay container start the reading belongs to.
	started time.Time
}

// Observer scrapes relay pods. Reader, Client, MetricsURL, Timeout,
// MaxReuse, Now and Rand are injectable for tests.
type Observer struct {
	// Reader reads the relay Deployment and lists its ReplicaSets and
	// pods.
	Reader client.Reader
	// Client sends the scrapes.
	Client *http.Client
	// MetricsURL returns the metrics URL of a pod with an IP.
	MetricsURL func(*corev1.Pod) string
	// Timeout bounds each scrape.
	Timeout time.Duration
	// MaxParallel bounds the pods scraped at once in one Read.
	MaxParallel int
	// Deadline bounds one Read.
	Deadline time.Duration
	// MaxReuse is how long a pod's last good reading stands in for failed
	// scrapes; ReuseIntervals scrape intervals in the operator.
	MaxReuse time.Duration
	// Metrics records scrape failures. Nil disables recording.
	Metrics *metrics.Metrics
	// Now is the clock of MaxReuse. Nil is time.Now.
	Now func() time.Time
	// Rand returns a number in [0, 1) for the requeue jitter.
	Rand func() float64

	mu   sync.Mutex
	last map[types.UID]reading
}

// New returns an Observer that scrapes pods by IP on transport.RelayHTTPPort.
// Its HTTP client follows no redirect: the relay image is the tenant's (the
// Pylon image), and a pod's /metrics must not send the operator anywhere
// else.
func New(reader client.Reader, m *metrics.Metrics) *Observer {
	return &Observer{
		Reader:      reader,
		Client:      NoRedirectClient(),
		MetricsURL:  PodMetricsURL,
		Timeout:     DefaultTimeout,
		MaxParallel: DefaultMaxParallel,
		Deadline:    DefaultDeadline,
		MaxReuse:    DefaultMaxReuse,
		Metrics:     m,
		Now:         time.Now,
		Rand:        rand.Float64,
	}
}

// NoRedirectClient is an HTTP client that returns a redirect response as is,
// which the scrape then refuses as a non-2xx status.
func NoRedirectClient() *http.Client {
	return &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
}

// PodMetricsURL is http://<pod IP>:<transport.RelayHTTPPort>/metrics.
func PodMetricsURL(pod *corev1.Pod) string {
	return "http://" + net.JoinHostPort(pod.Status.PodIP, strconv.Itoa(int(transport.RelayHTTPPort))) + MetricsPath
}

// NextScrape returns interval moved by up to JitterFraction of it in either
// direction, or zero when interval is not positive.
func (o *Observer) NextScrape(interval time.Duration) time.Duration {
	if interval <= 0 {
		return 0
	}
	r := rand.Float64
	if o.Rand != nil {
		r = o.Rand
	}
	return interval + time.Duration((2*r()-1)*JitterFraction*float64(interval))
}

func (o *Observer) timeout() time.Duration {
	if o.Timeout > 0 {
		return o.Timeout
	}
	return DefaultTimeout
}

func (o *Observer) maxParallel() int {
	if o.MaxParallel > 0 {
		return o.MaxParallel
	}
	return DefaultMaxParallel
}

func (o *Observer) deadline() time.Duration {
	if o.Deadline > 0 {
		return o.Deadline
	}
	return DefaultDeadline
}

func (o *Observer) now() time.Time {
	if o.Now != nil {
		return o.Now()
	}
	return time.Now()
}

// D-DEP-14 (SRD MDL-18): only the operator's own relay pods count.
//
// relayPods lists the pods of t's relay: pods selected by
// t.PodLabels whose controller is a ReplicaSet controlled by the Deployment
// t.DeploymentName, which t.OwnerUID controls. Pods in a terminal phase,
// which a Deployment leaves behind after an eviction, are dropped. No
// Deployment, or one the endpoint does not control, has no pods.
func (o *Observer) relayPods(ctx context.Context, t Target) ([]corev1.Pod, error) {
	deploy := &appsv1.Deployment{}
	if err := o.Reader.Get(ctx, client.ObjectKey{Namespace: t.Namespace, Name: t.DeploymentName}, deploy); err != nil {
		if apierrors.IsNotFound(err) {
			return nil, nil
		}
		return nil, fmt.Errorf("reading the relay Deployment: %w", err)
	}
	if ref := metav1.GetControllerOf(deploy); ref == nil || ref.UID != t.OwnerUID {
		return nil, nil
	}
	var sets appsv1.ReplicaSetList
	if err := o.Reader.List(ctx, &sets, client.InNamespace(t.Namespace), client.MatchingLabels(t.PodLabels)); err != nil {
		return nil, fmt.Errorf("listing relay ReplicaSets: %w", err)
	}
	owned := map[types.UID]struct{}{}
	for i := range sets.Items {
		if ref := metav1.GetControllerOf(&sets.Items[i]); ref != nil && ref.UID == deploy.UID {
			owned[sets.Items[i].UID] = struct{}{}
		}
	}
	var list corev1.PodList
	if err := o.Reader.List(ctx, &list, client.InNamespace(t.Namespace), client.MatchingLabels(t.PodLabels)); err != nil {
		return nil, fmt.Errorf("listing relay pods: %w", err)
	}
	var out []corev1.Pod
	for _, p := range list.Items {
		if p.Status.Phase == corev1.PodSucceeded || p.Status.Phase == corev1.PodFailed {
			continue
		}
		ref := metav1.GetControllerOf(&p)
		if ref == nil || ref.Kind != "ReplicaSet" {
			continue
		}
		if _, ok := owned[ref.UID]; ok {
			out = append(out, p)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, nil
}

// Read lists t's relay pods and scrapes every running pod with an IP,
// at most MaxParallel at once and within Deadline overall; a pod not
// scraped by then counts as a failed scrape. A pod whose scrape fails keeps
// its last good reading for MaxReuse; after that its membership is unknown
// (Pod.Known). Each failure is counted and logged at V(1). Read blocks on
// the network: the operator calls it from a Poller, never from a reconcile.
func (o *Observer) Read(ctx context.Context, t Target) (Snapshot, error) {
	ctx, cancel := context.WithTimeout(ctx, o.deadline())
	defer cancel()
	items, err := o.relayPods(ctx, t)
	if err != nil {
		return Snapshot{}, err
	}
	pods := make([]Pod, len(items))
	fresh := make([]bool, len(items))
	slots := make(chan struct{}, o.maxParallel())
	var wg sync.WaitGroup
	for i := range items {
		pod := &items[i]
		pods[i] = Pod{Name: pod.Name, Running: pod.Status.Phase == corev1.PodRunning, Terminating: pod.DeletionTimestamp != nil, Started: relayStarted(pod)}
		if !pods[i].Running || pod.Status.PodIP == "" {
			continue
		}
		wg.Add(1)
		go func(i int, pod *corev1.Pod) {
			defer wg.Done()
			select {
			case slots <- struct{}{}:
				defer func() { <-slots }()
			case <-ctx.Done():
				o.Metrics.IncScrapeFailure(metrics.ScrapeFailureTimeout)
				return
			}
			url := o.MetricsURL(pod)
			s, err := o.scrape(ctx, url)
			if err != nil {
				reason := metrics.ScrapeFailureConnect
				var se *ScrapeError
				if errors.As(err, &se) {
					reason = se.Reason
				}
				o.Metrics.IncScrapeFailure(reason)
				log.FromContext(ctx).V(1).Info("Scraping a relay pod failed; its last reading stands in for a while, then its membership is unknown",
					"pod", pod.Name, "url", url, "reason", string(reason), "error", err.Error())
				return
			}
			pods[i].Scraped, pods[i].Sample = true, s
			fresh[i] = true
		}(i, pod)
	}
	wg.Wait()
	o.remember(items, pods, fresh)
	return Snapshot{Pods: pods}, nil
}

// remember stores the fresh readings, fills in the last good reading of a
// running pod whose scrape failed when it is at most MaxReuse old, and drops
// readings older than that.
func (o *Observer) remember(items []corev1.Pod, pods []Pod, fresh []bool) {
	now := o.now()
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.last == nil {
		o.last = map[types.UID]reading{}
	}
	for i := range items {
		uid := items[i].UID
		prev, had := o.last[uid]
		switch {
		case fresh[i]:
			o.last[uid] = reading{sample: pods[i].Sample, at: now, started: pods[i].Started}
		case pods[i].Running:
			if had && now.Sub(prev.at) <= o.MaxReuse {
				pods[i].Reused, pods[i].Sample = true, prev.sample
			}
		}
	}
	for uid, r := range o.last {
		if now.Sub(r.at) > o.MaxReuse {
			delete(o.last, uid)
		}
	}
}

// Verdict is the computed value of one condition.
type Verdict[R ~string] struct {
	Status  metav1.ConditionStatus
	Reason  R
	Message string
}

// NotAppliedGrace is how long after the current generation was declared
// (status.l2.declaredAt) L2Routable may read Pending: while a relay pod has
// not applied the generation, after which it is False with reason
// DeclarationNotApplied, and while no relay pod reports a Stargate replica,
// after which it is False with reason NotMember.
const NotAppliedGrace = 3 * time.Minute

// relayStarted is when pod's relay container last started; zero when it is
// not running.
func relayStarted(pod *corev1.Pod) time.Time {
	for _, c := range pod.Status.ContainerStatuses {
		if c.Name == transport.RelayContainerName && c.State.Running != nil {
			return c.State.Running.StartedAt.Time
		}
	}
	return time.Time{}
}

// D-DEP-12 (SRD MDL-16, OBS-11): the grace of a starting pool counts from
// when it could last have started.
//
// graceStart is when the Pending grace began: the later of the generation's
// declaration (st.DeclaredAt) and the earliest start among the running pods
// with a known reading, so a routine restart is a fresh start while an older
// pod still counts. ok is false when neither is known (a namespace being
// deleted, or a Problem before the first declaration, without pod starts); no
// bound applies then.
func graceStart(pods []Pod, st transport.State) (since time.Time, ok bool) {
	since = st.DeclaredAt
	var earliest time.Time
	for _, p := range pods {
		if p.Running && p.Known() && !p.Started.IsZero() && (earliest.IsZero() || p.Started.Before(earliest)) {
			earliest = p.Started
		}
	}
	if earliest.After(since) {
		since = earliest
	}
	return since, !since.IsZero()
}

// D-DEP-12 (SRD MDL-16, MDL-02): routable means at least one relay pod is a
// member of at least one Stargate replica and at least one Pylon is connected
// to the relay's feed and ready for the model.
//
// Routable applies the reasons of L2Routable in order, the order both
// operators share (SDD D-DEP-12):
//   - PoolWithdrawnByStargate when a running relay pod withdrew because
//     Stargate refused the declared generation (st.Generation) as withdrawn;
//   - when any pod is known to be a member of any Stargate replica, the
//     proxy part (proxyVerdict): Member when a Pylon is connected to the
//     relay's feed and ready for the model, else ProxyNotConnected or
//     ModelNotReady (Unknown with Pending until NotAppliedGrace after
//     graceStart, then False). A backend outage therefore makes L2Routable
//     False with ModelNotReady once the Pylons report the model inactive;
//   - NoReplicas when no relay pod runs;
//   - Unknown with MetricsUnavailable while a running pod's membership is
//     unknown, since that pod may be the member;
//   - NotMember when a pod reports a configuration refusal
//     (Snapshot.ConfigurationRefused): it ranks above every Pending;
//   - Unknown with Pending while a pod's withdrawal gauges show it has not
//     applied the declared generation (Snapshot.NotApplied), until
//     NotAppliedGrace after it was declared (st.DeclaredAt; without a bound
//     while that is unknown), then False with DeclarationNotApplied;
//   - Unknown with Pending until NotAppliedGrace after graceStart while no
//     pod exports the l2_relay_* series, then False with ProxyNotRunning
//     (the container does not run pylon-relay);
//   - Unknown with Pending until NotAppliedGrace after graceStart while the
//     pods track no Stargate replica, or every one is still joining
//     (Snapshot.Dialing), then False with NotMember naming the seed and the
//     ingress to check;
//   - NotMember otherwise.
//
// A refused declaration never gets here: L2Routable is NotAccepted, a fast
// negative of the transport step (transport.State.FastNegative), during its
// withdrawal and after it. Pending is always Unknown, never False. Member
// and NotMember messages name the refusal codes the pods report. st is the
// transport step's State and now the reconcile's clock.
func Routable(s Snapshot, st transport.State, now time.Time) Verdict[pylonv1alpha1.L2RoutableReason] {
	refusals := s.RefusalMessage()
	refused := s.RefusedAt(st.Generation)
	switch {
	case len(refused) > 0:
		// D-DEP-03 (SRD MDL-01): reported, never answered by raising the
		// generation, which would override a withdrawal a replica really sent.
		return Verdict[pylonv1alpha1.L2RoutableReason]{
			Status: metav1.ConditionFalse,
			Reason: pylonv1alpha1.L2RoutableReasonPoolWithdrawnByStargate,
			Message: fmt.Sprintf("Relay pods %s withdrew the pool because Stargate refused generation %d as withdrawn "+
				"(it holds a withdrawal of this generation); no pod rejoins until a higher generation is declared, "+
				"which the operator does when the namespace's routing key label is removed and, once the withdrawal finished, restored, "+
				"or when the InferenceEndpoint is recreated",
				names(refused), st.Generation),
		}
	case s.MemberPods() > 0:
		msg := fmt.Sprintf("%d of %d relay pods are members of at least one Stargate replica (the best is a member of %d)",
			s.MemberPods(), len(s.Pods), s.Members())
		if unknown := s.Unknown(); unknown > 0 {
			msg += fmt.Sprintf("; the membership of %d is unknown", unknown)
		}
		tail := ""
		if refusals != "" {
			tail += "; " + refusals
		}
		if pods := s.NotApplied(st.Generation); len(pods) > 0 {
			tail += fmt.Sprintf("; relay pods %s have not applied the declaration at generation %d", names(pods), st.Generation)
		}
		return proxyVerdict(s, st, now, msg, tail)
	case s.Running() == 0:
		return Verdict[pylonv1alpha1.L2RoutableReason]{
			Status: metav1.ConditionFalse,
			Reason: pylonv1alpha1.L2RoutableReasonNoReplicas,
			Message: fmt.Sprintf("Relay Deployment %q has no running pods (%d desired), so nothing announces the pool; check its pods and events",
				st.RelayDeploymentName, st.RelayDesiredReplicas),
		}
	case s.Unknown() > 0:
		return Verdict[pylonv1alpha1.L2RoutableReason]{
			Status:  metav1.ConditionUnknown,
			Reason:  pylonv1alpha1.L2RoutableReasonMetricsUnavailable,
			Message: unknownMessage(s),
		}
	case s.ConfigurationRefused():
		return notMemberRefused(s, refusals)
	}
	if pods := s.NotApplied(st.Generation); len(pods) > 0 {
		written := st.DeclaredAt
		if written.IsZero() {
			// No declaration time in this reconcile (see graceStart): no
			// bound applies yet.
			return pendingVerdict(fmt.Sprintf("Relay pods %s have not applied the declaration at generation %d yet: they are withdrawn at an earlier generation "+
				"or started without a declaration", names(pods), st.Generation))
		}
		until := written.Add(NotAppliedGrace)
		if now.Before(until) {
			return pendingVerdict(fmt.Sprintf("Relay pods %s have not applied the declaration at generation %d yet: they are withdrawn at an earlier generation "+
				"or started without a declaration. L2Routable is False with reason %s if they have not by %s",
				names(pods), st.Generation, pylonv1alpha1.L2RoutableReasonDeclarationNotApplied, until.UTC().Format(time.RFC3339)))
		}
		return Verdict[pylonv1alpha1.L2RoutableReason]{
			Status: metav1.ConditionFalse,
			Reason: pylonv1alpha1.L2RoutableReasonDeclarationNotApplied,
			Message: fmt.Sprintf("Relay pods %s have not applied the declaration at generation %d, declared at %s: they are withdrawn at an earlier generation "+
				"or started without a declaration, so the kubelet has not delivered pool.json to them. Check the pods' volumes and events; restarting the pods reads it again",
				names(pods), st.Generation, written.UTC().Format(time.RFC3339)),
		}
	}
	if s.count(func(p Pod) bool { return p.Running && p.Known() && p.Sample.Relay }) == 0 {
		return noSeries(s, st, now)
	}
	if s.Dialing() {
		return dialing(s, st, now)
	}
	return notMemberRefused(s, refusals)
}

// D-DEP-12 (SRD MDL-16, OBS-11): Pending is always Unknown, never False, so
// a pool that is starting emits no Warning; a pool that never gets going is
// bounded, so it is not silent.
//
// noSeries is L2Routable while no running relay pod exports the l2_relay_*
// series (every running pod's reading is known): Unknown with Pending until
// NotAppliedGrace after graceStart, then False with ProxyNotRunning. The relay
// registers its series as it starts, so a pod that serves metrics without
// them runs another binary: the Pylon image lacks pylon-relay.
func noSeries(s Snapshot, st transport.State, now time.Time) Verdict[pylonv1alpha1.L2RoutableReason] {
	const waiting = "No relay pod exports the l2_relay_* series yet"
	since, ok := graceStart(s.Pods, st)
	if !ok {
		return pendingVerdict(waiting)
	}
	until := since.Add(NotAppliedGrace)
	if now.Before(until) {
		return pendingVerdict(fmt.Sprintf("%s. L2Routable is False with reason %s if none does by %s",
			waiting, pylonv1alpha1.L2RoutableReasonProxyNotRunning, until.UTC().Format(time.RFC3339)))
	}
	return Verdict[pylonv1alpha1.L2RoutableReason]{
		Status: metav1.ConditionFalse,
		Reason: pylonv1alpha1.L2RoutableReasonProxyNotRunning,
		Message: fmt.Sprintf("No relay pod exports the l2_relay_* series %s after %s: the relay container runs %q, but serves no relay metrics on port %d. "+
			"Check that the Pylon image contains %s and the relay pods' logs",
			NotAppliedGrace, since.UTC().Format(time.RFC3339), transport.RelayCommand, transport.RelayHTTPPort, transport.RelayCommand),
	}
}

// dialing is L2Routable while the relay pods track no Stargate replica, or
// every one is still joining: Unknown with Pending until NotAppliedGrace after
// graceStart, then False with NotMember, naming the seed and Stargate's
// ingress to check.
func dialing(s Snapshot, st transport.State, now time.Time) Verdict[pylonv1alpha1.L2RoutableReason] {
	what := "No relay pod reports a Stargate replica yet; the relay is starting or dialing"
	if joining := s.joiningCount(); joining > 0 {
		what = fmt.Sprintf("Every Stargate replica the relay pods track (%d) is still joining: Stargate has not answered the announcement yet", joining)
	}
	since, ok := graceStart(s.Pods, st)
	if !ok {
		return pendingVerdict(what)
	}
	until := since.Add(NotAppliedGrace)
	if now.Before(until) {
		return pendingVerdict(fmt.Sprintf("%s. L2Routable is False with reason %s if no pod is a member by %s",
			what, pylonv1alpha1.L2RoutableReasonNotMember, until.UTC().Format(time.RFC3339)))
	}
	seed := st.Seed
	if seed == "" {
		seed = "the L2 seed"
	}
	return Verdict[pylonv1alpha1.L2RoutableReason]{
		Status: metav1.ConditionFalse,
		Reason: pylonv1alpha1.L2RoutableReasonNotMember,
		Message: fmt.Sprintf("%s, and no relay pod is a member %s after %s (the later of the declaration and the earliest relay start), "+
			"so the relay reaches no Stargate replica. Check %s and that Stargate's QUIC ingress is reachable from the relay pods "+
			"(for example a NetworkPolicy or firewall); the relay pods' logs show the dial errors",
			what, NotAppliedGrace, since.UTC().Format(time.RFC3339), seed),
	}
}

// pendingVerdict is L2Routable Unknown with reason Pending.
func pendingVerdict(message string) Verdict[pylonv1alpha1.L2RoutableReason] {
	return Verdict[pylonv1alpha1.L2RoutableReason]{Status: metav1.ConditionUnknown, Reason: pylonv1alpha1.L2RoutableReasonPending, Message: message}
}

// notMemberRefused is NotMember, with the refusal codes the pods report.
func notMemberRefused(s Snapshot, refusals string) Verdict[pylonv1alpha1.L2RoutableReason] {
	var joining, unresponsive int64
	for _, p := range s.Pods {
		if p.Running && p.Known() {
			joining += p.Sample.Joining
			unresponsive += p.Sample.Unresponsive
		}
	}
	msg := fmt.Sprintf("No relay pod is a member of a Stargate replica (joining: %d, unresponsive: %d)", joining, unresponsive)
	if refusals != "" {
		msg += "; " + refusals
	}
	return Verdict[pylonv1alpha1.L2RoutableReason]{
		Status: metav1.ConditionFalse,
		Reason: pylonv1alpha1.L2RoutableReasonNotMember,
		Message: msg + ". Stargate's reason is in the relay pods' logs; check the namespace's routing key, the pool's model and the relay's service account " +
			"(publishes_for the Pylons' account) in Stargate's issuer registry",
	}
}

// D-DEP-12 (SRD MDL-16, MDL-02): L2Routable is True only when the relay is a
// member and at least one Pylon is connected to its feed and ready for a
// declared model; the reason says which part is missing.
//
// proxyVerdict is L2Routable while a relay pod is a member, from the feeds of
// the member pods (MemberFeed); head and tail describe the membership (the
// counts, then the refusals and the pods that have not applied the
// declaration), and the feed's part goes between them. In order:
//   - Member while the Pylons run without their feed (st.FeedChecked and not
//     st.FeedCertificate) or no member pod exports ProxiesSeries: the proxy
//     part cannot be judged, and the message says so;
//   - Member when a Pylon is connected and ready for a declared model, with
//     the feed's counts and the declared models no Pylon is ready for;
//   - ProxyNotConnected when no Pylon is connected to the feed (the message
//     tells a roster the relay has not listed yet from an empty one), and
//     ModelNotReady when Pylons are connected but none is ready: Unknown with
//     Pending until NotAppliedGrace after graceStart (without a bound while
//     no start is known), so a starting pool emits no Warning, then False.
//     The membership step holds a previous True or Unknown for ProxyHoldDown
//     (HoldProxyPart).
func proxyVerdict(s Snapshot, st transport.State, now time.Time, head, tail string) Verdict[pylonv1alpha1.L2RoutableReason] {
	member := func(feed string) Verdict[pylonv1alpha1.L2RoutableReason] {
		return Verdict[pylonv1alpha1.L2RoutableReason]{Status: metav1.ConditionTrue, Reason: pylonv1alpha1.L2RoutableReasonMember, Message: head + "; " + feed + tail}
	}
	membership := head + tail
	feed, reported := s.MemberFeed()
	switch {
	case st.FeedChecked && !st.FeedCertificate:
		return member(fmt.Sprintf("the Pylons run without their accounting feed (Secret %s%s is missing), "+
			"so whether a Pylon is connected and ready for the model is not known here", st.DeploymentName, transport.FeedCertificateSecretSuffix))
	case !reported:
		return member(fmt.Sprintf("the relay does not report its Pylons (%s), so whether a Pylon is connected and ready for the model is not known here",
			ProxiesSeries))
	}
	notReady := ""
	if len(feed.NotReady) > 0 {
		notReady = "; declared models no Pylon is ready for yet: " + boundedNames(feed.NotReady, maxNamedModels)
	}
	var reason pylonv1alpha1.L2RoutableReason
	var missing string
	switch {
	case feed.Ready > 0:
		ready := fmt.Sprintf("%d ready for the model", feed.Ready)
		if !feed.ReadyReported {
			ready = "readiness for the model not reported by this relay"
		}
		return member(fmt.Sprintf("the relay's feed reads %d of %d expected Pylon pods connected, %d fresh, %s%s",
			feed.Connected, feed.Expected, feed.Fresh, ready, notReady))
	case feed.Connected == 0 && feed.RosterUnknown:
		reason = pylonv1alpha1.L2RoutableReasonProxyNotConnected
		missing = fmt.Sprintf("the relay has not listed the Pylons' endpoints yet, so it reads no Pylon. "+
			"Check the relay's Role and RoleBinding %s (EndpointSlices get, list and watch) and the relay pods' logs", st.RelayDeploymentName)
	case feed.Connected == 0 && feed.Expected == 0:
		reason = pylonv1alpha1.L2RoutableReasonProxyNotConnected
		missing = fmt.Sprintf("the relay's roster lists no Pylon pod: Service %q has no ready endpoint, so no Pylon serves the pool. "+
			"Check the transport Deployment %q and its pods", st.DeploymentName, st.DeploymentName)
	case feed.Connected == 0:
		reason = pylonv1alpha1.L2RoutableReasonProxyNotConnected
		missing = fmt.Sprintf("none of the %d Pylon pods in the relay's roster is connected to its feed, so none is known to serve the pool. "+
			"Check the Pylons' feed listener (UDP %d), the feed certificate Secret %s%s, the feed NetworkPolicy and the relay pods' logs",
			feed.Expected, transport.FeedPort, st.DeploymentName, transport.FeedCertificateSecretSuffix)
	default:
		reason = pylonv1alpha1.L2RoutableReasonModelNotReady
		missing = fmt.Sprintf("%d of %d Pylon pods are connected to the relay's feed, but none reports the model ready%s. Check the backend (the Ready condition)",
			feed.Connected, feed.Expected, notReady)
	}
	since, ok := graceStart(s.Pods, st)
	if !ok {
		// No declaration time and no relay start known (see graceStart): no
		// bound applies yet.
		return pendingVerdict(fmt.Sprintf("%s; %s", membership, missing))
	}
	if until := since.Add(NotAppliedGrace); now.Before(until) {
		return pendingVerdict(fmt.Sprintf("%s; %s. L2Routable is False with reason %s if none is by %s",
			membership, missing, reason, until.UTC().Format(time.RFC3339)))
	}
	return Verdict[pylonv1alpha1.L2RoutableReason]{
		Status:  metav1.ConditionFalse,
		Reason:  reason,
		Message: fmt.Sprintf("The relay is a member, but %s (%s)", missing, membership),
	}
}

// FeedView is what the member relay pods read of the Pylons, combined
// (MemberFeed).
type FeedView struct {
	// Expected, Connected and Fresh are the largest counts among the member
	// pods.
	Expected, Connected, Fresh int64
	// Ready is the largest ready count, where a pod from before the ready
	// state counts its connected Pylons (its earlier meaning), so a rolling
	// relay upgrade never reads an old pod's connections against a new pod's
	// readiness.
	Ready int64
	// ReadyReported is true when a member pod exports the ready state.
	ReadyReported bool
	// RosterUnknown is true when no member pod has listed the Pylons'
	// endpoints and at least one says so (l2_relay_roster_known 0).
	RosterUnknown bool
	// NotReady are the declared models no member pod reads a ready Pylon
	// for, sorted; nil from relays without ModelReadySeries.
	NotReady []string
}

// MemberFeed combines the feeds of the running relay pods, with a known
// reading, that are members of a Stargate replica: every relay pod dials the
// same roster, so the best one counts. reported is false when none of them
// exports ProxiesSeries.
func (s Snapshot) MemberFeed() (view FeedView, reported bool) {
	rosterKnown, rosterUnknown := false, false
	models := map[string]bool{}
	for _, p := range s.Pods {
		f := p.Sample.Feed
		if !p.Running || !p.Known() || p.Sample.Member == 0 || f == nil {
			continue
		}
		reported = true
		view.Expected = max(view.Expected, f.Expected)
		view.Connected = max(view.Connected, f.Connected)
		view.Fresh = max(view.Fresh, f.Fresh)
		view.Ready = max(view.Ready, ptr.Deref(f.Ready, f.Connected))
		view.ReadyReported = view.ReadyReported || f.Ready != nil
		if f.RosterKnown != nil {
			rosterKnown = rosterKnown || *f.RosterKnown
			rosterUnknown = rosterUnknown || !*f.RosterKnown
		}
		for model, ready := range f.Models {
			models[model] = models[model] || ready
		}
	}
	view.RosterUnknown = rosterUnknown && !rosterKnown
	for _, model := range slices.Sorted(maps.Keys(models)) {
		if !models[model] {
			view.NotReady = append(view.NotReady, model)
		}
	}
	return view, reported
}

// ProxyMissing reports whether the member relay pods report their Pylons and
// none is connected and ready for a declared model: the proxy part of
// L2Routable is missing in this read. The Poller dates the gap from it.
func (s Snapshot) ProxyMissing() bool {
	view, reported := s.MemberFeed()
	return reported && view.Ready == 0
}

// maxNamedModels caps the model names quoted in a message.
const maxNamedModels = 5

// boundedNames lists names, at most limit of them, then how many more.
func boundedNames(names []string, limit int) string {
	if len(names) <= limit {
		return strings.Join(names, ", ")
	}
	return fmt.Sprintf("%s and %d more", strings.Join(names[:limit], ", "), len(names)-limit)
}

// ProxyHoldDown is how long the proxy part of L2Routable must stay missing,
// read after read, before ProxyNotConnected or ModelNotReady replaces a True
// or Unknown L2Routable: about four reads at 15 s. The feed is relay-internal
// (a reconnect after a blip, a rolled Pylon not dialed yet, a stalled
// report), while Stargate keeps routing over the Pylons' own tunnels.
const ProxyHoldDown = time.Minute

// D-DEP-12 (SRD MDL-16, MDL-02): a gap in the proxy part shorter than the
// hold-down neither flips L2Routable nor emits an event; recovery is at once.
//
// HoldProxyPart returns the L2Routable verdict to report for the computed v
// and the persisted previous condition (nil when absent), and, while it
// holds, until when. It holds when v is False with reason ProxyNotConnected
// or ModelNotReady, previous is True or Unknown, and the proxy part has been
// missing for less than ProxyHoldDown (from s.ProxyMissingSince, the first
// read of the current gap): previous stands, with its reason and message.
// Otherwise it returns v and a zero until. The start grace (Pending) is not
// affected, and a gap that spans it is already older than the hold-down when
// it ends.
func HoldProxyPart(s Snapshot, previous *metav1.Condition, v Verdict[pylonv1alpha1.L2RoutableReason], now time.Time) (Verdict[pylonv1alpha1.L2RoutableReason], time.Time) {
	proxyReason := v.Reason == pylonv1alpha1.L2RoutableReasonProxyNotConnected || v.Reason == pylonv1alpha1.L2RoutableReasonModelNotReady
	until := s.ProxyMissingSince.Add(ProxyHoldDown)
	if v.Status != metav1.ConditionFalse || !proxyReason || previous == nil || previous.Status == metav1.ConditionFalse ||
		s.ProxyMissingSince.IsZero() || !now.Before(until) {
		return v, time.Time{}
	}
	return Verdict[pylonv1alpha1.L2RoutableReason]{Status: previous.Status, Reason: pylonv1alpha1.L2RoutableReason(previous.Reason), Message: previous.Message}, until
}

// names lists pod names, at most maxListed of them.
func names(pods []string) string {
	if len(pods) > maxListed {
		return strings.Join(pods[:maxListed], ", ") + fmt.Sprintf(" and %d more", len(pods)-maxListed)
	}
	return strings.Join(pods, ", ")
}

// D-DEP-12 (SRD MDL-16, OBS-11): coverage means a relay pod is a member of
// every Stargate replica.
//
// Coverage is True when one pod with a known reading is a member of every
// Stargate replica it tracks, and of at least as many as its replica list
// names. routable is the L2Routable verdict of the same observation: while it
// is Unknown, coverage is Unknown; while it is False, coverage is False with
// reason NotRoutable. With no pod that lists a Stargate replica (an empty
// replica list) coverage is Unknown with reason Pending: there is nothing to
// judge yet. A pod whose membership is unknown may be the member everywhere,
// so coverage is Unknown while one is.
func Coverage(s Snapshot, routable Verdict[pylonv1alpha1.L2RoutableReason]) Verdict[pylonv1alpha1.L2CoverageReason] {
	switch routable.Status {
	case metav1.ConditionTrue:
	case metav1.ConditionUnknown:
		reason := pylonv1alpha1.L2CoverageReasonMetricsUnavailable
		if routable.Reason == pylonv1alpha1.L2RoutableReasonPending {
			reason = pylonv1alpha1.L2CoverageReasonPending
		}
		return Verdict[pylonv1alpha1.L2CoverageReason]{
			Status:  metav1.ConditionUnknown,
			Reason:  reason,
			Message: fmt.Sprintf("L2Routable is Unknown with reason %s", routable.Reason),
		}
	default:
		return Verdict[pylonv1alpha1.L2CoverageReason]{
			Status:  metav1.ConditionFalse,
			Reason:  pylonv1alpha1.L2CoverageReasonNotRoutable,
			Message: fmt.Sprintf("L2Routable is False with reason %s", routable.Reason),
		}
	}
	if s.count(func(p Pod) bool { return p.Known() && p.Sample.Relay && p.Sample.listsReplicas() }) == 0 && s.Unknown() == 0 {
		return Verdict[pylonv1alpha1.L2CoverageReason]{
			Status:  metav1.ConditionUnknown,
			Reason:  pylonv1alpha1.L2CoverageReasonPending,
			Message: "the relay pods' Stargate replica lists are empty; coverage is judged once a replica is listed",
		}
	}
	for _, p := range s.Pods {
		if p.Known() && p.Sample.covers() {
			return Verdict[pylonv1alpha1.L2CoverageReason]{
				Status:  metav1.ConditionTrue,
				Reason:  pylonv1alpha1.L2CoverageReasonAllStargates,
				Message: fmt.Sprintf("Relay pod %s is a member of all %d Stargate replicas it tracks", p.Name, p.Sample.Member),
			}
		}
	}
	if s.Unknown() > 0 {
		return Verdict[pylonv1alpha1.L2CoverageReason]{
			Status:  metav1.ConditionUnknown,
			Reason:  pylonv1alpha1.L2CoverageReasonMetricsUnavailable,
			Message: "No known relay pod is a member of every Stargate replica; " + unknownMessage(s),
		}
	}
	best := Sample{}
	for _, p := range s.Pods {
		if p.Known() && p.Sample.Member > best.Member {
			best = p.Sample
		}
	}
	listed := int64(0)
	if best.Listed != nil {
		listed = *best.Listed
	}
	return Verdict[pylonv1alpha1.L2CoverageReason]{
		Status: metav1.ConditionFalse,
		Reason: pylonv1alpha1.L2CoverageReasonPartial,
		Message: fmt.Sprintf("No relay pod is a member of every Stargate replica; the best is a member of %d of %d. "+
			"The relay's metrics count Stargate replicas without naming them, so the missing ones cannot be named here; "+
			"the relay's logs name each replica's state, and Stargate's pool members name the replicas that count the pool",
			best.Member, max(best.Tracked(), listed)),
	}
}

// unknownMessage explains a pod whose membership is unknown.
func unknownMessage(s Snapshot) string {
	var unknown []string
	for _, p := range s.Pods {
		if p.Running && !p.Known() {
			unknown = append(unknown, p.Name)
		}
	}
	return fmt.Sprintf("the metrics of %d of %d running relay pods (%s) could not be read on port %d for several scrape intervals, so their L2 membership is unknown; "+
		"check that the operator can reach the pods (for example a NetworkPolicy) and the pods' logs",
		len(unknown), s.Running(), names(unknown), transport.RelayHTTPPort)
}
