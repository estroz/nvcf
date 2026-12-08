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

// Package membership is the L2 membership observer. It scrapes Pylon's
// /metrics on every transport pod of an InferenceEndpoint and derives the
// L2Routable and L2Coverage conditions and status.l2's membership counts
// from pylon_l2_stargate_member{stargate,refusal}, one series per Stargate
// replica the pod's relay role knows: 1 while that replica counts the pod a
// member, with the refusal code of a not-member answer. It also reads the
// withdrawal gauges pylon_l2_withdrawn{cause} and
// pylon_l2_withdrawn_generation. It never contacts Stargate.
//
// Implements SDD 5:
//   - D-DEP-12 (SRD MDL-16, MDL-02, OBS-11): status read from the proxies'
//     membership metrics, the way the operator scraped Pylon's registration
//     metrics before L2. A refused announcement surfaces with Stargate's
//     refusal code on L2Routable and L2Accepted, and a pod withdrawn
//     because Stargate refused the declared generation as withdrawn sets
//     L2Routable False with reason PoolWithdrawnByStargate.
//   - D-DEP-13 (SRD MDL-17, PRL-02): the removal and the in-place withdrawal
//     use the same snapshot for positive evidence that every pod has left
//     (Sample.Left): with the withdrawal gauges, withdrawn at the generation
//     being withdrawn, or never declared; from an older Pylon, a member of
//     no Stargate replica.
//
// Only the pods of the endpoint's own transport are observed: pods whose
// controller is a ReplicaSet controlled by the transport Deployment, which
// the endpoint controls. A pod that merely carries the transport's labels is
// ignored, so it can neither make a pool look routable nor hold its removal.
//
// A failed scrape is not evidence that a pod left L2. The observer reuses a
// pod's last good reading for MaxReuse (a few scrape intervals); after that
// the pod's membership is unknown, and the conditions report Unknown rather
// than False when no other pod settles them. The removal waits for every
// running pod to be scraped and found a member of nothing.
//
// Design note: "every listed Stargate replica" (L2Coverage) is every
// Stargate replica some transport pod reports a series for. A replica that
// no transport pod ever opened a control stream with has no series, so it is
// not counted: Pylon exports no metric for replicas it could not reach.
//
// Compatibility kept: both shapes of Pylon's series are read (see Parse).
// From a Pylon without the refusal label the NotMember message points at
// the transport pods' logs, and without the withdrawal gauges a pod has
// left when it is a member of nothing, as before.
package membership

import (
	"context"
	"errors"
	"fmt"
	"math/rand/v2"
	"net"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/log"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	pylonv1alpha1 "github.com/NVIDIA/nvcf/src/compute-plane-services/pylon-operator/api/v1alpha1"
	"github.com/NVIDIA/nvcf/src/compute-plane-services/pylon-operator/internal/metrics"
	"github.com/NVIDIA/nvcf/src/compute-plane-services/pylon-operator/internal/transport"
)

const (
	// MetricsPath is Pylon's metrics path on transport.MetricsPort.
	MetricsPath = "/metrics"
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
	// DefaultMaxParallel bounds the pods of one transport scraped at once.
	DefaultMaxParallel = 8
	// DefaultDeadline bounds one Read: listing and every scrape. A pod not
	// scraped by then counts as a failed scrape.
	DefaultDeadline = 2 * DefaultTimeout

	// maxListed caps the Stargate replicas quoted in a message.
	maxListed = 3
	// maxIDRunes caps each Stargate replica ID quoted in a message. The IDs
	// come from the transport pods' /metrics, which the tenant's image
	// serves, and a condition message is at most 32768 bytes.
	maxIDRunes = 64
)

// Target names the transport whose pods are observed.
type Target struct {
	// Namespace is the endpoint's namespace.
	Namespace string
	// DeploymentName is the transport Deployment.
	DeploymentName string
	// PodLabels select the transport pods.
	PodLabels map[string]string
	// OwnerUID is the InferenceEndpoint that must control the Deployment.
	OwnerUID types.UID
}

// Pod is one transport pod as observed.
type Pod struct {
	// Name is the pod name, which is also its L2 replica ID.
	Name string
	// Running is true in phase Running.
	Running bool
	// Terminating is true when the pod is being deleted (it has a
	// deletionTimestamp), still running through its shutdown drain.
	Terminating bool
	// Started is when the pod's Pylon container last started
	// (status.containerStatuses[].state.running.startedAt); zero when it is
	// not running or unknown.
	Started time.Time
	// ProxySince is when this observer first read the container's pool
	// proxy running, after a reading that showed it not running (Pylon was
	// waiting for its backend); zero when it was not seen starting, for
	// example when the first reading after an operator restart shows it
	// running already.
	ProxySince time.Time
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

// Snapshot is the L2 membership of one endpoint's transport pods.
type Snapshot struct {
	// Pods are the transport pods not in a terminal phase, sorted by name.
	Pods []Pod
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

// MemberPods is the number of pods that are a member of at least one
// Stargate replica.
func (s Snapshot) MemberPods() int {
	return s.count(func(p Pod) bool { return len(p.Sample.MemberOf()) > 0 })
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

// Members are the Stargate replicas that count at least one pod a member,
// sorted.
func (s Snapshot) Members() []string {
	set := map[string]struct{}{}
	for _, p := range s.Pods {
		for _, id := range p.Sample.MemberOf() {
			set[id] = struct{}{}
		}
	}
	return sortedKeys(set)
}

// Listed are the Stargate replicas any pod reports, member or not, sorted.
func (s Snapshot) Listed() []string {
	set := map[string]struct{}{}
	for _, p := range s.Pods {
		for id := range p.Sample.Stargates {
			set[id] = struct{}{}
		}
	}
	return sortedKeys(set)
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

// D-DEP-12 (SRD MDL-16, MDL-02, OBS-11), D-DEP-03 (SRD MDL-01): pods that
// withdrew because Stargate refused the declared generation as withdrawn.
//
// RefusedAt returns the running pods, with a known reading, whose replica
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

// D-DEP-12 (SRD MDL-16, MDL-02, OBS-11): a pod that has not applied the
// declaration, from its withdrawal gauges.
//
// NotApplied returns the running pods, with a known reading, whose
// withdrawal gauges show they have not applied the declared generation:
// withdrawn (deleted or refused) at a lower generation, or undeclared. Pods
// being deleted are not counted: they leave whatever they report. None when
// generation is 0 (no declaration), or from a Pylon without the gauges.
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
// for a reason that does not pass on its own.
func (s Snapshot) ConfigurationRefused() bool {
	for _, p := range s.Pods {
		if !p.Known() {
			continue
		}
		if _, ok := configurationRefusals[p.Sample.SeedRefusal]; ok {
			return true
		}
		for _, code := range p.Sample.Refusals {
			if _, ok := configurationRefusals[code]; ok {
				return true
			}
		}
	}
	return false
}

// D-DEP-12 (SRD MDL-16, MDL-02, OBS-11): a refused announcement surfaces
// with Stargate's refusal code.
//
// RefusalMessage counts the not-member answers with a refusal code in every
// known pod's reading, by code: "Stargate replicas refused 3 announcements:
// not_authorized (1), routing_key_conflict (2)". Empty when there is none,
// which is always the case from a Pylon without the refusal label. The
// codes are bounded, so the message is.
func (s Snapshot) RefusalMessage() string {
	byCode := map[string]int{}
	seed := map[string]int{}
	total := 0
	for _, p := range s.Pods {
		if !p.Known() {
			continue
		}
		for _, code := range p.Sample.Refusals {
			byCode[code]++
			total++
		}
		if p.Sample.SeedRefusal != "" {
			seed[p.Sample.SeedRefusal]++
		}
	}
	seedMessage := ""
	if len(seed) > 0 {
		codes := make([]string, 0, len(seed))
		for code := range seed {
			codes = append(codes, code)
		}
		sort.Strings(codes)
		parts := make([]string, 0, len(codes))
		for _, code := range codes {
			parts = append(parts, fmt.Sprintf("%s (%d)", code, seed[code]))
		}
		seedMessage = "the replica-list seed refused the pool's credential, so no Stargate replica is listed: " + strings.Join(parts, ", ")
	}
	if total == 0 {
		return seedMessage
	}
	codes := make([]string, 0, len(byCode))
	for code := range byCode {
		codes = append(codes, code)
	}
	sort.Strings(codes)
	parts := make([]string, 0, len(codes))
	for _, code := range codes {
		parts = append(parts, fmt.Sprintf("%s (%d)", code, byCode[code]))
	}
	noun := "announcements"
	if total == 1 {
		noun = "announcement"
	}
	msg := fmt.Sprintf("Stargate replicas refused %d %s: %s", total, noun, strings.Join(parts, ", "))
	if seedMessage != "" {
		msg += "; " + seedMessage
	}
	return msg
}

// AllJoining reports whether the running pods whose proxy runs track at
// least one Stargate replica and every one is still joining: per pod, none
// is a member or refused (pylon_l2_stargate_member), and Pylon's
// pylon_l2_stargate_replicas counts none unresponsive. The joining count is
// not matched against the listed replicas: a scrape may catch the two
// series between Pylon's updates. False from a Pylon without
// pylon_l2_stargate_replicas.
func (s Snapshot) AllJoining() bool {
	tracked := false
	for _, p := range s.Pods {
		if !p.Running || !p.Known() || !p.Sample.Proxy || len(p.Sample.Stargates) == 0 {
			continue
		}
		if !p.Sample.Aggregate || p.Sample.Unresponsive > 0 || len(p.Sample.Refusals) > 0 || p.Sample.SeedRefusal != "" {
			return false
		}
		for _, member := range p.Sample.Stargates {
			if member {
				return false
			}
		}
		tracked = true
	}
	return tracked
}

// Replicas is status.l2.replicas: one entry per pod, sorted by pod name.
func (s Snapshot) Replicas() []pylonv1alpha1.L2ReplicaStatus {
	if len(s.Pods) == 0 {
		return nil
	}
	out := make([]pylonv1alpha1.L2ReplicaStatus, 0, len(s.Pods))
	for _, p := range s.Pods {
		out = append(out, pylonv1alpha1.L2ReplicaStatus{
			Pod:       p.Name,
			MemberOf:  int32(len(p.Sample.MemberOf())),
			Stargates: int32(len(p.Sample.Stargates)),
		})
	}
	return out
}

// reading is a pod's last good sample and when it was taken.
type reading struct {
	sample Sample
	at     time.Time
	// started is the Pylon container start the reading belongs to.
	started time.Time
	// proxySince is when a reading of this container first showed its pool
	// proxy running after one that did not; zero when not seen starting.
	proxySince time.Time
}

// Observer scrapes transport pods. Reader, Client, MetricsURL, Timeout,
// MaxReuse, Now and Rand are injectable for tests.
type Observer struct {
	// Reader reads the transport Deployment and lists its ReplicaSets and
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

// New returns an Observer that scrapes pods by IP on transport.MetricsPort.
// Its HTTP client follows no redirect: a pod's /metrics is the tenant's
// code, and must not send the operator anywhere else.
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

// PodMetricsURL is http://<pod IP>:<transport.MetricsPort>/metrics.
func PodMetricsURL(pod *corev1.Pod) string {
	return "http://" + net.JoinHostPort(pod.Status.PodIP, strconv.Itoa(int(transport.MetricsPort))) + MetricsPath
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

// D-DEP-14 (SRD MDL-18): only the operator's own transport pods count.
//
// transportPods lists the pods of t's transport: pods selected by
// t.PodLabels whose controller is a ReplicaSet controlled by the Deployment
// t.DeploymentName, which t.OwnerUID controls. Pods in a terminal phase,
// which a Deployment leaves behind after an eviction, are dropped. No
// Deployment, or one the endpoint does not control, has no pods.
func (o *Observer) transportPods(ctx context.Context, t Target) ([]corev1.Pod, error) {
	deploy := &appsv1.Deployment{}
	if err := o.Reader.Get(ctx, client.ObjectKey{Namespace: t.Namespace, Name: t.DeploymentName}, deploy); err != nil {
		if apierrors.IsNotFound(err) {
			return nil, nil
		}
		return nil, fmt.Errorf("reading the transport Deployment: %w", err)
	}
	if ref := metav1.GetControllerOf(deploy); ref == nil || ref.UID != t.OwnerUID {
		return nil, nil
	}
	var sets appsv1.ReplicaSetList
	if err := o.Reader.List(ctx, &sets, client.InNamespace(t.Namespace), client.MatchingLabels(t.PodLabels)); err != nil {
		return nil, fmt.Errorf("listing transport ReplicaSets: %w", err)
	}
	owned := map[types.UID]struct{}{}
	for i := range sets.Items {
		if ref := metav1.GetControllerOf(&sets.Items[i]); ref != nil && ref.UID == deploy.UID {
			owned[sets.Items[i].UID] = struct{}{}
		}
	}
	var list corev1.PodList
	if err := o.Reader.List(ctx, &list, client.InNamespace(t.Namespace), client.MatchingLabels(t.PodLabels)); err != nil {
		return nil, fmt.Errorf("listing transport pods: %w", err)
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

// Read lists t's transport pods and scrapes every running pod with an IP,
// at most MaxParallel at once and within Deadline overall; a pod not
// scraped by then counts as a failed scrape. A pod whose scrape fails keeps
// its last good reading for MaxReuse; after that its membership is unknown
// (Pod.Known). Each failure is counted and logged at V(1). Read blocks on
// the network: the operator calls it from a Poller, never from a reconcile.
func (o *Observer) Read(ctx context.Context, t Target) (Snapshot, error) {
	ctx, cancel := context.WithTimeout(ctx, o.deadline())
	defer cancel()
	items, err := o.transportPods(ctx, t)
	if err != nil {
		return Snapshot{}, err
	}
	pods := make([]Pod, len(items))
	fresh := make([]bool, len(items))
	slots := make(chan struct{}, o.maxParallel())
	var wg sync.WaitGroup
	for i := range items {
		pod := &items[i]
		pods[i] = Pod{Name: pod.Name, Running: pod.Status.Phase == corev1.PodRunning, Terminating: pod.DeletionTimestamp != nil, Started: pylonStarted(pod)}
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
				log.FromContext(ctx).V(1).Info("Scraping a transport pod failed; its last reading stands in for a while, then its membership is unknown",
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
		sameContainer := had && prev.started.Equal(pods[i].Started)
		switch {
		case fresh[i]:
			r := reading{sample: pods[i].Sample, at: now, started: pods[i].Started}
			switch {
			case !r.sample.Proxy || !sameContainer:
			case prev.sample.Proxy:
				r.proxySince = prev.proxySince
			default:
				// D-DEP-12 (SRD MDL-16, OBS-11): the proxy was seen starting.
				r.proxySince = now
			}
			o.last[uid] = r
			pods[i].ProxySince = r.proxySince
		case pods[i].Running:
			if had && now.Sub(prev.at) <= o.MaxReuse {
				pods[i].Reused, pods[i].Sample = true, prev.sample
				if sameContainer {
					pods[i].ProxySince = prev.proxySince
				}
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
// (status.l2.declaredAt) L2Routable may read Pending: while a transport pod
// has not applied the generation, after which it is False with reason
// DeclarationNotApplied, and while no pod reports a Stargate replica, after
// which it is False with reason NotMember.
const NotAppliedGrace = 3 * time.Minute

// pylonStarted is when pod's Pylon container last started; zero when it is
// not running.
func pylonStarted(pod *corev1.Pod) time.Time {
	for _, c := range pod.Status.ContainerStatuses {
		if c.Name == transport.ContainerName && c.State.Running != nil {
			return c.State.Running.StartedAt.Time
		}
	}
	return time.Time{}
}

// D-DEP-12 (SRD MDL-16, MDL-02): routable means at least one replica is a
// member of at least one Stargate replica.
//
// Routable applies the reasons of L2Routable in order:
//   - PoolWithdrawnByStargate when a running pod withdrew because Stargate
//     refused the declared generation (st.Generation) as withdrawn;
//   - Member when any pod is known to be a member of any Stargate replica,
//     whatever the backend does (Ready False with L2Routable True is the
//     shape of a backend outage);
//   - TransportPodsNotRunning when no pod runs;
//   - Unknown with MetricsUnavailable while a running pod's membership is
//     unknown, since that pod may be the member;
//   - NotMember when a pod reports a configuration refusal
//     (Snapshot.ConfigurationRefused): it ranks above every Pending;
//   - Unknown with Pending while a pod's withdrawal gauges show it has not
//     applied the declared generation (Snapshot.NotApplied), until
//     NotAppliedGrace after it was declared (st.DeclaredAt; without a bound
//     while that is unknown), then False with DeclarationNotApplied;
//   - while no pod reports a Stargate replica: WaitingForUpstream while no
//     pod has started its pool proxy and Ready is not True; else Unknown
//     with Pending for NotAppliedGrace, then False with ProxyNotStarted
//     (no proxy) or NotMember (unlisted);
//   - Unknown with Pending while every Stargate replica the proxies track
//     is still joining, for NotAppliedGrace (joining);
//   - WaitingForUpstream while Ready is not True, since Pylon waits for the
//     backend before it joins;
//   - NotMember otherwise.
//
// A refused declaration never gets here: L2Routable is NotAccepted, a fast
// negative of the transport step (transport.State.FastNegative), during its
// withdrawal and after it. What the pods report about their own L2 state
// ranks above WaitingForUpstream, which is inferred from Ready; Pending is
// always Unknown, never False. Member and NotMember messages name the
// refusal codes the pods report. st is the transport step's State, ready is
// whether Ready is True and now the reconcile's clock.
func Routable(s Snapshot, ready bool, st transport.State, now time.Time) Verdict[pylonv1alpha1.L2RoutableReason] {
	members := s.Members()
	refusals := s.RefusalMessage()
	refused := s.RefusedAt(st.Generation)
	switch {
	case len(refused) > 0:
		// D-DEP-03 (SRD MDL-01): reported, never answered by raising the
		// generation, which would override a withdrawal a replica really sent.
		return Verdict[pylonv1alpha1.L2RoutableReason]{
			Status: metav1.ConditionFalse,
			Reason: pylonv1alpha1.L2RoutableReasonPoolWithdrawnByStargate,
			Message: fmt.Sprintf("Transport pods %s withdrew the pool because Stargate refused generation %d as withdrawn "+
				"(it holds a withdrawal of this generation); no pod rejoins until a higher generation is declared, "+
				"which the operator does when the namespace's routing key label is removed and, once the withdrawal finished, restored, "+
				"or when the InferenceEndpoint is recreated",
				names(refused), st.Generation),
		}
	case len(members) > 0:
		msg := fmt.Sprintf("%d of %d transport pods are members of %s",
			s.MemberPods(), len(s.Pods), describe(members))
		if refusals != "" {
			msg += "; " + refusals
		}
		if pods := s.NotApplied(st.Generation); len(pods) > 0 {
			msg += fmt.Sprintf("; transport pods %s have not applied the declaration at generation %d", names(pods), st.Generation)
		}
		return Verdict[pylonv1alpha1.L2RoutableReason]{
			Status:  metav1.ConditionTrue,
			Reason:  pylonv1alpha1.L2RoutableReasonMember,
			Message: msg,
		}
	case s.Running() == 0:
		return Verdict[pylonv1alpha1.L2RoutableReason]{
			Status: metav1.ConditionFalse,
			Reason: pylonv1alpha1.L2RoutableReasonTransportPodsNotRunning,
			Message: fmt.Sprintf("Transport Deployment %q has no running pods (%d desired)",
				st.DeploymentName, st.DesiredReplicas),
		}
	case s.Unknown() > 0:
		return Verdict[pylonv1alpha1.L2RoutableReason]{
			Status:  metav1.ConditionUnknown,
			Reason:  pylonv1alpha1.L2RoutableReasonMetricsUnavailable,
			Message: unknownMessage(s),
		}
	}
	listed := s.Listed()
	if refusals != "" && s.ConfigurationRefused() {
		return notMemberRefused(listed, refusals)
	}
	if pods := s.NotApplied(st.Generation); len(pods) > 0 {
		written := st.DeclaredAt
		if written.IsZero() {
			// No declaration time in this reconcile (see graceStart): no
			// bound applies yet.
			return pendingVerdict(fmt.Sprintf("Transport pods %s have not applied the declaration at generation %d yet: they are withdrawn at an earlier generation "+
				"or started without a declaration", names(pods), st.Generation))
		}
		until := written.Add(NotAppliedGrace)
		if now.Before(until) {
			return Verdict[pylonv1alpha1.L2RoutableReason]{
				Status: metav1.ConditionUnknown,
				Reason: pylonv1alpha1.L2RoutableReasonPending,
				Message: fmt.Sprintf("Transport pods %s have not applied the declaration at generation %d yet: they are withdrawn at an earlier generation "+
					"or started without a declaration. L2Routable is False with reason %s if they have not by %s",
					names(pods), st.Generation, pylonv1alpha1.L2RoutableReasonDeclarationNotApplied, until.UTC().Format(time.RFC3339)),
			}
		}
		return Verdict[pylonv1alpha1.L2RoutableReason]{
			Status: metav1.ConditionFalse,
			Reason: pylonv1alpha1.L2RoutableReasonDeclarationNotApplied,
			Message: fmt.Sprintf("Transport pods %s have not applied the declaration at generation %d, declared at %s: they are withdrawn at an earlier generation "+
				"or started without a declaration, so the kubelet has not delivered pool.json to them. Check the pods' volumes and events; restarting the pods reads it again",
				names(pods), st.Generation, written.UTC().Format(time.RFC3339)),
		}
	}
	if len(listed) == 0 {
		return unlisted(s, ready, st, now)
	}
	allJoining := s.AllJoining()
	if allJoining {
		if v, ok := joining(s, st, now); ok {
			return v
		}
	}
	if !ready {
		return Verdict[pylonv1alpha1.L2RoutableReason]{
			Status:  metav1.ConditionFalse,
			Reason:  pylonv1alpha1.L2RoutableReasonWaitingForUpstream,
			Message: "Ready is False, so Pylon waits for the backend to answer its health probe before it joins L2",
		}
	}
	if refusals != "" {
		return notMemberRefused(listed, refusals)
	}
	if allJoining {
		return Verdict[pylonv1alpha1.L2RoutableReason]{
			Status: metav1.ConditionFalse,
			Reason: pylonv1alpha1.L2RoutableReasonNotMember,
			Message: fmt.Sprintf("Every Stargate replica the transport pods report (%s) is still joining %s after the pool could start: "+
				"Stargate has not answered the announcement. Stargate's reason, if any, is in the transport pods' logs; "+
				"check the namespace's routing key, model and service account in Stargate's issuer registry",
				describe(listed), NotAppliedGrace),
		}
	}
	return Verdict[pylonv1alpha1.L2RoutableReason]{
		Status: metav1.ConditionFalse,
		Reason: pylonv1alpha1.L2RoutableReasonNotMember,
		Message: fmt.Sprintf("The transport pods report %s, but none counts a pod a member: the announcement is pending or Stargate refused it. "+
			"Stargate's reason is in the transport pods' logs; check the namespace's routing key, model and service account in Stargate's issuer registry",
			describe(listed)),
	}
}

// D-DEP-12 (SRD MDL-16, OBS-11): the grace of a starting pool counts from
// when it could last have started.
//
// graceStart is when the Pending grace for pods began: the latest of the
// generation's declaration (st.DeclaredAt), the earliest start among pods,
// so a routine restart is a fresh start while an older pod still counts,
// and st.ReadySince when the caller passes it. A pod's start is its Pylon
// container's (Pod.Started), or, when it was seen starting later, its pool
// proxy's (Pod.ProxySince): Pylon starts the proxy only once the backend
// answers, so a slow backend is a fresh start too, while a backend that
// flaps once the proxy runs is not. what names it for a message. Unknown
// values are left out: DeclaredAt is zero when the transport step did not
// declare the pool in this reconcile (a namespace being deleted, or a
// Problem before the first declaration), and Started when a container is
// not running. ok is false when none is known; no bound applies then.
func graceStart(pods []Pod, st transport.State) (since time.Time, what string, ok bool) {
	if !st.DeclaredAt.IsZero() {
		since, what = st.DeclaredAt, fmt.Sprintf("generation %d was declared", st.Generation)
	}
	var started time.Time
	proxy := false
	for _, p := range pods {
		start, isProxy := p.Started, false
		if p.ProxySince.After(start) {
			start, isProxy = p.ProxySince, true
		}
		if !start.IsZero() && (started.IsZero() || start.Before(started)) {
			started, proxy = start, isProxy
		}
	}
	if started.After(since) {
		since, what = started, "the earliest running transport pod started"
		if proxy {
			what = "the earliest pool proxy was seen running"
		}
	}
	if st.ReadySince.After(since) {
		since, what = st.ReadySince, "Ready became True"
	}
	return since, what, !since.IsZero()
}

// D-DEP-12 (SRD MDL-16, OBS-11): Pending is always Unknown, never False, so
// a pool that is starting emits no Warning; a pod whose pool proxy has not
// started is reported from readiness, never as a connectivity failure; and
// both a proxy that never starts and proxies that reach no Stargate replica
// are bounded, so a pool that never reaches Stargate is not silent.
//
// unlisted is L2Routable while no transport pod reports a Stargate replica
// (every running pod's reading is known):
//   - no pod exports Pylon's L2 series: Pylon has not started its pool
//     proxy, which it does once the backend answers its own health check
//     (it may wait up to --upstream-health-wait-ms). WaitingForUpstream
//     while Ready is not True, without a bound; else Unknown with Pending
//     until NotAppliedGrace after graceStart of the running pods and Ready
//     becoming True, then False with ProxyNotStarted: the backend answers
//     the operator, but Pylon does not reach it from the transport pod;
//   - otherwise Unknown with Pending until NotAppliedGrace after graceStart
//     of the running pods whose proxy runs, which counts a proxy's start but
//     not Ready's, so a flapping backend does not restart it; then False
//     with NotMember, naming the seed and Stargate's ingress to check.
func unlisted(s Snapshot, ready bool, st transport.State, now time.Time) Verdict[pylonv1alpha1.L2RoutableReason] {
	var running, proxies []Pod
	for _, p := range s.Pods {
		if p.Running && p.Known() {
			running = append(running, p)
			if p.Sample.Proxy {
				proxies = append(proxies, p)
			}
		}
	}
	if !ready {
		st.ReadySince = time.Time{}
	}
	if len(proxies) == 0 {
		// Ready's time counts only before any proxy runs: no pod has started
		// one, and Pylon starts it once the backend answers.
		if !ready {
			return Verdict[pylonv1alpha1.L2RoutableReason]{
				Status: metav1.ConditionFalse,
				Reason: pylonv1alpha1.L2RoutableReasonWaitingForUpstream,
				Message: "Ready is False and no transport pod has started its pool proxy: " +
					"Pylon starts it, and joins L2, once the backend answers its health check",
			}
		}
		const waiting = "No transport pod has started its pool proxy yet (they export no L2 metrics): Pylon starts it once the backend answers Pylon's own health check"
		since, what, ok := graceStart(running, st)
		if !ok {
			return pendingVerdict(waiting)
		}
		until := since.Add(NotAppliedGrace)
		if now.Before(until) {
			return pendingVerdict(fmt.Sprintf("%s. L2Routable is False with reason %s if none has by %s",
				waiting, pylonv1alpha1.L2RoutableReasonProxyNotStarted, until.UTC().Format(time.RFC3339)))
		}
		return Verdict[pylonv1alpha1.L2RoutableReason]{
			Status: metav1.ConditionFalse,
			Reason: pylonv1alpha1.L2RoutableReasonProxyNotStarted,
			Message: fmt.Sprintf("Ready is True, but no transport pod has started its pool proxy (they export no L2 metrics) %s after %s (%s). "+
				"Pylon starts it once the backend answers Pylon's own health check from the transport pod, so Pylon does not reach the backend although the operator does: "+
				"check the transport pods' logs, and that a NetworkPolicy lets the transport pods reach the backend",
				NotAppliedGrace, what, since.UTC().Format(time.RFC3339)),
		}
	}
	const dialing = "No transport pod reports a Stargate replica yet; Pylon is dialing"
	// Once a proxy runs, its start counts (Pod.ProxySince), not Ready's: a
	// backend that flaps does not restart the grace.
	st.ReadySince = time.Time{}
	since, what, ok := graceStart(proxies, st)
	if !ok {
		return pendingVerdict(dialing)
	}
	until := since.Add(NotAppliedGrace)
	if now.Before(until) {
		return pendingVerdict(fmt.Sprintf("%s. L2Routable is False with reason %s if none does by %s",
			dialing, pylonv1alpha1.L2RoutableReasonNotMember, until.UTC().Format(time.RFC3339)))
	}
	seed := st.Seed
	if seed == "" {
		seed = "the L2 seed"
	}
	return Verdict[pylonv1alpha1.L2RoutableReason]{
		Status: metav1.ConditionFalse,
		Reason: pylonv1alpha1.L2RoutableReasonNotMember,
		Message: fmt.Sprintf("No transport pod reports a Stargate replica %s after %s (%s), so Pylon reaches no Stargate replica. "+
			"Check %s and that Stargate's QUIC ingress is reachable from the transport pods (for example a NetworkPolicy or firewall); "+
			"the transport pods' logs show the dial errors",
			NotAppliedGrace, what, since.UTC().Format(time.RFC3339), seed),
	}
}

// D-DEP-12 (SRD MDL-16, OBS-11): a pool whose proxies track Stargate
// replicas that are all still joining is starting, bounded like one that
// lists none.
//
// joining is L2Routable while every Stargate replica a running proxy
// tracks is still joining (Snapshot.AllJoining): Unknown with Pending until
// NotAppliedGrace after graceStart of the running pods whose proxy runs
// (not Ready's time, as in unlisted). ok is false after it, or with no start
// known, and the usual reasons apply: WaitingForUpstream while Ready is not
// True, else NotMember.
func joining(s Snapshot, st transport.State, now time.Time) (Verdict[pylonv1alpha1.L2RoutableReason], bool) {
	var proxies []Pod
	for _, p := range s.Pods {
		if p.Running && p.Known() && p.Sample.Proxy {
			proxies = append(proxies, p)
		}
	}
	st.ReadySince = time.Time{}
	since, _, ok := graceStart(proxies, st)
	if !ok {
		return Verdict[pylonv1alpha1.L2RoutableReason]{}, false
	}
	until := since.Add(NotAppliedGrace)
	if !now.Before(until) {
		return Verdict[pylonv1alpha1.L2RoutableReason]{}, false
	}
	return pendingVerdict(fmt.Sprintf("Every Stargate replica the transport pods report (%s) is still joining: Stargate has not answered the announcement yet. "+
		"L2Routable is False if it has not by %s", describe(s.Listed()), until.UTC().Format(time.RFC3339))), true
}

// pendingVerdict is L2Routable Unknown with reason Pending.
func pendingVerdict(message string) Verdict[pylonv1alpha1.L2RoutableReason] {
	return Verdict[pylonv1alpha1.L2RoutableReason]{Status: metav1.ConditionUnknown, Reason: pylonv1alpha1.L2RoutableReasonPending, Message: message}
}

// notMemberRefused is NotMember with the refusal codes the pods report.
func notMemberRefused(listed []string, refusals string) Verdict[pylonv1alpha1.L2RoutableReason] {
	if len(listed) == 0 {
		return Verdict[pylonv1alpha1.L2RoutableReason]{
			Status: metav1.ConditionFalse,
			Reason: pylonv1alpha1.L2RoutableReasonNotMember,
			Message: fmt.Sprintf("No transport pod reports a Stargate replica; %s. "+
				"Check the pool's service account and namespace in Stargate's issuer registry", refusals),
		}
	}
	return Verdict[pylonv1alpha1.L2RoutableReason]{
		Status: metav1.ConditionFalse,
		Reason: pylonv1alpha1.L2RoutableReasonNotMember,
		Message: fmt.Sprintf("The transport pods report %s, but none counts a pod a member; %s. "+
			"Check the namespace's routing key, model and service account in Stargate's issuer registry",
			describe(listed), refusals),
	}
}

// names lists pod names, at most maxListed of them.
func names(pods []string) string {
	if len(pods) > maxListed {
		return strings.Join(pods[:maxListed], ", ") + fmt.Sprintf(" and %d more", len(pods)-maxListed)
	}
	return strings.Join(pods, ", ")
}

// D-DEP-12 (SRD MDL-16, OBS-11): coverage means every listed Stargate
// replica has a member.
//
// Coverage is True when every Stargate replica a transport pod reports
// counts at least one transport pod a member. routable is the L2Routable
// verdict of the same observation: while it is Unknown, coverage is Unknown;
// while it is False, coverage is False with reason NotRoutable. A replica
// without a known member while some pod's membership is unknown makes
// coverage Unknown, since that pod may be its member.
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
	members := map[string]struct{}{}
	for _, id := range s.Members() {
		members[id] = struct{}{}
	}
	listed := s.Listed()
	var missing []string
	for _, id := range listed {
		if _, ok := members[id]; !ok {
			missing = append(missing, id)
		}
	}
	switch {
	case len(missing) == 0:
		return Verdict[pylonv1alpha1.L2CoverageReason]{
			Status:  metav1.ConditionTrue,
			Reason:  pylonv1alpha1.L2CoverageReasonAllStargates,
			Message: fmt.Sprintf("Every Stargate replica the transport pods report counts one of them a member: %s", describe(listed)),
		}
	case s.Unknown() > 0:
		return Verdict[pylonv1alpha1.L2CoverageReason]{
			Status: metav1.ConditionUnknown,
			Reason: pylonv1alpha1.L2CoverageReasonMetricsUnavailable,
			Message: fmt.Sprintf("No transport pod is known to be a member of %s; %s",
				describe(missing), unknownMessage(s)),
		}
	}
	return Verdict[pylonv1alpha1.L2CoverageReason]{
		Status: metav1.ConditionFalse,
		Reason: pylonv1alpha1.L2CoverageReasonPartial,
		Message: fmt.Sprintf("Members of %d of %d Stargate replicas; no transport pod is a member of %s",
			len(listed)-len(missing), len(listed), describe(missing)),
	}
}

// unknownMessage explains a pod whose membership is unknown.
func unknownMessage(s Snapshot) string {
	return fmt.Sprintf("the metrics of %d of %d running transport pods could not be read on port %d for several scrape intervals, so their L2 membership is unknown; "+
		"check that the operator can reach the pods (for example a NetworkPolicy) and the pods' logs",
		s.Unknown(), s.Running(), transport.MetricsPort)
}

// describe names Stargate replicas: "2 Stargate replicas (\"a\", \"b\")".
func describe(ids []string) string {
	noun := "Stargate replicas"
	if len(ids) == 1 {
		noun = "Stargate replica"
	}
	quoted := make([]string, 0, len(ids))
	for _, id := range ids {
		quoted = append(quoted, quoteID(id))
	}
	if len(quoted) > maxListed {
		quoted = append(quoted[:maxListed], fmt.Sprintf("and %d more", len(ids)-maxListed))
	}
	return fmt.Sprintf("%d %s (%s)", len(ids), noun, strings.Join(quoted, ", "))
}

// quoteID quotes a Stargate replica ID in ASCII, cut to maxIDRunes runes and
// then marked with "...".
func quoteID(id string) string {
	if utf8.RuneCountInString(id) <= maxIDRunes {
		return strconv.QuoteToASCII(id)
	}
	return strconv.QuoteToASCII(string([]rune(id)[:maxIDRunes])) + "..."
}

func sortedKeys(m map[string]struct{}) []string {
	if len(m) == 0 {
		return nil
	}
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
