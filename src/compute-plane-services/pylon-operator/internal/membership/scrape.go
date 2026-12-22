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
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"

	"github.com/prometheus/common/expfmt"
	"github.com/prometheus/common/model"
	"k8s.io/utils/ptr"

	dto "github.com/prometheus/client_model/go"

	"github.com/NVIDIA/nvcf/src/compute-plane-services/pylon-operator/internal/metrics"
)

// The relay series the observer reads: the pool relay's l2_relay_* collector
// (pool-link relay::metrics, shared with the Dynamo relay and exported by
// pylon-relay on its HTTP port; src/libraries/rust/stargate/docs/pylon-relay.md
// lists them). Membership is the relay's (D-PRL-09, D-DEP-12): the Pylons'
// pylon_l2_stargate_member series now report tunnel connectivity only and are
// no longer read.
//
// Compatibility kept: the operator reads exactly these series and labels, the
// Dynamo operator reads the same ones, and a Prometheus text exposition is
// parsed alike in both shapes of ReplicasSeries (one series per state, or one
// not_member series per refusal code).
const (
	// ReplicasSeries is a gauge per StateLabel (joining, member, not_member,
	// unresponsive) and RefusalLabel: the Stargate replicas by what they make
	// of this relay replica. The relay counts the replicas without naming
	// them.
	ReplicasSeries = "l2_relay_stargate_replicas"
	// WithdrawnSeries is 1 for why the pool is withdrawn on this replica
	// (CauseLabel), 0 for the other causes, all 0 while it is announced.
	WithdrawnSeries = "l2_relay_withdrawn"
	// WithdrawnGenerationSeries is the generation the pool is withdrawn at,
	// in Unix milliseconds; 0 while announced, or withdrawn without one.
	WithdrawnGenerationSeries = "l2_relay_withdrawn_generation"
	// ListedSeries is the number of Stargate replicas in the replica list the
	// relay follows; present only with a discovery seed.
	ListedSeries = "l2_relay_discovery_listed_replicas"
	// ProxiesSeries is the feed's coverage by StateLabel: expected (the
	// roster), connected and fresh Pylons, and ready: connected, with a fresh
	// report that gives every declared model active, while the pool-wide
	// readiness does not mark a model not ready (pool-link
	// relay::metrics::PROXY_READY_STATE). A relay from before ready exports
	// the first three only.
	ProxiesSeries = "l2_relay_proxies"
	// RosterKnownSeries is 1 once the relay has listed the Pylons' endpoints
	// (its roster), 0 before.
	RosterKnownSeries = "l2_relay_roster_known"
	// ModelReadySeries is a gauge per ModelLabel, one series per declared
	// model: 1 when a Pylon is connected and ready for it.
	ModelReadySeries = "l2_relay_model_ready"
	// ModelLabel is the declared model of ModelReadySeries.
	ModelLabel = "model"
	// RefusalLabel is the refusal code of a not-member answer; empty
	// otherwise.
	RefusalLabel = "refusal"
	// StateLabel is the state of ReplicasSeries and ProxiesSeries.
	StateLabel = "state"
	// CauseLabel is the withdrawal cause in WithdrawnSeries.
	CauseLabel = "cause"
)

// Refusal codes of a not-member answer: pool-link's control::REFUSAL_CODES,
// the values of RefusalLabel.
const (
	RefusalPoolWithdrawn        = "pool_withdrawn"
	RefusalNotAuthorized        = "not_authorized"
	RefusalRoutingKeyConflict   = "routing_key_conflict"
	RefusalStaleIncarnation     = "stale_incarnation"
	RefusalRegistrationConflict = "registration_conflict"
	RefusalInvalidAnnouncement  = "invalid_announcement"
	RefusalOther                = "other"
)

// configurationRefusals are the refusal codes by which Stargate says no for
// a configuration reason: the pool's identity, routing key, registration or
// announcement. pool_withdrawn (a tombstone), stale_incarnation and other (a
// stream that ended) can be transient.
var configurationRefusals = map[string]struct{}{
	RefusalNotAuthorized: {}, RefusalRoutingKeyConflict: {}, RefusalInvalidAnnouncement: {}, RefusalRegistrationConflict: {},
}

// refusalCodes are the codes kept as they are; any other value (a later
// relay build, or a tenant's image) counts as RefusalOther, so a pod cannot
// grow the status messages.
var refusalCodes = map[string]struct{}{
	RefusalPoolWithdrawn: {}, RefusalNotAuthorized: {}, RefusalRoutingKeyConflict: {}, RefusalStaleIncarnation: {},
	RefusalRegistrationConflict: {}, RefusalInvalidAnnouncement: {}, RefusalOther: {},
}

// Withdrawal causes: pool-link's WithdrawalCause, the values of CauseLabel.
const (
	// WithdrawalDeleted: the replica read the declaration's deletion and
	// sent withdraw.
	WithdrawalDeleted = "deleted"
	// WithdrawalRefused: a Stargate replica refused the announcement with
	// pool withdrawn (it holds a withdrawal of the generation); the replica
	// withdrew on its own and sent withdraw on its other streams.
	WithdrawalRefused = "refused"
	// WithdrawalUndeclared: the replica started without a declaration file
	// and has had none since; it announced nothing.
	WithdrawalUndeclared = "undeclared"
)

// maxCount caps a count read from a series; the image that serves the metrics
// may be the tenant's.
const maxCount = 1 << 20

const (
	// maxBodyBytes caps how much of a metrics response is read. One relay
	// exposes a few tens of KiB.
	maxBodyBytes = 4 << 20
	// acceptHeader asks for the Prometheus text format that Parse reads.
	acceptHeader = "text/plain; version=0.0.4"
)

// Withdrawal is what a relay pod's withdrawal gauges report.
type Withdrawal struct {
	// Cause is WithdrawalDeleted, WithdrawalRefused or WithdrawalUndeclared;
	// empty while the pool is announced on the pod.
	Cause string
	// Generation is the withdrawn generation in Unix milliseconds; 0 while
	// announced, or withdrawn without a generation.
	Generation int64
}

// Feed is the relay's view of the Pylons' accounting feed (ProxiesSeries).
type Feed struct {
	// Expected is the Pylons in the roster, Connected those with an open
	// feed connection and Fresh those whose report is fresh.
	Expected, Connected, Fresh int64
	// D-DEP-12 (SRD MDL-16, MDL-02): the proxy part of L2Routable.
	//
	// Ready is the Pylons connected and ready for a declared model; nil from
	// a relay from before the ready state, which reports only the
	// connection.
	Ready *int64
	// RosterKnown is RosterKnownSeries: false while the relay has not listed
	// the Pylons' endpoints; nil from a relay without it.
	RosterKnown *bool
	// Models is ModelReadySeries: per declared model, whether a Pylon is
	// connected and ready for it; nil from a relay without it. At most
	// maxModelSeries entries, names cut to maxModelNameBytes.
	Models map[string]bool
}

const (
	// maxModelSeries caps the ModelReadySeries series read from one relay
	// pod: the image that serves the metrics may be the tenant's.
	maxModelSeries = 1024
	// maxModelNameBytes caps a model name read from a label.
	maxModelNameBytes = 256
)

// Sample is what one scrape of a relay pod reports. Each count is a number
// of Stargate replicas.
type Sample struct {
	// Relay is false when the pod exports no L2 series: it does not run
	// pylon-relay (an image without it), or serves other metrics.
	Relay bool
	// Joining: poolHello sent, not answered yet.
	Joining int64
	// Member: Stargate accepted the announcement and routes to this relay.
	Member int64
	// NotMember: refused, the control stream ended, or pool withdrawn.
	NotMember int64
	// Unresponsive: Stargate stopped answering control frames.
	Unresponsive int64
	// Refusals counts the NotMember Stargate replicas by refusal code, only
	// the codes with a non-zero count; nil when there are none.
	Refusals map[string]int64
	// Listed is the size of the replica list; nil with a single-replica seed.
	Listed *int64
	// Withdrawal is the pod's withdrawal; nil from a relay without the
	// withdrawal gauges.
	Withdrawal *Withdrawal
	// Feed is the feed's coverage; nil from a relay without ProxiesSeries.
	Feed *Feed
}

// Tracked is the number of Stargate replicas the relay pod tracks.
func (s Sample) Tracked() int64 { return s.Joining + s.Member + s.NotMember + s.Unresponsive }

// listsReplicas reports whether the relay pod dials Stargate replicas: a
// single-replica seed (no list), or a non-empty replica list. With an empty
// list its only tracked entry may be the list seed's credential refusal
// (pool-link's replica-list seed status), which is no Stargate replica.
func (s Sample) listsReplicas() bool { return s.Listed == nil || *s.Listed > 0 }

// covers reports whether the relay pod is a member of every Stargate replica
// it tracks, and of at least as many as the replica list names.
func (s Sample) covers() bool {
	if s.Member == 0 || s.Member < s.Tracked() || !s.listsReplicas() {
		return false
	}
	return s.Listed == nil || s.Member >= *s.Listed
}

// D-DEP-13 (SRD MDL-17, PRL-02): a relay pod has applied the withdrawal of a
// generation, read from its withdrawal gauges where it exports them.
//
// Left reports whether the relay pod has left the pool withdrawn at
// generation. A pod without relay series has left. With the withdrawal
// gauges it has left when it withdrew the pool at exactly generation, because
// it read the declaration's deletion (deleted) or because a Stargate replica
// refused it as withdrawn at generation (refused), or when it never had a
// declaration (undeclared: it announced nothing). Without them (a relay from
// before them) it has left when it is a member of no Stargate replica and
// none counts it joining or unresponsive: a joining replica may still accept
// it, and an unresponsive one may answer again.
//
// Design note (D-DEP-13): a refused withdrawal at generation counts like a
// deleted one: Stargate refuses with pool withdrawn only while it holds a
// withdrawal of that generation, which a replica that read the deletion
// sent, and requiring deleted would hold every pool whose pods learnt the
// withdrawal from Stargate first until the bound. A pod withdrawn at another
// generation does not count, so such a removal waits for the bound; so does
// one at an unknown generation (0).
func (s Sample) Left(generation int64) bool {
	switch {
	case !s.Relay:
		return true
	case s.Withdrawal == nil:
		return s.Member == 0 && s.Joining == 0 && s.Unresponsive == 0
	}
	switch s.Withdrawal.Cause {
	case WithdrawalDeleted, WithdrawalRefused:
		return generation > 0 && s.Withdrawal.Generation == generation
	case WithdrawalUndeclared:
		return true
	}
	return false
}

// D-DEP-12 (SRD MDL-16, MDL-02, OBS-11): membership, refusal codes and the
// withdrawal, from the relay's series.
//
// Parse reads a Prometheus text exposition and extracts the L2 series. Every
// other family is ignored. The samples of one state are summed, so both shapes
// of ReplicasSeries read alike; a refusal code outside pool-link's set counts
// as other; unknown states and causes are ignored, and an unknown cause means
// not withdrawn. A body without the L2 series yields Relay false and no
// error; one without WithdrawnSeries yields a nil Withdrawal.
func Parse(r io.Reader) (Sample, error) {
	parser := expfmt.NewTextParser(model.UTF8Validation)
	families, err := parser.TextToMetricFamilies(r)
	if err != nil {
		return Sample{}, err
	}
	var s Sample
	for _, name := range []string{ReplicasSeries, WithdrawnSeries, WithdrawnGenerationSeries} {
		if families[name] != nil {
			s.Relay = true
		}
	}
	if mf := families[ReplicasSeries]; mf != nil {
		for _, m := range mf.GetMetric() {
			n := count(m)
			switch label(m, StateLabel) {
			case "joining":
				s.Joining += n
			case "member":
				s.Member += n
			case "not_member":
				s.NotMember += n
				if code := label(m, RefusalLabel); code != "" && n > 0 {
					if s.Refusals == nil {
						s.Refusals = map[string]int64{}
					}
					s.Refusals[refusalCode(code)] += n
				}
			case "unresponsive":
				s.Unresponsive += n
			}
		}
	}
	if mf := families[ListedSeries]; mf != nil && len(mf.GetMetric()) > 0 {
		n := count(mf.GetMetric()[0])
		s.Listed = &n
	}
	if mf := families[ProxiesSeries]; mf != nil {
		s.Feed = &Feed{}
		for _, m := range mf.GetMetric() {
			switch label(m, StateLabel) {
			case "expected":
				s.Feed.Expected += count(m)
			case "connected":
				s.Feed.Connected += count(m)
			case "fresh":
				s.Feed.Fresh += count(m)
			case "ready":
				s.Feed.Ready = ptr.To(ptr.Deref(s.Feed.Ready, 0) + count(m))
			}
		}
		if known := families[RosterKnownSeries]; known != nil && len(known.GetMetric()) > 0 {
			v, ok := value(known.GetMetric()[0])
			s.Feed.RosterKnown = ptr.To(ok && v > 0)
		}
		if models := families[ModelReadySeries]; models != nil {
			s.Feed.Models = map[string]bool{}
			for _, m := range models.GetMetric() {
				name := label(m, ModelLabel)
				if len(name) > maxModelNameBytes {
					name = name[:maxModelNameBytes]
				}
				if _, found := s.Feed.Models[name]; !found && len(s.Feed.Models) >= maxModelSeries {
					continue
				}
				v, ok := value(m)
				s.Feed.Models[name] = s.Feed.Models[name] || (ok && v > 0)
			}
		}
	}
	if mf := families[WithdrawnSeries]; mf != nil {
		s.Withdrawal = &Withdrawal{}
		for _, cause := range []string{WithdrawalDeleted, WithdrawalRefused, WithdrawalUndeclared} {
			for _, m := range mf.GetMetric() {
				if v, ok := value(m); ok && v > 0 && s.Withdrawal.Cause == "" && label(m, CauseLabel) == cause {
					s.Withdrawal.Cause = cause
				}
			}
		}
		if g := families[WithdrawnGenerationSeries]; g != nil && len(g.GetMetric()) > 0 {
			if v, ok := value(g.GetMetric()[0]); ok && v >= 1 && v < math.MaxInt64 {
				s.Withdrawal.Generation = int64(v)
			}
		}
	}
	return s, nil
}

// refusalCode keeps a known refusal code and maps any other to other.
func refusalCode(code string) string {
	if _, ok := refusalCodes[code]; ok {
		return code
	}
	return RefusalOther
}

// count reads a non-negative count, at most maxCount; NaN reads as 0.
func count(m *dto.Metric) int64 {
	v, ok := value(m)
	if !ok || !(v > 0) {
		return 0
	}
	return int64(min(v, maxCount))
}

func label(m *dto.Metric, name string) string {
	for _, l := range m.GetLabel() {
		if l.GetName() == name {
			return l.GetValue()
		}
	}
	return ""
}

// value reads a gauge, counter or untyped sample.
func value(m *dto.Metric) (float64, bool) {
	switch {
	case m.GetGauge() != nil:
		return m.GetGauge().GetValue(), true
	case m.GetCounter() != nil:
		return m.GetCounter().GetValue(), true
	case m.GetUntyped() != nil:
		return m.GetUntyped().GetValue(), true
	}
	return 0, false
}

// ScrapeError is a failed scrape and its failure reason.
type ScrapeError struct {
	Reason metrics.ScrapeFailureReason
	Err    error
}

func (e *ScrapeError) Error() string { return fmt.Sprintf("%s: %v", e.Reason, e.Err) }

func (e *ScrapeError) Unwrap() error { return e.Err }

func scrapeFailure(reason metrics.ScrapeFailureReason, err error) *ScrapeError {
	return &ScrapeError{Reason: reason, Err: err}
}

// transportFailure classifies an error of the request or of reading the
// body as a timeout or a connection failure.
func transportFailure(err error) *ScrapeError {
	var ne net.Error
	if errors.Is(err, context.DeadlineExceeded) || (errors.As(err, &ne) && ne.Timeout()) {
		return scrapeFailure(metrics.ScrapeFailureTimeout, err)
	}
	return scrapeFailure(metrics.ScrapeFailureConnect, err)
}

// scrape GETs url within the observer's timeout and parses the body. Every
// error it returns is a *ScrapeError.
func (o *Observer) scrape(ctx context.Context, url string) (Sample, error) {
	ctx, cancel := context.WithTimeout(ctx, o.timeout())
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return Sample{}, scrapeFailure(metrics.ScrapeFailureConnect, err)
	}
	req.Header.Set("Accept", acceptHeader)
	resp, err := o.Client.Do(req)
	if err != nil {
		return Sample{}, transportFailure(err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, maxBodyBytes))
		return Sample{}, scrapeFailure(metrics.ScrapeFailureStatus, fmt.Errorf("GET %s returned HTTP %d", url, resp.StatusCode))
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxBodyBytes+1))
	if err != nil {
		return Sample{}, transportFailure(err)
	}
	if len(body) > maxBodyBytes {
		return Sample{}, scrapeFailure(metrics.ScrapeFailureParse, fmt.Errorf("GET %s returned more than %d bytes", url, maxBodyBytes))
	}
	s, err := Parse(bytes.NewReader(body))
	if err != nil {
		return Sample{}, scrapeFailure(metrics.ScrapeFailureParse, err)
	}
	return s, nil
}
