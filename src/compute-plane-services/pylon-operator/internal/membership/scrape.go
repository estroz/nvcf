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
	"sort"

	"github.com/prometheus/common/expfmt"
	"github.com/prometheus/common/model"

	dto "github.com/prometheus/client_model/go"

	"github.com/NVIDIA/nvcf/src/compute-plane-services/pylon-operator/internal/metrics"
)

// The Pylon series the observer reads, from pylon-lib's l2/metrics.rs and
// stats/metrics.rs on the pool path (docs/pylon-pool-path.md, Readiness).
// Pylon's tests pin them; renamed series are not tolerated.
//
// Compatibility kept: two shapes are read alike. Pylon before the refusal
// codes exports MemberSeries with the stargate label only, and JoinedSeries.
// Pylon with them adds the refusal label to MemberSeries, ReplicasSeries,
// WithdrawnSeries and a WithdrawnGenerationSeries where 0 means none (the
// intermediate Pylon that exported WithdrawnGenerationSeries alone, with -1
// for none, reads as the older shape).
const (
	// MemberSeries is 1 while the Stargate replica named by StargateLabel
	// counts this Pylon replica a member, else 0. The series exists while
	// the relay role knows the Stargate replica, member or not; in the newer
	// shape RefusalLabel carries the refusal code of a not-member answer.
	MemberSeries = "pylon_l2_stargate_member"
	// JoinedSeries is 1 once this Pylon replica was first a member of a
	// Stargate replica.
	JoinedSeries = "pylon_l2_joined"
	// ReplicasSeries counts the Stargate replicas by StateLabel (joining,
	// member, not_member, unresponsive) and RefusalLabel.
	ReplicasSeries = "pylon_l2_stargate_replicas"
	// WithdrawnSeries is 1 for why the pool is withdrawn on this replica
	// (CauseLabel), 0 for the other causes, all 0 while it is announced.
	WithdrawnSeries = "pylon_l2_withdrawn"
	// WithdrawnGenerationSeries is the generation the pool is withdrawn at,
	// in Unix milliseconds; 0 while announced, or withdrawn without one.
	WithdrawnGenerationSeries = "pylon_l2_withdrawn_generation"
	// StargateLabel names the Stargate replica of MemberSeries, for example
	// region-a/stargate-0.
	StargateLabel = "stargate"
	// SeedStatusKey is the StargateLabel value under which pool-link
	// reports the replica-list seed refusing the pool's credential while no
	// replica is listed (pool-link discovery::SEED_STATUS_KEY). It is not a
	// Stargate replica: a Stargate ID has no space.
	SeedStatusKey = "replica-list seed"
	// RefusalLabel is the refusal code of a not-member answer; empty
	// otherwise.
	RefusalLabel = "refusal"
	// StateLabel is a Stargate replica's view of the Pylon replica in
	// ReplicasSeries.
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
// Pylon, or a tenant's image) counts as RefusalOther, so a pod cannot grow
// the status messages.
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

// maxCount caps a count read from ReplicasSeries; the tenant's image serves
// the metrics.
const maxCount = 1 << 20

const (
	// maxBodyBytes caps how much of a metrics response is read. One Pylon
	// exposes about 50 to 80 KiB at most.
	maxBodyBytes = 4 << 20
	// acceptHeader asks for the Prometheus text format that Parse reads.
	acceptHeader = "text/plain; version=0.0.4"
)

// Withdrawal is what a pod's withdrawal gauges report.
type Withdrawal struct {
	// Cause is WithdrawalDeleted, WithdrawalRefused or WithdrawalUndeclared;
	// empty while the pool is announced on the pod.
	Cause string
	// Generation is the withdrawn generation in Unix milliseconds; 0 while
	// announced, or withdrawn without a generation.
	Generation int64
}

// Sample is what one scrape of a transport pod reports.
type Sample struct {
	// Stargates maps each Stargate replica the pod reports to whether that
	// replica counts the pod a member.
	Stargates map[string]bool
	// Refusals maps each Stargate replica that does not count the pod a
	// member, and says why, to its refusal code. Nil from a Pylon without
	// RefusalLabel.
	Refusals map[string]string
	// SeedRefusal is the refusal code of the replica-list seed while it
	// refuses the pool's credential and no replica is listed
	// (SeedStatusKey); empty otherwise. The seed is not in Stargates or
	// Refusals, so it never counts as a Stargate replica.
	SeedRefusal string
	// Joined is true once the pod was first a member of a Stargate replica.
	Joined bool
	// Proxy is false when the pod exports no L2 series: its pool path has
	// not started, or the body is not Pylon's.
	Proxy bool
	// Joining and Unresponsive count the Stargate replicas in those states
	// (ReplicasSeries); 0 from a Pylon without it.
	Joining, Unresponsive int64
	// Aggregate is true when the pod exports ReplicasSeries.
	Aggregate bool
	// Withdrawal is the pod's withdrawal; nil from a Pylon without
	// WithdrawnSeries.
	Withdrawal *Withdrawal
}

// MemberOf returns the Stargate replicas that count the pod a member, sorted.
func (s Sample) MemberOf() []string {
	var out []string
	for id, member := range s.Stargates {
		if member {
			out = append(out, id)
		}
	}
	sort.Strings(out)
	return out
}

// D-DEP-13 (SRD MDL-16, PRL-02): a pod has applied the withdrawal of a
// generation, read from its withdrawal gauges where it exports them.
//
// Left reports whether the pod has left the pool withdrawn at generation. A
// pod without a pool proxy has left. With the withdrawal gauges it has left
// when it withdrew the pool at exactly generation, because it read the
// declaration's deletion (deleted) or because a Stargate replica refused it
// as withdrawn at generation (refused), or when it never had a declaration
// (undeclared: it announced nothing). Without them (an older Pylon) it has
// left when it is a member of no Stargate replica.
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
	case !s.Proxy:
		return true
	case s.Withdrawal == nil:
		return len(s.MemberOf()) == 0
	}
	switch s.Withdrawal.Cause {
	case WithdrawalDeleted, WithdrawalRefused:
		return generation > 0 && s.Withdrawal.Generation == generation
	case WithdrawalUndeclared:
		return true
	}
	return false
}

// D-DEP-12 (SRD MDL-15, MDL-02, OBS-11): membership, refusal codes and the
// withdrawal, from Pylon's pool-path series in both shapes.
//
// Parse reads a Prometheus text exposition and extracts the L2 series.
// Every other family is ignored, and so is a member series without a
// stargate label. A refusal code outside pool-link's set counts as other;
// unknown states and causes are ignored, and an unknown cause means not
// withdrawn.
func Parse(r io.Reader) (Sample, error) {
	parser := expfmt.NewTextParser(model.UTF8Validation)
	families, err := parser.TextToMetricFamilies(r)
	if err != nil {
		return Sample{}, err
	}
	s := Sample{Stargates: map[string]bool{}}
	for _, name := range []string{MemberSeries, JoinedSeries, ReplicasSeries, WithdrawnSeries, WithdrawnGenerationSeries} {
		if families[name] != nil {
			s.Proxy = true
		}
	}
	if mf := families[MemberSeries]; mf != nil {
		refusals := map[string]string{}
		for _, m := range mf.GetMetric() {
			id := label(m, StargateLabel)
			v, ok := value(m)
			if !ok || id == "" {
				continue
			}
			if id == SeedStatusKey {
				if code := label(m, RefusalLabel); code != "" {
					s.SeedRefusal = refusalCode(code)
				}
				continue
			}
			s.Stargates[id] = s.Stargates[id] || v > 0
			if code := label(m, RefusalLabel); code != "" && v <= 0 {
				refusals[id] = refusalCode(code)
			}
		}
		for id, code := range refusals {
			if s.Stargates[id] {
				continue
			}
			if s.Refusals == nil {
				s.Refusals = map[string]string{}
			}
			s.Refusals[id] = code
		}
	}
	if mf := families[JoinedSeries]; mf != nil {
		for _, m := range mf.GetMetric() {
			if v, ok := value(m); ok && v > 0 {
				s.Joined = true
			}
		}
	}
	if mf := families[ReplicasSeries]; mf != nil {
		s.Aggregate = true
		for _, m := range mf.GetMetric() {
			switch label(m, StateLabel) {
			case "joining":
				s.Joining += count(m)
			case "unresponsive":
				s.Unresponsive += count(m)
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
