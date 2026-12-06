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
	"net"
	"net/http"
	"sort"

	"github.com/prometheus/common/expfmt"
	"github.com/prometheus/common/model"

	dto "github.com/prometheus/client_model/go"

	"github.com/NVIDIA/nvcf/src/compute-plane-services/pylon-operator/internal/metrics"
)

// The Pylon series the observer reads, from pylon-lib's stats/metrics.rs on
// the pool path (docs/pylon-pool-path.md, Readiness). Pylon's tests pin them;
// renamed series are not tolerated.
const (
	// MemberSeries is 1 while the Stargate replica named by StargateLabel
	// counts this Pylon replica a member, else 0. The series exists while
	// the relay role knows the Stargate replica, member or not.
	MemberSeries = "pylon_l2_stargate_member"
	// JoinedSeries is 1 once this Pylon replica was first a member of a
	// Stargate replica.
	JoinedSeries = "pylon_l2_joined"
	// StargateLabel names the Stargate replica of MemberSeries, for example
	// region-a/stargate-0.
	StargateLabel = "stargate"
)

const (
	// maxBodyBytes caps how much of a metrics response is read. One Pylon
	// exposes about 50 to 80 KiB at most.
	maxBodyBytes = 4 << 20
	// acceptHeader asks for the Prometheus text format that Parse reads.
	acceptHeader = "text/plain; version=0.0.4"
)

// Sample is what one scrape of a transport pod reports.
type Sample struct {
	// Stargates maps each Stargate replica the pod reports to whether that
	// replica counts the pod a member.
	Stargates map[string]bool
	// Joined is true once the pod was first a member of a Stargate replica.
	Joined bool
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

// Parse reads a Prometheus text exposition and extracts the membership
// series. Every other family is ignored, and so is a member series without a
// stargate label.
func Parse(r io.Reader) (Sample, error) {
	parser := expfmt.NewTextParser(model.UTF8Validation)
	families, err := parser.TextToMetricFamilies(r)
	if err != nil {
		return Sample{}, err
	}
	s := Sample{Stargates: map[string]bool{}}
	if mf := families[MemberSeries]; mf != nil {
		for _, m := range mf.GetMetric() {
			id := label(m, StargateLabel)
			if v, ok := value(m); ok && id != "" {
				s.Stargates[id] = s.Stargates[id] || v > 0
			}
		}
	}
	if mf := families[JoinedSeries]; mf != nil {
		for _, m := range mf.GetMetric() {
			if v, ok := value(m); ok && v > 0 {
				s.Joined = true
			}
		}
	}
	return s, nil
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
