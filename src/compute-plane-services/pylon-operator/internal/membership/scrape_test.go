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
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"k8s.io/utils/ptr"

	corev1 "k8s.io/api/core/v1"

	"github.com/NVIDIA/nvcf/src/compute-plane-services/pylon-operator/internal/metrics"
)

// relayExposition is a trimmed exposition of pylon-relay: the series the
// observer reads, with the HELP text of pool-link's relay::metrics, among
// families it ignores.
const relayExposition = `# HELP l2_relay_stargate_replicas Stargate replicas by what they make of this relay replica
# TYPE l2_relay_stargate_replicas gauge
l2_relay_stargate_replicas{state="joining",refusal=""} 1
l2_relay_stargate_replicas{state="member",refusal=""} 2
l2_relay_stargate_replicas{state="not_member",refusal=""} 0
l2_relay_stargate_replicas{state="not_member",refusal="not_authorized"} 1
l2_relay_stargate_replicas{state="not_member",refusal="routing_key_conflict"} 0
l2_relay_stargate_replicas{state="unresponsive",refusal=""} 0
# HELP l2_relay_withdrawn 1 for the current withdrawal cause
# TYPE l2_relay_withdrawn gauge
l2_relay_withdrawn{cause="deleted"} 0
l2_relay_withdrawn{cause="refused"} 0
l2_relay_withdrawn{cause="undeclared"} 0
# TYPE l2_relay_withdrawn_generation gauge
l2_relay_withdrawn_generation 0
# TYPE l2_relay_discovery_listed_replicas gauge
l2_relay_discovery_listed_replicas 4
# TYPE l2_relay_proxies gauge
l2_relay_proxies{state="expected"} 2
l2_relay_proxies{state="connected"} 2
l2_relay_proxies{state="fresh"} 1
l2_relay_proxies{state="ready"} 1
# TYPE l2_relay_ready gauge
l2_relay_ready 1
# TYPE pylon_relay_engine_checks_total counter
pylon_relay_engine_checks_total{result="serving"} 12
`

// D-DEP-12 (SRD MDL-16, OBS-11): membership by count from
// l2_relay_stargate_replicas, the replica list's size, the feed's coverage
// and the withdrawal gauges.
func TestParse(t *testing.T) {
	s, err := Parse(strings.NewReader(relayExposition))
	require.NoError(t, err)
	assert.Equal(t, Sample{
		Relay:        true,
		Joining:      1,
		Member:       2,
		NotMember:    1,
		Unresponsive: 0,
		Refusals:     map[string]int64{"not_authorized": 1},
		Listed:       ptr.To[int64](4),
		Withdrawal:   &Withdrawal{},
		Feed:         &Feed{Expected: 2, Connected: 2, Fresh: 1, Ready: ptr.To[int64](1)},
	}, s)
	assert.EqualValues(t, 4, s.Tracked())
	assert.False(t, s.covers(), "a member of 2 of 4 tracked")
}

// The relay's refusal label is optional (an older relay, or a not_member
// series without a code), and the shapes read alike.
func TestParseVariants(t *testing.T) {
	tests := []struct {
		name string
		text string
		want Sample
	}{
		{name: "empty exposition", text: "", want: Sample{}},
		{
			name: "untyped samples without metadata",
			text: "l2_relay_stargate_replicas{state=\"member\"} 1\nl2_relay_stargate_replicas{state=\"not_member\"} 2\n",
			want: Sample{Relay: true, Member: 1, NotMember: 2},
		},
		{
			name: "the samples of one state are summed, per refusal code",
			text: "l2_relay_stargate_replicas{state=\"not_member\",refusal=\"pool_withdrawn\"} 1\n" +
				"l2_relay_stargate_replicas{state=\"not_member\",refusal=\"stale_incarnation\"} 2\n" +
				"l2_relay_stargate_replicas{state=\"not_member\",refusal=\"\"} 3\n",
			want: Sample{Relay: true, NotMember: 6, Refusals: map[string]int64{"pool_withdrawn": 1, "stale_incarnation": 2}},
		},
		{
			name: "a refusal code outside the set counts as other; unknown states are ignored",
			text: "l2_relay_stargate_replicas{state=\"not_member\",refusal=\"made_up\"} 1\n" +
				"l2_relay_stargate_replicas{state=\"from_the_future\",refusal=\"\"} 9\n",
			want: Sample{Relay: true, NotMember: 1, Refusals: map[string]int64{"other": 1}},
		},
		{
			name: "a count is capped, NaN and negative read as 0",
			text: "l2_relay_stargate_replicas{state=\"member\"} 1e12\nl2_relay_stargate_replicas{state=\"joining\"} NaN\nl2_relay_stargate_replicas{state=\"unresponsive\"} -3\n",
			want: Sample{Relay: true, Member: maxCount},
		},
		{
			// D-DEP-12 (SRD MDL-16, MDL-02): the ready state is the proxy part
			// of L2Routable; a relay from before it reports none.
			name: "the feed without the ready state, from a relay from before it",
			text: "l2_relay_proxies{state=\"expected\"} 1\nl2_relay_proxies{state=\"connected\"} 1\nl2_relay_proxies{state=\"fresh\"} 1\n",
			want: Sample{Feed: &Feed{Expected: 1, Connected: 1, Fresh: 1}},
		},
		{
			name: "the roster-known gauge and the per-model readiness, names capped",
			text: "l2_relay_proxies{state=\"connected\"} 1\nl2_relay_roster_known 0\n" +
				"l2_relay_model_ready{model=\"a\"} 1\nl2_relay_model_ready{model=\"b\"} 0\nl2_relay_model_ready{model=\"" + strings.Repeat("x", 300) + "\"} 0\n",
			want: Sample{Feed: &Feed{Connected: 1, RosterKnown: ptr.To(false),
				Models: map[string]bool{"a": true, "b": false, strings.Repeat("x", maxModelNameBytes): false}}},
		},
		{
			name: "the feed's ready state",
			text: "l2_relay_proxies{state=\"connected\"} 2\nl2_relay_proxies{state=\"ready\"} 0\n",
			want: Sample{Feed: &Feed{Connected: 2, Ready: ptr.To[int64](0)}},
		},
		{
			name: "a relay without the withdrawal gauges has none",
			text: "l2_relay_stargate_replicas{state=\"member\"} 1\n",
			want: Sample{Relay: true, Member: 1},
		},
		{
			name: "the legacy Pylon series are not membership any more",
			text: "pylon_l2_stargate_member{stargate=\"s\"} 1\npylon_l2_joined 1\npylon_l2_withdrawn{cause=\"deleted\"} 1\n",
			want: Sample{},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s, err := Parse(strings.NewReader(tt.text))
			require.NoError(t, err)
			assert.Equal(t, tt.want, s)
		})
	}
}

func TestParseRejectsMalformedText(t *testing.T) {
	for _, text := range []string{
		"l2_relay_stargate_replicas{state=\"member\" 1\n",
		"l2_relay_stargate_replicas{state=\"member\"} one\n",
		"<html>not metrics</html>\n",
	} {
		_, err := Parse(strings.NewReader(text))
		assert.Error(t, err, text)
	}
}

func TestPodMetricsURL(t *testing.T) {
	pod := &corev1.Pod{Status: corev1.PodStatus{PodIP: "10.1.2.3"}}
	assert.Equal(t, "http://10.1.2.3:8080/metrics", PodMetricsURL(pod))
	pod.Status.PodIP = "fd00::7"
	assert.Equal(t, "http://[fd00::7]:8080/metrics", PodMetricsURL(pod))
}

func TestScrapeFailures(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		assert.Equal(t, "text/plain; version=0.0.4", r.Header.Get("Accept"))
		switch r.URL.Path {
		case "/ok":
			_, _ = w.Write([]byte(relayExposition))
		case "/status":
			http.Error(w, "boom", http.StatusInternalServerError)
		case "/parse":
			_, _ = w.Write([]byte("{\"json\": true}"))
		case "/large":
			line := strings.Repeat("#", 1023) + "\n"
			for i := 0; i <= maxBodyBytes/len(line); i++ {
				_, _ = w.Write([]byte(line))
			}
		case "/slow":
			select {
			case <-r.Context().Done():
			case <-time.After(5 * time.Second):
			}
		}
	}))
	t.Cleanup(srv.Close)
	closed := httptest.NewServer(http.NotFoundHandler())
	closed.Close()

	o := &Observer{Client: srv.Client(), Timeout: 200 * time.Millisecond}
	s, err := o.scrape(context.Background(), srv.URL+"/ok")
	require.NoError(t, err)
	assert.EqualValues(t, 2, s.Member)

	tests := []struct {
		url  string
		want metrics.ScrapeFailureReason
	}{
		{url: srv.URL + "/status", want: metrics.ScrapeFailureStatus},
		{url: srv.URL + "/parse", want: metrics.ScrapeFailureParse},
		{url: srv.URL + "/large", want: metrics.ScrapeFailureParse},
		{url: srv.URL + "/slow", want: metrics.ScrapeFailureTimeout},
		{url: closed.URL + "/metrics", want: metrics.ScrapeFailureConnect},
		{url: "http://bad host/metrics", want: metrics.ScrapeFailureConnect},
	}
	for _, tt := range tests {
		t.Run(string(tt.want)+" "+tt.url, func(t *testing.T) {
			_, err := o.scrape(context.Background(), tt.url)
			var se *ScrapeError
			require.True(t, errors.As(err, &se), "%v", err)
			assert.Equal(t, tt.want, se.Reason)
			assert.True(t, strings.HasPrefix(err.Error(), string(tt.want)+": "), err.Error())
			assert.NotNil(t, errors.Unwrap(err))
		})
	}
}

func TestTransportFailureClassification(t *testing.T) {
	assert.Equal(t, metrics.ScrapeFailureTimeout, transportFailure(fmt.Errorf("read: %w", context.DeadlineExceeded)).Reason)
	assert.Equal(t, metrics.ScrapeFailureTimeout, transportFailure(timeoutError{}).Reason)
	assert.Equal(t, metrics.ScrapeFailureConnect, transportFailure(errors.New("connection reset by peer")).Reason)
}

type timeoutError struct{}

func (timeoutError) Error() string   { return "i/o timeout" }
func (timeoutError) Timeout() bool   { return true }
func (timeoutError) Temporary() bool { return true }

func TestDefaultTimeout(t *testing.T) {
	assert.Equal(t, DefaultTimeout, (&Observer{}).timeout())
	assert.Equal(t, time.Second, (&Observer{Timeout: time.Second}).timeout())
}
