// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

//! A request's time limits: the wait budget and the first-byte deadline (SDD 3.2, D-SG-03;
//! SRD ING-09, OVL-04).
//!
//! - Wait budget: how long Stargate may wait for capacity before it refuses (placement waits of
//!   the load policy and the capacity retry loop, `routing::routing_wait_deadline` and
//!   `routing_retry_deadline`). It is `x-max-wait-ms`, else the model's
//!   `default_max_wait_ms` (`load_balancer::RequestTimeDefaults`), capped at
//!   `routing::ROUTING_RETRY_MAX_WAIT_MS` (60 s) ([`wait_budget_ms`]). The caller-readable legacy
//!   budget `x-stargate-max-wait-ms` (`ProxyRetryConfig::request_retry_budget_ms_header`) is
//!   folded into it: when both arrive the smaller wins, and either alone is the budget.
//! - First-byte deadline: the instant by which the caller must have a response head. It is
//!   arrival plus `x-request-timeout-ms`, else plus the model's `default_request_timeout_ms`,
//!   else plus `--quic-request-timeout-ms`, never later than arrival plus
//!   `--quic-request-timeout-ms`, Stargate's own limit ([`FirstByteDeadline::resolve`]). Every
//!   wait, retry and attempt of the request ends by it: placement waits and the capacity retry
//!   loop stop at it (`run::ProxyRequestRun::new`), no attempt or retry starts after it
//!   (`PreparedProxyRequest::retry_deadline`), and each attempt waits for the pool proxy's
//!   response head only until it (`upstream::proxy_via_quic_streaming`, `504
//!   upstream_timeout`). Each attempt carries it to the pool proxy as `x-stargate-deadline-ms`,
//!   absolute Unix milliseconds ([`FirstByteDeadline::unix_ms`]); the pool proxy cancels the
//!   engine request at it (Pylon `quic_http_tunnel::core`).
//!
//! Design note (D-SG-03, D-SG-14): two caller wait budgets existed: `x-max-wait-ms` bounded
//! placement waits (capped at 60 s) and `x-stargate-max-wait-ms` bounded retries after a refused
//! or failed attempt (uncapped; the gateway sets it "from the remaining request deadline"). They
//! are now one budget for placement waits, and the legacy header keeps its retry bound, capped at
//! the same 60 s (OVL-04: no wait is unbounded), so `x-stargate-max-wait-ms: 0` still means "no
//! retry". `x-max-wait-ms` alone does not bound retries: D-SG-16 refuses only when every eligible
//! pool refused, so a refusal is retried on another pool (at most three attempts, D-SG-14)
//! within the first-byte deadline even with a zero wait budget.
//!
//! Compatibility: without `x-request-timeout-ms` and without model defaults, the first-byte
//! deadline is `--quic-request-timeout-ms` as before, and the wait budget is absent as before
//! (load-policy waits up to the 60 s cap, no capacity retry). Released pool proxies drop the new
//! `x-stargate-deadline-ms` with every other `x-stargate-*` header.
//!
//! Design note (clock): the deadline crosses hosts as wall-clock time. A pool proxy whose clock
//! runs ahead of Stargate's cancels early by the skew, one that runs behind cancels late; Stargate
//! enforces the same deadline on its own monotonic clock, so the caller is answered on time
//! either way. NTP-synchronised hosts differ by milliseconds.

use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use axum::http::{HeaderMap, HeaderName, HeaderValue};
use dynamo_pool_link::headers::HEADER_STARGATE_DEADLINE_MS;

use crate::load_balancer::RequestTimeDefaults;

/// Where a request's first-byte deadline came from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum DeadlineSource {
    /// The caller's `x-request-timeout-ms`.
    Header,
    /// The model's `default_request_timeout_ms`.
    ModelDefault,
    /// `--quic-request-timeout-ms`, Stargate's own limit.
    ProxyLimit,
}

impl DeadlineSource {
    pub(super) const fn as_str(self) -> &'static str {
        match self {
            Self::Header => "header",
            Self::ModelDefault => "model_default",
            Self::ProxyLimit => "proxy_limit",
        }
    }
}

// D-SG-03 (SRD ING-09): the first-byte deadline, on Stargate's clock and as wall-clock time.
/// A request's first-byte deadline.
#[derive(Clone, Copy, Debug)]
pub(super) struct FirstByteDeadline {
    /// The deadline on Stargate's monotonic clock.
    pub(super) at: Instant,
    /// The same deadline in Unix milliseconds, for `x-stargate-deadline-ms`.
    pub(super) unix_ms: u64,
    /// The time allowed after arrival, after the cap, in milliseconds.
    pub(super) timeout_ms: u64,
    pub(super) source: DeadlineSource,
}

impl FirstByteDeadline {
    /// Resolves the deadline of a request that arrived at `request_start`: `header_ms`
    /// (`x-request-timeout-ms`), else the model's default, else `proxy_limit`
    /// (`--quic-request-timeout-ms`), capped at `proxy_limit`.
    pub(super) fn resolve(
        request_start: Instant,
        header_ms: Option<u64>,
        defaults: RequestTimeDefaults,
        proxy_limit: Duration,
    ) -> Self {
        let limit_ms = u64::try_from(proxy_limit.as_millis()).unwrap_or(u64::MAX);
        let (wanted_ms, source) = match (header_ms, defaults.request_timeout_ms) {
            (Some(ms), _) => (ms, DeadlineSource::Header),
            (None, Some(ms)) => (ms, DeadlineSource::ModelDefault),
            (None, None) => (limit_ms, DeadlineSource::ProxyLimit),
        };
        let timeout_ms = wanted_ms.min(limit_ms);
        let at = request_start + Duration::from_millis(timeout_ms);
        // The wall-clock time of `at`: now, plus what is left of the timeout.
        let unix_ms = SystemTime::now()
            .checked_add(at.saturating_duration_since(Instant::now()))
            .and_then(|deadline| deadline.duration_since(UNIX_EPOCH).ok())
            .map_or(0, |since_epoch| {
                u64::try_from(since_epoch.as_millis()).unwrap_or(u64::MAX)
            });
        Self {
            at,
            unix_ms,
            timeout_ms,
            source,
        }
    }

    /// The deadline of a request arriving now without a header or model default, under a
    /// 300 s limit.
    #[cfg(test)]
    pub(super) fn for_test() -> Self {
        Self::resolve(
            Instant::now(),
            None,
            RequestTimeDefaults::default(),
            Duration::from_secs(300),
        )
    }
}

// D-SG-03 (SRD ING-09, OVL-04): one wait budget, with the legacy header folded in.
/// The request's wait budget in milliseconds: the smaller of `x-max-wait-ms` and the legacy
/// `x-stargate-max-wait-ms` when both are present, either alone, else the model's
/// `default_max_wait_ms`, else `None` (Stargate's behaviour without a budget). Capped later, at
/// use, by `routing::ROUTING_RETRY_MAX_WAIT_MS`.
pub(super) fn wait_budget_ms(
    max_wait_ms: Option<u64>,
    legacy_budget_ms: Option<u64>,
    defaults: RequestTimeDefaults,
) -> Option<u64> {
    match (max_wait_ms, legacy_budget_ms) {
        (Some(given), Some(legacy)) => Some(given.min(legacy)),
        (given, legacy) => given.or(legacy),
    }
    .or(defaults.max_wait_ms)
}

// D-SG-03 (SRD ING-09), D-SG-14 (SRD SEL-09): each attempt carries the deadline to the pool.
/// Sets `x-stargate-deadline-ms` to `deadline_unix_ms` on an attempt's headers. The caller's own
/// `x-stargate-*` headers were dropped on entry, so this is the only value.
pub(super) fn insert_deadline_header(headers: &mut HeaderMap, deadline_unix_ms: u64) {
    headers.insert(
        HeaderName::from_static(HEADER_STARGATE_DEADLINE_MS),
        HeaderValue::from(deadline_unix_ms),
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    const LIMIT: Duration = Duration::from_secs(300);

    fn defaults(max_wait_ms: Option<u64>, request_timeout_ms: Option<u64>) -> RequestTimeDefaults {
        RequestTimeDefaults {
            max_wait_ms,
            request_timeout_ms,
        }
    }

    fn unix_now_ms() -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_millis() as u64
    }

    // D-SG-03 (SRD ING-09): the header wins over the model default, which wins over Stargate's
    // limit; nothing goes past the limit.
    #[test]
    fn the_first_byte_deadline_is_the_header_else_the_model_default_capped_by_the_limit() {
        let start = Instant::now();
        for (header, model, expected_ms, source) in [
            (Some(1_500), Some(9_000), 1_500, DeadlineSource::Header),
            (None, Some(9_000), 9_000, DeadlineSource::ModelDefault),
            (None, None, 300_000, DeadlineSource::ProxyLimit),
            (Some(900_000), None, 300_000, DeadlineSource::Header),
            (None, Some(900_000), 300_000, DeadlineSource::ModelDefault),
            (Some(0), Some(9_000), 0, DeadlineSource::Header),
        ] {
            let deadline = FirstByteDeadline::resolve(start, header, defaults(None, model), LIMIT);
            assert_eq!(deadline.timeout_ms, expected_ms, "{header:?} {model:?}");
            assert_eq!(deadline.source, source, "{header:?} {model:?}");
            assert_eq!(deadline.at, start + Duration::from_millis(expected_ms));
        }
    }

    // D-SG-03 (SRD ING-09): the wall-clock deadline is arrival plus the timeout, give or take the
    // time this test takes.
    #[test]
    fn the_wall_clock_deadline_matches_the_monotonic_one() {
        let before = unix_now_ms();
        let deadline = FirstByteDeadline::resolve(
            Instant::now(),
            Some(2_000),
            RequestTimeDefaults::default(),
            LIMIT,
        );
        let after = unix_now_ms();
        assert!(
            deadline.unix_ms >= before + 2_000 - 1,
            "{deadline:?} {before}"
        );
        assert!(
            deadline.unix_ms <= after + 2_000 + 1,
            "{deadline:?} {after}"
        );
        assert!(deadline.at > Instant::now());
        let passed = FirstByteDeadline::resolve(
            Instant::now(),
            Some(0),
            RequestTimeDefaults::default(),
            LIMIT,
        );
        assert!(passed.at <= Instant::now());
    }

    // D-SG-03 (SRD ING-09, OVL-04): one wait budget: the smaller caller value, else the model
    // default, else none.
    #[test]
    fn the_wait_budget_folds_the_legacy_header_and_falls_back_to_the_model() {
        for (given, legacy, model, expected) in [
            (Some(250), Some(5_000), Some(0), Some(250)),
            (Some(5_000), Some(250), None, Some(250)),
            (None, Some(250), Some(0), Some(250)),
            (Some(250), None, Some(0), Some(250)),
            (None, None, Some(0), Some(0)),
            (None, None, None, None),
        ] {
            assert_eq!(
                wait_budget_ms(given, legacy, defaults(model, None)),
                expected,
                "{given:?} {legacy:?} {model:?}"
            );
        }
    }
}
