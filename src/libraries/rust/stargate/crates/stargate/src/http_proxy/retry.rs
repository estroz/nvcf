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

//! Retry decisions for one proxied request: which failures and refusals are retried, and where.
//!
//! D-SG-04 (SDD 3.2; SRD ING-08, SEL-08): a refused or failed attempt moves on only before any
//! response byte reached the caller, and the replay buffer supplies the body again. Where it
//! moves depends on the refusal's reason ([`UpstreamRetry`]):
//!
//! - `queue_estimate_mismatch` (Pylon's local queue is behind Stargate's estimate), `draining`
//!   (the pool proxy replica is shutting down, pool-link `refusal::RETRY_REASON_DRAINING`),
//!   `local_connect_failure` (this replica cannot reach its own engine) and
//!   `model_generation_unavailable` (this replica does not serve the model yet) and
//!   `upstream_unavailable` (its engine, or its worker side, is unavailable) are about one
//!   replica, not its pool: the attempt retries on a sibling replica of the same pool (cluster)
//!   first, which keeps the pool's cache, and on another pool only when no sibling is left
//!   (`run.rs`, `select_unfailed_backend`). Each such refusal also penalises the replica for a
//!   short window (`penalty`).
//! - Every other retryable refusal is about the pool: the attempt retries on another pool,
//!   excluding the refusing one.
//!
//! The sibling hop is bounded to one per pool for a request (`run.rs`): when the sibling refuses
//! too, the pool is excluded and the request moves to another pool. So a pool whose replicas all
//! refuse (none admits the model yet) never spends the whole attempt bound.
//!
//! D-PRL-09 (SRD PRL-04), D-PXY-03 (SRD PXY-04, OVL-03): a proxy replica no relay has listed yet is
//! routed with unknown load, with no time limit (decided 2026-12-10), so it may be a replica that
//! cannot serve at all. Its refusals reach the caller as a served response only because they are
//! retried here; the replica-level reasons above are what let a pool with one such replica and
//! healthy siblings serve the request without a second pool.
//!
//! When no sibling and no other pool is left, an `upstream_unavailable` refusal is the model
//! server's answer and reaches the caller as it is (`attempt.rs`), as before.
//!
//! Compatibility: released Pylons never send `draining`; for them nothing changes. A released
//! Pylon marked `local_connect_failure` retryable only with `--pylon-local-connect-failures-retryable`
//! and then sent it to another pool; it now goes to a sibling replica first.

use std::time::{Duration, Instant};

use axum::http::{HeaderMap, HeaderName, StatusCode};
use dynamo_pool_link::refusal::RETRY_REASON_DRAINING;
use stargate_protocol::tunnel_contract::{
    HEADER_STARGATE_RETRY_REASON, HEADER_STARGATE_RETRYABLE,
    RETRY_REASON_CHAT_USAGE_REWRITE_SATURATED, RETRY_REASON_LOCAL_CONNECT_FAILURE,
    RETRY_REASON_MODEL_GENERATION_UNAVAILABLE, RETRY_REASON_QUEUE_ESTIMATE_MISMATCH,
    RETRY_REASON_UPSTREAM_MODEL_UNREGISTERED, RETRY_REASON_UPSTREAM_OVERLOADED,
    RETRY_REASON_UPSTREAM_UNAVAILABLE,
};

mod replay;

pub(super) use replay::{PrefetchOutcome, ReplayReadiness, ReplayableRequestBody};

const RETRY_REASON_RETRYABLE_PROXY_ERROR: &str = "retryable_proxy_error";
const DEFAULT_RETRY_BUDGET_MS_HEADER: &str = "x-stargate-max-wait-ms";
const DEFAULT_MAX_REPLAY_BODY_BYTES: usize = 64 * 1024 * 1024;

/// Retry limits of the proxy.
///
/// D-SG-14 (SRD SEL-09): `max_request_retries` (default 2) bounds the retries after a refusal
/// the pool proxy marked retryable, so a request makes at most 3 such attempts. Design note:
/// `max_connect_retries` (default 2) is a separate budget for transport failures and stale
/// connections, so one request can make more than 3 attempts in total when both kinds occur
/// (the SDD bounds all attempts together). There is no fleet-wide retry budget (SEL-10).
#[derive(Clone, Debug)]
pub struct ProxyRetryConfig {
    pub max_connect_retries: u32,
    pub max_request_retries: u32,
    pub max_replay_body_bytes: usize,
    pub retryable_status_codes: Vec<StatusCode>,
    pub require_pylon_retry_signal: bool,
    pub request_retry_budget_ms_header: Option<HeaderName>,
    /// D-SG-15 (SRD SEL-11): how long a replica that refused for a replica-level reason is not
    /// offered for new requests (`penalty`); zero disables.
    pub refusal_penalty: Duration,
    /// Longest penalty, whatever the refusal's `x-stargate-retry-after-ms` says.
    pub refusal_penalty_max: Duration,
    /// D-SG-06, D-SG-17 (SRD ING-12, OVL-06): bytes all requests together may hold in bodies
    /// read whole before placement (`prefetch_budget`); default 1 GiB.
    pub prefetch_body_budget_bytes: usize,
}

impl Default for ProxyRetryConfig {
    fn default() -> Self {
        Self {
            max_connect_retries: 2,
            max_request_retries: 2,
            max_replay_body_bytes: DEFAULT_MAX_REPLAY_BODY_BYTES,
            retryable_status_codes: vec![
                StatusCode::TOO_MANY_REQUESTS,
                StatusCode::SERVICE_UNAVAILABLE,
            ],
            require_pylon_retry_signal: true,
            request_retry_budget_ms_header: Some(HeaderName::from_static(
                DEFAULT_RETRY_BUDGET_MS_HEADER,
            )),
            refusal_penalty: super::penalty::DEFAULT_REFUSAL_PENALTY,
            refusal_penalty_max: super::penalty::DEFAULT_REFUSAL_PENALTY_MAX,
            prefetch_body_budget_bytes: super::prefetch_budget::DEFAULT_PREFETCH_BODY_BUDGET_BYTES,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum RetryDecision<T> {
    Final(FinalRetryDisposition),
    Retry(T),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum FinalRetryDisposition {
    PassThrough,
    AmbiguousDelivery,
    Exhausted(String),
    ReplayIncomplete(String),
    PayloadTooLarge(Option<String>),
}

impl FinalRetryDisposition {
    pub(super) fn label(&self) -> &'static str {
        match self {
            Self::PassThrough => "pass_through",
            Self::AmbiguousDelivery => "ambiguous_delivery",
            Self::Exhausted(_) => "retry_exhausted",
            Self::ReplayIncomplete(_) => "replay_incomplete",
            Self::PayloadTooLarge(_) => "payload_too_large",
        }
    }

    pub(super) fn retry_reason(&self) -> Option<&str> {
        match self {
            Self::PassThrough => None,
            Self::AmbiguousDelivery => Some("request_may_have_been_applied"),
            Self::Exhausted(reason) | Self::ReplayIncomplete(reason) => Some(reason),
            Self::PayloadTooLarge(reason) => reason.as_deref(),
        }
    }
}

/// Where a retryable upstream refusal is retried. Each carries the retry reason.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum UpstreamRetry {
    /// On a sibling backend (replica) of the same cluster (pool); on another cluster only when
    /// the cluster has no untried backend left.
    AlternateBackend(String),
    /// On another cluster (pool), excluding this one.
    AlternateCluster(String),
}

// D-SG-04 (SRD ING-08, SEL-08): refusals about one replica stay in its pool first.
/// Whether a refusal with `reason` concerns only the refusing replica, so a sibling replica of
/// the same pool is tried before another pool: Pylon's local queue mismatch, a draining pool
/// proxy replica (D-PXY-06), a replica whose engine cannot be reached, and a replica that does
/// not serve the model yet (D-PXY-03, D-PRL-09: what an unlisted replica refuses with).
///
/// `upstream_unavailable` is replica-level since the refusal verification gaps were closed
/// (D-SG-04, D-PXY-03): Pylon sends it for its own engine's 503, and the Dynamo frontend sends
/// it for a model the pool declares and this replica has not registered, or for no routable
/// worker. A pool whose every replica answers it is left after one sibling hop
/// (`run::ProxyRequestRun::sibling_hops`).
fn retries_same_pool_first(reason: &str) -> bool {
    matches!(
        reason,
        RETRY_REASON_QUEUE_ESTIMATE_MISMATCH
            | RETRY_REASON_DRAINING
            | RETRY_REASON_LOCAL_CONNECT_FAILURE
            | RETRY_REASON_MODEL_GENERATION_UNAVAILABLE
            | RETRY_REASON_UPSTREAM_UNAVAILABLE
    )
}

pub(super) fn decide_upstream_response_retry(
    status: StatusCode,
    headers: &HeaderMap,
    retry: &ProxyRetryConfig,
    retry_budget_remaining: bool,
    request_retries: u32,
    replay_readiness: ReplayReadiness,
) -> RetryDecision<UpstreamRetry> {
    if !should_retry_upstream_response(status, headers, retry) {
        return RetryDecision::Final(FinalRetryDisposition::PassThrough);
    }

    let retry_reason = retry_reason_from_headers(headers);
    // D-SG-14 (SRD SEL-09): no retry once the request's deadline has passed
    // (`retry_budget_deadline`).
    if !retry_budget_remaining {
        return retry_exhausted("retry_budget_exhausted");
    }
    // D-SG-14 (SRD SEL-09): a refused attempt is final once `max_request_retries` retries were
    // made (the third attempt with the default of 2).
    if request_retries >= retry.max_request_retries {
        return retry_exhausted(retry_reason);
    }

    match replay_readiness {
        // D-SG-04 (SRD ING-08, SEL-08): a draining replica's refusal goes to a sibling first.
        ReplayReadiness::Ready if retries_same_pool_first(&retry_reason) => {
            RetryDecision::Retry(UpstreamRetry::AlternateBackend(retry_reason))
        }
        ReplayReadiness::Ready => {
            RetryDecision::Retry(UpstreamRetry::AlternateCluster(retry_reason))
        }
        ReplayReadiness::Incomplete => {
            RetryDecision::Final(FinalRetryDisposition::ReplayIncomplete(retry_reason))
        }
        ReplayReadiness::PayloadTooLarge => {
            RetryDecision::Final(FinalRetryDisposition::PayloadTooLarge(Some(retry_reason)))
        }
    }
}

pub(super) fn decide_proxy_error_retry(
    status: StatusCode,
    retry: &ProxyRetryConfig,
    retry_budget_remaining: bool,
    connect_retries: u32,
    request_body_started: bool,
    replay_readiness: ReplayReadiness,
) -> RetryDecision<()> {
    if !matches!(
        status,
        StatusCode::BAD_GATEWAY | StatusCode::GATEWAY_TIMEOUT | StatusCode::SERVICE_UNAVAILABLE
    ) {
        return RetryDecision::Final(FinalRetryDisposition::PassThrough);
    }
    if request_body_started && matches!(replay_readiness, ReplayReadiness::Ready) {
        return RetryDecision::Final(FinalRetryDisposition::AmbiguousDelivery);
    }
    if !retry_budget_remaining {
        return retry_exhausted("retry_budget_exhausted");
    }
    if connect_retries >= retry.max_connect_retries {
        return retry_exhausted("connect_retries_exhausted");
    }

    match replay_readiness {
        ReplayReadiness::Ready => RetryDecision::Retry(()),
        ReplayReadiness::Incomplete => RetryDecision::Final(
            FinalRetryDisposition::ReplayIncomplete(RETRY_REASON_RETRYABLE_PROXY_ERROR.to_string()),
        ),
        ReplayReadiness::PayloadTooLarge => {
            RetryDecision::Final(FinalRetryDisposition::PayloadTooLarge(None))
        }
    }
}

pub(super) fn should_retry_upstream_response(
    status: StatusCode,
    headers: &HeaderMap,
    retry: &ProxyRetryConfig,
) -> bool {
    match header_str(headers, HEADER_STARGATE_RETRYABLE) {
        // Pylon decides which model server errors are safe to retry.
        Some(retryable) => !status.is_success() && retryable.eq_ignore_ascii_case("true"),
        None => {
            !headers.contains_key(HEADER_STARGATE_RETRYABLE)
                && !retry.require_pylon_retry_signal
                && retry.retryable_status_codes.contains(&status)
        }
    }
}

/// Whether Pylon marked a model server error, rather than its own rejection.
/// The client gets the model server's answer when no other instance is left.
pub(super) fn is_model_server_error_reason(reason: &str) -> bool {
    matches!(
        reason,
        RETRY_REASON_UPSTREAM_OVERLOADED
            | RETRY_REASON_UPSTREAM_UNAVAILABLE
            | RETRY_REASON_UPSTREAM_MODEL_UNREGISTERED
    )
}

pub(super) fn is_internal_capacity_rejection(status: StatusCode, headers: &HeaderMap) -> bool {
    matches!(
        status,
        StatusCode::TOO_MANY_REQUESTS | StatusCode::SERVICE_UNAVAILABLE
    ) && header_str(headers, HEADER_STARGATE_RETRYABLE)
        .is_some_and(|value| value.eq_ignore_ascii_case("true"))
        && matches!(
            header_str(headers, HEADER_STARGATE_RETRY_REASON),
            Some(RETRY_REASON_QUEUE_ESTIMATE_MISMATCH | RETRY_REASON_CHAT_USAGE_REWRITE_SATURATED)
        )
}

// D-SG-04 (SRD ING-08, SEL-08): only the queue mismatch releases the reservation it was refused
// for. A `draining` refusal deliberately keeps it until its TTL: the reservation then biases
// selection away from the replica that is leaving, which the sibling retry wants anyway.
/// Whether a refusal frees the routing reservation made for the refusing backend at once: only
/// Pylon's 429 `queue_estimate_mismatch`, whose backend never queued the request.
pub(super) fn should_release_queue_mismatch_reservation(
    status: StatusCode,
    headers: &HeaderMap,
) -> bool {
    status == StatusCode::TOO_MANY_REQUESTS
        && header_str(headers, HEADER_STARGATE_RETRYABLE)
            .is_some_and(|value| value.eq_ignore_ascii_case("true"))
        && header_str(headers, HEADER_STARGATE_RETRY_REASON)
            == Some(RETRY_REASON_QUEUE_ESTIMATE_MISMATCH)
}

/// The legacy retry budget `x-stargate-max-wait-ms` (name set by
/// `--request-retry-budget-header`), in milliseconds; `None` without the header. An unparsable
/// value is a `400`.
pub(super) fn retry_budget_ms(
    headers: &HeaderMap,
    retry: &ProxyRetryConfig,
) -> Result<Option<u64>, StatusCode> {
    let Some(header_value) = retry
        .request_retry_budget_ms_header
        .as_ref()
        .and_then(|header_name| headers.get(header_name))
    else {
        return Ok(None);
    };
    header_value
        .to_str()
        .map_err(|_| StatusCode::BAD_REQUEST)?
        .trim()
        .parse::<u64>()
        .map(Some)
        .map_err(|_| StatusCode::BAD_REQUEST)
}

// D-SG-14 (SRD SEL-09): the request's deadline for retries, from `x-stargate-max-wait-ms`
// counted from arrival.
// D-SG-03 (SRD ING-09, OVL-04): capped at the 60 s wait cap like every wait budget; the
// first-byte deadline bounds retries too (`deadline`, applied by the caller).
/// The instant after which a failed attempt is not retried because of the legacy retry budget,
/// or `None` without the header.
pub(super) fn retry_budget_deadline(
    headers: &HeaderMap,
    retry: &ProxyRetryConfig,
    request_start: Instant,
) -> Result<Option<Instant>, StatusCode> {
    Ok(retry_budget_ms(headers, retry)?.map(|budget_ms| {
        request_start
            + Duration::from_millis(budget_ms.min(super::routing::ROUTING_RETRY_MAX_WAIT_MS))
    }))
}

pub(super) fn retry_budget_has_remaining(deadline: Option<Instant>) -> bool {
    deadline.is_none_or(|deadline| Instant::now() < deadline)
}

pub(super) fn retry_reason_from_headers(headers: &HeaderMap) -> String {
    header_str(headers, HEADER_STARGATE_RETRY_REASON)
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .unwrap_or("retryable_upstream_response")
        .to_owned()
}

pub(super) fn header_str<'a>(headers: &'a HeaderMap, name: &'static str) -> Option<&'a str> {
    let mut values = headers.get_all(name).iter();
    let value = values.next()?.to_str().ok()?;
    values.next().is_none().then_some(value)
}

fn retry_exhausted<T>(reason: impl Into<String>) -> RetryDecision<T> {
    RetryDecision::Final(FinalRetryDisposition::Exhausted(reason.into()))
}

#[cfg(test)]
mod tests {
    use super::*;

    use axum::http::HeaderValue;
    use stargate_protocol::tunnel_contract::RETRY_REASON_UPSTREAM_ADMISSION_REJECTED;

    fn retry_headers(retryable: &'static str, reason: Option<&'static str>) -> HeaderMap {
        let mut headers = HeaderMap::new();
        headers.insert(
            HEADER_STARGATE_RETRYABLE,
            HeaderValue::from_static(retryable),
        );
        if let Some(reason) = reason {
            headers.insert(
                HEADER_STARGATE_RETRY_REASON,
                HeaderValue::from_static(reason),
            );
        }
        headers
    }

    fn budget_headers(value: &'static str) -> HeaderMap {
        [(
            HeaderName::from_static(DEFAULT_RETRY_BUDGET_MS_HEADER),
            HeaderValue::from_static(value),
        )]
        .into_iter()
        .collect()
    }

    #[test]
    fn completed_body_does_not_authorize_retry_after_submission() {
        let retry = ProxyRetryConfig::default();
        for status in [
            StatusCode::BAD_GATEWAY,
            StatusCode::GATEWAY_TIMEOUT,
            StatusCode::SERVICE_UNAVAILABLE,
        ] {
            for (budget_remaining, connect_retries) in [
                (true, 0),
                (false, 0),
                (true, retry.max_connect_retries),
                (false, retry.max_connect_retries),
            ] {
                assert_eq!(
                    decide_proxy_error_retry(
                        status,
                        &retry,
                        budget_remaining,
                        connect_retries,
                        true,
                        ReplayReadiness::Ready,
                    ),
                    RetryDecision::Final(FinalRetryDisposition::AmbiguousDelivery),
                    "status={status}, budget_remaining={budget_remaining}, connect_retries={connect_retries}",
                );
            }
        }
    }

    #[test]
    fn capacity_rejection_requires_trusted_admission_metadata() {
        for reason in [
            RETRY_REASON_QUEUE_ESTIMATE_MISMATCH,
            RETRY_REASON_CHAT_USAGE_REWRITE_SATURATED,
        ] {
            let headers = retry_headers("true", Some(reason));
            for status in [
                StatusCode::TOO_MANY_REQUESTS,
                StatusCode::SERVICE_UNAVAILABLE,
            ] {
                assert!(is_internal_capacity_rejection(status, &headers));
            }
            assert!(!is_internal_capacity_rejection(StatusCode::OK, &headers));
        }
        for headers in [
            HeaderMap::new(),
            retry_headers("true", Some(RETRY_REASON_UPSTREAM_ADMISSION_REJECTED)),
            retry_headers("false", Some(RETRY_REASON_QUEUE_ESTIMATE_MISMATCH)),
            retry_headers("true", Some("local_connect_failure")),
            retry_headers("true", Some("model_generation_unavailable")),
            retry_headers("true", None),
        ] {
            for status in [
                StatusCode::TOO_MANY_REQUESTS,
                StatusCode::SERVICE_UNAVAILABLE,
            ] {
                assert!(!is_internal_capacity_rejection(status, &headers));
            }
        }
    }

    #[test]
    fn duplicate_or_malformed_retry_permission_cannot_authorize_replay() {
        for require_pylon_retry_signal in [true, false] {
            let retry = ProxyRetryConfig {
                require_pylon_retry_signal,
                ..ProxyRetryConfig::default()
            };
            let mut headers = retry_headers("true", Some(RETRY_REASON_QUEUE_ESTIMATE_MISMATCH));
            headers.append(HEADER_STARGATE_RETRYABLE, HeaderValue::from_static("false"));
            assert!(!should_retry_upstream_response(
                StatusCode::TOO_MANY_REQUESTS,
                &headers,
                &retry
            ));
            assert!(!is_internal_capacity_rejection(
                StatusCode::TOO_MANY_REQUESTS,
                &headers
            ));
            headers.insert(
                HEADER_STARGATE_RETRYABLE,
                HeaderValue::from_bytes(b"\xff").unwrap(),
            );
            assert!(!should_retry_upstream_response(
                StatusCode::TOO_MANY_REQUESTS,
                &headers,
                &retry
            ));
        }
    }

    #[test]
    fn retry_requires_explicit_pylon_signal_by_default() {
        let retry = ProxyRetryConfig::default();
        let bare_headers = HeaderMap::new();
        assert!(!should_retry_upstream_response(
            StatusCode::TOO_MANY_REQUESTS,
            &bare_headers,
            &retry
        ));

        let retryable_headers = retry_headers("true", None);
        assert!(should_retry_upstream_response(
            StatusCode::TOO_MANY_REQUESTS,
            &retryable_headers,
            &retry
        ));
    }

    #[test]
    fn pylon_retry_signal_decides_for_error_statuses() {
        let retry = ProxyRetryConfig::default();
        let headers = retry_headers("true", None);

        for status in [529, 503, 404] {
            assert!(
                should_retry_upstream_response(
                    StatusCode::from_u16(status).unwrap(),
                    &headers,
                    &retry
                ),
                "{status}"
            );
        }
        assert!(!should_retry_upstream_response(
            StatusCode::OK,
            &headers,
            &retry
        ));
    }

    #[test]
    fn only_explicit_queue_mismatch_rejection_releases_optimistic_reservation() {
        let mut headers = retry_headers("true", Some(RETRY_REASON_QUEUE_ESTIMATE_MISMATCH));

        assert!(should_release_queue_mismatch_reservation(
            StatusCode::TOO_MANY_REQUESTS,
            &headers
        ));
        assert!(!should_release_queue_mismatch_reservation(
            StatusCode::SERVICE_UNAVAILABLE,
            &headers
        ));
        assert!(!should_release_queue_mismatch_reservation(
            StatusCode::INTERNAL_SERVER_ERROR,
            &headers
        ));

        headers.insert(
            HEADER_STARGATE_RETRY_REASON,
            HeaderValue::from_static("upstream_admission_rejected"),
        );
        assert!(!should_release_queue_mismatch_reservation(
            StatusCode::TOO_MANY_REQUESTS,
            &headers
        ));
    }

    #[test]
    fn explicit_non_retryable_signal_blocks_status_only_retry() {
        let retry = ProxyRetryConfig {
            require_pylon_retry_signal: false,
            ..ProxyRetryConfig::default()
        };
        let headers = retry_headers("false", None);

        assert!(!should_retry_upstream_response(
            StatusCode::SERVICE_UNAVAILABLE,
            &headers,
            &retry
        ));
    }

    #[test]
    fn upstream_response_retry_decision_retries_when_budget_limit_and_replay_allow() {
        let retry = ProxyRetryConfig::default();
        let headers = retry_headers("true", Some("upstream_overloaded"));

        assert_eq!(
            decide_upstream_response_retry(
                StatusCode::SERVICE_UNAVAILABLE,
                &headers,
                &retry,
                true,
                0,
                ReplayReadiness::Ready,
            ),
            RetryDecision::Retry(UpstreamRetry::AlternateCluster(
                "upstream_overloaded".to_string()
            ))
        );
    }

    #[test]
    fn queue_mismatch_retry_decision_retries_a_sibling_before_excluding_the_cluster() {
        let retry = ProxyRetryConfig::default();
        let headers = retry_headers("true", Some(RETRY_REASON_QUEUE_ESTIMATE_MISMATCH));

        assert_eq!(
            decide_upstream_response_retry(
                StatusCode::TOO_MANY_REQUESTS,
                &headers,
                &retry,
                true,
                0,
                ReplayReadiness::Ready,
            ),
            RetryDecision::Retry(UpstreamRetry::AlternateBackend(
                RETRY_REASON_QUEUE_ESTIMATE_MISMATCH.to_string()
            ))
        );
    }

    // D-SG-04 (SRD ING-08, SEL-08): a draining pool proxy replica's refusal is retried on a
    // sibling replica of the same pool before any other pool; other reasons still leave the pool.
    // D-SG-03 (SRD ING-09): a pool proxy's deadline refusal (Pylon: retryable 504,
    // `queue_deadline`, sent when its clock says the deadline passed) moves the request to another
    // pool while Stargate's own deadline has time left, and ends it once that has passed.
    #[test]
    fn a_pool_deadline_refusal_fails_over_within_stargates_deadline() {
        let retry = ProxyRetryConfig::default();
        let refusal = dynamo_pool_link::refusal::Refusal::new(
            StatusCode::GATEWAY_TIMEOUT,
            dynamo_pool_link::refusal::RetryReason::QueueDeadline,
        )
        .response(Some("req-1"), None);
        assert_eq!(
            decide_upstream_response_retry(
                refusal.status,
                &refusal.headers,
                &retry,
                true,
                0,
                ReplayReadiness::Ready,
            ),
            RetryDecision::Retry(UpstreamRetry::AlternateCluster(
                "queue_deadline".to_string()
            ))
        );
        assert_eq!(
            decide_upstream_response_retry(
                refusal.status,
                &refusal.headers,
                &retry,
                false,
                0,
                ReplayReadiness::Ready,
            ),
            RetryDecision::Final(FinalRetryDisposition::Exhausted(
                "retry_budget_exhausted".to_string()
            ))
        );
    }

    #[test]
    fn draining_refusal_retries_a_sibling_before_another_pool() {
        let retry = ProxyRetryConfig::default();
        let draining = retry_headers("true", Some(RETRY_REASON_DRAINING));
        assert_eq!(
            decide_upstream_response_retry(
                StatusCode::SERVICE_UNAVAILABLE,
                &draining,
                &retry,
                true,
                0,
                ReplayReadiness::Ready,
            ),
            RetryDecision::Retry(UpstreamRetry::AlternateBackend(
                RETRY_REASON_DRAINING.to_string()
            ))
        );
        // The refusal pool-link's tunnel client actually sends is classified the same way.
        let refusal = dynamo_pool_link::client::draining_refusal().response(Some("req-1"), None);
        assert_eq!(
            decide_upstream_response_retry(
                refusal.status,
                &refusal.headers,
                &retry,
                true,
                0,
                ReplayReadiness::Ready,
            ),
            RetryDecision::Retry(UpstreamRetry::AlternateBackend(
                RETRY_REASON_DRAINING.to_string()
            ))
        );
        // Not retried at all past the retry limit or without a replayable body.
        assert_eq!(
            decide_upstream_response_retry(
                StatusCode::SERVICE_UNAVAILABLE,
                &draining,
                &retry,
                true,
                retry.max_request_retries,
                ReplayReadiness::Ready,
            ),
            RetryDecision::Final(FinalRetryDisposition::Exhausted(
                RETRY_REASON_DRAINING.to_string()
            ))
        );
        assert_eq!(
            decide_upstream_response_retry(
                StatusCode::SERVICE_UNAVAILABLE,
                &draining,
                &retry,
                true,
                0,
                ReplayReadiness::Incomplete,
            ),
            RetryDecision::Final(FinalRetryDisposition::ReplayIncomplete(
                RETRY_REASON_DRAINING.to_string()
            ))
        );
        // Other pool-level reasons still move to another pool.
        for reason in [
            "upstream_overloaded",
            "upstream_model_unregistered",
            "queue_deadline",
        ] {
            assert!(matches!(
                decide_upstream_response_retry(
                    StatusCode::SERVICE_UNAVAILABLE,
                    &retry_headers("true", Some(reason)),
                    &retry,
                    true,
                    0,
                    ReplayReadiness::Ready,
                ),
                RetryDecision::Retry(UpstreamRetry::AlternateCluster(_))
            ));
        }
        // A draining refusal is not a capacity rejection.
        assert!(!is_internal_capacity_rejection(
            StatusCode::SERVICE_UNAVAILABLE,
            &draining
        ));
    }

    // D-PXY-03 (SRD PXY-04, OVL-03), D-SG-04 (SRD ING-08, SEL-08), D-PRL-09 (SRD PRL-04): every
    // refusal a pool proxy builds (pool-link's `Refusal`, as Pylon and the Dynamo frontend send
    // it, with the statuses each of them uses) is retried on another replica or pool within the
    // retry bound, whatever its status; replica-level reasons go to a sibling first. This is the
    // contract a never-listed replica relies on. A refusal marked not retryable, and a response
    // that is not a refusal, are passed to the caller.
    #[test]
    fn every_pool_proxy_refusal_is_retried_before_the_caller_sees_it() {
        use dynamo_pool_link::refusal::{Refusal, RetryReason};

        let retry = ProxyRetryConfig::default();
        // Each reason with the statuses the two proxies send it with: Pylon relays the engine's
        // status, the Dynamo frontend keeps its own (529, 429, 503, 404).
        let sent = [
            (RetryReason::LocalConnectFailure, vec![503]),
            (RetryReason::ModelGenerationUnavailable, vec![503]),
            (RetryReason::QueueEstimateMismatch, vec![429]),
            (RetryReason::UpstreamAdmissionRejected, vec![429, 503]),
            (RetryReason::ChatUsageRewriteSaturated, vec![503]),
            (RetryReason::UpstreamOverloaded, vec![529, 503, 429]),
            (RetryReason::UpstreamUnavailable, vec![503, 500]),
            (RetryReason::UpstreamModelUnregistered, vec![404]),
            (RetryReason::QueueDeadline, vec![429, 504]),
            (RetryReason::Draining, vec![503]),
        ];
        assert_eq!(
            sent.len(),
            RetryReason::ALL.len(),
            "every reason is covered"
        );
        for (reason, statuses) in sent {
            for status in statuses {
                let status = StatusCode::from_u16(status).unwrap();
                let refusal = Refusal::new(status, reason).response(Some("req-1"), None);
                let decision = decide_upstream_response_retry(
                    refusal.status,
                    &refusal.headers,
                    &retry,
                    true,
                    0,
                    ReplayReadiness::Ready,
                );
                let expected = if retries_same_pool_first(reason.as_str()) {
                    UpstreamRetry::AlternateBackend(reason.as_str().to_owned())
                } else {
                    UpstreamRetry::AlternateCluster(reason.as_str().to_owned())
                };
                assert_eq!(
                    decision,
                    RetryDecision::Retry(expected),
                    "{reason} {status}"
                );
                // Within the bound only: the third attempt's refusal is the last.
                assert_eq!(
                    decide_upstream_response_retry(
                        refusal.status,
                        &refusal.headers,
                        &retry,
                        true,
                        retry.max_request_retries,
                        ReplayReadiness::Ready,
                    ),
                    RetryDecision::Final(FinalRetryDisposition::Exhausted(
                        reason.as_str().to_owned()
                    )),
                    "{reason} {status}"
                );
                // And not once Stargate's own deadline has passed.
                assert_eq!(
                    decide_upstream_response_retry(
                        refusal.status,
                        &refusal.headers,
                        &retry,
                        false,
                        0,
                        ReplayReadiness::Ready,
                    ),
                    RetryDecision::Final(FinalRetryDisposition::Exhausted(
                        "retry_budget_exhausted".to_owned()
                    )),
                    "{reason} {status}"
                );
            }
        }
        // `evict` is not read by Stargate: the refusal's scope changes nothing here.
        let evict = Refusal::new(
            StatusCode::NOT_FOUND,
            RetryReason::UpstreamModelUnregistered,
        )
        .response(None, None);
        assert_eq!(evict.headers["x-stargate-refusal-scope"], "evict");

        // A caller's error (pool-link's non-retryable 400) and a served response are final.
        let invalid = dynamo_pool_link::refusal::l2_error_response(
            dynamo_pool_link::refusal::ErrorCode::InvalidRequest,
            Some("req-1"),
            None,
            Some("bad"),
            None,
        );
        let mut headers = invalid.headers;
        headers.insert(HEADER_STARGATE_RETRYABLE, HeaderValue::from_static("false"));
        for (status, headers) in [
            (invalid.status, headers),
            (StatusCode::OK, HeaderMap::new()),
            (StatusCode::INTERNAL_SERVER_ERROR, HeaderMap::new()),
            (StatusCode::NOT_FOUND, HeaderMap::new()),
        ] {
            assert_eq!(
                decide_upstream_response_retry(
                    status,
                    &headers,
                    &retry,
                    true,
                    0,
                    ReplayReadiness::Ready,
                ),
                RetryDecision::Final(FinalRetryDisposition::PassThrough),
                "{status}"
            );
        }
    }

    // D-SG-04 (SRD ING-08, SEL-08), D-PXY-03 (SRD PXY-04): the replica-level reasons retry on a
    // sibling replica first, and every other reason leaves the pool.
    #[test]
    fn replica_level_reasons_retry_a_sibling_and_the_rest_leave_the_pool() {
        let retry = ProxyRetryConfig::default();
        for (reason, sibling) in [
            ("draining", true),
            ("queue_estimate_mismatch", true),
            ("local_connect_failure", true),
            ("model_generation_unavailable", true),
            ("upstream_unavailable", true),
            ("upstream_overloaded", false),
            ("upstream_admission_rejected", false),
            ("chat_usage_rewrite_saturated", false),
            ("queue_deadline", false),
            ("upstream_model_unregistered", false),
        ] {
            let decision = decide_upstream_response_retry(
                StatusCode::SERVICE_UNAVAILABLE,
                &retry_headers("true", Some(reason)),
                &retry,
                true,
                0,
                ReplayReadiness::Ready,
            );
            let expected = if sibling {
                UpstreamRetry::AlternateBackend(reason.to_owned())
            } else {
                UpstreamRetry::AlternateCluster(reason.to_owned())
            };
            assert_eq!(decision, RetryDecision::Retry(expected), "{reason}");
        }
    }

    #[test]
    fn upstream_response_retry_decision_preserves_exhaustion_precedence() {
        let retry = ProxyRetryConfig::default();
        let headers = retry_headers("true", Some("upstream_overloaded"));

        assert_eq!(
            decide_upstream_response_retry(
                StatusCode::SERVICE_UNAVAILABLE,
                &headers,
                &retry,
                false,
                0,
                ReplayReadiness::Ready,
            ),
            RetryDecision::Final(FinalRetryDisposition::Exhausted(
                "retry_budget_exhausted".to_string()
            ))
        );
        assert_eq!(
            decide_upstream_response_retry(
                StatusCode::SERVICE_UNAVAILABLE,
                &headers,
                &retry,
                true,
                retry.max_request_retries,
                ReplayReadiness::PayloadTooLarge,
            ),
            RetryDecision::Final(FinalRetryDisposition::Exhausted(
                "upstream_overloaded".to_string()
            ))
        );
    }

    #[test]
    fn proxy_error_retry_decision_retries_when_budget_limit_and_replay_allow() {
        let retry = ProxyRetryConfig::default();

        assert_eq!(
            decide_proxy_error_retry(
                StatusCode::SERVICE_UNAVAILABLE,
                &retry,
                true,
                0,
                false,
                ReplayReadiness::Ready,
            ),
            RetryDecision::Retry(())
        );
    }

    #[test]
    fn proxy_error_retry_decision_preserves_exhaustion_and_status_precedence() {
        let retry = ProxyRetryConfig::default();

        assert_eq!(
            decide_proxy_error_retry(
                StatusCode::SERVICE_UNAVAILABLE,
                &retry,
                false,
                0,
                false,
                ReplayReadiness::Ready,
            ),
            RetryDecision::Final(FinalRetryDisposition::Exhausted(
                "retry_budget_exhausted".to_string()
            ))
        );
        assert_eq!(
            decide_proxy_error_retry(
                StatusCode::SERVICE_UNAVAILABLE,
                &retry,
                true,
                retry.max_connect_retries,
                false,
                ReplayReadiness::PayloadTooLarge,
            ),
            RetryDecision::Final(FinalRetryDisposition::Exhausted(
                "connect_retries_exhausted".to_string()
            ))
        );
        assert_eq!(
            decide_proxy_error_retry(
                StatusCode::BAD_REQUEST,
                &retry,
                true,
                0,
                false,
                ReplayReadiness::PayloadTooLarge,
            ),
            RetryDecision::Final(FinalRetryDisposition::PassThrough)
        );
    }

    #[test]
    fn proxy_error_retry_decision_reports_replay_incomplete_reason() {
        let retry = ProxyRetryConfig::default();

        assert_eq!(
            decide_proxy_error_retry(
                StatusCode::BAD_GATEWAY,
                &retry,
                true,
                0,
                false,
                ReplayReadiness::Incomplete,
            ),
            RetryDecision::Final(FinalRetryDisposition::ReplayIncomplete(
                "retryable_proxy_error".to_string()
            ))
        );
    }

    #[test]
    fn retry_budget_header_zero_blocks_retry() {
        let retry = ProxyRetryConfig::default();
        let headers = budget_headers("0");

        let deadline = retry_budget_deadline(&headers, &retry, Instant::now()).unwrap();
        assert!(!retry_budget_has_remaining(deadline));
    }

    #[test]
    fn retry_budget_header_absent_allows_retry() {
        let retry = ProxyRetryConfig::default();
        let headers = HeaderMap::new();

        let deadline = retry_budget_deadline(&headers, &retry, Instant::now()).unwrap();
        assert!(retry_budget_has_remaining(deadline));
    }

    // D-SG-03 (SRD ING-09, OVL-04): the legacy budget is capped at the 60 s wait cap.
    #[test]
    fn retry_budget_header_is_capped_at_the_wait_cap() {
        let retry = ProxyRetryConfig::default();
        let start = Instant::now();
        for (value, expected_ms) in [
            ("250", 250),
            ("60000", 60_000),
            ("600000", 60_000),
            ("18446744073709551615", 60_000),
        ] {
            assert_eq!(
                retry_budget_deadline(&budget_headers(value), &retry, start),
                Ok(Some(start + Duration::from_millis(expected_ms))),
                "{value}"
            );
        }
    }

    #[test]
    fn retry_budget_header_rejects_invalid_values() {
        let retry = ProxyRetryConfig::default();
        let headers = budget_headers("not-a-number");

        assert_eq!(
            retry_budget_deadline(&headers, &retry, Instant::now()),
            Err(StatusCode::BAD_REQUEST)
        );
    }
}
