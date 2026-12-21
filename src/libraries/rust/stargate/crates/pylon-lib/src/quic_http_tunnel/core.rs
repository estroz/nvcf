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

//! Pylon's request forwarding: the handler every tunnel transport calls
//! ([`forward_tunnel_request`]), with validation, generation gating, queue admission, the
//! upstream request and the response relay.
//!
//! L2 (SDD 3.5): this is Pylon's request handler (D-PXY-02) on both tunnel paths. The legacy
//! path (raw QUIC, HTTP/3, WebTransport under a gRPC registration, D-SEC-08) and the
//! projected-token pool path (pool-link's tunnel client, `super::pool_link`) differ only where
//! [`TunnelPath`] says so:
//!
//! - D-PXY-12 (SRD PXY-05, PXY-06, ING-11): the header policy is pool-link's `headers` module on
//!   both paths: the request filter and route rules (`engine_request_headers`, Pylon's former
//!   `should_forward_header` loop, the `/v1/messages` allowlist and the decision routes'
//!   credential stripping), the response filter (`relay_response_headers`), and the priority
//!   mapping (`backend::dynamo`). Each reproduces Pylon's rule exactly (pool-link's tests mirror
//!   Pylon's), so the legacy path's behaviour is unchanged. Compatibility note: the header set
//!   is the same, and so is the order of a relayed response head (Pylon's retry signal, then
//!   the engine's headers). Toward the engine on `/v1/messages` and the decision routes, headers
//!   now keep their inbound order; Pylon's former filter removed names with
//!   `HeaderMap::remove`, which reorders the rest. Nothing reads header order.
//! - D-PXY-03 (SRD PXY-04, OVL-03), D-API-10 (SRD ING-06, ING-07, PXY-04, BKD-08): the engine
//!   error classification is pool-link's `classify_engine_error` and `retry_after_millis`, the
//!   same rules as Pylon's former `backend_error_retry_reason` and `retry_after_millis`. On the
//!   pool path, the responses Pylon generates (invalid request, generation unavailable, queue
//!   mismatch, rewrite capacity, local connect failure) and the signal on a relayed engine
//!   error are built with pool-link's `refusal` module: an OpenAI error object with origin
//!   `l2`, `x-request-id`, and `x-stargate-refusal-scope`. The legacy path keeps its
//!   `application/problem+json` bodies and no scope header, which released Stargates and
//!   gateways read today.
//! - D-PXY-07 (SRD PXY-05), D-API-09 (SRD ING-13, ING-04): on the pool path every response
//!   carries `x-request-id` (the served-by header the pool proxy knows; Stargate writes the
//!   region and pool). The legacy path adds nothing.
//! - D-PXY-08 (SRD PXY-14): on the pool path, with the Dynamo dialect, the engine gets
//!   `x-dynamo-session-id` from the conversation key when the caller sent no session key
//!   (`engine_session_id`). With a declared session header (`--l2-session-header`, none by
//!   default) the engine also gets the session key in that header for its own router
//!   (`crate::l2::SessionHeader`); Pylon never picks an engine replica. The legacy path forwards
//!   session headers as before.
//!
//! Design note (D-API-10): the queue-mismatch refusal on the pool path is the OpenAI error object
//! with code `queue_estimate_mismatch`; the expected and local queue times that the legacy
//! problem body carries stay in the decision log and metrics. Stargate reads only the headers.
//!
//! - D-SG-03 (SRD ING-09), D-SG-05 (SRD ING-10): on both paths, a request that carries
//!   Stargate's `x-stargate-deadline-ms` (absolute Unix milliseconds, pool-link
//!   `parse_deadline_ms`) is answered without calling the engine when the deadline has already
//!   passed, and its engine request is cancelled (dropped, counted as cancelled) when the engine
//!   has not returned a response head by then ([`EngineDeadline`]). Both answers are a retryable
//!   `504` refusal with reason `queue_deadline` (`send_deadline_response`). A malformed value is
//!   a `400`. Released Stargates send no deadline; nothing changes for them.
//!
//! Design note (D-SG-03): the deadline is the caller's first-byte deadline, and Pylon relays the
//! engine's response head as soon as it arrives, so it bounds only the wait for that head. An
//! engine that sends its head at once and then queues before the first token is bounded by
//! `first_output_timeout`, as before. The deadline is wall-clock time from Stargate's host: a
//! Pylon clock ahead of Stargate's cancels early by the skew, which NTP keeps to milliseconds;
//! Stargate enforces the same deadline on its own clock. A Pylon clock ahead by more than a
//! request's timeout would refuse that request on arrival; the refusal is retryable, so Stargate
//! tries another pool within its own deadline, and the refusals are counted per Pylon
//! (`retryable_responses_total{reason="queue_deadline"}`).
//!
//! Design note (D-API-10): pool-link writes scope `evict` for `upstream_model_unregistered`.
//! Pylon sends that reason only for the Dynamo dialect's empty 404, which is the engine's own
//! statement that the model left its registry: the positive signal D-API-10 asks for.

use std::future::Future;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime};

use anyhow::{Context, Result, anyhow, ensure};
use bytes::{Buf, BufMut};
use dynamo_pool_link::headers::{
    HEADER_DYNAMO_SESSION_ID, ServedBy, engine_request_headers, engine_session_id,
    insert_served_by_headers, parse_deadline_ms, relay_response_headers,
};
use dynamo_pool_link::refusal::{
    ErrorCode, Refusal, RetryReason, classify_engine_error, l2_error_response,
};
use futures::TryStreamExt;
use reqwest::header::{CONTENT_LENGTH, CONTENT_TYPE, HeaderMap, HeaderName, HeaderValue};
use reqwest::{Client, Error as ReqwestError, Method, Response, StatusCode};
use sonic_rs::JsonValueTrait;
use stargate_protocol::tunnel_contract::{
    HEADER_MODEL, HEADER_REQUEST_ID, HEADER_STARGATE_ERROR_CODE, HEADER_STARGATE_RETRY_AFTER_MS,
    HEADER_STARGATE_RETRY_REASON, HEADER_STARGATE_RETRYABLE,
    RETRY_REASON_CHAT_USAGE_REWRITE_SATURATED, RETRY_REASON_QUEUE_ESTIMATE_MISMATCH,
};
use stargate_telemetry::{
    inject_trace_context, parent_context_from_headers, traceparent_from_headers,
};
use tokio::sync::Semaphore;
use tokio_util::{
    sync::CancellationToken,
    task::{AbortOnDropHandle, TaskTracker},
};
use tracing::{Instrument, Span, field};
use tracing_opentelemetry::OpenTelemetrySpanExt;

use super::backend::{self, DEFAULT_PRIORITY_CEILING, UpstreamBackend};
use crate::l2::SessionHeader;
use crate::output_token_parser::{ExactOutputUpdate, OutputTokenParser};
use crate::queue_admission::{
    PylonQueueMismatchRetryConfig, QueueAdmissionDecision, QueueTrackedRequestGuard,
};
use crate::request_observer::{
    RequestObservationEndpoint, RequiredTunnelHeaders, TunnelRequestObserver,
    validate_required_tunnel_headers,
};
use crate::request_quality_monitor::{
    RequestOutputTokenProgress, RequestQualityMonitorConfig, RequestQualityRecorder,
};
use crate::runtime_state::{ModelGeneration, PylonRuntimeState, RequestGenerationAdmission};
use crate::sse_message_stream::{
    ParsedSseMessage, RelayOutcome, SseReadTimeoutPhase, UpstreamSseMessageStream,
    UpstreamSseReadError, upstream_sse_message_stream,
};
use crate::stats::PylonMetrics;
use crate::upstream_health::UpstreamHealthPaths;

pub(super) const DEFAULT_MAX_BODY_BYTES: usize = 64 * 1024 * 1024;
// This bounds each upstream SSE event, including its blank-line delimiter.
// Complete events are delivered incrementally, so one input chunk cannot make
// the pylon retain an unbounded batch of parsed events.
pub const DEFAULT_MAX_SSE_BUFFER_BYTES: usize = 1024 * 1024;
/// Longest wait for the first streamed output after upstream response headers.
/// Engines hold queued requests here, so this must exceed the longest queue
/// wait a caller should tolerate, not just normal time to first token.
pub const DEFAULT_FIRST_OUTPUT_TIMEOUT: Duration = Duration::from_secs(300);
/// Longest gap between streamed outputs once generation has started.
pub const DEFAULT_OUTPUT_CHUNK_TIMEOUT: Duration = Duration::from_secs(30);
pub(super) const MAX_SPECULATIVE_REQUEST_BODY_PREALLOC_BYTES: usize = 64 * 1024;
const ERROR_CODE_INVALID_REQUEST: &str = "invalid_request";
const ERROR_CODE_UPSTREAM_TIMEOUT: &str = "upstream_timeout";
/// pool-link `RetryReason::QueueDeadline`'s wire value, for the legacy path's retry signal.
const RETRY_REASON_QUEUE_DEADLINE: &str = "queue_deadline";

// D-SG-03 (SRD ING-09), D-SG-05 (SRD ING-10): the engine request ends at Stargate's deadline.
/// Stargate's first-byte deadline for one tunnel request (`x-stargate-deadline-ms`), on this
/// host's clocks.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct EngineDeadline {
    /// The deadline, Unix milliseconds, as Stargate sent it.
    unix_ms: u64,
    /// The same instant on the runtime's clock.
    at: tokio::time::Instant,
}

impl EngineDeadline {
    /// The deadline in `headers`, if any, placed on the runtime clock against the wall clock
    /// `now`. A malformed header is an error (pool-link `parse_deadline_ms`).
    pub(super) fn from_headers(
        headers: &HeaderMap,
        now: SystemTime,
    ) -> Result<Option<Self>, dynamo_pool_link::headers::RequiredHeaderError> {
        let Some(unix_ms) = parse_deadline_ms(headers)? else {
            return Ok(None);
        };
        let now_ms = now
            .duration_since(SystemTime::UNIX_EPOCH)
            .map_or(0, |since_epoch| {
                u64::try_from(since_epoch.as_millis()).unwrap_or(u64::MAX)
            });
        let remaining = Duration::from_millis(unix_ms.saturating_sub(now_ms));
        Ok(Some(Self {
            unix_ms,
            at: tokio::time::Instant::now() + remaining,
        }))
    }

    /// Whether the deadline has passed.
    pub(super) fn has_passed(&self) -> bool {
        tokio::time::Instant::now() >= self.at
    }

    /// Completes at the deadline; never without one.
    async fn reached(deadline: Option<Self>) {
        match deadline {
            Some(deadline) => tokio::time::sleep_until(deadline.at).await,
            None => std::future::pending().await,
        }
    }
}
pub(super) use stargate_protocol::tunnel_contract::{
    RETRY_REASON_LOCAL_CONNECT_FAILURE, RETRY_REASON_MODEL_GENERATION_UNAVAILABLE,
};
pub(super) const WEBTRANSPORT_STREAM_HEADER_TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Clone, Debug)]
pub struct PylonRetryConfig {
    pub retryable_upstream_status_codes: Vec<StatusCode>,
    pub propagate_retry_after: bool,
    /// Whether a failed connection to the local engine is marked retryable on the legacy path
    /// (released Pylons: `false` by default). On the L2 pool path it is always retryable
    /// (D-PXY-03): the request never reached the engine, so another replica or pool can serve it.
    pub local_connect_failures_retryable: bool,
}

impl Default for PylonRetryConfig {
    fn default() -> Self {
        Self {
            retryable_upstream_status_codes: vec![
                StatusCode::from_u16(529).expect("529 is a valid HTTP status code"),
                StatusCode::SERVICE_UNAVAILABLE,
            ],
            propagate_retry_after: true,
            local_connect_failures_retryable: false,
        }
    }
}

#[derive(Clone, Debug)]
pub struct TunnelForwardingConfig {
    pub max_request_body_bytes: usize,
    /// Maximum bytes in one upstream SSE event; completed events are forwarded and released independently of the request-body limit.
    pub max_sse_buffer_bytes: usize,
    pub force_chat_completions_include_usage: bool,
    pub first_output_timeout: Duration,
    pub output_chunk_timeout: Duration,
    pub runtime_state: PylonRuntimeState,
    pub request_quality_monitor: RequestQualityMonitorConfig,
    pub retry: PylonRetryConfig,
    pub queue_mismatch_retry: PylonQueueMismatchRetryConfig,
    /// Engine dialect spoken to the local upstream; see [`UpstreamBackend`].
    pub upstream_backend: UpstreamBackend,
    /// Priority band ceiling; see [`backend::dynamo::request_priority`].
    pub priority_ceiling: u32,
    /// Shared with bringup so forwarded health probes reach the upstream path
    /// that answered, not the literal path Stargate asked for.
    pub upstream_health_paths: UpstreamHealthPaths,
    pub metrics: Option<Arc<PylonMetrics>>,
    /// The pool path's session header (D-PXY-08, `--l2-session-header`): the header the pool
    /// declares for its backend's router, which Pylon fills with the session key. `None` (the
    /// default) adds nothing. Ignored on the legacy path.
    pub session_header: Option<SessionHeader>,
    #[cfg(test)]
    pub webtransport_stream_header_wait_tx: Option<flume::Sender<()>>,
}

impl Default for TunnelForwardingConfig {
    fn default() -> Self {
        Self {
            max_request_body_bytes: DEFAULT_MAX_BODY_BYTES,
            max_sse_buffer_bytes: DEFAULT_MAX_SSE_BUFFER_BYTES,
            force_chat_completions_include_usage: false,
            first_output_timeout: DEFAULT_FIRST_OUTPUT_TIMEOUT,
            output_chunk_timeout: DEFAULT_OUTPUT_CHUNK_TIMEOUT,
            runtime_state: PylonRuntimeState::default(),
            request_quality_monitor: RequestQualityMonitorConfig::default(),
            retry: PylonRetryConfig::default(),
            queue_mismatch_retry: PylonQueueMismatchRetryConfig::default(),
            upstream_backend: UpstreamBackend::default(),
            priority_ceiling: DEFAULT_PRIORITY_CEILING,
            upstream_health_paths: UpstreamHealthPaths::default(),
            metrics: None,
            session_header: None,
            #[cfg(test)]
            webtransport_stream_header_wait_tx: None,
        }
    }
}

// D-SEC-08 (SRD PSA-13): the legacy path stays exactly as released; the pool path follows the
// L2 contract. One handler serves both, so the differences are named here.
/// Which tunnel path a [`TunnelServerApp`] serves. See the module docs for what differs.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) enum TunnelPath {
    /// The legacy path: gRPC registration with raw QUIC, HTTP/3 or WebTransport tunnels.
    /// Pylon-generated responses are `application/problem+json`; nothing L2-specific is added.
    #[default]
    Legacy,
    /// The projected-token pool path: pool-link's tunnel client (D-PXY-01). Pylon-generated
    /// responses use pool-link's refusal format, and the L2 header additions apply.
    PoolLink,
}

/// The engine's model list and when it was read.
pub(super) type EngineModelCache = Arc<parking_lot::Mutex<Option<(Instant, Vec<String>)>>>;

#[derive(Clone)]
pub(super) struct TunnelServerApp {
    pub(super) http_client: Client,
    pub(super) inference_server_id: String,
    pub(super) upstream_http_base_url: String,
    pub(super) max_request_body_bytes: usize,
    pub(super) max_sse_buffer_bytes: usize,
    pub(super) force_chat_completions_include_usage: bool,
    pub(super) chat_usage_rewrite_permits: Arc<Semaphore>,
    pub(super) first_output_timeout: Duration,
    pub(super) output_chunk_timeout: Duration,
    pub(super) runtime_state: PylonRuntimeState,
    pub(super) request_quality_monitor: RequestQualityMonitorConfig,
    pub(super) retry: PylonRetryConfig,
    pub(super) queue_mismatch_retry: PylonQueueMismatchRetryConfig,
    pub(super) upstream_backend: UpstreamBackend,
    pub(super) priority_ceiling: u32,
    pub(super) upstream_health_paths: UpstreamHealthPaths,
    pub(super) metrics: Option<Arc<PylonMetrics>>,
    /// The pool path's session header; see [`TunnelForwardingConfig::session_header`].
    pub(super) session_header: Option<SessionHeader>,
    /// The tunnel path this app serves; [`TunnelPath::Legacy`] unless built for pool-link.
    pub(super) path: TunnelPath,
    /// The engine's model list as last read for a 404 (`engine_lists_model`), shared by clones.
    pub(super) engine_models: EngineModelCache,
    #[cfg(test)]
    pub(super) webtransport_stream_header_wait_tx: Option<flume::Sender<()>>,
}

impl TunnelServerApp {
    pub(super) fn new(
        inference_server_id: String,
        upstream_http_base_url: String,
        forwarding: TunnelForwardingConfig,
    ) -> Self {
        Self {
            http_client: Client::new(),
            inference_server_id,
            upstream_http_base_url,
            max_request_body_bytes: forwarding.max_request_body_bytes,
            max_sse_buffer_bytes: forwarding.max_sse_buffer_bytes,
            force_chat_completions_include_usage: forwarding.force_chat_completions_include_usage,
            chat_usage_rewrite_permits: Arc::new(Semaphore::new(
                std::thread::available_parallelism()
                    .map(usize::from)
                    .unwrap_or(1),
            )),
            first_output_timeout: forwarding.first_output_timeout,
            output_chunk_timeout: forwarding.output_chunk_timeout,
            runtime_state: forwarding.runtime_state,
            request_quality_monitor: forwarding.request_quality_monitor,
            retry: forwarding.retry,
            queue_mismatch_retry: forwarding.queue_mismatch_retry,
            upstream_backend: forwarding.upstream_backend,
            priority_ceiling: forwarding.priority_ceiling,
            upstream_health_paths: forwarding.upstream_health_paths,
            metrics: forwarding.metrics,
            session_header: forwarding.session_header,
            path: TunnelPath::Legacy,
            engine_models: Arc::default(),
            #[cfg(test)]
            webtransport_stream_header_wait_tx: forwarding.webtransport_stream_header_wait_tx,
        }
    }

    /// This app, serving `path`.
    pub(super) fn with_path(mut self, path: TunnelPath) -> Self {
        self.path = path;
        self
    }

    fn pool_link(&self) -> bool {
        self.path == TunnelPath::PoolLink
    }
}

pub(super) async fn serve_bidi_streams<Retained, Handler, HandlerFuture, LogError>(
    retained: Retained,
    app: TunnelServerApp,
    connection: quinn::Connection,
    shutdown: CancellationToken,
    stream_tracker: TaskTracker,
    handler: Handler,
    log_error: LogError,
) where
    Retained: Send + 'static,
    Handler:
        Fn(quinn::SendStream, quinn::RecvStream, TunnelServerApp) -> HandlerFuture + Send + 'static,
    HandlerFuture: Future<Output = Result<()>> + Send + 'static,
    LogError: Fn(anyhow::Error) + Copy + Send + 'static,
{
    let _retained = retained;
    loop {
        tokio::select! {
            _ = shutdown.cancelled() => break,
            stream = connection.accept_bi() => {
                let Ok((send, recv)) = stream else { break };
                let future = handler(send, recv, app.clone());
                stream_tracker.spawn(async move {
                    let Err(error) = future.await else { return };
                    log_error(error);
                });
            }
        }
    }
}

macro_rules! emit_at_info_or_debug {
    ($info:expr, $($fields:tt)*) => {
        if $info {
            tracing::info!($($fields)*);
        } else {
            tracing::debug!($($fields)*);
        }
    };
}

fn queue_decision_logs_at_info(decision: &QueueAdmissionDecision) -> bool {
    matches!(decision, QueueAdmissionDecision::Rejected { .. })
}

fn upstream_response_logs_at_info(status: StatusCode, retryable: bool) -> bool {
    retryable || !status.is_success()
}

fn sse_timeout_phase_name(phase: SseReadTimeoutPhase) -> &'static str {
    match phase {
        SseReadTimeoutPhase::FirstOutput => "first",
        SseReadTimeoutPhase::SubsequentOutput => "subsequent",
    }
}

fn relay_sse_error(error: UpstreamSseReadError) -> ResponseRelayError {
    use UpstreamSseReadError::*;
    match error {
        Timeout(phase) => ResponseRelayError::Upstream(anyhow!(
            "timed out waiting for {} output event from upstream",
            sse_timeout_phase_name(phase)
        )),
        BufferLimitExceeded {
            max_buffer_bytes,
            buffered_bytes,
        } => ResponseRelayError::Upstream(anyhow!(
            "upstream SSE event exceeded the {max_buffer_bytes}-byte buffer limit (buffered {buffered_bytes} bytes)"
        )),
        DeliveryBackpressure(phase) => ResponseRelayError::Downstream(anyhow!(
            "downstream did not accept an SSE event before the {} output deadline",
            sse_timeout_phase_name(phase)
        )),
        Upstream(error) => {
            ResponseRelayError::Upstream(error.context("failed to read upstream response message"))
        }
        Producer(error) => ResponseRelayError::Upstream(
            anyhow::Error::new(error).context("upstream SSE producer task failed"),
        ),
    }
}

#[derive(Debug, thiserror::Error)]
enum ResponseRelayError {
    #[error("upstream response relay failed: {0}")]
    Upstream(#[source] anyhow::Error),
    #[error("downstream response relay failed: {0}")]
    Downstream(#[source] anyhow::Error),
}

struct TunnelRequestLifecycle {
    required: RequiredTunnelHeaders,
    generation: Option<ModelGeneration>,
    observer: Option<TunnelRequestObserver>,
    queue_request: Option<QueueTrackedRequestGuard>,
    quality_check: Option<RequestQualityCheck>,
}

struct RequestQualityCheck {
    recorder: RequestQualityRecorder,
    model_label: HeaderValue,
}

impl TunnelRequestLifecycle {
    fn new(
        app: &TunnelServerApp,
        observation_endpoint: Option<RequestObservationEndpoint>,
        request_headers: &HeaderMap,
        required: RequiredTunnelHeaders,
        generation: Option<ModelGeneration>,
    ) -> Self {
        let observer = observation_endpoint.map(|endpoint| {
            TunnelRequestObserver::accepted(
                endpoint,
                required.clone(),
                generation.clone(),
                app.runtime_state.clone(),
            )
        });
        let quality_check = (observation_endpoint
            == Some(RequestObservationEndpoint::ChatCompletions)
            && app.request_quality_monitor.enabled()
            && app.metrics.is_some())
        .then(|| RequestQualityCheck {
            recorder: RequestQualityRecorder::new(),
            // Preserve the raw label; RequiredTunnelHeaders stores the trimmed identity.
            model_label: request_headers[HEADER_MODEL].clone(),
        });

        Self {
            required,
            generation,
            observer,
            queue_request: None,
            quality_check,
        }
    }

    fn admit_queue(
        &mut self,
        app: &TunnelServerApp,
        request_headers: &HeaderMap,
    ) -> Option<QueueAdmissionDecision> {
        let required = &self.required;
        let decision = app.runtime_state.evaluate_generation_queue_admission(
            &app.queue_mismatch_retry,
            required,
            self.generation.as_ref(),
            request_headers,
        );
        if let Some(metrics) = app.metrics.as_deref() {
            metrics.observe_queue_admission_decision(
                &app.inference_server_id,
                &required.model_id,
                decision.result_label(),
                decision.expected_ms(),
                decision.actual_ms(),
            );
        }
        emit_at_info_or_debug!(
            queue_decision_logs_at_info(&decision),
            queue.expected_ms = decision.expected_ms().unwrap_or_default(),
            queue.expected_present = decision.expected_ms().is_some(),
            queue.actual_ms = decision.actual_ms().unwrap_or_default(),
            queue.actual_present = decision.actual_ms().is_some(),
            queue.admission_result = decision.result_label(),
            queue.mismatch_threshold_ms = decision.threshold_ms().unwrap_or_default(),
            queue.mismatch_threshold_present = decision.threshold_ms().is_some(),
            "evaluated local queue mismatch admission"
        );
        if !matches!(decision, QueueAdmissionDecision::Rejected { .. }) {
            self.queue_request = app
                .runtime_state
                .track_generation_request(required, self.generation.as_ref());
            return None;
        }

        // Observers are created before admission so body validation and terminal
        // accounting keep their existing order. Remove the queue projection before
        // sending the rejection; fail() clears the observed lifecycle projection.
        app.runtime_state.finish_queue_request(&required.request_id);
        self.fail();
        Some(decision)
    }

    fn fail(&mut self) {
        if let Some(observer) = self.observer.as_mut() {
            observer.fail();
        }
    }

    fn cancel(&mut self) {
        if let Some(observer) = self.observer.as_mut() {
            observer.cancel();
        }
    }

    fn on_backend_submission(&mut self, submitted_at: Instant) {
        if let Some(queue_request) = self.queue_request.as_mut() {
            queue_request.on_backend_submission();
        }
        if let Some(observer) = self.observer.as_mut() {
            observer.on_backend_submission(submitted_at);
        }
    }

    async fn relay_sse(
        &mut self,
        mut upstream_messages: UpstreamSseMessageStream,
        transport: &mut impl TunnelRequestTransport,
    ) -> Result<RelayOutcome, ResponseRelayError> {
        let mut output_token_parser = OutputTokenParser::new();
        let mut saw_output = false;
        loop {
            let parsed_message = upstream_messages
                .try_next()
                .await
                .map_err(relay_sse_error)?;
            let Some(parsed_message) = parsed_message else {
                if saw_output {
                    return Ok(RelayOutcome::Complete);
                }
                return Err(ResponseRelayError::Upstream(anyhow!(
                    "upstream SSE stream ended before generated output or a terminal event"
                )));
            };
            let terminal = self.observe_sse_message(
                &mut output_token_parser,
                &parsed_message,
                &mut saw_output,
            );
            transport
                .send_body_event(parsed_message.raw_event)
                .await
                .map_err(ResponseRelayError::Downstream)?;
            if let Some(terminal) = terminal {
                return Ok(terminal);
            }
        }
    }

    fn observe_sse_message(
        &mut self,
        parser: &mut OutputTokenParser,
        message: &ParsedSseMessage,
        saw_output: &mut bool,
    ) -> Option<RelayOutcome> {
        let obs = self
            .observer
            .as_mut()
            .and_then(TunnelRequestObserver::generation_mut)
            .expect("streaming relay requires a generation observer");
        obs.observe_upstream_event(message.received_at);
        let output_token_calibration_enabled = obs.output_token_calibration_enabled();
        let mut quality_progress = None;
        if output_token_calibration_enabled {
            if let Some(protocol) = message.facts.protocol {
                obs.observe_sse_protocol(protocol);
            }
            for &choice in &message.facts.chat_choices {
                obs.observe_chat_choice_calibration(choice);
            }
            if message.facts.reasoning_output_observed {
                obs.observe_reasoning_output();
            }
            if message.facts.calibration_ineligible {
                obs.observe_output_calibration_details(None, true);
            }
        }
        if let Some(generated_output) = message.facts.generated_output.as_ref() {
            if let (false, Some(queue)) = (*saw_output, self.queue_request.as_mut()) {
                queue.observe_output();
            }
            *saw_output = true;
            let estimate = parser.observe_generated_characters(generated_output.characters);
            obs.observe_generated_output(
                message.received_at,
                generated_output.token_bearing,
                estimate.raw_bootstrap_units,
                output_token_calibration_enabled && generated_output.reasoning_text,
            );
            if let Some(delta) = estimate.delta {
                obs.observe_estimated_output_tokens_total(estimate.displayed_tokens);
                quality_progress = Some(RequestOutputTokenProgress::Delta(delta));
            }
        }
        if let Some(exact_usage) = message.facts.exact_usage {
            if output_token_calibration_enabled {
                obs.observe_output_calibration_details(exact_usage.reasoning_tokens, false);
            }
            if let Some(input_tokens) = exact_usage.input_tokens {
                obs.observe_input_usage(input_tokens, exact_usage.cached_input_tokens);
            }
            if let Some(output_tokens) = exact_usage.output_tokens {
                let update = parser.observe_exact_output_tokens(output_tokens);
                obs.observe_output_tokens_generated_so_far(output_tokens);
                if update == ExactOutputUpdate::Applied {
                    quality_progress = Some(RequestOutputTokenProgress::Cumulative {
                        tokens: output_tokens,
                    });
                }
            }
        }
        if (message.facts.generated_output.is_some() || message.facts.exact_usage.is_some())
            && let Some(quality_check) = self.quality_check.as_mut()
        {
            quality_check
                .recorder
                .observe_json_chunk(message.parsed.as_ref(), quality_progress);
        }
        message.facts.terminal
    }

    fn finish(&mut self, app: &TunnelServerApp, outcome: RelayOutcome) {
        if let Some(observer) = self.observer.as_mut() {
            match outcome {
                RelayOutcome::Complete => observer.complete(),
                RelayOutcome::Failed => observer.fail(),
            }
        }
        if let Some(queue_request) = self.queue_request.as_mut() {
            queue_request.finish();
        }
        if outcome != RelayOutcome::Complete {
            return;
        }
        let Some((quality_check, metrics)) = self
            .quality_check
            .as_ref()
            .filter(|quality_check| quality_check.recorder.has_observed_stream_output())
            .zip(app.metrics.as_deref())
        else {
            return;
        };
        let (_, result) = quality_check
            .recorder
            .evaluate(&app.request_quality_monitor);
        let model_label = quality_check.model_label.to_str().unwrap_or_default();
        metrics.observe_quality_check_result(model_label, quality_check_result_label(&result));
        if let Some(reason) = result.threshold_match_reason {
            metrics.observe_quality_threshold_match(model_label, reason);
        }
    }
}

fn quality_check_result_label(
    result: &crate::request_quality_monitor::QualityCheckResult,
) -> &'static str {
    match (result.evaluated, result.threshold_match_reason) {
        (false, _) => "skipped",
        (true, Some(_)) => "matched",
        (true, None) => "clean",
    }
}

pub(super) struct TunnelRequestParts {
    pub(super) method: Method,
    pub(super) path_and_query: String,
    pub(super) headers: HeaderMap,
}

pub(super) trait TunnelRequestTransport: ResponseBodyEventSink {
    async fn read_request_body(
        &mut self,
        request_headers: &HeaderMap,
        max_request_body_bytes: usize,
    ) -> Result<Vec<u8>>;

    async fn send_response_head(&mut self, status: StatusCode, headers: HeaderMap) -> Result<()>;

    async fn finish_response(&mut self) -> Result<()>;

    /// Completes when nobody will read the response: the tunnel peer stopped or
    /// reset the stream, or the connection is gone.
    fn response_stopped(&self) -> impl Future<Output = ()> + Send + 'static;
}

async fn send_complete_response(
    transport: &mut impl TunnelRequestTransport,
    status: StatusCode,
    headers: HeaderMap,
    body: impl Into<bytes::Bytes>,
) -> Result<()> {
    transport.send_response_head(status, headers).await?;
    transport.send_body_event(body.into()).await?;
    transport.finish_response().await
}

/// A header value as text, when present and visible ASCII.
fn header_text<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    headers.get(name).and_then(|value| value.to_str().ok())
}

/// Sends a Pylon-generated 400. Every caller rejects the request itself. The legacy path sends
/// `application/problem+json`; the pool path sends pool-link's `invalid_request` error object
/// (D-API-03).
async fn send_problem_response(
    app: &TunnelServerApp,
    transport: &mut impl TunnelRequestTransport,
    request_headers: &HeaderMap,
    status: StatusCode,
    detail: impl Into<String>,
) -> Result<()> {
    let detail = detail.into();
    if app.pool_link() {
        // D-API-03 (SRD ING-06): every L2-generated error is an OpenAI error object.
        let response = l2_error_response(
            ErrorCode::InvalidRequest,
            header_text(request_headers, HEADER_REQUEST_ID),
            header_text(request_headers, HEADER_MODEL),
            Some(&detail),
            None,
        );
        return send_complete_response(transport, response.status, response.headers, response.body)
            .await;
    }
    send_complete_response(
        transport,
        status,
        problem_response_headers(ERROR_CODE_INVALID_REQUEST),
        problem_details_body(status, detail),
    )
    .await
}

// D-PXY-03 (SRD PXY-04, OVL-03), D-API-10 (SRD ING-06, ING-07, PXY-04, BKD-08): a refusal before
// any response byte, in the format of the path it arrived on.
/// Sends a refusal Pylon generates itself. The legacy path sends `legacy_headers` and
/// `legacy_body` (the released problem+json response); the pool path sends pool-link's
/// [`Refusal::response`] for `refusal`. Callers record the failure metric (the legacy header
/// builders do), so both paths count it.
async fn send_refusal(
    app: &TunnelServerApp,
    transport: &mut impl TunnelRequestTransport,
    request_headers: &HeaderMap,
    refusal: Refusal,
    legacy_headers: HeaderMap,
    legacy_body: String,
) -> Result<()> {
    if app.pool_link() {
        let response = refusal.response(
            header_text(request_headers, HEADER_REQUEST_ID),
            header_text(request_headers, HEADER_MODEL),
        );
        return send_complete_response(transport, response.status, response.headers, response.body)
            .await;
    }
    send_complete_response(transport, refusal.status, legacy_headers, legacy_body).await
}

async fn relay_upstream_response(
    app: &TunnelServerApp,
    mut lifecycle: Option<&mut TunnelRequestLifecycle>,
    response: Response,
    transport: &mut impl TunnelRequestTransport,
    request_id: Option<&str>,
) -> Result<RelayOutcome, ResponseRelayError> {
    let status = response.status();
    let response_head = if app.pool_link() {
        build_pool_link_response_headers(app, status, response.headers(), request_id)
    } else {
        build_response_headers(
            status,
            response.headers(),
            &app.retry,
            app.upstream_backend,
            app.metrics.as_deref(),
            &app.inference_server_id,
        )
        .map_err(ResponseRelayError::Upstream)?
    };
    if let Some(lifecycle) = lifecycle.as_mut()
        && let Some(observer) = lifecycle.observer.as_mut()
    {
        observer.on_upstream_response_headers(status.as_u16());
    }
    let observed_streaming = lifecycle.as_ref().is_some_and(|lifecycle| {
        lifecycle
            .observer
            .as_ref()
            .is_some_and(TunnelRequestObserver::is_streaming)
    });
    let relay_as_sse = observed_streaming && is_sse_content_type(response.headers());
    if relay_as_sse {
        let upstream_messages = upstream_sse_message_stream(
            response.bytes_stream(),
            app.first_output_timeout,
            app.output_chunk_timeout,
            app.max_sse_buffer_bytes,
            app.runtime_state.output_token_calibration_enabled(),
        );
        transport
            .send_response_head(status, response_head)
            .await
            .map_err(ResponseRelayError::Downstream)?;
        let outcome = lifecycle
            .as_mut()
            .expect("SSE relay should have an observed request lifecycle")
            .relay_sse(upstream_messages, transport)
            .await?;
        return Ok(if status.is_success() {
            outcome
        } else {
            RelayOutcome::Failed
        });
    }

    transport
        .send_response_head(status, response_head)
        .await
        .map_err(ResponseRelayError::Downstream)?;
    if status.is_success()
        && !observed_streaming
        && let Some(lifecycle) = lifecycle.as_mut()
    {
        if let Some(queue_request) = lifecycle.queue_request.as_mut() {
            queue_request.observe_output();
        }
        if let Some(observer) = lifecycle
            .observer
            .as_mut()
            .and_then(TunnelRequestObserver::generation_mut)
        {
            observer.observe_generated_output(Instant::now(), false, 0, false);
        }
    }
    let mut body_stream = response.bytes_stream();
    while let Some(chunk) = body_stream
        .try_next()
        .await
        .context("failed to read upstream response body")
        .map_err(ResponseRelayError::Upstream)?
    {
        transport
            .send_body_event(chunk)
            .await
            .map_err(ResponseRelayError::Downstream)?;
    }
    Ok(if status.is_success() && !observed_streaming {
        RelayOutcome::Complete
    } else {
        RelayOutcome::Failed
    })
}

fn is_sse_content_type(headers: &HeaderMap) -> bool {
    headers
        .get(CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.split(';').next())
        .is_some_and(|media_type| media_type.trim().eq_ignore_ascii_case("text/event-stream"))
}

/// Answers a request whose engine deadline passed (on arrival, or before the engine's
/// response head) with a retryable `504` refusal, reason `queue_deadline`: on the pool path
/// pool-link's refusal (OpenAI error object), on the legacy path a problem body with
/// `x-stargate-error-code: upstream_timeout` and the same retry signal. Counted as a retryable
/// response (`retryable_responses_total{reason="queue_deadline", status="504"}`) and logged.
///
/// Design note (D-SG-03): retryable, because the deadline is Stargate's wall-clock time read on
/// this host. When the clocks agree, Stargate's own deadline has passed too, so it retries
/// nothing (no attempt starts after its deadline) and answers 504 itself. When this host's clock
/// runs ahead of Stargate's by more than a request's timeout, every request would otherwise end
/// here without a chance at another pool; the retryable refusal lets Stargate fail over within
/// its own deadline, and the metric shows the skewed proxy. The engine request is cancelled
/// before any response byte, so retrying it elsewhere cannot duplicate an answer.
async fn send_deadline_response(
    app: &TunnelServerApp,
    transport: &mut impl TunnelRequestTransport,
    request_headers: &HeaderMap,
    deadline: EngineDeadline,
    on_arrival: bool,
) -> Result<()> {
    let status = StatusCode::GATEWAY_TIMEOUT;
    let reason = RetryReason::QueueDeadline;
    tracing::warn!(
        inference_server_id = %app.inference_server_id,
        request_id = header_text(request_headers, HEADER_REQUEST_ID).unwrap_or(""),
        model = header_text(request_headers, HEADER_MODEL).unwrap_or(""),
        deadline_unix_ms = deadline.unix_ms,
        on_arrival,
        "engine request ended at Stargate's deadline; a deadline already passed on arrival \
         suggests this host's clock runs ahead of Stargate's"
    );
    record_failure_metric(
        app.metrics.as_deref(),
        &app.inference_server_id,
        status,
        true,
        reason.as_str(),
    );
    let mut legacy_headers = problem_response_headers(ERROR_CODE_UPSTREAM_TIMEOUT);
    insert_retry_metadata(&mut legacy_headers, true, RETRY_REASON_QUEUE_DEADLINE);
    send_refusal(
        app,
        transport,
        request_headers,
        Refusal::new(status, reason),
        legacy_headers,
        problem_details_body(
            status,
            format!(
                "no engine response before the request deadline ({} Unix ms)",
                deadline.unix_ms
            ),
        ),
    )
    .await
}

pub(super) async fn forward_tunnel_request(
    app: &TunnelServerApp,
    request: TunnelRequestParts,
    transport: &mut impl TunnelRequestTransport,
) -> Result<()> {
    let TunnelRequestParts {
        method,
        path_and_query,
        headers: mut request_headers,
    } = request;
    let health_request = is_health_request_path(&path_and_query);
    // Counted for the drain summary. A health probe is not a request.
    let _drain_request = (!health_request).then(|| app.runtime_state.begin_drain_request());
    let observation_endpoint = request_observation_endpoint(&method, &path_and_query);
    let path_and_query = if health_request {
        health_probe_path_and_query(&app.upstream_health_paths, &path_and_query)
    } else {
        path_and_query
    };
    let mut lifecycle = if health_request {
        None
    } else {
        match validate_required_tunnel_headers(&request_headers) {
            Ok(required) => {
                // D-PXY-05 (SRD PXY-08, MDL-02), D-PXY-03 (SRD PXY-04, OVL-03): on the pool path a
                // model Pylon itself reports inactive (its status is inactive, or its canary
                // failed) is refused like a model it does not serve, before the engine: a replica
                // no relay lists is routed without that status, and another replica can serve.
                let admission =
                    if app.pool_link() && app.runtime_state.model_is_inactive(&required.model_id) {
                        RequestGenerationAdmission::Unavailable
                    } else {
                        app.runtime_state
                            .request_generation_admission(&required.model_id)
                    };
                let generation = match admission {
                    RequestGenerationAdmission::Admitted(generation) => Some(generation),
                    RequestGenerationAdmission::Ungated => None,
                    RequestGenerationAdmission::Unavailable => {
                        let legacy_headers = model_generation_unavailable_headers(app);
                        return send_refusal(
                            app,
                            transport,
                            &request_headers,
                            Refusal::new(
                                StatusCode::SERVICE_UNAVAILABLE,
                                RetryReason::ModelGenerationUnavailable,
                            ),
                            legacy_headers,
                            problem_details_body(
                                StatusCode::SERVICE_UNAVAILABLE,
                                "model generation is not admitted for request routing",
                            ),
                        )
                        .await;
                    }
                };
                Some(TunnelRequestLifecycle::new(
                    app,
                    observation_endpoint,
                    &request_headers,
                    required,
                    generation,
                ))
            }
            Err(error) => {
                return send_problem_response(
                    app,
                    transport,
                    &request_headers,
                    StatusCode::BAD_REQUEST,
                    error.to_string(),
                )
                .await;
            }
        }
    };
    // D-SG-03 (SRD ING-09): Stargate's deadline for this attempt; a request already past it is
    // answered without the engine.
    let deadline = if health_request {
        None
    } else {
        match EngineDeadline::from_headers(&request_headers, SystemTime::now()) {
            Ok(deadline) => deadline,
            Err(error) => {
                if let Some(lifecycle) = lifecycle.as_mut() {
                    lifecycle.fail();
                }
                return send_problem_response(
                    app,
                    transport,
                    &request_headers,
                    StatusCode::BAD_REQUEST,
                    error.to_string(),
                )
                .await;
            }
        }
    };
    if let Some(deadline) = deadline.filter(EngineDeadline::has_passed) {
        if let Some(lifecycle) = lifecycle.as_mut() {
            lifecycle.cancel();
        }
        return send_deadline_response(app, transport, &request_headers, deadline, true).await;
    }
    let mut body_bytes = transport
        .read_request_body(&request_headers, app.max_request_body_bytes)
        .await?;
    if let Some(lifecycle) = lifecycle.as_mut() {
        if let Some(observer) = lifecycle.observer.as_mut() {
            observer.observe_request_body(&body_bytes);
        }
        if let Err(error) = validate_request_body(observation_endpoint, &body_bytes) {
            lifecycle.fail();
            return send_problem_response(
                app,
                transport,
                &request_headers,
                StatusCode::BAD_REQUEST,
                error,
            )
            .await;
        }
        let pending_chat_usage_rewrite = if app.force_chat_completions_include_usage
            && observation_endpoint == Some(RequestObservationEndpoint::ChatCompletions)
        {
            match prepare_chat_completions_usage_rewrite(&body_bytes) {
                Ok(rewrite) => rewrite,
                Err(error) => {
                    lifecycle.fail();
                    return send_problem_response(
                        app,
                        transport,
                        &request_headers,
                        StatusCode::BAD_REQUEST,
                        error,
                    )
                    .await;
                }
            }
        } else {
            None
        };
        if let Some(observer) = lifecycle.observer.as_mut() {
            observer.set_input_usage_expected(input_usage_expected(
                observation_endpoint,
                &body_bytes,
                app.force_chat_completions_include_usage,
            ));
        }
        if let Some(decision) = lifecycle.admit_queue(app, &request_headers) {
            let QueueAdmissionDecision::Rejected {
                expected_ms,
                actual_ms,
                threshold_ms,
                retry_after_ms,
            } = &decision
            else {
                unreachable!("queue admission returned a non-rejection")
            };
            let legacy_headers = queue_mismatch_response_headers(app, &decision)?;
            return send_refusal(
                app,
                transport,
                &request_headers,
                Refusal::new(
                    StatusCode::TOO_MANY_REQUESTS,
                    RetryReason::QueueEstimateMismatch,
                )
                .with_retry_after_ms(*retry_after_ms),
                legacy_headers,
                serde_json::json!({
                    "type": "about:blank",
                    "title": "Too Many Requests",
                    "status": StatusCode::TOO_MANY_REQUESTS.as_u16(),
                    "detail": "local queue estimate exceeded Stargate routing estimate",
                    "reason": RETRY_REASON_QUEUE_ESTIMATE_MISMATCH,
                    "expected_queue_ms": expected_ms,
                    "actual_queue_ms": actual_ms,
                    "threshold_ms": threshold_ms,
                })
                .to_string(),
            )
            .await;
        }
        if let Some(body) = pending_chat_usage_rewrite {
            let Ok(rewrite_permit) = app.chat_usage_rewrite_permits.clone().try_acquire_owned()
            else {
                lifecycle.fail();
                let status = StatusCode::SERVICE_UNAVAILABLE;
                record_failure_metric(
                    app.metrics.as_deref(),
                    &app.inference_server_id,
                    status,
                    true,
                    RETRY_REASON_CHAT_USAGE_REWRITE_SATURATED,
                );
                let mut headers =
                    problem_response_headers(RETRY_REASON_CHAT_USAGE_REWRITE_SATURATED);
                insert_retry_metadata(
                    &mut headers,
                    true,
                    RETRY_REASON_CHAT_USAGE_REWRITE_SATURATED,
                );
                return send_refusal(
                    app,
                    transport,
                    &request_headers,
                    Refusal::new(status, RetryReason::ChatUsageRewriteSaturated),
                    headers,
                    problem_details_body(
                        status,
                        "chat completions request rewrite capacity exhausted",
                    ),
                )
                .await;
            };
            let rewrite_task = AbortOnDropHandle::new(tokio::task::spawn_blocking(move || {
                let _rewrite_permit = rewrite_permit;
                apply_chat_completions_usage_rewrite(body)
            }));
            match rewrite_task.await {
                Ok(prepared_body) => body_bytes = prepared_body,
                Err(error) => {
                    lifecycle.fail();
                    return Err(anyhow!(
                        "chat completions request rewrite task failed: {error}"
                    ));
                }
            }
            request_headers.remove(CONTENT_LENGTH);
        }
    }

    let priority = lifecycle
        .as_ref()
        .and_then(|lifecycle| lifecycle.required.priority);
    // A queued or reasoning backend can write nothing for minutes, so a failed write
    // is too late to notice an abandoned request. Watch for the stop directly.
    // D-SG-05 (SRD ING-10): the engine request is dropped (cancelled) as soon as the tunnel peer
    // stops or resets the response stream, before the head, while queued, or during the relay.
    let response_stopped = transport.response_stopped();
    tokio::pin!(response_stopped);
    let upstream_result = tokio::select! {
        result = send_upstream_request(
            app,
            lifecycle.as_mut(),
            UpstreamRequestParts {
                method,
                path_and_query: &path_and_query,
                headers: &request_headers,
                body: body_bytes,
                health_request,
                priority,
            },
        ) => result,
        () = &mut response_stopped => {
            if let Some(lifecycle) = lifecycle.as_mut() {
                lifecycle.cancel();
            }
            return Err(anyhow!("tunnel peer stopped the response stream"));
        }
        // D-SG-03 (SRD ING-09), D-SG-05 (SRD ING-10): no engine response head by Stargate's
        // deadline: the engine request is dropped (cancelled) and the attempt answered 504.
        () = EngineDeadline::reached(deadline) => {
            if let Some(lifecycle) = lifecycle.as_mut() {
                lifecycle.cancel();
            }
            let deadline = deadline.expect("only a deadline completes");
            return send_deadline_response(app, transport, &request_headers, deadline, false)
                .await;
        }
    };
    let response = match upstream_result {
        Ok(response) => response,
        Err(error) if matches!(&error, UpstreamRequestError::Send(source) if source.is_connect()) =>
        {
            if let Some(lifecycle) = lifecycle.as_mut() {
                lifecycle.fail();
            }
            // D-PXY-03 (SRD PXY-04, OVL-03), D-SG-04 (SRD ING-08, SEL-08): on the pool path an
            // engine that cannot be reached is always a retryable refusal, whatever the legacy
            // flag says. The engine request was never sent, so another replica or pool can serve
            // it, and a replica no relay has listed yet (routed with unknown load, D-PRL-09)
            // relies on exactly this refusal. The flag keeps its meaning on the legacy path
            // (released Pylons: not retryable by default).
            let retryable = app.pool_link() || app.retry.local_connect_failures_retryable;
            let status = record_local_connect_failure(app, &error, retryable);
            let refusal = if retryable {
                Refusal::new(status, RetryReason::LocalConnectFailure)
            } else {
                Refusal::non_retryable(status, RetryReason::LocalConnectFailure)
            };
            return send_refusal(
                app,
                transport,
                &request_headers,
                refusal,
                local_connect_failure_headers(retryable),
                problem_details_body(status, "local upstream connection failed"),
            )
            .await;
        }
        Err(error) => {
            if let Some(lifecycle) = lifecycle.as_mut() {
                lifecycle.fail();
            }
            return Err(error.into());
        }
    };

    // D-PXY-03 (SRD PXY-04, OVL-03), D-PXY-14 (SRD PXY-16): on the pool path an engine 404 for a
    // model the engine does not list (`/v1/models`) is the model not being served here, a
    // retryable refusal; a 404 for a model it lists is the request's own answer and is relayed.
    if app.pool_link()
        && response.status() == StatusCode::NOT_FOUND
        // A Dynamo frontend's empty 404 is already the retryable `upstream_model_unregistered`.
        && !(app.upstream_backend == UpstreamBackend::Dynamo
            && response
                .headers()
                .get(CONTENT_LENGTH)
                .is_some_and(|value| value.as_bytes() == b"0"))
        && let Some(model_id) = lifecycle
            .as_ref()
            .map(|lifecycle| lifecycle.required.model_id.clone())
    {
        // The lookup is cancelled by the same stops as the request: the tunnel peer stopping the
        // stream, and Stargate's deadline.
        let listed = tokio::select! {
            listed = engine_lists_model(app, &model_id) => listed,
            () = &mut response_stopped => {
                if let Some(lifecycle) = lifecycle.as_mut() {
                    lifecycle.cancel();
                }
                return Err(anyhow!("tunnel peer stopped the response stream"));
            }
            () = EngineDeadline::reached(deadline) => {
                if let Some(lifecycle) = lifecycle.as_mut() {
                    lifecycle.cancel();
                }
                let deadline = deadline.expect("only a deadline completes");
                drop(response);
                return send_deadline_response(app, transport, &request_headers, deadline, false)
                    .await;
            }
        };
        if listed == Some(false) {
            if let Some(lifecycle) = lifecycle.as_mut() {
                lifecycle.fail();
            }
            drop(response);
            let legacy_headers = model_generation_unavailable_headers(app);
            return send_refusal(
                app,
                transport,
                &request_headers,
                Refusal::new(
                    StatusCode::SERVICE_UNAVAILABLE,
                    RetryReason::ModelGenerationUnavailable,
                ),
                legacy_headers,
                problem_details_body(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "the engine does not serve the requested model",
                ),
            )
            .await;
        }
    }

    let relay_result = tokio::select! {
        result = relay_upstream_response(
            app,
            lifecycle.as_mut(),
            response,
            transport,
            header_text(&request_headers, HEADER_REQUEST_ID),
        ) => result,
        () = &mut response_stopped => Err(ResponseRelayError::Downstream(anyhow!(
            "tunnel peer stopped the response stream"
        ))),
    };
    let outcome = match relay_result {
        Ok(outcome) => outcome,
        Err(ResponseRelayError::Upstream(error)) => {
            if let Some(lifecycle) = lifecycle.as_mut() {
                lifecycle.fail();
            }
            return Err(error);
        }
        Err(ResponseRelayError::Downstream(error)) => {
            if let Some(lifecycle) = lifecycle.as_mut() {
                lifecycle.cancel();
            }
            return Err(error);
        }
    };

    if let Err(error) = transport.finish_response().await {
        if let Some(lifecycle) = lifecycle.as_mut() {
            lifecycle.cancel();
        }
        return Err(error);
    }
    if let Some(lifecycle) = lifecycle.as_mut() {
        lifecycle.finish(app, outcome);
    }

    Ok(())
}

/// How long the engine's model list is awaited to tell a model-not-found 404 from a request's own.
const ENGINE_MODEL_LIST_TIMEOUT: Duration = Duration::from_secs(1);

/// How long a read model list is reused, so a burst of 404s costs the engine one lookup.
const ENGINE_MODEL_LIST_TTL: Duration = Duration::from_secs(5);

/// Whether the engine's `GET /v1/models` lists `model_id`: `Some(true)` or `Some(false)`, and
/// `None` when the list cannot be read (the 404 is then relayed as it is: fail open). A list that
/// was read is kept for [`ENGINE_MODEL_LIST_TTL`]; one failed read is not cached.
async fn engine_lists_model(app: &TunnelServerApp, model_id: &str) -> Option<bool> {
    if let Some((read_at, listed)) = &*app.engine_models.lock()
        && read_at.elapsed() < ENGINE_MODEL_LIST_TTL
    {
        return Some(listed.iter().any(|listed| listed == model_id));
    }
    let url = join_base_path(&app.upstream_http_base_url, "/v1/models").ok()?;
    let response = app
        .http_client
        .get(url)
        .timeout(ENGINE_MODEL_LIST_TIMEOUT)
        .send()
        .await
        .ok()?;
    if !response.status().is_success() {
        return None;
    }
    let list: serde_json::Value = response.json().await.ok()?;
    let listed: Vec<String> = list
        .get("data")?
        .as_array()?
        .iter()
        .filter_map(|entry| entry.get("id").and_then(serde_json::Value::as_str))
        .map(str::to_owned)
        .collect();
    let answer = listed.iter().any(|listed| listed == model_id);
    *app.engine_models.lock() = Some((Instant::now(), listed));
    Some(answer)
}

struct UpstreamRequestParts<'a> {
    method: Method,
    path_and_query: &'a str,
    headers: &'a HeaderMap,
    body: Vec<u8>,
    health_request: bool,
    priority: Option<u32>,
}

async fn send_upstream_request(
    app: &TunnelServerApp,
    lifecycle: Option<&mut TunnelRequestLifecycle>,
    request: UpstreamRequestParts<'_>,
) -> Result<Response, UpstreamRequestError> {
    let UpstreamRequestParts {
        method,
        path_and_query,
        headers: request_headers,
        body: body_bytes,
        health_request,
        priority,
    } = request;
    let span = if !health_request {
        let span = tracing::info_span!(
            "pylon_upstream_http_request",
            otel_parent = field::Empty,
            http.method = %method,
            http.path = %path_and_query,
            inference_server.id = %app.inference_server_id,
            upstream.status = field::Empty,
            upstream.error = field::Empty,
            priority = field::Empty,
            dynamo.request_priority = field::Empty,
        );
        let _ = span.set_parent(pylon_upstream_parent_context(request_headers));
        if let Some(otel_parent) = otel_parent_from_headers(request_headers) {
            span.record("otel_parent", otel_parent);
        }
        span
    } else {
        Span::none()
    };
    // D-PXY-07 (SRD PXY-05), D-PXY-12 (SRD PXY-05, PXY-06): what reaches the engine is pool-link's
    // header policy: hop-by-hop, `x-stargate-*`, inbound engine priority headers, `host` and the
    // pseudo headers dropped, then the route rules (the `/v1/messages` allowlist, the decision
    // routes' caller credentials). Rule for rule Pylon's former filter.
    let mut upstream_headers = engine_request_headers(path_and_query, request_headers);
    if !health_request {
        if let Some(priority) = priority {
            span.record("priority", priority);
        }
        if app.upstream_backend == UpstreamBackend::Dynamo {
            let dynamo_priority = backend::dynamo::apply_priority_headers(
                priority,
                app.priority_ceiling,
                &mut upstream_headers,
            );
            span.record("dynamo.request_priority", dynamo_priority);
            // D-PXY-08 (SRD PXY-14): on the pool path the engine's replica affinity key is the
            // caller's session key, else the conversation key Stargate derived. The legacy path
            // adds nothing.
            if app.pool_link()
                && let Some(session_id) = engine_session_id(request_headers)
            {
                upstream_headers.insert(
                    HeaderName::from_static(HEADER_DYNAMO_SESSION_ID),
                    session_id,
                );
            }
        }
        // D-PXY-08 (SRD PXY-14): an OpenAI HTTP pool hands the session key to its backend's
        // router in the header it declares; Pylon never picks a replica itself.
        if app.pool_link()
            && let Some(session_header) = &app.session_header
        {
            session_header.apply(request_headers, &mut upstream_headers);
        }
        // D-SG-02 (SRD ING-05): the engine gets the trace context of Pylon's upstream span, a child of
        // the `traceparent` Stargate sent; with no tracing configured the incoming header passes
        // through unchanged. `x-request-id` passes because it is not filtered (on `/v1/messages`, because
        // the allowlist names it).
        inject_trace_context(&mut upstream_headers, &span.context());
    }
    let send = async {
        let request_url = join_base_path(&app.upstream_http_base_url, path_and_query)
            .map_err(UpstreamRequestError::Build)?;
        let request = app
            .http_client
            .request(method, request_url)
            .headers(upstream_headers)
            .body(body_bytes)
            .build()
            .map_err(|error| UpstreamRequestError::Build(anyhow::Error::new(error)))?;
        if let Some(lifecycle) = lifecycle {
            lifecycle.on_backend_submission(Instant::now());
        }
        app.http_client
            .execute(request)
            .await
            .map_err(UpstreamRequestError::Send)
    };
    let result = send.instrument(span.clone()).await;
    match &result {
        Ok(response) => span.record("upstream.status", response.status().as_u16()),
        Err(error) => span.record("upstream.error", error.to_string()),
    };
    result
}

pub(super) fn pylon_upstream_parent_context(headers: &HeaderMap) -> opentelemetry::Context {
    parent_context_from_headers(headers)
}

pub(super) fn otel_parent_from_headers(headers: &HeaderMap) -> Option<&str> {
    traceparent_from_headers(headers)
}

#[derive(Debug, thiserror::Error)]
pub(super) enum UpstreamRequestError {
    #[error("failed to build upstream request: {0}")]
    Build(#[source] anyhow::Error),
    #[error("upstream http request failed: {0}")]
    Send(#[source] ReqwestError),
}

fn validate_request_body(
    observation_endpoint: Option<RequestObservationEndpoint>,
    body_bytes: &[u8],
) -> Result<(), &'static str> {
    let body =
        sonic_rs::get(body_bytes, &[] as &[&str]).map_err(|_| "request body must be valid JSON")?;

    let stream_error = match observation_endpoint {
        Some(RequestObservationEndpoint::ChatCompletions) => {
            "/v1/chat/completions requests must set stream=true"
        }
        Some(RequestObservationEndpoint::Responses) => {
            "/v1/responses requests must set stream=true"
        }
        _ => return Ok(()),
    };
    (body.get("stream").and_then(|value| value.as_bool()) == Some(true))
        .then_some(())
        .ok_or(stream_error)
}

fn input_usage_expected(
    endpoint: Option<RequestObservationEndpoint>,
    body_bytes: &[u8],
    force_chat_completions_include_usage: bool,
) -> bool {
    match endpoint {
        Some(RequestObservationEndpoint::Responses) => true,
        Some(RequestObservationEndpoint::ChatCompletions) => {
            force_chat_completions_include_usage
                || serde_json::from_slice::<serde_json::Value>(body_bytes)
                    .ok()
                    .and_then(|body| body.get("stream_options")?.get("include_usage")?.as_bool())
                    == Some(true)
        }
        Some(RequestObservationEndpoint::Embeddings | RequestObservationEndpoint::Decisions)
        | None => false,
    }
}

fn prepare_chat_completions_usage_rewrite(
    body_bytes: &[u8],
) -> Result<Option<serde_json::Value>, &'static str> {
    let body = serde_json::from_slice::<serde_json::Value>(body_bytes)
        .map_err(|_| "request body must be valid JSON")?;
    let object = body
        .as_object()
        .ok_or("request body must be a JSON object")?;
    let Some(stream_options) = object.get("stream_options") else {
        return Ok(Some(body));
    };
    let stream_options = stream_options
        .as_object()
        .ok_or("stream_options must be a JSON object")?;
    match stream_options.get("include_usage") {
        Some(serde_json::Value::Bool(true)) => Ok(None),
        Some(serde_json::Value::Bool(false)) | None => Ok(Some(body)),
        Some(_) => Err("stream_options.include_usage must be a boolean"),
    }
}

fn apply_chat_completions_usage_rewrite(mut body: serde_json::Value) -> Vec<u8> {
    let object = body
        .as_object_mut()
        .expect("prepared request body should be a JSON object");
    let stream_options = object
        .entry("stream_options")
        .or_insert_with(|| serde_json::json!({}))
        .as_object_mut()
        .expect("prepared stream_options should be a JSON object");
    stream_options.insert("include_usage".to_string(), serde_json::Value::Bool(true));
    serde_json::to_vec(&body).expect("parsed request JSON should serialize")
}

pub(super) fn is_health_request_path(path_and_query: &str) -> bool {
    path_and_query.split('?').next() == Some("/health")
}

pub(super) fn health_probe_path_and_query(
    health_paths: &UpstreamHealthPaths,
    path_and_query: &str,
) -> String {
    let probe_path = health_paths.probe_path();
    match path_and_query.split_once('?') {
        Some((_, query)) => format!("{probe_path}?{query}"),
        None => probe_path.to_string(),
    }
}

fn request_observation_endpoint(
    method: &Method,
    path_and_query: &str,
) -> Option<RequestObservationEndpoint> {
    if method != Method::POST {
        return None;
    }
    match path_and_query.split('?').next() {
        Some("/v1/chat/completions") => Some(RequestObservationEndpoint::ChatCompletions),
        Some("/v1/responses") => Some(RequestObservationEndpoint::Responses),
        Some("/v1/embeddings") => Some(RequestObservationEndpoint::Embeddings),
        Some("/v1/decisions" | "/v1/systemone") => Some(RequestObservationEndpoint::Decisions),
        _ => None,
    }
}

pub(super) trait ResponseBodyEventSink {
    async fn send_body_event(&mut self, event: bytes::Bytes) -> Result<()>;
}

pub(super) fn request_body_buffer(
    request_headers: &HeaderMap,
    max_request_body_bytes: usize,
) -> Result<Vec<u8>> {
    Ok(Vec::with_capacity(
        request_body_capacity(request_headers, max_request_body_bytes)?.unwrap_or(0),
    ))
}

pub(super) fn request_body_capacity(
    request_headers: &HeaderMap,
    max_request_body_bytes: usize,
) -> Result<Option<usize>> {
    let Some(content_length) = request_headers
        .get(CONTENT_LENGTH)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.trim().parse::<usize>().ok())
    else {
        return Ok(None);
    };
    ensure!(
        content_length <= max_request_body_bytes,
        "request body too large"
    );
    // Preallocate for honest small Content-Length values, but cap speculative
    // allocation so a legal large body cannot reserve tens of MiB up front.
    let capacity = content_length.min(MAX_SPECULATIVE_REQUEST_BODY_PREALLOC_BYTES);
    Ok(Some(capacity))
}

pub(super) fn next_body_len(
    current: usize,
    chunk_len: usize,
    max_request_body_bytes: usize,
) -> Result<usize> {
    let next = current
        .checked_add(chunk_len)
        .context("request body length overflowed")?;
    ensure!(next <= max_request_body_bytes, "request body too large");
    Ok(next)
}

pub(super) fn extend_body_from_buf(body_bytes: &mut Vec<u8>, chunk: &mut impl Buf) {
    body_bytes.put(chunk);
}

/// The response head relayed for an engine response on the legacy path: the engine's headers
/// through the shared response filter, plus Pylon's retry signal when the engine refused
/// (`x-stargate-retryable`, `x-stargate-retry-reason`, `x-stargate-retry-after-ms`). Records the
/// failure metric for non-success statuses.
pub(super) fn build_response_headers(
    status: StatusCode,
    response_headers: &HeaderMap,
    retry: &PylonRetryConfig,
    upstream_backend: UpstreamBackend,
    metrics: Option<&PylonMetrics>,
    inference_server_id: &str,
) -> Result<HeaderMap> {
    let refusal = classify_upstream_response(
        status,
        response_headers,
        retry,
        upstream_backend,
        metrics,
        inference_server_id,
    );
    // The retry signal comes first and the engine's headers after it, the order released
    // Pylons send (the engine's headers are never internal, so no name is in both).
    let mut header_frame = HeaderMap::new();
    if let Some(refusal) = refusal {
        insert_retry_metadata(&mut header_frame, true, refusal.reason.as_str());
        if let Some(retry_after_ms) = refusal.retry_after_ms {
            header_frame.insert(
                HEADER_STARGATE_RETRY_AFTER_MS,
                HeaderValue::from_str(&retry_after_ms.to_string())
                    .expect("a decimal u64 is always a valid HTTP header value"),
            );
        }
    }
    // D-PXY-12 (SRD PXY-05, PXY-06): the shared response filter, Pylon's former loop.
    for (name, value) in &relay_response_headers(response_headers) {
        header_frame.append(name, value.clone());
    }
    Ok(header_frame)
}

// D-API-10 (SRD PXY-04, BKD-08), D-PXY-07 (SRD PXY-05): the relayed engine response on the pool
// path carries pool-link's refusal signal (with its scope) and the served-by request ID.
/// The response head relayed for an engine response on the pool path: as
/// [`build_response_headers`], but the retry signal is pool-link's
/// ([`Refusal::insert_signal_headers`], which adds `x-stargate-refusal-scope`) and the response
/// carries `x-request-id` when the request had one.
fn build_pool_link_response_headers(
    app: &TunnelServerApp,
    status: StatusCode,
    response_headers: &HeaderMap,
    request_id: Option<&str>,
) -> HeaderMap {
    let refusal = classify_upstream_response(
        status,
        response_headers,
        &app.retry,
        app.upstream_backend,
        app.metrics.as_deref(),
        &app.inference_server_id,
    );
    let mut header_frame = relay_response_headers(response_headers);
    if let Some(refusal) = refusal {
        refusal.insert_signal_headers(&mut header_frame);
    }
    insert_served_by_headers(
        &mut header_frame,
        &ServedBy {
            request_id,
            ..ServedBy::default()
        },
    );
    header_frame
}

// D-PXY-03 (SRD PXY-04, OVL-03): an engine refusal is classified before any output is relayed,
// so it is safe to retry on another instance. D-API-10 (SRD BKD-08): pool-link's
// `classify_engine_error` and `retry_after_millis` are Pylon's former
// `backend_error_retry_reason` and `retry_after_millis`, rule for rule.
/// Classifies an engine response head: a retryable refusal (with the engine's `Retry-After` when
/// [`PylonRetryConfig::propagate_retry_after`]), or `None`. Logs the classification and records
/// the failure metric for non-success statuses, as Pylon always has.
fn classify_upstream_response(
    status: StatusCode,
    response_headers: &HeaderMap,
    retry: &PylonRetryConfig,
    upstream_backend: UpstreamBackend,
    metrics: Option<&PylonMetrics>,
    inference_server_id: &str,
) -> Option<Refusal> {
    let reason = classify_engine_error(
        status,
        response_headers,
        &retry.retryable_upstream_status_codes,
        upstream_backend == UpstreamBackend::Dynamo,
    );
    let retryable = reason.is_some();
    let reason_label = match reason {
        Some(reason) => reason.as_str(),
        None if !status.is_success() => "upstream_nonretryable_status",
        None => "",
    };
    emit_at_info_or_debug!(
        upstream_response_logs_at_info(status, retryable),
        upstream.status = status.as_u16(),
        tunnel.retryable = retryable,
        tunnel.retry_reason = reason_label,
        "classified upstream response"
    );
    if !status.is_success() {
        record_failure_metric(
            metrics,
            inference_server_id,
            status,
            retryable,
            reason_label,
        );
    }
    reason.map(|reason| {
        let retry_after_ms = retry
            .propagate_retry_after
            .then(|| {
                dynamo_pool_link::refusal::retry_after_millis(response_headers, SystemTime::now())
            })
            .flatten();
        Refusal::new(status, reason).with_retry_after_ms(retry_after_ms)
    })
}

pub(super) fn queue_mismatch_response_headers(
    app: &TunnelServerApp,
    decision: &QueueAdmissionDecision,
) -> Result<HeaderMap> {
    let status = StatusCode::TOO_MANY_REQUESTS;
    record_failure_metric(
        app.metrics.as_deref(),
        &app.inference_server_id,
        status,
        true,
        RETRY_REASON_QUEUE_ESTIMATE_MISMATCH,
    );

    let mut headers = problem_response_headers(RETRY_REASON_QUEUE_ESTIMATE_MISMATCH);
    insert_retry_metadata(&mut headers, true, RETRY_REASON_QUEUE_ESTIMATE_MISMATCH);
    if let QueueAdmissionDecision::Rejected {
        retry_after_ms: Some(retry_after_ms),
        ..
    } = decision
    {
        headers.insert(
            HEADER_STARGATE_RETRY_AFTER_MS,
            HeaderValue::from_str(&retry_after_ms.to_string())
                .expect("a decimal u64 is always a valid HTTP header value"),
        );
    }
    Ok(headers)
}

/// Headers for a response Pylon generates itself. The error code tells
/// Stargate and its callers that the model server did not produce it.
pub(super) fn problem_response_headers(error_code: &'static str) -> HeaderMap {
    HeaderMap::from_iter([
        (
            CONTENT_TYPE,
            HeaderValue::from_static("application/problem+json"),
        ),
        (
            HeaderName::from_static(HEADER_STARGATE_ERROR_CODE),
            HeaderValue::from_static(error_code),
        ),
    ])
}

pub(super) fn local_connect_failure_headers(retryable: bool) -> HeaderMap {
    let mut headers = problem_response_headers(RETRY_REASON_LOCAL_CONNECT_FAILURE);
    insert_retry_metadata(&mut headers, retryable, RETRY_REASON_LOCAL_CONNECT_FAILURE);
    headers
}

pub(super) fn model_generation_unavailable_headers(app: &TunnelServerApp) -> HeaderMap {
    let status = StatusCode::SERVICE_UNAVAILABLE;
    record_failure_metric(
        app.metrics.as_deref(),
        &app.inference_server_id,
        status,
        true,
        RETRY_REASON_MODEL_GENERATION_UNAVAILABLE,
    );
    let mut headers = problem_response_headers(RETRY_REASON_MODEL_GENERATION_UNAVAILABLE);
    insert_retry_metadata(
        &mut headers,
        true,
        RETRY_REASON_MODEL_GENERATION_UNAVAILABLE,
    );
    headers
}

pub(super) fn record_local_connect_failure(
    app: &TunnelServerApp,
    error: &UpstreamRequestError,
    retryable: bool,
) -> StatusCode {
    tracing::warn!(
        inference_server_id = %app.inference_server_id,
        error = %error,
        retryable,
        "local upstream connection failed"
    );

    let status = StatusCode::SERVICE_UNAVAILABLE;
    record_failure_metric(
        app.metrics.as_deref(),
        &app.inference_server_id,
        status,
        retryable,
        RETRY_REASON_LOCAL_CONNECT_FAILURE,
    );

    status
}

fn insert_retry_metadata(headers: &mut HeaderMap, retryable: bool, reason: &'static str) {
    headers.insert(
        HEADER_STARGATE_RETRYABLE,
        HeaderValue::from_static(if retryable { "true" } else { "false" }),
    );
    headers.insert(
        HEADER_STARGATE_RETRY_REASON,
        HeaderValue::from_static(reason),
    );
}

fn record_failure_metric(
    metrics: Option<&PylonMetrics>,
    inference_server_id: &str,
    status: StatusCode,
    retryable: bool,
    reason: &str,
) {
    let Some(metrics) = metrics else { return };
    let counter = if retryable {
        metrics.retryable_responses_total(inference_server_id, reason, &status.as_u16().to_string())
    } else {
        metrics.nonretryable_failures_total(inference_server_id, reason)
    };
    counter.inc();
}

pub(super) fn problem_details_body(status: StatusCode, detail: impl Into<String>) -> String {
    serde_json::json!({
        "type": "about:blank",
        "title": status.canonical_reason().unwrap_or("Error"),
        "status": status.as_u16(),
        "detail": detail.into(),
    })
    .to_string()
}

pub(super) fn join_base_path(base: &str, path_and_query: &str) -> Result<url::Url> {
    let base = url::Url::parse(base).context("invalid upstream_http_base_url")?;
    if path_and_query.starts_with('/') {
        base.join(path_and_query)
    } else {
        base.join(&format!("/{path_and_query}"))
    }
    .context("join upstream path failed")
}

/// Pylon's per-name request filter, now pool-link's (D-PXY-12). Kept for the tests that pin
/// Pylon's rule.
#[cfg(test)]
pub(super) fn should_forward_header(name: &HeaderName) -> bool {
    dynamo_pool_link::headers::should_forward_request_header(name)
}

/// Pylon's per-name response filter, now pool-link's (D-PXY-12). Kept for the tests that pin
/// Pylon's rule.
#[cfg(test)]
pub(super) fn should_forward_response_header(name: &HeaderName) -> bool {
    dynamo_pool_link::headers::should_forward_response_header(name)
}

#[cfg(test)]
mod tests {
    use axum::Router;
    use axum::body::Body;
    use axum::response::Response as AxumResponse;
    use axum::routing::post;
    use stargate_proto::pb::InferenceServerStatus;
    use stargate_protocol::tunnel_contract::{
        HEADER_INPUT_TOKENS, HEADER_STARGATE_EXPECTED_QUEUE_MS, HEADER_STARGATE_UPSTREAM_RETRYABLE,
    };

    use crate::test_support::TestHttpServer;

    use super::*;

    #[test]
    fn classifies_sse_delivery_backpressure_as_downstream_failure() {
        assert!(matches!(
            relay_sse_error(UpstreamSseReadError::DeliveryBackpressure(
                SseReadTimeoutPhase::FirstOutput
            )),
            ResponseRelayError::Downstream(_)
        ));
        assert!(matches!(
            relay_sse_error(UpstreamSseReadError::Timeout(
                SseReadTimeoutPhase::FirstOutput
            )),
            ResponseRelayError::Upstream(_)
        ));
    }

    fn force_chat_usage(body: &[u8]) -> Result<(Vec<u8>, bool), &'static str> {
        match prepare_chat_completions_usage_rewrite(body)? {
            Some(body) => Ok((apply_chat_completions_usage_rewrite(body), true)),
            None => Ok((body.to_vec(), false)),
        }
    }

    #[test]
    fn chat_usage_rewrite_capacity_is_shared_across_app_clones() {
        let app = TunnelServerApp::new(
            "instance-a".to_string(),
            "http://127.0.0.1:1".to_string(),
            TunnelForwardingConfig::default(),
        );
        let capacity = app.chat_usage_rewrite_permits.available_permits();
        assert!(capacity > 0);

        let mut permits = (0..capacity)
            .map(|_| {
                app.chat_usage_rewrite_permits
                    .clone()
                    .try_acquire_owned()
                    .expect("configured rewrite capacity should be available")
            })
            .collect::<Vec<_>>();
        assert!(
            app.clone()
                .chat_usage_rewrite_permits
                .try_acquire_owned()
                .is_err(),
            "cloned tunnel apps must share one bounded rewrite capacity"
        );

        permits.pop();
        assert!(
            app.chat_usage_rewrite_permits
                .clone()
                .try_acquire_owned()
                .is_ok()
        );
    }

    #[tokio::test]
    async fn connection_nominated_headers_are_filtered_in_both_directions() {
        let server = TestHttpServer::spawn(Router::new().route(
            "/headers",
            post(|headers: HeaderMap| async move {
                assert!(!headers.contains_key("x-hop-one"));
                assert!(!headers.contains_key("x-hop-two"));
                assert!(!headers.contains_key("connection"));
                assert_eq!(headers["x-end-to-end"], "preserved");
                "ok"
            }),
        ))
        .await;
        let app = TunnelServerApp::new(
            "header-test".to_string(),
            server.as_str().to_string(),
            TunnelForwardingConfig::default(),
        );
        let mut headers = HeaderMap::new();
        for value in ["", " X-Hop-One, keep-alive", "x-HOP-two\t"] {
            headers.append("connection", HeaderValue::from_static(value));
        }
        headers.append("x-hop-one", HeaderValue::from_static("private-one"));
        headers.append("x-hop-one", HeaderValue::from_static("private-two"));
        headers.insert("x-hop-two", HeaderValue::from_static("private-three"));
        headers.insert("x-end-to-end", HeaderValue::from_static("preserved"));
        let response = send_upstream_request(
            &app,
            None,
            UpstreamRequestParts {
                method: Method::POST,
                path_and_query: "/headers",
                headers: &headers,
                body: Vec::new(),
                health_request: true,
                priority: None,
            },
        )
        .await
        .unwrap();
        assert_eq!(response.text().await.unwrap(), "ok");
        let forwarded = build_response_headers(
            StatusCode::OK,
            &headers,
            &app.retry,
            app.upstream_backend,
            None,
            "header-test",
        )
        .unwrap();
        assert_eq!(forwarded.len(), 1);
        assert_eq!(forwarded["x-end-to-end"], "preserved");
        server.shutdown().await;
    }

    #[test]
    fn backend_errors_before_output_are_marked_retryable() {
        use UpstreamBackend::{Dynamo, Passthrough};
        const DEFAULT: &[u16] = &[529, 503];
        const WITH_429: &[u16] = &[529, 503, 429];
        const WITHOUT_529: &[u16] = &[503];
        const EMPTY: &[u16] = &[];
        // (label, backend mode, retryable status list, status, content-length,
        // backend sends x-stargate-upstream-retryable (no effect), expected
        // retry reason)
        #[rustfmt::skip] // one case per line
        let cases = [
            ("overloaded", Dynamo, DEFAULT, 529, Some("120"), false, Some("upstream_overloaded")),
            ("passthrough_overloaded", Passthrough, DEFAULT, 529, Some("120"), false, Some("upstream_overloaded")),
            ("not_ready", Dynamo, DEFAULT, 503, Some("80"), false, Some("upstream_unavailable")),
            ("not_ready_with_header", Dynamo, DEFAULT, 503, Some("80"), true, Some("upstream_unavailable")),
            ("model_unregistered", Dynamo, DEFAULT, 404, Some("0"), false, Some("upstream_model_unregistered")),
            ("passthrough_empty_404", Passthrough, DEFAULT, 404, Some("0"), false, None),
            ("model_not_found", Dynamo, DEFAULT, 404, Some("63"), false, None),
            ("chunked_404", Dynamo, DEFAULT, 404, None, false, None),
            ("server_error", Dynamo, DEFAULT, 500, Some("90"), false, None),
            ("bad_gateway", Dynamo, DEFAULT, 502, Some("20"), false, None),
            ("gateway_timeout", Dynamo, DEFAULT, 504, Some("20"), false, None),
            ("rate_limited", Dynamo, DEFAULT, 429, Some("20"), false, None),
            ("rate_limited_with_header", Dynamo, DEFAULT, 429, Some("20"), true, None),
            ("bad_request", Dynamo, DEFAULT, 400, Some("20"), false, None),
            ("ok", Dynamo, DEFAULT, 200, Some("20"), false, None),
            ("listed_429", Dynamo, WITH_429, 429, Some("20"), false, Some("upstream_unavailable")),
            ("empty_list_overloaded", Dynamo, EMPTY, 529, Some("120"), false, None),
            ("empty_list_not_ready", Dynamo, EMPTY, 503, Some("80"), false, None),
            ("empty_list_model_unregistered", Dynamo, EMPTY, 404, Some("0"), false, Some("upstream_model_unregistered")),
            ("unlisted_529", Dynamo, WITHOUT_529, 529, Some("120"), false, None),
            ("listed_503_without_529", Dynamo, WITHOUT_529, 503, Some("80"), false, Some("upstream_unavailable")),
        ];
        for (label, upstream_backend, list, status, content_length, has_header, expected_reason) in
            cases
        {
            let mut upstream = HeaderMap::new();
            if let Some(content_length) = content_length {
                upstream.insert(CONTENT_LENGTH, HeaderValue::from_static(content_length));
            }
            if has_header {
                upstream.insert(
                    HEADER_STARGATE_UPSTREAM_RETRYABLE,
                    HeaderValue::from_static("true"),
                );
            }
            let retry = PylonRetryConfig {
                retryable_upstream_status_codes: list
                    .iter()
                    .map(|code| StatusCode::from_u16(*code).unwrap())
                    .collect(),
                ..PylonRetryConfig::default()
            };
            let metrics = PylonMetrics::new().expect("metrics should initialize");
            let forwarded = build_response_headers(
                StatusCode::from_u16(status).unwrap(),
                &upstream,
                &retry,
                upstream_backend,
                Some(&metrics),
                "inst-a",
            )
            .unwrap();
            let header = |name| forwarded.get(name).map(|value| value.to_str().unwrap());
            assert_eq!(
                header(HEADER_STARGATE_RETRY_REASON),
                expected_reason,
                "{label}"
            );
            assert_eq!(
                header(HEADER_STARGATE_RETRYABLE),
                expected_reason.map(|_| "true"),
                "{label}"
            );
            assert_eq!(header(HEADER_STARGATE_UPSTREAM_RETRYABLE), None, "{label}");
            let sample = match expected_reason {
                Some(reason) => format!(
                    r#"pylon_retryable_responses_total{{inference_server_id="inst-a",reason="{reason}",status="{status}"}} 1"#
                ),
                None if status >= 400 => r#"pylon_nonretryable_failures_total{inference_server_id="inst-a",reason="upstream_nonretryable_status"} 1"#.to_string(),
                None => continue,
            };
            let metrics = metrics.gather_text().expect("metrics should encode");
            assert!(metrics.contains(&sample), "{label}:\n{metrics}");
        }
    }

    #[tokio::test]
    async fn decision_routes_strip_caller_credentials_before_the_backend() {
        const CREDENTIALS: [&str; 4] = [
            "authorization",
            "x-api-key",
            "proxy-authorization",
            "cookie",
        ];
        let (captured_tx, captured_rx) = flume::unbounded();
        let capture = move |headers: HeaderMap| {
            let captured_tx = captured_tx.clone();
            async move {
                captured_tx.send(headers).unwrap();
                "ok"
            }
        };
        let server = TestHttpServer::spawn(
            Router::new()
                .route("/v1/decisions", post(capture.clone()))
                .route("/v1/systemone", post(capture.clone()))
                .route("/v1/chat/completions", post(capture)),
        )
        .await;
        let app = TunnelServerApp::new(
            "credential-test".to_string(),
            server.as_str().to_string(),
            TunnelForwardingConfig::default(),
        );
        let mut headers = HeaderMap::new();
        for name in CREDENTIALS {
            headers.insert(name, HeaderValue::from_static("caller-secret"));
        }
        headers.insert(
            "typesafe-danger-zone-images",
            HeaderValue::from_static("true"),
        );
        headers.insert("x-vendor-test", HeaderValue::from_static("v"));
        for path in [
            "/v1/decisions",
            "/v1/systemone",
            "/v1/decisions?mock_error=429",
            "/v1/chat/completions",
        ] {
            let response = send_upstream_request(
                &app,
                None,
                UpstreamRequestParts {
                    method: Method::POST,
                    path_and_query: path,
                    headers: &headers,
                    body: Vec::new(),
                    health_request: false,
                    priority: None,
                },
            )
            .await
            .unwrap();
            assert_eq!(response.text().await.unwrap(), "ok", "{path}");
            let forwarded = captured_rx.recv_async().await.unwrap();
            let decision_route = !path.starts_with("/v1/chat/");
            for name in CREDENTIALS {
                assert_eq!(
                    forwarded.contains_key(name),
                    !decision_route,
                    "{path}: {name} forwarding"
                );
            }
            assert_eq!(forwarded["typesafe-danger-zone-images"], "true", "{path}");
            assert_eq!(forwarded["x-vendor-test"], "v", "{path}");
        }
        server.shutdown().await;
    }

    #[tokio::test]
    async fn blocked_request_body_does_not_consume_chat_usage_rewrite_capacity() {
        let (mut app, _observations) = observed_app("http://127.0.0.1:0");
        app.force_chat_completions_include_usage = true;
        let capacity = app.chat_usage_rewrite_permits.available_permits();
        let gate = TestGate {
            entered: Arc::new(tokio::sync::Notify::new()),
            release: Arc::new(tokio::sync::Notify::new()),
        };
        let read_entered = gate.entered.clone();
        let request_app = app.clone();
        let request_task = tokio::spawn(async move {
            let mut transport = TestTransport {
                request_body: br#"{"messages":[],"stream":true}"#.to_vec(),
                request_body_gate: Some(gate),
                ..TestTransport::default()
            };
            forward_tunnel_request(
                &request_app,
                observed_request("/v1/chat/completions"),
                &mut transport,
            )
            .await
        });

        read_entered.notified().await;
        assert_eq!(
            app.chat_usage_rewrite_permits.available_permits(),
            capacity,
            "request-body I/O must not occupy bounded rewrite workers"
        );

        request_task.abort();
        assert!(
            request_task
                .await
                .expect_err("blocked request task should be cancelled")
                .is_cancelled()
        );
    }

    #[tokio::test]
    async fn drain_counters_count_forwarded_requests_but_not_health_probes() {
        use crate::drain::DrainSummary;

        let (app, _observations) = observed_app("http://127.0.0.1:0");
        let counters = app.runtime_state.drain_counters();
        let before = counters.snapshot();
        let since_before = |counters: &crate::drain::DrainCounters| {
            DrainSummary::between(before, counters.snapshot(), Duration::ZERO, Duration::ZERO)
        };

        let health = TunnelRequestParts {
            method: Method::GET,
            path_and_query: "/health".to_string(),
            headers: HeaderMap::new(),
        };
        let _ = forward_tunnel_request(&app, health, &mut TestTransport::default()).await;
        let after_health = since_before(&counters);
        assert_eq!(
            (after_health.accepted, after_health.completed),
            (0, 0),
            "a health probe is not counted"
        );

        let gate = TestGate {
            entered: Arc::new(tokio::sync::Notify::new()),
            release: Arc::new(tokio::sync::Notify::new()),
        };
        let read_entered = gate.entered.clone();
        let release = gate.release.clone();
        let request_app = app.clone();
        let request_task = tokio::spawn(async move {
            let mut transport = TestTransport {
                request_body: br#"{"messages":[],"stream":true}"#.to_vec(),
                request_body_gate: Some(gate),
                ..TestTransport::default()
            };
            forward_tunnel_request(
                &request_app,
                observed_request("/v1/chat/completions"),
                &mut transport,
            )
            .await
        });

        read_entered.notified().await;
        assert_eq!(
            counters.snapshot().in_flight(),
            1,
            "a request counts while it runs"
        );

        release.notify_one();
        let _ = request_task.await.expect("request task should finish");
        let after_request = since_before(&counters);
        assert_eq!(
            (
                after_request.accepted,
                after_request.completed,
                after_request.cut_off
            ),
            (1, 1, 0)
        );
    }

    #[tokio::test]
    async fn saturated_chat_usage_rewrite_capacity_rejects_without_waiting() {
        let (mut app, _observations) = observed_app("http://127.0.0.1:0");
        app.force_chat_completions_include_usage = true;
        let metrics = Arc::new(PylonMetrics::new().expect("metrics should initialize"));
        app.metrics = Some(Arc::clone(&metrics));
        let capacity = app.chat_usage_rewrite_permits.available_permits();
        let _permits = (0..capacity)
            .map(|_| {
                app.chat_usage_rewrite_permits
                    .clone()
                    .try_acquire_owned()
                    .expect("configured rewrite capacity should be available")
            })
            .collect::<Vec<_>>();
        let mut transport = TestTransport {
            request_body: br#"{"messages":[],"stream":true}"#.to_vec(),
            ..TestTransport::default()
        };

        tokio::time::timeout(
            Duration::from_secs(1),
            forward_tunnel_request(
                &app,
                observed_request("/v1/chat/completions"),
                &mut transport,
            ),
        )
        .await
        .expect("rewrite saturation should not queue the buffered request")
        .expect("rewrite saturation should return a problem response");

        assert_eq!(transport.response_heads, [StatusCode::SERVICE_UNAVAILABLE]);
        let headers = &transport.response_headers[0];
        assert_eq!(
            headers
                .get(HEADER_STARGATE_RETRYABLE)
                .and_then(|value| value.to_str().ok()),
            Some("true")
        );
        assert_eq!(
            headers
                .get(HEADER_STARGATE_RETRY_REASON)
                .and_then(|value| value.to_str().ok()),
            Some(RETRY_REASON_CHAT_USAGE_REWRITE_SATURATED)
        );
        assert!(
            metrics
                .gather_text()
                .expect("metrics should encode")
                .contains(
                    r#"pylon_retryable_responses_total{inference_server_id="test-pylon",reason="chat_usage_rewrite_saturated",status="503"} 1"#,
                )
        );
    }

    #[tokio::test]
    async fn queue_rejection_precedes_chat_usage_rewrite_capacity() {
        let (mut app, _observations) = observed_app("http://127.0.0.1:0");
        app.force_chat_completions_include_usage = true;
        app.queue_mismatch_retry = PylonQueueMismatchRetryConfig::strict();
        app.runtime_state.update_model_throughput("model-a", 100.0);
        let _queued_request = app.runtime_state.track_request(&RequiredTunnelHeaders {
            request_id: "req-already-queued".to_string(),
            routing_key: None,
            model_id: "model-a".to_string(),
            priority: None,
            input_tokens: 100,
            accepted_at: Instant::now(),
        });
        let capacity = app.chat_usage_rewrite_permits.available_permits();
        let _permits = (0..capacity)
            .map(|_| {
                app.chat_usage_rewrite_permits
                    .clone()
                    .try_acquire_owned()
                    .expect("configured rewrite capacity should be available")
            })
            .collect::<Vec<_>>();
        let mut request = observed_request("/v1/chat/completions");
        request.headers.insert(
            HEADER_STARGATE_EXPECTED_QUEUE_MS,
            HeaderValue::from_static("0"),
        );
        let mut transport = TestTransport {
            request_body: br#"{"messages":[],"stream":true}"#.to_vec(),
            ..TestTransport::default()
        };

        forward_tunnel_request(&app, request, &mut transport)
            .await
            .expect("queue mismatch should return a problem response");

        assert_eq!(transport.response_heads, [StatusCode::TOO_MANY_REQUESTS]);
        assert_eq!(
            transport.response_headers[0]
                .get(HEADER_STARGATE_RETRY_REASON)
                .and_then(|value| value.to_str().ok()),
            Some(RETRY_REASON_QUEUE_ESTIMATE_MISMATCH)
        );
    }

    #[tokio::test]
    async fn already_enabled_chat_usage_bypasses_rewrite_capacity() {
        let upstream = TestHttpServer::spawn(Router::new().route(
            "/v1/chat/completions",
            post(|| async {
                AxumResponse::builder()
                    .header(CONTENT_TYPE, "text/event-stream")
                    .body(Body::from("data: [DONE]\n\n"))
                    .expect("test response should build")
            }),
        ))
        .await;
        let (mut app, _observations) = observed_app(upstream.as_str());
        app.force_chat_completions_include_usage = true;
        let capacity = app.chat_usage_rewrite_permits.available_permits();
        let _permits = (0..capacity)
            .map(|_| {
                app.chat_usage_rewrite_permits
                    .clone()
                    .try_acquire_owned()
                    .expect("configured rewrite capacity should be available")
            })
            .collect::<Vec<_>>();
        let mut transport = TestTransport {
            request_body:
                br#"{"messages":[],"stream":true,"stream_options":{"include_usage":true}}"#.to_vec(),
            ..TestTransport::default()
        };

        forward_tunnel_request(
            &app,
            observed_request("/v1/chat/completions"),
            &mut transport,
        )
        .await
        .expect("compliant request should bypass saturated rewrite capacity");

        assert_eq!(transport.response_heads, [StatusCode::OK]);
    }

    #[test]
    fn forced_chat_usage_inserts_stream_options_and_preserves_siblings() {
        let (body, mutated) = force_chat_usage(
            br#"{"stream":true,"model":"m","stream_options":{"include_usage":false,"x":7}}"#,
        )
        .expect("object stream options should be mutable");
        let body: serde_json::Value =
            serde_json::from_slice(&body).expect("mutated body should remain JSON");

        assert!(mutated);
        assert_eq!(body["model"], "m");
        assert_eq!(body["stream_options"]["include_usage"], true);
        assert_eq!(body["stream_options"]["x"], 7);

        let (inserted, mutated) =
            force_chat_usage(br#"{"stream":true,"model":"m"}"#).expect("options should insert");
        let inserted: serde_json::Value =
            serde_json::from_slice(&inserted).expect("mutated body should remain JSON");
        assert!(mutated);
        assert_eq!(inserted["stream_options"]["include_usage"], true);
    }

    #[test]
    fn input_usage_expectation_matches_endpoint_and_request_options() {
        assert!(input_usage_expected(
            Some(RequestObservationEndpoint::ChatCompletions),
            br#"{"stream_options":{"include_usage":true}}"#,
            false,
        ));
        assert!(input_usage_expected(
            Some(RequestObservationEndpoint::ChatCompletions),
            br#"{"stream":true}"#,
            true,
        ));
        assert!(!input_usage_expected(
            Some(RequestObservationEndpoint::ChatCompletions),
            br#"{"stream_options":{"include_usage":false}}"#,
            false,
        ));
        assert!(input_usage_expected(
            Some(RequestObservationEndpoint::Responses),
            br#"{"stream":true}"#,
            false,
        ));
        assert!(!input_usage_expected(
            Some(RequestObservationEndpoint::Embeddings),
            b"{}",
            true,
        ));
    }

    #[test]
    fn forced_chat_usage_rejects_invalid_stream_options() {
        assert_eq!(
            force_chat_usage(br#"{"stream":true,"stream_options":false}"#),
            Err("stream_options must be a JSON object")
        );
        assert_eq!(
            force_chat_usage(br#"{"stream":true,"stream_options":{"include_usage":"yes"}}"#),
            Err("stream_options.include_usage must be a boolean")
        );
        assert_eq!(
            force_chat_usage(br#"{"stream":true,"stream_options":{"include_usage":1}}"#),
            Err("stream_options.include_usage must be a boolean")
        );
    }

    #[test]
    fn already_enabled_chat_usage_preserves_original_bytes() {
        let body = br#"{ "stream": true, "stream_options": { "include_usage": true } }"#.to_vec();
        assert_eq!(force_chat_usage(&body), Ok((body, false)));
    }

    #[tokio::test]
    async fn forced_chat_usage_rewrites_body_without_forwarding_stale_content_length() {
        let (captured_tx, captured_rx) = flume::bounded(1);
        let upstream = TestHttpServer::spawn(Router::new().route(
            "/v1/chat/completions",
            post(move |request: axum::extract::Request| {
                let captured_tx = captured_tx.clone();
                async move {
                    let content_length = request
                        .headers()
                        .get(CONTENT_LENGTH)
                        .and_then(|value| value.to_str().ok())
                        .and_then(|value| value.parse::<usize>().ok());
                    let body = axum::body::to_bytes(request.into_body(), 1024 * 1024)
                        .await
                        .expect("forwarded request body should be bounded");
                    captured_tx
                        .send_async((content_length, body))
                        .await
                        .expect("test capture receiver should remain open");
                    AxumResponse::builder()
                        .header(CONTENT_TYPE, "text/event-stream")
                        .body(Body::from("data: [DONE]\n\n"))
                        .expect("test response should build")
                }
            }),
        ))
        .await;
        let (mut app, _observations) = observed_app(upstream.as_str());
        app.force_chat_completions_include_usage = true;
        let original_body = br#"{"messages":[],"stream":true}"#;
        let mut request = observed_request("/v1/chat/completions");
        request.headers.insert(
            CONTENT_LENGTH,
            original_body
                .len()
                .to_string()
                .parse()
                .expect("content length should parse"),
        );
        let mut transport = TestTransport {
            request_body: original_body.to_vec(),
            ..TestTransport::default()
        };

        forward_tunnel_request(&app, request, &mut transport)
            .await
            .expect("mutated request should forward");
        let (forwarded_length, forwarded_body) = captured_rx
            .recv_async()
            .await
            .expect("upstream should capture the request");
        let forwarded_json: serde_json::Value =
            serde_json::from_slice(&forwarded_body).expect("forwarded request should remain JSON");

        assert_eq!(forwarded_json["stream_options"]["include_usage"], true);
        assert_ne!(forwarded_length, Some(original_body.len()));
        if let Some(forwarded_length) = forwarded_length {
            assert_eq!(forwarded_length, forwarded_body.len());
        }
        assert_eq!(transport.response_heads, [StatusCode::OK]);
    }

    #[tokio::test]
    async fn forced_chat_usage_invalid_stream_options_returns_bad_request() {
        let (mut app, _observations) = observed_app("http://127.0.0.1:0");
        app.force_chat_completions_include_usage = true;
        for request_body in [
            br#"{"messages":[],"stream":true,"stream_options":false}"#.as_slice(),
            br#"{"messages":[],"stream":true,"stream_options":{"include_usage":"yes"}}"#.as_slice(),
        ] {
            let mut transport = TestTransport {
                request_body: request_body.to_vec(),
                ..TestTransport::default()
            };

            forward_tunnel_request(
                &app,
                observed_request("/v1/chat/completions"),
                &mut transport,
            )
            .await
            .expect("invalid stream options should return a problem response");

            assert_eq!(transport.response_heads, [StatusCode::BAD_REQUEST]);
        }
    }

    #[derive(Clone)]
    struct TestGate {
        entered: Arc<tokio::sync::Notify>,
        release: Arc<tokio::sync::Notify>,
    }

    #[derive(Default)]
    struct TestTransport {
        request_body: Vec<u8>,
        response_heads: Vec<StatusCode>,
        response_headers: Vec<HeaderMap>,
        response_events: Vec<bytes::Bytes>,
        request_body_gate: Option<TestGate>,
        response_head_gate: Option<TestGate>,
        fail_finish: bool,
    }

    impl ResponseBodyEventSink for TestTransport {
        async fn send_body_event(&mut self, event: bytes::Bytes) -> Result<()> {
            self.response_events.push(event);
            Ok(())
        }
    }

    impl TunnelRequestTransport for TestTransport {
        async fn read_request_body(
            &mut self,
            _request_headers: &HeaderMap,
            _max_request_body_bytes: usize,
        ) -> Result<Vec<u8>> {
            if let Some(gate) = &self.request_body_gate {
                gate.entered.notify_one();
                gate.release.notified().await;
            }
            Ok(self.request_body.clone())
        }

        async fn send_response_head(
            &mut self,
            status: StatusCode,
            headers: HeaderMap,
        ) -> Result<()> {
            self.response_heads.push(status);
            self.response_headers.push(headers);
            if let Some(gate) = &self.response_head_gate {
                gate.entered.notify_one();
                gate.release.notified().await;
            }
            Ok(())
        }

        async fn finish_response(&mut self) -> Result<()> {
            if self.fail_finish {
                return Err(anyhow!("client stopped before response completion"));
            }
            Ok(())
        }

        fn response_stopped(&self) -> impl Future<Output = ()> + Send + 'static {
            std::future::pending()
        }
    }

    fn observed_app(
        upstream_http_base_url: impl Into<String>,
    ) -> (
        TunnelServerApp,
        flume::Receiver<crate::RequestObservationEvent>,
    ) {
        let (runtime_state, observations) = PylonRuntimeState::observed(
            InferenceServerStatus::Unknown,
            &["model-a".to_string()],
            16,
            None,
        );
        let app = TunnelServerApp::new(
            "test-pylon".to_string(),
            upstream_http_base_url.into(),
            TunnelForwardingConfig {
                runtime_state,
                ..TunnelForwardingConfig::default()
            },
        );
        (app, observations)
    }

    fn observed_request(path: &str) -> TunnelRequestParts {
        let mut headers = HeaderMap::new();
        headers.insert(HEADER_REQUEST_ID, "req-observed".parse().unwrap());
        headers.insert(HEADER_MODEL, "model-a".parse().unwrap());
        headers.insert(HEADER_INPUT_TOKENS, "12".parse().unwrap());
        headers.insert(CONTENT_TYPE, "application/json".parse().unwrap());
        TunnelRequestParts {
            method: Method::POST,
            path_and_query: path.to_string(),
            headers,
        }
    }

    fn observed_states(
        observations: &flume::Receiver<crate::RequestObservationEvent>,
    ) -> Vec<crate::RequestObservationState> {
        observations
            .try_iter()
            .map(|event| event.into_observation().state)
            .collect()
    }

    async fn run_observed_sse(
        path: &'static str,
        request_body: &'static [u8],
        status: StatusCode,
        response_body: impl Into<String>,
    ) -> (
        anyhow::Result<()>,
        TestTransport,
        Vec<crate::RequestObservationEvent>,
    ) {
        run_observed_response(
            path,
            request_body,
            status,
            Some("text/event-stream"),
            response_body,
        )
        .await
    }

    async fn run_observed_response(
        path: &'static str,
        request_body: &'static [u8],
        status: StatusCode,
        response_content_type: Option<&'static str>,
        response_body: impl Into<String>,
    ) -> (
        anyhow::Result<()>,
        TestTransport,
        Vec<crate::RequestObservationEvent>,
    ) {
        let response_body = response_body.into();
        let upstream = TestHttpServer::spawn(Router::new().route(
            path,
            post(move || {
                let response_body = response_body.clone();
                async move {
                    let mut response = AxumResponse::builder().status(status);
                    if let Some(content_type) = response_content_type {
                        response = response.header(CONTENT_TYPE, content_type);
                    }
                    response.body(Body::from(response_body)).unwrap()
                }
            }),
        ))
        .await;
        let (app, observations) = observed_app(upstream.as_str());
        let mut transport = TestTransport {
            request_body: request_body.to_vec(),
            ..TestTransport::default()
        };
        let result = forward_tunnel_request(&app, observed_request(path), &mut transport).await;
        let observations = observations.try_iter().collect();
        (result, transport, observations)
    }

    #[test]
    fn sse_content_type_requires_an_exact_case_insensitive_media_type() {
        for (value, expected) in [
            ("text/event-stream", true),
            ("Text/Event-Stream; charset=utf-8", true),
            (" text/event-stream ; charset=utf-8", true),
            ("text/event-streamfoo", false),
            ("application/json", false),
        ] {
            let mut headers = HeaderMap::new();
            headers.insert(CONTENT_TYPE, value.parse().unwrap());
            assert_eq!(is_sse_content_type(&headers), expected, "{value}");
        }
        assert!(!is_sse_content_type(&HeaderMap::new()));
    }

    #[test]
    fn operational_log_levels_reserve_info_for_rejections_and_failures() {
        for decision in [
            QueueAdmissionDecision::Accepted {
                expected_ms: 1,
                actual_ms: 1,
                threshold_ms: 1,
            },
            QueueAdmissionDecision::MissingEstimate,
            QueueAdmissionDecision::UnknownLocalEstimate { expected_ms: 1 },
            QueueAdmissionDecision::UnmeasuredRate {
                expected_ms: 1,
                actual_ms: 2,
            },
            QueueAdmissionDecision::Disabled,
        ] {
            assert!(!queue_decision_logs_at_info(&decision));
        }
        assert!(queue_decision_logs_at_info(
            &QueueAdmissionDecision::Rejected {
                expected_ms: 1,
                actual_ms: 2,
                threshold_ms: 1,
                retry_after_ms: None,
            }
        ));

        assert!(!upstream_response_logs_at_info(StatusCode::OK, false));
        assert!(upstream_response_logs_at_info(
            StatusCode::TOO_MANY_REQUESTS,
            true
        ));
        assert!(upstream_response_logs_at_info(
            StatusCode::INTERNAL_SERVER_ERROR,
            false
        ));
    }

    #[tokio::test]
    async fn request_build_failure_is_not_backend_submitted() {
        let (app, observations) = observed_app("not a valid upstream URL");
        let mut transport = TestTransport {
            request_body: br#"{"messages":[],"stream":true}"#.to_vec(),
            ..TestTransport::default()
        };

        let error = forward_tunnel_request(
            &app,
            observed_request("/v1/chat/completions"),
            &mut transport,
        )
        .await
        .expect_err("invalid upstream URL should fail request construction");

        assert!(
            error
                .to_string()
                .contains("failed to build upstream request")
        );
        assert_eq!(
            observed_states(&observations),
            [
                crate::RequestObservationState::UpstreamConnecting,
                crate::RequestObservationState::Failed,
            ]
        );
    }

    #[tokio::test]
    async fn execute_failure_terminates_an_already_submitted_request() {
        let (app, observations) = observed_app("http://127.0.0.1:0");
        let mut transport = TestTransport {
            request_body: br#"{"messages":[],"stream":true}"#.to_vec(),
            ..TestTransport::default()
        };

        forward_tunnel_request(
            &app,
            observed_request("/v1/chat/completions"),
            &mut transport,
        )
        .await
        .expect("local connect failure should return the problem response");

        assert_eq!(transport.response_heads, [StatusCode::SERVICE_UNAVAILABLE]);
        assert_eq!(
            observed_states(&observations),
            [
                crate::RequestObservationState::UpstreamConnecting,
                crate::RequestObservationState::InputProcessing,
                crate::RequestObservationState::Failed,
            ]
        );
    }

    #[tokio::test(start_paused = true)]
    async fn first_output_timeout_runs_while_downstream_response_head_is_stalled() {
        let upstream = TestHttpServer::spawn(Router::new().route(
            "/v1/chat/completions",
            post(|| async {
                let body = Body::from_stream(futures::stream::pending::<
                    std::result::Result<bytes::Bytes, std::convert::Infallible>,
                >());
                AxumResponse::builder()
                    .header(CONTENT_TYPE, "text/event-stream")
                    .body(body)
                    .unwrap()
            }),
        ))
        .await;
        let (mut app, observations) = observed_app(upstream.as_str());
        app.first_output_timeout = Duration::from_secs(1);
        let entered = Arc::new(tokio::sync::Notify::new());
        let release = Arc::new(tokio::sync::Notify::new());
        let gate = TestGate {
            entered: Arc::clone(&entered),
            release: Arc::clone(&release),
        };
        let mut transport = TestTransport {
            request_body: br#"{"messages":[],"stream":true}"#.to_vec(),
            response_head_gate: Some(gate),
            ..TestTransport::default()
        };

        let (completed_tx, completed_rx) = tokio::sync::oneshot::channel();
        let forward = tokio::spawn(async move {
            let result = forward_tunnel_request(
                &app,
                observed_request("/v1/chat/completions"),
                &mut transport,
            )
            .await;
            let _ = completed_tx.send(());
            (result, transport)
        });
        entered.notified().await;
        tokio::time::advance(Duration::from_millis(1001)).await;
        release.notify_one();

        tokio::time::timeout(Duration::from_millis(100), completed_rx)
            .await
            .expect("forwarding should complete promptly after releasing the response header")
            .expect("forwarding task should report completion");
        let (result, transport) = forward.await.expect("forwarding task should not panic");

        assert!(
            result
                .expect_err("missing first output should fail the upstream relay")
                .to_string()
                .contains("timed out waiting for first output event")
        );
        assert_eq!(transport.response_heads, [StatusCode::OK]);
        assert_eq!(
            observations
                .try_iter()
                .last()
                .expect("terminal observation should be emitted")
                .observation()
                .state,
            crate::RequestObservationState::Failed
        );
    }

    // D-SG-05 (SRD ING-10): a response the peer did not take ends the request's accounting once, as
    // Cancelled, so the pool proxy's capacity is released.
    #[tokio::test]
    async fn downstream_finish_failure_overrides_forwarded_success_terminal_once() {
        let upstream = TestHttpServer::spawn(Router::new().route(
            "/v1/chat/completions",
            post(|| async {
                AxumResponse::builder()
                    .header(CONTENT_TYPE, "text/event-stream")
                    .body(Body::from("data: [DONE]\n\n"))
                    .unwrap()
            }),
        ))
        .await;
        let (app, observations) = observed_app(upstream.as_str());
        let mut transport = TestTransport {
            request_body: br#"{"messages":[],"stream":true}"#.to_vec(),
            fail_finish: true,
            ..TestTransport::default()
        };

        let error = forward_tunnel_request(
            &app,
            observed_request("/v1/chat/completions"),
            &mut transport,
        )
        .await
        .expect_err("downstream finish should fail");

        assert!(
            error
                .to_string()
                .contains("client stopped before response completion")
        );
        assert_eq!(
            transport.response_events,
            [bytes::Bytes::from_static(b"data: [DONE]\n\n")]
        );
        let states = observed_states(&observations);
        assert_eq!(
            states,
            [
                crate::RequestObservationState::UpstreamConnecting,
                crate::RequestObservationState::InputProcessing,
                crate::RequestObservationState::InputProcessing,
                crate::RequestObservationState::Cancelled,
            ]
        );
        assert_eq!(
            states
                .iter()
                .filter(|state| matches!(
                    state,
                    crate::RequestObservationState::Complete
                        | crate::RequestObservationState::Failed
                        | crate::RequestObservationState::Cancelled
                ))
                .count(),
            1
        );
    }

    #[tokio::test]
    async fn explicit_success_terminal_completes_zero_output_after_applying_usage() {
        let raw = "data: {\"type\":\"response.completed\",\"response\":{\"usage\":{\"input_tokens\":5,\"output_tokens\":2}}}\n\n";
        let (result, transport, observations) = run_observed_sse(
            "/v1/responses",
            br#"{"input":"hello","stream":true}"#,
            StatusCode::OK,
            raw,
        )
        .await;
        result.expect("explicit terminal should complete the SSE response");

        assert_eq!(
            transport.response_events,
            [bytes::Bytes::from_static(raw.as_bytes())]
        );
        let terminal = observations
            .last()
            .expect("terminal observation should be emitted")
            .observation();
        assert_eq!(terminal.state, crate::RequestObservationState::Complete);
        assert_eq!(terminal.output_messages, 0);
        assert_eq!(terminal.input_tokens, 5);
        assert_eq!(terminal.output_tokens, 2);
        assert!(terminal.output_tokens_explicit);
        assert_eq!(terminal.time_to_first_output, None);
        assert_eq!(terminal.time_to_first_token, None);
    }

    #[tokio::test]
    async fn whitespace_text_records_first_token_and_bootstrap_estimate() {
        let raw = "data: {\"object\":\"chat.completion.chunk\",\"choices\":[{\"delta\":{\"content\":\" \"}}]}\n\ndata: [DONE]\n\n";
        let (result, _, observations) = run_observed_sse(
            "/v1/chat/completions",
            br#"{"messages":[],"stream":true}"#,
            StatusCode::OK,
            raw,
        )
        .await;
        result.expect("explicit terminal should complete the whitespace SSE response");

        let terminal = observations
            .last()
            .expect("terminal observation should be emitted")
            .observation();
        assert_eq!(terminal.state, crate::RequestObservationState::Complete);
        assert!(terminal.time_to_first_output.is_some());
        assert!(terminal.time_to_first_token.is_some());
        assert_eq!(terminal.output_tokens, 1);
    }

    #[tokio::test]
    async fn exact_usage_corrects_prior_stream_estimates() {
        let raw = concat!(
            "data: {\"object\":\"chat.completion.chunk\",\"choices\":[{\"delta\":{\"content\":\"one two three four five\"}}]}\n\n",
            "data: {\"object\":\"chat.completion.chunk\",\"choices\":[],\"usage\":{\"completion_tokens\":3}}\n\n",
            "data: [DONE]\n\n",
        );
        let (result, _, observations) = run_observed_sse(
            "/v1/chat/completions",
            br#"{"messages":[],"stream":true}"#,
            StatusCode::OK,
            raw,
        )
        .await;
        result.expect("exact usage should complete the SSE response");

        let terminal = observations.last().unwrap().observation();
        assert_eq!(terminal.state, crate::RequestObservationState::Complete);
        assert_eq!(terminal.output_tokens, 3);
        assert!(terminal.output_tokens_explicit);
    }

    #[tokio::test]
    async fn failed_responses_terminals_override_generated_output() {
        for (event_type, request_id_suffix) in [
            ("response.failed", "failed"),
            ("response.incomplete", "incomplete"),
            ("error", "error"),
        ] {
            let body = format!(
                "data: {{\"type\":\"response.output_text.delta\",\"delta\":\"x\"}}\n\ndata: {{\"type\":\"{event_type}\"}}\n\n"
            );
            let (result, _, observations) = run_observed_sse(
                "/v1/responses",
                br#"{"input":"hello","stream":true}"#,
                StatusCode::OK,
                body,
            )
            .await;
            result.expect("explicit failure terminal should complete the SSE response");
            let terminal = observations.last().unwrap().observation();
            assert_eq!(
                terminal.state,
                crate::RequestObservationState::Failed,
                "unexpected outcome for {request_id_suffix}"
            );
            assert_eq!(terminal.output_messages, 1);
        }
    }

    #[tokio::test]
    async fn non_success_http_status_overrides_done_terminal() {
        let (result, _, observations) = run_observed_sse(
            "/v1/chat/completions",
            br#"{"messages":[],"stream":true}"#,
            StatusCode::INTERNAL_SERVER_ERROR,
            "data: [DONE]\n\n",
        )
        .await;
        result.expect("explicit terminal should complete the non-success response");

        assert_eq!(
            observations.last().unwrap().observation().state,
            crate::RequestObservationState::Failed
        );
    }

    #[tokio::test]
    async fn clean_eof_completes_only_after_generated_output() {
        let (output_result, _, output_observations) = run_observed_sse(
            "/v1/chat/completions",
            br#"{"messages":[],"stream":true}"#,
            StatusCode::OK,
            "data: {\"object\":\"chat.completion.chunk\",\"choices\":[{\"delta\":{\"content\":\"x\"}}]}\n\n",
        )
        .await;
        output_result.expect("clean EOF after generated output should complete");
        assert_eq!(
            output_observations.last().unwrap().observation().state,
            crate::RequestObservationState::Complete
        );

        let (metadata_result, _, metadata_observations) = run_observed_sse(
            "/v1/chat/completions",
            br#"{"messages":[],"stream":true}"#,
            StatusCode::OK,
            "data: {\"object\":\"chat.completion.chunk\",\"choices\":[{\"delta\":{\"role\":\"assistant\"}}]}\n\n",
        )
        .await;
        assert!(
            metadata_result
                .expect_err("truncated metadata stream should fail")
                .to_string()
                .contains("ended before generated output or a terminal event")
        );
        assert_eq!(
            metadata_observations.last().unwrap().observation().state,
            crate::RequestObservationState::Failed
        );
    }

    #[tokio::test]
    async fn pylon_generated_errors_carry_the_router_error_code() {
        let error_code = |transport: &TestTransport| {
            transport.response_headers[0]
                .get(HEADER_STARGATE_ERROR_CODE)
                .map(|value| value.to_str().unwrap().to_string())
        };
        for path in ["/v1/decisions", "/v1/chat/completions"] {
            let body = if path == "/v1/decisions" {
                br#"{"questions":[]}"#.as_slice()
            } else {
                br#"{"messages":[],"stream":true}"#.as_slice()
            };

            let (app, _observations) = observed_app("http://127.0.0.1:0");
            let mut transport = TestTransport {
                request_body: body.to_vec(),
                ..TestTransport::default()
            };
            forward_tunnel_request(&app, observed_request(path), &mut transport)
                .await
                .unwrap();
            assert_eq!(transport.response_heads, [StatusCode::SERVICE_UNAVAILABLE]);
            assert_eq!(
                error_code(&transport).as_deref(),
                Some(RETRY_REASON_LOCAL_CONNECT_FAILURE),
                "{path} connect failure"
            );

            let app = TunnelServerApp::new(
                "pending-generation".to_string(),
                "http://127.0.0.1:0".to_string(),
                TunnelForwardingConfig::default(),
            );
            assert!(
                app.runtime_state
                    .begin_generation(ModelGeneration::new("model-a", 1))
            );
            let mut transport = TestTransport {
                request_body: body.to_vec(),
                ..TestTransport::default()
            };
            forward_tunnel_request(&app, observed_request(path), &mut transport)
                .await
                .unwrap();
            assert_eq!(transport.response_heads, [StatusCode::SERVICE_UNAVAILABLE]);
            assert_eq!(
                error_code(&transport).as_deref(),
                Some(RETRY_REASON_MODEL_GENERATION_UNAVAILABLE),
                "{path} pending generation"
            );

            let (app, _observations) = observed_app("http://127.0.0.1:0");
            let mut transport = TestTransport {
                request_body: b"not json".to_vec(),
                ..TestTransport::default()
            };
            forward_tunnel_request(&app, observed_request(path), &mut transport)
                .await
                .unwrap();
            assert_eq!(transport.response_heads, [StatusCode::BAD_REQUEST]);
            assert_eq!(
                error_code(&transport).as_deref(),
                Some("invalid_request"),
                "{path} malformed body"
            );
        }

        // A backend error is relayed unmarked, even when the backend tries
        // to set the code itself.
        let upstream = TestHttpServer::spawn(Router::new().route(
            "/v1/decisions",
            post(|| async {
                AxumResponse::builder()
                    .status(StatusCode::SERVICE_UNAVAILABLE)
                    .header(HEADER_STARGATE_ERROR_CODE, "spoofed")
                    .body(Body::from("down"))
                    .unwrap()
            }),
        ))
        .await;
        let (app, _observations) = observed_app(upstream.as_str());
        let mut transport = TestTransport {
            request_body: br#"{"questions":[]}"#.to_vec(),
            ..TestTransport::default()
        };
        forward_tunnel_request(&app, observed_request("/v1/decisions"), &mut transport)
            .await
            .unwrap();
        assert_eq!(transport.response_heads, [StatusCode::SERVICE_UNAVAILABLE]);
        assert_eq!(error_code(&transport), None);
    }

    /// Runs `request` through an app on `path` and returns the one response's head and body.
    async fn answer(
        app: TunnelServerApp,
        path: TunnelPath,
        request: TunnelRequestParts,
        body: &[u8],
    ) -> (StatusCode, HeaderMap, serde_json::Value) {
        let app = app.with_path(path);
        let mut transport = TestTransport {
            request_body: body.to_vec(),
            ..TestTransport::default()
        };
        forward_tunnel_request(&app, request, &mut transport)
            .await
            .unwrap();
        assert_eq!(transport.response_heads.len(), 1);
        let body = transport.response_events.concat();
        (
            transport.response_heads[0],
            transport.response_headers[0].clone(),
            serde_json::from_slice(&body).unwrap_or(serde_json::Value::Null),
        )
    }

    fn header_map(entries: &[(&'static str, &'static str)]) -> HeaderMap {
        entries
            .iter()
            .map(|(name, value)| {
                (
                    HeaderName::from_static(name),
                    HeaderValue::from_static(value),
                )
            })
            .collect()
    }

    // D-SEC-08 (SRD PSA-13), D-TST-02 (SRD PRC-01, BKD-02): the legacy path answers every
    // Pylon-generated refusal exactly as released Pylons do (problem+json, no scope, no request
    // ID echo); D-API-10 (SRD ING-06, PXY-04, BKD-08), D-PXY-03 (SRD PXY-04): the pool path
    // answers the same refusals in pool-link's format.
    #[tokio::test]
    async fn legacy_path_refusals_are_unchanged_and_the_pool_path_uses_pool_link() {
        let chat = br#"{"messages":[],"stream":true}"#.as_slice();
        // Local connect failure (not retryable by default on the legacy path).
        let (app, _observations) = observed_app("http://127.0.0.1:0");
        let request = || observed_request("/v1/chat/completions");
        let (status, headers, body) =
            answer(app.clone(), TunnelPath::Legacy, request(), chat).await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(
            headers,
            header_map(&[
                ("content-type", "application/problem+json"),
                ("x-stargate-error-code", "local_connect_failure"),
                ("x-stargate-retryable", "false"),
                ("x-stargate-retry-reason", "local_connect_failure"),
            ])
        );
        assert_eq!(
            body,
            serde_json::json!({
                "type": "about:blank",
                "title": "Service Unavailable",
                "status": 503,
                "detail": "local upstream connection failed",
            })
        );
        // D-PXY-03 (SRD PXY-04, OVL-03): on the pool path the same failure is retryable
        // whatever the legacy flag says (the engine was never reached).
        let (status, headers, body) = answer(app, TunnelPath::PoolLink, request(), chat).await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(
            headers,
            header_map(&[
                ("content-type", "application/json"),
                ("x-stargate-error-code", "local_connect_failure"),
                ("x-request-id", "req-observed"),
                ("x-stargate-retryable", "true"),
                ("x-stargate-retry-reason", "local_connect_failure"),
                ("x-stargate-refusal-scope", "transient"),
            ])
        );
        assert_eq!(body["error"]["code"], "local_connect_failure");
        assert_eq!(body["error"]["origin"], "l2");
        assert_eq!(body["error"]["request_id"], "req-observed");
        assert_eq!(body["error"]["model"], "model-a");

        // A model whose generation is not admitted yet.
        let pending = || {
            let app = TunnelServerApp::new(
                "pending-generation".to_string(),
                "http://127.0.0.1:0".to_string(),
                TunnelForwardingConfig::default(),
            );
            assert!(
                app.runtime_state
                    .begin_generation(ModelGeneration::new("model-a", 1))
            );
            app
        };
        let (status, headers, body) = answer(pending(), TunnelPath::Legacy, request(), chat).await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(
            headers,
            header_map(&[
                ("content-type", "application/problem+json"),
                ("x-stargate-error-code", "model_generation_unavailable"),
                ("x-stargate-retryable", "true"),
                ("x-stargate-retry-reason", "model_generation_unavailable"),
            ])
        );
        assert_eq!(
            body["detail"],
            "model generation is not admitted for request routing"
        );
        let (status, headers, body) =
            answer(pending(), TunnelPath::PoolLink, request(), chat).await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(
            headers,
            header_map(&[
                ("content-type", "application/json"),
                ("x-stargate-error-code", "model_generation_unavailable"),
                ("x-request-id", "req-observed"),
                ("x-stargate-retryable", "true"),
                ("x-stargate-retry-reason", "model_generation_unavailable"),
                ("x-stargate-refusal-scope", "transient"),
            ])
        );
        assert_eq!(body["error"]["code"], "model_generation_unavailable");

        // A malformed request is an error, not a refusal.
        let (app, _observations) = observed_app("http://127.0.0.1:0");
        let (status, headers, body) =
            answer(app.clone(), TunnelPath::Legacy, request(), b"not json").await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(
            headers,
            header_map(&[
                ("content-type", "application/problem+json"),
                ("x-stargate-error-code", "invalid_request"),
            ])
        );
        assert_eq!(body["detail"], "request body must be valid JSON");
        let (status, headers, body) =
            answer(app, TunnelPath::PoolLink, request(), b"not json").await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(
            headers,
            header_map(&[
                ("content-type", "application/json"),
                ("x-stargate-error-code", "invalid_request"),
                ("x-request-id", "req-observed"),
            ])
        );
        assert_eq!(body["error"]["code"], "invalid_request");
        assert_eq!(body["error"]["type"], "invalid_request_error");
        assert_eq!(body["error"]["message"], "request body must be valid JSON");
    }

    // D-SEC-08 (SRD PSA-13): a relayed engine refusal keeps its released signal on the legacy
    // path; D-API-10 (SRD PXY-04), D-PXY-07 (SRD PXY-05): the pool path adds the refusal scope and
    // the served-by request ID.
    #[tokio::test]
    async fn relayed_engine_refusal_signal_by_path() {
        let upstream = TestHttpServer::spawn(Router::new().route(
            "/v1/decisions",
            post(|| async {
                AxumResponse::builder()
                    .status(529)
                    .header("retry-after", "2")
                    .header("x-stargate-retry-reason", "spoofed")
                    .body(Body::from("busy"))
                    .unwrap()
            }),
        ))
        .await;
        let request = || observed_request("/v1/decisions");
        let body = br#"{"questions":[]}"#.as_slice();
        let (app, _observations) = observed_app(upstream.as_str());
        let (status, headers, _) = answer(app.clone(), TunnelPath::Legacy, request(), body).await;
        assert_eq!(status.as_u16(), 529);
        // Released order: Pylon's retry signal first, then the engine's headers.
        let names: Vec<&str> = headers.keys().map(HeaderName::as_str).collect();
        assert_eq!(
            names[..3],
            [
                "x-stargate-retryable",
                "x-stargate-retry-reason",
                "x-stargate-retry-after-ms"
            ],
            "{names:?}"
        );
        assert_eq!(headers["x-stargate-retryable"], "true");
        assert_eq!(headers["x-stargate-retry-reason"], "upstream_overloaded");
        assert_eq!(headers["x-stargate-retry-after-ms"], "2000");
        assert_eq!(headers["retry-after"], "2");
        assert!(!headers.contains_key("x-stargate-refusal-scope"));
        assert!(!headers.contains_key("x-request-id"));

        let (status, headers, _) = answer(app, TunnelPath::PoolLink, request(), body).await;
        assert_eq!(status.as_u16(), 529);
        assert_eq!(headers["x-stargate-retryable"], "true");
        assert_eq!(headers["x-stargate-retry-reason"], "upstream_overloaded");
        assert_eq!(headers["x-stargate-retry-after-ms"], "2000");
        assert_eq!(headers["x-stargate-refusal-scope"], "transient");
        assert_eq!(headers["x-request-id"], "req-observed");
        upstream.shutdown().await;
    }

    /// An engine that counts the requests that reach it and answers `status` with `body`.
    async fn counting_engine(
        status: u16,
        body: &'static str,
    ) -> (TestHttpServer, Arc<std::sync::atomic::AtomicUsize>) {
        let hits = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let engine = TestHttpServer::spawn(Router::new().fallback({
            let hits = hits.clone();
            move || {
                hits.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                async move {
                    AxumResponse::builder()
                        .status(status)
                        .body(Body::from(body))
                        .unwrap()
                }
            }
        }))
        .await;
        (engine, hits)
    }

    /// Asserts the refusal Stargate retries on the pool path: `status`, `x-stargate-retryable:
    /// true`, `reason`, scope `transient`, and the request ID echoed.
    fn assert_pool_refusal(
        (status, headers, _): &(StatusCode, HeaderMap, serde_json::Value),
        expected_status: u16,
        reason: &str,
    ) {
        assert_eq!(status.as_u16(), expected_status, "{reason}");
        assert_eq!(headers["x-stargate-retryable"], "true", "{reason}");
        assert_eq!(headers["x-stargate-retry-reason"], reason);
        assert_eq!(headers["x-stargate-refusal-scope"], "transient", "{reason}");
        assert_eq!(headers["x-request-id"], "req-observed", "{reason}");
    }

    // D-PXY-03 (SRD PXY-04, OVL-03), D-SG-04 (SRD ING-08, SEL-08), D-PRL-09 (SRD PRL-04): a pool
    // proxy refuses what it cannot serve before any response byte, retryably, so Stargate serves
    // the request from another replica or pool. This is the contract a never-listed replica (routed
    // with unknown load) relies on. Each refusal is one complete response (head, then its body),
    // and the engine is not reached when the refusal is Pylon's own.
    //
    // Cases (REFUSAL verification, docs/l2-verify/refusals.md): 1 model not served, 2 engine
    // unreachable or failing, 3 overloaded, 6 Stargate's deadline.
    #[tokio::test]
    async fn the_pool_path_refuses_what_it_cannot_serve_retryably_before_any_byte() {
        let chat = br#"{"messages":[],"stream":true}"#.as_slice();
        let request = || observed_request("/v1/chat/completions");

        // Case 1: a model this Pylon does not serve (not in its runtime state, or declared and
        // not admitted yet) is refused before the engine is contacted.
        let (engine, hits) = counting_engine(200, "served").await;
        let empty = TunnelServerApp::new(
            "serves-nothing".to_string(),
            engine.as_str().to_string(),
            TunnelForwardingConfig {
                runtime_state: PylonRuntimeState::new(InferenceServerStatus::Active, &[]),
                ..TunnelForwardingConfig::default()
            },
        );
        let refused = answer(empty, TunnelPath::PoolLink, request(), chat).await;
        assert_pool_refusal(&refused, 503, RETRY_REASON_MODEL_GENERATION_UNAVAILABLE);
        let pending = TunnelServerApp::new(
            "pending".to_string(),
            engine.as_str().to_string(),
            TunnelForwardingConfig::default(),
        );
        assert!(
            pending
                .runtime_state
                .begin_generation(ModelGeneration::new("model-a", 1))
        );
        let refused = answer(pending, TunnelPath::PoolLink, request(), chat).await;
        assert_pool_refusal(&refused, 503, RETRY_REASON_MODEL_GENERATION_UNAVAILABLE);
        assert_eq!(hits.load(std::sync::atomic::Ordering::SeqCst), 0);
        engine.shutdown().await;

        // Case 2: an engine that cannot be reached is a retryable refusal on the pool path even
        // with the legacy flag off (the default); the engine saw nothing.
        let (app, _observations) = observed_app("http://127.0.0.1:1");
        assert!(!app.retry.local_connect_failures_retryable);
        let refused = answer(app, TunnelPath::PoolLink, request(), chat).await;
        assert_pool_refusal(&refused, 503, RETRY_REASON_LOCAL_CONNECT_FAILURE);

        // Case 2 and 3: an engine whose health is failing (503) or that is overloaded (529) is
        // refused retryably with the engine's status; a 500 is the engine's own answer.
        for (engine_status, reason) in [(503, "upstream_unavailable"), (529, "upstream_overloaded")]
        {
            let (engine, hits) = counting_engine(engine_status, "busy").await;
            let (app, _observations) = observed_app(engine.as_str());
            let refused = answer(app, TunnelPath::PoolLink, request(), chat).await;
            assert_pool_refusal(&refused, engine_status, reason);
            assert_eq!(hits.load(std::sync::atomic::Ordering::SeqCst), 1);
            engine.shutdown().await;
        }
        let (engine, _) = counting_engine(500, "boom").await;
        let (app, _observations) = observed_app(engine.as_str());
        let (status, headers, _) = answer(app, TunnelPath::PoolLink, request(), chat).await;
        assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
        assert_eq!(headers.get("x-stargate-retryable"), None, "not a refusal");
        engine.shutdown().await;

        // Case 6: a deadline Stargate sent that has already passed is refused before the engine
        // (retryable 504 `queue_deadline`, no retry-after).
        let (engine, hits) = counting_engine(200, "served").await;
        let (app, _observations) = observed_app(engine.as_str());
        let mut late = request();
        late.headers
            .insert("x-stargate-deadline-ms", HeaderValue::from_static("1"));
        let refused = answer(app, TunnelPath::PoolLink, late, chat).await;
        assert_pool_refusal(&refused, 504, "queue_deadline");
        assert!(!refused.1.contains_key("x-stargate-retry-after-ms"));
        assert_eq!(hits.load(std::sync::atomic::Ordering::SeqCst), 0);
        engine.shutdown().await;
    }

    // D-PXY-03 (SRD PXY-04, OVL-03), D-SG-04 (SRD ING-08, SEL-08): case 3, Pylon's own admission:
    // a local queue far behind Stargate's estimate is refused before the engine, retryably,
    // with the retry-after the operator configured. Pylon's admission is this check only: a
    // request without Stargate's estimate (`x-stargate-expected-queue-ms`) is admitted, so a
    // replica Stargate routes to with unknown load never refuses for a full queue.
    #[tokio::test]
    async fn the_pool_path_refuses_a_local_queue_far_behind_stargates_estimate() {
        let (engine, hits) = counting_engine(200, "served").await;
        let runtime_state = PylonRuntimeState::new(InferenceServerStatus::Active, &[]);
        let app = TunnelServerApp::new(
            "queue-mismatch".to_string(),
            engine.as_str().to_string(),
            TunnelForwardingConfig {
                runtime_state: runtime_state.clone(),
                queue_mismatch_retry: crate::PylonQueueMismatchRetryConfig {
                    retry_after_ms: Some(125),
                    ..crate::PylonQueueMismatchRetryConfig::strict()
                },
                ..TunnelForwardingConfig::default()
            },
        );
        let generation = ModelGeneration::new("model-a", 0);
        assert!(runtime_state.begin_generation(generation.clone()));
        assert!(runtime_state.publish_generation(&generation));
        runtime_state.update_model_throughput("model-a", 100.0);
        let _queued =
            runtime_state.track_request(&crate::request_observer::RequiredTunnelHeaders {
                request_id: "req-already-queued".to_string(),
                routing_key: None,
                model_id: "model-a".to_string(),
                priority: None,
                input_tokens: 100,
                accepted_at: Instant::now(),
            });
        let chat = br#"{"messages":[],"stream":true}"#.as_slice();
        let mut estimated = observed_request("/v1/chat/completions");
        estimated.headers.insert(
            HEADER_STARGATE_EXPECTED_QUEUE_MS,
            HeaderValue::from_static("0"),
        );
        let refused = answer(app.clone(), TunnelPath::PoolLink, estimated, chat).await;
        assert_pool_refusal(&refused, 429, RETRY_REASON_QUEUE_ESTIMATE_MISMATCH);
        assert_eq!(refused.1["x-stargate-retry-after-ms"], "125");
        assert_eq!(hits.load(std::sync::atomic::Ordering::SeqCst), 0);

        // No estimate from Stargate (an unlisted replica's pool has none): admitted.
        let (status, headers, _) = answer(
            app,
            TunnelPath::PoolLink,
            observed_request("/v1/chat/completions"),
            chat,
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert!(!headers.contains_key("x-stargate-retryable"));
        assert_eq!(hits.load(std::sync::atomic::Ordering::SeqCst), 1);
        engine.shutdown().await;
    }

    // D-PXY-05 (SRD PXY-08, MDL-02), D-PXY-03 (SRD PXY-04): case 1, declared and admitted but
    // not ready. A model Pylon itself reports inactive (its server status is inactive, or its
    // canary failed and `bringup_ready` is false) is refused on the pool path with a retryable
    // `model_generation_unavailable` before the engine, so a replica Stargate does not know is
    // inactive (no relay lists it) sends the request elsewhere. The legacy path is unchanged.
    #[tokio::test]
    async fn the_pool_path_refuses_a_model_pylon_reports_inactive() {
        let chat = br#"{"messages":[],"stream":true}"#.as_slice();
        let request = || observed_request("/v1/chat/completions");
        for demote in [
            |state: &PylonRuntimeState| state.set_model_bringup_ready("model-a", false),
            |state: &PylonRuntimeState| state.set_status(InferenceServerStatus::Inactive),
        ] {
            // The observed app's server status is unknown; make it active so `bringup_ready`
            // decides, and then demote.
            let (engine, hits) = counting_engine(200, "served").await;
            let (app, _observations) = observed_app(engine.as_str());
            app.runtime_state.set_status(InferenceServerStatus::Active);
            // Active and ready: served.
            let served = answer(app.clone(), TunnelPath::PoolLink, request(), chat).await;
            assert_eq!(served.0, StatusCode::OK);
            assert_eq!(hits.load(std::sync::atomic::Ordering::SeqCst), 1);
            demote(&app.runtime_state);
            assert!(app.runtime_state.model_is_inactive("model-a"));
            let refused = answer(app.clone(), TunnelPath::PoolLink, request(), chat).await;
            assert_pool_refusal(&refused, 503, RETRY_REASON_MODEL_GENERATION_UNAVAILABLE);
            assert_eq!(
                hits.load(std::sync::atomic::Ordering::SeqCst),
                1,
                "the engine is not contacted for an inactive model"
            );
            // The legacy path forwards it as before.
            let (status, headers, _) = answer(app, TunnelPath::Legacy, request(), chat).await;
            assert_eq!(status, StatusCode::OK);
            assert!(!headers.contains_key("x-stargate-retryable"));
            engine.shutdown().await;
        }
    }

    // D-PXY-03 (SRD PXY-04, OVL-03), D-PXY-14 (SRD PXY-16): an engine 404 on the pool path is a
    // retryable `model_generation_unavailable` refusal when the engine's model list does not
    // include the requested model, and the request's own answer (relayed unmarked) when it does
    // or when the list cannot be read.
    #[tokio::test]
    async fn an_engine_404_for_a_model_it_does_not_list_is_a_refusal() {
        let chat = br#"{"messages":[],"stream":true}"#.as_slice();
        let request = || observed_request("/v1/chat/completions");
        for (listed, models_status, refused) in [
            (r#"["other-model"]"#, 200, true),
            (r#"["model-a", "other-model"]"#, 200, false),
            ("[]", 500, false),
        ] {
            let ids: Vec<serde_json::Value> = serde_json::from_str::<Vec<String>>(listed)
                .unwrap()
                .into_iter()
                .map(|id| serde_json::json!({"id": id, "object": "model"}))
                .collect();
            let body = serde_json::json!({"object": "list", "data": ids}).to_string();
            let engine = TestHttpServer::spawn(
                Router::new()
                    .route(
                        "/v1/chat/completions",
                        post(|| async {
                            AxumResponse::builder()
                                .status(404)
                                .body(Body::from(r#"{"error":"not found"}"#))
                                .unwrap()
                        }),
                    )
                    .route(
                        "/v1/models",
                        axum::routing::get(move || {
                            let body = body.clone();
                            async move {
                                AxumResponse::builder()
                                    .status(models_status)
                                    .body(Body::from(body))
                                    .unwrap()
                            }
                        }),
                    ),
            )
            .await;
            let (app, _observations) = observed_app(engine.as_str());
            let answered = answer(app.clone(), TunnelPath::PoolLink, request(), chat).await;
            if refused {
                assert_pool_refusal(&answered, 503, RETRY_REASON_MODEL_GENERATION_UNAVAILABLE);
            } else {
                assert_eq!(
                    answered.0,
                    StatusCode::NOT_FOUND,
                    "{listed} {models_status}"
                );
                assert!(!answered.1.contains_key("x-stargate-retryable"));
            }
            // The legacy path relays the 404 as before.
            let legacy = answer(app, TunnelPath::Legacy, request(), chat).await;
            assert_eq!(legacy.0, StatusCode::NOT_FOUND);
            engine.shutdown().await;
        }
    }

    /// An engine that answers every chat request 404 and counts and delays its `/v1/models`.
    async fn not_found_engine(
        listed: &'static str,
        models_delay: Duration,
    ) -> (TestHttpServer, Arc<std::sync::atomic::AtomicUsize>) {
        let lookups = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let engine = TestHttpServer::spawn(
            Router::new()
                .route(
                    "/v1/chat/completions",
                    post(|| async {
                        AxumResponse::builder()
                            .status(404)
                            .body(Body::from("not found"))
                            .unwrap()
                    }),
                )
                .route(
                    "/v1/models",
                    axum::routing::get({
                        let lookups = lookups.clone();
                        move || {
                            lookups.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                            async move {
                                tokio::time::sleep(models_delay).await;
                                axum::Json(serde_json::json!({
                                    "object": "list",
                                    "data": [{"id": listed, "object": "model"}],
                                }))
                            }
                        }
                    }),
                ),
        )
        .await;
        (engine, lookups)
    }

    // D-PXY-03 (SRD PXY-04, OVL-03): the model list read for a 404 is kept for a few seconds, so
    // a burst of 404s costs the engine one lookup (not one per request).
    #[tokio::test]
    async fn the_engine_model_list_is_read_once_for_a_burst_of_404s() {
        let (engine, lookups) = not_found_engine("other-model", Duration::ZERO).await;
        let (app, _observations) = observed_app(engine.as_str());
        for _ in 0..5 {
            let refused = answer(
                app.clone(),
                TunnelPath::PoolLink,
                observed_request("/v1/chat/completions"),
                br#"{"messages":[],"stream":true}"#,
            )
            .await;
            assert_pool_refusal(&refused, 503, RETRY_REASON_MODEL_GENERATION_UNAVAILABLE);
        }
        assert_eq!(lookups.load(std::sync::atomic::Ordering::SeqCst), 1);
        engine.shutdown().await;
    }

    // D-SG-03 (SRD ING-09), D-SG-05 (SRD ING-10): the lookup ends at Stargate's deadline like
    // the engine request does: a slow `/v1/models` is cut at the deadline and the attempt is
    // answered with the retryable `queue_deadline` refusal, not held for the lookup's own
    // timeout.
    #[tokio::test]
    async fn the_model_lookup_ends_at_stargates_deadline() {
        let (engine, _lookups) = not_found_engine("other-model", Duration::from_secs(5)).await;
        let (app, _observations) = observed_app(engine.as_str());
        let deadline_ms = SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_millis()
            + 300;
        let mut request = observed_request("/v1/chat/completions");
        request.headers.insert(
            "x-stargate-deadline-ms",
            HeaderValue::from_str(&deadline_ms.to_string()).unwrap(),
        );
        let started = Instant::now();
        let refused = answer(
            app,
            TunnelPath::PoolLink,
            request,
            br#"{"messages":[],"stream":true}"#,
        )
        .await;
        assert!(
            started.elapsed() < Duration::from_millis(900),
            "{:?}",
            started.elapsed()
        );
        assert_pool_refusal(&refused, 504, "queue_deadline");
        engine.shutdown().await;
    }

    // D-PXY-14 (SRD PXY-16), D-PXY-03 (SRD PXY-04): case 5, a format the engine does not serve.
    // GAP, characterised so the day D-PXY-14 is built this test flips: Pylon does not know the
    // engine's formats (no `formats` in the declaration, no `format_not_served` refusal), forwards
    // `/v1/messages` to the engine and relays the engine's 404 unmarked, so Stargate does not
    // retry it and the caller gets the engine's own error.
    #[tokio::test]
    async fn a_format_the_engine_lacks_is_relayed_not_refused_today() {
        let (engine, hits) = counting_engine(404, r#"{"error":"no such route"}"#).await;
        let (app, _observations) = observed_app(engine.as_str());
        let (status, headers, _) = answer(
            app,
            TunnelPath::PoolLink,
            observed_request("/v1/messages"),
            br#"{"model":"model-a","max_tokens":1,"messages":[]}"#,
        )
        .await;
        assert_eq!(status, StatusCode::NOT_FOUND);
        assert!(
            !headers.contains_key("x-stargate-retryable"),
            "no format_not_served refusal exists yet: {headers:?}"
        );
        // The chat request, and the model-list lookup that a 404 triggers (it also answers 404 here,
        // so the model cannot be told unlisted and the 404 is relayed).
        assert_eq!(hits.load(std::sync::atomic::Ordering::SeqCst), 2);
        engine.shutdown().await;
    }

    // D-PXY-08 (SRD PXY-14): only the pool path gives the engine the conversation key as its
    // session key, and never over a caller's own session key. D-PXY-12 (SRD PXY-05): the internal
    // header itself never reaches the engine on either path.
    #[tokio::test]
    async fn conversation_key_becomes_the_engine_session_only_on_the_pool_path() {
        let seen = Arc::new(parking_lot::Mutex::new(Vec::<HeaderMap>::new()));
        let record = {
            let seen = seen.clone();
            move |headers: HeaderMap| {
                seen.lock().push(headers);
                async { "{}" }
            }
        };
        let upstream = TestHttpServer::spawn(
            Router::new()
                .route("/v1/decisions", post(record.clone()))
                .route("/v1/messages", post(record)),
        )
        .await;
        let (app, _observations) = observed_app(upstream.as_str());
        let body = br#"{"questions":[]}"#.as_slice();
        let with_key_on = |path: &str, session: Option<&'static str>| {
            let mut request = observed_request(path);
            request.headers.insert(
                "x-stargate-conversation-key",
                HeaderValue::from_static("ck2:0123456789abcdef"),
            );
            if let Some(session) = session {
                request
                    .headers
                    .insert("x-session-id", HeaderValue::from_static(session));
            }
            request
        };
        let with_key = |session| with_key_on("/v1/decisions", session);
        answer(app.clone(), TunnelPath::Legacy, with_key(None), body).await;
        answer(app.clone(), TunnelPath::PoolLink, with_key(None), body).await;
        answer(
            app.clone(),
            TunnelPath::PoolLink,
            with_key(Some("caller-session")),
            body,
        )
        .await;
        // D-SG-11 (SRD SEL-15): Messages are keyed by ck2 since the ck2 release; the key reaches
        // the engine as its session on the Messages allowlist route too.
        answer(
            app,
            TunnelPath::PoolLink,
            with_key_on("/v1/messages", None),
            body,
        )
        .await;
        {
            let seen = seen.lock();
            assert_eq!(seen.len(), 4);
            for headers in seen.iter() {
                assert!(!headers.contains_key("x-stargate-conversation-key"));
            }
            assert!(!seen[0].contains_key("x-dynamo-session-id"), "legacy path");
            assert_eq!(seen[1]["x-dynamo-session-id"], "ck2:0123456789abcdef");
            assert!(!seen[2].contains_key("x-dynamo-session-id"));
            assert_eq!(seen[2]["x-session-id"], "caller-session");
            assert_eq!(seen[3]["x-dynamo-session-id"], "ck2:0123456789abcdef");
        }
        upstream.shutdown().await;
    }

    // D-PXY-08 (SRD PXY-14): the declared session header carries the session key on the pool
    // path only, for every route (the /v1/messages allowlist included), never for a health probe,
    // and nothing is added without a declared header.
    #[tokio::test]
    async fn the_declared_session_header_carries_the_session_key_on_the_pool_path() {
        let seen = Arc::new(parking_lot::Mutex::new(Vec::<(String, HeaderMap)>::new()));
        let record = |seen: Arc<parking_lot::Mutex<Vec<(String, HeaderMap)>>>,
                      path: &'static str| {
            move |headers: HeaderMap| {
                seen.lock().push((path.to_owned(), headers));
                async { "{}" }
            }
        };
        let upstream = TestHttpServer::spawn(
            Router::new()
                .route("/v1/decisions", post(record(seen.clone(), "/v1/decisions")))
                .route("/v1/messages", post(record(seen.clone(), "/v1/messages")))
                .route(
                    "/health",
                    axum::routing::get(record(seen.clone(), "/health")),
                ),
        )
        .await;
        let (app, _observations) = observed_app(upstream.as_str());
        let mut with_header = app.clone();
        with_header.session_header =
            Some(crate::l2::SessionHeader::parse("x-user-session").unwrap());
        // Passthrough: the Dynamo dialect's own session header stays out of the picture.
        with_header.upstream_backend = UpstreamBackend::Passthrough;
        let body = br#"{"questions":[]}"#.as_slice();
        let request = |path: &str, session: Option<&'static str>| {
            let mut request = observed_request(path);
            request.headers.insert(
                "x-stargate-conversation-key",
                HeaderValue::from_static("ck2:0123456789abcdef"),
            );
            if let Some(session) = session {
                request
                    .headers
                    .insert("x-session-id", HeaderValue::from_static(session));
            }
            request
        };
        answer(
            with_header.clone(),
            TunnelPath::Legacy,
            request("/v1/decisions", None),
            body,
        )
        .await;
        answer(
            with_header.clone(),
            TunnelPath::PoolLink,
            request("/v1/decisions", None),
            body,
        )
        .await;
        answer(
            with_header.clone(),
            TunnelPath::PoolLink,
            request("/v1/messages", Some("caller-session")),
            body,
        )
        .await;
        let mut health = request("/health", None);
        health.method = Method::GET;
        answer(with_header, TunnelPath::PoolLink, health, &[]).await;
        answer(
            app,
            TunnelPath::PoolLink,
            request("/v1/decisions", None),
            body,
        )
        .await;
        {
            let seen = seen.lock();
            assert_eq!(seen.len(), 5, "{seen:?}");
            assert!(!seen[0].1.contains_key("x-user-session"), "legacy path");
            assert_eq!(seen[1].1["x-user-session"], "ck2:0123456789abcdef");
            assert_eq!(seen[2].0, "/v1/messages");
            assert_eq!(seen[2].1["x-user-session"], "caller-session");
            assert_eq!(seen[3].0, "/health");
            assert!(!seen[3].1.contains_key("x-user-session"), "health probe");
            assert!(!seen[4].1.contains_key("x-user-session"), "none declared");
            for (_, headers) in seen.iter() {
                assert!(!headers.contains_key("x-stargate-conversation-key"));
            }
        }
        upstream.shutdown().await;
    }

    #[tokio::test]
    async fn decision_routes_are_observed_as_non_streaming_requests() {
        for path in ["/v1/decisions", "/v1/systemone"] {
            for (status, terminal_state) in [
                (StatusCode::OK, crate::RequestObservationState::Complete),
                (
                    StatusCode::BAD_REQUEST,
                    crate::RequestObservationState::Failed,
                ),
            ] {
                let (result, transport, observations) = run_observed_response(
                    path,
                    br#"{"model":"model-a","questions":[]}"#,
                    status,
                    Some("application/json"),
                    r#"{"answers":[]}"#,
                )
                .await;
                result.expect("the decision response should be forwarded");

                assert_eq!(transport.response_heads, [status], "{path}");
                assert_eq!(
                    transport.response_events,
                    [bytes::Bytes::from_static(br#"{"answers":[]}"#)],
                    "{path}"
                );
                let states: Vec<_> = observations
                    .iter()
                    .map(|event| event.observation().state)
                    .collect();
                assert_eq!(
                    states.first(),
                    Some(&crate::RequestObservationState::UpstreamConnecting),
                    "{path} {status}: {states:?}"
                );
                let terminal = observations.last().unwrap().observation();
                assert_eq!(terminal.state, terminal_state, "{path} {status}");
                assert_eq!(
                    terminal.endpoint,
                    RequestObservationEndpoint::Decisions,
                    "{path}"
                );
                assert_eq!(terminal.input_tokens, 12, "{path}");
                assert_eq!(terminal.upstream_status, Some(status.as_u16()), "{path}");
                assert!(!terminal.embedding_items_observed, "{path}");
                assert_eq!(terminal.output_messages, 0, "{path}");
            }
        }
    }

    #[tokio::test]
    async fn observed_streaming_requires_an_sse_response_media_type() {
        for content_type in [None, Some("application/json"), Some("text/event-streamfoo")] {
            let (result, transport, observations) = run_observed_response(
                "/v1/chat/completions",
                br#"{"messages":[],"stream":true}"#,
                StatusCode::OK,
                content_type,
                r#"{"message":"wrong response framing"}"#,
            )
            .await;
            result.expect("the wire response should still be forwarded");

            assert_eq!(
                transport.response_events,
                [bytes::Bytes::from_static(
                    br#"{"message":"wrong response framing"}"#
                )]
            );
            let terminal = observations.last().unwrap().observation();
            assert_eq!(terminal.state, crate::RequestObservationState::Failed);
            assert_eq!(terminal.output_messages, 0);
            assert_eq!(terminal.time_to_first_output, None);
            assert!(!observations.iter().any(|event| {
                event.observation().state == crate::RequestObservationState::OutputGeneration
            }));
        }
    }

    #[tokio::test]
    async fn observed_streaming_accepts_case_insensitive_sse_media_type() {
        let (result, _, observations) = run_observed_response(
            "/v1/chat/completions",
            br#"{"messages":[],"stream":true}"#,
            StatusCode::OK,
            Some("Text/Event-Stream; charset=utf-8"),
            "data: [DONE]\n\n",
        )
        .await;
        result.expect("valid SSE media type should use the streaming relay");
        assert_eq!(
            observations.last().unwrap().observation().state,
            crate::RequestObservationState::Complete
        );
    }
}
