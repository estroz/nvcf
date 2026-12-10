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

use std::time::Instant;

use axum::body::Body;
use axum::http::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode};
use dynamo_pool_link::headers::CALLER_CREDENTIAL_HEADERS;
use stargate_protocol::common::{connection_header_names, is_hop_by_hop_header};
use stargate_protocol::tunnel_contract::{
    HEADER_STARGATE_EXPECTED_QUEUE_MS, is_internal_control_header,
};
use tracing::{Span, warn};
use tracing_opentelemetry::OpenTelemetrySpanExt;

use crate::routing_state::RegistrationGeneration;
use crate::telemetry::inject_trace_context;
use crate::tunnel::ResponseHeaderTimeout;

use super::{HEADER_ROUTING_METHOD, ProxyAppState};

pub(super) struct UpstreamStreamingResponse {
    pub(super) status: StatusCode,
    pub(super) headers: HeaderMap,
    pub(super) body: Body,
}

// D-SG-03 (SRD ING-09): an attempt waits for the pool proxy's response head only until the
// request's first-byte deadline (`deadline`), and none starts after it: `504`.
pub(super) async fn proxy_via_quic_streaming(
    app: &ProxyAppState,
    registration: &std::sync::Arc<RegistrationGeneration>,
    method: Method,
    path_and_query: &str,
    forwarded_headers: HeaderMap,
    deadline: Instant,
    request_body: impl FnOnce() -> Result<Body, StatusCode> + Send,
) -> Result<UpstreamStreamingResponse, StatusCode> {
    let inference_server_id = registration.inference_server_id();
    if Instant::now() >= deadline {
        warn!(inference_server_id = %inference_server_id, "first-byte deadline passed before the attempt");
        return Err(StatusCode::GATEWAY_TIMEOUT);
    }
    let streaming_resp = app
        .quic_proxy
        .open_streaming_request_until(
            registration,
            method,
            path_and_query,
            forwarded_headers,
            deadline,
        )
        .await
        .map_err(|error| {
            warn!(inference_server_id = %inference_server_id, error = %error, "quic upstream request failed");
            StatusCode::BAD_GATEWAY
        })?
        .send_body_and_recv_response(request_body()?)
        .await
        .map_err(|error| {
            warn!(inference_server_id = %inference_server_id, error = %error, "quic upstream request failed");
            // D-SG-03 (SRD ING-09): no response head by the request's first-byte deadline
            // (`x-request-timeout-ms`, the model default or `--quic-request-timeout-ms`): 504.
            if error.is::<ResponseHeaderTimeout>() {
                StatusCode::GATEWAY_TIMEOUT
            } else {
                StatusCode::BAD_GATEWAY
            }
        })?;

    let status = streaming_resp.status;
    let headers = streaming_resp.headers;
    let mut body_stream = streaming_resp.body_stream;
    // Arc clone, not a String copy: this runs on every successful response.
    let registration = registration.clone();
    // The body is polled after the request handler returns, so keep the attempt
    // span to attach its request context to a mid-stream failure log.
    let attempt_span = Span::current();

    // D-SG-01 (SRD ING-02, ING-03): each chunk is yielded as it arrives from the tunnel, with no
    // buffering. A tunnel failure after the head is yielded as an error, which aborts the caller's
    // body (never a clean end); an SSE `event: error` in the caller's format is not built.
    // D-SG-05 (SRD ING-10): dropping this body (caller gone) drops the tunnel streams; the pool
    // proxy sees the stop and cancels the engine request. No explicit `Cancelled` code is sent.
    let body = Body::from_stream(async_stream::stream! {
        while let Some(chunk) = body_stream.recv_body().await.transpose() {
            let failed = chunk.is_err();
            if let Err(error) = &chunk {
                // A mid-stream failure is the only router-side signal that an
                // in-flight request died with its backend.
                attempt_span.in_scope(|| {
                    warn!(
                        inference_server_id = %registration.inference_server_id(),
                        cluster_id = %registration.cluster_id(),
                        status = status.as_u16(),
                        error = %error,
                        "upstream response body stream failed"
                    )
                });
            }
            yield chunk.map_err(|error| std::io::Error::other(error.to_string()));
            if failed {
                break;
            }
        }
    });

    Ok(UpstreamStreamingResponse {
        status,
        headers,
        body,
    })
}

// D-API-02 (SRD ING-11): every `x-stargate-*` header of the caller is dropped on entry
// (`is_internal_control_header`), so a caller cannot forge Stargate's control metadata.
// D-SG-02 (SRD ING-04, ING-05): `x-request-id` and `traceparent` are not internal, so they pass to
// the pool proxy unchanged; `headers_for_upstream_attempt` then rewrites `traceparent`.
// D-API-02 (SRD ING-17): the caller's session key headers pass unchanged too.
// D-API-02 (SRD SEC-L2-07): caller credentials never reach a pool, on every route.
/// The request headers Stargate forwards to a pool proxy: the caller's headers without
/// hop-by-hop headers, internal `x-stargate-*` headers, `host`, `x-routing-method`, and the
/// caller credentials of pool-link's `CALLER_CREDENTIAL_HEADERS` (`authorization`, `x-api-key`,
/// `proxy-authorization`, `cookie`).
///
/// The credential rule applies on every route, including the OpenAI and Anthropic routes where
/// the pool proxy itself forwards credentials (pool-link `engine_request_headers` strips them
/// only on `/v1/decisions` and `/v1/systemone`, to keep Pylon's behaviour). With upstream
/// authentication on, the gateway's own token was verified and removed before this point
/// (`auth::upstream`); with it off, the token is removed here like any other credential.
///
/// Compatibility: a caller that relied on Stargate passing an engine API key through
/// (`authorization` or `x-api-key`) no longer reaches the engine with it; the engine credential
/// belongs to the pool proxy's own configuration (SDD D-API-02, "Caller credentials are never
/// forwarded to pools").
pub(super) fn prepare_forwarded_headers(headers: &HeaderMap) -> HeaderMap {
    let mut forwarded_headers = HeaderMap::new();
    copy_forwardable_headers(headers, &mut forwarded_headers);
    for credential in &CALLER_CREDENTIAL_HEADERS {
        forwarded_headers.remove(credential);
    }
    forwarded_headers
}

// D-SG-02 (SRD ING-05): the trace context of the attempt span (a child of the caller's trace, or a
// new trace when none arrived and tracing is configured) replaces `traceparent`.
// D-SG-03 (SRD ING-09), D-SG-14 (SRD SEL-09): each attempt carries the request's first-byte
// deadline as `x-stargate-deadline-ms` (absolute Unix ms); the pool proxy cancels at it.
pub(super) fn headers_for_upstream_attempt(
    forwarded_headers: &HeaderMap,
    span: &Span,
    expected_queue_ms: Option<u64>,
    deadline_unix_ms: u64,
) -> HeaderMap {
    let mut attempt_headers = forwarded_headers.clone();
    let context = span.context();
    inject_trace_context(&mut attempt_headers, &context);
    super::deadline::insert_deadline_header(&mut attempt_headers, deadline_unix_ms);
    if let Some(expected_queue_ms) = expected_queue_ms {
        attempt_headers.insert(
            HeaderName::from_static(HEADER_STARGATE_EXPECTED_QUEUE_MS),
            HeaderValue::from_str(&expected_queue_ms.to_string())
                .expect("decimal queue estimate should be a valid header value"),
        );
    }
    attempt_headers
}

// D-API-02 (SRD ING-11): the same filter runs on exit, so a pool cannot forward `x-stargate-*`
// control metadata to the caller (Stargate restores `x-stargate-error-code` itself).
fn should_forward_header(name: &HeaderName) -> bool {
    !is_hop_by_hop_header(name)
        && !is_internal_control_header(name)
        && !matches!(name.as_str(), "host" | HEADER_ROUTING_METHOD)
}

pub(super) fn copy_forwardable_headers(from: &HeaderMap, to: &mut HeaderMap) {
    let connection_headers = connection_header_names(from);
    for (name, value) in from {
        if should_forward_header(name) && !connection_headers.contains(name) {
            to.append(name, value.clone());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::super::HEADER_STARGATE_ERROR_CODE;
    use stargate_protocol::tunnel_contract::{
        HEADER_MODEL, HEADER_STARGATE_RETRY_AFTER_MS, HEADER_STARGATE_RETRY_REASON,
        HEADER_STARGATE_RETRYABLE,
    };

    use crate::routing_state::{RegistrationIdentity, test_registration_generation};

    use super::super::retry::ReplayableRequestBody;
    use super::super::test_support::test_proxy_app_state;
    use super::*;

    fn headers<const N: usize>(entries: [(&'static str, &'static str); N]) -> HeaderMap {
        entries
            .into_iter()
            .map(|(name, value)| {
                (
                    HeaderName::from_static(name),
                    HeaderValue::from_static(value),
                )
            })
            .collect()
    }

    // D-API-02 (SRD ING-11): internal headers are stripped on entry.
    #[test]
    fn prepare_forwarded_headers_strips_internal_proxy_headers() {
        let source = headers([
            ("connection", "close"),
            ("host", "example.test"),
            ("x-routing-method", "random"),
            (HEADER_STARGATE_ERROR_CODE, "no_eligible_candidates"),
            (HEADER_MODEL, "gpt"),
            ("x-upstream-header", "kept"),
        ]);

        let forwarded = prepare_forwarded_headers(&source);

        assert!(!forwarded.contains_key("connection"));
        assert!(!forwarded.contains_key("host"));
        assert!(!forwarded.contains_key("x-routing-method"));
        assert!(!forwarded.contains_key(HEADER_STARGATE_ERROR_CODE));
        assert_eq!(forwarded.get(HEADER_MODEL).unwrap(), "gpt");
        assert_eq!(forwarded.get("x-upstream-header").unwrap(), "kept");
    }

    // D-API-02 (SRD SEC-L2-07): caller credentials are removed before a pool, whatever their
    // case or count; the rest of the request passes.
    #[test]
    fn caller_credentials_never_reach_a_pool() {
        let mut source = headers([
            ("x-request-id", "req-credentials"),
            ("content-type", "application/json"),
        ]);
        for (name, value) in [
            ("Authorization", "Bearer caller-token"),
            ("X-Api-Key", "engine-key"),
            ("x-api-key", "second-key"),
            ("Cookie", "session=secret"),
            ("Proxy-Authorization", "Basic cHJveHk="),
        ] {
            source.append(
                HeaderName::from_bytes(name.as_bytes()).unwrap(),
                HeaderValue::from_static(value),
            );
        }

        let forwarded = prepare_forwarded_headers(&source);

        for credential in [
            "authorization",
            "x-api-key",
            "cookie",
            "proxy-authorization",
        ] {
            assert!(
                !forwarded.contains_key(credential),
                "{credential} forwarded"
            );
        }
        assert_eq!(forwarded["x-request-id"], "req-credentials");
        assert_eq!(forwarded["content-type"], "application/json");
        assert_eq!(forwarded.len(), 2);
    }

    #[test]
    fn headers_for_upstream_attempt_preserves_headers_and_adds_queue_estimate() {
        let span = tracing::info_span!("attempt_header_test");
        let forwarded_headers = headers([(HEADER_MODEL, "gpt")]);

        let attempt_headers =
            headers_for_upstream_attempt(&forwarded_headers, &span, Some(42), 1_700_000_000_123);

        assert_eq!(attempt_headers.get(HEADER_MODEL).unwrap(), "gpt");
        assert_eq!(
            attempt_headers
                .get(HEADER_STARGATE_EXPECTED_QUEUE_MS)
                .unwrap(),
            "42"
        );
        // D-SG-03 (SRD ING-09): the attempt carries the request's deadline.
        assert_eq!(
            attempt_headers.get("x-stargate-deadline-ms").unwrap(),
            "1700000000123"
        );
    }

    // D-SG-02 (SRD ING-05): with tracing on, an attempt continues the caller's trace in a new
    // span (same trace ID, new parent span ID), and starts a trace when none arrives.
    #[test]
    fn attempt_headers_continue_the_callers_trace_or_start_one() {
        use opentelemetry::trace::TracerProvider as _;
        use tracing_subscriber::layer::SubscriberExt;

        opentelemetry::global::set_text_map_propagator(
            opentelemetry_sdk::propagation::TraceContextPropagator::new(),
        );
        let provider = opentelemetry_sdk::trace::SdkTracerProvider::builder().build();
        let subscriber = tracing_subscriber::registry()
            .with(tracing_opentelemetry::layer().with_tracer(provider.tracer("test")));
        let parts = |headers: &HeaderMap| -> Vec<String> {
            headers["traceparent"]
                .to_str()
                .unwrap()
                .split('-')
                .map(str::to_owned)
                .collect()
        };
        tracing::subscriber::with_default(subscriber, || {
            let attempt_headers = |incoming: &HeaderMap| {
                let request_span = super::super::trace::proxy_openai_request_span(incoming);
                let attempt = request_span.in_scope(|| tracing::info_span!("attempt"));
                headers_for_upstream_attempt(&HeaderMap::new(), &attempt, None, 1)
            };

            let trace_id = "4bf92f3577b34da6a3ce929d0e0e4736";
            let caller_span_id = "00f067aa0ba902b7";
            let continued = parts(&attempt_headers(&headers([(
                "traceparent",
                "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01",
            )])));
            assert_eq!(continued[1], trace_id, "the caller's trace continues");
            assert_ne!(continued[2], caller_span_id, "the attempt is its own span");

            let started = parts(&attempt_headers(&HeaderMap::new()));
            assert_eq!(started[1].len(), 32);
            assert_ne!(started[1], "0".repeat(32), "a valid trace starts");
            assert_ne!(started[1], trace_id);
        });
    }

    #[test]
    fn copy_forwardable_headers_strips_internal_retry_headers() {
        let upstream = headers([
            (HEADER_STARGATE_ERROR_CODE, "no_eligible_candidates"),
            (HEADER_STARGATE_RETRYABLE, "true"),
            (HEADER_STARGATE_RETRY_REASON, "retryable_proxy_error"),
            (HEADER_STARGATE_RETRY_AFTER_MS, "25"),
            (HEADER_STARGATE_EXPECTED_QUEUE_MS, "123"),
            ("x-upstream-header", "preserved"),
        ]);

        let mut downstream = HeaderMap::new();
        copy_forwardable_headers(&upstream, &mut downstream);

        assert!(!downstream.contains_key(HEADER_STARGATE_ERROR_CODE));
        assert!(!downstream.contains_key(HEADER_STARGATE_RETRYABLE));
        assert!(!downstream.contains_key(HEADER_STARGATE_RETRY_REASON));
        assert!(!downstream.contains_key(HEADER_STARGATE_RETRY_AFTER_MS));
        assert!(!downstream.contains_key(HEADER_STARGATE_EXPECTED_QUEUE_MS));
        assert_eq!(downstream.get("x-upstream-header").unwrap(), "preserved");
    }

    // D-API-02 (SRD ING-11): every `x-stargate-*` header, any case, is removed on entry and on exit.
    #[test]
    fn control_namespace_is_filtered_in_both_directions() {
        let mut headers = HeaderMap::new();
        for name in [
            "X-Stargate-Upstream-Retryable",
            "X-Stargate-Auth-Token",
            "X-Stargate-Last-Cluster-Id",
            "X-Stargate-Max-Wait-Ms",
            "X-Stargate-Additional-Control",
        ] {
            let name = HeaderName::from_bytes(name.as_bytes()).unwrap();
            headers.append(name.clone(), HeaderValue::from_static("one"));
            headers.append(name, HeaderValue::from_static("two"));
        }
        headers.insert("x-request-id", HeaderValue::from_static("request-a"));
        headers.insert("retry-after", HeaderValue::from_static("1"));
        for forwarded in [prepare_forwarded_headers(&headers), {
            let mut response = HeaderMap::new();
            copy_forwardable_headers(&headers, &mut response);
            response
        }] {
            assert_eq!(forwarded.len(), 2);
            assert_eq!(forwarded["x-request-id"], "request-a");
            assert_eq!(forwarded["retry-after"], "1");
        }
    }

    #[test]
    fn connection_nominated_headers_are_filtered_in_both_directions() {
        let mut headers = headers([
            ("x-hop-one", "private-one"),
            ("x-hop-two", "private-two"),
            ("x-end-to-end", "preserved"),
        ]);
        for value in ["", " X-Hop-One, keep-alive", "x-HOP-two\t"] {
            headers.append("connection", HeaderValue::from_static(value));
        }
        headers.append("x-hop-one", HeaderValue::from_static("private-three"));
        for forwarded in [prepare_forwarded_headers(&headers), {
            let mut response = HeaderMap::new();
            copy_forwardable_headers(&headers, &mut response);
            response
        }] {
            assert_eq!(forwarded.len(), 1);
            assert_eq!(forwarded["x-end-to-end"], "preserved");
        }
    }

    #[tokio::test]
    async fn transport_setup_failure_does_not_consume_first_replay_body() {
        let app = test_proxy_app_state();
        let registration = test_registration_generation(RegistrationIdentity {
            inference_server_id: "missing-connection".to_string(),
            cluster_id: "missing-connection".to_string(),
            inference_server_url: "quic://127.0.0.1:1".to_string(),
            routing_key: None,
            reverse_tunnel: false,
            pool_id: None,
        });
        let body = Body::from("still-available");
        let mut replay_body = ReplayableRequestBody::new(&HeaderMap::new(), body, 1024).unwrap();

        let result = proxy_via_quic_streaming(
            &app,
            &registration,
            Method::POST,
            "/v1/chat/completions",
            HeaderMap::new(),
            Instant::now() + std::time::Duration::from_secs(5),
            || replay_body.body_for_attempt(),
        )
        .await;

        assert_eq!(result.err(), Some(StatusCode::BAD_GATEWAY));

        let attempt_body = replay_body.body_for_attempt().unwrap();
        let attempt_bytes = axum::body::to_bytes(attempt_body, 1024).await.unwrap();
        assert_eq!(attempt_bytes, "still-available");
    }
}
