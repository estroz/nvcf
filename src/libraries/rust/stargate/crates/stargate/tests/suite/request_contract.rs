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

//! End-to-end checks of the request contract that today's Stargate already meets: the full chain
//! `HTTP client -> Stargate -> QUIC tunnel -> Pylon -> engine`, with a scripted engine.
//!
//! Verifies, for the POC's "verify and tag" pass (VERIFY-REPORT.md):
//! - D-SG-01 (SDD 3.2; SRD ING-02, ING-03): streamed chunks reach the caller as they are produced,
//!   and a stream that breaks after acceptance does not end as a normal, complete stream.
//! - D-SG-02 (SDD 3.2; SRD ING-04, ING-05): the caller's `x-request-id` and `traceparent` reach the
//!   engine through Stargate and Pylon.
//! - D-SG-05 (SDD 3.2; SRD ING-10): a caller that disconnects cancels the engine request.
//! - D-API-02 (SDD 3.1; SRD ING-11, ING-17): `x-stargate-*` headers a caller sends never reach the
//!   engine, and the caller's session key does.
//!
//! The scripted engine is an axum router (or a raw TCP server for the broken stream) behind a real
//! Pylon tunnel; the tests use no mock of Stargate or Pylon. Deviations from the SDD that these
//! tests deliberately do not pin are listed in VERIFY-REPORT.md.

use std::convert::Infallible;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use crate::common::{
    direct_registration_config, init_crypto, make_stargate_runtime, wait_until, with_proxy_headers,
};
use axum::Router;
use axum::body::{Body, Bytes};
use axum::extract::Request;
use axum::http::{HeaderMap, StatusCode};
use axum::response::Response;
use axum::routing::{get, post};
use pylon_lib::{
    CurrentModelStats, InferenceServerRegistrationClient, PylonRuntimeState, QuicHttpTunnelConfig,
    QuicHttpTunnelHandle, start_quic_http_tunnel,
};
use stargate::routing::RoutingTargetKey;
use stargate::runtime::StargateHandle;
use stargate_proto::pb::InferenceServerStatus;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::Notify;
use tokio::task::JoinHandle;

const MODEL: &str = "request-contract-model";

/// A request body Pylon accepts for a chat completion: it must ask for a stream.
fn chat_body() -> serde_json::Value {
    serde_json::json!({
        "model": MODEL,
        "messages": [{"role": "user", "content": "hi"}],
        "stream": true,
    })
}

/// A chat chunk as an SSE event.
fn chunk_event(content: &str) -> Bytes {
    Bytes::from(format!(
        "data: {{\"object\":\"chat.completion.chunk\",\"choices\":[{{\"index\":0,\"delta\":{{\"content\":\"{content}\"}}}}]}}\n\n"
    ))
}

/// The final chunk of a stream with usage, as `stream_options.include_usage` produces.
fn usage_event() -> Bytes {
    Bytes::from_static(
        b"data: {\"object\":\"chat.completion.chunk\",\"choices\":[],\"usage\":{\"prompt_tokens\":1,\"completion_tokens\":2,\"total_tokens\":3}}\n\n",
    )
}

/// One Stargate, one Pylon tunnel and a scripted engine behind it.
struct Chain {
    http_addr: SocketAddr,
    handle: StargateHandle,
    registration: InferenceServerRegistrationClient,
    tunnel: QuicHttpTunnelHandle,
    engine: JoinHandle<()>,
}

impl Chain {
    /// Starts the chain with `engine_router` as the engine (an axum router bound to loopback).
    async fn start(id: &str, engine_router: Router) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let engine_addr = listener.local_addr().unwrap();
        let engine = tokio::spawn(async move {
            axum::serve(listener, engine_router).await.unwrap();
        });
        Self::start_with_engine_task(id, engine_addr, engine).await
    }

    /// Starts the chain with an engine that is already listening at `engine_addr`.
    async fn start_with_engine_task(
        id: &str,
        engine_addr: SocketAddr,
        engine: JoinHandle<()>,
    ) -> Self {
        init_crypto();
        let (grpc_addr, http_addr, runtime) = make_stargate_runtime(id);
        let handle = runtime.start().await.expect("stargate failed to start");

        let runtime_state = PylonRuntimeState::new(InferenceServerStatus::Active, &[MODEL.into()]);
        runtime_state.set_model_stats(
            MODEL,
            CurrentModelStats {
                last_mean_input_tps: 1000.0,
                max_input_tps: Some(1000.0),
                ..CurrentModelStats::default()
            },
        );
        let mut tunnel_config = QuicHttpTunnelConfig::new(
            "127.0.0.1:0".parse().unwrap(),
            format!("http://{engine_addr}"),
        );
        tunnel_config.forwarding.runtime_state = runtime_state.clone();
        let tunnel = start_quic_http_tunnel(tunnel_config)
            .await
            .expect("tunnel failed to start");
        let mut registration = InferenceServerRegistrationClient::default();
        registration
            .start(direct_registration_config(
                vec![grpc_addr.to_string()],
                "request-contract-inst",
                format!("quic://{}", tunnel.listen_addr()),
                format!("http://{engine_addr}"),
                runtime_state,
            ))
            .expect("registration failed to start");

        let chain = Self {
            http_addr,
            handle,
            registration,
            tunnel,
            engine,
        };
        chain.wait_until_routable().await;
        chain
    }

    async fn wait_until_routable(&self) {
        wait_until(
            "the engine's registration",
            Duration::from_secs(10),
            Duration::from_millis(20),
            || {
                let state = self.handle.state();
                async move {
                    let target = RoutingTargetKey {
                        routing_key: None,
                        model_id: MODEL.to_string(),
                    };
                    if state.cluster_candidates_for_target(&target).await.len() == 1 {
                        Ok(())
                    } else {
                        Err("no candidate yet".to_string())
                    }
                }
            },
        )
        .await;
    }

    /// A chat request with the contract's required headers.
    fn chat(&self, request_id: &str) -> reqwest::RequestBuilder {
        with_proxy_headers(
            reqwest::Client::new().post(format!("http://{}/v1/chat/completions", self.http_addr)),
            MODEL,
            request_id,
        )
        .json(&chat_body())
    }

    async fn shutdown(mut self) {
        self.registration.stop();
        self.tunnel.shutdown().await;
        self.handle.begin_shutdown();
        let _ = self.handle.wait_for_shutdown(Duration::from_secs(5)).await;
        self.engine.abort();
    }
}

/// The engine's health route; Pylon may probe it.
fn health_route() -> axum::routing::MethodRouter {
    get(|| async { "ok" })
}

/// Reads `response` until the text so far contains `needle`; panics after `within`.
async fn read_until(response: &mut reqwest::Response, needle: &str, within: Duration) -> String {
    let started = Instant::now();
    let mut text = String::new();
    while !text.contains(needle) {
        let remaining = within
            .checked_sub(started.elapsed())
            .unwrap_or_else(|| panic!("{needle:?} did not arrive within {within:?}; got {text:?}"));
        match tokio::time::timeout(remaining, response.chunk()).await {
            Ok(Ok(Some(chunk))) => text.push_str(&String::from_utf8_lossy(&chunk)),
            Ok(Ok(None)) => panic!("stream ended before {needle:?}; got {text:?}"),
            Ok(Err(error)) => panic!("stream failed before {needle:?}: {error}; got {text:?}"),
            Err(_) => panic!("{needle:?} did not arrive within {within:?}; got {text:?}"),
        }
    }
    text
}

// D-SG-01 (SRD ING-02): a chunk the engine has produced reaches the caller while the engine is
// still working on the rest, and the final usage chunk passes through. If Stargate or Pylon
// buffered the response, the first read below would time out because the engine does not
// produce its second part until the caller has the first.
#[tokio::test]
async fn streamed_chunks_reach_the_caller_before_the_engine_finishes() {
    let release = Arc::new(Notify::new());
    let engine_release = release.clone();
    let engine = Router::new().route("/health", health_route()).route(
        "/v1/chat/completions",
        post(move |request: Request| {
            let release = engine_release.clone();
            async move {
                let _ = axum::body::to_bytes(request.into_body(), 1024 * 1024).await;
                let events = async_stream::stream! {
                    yield Ok::<_, Infallible>(chunk_event("first"));
                    release.notified().await;
                    yield Ok(chunk_event("second"));
                    yield Ok(usage_event());
                    yield Ok(Bytes::from_static(b"data: [DONE]\n\n"));
                };
                Response::builder()
                    .header("content-type", "text/event-stream")
                    .body(Body::from_stream(events))
                    .unwrap()
            }
        }),
    );
    let chain = Chain::start("test-sg-request-contract-stream", engine).await;

    let mut response = chain.chat("req-stream").send().await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    // The engine is held at `release`: only an unbuffered path can deliver this.
    let mut text = read_until(&mut response, "first", Duration::from_secs(5)).await;
    assert!(
        !text.contains("second"),
        "the engine had not produced it yet"
    );

    release.notify_one();
    text.push_str(&read_until(&mut response, "[DONE]", Duration::from_secs(5)).await);
    assert!(text.contains("second"));
    assert!(
        text.contains("\"usage\""),
        "the final usage chunk must pass through: {text:?}"
    );
    assert_eq!(
        response.chunk().await.unwrap(),
        None,
        "the stream ends cleanly after [DONE]"
    );
    chain.shutdown().await;
}

/// A raw HTTP/1.1 engine for the broken stream: it answers a chat request with one SSE chunk,
/// then closes the connection without the terminating chunk, as a crashed engine does. Answers
/// health probes normally.
async fn start_breaking_engine() -> (SocketAddr, JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let task = tokio::spawn(async move {
        loop {
            let Ok((mut socket, _)) = listener.accept().await else {
                return;
            };
            tokio::spawn(async move {
                let mut head = Vec::new();
                let mut byte = [0u8; 1];
                while !head.ends_with(b"\r\n\r\n") {
                    match socket.read(&mut byte).await {
                        Ok(1) => head.push(byte[0]),
                        _ => return,
                    }
                }
                if head.starts_with(b"GET ") {
                    let _ = socket
                        .write_all(
                            b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\nconnection: close\r\n\r\nok",
                        )
                        .await;
                    return;
                }
                let first = chunk_event("before the break");
                let mut response = b"HTTP/1.1 200 OK\r\ncontent-type: text/event-stream\r\ntransfer-encoding: chunked\r\n\r\n".to_vec();
                response.extend_from_slice(format!("{:x}\r\n", first.len()).as_bytes());
                response.extend_from_slice(&first);
                response.extend_from_slice(b"\r\n");
                let _ = socket.write_all(&response).await;
                tokio::time::sleep(Duration::from_millis(200)).await;
                // Closed here, mid-body: no terminating chunk, no [DONE].
            });
        }
    });
    (addr, task)
}

// D-SG-01 (SRD ING-03): a stream that breaks after the pool accepted the request must not end as
// a complete stream. Today Stargate has no way to say so inside the stream (it ends the body with
// a transport error, not an `event: error`), so this asserts only the part that holds: the caller
// does not see a clean end of stream, and never sees `[DONE]`. The SSE error event itself is not
// built; see VERIFY-REPORT.md.
#[tokio::test]
async fn a_stream_that_breaks_after_acceptance_is_not_a_clean_end() {
    let (engine_addr, engine) = start_breaking_engine().await;
    let chain =
        Chain::start_with_engine_task("test-sg-request-contract-break", engine_addr, engine).await;

    let mut response = chain.chat("req-break").send().await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let mut text = String::new();
    let end = loop {
        match tokio::time::timeout(Duration::from_secs(10), response.chunk()).await {
            Ok(Ok(Some(chunk))) => text.push_str(&String::from_utf8_lossy(&chunk)),
            Ok(Ok(None)) => break Ok(()),
            Ok(Err(error)) => break Err(error.to_string()),
            Err(_) => panic!("the broken stream neither ended nor failed; got {text:?}"),
        }
    };
    assert!(text.contains("before the break"), "got {text:?}");
    assert!(!text.contains("[DONE]"));
    assert!(
        end.is_err() || text.contains("event: error"),
        "a broken stream ended as a normal, complete stream: {text:?}"
    );
    chain.shutdown().await;
}

// D-SG-05 (SRD ING-10): when the caller disconnects, the engine request is cancelled. The engine
// below streams for as long as its request lives and reports when the request is dropped.
#[tokio::test]
async fn caller_disconnect_cancels_the_engine_request() {
    let (dropped_tx, dropped_rx) = tokio::sync::oneshot::channel::<()>();
    let dropped_tx = Arc::new(std::sync::Mutex::new(Some(dropped_tx)));
    let engine = Router::new().route("/health", health_route()).route(
        "/v1/chat/completions",
        post(move |request: Request| {
            let dropped_tx = dropped_tx.clone();
            async move {
                let _ = axum::body::to_bytes(request.into_body(), 1024 * 1024).await;
                let guard = NotifyOnDrop(dropped_tx.lock().unwrap().take());
                let events = async_stream::stream! {
                    let _guard = guard;
                    loop {
                        yield Ok::<_, Infallible>(chunk_event("tick"));
                        tokio::time::sleep(Duration::from_millis(50)).await;
                    }
                };
                Response::builder()
                    .header("content-type", "text/event-stream")
                    .body(Body::from_stream(events))
                    .unwrap()
            }
        }),
    );
    let chain = Chain::start("test-sg-request-contract-cancel", engine).await;

    let mut response = chain.chat("req-cancel").send().await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    read_until(&mut response, "tick", Duration::from_secs(5)).await;

    let disconnected_at = Instant::now();
    drop(response);
    // ING-10 names a bound (SDD: 1 s) for releasing the work; the engine request is the work.
    let cancelled = tokio::time::timeout(Duration::from_secs(1), dropped_rx).await;
    assert!(
        cancelled.is_ok(),
        "the engine request still ran {:?} after the caller disconnected",
        disconnected_at.elapsed()
    );
    chain.shutdown().await;
}

struct NotifyOnDrop(Option<tokio::sync::oneshot::Sender<()>>);

impl Drop for NotifyOnDrop {
    fn drop(&mut self) {
        if let Some(tx) = self.0.take() {
            let _ = tx.send(());
        }
    }
}

// D-SG-02 (SRD ING-04, ING-05), D-API-02 (SRD ING-11, ING-17): what the engine receives through
// Stargate and Pylon. The caller's request ID and trace context arrive; the caller's session key
// arrives; no `x-stargate-*` header the caller sent (control headers, spoofed deadline or queue
// estimate) arrives, nor anything Stargate itself sends to the pool.
#[tokio::test]
async fn the_engine_gets_request_id_trace_and_session_key_and_no_control_headers() {
    let seen: Arc<std::sync::Mutex<Option<HeaderMap>>> = Arc::default();
    let engine_seen = seen.clone();
    let engine = Router::new().route("/health", health_route()).route(
        "/v1/chat/completions",
        post(move |request: Request| {
            let seen = engine_seen.clone();
            async move {
                let (parts, body) = request.into_parts();
                let _ = axum::body::to_bytes(body, 1024 * 1024).await;
                *seen.lock().unwrap() = Some(parts.headers);
                Response::builder()
                    .header("content-type", "text/event-stream")
                    .body(Body::from("data: [DONE]\n\n"))
                    .unwrap()
            }
        }),
    );
    let chain = Chain::start("test-sg-request-contract-headers", engine).await;

    let trace_id = "4bf92f3577b34da6a3ce929d0e0e4736";
    let response = chain
        .chat("req-contract-1")
        .header("traceparent", format!("00-{trace_id}-00f067aa0ba902b7-01"))
        .header("x-dynamo-session-id", "session-from-caller")
        .header("x-stargate-deadline-ms", "1")
        .header("x-stargate-expected-queue-ms", "999999")
        .header("x-stargate-conversation-key", "ck2:0000000000000000")
        .header("x-stargate-retryable", "true")
        .header("x-stargate-auth-token", "caller-supplied")
        .header("x-stargate-future-control", "anything")
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let _ = response.text().await;

    let headers = seen
        .lock()
        .unwrap()
        .clone()
        .expect("the engine must have received the request");
    assert_eq!(headers["x-request-id"], "req-contract-1");
    let traceparent = headers["traceparent"].to_str().unwrap();
    assert!(
        traceparent.split('-').nth(1) == Some(trace_id),
        "the engine must continue the caller's trace, got {traceparent}"
    );
    assert_eq!(headers["x-dynamo-session-id"], "session-from-caller");
    let internal: Vec<_> = headers
        .keys()
        .filter(|name| name.as_str().starts_with("x-stargate-"))
        .collect();
    assert!(
        internal.is_empty(),
        "internal headers reached the engine: {internal:?}"
    );
    chain.shutdown().await;
}

// D-API-02 (SRD SEC-L2-07): a caller's credentials (`authorization`, `x-api-key`, `cookie`,
// `proxy-authorization`) never reach the engine, on chat completions, Responses and embeddings.
// Upstream authentication is off here, so Stargate itself is what removes them: the pool proxy
// forwards credentials on these routes.
#[tokio::test]
async fn caller_credentials_never_reach_the_engine() {
    let seen: Arc<std::sync::Mutex<Vec<(String, HeaderMap)>>> = Arc::default();
    let record = |seen: Arc<std::sync::Mutex<Vec<(String, HeaderMap)>>>| {
        post(move |request: Request| {
            let seen = seen.clone();
            async move {
                let (parts, body) = request.into_parts();
                let _ = axum::body::to_bytes(body, 1024 * 1024).await;
                seen.lock()
                    .unwrap()
                    .push((parts.uri.path().to_owned(), parts.headers));
                Response::builder()
                    .header("content-type", "text/event-stream")
                    .body(Body::from("data: [DONE]\n\n"))
                    .unwrap()
            }
        })
    };
    let engine = Router::new()
        .route("/health", health_route())
        .route("/v1/chat/completions", record(seen.clone()))
        .route("/v1/responses", record(seen.clone()))
        .route("/v1/embeddings", record(seen.clone()));
    let chain = Chain::start("test-sg-request-contract-credentials", engine).await;

    for (path, body) in [
        ("/v1/chat/completions", chat_body()),
        (
            "/v1/responses",
            serde_json::json!({"model": MODEL, "input": "hi", "stream": true}),
        ),
        (
            "/v1/embeddings",
            serde_json::json!({"model": MODEL, "input": "hi"}),
        ),
    ] {
        let response = with_proxy_headers(
            reqwest::Client::new().post(format!("http://{}{path}", chain.http_addr)),
            MODEL,
            "req-credentials",
        )
        .header("authorization", "Bearer caller-secret")
        .header("x-api-key", "engine-secret")
        .header("cookie", "session=secret")
        .header("proxy-authorization", "Basic c2VjcmV0")
        .header("x-caller-visible", "kept")
        .json(&body)
        .send()
        .await
        .unwrap();
        assert_eq!(response.status(), StatusCode::OK, "{path}");
        let _ = response.text().await;
    }

    let seen = seen.lock().unwrap().clone();
    assert_eq!(seen.len(), 3, "every route reached the engine");
    for (path, headers) in seen {
        for credential in [
            "authorization",
            "x-api-key",
            "cookie",
            "proxy-authorization",
        ] {
            assert!(
                !headers.contains_key(credential),
                "{credential} reached the engine on {path}"
            );
        }
        assert_eq!(headers["x-caller-visible"], "kept", "{path}");
        assert_eq!(headers["x-request-id"], "req-credentials", "{path}");
    }
    chain.shutdown().await;
}

// D-SG-02 (SRD ING-04): through Stargate and Pylon, a request without `x-request-id` is served:
// the engine gets a UUIDv7 and the caller gets the same value back. A caller's ID reaches the
// engine and is echoed even when the engine answers with its own `x-request-id`, and a response
// Stargate generates (unknown model) carries the caller's ID too.
#[tokio::test]
async fn request_ids_are_created_when_absent_and_echoed_on_every_response() {
    let seen: Arc<std::sync::Mutex<Vec<HeaderMap>>> = Arc::default();
    let engine_seen = seen.clone();
    let engine = Router::new().route("/health", health_route()).route(
        "/v1/chat/completions",
        post(move |request: Request| {
            let seen = engine_seen.clone();
            async move {
                let (parts, body) = request.into_parts();
                let _ = axum::body::to_bytes(body, 1024 * 1024).await;
                seen.lock().unwrap().push(parts.headers);
                Response::builder()
                    .header("content-type", "text/event-stream")
                    .header("x-request-id", "engine-generated-id")
                    .body(Body::from("data: [DONE]\n\n"))
                    .unwrap()
            }
        }),
    );
    let chain = Chain::start("test-sg-request-contract-request-id", engine).await;
    let url = format!("http://{}/v1/chat/completions", chain.http_addr);

    let response = reqwest::Client::new()
        .post(&url)
        .header("x-model", MODEL)
        .header("x-input-tokens", "1")
        .json(&chat_body())
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let echoed = response.headers()["x-request-id"]
        .to_str()
        .unwrap()
        .to_owned();
    let _ = response.text().await;
    assert_eq!(
        uuid::Uuid::parse_str(&echoed).unwrap().get_version_num(),
        7,
        "{echoed}"
    );
    assert_eq!(seen.lock().unwrap()[0]["x-request-id"], echoed.as_str());

    let response = chain.chat("caller-request-id").send().await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(response.headers()["x-request-id"], "caller-request-id");
    let _ = response.text().await;
    assert_eq!(seen.lock().unwrap()[1]["x-request-id"], "caller-request-id");

    let response = with_proxy_headers(
        reqwest::Client::new().post(&url),
        "no-such-model",
        "unknown-model-id",
    )
    .json(&chat_body())
    .send()
    .await
    .unwrap();
    assert_eq!(response.status(), StatusCode::NOT_FOUND);
    assert_eq!(response.headers()["x-request-id"], "unknown-model-id");
    chain.shutdown().await;
}

// D-API-02 (SRD ING-11): through Stargate and Pylon, a request without `x-input-tokens` is served.
// Stargate estimates a quarter of the body length (the declared length, or the bytes it reads
// before placement for a chunked upload) and sends it as `x-input-tokens`, which Pylon's tunnel
// contract requires; the body reaches the engine unchanged.
#[tokio::test]
async fn a_request_without_input_tokens_is_served_with_an_estimate() {
    let seen: Arc<std::sync::Mutex<Vec<(HeaderMap, Bytes)>>> = Arc::default();
    let engine_seen = seen.clone();
    let engine = Router::new().route("/health", health_route()).route(
        "/v1/chat/completions",
        post(move |request: Request| {
            let seen = engine_seen.clone();
            async move {
                let (parts, body) = request.into_parts();
                let body = axum::body::to_bytes(body, 1024 * 1024).await.unwrap();
                seen.lock().unwrap().push((parts.headers, body));
                Response::builder()
                    .header("content-type", "text/event-stream")
                    .body(Body::from("data: [DONE]\n\n"))
                    .unwrap()
            }
        }),
    );
    let chain = Chain::start("test-sg-request-contract-input-tokens", engine).await;
    let body = serde_json::to_vec(&chat_body()).unwrap();
    let expected = body.len().div_ceil(4).to_string();

    for chunked in [false, true] {
        let request = reqwest::Client::new()
            .post(format!("http://{}/v1/chat/completions", chain.http_addr))
            .header("x-model", MODEL)
            .header("x-request-id", "req-no-input-tokens")
            .header("content-type", "application/json");
        let request = if chunked {
            let body = Bytes::from(body.clone());
            request.body(reqwest::Body::wrap_stream(futures::stream::once(
                async move { Ok::<_, std::io::Error>(body) },
            )))
        } else {
            request.body(body.clone())
        };
        let response = request.send().await.unwrap();
        assert_eq!(response.status(), StatusCode::OK, "chunked: {chunked}");
        let _ = response.text().await;
    }

    let seen = seen.lock().unwrap().clone();
    assert_eq!(seen.len(), 2);
    for (headers, received) in seen {
        assert_eq!(headers["x-input-tokens"], expected.as_str());
        assert_eq!(received, body);
    }
    chain.shutdown().await;
}

// D-SG-03 (SRD ING-09), D-SG-05 (SRD ING-10): through Stargate and Pylon, `x-request-timeout-ms`
// is the request's first-byte deadline: an engine that has not answered by then has its request
// cancelled (Pylon cancels at `x-stargate-deadline-ms`, and Stargate drops the attempt) and the
// caller gets 504 `upstream_timeout` at about the deadline, long before the 10 s
// `--quic-request-timeout-ms` of this chain. The deadline header never reaches the engine.
#[tokio::test]
async fn the_request_deadline_ends_the_engine_request_through_the_pool_proxy() {
    let (dropped_tx, dropped_rx) = tokio::sync::oneshot::channel::<()>();
    let dropped_tx = Arc::new(std::sync::Mutex::new(Some(dropped_tx)));
    let seen: Arc<std::sync::Mutex<Option<HeaderMap>>> = Arc::default();
    let engine_seen = seen.clone();
    let engine = Router::new().route("/health", health_route()).route(
        "/v1/chat/completions",
        post(move |request: Request| {
            let dropped_tx = dropped_tx.clone();
            let seen = engine_seen.clone();
            async move {
                let (parts, body) = request.into_parts();
                let _ = axum::body::to_bytes(body, 1024 * 1024).await;
                *seen.lock().unwrap() = Some(parts.headers);
                // Queued: no response head until the request is dropped.
                let _guard = NotifyOnDrop(dropped_tx.lock().unwrap().take());
                std::future::pending::<Response>().await
            }
        }),
    );
    let chain = Chain::start("test-sg-request-contract-deadline", engine).await;

    let started = Instant::now();
    let response = chain
        .chat("req-deadline")
        .header("x-request-timeout-ms", "500")
        .send()
        .await
        .unwrap();
    let answered = started.elapsed();
    assert_eq!(response.status(), StatusCode::GATEWAY_TIMEOUT);
    assert_eq!(
        response.headers()["x-stargate-error-code"],
        "upstream_timeout"
    );
    assert_eq!(response.headers()["x-request-id"], "req-deadline");
    assert!(
        answered >= Duration::from_millis(400) && answered < Duration::from_secs(3),
        "answered after {answered:?}"
    );
    tokio::time::timeout(Duration::from_secs(1), dropped_rx)
        .await
        .expect("the engine request ends within 1 s of the deadline")
        .unwrap();
    let headers = seen
        .lock()
        .unwrap()
        .clone()
        .expect("the engine got the request");
    assert!(!headers.contains_key("x-stargate-deadline-ms"));
    chain.shutdown().await;
}
