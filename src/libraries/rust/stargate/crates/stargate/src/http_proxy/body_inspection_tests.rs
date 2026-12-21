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

//! Proxy-level tests for request inspection before placement: SDD 3.2
//! D-SG-06, SDD 3.4 D-SG-11, D-SG-12, D-SG-31, D-SG-32, SDD 4.3 D-PERF-01.
//!
//! Requests run through `proxy_openai_request`, as in `reservation_tests`,
//! against raw QUIC tunnels that play the pool proxy: one tunnel per pool,
//! each recording the header block and the body bytes Stargate sends. The
//! pool a request reached is the `x-stargate-cluster-id` response header.
//!
//! The `ck2` golden vectors are read from the sibling `dynamo-pool-link`
//! checkout at the same path as the workspace's path dependency on it
//! (`Cargo.toml`, D-DEP-01); move both together.

use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use axum::body::{Body, Bytes};
use axum::extract::Request;
use axum::http::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode};
use dynamo_pool_link::conversation_key::{ConversationKey, Endpoint, PARSE_WINDOW_BYTES, ck2};
use dynamo_pool_link::headers::{
    HEADER_CALLER_ACCOUNT, HEADER_CLAUDE_CODE_SESSION_ID, HEADER_DYNAMO_SESSION_ID,
    HEADER_SESSION_ID, HEADER_STARGATE_CONVERSATION_KEY,
};
use parking_lot::Mutex;
use serde::Deserialize;
use stargate_proto::pb::{
    InferenceServerModelRegistration, InferenceServerRegistration, InferenceServerStatus,
    ModelStats,
};
use stargate_protocol::tunnel_contract::{
    HEADER_INPUT_TOKENS, HEADER_MODEL, HEADER_REQUEST_ID, HEADER_STARGATE_RETRY_REASON,
    HEADER_STARGATE_RETRYABLE,
};
use stargate_protocol::{RecvStream, SendStream, TunnelTransportProtocol};

use super::body_inspection::{PREFETCH_BYTES, inspect_request_body, placement_key};
use super::retry::{PrefetchOutcome, ReplayableRequestBody};
use super::stateful::{StatefulScan, scan_stateful_members};
use super::test_support::test_proxy_app_state_with_state;
use super::{OpenAiProxyEndpoint, ProxyAppState, make_router, proxy_openai_request};
use crate::auth::OpenAuthenticator;
use crate::load_balancer::{LoadBalancerConfig, LoadBalancerContext, LoadBalancerRouter};
use crate::routing_state::{RegistrationIdentity, RunningRegistration};
use crate::tunnel::{QuicHttpProxy, QuicTunnelConfig};

/// An L2 model: `first-turn-rendezvous`, with a load bound wide enough that
/// pending reservations of earlier requests never move a new conversation.
const KEYED: &str = "model-keyed";
/// `first-turn-rendezvous` with the removed `stateful_requests: pass` (D-SG-06), which no
/// longer has an effect.
const LEGACY_PASS: &str = "model-keyed-pass";
/// `power-of-n`: a deployment that is not L2.
const PLAIN: &str = "model-plain";
/// `power-of-n` with the removed `stateful_requests: refuse`.
const LEGACY_REFUSE: &str = "model-refusing";
/// The golden vectors' model, configured like `KEYED`.
const VECTOR_MODEL: &str = "llama-3.1-70b";
/// `wait-and-widen`: refuses locally when no pool has capacity within the wait budget
/// (`selection_tests`).
const WAITING: &str = "model-waiting";
const MODELS: [&str; 6] = [
    KEYED,
    LEGACY_PASS,
    PLAIN,
    LEGACY_REFUSE,
    VECTOR_MODEL,
    WAITING,
];
const ALGORITHM: &str = "first-turn-rendezvous";

const CHAT: OpenAiProxyEndpoint = OpenAiProxyEndpoint::CHAT_COMPLETIONS;
const RESPONSES: OpenAiProxyEndpoint = OpenAiProxyEndpoint::RESPONSES;

fn lb_config() -> LoadBalancerConfig {
    serde_json::from_str(&format!(
        r#"{{
            "default": "power-of-n",
            "models": {{
                "{KEYED}": {{"algorithm": "{ALGORITHM}", "load_bound_factor": 100.0}},
                "{LEGACY_PASS}": {{
                    "algorithm": "{ALGORITHM}",
                    "load_bound_factor": 100.0,
                    "stateful_requests": "pass"
                }},
                "{VECTOR_MODEL}": {{"algorithm": "{ALGORITHM}", "load_bound_factor": 100.0}},
                "{PLAIN}": "power-of-n",
                "{WAITING}": "wait-and-widen",
                "{LEGACY_REFUSE}": {{"algorithm": "power-of-n", "stateful_requests": "refuse"}}
            }}
        }}"#
    ))
    .expect("test load-balancer config should parse")
}

#[derive(Clone, Copy, Eq, PartialEq)]
enum Reply {
    /// Read the whole request body, then answer 200.
    AfterBody,
    /// Answer 200 as soon as the request head arrives, then drain the body.
    AfterHeaders,
}

/// What one pool received for one request.
#[derive(Clone, Debug)]
struct Received {
    headers: HeaderMap,
    body: Bytes,
}

impl Received {
    fn conversation_keys(&self) -> Vec<&HeaderValue> {
        self.headers
            .get_all(HEADER_STARGATE_CONVERSATION_KEY)
            .iter()
            .collect()
    }
}

/// A raw QUIC tunnel endpoint standing in for one pool's proxy.
struct MockPool {
    endpoint: quinn::Endpoint,
    received: Arc<Mutex<Vec<Received>>>,
    /// When set, the pool reads the body and then refuses with a retryable
    /// `503`, as Pylon's admission does, before any response byte.
    refuse: Arc<AtomicBool>,
    /// While `true`, the pool records a request but does not answer it
    /// (`selection_tests`: accepted work that is still running).
    hold: tokio::sync::watch::Sender<bool>,
    /// When set, the pool reads the body and answers with this instead (D-API-03 tests).
    answer: Arc<Mutex<Option<Answer>>>,
}

/// A response a mock pool sends instead of its default: status, headers and body chunks, each
/// chunk a separate tunnel body frame.
#[derive(Clone, Debug)]
struct Answer {
    status: u16,
    headers: Vec<(&'static str, String)>,
    chunks: Vec<Bytes>,
}

impl MockPool {
    fn start(reply: Reply) -> Self {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        let server_config = stargate_tls::build_quic_server_config(
            &stargate_tls::ServerTlsIdentity::SelfSigned,
            TunnelTransportProtocol::RawQuic.alpn_protocols(),
        )
        .expect("mock pool server config should build");
        let endpoint = quinn::Endpoint::server(server_config, "127.0.0.1:0".parse().unwrap())
            .expect("mock pool endpoint should bind");
        let received = Arc::new(Mutex::new(Vec::new()));
        let refuse = Arc::new(AtomicBool::new(false));
        let answer: Arc<Mutex<Option<Answer>>> = Arc::new(Mutex::new(None));
        let accept_answer = Arc::clone(&answer);
        let (hold, _) = tokio::sync::watch::channel(false);
        let accept_hold = hold.clone();
        let accept_endpoint = endpoint.clone();
        let accept_received = Arc::clone(&received);
        let accept_refuse = Arc::clone(&refuse);
        tokio::spawn(async move {
            while let Some(incoming) = accept_endpoint.accept().await {
                let received = Arc::clone(&accept_received);
                let refuse = Arc::clone(&accept_refuse);
                let answer = Arc::clone(&accept_answer);
                let hold = accept_hold.clone();
                tokio::spawn(async move {
                    let Ok(connection) = incoming.await else {
                        return;
                    };
                    while let Ok((send, recv)) = connection.accept_bi().await {
                        let refuse = refuse.load(Ordering::SeqCst);
                        let answer = answer.lock().clone();
                        tokio::spawn(serve_stream(
                            send,
                            recv,
                            reply,
                            refuse,
                            answer,
                            Arc::clone(&received),
                            hold.subscribe(),
                        ));
                    }
                });
            }
        });
        Self {
            endpoint,
            received,
            refuse,
            hold,
            answer,
        }
    }

    fn url(&self) -> String {
        format!("quic://{}", self.endpoint.local_addr().unwrap())
    }

    fn received(&self) -> Vec<Received> {
        self.received.lock().clone()
    }
}

impl Drop for MockPool {
    fn drop(&mut self) {
        self.endpoint.close(0u32.into(), b"test complete");
    }
}

async fn serve_stream(
    quinn_send: quinn::SendStream,
    quinn_recv: quinn::RecvStream,
    reply: Reply,
    refuse: bool,
    answer: Option<Answer>,
    received: Arc<Mutex<Vec<Received>>>,
    mut hold: tokio::sync::watch::Receiver<bool>,
) {
    let mut recv = RecvStream::new(quinn_recv);
    let Ok(headers) = recv.recv_header().await else {
        return;
    };
    let mut body = Vec::new();
    if reply == Reply::AfterBody || refuse || answer.is_some() {
        while let Ok(frame) = recv.recv_body().await {
            match frame.into_body() {
                Some(chunk) => body.extend_from_slice(&chunk),
                None => break,
            }
        }
    }
    received.lock().push(Received {
        headers,
        body: Bytes::from(body),
    });
    // Accepted, not yet answered: stays in flight until the hold is released.
    let _ = hold.wait_for(|held| !*held).await;
    if let Some(answer) = answer {
        let mut headers = HeaderMap::new();
        headers.insert(
            HeaderName::from_static("x-status"),
            HeaderValue::from(answer.status),
        );
        for (name, value) in &answer.headers {
            headers.append(
                HeaderName::from_static(name),
                HeaderValue::from_str(value).unwrap(),
            );
        }
        let mut send = SendStream::new(quinn_send);
        if send.send_header(headers).await.is_ok() {
            for chunk in answer.chunks {
                if send.send_body(chunk).await.is_err() {
                    return;
                }
            }
            let _ = send.finish();
        }
        return;
    }
    let mut response_headers = HeaderMap::new();
    response_headers.insert(
        HeaderName::from_static("x-status"),
        HeaderValue::from(if refuse { 503u16 } else { 200 }),
    );
    if refuse {
        response_headers.insert(
            HeaderName::from_static(HEADER_STARGATE_RETRYABLE),
            HeaderValue::from_static("true"),
        );
        response_headers.insert(
            HeaderName::from_static(HEADER_STARGATE_RETRY_REASON),
            HeaderValue::from_static("upstream_admission_rejected"),
        );
    }
    let mut send = SendStream::new(quinn_send);
    if send.send_header(response_headers).await.is_ok()
        && send.send_body(Bytes::from_static(b"{}")).await.is_ok()
    {
        let _ = send.finish();
    }
    // Keep reading, so Stargate can finish sending the body.
    while let Ok(frame) = recv.recv_body().await {
        if frame.into_body().is_none() {
            break;
        }
    }
}

/// The response to one proxied request.
struct Sent {
    status: StatusCode,
    headers: HeaderMap,
}

impl Sent {
    /// The pool (cluster) that served the request.
    fn pool(&self) -> String {
        self.headers
            .get("x-stargate-cluster-id")
            .unwrap_or_else(|| panic!("no pool for a {} response", self.status))
            .to_str()
            .unwrap()
            .to_owned()
    }
}

/// Pools registered with one proxy app; every pool serves every test model.
struct Fleet {
    app: ProxyAppState,
    pools: Vec<(String, MockPool, RunningRegistration)>,
    next_request: AtomicUsize,
}

fn idle_stats() -> ModelStats {
    ModelStats {
        last_mean_input_tps: 100.0,
        max_input_tps: Some(100.0),
        ..Default::default()
    }
}

/// No free engine slot and a short queue: takes continuing turns only.
fn new_full_stats() -> ModelStats {
    ModelStats {
        num_running_queries: 1,
        max_engine_concurrency: 1,
        ..idle_stats()
    }
}

impl Fleet {
    async fn start(pools: usize, reply: Reply) -> Self {
        Self::start_with_request_timeout(pools, reply, Duration::from_secs(5)).await
    }

    /// `request_timeout` is the response-head timeout
    /// (`--quic-request-timeout-ms`), which also caps the prefetch.
    async fn start_with_request_timeout(
        pools: usize,
        reply: Reply,
        request_timeout: Duration,
    ) -> Self {
        Self::start_with_state(
            pools,
            reply,
            request_timeout,
            Arc::new(crate::routing_state::StargateState::new()),
        )
        .await
    }

    /// [`Self::start_with_request_timeout`] on `state` (for example one with a drain set).
    async fn start_with_state(
        pools: usize,
        reply: Reply,
        request_timeout: Duration,
        state: Arc<crate::routing_state::StargateState>,
    ) -> Self {
        let mut app = test_proxy_app_state_with_state(lb_config(), state);
        // The shared fixture uses 10 ms tunnel timeouts because it never
        // dials a backend; these tests complete real QUIC requests.
        app.quic_proxy = Arc::new(
            QuicHttpProxy::new(
                QuicTunnelConfig {
                    connect_timeout: Duration::from_secs(5),
                    request_timeout,
                    direct_quic_connections: 1,
                    tls_cert_pem: None,
                    server_tls_identity: stargate_tls::ServerTlsIdentity::SelfSigned,
                    server_identity_reloader: None,
                    tls_reload_interval: stargate_tls::DEFAULT_TLS_RELOAD_INTERVAL,
                    quic_insecure: true,
                    tunnel_protocol: TunnelTransportProtocol::RawQuic,
                    reverse_tunnel_liveness: Default::default(),
                },
                Arc::new(OpenAuthenticator),
            )
            .expect("quic proxy should initialize"),
        );
        let mut fleet = Self {
            app,
            pools: Vec::new(),
            next_request: AtomicUsize::new(0),
        };
        for index in 0..pools {
            fleet.add_pool(&format!("pool-{index}"), reply).await;
        }
        fleet
    }

    /// Registers one more pool under `cluster_id`, serving every test model with idle stats.
    /// An ID with `/` is an authenticated pool ID (`<cluster>/<namespace>/<service account>`),
    /// registered as that pool's, as control-stream pools are; any other is a legacy cluster.
    async fn add_pool(&mut self, cluster_id: &str, reply: Reply) {
        let mock = MockPool::start(reply);
        let running = self
            .app
            .state
            .begin_registration(&RegistrationIdentity {
                inference_server_id: format!("{cluster_id}-replica"),
                cluster_id: cluster_id.to_owned(),
                inference_server_url: mock.url(),
                routing_key: None,
                reverse_tunnel: false,
                pool_id: cluster_id.contains('/').then(|| cluster_id.to_owned()),
            })
            .expect("registration should begin");
        self.pools.push((cluster_id.to_owned(), mock, running));
        self.report(self.pools.len() - 1, idle_stats()).await;
    }

    async fn report(&self, index: usize, stats: ModelStats) {
        let update = InferenceServerRegistration {
            models: MODELS
                .into_iter()
                .map(|model| {
                    (
                        model.to_owned(),
                        InferenceServerModelRegistration {
                            status: InferenceServerStatus::Active.into(),
                            stats: Some(stats.clone()),
                        },
                    )
                })
                .collect(),
            ..Default::default()
        };
        self.app
            .state
            .apply_registration_update(
                &self.pools[index].2,
                &update,
                false,
                Some(Duration::from_millis(1)),
            )
            .await;
    }

    async fn set_stats(&self, pool: &str, stats: ModelStats) {
        let index = self
            .pools
            .iter()
            .position(|(cluster_id, _, _)| cluster_id == pool)
            .expect("known pool");
        self.report(index, stats).await;
    }

    fn request(
        &self,
        endpoint: OpenAiProxyEndpoint,
        model: &str,
        headers: &[(&str, &str)],
        body: Body,
    ) -> Request {
        let request_id = self.next_request.fetch_add(1, Ordering::Relaxed);
        let mut builder = Request::builder()
            .method(Method::POST)
            .uri(endpoint.path)
            .header(HEADER_REQUEST_ID, format!("req-{request_id}"))
            .header(HEADER_MODEL, model)
            .header(HEADER_INPUT_TOKENS, "1")
            .header("content-type", "application/json");
        for (name, value) in headers {
            builder = builder.header(*name, *value);
        }
        builder.body(body).expect("request should build")
    }

    async fn send(
        &self,
        endpoint: OpenAiProxyEndpoint,
        model: &str,
        headers: &[(&str, &str)],
        body: impl Into<Body>,
    ) -> Sent {
        let request = self.request(endpoint, model, headers, body.into());
        let response = proxy_openai_request(self.app.clone(), request, endpoint).await;
        let status = response.status();
        let headers = response.headers().clone();
        // Drain the response so the request finishes before the next one.
        let _ = axum::body::to_bytes(response.into_body(), usize::MAX).await;
        Sent { status, headers }
    }

    /// Sends a chat request that must succeed; returns the pool and what it received.
    async fn chat(&self, model: &str, headers: &[(&str, &str)], body: &str) -> (String, Received) {
        let sent = self.send(CHAT, model, headers, body.to_owned()).await;
        assert_eq!(sent.status, StatusCode::OK, "{body}");
        let pool = sent.pool();
        (pool.clone(), self.last_received(&pool))
    }

    /// Publishes `pool`'s drain deadline to placement, as its control sessions do (D-SG-23).
    fn set_drain(&self, pool: &str, deadline: Option<std::time::Instant>) {
        self.pools
            .iter()
            .find(|(cluster_id, _, _)| cluster_id == pool)
            .expect("known pool")
            .2
            .generation()
            .set_pool_drain_deadline(deadline);
    }

    /// Publishes `pool`'s region to placement as its control sessions do (D-SG-12): sets it, then
    /// applies an update with idle stats, which rebuilds the pool's snapshots.
    async fn set_region(&self, pool: &str, region: &str) {
        let index = self
            .pools
            .iter()
            .position(|(cluster_id, _, _)| cluster_id == pool)
            .expect("known pool");
        self.pools[index].2.generation().set_pool_region(region);
        self.report(index, idle_stats()).await;
    }

    fn set_refusing(&self, pool: &str, refuse: bool) {
        self.pools
            .iter()
            .find(|(cluster_id, _, _)| cluster_id == pool)
            .expect("known pool")
            .1
            .refuse
            .store(refuse, Ordering::SeqCst);
    }

    fn other_pool(&self, pool: &str) -> String {
        self.pools
            .iter()
            .map(|(cluster_id, _, _)| cluster_id.clone())
            .find(|cluster_id| cluster_id != pool)
            .expect("a second pool")
    }

    fn last_received(&self, pool: &str) -> Received {
        self.pools
            .iter()
            .find(|(cluster_id, _, _)| cluster_id == pool)
            .and_then(|(_, mock, _)| mock.received().pop())
            .expect("the serving pool should have received the request")
    }

    fn total_received(&self) -> usize {
        self.pools
            .iter()
            .map(|(_, mock, _)| mock.received().len())
            .sum()
    }

    fn selections(&self, model: &str, selection: &str) -> u64 {
        self.app
            .metrics
            .routing_selections_total(None, model, ALGORITHM, selection)
            .get()
    }

    fn keys(&self, model: &str, source: &str, result: &str, turn: &str) -> u64 {
        self.app
            .metrics
            .conversation_keys_total(None, model, source, result, turn)
            .get()
    }

    /// Every `conversation_keys_total` series for `model`.
    fn key_series(&self, model: &str) -> usize {
        self.series("stargate_conversation_keys_total", model)
    }

    /// Every series of the metric `name` for `model`.
    fn series(&self, name: &str, model: &str) -> usize {
        self.app
            .metrics
            .registry()
            .gather()
            .iter()
            .filter(|family| family.name() == name)
            .flat_map(|family| family.get_metric())
            .filter(|metric| {
                metric
                    .get_label()
                    .iter()
                    .any(|label| label.name() == "model" && label.value() == model)
            })
            .count()
    }

    async fn shutdown(self) {
        for (_, _, running) in self.pools {
            self.app.state.end_registration(running).await;
        }
    }
}

fn chat_body(system: &str, turns: &[(&str, &str)]) -> String {
    let mut messages = vec![serde_json::json!({"role": "system", "content": system})];
    for (role, content) in turns {
        messages.push(serde_json::json!({"role": role, "content": content}));
    }
    serde_json::json!({"model": "ignored", "messages": messages, "stream": true}).to_string()
}

fn first_turn(conversation: usize) -> String {
    chat_body(
        "You are a coding agent.",
        &[("user", &format!("Fix bug {conversation}."))],
    )
}

fn continuing_turn(conversation: usize) -> String {
    chat_body(
        "You are a coding agent.",
        &[
            ("user", &format!("Fix bug {conversation}.")),
            ("assistant", "Done; the test passes."),
            ("user", "Now add a regression test."),
        ],
    )
}

/// A chat body without a ck2 key: a tool result comes before the first user message.
fn keyless(variant: usize) -> String {
    serde_json::json!({
        "messages": [
            {"role": "tool", "tool_call_id": "call-1", "content": format!("result {variant}")},
            {"role": "user", "content": "Continue."}
        ],
        "stream": true
    })
    .to_string()
}

/// A Messages body without a ck2 key: an assistant message comes before the first user message.
fn keyless_messages(variant: usize) -> String {
    serde_json::json!({
        "max_tokens": 64,
        "messages": [
            {"role": "assistant", "content": format!("example {variant}")},
            {"role": "user", "content": "Continue."}
        ],
        "stream": true
    })
    .to_string()
}

fn expected_key(body: &str) -> ConversationKey {
    ck2(Endpoint::ChatCompletions, body.as_bytes(), "", KEYED).expect("body should have a ck2 key")
}

// ---------------------------------------------------------------------------
// Golden vectors

#[derive(Deserialize)]
struct VectorFile {
    spec: String,
    vectors: Vec<Vector>,
}

#[derive(Deserialize)]
struct Vector {
    name: String,
    endpoint: String,
    caller_account: String,
    model: String,
    body: serde_json::Value,
    expected: Option<String>,
    no_key: Option<String>,
    turn: String,
}

impl Vector {
    fn endpoint(&self) -> (Endpoint, OpenAiProxyEndpoint) {
        match self.endpoint.as_str() {
            "chat_completions" => (Endpoint::ChatCompletions, CHAT),
            "responses" => (Endpoint::Responses, RESPONSES),
            "completions" => (Endpoint::Completions, OpenAiProxyEndpoint::COMPLETIONS),
            // D-SG-11 (SRD SEL-15): Messages are keyed since ck2.
            "messages" => (Endpoint::Messages, OpenAiProxyEndpoint::MESSAGES),
            other => panic!("unknown endpoint {other:?} in ck2.json"),
        }
    }

    /// The exact body bytes (the vector file's `body` format, see its `about`).
    fn body(&self) -> Vec<u8> {
        fn part(part: &serde_json::Value) -> Vec<u8> {
            if let Some(text) = part.as_str() {
                return text.as_bytes().to_vec();
            }
            if let (Some(repeat), Some(times)) = (part["repeat"].as_str(), part["times"].as_u64()) {
                return repeat.repeat(times as usize).into_bytes();
            }
            let hex = part["hex"]
                .as_str()
                .expect("a body part is text, repeat or hex");
            (0..hex.len())
                .step_by(2)
                .map(|at| u8::from_str_radix(&hex[at..at + 2], 16).unwrap())
                .collect()
        }
        match &self.body {
            serde_json::Value::String(text) => text.as_bytes().to_vec(),
            serde_json::Value::Array(parts) => parts.iter().flat_map(part).collect(),
            other => panic!("{}: body must be a string or parts: {other}", self.name),
        }
    }

    fn result_label(&self) -> &str {
        self.no_key.as_deref().unwrap_or("keyed")
    }

    fn source_label(&self) -> &str {
        if self.expected.is_some() {
            "ck2"
        } else {
            "none"
        }
    }
}

fn vectors() -> Vec<Vector> {
    let file: VectorFile = serde_json::from_str(include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../../../../../../../ai-dynamo/dynamo-l2/lib/global/pool-link/tests/vectors/ck2.json"
    )))
    .expect("ck2.json should parse");
    assert_eq!(file.spec, "ck2");
    assert!(
        file.vectors.len() >= 20,
        "the vector set must cover the spec"
    );
    file.vectors
}

/// Splits `bytes` into chunks of varying sizes, as a network would deliver them.
fn chunked(bytes: &[u8]) -> Body {
    const SIZES: [usize; 5] = [1, 7, 4096, 3, 65_536];
    let mut chunks = Vec::new();
    let mut at = 0;
    for size in SIZES.iter().cycle() {
        if at >= bytes.len() {
            break;
        }
        let end = (at + size).min(bytes.len());
        chunks.push(Ok::<_, std::io::Error>(Bytes::copy_from_slice(
            &bytes[at..end],
        )));
        at = end;
    }
    Body::from_stream(futures::stream::iter(chunks))
}

// D-SG-31, D-SG-11 (SRD SEL-06, SEL-15, SVC-04): every golden vector, delivered in
// chunks, reaches `scan` as its exact bytes through the prefetch, gives the vector's key
// or no-key reason and turn, and is sent on unchanged.
#[tokio::test]
async fn golden_vectors_reach_the_scan_as_the_exact_request_body() {
    for vector in vectors() {
        let bytes = vector.body();
        let (endpoint, _) = vector.endpoint();
        let mut replay_body =
            ReplayableRequestBody::new(&HeaderMap::new(), chunked(&bytes), 64 << 20).unwrap();
        assert_eq!(
            replay_body
                .prefetch(PREFETCH_BYTES, Instant::now() + Duration::from_secs(60))
                .await,
            PrefetchOutcome::Complete
        );
        let prefetched = replay_body.prefetched().expect("prefetch should succeed");
        assert!(
            prefetched.len() == bytes.len() || prefetched.len() > PARSE_WINDOW_BYTES,
            "{}: the prefetch must cover the window",
            vector.name
        );
        assert_eq!(prefetched, &bytes[..prefetched.len()], "{}", vector.name);

        let mut headers = HeaderMap::new();
        headers.insert(
            HeaderName::from_static(HEADER_CALLER_ACCOUNT),
            HeaderValue::from_str(&vector.caller_account).unwrap(),
        );
        let salt = super::body_inspection::caller_account_salt(&headers, None);
        let key = placement_key(
            Some(endpoint),
            Some(prefetched),
            &headers,
            &vector.model,
            &salt,
        );
        assert_eq!(
            key.ck2.map(|key| key.to_string()),
            vector.expected,
            "{}: key",
            vector.name
        );
        assert_eq!(
            key.result.as_str(),
            vector.result_label(),
            "{}",
            vector.name
        );
        assert_eq!(
            key.source.as_str(),
            vector.source_label(),
            "{}",
            vector.name
        );
        assert_eq!(key.turn.as_str(), vector.turn, "{}: turn", vector.name);

        let sent = axum::body::to_bytes(replay_body.body_for_attempt().unwrap(), usize::MAX)
            .await
            .unwrap();
        assert_eq!(sent, bytes, "{}: body sent to the pool", vector.name);
    }
}

// D-SG-31, D-SG-11, D-SG-06 (SRD SEL-06, SEL-15, ING-12): end to end, the pool receives
// each vector's exact body with its key as x-stargate-conversation-key, and the scan
// outcome is counted; stateful Responses vectors are refused before any pool.
#[tokio::test]
async fn golden_vectors_through_the_proxy() {
    let fleet = Fleet::start(1, Reply::AfterBody).await;
    let mut refused = 0;
    for vector in vectors() {
        let bytes = vector.body();
        let (_, endpoint) = vector.endpoint();
        let received_before = fleet.total_received();
        let counted_before = fleet.keys(
            &vector.model,
            vector.source_label(),
            vector.result_label(),
            &vector.turn,
        );
        let sent = fleet
            .send(
                endpoint,
                &vector.model,
                &[(HEADER_CALLER_ACCOUNT, &vector.caller_account)],
                bytes.clone(),
            )
            .await;

        // D-SG-06 (SRD ING-12): an undetermined Responses body fails closed with 400.
        if endpoint.path == RESPONSES.path
            && matches!(scan_stateful_members(&bytes), StatefulScan::Undetermined(_))
        {
            assert_eq!(sent.status, StatusCode::BAD_REQUEST, "{}", vector.name);
            assert_eq!(
                sent.headers["x-stargate-error-code"], "invalid_request",
                "{}",
                vector.name
            );
            assert_eq!(fleet.total_received(), received_before, "{}", vector.name);
            continue;
        }
        if endpoint.path == RESPONSES.path
            && matches!(scan_stateful_members(&bytes), StatefulScan::Stateful(_))
        {
            assert_eq!(sent.status, StatusCode::BAD_REQUEST, "{}", vector.name);
            assert_eq!(
                sent.headers["x-stargate-error-code"], "stateful_request_unsupported",
                "{}",
                vector.name
            );
            assert_eq!(fleet.total_received(), received_before, "{}", vector.name);
            refused += 1;
            continue;
        }
        assert_eq!(sent.status, StatusCode::OK, "{}", vector.name);
        let received = fleet.last_received(&sent.pool());
        assert_eq!(received.body, bytes, "{}: body", vector.name);
        assert_eq!(
            received
                .conversation_keys()
                .iter()
                .map(|value| value.to_str().unwrap().to_owned())
                .collect::<Vec<_>>(),
            vector.expected.iter().cloned().collect::<Vec<_>>(),
            "{}: x-stargate-conversation-key",
            vector.name
        );
        assert_eq!(
            fleet.keys(
                &vector.model,
                vector.source_label(),
                vector.result_label(),
                &vector.turn
            ),
            counted_before + 1,
            "{}: conversation_keys_total",
            vector.name
        );
    }
    assert!(refused > 0, "the vectors include stateful Responses bodies");
    fleet.shutdown().await;
}

// ---------------------------------------------------------------------------
// Placement

// D-SG-12, D-SG-11 (SRD SEL-05, SEL-06, SEL-15, UC-1): both turns of a conversation land on
// the same pool through first-turn-rendezvous, with no hint, and conversations spread.
#[tokio::test]
async fn turns_of_one_conversation_land_on_the_same_pool() {
    let fleet = Fleet::start(4, Reply::AfterBody).await;
    let mut homes = HashSet::new();
    for conversation in 0..8 {
        let first = first_turn(conversation);
        let (first_pool, first_received) = fleet.chat(KEYED, &[], &first).await;
        let (next_pool, next_received) =
            fleet.chat(KEYED, &[], &continuing_turn(conversation)).await;

        assert_eq!(first_pool, next_pool, "conversation {conversation}");
        let key = expected_key(&first).to_header_value();
        assert_eq!(first_received.conversation_keys(), [&key]);
        assert_eq!(next_received.conversation_keys(), [&key]);
        homes.insert(first_pool);
    }
    assert!(
        homes.len() > 1,
        "eight conversations all homed on {homes:?}"
    );
    assert_eq!(fleet.keys(KEYED, "ck2", "keyed", "first"), 8);
    assert_eq!(fleet.keys(KEYED, "ck2", "keyed", "continuing"), 8);
    assert_eq!(fleet.selections(KEYED, "home"), 16);
    fleet.shutdown().await;
}

// D-SG-12 (SRD SEL-05, SEL-15): the turn flag reaches placement. With its home pool
// new-full, a new conversation walks on, while a continuing turn without a hint stays home.
#[tokio::test]
async fn continuing_turn_without_a_hint_stays_on_a_new_full_home() {
    let fleet = Fleet::start(4, Reply::AfterBody).await;
    let (home, _) = fleet.chat(KEYED, &[], &first_turn(1)).await;
    fleet.set_stats(&home, new_full_stats()).await;

    let (new_conversation, _) = fleet.chat(KEYED, &[], &first_turn(1)).await;
    assert_ne!(
        new_conversation, home,
        "a new conversation must walk past a new-full home"
    );
    assert_eq!(fleet.selections(KEYED, "walk"), 1);

    let (continuing, received) = fleet.chat(KEYED, &[], &continuing_turn(1)).await;
    assert_eq!(continuing, home, "a continuing turn stays home");
    assert_eq!(
        received.conversation_keys(),
        [&expected_key(&first_turn(1)).to_header_value()]
    );
    assert_eq!(fleet.selections(KEYED, "home"), 2);
    fleet.shutdown().await;
}

// D-SG-32 (SRD SEL-05, SEL-06, PXY-14, ING-17), D-API-02 (SRD ING-17): with a session key and a
// ck2, ck2 places the pool; the session header reaches the pool unchanged next to the conversation key,
// and conversations that share one session ID still spread over pools.
#[tokio::test]
async fn ck2_places_the_pool_when_the_caller_also_sends_a_session_key() {
    let fleet = Fleet::start(4, Reply::AfterBody).await;
    let mut pools = HashSet::new();
    for conversation in 0..8 {
        let body = first_turn(conversation);
        let (without, _) = fleet.chat(KEYED, &[], &body).await;
        let (with, received) = fleet
            .chat(KEYED, &[(HEADER_SESSION_ID, "shared-session")], &body)
            .await;
        assert_eq!(with, without, "conversation {conversation}");
        assert_eq!(received.headers[HEADER_SESSION_ID], "shared-session");
        assert!(!received.headers.contains_key(HEADER_DYNAMO_SESSION_ID));
        assert_eq!(
            received.conversation_keys(),
            [&expected_key(&body).to_header_value()]
        );
        pools.insert(with);
    }
    assert!(
        pools.len() > 1,
        "one session ID piled every conversation on {pools:?}"
    );
    assert_eq!(fleet.keys(KEYED, "sk1", "keyed", "first"), 0);
    fleet.shutdown().await;
}

// D-SG-11, D-SG-31, D-SG-32 (SRD UC-1, SEL-06, ING-17), D-API-02 (SRD ING-17): without a ck2 the
// caller's session key places the request as sk1, on every endpoint, and no conversation key is
// sent.
#[tokio::test]
async fn session_key_places_requests_without_ck2() {
    let fleet = Fleet::start(4, Reply::AfterBody).await;
    let mut session_pool = None;
    for variant in 0..6 {
        let (pool, received) = fleet
            .chat(
                KEYED,
                &[(HEADER_SESSION_ID, "session-a")],
                &keyless(variant),
            )
            .await;
        assert_eq!(
            *session_pool.get_or_insert(pool.clone()),
            pool,
            "variant {variant}"
        );
        assert!(received.conversation_keys().is_empty());
        assert_eq!(received.headers[HEADER_SESSION_ID], "session-a");
    }
    assert_eq!(
        fleet.keys(KEYED, "sk1", "tool_call_before_user", "unknown"),
        6
    );
    // Ranked by the session key: rank 1 of its order, not the fallback algorithm.
    assert_eq!(fleet.selections(KEYED, "home"), 6);

    let mut pools = HashSet::new();
    for session in 0..8 {
        let session_id = format!("session-{session}");
        let (pool, _) = fleet
            .chat(KEYED, &[(HEADER_SESSION_ID, &session_id)], &keyless(0))
            .await;
        pools.insert(pool);
    }
    assert!(pools.len() > 1, "eight sessions all placed on {pools:?}");

    // A `/v1/messages` body without a ck2 (an assistant message first): its agent session
    // header places it.
    let messages = OpenAiProxyEndpoint::MESSAGES;
    let mut messages_pools = HashSet::new();
    for variant in 0..3 {
        let sent = fleet
            .send(
                messages,
                KEYED,
                &[(HEADER_CLAUDE_CODE_SESSION_ID, "claude-session")],
                keyless_messages(variant),
            )
            .await;
        assert_eq!(sent.status, StatusCode::OK);
        assert!(
            fleet
                .last_received(&sent.pool())
                .conversation_keys()
                .is_empty()
        );
        messages_pools.insert(sent.pool());
    }
    assert_eq!(messages_pools.len(), 1);
    assert_eq!(fleet.keys(KEYED, "sk1", "no_user_message", "unknown"), 3);

    // Neither: the fallback algorithm places it.
    let fallback_before = fleet.selections(KEYED, "fallback");
    let (_, received) = fleet.chat(KEYED, &[], &keyless(0)).await;
    assert!(received.conversation_keys().is_empty());
    assert_eq!(fleet.selections(KEYED, "fallback"), fallback_before + 1);
    assert_eq!(
        fleet.keys(KEYED, "none", "tool_call_before_user", "unknown"),
        1
    );
    fleet.shutdown().await;
}

// ---------------------------------------------------------------------------
// Header

// D-API-02, D-SG-31 (SRD ING-11, SEC-L2-07, SEL-06): a caller-supplied
// x-stargate-conversation-key never reaches a pool; only Stargate's own value does.
#[tokio::test]
async fn caller_conversation_key_is_stripped_and_replaced() {
    let fleet = Fleet::start(1, Reply::AfterBody).await;
    let forged = [(HEADER_STARGATE_CONVERSATION_KEY, "ck2:0000000000000000")];
    let body = first_turn(3);

    let (_, keyed) = fleet.chat(KEYED, &forged, &body).await;
    assert_eq!(
        keyed.conversation_keys(),
        [&expected_key(&body).to_header_value()]
    );

    let (_, keyless_received) = fleet.chat(KEYED, &forged, &keyless(0)).await;
    assert!(keyless_received.conversation_keys().is_empty());

    let (_, plain) = fleet.chat(PLAIN, &forged, &body).await;
    assert!(plain.conversation_keys().is_empty());
    fleet.shutdown().await;
}

// D-API-02 (SRD ING-11, ING-17): every `x-stargate-*` header a caller sends is removed on entry
// (the gateway's hints are consumed by Stargate, never forwarded), Stargate's own queue estimate
// and first-byte deadline (D-SG-03) replace forged ones, and the caller's session keys reach the
// pool unchanged.
#[tokio::test]
async fn caller_control_headers_never_reach_a_pool_and_session_keys_do() {
    let fleet = Fleet::start(1, Reply::AfterBody).await;
    let caller = [
        ("x-stargate-deadline-ms", "1"),
        ("x-stargate-expected-queue-ms", "999999"),
        ("x-stargate-retryable", "true"),
        ("x-stargate-retry-reason", "forged"),
        ("x-stargate-auth-token", "forged"),
        ("x-stargate-last-cluster-id", "pool-0"),
        ("x-stargate-max-wait-ms", "5000"),
        ("x-stargate-future-control", "forged"),
        (HEADER_DYNAMO_SESSION_ID, "session-dynamo"),
        (HEADER_SESSION_ID, "session-generic"),
        (HEADER_CLAUDE_CODE_SESSION_ID, "session-claude"),
        ("thread-id", "session-codex"),
    ];
    let (_, received) = fleet.chat(PLAIN, &caller, &keyless(0)).await;

    for name in received.headers.keys() {
        let name = name.as_str();
        assert!(
            !name.starts_with("x-stargate-")
                || matches!(
                    name,
                    "x-stargate-expected-queue-ms" | "x-stargate-deadline-ms"
                ),
            "a caller control header reached the pool: {name}"
        );
    }
    let deadlines: Vec<_> = received
        .headers
        .get_all("x-stargate-deadline-ms")
        .iter()
        .collect();
    assert_eq!(
        deadlines.len(),
        1,
        "only Stargate's deadline: {deadlines:?}"
    );
    assert_ne!(deadlines[0], "1", "the caller's deadline was forwarded");
    if let Some(estimate) = received.headers.get("x-stargate-expected-queue-ms") {
        assert_ne!(
            estimate, "999999",
            "the caller's queue estimate was forwarded"
        );
    }
    for (name, value) in [
        (HEADER_DYNAMO_SESSION_ID, "session-dynamo"),
        (HEADER_SESSION_ID, "session-generic"),
        (HEADER_CLAUDE_CODE_SESSION_ID, "session-claude"),
        ("thread-id", "session-codex"),
    ] {
        assert_eq!(received.headers[name], value, "{name}");
    }
    fleet.shutdown().await;
}

// ---------------------------------------------------------------------------
// Stateful requests

/// A Responses body whose stateful member follows about 300 KiB of other input, past the
/// 256 KiB conversation-key window. Written by hand: `serde_json` would sort the members.
fn late_member_body(member: &str) -> String {
    let tool = serde_json::json!({
        "type": "function",
        "name": "read_file",
        "description": "x".repeat(1000),
        "parameters": {"type": "object"}
    });
    let value = if member == "conversation" {
        r#"{"id":"conv_1"}"#
    } else {
        r#""resp_1""#
    };
    let body = format!(
        r#"{{"input":"Hi","tools":{},"{member}":{value},"stream":true}}"#,
        serde_json::to_string(&vec![tool; 300]).unwrap()
    );
    assert!(body.len() > 300 * 1024);
    body
}

// D-SG-06 (SRD ING-12): every stateful Responses request is refused before placement, for every
// model and load policy (the removed `stateful_requests` setting changes nothing), including a
// member after 300 KiB of input; `store: true` alone is not stateful.
#[tokio::test]
async fn stateful_responses_are_refused_before_placement() {
    let fleet = Fleet::start(2, Reply::AfterBody).await;
    let late_previous = late_member_body("previous_response_id");
    let late_conversation = late_member_body("conversation");
    for model in [PLAIN, KEYED, LEGACY_PASS, LEGACY_REFUSE] {
        for (member, body) in [
            (
                "previous_response_id",
                r#"{"previous_response_id":"resp_1","input":"And then?","stream":true}"#,
            ),
            ("previous_response_id", late_previous.as_str()),
            (
                "conversation",
                r#"{"conversation":{"id":"conv_1"},"input":"Hi","stream":true}"#,
            ),
            ("conversation", late_conversation.as_str()),
        ] {
            let sent = fleet.send(RESPONSES, model, &[], body.to_owned()).await;
            assert_eq!(sent.status, StatusCode::BAD_REQUEST, "{model} {member}");
            assert_eq!(
                sent.headers["x-stargate-error-code"],
                "stateful_request_unsupported"
            );
        }
        for member in ["previous_response_id", "conversation"] {
            assert_eq!(
                fleet
                    .app
                    .metrics
                    .stateful_requests_total(None, model, member, "refused")
                    .get(),
                2,
                "{model} {member}"
            );
        }
    }
    assert_eq!(
        fleet.total_received(),
        0,
        "no refused request reached a pool"
    );
    assert_eq!(
        fleet.key_series(KEYED),
        0,
        "refused requests are never keyed"
    );

    // Not stateful: these reach a pool, on every model.
    for model in [PLAIN, KEYED, LEGACY_PASS] {
        for body in [
            r#"{"input":"Hi","store":true,"stream":true}"#,
            r#"{"input":"Hi","store":false,"stream":true}"#,
            r#"{"previous_response_id":null,"input":"Hi","stream":true}"#,
            r#"{"metadata":{"previous_response_id":"resp_1"},"input":"Hi","stream":true}"#,
        ] {
            assert_eq!(
                fleet.send(RESPONSES, model, &[], body).await.status,
                StatusCode::OK,
                "{model} {body}"
            );
        }
    }
    // Only Responses is checked.
    let chat = r#"{"messages":[{"role":"user","content":"Hi"}],"previous_response_id":"resp_1","stream":true}"#;
    assert_eq!(
        fleet.send(CHAT, PLAIN, &[], chat).await.status,
        StatusCode::OK
    );
    fleet.shutdown().await;
}

// D-SG-06, D-PERF-01 (SRD ING-12, PER-01): a Responses body is read whole before placement on
// every algorithm, then forwarded byte for byte; a stateless one is placed once it has
// arrived.
#[tokio::test]
async fn responses_bodies_are_read_whole_before_placement() {
    let fleet = Fleet::start(1, Reply::AfterHeaders).await;
    let request = fleet.request(
        RESPONSES,
        PLAIN,
        &[],
        never_ending_body(Bytes::from_static(br#"{"input":"Hi","#)),
    );
    assert!(
        tokio::time::timeout(
            Duration::from_millis(200),
            proxy_openai_request(fleet.app.clone(), request, RESPONSES)
        )
        .await
        .is_err(),
        "a Responses request is not placed before its body ends"
    );
    assert_eq!(fleet.total_received(), 0);
    fleet.shutdown().await;

    let fleet = Fleet::start(1, Reply::AfterBody).await;
    let body = format!(
        r#"{{"input":"{}","store":false,"stream":true}}"#,
        "x".repeat(300 * 1024)
    );
    let sent = fleet
        .send(RESPONSES, PLAIN, &[], chunked(body.as_bytes()))
        .await;
    assert_eq!(sent.status, StatusCode::OK);
    assert_eq!(fleet.last_received(&sent.pool()).body, body.as_bytes());
    assert_eq!(fleet.series("stargate_stateful_requests_total", PLAIN), 0);
    assert_eq!(
        fleet
            .app
            .metrics
            .request_body_scan_seconds(PLAIN)
            .get_sample_count(),
        1
    );
    fleet.shutdown().await;
}

// D-SG-06, D-SG-17 (SRD ING-12, PER-10): a chunked Responses body over the replay limit cannot be
// scanned whole: 413 before placement.
#[tokio::test]
async fn responses_body_over_the_replay_limit_is_refused() {
    let mut fleet = Fleet::start(1, Reply::AfterBody).await;
    fleet.app.retry.max_replay_body_bytes = 1024;
    let body = format!(r#"{{"input":"{}","stream":true}}"#, "x".repeat(4096));
    let sent = fleet
        .send(RESPONSES, PLAIN, &[], chunked(body.as_bytes()))
        .await;
    assert_eq!(sent.status, StatusCode::PAYLOAD_TOO_LARGE);
    assert_eq!(sent.headers["x-stargate-error-code"], "request_too_large");
    assert_eq!(fleet.total_received(), 0);
    // A body within the limit is placed.
    let small = r#"{"input":"Hi","stream":true}"#;
    let sent = fleet
        .send(RESPONSES, PLAIN, &[], chunked(small.as_bytes()))
        .await;
    assert_eq!(sent.status, StatusCode::OK);
    fleet.shutdown().await;
}

// D-SG-06, D-SG-17 (SRD ING-12, OVL-06): a Responses body that does not fit the process-wide
// prefetch budget gets 503 stargate_overloaded with Retry-After, counted, before any pool; a body
// that fits is placed and its charge released.
#[tokio::test]
async fn responses_body_over_the_prefetch_budget_is_refused() {
    let mut fleet = Fleet::start(1, Reply::AfterBody).await;
    fleet.app.prefetch_budget = Arc::new(super::PrefetchBudget::new(1024));
    let body = format!(r#"{{"input":"{}","stream":true}}"#, "x".repeat(4096));
    let request = fleet.request(RESPONSES, PLAIN, &[], chunked(body.as_bytes()));
    let response = proxy_openai_request(fleet.app.clone(), request, RESPONSES).await;
    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(
        response.headers()["x-stargate-error-code"],
        "stargate_overloaded"
    );
    assert_eq!(response.headers()["retry-after"], "1");
    let json: serde_json::Value = serde_json::from_slice(
        &axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(json["error"]["code"], "stargate_overloaded");
    assert_eq!(json["error"]["origin"], "l2");
    assert_eq!(fleet.app.metrics.prefetch_budget_refusals_total().get(), 1);
    assert_eq!(fleet.total_received(), 0);
    assert_eq!(fleet.app.prefetch_budget.available(), 1024);

    let small = r#"{"input":"Hi","stream":true}"#;
    let sent = fleet
        .send(RESPONSES, PLAIN, &[], chunked(small.as_bytes()))
        .await;
    assert_eq!(sent.status, StatusCode::OK);
    assert_eq!(fleet.app.prefetch_budget.available(), 1024, "released");
    // Chat bodies are not charged.
    let (_, _) = fleet.chat(KEYED, &[], &first_turn(1)).await;
    fleet.shutdown().await;
}

// D-SG-06, D-PERF-01 (SRD ING-12, PER-01): a Responses body past the inline threshold is scanned
// on the blocking pool with the same result as inline.
#[tokio::test]
async fn long_responses_bodies_are_scanned_off_the_workers() {
    let fleet = Fleet::start(1, Reply::AfterBody).await;
    let long = "x".repeat(super::body_inspection::INLINE_SCAN_MAX_BYTES);
    let stateful = format!(r#"{{"input":"{long}","previous_response_id":"r"}}"#);
    let sent = fleet.send(RESPONSES, PLAIN, &[], stateful).await;
    assert_eq!(sent.status, StatusCode::BAD_REQUEST);
    assert_eq!(
        sent.headers["x-stargate-error-code"],
        "stateful_request_unsupported"
    );
    let stateless = format!(r#"{{"input":"{long}","stream":true}}"#);
    let sent = fleet.send(RESPONSES, PLAIN, &[], stateless).await;
    assert_eq!(sent.status, StatusCode::OK);
    fleet.shutdown().await;
}

// D-SG-06, D-SG-11 (SRD ING-12, SEL-15): the removed `stateful_requests: pass` has no effect:
// first-turn-rendezvous refuses a stateful request and keys a stateless one.
#[tokio::test]
async fn removed_pass_setting_has_no_effect() {
    let fleet = Fleet::start(2, Reply::AfterBody).await;
    let body = r#"{"conversation":"conv_1","input":"And then?","stream":true}"#;

    let sent = fleet.send(RESPONSES, LEGACY_PASS, &[], body).await;

    assert_eq!(sent.status, StatusCode::BAD_REQUEST);
    assert_eq!(fleet.total_received(), 0);
    assert_eq!(
        fleet
            .app
            .metrics
            .stateful_requests_total(None, LEGACY_PASS, "conversation", "refused")
            .get(),
        1
    );

    // A stateless Responses request on the same model is keyed.
    let sent = fleet
        .send(
            RESPONSES,
            LEGACY_PASS,
            &[],
            r#"{"input":"Hi","stream":true}"#,
        )
        .await;
    assert_eq!(sent.status, StatusCode::OK);
    let keyed = fleet.last_received(&sent.pool());
    assert_eq!(keyed.conversation_keys().len(), 1);
    fleet.shutdown().await;
}

// D-SG-06, D-API-01 (SRD ING-12, ING-01): GET, DELETE and POST of a stored response (including
// `POST /v1/responses/{id}/cancel`) are routed only to be refused with 400
// stateful_request_unsupported; nothing reaches a pool.
#[tokio::test]
async fn stored_response_routes_are_refused() {
    use tower::ServiceExt;

    let fleet = Fleet::start(1, Reply::AfterBody).await;
    for method in [Method::GET, Method::DELETE, Method::POST] {
        for path in [
            "/v1/responses/resp_1",
            "/v1/responses/resp_1/input_items",
            "/v1/responses/resp_1/cancel",
            "/v1/responses/team%2Fresp/x",
        ] {
            let response = make_router(fleet.app.clone())
                .oneshot(
                    Request::builder()
                        .method(method.clone())
                        .uri(path)
                        .header(HEADER_MODEL, KEYED)
                        .header(HEADER_REQUEST_ID, "stored-1")
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(
                response.status(),
                StatusCode::BAD_REQUEST,
                "{method} {path}"
            );
            assert_eq!(
                response.headers()["x-stargate-error-code"],
                "stateful_request_unsupported"
            );
            assert_eq!(response.headers()[HEADER_REQUEST_ID], "stored-1");
            let body = axum::body::to_bytes(response.into_body(), usize::MAX)
                .await
                .unwrap();
            let body: serde_json::Value = serde_json::from_slice(&body).unwrap();
            assert_eq!(body["error"]["code"], "stateful_request_unsupported");
            assert_eq!(body["error"]["origin"], "l2");
            assert_eq!(body["error"]["model"], KEYED);
        }
    }
    // Without a request ID or model: a new ID is created and echoed, the model left out.
    let response = make_router(fleet.app.clone())
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/v1/responses/resp_2")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    let request_id = response.headers()[HEADER_REQUEST_ID]
        .to_str()
        .unwrap()
        .to_owned();
    assert_eq!(request_id.len(), 36, "a UUIDv7: {request_id}");
    let body = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap();
    let body: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(body["error"]["request_id"], request_id);
    assert!(body["error"].get("model").is_none(), "{body}");
    assert_eq!(
        fleet
            .app
            .metrics
            .stateful_requests_total(None, "", "stored_response", "refused")
            .get(),
        13
    );
    // The collection itself has no GET.
    let response = make_router(fleet.app.clone())
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/v1/responses")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::METHOD_NOT_ALLOWED);
    assert_eq!(fleet.total_received(), 0);
    fleet.shutdown().await;
}

// ---------------------------------------------------------------------------
// Cost

/// A body whose first chunk arrives and whose end never does.
fn never_ending_body(first_chunk: Bytes) -> Body {
    Body::from_stream(async_stream::stream! {
        yield Ok::<_, std::io::Error>(first_chunk);
        futures::future::pending::<()>().await;
    })
}

// D-PERF-01 (SRD PER-01, PER-03): an algorithm that does not need the conversation key
// pays nothing for chat: Stargate places the request without waiting for its body, scans
// nothing and sends no key. Responses requests on it get the stateful scan only (D-SG-06).
#[tokio::test]
async fn other_algorithms_do_not_read_or_scan_the_body() {
    let fleet = Fleet::start(1, Reply::AfterHeaders).await;
    let first = first_turn(5);
    let partial = Bytes::copy_from_slice(&first.as_bytes()[..first.len() / 2]);

    let request = fleet.request(CHAT, PLAIN, &[], never_ending_body(partial.clone()));
    let response = tokio::time::timeout(
        Duration::from_secs(5),
        proxy_openai_request(fleet.app.clone(), request, CHAT),
    )
    .await
    .expect("power-of-n must place the request before its body ends");
    assert_eq!(response.status(), StatusCode::OK);
    drop(response);
    let received = fleet.last_received("pool-0");
    assert!(received.conversation_keys().is_empty());
    assert_eq!(fleet.key_series(PLAIN), 0);
    assert_eq!(
        fleet
            .app
            .metrics
            .request_body_scan_seconds(PLAIN)
            .get_sample_count(),
        0
    );

    // first-turn-rendezvous waits for the window or the end of the body.
    let request = fleet.request(CHAT, KEYED, &[], never_ending_body(partial));
    assert!(
        tokio::time::timeout(
            Duration::from_millis(200),
            proxy_openai_request(fleet.app.clone(), request, CHAT)
        )
        .await
        .is_err(),
        "first-turn-rendezvous reads the body before placement"
    );

    // Responses on power-of-n: the stateful scan only, no key, whatever the removed
    // setting says.
    for (model, scans) in [(PLAIN, 1), (LEGACY_REFUSE, 1)] {
        let sent = fleet
            .send(RESPONSES, model, &[], r#"{"input":"Hi","stream":true}"#)
            .await;
        assert_eq!(sent.status, StatusCode::OK);
        assert_eq!(fleet.key_series(model), 0);
        assert_eq!(
            fleet
                .app
                .metrics
                .request_body_scan_seconds(model)
                .get_sample_count(),
            scans,
            "{model}"
        );
    }
    fleet.shutdown().await;
}

// D-API-01 (SRD ING-01): `/v1/completions` is routed to the proxy (a request without the
// contract headers gets the proxy's 400, not a 404 or 405).
#[tokio::test]
async fn completions_route_reaches_the_proxy() {
    use tower::ServiceExt;

    let router = make_router(super::test_support::test_proxy_app_state());
    let response = router
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri(OpenAiProxyEndpoint::COMPLETIONS.path)
                .body(Body::from(r#"{"prompt":"Hi"}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    assert_eq!(
        response.headers()["x-stargate-error-code"],
        "invalid_request"
    );
}

#[test]
fn vector_models_and_test_models_are_configured_for_their_algorithms() {
    let config = lb_config();
    let router = crate::load_balancer::LoadBalancerRouter::from_config(&config).unwrap();
    let algorithms: HashMap<_, _> = MODELS
        .into_iter()
        .map(|model| (model, router.algorithm_name(model)))
        .collect();
    assert_eq!(algorithms[KEYED], ALGORITHM);
    assert_eq!(algorithms[LEGACY_PASS], ALGORITHM);
    assert_eq!(algorithms[VECTOR_MODEL], ALGORITHM);
    assert_eq!(algorithms[PLAIN], "power-of-n");
    assert_eq!(algorithms[LEGACY_REFUSE], "power-of-n");
}

// D-SG-06 (SRD ING-12): the removed `stateful_requests` key still parses (released
// configuration files keep loading, with a warning), anywhere it was accepted or rejected
// before, and has no effect; values other than `pass` and `refuse` are still rejected.
#[test]
fn removed_stateful_requests_setting_is_accepted_without_effect() {
    for (config, error) in [
        (
            r#"{"models":{"m":{"algorithm":"pulsar","stateful_requests":"deny"}}}"#,
            "unknown variant",
        ),
        (
            r#"{"models":{"m":{"algorithm":"pulsar","stateful_requests":true}}}"#,
            "invalid type",
        ),
    ] {
        let parsed = serde_json::from_str::<LoadBalancerConfig>(config);
        assert!(
            parsed
                .as_ref()
                .is_err_and(|parsed| parsed.to_string().contains(error)),
            "{config}: {:?}",
            parsed.map(|_| ())
        );
    }
    for config in [
        r#"{"models":{"m":{"algorithm":"power-of-n","stateful_requests":"pass"}}}"#,
        r#"{"request_algorithms":{"pulsar":{"algorithm":"pulsar","stateful_requests":"refuse"}}}"#,
        r#"{"models":{"m":{"algorithm":"power-of-n","stateful_requests":"refuse","request_algorithms":{"pulsar":{"algorithm":"pulsar","stateful_requests":"refuse"}}}}}"#,
    ] {
        let config: LoadBalancerConfig = serde_json::from_str(config).unwrap();
        crate::load_balancer::LoadBalancerRouter::from_config(&config)
            .expect("the removed key loads");
    }
}

// ---------------------------------------------------------------------------
// Prefetch failures and deadlines

/// A body whose first chunk arrives and whose read then fails.
fn failing_body(first_chunk: &'static [u8]) -> Body {
    Body::from_stream(async_stream::stream! {
        yield Ok::<_, std::io::Error>(Bytes::from_static(first_chunk));
        yield Err::<Bytes, _>(std::io::Error::other("client went away"));
    })
}

// D-SG-06, D-PERF-01 (SRD ING-12, PER-01): a body that fails to read during the prefetch
// gets the answer Stargate gives today for a body read failure (shown by the model that
// is not read before placement), and is never placed on a pool.
#[tokio::test]
async fn body_read_failure_during_the_prefetch_is_never_placed() {
    let fleet = Fleet::start(1, Reply::AfterBody).await;
    let head = br#"{"messages":[{"role":"user","content":"Hi"}"#;
    for (endpoint, model) in [(CHAT, PLAIN), (CHAT, KEYED), (RESPONSES, LEGACY_REFUSE)] {
        let request = fleet.request(endpoint, model, &[], failing_body(head));
        let response = proxy_openai_request(fleet.app.clone(), request, endpoint).await;

        assert_eq!(response.status(), StatusCode::BAD_GATEWAY, "{model}");
        assert_eq!(
            response.headers()["x-stargate-error-code"],
            "upstream_unreachable",
            "{model}"
        );
        assert_eq!(response.headers()["connection"], "close", "{model}");
    }
    // Today's path places the request and the attempt fails; the prefetch
    // path answers first.
    assert!(fleet.series("stargate_proxy_attempts_total", PLAIN) > 0);
    for model in [KEYED, LEGACY_REFUSE] {
        assert_eq!(
            fleet.series("stargate_proxy_attempts_total", model),
            0,
            "{model} reached a pool"
        );
        assert_eq!(fleet.series("stargate_routing_selections_total", model), 0);
        assert_eq!(fleet.key_series(model), 0);
    }
    fleet.shutdown().await;
}

// D-PERF-01 (SRD PER-01): the prefetch has its own deadline. A body that has not
// covered the window when it passes is placed without inspection and streams the rest,
// as without a prefetch.
#[tokio::test]
async fn prefetch_waits_at_most_its_own_deadline_then_places_unkeyed() {
    let mut fleet = Fleet::start(1, Reply::AfterHeaders).await;
    fleet.app.prefetch_timeout = Duration::from_millis(100);
    let first = first_turn(6);
    let partial = Bytes::copy_from_slice(&first.as_bytes()[..first.len() / 2]);

    let started = Instant::now();
    let request = fleet.request(CHAT, KEYED, &[], never_ending_body(partial));
    let response = tokio::time::timeout(
        Duration::from_secs(5),
        proxy_openai_request(fleet.app.clone(), request, CHAT),
    )
    .await
    .expect("the request must be placed once the prefetch deadline passes");

    assert_eq!(response.status(), StatusCode::OK);
    assert!(started.elapsed() >= Duration::from_millis(100));
    drop(response);
    assert!(fleet.last_received("pool-0").conversation_keys().is_empty());
    assert_eq!(fleet.keys(KEYED, "none", "body_unavailable", "unknown"), 1);
    fleet.shutdown().await;
}

// D-PERF-01 (SRD PER-01): the prefetch never outlives the request's first-byte deadline:
// a stalled upload gets the 504 a stalled upload gets during an attempt today, without
// being placed.
#[tokio::test]
async fn prefetch_stops_at_the_request_deadline() {
    let fleet =
        Fleet::start_with_request_timeout(1, Reply::AfterBody, Duration::from_millis(150)).await;
    let first = first_turn(7);
    let partial = Bytes::copy_from_slice(&first.as_bytes()[..first.len() / 2]);

    let started = Instant::now();
    let request = fleet.request(CHAT, KEYED, &[], never_ending_body(partial));
    let response = tokio::time::timeout(
        Duration::from_secs(5),
        proxy_openai_request(fleet.app.clone(), request, CHAT),
    )
    .await
    .expect("the request deadline must end the prefetch");

    assert_eq!(response.status(), StatusCode::GATEWAY_TIMEOUT);
    assert_eq!(
        response.headers()["x-stargate-error-code"],
        "upstream_timeout"
    );
    assert_eq!(response.headers()["connection"], "close");
    assert!(started.elapsed() >= Duration::from_millis(150));
    assert_eq!(fleet.series("stargate_proxy_attempts_total", KEYED), 0);
    assert_eq!(fleet.total_received(), 0);
    fleet.shutdown().await;
}

// D-PERF-01 (SRD PER-01): the `x-max-wait-ms` routing budget starts when the prefetch
// ends, so a slow upload is not charged to the wait for capacity; requests that are not
// read before placement keep their arrival time.
#[tokio::test]
async fn routing_wait_budget_starts_after_the_prefetch() {
    let fleet = Fleet::start(1, Reply::AfterBody).await;
    let body = first_turn(8);
    let (first_half, second_half) = body.split_at(body.len() / 2);
    let (first_half, second_half) = (
        Bytes::copy_from_slice(first_half.as_bytes()),
        Bytes::copy_from_slice(second_half.as_bytes()),
    );
    let slow_body = || {
        let (first_half, second_half) = (first_half.clone(), second_half.clone());
        Body::from_stream(async_stream::stream! {
            yield Ok::<_, std::io::Error>(first_half);
            tokio::time::sleep(Duration::from_millis(200)).await;
            yield Ok::<_, std::io::Error>(second_half);
        })
    };

    for (model, prefetched) in [(KEYED, true), (PLAIN, false)] {
        let request = fleet.request(CHAT, model, &[("x-max-wait-ms", "100")], slow_body());
        let (parts, body) = request.into_parts();
        let mut prepared =
            super::prepare_proxy_request(&fleet.app, parts, body, CHAT, Instant::now()).unwrap();
        inspect_request_body(&fleet.app, &mut prepared, CHAT)
            .await
            .unwrap();
        let shift = prepared
            .wait_budget_start
            .duration_since(prepared.request_start);
        if prefetched {
            assert!(shift >= Duration::from_millis(200), "{model}: {shift:?}");
        } else {
            assert_eq!(shift, Duration::ZERO, "{model}");
        }
    }
    fleet.shutdown().await;
}

// D-SG-06 (SRD ING-12): an undetermined stateful scan fails closed: a body that is not a JSON
// object or is invalid JSON (here before the member) gets 400 invalid_request, never reaches a
// pool, and is counted as undetermined and refused.
#[tokio::test]
async fn undetermined_stateful_scan_is_refused_and_counted() {
    let fleet = Fleet::start(1, Reply::AfterBody).await;
    for body in [
        r#"{"input":"\ud800","previous_response_id":"resp_1","stream":true}"#,
        r#"{"input":"Hi","#,
        r#"["input"]"#,
        "",
    ] {
        let response = proxy_openai_request(
            fleet.app.clone(),
            fleet.request(RESPONSES, KEYED, &[], Body::from(body)),
            RESPONSES,
        )
        .await;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST, "{body:?}");
        assert_eq!(
            response.headers()["x-stargate-error-code"],
            "invalid_request"
        );
        let json: serde_json::Value = serde_json::from_slice(
            &axum::body::to_bytes(response.into_body(), usize::MAX)
                .await
                .unwrap(),
        )
        .unwrap();
        assert_eq!(json["error"]["code"], "invalid_request");
        assert_eq!(json["error"]["origin"], "l2");
        assert_eq!(json["error"]["model"], KEYED);
    }
    assert_eq!(
        fleet.total_received(),
        0,
        "nothing unscanned reaches a pool"
    );
    assert_eq!(
        fleet
            .app
            .metrics
            .stateful_requests_total(None, KEYED, "undetermined", "refused")
            .get(),
        4
    );
    assert_eq!(fleet.series("stargate_proxy_attempts_total", KEYED), 0);
    fleet.shutdown().await;
}

// D-SG-06 (SRD ING-12): a Responses body still arriving at the prefetch deadline is refused with
// 408 request_body_timeout, never placed unscanned (a chat body is placed unkeyed instead,
// `prefetch_waits_at_most_its_own_deadline_then_places_unkeyed`).
#[tokio::test]
async fn responses_body_past_the_prefetch_deadline_gets_408() {
    let mut fleet = Fleet::start(1, Reply::AfterHeaders).await;
    fleet.app.prefetch_timeout = Duration::from_millis(100);
    for model in [PLAIN, KEYED] {
        let request = fleet.request(
            RESPONSES,
            model,
            &[],
            never_ending_body(Bytes::from_static(br#"{"input":"Hi","#)),
        );
        let started = Instant::now();
        let response = tokio::time::timeout(
            Duration::from_secs(5),
            proxy_openai_request(fleet.app.clone(), request, RESPONSES),
        )
        .await
        .expect("the prefetch deadline ends the read");
        assert!(started.elapsed() >= Duration::from_millis(100));
        assert_eq!(response.status(), StatusCode::REQUEST_TIMEOUT, "{model}");
        assert_eq!(
            response.headers()["x-stargate-error-code"],
            "request_body_timeout"
        );
        assert_eq!(response.headers()["connection"], "close");
        assert_eq!(
            fleet
                .app
                .metrics
                .stateful_requests_total(None, model, "undetermined", "refused")
                .get(),
            1,
            "{model}"
        );
    }
    assert_eq!(fleet.total_received(), 0);
    fleet.shutdown().await;
}

// D-SG-04, D-SG-12, D-SG-31 (SRD SEL-08, SEL-06): a retry after the prefetch sends the
// identical bytes (head, and tail past the window) and the same conversation key to the
// next pool in the key's order, after the home pool refuses before any byte.
#[tokio::test]
async fn retry_after_the_prefetch_sends_identical_bytes_and_key() {
    let fleet = Fleet::start(2, Reply::AfterBody).await;
    let history = continuing_turn(9);
    let mut long: serde_json::Value = serde_json::from_str(&history).unwrap();
    let filler = "The change compiles and the tests pass. ".repeat(100);
    for _ in 0..80 {
        long["messages"]
            .as_array_mut()
            .unwrap()
            .push(serde_json::json!({"role": "assistant", "content": filler}));
    }
    let long = long.to_string();
    assert!(long.len() > PARSE_WINDOW_BYTES);

    for body in [first_turn(9), long] {
        let (home, _) = fleet.chat(KEYED, &[], &body).await;
        let other = fleet.other_pool(&home);
        fleet.set_refusing(&home, true);
        let walks = fleet.selections(KEYED, "walk");

        let (served, retried) = fleet.chat(KEYED, &[], &body).await;

        fleet.set_refusing(&home, false);
        assert_eq!(served, other);
        assert_eq!(fleet.selections(KEYED, "walk"), walks + 1);
        let refused = fleet.last_received(&home);
        let key = expected_key(&body).to_header_value();
        for received in [&refused, &retried] {
            assert_eq!(received.body, body.as_bytes(), "{} bytes", body.len());
            assert_eq!(received.conversation_keys(), [&key]);
        }
    }
    fleet.shutdown().await;
}

// ---------------------------------------------------------------------------
// Measurement

/// Chat messages or Responses input items of about `size` bytes: a first turn,
/// then a history after it, as a long conversation sends.
fn conversation_items(size: usize) -> Vec<serde_json::Value> {
    let mut items = vec![
        serde_json::json!({"role": "system", "content": "You are a coding agent."}),
        serde_json::json!({"role": "user", "content": "Fix the parser."}),
    ];
    let filler = "The change compiles and the tests pass. ".repeat(25);
    while serde_json::to_vec(&items).unwrap().len() < size {
        items.push(serde_json::json!({"role": "assistant", "content": filler}));
        items.push(serde_json::json!({"role": "user", "content": "Continue."}));
    }
    items
}

// D-PERF-01 (SRD PER-01): the time to first byte that reading the body before placement
// adds, on a warm local connection, for the `body_inspection` module docs. Run with
// `cargo test --release -p stargate --lib -- --ignored --nocapture prefetch_time_to_first_byte`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "manual measurement; run in release"]
async fn prefetch_time_to_first_byte() {
    // A pool that reads the whole body before it answers, as Pylon and the Dynamo
    // frontend do; then one that answers on the request head, the upper bound.
    for reply in [Reply::AfterBody, Reply::AfterHeaders] {
        measure_time_to_first_byte(reply).await;
    }
}

async fn measure_time_to_first_byte(reply: Reply) {
    let fleet = Fleet::start(1, reply).await;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let router = make_router(fleet.app.clone());
    tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
    let client = reqwest::Client::builder()
        .pool_max_idle_per_host(1)
        .build()
        .unwrap();

    for size in [2 * 1024, 64 * 1024, 200 * 1024] {
        let items = conversation_items(size);
        let chat =
            serde_json::to_vec(&serde_json::json!({"messages": items, "stream": true})).unwrap();
        let responses =
            serde_json::to_vec(&serde_json::json!({"input": items, "stream": true})).unwrap();
        let cases = [
            ("chat, power-of-n (no read)", CHAT, PLAIN, &chat),
            ("chat, first-turn-rendezvous", CHAT, KEYED, &chat),
            (
                "responses, power-of-n (whole body read)",
                RESPONSES,
                PLAIN,
                &responses,
            ),
        ];
        let mut samples = vec![Vec::new(); cases.len()];
        for round in 0..520 {
            for (index, (_, endpoint, model, body)) in cases.iter().enumerate() {
                let started = std::time::Instant::now();
                let response = client
                    .post(format!("http://{addr}{}", endpoint.path))
                    .header(HEADER_REQUEST_ID, format!("measure-{round}-{index}"))
                    .header(HEADER_MODEL, *model)
                    .header(HEADER_INPUT_TOKENS, "1")
                    .header("content-type", "application/json")
                    .body((*body).clone())
                    .send()
                    .await
                    .unwrap();
                let first_byte = started.elapsed();
                assert_eq!(response.status(), 200);
                let _ = response.bytes().await;
                // The first rounds warm the connections and caches.
                if round >= 20 {
                    samples[index].push(first_byte);
                }
            }
        }
        for ((name, _, _, body), samples) in cases.iter().zip(&mut samples) {
            samples.sort();
            println!(
                "{}, {} bytes, {name}: median {:?}, p99 {:?}",
                match reply {
                    Reply::AfterBody => "pool reads the body",
                    Reply::AfterHeaders => "pool answers on the head",
                },
                body.len(),
                samples[samples.len() / 2],
                samples[samples.len() * 99 / 100]
            );
        }
    }
    fleet.shutdown().await;
}

// D-SG-23 (SRD MDL-07, UC-3), D-SG-09 (SRD SEL-01): a draining pool takes no new conversation
// from any placement path: keyed first turns, keyless requests (the fallback algorithm), or
// another algorithm (which reads no turn, so even continuing turns move); a continuing turn
// homed on it still reaches it until the deadline. With every pool draining, a new
// conversation is refused while a continuing turn is still served.
#[tokio::test]
async fn a_draining_pool_takes_only_continuing_turns_from_any_path() {
    let fleet = Fleet::start(2, Reply::AfterBody).await;
    let deadline = std::time::Instant::now() + Duration::from_secs(60);
    fleet.set_drain("pool-0", Some(deadline));
    for conversation in 0..16 {
        let (pool, _) = fleet.chat(KEYED, &[], &first_turn(conversation)).await;
        assert_eq!(pool, "pool-1", "a new conversation");
        let (pool, _) = fleet.chat(KEYED, &[], &keyless(conversation)).await;
        assert_eq!(pool, "pool-1", "a keyless request, placed by the fallback");
        let (pool, _) = fleet.chat(PLAIN, &[], &continuing_turn(conversation)).await;
        assert_eq!(pool, "pool-1", "another algorithm: the turn is unknown");
    }
    let mut homed_on_draining = None;
    for conversation in 0..64 {
        let (pool, _) = fleet.chat(KEYED, &[], &continuing_turn(conversation)).await;
        if pool == "pool-0" {
            homed_on_draining = Some(conversation);
            break;
        }
    }
    let conversation =
        homed_on_draining.expect("a continuing turn still reaches its draining home");

    fleet.set_drain("pool-1", Some(deadline));
    let refused = fleet.send(CHAT, KEYED, &[], first_turn(1000)).await;
    assert_eq!(refused.status, StatusCode::SERVICE_UNAVAILABLE);
    let (pool, _) = fleet.chat(KEYED, &[], &continuing_turn(conversation)).await;
    assert_eq!(
        pool, "pool-0",
        "continuing turns keep their pool until the deadline"
    );
    fleet.shutdown().await;
}

/// An Anthropic Messages first turn of `conversation`: a top-level `system` and one user message.
fn messages_first_turn(conversation: usize) -> String {
    serde_json::json!({
        "model": "ignored",
        "max_tokens": 64,
        "system": [{"type": "text", "text": "You are a coding agent.", "cache_control": {"type": "ephemeral"}}],
        "messages": [{"role": "user", "content": format!("Fix bug {conversation}.")}],
        "stream": true
    })
    .to_string()
}

/// The second turn of [`messages_first_turn`]: the assistant's tool use, then the tool result.
fn messages_continuing_turn(conversation: usize) -> String {
    serde_json::json!({
        "model": "ignored",
        "max_tokens": 64,
        "system": [{"type": "text", "text": "You are a coding agent.", "cache_control": {"type": "ephemeral"}}],
        "messages": [
            {"role": "user", "content": format!("Fix bug {conversation}.")},
            {"role": "assistant", "content": [{"type": "tool_use", "id": "toolu_1", "name": "run_tests", "input": {}}]},
            {"role": "user", "content": [{"type": "tool_result", "tool_use_id": "toolu_1", "content": "ok"}]}
        ],
        "stream": true
    })
    .to_string()
}

// D-SG-11, D-SG-12, D-SG-31, D-SG-32 (SRD SEL-05, SEL-06, SEL-15, PXY-14, UC-1): `/v1/messages`
// is placed by ck2 like chat: both turns of a conversation land on the same pool with the same
// `x-stargate-conversation-key: ck2:<hex>` (the pool proxy's replica affinity), next to the
// caller's Claude Code session header, which reaches the pool unchanged; conversations spread.
// A draining pool takes a Messages continuing turn homed on it and no new Messages conversation
// (drain admission reads the ck2 turn flag).
#[tokio::test]
async fn messages_turns_are_placed_by_ck2() {
    let fleet = Fleet::start(4, Reply::AfterBody).await;
    let messages = OpenAiProxyEndpoint::MESSAGES;
    let session = [(HEADER_CLAUDE_CODE_SESSION_ID, "claude-session")];
    let mut homes = HashMap::new();
    for conversation in 0..8 {
        let first = messages_first_turn(conversation);
        let expected = ck2(Endpoint::Messages, first.as_bytes(), "", KEYED)
            .expect("a Messages first turn has a ck2 key")
            .to_header_value();
        assert!(expected.to_str().unwrap().starts_with("ck2:"));
        let sent = fleet.send(messages, KEYED, &session, first).await;
        assert_eq!(sent.status, StatusCode::OK);
        let home = sent.pool();
        let received = fleet.last_received(&home);
        assert_eq!(received.conversation_keys(), [&expected]);
        assert_eq!(
            received.headers[HEADER_CLAUDE_CODE_SESSION_ID],
            "claude-session"
        );

        let sent = fleet
            .send(
                messages,
                KEYED,
                &session,
                messages_continuing_turn(conversation),
            )
            .await;
        assert_eq!(sent.status, StatusCode::OK);
        assert_eq!(sent.pool(), home, "conversation {conversation}");
        assert_eq!(fleet.last_received(&home).conversation_keys(), [&expected]);
        homes.insert(conversation, home);
    }
    assert!(
        homes.values().collect::<HashSet<_>>().len() > 1,
        "one session header piled every conversation on {homes:?}"
    );
    assert_eq!(fleet.keys(KEYED, "ck2", "keyed", "first"), 8);
    assert_eq!(fleet.keys(KEYED, "ck2", "keyed", "continuing"), 8);
    assert_eq!(fleet.keys(KEYED, "sk1", "keyed", "first"), 0);

    // D-SG-23 (SRD MDL-07, UC-3): drain admission on Messages.
    let (&conversation, draining) = homes.iter().next().unwrap();
    let draining = draining.clone();
    fleet.set_drain(
        &draining,
        Some(std::time::Instant::now() + Duration::from_secs(60)),
    );
    let sent = fleet
        .send(
            messages,
            KEYED,
            &session,
            messages_continuing_turn(conversation),
        )
        .await;
    assert_eq!(sent.status, StatusCode::OK);
    assert_eq!(
        sent.pool(),
        draining,
        "a continuing turn keeps its draining home"
    );
    for other in 100..116 {
        let sent = fleet
            .send(messages, KEYED, &session, messages_first_turn(other))
            .await;
        assert_eq!(sent.status, StatusCode::OK);
        assert_ne!(
            sent.pool(),
            draining,
            "a new conversation avoids the draining pool"
        );
    }
    fleet.shutdown().await;
}

// D-SG-12 (SRD SEL-05, SEL-07): through the proxy of a replica in region b, new conversations
// stay on region b's pools while one has headroom and use region a's only when none has; a
// continuing turn follows the gateway's hint to a region-a pool, and without the hint follows
// the local-first order back to region b.
#[tokio::test]
async fn placement_prefers_the_replica_region_and_follows_a_hint_across_regions() {
    let mut fleet = Fleet::start(4, Reply::AfterBody).await;
    fleet.app.lb_router = Arc::new(
        LoadBalancerRouter::from_config_with_context(
            &lb_config(),
            &LoadBalancerContext::in_region("b"),
        )
        .expect("load balancer should initialize"),
    );
    let region_a = ["pool-0", "pool-1"];
    let region_b = ["pool-2", "pool-3"];
    for pool in region_a {
        fleet.set_region(pool, "a").await;
    }
    for pool in region_b {
        fleet.set_region(pool, "b").await;
    }

    let mut homes = HashSet::new();
    for conversation in 0..16 {
        let (pool, _) = fleet.chat(KEYED, &[], &first_turn(conversation)).await;
        assert!(
            region_b.contains(&pool.as_str()),
            "conversation {conversation} on {pool}"
        );
        homes.insert(pool);
    }
    assert_eq!(homes.len(), 2, "both local pools take conversations");

    let hint = [("x-stargate-last-cluster-id", "pool-0")];
    let (pool, _) = fleet.chat(KEYED, &hint, &continuing_turn(1)).await;
    assert_eq!(pool, "pool-0", "the hint crosses regions");
    let (pool, _) = fleet.chat(KEYED, &[], &continuing_turn(1)).await;
    assert!(
        region_b.contains(&pool.as_str()),
        "without the hint: {pool}"
    );

    for pool in region_b {
        fleet.set_stats(pool, new_full_stats()).await;
    }
    for conversation in 100..108 {
        let (pool, _) = fleet.chat(KEYED, &[], &first_turn(conversation)).await;
        assert!(
            region_a.contains(&pool.as_str()),
            "region b is full: {pool}"
        );
    }
    fleet.shutdown().await;
}

// D-SG-23 (SRD RES-12): until the drain set is enforced (read, and applied to every pool), a
// replica places no request, also when probed directly past the Service and its `/readyz`: every
// inference route answers 503 `drains_not_synced` with Retry-After before any routing, while pools
// are already registered, and each refusal is counted. Read but not yet applied (no evaluator
// pass since the sync) still refuses; once the evaluator applied the set, requests are routed.
#[tokio::test]
async fn requests_wait_for_the_drain_set_to_be_enforced() {
    use crate::drains::DrainSourceKind;

    let drains = crate::drains::tests::enabled(Duration::from_secs(300), None);
    let state = Arc::new(crate::routing_state::StargateState::new().with_drains(drains.clone()));
    let fleet = Fleet::start_with_state(2, Reply::AfterBody, Duration::from_secs(5), state).await;
    let routes = [
        OpenAiProxyEndpoint::CHAT_COMPLETIONS,
        OpenAiProxyEndpoint::RESPONSES,
        OpenAiProxyEndpoint::COMPLETIONS,
        OpenAiProxyEndpoint::EMBEDDINGS,
        OpenAiProxyEndpoint::MESSAGES,
        OpenAiProxyEndpoint::DECISIONS,
        OpenAiProxyEndpoint::SYSTEMONE,
    ];
    let refusals = || fleet.app.metrics.l2_drain_gate_refusals_total().get();
    let assert_refused = |sent: &Sent, why: &str| {
        assert_eq!(sent.status, StatusCode::SERVICE_UNAVAILABLE, "{why}");
        assert_eq!(
            sent.headers.get("x-stargate-error-code").unwrap(),
            "drains_not_synced",
            "{why}"
        );
        assert_eq!(sent.headers.get("retry-after").unwrap(), "5", "{why}");
    };
    for endpoint in routes {
        let refused = fleet.send(endpoint, KEYED, &[], first_turn(1)).await;
        assert_refused(&refused, endpoint.path);
    }
    assert_eq!(refusals(), routes.len() as u64);

    drains.apply_read(DrainSourceKind::Managed, None);
    assert_refused(
        &fleet.send(CHAT, PLAIN, &[], first_turn(2)).await,
        "one source read",
    );
    drains.apply_read(DrainSourceKind::BreakGlass, None);
    assert!(drains.is_synced());
    assert_refused(
        &fleet.send(CHAT, PLAIN, &[], first_turn(3)).await,
        "read, but not yet applied to the pools",
    );
    assert_eq!(fleet.total_received(), 0, "nothing reached a pool");

    let shutdown = tokio_util::sync::CancellationToken::new();
    let evaluator = tokio::spawn(crate::drains::run_drain_evaluator(
        fleet.app.state.clone(),
        shutdown.clone(),
    ));
    tokio::time::timeout(Duration::from_secs(5), drains.enforced().cancelled())
        .await
        .expect("enforced after the evaluator's pass");
    let before = refusals();
    for endpoint in [CHAT, RESPONSES] {
        let routed = fleet.send(endpoint, KEYED, &[], first_turn(4)).await;
        assert_eq!(routed.status, StatusCode::OK, "{}", endpoint.path);
    }
    assert_eq!(refusals(), before, "routed requests are not refusals");
    shutdown.cancel();
    evaluator.await.unwrap();
    fleet.shutdown().await;
}

mod listing_tests;
mod request_contract_tests;
mod selection_tests;
