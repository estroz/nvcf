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

//! Real Stargate against real Pylon on the L2 projected-token path.
//!
//! Stargate runs with projected-token pool authentication (a test issuer registry with a pinned
//! JWKS, real ES256 JWTs, the production `PoolAuthenticator`) and the real reverse listener,
//! handshake v2 acceptor and control-stream acceptor. Each pool proxy replica is Pylon's own
//! projected-token path (`pylon_lib::l2::start_pool_proxy`: pool-link's tunnel client and relay
//! role around Pylon's forwarding), in front of a small streaming OpenAI engine. The D-SG-04
//! test adds a pool proxy replica built directly on pool-link that refuses every request with
//! the `draining` refusal.
//!
//! Covers (L2 SDD; SRD in parentheses):
//!
//! - D-DSC-06 (DSC-13, SVC-04) and D-TST-02 (PRC-01, BKD-02, DSC-13): the released and the new
//!   sides of the tunnel contract meet for real: handshake and control-stream versions, OpenAI
//!   streaming with usage, header stripping, readiness, drain, token refresh, withdraw, a
//!   permanent hello refusal.
//! - D-PXY-01, D-PXY-02, D-PXY-05, D-PXY-06 (Pylon side) and D-PRL-01 to D-PRL-06, D-SEC-03:
//!   join, serve, aggregate, stall and liveness, refresh, replica shutdown, withdraw.
//! - D-SG-04 (ING-08, SEL-08): a `draining` refusal is retried on a sibling replica of the same
//!   pool first, and on another pool only when the pool has none left.
//! - D-DSC-02, D-DSC-03, D-DSC-04 (DSC-02, PRL-05, RES-07, DSC-09, RES-03): with one
//!   environment seed, Pylon follows real Stargate's WatchStargates v2 list (with its pool
//!   token) and pool-link's tunnel set dials a replica the list adds, drains one that turns
//!   draining or that a live list drops, and keeps everything through a list outage.
//!
//! Run: `cargo test --locked -p stargate --test stargate_integration -- pylon_pool_path`.

use std::collections::HashMap;
use std::convert::Infallible;
use std::future::Future;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair};
use axum::Router;
use axum::body::Body;
use axum::extract::State;
use axum::http::HeaderMap;
use axum::response::Response;
use axum::routing::{get, post};
use dynamo_pool_link::client::{
    ConnectedStargates, HandlerError, TunnelClient, TunnelHandler, TunnelRequest, TunnelResponse,
    draining_refusal,
};
use dynamo_pool_link::control::{LoadSource, RelayRole};
use dynamo_pool_link::state::{Admission, ModelStats, ModelStatus, PoolShare};
use pylon_lib::l2::{
    BackoffConfig, DiscoveryConfig, DiscoveryStatus, MemberState, PoolDeclaration, PoolProxyConfig,
    PoolProxyHandle, RelayTiming, ReplicaStatus, ReplicaTarget, RolePhase, StargateReplicas,
    TlsTrust, TokenProvider, TunnelClientConfig, TunnelState, load_pool_declaration,
    start_pool_proxy,
};
use pylon_lib::{
    CurrentModelStats, DrainSummary, PylonRuntimeState, StartupReadiness, TunnelForwardingConfig,
};
use serde_json::json;
use stargate::auth::PoolAuthenticator;
use stargate::auth::issuer_registry::IssuerRegistry;
use stargate::auth::jwks::{HttpJwksFetcher, JwksCache, system_clock};
use stargate::auth::refusal::AuthRefusalMetrics;
use stargate::auth::{ProjectedTokenAuthenticator, TokenVerifier};
use stargate::proxy::{PoolControlConfig, ReverseTunnelLiveness};
use stargate::routing::{RoutedInferenceServerSnapshot, RoutingTargetKey};
use stargate::runtime::StargateHandle;
use stargate_proto::pb::{
    InferenceServerStatus, StargateInfo, StargateReplicaState, WatchStargatesResponse,
};
use tokio::net::{TcpListener, UdpSocket};
use tokio_util::sync::CancellationToken;

use crate::common::sse::{assert_sse_done, chat_completion_contents, parse_sse_events};
use crate::common::{
    bind_ephemeral_udp, init_crypto, make_stargate_runtime_with_reverse_configured, wait_until,
};
use crate::suite::watch_stargates_v2::{RegionState, start_fake_region};

const MODEL: &str = "pool-model";
const ISSUER: &str = "https://issuer.c1.l2.test";
const NAMESPACE: &str = "team-a";
/// The service account of the main pool: pool ID `c1/team-a/pool-a`.
const POOL_A_SA: &str = "pool-a";
const POOL_A: &str = "c1/team-a/pool-a";
/// A second pool of the same namespace: pool ID `c1/team-a/pool-b`.
const POOL_B_SA: &str = "pool-b";
const POOL_B: &str = "c1/team-a/pool-b";
const WAIT: Duration = Duration::from_secs(15);
const POLL: Duration = Duration::from_millis(50);
const TOKEN_LIFETIME: Duration = Duration::from_secs(3600);

// ---------------------------------------------------------------------------
// Test issuer: a pinned ES256 key and an issuer registry that trusts it
// ---------------------------------------------------------------------------

fn b64url(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let n = chunk
            .iter()
            .enumerate()
            .fold(0u32, |acc, (i, b)| acc | (u32::from(*b) << (16 - 8 * i)));
        for i in 0..=chunk.len() {
            out.push(ALPHABET[((n >> (18 - 6 * i)) & 0x3f) as usize] as char);
        }
    }
    out
}

fn unix_secs(time: SystemTime) -> u64 {
    time.duration_since(UNIX_EPOCH).unwrap().as_secs()
}

/// The issuer of the test cluster `c1`: mints projected service-account tokens and writes the
/// issuer registry Stargate loads (D-SEC-04).
struct TestIssuer {
    key: EcdsaKeyPair,
    dir: tempfile::TempDir,
}

impl TestIssuer {
    /// `routing_keys` is the namespace's declared list (`""` is unscoped).
    fn new(routing_keys: &[&str]) -> Self {
        let key = EcdsaKeyPair::generate(&ECDSA_P256_SHA256_FIXED_SIGNING).unwrap();
        let point = key.public_key().as_ref().to_vec();
        let jwks = json!({"keys": [{
            "kty": "EC", "crv": "P-256", "kid": "c1-key", "use": "sig", "alg": "ES256",
            "x": b64url(&point[1..33]), "y": b64url(&point[33..65]),
        }]});
        let routing_keys = routing_keys
            .iter()
            .map(|key| format!("{key:?}"))
            .collect::<Vec<_>>()
            .join(", ");
        let registry = format!(
            r#"
version: 1
clusters:
  - cluster_id: c1
    region: test-region
    issuer: {ISSUER}
    jwks:
      pinned: {jwks}
    namespaces:
      - name: {NAMESPACE}
        models: ["*"]
        routing_keys: [{routing_keys}]
        identities:
          - service_account: {POOL_A_SA}
            rights: [serve, publish]
          - service_account: {POOL_B_SA}
            rights: [serve, publish]
"#
        );
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("registry.yaml"), registry).unwrap();
        Self { key, dir }
    }

    fn registry_path(&self) -> PathBuf {
        self.dir.path().join("registry.yaml")
    }

    /// A projected token for `service_account`, valid for `lifetime` from now.
    fn token(&self, service_account: &str, lifetime: Duration) -> String {
        let now = SystemTime::now();
        let claims = json!({
            "iss": ISSUER,
            "sub": format!("system:serviceaccount:{NAMESPACE}:{service_account}"),
            "aud": ["stargate"],
            "iat": unix_secs(now),
            "nbf": unix_secs(now),
            "exp": unix_secs(now + lifetime),
            "kubernetes.io": {
                "namespace": NAMESPACE,
                "serviceaccount": {"name": service_account, "uid": "sa-uid"},
                "pod": {"name": format!("{service_account}-pod"), "uid": "pod-uid"},
            },
        });
        let header = json!({"alg": "ES256", "kid": "c1-key", "typ": "JWT"});
        let message = format!(
            "{}.{}",
            b64url(header.to_string().as_bytes()),
            b64url(claims.to_string().as_bytes())
        );
        let signature = self
            .key
            .sign(&SystemRandom::new(), message.as_bytes())
            .unwrap();
        format!("{message}.{}", b64url(signature.as_ref()))
    }

    /// The production pool authenticator over this registry: projected tokens only, keys from
    /// the pinned JWKS, no leeway (so a test can watch a token expire), and fast revalidation.
    fn authenticator(&self) -> Arc<PoolAuthenticator> {
        let registry = IssuerRegistry::load(self.registry_path()).unwrap();
        let clock = system_clock();
        let keys = JwksCache::new(Arc::new(HttpJwksFetcher::default()), clock.clone());
        keys.follow_registry(&registry);
        let verifier = Arc::new(TokenVerifier::new(registry, keys, Duration::ZERO, clock));
        let metrics = AuthRefusalMetrics::new();
        let projected = ProjectedTokenAuthenticator::new(verifier, metrics.clone())
            .with_revalidation_interval(Duration::from_millis(200))
            .with_expiry_close_grace(Duration::from_millis(300));
        Arc::new(PoolAuthenticator::new(Arc::new(projected), None, metrics))
    }
}

// ---------------------------------------------------------------------------
// The engine behind each Pylon: OpenAI chat completions, streamed with usage
// ---------------------------------------------------------------------------

#[derive(Clone)]
struct EngineState {
    hits: Arc<AtomicUsize>,
    in_flight: Arc<AtomicUsize>,
    token_delay: Duration,
    request_headers: Arc<parking_lot::Mutex<Vec<HeaderMap>>>,
}

struct Engine {
    addr: SocketAddr,
    state: EngineState,
}

impl Engine {
    async fn start(token_delay: Duration) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let state = EngineState {
            hits: Arc::default(),
            in_flight: Arc::default(),
            token_delay,
            request_headers: Arc::default(),
        };
        let app = Router::new()
            .route("/v1/chat/completions", post(engine_chat))
            .route("/health", get(|| async { "ok" }))
            .with_state(state.clone());
        tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        Self { addr, state }
    }

    fn url(&self) -> String {
        format!("http://{}", self.addr)
    }

    fn hits(&self) -> usize {
        self.state.hits.load(Ordering::SeqCst)
    }

    fn in_flight(&self) -> usize {
        self.state.in_flight.load(Ordering::SeqCst)
    }
}

struct InFlight(Arc<AtomicUsize>);

impl Drop for InFlight {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

const ENGINE_TOKENS: [&str; 4] = ["Hello", " from", " the", " pool"];

async fn engine_chat(State(state): State<EngineState>, headers: HeaderMap) -> Response {
    state.hits.fetch_add(1, Ordering::SeqCst);
    state.in_flight.fetch_add(1, Ordering::SeqCst);
    state.request_headers.lock().push(headers);
    let guard = InFlight(state.in_flight.clone());
    let delay = state.token_delay;
    let chunk = |delta: serde_json::Value, finish: Option<&str>| {
        let event = json!({
            "id": "chunk-1",
            "object": "chat.completion.chunk",
            "model": MODEL,
            "choices": [{"index": 0, "delta": delta, "finish_reason": finish}],
        });
        bytes::Bytes::from(format!("data: {event}\n\n"))
    };
    let stream = async_stream::stream! {
        let _guard = guard;
        yield Ok::<_, Infallible>(chunk(json!({"role": "assistant"}), None));
        for token in ENGINE_TOKENS {
            tokio::time::sleep(delay).await;
            yield Ok(chunk(json!({"content": token}), None));
        }
        yield Ok(chunk(json!({}), Some("stop")));
        let usage = json!({
            "id": "chunk-1",
            "object": "chat.completion.chunk",
            "model": MODEL,
            "choices": [],
            "usage": {"prompt_tokens": 4, "completion_tokens": 4, "total_tokens": 8},
        });
        yield Ok(bytes::Bytes::from(format!("data: {usage}\n\n")));
        yield Ok(bytes::Bytes::from_static(b"data: [DONE]\n\n"));
    };
    Response::builder()
        .header("content-type", "text/event-stream")
        .body(Body::from_stream(stream))
        .unwrap()
}

// ---------------------------------------------------------------------------
// Stargate with projected-token pool auth
// ---------------------------------------------------------------------------

struct Fixture {
    issuer: TestIssuer,
    handle: StargateHandle,
    grpc_addr: SocketAddr,
    http_addr: SocketAddr,
    reverse_addr: SocketAddr,
    stargate_id: String,
    files: tempfile::TempDir,
    client: reqwest::Client,
}

/// One request's outcome through Stargate.
#[derive(Debug)]
struct ChatResult {
    status: u16,
    served_by: Option<String>,
    body: String,
}

impl ChatResult {
    /// The stream is a complete OpenAI stream with the engine's text, usage and `[DONE]`.
    fn assert_complete(&self) {
        assert_eq!(self.status, 200, "{self:?}");
        let events = parse_sse_events(&self.body).unwrap();
        assert_sse_done(&events);
        assert_eq!(
            chat_completion_contents(&events).concat(),
            ENGINE_TOKENS.concat()
        );
        assert!(
            self.body.contains("\"completion_tokens\":4"),
            "{}",
            self.body
        );
    }
}

impl Fixture {
    async fn start(stargate_id: &str, routing_keys: &[&str]) -> Self {
        Self::start_with(stargate_id, routing_keys, |_| {}).await
    }

    async fn start_with(
        stargate_id: &str,
        routing_keys: &[&str],
        configure: impl FnOnce(&mut stargate::runtime::StargateRuntimeConfig),
    ) -> Self {
        Self::start_with_issuer(stargate_id, TestIssuer::new(routing_keys), configure).await
    }

    async fn start_with_issuer(
        stargate_id: &str,
        issuer: TestIssuer,
        configure: impl FnOnce(&mut stargate::runtime::StargateRuntimeConfig),
    ) -> Self {
        let built = build_l2_stargate(stargate_id, &issuer, configure);
        let handle = built.runtime.start().await.expect("stargate should start");
        Self {
            issuer,
            handle,
            grpc_addr: built.grpc_addr,
            http_addr: built.http_addr,
            reverse_addr: built.reverse_addr,
            stargate_id: stargate_id.to_owned(),
            files: tempfile::tempdir().unwrap(),
            client: reqwest::Client::new(),
        }
    }

    /// Stargate's reverse listener, as a pool proxy dials it.
    fn seed(&self) -> ReplicaTarget {
        ReplicaTarget::from_dial_addr(self.reverse_addr.to_string())
    }

    fn path(&self, name: &str) -> PathBuf {
        self.files.path().join(name)
    }

    /// Writes a declaration file and returns its path.
    fn declaration(&self, name: &str, json: serde_json::Value) -> PathBuf {
        let path = self.path(name);
        std::fs::write(&path, json.to_string()).unwrap();
        path
    }

    /// Writes a projected token file for `service_account` and returns its path.
    fn token_file(&self, name: &str, service_account: &str, lifetime: Duration) -> PathBuf {
        let path = self.path(name);
        std::fs::write(&path, self.issuer.token(service_account, lifetime)).unwrap();
        path
    }

    /// The pool members Stargate currently offers for [`MODEL`].
    async fn offered(&self) -> Vec<RoutedInferenceServerSnapshot> {
        self.handle
            .state()
            .candidates_for_target(&RoutingTargetKey {
                routing_key: None,
                model_id: MODEL.to_owned(),
            })
            .await
    }

    async fn offered_ids(&self) -> Vec<String> {
        let mut ids: Vec<String> = self
            .offered()
            .await
            .into_iter()
            .map(|snapshot| snapshot.inference_server_id.clone())
            .collect();
        ids.sort();
        ids
    }

    /// Waits until Stargate offers exactly `replica_ids` for [`MODEL`].
    async fn wait_offered(&self, what: &str, replica_ids: &[&str]) {
        let mut expected: Vec<String> = replica_ids.iter().map(|id| (*id).to_owned()).collect();
        expected.sort();
        wait_until(what, WAIT, POLL, || {
            let expected = expected.clone();
            async move {
                let ids = self.offered_ids().await;
                if ids == expected { Ok(()) } else { Err(ids) }
            }
        })
        .await;
    }

    async fn chat(&self, request_id: &str) -> ChatResult {
        self.chat_at(self.http_addr, request_id).await
    }

    /// A chat request through the Stargate whose HTTP listener is `http_addr`.
    async fn chat_at(&self, http_addr: SocketAddr, request_id: &str) -> ChatResult {
        let response = self
            .client
            .post(format!("http://{http_addr}/v1/chat/completions"))
            .header("x-model", MODEL)
            .header("x-request-id", request_id)
            .header("x-input-tokens", "4")
            .header("x-priority", "2")
            .json(&json!({
                "model": MODEL,
                "stream": true,
                "stream_options": {"include_usage": true},
                "messages": [{"role": "user", "content": "hello"}],
            }))
            .send()
            .await
            .expect("request to Stargate");
        let status = response.status().as_u16();
        let served_by = response
            .headers()
            .get("x-inference-server-id")
            .and_then(|value| value.to_str().ok())
            .map(str::to_owned);
        let body = response.text().await.unwrap_or_default();
        ChatResult {
            status,
            served_by,
            body,
        }
    }

    /// The sum of Stargate's metric `stargate_<name>` over series with all `labels`.
    fn metric(&self, name: &str, labels: &[(&str, &str)]) -> f64 {
        let name = format!("stargate_{name}");
        self.handle
            .metrics()
            .registry()
            .gather()
            .into_iter()
            .filter(|family| family.name() == name)
            .flat_map(|family| family.get_metric().to_vec())
            .filter(|metric| {
                labels.iter().all(|(label, value)| {
                    metric
                        .get_label()
                        .iter()
                        .any(|pair| pair.name() == *label && pair.value() == *value)
                })
            })
            .map(|metric| metric.get_counter().value() + metric.get_gauge().value())
            .sum()
    }

    async fn shutdown(self) {
        self.handle.begin_shutdown();
        self.handle.wait_for_shutdown(Duration::from_secs(10)).await;
    }
}

/// A Stargate with projected-token pool auth, built (its listeners bound) but not started.
struct BuiltStargate {
    runtime: stargate::runtime::StargateRuntime,
    grpc_addr: SocketAddr,
    http_addr: SocketAddr,
    reverse_addr: SocketAddr,
}

/// Builds a Stargate for these tests: `issuer`'s production pool authenticator, the reverse
/// listener, short tunnel liveness and goAway drain, then `configure`.
fn build_l2_stargate(
    stargate_id: &str,
    issuer: &TestIssuer,
    configure: impl FnOnce(&mut stargate::runtime::StargateRuntimeConfig),
) -> BuiltStargate {
    init_crypto();
    let authenticator = issuer.authenticator();
    let (reverse_addr, reverse_socket) = bind_ephemeral_udp();
    let (grpc_addr, http_addr, runtime) = make_stargate_runtime_with_reverse_configured(
        stargate_id,
        reverse_addr,
        reverse_socket,
        |config| {
            config.authenticator = authenticator;
            // Tunnel liveness short enough to watch a silent tunnel close (D-PXY-01).
            config.proxy_transport.quic.reverse_tunnel_liveness = ReverseTunnelLiveness {
                keep_alive_interval: Duration::from_millis(300),
                max_idle_timeout: Duration::from_millis(2000),
            };
            config.pool_control = PoolControlConfig {
                go_away_drain: Duration::from_secs(1),
                ..PoolControlConfig::default()
            };
            configure(config);
        },
    );
    BuiltStargate {
        runtime,
        grpc_addr,
        http_addr,
        reverse_addr,
    }
}

// ---------------------------------------------------------------------------
// Pylon replicas on the projected-token path
// ---------------------------------------------------------------------------

struct Replica {
    name: String,
    engine: Engine,
    runtime_state: PylonRuntimeState,
    handle: Option<PoolProxyHandle>,
}

/// What a test may change about a replica before it starts.
struct ReplicaOptions {
    seed: Option<ReplicaTarget>,
    token_lifetime: Duration,
    service_account: &'static str,
    token_delay: Duration,
    configure: Box<dyn FnOnce(&mut PoolProxyConfig)>,
}

impl Default for ReplicaOptions {
    fn default() -> Self {
        Self {
            seed: None,
            token_lifetime: TOKEN_LIFETIME,
            service_account: POOL_A_SA,
            token_delay: Duration::from_millis(5),
            configure: Box::new(|_| {}),
        }
    }
}

/// Model stats as Pylon's collector would report them, with every counter Stargate needs.
fn model_stats(queue_size: u64, running: u64) -> CurrentModelStats {
    CurrentModelStats {
        last_mean_input_tps: 10_000.0,
        output_tps: 100.0,
        queue_size,
        queued_input_size: queue_size * 4,
        num_running_queries: running,
        total_query_input_size: running * 4,
        max_engine_concurrency: Some(64),
        ..CurrentModelStats::default()
    }
}

impl Replica {
    /// Starts Pylon's projected-token path for replica `name` of the pool declared in
    /// `declaration`, in front of its own engine.
    async fn start(
        fixture: &Fixture,
        name: &str,
        declaration: &std::path::Path,
        options: ReplicaOptions,
    ) -> Self {
        let engine = Engine::start(options.token_delay).await;
        let runtime_state = PylonRuntimeState::new(InferenceServerStatus::Active, &[MODEL.into()]);
        runtime_state.set_model_stats(MODEL, model_stats(0, 0));
        let token = fixture.token_file(
            &format!("{name}.token"),
            options.service_account,
            options.token_lifetime,
        );
        let mut client = TunnelClientConfig::new(name, TlsTrust::InsecureSkipVerify);
        client.token = Some(TokenProvider::File(token));
        client.connect_timeout = Duration::from_secs(1);
        client.backoff = BackoffConfig {
            initial: Duration::from_millis(100),
            max: Duration::from_millis(500),
            reset_after: Duration::from_secs(60),
        };
        let declared: PoolDeclaration = load_pool_declaration(declaration, name).unwrap();
        let mut config = PoolProxyConfig::new(
            client,
            engine.url(),
            declaration,
            declared,
            StargateReplicas::Static(vec![options.seed.unwrap_or_else(|| fixture.seed())]),
            Duration::from_secs(10),
        );
        config.declaration_poll_interval = Duration::from_millis(100);
        config.relay_timing = RelayTiming {
            token_retry: Duration::from_millis(300),
            ..RelayTiming::default()
        };
        (options.configure)(&mut config);
        let handle = start_pool_proxy(
            config,
            TunnelForwardingConfig {
                runtime_state: runtime_state.clone(),
                ..TunnelForwardingConfig::default()
            },
            StartupReadiness::default(),
        )
        .expect("the pool proxy should start");
        Self {
            name: name.to_owned(),
            engine,
            runtime_state,
            handle: Some(handle),
        }
    }

    fn handle(&self) -> &PoolProxyHandle {
        self.handle.as_ref().expect("replica is running")
    }

    fn member_states(&self) -> Vec<MemberState> {
        self.handle().relay_role().status().into_values().collect()
    }

    async fn wait_ready(&self) {
        wait_until(&format!("{} ready", self.name), WAIT, POLL, || async {
            if self.handle().is_ready() {
                Ok(())
            } else {
                Err(self.member_states())
            }
        })
        .await;
    }

    /// The replica's SIGTERM path.
    async fn shutdown(&mut self) -> Option<DrainSummary> {
        match self.handle.take() {
            Some(handle) => handle.shutdown().await,
            None => None,
        }
    }
}

async fn eventually<F, Fut>(what: &str, check: F)
where
    F: FnMut() -> Fut,
    Fut: Future<Output = Result<(), String>>,
{
    wait_until(what, WAIT, POLL, check).await;
}

fn pool_declaration(extra: serde_json::Value) -> serde_json::Value {
    let mut declaration = json!({
        "backend_kind": "openai_http",
        "models": [{"name": MODEL, "metadata": {"tier": "test"}}],
    });
    if let (Some(base), Some(extra)) = (declaration.as_object_mut(), extra.as_object()) {
        base.extend(extra.clone());
    }
    declaration
}

// ---------------------------------------------------------------------------
// Scenarios
// ---------------------------------------------------------------------------

// D-PXY-01 (SRD PXY-01), D-PXY-02 (SRD PXY-02, PXY-03, BKD-02), D-PXY-05 (SRD PXY-08),
// D-PRL-01 (SRD PRL-01, DSC-04), D-DSC-06 (SRD DSC-13, SVC-04), D-TST-02 (SRD PRC-01, BKD-02):
// a Pylon replica joins over handshake v2 and the control stream, becomes ready only once it is
// a member, and serves complete OpenAI streams; nothing internal reaches the engine.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn pylon_joins_over_handshake_v2_and_serves_streams() {
    let fixture = Fixture::start("sg-pool-join", &[""]).await;
    let declaration = fixture.declaration("pool.json", pool_declaration(json!({})));
    let replica = Replica::start(
        &fixture,
        "replica-a",
        &declaration,
        ReplicaOptions::default(),
    )
    .await;

    replica.wait_ready().await;
    fixture
        .wait_offered("replica-a offered", &["replica-a"])
        .await;
    let statuses = replica.handle().replica_statuses();
    assert_eq!(statuses.len(), 1);
    let ReplicaStatus::Connected(session) = &statuses[0].1 else {
        panic!("tunnel not connected: {statuses:?}");
    };
    // D-DSC-06 (SRD DSC-13, SVC-04): both sides speak protocol 2; the ack names the replica.
    assert_eq!(session.protocol_version, 2);
    assert_eq!(
        session.stargate_id.as_deref(),
        Some(fixture.stargate_id.as_str())
    );
    assert_eq!(
        replica
            .handle()
            .relay_role()
            .status()
            .get(&fixture.stargate_id),
        Some(&MemberState::Member)
    );
    let offered = fixture.offered().await;
    assert_eq!(
        offered[0].cluster_id, POOL_A,
        "the pool ID comes from the token"
    );
    assert_eq!(fixture.metric("pool_members", &[("pool_id", POOL_A)]), 1.0);

    for index in 0..3 {
        let result = fixture.chat(&format!("join-{index}")).await;
        result.assert_complete();
        assert_eq!(result.served_by.as_deref(), Some("replica-a"));
    }
    assert_eq!(replica.engine.hits(), 3);
    // D-PXY-07 (SRD PXY-05), D-PXY-12 (SRD PXY-05, PXY-06): the engine sees no `x-stargate-*`
    // header, and the priority is mapped to the engine's form.
    for headers in replica.engine.state.request_headers.lock().iter() {
        assert!(
            headers
                .keys()
                .all(|name| !name.as_str().starts_with("x-stargate-")),
            "{headers:?}"
        );
        assert_eq!(headers["x-dynamo-request-priority"], "3598");
        assert!(
            headers["x-request-id"]
                .to_str()
                .unwrap()
                .starts_with("join-")
        );
    }
    fixture.shutdown().await;
}

// D-PRL-04 (SRD PRL-04), D-PRL-03 (SRD PRL-03, PRL-06), D-PXY-04 (SRD PXY-07): two replicas of
// one pool are one pool to Stargate, whose load is the sum of the replicas' own shares; both
// serve, and a change in one replica's accounting reaches Stargate without a restart.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn two_replicas_of_one_pool_are_aggregated() {
    let fixture = Fixture::start("sg-pool-aggregate", &[""]).await;
    let declaration = fixture.declaration("pool.json", pool_declaration(json!({})));
    let a = Replica::start(
        &fixture,
        "replica-a",
        &declaration,
        ReplicaOptions::default(),
    )
    .await;
    let b = Replica::start(
        &fixture,
        "replica-b",
        &declaration,
        ReplicaOptions::default(),
    )
    .await;
    a.runtime_state.set_model_stats(MODEL, model_stats(3, 5));
    b.runtime_state.set_model_stats(MODEL, model_stats(4, 6));
    a.wait_ready().await;
    b.wait_ready().await;
    fixture
        .wait_offered("both replicas offered", &["replica-a", "replica-b"])
        .await;

    let target = RoutingTargetKey {
        routing_key: None,
        model_id: MODEL.to_owned(),
    };
    eventually("pool aggregate", || async {
        let clusters = fixture
            .handle
            .state()
            .cluster_candidates_for_target(&target)
            .await;
        match clusters.as_slice() {
            [pool]
                if pool.cluster_id == POOL_A
                    && pool.active_backend_count == 2
                    && pool.stats.queue_size == 7
                    && pool.stats.num_running_queries == 11 =>
            {
                Ok(())
            }
            other => Err(format!("{other:?}")),
        }
    })
    .await;
    assert_eq!(fixture.metric("pool_members", &[("pool_id", POOL_A)]), 2.0);

    // Change-driven publication: a new count reaches the aggregate.
    b.runtime_state.set_model_stats(MODEL, model_stats(0, 1));
    eventually("updated aggregate", || async {
        let clusters = fixture
            .handle
            .state()
            .cluster_candidates_for_target(&target)
            .await;
        match clusters.as_slice() {
            [pool] if pool.stats.queue_size == 3 && pool.stats.num_running_queries == 6 => Ok(()),
            other => Err(format!("{other:?}")),
        }
    })
    .await;

    let mut served = HashMap::new();
    for index in 0..6 {
        let result = fixture.chat(&format!("aggregate-{index}")).await;
        result.assert_complete();
        *served.entry(result.served_by.unwrap()).or_insert(0) += 1;
    }
    assert!(
        served.contains_key("replica-a") && served.contains_key("replica-b"),
        "both replicas serve: {served:?}"
    );
    fixture.shutdown().await;
}

/// A UDP relay between one pool proxy and Stargate's reverse listener. While stalled it drops
/// every datagram in both directions, so the tunnel goes silent without a close, as a frozen or
/// partitioned replica does.
struct StallableRelay {
    addr: SocketAddr,
    stalled: Arc<AtomicBool>,
    stop: CancellationToken,
}

impl StallableRelay {
    async fn start(upstream: SocketAddr) -> Self {
        let front = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let back = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        back.connect(upstream).await.unwrap();
        let addr = front.local_addr().unwrap();
        let stalled = Arc::new(AtomicBool::new(false));
        let stop = CancellationToken::new();
        let client = Arc::new(parking_lot::Mutex::new(None::<SocketAddr>));
        tokio::spawn({
            let (front, back, stalled, stop, client) = (
                front.clone(),
                back.clone(),
                stalled.clone(),
                stop.clone(),
                client.clone(),
            );
            async move {
                let mut buffer = vec![0; 65_536];
                loop {
                    tokio::select! {
                        () = stop.cancelled() => return,
                        received = front.recv_from(&mut buffer) => {
                            let Ok((len, from)) = received else { continue };
                            *client.lock() = Some(from);
                            if !stalled.load(Ordering::SeqCst) {
                                let _ = back.send(&buffer[..len]).await;
                            }
                        }
                    }
                }
            }
        });
        tokio::spawn({
            let (front, back, stalled, stop, client) =
                (front, back, stalled.clone(), stop.clone(), client);
            async move {
                let mut buffer = vec![0; 65_536];
                loop {
                    tokio::select! {
                        () = stop.cancelled() => return,
                        received = back.recv(&mut buffer) => {
                            let Ok(len) = received else { continue };
                            let to = *client.lock();
                            if let Some(to) = to
                                && !stalled.load(Ordering::SeqCst)
                            {
                                let _ = front.send_to(&buffer[..len], to).await;
                            }
                        }
                    }
                }
            }
        });
        Self {
            addr,
            stalled,
            stop,
        }
    }

    fn set_stalled(&self, stalled: bool) {
        self.stalled.store(stalled, Ordering::SeqCst);
    }
}

impl Drop for StallableRelay {
    fn drop(&mut self) {
        self.stop.cancel();
    }
}

// D-PXY-01 (SRD PXY-01, RES-07), D-PRL-02 (SRD PRL-02, DSC-07), D-PRL-04 (SRD PRL-04): a stalled
// replica's tunnel goes silent; Stargate closes it within its idle timeout and drops only that
// replica's share, the sibling keeps serving; when the path recovers, the replica redials with
// its backoff, rejoins and serves again.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_stalled_replica_is_dropped_and_rejoins_when_it_resumes() {
    let fixture = Fixture::start("sg-pool-stall", &[""]).await;
    let declaration = fixture.declaration("pool.json", pool_declaration(json!({})));
    let relay = StallableRelay::start(fixture.reverse_addr).await;
    let a = Replica::start(
        &fixture,
        "replica-a",
        &declaration,
        ReplicaOptions {
            seed: Some(ReplicaTarget::new(relay.addr.to_string(), "stargate")),
            ..ReplicaOptions::default()
        },
    )
    .await;
    let b = Replica::start(
        &fixture,
        "replica-b",
        &declaration,
        ReplicaOptions::default(),
    )
    .await;
    fixture
        .wait_offered("both replicas offered", &["replica-a", "replica-b"])
        .await;

    relay.set_stalled(true);
    // Stargate's idle timeout is 2 s; its keep-alives get no answer, so the tunnel closes.
    fixture
        .wait_offered("the stalled replica dropped", &["replica-b"])
        .await;
    for index in 0..4 {
        let result = fixture.chat(&format!("stalled-{index}")).await;
        result.assert_complete();
        assert_eq!(result.served_by.as_deref(), Some("replica-b"));
    }
    // The stalled replica sees its tunnel go too (QUIC uses the smaller idle timeout) and is no
    // longer ready while it is a member of no Stargate replica.
    eventually("the stalled replica unready", || async {
        if a.handle().is_ready() {
            Err(format!("{:?}", a.member_states()))
        } else {
            Ok(())
        }
    })
    .await;
    assert!(b.handle().is_ready());

    relay.set_stalled(false);
    a.wait_ready().await;
    fixture
        .wait_offered("the resumed replica rejoined", &["replica-a", "replica-b"])
        .await;
    let hits_before = a.engine.hits();
    let mut served_by_a = false;
    for index in 0..6 {
        let result = fixture.chat(&format!("resumed-{index}")).await;
        result.assert_complete();
        served_by_a |= result.served_by.as_deref() == Some("replica-a");
    }
    assert!(served_by_a && a.engine.hits() > hits_before);
    assert!(a.handle().relay_role().stats().sessions >= 2, "it redialed");
    fixture.shutdown().await;
}

// D-SEC-03 (SRD PSA-02, PSA-06): before the presented token expires, the relay role sends
// `tokenRefresh` with the rotated projected token, and the same tunnel keeps serving past the
// first token's expiry. A replica whose token is never rotated is cut at expiry: the refresh is
// what kept the first one.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn token_refresh_keeps_the_tunnel_past_the_first_token_expiry() {
    let fixture = Fixture::start("sg-pool-refresh", &[""]).await;
    let declaration = fixture.declaration("pool.json", pool_declaration(json!({})));
    let short = Duration::from_secs(6);
    let a = Replica::start(
        &fixture,
        "replica-a",
        &declaration,
        ReplicaOptions {
            token_lifetime: short,
            ..ReplicaOptions::default()
        },
    )
    .await;
    let b = Replica::start(
        &fixture,
        "replica-b",
        &declaration,
        ReplicaOptions {
            token_lifetime: short,
            ..ReplicaOptions::default()
        },
    )
    .await;
    let expires_at = tokio::time::Instant::now() + short;
    fixture
        .wait_offered("both replicas offered", &["replica-a", "replica-b"])
        .await;

    // The kubelet rotates replica-a's projected token; replica-b's is never rotated.
    fixture.token_file("replica-a.token", POOL_A_SA, TOKEN_LIFETIME);
    eventually("tokenRefresh applied", || async {
        let applied = fixture.metric(
            "pool_control_frames_total",
            &[("frame", "token_refresh"), ("result", "applied")],
        );
        if applied >= 1.0 && a.handle().relay_role().stats().token_refreshes >= 1 {
            Ok(())
        } else {
            Err(format!("applied {applied}"))
        }
    })
    .await;

    tokio::time::sleep_until(expires_at + Duration::from_millis(1500)).await;
    fixture
        .wait_offered("only the refreshed replica stays", &["replica-a"])
        .await;
    for index in 0..3 {
        let result = fixture.chat(&format!("refreshed-{index}")).await;
        result.assert_complete();
        assert_eq!(result.served_by.as_deref(), Some("replica-a"));
    }
    assert_eq!(
        a.handle().relay_role().stats().sessions,
        1,
        "the refreshed replica kept its first tunnel and control stream"
    );
    assert!(a.handle().is_ready());
    assert!(!b.handle().is_ready());
    fixture.shutdown().await;
}

// D-PXY-06 (SRD PXY-09, MDL-08), D-PRL-02 (SRD PRL-02, DSC-07): a replica's SIGTERM path reports
// its models draining, finishes the requests in flight and closes; new requests go to the pool's
// other replica, and the pool stays a member through it (no withdraw, no pool drain).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn replica_shutdown_finishes_in_flight_requests_and_the_sibling_takes_new_ones() {
    let fixture = Arc::new(Fixture::start("sg-pool-shutdown", &[""]).await);
    let declaration = fixture.declaration("pool.json", pool_declaration(json!({})));
    let slow = ReplicaOptions {
        token_delay: Duration::from_millis(300),
        ..ReplicaOptions::default()
    };
    let mut a = Replica::start(&fixture, "replica-a", &declaration, slow).await;
    let b = Replica::start(
        &fixture,
        "replica-b",
        &declaration,
        ReplicaOptions {
            token_delay: Duration::from_millis(300),
            ..ReplicaOptions::default()
        },
    )
    .await;
    fixture
        .wait_offered("both replicas offered", &["replica-a", "replica-b"])
        .await;

    // Streams of about 1.2 s on both replicas.
    let in_flight: Vec<_> = (0..4)
        .map(|index| {
            let fixture = fixture.clone();
            tokio::spawn(async move { fixture.chat(&format!("in-flight-{index}")).await })
        })
        .collect();
    eventually("every request in flight, on both replicas", || async {
        let (on_a, on_b) = (a.engine.in_flight(), b.engine.in_flight());
        if on_a > 0 && on_b > 0 && on_a + on_b == 4 {
            Ok(())
        } else {
            Err(format!("{} {}", a.engine.in_flight(), b.engine.in_flight()))
        }
    })
    .await;
    let a_hits = a.engine.hits();

    let shutdown = tokio::spawn(async move {
        let summary = a.shutdown().await;
        (a, summary)
    });
    fixture
        .wait_offered("the draining replica is no longer offered", &["replica-b"])
        .await;
    let new_requests: Vec<_> = (0..4)
        .map(|index| {
            let fixture = fixture.clone();
            tokio::spawn(async move { fixture.chat(&format!("during-drain-{index}")).await })
        })
        .collect();

    for request in in_flight {
        request.await.unwrap().assert_complete();
    }
    for request in new_requests {
        let result = request.await.unwrap();
        result.assert_complete();
        assert_eq!(result.served_by.as_deref(), Some("replica-b"));
    }
    let (a, summary) = shutdown.await.unwrap();
    let summary = summary.expect("a drain summary");
    assert!(summary.in_flight_at_start >= 1, "{summary:?}");
    assert_eq!(summary.cut_off, 0, "{summary:?}");
    assert_eq!(
        a.engine.hits(),
        a_hits,
        "no new request reached the draining replica"
    );
    assert_eq!(a.engine.in_flight(), 0);
    // The pool is still a member through replica-b; nothing was withdrawn.
    assert_eq!(fixture.metric("pool_members", &[("pool_id", POOL_A)]), 1.0);
    assert!(b.handle().is_ready());
    let result = fixture.chat("after-drain").await;
    result.assert_complete();
    assert_eq!(result.served_by.as_deref(), Some("replica-b"));
    drop(b);
    if let Ok(fixture) = Arc::try_unwrap(fixture) {
        fixture.shutdown().await;
    }
}

// D-PXY-06 (SRD PXY-09, MDL-08), D-SG-04 (SRD ING-08, SEL-08), D-TST-02 (SRD PRC-01, BKD-02):
// Pylon's own drain window. While its pool drains (desired state, D-SG-23), Stargate keeps offering
// a replica that reports its own drain, so requests still reach that replica after its tunnels
// stopped taking new streams: each gets pool-link's `draining` refusal before any response byte,
// and Stargate retries it on the sibling replica of the same pool. The request already running
// on the draining replica finishes.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn pylon_refuses_new_streams_in_its_drain_window_and_the_sibling_serves_them() {
    let fixture = Arc::new(Fixture::start("sg-pool-drain-window", &[""]).await);
    let deadline_unix_ms = (unix_secs(SystemTime::now()) + 600) * 1000;
    let declaration = fixture.declaration(
        "pool.json",
        pool_declaration(json!({
            "desired_state": "draining",
            "drain_deadline_unix_ms": deadline_unix_ms,
        })),
    );
    // replica-a streams slowly (4 tokens of 800 ms), so one request holds its drain open.
    let mut a = Replica::start(
        &fixture,
        "replica-a",
        &declaration,
        ReplicaOptions {
            token_delay: Duration::from_millis(800),
            ..ReplicaOptions::default()
        },
    )
    .await;
    let b = Replica::start(
        &fixture,
        "replica-b",
        &declaration,
        ReplicaOptions::default(),
    )
    .await;
    fixture
        .wait_offered(
            "both replicas of the draining pool offered",
            &["replica-a", "replica-b"],
        )
        .await;

    let mut background = Vec::new();
    for index in 0..10 {
        let fixture = fixture.clone();
        background.push(tokio::spawn(async move {
            fixture.chat(&format!("before-drain-{index}")).await
        }));
        if a.engine.in_flight() > 0 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    eventually("a request in flight on replica-a", || async {
        if a.engine.in_flight() > 0 {
            Ok(())
        } else {
            Err("none".to_owned())
        }
    })
    .await;
    let a_hits = a.engine.hits();
    let role_a = a.handle().relay_role().clone();
    let shutdown = tokio::spawn(async move {
        let summary = a.shutdown().await;
        (a, summary)
    });
    eventually("replica-a reported its drain", || async {
        if role_a.phase() == RolePhase::ReplicaDraining {
            Ok(())
        } else {
            Err(format!("{:?}", role_a.phase()))
        }
    })
    .await;
    // Stargate acknowledges the report within a round trip; then replica-a's tunnel refuses.
    tokio::time::sleep(Duration::from_millis(300)).await;
    // Still offered: its pool drains, so a replica draining on its own is too (D-SG-23).
    assert!(
        fixture
            .offered_ids()
            .await
            .contains(&"replica-a".to_owned())
    );

    let draining_retries = || {
        fixture.metric(
            "proxy_retries_total",
            &[("model", MODEL), ("reason", "draining")],
        )
    };
    let before = draining_retries();
    for index in 0..20 {
        let result = fixture.chat(&format!("drain-window-{index}")).await;
        result.assert_complete();
        assert_eq!(result.served_by.as_deref(), Some("replica-b"), "{result:?}");
        if draining_retries() > before {
            break;
        }
    }
    assert!(
        draining_retries() > before,
        "a request reached replica-a's drain window and was retried on replica-b"
    );

    for request in background {
        request.await.unwrap().assert_complete();
    }
    let (a, summary) = shutdown.await.unwrap();
    let summary = summary.expect("a drain summary");
    assert!(summary.in_flight_at_start >= 1, "{summary:?}");
    assert_eq!(summary.cut_off, 0, "{summary:?}");
    assert_eq!(
        a.engine.hits(),
        a_hits,
        "replica-a served nothing new while draining"
    );
    assert!(b.handle().is_ready());
    drop((a, b));
    if let Ok(fixture) = Arc::try_unwrap(fixture) {
        fixture.shutdown().await;
    }
}

// D-PRL-06 (SRD DSC-11), D-PRL-02 (SRD PRL-02, DSC-07): every replica reads the same declaration;
// deleting it withdraws the whole pool at once, and the replicas become unready and close their
// tunnels.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn deleting_the_declaration_withdraws_the_pool() {
    let fixture = Fixture::start("sg-pool-withdraw", &[""]).await;
    let declaration = fixture.declaration("pool.json", pool_declaration(json!({})));
    let a = Replica::start(
        &fixture,
        "replica-a",
        &declaration,
        ReplicaOptions::default(),
    )
    .await;
    let b = Replica::start(
        &fixture,
        "replica-b",
        &declaration,
        ReplicaOptions::default(),
    )
    .await;
    fixture
        .wait_offered("both replicas offered", &["replica-a", "replica-b"])
        .await;
    fixture.chat("before-withdraw").await.assert_complete();

    // A changed declaration is announced at once (D-PRL-06): a weight of 40.
    std::fs::write(
        &declaration,
        pool_declaration(json!({"weight": 40})).to_string(),
    )
    .unwrap();
    eventually("both replicas re-announced", || async {
        let hellos = fixture.metric(
            "pool_control_frames_total",
            &[("frame", "pool_hello"), ("result", "applied")],
        );
        if hellos >= 4.0 {
            Ok(())
        } else {
            Err(format!("{hellos} hellos"))
        }
    })
    .await;

    std::fs::remove_file(&declaration).unwrap();
    fixture.wait_offered("the pool withdrawn", &[]).await;
    eventually("pool gone from the view", || async {
        let members = fixture.metric("pool_members", &[("pool_id", POOL_A)]);
        if members == 0.0 {
            Ok(())
        } else {
            Err(format!("{members} members"))
        }
    })
    .await;
    for replica in [&a, &b] {
        eventually(&format!("{} withdrawn", replica.name), || async {
            let handle = replica.handle();
            let stopped = handle
                .replica_statuses()
                .iter()
                .all(|(_, status)| *status == ReplicaStatus::Stopped);
            if !handle.is_ready()
                && matches!(handle.relay_role().phase(), RolePhase::Withdrawn { .. })
                && stopped
            {
                Ok(())
            } else {
                Err(format!("{:?}", handle.replica_statuses()))
            }
        })
        .await;
    }
    assert!(
        fixture.metric(
            "pool_control_frames_total",
            &[("frame", "withdraw"), ("result", "applied")]
        ) >= 1.0
    );
    let result = fixture.chat("after-withdraw").await;
    assert_ne!(result.status, 200, "{result:?}");
    fixture.shutdown().await;
}

// D-PXY-05 (SRD PXY-08, MDL-02), D-PRL-03 (SRD PRL-03), D-SEC-07 (SRD PSA-11): a `poolHello`
// that Stargate refuses permanently (here a routing key the namespace does not declare) is not
// retried as a join and leaves the replica not ready; Stargate never offers it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_permanently_refused_hello_leaves_the_replica_unready() {
    let fixture = Fixture::start("sg-pool-refused", &[""]).await;
    let declaration = fixture.declaration(
        "pool.json",
        pool_declaration(json!({"routing_key": "tenant-b"})),
    );
    let a = Replica::start(
        &fixture,
        "replica-a",
        &declaration,
        ReplicaOptions::default(),
    )
    .await;

    eventually("the hello refused", || async {
        let refused = a.member_states().into_iter().any(|state| {
            matches!(state, MemberState::NotMember { ref reason }
                if reason.starts_with("routing key is not the one declared"))
        });
        if refused {
            Ok(())
        } else {
            Err(format!("{:?}", a.member_states()))
        }
    })
    .await;
    // Unready, and it stays so: the refusal is a configuration error.
    for _ in 0..10 {
        assert!(!a.handle().is_ready());
        assert!(fixture.offered_ids().await.is_empty());
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    assert!(
        fixture.metric(
            "pool_control_frames_total",
            &[("frame", "pool_hello"), ("result", "rejected")]
        ) >= 1.0
    );
    assert_eq!(a.handle().relay_role().stats().hello_retries, 0);
    let result = fixture.chat("refused").await;
    assert_ne!(result.status, 200);
    fixture.shutdown().await;
}

// ---------------------------------------------------------------------------
// Discovery: the replica list drives the tunnels
// ---------------------------------------------------------------------------

/// Stargate's list heartbeat in the discovery test: short, so a list change reaches the pool
/// fast and a fresh replica's startup hold (clamped to two heartbeats) is short.
const LIST_HEARTBEAT: Duration = Duration::from_millis(500);

/// Configures a Stargate of `region` that lists its replicas with WatchStargates v2 and
/// requires a pool token for it (the mode with an issuer registry, D-DSC-01).
fn list_region(
    config: &mut stargate::runtime::StargateRuntimeConfig,
    region: &str,
    require_token: bool,
) {
    config.dns_poll_interval = Duration::from_millis(100);
    config.watch_heartbeat_interval = LIST_HEARTBEAT;
    config.watch_stargates.list.region = region.to_owned();
    if require_token {
        config.watch_stargates.auth = stargate::replica_discovery::WatchStargatesAuth::PoolToken {
            allow_unauthenticated_v1: false,
        };
    }
}

/// A replica that follows the list at `seed` (`--l2-discovery-seed`), with short list and
/// reconnect timing.
fn follow_seed(seed: String) -> ReplicaOptions {
    ReplicaOptions {
        configure: Box::new(move |config| {
            let mut discovery = DiscoveryConfig::new(seed);
            discovery.heartbeat = LIST_HEARTBEAT;
            discovery.idle_timeout = LIST_HEARTBEAT * 3;
            discovery.open_timeout = Duration::from_secs(2);
            discovery.backoff = BackoffConfig {
                initial: Duration::from_millis(100),
                max: Duration::from_millis(500),
                reset_after: Duration::from_secs(60),
            };
            config.replicas = StargateReplicas::Discovery(Box::new(discovery));
        }),
        ..ReplicaOptions::default()
    }
}

/// Waits until `count` Stargate replicas count `replica` a member.
async fn wait_members(replica: &Replica, count: usize) {
    let handle = replica.handle();
    eventually(&format!("a member of {count} Stargate replicas"), || {
        let members = handle
            .relay_role()
            .status()
            .values()
            .filter(|state| **state == MemberState::Member)
            .count();
        let states = handle.tunnel_states().unwrap_or_default();
        async move {
            if members == count {
                Ok(())
            } else {
                Err(format!("{members} members, tunnels {states:?}"))
            }
        }
    })
    .await;
}

/// Waits until `stargate` offers (`offered`) or stops offering replica `name` for [`MODEL`].
async fn wait_offered_by(stargate: &StargateHandle, name: &str, offered: bool) {
    let what = format!("{name} offered: {offered}");
    eventually(&what, || async {
        let candidates = stargate
            .state()
            .candidates_for_target(&RoutingTargetKey {
                routing_key: None,
                model_id: MODEL.to_owned(),
            })
            .await;
        let is_offered = candidates
            .iter()
            .any(|snapshot| snapshot.inference_server_id == name);
        if is_offered == offered {
            Ok(())
        } else {
            Err(format!("{} offered", candidates.len()))
        }
    })
    .await;
}

/// How many tunnels the replica's tunnel set runs.
fn running_tunnels(replica: &Replica) -> usize {
    replica
        .handle()
        .tunnel_states()
        .unwrap_or_default()
        .values()
        .filter(|state| matches!(state, TunnelState::Running(_)))
        .count()
}

// D-DSC-02 (SRD DSC-02), D-DSC-03 (SRD PRL-05, RES-07), D-DSC-04 (SRD DSC-09, RES-03), D-PXY-05
// (SRD PXY-08): one environment seed. Pylon follows Stargate A's environment list (region a, which
// follows region b) with its pool token; pool-link's tunnel set dials every listed replica. A
// Stargate that starts in region b is added to the list and dialed, and the pool becomes a member
// there too; once it shuts down it is listed as draining and its tunnel is drained, while the
// replica stays a member of A and ready.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_replica_list_from_one_seed_drives_the_tunnels() {
    let issuer = TestIssuer::new(&[""]);
    // Region b's Stargate: built now so its address is known, started later. Region a reads its
    // list without a token (its own watch auth stays open in this test).
    let region_b = build_l2_stargate("sg-b", &issuer, |config| {
        list_region(config, "region-b", false);
    });
    let region_b_url = format!("http://{}", region_b.grpc_addr);
    let fixture = Fixture::start_with_issuer("sg-a", issuer, |config| {
        list_region(config, "region-a", true);
        config.remote_watch_stargate_urls = vec![region_b_url.clone()];
        config
            .watch_stargates
            .remote_regions
            .insert(region_b_url.clone(), "region-b".to_owned());
        config.watch_stargates.remote_startup_wait = LIST_HEARTBEAT;
    })
    .await;
    let seed = format!("http://{}", fixture.grpc_addr);
    let declaration = fixture.declaration("pool.json", pool_declaration(json!({})));
    let replica = Replica::start(&fixture, "replica-a", &declaration, follow_seed(seed)).await;

    // Region a only: the list holds Stargate A, and region b is still pending.
    replica.wait_ready().await;
    fixture
        .wait_offered("replica-a offered by A", &["replica-a"])
        .await;
    let handle = replica.handle();
    assert!(
        matches!(
            handle.discovery_status(),
            Some(DiscoveryStatus::Live { version: 2 })
        ),
        "{:?}",
        handle.discovery_status()
    );
    assert_eq!(handle.replica_statuses().len(), 1);
    // D-SEC-03 (SRD PSA-02): the list was read with the pool's projected token.
    assert!(
        fixture.metric("watch_stargates_streams_total", &[("auth", "pool")]) >= 1.0,
        "the seed authenticated the pool token"
    );
    fixture.chat("via-a-0").await.assert_complete();

    // A Stargate starts in region b: A lists it, and Pylon dials it.
    let b_handle = region_b
        .runtime
        .start()
        .await
        .expect("region b's stargate should start");
    wait_members(&replica, 2).await;
    assert_eq!(replica.handle().replica_statuses().len(), 2);
    wait_offered_by(&b_handle, "replica-a", true).await;
    let via_b = fixture.chat_at(region_b.http_addr, "via-b-0").await;
    via_b.assert_complete();
    assert_eq!(via_b.served_by.as_deref(), Some("replica-a"));

    // Region b's Stargate shuts down: it lists itself draining, and Pylon drains its tunnel; the
    // relay forgets it, and the replica stays a ready member of A.
    b_handle.begin_shutdown();
    eventually("region b's tunnel drained", || async {
        match running_tunnels(&replica) {
            1 => Ok(()),
            running => Err(format!("{running} running")),
        }
    })
    .await;
    wait_members(&replica, 1).await;
    assert!(b_handle.wait_for_shutdown(Duration::from_secs(10)).await);
    assert!(replica.handle().is_ready());
    for index in 0..3 {
        let result = fixture.chat(&format!("via-a-after-{index}")).await;
        result.assert_complete();
        assert_eq!(result.served_by.as_deref(), Some("replica-a"));
    }
    fixture.shutdown().await;
}

// D-DSC-03 (SRD PRL-05, RES-07), D-DSC-04 (SRD DSC-09, RES-03): a replica a live list drops is
// drained, while it still runs. Region b's seed is a stand-in whose list names real Stargate B;
// Stargate A follows it, and Pylon follows A. While region b lists B, Pylon dials B and B offers
// the replica. Once region b's live list omits B, Pylon drains B's tunnel and B stops offering
// it; an outage of region b then changes nothing, and listing B again dials it again.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_replica_the_list_drops_is_drained_while_it_runs() {
    let issuer = TestIssuer::new(&[""]);
    let stargate_b = build_l2_stargate("sg-b", &issuer, |config| {
        list_region(config, "region-b", false);
    });
    let b_handle = stargate_b
        .runtime
        .start()
        .await
        .expect("stargate b should start");
    // Region b's list: B under the ID its handshake ack announces, at its reverse listener.
    let b_entry = StargateInfo {
        stargate_id: "region-b/sg-b".to_owned(),
        advertise_addr: stargate_b.grpc_addr.to_string(),
        region: "region-b".to_owned(),
        sni_name: "stargate".to_owned(),
        ingress_address: stargate_b.reverse_addr.to_string(),
        state: StargateReplicaState::Ready as i32,
        ..StargateInfo::default()
    };
    let region_b_list = |entries: Vec<StargateInfo>| WatchStargatesResponse {
        stargates: entries,
        version: stargate_proto::WATCH_STARGATES_VERSION,
        region: "region-b".to_owned(),
        ..WatchStargatesResponse::default()
    };
    let region_b =
        start_fake_region(RegionState::Serving(region_b_list(vec![b_entry.clone()]))).await;
    let region_b_url = region_b.url.clone();
    let fixture = Fixture::start_with_issuer("sg-a", issuer, |config| {
        list_region(config, "region-a", true);
        config.remote_watch_stargate_urls = vec![region_b_url.clone()];
        config
            .watch_stargates
            .remote_regions
            .insert(region_b_url, "region-b".to_owned());
        config.watch_stargates.remote_startup_wait = LIST_HEARTBEAT;
    })
    .await;
    let declaration = fixture.declaration("pool.json", pool_declaration(json!({})));
    let seed = format!("http://{}", fixture.grpc_addr);
    let mut replica = Replica::start(&fixture, "replica-a", &declaration, follow_seed(seed)).await;

    replica.wait_ready().await;
    wait_members(&replica, 2).await;
    wait_offered_by(&b_handle, "replica-a", true).await;
    let via_b = fixture.chat_at(stargate_b.http_addr, "via-b-0").await;
    via_b.assert_complete();

    // Region b's live list drops B: Pylon drains B's tunnel although B still runs.
    region_b
        .state
        .send(RegionState::Serving(region_b_list(Vec::new())))
        .unwrap();
    wait_members(&replica, 1).await;
    wait_offered_by(&b_handle, "replica-a", false).await;
    assert_eq!(running_tunnels(&replica), 1);
    assert!(replica.handle().is_ready(), "still a member of A");

    // Region b goes down: a list outage removes nothing and adds nothing (D-DSC-04).
    region_b.state.send(RegionState::Down).unwrap();
    tokio::time::sleep(LIST_HEARTBEAT * 3).await;
    assert_eq!(running_tunnels(&replica), 1);
    assert!(replica.handle().is_ready());
    fixture.chat("via-a-0").await.assert_complete();

    // Region b lists B again: Pylon dials it again.
    region_b
        .state
        .send(RegionState::Serving(region_b_list(vec![b_entry])))
        .unwrap();
    wait_members(&replica, 2).await;
    wait_offered_by(&b_handle, "replica-a", true).await;
    fixture
        .chat_at(stargate_b.http_addr, "via-b-1")
        .await
        .assert_complete();

    replica.shutdown().await;
    b_handle.begin_shutdown();
    assert!(b_handle.wait_for_shutdown(Duration::from_secs(10)).await);
    fixture.shutdown().await;
}

// ---------------------------------------------------------------------------
// D-SG-04: draining refusals are retried in the pool first
// ---------------------------------------------------------------------------

/// A pool proxy replica that is always draining: it answers every request stream with
/// pool-link's `draining` refusal, before any response byte, while its control stream keeps it a
/// member (so Stargate routes to it).
#[derive(Clone, Default)]
struct DrainingHandler {
    refused: Arc<AtomicUsize>,
}

impl TunnelHandler for DrainingHandler {
    fn handle(
        &self,
        request: TunnelRequest,
        response: &mut TunnelResponse,
    ) -> impl Future<Output = Result<(), HandlerError>> + Send {
        let refused = self.refused.clone();
        async move {
            refused.fetch_add(1, Ordering::SeqCst);
            let refusal = draining_refusal().response(request.head.request_id(), Some(MODEL));
            response.send_head(refusal.status, refusal.headers).await?;
            response.send_body(refusal.body.into()).await?;
            Ok(())
        }
    }
}

/// A load that keeps the refusing replica offered.
struct ActiveLoad;

impl LoadSource for ActiveLoad {
    fn shares(&self) -> Vec<PoolShare> {
        let now = unix_secs(SystemTime::now()) * 1000;
        vec![PoolShare {
            model: MODEL.to_owned(),
            status: Some(ModelStatus::Active),
            admission: Some(Admission::Open),
            state_observed_at_unix_ms: Some(now),
            stats: ModelStats {
                last_mean_input_tps: Some(10_000.0),
                queue_size: Some(0),
                queued_input_size: Some(0),
                num_running_queries: Some(0),
                total_query_input_size: Some(0),
                max_engine_concurrency: Some(64),
                ..ModelStats::default()
            },
            stats_observed_at_unix_ms: Some(now),
        }]
    }
}

/// Starts the always-draining replica `name` of the pool of `service_account`.
fn start_draining_replica(
    fixture: &Fixture,
    name: &str,
    service_account: &str,
    declaration: &std::path::Path,
) -> (DrainingHandler, CancellationToken) {
    let token = fixture.token_file(&format!("{name}.token"), service_account, TOKEN_LIFETIME);
    let mut config = TunnelClientConfig::new(name, TlsTrust::InsecureSkipVerify);
    config.token = Some(TokenProvider::File(token.clone()));
    let connected = ConnectedStargates::new();
    let role = RelayRole::builder(
        load_pool_declaration(declaration, name).unwrap(),
        Arc::new(ActiveLoad),
        connected.clone(),
    )
    .token(TokenProvider::File(token))
    .build()
    .unwrap();
    let handler = DrainingHandler::default();
    let client = TunnelClient::new(config, handler.clone())
        .unwrap()
        .with_control_hook(role.hook())
        .with_connected_stargates(connected);
    let (tunnel, _status) = client.replica(fixture.seed()).unwrap();
    let shutdown = CancellationToken::new();
    tokio::spawn(tunnel.run(shutdown.clone()));
    (handler, shutdown)
}

// D-SG-04 (SRD ING-08, SEL-08), D-PXY-06 (SRD PXY-09): a `draining` refusal is retried on another
// replica of the same pool first, keeping the pool's cache; only when the pool has no other
// replica does the request move to another pool. Released Stargates moved it to another pool at
// once, so a single-pool deployment failed the request.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn draining_refusal_is_retried_on_a_sibling_then_on_another_pool() {
    let lb_dir = tempfile::tempdir().unwrap();
    let lb_config = lb_dir.path().join("lb.json");
    std::fs::write(&lb_config, r#"{"default": "round-robin"}"#).unwrap();
    let fixture = Fixture::start_with("sg-pool-draining-retry", &[""], |config| {
        config.lb_config_path = Some(lb_config.display().to_string());
    })
    .await;
    let declaration = fixture.declaration("pool.json", pool_declaration(json!({})));

    // Pool A: a draining replica and a serving Pylon replica.
    let (draining, stop_draining) =
        start_draining_replica(&fixture, "draining-a", POOL_A_SA, &declaration);
    let serving = Replica::start(
        &fixture,
        "replica-a",
        &declaration,
        ReplicaOptions::default(),
    )
    .await;
    fixture
        .wait_offered("both pool A replicas offered", &["draining-a", "replica-a"])
        .await;
    for index in 0..6 {
        let result = fixture.chat(&format!("sibling-{index}")).await;
        result.assert_complete();
        assert_eq!(result.served_by.as_deref(), Some("replica-a"), "{result:?}");
    }
    let refused = draining.refused.load(Ordering::SeqCst);
    assert!(
        refused >= 1,
        "round-robin sends some requests to the draining replica"
    );
    assert_eq!(
        fixture.metric(
            "proxy_retries_total",
            &[("model", MODEL), ("reason", "draining")]
        ),
        refused as f64,
        "each refusal was retried once, on the sibling"
    );

    // Pool A keeps only its draining replica; pool B serves the model too.
    let mut serving = serving;
    serving.shutdown().await;
    let other_pool = Replica::start(
        &fixture,
        "replica-b",
        &declaration,
        ReplicaOptions {
            service_account: POOL_B_SA,
            ..ReplicaOptions::default()
        },
    )
    .await;
    fixture
        .wait_offered(
            "pool A's draining replica and pool B",
            &["draining-a", "replica-b"],
        )
        .await;
    let offered = fixture.offered().await;
    assert!(offered.iter().any(|snapshot| snapshot.cluster_id == POOL_B));
    let refused_before = draining.refused.load(Ordering::SeqCst);
    for index in 0..6 {
        let result = fixture.chat(&format!("other-pool-{index}")).await;
        result.assert_complete();
        assert_eq!(result.served_by.as_deref(), Some("replica-b"), "{result:?}");
    }
    assert!(
        draining.refused.load(Ordering::SeqCst) > refused_before,
        "round-robin across pools sends some requests to pool A first"
    );
    assert!(other_pool.engine.hits() >= 6);
    stop_draining.cancel();
    fixture.shutdown().await;
}
