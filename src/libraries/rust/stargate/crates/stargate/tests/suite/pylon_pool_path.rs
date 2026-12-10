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
//! - D-PXY-01, D-PXY-02, D-PXY-05, D-PXY-06 (Pylon side) and D-PRL-01 to D-PRL-05, D-SEC-03:
//!   join, serve, aggregate, stall and liveness, refresh, replica shutdown, withdraw.
//! - D-SG-04 (ING-08, SEL-08): a `draining` refusal is retried on a sibling replica of the same
//!   pool first, and on another pool only when the pool has none left.
//! - D-SG-23 (MDL-07, UC-3): a pool drain comes from Stargate's drain set (here an in-process
//!   feed standing for the drain ConfigMaps), not from the pool declaration.
//! - D-DSC-02, D-DSC-03, D-DSC-04 (DSC-02, PRL-05, RES-07, DSC-09, RES-03): with one
//!   environment seed, Pylon follows real Stargate's WatchStargates v2 list (with its pool
//!   token) and pool-link's tunnel set dials a replica the list adds, drains one that turns
//!   draining or that a live list drops, and keeps everything through a list outage.
//! - D-SEC-02 (SEC-L2-02, PSA-01): an `https` seed is verified against the L2 CA bundle; another
//!   CA's bundle refuses it.
//! - D-PXY-06, D-PRL-02 on the discovery path: SIGTERM reports draining to every Stargate before
//!   the tunnel set drains, within the budget; after a withdraw the follower stops.
//! - D-PXY-05 (PXY-08, MDL-02): a replica is not ready before its first join (a rollout waits
//!   for it); once joined, a Stargate and replica-list outage leaves it ready, readiness follows
//!   the engine, and membership stays visible per Stargate replica as a metric.
//! - D-PRL-02 (PRL-02, DSC-07), the withdraw fence on Pylon's side: after a withdraw, a
//!   declaration recreated at a higher generation rejoins without a restart (fixed seeds and
//!   discovery); an equal or missing generation stays withdrawn; a recreation while the
//!   withdrawn tunnels still drain a stream waits for them.
//! - D-PRL-02 and D-SG-08 (PRL-02, DSC-07) across replicas, with Stargate's tombstone: a stale
//!   sibling is refused with `pool withdrawn`, withdraws locally and closes its tunnels without
//!   looping, after its `withdraw` reached the Stargate replicas without the tombstone; a
//!   replica recreated at N + 1 serves while a late sibling is refused; a late withdraw at N
//!   does not evict a replica already at N + 1; a recreation during the refusal wait keeps the
//!   tunnels; a replica started without a declaration file is withdrawn until one appears.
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
    PoolProxyHandle, RelayTiming, ReplicaStatus, ReplicaTarget, RolePhase, SeedTrust,
    StargateReplicas, TlsTrust, TokenProvider, TunnelClientConfig, TunnelState,
    load_pool_declaration, start_pool_proxy,
};
use pylon_lib::{
    CurrentModelStats, DrainSummary, PylonMetrics, PylonRuntimeState, StartupReadiness,
    TunnelForwardingConfig,
};
use serde_json::json;
use stargate::auth::PoolAuthenticator;
use stargate::auth::issuer_registry::IssuerRegistry;
use stargate::auth::jwks::{HttpJwksFetcher, JwksCache, system_clock};
use stargate::auth::refusal::AuthRefusalMetrics;
use stargate::auth::{ProjectedTokenAuthenticator, TokenVerifier};
use stargate::drains::{DrainConfig, DrainFeed, DrainSourceConfig, DrainSourceKind};
use stargate::proxy::{PoolControlConfig, ReverseTunnelLiveness};
use stargate::routing::{RoutedInferenceServerSnapshot, RoutingTargetKey};
use stargate::runtime::StargateHandle;
use stargate_proto::pb::stargate_control_plane_client::StargateControlPlaneClient;
use stargate_proto::pb::stargate_control_plane_server::{
    StargateControlPlane, StargateControlPlaneServer,
};
use stargate_proto::pb::{
    InferenceServerAck, InferenceServerRegistration, InferenceServerStatus, StargateInfo,
    StargateReplicaState, WatchStargatesRequest, WatchStargatesResponse,
};
use tokio::net::{TcpListener, UdpSocket};
use tokio_stream::wrappers::TcpListenerStream;
use tokio_util::sync::CancellationToken;

use crate::common::sse::{assert_sse_done, chat_completion_contents, parse_sse_events};
use crate::common::{
    bind_ephemeral_udp, init_crypto, make_stargate_runtime_with_reverse_configured, wait_until,
};
use crate::suite::watch_stargates_v2::{RegionState, RunningRegion, start_fake_region};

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
        chat_with(&self.client, http_addr, request_id).await
    }

    /// A chat request that continues a conversation (D-SG-23: the only kind a draining pool
    /// takes, when the turn is read).
    async fn chat_continuing(&self, request_id: &str) -> ChatResult {
        send_chat(
            &self.client,
            self.http_addr,
            request_id,
            json!([
                {"role": "user", "content": "hello"},
                {"role": "assistant", "content": "hi"},
                {"role": "user", "content": "go on"},
            ]),
        )
        .await
    }

    /// The sum of Stargate's metric `stargate_<name>` over series with all `labels`.
    fn metric(&self, name: &str, labels: &[(&str, &str)]) -> f64 {
        metric_at(&self.handle, name, labels)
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

/// A chat request through the Stargate whose HTTP listener is `http_addr`.
async fn chat_with(
    client: &reqwest::Client,
    http_addr: SocketAddr,
    request_id: &str,
) -> ChatResult {
    send_chat(
        client,
        http_addr,
        request_id,
        json!([{"role": "user", "content": "hello"}]),
    )
    .await
}

/// A chat request with `messages` through the Stargate whose HTTP listener is `http_addr`.
async fn send_chat(
    client: &reqwest::Client,
    http_addr: SocketAddr,
    request_id: &str,
    messages: serde_json::Value,
) -> ChatResult {
    let response = client
        .post(format!("http://{http_addr}/v1/chat/completions"))
        .header("x-model", MODEL)
        .header("x-request-id", request_id)
        .header("x-input-tokens", "4")
        .header("x-priority", "2")
        .json(&json!({
            "model": MODEL,
            "stream": true,
            "stream_options": {"include_usage": true},
            "messages": messages,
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

/// The sum of `stargate`'s metric `stargate_<name>` over series with all `labels`.
fn metric_at(stargate: &StargateHandle, name: &str, labels: &[(&str, &str)]) -> f64 {
    let name = format!("stargate_{name}");
    stargate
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

// ---------------------------------------------------------------------------
// Pylon replicas on the projected-token path
// ---------------------------------------------------------------------------

struct Replica {
    name: String,
    engine: Engine,
    runtime_state: PylonRuntimeState,
    handle: Option<PoolProxyHandle>,
    /// With metrics, the runtime state's request-observation receiver, kept open.
    _observations: Option<Box<dyn std::any::Any + Send + Sync>>,
}

/// What a test may change about a replica before it starts.
struct ReplicaOptions {
    seed: Option<ReplicaTarget>,
    token_lifetime: Duration,
    service_account: &'static str,
    token_delay: Duration,
    /// Pylon's metrics, for a replica whose metric series a test reads.
    metrics: Option<Arc<PylonMetrics>>,
    configure: Box<dyn FnOnce(&mut PoolProxyConfig)>,
}

impl Default for ReplicaOptions {
    fn default() -> Self {
        Self {
            seed: None,
            token_lifetime: TOKEN_LIFETIME,
            service_account: POOL_A_SA,
            token_delay: Duration::from_millis(5),
            metrics: None,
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
        let (runtime_state, observations) = match options.metrics {
            Some(metrics) => {
                let (state, observations) = PylonRuntimeState::observed(
                    InferenceServerStatus::Active,
                    &[MODEL.into()],
                    1024,
                    Some(metrics),
                );
                let observations: Box<dyn std::any::Any + Send + Sync> = Box::new(observations);
                (state, Some(observations))
            }
            None => (
                PylonRuntimeState::new(InferenceServerStatus::Active, &[MODEL.into()]),
                None,
            ),
        };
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
        // A declaration file that does not exist yet starts the replica withdrawn (D-PRL-02).
        let declared: Option<PoolDeclaration> = declaration
            .exists()
            .then(|| load_pool_declaration(declaration, name).unwrap());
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
            _observations: observations,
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
    // D-DSC-06 (SRD DSC-13, SVC-04): both sides speak the current protocol (3, with the drain
    // frame); the ack names the replica.
    assert_eq!(
        session.protocol_version,
        dynamo_pool_link::wire::PROTOCOL_VERSION
    );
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
    // D-API-06 (SRD OBS-05, SEC-L2-09): the operator metrics describe the pool with its
    // principal's attributes (cluster and region from the issuer registry, the bound routing
    // key) and its declared model, its member, tunnel and view age.
    let pool_model = [("pool_id", POOL_A), ("model", MODEL)];
    assert_eq!(
        fixture.metric(
            "l2_pool_info",
            &[
                ("pool_id", POOL_A),
                ("cluster", "c1"),
                ("region", "test-region"),
                ("routing_key", ""),
                ("model", MODEL),
            ],
        ),
        1.0
    );
    assert_eq!(fixture.metric("l2_pool_members", &pool_model), 1.0);
    assert_eq!(fixture.metric("l2_pool_tunnels", &pool_model), 1.0);
    assert_eq!(fixture.metric("l2_pool_draining", &pool_model), 0.0);
    assert_eq!(fixture.metric("l2_model_pools", &[("model", MODEL)]), 1.0);
    let view_age_series = fixture
        .handle
        .metrics()
        .registry()
        .gather()
        .into_iter()
        .filter(|family| family.name() == "stargate_l2_pool_view_age_seconds")
        .map(|family| family.get_metric().len())
        .sum::<usize>();
    assert_eq!(view_age_series, 2, "readiness and load");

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
    // The stalled replica sees its tunnel go too (QUIC uses the smaller idle timeout): a member
    // of no Stargate replica. It joined before, so it stays ready (D-PXY-05): a lost path never
    // takes a pool's replicas out of their Services.
    eventually(
        "the stalled replica a member of no Stargate replica",
        || async {
            if a.member_states().contains(&MemberState::Member) {
                Err(format!("{:?}", a.member_states()))
            } else {
                Ok(())
            }
        },
    )
    .await;
    assert!(a.handle().has_joined());
    assert!(a.handle().is_ready());
    assert!(b.handle().is_ready());

    relay.set_stalled(false);
    eventually("the resumed replica a member again", || async {
        if a.member_states().contains(&MemberState::Member) {
            Ok(())
        } else {
            Err(format!("{:?}", a.member_states()))
        }
    })
    .await;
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
    // Replica b is a member of no Stargate replica now, but it joined before, so its readiness
    // follows its own state (D-PXY-05).
    assert!(!b.member_states().contains(&MemberState::Member));
    assert!(b.handle().is_ready());
    fixture.shutdown().await;
}

// D-PXY-06 (SRD PXY-09, MDL-09), D-PRL-02 (SRD PRL-02, DSC-07): a replica's SIGTERM path reports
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

// D-PXY-06 (SRD PXY-09, MDL-09), D-SG-04 (SRD ING-08, SEL-08), D-TST-02 (SRD PRC-01, BKD-02),
// D-SG-23 (SRD MDL-07, UC-3): Pylon's own drain window. While its pool drains (a drain entry
// from Stargate's drain set; the declaration says nothing about drains), only continuing turns
// reach the pool (placement is first-turn-rendezvous, which reads the turn), and Stargate keeps
// offering a replica that reports its own drain, so continuing turns still reach that replica
// after its tunnels stopped taking new streams: each gets pool-link's `draining` refusal before
// any response byte, and Stargate retries it on the sibling replica of the same pool. The request
// already running on the draining replica finishes.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn pylon_refuses_new_streams_in_its_drain_window_and_the_sibling_serves_them() {
    let drains = DrainFeed::new();
    let lb_dir = tempfile::tempdir().unwrap();
    let lb_config = lb_dir.path().join("lb.json");
    std::fs::write(&lb_config, r#"{"default": "first-turn-rendezvous"}"#).unwrap();
    let fixture = Arc::new(
        Fixture::start_with("sg-pool-drain-window", &[""], |config| {
            config.drains = DrainConfig {
                source: Some(DrainSourceConfig::Feed(drains.clone())),
                ..DrainConfig::default()
            };
            config.lb_config_path = Some(lb_config.display().to_string());
        })
        .await,
    );
    let deadline_unix_ms = (unix_secs(SystemTime::now()) + 600) * 1000;
    let deadline = k8s_openapi::jiff::Timestamp::from_millisecond(deadline_unix_ms as i64)
        .unwrap()
        .to_string();
    drains.publish(
        DrainSourceKind::Managed,
        Some(
            [(
                "pool-a.yaml".to_owned(),
                format!(
                    "reason: \"drain window test\"\nselect: {{pools: [\"{POOL_A}\"]}}\n\
                     deadline: \"{deadline}\"\n"
                ),
            )]
            .into(),
        ),
    );
    drains.publish(DrainSourceKind::BreakGlass, None);
    let declaration = fixture.declaration("pool.json", pool_declaration(json!({})));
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
            fixture
                .chat_continuing(&format!("before-drain-{index}"))
                .await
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
        let result = fixture
            .chat_continuing(&format!("drain-window-{index}"))
            .await;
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

// D-PRL-01 (SRD PRL-01, DSC-04), D-PRL-02 (SRD PRL-02, DSC-07): every replica reads the same
// declaration; deleting it withdraws the whole pool at once, and the replicas become unready and
// close their tunnels.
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

    // A changed declaration is announced at once (D-PRL-01): a weight of 40.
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

/// The withdraw fence against real Stargate, for `options` (fixed seeds or discovery): a
/// declaration at generation N is deleted and the pool withdrawn; files at N and without a
/// generation leave it withdrawn; a file at N + 1 rejoins without a restart.
async fn withdraw_fence_rejoins_at_a_higher_generation(fixture: &Fixture, options: ReplicaOptions) {
    const N: u64 = 1_796_083_200_000;
    let declared = |generation: Option<u64>, model: &str| {
        let mut json = pool_declaration(json!({}));
        json["models"][0]["name"] = model.into();
        if let Some(generation) = generation {
            json["generation"] = generation.into();
        }
        json
    };
    let declaration = fixture.declaration("pool.json", declared(Some(N), MODEL));
    let mut replica = Replica::start(fixture, "replica-a", &declaration, options).await;
    replica.wait_ready().await;
    fixture
        .wait_offered("replica-a offered", &["replica-a"])
        .await;
    fixture.chat("before-withdraw").await.assert_complete();

    std::fs::remove_file(&declaration).unwrap();
    fixture.wait_offered("the pool withdrawn", &[]).await;
    eventually("withdrawn at N, unready, the tunnels closed", || async {
        let handle = replica.handle();
        let withdrawn = matches!(
            handle.relay_role().phase(),
            RolePhase::Withdrawn {
                generation: Some(N),
                ..
            }
        );
        let closed = handle
            .replica_statuses()
            .iter()
            .all(|(_, status)| *status == ReplicaStatus::Stopped);
        if withdrawn && closed && !handle.is_ready() {
            Ok(())
        } else {
            Err(format!(
                "{:?}, {:?}",
                handle.relay_role().phase(),
                handle.replica_statuses()
            ))
        }
    })
    .await;
    let sessions = replica.handle().relay_role().stats().sessions;
    let hellos = || {
        fixture.metric(
            "pool_control_frames_total",
            &[("frame", "pool_hello"), ("result", "applied")],
        )
    };
    let hellos_withdrawn = hellos();

    // The same generation, then none: Pylon stays withdrawn and dials nothing.
    for generation in [Some(N), None] {
        std::fs::write(&declaration, declared(generation, MODEL).to_string()).unwrap();
        tokio::time::sleep(Duration::from_millis(600)).await;
        let handle = replica.handle();
        assert!(
            matches!(
                handle.relay_role().phase(),
                RolePhase::Withdrawn {
                    generation: Some(N),
                    ..
                }
            ),
            "{generation:?}: {:?}",
            handle.relay_role().phase()
        );
        assert!(!handle.is_ready());
        assert_eq!(
            handle.relay_role().stats().sessions,
            sessions,
            "nothing dialed"
        );
        assert!(fixture.offered_ids().await.is_empty());
    }
    assert_eq!(hellos(), hellos_withdrawn);

    // N + 1: the pool rejoins without a restart; readiness waits for the new first join.
    std::fs::write(&declaration, declared(Some(N + 1), MODEL).to_string()).unwrap();
    replica.wait_ready().await;
    assert!(replica.handle().has_joined());
    assert_eq!(replica.handle().relay_role().phase(), RolePhase::Serving);
    assert!(
        replica.handle().relay_role().stats().sessions > sessions,
        "dialed again"
    );
    assert!(hellos() > hellos_withdrawn);
    fixture
        .wait_offered("replica-a offered again", &["replica-a"])
        .await;
    let result = fixture.chat("after-rejoin").await;
    result.assert_complete();
    assert_eq!(result.served_by.as_deref(), Some("replica-a"));
    replica.shutdown().await;
}

// D-PRL-02 (SRD PRL-02, DSC-07), D-PXY-05 (SRD PXY-08): the withdraw fence with fixed seeds
// (`--l2-seed`): Pylon's supervisor dials again on the rejoin.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_withdrawn_pool_rejoins_at_a_higher_generation_with_fixed_seeds() {
    let fixture = Fixture::start("sg-pool-fence", &[""]).await;
    withdraw_fence_rejoins_at_a_higher_generation(&fixture, ReplicaOptions::default()).await;
    fixture.shutdown().await;
}

// D-PRL-02 (SRD PRL-02, DSC-07), D-DSC-03 (SRD PRL-05): the withdraw fence with discovery: the
// follower and the tunnel set stop on the withdraw and run again on the rejoin.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_withdrawn_pool_rejoins_at_a_higher_generation_with_discovery() {
    let fixture = Fixture::start_with("sg-pool-fence", &[""], |config| {
        list_region(config, "region-a", true);
    })
    .await;
    let seed = format!("http://{}", fixture.grpc_addr);
    withdraw_fence_rejoins_at_a_higher_generation(&fixture, follow_seed(seed)).await;
    fixture.shutdown().await;
}

/// A long stream in flight across a withdraw and an immediate recreation at N + 1, for
/// `options` (fixed seeds or discovery): the rejoin waits until the withdrawn run's tunnels
/// have drained the stream, so the pool is not announced on a dying tunnel.
async fn a_rejoin_waits_for_the_withdrawn_tunnels(fixture: &Fixture, options: ReplicaOptions) {
    const N: u64 = 1_796_083_200_000;
    let declared = |generation: u64| pool_declaration(json!({"generation": generation}));
    let declaration = fixture.declaration("pool.json", declared(N));
    // Streams of about 4 s.
    let mut replica = Replica::start(
        fixture,
        "replica-a",
        &declaration,
        ReplicaOptions {
            token_delay: Duration::from_secs(1),
            ..options
        },
    )
    .await;
    replica.wait_ready().await;
    fixture
        .wait_offered("replica-a offered", &["replica-a"])
        .await;
    let hellos = || {
        fixture.metric(
            "pool_control_frames_total",
            &[("frame", "pool_hello"), ("result", "applied")],
        )
    };
    let draining_retries = || {
        fixture.metric(
            "proxy_retries_total",
            &[("model", MODEL), ("reason", "draining")],
        )
    };
    let in_flight = {
        let client = fixture.client.clone();
        let http_addr = fixture.http_addr;
        tokio::spawn(async move { chat_with(&client, http_addr, "across-the-withdraw").await })
    };
    eventually("the stream in flight", || async {
        match replica.engine.in_flight() {
            1 => Ok(()),
            count => Err(format!("{count} in flight")),
        }
    })
    .await;

    // Withdraw, then recreate at N + 1 at once.
    std::fs::remove_file(&declaration).unwrap();
    eventually("withdrawn at N", || async {
        match replica.handle().relay_role().phase() {
            RolePhase::Withdrawn {
                generation: Some(N),
                ..
            } => Ok(()),
            phase => Err(format!("{phase:?}")),
        }
    })
    .await;
    let hellos_withdrawn = hellos();
    std::fs::write(&declaration, declared(N + 1).to_string()).unwrap();
    assert!(
        fixture.metric(
            "pool_control_frames_total",
            &[("frame", "withdraw"), ("result", "applied")]
        ) >= 1.0,
        "the withdraw went out before the tunnels closed"
    );

    // While the withdrawn tunnel drains the stream, the rejoin waits: no poolHello, nothing
    // offered, not ready.
    for _ in 0..10 {
        tokio::time::sleep(Duration::from_millis(100)).await;
        let handle = replica.handle();
        assert!(
            matches!(handle.relay_role().phase(), RolePhase::Withdrawn { .. }),
            "the rejoin waits for the drain: {:?}",
            handle.relay_role().phase()
        );
        assert!(!handle.is_ready());
        assert_eq!(hellos(), hellos_withdrawn, "no hello on a dying tunnel");
        assert!(fixture.offered_ids().await.is_empty());
    }
    assert_eq!(replica.engine.in_flight(), 1, "the stream still drains");
    let result = in_flight.await.unwrap();
    result.assert_complete();
    assert_eq!(result.served_by.as_deref(), Some("replica-a"));

    // Then the pool rejoins: new tunnels, a new first join, served again.
    replica.wait_ready().await;
    assert_eq!(replica.handle().relay_role().phase(), RolePhase::Serving);
    assert!(hellos() > hellos_withdrawn);
    fixture
        .wait_offered("replica-a offered again", &["replica-a"])
        .await;
    let result = fixture.chat("after-rejoin").await;
    result.assert_complete();
    assert_eq!(result.served_by.as_deref(), Some("replica-a"));
    assert_eq!(draining_retries(), 0.0, "no request met a draining tunnel");
    replica.shutdown().await;
}

// D-PRL-02 (SRD PRL-02, DSC-07), D-PXY-05 (SRD PXY-08): with fixed seeds, a recreation during the
// withdrawn tunnel's drain rejoins only after it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_rejoin_waits_for_the_withdrawn_tunnels_with_fixed_seeds() {
    let fixture = Fixture::start("sg-pool-fence-drain", &[""]).await;
    a_rejoin_waits_for_the_withdrawn_tunnels(&fixture, ReplicaOptions::default()).await;
    fixture.shutdown().await;
}

// D-PRL-02 (SRD PRL-02, DSC-07), D-DSC-03 (SRD PRL-05): the same with discovery.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_rejoin_waits_for_the_withdrawn_tunnels_with_discovery() {
    let fixture = Fixture::start_with("sg-pool-fence-drain", &[""], |config| {
        list_region(config, "region-a", true);
    })
    .await;
    let seed = format!("http://{}", fixture.grpc_addr);
    a_rejoin_waits_for_the_withdrawn_tunnels(&fixture, follow_seed(seed)).await;
    fixture.shutdown().await;
}

// ---------------------------------------------------------------------------
// The withdrawal fence across replicas: Stargate's tombstone and pool-link's local withdraw
// ---------------------------------------------------------------------------

/// The declaration generation the fence tests withdraw.
const FENCED: u64 = 1_796_083_200_000;

/// A declaration file at `generation`.
fn declared_at(generation: u64) -> serde_json::Value {
    pool_declaration(json!({"generation": generation}))
}

/// Waits until pool-link withdrew `replica`'s role at `generation` on Stargate's `pool
/// withdrawn` refusal (the role's reason is Stargate's, not this replica's own `withdraw`) and
/// Pylon closed its tunnels.
async fn wait_refused_and_closed(replica: &Replica, generation: u64) {
    eventually(
        &format!("{} refused as withdrawn, tunnels closed", replica.name),
        || async {
            let handle = replica.handle();
            let refused = matches!(
                handle.relay_role().phase(),
                RolePhase::Withdrawn { generation: Some(at), reason }
                    if at == generation && reason.starts_with("pool withdrawn")
            );
            let closed = handle
                .replica_statuses()
                .iter()
                .all(|(_, status)| *status == ReplicaStatus::Stopped);
            if refused && closed {
                Ok(())
            } else {
                Err(format!(
                    "{:?}, {:?}",
                    handle.relay_role().phase(),
                    handle.replica_statuses()
                ))
            }
        },
    )
    .await;
}

// D-PRL-02 (SRD PRL-02, DSC-07), D-SG-08 (SRD DSC-07, PRL-02): a stale sibling. Replicas a and b of
// one pool announce generation N, each from its own copy of the declaration, so b can lag. a reads
// the deletion and withdraws at N: Stargate tombstones N and ends both members. b, still at N,
// announces again and is refused with `pool withdrawn`; pool-link withdraws b's role, and Pylon
// stops announcing, drains and closes b's tunnels. b does not loop: it dials nothing more, and
// Stargate refuses nothing more.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_stale_sibling_is_refused_as_withdrawn_and_closes_its_tunnels() {
    let fixture = Fixture::start("sg-pool-stale-sibling", &[""]).await;
    let a_file = fixture.declaration("a.json", declared_at(FENCED));
    let b_file = fixture.declaration("b.json", declared_at(FENCED));
    let a = Replica::start(&fixture, "replica-a", &a_file, ReplicaOptions::default()).await;
    let b_metrics = PylonMetrics::new().unwrap();
    let b = Replica::start(
        &fixture,
        "replica-b",
        &b_file,
        ReplicaOptions {
            metrics: Some(b_metrics.clone()),
            ..ReplicaOptions::default()
        },
    )
    .await;
    fixture
        .wait_offered("both replicas offered", &["replica-a", "replica-b"])
        .await;

    std::fs::remove_file(&a_file).unwrap();
    wait_refused_and_closed(&b, FENCED).await;
    assert!(!b.handle().is_ready());
    // D-DEP-12 (SRD MDL-16, OBS-11): the withdrawal's cause is Stargate's refusal, at N.
    let text = b_metrics.gather_text().unwrap();
    for sample in [
        "pylon_l2_withdrawn{cause=\"refused\"} 1\n".to_owned(),
        "pylon_l2_withdrawn{cause=\"deleted\"} 0\n".to_owned(),
        format!("pylon_l2_withdrawn_generation {FENCED}\n"),
    ] {
        assert!(text.contains(&sample), "{sample}: {text}");
    }
    assert!(matches!(
        a.handle().relay_role().phase(),
        RolePhase::Withdrawn {
            generation: Some(FENCED),
            ..
        }
    ));
    assert!(fixture.offered_ids().await.is_empty());
    assert_eq!(fixture.metric("pool_members", &[("pool_id", POOL_A)]), 0.0);
    let refusals = || fixture.metric("pool_withdraw_refusals_total", &[("reason", "generation")]);
    assert!(refusals() >= 1.0);

    // No loop: nothing dialed, nothing refused again.
    let sessions = b.handle().relay_role().stats().sessions;
    let refused = refusals();
    tokio::time::sleep(Duration::from_secs(2)).await;
    assert_eq!(
        b.handle().relay_role().stats().sessions,
        sessions,
        "no redial"
    );
    assert_eq!(refusals(), refused, "no further refusal");
    assert!(matches!(
        b.handle().relay_role().phase(),
        RolePhase::Withdrawn { .. }
    ));
    fixture.shutdown().await;
}

// D-PRL-02 (SRD PRL-02, DSC-07), D-SG-08 (SRD DSC-07, PRL-02): the recreate case. Replicas a, b and
// c announce N. b reads the deletion and withdraws at N; a reads the recreated declaration at N + 1
// right after; c still lags at N. The pool is routable at N + 1 through a and serves a request,
// and c is refused with `pool withdrawn` and closes its tunnels.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_recreated_replica_serves_at_the_next_generation_and_the_late_sibling_is_refused() {
    let fixture = Fixture::start("sg-pool-recreate", &[""]).await;
    let a_file = fixture.declaration("a.json", declared_at(FENCED));
    let b_file = fixture.declaration("b.json", declared_at(FENCED));
    let c_file = fixture.declaration("c.json", declared_at(FENCED));
    let a = Replica::start(&fixture, "replica-a", &a_file, ReplicaOptions::default()).await;
    let b = Replica::start(&fixture, "replica-b", &b_file, ReplicaOptions::default()).await;
    let c = Replica::start(&fixture, "replica-c", &c_file, ReplicaOptions::default()).await;
    fixture
        .wait_offered(
            "three replicas offered",
            &["replica-a", "replica-b", "replica-c"],
        )
        .await;

    std::fs::remove_file(&b_file).unwrap();
    eventually("b withdrew at N", || async {
        match b.handle().relay_role().phase() {
            RolePhase::Withdrawn {
                generation: Some(FENCED),
                ..
            } => Ok(()),
            phase => Err(format!("{phase:?}")),
        }
    })
    .await;
    std::fs::write(&a_file, declared_at(FENCED + 1).to_string()).unwrap();

    fixture
        .wait_offered("the pool routable at N + 1 through a", &["replica-a"])
        .await;
    assert_eq!(
        a.handle().relay_role().declaration().generation,
        Some(FENCED + 1)
    );
    let result = fixture.chat("at-the-next-generation").await;
    result.assert_complete();
    assert_eq!(result.served_by.as_deref(), Some("replica-a"));
    wait_refused_and_closed(&c, FENCED).await;
    assert!(!c.handle().is_ready());
    assert!(a.handle().is_ready());
    assert_eq!(fixture.metric("pool_members", &[("pool_id", POOL_A)]), 1.0);
    fixture.shutdown().await;
}

// D-PRL-02 (SRD PRL-02, DSC-07), D-SG-08 (SRD DSC-07, PRL-02): a late withdraw. Replica a already
// announces N + 1 when an old replica b, still at N, reads the deletion and withdraws at N.
// Stargate ends only b: a stays a member, is still offered and serves, and never had to announce
// again.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_late_withdraw_does_not_evict_a_replica_at_the_next_generation() {
    let fixture = Fixture::start("sg-pool-late-withdraw", &[""]).await;
    let a_file = fixture.declaration("a.json", declared_at(FENCED));
    let b_file = fixture.declaration("b.json", declared_at(FENCED));
    let a = Replica::start(&fixture, "replica-a", &a_file, ReplicaOptions::default()).await;
    let b = Replica::start(&fixture, "replica-b", &b_file, ReplicaOptions::default()).await;
    fixture
        .wait_offered("both replicas offered", &["replica-a", "replica-b"])
        .await;

    let a_hellos = a.handle().relay_role().stats().hellos;
    std::fs::write(&a_file, declared_at(FENCED + 1).to_string()).unwrap();
    eventually("a announced N + 1", || async {
        let hellos = a.handle().relay_role().stats().hellos;
        if hellos > a_hellos && a.member_states().contains(&MemberState::Member) {
            Ok(())
        } else {
            Err(format!("{hellos} hellos, {:?}", a.member_states()))
        }
    })
    .await;
    let a_hellos = a.handle().relay_role().stats().hellos;

    std::fs::remove_file(&b_file).unwrap();
    eventually("b withdrew at N", || async {
        let withdrawn = fixture.metric(
            "pool_control_frames_total",
            &[("frame", "withdraw"), ("result", "applied")],
        );
        if withdrawn >= 1.0 {
            Ok(())
        } else {
            Err(format!("{withdrawn} withdraws applied"))
        }
    })
    .await;
    assert!(matches!(
        b.handle().relay_role().phase(),
        RolePhase::Withdrawn {
            generation: Some(FENCED),
            ..
        }
    ));
    fixture
        .wait_offered("only a, at N + 1, offered", &["replica-a"])
        .await;
    for _ in 0..10 {
        assert!(
            a.member_states().contains(&MemberState::Member),
            "a stays a member: {:?}",
            a.member_states()
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert_eq!(
        a.handle().relay_role().stats().hellos,
        a_hellos,
        "a never had to announce again"
    );
    assert_eq!(fixture.metric("pool_members", &[("pool_id", POOL_A)]), 1.0);
    let result = fixture.chat("after-the-late-withdraw").await;
    result.assert_complete();
    assert_eq!(result.served_by.as_deref(), Some("replica-a"));
    assert!(a.handle().is_ready());
    fixture.shutdown().await;
}

/// Stargate B's tunnel liveness in the tests that hold its datagrams back: a 10 s QUIC idle
/// timeout, well above the 2.5 s delay, so neither end idles the tunnel out before a delayed ack
/// arrives, also under CPU load.
fn slow_ack_liveness(config: &mut stargate::runtime::StargateRuntimeConfig) {
    config.proxy_transport.quic.reverse_tunnel_liveness = ReverseTunnelLiveness {
        keep_alive_interval: Duration::from_millis(300),
        max_idle_timeout: Duration::from_secs(10),
    };
}

/// A UDP relay between one pool proxy and a Stargate replica's reverse listener that can hold
/// back Stargate's datagrams: with a delay set, each one from Stargate reaches the proxy that
/// much later, so Stargate's acks arrive late while the proxy's frames still go through at once.
struct DelayingRelay {
    addr: SocketAddr,
    delay_ms: Arc<std::sync::atomic::AtomicU64>,
    stop: CancellationToken,
}

impl DelayingRelay {
    async fn start(upstream: SocketAddr) -> Self {
        let front = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let back = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        back.connect(upstream).await.unwrap();
        let addr = front.local_addr().unwrap();
        let delay_ms = Arc::new(std::sync::atomic::AtomicU64::new(0));
        let stop = CancellationToken::new();
        let client = Arc::new(parking_lot::Mutex::new(None::<SocketAddr>));
        tokio::spawn({
            let (front, back, stop, client) =
                (front.clone(), back.clone(), stop.clone(), client.clone());
            async move {
                let mut buffer = vec![0; 65_536];
                loop {
                    tokio::select! {
                        () = stop.cancelled() => return,
                        received = front.recv_from(&mut buffer) => {
                            let Ok((len, from)) = received else { continue };
                            *client.lock() = Some(from);
                            let _ = back.send(&buffer[..len]).await;
                        }
                    }
                }
            }
        });
        tokio::spawn({
            let (delay_ms, stop) = (delay_ms.clone(), stop.clone());
            async move {
                let mut buffer = vec![0; 65_536];
                loop {
                    tokio::select! {
                        () = stop.cancelled() => return,
                        received = back.recv(&mut buffer) => {
                            let Ok(len) = received else { continue };
                            let Some(to) = *client.lock() else { continue };
                            let datagram = buffer[..len].to_vec();
                            let delay = Duration::from_millis(delay_ms.load(Ordering::SeqCst));
                            let front = front.clone();
                            tokio::spawn(async move {
                                tokio::time::sleep(delay).await;
                                let _ = front.send_to(&datagram, to).await;
                            });
                        }
                    }
                }
            }
        });
        Self {
            addr,
            delay_ms,
            stop,
        }
    }

    fn set_delay(&self, delay: Duration) {
        self.delay_ms
            .store(delay.as_millis() as u64, Ordering::SeqCst);
    }
}

impl Drop for DelayingRelay {
    fn drop(&mut self) {
        self.stop.cancel();
    }
}

// D-PRL-02 (SRD PRL-02, DSC-07), D-SG-08 (SRD DSC-07, PRL-02): a refusal-triggered withdraw reaches
// the Stargate replicas without the tombstone before Pylon closes its tunnels. Replica a dials
// only Stargate A; replica b dials A and, through a relay that delays B's datagrams, B (a Stargate
// replica that never saw a's withdraw, as after a restart). a withdraws at N on A. A refuses b's
// next announcement with `pool withdrawn`; pool-link withdraws b's role and sends `withdraw` to B,
// which applies it at once, but its ack reaches b only 2.5 s later: longer than the 1 s close
// linger, shorter than the 5 s withdraw timeout. Pylon keeps the tunnel to B up until that ack
// (`RelayRole::await_withdrawn`), so b's relay role takes B's answer (B's status turns
// `NotMember` "pool withdrawn"), and only then closes it. Without the wait the tunnel closes
// within the linger, B's answer is never read, and B's status never shows it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_refused_replica_withdraws_from_the_other_stargates_before_closing() {
    const ACK_DELAY: Duration = Duration::from_millis(2500);
    let fixture = Fixture::start("sg-pool-fan-out-a", &[""]).await;
    // B's datagrams are held back 2.5 s: its QUIC idle timeout must outlast that under load.
    let stargate_b = build_l2_stargate("sg-pool-fan-out-b", &fixture.issuer, slow_ack_liveness);
    let relay = DelayingRelay::start(stargate_b.reverse_addr).await;
    let b_stargate = stargate_b
        .runtime
        .start()
        .await
        .expect("stargate b should start");
    let a_file = fixture.declaration("a.json", declared_at(FENCED));
    let b_file = fixture.declaration("b.json", declared_at(FENCED));
    let a = Replica::start(&fixture, "replica-a", &a_file, ReplicaOptions::default()).await;
    let via_relay = ReplicaTarget::new(relay.addr.to_string(), "stargate");
    let both = vec![fixture.seed(), via_relay.clone()];
    let b = Replica::start(
        &fixture,
        "replica-b",
        &b_file,
        ReplicaOptions {
            configure: Box::new(move |config| {
                config.replicas = StargateReplicas::Static(both);
            }),
            ..ReplicaOptions::default()
        },
    )
    .await;
    fixture
        .wait_offered("both replicas offered by A", &["replica-a", "replica-b"])
        .await;
    wait_offered_by(&b_stargate, "replica-b", true).await;
    let tunnel_to_b = || {
        b.handle()
            .replica_statuses()
            .into_iter()
            .find(|(target, _)| *target == via_relay)
            .map(|(_, status)| status)
    };
    assert!(matches!(tunnel_to_b(), Some(ReplicaStatus::Connected(_))));

    relay.set_delay(ACK_DELAY);
    std::fs::remove_file(&a_file).unwrap();
    let withdraws_at_b = || {
        metric_at(
            &b_stargate,
            "pool_control_frames_total",
            &[("frame", "withdraw"), ("result", "applied")],
        )
    };
    eventually("B applied b's withdraw", || async {
        if withdraws_at_b() >= 1.0 {
            Ok(())
        } else {
            Err(format!("{:?}", b.handle().relay_role().phase()))
        }
    })
    .await;
    let applied_at = std::time::Instant::now();
    assert!(matches!(
        b.handle().relay_role().phase(),
        RolePhase::Withdrawn { ref reason, .. } if reason.starts_with("pool withdrawn")
    ));
    // B's ack is on its way: b takes it over the tunnel it kept up.
    eventually("b took B's answer to the withdraw", || async {
        let answered = matches!(
            b.handle().relay_role().status().get("sg-pool-fan-out-b"),
            Some(MemberState::NotMember { reason }) if reason.starts_with("pool withdrawn")
        );
        if answered {
            Ok(())
        } else {
            Err(format!(
                "{:?}, tunnel {:?}",
                b.handle().relay_role().status(),
                tunnel_to_b()
            ))
        }
    })
    .await;
    assert!(
        applied_at.elapsed() >= Duration::from_secs(2),
        "the answer came with the delayed ack: {:?}",
        applied_at.elapsed()
    );

    // Then the tunnels close.
    wait_refused_and_closed(&b, FENCED).await;
    assert_eq!(metric_at(&b_stargate, "pool_withdraw_tombstones", &[]), 1.0);
    wait_offered_by(&b_stargate, "replica-b", false).await;
    assert!(matches!(
        a.handle().relay_role().phase(),
        RolePhase::Withdrawn { .. }
    ));

    relay.set_delay(Duration::ZERO);
    b_stargate.begin_shutdown();
    assert!(b_stargate.wait_for_shutdown(Duration::from_secs(10)).await);
    fixture.shutdown().await;
}

// D-PRL-02 (SRD PRL-02, DSC-07), D-PXY-05 (SRD PXY-08, MDL-02): a refusal-triggered withdraw ends
// early when the declaration is recreated during the wait. As above, b is refused by A while B's
// ack to its `withdraw` is held back; during that wait b's declaration comes back at N + 1. Pylon
// applies it to the live tunnels at once, so the wait ends (`NotWithdrawn`) and the tunnels are
// kept: nothing closes or redials, and b joins again at N + 1, after a new first join, and serves.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_recreation_during_the_refusal_wait_keeps_the_tunnels() {
    let fixture = Fixture::start("sg-pool-refusal-rejoin-a", &[""]).await;
    // B's datagrams are held back 2.5 s: its QUIC idle timeout must outlast that under load.
    let stargate_b = build_l2_stargate(
        "sg-pool-refusal-rejoin-b",
        &fixture.issuer,
        slow_ack_liveness,
    );
    let relay = DelayingRelay::start(stargate_b.reverse_addr).await;
    let b_stargate = stargate_b
        .runtime
        .start()
        .await
        .expect("stargate b should start");
    let a_file = fixture.declaration("a.json", declared_at(FENCED));
    let b_file = fixture.declaration("b.json", declared_at(FENCED));
    let a = Replica::start(&fixture, "replica-a", &a_file, ReplicaOptions::default()).await;
    let via_relay = ReplicaTarget::new(relay.addr.to_string(), "stargate");
    let both = vec![fixture.seed(), via_relay];
    let b = Replica::start(
        &fixture,
        "replica-b",
        &b_file,
        ReplicaOptions {
            configure: Box::new(move |config| {
                config.replicas = StargateReplicas::Static(both);
            }),
            ..ReplicaOptions::default()
        },
    )
    .await;
    fixture
        .wait_offered("both replicas offered by A", &["replica-a", "replica-b"])
        .await;
    wait_offered_by(&b_stargate, "replica-b", true).await;
    let sessions = b.handle().relay_role().stats().sessions;

    relay.set_delay(Duration::from_millis(2500));
    std::fs::remove_file(&a_file).unwrap();
    eventually("b refused as withdrawn", || async {
        match b.handle().relay_role().phase() {
            RolePhase::Withdrawn { reason, .. } if reason.starts_with("pool withdrawn") => Ok(()),
            phase => Err(format!("{phase:?}")),
        }
    })
    .await;
    std::fs::write(&b_file, declared_at(FENCED + 1).to_string()).unwrap();
    eventually("b rejoined during the wait", || async {
        match b.handle().relay_role().phase() {
            RolePhase::Serving => Ok(()),
            phase => Err(format!("{phase:?}")),
        }
    })
    .await;
    assert_eq!(
        b.handle().relay_role().declaration().generation,
        Some(FENCED + 1)
    );
    relay.set_delay(Duration::ZERO);

    b.wait_ready().await;
    fixture
        .wait_offered("b offered by A at N + 1", &["replica-b"])
        .await;
    wait_offered_by(&b_stargate, "replica-b", true).await;
    let result = fixture.chat("after-the-kept-tunnels").await;
    result.assert_complete();
    assert_eq!(result.served_by.as_deref(), Some("replica-b"));
    assert_eq!(
        b.handle().relay_role().stats().sessions,
        sessions,
        "the tunnels were kept: no new control stream"
    );
    assert!(
        b.handle()
            .replica_statuses()
            .iter()
            .all(|(_, status)| matches!(status, ReplicaStatus::Connected(_))),
        "{:?}",
        b.handle().replica_statuses()
    );
    assert!(matches!(
        a.handle().relay_role().phase(),
        RolePhase::Withdrawn { .. }
    ));

    b_stargate.begin_shutdown();
    assert!(b_stargate.wait_for_shutdown(Duration::from_secs(10)).await);
    fixture.shutdown().await;
}

// D-PRL-02 (SRD PRL-02, DSC-07), D-PXY-05 (SRD PXY-08, MDL-02): a replica whose declaration file
// D-PRL-02 (SRD PRL-02, DSC-07), D-PXY-05 (SRD PXY-08, MDL-02): a replica whose declaration file
// does not exist at startup starts withdrawn (pool-link's undeclared role): it dials and announces
// nothing, is unready, and `pylon_l2_withdrawn{cause="undeclared"}` is 1. An invalid file keeps it
// so. When a valid declaration appears it joins and serves (every cause 0, generation 0); a later
// deletion withdraws it at the file's generation (`cause="deleted"` 1, generation N).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_replica_without_a_declaration_starts_withdrawn_and_joins_when_it_appears() {
    let fixture = Fixture::start("sg-pool-late-declaration", &[""]).await;
    let declaration = fixture.path("pool.json");
    let metrics = PylonMetrics::new().unwrap();
    let replica = Replica::start(
        &fixture,
        "replica-a",
        &declaration,
        ReplicaOptions {
            metrics: Some(metrics.clone()),
            ..ReplicaOptions::default()
        },
    )
    .await;
    // The withdrawal series: (deleted, refused, undeclared) and the generation.
    let withdrawal_is = |deleted: u8, refused: u8, undeclared: u8, generation: u64| {
        let text = metrics.gather_text().unwrap();
        let expected = [
            format!("pylon_l2_withdrawn{{cause=\"deleted\"}} {deleted}\n"),
            format!("pylon_l2_withdrawn{{cause=\"refused\"}} {refused}\n"),
            format!("pylon_l2_withdrawn{{cause=\"undeclared\"}} {undeclared}\n"),
            format!("pylon_l2_withdrawn_generation {generation}\n"),
        ];
        if expected.iter().all(|sample| text.contains(sample)) {
            Ok(())
        } else {
            Err(text)
        }
    };

    eventually("withdrawn, undeclared", || async {
        withdrawal_is(0, 0, 1, 0)
    })
    .await;
    for _ in 0..5 {
        let handle = replica.handle();
        assert!(handle.awaiting_declaration());
        assert!(!handle.is_ready());
        assert_eq!(handle.relay_role().stats().sessions, 0, "nothing dialed");
        assert!(fixture.offered_ids().await.is_empty());
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    std::fs::write(&declaration, r#"{"models": []}"#).unwrap();
    tokio::time::sleep(Duration::from_millis(400)).await;
    assert!(
        replica.handle().awaiting_declaration(),
        "an invalid file is not joined"
    );
    assert_eq!(replica.handle().relay_role().stats().sessions, 0);

    std::fs::write(&declaration, declared_at(FENCED).to_string()).unwrap();
    replica.wait_ready().await;
    assert!(!replica.handle().awaiting_declaration());
    fixture
        .wait_offered("replica-a offered", &["replica-a"])
        .await;
    let result = fixture.chat("after-the-declaration-appeared").await;
    result.assert_complete();
    assert_eq!(result.served_by.as_deref(), Some("replica-a"));
    withdrawal_is(0, 0, 0, 0).unwrap();
    let member = format!(
        "pylon_l2_stargate_member{{refusal=\"\",stargate=\"{}\"}} 1",
        fixture.stargate_id
    );
    assert!(
        metrics.gather_text().unwrap().contains(&member),
        "{member}: {}",
        metrics.gather_text().unwrap()
    );

    std::fs::remove_file(&declaration).unwrap();
    fixture.wait_offered("the pool withdrawn", &[]).await;
    eventually("withdrawn, deleted at N", || async {
        withdrawal_is(1, 0, 0, FENCED)
    })
    .await;
    fixture.shutdown().await;
}

// D-PXY-05 (SRD PXY-08, MDL-02), D-PRL-03 (SRD PRL-03), D-SEC-07 (SRD PSA-11):
// D-DEP-12 (SRD MDL-16, OBS-11): a `poolHello` that Stargate refuses permanently (here a routing
// key the namespace does not declare) is not retried as a join and leaves the replica not ready;
// Stargate never offers it, and the refusal shows as `routing_key_conflict`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_permanently_refused_hello_leaves_the_replica_unready() {
    let fixture = Fixture::start("sg-pool-refused", &[""]).await;
    let declaration = fixture.declaration(
        "pool.json",
        pool_declaration(json!({"routing_key": "tenant-b"})),
    );
    let metrics = PylonMetrics::new().unwrap();
    let a = Replica::start(
        &fixture,
        "replica-a",
        &declaration,
        ReplicaOptions {
            metrics: Some(metrics.clone()),
            ..ReplicaOptions::default()
        },
    )
    .await;

    assert!(!a.handle().has_joined());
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
    // D-DEP-12 (SRD MDL-16, MDL-02, OBS-11): Stargate's actual refusal, as the bounded code, on
    // the per-Stargate series and the aggregate.
    let text = metrics.gather_text().unwrap();
    for sample in [
        format!(
            "pylon_l2_stargate_member{{refusal=\"routing_key_conflict\",stargate=\"{}\"}} 0",
            fixture.stargate_id
        ),
        r#"pylon_l2_stargate_replicas{refusal="routing_key_conflict",state="not_member"} 1"#
            .to_owned(),
        r#"pylon_l2_stargate_replicas{refusal="",state="member"} 0"#.to_owned(),
    ] {
        assert!(text.contains(&sample), "{sample}: {text}");
    }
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
    follow_seed_trusting(seed, SeedTrust::Platform)
}

/// As [`follow_seed`], verifying an `https` seed against `trust`.
fn follow_seed_trusting(seed: String, trust: SeedTrust) -> ReplicaOptions {
    ReplicaOptions {
        configure: Box::new(move |config| {
            let mut discovery = DiscoveryConfig::new(seed);
            discovery.trust = trust;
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

/// Stargate A (the fixture, region a) and a running Stargate B in region b. A lists B through
/// region b's seed, a stand-in (the WatchStargates v2 suite's fake region) whose list the test
/// sets. Pools follow A.
struct TwoRegions {
    fixture: Fixture,
    b: StargateHandle,
    b_http: SocketAddr,
    /// B in region b's list: under the ID its handshake ack announces, at its reverse listener.
    b_entry: StargateInfo,
    region_b: RunningRegion,
}

impl TwoRegions {
    async fn start() -> Self {
        let issuer = TestIssuer::new(&[""]);
        let stargate_b = build_l2_stargate("sg-b", &issuer, |config| {
            list_region(config, "region-b", false);
        });
        let b = stargate_b
            .runtime
            .start()
            .await
            .expect("stargate b should start");
        let b_entry = StargateInfo {
            stargate_id: "region-b/sg-b".to_owned(),
            advertise_addr: stargate_b.grpc_addr.to_string(),
            region: "region-b".to_owned(),
            sni_name: "stargate".to_owned(),
            ingress_address: stargate_b.reverse_addr.to_string(),
            state: StargateReplicaState::Ready as i32,
            ..StargateInfo::default()
        };
        let region_b = start_fake_region(RegionState::Serving(Self::region_b_list(vec![
            b_entry.clone(),
        ])))
        .await;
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
        Self {
            fixture,
            b,
            b_http: stargate_b.http_addr,
            b_entry,
            region_b,
        }
    }

    fn region_b_list(entries: Vec<StargateInfo>) -> WatchStargatesResponse {
        WatchStargatesResponse {
            stargates: entries,
            version: stargate_proto::WATCH_STARGATES_VERSION,
            region: "region-b".to_owned(),
            ..WatchStargatesResponse::default()
        }
    }

    /// Region b's live list names B, or omits it.
    fn list_b(&self, listed: bool) {
        let entries = if listed {
            vec![self.b_entry.clone()]
        } else {
            Vec::new()
        };
        self.region_b
            .state
            .send(RegionState::Serving(Self::region_b_list(entries)))
            .unwrap();
    }

    /// The environment's one seed: Stargate A's gRPC listener.
    fn seed(&self) -> String {
        format!("http://{}", self.fixture.grpc_addr)
    }

    async fn shutdown(self) {
        self.b.begin_shutdown();
        assert!(self.b.wait_for_shutdown(Duration::from_secs(10)).await);
        self.fixture.shutdown().await;
    }
}

// D-DSC-03 (SRD PRL-05, RES-07), D-DSC-04 (SRD DSC-09, RES-03): a replica a live list drops is
// drained, while it still runs. While region b lists B, Pylon dials B and B offers the replica.
// Once region b's live list omits B, Pylon drains B's tunnel and B stops offering it; an outage
// of region b then changes nothing, and listing B again dials it again.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_replica_the_list_drops_is_drained_while_it_runs() {
    let regions = TwoRegions::start().await;
    let fixture = &regions.fixture;
    let declaration = fixture.declaration("pool.json", pool_declaration(json!({})));
    let mut replica = Replica::start(
        fixture,
        "replica-a",
        &declaration,
        follow_seed(regions.seed()),
    )
    .await;

    replica.wait_ready().await;
    wait_members(&replica, 2).await;
    wait_offered_by(&regions.b, "replica-a", true).await;
    let via_b = fixture.chat_at(regions.b_http, "via-b-0").await;
    via_b.assert_complete();

    // Region b's live list drops B: Pylon drains B's tunnel although B still runs.
    regions.list_b(false);
    wait_members(&replica, 1).await;
    wait_offered_by(&regions.b, "replica-a", false).await;
    assert_eq!(running_tunnels(&replica), 1);
    assert!(replica.handle().is_ready(), "still a member of A");

    // Region b goes down: a list outage removes nothing and adds nothing (D-DSC-04).
    regions.region_b.state.send(RegionState::Down).unwrap();
    tokio::time::sleep(LIST_HEARTBEAT * 3).await;
    assert_eq!(running_tunnels(&replica), 1);
    assert!(replica.handle().is_ready());
    fixture.chat("via-a-0").await.assert_complete();

    // Region b lists B again: Pylon dials it again.
    regions.list_b(true);
    wait_members(&replica, 2).await;
    wait_offered_by(&regions.b, "replica-a", true).await;
    fixture
        .chat_at(regions.b_http, "via-b-1")
        .await
        .assert_complete();

    replica.shutdown().await;
    regions.shutdown().await;
}

// D-PXY-06 (SRD PXY-09, MDL-09), D-PRL-02 (SRD PRL-02, DSC-07), D-DSC-03 (SRD PRL-05, RES-07):
// the SIGTERM order on the discovery path. Replica a follows the list (Stargates A and B) next
// to a sibling, replica b. Replica a's shutdown first reports draining to every Stargate: both
// stop offering it while each of its two tunnels still carries a stream. Only then is the tunnel
// set cancelled: the streams finish, both tunnels close and the follower ends, within the
// shutdown budget. Neither Stargate meets a refusal from replica a, and new requests go to b.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn discovery_shutdown_reports_draining_before_the_tunnel_set_drains() {
    const BUDGET: Duration = Duration::from_secs(10);
    let regions = TwoRegions::start().await;
    let seed = regions.seed();
    let fixture = &regions.fixture;
    let b_http = regions.b_http;
    let declaration = fixture.declaration("pool.json", pool_declaration(json!({})));
    let stargates = [&fixture.handle, &regions.b];

    // Replica a alone first, so one stream through each Stargate lands on it (about 4 s each).
    let mut a = Replica::start(
        fixture,
        "replica-a",
        &declaration,
        ReplicaOptions {
            token_delay: Duration::from_secs(1),
            ..follow_seed(seed.clone())
        },
    )
    .await;
    wait_members(&a, 2).await;
    for stargate in stargates {
        wait_offered_by(stargate, "replica-a", true).await;
    }
    let in_flight: Vec<_> = [fixture.http_addr, b_http]
        .into_iter()
        .enumerate()
        .map(|(index, http_addr)| {
            let client = fixture.client.clone();
            tokio::spawn(async move {
                chat_with(&client, http_addr, &format!("in-flight-{index}")).await
            })
        })
        .collect();
    eventually("a stream through each Stargate on replica a", || async {
        match a.engine.in_flight() {
            2 => Ok(()),
            count => Err(format!("{count} in flight")),
        }
    })
    .await;
    let b = Replica::start(fixture, "replica-b", &declaration, follow_seed(seed)).await;
    wait_members(&b, 2).await;
    for stargate in stargates {
        wait_offered_by(stargate, "replica-b", true).await;
    }
    assert_eq!(a.engine.in_flight(), 2, "streams still running");
    let a_hits = a.engine.hits();
    let draining_retries = || {
        stargates
            .into_iter()
            .map(|stargate| {
                metric_at(
                    stargate,
                    "proxy_retries_total",
                    &[("model", MODEL), ("reason", "draining")],
                )
            })
            .sum::<f64>()
    };
    let environment_watches =
        || fixture.metric("watch_stargates_active_streams", &[("view", "environment")]);
    assert_eq!(environment_watches(), 2.0, "both replicas follow A");

    let started = std::time::Instant::now();
    let shutdown = tokio::spawn(async move {
        let summary = a.shutdown().await;
        (a, summary)
    });
    // 1. The draining report: every Stargate stops offering replica a, while both of its
    // tunnels still carry their stream.
    for stargate in stargates {
        wait_offered_by(stargate, "replica-a", false).await;
    }
    let reported = started.elapsed();
    for stargate in stargates {
        assert_eq!(
            metric_at(stargate, "pool_members", &[("pool_id", POOL_A)]),
            2.0,
            "replica a's tunnels are still up after the report"
        );
    }
    // New requests go to the sibling, with no refusal from replica a.
    for (index, http_addr) in [fixture.http_addr, b_http, fixture.http_addr, b_http]
        .into_iter()
        .enumerate()
    {
        let result = fixture
            .chat_at(http_addr, &format!("during-drain-{index}"))
            .await;
        result.assert_complete();
        assert_eq!(result.served_by.as_deref(), Some("replica-b"), "{result:?}");
    }

    // 2. The tunnel set drains: the streams finish, then both tunnels close.
    for request in in_flight {
        let result = request.await.unwrap();
        result.assert_complete();
        assert_eq!(result.served_by.as_deref(), Some("replica-a"));
    }
    let (a, summary) = shutdown.await.unwrap();
    let drained = started.elapsed();
    let summary = summary.expect("a drain summary");
    assert!(
        reported < drained,
        "report {reported:?}, drained {drained:?}"
    );
    assert!(drained < BUDGET, "drained in {drained:?}");
    assert_eq!(summary.in_flight_at_start, 2, "{summary:?}");
    assert_eq!(summary.accepted, 0, "{summary:?}");
    assert_eq!(summary.cut_off, 0, "{summary:?}");
    assert_eq!(a.engine.hits(), a_hits, "nothing new reached replica a");
    assert_eq!(
        draining_retries(),
        0.0,
        "no Stargate met a refusal from replica a"
    );
    for stargate in stargates {
        wait_until("replica a's tunnel closed", WAIT, POLL, || async {
            match metric_at(stargate, "pool_members", &[("pool_id", POOL_A)]) {
                1.0 => Ok(()),
                members => Err(format!("{members} members")),
            }
        })
        .await;
    }
    // Replica a's follower ended with its tunnels; replica b's still watches.
    eventually("replica a's list watch ended", || async {
        match environment_watches() {
            1.0 => Ok(()),
            watches => Err(format!("{watches} watches")),
        }
    })
    .await;
    assert!(b.handle().is_ready());

    drop(b);
    regions.shutdown().await;
}

// D-PXY-05 (SRD PXY-08, MDL-02), D-DSC-02 (SRD DSC-02): a rollout waits for the first join. A
// replica that follows a seed whose Stargate is not up yet stays unready although its engine
// serves; once that Stargate starts and counts the replica a member, the replica is ready.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_replica_is_not_ready_before_its_first_join() {
    let fixture = Fixture::start("sg-a", &[""]).await;
    let stargate_c = build_l2_stargate("sg-c", &fixture.issuer, |config| {
        list_region(config, "region-c", true);
    });
    let declaration = fixture.declaration("pool.json", pool_declaration(json!({})));
    let seed = format!("http://{}", stargate_c.grpc_addr);
    let mut replica = Replica::start(&fixture, "replica-a", &declaration, follow_seed(seed)).await;

    eventually("the seed unavailable", || async {
        match replica.handle().discovery_status() {
            Some(DiscoveryStatus::Unavailable { .. }) => Ok(()),
            status => Err(format!("{status:?}")),
        }
    })
    .await;
    for _ in 0..10 {
        assert_eq!(
            replica.runtime_state.advertised_model_ids(),
            [MODEL],
            "the engine serves"
        );
        assert!(
            !replica.handle().is_ready(),
            "not ready before the first join"
        );
        assert!(!replica.handle().has_joined());
        tokio::time::sleep(Duration::from_millis(100)).await;
    }

    let c = stargate_c
        .runtime
        .start()
        .await
        .expect("stargate c should start");
    replica.wait_ready().await;
    assert!(replica.handle().has_joined());
    wait_offered_by(&c, "replica-a", true).await;
    fixture
        .chat_at(stargate_c.http_addr, "after-join")
        .await
        .assert_complete();

    replica.shutdown().await;
    c.begin_shutdown();
    assert!(c.wait_for_shutdown(Duration::from_secs(10)).await);
    fixture.shutdown().await;
}

// D-PXY-05 (SRD PXY-08, MDL-02), D-DSC-04 (SRD DSC-09, RES-03): once joined, readiness follows
// Pylon's own state. The replica follows Stargate C's list and joins. C then shuts down: the
// replica is a member of no Stargate replica and its list is unavailable, yet it stays ready,
// and `pylon_l2_stargate_member` shows C no longer counting it. Readiness still follows the
// engine: an engine that serves nothing makes the replica unready, a recovered one ready again.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_joined_replica_stays_ready_through_a_stargate_and_list_outage() {
    let fixture = Fixture::start("sg-a", &[""]).await;
    let stargate_c = build_l2_stargate("sg-c", &fixture.issuer, |config| {
        list_region(config, "region-c", true);
    });
    let c = stargate_c
        .runtime
        .start()
        .await
        .expect("stargate c should start");
    let declaration = fixture.declaration("pool.json", pool_declaration(json!({})));
    let metrics = PylonMetrics::new().unwrap();
    let mut replica = Replica::start(
        &fixture,
        "replica-a",
        &declaration,
        ReplicaOptions {
            metrics: Some(metrics.clone()),
            ..follow_seed(format!("http://{}", stargate_c.grpc_addr))
        },
    )
    .await;
    replica.wait_ready().await;
    wait_offered_by(&c, "replica-a", true).await;
    // One series per Stargate replica, its refusal empty while a member (D-DEP-12).
    let member = r#"pylon_l2_stargate_member{refusal="",stargate="region-c/sg-c"} 1"#;
    let still_member = r#"stargate="region-c/sg-c"} 1"#;
    let text = metrics.gather_text().unwrap();
    assert!(text.contains(member), "{text}");
    assert!(text.contains("pylon_l2_joined 1"), "{text}");

    // Stargate C, the only Stargate replica and the seed, goes away.
    c.begin_shutdown();
    assert!(c.wait_for_shutdown(Duration::from_secs(10)).await);
    eventually(
        "a member of no Stargate replica, the list unavailable",
        || async {
            let member = replica.member_states().contains(&MemberState::Member);
            let status = replica.handle().discovery_status();
            if !member && matches!(status, Some(DiscoveryStatus::Unavailable { .. })) {
                Ok(())
            } else {
                Err(format!("{:?}, {status:?}", replica.member_states()))
            }
        },
    )
    .await;
    for _ in 0..20 {
        assert!(replica.handle().is_ready(), "ready through the outage");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let text = metrics.gather_text().unwrap();
    assert!(!text.contains(still_member), "{text}");

    // Pylon's own state still counts.
    replica
        .runtime_state
        .set_status(InferenceServerStatus::Inactive);
    eventually("unready while the engine serves nothing", || async {
        if replica.handle().is_ready() {
            Err("ready".to_owned())
        } else {
            Ok(())
        }
    })
    .await;
    replica
        .runtime_state
        .set_status(InferenceServerStatus::Active);
    replica.wait_ready().await;

    replica.shutdown().await;
    fixture.shutdown().await;
}

// ---------------------------------------------------------------------------
// An https seed, verified against the L2 CA
// ---------------------------------------------------------------------------

/// A test CA that issues server certificates: the L2 CA, or another one.
struct TestCa {
    cert: rcgen::Certificate,
    key: rcgen::KeyPair,
}

impl TestCa {
    fn new(common_name: &str) -> Self {
        let mut params = rcgen::CertificateParams::default();
        params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        params
            .distinguished_name
            .push(rcgen::DnType::CommonName, common_name);
        let key = rcgen::KeyPair::generate().unwrap();
        let cert = params.self_signed(&key).unwrap();
        Self { cert, key }
    }

    /// The CA bundle a pool is given (`--tls-cert-path` or `--grpc-tls-ca-cert-path`).
    fn pem(&self) -> Vec<u8> {
        self.cert.pem().into_bytes()
    }

    /// A server certificate for `dns_name`, signed by this CA.
    fn issue(&self, dns_name: &str) -> tonic::transport::Identity {
        let params = rcgen::CertificateParams::new(vec![dns_name.to_owned()]).unwrap();
        let key = rcgen::KeyPair::generate().unwrap();
        let cert = params.signed_by(&key, &self.cert, &self.key).unwrap();
        tonic::transport::Identity::from_pem(cert.pem(), key.serialize_pem())
    }
}

type WatchStream = std::pin::Pin<
    Box<dyn futures::Stream<Item = Result<WatchStargatesResponse, tonic::Status>> + Send>,
>;
type AckStream = std::pin::Pin<
    Box<dyn futures::Stream<Item = Result<InferenceServerAck, tonic::Status>> + Send>,
>;

/// A TLS front for a Stargate's plaintext gRPC listener, as an environment's ingress is: it
/// serves WatchStargates over TLS and forwards each call, with the caller's `authorization`, to
/// `upstream`.
#[derive(Clone)]
struct TlsWatchFront {
    upstream: String,
}

#[tonic::async_trait]
impl StargateControlPlane for TlsWatchFront {
    type WatchStargatesStream = WatchStream;
    type RegisterInferenceServerStream = AckStream;

    async fn watch_stargates(
        &self,
        request: tonic::Request<WatchStargatesRequest>,
    ) -> Result<tonic::Response<WatchStream>, tonic::Status> {
        let authorization = request.metadata().get("authorization").cloned();
        let mut forwarded = tonic::Request::new(request.into_inner());
        if let Some(value) = authorization {
            forwarded.metadata_mut().insert("authorization", value);
        }
        let mut client = StargateControlPlaneClient::connect(self.upstream.clone())
            .await
            .map_err(|error| tonic::Status::unavailable(error.to_string()))?;
        let stream = client.watch_stargates(forwarded).await?.into_inner();
        Ok(tonic::Response::new(Box::pin(stream)))
    }

    async fn register_inference_server(
        &self,
        _request: tonic::Request<tonic::Streaming<InferenceServerRegistration>>,
    ) -> Result<tonic::Response<AckStream>, tonic::Status> {
        Err(tonic::Status::unimplemented("watch front"))
    }
}

/// Serves a [`TlsWatchFront`] for `upstream` with `identity`; returns its address.
async fn start_tls_watch_front(
    upstream: SocketAddr,
    identity: tonic::transport::Identity,
) -> (SocketAddr, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let front = TlsWatchFront {
        upstream: format!("http://{upstream}"),
    };
    let task = tokio::spawn(async move {
        tonic::transport::Server::builder()
            .tls_config(tonic::transport::ServerTlsConfig::new().identity(identity))
            .unwrap()
            .add_service(StargateControlPlaneServer::new(front))
            .serve_with_incoming(TcpListenerStream::new(listener))
            .await
            .unwrap();
    });
    (addr, task)
}

// D-DSC-02 (SRD DSC-02), D-SEC-02 (SRD SEC-L2-02, PSA-01), D-SEC-03 (SRD PSA-02): an `https`
// seed, verified against the L2 CA bundle. Stargate's gRPC listener has no TLS of its own; as an
// environment's ingress does, a TLS front with a certificate from a test L2 CA forwards
// WatchStargates to it, with the caller's token. With another CA's bundle the seed's certificate
// is refused: the list stays unavailable, nothing is dialed and the replica stays unready. With
// the L2 CA's bundle the list is live and the replica joins. A withdraw then ends the tunnels
// and the follower: the withdrawn replica, which stays up, watches the list no more (D-PRL-02).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_https_seed_is_verified_against_the_l2_ca() {
    let fixture = Fixture::start_with("sg-a", &[""], |config| {
        list_region(config, "region-a", true);
    })
    .await;
    let l2_ca = TestCa::new("test L2 CA");
    let (front_addr, front) =
        start_tls_watch_front(fixture.grpc_addr, l2_ca.issue("localhost")).await;
    let seed = format!("https://localhost:{}", front_addr.port());
    let declaration = fixture.declaration("pool.json", pool_declaration(json!({})));
    let environment_watches =
        || fixture.metric("watch_stargates_active_streams", &[("view", "environment")]);

    let other_ca = TestCa::new("another CA");
    let mut refused = Replica::start(
        &fixture,
        "replica-x",
        &declaration,
        follow_seed_trusting(seed.clone(), SeedTrust::from_pem(&other_ca.pem()).unwrap()),
    )
    .await;
    eventually("the seed's certificate refused, twice", || async {
        match refused.handle().discovery_status() {
            // rustls's verdict, through tonic: `invalid peer certificate: UnknownIssuer`.
            Some(DiscoveryStatus::Unavailable {
                attempt, reason, ..
            }) if attempt >= 2 && reason.contains("UnknownIssuer") => Ok(()),
            status => Err(format!("{status:?}")),
        }
    })
    .await;
    assert!(!refused.handle().is_ready());
    assert!(
        refused.handle().replica_statuses().is_empty(),
        "nothing dialed"
    );
    assert_eq!(environment_watches(), 0.0, "no watch reached Stargate");
    refused.shutdown().await;

    let mut replica = Replica::start(
        &fixture,
        "replica-a",
        &declaration,
        follow_seed_trusting(seed, SeedTrust::from_pem(&l2_ca.pem()).unwrap()),
    )
    .await;
    replica.wait_ready().await;
    assert!(
        matches!(
            replica.handle().discovery_status(),
            Some(DiscoveryStatus::Live { version: 2 })
        ),
        "{:?}",
        replica.handle().discovery_status()
    );
    assert!(
        fixture.metric("watch_stargates_streams_total", &[("auth", "pool")]) >= 1.0,
        "the pool token crossed the TLS front"
    );
    assert_eq!(environment_watches(), 1.0);
    fixture.chat("via-https-seed").await.assert_complete();

    // Withdraw: the tunnels end, and so does the follower.
    std::fs::remove_file(&declaration).unwrap();
    fixture.wait_offered("the pool withdrawn", &[]).await;
    eventually("the follower stopped after the withdraw", || async {
        let status = replica.handle().discovery_status();
        if matches!(status, Some(DiscoveryStatus::Stopped)) && environment_watches() == 0.0 {
            Ok(())
        } else {
            Err(format!("{status:?}, {} watches", environment_watches()))
        }
    })
    .await;
    assert!(!replica.handle().is_ready());
    assert!(matches!(
        replica.handle().relay_role().phase(),
        RolePhase::Withdrawn { .. }
    ));

    replica.shutdown().await;
    front.abort();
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
