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

//! Real Stargate against real Pylon and the real Pylon relay on the L2 projected-token path
//! (wire protocol 4).
//!
//! Stargate runs with projected-token pool authentication (a test issuer registry with a pinned
//! JWKS, real ES256 JWTs, the production `PoolAuthenticator`) and the real reverse listener,
//! handshake v2 acceptor, relay control-stream acceptor and serving-tunnel sessions. The registry
//! lists each pool twice: the proxies' service account with `serve`, and the relay's with
//! `publish` and `publishes_for` (SDD 3.6, D-PRL-09; SDD 4.7, D-SEC-05).
//!
//! - Each pool proxy replica is Pylon's projected-token path (`pylon_lib::l2::start_pool_proxy`:
//!   pool-link's tunnel client, no control stream, and the accounting feed port with pool-link's
//!   static token validator in place of the TokenReview API) in front of a small streaming OpenAI
//!   engine.
//! - The pool's relay is the `pylon-relay` crate's assembly (`pylon_relay::run::start`): its
//!   declaration watcher, its real engine checks (`engine::EngineChecks`, `/health` and
//!   `/v1/models` of the first replica's engine), pool-link's feed client reading every Pylon in
//!   an in-memory roster (pool-link's `relay::InMemoryRoster`, standing for the EndpointSlice
//!   watch), and its control streams to Stargate.
//!
//! Covers (L2 SDD; SRD in parentheses):
//!
//! - D-PRL-09 (PRL-01, PRL-03, PRL-04, PSA-10), D-PXY-15 (PXY-07), D-PXY-01, D-PXY-02, D-PXY-05,
//!   D-DSC-06 (DSC-13, SVC-04) and D-TST-02 (PRC-01, BKD-02): a Pylon's tunnel (protocol 4) is
//!   accepted but not routed until its relay announces the pool; then Pylon's own accounting
//!   reaches placement through its feed and the relay, and complete OpenAI streams are served;
//!   nothing internal reaches the engine.
//! - D-PRL-04 (PRL-04), D-SG-07 (SEL-04, PRL-04): two Pylon replicas are one pool whose load is
//!   the sum of their own accounting; a change follows.
//! - D-PRL-09, roster removal (decided 2026-12-10): a Pylon that leaves the relay's roster (it
//!   went unready) takes no new requests while its tunnel stays open; listed again, it serves.
//! - D-PXY-01 (PXY-01, RES-07), D-SG-08 (DSC-06, DSC-07): a stalled Pylon's tunnel is dropped and
//!   comes back when the path recovers.
//! - D-PXY-06 (PXY-09, MDL-09), D-PRL-02 (PRL-02): a Pylon's SIGTERM reports draining through
//!   its feed and the relay before its tunnels drain; the sibling takes the new requests; nothing
//!   is withdrawn.
//! - D-SG-23 (MDL-07, DSC-11, UC-3): a drain entry reaches the relay's control stream and
//!   placement; Pylon needs no drain frame.
//! - D-PRL-02 (PRL-02, DSC-07): deleting the declaration withdraws the pool (the relay) and
//!   closes Pylon's tunnels; a recreated declaration at a higher generation serves again.
//! - D-DSC-02, D-DSC-03, D-DSC-04 (DSC-02, PRL-05, RES-07, DSC-09, RES-03): with one environment
//!   seed, Pylon and its relay both follow real Stargate's WatchStargates v2 list, dial a
//!   replica the list adds and drain one that turns draining.
//! - D-SEC-03 (PSA-02, PSA-06): a rotated Pylon token file starts a second tunnel; Stargate drains
//!   the older one, whose long stream finishes there, while new requests use the new tunnel; the
//!   older tunnel closes after its last stream. An identity that leaves the issuer registry has
//!   its tunnel closed at once, and the stream on it ends with an SSE error event (D-SG-01).
//! - D-SG-04 (ING-08, SEL-08): a `draining` refusal is retried on a sibling replica of the same
//!   pool first, and on another pool only when the pool has none left.
//! - D-PXY-03, D-SG-04, D-PRL-09, D-PXY-06 (PXY-04, OVL-03, ING-08, SEL-08, PRL-04, PXY-09),
//!   refusals of a never-listed replica (`docs/l2-verify/refusals.md`, case 7): a real Pylon
//!   whose tunnel is attached while no relay lists it, and that cannot serve (the model is not
//!   served, its engine is down, failing or overloaded, it is draining), refuses before any
//!   byte; the caller gets a complete stream from a healthy listed sibling or pool. Every
//!   refusal either proxy can send, with the statuses each sends it with, is retried on another
//!   pool.
//!
//! Run: `cargo test --locked -p stargate --test stargate_integration -- pylon_pool_path`.

use std::collections::HashMap;
use std::convert::Infallible;
use std::future::Future;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair};
use axum::Router;
use axum::body::Body;
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::response::Response;
use axum::routing::{get, post};
use dynamo_pool_link::client::{
    HandlerError, TunnelClient, TunnelHandler, TunnelRequest, TunnelResponse, draining_refusal,
};
use dynamo_pool_link::feed::FeedClientConfig;
use dynamo_pool_link::refusal::{Refusal, RetryReason};
use dynamo_pool_link::relay::{InMemoryRoster, MemberState, Relay, RelayTiming};
use pylon_lib::l2::{
    BackoffConfig, DiscoveryConfig, DiscoveryStatus, FeedServerConfig, FeedServerTls, PoolFeed,
    PoolProxyConfig, PoolProxyHandle, ReplicaStatus, ReplicaTarget, SeedTrust, ServiceAccountName,
    StargateReplicas, StaticTokenValidator, TlsTrust, TokenProvider, TunnelClientConfig,
    TunnelState, load_pool_declaration, start_pool_proxy,
};
use pylon_lib::{
    CurrentModelStats, DrainSummary, PylonRuntimeState, StartupReadiness, TunnelForwardingConfig,
};
use pylon_relay::config::StargateTarget;
use pylon_relay::engine::{
    DEFAULT_HEALTH_PATHS, DEFAULT_MODELS_PATH, EngineCheckConfig, EngineChecks,
};
use pylon_relay::run::{RelayHandle, RelayStartOptions};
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
use stargate_proto::pb::InferenceServerStatus;
use tokio::net::{TcpListener, UdpSocket};
use tokio::sync::watch;
use tokio_util::sync::CancellationToken;

use crate::common::sse::{assert_sse_done, chat_completion_contents, parse_sse_events};
use crate::common::{
    bind_ephemeral_udp, init_crypto, make_stargate_runtime_with_reverse_configured, wait_until,
};

const MODEL: &str = "pool-model";
const ISSUER: &str = "https://issuer.c1.l2.test";
const NAMESPACE: &str = "team-a";
/// The proxies' service account of the main pool: pool ID `c1/team-a/pool-a`.
const POOL_A_SA: &str = "pool-a";
const POOL_A: &str = "c1/team-a/pool-a";
/// A second pool of the same namespace: pool ID `c1/team-a/pool-b`.
const POOL_B_SA: &str = "pool-b";
const POOL_B: &str = "c1/team-a/pool-b";
const WAIT: Duration = Duration::from_secs(15);
const POLL: Duration = Duration::from_millis(50);
const TOKEN_LIFETIME: Duration = Duration::from_secs(3600);
/// The name on every Pylon's feed certificate (their Service's DNS name).
const FEED_SERVER_NAME: &str = "pylon-pool.team-a.svc";
/// The relays' feed token (audience `l2-feed`), accepted by the Pylons' static validator.
const FEED_TOKEN: &str = "relay-feed-token";
const LIST_HEARTBEAT: Duration = Duration::from_millis(500);

/// The relay service account of the pool whose proxies run as `pool_account`.
fn relay_account(pool_account: &str) -> String {
    format!("{pool_account}-relay")
}

// ---------------------------------------------------------------------------
// Test issuer: a pinned ES256 key and an issuer registry with relay identities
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
    /// Every registry an authenticator was built on, reloaded by [`Self::revoke_pool`].
    registries: parking_lot::Mutex<Vec<Arc<IssuerRegistry>>>,
}

impl TestIssuer {
    fn new() -> Self {
        let key = EcdsaKeyPair::generate(&ECDSA_P256_SHA256_FIXED_SIGNING).unwrap();
        let point = key.public_key().as_ref().to_vec();
        let jwks = json!({"keys": [{
            "kty": "EC", "crv": "P-256", "kid": "c1-key", "use": "sig", "alg": "ES256",
            "x": b64url(&point[1..33]), "y": b64url(&point[33..65]),
        }]});
        // D-SEC-05 (SRD PSA-08, PSA-10), D-PRL-09 (SRD PSA-10): per pool, the proxies' account
        // with `serve` and the relay's with `publish` and `publishes_for`.
        let pool_a_relay = relay_account(POOL_A_SA);
        let pool_b_relay = relay_account(POOL_B_SA);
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
        routing_keys: [""]
        identities:
          - service_account: {POOL_A_SA}
            rights: [serve]
          - service_account: {pool_a_relay}
            rights: [publish]
            publishes_for: {POOL_A_SA}
          - service_account: {POOL_B_SA}
            rights: [serve]
          - service_account: {pool_b_relay}
            rights: [publish]
            publishes_for: {POOL_B_SA}
"#
        );
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("registry.yaml"), registry).unwrap();
        Self {
            key,
            dir,
            registries: parking_lot::Mutex::new(Vec::new()),
        }
    }

    /// Removes the identities of the pool whose proxies run as `pool_account` (its proxies'
    /// `serve` identity and its relay's, which may not outlive the account it publishes for)
    /// from the registry file and reloads every registry built on it: the pool's identities
    /// leave trust (D-SEC-03, D-SEC-06).
    fn revoke_pool(&self, pool_account: &str) {
        let mut text = std::fs::read_to_string(self.registry_path()).unwrap();
        let relay = relay_account(pool_account);
        for entry in [
            format!("          - service_account: {pool_account}\n            rights: [serve]\n"),
            format!(
                "          - service_account: {relay}\n            rights: [publish]\n            \
                 publishes_for: {pool_account}\n"
            ),
        ] {
            assert!(text.contains(&entry), "{text}");
            text = text.replace(&entry, "");
        }
        std::fs::write(self.registry_path(), text).unwrap();
        for registry in self.registries.lock().iter() {
            let outcome = registry.reload();
            assert!(
                !matches!(
                    outcome,
                    stargate::auth::issuer_registry::ReloadOutcome::Rejected
                ),
                "{outcome:?}"
            );
        }
    }

    fn registry_path(&self) -> PathBuf {
        self.dir.path().join("registry.yaml")
    }

    /// A projected token for `service_account`, valid for an hour from now.
    fn token(&self, service_account: &str) -> String {
        let now = SystemTime::now();
        let claims = json!({
            "iss": ISSUER,
            "sub": format!("system:serviceaccount:{NAMESPACE}:{service_account}"),
            "aud": ["stargate"],
            "iat": unix_secs(now),
            "nbf": unix_secs(now),
            "exp": unix_secs(now + TOKEN_LIFETIME),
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
    /// the pinned JWKS, no leeway, and fast revalidation.
    fn authenticator(&self) -> Arc<PoolAuthenticator> {
        let registry = IssuerRegistry::load(self.registry_path()).unwrap();
        self.registries.lock().push(registry.clone());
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
    /// Answers every chat request with this status and no stream (an engine that is failing or
    /// overloaded), instead of the OpenAI stream.
    failing_status: Option<u16>,
}

/// How a replica's engine behaves.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum EngineKind {
    /// Streams complete OpenAI chat completions.
    Healthy,
    /// Nothing listens on its port: the connection is refused.
    Down,
    /// Answers every chat request with this status (503, 529).
    Failing(u16),
    /// Answers every chat request 404 and does not list [`MODEL`] in `/v1/models`: the model is
    /// not served by this engine.
    ModelNotServed,
    /// Answers every chat request 404 but lists [`MODEL`]: the request's own 404.
    RequestNotFound,
}

struct Engine {
    addr: SocketAddr,
    state: EngineState,
}

impl Engine {
    async fn start(token_delay: Duration, kind: EngineKind) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let state = EngineState {
            hits: Arc::default(),
            in_flight: Arc::default(),
            token_delay,
            request_headers: Arc::default(),
            failing_status: match kind {
                EngineKind::Failing(status) => Some(status),
                EngineKind::ModelNotServed | EngineKind::RequestNotFound => Some(404),
                _ => None,
            },
        };
        if kind == EngineKind::Down {
            // The port is closed again at once: the replica's engine refuses connections.
            drop(listener);
            return Self { addr, state };
        }
        // The relay's engine checks read `/health` and `/v1/models` (D-PRL-09).
        let models = json!({
            "object": "list",
            "data": [{
                "id": if kind == EngineKind::ModelNotServed { "other-model" } else { MODEL },
                "object": "model",
            }],
        })
        .to_string();
        let app = Router::new()
            .route("/v1/chat/completions", post(engine_chat))
            .route("/health", get(|| async { "ok" }))
            .route("/v1/models", get(move || async move { models }))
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
    if let Some(status) = state.failing_status {
        return Response::builder()
            .status(status)
            .header("content-type", "application/json")
            .body(Body::from(r#"{"error":"engine unavailable"}"#))
            .unwrap();
    }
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
    /// The Pylons' feed certificate and key; the relays trust it.
    feed_cert: rcgen::CertifiedKey,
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
    async fn start(stargate_id: &str) -> Self {
        Self::start_with(stargate_id, |_| {}).await
    }

    async fn start_with(
        stargate_id: &str,
        configure: impl FnOnce(&mut stargate::runtime::StargateRuntimeConfig),
    ) -> Self {
        Self::start_with_issuer(stargate_id, TestIssuer::new(), configure).await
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
            feed_cert: rcgen::generate_simple_self_signed(vec![FEED_SERVER_NAME.to_owned()])
                .unwrap(),
        }
    }

    /// Stargate's reverse listener, as a pool proxy or relay dials it.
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
    fn token_file(&self, name: &str, service_account: &str) -> PathBuf {
        let path = self.path(name);
        std::fs::write(&path, self.issuer.token(service_account)).unwrap();
        path
    }

    /// A Pylon feed for the pool of `pool_account`: TLS with the fixture's certificate, readable
    /// by that pool's relay account only (pool-link's static validator).
    fn pool_feed(&self, pool_account: &str) -> PoolFeed {
        let relay = ServiceAccountName::new(NAMESPACE, relay_account(pool_account));
        let mut config = FeedServerConfig::new(
            "127.0.0.1:0".parse().unwrap(),
            FeedServerTls::from_pem(
                self.feed_cert.cert.pem().as_bytes(),
                self.feed_cert.key_pair.serialize_pem().as_bytes(),
            )
            .unwrap(),
            relay.clone(),
            "replaced-by-the-tunnel",
            1,
        );
        config.heartbeat = Duration::from_millis(300);
        PoolFeed {
            config,
            validator: Arc::new(StaticTokenValidator::new().with_token(FEED_TOKEN, relay)),
        }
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
// Pylon replicas on the projected-token path, with their feed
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
    service_account: &'static str,
    token_delay: Duration,
    /// The models the replica's runtime state serves (admitted); [`MODEL`] by default. Empty is a
    /// replica that serves nothing, as one whose model was never admitted.
    models: Vec<String>,
    engine: EngineKind,
    configure: Box<dyn FnOnce(&mut PoolProxyConfig)>,
}

impl Default for ReplicaOptions {
    fn default() -> Self {
        Self {
            seed: None,
            service_account: POOL_A_SA,
            token_delay: Duration::from_millis(5),
            models: vec![MODEL.to_owned()],
            engine: EngineKind::Healthy,
            configure: Box::new(|_| {}),
        }
    }
}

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

fn short_backoff() -> BackoffConfig {
    BackoffConfig {
        initial: Duration::from_millis(100),
        max: Duration::from_millis(500),
        reset_after: Duration::from_secs(60),
    }
}

impl Replica {
    /// Starts Pylon's projected-token path for replica `name` of the pool declared in
    /// `declaration`, in front of its own engine, with its feed port for the pool's relay.
    async fn start(
        fixture: &Fixture,
        name: &str,
        declaration: &Path,
        options: ReplicaOptions,
    ) -> Self {
        let engine = Engine::start(options.token_delay, options.engine).await;
        let runtime_state = PylonRuntimeState::new(InferenceServerStatus::Active, &options.models);
        for model in &options.models {
            runtime_state.set_model_stats(model, model_stats(0, 0));
        }
        let token = fixture.token_file(&format!("{name}.token"), options.service_account);
        let mut client = TunnelClientConfig::new(name, TlsTrust::InsecureSkipVerify);
        client.token = Some(TokenProvider::File(token));
        client.connect_timeout = Duration::from_secs(1);
        client.backoff = short_backoff();
        let declared = declaration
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
        config.feed = Some(fixture.pool_feed(options.service_account));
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

    /// The replica's feed port, as the relay's roster lists it (replica ID, feed address,
    /// certificate name).
    fn endpoint(&self) -> dynamo_pool_link::feed::ProxyEndpoint {
        dynamo_pool_link::feed::ProxyEndpoint::new(
            &self.name,
            self.handle()
                .feed_addr()
                .expect("the feed runs")
                .to_string(),
            FEED_SERVER_NAME,
        )
    }

    /// Waits until the replica is ready (D-PXY-05: its first tunnel was accepted).
    async fn wait_ready(&self) {
        wait_until(&format!("{} ready", self.name), WAIT, POLL, || async {
            if self.handle().is_ready() {
                Ok(())
            } else {
                Err(self.handle().replica_statuses())
            }
        })
        .await;
    }

    /// Whether some tunnel of the replica is connected.
    fn connected(&self) -> bool {
        self.handle()
            .replica_statuses()
            .iter()
            .any(|(_, status)| matches!(status, ReplicaStatus::Connected(_)))
    }

    /// The replica's SIGTERM path.
    async fn shutdown(&mut self) -> Option<DrainSummary> {
        match self.handle.take() {
            Some(handle) => handle.shutdown().await,
            None => None,
        }
    }
}

// ---------------------------------------------------------------------------
// The Pylon relay (`pylon-relay`), one per pool
// ---------------------------------------------------------------------------

struct PoolRelay {
    handle: Option<RelayHandle>,
    roster: Arc<InMemoryRoster>,
}

impl PoolRelay {
    /// Starts relay replica `name` of the pool of `pool_account` on `declaration` (the file the
    /// pool's Pylons read), checking the engine at `engine_url`, reading the feeds of `proxies`,
    /// dialing `target`.
    fn start(
        fixture: &Fixture,
        name: &str,
        pool_account: &str,
        declaration: &Path,
        engine_url: &str,
        target: StargateTarget,
        proxies: &[&Replica],
    ) -> Self {
        let roster = Arc::new(InMemoryRoster::new());
        roster.set(proxies.iter().map(|proxy| proxy.endpoint()).collect());
        let token = fixture.token_file(&format!("{name}.token"), &relay_account(pool_account));
        let mut client = TunnelClientConfig::new(name, TlsTrust::InsecureSkipVerify);
        client.token = Some(TokenProvider::File(token));
        client.connect_timeout = Duration::from_secs(1);
        client.backoff = short_backoff();
        let feed = FeedClientConfig::new(
            name,
            TokenProvider::Static(FEED_TOKEN.to_owned()),
            TlsTrust::from_pem(fixture.feed_cert.cert.pem().as_bytes()).unwrap(),
        );
        let (declared_tx, declared) = watch::channel(Vec::new());
        let checks = EngineChecks::start(
            EngineCheckConfig {
                base_url: engine_url.to_owned(),
                health_paths: DEFAULT_HEALTH_PATHS
                    .iter()
                    .map(|path| (*path).to_owned())
                    .collect(),
                models_path: DEFAULT_MODELS_PATH.to_owned(),
                interval: Duration::from_millis(200),
                timeout: Duration::from_millis(500),
            },
            declared,
        )
        .unwrap();
        let options = RelayStartOptions {
            timing: RelayTiming {
                hello_retry_initial: Duration::from_millis(200),
                hello_retry_max: Duration::from_secs(1),
                ..RelayTiming::default()
            },
            declaration_poll: Duration::from_millis(50),
            withdraw_timeout: Duration::from_millis(500),
            ..RelayStartOptions::new(declaration.to_owned(), client, target, feed)
        };
        let handle = pylon_relay::run::start(
            options,
            checks,
            roster.clone(),
            declared_tx,
            CancellationToken::new(),
        )
        .expect("the relay should start");
        Self {
            handle: Some(handle),
            roster,
        }
    }

    fn relay(&self) -> &Relay {
        self.handle.as_ref().expect("relay is running").relay()
    }

    /// How many Stargate replicas count this relay replica a member.
    fn members(&self) -> usize {
        self.relay()
            .status()
            .values()
            .filter(|state| **state == MemberState::Member)
            .count()
    }

    /// Waits until `count` Stargate replicas count this relay replica a member.
    async fn wait_members(&self, count: usize) {
        wait_until(
            &format!("the relay a member of {count} Stargate replicas"),
            WAIT,
            POLL,
            || async {
                if self.members() == count {
                    Ok(())
                } else {
                    Err(self.relay().status())
                }
            },
        )
        .await;
    }

    /// Replaces the roster (the proxy Service's serving endpoints) with `proxies`.
    fn set_roster(&self, proxies: &[&Replica]) {
        self.roster
            .set(proxies.iter().map(|proxy| proxy.endpoint()).collect());
    }

    async fn stop(&mut self) {
        if let Some(handle) = self.handle.take() {
            handle.stop().await;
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

// ---------------------------------------------------------------------------
// Scenarios
// ---------------------------------------------------------------------------

/// The fixture's own replica as a relay target.
fn at(fixture: &Fixture) -> StargateTarget {
    StargateTarget::Replica(fixture.seed())
}

// D-PRL-09 (SRD PRL-01, PRL-03, PRL-04, PSA-10), D-PXY-01 (SRD PXY-01), D-PXY-02 (SRD PXY-02,
// PXY-03, BKD-02), D-PXY-05 (SRD PXY-08), D-PXY-15 (SRD PXY-07), D-DSC-06 (SRD DSC-13, SVC-04),
// D-TST-02 (SRD PRC-01, BKD-02), D-API-06 (SRD OBS-05): a Pylon replica's protocol 4 tunnel is
// accepted (it turns ready) but not routed until the Pylon relay announces the pool; then its own
// accounting reaches placement through its feed and the relay, and it serves complete OpenAI
// streams; nothing internal reaches the engine.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn pylon_joins_through_the_relay_and_serves_streams() {
    let fixture = Fixture::start("sg-pool-join").await;
    let declaration = fixture.declaration("pool.json", pool_declaration(json!({})));
    let replica = Replica::start(
        &fixture,
        "replica-a",
        &declaration,
        ReplicaOptions::default(),
    )
    .await;
    replica.wait_ready().await;
    let statuses = replica.handle().replica_statuses();
    assert_eq!(statuses.len(), 1);
    let ReplicaStatus::Connected(session) = &statuses[0].1 else {
        panic!("tunnel not connected: {statuses:?}");
    };
    // D-DSC-06 (SRD DSC-13, SVC-04): both sides speak protocol 4; the ack names the replica.
    assert_eq!(
        session.protocol_version,
        dynamo_pool_link::wire::PROTOCOL_VERSION
    );
    assert_eq!(
        session.stargate_id.as_deref(),
        Some(fixture.stargate_id.as_str())
    );
    // Not announced yet: accepted, never routed.
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(fixture.offered().await.is_empty());
    assert_ne!(fixture.chat("before-the-relay").await.status, 200);

    let mut relay = PoolRelay::start(
        &fixture,
        "relay-a",
        POOL_A_SA,
        &declaration,
        &replica.engine.url(),
        at(&fixture),
        &[&replica],
    );
    relay.wait_members(1).await;
    fixture
        .wait_offered("replica-a offered", &["replica-a"])
        .await;
    let offered = fixture.offered().await;
    assert_eq!(
        offered[0].cluster_id, POOL_A,
        "the pool ID is the proxies' account's"
    );
    assert_eq!(fixture.metric("pool_members", &[("pool_id", POOL_A)]), 1.0);
    // D-API-06 (SRD OBS-05, SEC-L2-09): the operator metrics describe the pool with its
    // principal's attributes and its declared model, its relay member, its tunnel and the view
    // age of the proxy's values (readiness and load from its feed, through the relay).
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
    eventually("the proxy's values reach the view", || async {
        let missing = fixture.metric("l2_pool_view_missing", &[("pool_id", POOL_A)]);
        if missing == 0.0 {
            Ok(())
        } else {
            Err(format!("{missing} missing"))
        }
    })
    .await;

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
    relay.stop().await;
    fixture.shutdown().await;
}

// D-PRL-04 (SRD PRL-04), D-PRL-09 (SRD PRL-04, PRL-07), D-PXY-15 (SRD PXY-07), D-SG-07 (SRD
// SEL-04, PRL-04): two Pylon replicas are one pool to Stargate, whose load is the sum of their
// own accounting as their feeds report it through the relay; a change in one replica's
// accounting reaches Stargate without a restart, and both serve.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn two_pylon_replicas_are_aggregated_through_the_relay() {
    let fixture = Fixture::start("sg-pool-aggregate").await;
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
    let mut relay = PoolRelay::start(
        &fixture,
        "relay-a",
        POOL_A_SA,
        &declaration,
        &a.engine.url(),
        at(&fixture),
        &[&a, &b],
    );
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
    assert_eq!(fixture.metric("pool_members", &[("pool_id", POOL_A)]), 1.0);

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
    relay.stop().await;
    fixture.shutdown().await;
}

// D-SEC-03 (SRD PSA-02, PSA-06), D-PXY-01 (SRD PXY-01, RES-07): make-before-break rotation end to
// end. The kubelet rotates a Pylon's projected token file while a long stream runs: Pylon dials a
// second tunnel with the new token (same replica ID and incarnation), Stargate accepts it and
// drains the older one. The long stream finishes on the old tunnel, a request sent after the
// rotation goes to the new tunnel, the replica stays offered throughout, and the old tunnel
// closes after its last stream (while the newer request still runs, so it was not on it).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_rotated_pylon_token_drains_the_old_tunnel_after_its_last_stream() {
    let fixture = Fixture::start("sg-pool-rotation").await;
    let declaration = fixture.declaration("pool.json", pool_declaration(json!({})));
    let replica = Replica::start(
        &fixture,
        "replica-a",
        &declaration,
        ReplicaOptions {
            // Four tokens 600 ms apart: a stream of about 2.4 s.
            token_delay: Duration::from_millis(600),
            configure: Box::new(|config| {
                config.client.token_rotation_check = Some(Duration::from_millis(100));
            }),
            ..ReplicaOptions::default()
        },
    )
    .await;
    replica.wait_ready().await;
    let mut relay = PoolRelay::start(
        &fixture,
        "relay-a",
        POOL_A_SA,
        &declaration,
        &replica.engine.url(),
        at(&fixture),
        &[&replica],
    );
    relay.wait_members(1).await;
    fixture
        .wait_offered("replica-a offered", &["replica-a"])
        .await;
    let pool_model = [("pool_id", POOL_A), ("model", MODEL)];
    let tunnels = || fixture.metric("l2_pool_tunnels", &pool_model);
    assert_eq!(tunnels(), 1.0);

    // A long stream on the current tunnel.
    let long = tokio::spawn({
        let (client, http_addr) = (fixture.client.clone(), fixture.http_addr);
        async move { chat_with(&client, http_addr, "before-rotation").await }
    });
    let in_flight = |count: usize| {
        let replica = &replica;
        move || async move {
            let now = replica.engine.in_flight();
            if now == count {
                Ok(())
            } else {
                Err(format!("{now} in flight"))
            }
        }
    };
    eventually("the long stream reaches the engine", in_flight(1)).await;

    // The kubelet rotates the projected token.
    fixture.token_file("replica-a.token", POOL_A_SA);
    eventually("a second tunnel with the rotated token", || async {
        match tunnels() {
            2.0 => Ok(()),
            other => Err(format!("{other} tunnels")),
        }
    })
    .await;
    assert_eq!(
        fixture.offered_ids().await,
        ["replica-a"],
        "the replica stays offered, as one backend"
    );
    assert!(replica.connected());

    tokio::time::sleep(Duration::from_millis(600)).await;
    assert_eq!(tunnels(), 2.0, "the old tunnel waits for its stream");
    let next = tokio::spawn({
        let (client, http_addr) = (fixture.client.clone(), fixture.http_addr);
        async move { chat_with(&client, http_addr, "after-rotation").await }
    });
    eventually("the new request reaches the engine", in_flight(2)).await;

    let long = long.await.unwrap();
    long.assert_complete();
    assert_eq!(long.served_by.as_deref(), Some("replica-a"));
    eventually("the old tunnel closes after its last stream", || async {
        match tunnels() {
            1.0 => Ok(()),
            other => Err(format!("{other} tunnels")),
        }
    })
    .await;
    assert_eq!(
        replica.engine.in_flight(),
        1,
        "the newer request still runs: it is on the new tunnel"
    );
    let next = next.await.unwrap();
    next.assert_complete();
    assert_eq!(next.served_by.as_deref(), Some("replica-a"));
    assert!(replica.connected());
    fixture.chat("after-the-old-tunnel").await.assert_complete();
    relay.stop().await;
    fixture.shutdown().await;
}

// D-SEC-03 (SRD PSA-06), D-SEC-06 (SRD PSA-12), D-SG-01 (SRD ING-03): when a Pylon's identity
// leaves the issuer registry, Stargate closes its tunnel at once (within the revalidation
// interval, here 200 ms, far below 30 s), and the stream running on it ends with an SSE error
// event in the caller's format, never with `[DONE]`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_revoked_pylon_tunnel_closes_and_its_stream_ends_with_an_error_event() {
    let fixture = Fixture::start("sg-pool-revoked").await;
    let declaration = fixture.declaration("pool.json", pool_declaration(json!({})));
    let replica = Replica::start(
        &fixture,
        "replica-a",
        &declaration,
        ReplicaOptions {
            token_delay: Duration::from_millis(1000),
            ..ReplicaOptions::default()
        },
    )
    .await;
    replica.wait_ready().await;
    let mut relay = PoolRelay::start(
        &fixture,
        "relay-a",
        POOL_A_SA,
        &declaration,
        &replica.engine.url(),
        at(&fixture),
        &[&replica],
    );
    relay.wait_members(1).await;
    fixture
        .wait_offered("replica-a offered", &["replica-a"])
        .await;
    let long = tokio::spawn({
        let (client, http_addr) = (fixture.client.clone(), fixture.http_addr);
        async move { chat_with(&client, http_addr, "revoked-stream").await }
    });
    eventually("the stream reaches the engine", || async {
        match replica.engine.in_flight() {
            1 => Ok(()),
            other => Err(format!("{other} in flight")),
        }
    })
    .await;

    fixture.issuer.revoke_pool(POOL_A_SA);
    let revoked_at = std::time::Instant::now();
    let long = tokio::time::timeout(Duration::from_secs(3), long)
        .await
        .expect("the stream ends well before the engine finishes it")
        .unwrap();
    assert!(revoked_at.elapsed() < Duration::from_secs(3));
    assert_eq!(long.status, 200);
    assert!(!long.body.contains("[DONE]"), "{}", long.body);
    assert!(
        long.body.contains("event: error\ndata: {\"error\":"),
        "{}",
        long.body
    );
    assert!(
        long.body.contains("\"code\":\"upstream_unreachable\""),
        "{}",
        long.body
    );
    fixture
        .wait_offered("the revoked replica is not offered", &[])
        .await;
    relay.stop().await;
    fixture.shutdown().await;
}

// D-PRL-09 (SRD PRL-04), D-PXY-15 (SRD PXY-07), roster removal (decided 2026-12-10): a Pylon that
// leaves the relay's roster (the Pylon Service's serving endpoints: Pylon's readiness follows its
// engine, and the EndpointSlice drops an unready pod) takes no new request while its tunnel
// stays open; listed again, it serves again.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_pylon_dropped_from_the_roster_takes_no_new_requests() {
    let fixture = Fixture::start("sg-pool-roster").await;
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
    let mut relay = PoolRelay::start(
        &fixture,
        "relay-a",
        POOL_A_SA,
        &declaration,
        &a.engine.url(),
        at(&fixture),
        &[&a, &b],
    );
    fixture
        .wait_offered("both replicas offered", &["replica-a", "replica-b"])
        .await;

    relay.set_roster(&[&b]);
    fixture
        .wait_offered("replica-a left the roster", &["replica-b"])
        .await;
    assert!(a.connected(), "its tunnel stays open");
    let a_hits = a.engine.hits();
    for index in 0..4 {
        let result = fixture.chat(&format!("roster-{index}")).await;
        result.assert_complete();
        assert_eq!(result.served_by.as_deref(), Some("replica-b"));
    }
    assert_eq!(
        a.engine.hits(),
        a_hits,
        "no new request on the dropped replica"
    );

    relay.set_roster(&[&a, &b]);
    fixture
        .wait_offered("listed again", &["replica-a", "replica-b"])
        .await;
    relay.stop().await;
    fixture.shutdown().await;
}

// D-PXY-01 (SRD PXY-01, RES-07), D-SG-08 (SRD DSC-06, DSC-07), D-PRL-04 (SRD PRL-04): a stalled
// Pylon's tunnel goes silent; Stargate closes it within its idle timeout and drops only that
// replica's backend, the sibling keeps serving; when the path recovers, the replica redials with
// its backoff and serves again.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_stalled_replica_is_dropped_and_comes_back_when_it_resumes() {
    let fixture = Fixture::start("sg-pool-stall").await;
    let declaration = fixture.declaration("pool.json", pool_declaration(json!({})));
    let path = StallableRelay::start(fixture.reverse_addr).await;
    let a = Replica::start(
        &fixture,
        "replica-a",
        &declaration,
        ReplicaOptions {
            seed: Some(ReplicaTarget::new(path.addr.to_string(), "stargate")),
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
    let mut relay = PoolRelay::start(
        &fixture,
        "relay-a",
        POOL_A_SA,
        &declaration,
        &b.engine.url(),
        at(&fixture),
        &[&a, &b],
    );
    fixture
        .wait_offered("both replicas offered", &["replica-a", "replica-b"])
        .await;

    path.set_stalled(true);
    // Stargate's idle timeout is 2 s; its keep-alives get no answer, so the tunnel closes.
    fixture
        .wait_offered("the stalled replica dropped", &["replica-b"])
        .await;
    for index in 0..4 {
        let result = fixture.chat(&format!("stalled-{index}")).await;
        result.assert_complete();
        assert_eq!(result.served_by.as_deref(), Some("replica-b"));
    }
    // The stalled replica sees its tunnel go too; it connected before, so it stays ready
    // (D-PXY-05): a lost path never takes a pool's replicas out of their Services.
    eventually("the stalled replica's tunnel gone", || async {
        if a.connected() {
            Err(format!("{:?}", a.handle().replica_statuses()))
        } else {
            Ok(())
        }
    })
    .await;
    assert!(a.handle().is_ready());

    path.set_stalled(false);
    fixture
        .wait_offered(
            "the resumed replica serves again",
            &["replica-a", "replica-b"],
        )
        .await;
    let hits_before = a.engine.hits();
    let mut served_by_a = false;
    for index in 0..6 {
        let result = fixture.chat(&format!("resumed-{index}")).await;
        result.assert_complete();
        served_by_a |= result.served_by.as_deref() == Some("replica-a");
    }
    assert!(served_by_a && a.engine.hits() > hits_before);
    relay.stop().await;
    fixture.shutdown().await;
}

// D-PXY-06 (SRD PXY-09, MDL-09), D-PXY-15 (SRD PXY-07), D-PRL-02 (SRD PRL-02, DSC-07): a Pylon's
// SIGTERM reports its models draining on its feed; the relay publishes it, so Stargate stops
// sending it new requests before its tunnels drain; the requests in flight finish, new ones go
// to the pool's other replica, and nothing is withdrawn (the pool stays a member through its
// relay).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn pylon_shutdown_reports_draining_through_the_relay_and_the_sibling_serves() {
    let fixture = Arc::new(Fixture::start("sg-pool-shutdown").await);
    let declaration = fixture.declaration("pool.json", pool_declaration(json!({})));
    let slow = || ReplicaOptions {
        token_delay: Duration::from_millis(300),
        ..ReplicaOptions::default()
    };
    let mut a = Replica::start(&fixture, "replica-a", &declaration, slow()).await;
    let b = Replica::start(&fixture, "replica-b", &declaration, slow()).await;
    let mut relay = PoolRelay::start(
        &fixture,
        "relay-a",
        POOL_A_SA,
        &declaration,
        &b.engine.url(),
        at(&fixture),
        &[&a, &b],
    );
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
            Err(format!("{on_a} {on_b}"))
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
    // Nothing was withdrawn: the pool is a member through its relay, and replica-b serves.
    assert_eq!(fixture.metric("pool_members", &[("pool_id", POOL_A)]), 1.0);
    let result = fixture.chat("after-drain").await;
    result.assert_complete();
    assert_eq!(result.served_by.as_deref(), Some("replica-b"));
    relay.stop().await;
    drop(b);
    if let Ok(fixture) = Arc::try_unwrap(fixture) {
        fixture.shutdown().await;
    }
}

// D-SG-23 (SRD MDL-07, DSC-11, UC-3), D-API-05 (SRD DSC-11): a drain entry (here an in-process
// feed standing for the drain ConfigMaps) reaches the Pylon relay's control stream (the relay
// reports the pool draining) and placement: the only pool of the model takes no new
// conversation. Pylon needs no drain frame. Removing the entry ends both.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_drain_entry_reaches_the_relay_and_placement() {
    let drains = DrainFeed::new();
    let fixture = Fixture::start_with("sg-pool-drain", |config| {
        config.drains = DrainConfig {
            source: Some(DrainSourceConfig::Feed(drains.clone())),
            ..DrainConfig::default()
        };
    })
    .await;
    drains.publish(DrainSourceKind::Managed, None);
    drains.publish(DrainSourceKind::BreakGlass, None);
    let declaration = fixture.declaration("pool.json", pool_declaration(json!({})));
    let replica = Replica::start(
        &fixture,
        "replica-a",
        &declaration,
        ReplicaOptions::default(),
    )
    .await;
    let mut relay = PoolRelay::start(
        &fixture,
        "relay-a",
        POOL_A_SA,
        &declaration,
        &replica.engine.url(),
        at(&fixture),
        &[&replica],
    );
    fixture
        .wait_offered("replica-a offered", &["replica-a"])
        .await;
    fixture.chat("before-the-drain").await.assert_complete();
    assert!(relay.relay().pool_drain().is_none());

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
                    "reason: \"relay drain test\"\nselect: {{pools: [\"{POOL_A}\"]}}\n\
                     deadline: \"{deadline}\"\n"
                ),
            )]
            .into(),
        ),
    );
    eventually("the relay learns the drain", || async {
        match relay.relay().pool_drain() {
            Some(_) => Ok(()),
            None => Err("not draining".to_owned()),
        }
    })
    .await;
    assert_eq!(
        fixture.metric("l2_pool_draining", &[("pool_id", POOL_A)]),
        1.0
    );
    // The only pool drains: a new conversation has nowhere to go (every request counts as new
    // under the default policy).
    let refused = fixture.chat("during-the-drain").await;
    assert_eq!(refused.status, 503, "{refused:?}");

    drains.publish(DrainSourceKind::Managed, None);
    eventually("the drain ends at the relay", || async {
        match relay.relay().pool_drain() {
            None => Ok(()),
            Some(drain) => Err(format!("{drain:?}")),
        }
    })
    .await;
    fixture.chat("after-the-drain").await.assert_complete();
    relay.stop().await;
    fixture.shutdown().await;
}

// D-PRL-02 (SRD PRL-02, DSC-07), D-PRL-09 (SRD PRL-01): the pool declaration is the relay's to
// announce and withdraw. Deleting it withdraws the pool (no lease) and Pylon closes its tunnels;
// a declaration recreated at a higher generation is announced again and Pylon serves again.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn deleting_the_declaration_withdraws_the_pool_and_a_recreation_serves_again() {
    let fixture = Fixture::start("sg-pool-withdraw").await;
    let declaration = fixture.declaration("pool.json", pool_declaration(json!({"generation": 1})));
    let replica = Replica::start(
        &fixture,
        "replica-a",
        &declaration,
        ReplicaOptions::default(),
    )
    .await;
    let mut relay = PoolRelay::start(
        &fixture,
        "relay-a",
        POOL_A_SA,
        &declaration,
        &replica.engine.url(),
        at(&fixture),
        &[&replica],
    );
    fixture
        .wait_offered("replica-a offered", &["replica-a"])
        .await;

    std::fs::remove_file(&declaration).unwrap();
    fixture.wait_offered("the pool withdrawn", &[]).await;
    eventually("the pool left the view", || async {
        let members = fixture.metric("pool_members", &[("pool_id", POOL_A)]);
        if members == 0.0 && fixture.metric("pool_withdraw_tombstones", &[]) == 1.0 {
            Ok(())
        } else {
            Err(format!("{members} members"))
        }
    })
    .await;
    eventually("Pylon closed its tunnels", || async {
        if replica.connected() || replica.handle().is_declared() {
            Err(format!("{:?}", replica.handle().replica_statuses()))
        } else {
            Ok(())
        }
    })
    .await;

    fixture.declaration("pool.json", pool_declaration(json!({"generation": 2})));
    relay.wait_members(1).await;
    fixture
        .wait_offered("the recreated pool serves", &["replica-a"])
        .await;
    fixture.chat("recreated").await.assert_complete();
    relay.stop().await;
    fixture.shutdown().await;
}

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

/// A discovery configuration following `seed` with short list and reconnect timing; `token`
/// reads the list (a pool identity of any right).
fn follow(seed: &str, token: Option<TokenProvider>) -> DiscoveryConfig {
    let mut discovery = DiscoveryConfig::new(seed);
    discovery.token = token;
    discovery.trust = SeedTrust::Platform;
    discovery.heartbeat = LIST_HEARTBEAT;
    discovery.idle_timeout = LIST_HEARTBEAT * 3;
    discovery.open_timeout = Duration::from_secs(2);
    discovery.backoff = short_backoff();
    discovery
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

// D-DSC-02 (SRD DSC-02), D-DSC-03 (SRD PRL-05, RES-07), D-DSC-04 (SRD DSC-09, RES-03), D-PRL-09
// (SRD PRL-01): one environment seed. Pylon and its relay follow Stargate A's environment list
// (region a, which follows region b) with their own tokens; pool-link's tunnel sets dial every
// listed replica. A Stargate that starts in region b is added to the list and dialed by both,
// and the pool serves there too; once it shuts down it is listed as draining and both tunnels
// are drained, while A keeps serving.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_replica_list_from_one_seed_drives_pylon_and_relay_tunnels() {
    let issuer = TestIssuer::new();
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
    let replica = Replica::start(
        &fixture,
        "replica-a",
        &declaration,
        ReplicaOptions {
            configure: Box::new({
                let seed = seed.clone();
                move |config| {
                    config.replicas = StargateReplicas::Discovery(Box::new(follow(&seed, None)));
                }
            }),
            ..ReplicaOptions::default()
        },
    )
    .await;
    let relay_token =
        TokenProvider::File(fixture.token_file("relay-discovery.token", &relay_account(POOL_A_SA)));
    let mut relay = PoolRelay::start(
        &fixture,
        "relay-a",
        POOL_A_SA,
        &declaration,
        &replica.engine.url(),
        StargateTarget::Discovery(follow(&seed, Some(relay_token))),
        &[&replica],
    );

    // Region a only.
    replica.wait_ready().await;
    relay.wait_members(1).await;
    fixture
        .wait_offered("replica-a offered by A", &["replica-a"])
        .await;
    assert!(
        matches!(
            replica.handle().discovery_status(),
            Some(DiscoveryStatus::Live { version: 2 })
        ),
        "{:?}",
        replica.handle().discovery_status()
    );
    // D-SEC-03 (SRD PSA-02): the list was read with the pools' projected tokens.
    assert!(
        fixture.metric("watch_stargates_streams_total", &[("auth", "pool")]) >= 2.0,
        "the seed authenticated the proxy's and the relay's tokens"
    );
    fixture.chat("via-a-0").await.assert_complete();

    // A Stargate starts in region b: A lists it, and both Pylon and the relay dial it.
    let b_handle = region_b
        .runtime
        .start()
        .await
        .expect("region b's stargate should start");
    relay.wait_members(2).await;
    eventually("replica-a's two tunnels", || async {
        match running_tunnels(&replica) {
            2 => Ok(()),
            running => Err(format!("{running} running")),
        }
    })
    .await;
    wait_offered_by(&b_handle, "replica-a", true).await;
    let via_b = fixture.chat_at(region_b.http_addr, "via-b-0").await;
    via_b.assert_complete();
    assert_eq!(via_b.served_by.as_deref(), Some("replica-a"));

    // Region b's Stargate shuts down: it lists itself draining, and both tunnels to it drain.
    b_handle.begin_shutdown();
    eventually("region b's tunnel drained", || async {
        match running_tunnels(&replica) {
            1 => Ok(()),
            running => Err(format!("{running} running")),
        }
    })
    .await;
    relay.wait_members(1).await;
    assert!(b_handle.wait_for_shutdown(Duration::from_secs(10)).await);
    assert!(replica.handle().is_ready());
    for index in 0..3 {
        let result = fixture.chat(&format!("via-a-after-{index}")).await;
        result.assert_complete();
        assert_eq!(result.served_by.as_deref(), Some("replica-a"));
    }
    relay.stop().await;
    fixture.shutdown().await;
}

// ---------------------------------------------------------------------------
// D-SG-04: draining refusals are retried in the pool first
// ---------------------------------------------------------------------------

/// A pool proxy replica that is always draining: it answers every request stream with
/// pool-link's `draining` refusal, before any response byte. No relay lists it, so Stargate
/// routes to it with unknown load (decided 2026-12-10) once its pool is announced.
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

/// Starts the always-draining replica `name` of the pool of `service_account` (a serving tunnel
/// only, as every protocol 4 proxy).
fn start_draining_replica(
    fixture: &Fixture,
    name: &str,
    service_account: &str,
) -> (DrainingHandler, CancellationToken) {
    let token = fixture.token_file(&format!("{name}.token"), service_account);
    let mut config = TunnelClientConfig::new(name, TlsTrust::InsecureSkipVerify);
    config.token = Some(TokenProvider::File(token));
    let handler = DrainingHandler::default();
    let client = TunnelClient::new(config, handler.clone()).unwrap();
    let (tunnel, _status) = client.replica(fixture.seed()).unwrap();
    let shutdown = CancellationToken::new();
    tokio::spawn(tunnel.run(shutdown.clone()));
    (handler, shutdown)
}

// D-SG-04 (SRD ING-08, SEL-08), D-PXY-06 (SRD PXY-09): a `draining` refusal is retried on another
// replica of the same pool first, keeping the pool's cache; only when the pool has no other
// replica does the request move to another pool.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn draining_refusal_is_retried_on_a_sibling_then_on_another_pool() {
    let lb_dir = tempfile::tempdir().unwrap();
    let lb_config = lb_dir.path().join("lb.json");
    std::fs::write(&lb_config, r#"{"default": "round-robin"}"#).unwrap();
    let fixture = Fixture::start_with("sg-pool-draining-retry", |config| {
        config.lb_config_path = Some(lb_config.display().to_string());
    })
    .await;
    let declaration = fixture.declaration("pool.json", pool_declaration(json!({})));

    // Pool A: a draining replica and a serving Pylon replica, announced by pool A's relay.
    let (draining, stop_draining) = start_draining_replica(&fixture, "draining-a", POOL_A_SA);
    let mut serving = Replica::start(
        &fixture,
        "replica-a",
        &declaration,
        ReplicaOptions::default(),
    )
    .await;
    let mut relay_a = PoolRelay::start(
        &fixture,
        "relay-a",
        POOL_A_SA,
        &declaration,
        &serving.engine.url(),
        at(&fixture),
        &[&serving],
    );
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
    let mut relay_b = PoolRelay::start(
        &fixture,
        "relay-b",
        POOL_B_SA,
        &declaration,
        &other_pool.engine.url(),
        at(&fixture),
        &[&other_pool],
    );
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
    relay_a.stop().await;
    relay_b.stop().await;
    fixture.shutdown().await;
}

// ---------------------------------------------------------------------------
// Never-listed replicas: a refusal is retried elsewhere (refusals verification, case 7)
// ---------------------------------------------------------------------------

/// A Stargate that spreads requests round-robin (across replicas and pools), so a few requests
/// reach every candidate; the temporary directory holds its policy file for the test's life.
async fn round_robin_fixture(stargate_id: &str) -> (Fixture, tempfile::TempDir) {
    let lb_dir = tempfile::tempdir().unwrap();
    let lb_config = lb_dir.path().join("lb.json");
    std::fs::write(&lb_config, r#"{"default": "round-robin"}"#).unwrap();
    let fixture = Fixture::start_with(stargate_id, |config| {
        config.lb_config_path = Some(lb_config.display().to_string());
    })
    .await;
    (fixture, lb_dir)
}

/// Where the healthy replica that serves the request is, relative to the replica that refuses.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Healthy {
    /// A sibling replica of the refusing replica's pool, listed by the pool's relay.
    SamePool,
    /// The only replica of another pool, listed by that pool's relay.
    OtherPool,
}

/// A pool whose relay lists `listed` and checks `engine_url`; `Healthy::OtherPool` gives the
/// refusing replica's own pool a relay with an empty roster, so no relay has ever listed it.
struct Pools {
    relays: Vec<PoolRelay>,
}

impl Pools {
    /// Starts the relays of the two topologies and waits until Stargate offers `offered`.
    async fn start(
        fixture: &Fixture,
        declaration: &Path,
        healthy: Healthy,
        good: &Replica,
        offered: &[&str],
    ) -> Self {
        let relays = match healthy {
            Healthy::SamePool => vec![PoolRelay::start(
                fixture,
                "relay-a",
                POOL_A_SA,
                declaration,
                &good.engine.url(),
                at(fixture),
                &[good],
            )],
            Healthy::OtherPool => vec![
                // Pool A: its replica is never listed.
                PoolRelay::start(
                    fixture,
                    "relay-a",
                    POOL_A_SA,
                    declaration,
                    &good.engine.url(),
                    at(fixture),
                    &[],
                ),
                PoolRelay::start(
                    fixture,
                    "relay-b",
                    POOL_B_SA,
                    declaration,
                    &good.engine.url(),
                    at(fixture),
                    &[good],
                ),
            ],
        };
        fixture
            .wait_offered("the unlisted and the healthy replica", offered)
            .await;
        Self { relays }
    }

    async fn stop(&mut self) {
        for relay in &mut self.relays {
            relay.stop().await;
        }
    }
}

/// The unlisted replica's options for `engine` and `models`, in pool A.
fn unlisted(models: &[&str], engine: EngineKind) -> ReplicaOptions {
    ReplicaOptions {
        models: models.iter().map(|model| (*model).to_owned()).collect(),
        engine,
        ..ReplicaOptions::default()
    }
}

/// The healthy replica's options for `healthy`: pool A's sibling or pool B's only replica.
fn healthy_options(healthy: Healthy) -> ReplicaOptions {
    ReplicaOptions {
        service_account: match healthy {
            Healthy::SamePool => POOL_A_SA,
            Healthy::OtherPool => POOL_B_SA,
        },
        ..ReplicaOptions::default()
    }
}

/// Sends `count` requests; each must be a complete stream served by the healthy replica.
async fn every_request_is_served_by(
    fixture: &Fixture,
    prefix: &str,
    count: usize,
    served_by: &str,
) {
    for index in 0..count {
        let result = fixture.chat(&format!("{prefix}-{index}")).await;
        result.assert_complete();
        assert_eq!(result.served_by.as_deref(), Some(served_by), "{result:?}");
    }
}

/// D-PXY-03, D-SG-04, D-PRL-09: a Pylon replica whose tunnel is attached but that no relay lists
/// (routed with unknown load) refuses a request it cannot serve (`bad`), before any response
/// byte, and the caller still gets a complete stream from the healthy replica; each request is
/// retried at most once, and the refusing replica's engine is reached only when the refusal
/// comes from the engine itself (`engine_reached`).
async fn an_unlisted_replica_refuses_and_the_request_is_served_elsewhere(
    stargate_id: &str,
    bad: ReplicaOptions,
    healthy: Healthy,
    reason: &str,
    engine_reached: bool,
) {
    const REQUESTS: usize = 10;
    let (fixture, _lb) = round_robin_fixture(stargate_id).await;
    let declaration = fixture.declaration("pool.json", pool_declaration(json!({})));
    let refusing = Replica::start(&fixture, "unlisted-a", &declaration, bad).await;
    let good = Replica::start(
        &fixture,
        "replica-good",
        &declaration,
        healthy_options(healthy),
    )
    .await;
    let mut pools = Pools::start(
        &fixture,
        &declaration,
        healthy,
        &good,
        &["replica-good", "unlisted-a"],
    )
    .await;

    every_request_is_served_by(&fixture, "unlisted", REQUESTS, "replica-good").await;

    let retries = fixture.metric(
        "proxy_retries_total",
        &[("model", MODEL), ("reason", reason)],
    );
    assert!(
        retries >= 1.0,
        "round-robin reached the unlisted replica: {retries}"
    );
    assert!(
        retries <= REQUESTS as f64,
        "a request is refused at most once: {retries}"
    );
    assert_eq!(
        good.engine.hits(),
        REQUESTS,
        "every request reached the healthy engine exactly once"
    );
    if engine_reached {
        assert_eq!(
            refusing.engine.hits() as f64,
            retries,
            "the engine refused each request it saw once, and none was retried on it"
        );
    } else {
        assert_eq!(
            refusing.engine.hits(),
            0,
            "the refusal came before the engine"
        );
    }
    pools.stop().await;
    fixture.shutdown().await;
}

// D-PXY-03 (SRD PXY-04, OVL-03), D-SG-04 (SRD ING-08, SEL-08), D-PRL-09 (SRD PRL-04), refusals
// case 1 x case 7: an unlisted Pylon replica that does not serve the model (its runtime state
// never admitted it) refuses with `model_generation_unavailable` before its engine; Stargate
// tries the pool's other replica first, and another pool when the pool has no other replica.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_unlisted_pylon_without_the_model_is_retried_on_its_sibling() {
    an_unlisted_replica_refuses_and_the_request_is_served_elsewhere(
        "sg-refuse-model-sibling",
        unlisted(&[], EngineKind::Healthy),
        Healthy::SamePool,
        "model_generation_unavailable",
        false,
    )
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_unlisted_pylon_without_the_model_is_retried_on_another_pool() {
    an_unlisted_replica_refuses_and_the_request_is_served_elsewhere(
        "sg-refuse-model-pool",
        unlisted(&[], EngineKind::Healthy),
        Healthy::OtherPool,
        "model_generation_unavailable",
        false,
    )
    .await;
}

// Refusals case 2 x case 7: an unlisted Pylon whose engine refuses connections answers
// `local_connect_failure`, retryable on the pool path (it was not before this verification).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_unlisted_pylon_with_its_engine_down_is_retried_on_its_sibling() {
    an_unlisted_replica_refuses_and_the_request_is_served_elsewhere(
        "sg-refuse-down-sibling",
        unlisted(&[MODEL], EngineKind::Down),
        Healthy::SamePool,
        "local_connect_failure",
        false,
    )
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_unlisted_pylon_with_its_engine_down_is_retried_on_another_pool() {
    an_unlisted_replica_refuses_and_the_request_is_served_elsewhere(
        "sg-refuse-down-pool",
        unlisted(&[MODEL], EngineKind::Down),
        Healthy::OtherPool,
        "local_connect_failure",
        false,
    )
    .await;
}

// Refusals cases 2 and 3 x case 7: an unlisted Pylon whose engine is failing (503) or overloaded
// (529) relays it as a retryable refusal; 529 is about the pool, so the request goes to another
// pool, and 503 is about the replica, so it also has a sibling test below.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_unlisted_pylon_with_a_failing_engine_is_retried_on_another_pool() {
    an_unlisted_replica_refuses_and_the_request_is_served_elsewhere(
        "sg-refuse-503-pool",
        unlisted(&[MODEL], EngineKind::Failing(503)),
        Healthy::OtherPool,
        "upstream_unavailable",
        true,
    )
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_unlisted_pylon_with_an_overloaded_engine_is_retried_on_another_pool() {
    an_unlisted_replica_refuses_and_the_request_is_served_elsewhere(
        "sg-refuse-529-pool",
        unlisted(&[MODEL], EngineKind::Failing(529)),
        Healthy::OtherPool,
        "upstream_overloaded",
        true,
    )
    .await;
}

// Refusals cases 2 and 3 x case 7, gap 1 closed: `upstream_unavailable` is replica-level, so an
// unlisted Pylon whose engine is failing (503) is retried on its healthy sibling of the same pool;
// before, the caller got the failing engine's own 503 for each request that reached it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_unlisted_pylon_with_a_failing_engine_is_retried_on_its_sibling() {
    an_unlisted_replica_refuses_and_the_request_is_served_elsewhere(
        "sg-refuse-503-sibling",
        unlisted(&[MODEL], EngineKind::Failing(503)),
        Healthy::SamePool,
        "upstream_unavailable",
        true,
    )
    .await;
}

/// D-PXY-06, D-PXY-03, D-SG-04, D-PRL-09 (refusals case 4 x case 7): a Pylon replica no relay
/// lists gets SIGTERM, so nothing told Stargate it is draining (the draining report goes to the
/// feed, which no relay reads). Its tunnels drain meanwhile, held open by requests in flight, and
/// answer each new request with the retryable `draining` refusal before any byte. The in-flight
/// streams complete, and every new request is a complete stream from the healthy replica.
async fn an_unlisted_pylon_that_drains_refuses_new_requests_and_they_are_retried(
    stargate_id: &str,
    healthy: Healthy,
) {
    let (fixture, _lb) = round_robin_fixture(stargate_id).await;
    let fixture = Arc::new(fixture);
    let declaration = fixture.declaration("pool.json", pool_declaration(json!({})));
    // Streams of about 2 s keep the draining replica's tunnels open.
    let mut leaving = Replica::start(
        &fixture,
        "unlisted-a",
        &declaration,
        ReplicaOptions {
            token_delay: Duration::from_millis(400),
            ..ReplicaOptions::default()
        },
    )
    .await;
    let good = Replica::start(
        &fixture,
        "replica-good",
        &declaration,
        healthy_options(healthy),
    )
    .await;
    let mut pools = Pools::start(
        &fixture,
        &declaration,
        healthy,
        &good,
        &["replica-good", "unlisted-a"],
    )
    .await;

    // In-flight requests, some of them on the replica that will drain.
    let in_flight: Vec<_> = (0..6)
        .map(|index| {
            let fixture = fixture.clone();
            tokio::spawn(async move { fixture.chat(&format!("in-flight-{index}")).await })
        })
        .collect();
    let on_leaving = leaving.engine.state.in_flight.clone();
    eventually("requests in flight on the replica that drains", || async {
        if on_leaving.load(Ordering::SeqCst) > 0 {
            Ok(())
        } else {
            Err("none yet".to_owned())
        }
    })
    .await;
    let good_hits_before = good.engine.hits();

    let shutdown = tokio::spawn(async move {
        let summary = leaving.shutdown().await;
        (leaving, summary)
    });
    // The drain starts at once (no relay connection to wait for); give it a moment.
    tokio::time::sleep(Duration::from_millis(200)).await;
    let mut sent = 0;
    while fixture.metric(
        "proxy_retries_total",
        &[("model", MODEL), ("reason", "draining")],
    ) < 1.0
    {
        assert!(sent < 12, "no request reached the draining replica");
        let result = fixture.chat(&format!("during-drain-{sent}")).await;
        result.assert_complete();
        assert_eq!(
            result.served_by.as_deref(),
            Some("replica-good"),
            "{result:?}"
        );
        sent += 1;
    }
    let refused = fixture.metric(
        "proxy_retries_total",
        &[("model", MODEL), ("reason", "draining")],
    );
    assert!(
        refused <= sent as f64,
        "{refused} refusals for {sent} requests"
    );
    assert_eq!(
        good.engine.hits() - good_hits_before,
        sent,
        "each request reached the healthy engine exactly once"
    );

    // The streams that started before the drain finish.
    for request in in_flight {
        request.await.unwrap().assert_complete();
    }
    let (leaving, summary) = shutdown.await.unwrap();
    let summary = summary.expect("a drain summary");
    assert_eq!(summary.cut_off, 0, "{summary:?}");
    assert_eq!(leaving.engine.in_flight(), 0);
    pools.stop().await;
    drop((leaving, good));
    if let Ok(fixture) = Arc::try_unwrap(fixture) {
        fixture.shutdown().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_unlisted_draining_pylon_is_retried_on_its_sibling() {
    an_unlisted_pylon_that_drains_refuses_new_requests_and_they_are_retried(
        "sg-refuse-drain-sibling",
        Healthy::SamePool,
    )
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_unlisted_draining_pylon_is_retried_on_another_pool() {
    an_unlisted_pylon_that_drains_refuses_new_requests_and_they_are_retried(
        "sg-refuse-drain-pool",
        Healthy::OtherPool,
    )
    .await;
}

// ---------------------------------------------------------------------------
// Every refusal either proxy sends, from an unlisted replica
// ---------------------------------------------------------------------------

/// A pool proxy replica that answers every request stream with one pool-link refusal, set by the
/// test, before any response byte: what Pylon or the Dynamo frontend sends for each reason
/// (`dynamo_pool_link::refusal::Refusal`, the builder both use), without their engines.
#[derive(Clone)]
struct RefusingHandler {
    refusal: Arc<parking_lot::Mutex<Refusal>>,
    refused: Arc<AtomicUsize>,
}

impl TunnelHandler for RefusingHandler {
    fn handle(
        &self,
        request: TunnelRequest,
        response: &mut TunnelResponse,
    ) -> impl Future<Output = Result<(), HandlerError>> + Send {
        let refusal = *self.refusal.lock();
        let refused = self.refused.clone();
        async move {
            refused.fetch_add(1, Ordering::SeqCst);
            let refusal = refusal.response(request.head.request_id(), Some(MODEL));
            response.send_head(refusal.status, refusal.headers).await?;
            response.send_body(refusal.body.into()).await?;
            Ok(())
        }
    }
}

/// Starts the refusing replica `name` of the pool of `service_account` (a serving tunnel only).
fn start_refusing_replica(
    fixture: &Fixture,
    name: &str,
    service_account: &str,
    refusal: Refusal,
) -> (RefusingHandler, CancellationToken) {
    let token = fixture.token_file(&format!("{name}.token"), service_account);
    let mut config = TunnelClientConfig::new(name, TlsTrust::InsecureSkipVerify);
    config.token = Some(TokenProvider::File(token));
    let handler = RefusingHandler {
        refusal: Arc::new(parking_lot::Mutex::new(refusal)),
        refused: Arc::default(),
    };
    let client = TunnelClient::new(config, handler.clone()).unwrap();
    let (tunnel, _status) = client.replica(fixture.seed()).unwrap();
    let shutdown = CancellationToken::new();
    tokio::spawn(tunnel.run(shutdown.clone()));
    (handler, shutdown)
}

/// Every refusal reason with the statuses the two proxies send it with: Pylon relays its engine's
/// status or sends its own, the Dynamo frontend keeps its own (529, 429, 503, 404).
fn refusals_of_both_proxies() -> Vec<Refusal> {
    use StatusCode as S;
    vec![
        Refusal::new(S::SERVICE_UNAVAILABLE, RetryReason::LocalConnectFailure),
        Refusal::new(
            S::SERVICE_UNAVAILABLE,
            RetryReason::ModelGenerationUnavailable,
        ),
        Refusal::new(S::TOO_MANY_REQUESTS, RetryReason::QueueEstimateMismatch)
            .with_retry_after_ms(Some(125)),
        Refusal::new(S::TOO_MANY_REQUESTS, RetryReason::UpstreamAdmissionRejected),
        Refusal::new(
            S::SERVICE_UNAVAILABLE,
            RetryReason::ChatUsageRewriteSaturated,
        ),
        Refusal::new(
            StatusCode::from_u16(529).unwrap(),
            RetryReason::UpstreamOverloaded,
        )
        .with_retry_after_ms(Some(1000)),
        Refusal::new(S::SERVICE_UNAVAILABLE, RetryReason::UpstreamUnavailable)
            .with_retry_after_ms(Some(1000)),
        Refusal::new(S::NOT_FOUND, RetryReason::UpstreamModelUnregistered),
        Refusal::new(S::TOO_MANY_REQUESTS, RetryReason::QueueDeadline)
            .with_retry_after_ms(Some(1000)),
        Refusal::new(S::GATEWAY_TIMEOUT, RetryReason::QueueDeadline),
        Refusal::new(S::SERVICE_UNAVAILABLE, RetryReason::Draining).with_retry_after_ms(Some(1000)),
    ]
}

// D-PXY-03 (SRD PXY-04, OVL-03), D-API-10 (SRD ING-06, PXY-04, BKD-08), D-SG-04 (SRD ING-08,
// SEL-08), D-PRL-09 (SRD PRL-04), refusals case 7 for every reason: an unlisted replica (no relay
// has ever listed its pool's replicas: the pool's relay has an empty roster) refuses with each
// reason either proxy can send, with the status that proxy uses, before any byte; Stargate
// retries on the healthy pool, whatever the status (529, 429, 404, 504 included, which today's
// status-based retry would not), and the caller gets a complete stream from it, never the
// refusal. The scope (`evict` for the unregistered model) changes nothing: Stargate does not
// read it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn every_refusal_of_an_unlisted_replica_is_retried_on_another_pool() {
    const PER_REASON: usize = 6;
    let (fixture, _lb) = round_robin_fixture("sg-refuse-every-pool").await;
    let declaration = fixture.declaration("pool.json", pool_declaration(json!({})));
    let refusals = refusals_of_both_proxies();
    let (refusing, stop_refusing) =
        start_refusing_replica(&fixture, "unlisted-a", POOL_A_SA, refusals[0]);
    let good = Replica::start(
        &fixture,
        "replica-b",
        &declaration,
        healthy_options(Healthy::OtherPool),
    )
    .await;
    let mut pools = Pools::start(
        &fixture,
        &declaration,
        Healthy::OtherPool,
        &good,
        &["replica-b", "unlisted-a"],
    )
    .await;
    for refusal in refusals {
        let reason = refusal.reason.as_str();
        let label = format!("{reason} {}", refusal.status);
        *refusing.refusal.lock() = refusal;
        let refused_before = refusing.refused.load(Ordering::SeqCst);
        let retries_before = fixture.metric(
            "proxy_retries_total",
            &[("model", MODEL), ("reason", reason)],
        );
        let hits_before = good.engine.hits();
        every_request_is_served_by(&fixture, &label.replace(' ', "-"), PER_REASON, "replica-b")
            .await;
        let refused = refusing.refused.load(Ordering::SeqCst) - refused_before;
        let retries = fixture.metric(
            "proxy_retries_total",
            &[("model", MODEL), ("reason", reason)],
        ) - retries_before;
        assert!(
            refused >= 1,
            "{label}: round-robin reached the unlisted replica"
        );
        assert_eq!(
            retries, refused as f64,
            "{label}: each refusal retried once"
        );
        assert_eq!(good.engine.hits() - hits_before, PER_REASON, "{label}");
    }
    stop_refusing.cancel();
    pools.stop().await;
    fixture.shutdown().await;
}

// D-SG-04 (SRD ING-08, SEL-08), D-SG-14 (SRD SEL-09), D-PXY-03 (SRD PXY-04, OVL-03), D-PRL-09
// (SRD PRL-04): a pool whose replicas ALL refuse (three unlisted replicas, none admits the model
// yet or none can reach its engine, or all are draining) must not spend the request's attempt
// bound: a replica-level refusal is retried on one sibling of the pool, and when that refuses
// too the pool is excluded and the healthy other pool serves the request. Every request is served,
// with at most two refusals, each from a different replica.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_pool_whose_replicas_all_refuse_does_not_starve_a_healthy_pool() {
    const PER_REASON: usize = 10;
    let (fixture, _lb) = round_robin_fixture("sg-refuse-all-replicas").await;
    let declaration = fixture.declaration("pool.json", pool_declaration(json!({})));
    let initial = Refusal::new(
        StatusCode::SERVICE_UNAVAILABLE,
        RetryReason::ModelGenerationUnavailable,
    );
    let refusing: Vec<_> = (0..3)
        .map(|index| {
            start_refusing_replica(&fixture, &format!("unlisted-a{index}"), POOL_A_SA, initial)
        })
        .collect();
    let good = Replica::start(
        &fixture,
        "replica-b",
        &declaration,
        healthy_options(Healthy::OtherPool),
    )
    .await;
    let mut pools = Pools::start(
        &fixture,
        &declaration,
        Healthy::OtherPool,
        &good,
        &["replica-b", "unlisted-a0", "unlisted-a1", "unlisted-a2"],
    )
    .await;
    for refusal in [
        Refusal::new(
            StatusCode::SERVICE_UNAVAILABLE,
            RetryReason::ModelGenerationUnavailable,
        ),
        Refusal::new(
            StatusCode::SERVICE_UNAVAILABLE,
            RetryReason::LocalConnectFailure,
        ),
        Refusal::new(StatusCode::SERVICE_UNAVAILABLE, RetryReason::Draining),
        Refusal::new(
            StatusCode::TOO_MANY_REQUESTS,
            RetryReason::QueueEstimateMismatch,
        ),
    ] {
        let reason = refusal.reason.as_str();
        for (handler, _) in &refusing {
            *handler.refusal.lock() = refusal;
        }
        let hits_before = good.engine.hits();
        every_request_is_served_by(&fixture, reason, PER_REASON, "replica-b").await;
        assert_eq!(good.engine.hits() - hits_before, PER_REASON, "{reason}");
    }
    for (_, stop) in &refusing {
        stop.cancel();
    }
    pools.stop().await;
    fixture.shutdown().await;
}

// ---------------------------------------------------------------------------
// D-SG-15: a replica that refused is not offered again for a window
// ---------------------------------------------------------------------------

/// A round-robin Stargate whose refusal penalty is `penalty` (capped at `max`), as the
/// production default is 5 s and 30 s.
async fn penalising_fixture(
    stargate_id: &str,
    penalty: Duration,
    max: Duration,
) -> (Fixture, tempfile::TempDir) {
    let lb_dir = tempfile::tempdir().unwrap();
    let lb_config = lb_dir.path().join("lb.json");
    std::fs::write(&lb_config, r#"{"default": "round-robin"}"#).unwrap();
    let fixture = Fixture::start_with(stargate_id, |config| {
        config.lb_config_path = Some(lb_config.display().to_string());
        config.proxy_transport.retry.refusal_penalty = penalty;
        config.proxy_transport.retry.refusal_penalty_max = max;
    })
    .await;
    (fixture, lb_dir)
}

impl Fixture {
    /// `/debug/state` `penalised_replicas`.
    async fn penalised_replicas(&self) -> Vec<serde_json::Value> {
        let debug_addr = self.handle.debug_addr().expect("operator listener");
        let state: serde_json::Value = self
            .client
            .get(format!("http://{debug_addr}/debug/state"))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        state["penalised_replicas"]
            .as_array()
            .cloned()
            .unwrap_or_default()
    }
}

// D-SG-15 (SRD SEL-11), D-PRL-09 (SRD PRL-04), refusals case 7 and gap 4: a never-listed Pylon
// replica whose engine answers 503 is refused once; the penalty keeps it out of the next
// requests for its window (model-specific, `upstream_unavailable`), so the pool's healthy
// sibling takes them with no wasted attempt; it is metered and shown in `/debug/state`; when the
// window ends the replica is offered again (and refuses again).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_refusing_replica_is_not_offered_again_within_its_window() {
    let window = Duration::from_millis(1500);
    let (fixture, _lb) =
        penalising_fixture("sg-penalty-window", window, Duration::from_secs(30)).await;
    let declaration = fixture.declaration("pool.json", pool_declaration(json!({})));
    let refusing = Replica::start(
        &fixture,
        "unlisted-a",
        &declaration,
        unlisted(&[MODEL], EngineKind::Failing(503)),
    )
    .await;
    let good = Replica::start(
        &fixture,
        "replica-good",
        &declaration,
        healthy_options(Healthy::SamePool),
    )
    .await;
    let mut pools = Pools::start(
        &fixture,
        &declaration,
        Healthy::SamePool,
        &good,
        &["replica-good", "unlisted-a"],
    )
    .await;

    // Round-robin reaches the unlisted replica within the first two requests; then it is out.
    every_request_is_served_by(&fixture, "window", 12, "replica-good").await;
    assert_eq!(refusing.engine.hits(), 1, "refused once, then not offered");
    let penalties = fixture.metric(
        "proxy_replica_penalties_total",
        &[("model", MODEL), ("reason", "upstream_unavailable")],
    );
    assert_eq!(penalties, 1.0);
    assert_eq!(
        fixture.metric(
            "proxy_retries_total",
            &[("model", MODEL), ("reason", "upstream_unavailable")]
        ),
        1.0
    );
    assert_eq!(fixture.metric("proxy_penalised_replicas", &[]), 1.0);
    let shown = fixture.penalised_replicas().await;
    assert_eq!(shown.len(), 1, "{shown:?}");
    assert_eq!(shown[0]["inference_server_id"], "unlisted-a");
    assert_eq!(shown[0]["model"], MODEL);
    assert_eq!(shown[0]["reason"], "upstream_unavailable");
    assert!(shown[0]["remaining_ms"].as_u64().unwrap() <= 1500);

    // The window ends: offered again, refused again, penalised again.
    tokio::time::sleep(window + Duration::from_millis(300)).await;
    assert!(fixture.penalised_replicas().await.is_empty());
    assert_eq!(fixture.metric("proxy_penalised_replicas", &[]), 0.0);
    every_request_is_served_by(&fixture, "after-window", 6, "replica-good").await;
    assert_eq!(refusing.engine.hits(), 2);
    pools.stop().await;
    fixture.shutdown().await;
}

// D-SG-15 (SRD SEL-11), gap 4: a pool whose only replica is unlisted and cannot reach its engine
// is refused once (replica-wide `local_connect_failure`), and the pool is then left out while a
// healthy other pool exists, so later requests do not even try it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_pool_whose_replicas_all_refused_is_left_out_while_another_pool_serves() {
    let (fixture, _lb) = penalising_fixture(
        "sg-penalty-pool",
        Duration::from_secs(30),
        Duration::from_secs(30),
    )
    .await;
    let declaration = fixture.declaration("pool.json", pool_declaration(json!({})));
    let refusing = Replica::start(
        &fixture,
        "unlisted-a",
        &declaration,
        unlisted(&[MODEL], EngineKind::Down),
    )
    .await;
    let good = Replica::start(
        &fixture,
        "replica-b",
        &declaration,
        healthy_options(Healthy::OtherPool),
    )
    .await;
    let mut pools = Pools::start(
        &fixture,
        &declaration,
        Healthy::OtherPool,
        &good,
        &["replica-b", "unlisted-a"],
    )
    .await;
    every_request_is_served_by(&fixture, "pool", 12, "replica-b").await;
    assert_eq!(
        fixture.metric(
            "proxy_retries_total",
            &[("model", MODEL), ("reason", "local_connect_failure")]
        ),
        1.0,
        "the unlisted pool was tried once"
    );
    let shown = fixture.penalised_replicas().await;
    assert_eq!(shown.len(), 1, "{shown:?}");
    assert!(shown[0]["model"].is_null(), "replica-wide: every model");
    drop(refusing);
    pools.stop().await;
    fixture.shutdown().await;
}

// D-SG-15 (SRD SEL-11), gap 4: the penalty never refuses a request by itself. The only replica of
// the only pool refuses and is penalised; the next requests still go to it (its engine answers
// each time) instead of being turned away by Stargate.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_last_replica_of_the_only_pool_is_still_used_while_penalised() {
    let (fixture, _lb) = penalising_fixture(
        "sg-penalty-last",
        Duration::from_secs(30),
        Duration::from_secs(30),
    )
    .await;
    let declaration = fixture.declaration("pool.json", pool_declaration(json!({})));
    let only = Replica::start(
        &fixture,
        "unlisted-a",
        &declaration,
        unlisted(&[MODEL], EngineKind::Failing(503)),
    )
    .await;
    let mut relay = PoolRelay::start(
        &fixture,
        "relay-a",
        POOL_A_SA,
        &declaration,
        &only.engine.url(),
        at(&fixture),
        &[],
    );
    fixture
        .wait_offered("the only replica", &["unlisted-a"])
        .await;
    for index in 0..4 {
        let result = fixture.chat(&format!("last-{index}")).await;
        assert_eq!(result.status, 503, "the engine's own answer: {result:?}");
        assert!(result.body.contains("engine unavailable"), "{result:?}");
    }
    assert_eq!(
        only.engine.hits(),
        4,
        "every request still reached the replica"
    );
    assert_eq!(fixture.penalised_replicas().await.len(), 1);
    relay.stop().await;
    fixture.shutdown().await;
}

// D-SG-15 (SRD SEL-11), gap 4, the listed case: a replica the relay lists (its feed reports it
// active) whose engine then answers 503 is penalised like an unlisted one: one refusal, then the
// sibling takes the requests for the window.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_listed_replica_that_refuses_is_penalised_too() {
    let (fixture, _lb) = penalising_fixture(
        "sg-penalty-listed",
        Duration::from_secs(30),
        Duration::from_secs(30),
    )
    .await;
    let declaration = fixture.declaration("pool.json", pool_declaration(json!({})));
    let failing = Replica::start(
        &fixture,
        "replica-failing",
        &declaration,
        unlisted(&[MODEL], EngineKind::Failing(503)),
    )
    .await;
    let good = Replica::start(
        &fixture,
        "replica-good",
        &declaration,
        healthy_options(Healthy::SamePool),
    )
    .await;
    let mut relay = PoolRelay::start(
        &fixture,
        "relay-a",
        POOL_A_SA,
        &declaration,
        &good.engine.url(),
        at(&fixture),
        &[&failing, &good],
    );
    fixture
        .wait_offered("both listed", &["replica-failing", "replica-good"])
        .await;
    every_request_is_served_by(&fixture, "listed", 12, "replica-good").await;
    assert_eq!(failing.engine.hits(), 1);
    assert_eq!(fixture.penalised_replicas().await.len(), 1);
    relay.stop().await;
    fixture.shutdown().await;
}

// D-PXY-05 (SRD PXY-08, MDL-02), D-PXY-03 (SRD PXY-04, OVL-03), gap 5, case 1 x case 7: a
// never-listed Pylon that reports the model inactive (its status is inactive, as when its canary
// failed) refuses with `model_generation_unavailable` before its engine; the sibling serves.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_unlisted_pylon_that_reports_the_model_inactive_is_retried_on_its_sibling() {
    let (fixture, _lb) = round_robin_fixture("sg-refuse-inactive").await;
    let declaration = fixture.declaration("pool.json", pool_declaration(json!({})));
    let inactive = Replica::start(
        &fixture,
        "unlisted-a",
        &declaration,
        unlisted(&[MODEL], EngineKind::Healthy),
    )
    .await;
    inactive
        .runtime_state
        .set_status(InferenceServerStatus::Inactive);
    let good = Replica::start(
        &fixture,
        "replica-good",
        &declaration,
        healthy_options(Healthy::SamePool),
    )
    .await;
    let mut pools = Pools::start(
        &fixture,
        &declaration,
        Healthy::SamePool,
        &good,
        &["replica-good", "unlisted-a"],
    )
    .await;
    every_request_is_served_by(&fixture, "inactive", 10, "replica-good").await;
    assert!(
        fixture.metric(
            "proxy_retries_total",
            &[("model", MODEL), ("reason", "model_generation_unavailable")]
        ) >= 1.0
    );
    assert_eq!(inactive.engine.hits(), 0, "the engine was never contacted");
    pools.stop().await;
    fixture.shutdown().await;
}

// D-PXY-03 (SRD PXY-04, OVL-03), gap 5, case 1 x case 7: an engine that answers 404 for a model
// it does not list is the model not being served here: a retryable refusal, retried on the
// sibling (the engine saw the request once).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_unlisted_pylon_whose_engine_lacks_the_model_is_retried_on_its_sibling() {
    an_unlisted_replica_refuses_and_the_request_is_served_elsewhere(
        "sg-refuse-404-sibling",
        unlisted(&[MODEL], EngineKind::ModelNotServed),
        Healthy::SamePool,
        "model_generation_unavailable",
        true,
    )
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_unlisted_pylon_whose_engine_lacks_the_model_is_retried_on_another_pool() {
    an_unlisted_replica_refuses_and_the_request_is_served_elsewhere(
        "sg-refuse-404-pool",
        unlisted(&[MODEL], EngineKind::ModelNotServed),
        Healthy::OtherPool,
        "model_generation_unavailable",
        true,
    )
    .await;
}

// D-PXY-03 (SRD PXY-04, OVL-03), gap 5: a 404 for a model the engine lists is the request's own
// answer: relayed to the caller, not retried (the only replica of the pool, so nothing else
// could serve it either way, and no retry is counted).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_request_level_404_on_a_served_model_is_not_a_refusal() {
    let (fixture, _lb) = round_robin_fixture("sg-404-served").await;
    let declaration = fixture.declaration("pool.json", pool_declaration(json!({})));
    let only = Replica::start(
        &fixture,
        "unlisted-a",
        &declaration,
        unlisted(&[MODEL], EngineKind::RequestNotFound),
    )
    .await;
    let mut relay = PoolRelay::start(
        &fixture,
        "relay-a",
        POOL_A_SA,
        &declaration,
        &only.engine.url(),
        at(&fixture),
        &[],
    );
    fixture
        .wait_offered("the only replica", &["unlisted-a"])
        .await;
    for index in 0..3 {
        let result = fixture.chat(&format!("served-404-{index}")).await;
        assert_eq!(result.status, 404, "{result:?}");
        assert!(result.body.contains("engine unavailable"), "{result:?}");
    }
    assert_eq!(only.engine.hits(), 3);
    assert_eq!(
        fixture.metric("proxy_retries_total", &[("model", MODEL)]),
        0.0,
        "nothing was retried"
    );
    relay.stop().await;
    fixture.shutdown().await;
}

// D-SG-15 (SRD SEL-11), gap 4, the production default: with Stargate's own defaults (5 s window,
// 30 s cap; the suites turn the penalty off otherwise), a never-listed Pylon whose engine answers
// 503 refuses once, the request is served by the sibling, and the replica is skipped for the
// next requests (its engine is hit once) and shown with at most the 5 s window left.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_default_penalty_skips_a_replica_after_a_refusal() {
    let default = stargate::proxy::ProxyRetryConfig::default();
    assert_eq!(default.refusal_penalty, Duration::from_secs(5));
    assert_eq!(default.refusal_penalty_max, Duration::from_secs(30));
    let lb_dir = tempfile::tempdir().unwrap();
    let lb_config = lb_dir.path().join("lb.json");
    std::fs::write(&lb_config, r#"{"default": "round-robin"}"#).unwrap();
    let fixture = Fixture::start_with("sg-penalty-default", |config| {
        config.lb_config_path = Some(lb_config.display().to_string());
        // Not the suites' disabled penalty: Stargate's production configuration.
        config.proxy_transport.retry = stargate::proxy::ProxyRetryConfig::default();
    })
    .await;
    let declaration = fixture.declaration("pool.json", pool_declaration(json!({})));
    let refusing = Replica::start(
        &fixture,
        "unlisted-a",
        &declaration,
        unlisted(&[MODEL], EngineKind::Failing(503)),
    )
    .await;
    let good = Replica::start(
        &fixture,
        "replica-good",
        &declaration,
        healthy_options(Healthy::SamePool),
    )
    .await;
    let mut pools = Pools::start(
        &fixture,
        &declaration,
        Healthy::SamePool,
        &good,
        &["replica-good", "unlisted-a"],
    )
    .await;
    every_request_is_served_by(&fixture, "default", 12, "replica-good").await;
    assert_eq!(refusing.engine.hits(), 1, "refused once, then skipped");
    let shown = fixture.penalised_replicas().await;
    assert_eq!(shown.len(), 1, "{shown:?}");
    assert!(shown[0]["remaining_ms"].as_u64().unwrap() <= 5000);
    pools.stop().await;
    fixture.shutdown().await;
}
