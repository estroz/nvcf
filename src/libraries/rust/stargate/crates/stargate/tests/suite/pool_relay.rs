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

//! Real Stargate against pool-link's separate pool relay and its pool proxies (wire protocol 4).
//!
//! Stargate runs with projected-token pool authentication (a test issuer registry with a pinned
//! JWKS, real ES256 JWTs, the production `PoolAuthenticator`) and the real reverse listener. The
//! pool's relay replicas are pool-link's `relay::Relay` on a `client::TunnelClient` (control
//! stream only, `relay::NoRequests`), reading each proxy replica's accounting over pool-link's
//! feed (`feed::FeedClient` against each proxy's `feed::FeedServer`, QUIC and TLS with a test
//! certificate). The proxies are pool-link `client::TunnelClient`s with a small handler; their
//! tunnels carry requests only. The registry maps the relay's service account to the pool with
//! `publishes_for`.
//!
//! Covers (L2 SDD; SRD in parentheses):
//!
//! - D-PRL-09 (PRL-01, PRL-03, PRL-04, PSA-10), D-API-05 (PRL-01, PRL-03), D-PRL-03 (PRL-03),
//!   Q-12: a pool joins through its relay (the proxies' tunnels are accepted but not routed
//!   before the announcement), the relay's full state follows its `joined` ack, and requests go
//!   to the proxies over their own tunnels with the load the proxies' feeds report.
//! - D-PRL-04 (PRL-04): two relay replicas report the same proxies; nothing is counted twice.
//! - D-PRL-09 (PRL-04), D-PXY-15 (PXY-07): a proxy that leaves the relay's roster takes no new
//!   requests while its tunnel stays open.
//! - D-PRL-09, D-SG-08 (DSC-06, DSC-07), D-SG-22 (RES-03): a relay outage keeps the pool a
//!   member through its proxies' tunnels, and it keeps serving.
//! - D-SEC-05 (PSA-08, PSA-10): an identity without a `publishes_for` mapping is refused as a
//!   relay with a permanent `not_authorized` refusal.
//! - D-SG-21 (RES-08, DSC-03, SVC-03): Stargate's shutdown closes the proxies' tunnels with the
//!   GoAway code, which pool-link's tunnel reads as go-away (it does not redial); also through
//!   the regional router (`stargate-k8s-router`'s Raw QUIC listener), which terminates the
//!   tunnels' QUIC connections and copies Stargate's close code onto them.
//! - D-SG-23 (MDL-07, DSC-11, UC-3): a drain entry reaches the relay's control stream and
//!   placement; the proxies need no drain frame.
//! - D-PXY-03, D-API-03, D-SG-04, D-PRL-09 (PXY-04, OVL-03, ING-06, ING-08, SEL-08, PRL-04):
//!   refusals of a proxy replica no relay lists, for every reason either proxy sends, in a
//!   single pool with a healthy listed sibling (see `docs/l2-verify/refusals.md`).
//!
//! Run: `cargo test --locked -p stargate --test stargate_integration -- pool_relay`.

use std::collections::BTreeMap;
use std::future::Future;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair};
use bytes::Bytes;
use dynamo_pool_link::auth::TokenProvider;
use dynamo_pool_link::client::{
    BackoffConfig, ConnectedStargates, ConnectionEnd, HandlerError, ReplicaEnd, ReplicaStatus,
    ReplicaTarget, TlsTrust, TunnelClient, TunnelClientConfig, TunnelHandler, TunnelRequest,
    TunnelResponse, is_go_away_close,
};
use dynamo_pool_link::control::{PoolDeclaration, refusal_code};
use dynamo_pool_link::feed::{
    FeedClient, FeedClientConfig, FeedServer, FeedServerConfig, FeedServerTls, LoadSource,
    ProxyEndpoint, ServiceAccountName, StaticTokenValidator,
};
use dynamo_pool_link::names::BackendKind;
use dynamo_pool_link::refusal::{Refusal, RetryReason};
use dynamo_pool_link::relay::{
    InMemoryPoolState, InMemoryRoster, MemberState, ModelReadiness, NoRequests, Relay, RelayTiming,
};
use dynamo_pool_link::state::{Admission, ModelStats, ModelStatus, PoolShare};
use serde_json::json;
use stargate::auth::PoolAuthenticator;
use stargate::auth::issuer_registry::IssuerRegistry;
use stargate::auth::jwks::{HttpJwksFetcher, JwksCache, system_clock};
use stargate::auth::refusal::AuthRefusalMetrics;
use stargate::auth::{ProjectedTokenAuthenticator, TokenVerifier};
use stargate::drains::{DrainConfig, DrainFeed, DrainSourceConfig, DrainSourceKind};
use stargate::proxy::{PoolControlConfig, ReverseTunnelLiveness};
use stargate::routing::{RoutedClusterSnapshot, RoutingTargetKey};
use stargate::runtime::StargateHandle;
use stargate_k8s_router::endpoints::{PodTarget, TargetSnapshot};
use stargate_k8s_router::metrics::RouterMetrics;
use stargate_k8s_router::quic::{QuicRouterConfig, serve_quic_router};
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;
use tokio_util::task::TaskTracker;

use crate::common::{
    bind_ephemeral_udp, init_crypto, make_stargate_runtime_with_reverse_configured, wait_until,
};

const MODEL: &str = "relay-model";
const ISSUER: &str = "https://issuer.c1.l2.test";
const NAMESPACE: &str = "team-a";
/// The pool's proxies' service account: pool ID `c1/team-a/pool-a`.
const PROXY_SA: &str = "pool-a";
/// The pool relay's service account, `publishes_for: pool-a`.
const RELAY_SA: &str = "pool-a-relay";
/// An identity of the same namespace with `serve` and `publish` and no mapping (a registry entry
/// written before protocol 4).
const UNMAPPED_SA: &str = "pool-u";
const POOL_A: &str = "c1/team-a/pool-a";
/// The name on the proxies' feed certificate (their Service's DNS name).
const FEED_SERVER_NAME: &str = "pool-a-proxy.team-a.svc";
const FEED_TOKEN: &str = "feed-token";
const WAIT: Duration = Duration::from_secs(15);
const POLL: Duration = Duration::from_millis(50);
const TOKEN_LIFETIME: Duration = Duration::from_secs(3600);

// ---------------------------------------------------------------------------
// Test issuer: a pinned ES256 key and an issuer registry with a relay identity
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

/// The issuer of the test cluster `c1`: mints projected tokens and writes the registry.
struct TestIssuer {
    key: EcdsaKeyPair,
    dir: tempfile::TempDir,
}

impl TestIssuer {
    fn new() -> Self {
        let key = EcdsaKeyPair::generate(&ECDSA_P256_SHA256_FIXED_SIGNING).unwrap();
        let point = key.public_key().as_ref().to_vec();
        let jwks = json!({"keys": [{
            "kty": "EC", "crv": "P-256", "kid": "c1-key", "use": "sig", "alg": "ES256",
            "x": b64url(&point[1..33]), "y": b64url(&point[33..65]),
        }]});
        // D-SEC-05 (SRD PSA-08, PSA-10), D-PRL-09 (SRD PSA-10): the entries an operator writes
        // for a pool on protocol 4: the proxies' account with `serve`, the relay's with
        // `publish` and `publishes_for`.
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
          - service_account: {PROXY_SA}
            rights: [serve]
          - service_account: {RELAY_SA}
            rights: [publish]
            publishes_for: {PROXY_SA}
          - service_account: {UNMAPPED_SA}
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

    /// A projected token for `service_account`, valid for an hour.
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

    /// The production pool authenticator over this registry.
    fn authenticator(&self) -> Arc<PoolAuthenticator> {
        let registry = IssuerRegistry::load(self.registry_path()).unwrap();
        let clock = system_clock();
        let keys = JwksCache::new(Arc::new(HttpJwksFetcher::default()), clock.clone());
        keys.follow_registry(&registry);
        let verifier = Arc::new(TokenVerifier::new(registry, keys, Duration::ZERO, clock));
        let metrics = AuthRefusalMetrics::new();
        let projected = ProjectedTokenAuthenticator::new(verifier, metrics.clone())
            .with_revalidation_interval(Duration::from_millis(200));
        Arc::new(PoolAuthenticator::new(Arc::new(projected), None, metrics))
    }
}

// ---------------------------------------------------------------------------
// Stargate
// ---------------------------------------------------------------------------

struct Fixture {
    issuer: TestIssuer,
    handle: StargateHandle,
    http_addr: SocketAddr,
    reverse_addr: SocketAddr,
    drains: DrainFeed,
    client: reqwest::Client,
    /// The proxies' feed certificate.
    feed_cert: rcgen::CertifiedKey,
}

impl Fixture {
    async fn start(stargate_id: &str) -> Self {
        Self::start_with(stargate_id, |_| {}).await
    }

    async fn start_with(
        stargate_id: &str,
        configure: impl FnOnce(&mut stargate::runtime::StargateRuntimeConfig),
    ) -> Self {
        init_crypto();
        let issuer = TestIssuer::new();
        let authenticator = issuer.authenticator();
        let drains = DrainFeed::new();
        drains.publish(DrainSourceKind::Managed, None);
        drains.publish(DrainSourceKind::BreakGlass, None);
        let (reverse_addr, reverse_socket) = bind_ephemeral_udp();
        let (_grpc_addr, http_addr, runtime) = make_stargate_runtime_with_reverse_configured(
            stargate_id,
            reverse_addr,
            reverse_socket,
            |config| {
                config.authenticator = authenticator;
                config.proxy_transport.quic.reverse_tunnel_liveness = ReverseTunnelLiveness {
                    keep_alive_interval: Duration::from_millis(300),
                    max_idle_timeout: Duration::from_millis(2000),
                };
                // Short freshness and lease, so values age out and leases run within a test.
                config.pool_control = PoolControlConfig {
                    freshness: Duration::from_secs(2),
                    heartbeat: Duration::from_millis(300),
                    lease: Duration::from_secs(2),
                    go_away_drain: Duration::from_secs(1),
                    ..PoolControlConfig::default()
                };
                config.drains = DrainConfig {
                    source: Some(DrainSourceConfig::Feed(drains.clone())),
                    ..DrainConfig::default()
                };
                configure(config);
            },
        );
        let handle = runtime.start().await.expect("stargate should start");
        Self {
            issuer,
            handle,
            http_addr,
            reverse_addr,
            drains,
            client: reqwest::Client::new(),
            feed_cert: rcgen::generate_simple_self_signed(vec![FEED_SERVER_NAME.to_owned()])
                .unwrap(),
        }
    }

    fn seed(&self) -> ReplicaTarget {
        ReplicaTarget::from_dial_addr(self.reverse_addr.to_string())
    }

    /// A tunnel client configuration for `replica_id` presenting `service_account`'s token.
    fn tunnel_config(&self, replica_id: &str, service_account: &str) -> TunnelClientConfig {
        let mut config = TunnelClientConfig::new(replica_id, TlsTrust::InsecureSkipVerify);
        config.token = Some(TokenProvider::Static(self.issuer.token(service_account)));
        config.connect_timeout = Duration::from_secs(1);
        config.backoff = BackoffConfig {
            initial: Duration::from_millis(100),
            max: Duration::from_millis(500),
            reset_after: Duration::from_secs(60),
        };
        config
    }

    /// The clusters Stargate offers for [`MODEL`].
    async fn clusters(&self) -> Vec<RoutedClusterSnapshot> {
        self.handle
            .state()
            .cluster_candidates_for_target(&RoutingTargetKey {
                routing_key: None,
                model_id: MODEL.to_owned(),
            })
            .await
    }

    /// The proxy replicas Stargate offers for [`MODEL`], sorted.
    async fn offered(&self) -> Vec<String> {
        let mut ids: Vec<String> = self
            .handle
            .state()
            .candidates_for_target(&RoutingTargetKey {
                routing_key: None,
                model_id: MODEL.to_owned(),
            })
            .await
            .into_iter()
            .map(|snapshot| snapshot.inference_server_id.clone())
            .collect();
        ids.sort();
        ids
    }

    async fn wait_offered(&self, what: &str, expected: &[&str]) {
        let expected: Vec<String> = expected.iter().map(|id| (*id).to_owned()).collect();
        wait_until(what, WAIT, POLL, || {
            let expected = expected.clone();
            async move {
                let offered = self.offered().await;
                if offered == expected {
                    Ok(())
                } else {
                    Err(offered)
                }
            }
        })
        .await;
    }

    /// Waits until the pool's cluster satisfies `check`.
    async fn wait_cluster(&self, what: &str, check: impl Fn(&RoutedClusterSnapshot) -> bool) {
        wait_until(what, WAIT, POLL, || async {
            let clusters = self.clusters().await;
            match clusters.iter().find(|cluster| cluster.cluster_id == POOL_A) {
                Some(cluster) if check(cluster) => Ok(()),
                other => Err(format!("{other:?}")),
            }
        })
        .await;
    }

    /// A chat request through Stargate; returns the status and the body.
    async fn chat(&self, request_id: &str) -> (u16, String) {
        let response = self
            .client
            .post(format!("http://{}/v1/chat/completions", self.http_addr))
            .header("x-model", MODEL)
            .header("x-request-id", request_id)
            .header("x-input-tokens", "4")
            .json(&json!({
                "model": MODEL,
                "messages": [{"role": "user", "content": "hello"}],
            }))
            .send()
            .await
            .expect("request to Stargate");
        let status = response.status().as_u16();
        (status, response.text().await.unwrap_or_default())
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

// ---------------------------------------------------------------------------
// Pool proxies: a tunnel that serves requests and a feed port for the relay
// ---------------------------------------------------------------------------

/// Answers every request with `200` and a JSON body naming the replica.
#[derive(Clone)]
struct EchoHandler {
    name: String,
    served: Arc<AtomicUsize>,
}

impl TunnelHandler for EchoHandler {
    fn handle(
        &self,
        request: TunnelRequest,
        response: &mut TunnelResponse,
    ) -> impl Future<Output = Result<(), HandlerError>> + Send {
        let name = self.name.clone();
        let served = self.served.clone();
        async move {
            drop(request);
            served.fetch_add(1, Ordering::SeqCst);
            let mut headers = http::HeaderMap::new();
            headers.insert(
                http::header::CONTENT_TYPE,
                http::HeaderValue::from_static("application/json"),
            );
            response.send_head(http::StatusCode::OK, headers).await?;
            response
                .send_body(Bytes::from(format!(r#"{{"served_by":"{name}"}}"#)))
                .await?;
            response.finish()?;
            Ok(())
        }
    }
}

/// A proxy replica's accounting, as its feed reports it.
#[derive(Default)]
struct Accounting(parking_lot::Mutex<Vec<PoolShare>>);

impl Accounting {
    fn set(&self, queue: u64, running: u64) {
        *self.0.lock() = vec![PoolShare {
            model: MODEL.to_owned(),
            status: Some(ModelStatus::Active),
            admission: Some(Admission::Open),
            state_observed_at_unix_ms: None,
            stats: ModelStats {
                last_mean_input_tps: Some(1_000.0),
                queue_size: Some(queue),
                queued_input_size: Some(queue * 10),
                num_running_queries: Some(running),
                ..ModelStats::default()
            },
            stats_observed_at_unix_ms: None,
        }];
    }
}

impl LoadSource for Accounting {
    fn shares(&self) -> Vec<PoolShare> {
        self.0.lock().clone()
    }
}

struct Proxy {
    name: String,
    accounting: Arc<Accounting>,
    feed: FeedServer,
    feed_addr: SocketAddr,
    served: Arc<AtomicUsize>,
    status: tokio::sync::watch::Receiver<ReplicaStatus>,
    shutdown: CancellationToken,
    tunnel: JoinHandle<ReplicaEnd>,
}

impl Proxy {
    /// Starts proxy replica `name` with `queue` and `running` in its accounting: its feed port,
    /// then its tunnel to Stargate (stopping after a go-away, as a tunnel set builds it).
    async fn start(fixture: &Fixture, name: &str, queue: u64, running: u64) -> Self {
        Self::start_at(fixture, fixture.seed(), name, queue, running).await
    }

    /// Like [`Proxy::start`], with the tunnel dialing `target` (a regional router) instead of
    /// Stargate's reverse listener.
    async fn start_at(
        fixture: &Fixture,
        target: ReplicaTarget,
        name: &str,
        queue: u64,
        running: u64,
    ) -> Self {
        let accounting = Arc::new(Accounting::default());
        accounting.set(queue, running);
        let config = fixture.tunnel_config(name, PROXY_SA);
        let relay_account = ServiceAccountName::new(NAMESPACE, RELAY_SA);
        let mut feed_config = FeedServerConfig::new(
            "127.0.0.1:0".parse().unwrap(),
            FeedServerTls::from_pem(
                fixture.feed_cert.cert.pem().as_bytes(),
                fixture.feed_cert.key_pair.serialize_pem().as_bytes(),
            )
            .unwrap(),
            relay_account.clone(),
            name,
            config.incarnation,
        );
        feed_config.heartbeat = Duration::from_millis(300);
        feed_config.coalesce = Duration::from_millis(10);
        let feed = FeedServer::new(
            feed_config,
            Arc::new(StaticTokenValidator::new().with_token(FEED_TOKEN, relay_account)),
            accounting.clone(),
        )
        .unwrap();
        let bound = feed.bind().unwrap();
        let feed_addr = bound.local_addr();
        let shutdown = CancellationToken::new();
        tokio::spawn(bound.serve(shutdown.clone()));
        let served = Arc::new(AtomicUsize::new(0));
        let client = TunnelClient::new(
            config,
            EchoHandler {
                name: name.to_owned(),
                served: served.clone(),
            },
        )
        .unwrap();
        let (tunnel, status) = client.replica(target).unwrap();
        let tunnel = tokio::spawn(tunnel.stop_after_go_away().run(shutdown.clone()));
        Self {
            name: name.to_owned(),
            accounting,
            feed,
            feed_addr,
            served,
            status,
            shutdown,
            tunnel,
        }
    }

    /// Waits until the tunnel's handshake was accepted.
    async fn wait_connected(&self) {
        wait_until("the serving tunnel is accepted", WAIT, POLL, || async {
            match &*self.status.borrow() {
                ReplicaStatus::Connected(_) => Ok(()),
                other => Err(format!("{other:?}")),
            }
        })
        .await;
    }

    fn endpoint(&self) -> ProxyEndpoint {
        ProxyEndpoint::new(&self.name, self.feed_addr.to_string(), FEED_SERVER_NAME)
    }

    /// Changes the accounting and tells the feed.
    fn set_load(&self, queue: u64, running: u64) {
        self.accounting.set(queue, running);
        self.feed.load_changed();
    }

    fn served(&self) -> usize {
        self.served.load(Ordering::SeqCst)
    }

    async fn stop(self) {
        self.shutdown.cancel();
        let _ = self.tunnel.await;
    }
}

// ---------------------------------------------------------------------------
// Pool relays
// ---------------------------------------------------------------------------

struct RelayReplica {
    relay: Relay,
    shutdown: CancellationToken,
    tasks: Vec<JoinHandle<()>>,
}

impl RelayReplica {
    /// Starts relay replica `name` of the pool (declared models: [`MODEL`], ready), presenting
    /// `service_account`'s token to Stargate, reading the proxies in `roster`.
    fn start(
        fixture: &Fixture,
        name: &str,
        service_account: &str,
        roster: Arc<InMemoryRoster>,
    ) -> Self {
        Self::start_at(fixture, fixture.seed(), name, service_account, roster)
    }

    /// Like [`RelayReplica::start`], with the control connection dialing `target` (a regional
    /// router) instead of Stargate's reverse listener.
    fn start_at(
        fixture: &Fixture,
        target: ReplicaTarget,
        name: &str,
        service_account: &str,
        roster: Arc<InMemoryRoster>,
    ) -> Self {
        let source = Arc::new(InMemoryPoolState::new());
        source.update_model(MODEL, |snapshot| {
            snapshot.readiness = Some(ModelReadiness::Ready);
            snapshot.readiness_observed_at_unix_ms = Some(unix_secs(SystemTime::now()) * 1000);
        });
        let config = fixture.tunnel_config(name, service_account);
        let connected = ConnectedStargates::new();
        let relay = Relay::builder(
            PoolDeclaration::new(BackendKind::OpenAiHttp, [MODEL]),
            source,
            connected.clone(),
        )
        .token(config.token.clone().unwrap())
        .timing(RelayTiming {
            source_freshness: Duration::from_secs(2),
            hello_retry_initial: Duration::from_millis(200),
            hello_retry_max: Duration::from_secs(1),
            ..RelayTiming::default()
        })
        .build()
        .unwrap();
        let client = TunnelClient::new(config, NoRequests)
            .unwrap()
            .with_connected_stargates(connected)
            .with_control_hook(relay.hook());
        let (tunnel, _status) = client.replica(target).unwrap();
        let shutdown = CancellationToken::new();
        let mut tasks = vec![tokio::spawn({
            let shutdown = shutdown.clone();
            async move {
                tunnel.run(shutdown).await;
            }
        })];
        let feed = FeedClient::new(FeedClientConfig::new(
            name,
            TokenProvider::Static(FEED_TOKEN.to_owned()),
            TlsTrust::from_pem(fixture.feed_cert.cert.pem().as_bytes()).unwrap(),
        ))
        .unwrap();
        tasks.push(tokio::spawn({
            let relay = relay.clone();
            let shutdown = shutdown.clone();
            async move { relay.run_feed(&feed, roster.as_ref(), shutdown).await }
        }));
        Self {
            relay,
            shutdown,
            tasks,
        }
    }

    async fn wait_member(&self) {
        wait_until("the relay is a member", WAIT, POLL, || async {
            if self.relay.has_joined()
                && self
                    .relay
                    .status()
                    .values()
                    .any(|state| *state == MemberState::Member)
            {
                Ok(())
            } else {
                Err(self.relay.status())
            }
        })
        .await;
    }

    async fn stop(self) {
        self.shutdown.cancel();
        for task in self.tasks {
            let _ = task.await;
        }
    }
}

// ---------------------------------------------------------------------------
// The regional router
// ---------------------------------------------------------------------------

/// The regional router's Raw QUIC listener (`stargate-k8s-router`) in front of the fixture's
/// Stargate: it terminates each tunnel's QUIC connection with its own (self-signed) certificate,
/// routes it by SNI `<pod>.router.test` to the reverse listener, and dials Stargate separately.
struct RegionalRouter {
    addr: SocketAddr,
    server_name: String,
    shutdown: CancellationToken,
    task: JoinHandle<anyhow::Result<()>>,
}

impl RegionalRouter {
    /// Starts the router with one ready target: pod `pod_name` at the fixture's reverse listener.
    async fn start(fixture: &Fixture, pod_name: &str) -> Self {
        // serve_quic_router binds by address: take a free port and release it for the router.
        let (addr, socket) = bind_ephemeral_udp();
        drop(socket);
        let config = QuicRouterConfig {
            listen_addr: addr,
            advertised_hostname_template: "{pod_name}.router.test".to_owned(),
            target_namespace: String::new(),
            connect_timeout: Duration::from_secs(2),
            relay_max_idle_timeout: stargate_forwarding::DEFAULT_RELAY_MAX_IDLE_TIMEOUT,
            relay_keep_alive_interval: Some(stargate_forwarding::DEFAULT_RELAY_KEEP_ALIVE_INTERVAL),
            tls_cert_pem: None,
            tls_key_pem: None,
            upstream_tls_cert_pem: None,
            server_identity_reloader: None,
            tls_reload_interval: stargate_tls::DEFAULT_TLS_RELOAD_INTERVAL,
            quic_insecure: true,
        };
        let (_targets, targets_rx) =
            tokio::sync::watch::channel(TargetSnapshot::initialized([PodTarget {
                pod_name: pod_name.to_owned(),
                grpc_addr: "127.0.0.1:9".to_owned(),
                quic_addr: fixture.reverse_addr.to_string(),
            }]));
        let shutdown = CancellationToken::new();
        let task = tokio::spawn(serve_quic_router(
            config,
            targets_rx,
            Arc::new(RouterMetrics::new().unwrap()),
            shutdown.clone(),
            TaskTracker::new(),
        ));
        Self {
            addr,
            server_name: format!("{pod_name}.router.test"),
            shutdown,
            task,
        }
    }

    /// The replica as a pool dials it through this router: the router's address, the
    /// replica's SNI name.
    fn target(&self) -> ReplicaTarget {
        ReplicaTarget::new(self.addr.to_string(), &self.server_name)
    }

    async fn stop(self) {
        self.shutdown.cancel();
        let _ = tokio::time::timeout(WAIT, self.task).await;
    }
}

fn roster_of(proxies: &[&Proxy]) -> Arc<InMemoryRoster> {
    let roster = Arc::new(InMemoryRoster::new());
    roster.set(proxies.iter().map(|proxy| proxy.endpoint()).collect());
    roster
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

// D-PRL-09 (SRD PRL-01, PRL-03, PRL-04, PSA-10), D-PRL-03 (SRD PRL-03), Q-12, D-DSC-05 (SRD
// DSC-05): the proxies' tunnels are accepted but not routed until the relay announces the pool;
// then the relay's full state (sent on its `joined` ack) routes each proxy with the load its feed
// reports, a change follows, and requests reach the proxies over their own tunnels.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_pool_joins_through_its_relay_and_serves_over_its_proxies_tunnels() {
    let fixture = Fixture::start("sg-relay-join").await;
    let p1 = Proxy::start(&fixture, "proxy-1", 2, 1).await;
    let p2 = Proxy::start(&fixture, "proxy-2", 3, 2).await;
    p1.wait_connected().await;
    p2.wait_connected().await;
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert!(
        fixture.offered().await.is_empty(),
        "not routed before the announcement"
    );
    let (status, _) = fixture.chat("before-join").await;
    assert_ne!(status, 200, "no pool serves the model yet");

    let relay = RelayReplica::start(&fixture, "relay-1", RELAY_SA, roster_of(&[&p1, &p2]));
    relay.wait_member().await;
    fixture
        .wait_offered("both proxies routed", &["proxy-1", "proxy-2"])
        .await;
    fixture
        .wait_cluster("the proxies' accounting", |cluster| {
            cluster.stats.queue_size == 5 && cluster.stats.num_running_queries == 3
        })
        .await;
    assert_eq!(fixture.metric("pool_members", &[("pool_id", POOL_A)]), 1.0);

    p1.set_load(7, 4);
    fixture
        .wait_cluster("a change at a proxy", |cluster| {
            cluster.stats.queue_size == 10 && cluster.stats.num_running_queries == 6
        })
        .await;

    for index in 0..6 {
        let (status, body) = fixture.chat(&format!("joined-{index}")).await;
        assert_eq!(status, 200, "{body}");
        assert!(body.contains("served_by"), "{body}");
    }
    assert_eq!(p1.served() + p2.served(), 6, "the relay serves no request");
    relay.stop().await;
    p1.stop().await;
    p2.stop().await;
    fixture.shutdown().await;
}

// D-PRL-09 (SRD PRL-04), D-PXY-15 (SRD PXY-07), roster removal (decided 2026-12-10): a proxy
// replica that leaves the relay's roster (the proxy Service's serving endpoints: it went unready
// or is terminating) takes no new requests even while its tunnel stays open; it is routed again
// once the roster lists it again.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_proxy_leaving_the_roster_takes_no_new_requests() {
    let fixture = Fixture::start("sg-relay-roster").await;
    let p1 = Proxy::start(&fixture, "proxy-1", 0, 0).await;
    let p2 = Proxy::start(&fixture, "proxy-2", 0, 0).await;
    let roster = roster_of(&[&p1, &p2]);
    let relay = RelayReplica::start(&fixture, "relay-1", RELAY_SA, roster.clone());
    relay.wait_member().await;
    fixture
        .wait_offered("both proxies routed", &["proxy-1", "proxy-2"])
        .await;

    roster.set(vec![p2.endpoint()]);
    fixture
        .wait_offered("proxy-1 out of the roster", &["proxy-2"])
        .await;
    assert!(
        matches!(&*p1.status.borrow(), ReplicaStatus::Connected(_)),
        "its tunnel stays open"
    );
    let served_before = p1.served();
    for index in 0..4 {
        let (status, body) = fixture.chat(&format!("roster-{index}")).await;
        assert_eq!(status, 200, "{body}");
    }
    assert_eq!(
        p1.served(),
        served_before,
        "no new request on the dropped replica"
    );

    roster.set(vec![p1.endpoint(), p2.endpoint()]);
    fixture
        .wait_offered("listed again", &["proxy-1", "proxy-2"])
        .await;
    relay.stop().await;
    p1.stop().await;
    p2.stop().await;
    fixture.shutdown().await;
}

// D-PRL-04 (SRD PRL-04): two relay replicas report the same proxies; Stargate keeps one entry per
// proxy replica (the newest), so the pool's load is counted once.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn two_relay_replicas_never_count_a_proxy_twice() {
    let fixture = Fixture::start("sg-relay-two").await;
    let p1 = Proxy::start(&fixture, "proxy-1", 2, 1).await;
    let p2 = Proxy::start(&fixture, "proxy-2", 3, 2).await;
    let roster = roster_of(&[&p1, &p2]);
    let a = RelayReplica::start(&fixture, "relay-a", RELAY_SA, roster.clone());
    let b = RelayReplica::start(&fixture, "relay-b", RELAY_SA, roster);
    a.wait_member().await;
    b.wait_member().await;
    assert_eq!(fixture.metric("pool_members", &[("pool_id", POOL_A)]), 2.0);
    fixture
        .wait_cluster("each proxy once", |cluster| {
            cluster.active_backend_count == 2
                && cluster.stats.queue_size == 5
                && cluster.stats.num_running_queries == 3
        })
        .await;
    // Losing one relay replica removes nothing while the other reports.
    a.stop().await;
    p2.set_load(4, 2);
    fixture
        .wait_cluster("relay B alone", |cluster| {
            cluster.active_backend_count == 2 && cluster.stats.queue_size == 6
        })
        .await;
    b.stop().await;
    p1.stop().await;
    p2.stop().await;
    fixture.shutdown().await;
}

// D-PRL-09 (SRD PRL-01), D-SG-08 (SRD DSC-06, DSC-07), D-SG-22 (SRD RES-03): with every relay
// replica gone, the proxies' tunnels hold the pool: it stays a member and keeps serving, its
// values age out (unknown load), and a relay that comes back reports again.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_relay_outage_keeps_the_pool_serving() {
    let fixture = Fixture::start("sg-relay-outage").await;
    let p1 = Proxy::start(&fixture, "proxy-1", 2, 1).await;
    let roster = roster_of(&[&p1]);
    let relay = RelayReplica::start(&fixture, "relay-1", RELAY_SA, roster.clone());
    relay.wait_member().await;
    fixture
        .wait_cluster("reported", |cluster| cluster.stats.queue_size == 2)
        .await;
    relay.stop().await;
    wait_until("the relay member left", WAIT, POLL, || async {
        let members = fixture.metric("pool_members", &[("pool_id", POOL_A)]);
        if members == 0.0 { Ok(()) } else { Err(members) }
    })
    .await;
    fixture
        .wait_cluster("values aged out: unknown load", |cluster| {
            cluster.stats.queue_size == 0 && cluster.active_backend_count == 1
        })
        .await;
    // Longer than the lease: the tunnel holds the pool.
    tokio::time::sleep(Duration::from_secs(3)).await;
    assert_eq!(fixture.offered().await, ["proxy-1"]);
    assert_eq!(
        fixture.metric("pool_lease_expiries_total", &[("pool_id", POOL_A)]),
        0.0
    );
    let (status, body) = fixture.chat("during-outage").await;
    assert_eq!(status, 200, "{body}");

    let back = RelayReplica::start(&fixture, "relay-2", RELAY_SA, roster);
    back.wait_member().await;
    fixture
        .wait_cluster("reported again", |cluster| cluster.stats.queue_size == 2)
        .await;
    back.stop().await;
    p1.stop().await;
    fixture.shutdown().await;
}

// D-SEC-05 (SRD PSA-08, PSA-10), D-PRL-09 (SRD PSA-10): a relay presenting an identity without a
// `publishes_for` mapping (here one with `serve` and `publish`, as registries before protocol 4
// granted) is refused with a permanent `not_authorized` refusal, and the pool never becomes
// routable; its tunnel is a serving tunnel, which Stargate keeps.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_relay_without_publishes_for_is_refused() {
    let fixture = Fixture::start("sg-relay-unmapped").await;
    let p1 = Proxy::start(&fixture, "proxy-1", 2, 1).await;
    let relay = RelayReplica::start(&fixture, "relay-u", UNMAPPED_SA, roster_of(&[&p1]));
    wait_until("the hello refused", WAIT, POLL, || async {
        let states = relay.relay.status();
        let refused = states.values().any(|state| {
            matches!(state, MemberState::NotMember { reason } if refusal_code(reason) == "not_authorized")
        });
        if refused { Ok(()) } else { Err(states) }
    })
    .await;
    assert!(!relay.relay.has_joined());
    assert!(fixture.offered().await.is_empty());
    assert!(
        fixture.metric(
            "pool_control_frames_total",
            &[("frame", "control_stream"), ("result", "rejected")]
        ) >= 1.0
    );
    relay.stop().await;
    p1.stop().await;
    fixture.shutdown().await;
}

// D-SG-21 (SRD RES-08, DSC-03, SVC-03): Stargate's graceful shutdown closes the proxies' tunnels
// with the GoAway code after draining them; pool-link's tunnel reads that as go-away and stops
// (a tunnel set dials the replica again only if the replica list shows it back).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn stargate_shutdown_closes_proxy_tunnels_with_go_away() {
    let fixture = Fixture::start("sg-relay-go-away").await;
    let p1 = Proxy::start(&fixture, "proxy-1", 0, 0).await;
    let relay = RelayReplica::start(&fixture, "relay-1", RELAY_SA, roster_of(&[&p1]));
    relay.wait_member().await;
    fixture.wait_offered("routed", &["proxy-1"]).await;
    fixture.handle.begin_shutdown();
    let end = tokio::time::timeout(WAIT, p1.tunnel)
        .await
        .expect("the proxy's tunnel ends")
        .unwrap();
    assert_eq!(end, ReplicaEnd::GoneAway, "read as go-away: no redial");
    assert!(
        fixture
            .handle
            .wait_for_shutdown(Duration::from_secs(10))
            .await
    );
    p1.shutdown.cancel();
    relay.stop().await;
}

// D-SG-21 (SRD RES-08, DSC-03, SVC-03): the same shutdown through the regional router. The router
// terminates the proxies' and the relay's QUIC connections and dials Stargate separately, so
// Stargate's GoAway close reaches a proxy only because the router copies it onto the proxy's
// connection: pool-link reads it as go-away (`client::is_go_away_close`) and the tunnel stops
// instead of redialing a replica that is leaving.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn stargate_shutdown_go_away_reaches_proxies_through_the_router() {
    let fixture = Fixture::start("sg-router-go-away").await;
    let router = RegionalRouter::start(&fixture, "sg-router-go-away").await;
    let p1 = Proxy::start_at(&fixture, router.target(), "proxy-1", 0, 0).await;
    let relay = RelayReplica::start_at(
        &fixture,
        router.target(),
        "relay-1",
        RELAY_SA,
        roster_of(&[&p1]),
    );
    relay.wait_member().await;
    fixture
        .wait_offered("routed through the router", &["proxy-1"])
        .await;
    let (status, body) = fixture.chat("through-the-router").await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(p1.served(), 1, "served over the tunnel through the router");

    // A second proxy replica's single connection through the router, to read its close.
    let p2 = TunnelClient::new(
        fixture.tunnel_config("proxy-2", PROXY_SA),
        EchoHandler {
            name: "proxy-2".to_owned(),
            served: Arc::new(AtomicUsize::new(0)),
        },
    )
    .unwrap();
    let p2 = p2
        .connect(&router.target())
        .await
        .expect("the handshake through the router is accepted");
    let p2 = tokio::spawn(async move { p2.serve(&CancellationToken::new()).await });

    fixture.handle.begin_shutdown();
    match tokio::time::timeout(WAIT, p2)
        .await
        .expect("the second proxy's connection ends")
        .unwrap()
    {
        ConnectionEnd::Closed(error) => assert!(
            is_go_away_close(&error),
            "Stargate's GoAway close, copied by the router: {error:?}"
        ),
        other => panic!("expected the connection to be closed by Stargate, got {other:?}"),
    }
    let end = tokio::time::timeout(WAIT, p1.tunnel)
        .await
        .expect("the proxy's tunnel ends")
        .unwrap();
    assert_eq!(end, ReplicaEnd::GoneAway, "read as go-away: no redial");
    assert!(
        fixture
            .handle
            .wait_for_shutdown(Duration::from_secs(10))
            .await
    );
    p1.shutdown.cancel();
    relay.stop().await;
    router.stop().await;
}

// D-SG-23 (SRD MDL-07, DSC-11, UC-3): a drain entry reaches the relay's control stream (the relay
// reports the pool draining) and placement (the pool's cluster carries the deadline); the
// proxies need no drain frame. Removing the entry ends both.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn drains_reach_the_relay_and_placement() {
    let fixture = Fixture::start("sg-relay-drain").await;
    let p1 = Proxy::start(&fixture, "proxy-1", 1, 1).await;
    let relay = RelayReplica::start(&fixture, "relay-1", RELAY_SA, roster_of(&[&p1]));
    relay.wait_member().await;
    fixture.wait_offered("routed", &["proxy-1"]).await;
    assert!(relay.relay.pool_drain().is_none());

    let deadline_unix_ms = (unix_secs(SystemTime::now()) + 600) * 1000;
    let deadline = k8s_openapi::jiff::Timestamp::from_millisecond(deadline_unix_ms as i64)
        .unwrap()
        .to_string();
    let entry = format!(
        "reason: \"relay drain test\"\nselect: {{pools: [\"{POOL_A}\"]}}\ndeadline: \"{deadline}\"\n"
    );
    fixture.drains.publish(
        DrainSourceKind::Managed,
        Some(BTreeMap::from([("pool-a.yaml".to_owned(), entry)])),
    );
    wait_until("the relay learns the drain", WAIT, POLL, || async {
        match relay.relay.pool_drain() {
            Some(drain) => Ok(drain),
            None => Err("not draining"),
        }
    })
    .await;
    fixture
        .wait_cluster("placement drains the pool", |cluster| {
            cluster.drain_deadline.is_some()
        })
        .await;

    fixture.drains.publish(DrainSourceKind::Managed, None);
    wait_until("the drain ends at the relay", WAIT, POLL, || async {
        match relay.relay.pool_drain() {
            None => Ok(()),
            Some(drain) => Err(drain),
        }
    })
    .await;
    fixture
        .wait_cluster("placement serves again", |cluster| {
            cluster.drain_deadline.is_none()
        })
        .await;
    relay.stop().await;
    p1.stop().await;
    fixture.shutdown().await;
}

// ---------------------------------------------------------------------------
// Refusals of an unlisted proxy replica (refusals verification, case 7)
// ---------------------------------------------------------------------------

/// A pool proxy replica that answers every request stream with one pool-link refusal before any
/// response byte (what Pylon or the Dynamo frontend sends for a reason, without their engines).
#[derive(Clone)]
struct RefusingHandler {
    refusal: Arc<parking_lot::Mutex<Refusal>>,
    refused: Arc<AtomicUsize>,
    /// The request ID of every request refused, in order.
    request_ids: Arc<parking_lot::Mutex<Vec<String>>>,
}

impl RefusingHandler {
    fn new(refusal: Refusal) -> Self {
        Self {
            refusal: Arc::new(parking_lot::Mutex::new(refusal)),
            refused: Arc::default(),
            request_ids: Arc::default(),
        }
    }

    /// Starts this handler as the serving tunnel of replica `name` of the pool of `PROXY_SA`.
    fn start(&self, fixture: &Fixture, name: &str, shutdown: &CancellationToken) {
        let client =
            TunnelClient::new(fixture.tunnel_config(name, PROXY_SA), self.clone()).unwrap();
        let (tunnel, _status) = client.replica(fixture.seed()).unwrap();
        tokio::spawn(tunnel.run(shutdown.clone()));
    }
}

impl TunnelHandler for RefusingHandler {
    fn handle(
        &self,
        request: TunnelRequest,
        response: &mut TunnelResponse,
    ) -> impl Future<Output = Result<(), HandlerError>> + Send {
        let refusal = *self.refusal.lock();
        let refused = self.refused.clone();
        let request_ids = self.request_ids.clone();
        async move {
            refused.fetch_add(1, Ordering::SeqCst);
            request_ids
                .lock()
                .push(request.head.request_id().unwrap_or_default().to_owned());
            let refusal = refusal.response(request.head.request_id(), Some(MODEL));
            response.send_head(refusal.status, refusal.headers).await?;
            response.send_body(refusal.body.into()).await?;
            Ok(())
        }
    }
}

/// What the caller of Stargate gets for one request.
struct Answer {
    status: u16,
    error_code: Option<String>,
    body: String,
}

impl Fixture {
    /// A chat request through Stargate; the status, `x-stargate-error-code` and body.
    async fn answer(&self, request_id: &str) -> Answer {
        let response = self
            .client
            .post(format!("http://{}/v1/chat/completions", self.http_addr))
            .header("x-model", MODEL)
            .header("x-request-id", request_id)
            .header("x-input-tokens", "4")
            .json(&json!({"model": MODEL, "messages": [{"role": "user", "content": "hi"}]}))
            .send()
            .await
            .expect("request to Stargate");
        let status = response.status().as_u16();
        let error_code = response
            .headers()
            .get("x-stargate-error-code")
            .and_then(|value| value.to_str().ok())
            .map(str::to_owned);
        Answer {
            status,
            error_code,
            body: response.text().await.unwrap_or_default(),
        }
    }
}

// D-PXY-03 (SRD PXY-04, OVL-03), D-API-03 (SRD ING-06, ING-07), D-SG-04 (SRD ING-08, SEL-08),
// D-SG-16 (SRD OVL-01), D-PRL-09 (SRD PRL-04), refusals case 7 in a single pool: an unlisted
// proxy replica (its tunnel is attached, the relay's roster never listed it) refuses each
// request with one pool-link refusal, with the status Pylon or the Dynamo frontend sends for that
// reason, before any byte; the pool's other replica is listed and healthy. What the caller gets
// depends on the reason's level:
// - replica-level reasons (`draining`, `local_connect_failure`, `model_generation_unavailable`,
//   `queue_estimate_mismatch`, `upstream_unavailable`): retried on the sibling; every caller is
//   served.
// - pool-level reasons: Stargate excludes the pool and, with no other pool, answers by what the
//   request tried: a capacity refusal (503 `overloaded_error` for overload, 503
//   `no_ready_backends` for the rest), or, for `upstream_model_unregistered`, the pool's
//   refusal itself with its own status. This is the documented gap: the sibling is never
//   tried, and the second case is the proxy's raw error. The requests that reached the healthy
//   replica are served, and nothing is a broken stream.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_unlisted_proxys_refusal_in_a_single_pool_is_retried_on_the_sibling_or_refused_cleanly()
{
    use http::StatusCode as S;
    let lb_dir = tempfile::tempdir().unwrap();
    let lb_config = lb_dir.path().join("lb.json");
    std::fs::write(&lb_config, r#"{"default": "round-robin"}"#).unwrap();
    let fixture = Fixture::start_with("sg-relay-refuse", |config| {
        config.lb_config_path = Some(lb_config.display().to_string());
    })
    .await;
    let healthy = Proxy::start(&fixture, "proxy-1", 0, 0).await;
    let relay = RelayReplica::start(&fixture, "relay-1", RELAY_SA, roster_of(&[&healthy]));
    relay.wait_member().await;
    let handler = RefusingHandler::new(Refusal::new(S::SERVICE_UNAVAILABLE, RetryReason::Draining));
    let shutdown = CancellationToken::new();
    handler.start(&fixture, "unlisted", &shutdown);
    fixture
        .wait_offered(
            "the listed and the unlisted proxy",
            &["proxy-1", "unlisted"],
        )
        .await;

    /// What the caller may get when the refusal is not retried on the sibling.
    enum Final {
        /// Every request is served.
        Served,
        /// A capacity refusal with this status and `x-stargate-error-code`.
        Capacity(u16, &'static str),
        /// The pool's own refusal, relayed (a gap).
        Raw(u16),
    }
    let status_529 = S::from_u16(529).unwrap();
    let cases = [
        (
            Refusal::new(S::SERVICE_UNAVAILABLE, RetryReason::LocalConnectFailure),
            Final::Served,
        ),
        (
            Refusal::new(
                S::SERVICE_UNAVAILABLE,
                RetryReason::ModelGenerationUnavailable,
            ),
            Final::Served,
        ),
        (
            Refusal::new(S::TOO_MANY_REQUESTS, RetryReason::QueueEstimateMismatch),
            Final::Served,
        ),
        (
            Refusal::new(S::SERVICE_UNAVAILABLE, RetryReason::Draining),
            Final::Served,
        ),
        (
            Refusal::new(S::TOO_MANY_REQUESTS, RetryReason::UpstreamAdmissionRejected),
            Final::Capacity(503, "no_ready_backends"),
        ),
        (
            Refusal::new(S::TOO_MANY_REQUESTS, RetryReason::QueueDeadline),
            Final::Capacity(503, "no_ready_backends"),
        ),
        (
            Refusal::new(S::GATEWAY_TIMEOUT, RetryReason::QueueDeadline),
            Final::Capacity(503, "no_ready_backends"),
        ),
        (
            Refusal::new(
                S::SERVICE_UNAVAILABLE,
                RetryReason::ChatUsageRewriteSaturated,
            ),
            Final::Capacity(503, "overloaded_error"),
        ),
        (
            Refusal::new(status_529, RetryReason::UpstreamOverloaded),
            Final::Capacity(503, "overloaded_error"),
        ),
        (
            Refusal::new(S::SERVICE_UNAVAILABLE, RetryReason::UpstreamUnavailable),
            Final::Served,
        ),
        (
            Refusal::new(S::NOT_FOUND, RetryReason::UpstreamModelUnregistered),
            Final::Raw(404),
        ),
    ];
    for (refusal, expected) in cases {
        let label = format!("{} {}", refusal.reason, refusal.status);
        let reason = refusal.reason.as_str();
        *handler.refusal.lock() = refusal;
        let (mut served, mut refused) = (0, 0);
        for index in 0..6 {
            let answer = fixture.answer(&format!("{reason}-{index}")).await;
            if answer.status == 200 {
                assert!(
                    answer.body.contains(r#""served_by":"proxy-1""#),
                    "{label}: {}",
                    answer.body
                );
                served += 1;
                continue;
            }
            refused += 1;
            match &expected {
                Final::Served => panic!("{label}: not retried on the sibling: {}", answer.status),
                Final::Capacity(status, code) => {
                    assert_eq!(answer.status, *status, "{label}");
                    assert_eq!(answer.error_code.as_deref(), Some(*code), "{label}");
                }
                Final::Raw(status) => {
                    // GAP: the pool's refusal reaches the caller as it is.
                    assert_eq!(answer.status, *status, "{label}");
                    assert_eq!(answer.error_code.as_deref(), Some(reason), "{label}");
                    assert!(
                        answer.body.contains("pool refused"),
                        "{label}: {}",
                        answer.body
                    );
                }
            }
        }
        assert!(served >= 1, "{label}: the healthy replica serves");
        if matches!(expected, Final::Served) {
            assert_eq!(refused, 0, "{label}");
            assert!(handler.refused.load(Ordering::SeqCst) >= 1);
        } else {
            assert!(
                refused >= 1,
                "{label}: round-robin reached the unlisted replica"
            );
        }
    }
    shutdown.cancel();
    relay.stop().await;
    healthy.stop().await;
    fixture.shutdown().await;
}

// D-SG-14 (SRD SEL-09), D-SG-04 (SRD ING-08, SEL-08), D-PXY-03 (SRD PXY-04): a request is
// retried at most twice (three attempts), never on a replica it already tried, and a
// replica-level refusal hops to one sibling per pool at most. Three unlisted replicas refuse
// (`draining`) next to one healthy listed replica in the same pool: a request whose first pick
// and its one sibling both refuse ends there (the pool is excluded and there is no other pool),
// because the hop is bounded before the healthy replica is tried; every other request is served
// after at most one refusal.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_pool_gets_one_sibling_hop_and_no_replica_is_revisited() {
    use http::StatusCode as S;
    const REQUESTS: usize = 16;
    let lb_dir = tempfile::tempdir().unwrap();
    let lb_config = lb_dir.path().join("lb.json");
    std::fs::write(&lb_config, r#"{"default": "round-robin"}"#).unwrap();
    let fixture = Fixture::start_with("sg-relay-bound", |config| {
        config.lb_config_path = Some(lb_config.display().to_string());
    })
    .await;
    let healthy = Proxy::start(&fixture, "proxy-1", 0, 0).await;
    let relay = RelayReplica::start(&fixture, "relay-1", RELAY_SA, roster_of(&[&healthy]));
    relay.wait_member().await;
    let shutdown = CancellationToken::new();
    let refusing: Vec<RefusingHandler> = (0..3)
        .map(|index| {
            let handler =
                RefusingHandler::new(Refusal::new(S::SERVICE_UNAVAILABLE, RetryReason::Draining));
            handler.start(&fixture, &format!("unlisted-{index}"), &shutdown);
            handler
        })
        .collect();
    fixture
        .wait_offered(
            "the listed and the three unlisted proxies",
            &["proxy-1", "unlisted-0", "unlisted-1", "unlisted-2"],
        )
        .await;

    let mut outcomes = Vec::new();
    for index in 0..REQUESTS {
        let id = format!("bound-{index}");
        let answer = fixture.answer(&id).await;
        let per_replica: Vec<usize> = refusing
            .iter()
            .map(|handler| {
                handler
                    .request_ids
                    .lock()
                    .iter()
                    .filter(|seen| **seen == id)
                    .count()
            })
            .collect();
        assert!(
            per_replica.iter().all(|count| *count <= 1),
            "{id}: never revisited: {per_replica:?}"
        );
        let visits: usize = per_replica.iter().sum();
        assert!(visits <= 2, "{id}: one sibling hop per pool: {visits}");
        if visits == 2 {
            // The hop bound is reached before the healthy replica is tried: the pool is
            // excluded and, with no other pool, the caller gets Stargate's capacity answer
            // (503 `no_ready_backends`), not the pool's raw refusal and not a broken stream.
            assert_eq!(answer.status, 503, "{id}: {}", answer.body);
            assert_eq!(
                answer.error_code.as_deref(),
                Some("no_ready_backends"),
                "{id}"
            );
        } else {
            assert_eq!(answer.status, 200, "{id}: {}", answer.body);
        }
        outcomes.push((visits, answer.status));
    }
    assert!(
        outcomes
            .iter()
            .any(|(visits, status)| *visits >= 1 && *status == 200),
        "{outcomes:?}"
    );
    assert!(
        outcomes.iter().any(|(visits, _)| *visits == 2),
        "{outcomes:?}"
    );
    shutdown.cancel();
    relay.stop().await;
    healthy.stop().await;
    fixture.shutdown().await;
}

/// A proxy replica whose request fails after its first response byte: it sends a `200` head and
/// one body chunk, then fails the stream.
#[derive(Clone, Default)]
struct BreaksMidStream {
    started: Arc<AtomicUsize>,
}

impl TunnelHandler for BreaksMidStream {
    fn handle(
        &self,
        request: TunnelRequest,
        response: &mut TunnelResponse,
    ) -> impl Future<Output = Result<(), HandlerError>> + Send {
        let started = self.started.clone();
        async move {
            drop(request);
            started.fetch_add(1, Ordering::SeqCst);
            response
                .send_head(http::StatusCode::OK, http::HeaderMap::new())
                .await?;
            response.send_body(Bytes::from_static(b"partial")).await?;
            // Long enough for Stargate to read the head and the chunk before the stream is reset.
            tokio::time::sleep(Duration::from_millis(300)).await;
            Err("the engine failed after its first byte".into())
        }
    }
}

// D-SG-04 (SRD ING-08, SEL-08), D-PXY-03 (SRD PXY-04): nothing is retried after the first response
// byte. An unlisted proxy replica starts a `200` response and then fails it; the caller gets
// what was sent (a truncated stream), and Stargate sends no second attempt to the healthy
// listed replica: it serves only the requests Stargate placed on it first, and no retry is
// counted.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_response_that_fails_after_its_first_byte_is_not_retried() {
    const REQUESTS: usize = 8;
    let lb_dir = tempfile::tempdir().unwrap();
    let lb_config = lb_dir.path().join("lb.json");
    std::fs::write(&lb_config, r#"{"default": "round-robin"}"#).unwrap();
    let fixture = Fixture::start_with("sg-relay-midstream", |config| {
        config.lb_config_path = Some(lb_config.display().to_string());
    })
    .await;
    let healthy = Proxy::start(&fixture, "proxy-1", 0, 0).await;
    let relay = RelayReplica::start(&fixture, "relay-1", RELAY_SA, roster_of(&[&healthy]));
    relay.wait_member().await;
    let breaking = BreaksMidStream::default();
    let client =
        TunnelClient::new(fixture.tunnel_config("breaks", PROXY_SA), breaking.clone()).unwrap();
    let (tunnel, _status) = client.replica(fixture.seed()).unwrap();
    let shutdown = CancellationToken::new();
    tokio::spawn(tunnel.run(shutdown.clone()));
    fixture
        .wait_offered("both proxies", &["breaks", "proxy-1"])
        .await;

    let mut complete = 0;
    for index in 0..REQUESTS {
        let response = fixture
            .client
            .post(format!("http://{}/v1/chat/completions", fixture.http_addr))
            .header("x-model", MODEL)
            .header("x-request-id", format!("mid-{index}"))
            .header("x-input-tokens", "4")
            .json(&json!({"model": MODEL, "messages": [{"role": "user", "content": "hi"}]}))
            .send()
            .await
            .expect("the head of every response arrives");
        assert_eq!(response.status(), 200);
        match response.text().await {
            Ok(body) if body.contains("served_by") => complete += 1,
            Ok(body) => assert_eq!(body, "partial", "a truncated stream or its prefix"),
            Err(_) => {}
        }
    }
    let broken = breaking.started.load(Ordering::SeqCst);
    assert!(broken >= 1, "round-robin reached the failing replica");
    assert_eq!(
        healthy.served() + broken,
        REQUESTS,
        "no request was sent a second time"
    );
    assert_eq!(complete, healthy.served());
    assert_eq!(
        fixture.metric("proxy_retries_total", &[("model", MODEL)]),
        0.0,
        "nothing was retried"
    );
    shutdown.cancel();
    relay.stop().await;
    healthy.stop().await;
    fixture.shutdown().await;
}

// D-SG-15 (SRD SEL-11), gap 4: the penalty window is the larger of the setting (100 ms here) and
// the refusal's `x-stargate-retry-after-ms` (1500 ms), capped (600 ms). The unlisted proxy is
// refused once, still out after 300 ms (retry-after beats the setting), and offered again after
// 900 ms (the cap beats the retry-after).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_penalty_honours_retry_after_up_to_the_cap() {
    use http::StatusCode as S;
    let lb_dir = tempfile::tempdir().unwrap();
    let lb_config = lb_dir.path().join("lb.json");
    std::fs::write(&lb_config, r#"{"default": "round-robin"}"#).unwrap();
    let fixture = Fixture::start_with("sg-relay-penalty", |config| {
        config.lb_config_path = Some(lb_config.display().to_string());
        config.proxy_transport.retry.refusal_penalty = Duration::from_millis(100);
        config.proxy_transport.retry.refusal_penalty_max = Duration::from_millis(600);
    })
    .await;
    let healthy = Proxy::start(&fixture, "proxy-1", 0, 0).await;
    let relay = RelayReplica::start(&fixture, "relay-1", RELAY_SA, roster_of(&[&healthy]));
    relay.wait_member().await;
    let handler = RefusingHandler::new(
        Refusal::new(S::SERVICE_UNAVAILABLE, RetryReason::Draining).with_retry_after_ms(Some(1500)),
    );
    let shutdown = CancellationToken::new();
    handler.start(&fixture, "unlisted", &shutdown);
    fixture
        .wait_offered(
            "the listed and the unlisted proxy",
            &["proxy-1", "unlisted"],
        )
        .await;

    for index in 0..6 {
        assert_eq!(fixture.answer(&format!("first-{index}")).await.status, 200);
    }
    assert_eq!(handler.refused.load(Ordering::SeqCst), 1);
    tokio::time::sleep(Duration::from_millis(300)).await;
    for index in 0..4 {
        assert_eq!(fixture.answer(&format!("held-{index}")).await.status, 200);
    }
    assert_eq!(
        handler.refused.load(Ordering::SeqCst),
        1,
        "still out: the retry-after is longer than the setting"
    );
    tokio::time::sleep(Duration::from_millis(600)).await;
    for index in 0..6 {
        assert_eq!(fixture.answer(&format!("after-{index}")).await.status, 200);
    }
    assert_eq!(
        handler.refused.load(Ordering::SeqCst),
        2,
        "offered again: the cap is shorter than the retry-after"
    );
    shutdown.cancel();
    relay.stop().await;
    healthy.stop().await;
    fixture.shutdown().await;
}

// D-SG-15 (SRD SEL-11), D-SG-04 (SRD ING-08, SEL-08): `queue_estimate_mismatch` is a load signal,
// not a fault: it still retries on the sibling, but the replica is not penalised (the relay's
// next report corrects Stargate's estimate, and a penalty would herd traffic onto the
// sibling), so a long penalty window changes nothing for it, while a `draining` refusal from the
// same replica is penalised.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_queue_mismatch_is_not_penalised_but_a_draining_refusal_is() {
    use http::StatusCode as S;
    let lb_dir = tempfile::tempdir().unwrap();
    let lb_config = lb_dir.path().join("lb.json");
    std::fs::write(&lb_config, r#"{"default": "round-robin"}"#).unwrap();
    let fixture = Fixture::start_with("sg-relay-no-penalty", |config| {
        config.lb_config_path = Some(lb_config.display().to_string());
        config.proxy_transport.retry.refusal_penalty = Duration::from_secs(30);
    })
    .await;
    let healthy = Proxy::start(&fixture, "proxy-1", 0, 0).await;
    let relay = RelayReplica::start(&fixture, "relay-1", RELAY_SA, roster_of(&[&healthy]));
    relay.wait_member().await;
    let handler = RefusingHandler::new(Refusal::new(
        S::TOO_MANY_REQUESTS,
        RetryReason::QueueEstimateMismatch,
    ));
    let shutdown = CancellationToken::new();
    handler.start(&fixture, "unlisted", &shutdown);
    fixture
        .wait_offered(
            "the listed and the unlisted proxy",
            &["proxy-1", "unlisted"],
        )
        .await;

    for index in 0..10 {
        assert_eq!(
            fixture.answer(&format!("mismatch-{index}")).await.status,
            200
        );
    }
    assert!(
        handler.refused.load(Ordering::SeqCst) >= 3,
        "offered again and again: not penalised"
    );
    assert_eq!(
        fixture.metric(
            "proxy_replica_penalties_total",
            &[("reason", "queue_estimate_mismatch")]
        ),
        0.0
    );

    *handler.refusal.lock() = Refusal::new(S::SERVICE_UNAVAILABLE, RetryReason::Draining);
    let before = handler.refused.load(Ordering::SeqCst);
    for index in 0..10 {
        assert_eq!(
            fixture.answer(&format!("draining-{index}")).await.status,
            200
        );
    }
    assert_eq!(
        handler.refused.load(Ordering::SeqCst),
        before + 1,
        "refused once, then skipped"
    );
    assert_eq!(
        fixture.metric("proxy_replica_penalties_total", &[("reason", "draining")]),
        1.0
    );
    shutdown.cancel();
    relay.stop().await;
    healthy.stop().await;
    fixture.shutdown().await;
}
