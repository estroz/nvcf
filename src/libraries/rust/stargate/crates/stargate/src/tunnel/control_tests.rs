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

//! Tests of the Stargate side of the pool control stream (SDD 3.8 D-API-04, D-API-05; SDD 3.3
//! D-SG-07, D-SG-08, D-SG-21, D-SG-23; SDD 3.6 D-PRL-01..04; SDD 4.7 D-SEC-03, D-SEC-05,
//! D-SEC-07; SDD 3.7 D-DSC-05).
//!
//! The pool proxy here is an in-test v2 client built from pool-link's wire types: it dials the
//! reverse listener over raw QUIC, sends a v2 handshake, opens the control stream and serves
//! request streams with a fixed body naming its replica. The real client (pool-link `client`,
//! D-PXY-01) arrives in a parallel slice.

use std::collections::{BTreeMap, BTreeSet};
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use axum::body::Body;
use axum::http::{HeaderMap, HeaderValue, Method};
use bytes::Bytes;
use quinn::{Connection, Endpoint};

use stargate_protocol::control::{
    Ack, ControlFrame, DesiredState, ModelAnnouncement, ModelState, ModelStats, ModelStatus,
    PoolHello, StateUpdate, TokenRefresh, Withdraw, read_control_frame, write_control_frame,
};
use stargate_protocol::{
    HandshakeAck, HandshakeRequest, PROTOCOL_VERSION, RecvStream, SendStream,
    TunnelTransportProtocol,
};
use stargate_runtime::CriticalTaskGroup;

use super::endpoint::build_client_config;
use super::{PoolControlConfig, QuicHttpProxy, QuicTunnelConfig};
use crate::auth::issuer_registry::AllowList;
use crate::auth::{
    AuthRefusal, AuthRefusalReason, AuthResult, PoolIdentity, PoolPrincipal, PoolRight,
    WorkerAuthenticator,
};
use crate::metrics::StargateMetrics;
use crate::routing_state::{
    RegistrationIdentity, RoutedClusterSnapshot, RoutingTargetKey, StargateState,
};

const POOL_A: &str = "c1/team-a/pool";
const POOL_B: &str = "c2/team-b/pool";
const POOL_C: &str = "c3/team-c/pool";
const MODEL: &str = "m";
const STARGATE_ID: &str = "sg-test-0";
const WAIT: Duration = Duration::from_secs(3);

fn install_crypto_provider() {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
}

/// Test pool authenticator. Tokens: `pool:<pool id>` (both rights, valid one hour after the
/// test start), `pool:<pool id>@<seconds>` (valid that long after the start),
/// `serve-only:<pool id>` (no publish right) and `legacy` (a legacy worker token, no pool).
/// Revalidation uses a controllable clock and the current declared-model list.
struct PoolTokens {
    start: SystemTime,
    now: parking_lot::Mutex<SystemTime>,
    models: parking_lot::Mutex<Option<BTreeSet<String>>>,
    revoked: AtomicBool,
}

impl PoolTokens {
    fn new() -> Arc<Self> {
        let start = SystemTime::now();
        Arc::new(Self {
            start,
            now: parking_lot::Mutex::new(start),
            models: parking_lot::Mutex::new(None),
            revoked: AtomicBool::new(false),
        })
    }

    fn declare_models(&self, models: &[&str]) {
        *self.models.lock() = Some(models.iter().map(|model| (*model).to_owned()).collect());
    }

    fn advance(&self, by: Duration) {
        *self.now.lock() += by;
    }

    fn allowed_models(&self) -> Arc<AllowList> {
        Arc::new(match &*self.models.lock() {
            Some(models) => AllowList::Only(models.clone()),
            None => AllowList::All,
        })
    }

    fn principal(&self, pool_id: &str, lifetime: Duration, rights: &[PoolRight]) -> PoolPrincipal {
        let mut parts = pool_id.splitn(3, '/');
        let mut next = || parts.next().unwrap_or("").to_string();
        PoolPrincipal {
            pool_id: pool_id.to_string(),
            identity: PoolIdentity {
                cluster_id: next(),
                namespace: next(),
                service_account: next(),
            },
            issuer: "https://issuer.test".to_string(),
            region: "test".to_string(),
            scopes: BTreeMap::new(),
            rights: rights.iter().copied().collect(),
            allowed_models: self.allowed_models(),
            allowed_routing_keys: Arc::new(AllowList::Only([String::new()].into_iter().collect())),
            routing_key: None,
            expires_at: self.start + lifetime,
            pod_name: None,
            registry_revision: 1,
        }
    }
}

#[async_trait::async_trait]
impl WorkerAuthenticator for PoolTokens {
    async fn authenticate(&self, token: Option<&str>) -> anyhow::Result<AuthResult> {
        let both = [PoolRight::Serve, PoolRight::Publish];
        let principal = match token {
            Some("legacy") => return Ok(AuthResult::default()),
            Some(token) if token.starts_with("serve-only:") => self.principal(
                &token["serve-only:".len()..],
                Duration::from_secs(3600),
                &[PoolRight::Serve],
            ),
            Some(token) if token.starts_with("pool:") => {
                let rest = &token["pool:".len()..];
                let (pool_id, lifetime) = match rest.split_once('@') {
                    Some((pool_id, seconds)) => {
                        (pool_id, Duration::from_secs(seconds.parse().unwrap()))
                    }
                    None => (rest, Duration::from_secs(3600)),
                };
                if *self.now.lock() > self.start + lifetime {
                    return Err(anyhow::Error::new(AuthRefusal::new(
                        AuthRefusalReason::Expired,
                    )));
                }
                self.principal(pool_id, lifetime, &both)
            }
            _ => {
                return Err(anyhow::Error::new(AuthRefusal::new(
                    AuthRefusalReason::BadSignature,
                )));
            }
        };
        Ok(AuthResult {
            routing_key: None,
            pool: Some(Arc::new(principal)),
        })
    }

    fn revalidate_pool(
        &self,
        principal: &Arc<PoolPrincipal>,
    ) -> Result<Arc<PoolPrincipal>, AuthRefusal> {
        if self.revoked.load(Ordering::SeqCst) {
            return Err(AuthRefusal::new(AuthRefusalReason::UnknownIdentity));
        }
        if *self.now.lock() > principal.expires_at {
            return Err(AuthRefusal::new(AuthRefusalReason::Expired));
        }
        Ok(Arc::new(PoolPrincipal {
            allowed_models: self.allowed_models(),
            ..(**principal).clone()
        }))
    }

    fn revalidation_interval(&self) -> Option<Duration> {
        Some(Duration::from_millis(20))
    }

    fn expiry_close_grace(&self) -> Duration {
        Duration::from_millis(200)
    }
}

fn test_config() -> PoolControlConfig {
    PoolControlConfig {
        lease: Duration::from_millis(400),
        freshness: Duration::from_millis(500),
        heartbeat: Duration::from_millis(100),
        default_drain_deadline: Duration::from_secs(60),
        shutdown_drain: Duration::from_millis(500),
    }
}

struct Server {
    state: Arc<StargateState>,
    proxy: Arc<QuicHttpProxy>,
    addr: SocketAddr,
    tasks: CriticalTaskGroup,
    metrics: Arc<StargateMetrics>,
    tokens: Arc<PoolTokens>,
}

impl Server {
    async fn start() -> Self {
        Self::start_with(test_config()).await
    }

    async fn start_with(pool_control: PoolControlConfig) -> Self {
        install_crypto_provider();
        let metrics = StargateMetrics::new().expect("metrics should initialize");
        let state = Arc::new(StargateState::new_with_metrics(metrics.clone()));
        let tokens = PoolTokens::new();
        let config = QuicTunnelConfig {
            connect_timeout: Duration::from_secs(2),
            request_timeout: Duration::from_secs(5),
            direct_quic_connections: 1,
            tls_cert_pem: None,
            server_tls_identity: stargate_tls::ServerTlsIdentity::SelfSigned,
            server_identity_reloader: None,
            tls_reload_interval: stargate_tls::DEFAULT_TLS_RELOAD_INTERVAL,
            quic_insecure: true,
            tunnel_protocol: TunnelTransportProtocol::RawQuic,
            reverse_tunnel_liveness: Default::default(),
        };
        let proxy = Arc::new(
            QuicHttpProxy::new(config, tokens.clone())
                .expect("proxy should start")
                .with_pool_control(STARGATE_ID, pool_control),
        );
        let (tasks, _failures) = CriticalTaskGroup::new("stargate test");
        let addr = proxy
            .start_reverse_listener(
                state.clone(),
                tasks.clone(),
                None,
                std::net::UdpSocket::bind("127.0.0.1:0").expect("listener socket should bind"),
                metrics.clone(),
            )
            .await
            .expect("reverse listener should start");
        Self {
            state,
            proxy,
            addr,
            tasks,
            metrics,
            tokens,
        }
    }

    async fn cluster(&self, model: &str) -> Option<RoutedClusterSnapshot> {
        self.state
            .cluster_candidates_for_target(&RoutingTargetKey::new(None, model))
            .await
            .into_iter()
            .next()
    }

    async fn clusters(&self, model: &str) -> Vec<RoutedClusterSnapshot> {
        self.state
            .cluster_candidates_for_target(&RoutingTargetKey::new(None, model))
            .await
    }

    /// Waits until `model`'s first cluster satisfies `check` (or, with `None`, is absent).
    async fn wait_for(
        &self,
        model: &str,
        what: &str,
        check: impl Fn(Option<&RoutedClusterSnapshot>) -> bool,
    ) {
        let started = Instant::now();
        loop {
            let cluster = self.cluster(model).await;
            if check(cluster.as_ref()) {
                return;
            }
            assert!(
                started.elapsed() < WAIT,
                "timed out waiting for {what}: {cluster:?}"
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }

    fn metric(&self, name: &str, labels: &[(&str, &str)]) -> f64 {
        self.metrics
            .registry()
            .gather()
            .iter()
            .filter(|family| family.name() == format!("stargate_{name}"))
            .flat_map(|family| family.get_metric().to_vec())
            .find(|metric| {
                labels.iter().all(|(name, value)| {
                    metric
                        .get_label()
                        .iter()
                        .any(|label| label.name() == *name && label.value() == *value)
                })
            })
            .map_or(0.0, |metric| {
                if metric.get_counter().value() != 0.0 {
                    metric.get_counter().value()
                } else {
                    metric.get_gauge().value()
                }
            })
    }

    fn shutdown(&self) {
        self.tasks.begin_shutdown();
    }
}

/// An in-test v2 pool proxy replica.
struct Replica {
    _endpoint: Endpoint,
    connection: Connection,
    ack: HandshakeAck,
    control: Option<(quinn::SendStream, quinn::RecvStream)>,
    replica_id: String,
    incarnation: u64,
    revision: u64,
}

async fn handshake(
    addr: SocketAddr,
    request: &HandshakeRequest,
) -> (Endpoint, Connection, HandshakeAck) {
    let mut endpoint = Endpoint::client("127.0.0.1:0".parse().unwrap()).expect("client endpoint");
    endpoint.set_default_client_config(
        build_client_config(None, true, TunnelTransportProtocol::RawQuic).expect("client config"),
    );
    let connection = endpoint
        .connect(addr, "stargate")
        .expect("connect")
        .await
        .expect("listener accepts the connection");
    let (mut send, mut recv) = connection.open_bi().await.expect("handshake stream");
    stargate_protocol::write_handshake(&mut send, request)
        .await
        .expect("write handshake");
    send.finish().expect("finish handshake");
    let ack = stargate_protocol::read_handshake_ack(&mut recv)
        .await
        .expect("read handshake ack");
    (endpoint, connection, ack)
}

fn v2_request(token: &str, replica_id: &str, incarnation: u64) -> HandshakeRequest {
    HandshakeRequest {
        inference_server_id: replica_id.to_string(),
        auth_token: Some(token.to_string()),
        protocol_version: PROTOCOL_VERSION,
        replica_id: Some(replica_id.to_string()),
        incarnation,
    }
}

/// Serves Stargate's request streams with `200` and the body `replica:<id>`.
fn serve_requests(connection: Connection, replica_id: String) {
    tokio::spawn(async move {
        while let Ok((send, recv)) = connection.accept_bi().await {
            let replica_id = replica_id.clone();
            tokio::spawn(async move {
                let mut recv = RecvStream::new(recv);
                if recv.recv_header().await.is_err() {
                    return;
                }
                let mut send = SendStream::new(send);
                let mut headers = HeaderMap::new();
                headers.insert("x-status", HeaderValue::from_static("200"));
                let _ = send.send_header(headers).await;
                let _ = send
                    .send_body(Bytes::from(format!("replica:{replica_id}")))
                    .await;
                let _ = send.finish();
            });
        }
    });
}

impl Replica {
    /// Handshakes and opens the control stream; `Err` carries the NACK reason.
    async fn connect(
        addr: SocketAddr,
        token: &str,
        replica_id: &str,
        incarnation: u64,
    ) -> Result<Self, String> {
        let (endpoint, connection, ack) =
            handshake(addr, &v2_request(token, replica_id, incarnation)).await;
        if !ack.accepted {
            return Err(ack.reason);
        }
        serve_requests(connection.clone(), replica_id.to_string());
        let control = connection.open_bi().await.expect("control stream");
        Ok(Self {
            _endpoint: endpoint,
            connection,
            ack,
            control: Some(control),
            replica_id: replica_id.to_string(),
            incarnation,
            revision: 0,
        })
    }

    async fn join(addr: SocketAddr, pool_id: &str, replica_id: &str, incarnation: u64) -> Self {
        let mut replica = Self::connect(addr, &format!("pool:{pool_id}"), replica_id, incarnation)
            .await
            .expect("v2 handshake accepted");
        let ack = replica.hello(&[MODEL]).await;
        assert_eq!(ack.rejected_reason, None, "hello accepted");
        replica
    }

    fn hello_frame(&mut self, models: &[&str]) -> PoolHello {
        self.revision += 1;
        PoolHello {
            replica_id: self.replica_id.clone(),
            incarnation: self.incarnation,
            revision: self.revision,
            backend_kind: "dynamo".to_string(),
            features: vec!["kv_aware_selection".to_string()],
            routing_key: None,
            models: models
                .iter()
                .map(|name| ModelAnnouncement {
                    name: (*name).to_string(),
                    metadata: Vec::new(),
                })
                .collect(),
            desired_state: Some(DesiredState::Active),
            drain_deadline_unix_ms: None,
            weight: None,
            connected_stargates: vec![STARGATE_ID.to_string()],
        }
    }

    async fn hello(&mut self, models: &[&str]) -> Ack {
        let hello = self.hello_frame(models);
        self.send(ControlFrame::PoolHello(hello)).await
    }

    async fn update(&mut self, models: Vec<ModelState>) -> Ack {
        self.revision += 1;
        let update = StateUpdate {
            revision: self.revision,
            models,
            observed_at_unix_ms: Some(now_unix_ms()),
        };
        self.send(ControlFrame::StateUpdate(update)).await
    }

    async fn send(&mut self, frame: ControlFrame) -> Ack {
        let (send, _) = self.control.as_mut().expect("control stream open");
        write_control_frame(send, &frame)
            .await
            .expect("write control frame");
        match self.recv().await {
            ControlFrame::Ack(ack) => ack,
            other => panic!("expected an ack, got {other}"),
        }
    }

    async fn recv(&mut self) -> ControlFrame {
        let (_, recv) = self.control.as_mut().expect("control stream open");
        tokio::time::timeout(WAIT, read_control_frame(recv))
            .await
            .expect("control frame in time")
            .expect("control frame decodes")
            .expect("control stream open")
    }

    fn close(&self) {
        self.connection.close(0u32.into(), b"test");
    }
}

fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64
}

fn share(model: &str, queue: u64, running: u64, input_tps: f64) -> ModelState {
    ModelState {
        model: model.to_string(),
        status: Some(ModelStatus::Active),
        stats: Some(ModelStats {
            queue_size: Some(queue),
            queued_input_size: Some(queue * 10),
            num_running_queries: Some(running),
            last_mean_input_tps: Some(input_tps),
            max_input_tps: Some(input_tps),
            ..ModelStats::default()
        }),
        ..ModelState::default()
    }
}

async fn wait_until(what: &str, mut check: impl FnMut() -> bool) {
    let started = Instant::now();
    while !check() {
        assert!(started.elapsed() < WAIT, "timed out waiting for {what}");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

// D-API-04 (SRD PXY-01, SVC-04): a v2 pool proxy gets the v2 ack; v1 clients get the unchanged
// v1 ack; a v2 offer without a pool identity is served as v1; a malformed v2 handshake is
// refused.
#[tokio::test]
async fn v2_handshake_gets_v2_ack_and_v1_ack_is_unchanged() {
    let server = Server::start().await;
    let replica = Replica::connect(server.addr, &format!("pool:{POOL_A}"), "r1", 100)
        .await
        .expect("v2 handshake accepted");
    assert_eq!(
        replica.ack,
        HandshakeAck {
            accepted: true,
            reason: String::new(),
            protocol_version: 2,
            stargate_id: Some(STARGATE_ID.to_string()),
            lease_ms: 400,
            heartbeat_ms: 100,
        }
    );
    assert!(!replica.ack.is_legacy());

    // v1: a released Pylon attaching to its gRPC registration.
    let _registrations: Vec<_> = ["legacy-1", "legacy-2"]
        .into_iter()
        .map(|id| {
            server
                .state
                .begin_registration(&RegistrationIdentity {
                    inference_server_id: id.to_string(),
                    cluster_id: id.to_string(),
                    inference_server_url: "http://127.0.0.1:1".to_string(),
                    routing_key: None,
                    reverse_tunnel: true,
                    pool_id: None,
                })
                .expect("legacy registration")
        })
        .collect();
    let v1_ack = HandshakeAck {
        accepted: true,
        reason: String::new(),
        ..Default::default()
    };
    let (_endpoint, _connection, ack) = handshake(
        server.addr,
        &HandshakeRequest {
            inference_server_id: "legacy-1".to_string(),
            auth_token: Some("legacy".to_string()),
            ..Default::default()
        },
    )
    .await;
    assert_eq!(ack, v1_ack, "v1 clients get the released ack");
    assert!(ack.is_legacy());

    // A v2 offer with a legacy token has no pool to bind a control stream to: served as v1.
    let (_endpoint2, _connection2, ack) =
        handshake(server.addr, &v2_request("legacy", "legacy-2", 7)).await;
    assert_eq!(ack, v1_ack);

    // A v2 handshake without an incarnation is refused before authentication.
    let (_endpoint3, _connection3, ack) =
        handshake(server.addr, &v2_request(&format!("pool:{POOL_A}"), "r9", 0)).await;
    assert!(!ack.accepted);
    assert!(ack.reason.contains("incarnation 0"), "{}", ack.reason);
    server.shutdown();
}

// D-PRL-01 (SRD PRL-01), D-PRL-03 (SRD PRL-03), D-PRL-04 (SRD PRL-04), D-SG-07 (SRD PRL-04): two
// replicas' hellos and updates make the pool routable as one cluster whose stats are the sum
// of the two shares, each counted once; requests reach each replica over its own tunnel.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn two_replicas_make_the_pool_routable_without_double_counting() {
    let server = Server::start().await;
    let mut r1 = Replica::join(server.addr, POOL_A, "r1", 100).await;
    let mut r2 = Replica::join(server.addr, POOL_A, "r2", 100).await;
    assert!(
        server.cluster(MODEL).await.is_none(),
        "announced but without state: known, not routable"
    );
    assert!(
        server
            .state
            .has_registered_model_for_target(&RoutingTargetKey::new(None, MODEL))
    );
    assert_eq!(
        r1.update(vec![share(MODEL, 2, 4, 100.0)])
            .await
            .rejected_reason,
        None
    );
    assert_eq!(
        r2.update(vec![share(MODEL, 3, 5, 200.0)])
            .await
            .rejected_reason,
        None
    );
    server
        .wait_for(MODEL, "both replicas routable", |cluster| {
            cluster.is_some_and(|cluster| cluster.active_backend_count == 2)
        })
        .await;
    let assert_sums = |cluster: &RoutedClusterSnapshot| {
        assert_eq!(cluster.cluster_id, POOL_A, "the pool ID is the cluster");
        assert_eq!(cluster.active_backend_count, 2);
        assert_eq!(cluster.stats.queue_size, 5);
        assert_eq!(cluster.stats.queued_input_size, 50);
        assert_eq!(cluster.stats.num_running_queries, 9);
        assert_eq!(cluster.stats.last_mean_input_tps, 300.0);
        assert_eq!(cluster.drain_deadline, None);
    };
    assert_sums(&server.cluster(MODEL).await.unwrap());
    assert_eq!(server.clusters(MODEL).await.len(), 1);

    // Heartbeats and repeated identical state never count a replica twice.
    for _ in 0..3 {
        r1.update(Vec::new()).await;
        r1.update(vec![share(MODEL, 2, 4, 100.0)]).await;
    }
    assert_sums(&server.cluster(MODEL).await.unwrap());
    assert_eq!(server.metric("pool_members", &[("pool_id", POOL_A)]), 2.0);
    assert_eq!(
        server.metric("pool_coverage_stargates", &[("pool_id", POOL_A)]),
        1.0
    );

    // Each backend reaches its own replica through its own tunnel.
    let mut reached = BTreeSet::new();
    for backend in server
        .state
        .candidates_for_target(&RoutingTargetKey::new(None, MODEL))
        .await
    {
        let mut headers = HeaderMap::new();
        headers.insert("x-request-id", HeaderValue::from_static("req-1"));
        headers.insert("x-model", HeaderValue::from_static(MODEL));
        headers.insert("x-input-tokens", HeaderValue::from_static("1"));
        let response = server
            .proxy
            .proxy_request_streaming(
                &backend.registration,
                Method::POST,
                "/v1/chat/completions",
                headers,
                Body::empty(),
            )
            .await
            .expect("request through the pool tunnel");
        let mut body = response.body_stream;
        let mut bytes = Vec::new();
        while let Some(chunk) = body.recv_body().await.unwrap() {
            bytes.extend_from_slice(&chunk);
        }
        let text = String::from_utf8(bytes).unwrap();
        assert_eq!(text, format!("replica:{}", backend.inference_server_id));
        reached.insert(text);
    }
    assert_eq!(reached.len(), 2);
    assert!(
        server.metric(
            "pool_control_frames_total",
            &[("frame", "state_update"), ("result", "applied")]
        ) >= 8.0
    );
    server.shutdown();
}

// D-SG-08 (SRD DSC-06, DSC-07, PRL-02), D-PRL-04 (SRD PRL-04): a restarted replica (higher
// incarnation) replaces its old share, and a lower incarnation is refused.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn restarted_replica_replaces_its_share_and_stale_incarnation_is_refused() {
    let server = Server::start().await;
    let mut old = Replica::join(server.addr, POOL_A, "r1", 100).await;
    let mut other = Replica::join(server.addr, POOL_A, "r2", 100).await;
    old.update(vec![share(MODEL, 2, 2, 100.0)]).await;
    other.update(vec![share(MODEL, 3, 3, 100.0)]).await;
    server
        .wait_for(MODEL, "two replicas", |cluster| {
            cluster.is_some_and(|cluster| cluster.stats.queue_size == 5)
        })
        .await;

    let mut restarted = Replica::join(server.addr, POOL_A, "r1", 200).await;
    restarted.update(vec![share(MODEL, 7, 7, 100.0)]).await;
    server
        .wait_for(
            MODEL,
            "the restarted share replacing the old one",
            |cluster| {
                cluster.is_some_and(|cluster| {
                    cluster.active_backend_count == 2 && cluster.stats.queue_size == 10
                })
            },
        )
        .await;
    // The superseded tunnel is idle, so Stargate closes it.
    tokio::time::timeout(WAIT, old.connection.closed())
        .await
        .expect("superseded tunnel closes");
    assert_eq!(server.metric("pool_members", &[("pool_id", POOL_A)]), 2.0);

    let refused = Replica::connect(server.addr, &format!("pool:{POOL_A}"), "r1", 150).await;
    assert!(
        refused
            .as_ref()
            .err()
            .is_some_and(|reason| reason.contains("stale incarnation")),
        "{:?}",
        refused.err()
    );
    let cluster = server.cluster(MODEL).await.unwrap();
    assert_eq!(cluster.stats.queue_size, 10);
    server.shutdown();
}

// D-SG-08 (SRD DSC-14), D-PRL-03 (SRD PRL-03): a revision that is not newer is acked without
// being applied; an empty update with the current revision is a heartbeat; state before a
// hello is refused.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn stale_revision_is_acked_without_being_applied() {
    let server = Server::start().await;
    let mut early = Replica::connect(server.addr, &format!("pool:{POOL_A}"), "r0", 1)
        .await
        .unwrap();
    let ack = early.update(vec![share(MODEL, 1, 1, 1.0)]).await;
    assert!(
        ack.rejected_reason
            .as_deref()
            .is_some_and(|reason| reason.contains("not a member")),
        "{ack:?}"
    );

    let mut replica = Replica::join(server.addr, POOL_A, "r1", 100).await;
    replica.revision = 4;
    let ack = replica.update(vec![share(MODEL, 2, 2, 100.0)]).await;
    assert_eq!(ack.accepted_revision, 5);
    server
        .wait_for(MODEL, "applied state", |cluster| {
            cluster.is_some_and(|cluster| cluster.stats.queue_size == 2)
        })
        .await;

    for stale_revision in [4, 5] {
        let ack = replica
            .send(ControlFrame::StateUpdate(StateUpdate {
                revision: stale_revision,
                models: vec![share(MODEL, 9, 9, 100.0)],
                observed_at_unix_ms: Some(now_unix_ms()),
            }))
            .await;
        assert_eq!(ack.accepted_revision, 5);
        assert_eq!(
            ack.rejected_reason, None,
            "stale frames are acked, not rejected"
        );
    }
    let heartbeat = replica
        .send(ControlFrame::StateUpdate(StateUpdate {
            revision: 5,
            models: Vec::new(),
            observed_at_unix_ms: Some(now_unix_ms()),
        }))
        .await;
    assert_eq!(heartbeat.accepted_revision, 5);
    assert_eq!(server.cluster(MODEL).await.unwrap().stats.queue_size, 2);
    assert_eq!(
        server.metric(
            "pool_control_frames_total",
            &[("frame", "state_update"), ("result", "stale")]
        ),
        2.0
    );
    assert_eq!(
        server.metric(
            "pool_control_frames_total",
            &[("frame", "state_update"), ("result", "rejected")]
        ),
        1.0
    );
    server.shutdown();
}

// D-SG-07 (SRD SEL-04): a value older than the freshness window counts as missing (the share
// stops being offered; it is never offered with zeros), and a heartbeat renews it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn values_go_missing_after_the_freshness_window() {
    let server = Server::start().await;
    let mut replica = Replica::join(server.addr, POOL_A, "r1", 100).await;
    replica.update(vec![share(MODEL, 2, 2, 100.0)]).await;
    server
        .wait_for(MODEL, "fresh share routable", |cluster| cluster.is_some())
        .await;
    let fresh_since = Instant::now();
    server
        .wait_for(MODEL, "stale share missing", |cluster| cluster.is_none())
        .await;
    assert!(
        fresh_since.elapsed() >= Duration::from_millis(300),
        "the share stayed fresh for its window"
    );
    assert!(
        server
            .state
            .has_registered_model_for_target(&RoutingTargetKey::new(None, MODEL)),
        "a stale model is unknown load, not an unknown model"
    );

    replica.update(Vec::new()).await;
    server
        .wait_for(MODEL, "a heartbeat renews the share", |cluster| {
            cluster.is_some_and(|cluster| cluster.stats.queue_size == 2)
        })
        .await;

    // Stats observed long before they arrived are stale on arrival.
    let mut old_stats = share(MODEL, 4, 4, 100.0);
    old_stats.stats_observed_at_unix_ms = Some(now_unix_ms() - 60_000);
    replica.update(vec![old_stats]).await;
    server
        .wait_for(MODEL, "stats stale on arrival", |cluster| cluster.is_none())
        .await;
    server.shutdown();
}

// D-SG-08 (SRD DSC-06, DSC-07), D-PRL-02 (SRD PRL-02): after the last control stream closes the
// pool stays a member for the lease, a reconnect within it resumes the pool, and then it
// expires.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn lease_outlives_the_last_control_stream_then_expires() {
    let server = Server::start().await;
    let mut replica = Replica::join(server.addr, POOL_A, "r1", 100).await;
    replica.update(vec![share(MODEL, 2, 2, 100.0)]).await;
    server
        .wait_for(MODEL, "routable", |cluster| cluster.is_some())
        .await;

    replica.close();
    server
        .wait_for(MODEL, "share dropped with its tunnel", |cluster| {
            cluster.is_none()
        })
        .await;
    let pools = server.state.pools();
    assert!(pools.contains(POOL_A), "leased pool stays in the view");
    assert_eq!(pools.member_count(POOL_A), Some(0));

    // Reconnecting within the lease resumes the pool.
    let mut back = Replica::join(server.addr, POOL_A, "r1", 100).await;
    back.update(vec![share(MODEL, 3, 3, 100.0)]).await;
    tokio::time::sleep(Duration::from_millis(600)).await;
    assert!(pools.contains(POOL_A), "the reconnect cancelled the lease");
    assert_eq!(
        server.metric("pool_lease_expiries_total", &[("pool_id", POOL_A)]),
        0.0
    );

    let closed_at = Instant::now();
    back.close();
    wait_until("lease expiry", || !pools.contains(POOL_A)).await;
    assert!(
        closed_at.elapsed() >= Duration::from_millis(350),
        "expired after the lease"
    );
    assert_eq!(
        server.metric("pool_lease_expiries_total", &[("pool_id", POOL_A)]),
        1.0
    );
    assert_eq!(server.metric("pool_members", &[("pool_id", POOL_A)]), 0.0);
    server.shutdown();
}

// D-SG-08 (SRD DSC-07), D-PRL-02 (SRD PRL-02): withdraw ends the pool's membership at once,
// every replica included, with no lease; a replica rejoins only with a new hello.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn withdraw_removes_the_pool_at_once() {
    let server = Server::start().await;
    let mut r1 = Replica::join(server.addr, POOL_A, "r1", 100).await;
    let mut r2 = Replica::join(server.addr, POOL_A, "r2", 100).await;
    r1.update(vec![share(MODEL, 2, 2, 100.0)]).await;
    r2.update(vec![share(MODEL, 3, 3, 100.0)]).await;
    server
        .wait_for(MODEL, "both routable", |cluster| {
            cluster.is_some_and(|cluster| cluster.active_backend_count == 2)
        })
        .await;

    let ack = r1
        .send(ControlFrame::Withdraw(Withdraw {
            reason: "declaration deleted".to_string(),
        }))
        .await;
    assert_eq!(ack.rejected_reason, None);
    assert!(
        !server.state.pools().contains(POOL_A),
        "no lease after a withdraw"
    );
    server
        .wait_for(MODEL, "every replica's routes gone", |cluster| {
            cluster.is_none()
        })
        .await;
    let ack = r2.update(vec![share(MODEL, 3, 3, 100.0)]).await;
    assert!(ack.rejected_reason.is_some(), "no longer a member");

    assert_eq!(r2.hello(&[MODEL]).await.rejected_reason, None);
    r2.update(vec![share(MODEL, 3, 3, 100.0)]).await;
    server
        .wait_for(MODEL, "rejoined", |cluster| {
            cluster.is_some_and(|cluster| cluster.active_backend_count == 1)
        })
        .await;
    server.shutdown();
}

// D-SEC-07 (SRD PSA-11), D-PRL-03 (SRD PRL-03): models the namespace does not declare are
// refused, and state for models a replica did not announce is ignored and counted.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn undeclared_models_are_refused() {
    let server = Server::start().await;
    server.tokens.declare_models(&[MODEL]);
    let mut replica = Replica::connect(server.addr, &format!("pool:{POOL_A}"), "r1", 100)
        .await
        .unwrap();
    assert_eq!(replica.hello(&[MODEL, "x"]).await.rejected_reason, None);
    replica
        .update(vec![
            share(MODEL, 1, 1, 100.0),
            share("x", 1, 1, 100.0),
            share("y", 1, 1, 100.0),
        ])
        .await;
    server
        .wait_for(MODEL, "declared model routable", |cluster| {
            cluster.is_some()
        })
        .await;
    for model in ["x", "y"] {
        assert!(server.cluster(model).await.is_none());
        assert!(
            !server
                .state
                .has_registered_model_for_target(&RoutingTargetKey::new(None, model)),
            "{model} is never registered"
        );
    }
    assert_eq!(
        server.metric(
            "pool_control_ignored_models_total",
            &[("pool_id", POOL_A), ("reason", "undeclared")]
        ),
        1.0
    );
    assert_eq!(
        server.metric(
            "pool_control_ignored_models_total",
            &[("pool_id", POOL_A), ("reason", "unannounced")]
        ),
        2.0
    );

    // Narrowing the declaration applies to the live stream at the next revalidation.
    server.tokens.declare_models(&[]);
    server
        .wait_for(MODEL, "narrowed declaration", |cluster| cluster.is_none())
        .await;
    server.shutdown();
}

// D-SEC-05 (SRD PSA-08, PSA-09, PSA-10, DSC-10): the control stream is bound to the handshake's
// pool: replica IDs are scoped per pool, a token refresh for another pool, another routing key,
// another replica identity or a missing publish right are refused, and a pool uses one
// membership path.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cross_pool_binding_is_refused() {
    let server = Server::start().await;
    let mut a = Replica::join(server.addr, POOL_A, "r1", 100).await;
    a.update(vec![share(MODEL, 2, 2, 100.0)]).await;
    // Pool B uses the same replica ID: its own backend in its own cluster, A is untouched.
    let mut b = Replica::join(server.addr, POOL_B, "r1", 999).await;
    b.update(vec![share(MODEL, 5, 5, 100.0)]).await;
    let started = Instant::now();
    loop {
        let clusters = server.clusters(MODEL).await;
        if clusters.len() == 2 {
            let mut by_pool: Vec<_> = clusters
                .iter()
                .map(|cluster| (cluster.cluster_id.clone(), cluster.stats.queue_size))
                .collect();
            by_pool.sort();
            assert_eq!(
                by_pool,
                vec![(POOL_A.to_string(), 2), (POOL_B.to_string(), 5)]
            );
            break;
        }
        assert!(
            started.elapsed() < WAIT,
            "both pools routable: {clusters:?}"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    let ack = a
        .send(ControlFrame::TokenRefresh(TokenRefresh {
            token: format!("pool:{POOL_B}"),
        }))
        .await;
    assert!(
        ack.rejected_reason
            .as_deref()
            .is_some_and(|reason| reason.contains("same pool")),
        "{ack:?}"
    );
    let mut hello = a.hello_frame(&[MODEL]);
    hello.routing_key = Some("tenant-b".to_string());
    assert!(
        a.send(ControlFrame::PoolHello(hello))
            .await
            .rejected_reason
            .is_some()
    );
    let mut hello = a.hello_frame(&[MODEL]);
    hello.replica_id = "r2".to_string();
    assert!(
        a.send(ControlFrame::PoolHello(hello))
            .await
            .rejected_reason
            .is_some()
    );

    let mut serve_only = Replica::connect(server.addr, &format!("serve-only:{POOL_C}"), "r1", 1)
        .await
        .expect("serving is authorized");
    assert!(serve_only.hello(&[MODEL]).await.rejected_reason.is_some());

    // One membership path per pool, both ways.
    let registered = |pool_id: &str, id: &str| RegistrationIdentity {
        inference_server_id: id.to_string(),
        cluster_id: pool_id.to_string(),
        inference_server_url: "http://127.0.0.1:1".to_string(),
        routing_key: None,
        reverse_tunnel: true,
        pool_id: Some(pool_id.to_string()),
    };
    assert!(
        server
            .state
            .begin_registration(&registered(POOL_A, "grpc-1"))
            .is_err()
    );
    let grpc = server
        .state
        .begin_registration(&registered(POOL_C, "grpc-1"))
        .expect("pool C is not on the control stream");
    let refused = Replica::connect(server.addr, &format!("pool:{POOL_C}"), "r7", 1).await;
    assert!(
        refused
            .as_ref()
            .err()
            .is_some_and(|reason| reason.contains("registration stream")),
        "{:?}",
        refused.err()
    );
    server.state.end_registration(grpc).await;
    assert_eq!(server.cluster(MODEL).await.map(|_| ()), Some(()));
    server.shutdown();
}

// D-SEC-03 (SRD PSA-02, PSA-06): a refreshed token moves the connection's expiry forward, so
// the expiry close no longer fires.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn token_refresh_extends_the_connection_expiry() {
    let server = Server::start().await;
    let mut replica = Replica::connect(server.addr, &format!("pool:{POOL_A}@3600"), "r1", 100)
        .await
        .unwrap();
    replica.hello(&[MODEL]).await;
    replica.update(vec![share(MODEL, 2, 2, 100.0)]).await;
    let ack = replica
        .send(ControlFrame::TokenRefresh(TokenRefresh {
            token: format!("pool:{POOL_A}@10800"),
        }))
        .await;
    assert_eq!(ack.rejected_reason, None);

    server.tokens.advance(Duration::from_secs(2 * 3600));
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(
        replica.connection.close_reason().is_none(),
        "the refreshed credential keeps the tunnel open past the old expiry"
    );
    replica.update(Vec::new()).await;
    assert!(server.cluster(MODEL).await.is_some(), "still routable");
    server.shutdown();
}

// D-SEC-03 (SRD PSA-06), D-SEC-06 (SRD PSA-12): a refused refresh keeps the old credential, so
// the expiry close still fires at its expiry.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn failed_token_refresh_leaves_the_expiry_close_in_place() {
    let server = Server::start().await;
    let mut replica = Replica::connect(server.addr, &format!("pool:{POOL_A}@3600"), "r1", 100)
        .await
        .unwrap();
    replica.hello(&[MODEL]).await;
    replica.update(vec![share(MODEL, 2, 2, 100.0)]).await;
    let ack = replica
        .send(ControlFrame::TokenRefresh(TokenRefresh {
            token: "not-a-token".to_string(),
        }))
        .await;
    assert!(
        ack.rejected_reason
            .as_deref()
            .is_some_and(|reason| reason.contains("bad_signature")),
        "{ack:?}"
    );
    assert!(
        replica.connection.close_reason().is_none(),
        "the current token is still valid"
    );

    server.tokens.advance(Duration::from_secs(2 * 3600));
    tokio::time::timeout(WAIT, replica.connection.closed())
        .await
        .expect("the expired tunnel closes");
    server
        .wait_for(
            MODEL,
            "routes gone with the expired credential",
            |cluster| cluster.is_none(),
        )
        .await;
    server.shutdown();
}

// D-SG-21 (SRD RES-08, DSC-03, SVC-03): on graceful shutdown each control stream gets goAway
// with the drain deadline, the replica takes no new request, and its tunnel closes with
// StreamStopCode::GoAway once idle.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn go_away_on_graceful_shutdown() {
    let server = Server::start().await;
    let mut replica = Replica::join(server.addr, POOL_A, "r1", 100).await;
    replica.update(vec![share(MODEL, 2, 2, 100.0)]).await;
    server
        .wait_for(MODEL, "routable", |cluster| cluster.is_some())
        .await;

    let before = now_unix_ms();
    server.shutdown();
    match replica.recv().await {
        ControlFrame::GoAway(go_away) => {
            let deadline = go_away.drain_deadline_unix_ms.expect("drain deadline");
            assert!(
                deadline >= before + 400 && deadline <= now_unix_ms() + 600,
                "{deadline}"
            );
        }
        other => panic!("expected goAway, got {other}"),
    }
    server
        .wait_for(MODEL, "no new requests after goAway", |cluster| {
            cluster.is_none()
        })
        .await;
    let error = tokio::time::timeout(WAIT, replica.connection.closed())
        .await
        .expect("the tunnel closes once idle");
    match error {
        quinn::ConnectionError::ApplicationClosed(close) => {
            assert_eq!(
                close.error_code,
                quinn::VarInt::from_u32(3),
                "StreamStopCode::GoAway"
            );
        }
        other => panic!("expected an application close, got {other:?}"),
    }
    tokio::time::timeout(WAIT, server.tasks.wait())
        .await
        .expect("shutdown completes");
}

// D-SG-23 (SRD MDL-07, UC-3): an announced drain reaches the pool's snapshot (placement reads
// it); a replica reporting `draining` keeps serving continuing turns while the pool drains; at
// the deadline the pool takes nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn announced_drain_reaches_placement_and_ends_at_its_deadline() {
    let server = Server::start().await;
    let mut replica = Replica::join(server.addr, POOL_A, "r1", 100).await;
    replica.update(vec![share(MODEL, 2, 2, 100.0)]).await;
    server
        .wait_for(MODEL, "routable", |cluster| cluster.is_some())
        .await;

    let mut hello = replica.hello_frame(&[MODEL]);
    hello.desired_state = Some(DesiredState::Draining);
    hello.drain_deadline_unix_ms = Some(now_unix_ms() + 400);
    assert_eq!(
        replica
            .send(ControlFrame::PoolHello(hello))
            .await
            .rejected_reason,
        None
    );
    let mut draining = share(MODEL, 2, 2, 100.0);
    draining.status = Some(ModelStatus::Draining);
    replica.update(vec![draining]).await;
    server
        .wait_for(MODEL, "drain deadline in the snapshot", |cluster| {
            cluster.is_some_and(|cluster| cluster.drain_deadline.is_some())
        })
        .await;
    server
        .wait_for(MODEL, "nothing after the deadline", |cluster| {
            cluster.is_none()
        })
        .await;
    server.shutdown();
}
