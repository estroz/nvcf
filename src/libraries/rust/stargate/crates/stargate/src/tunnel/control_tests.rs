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
//! D-SG-07, D-SG-08, D-SG-21; SDD 3.4 D-SG-23 top-down drains, end to end from a drain entry to
//! placement; SDD 3.6 D-PRL-01..04; SDD 4.7 D-SEC-03, D-SEC-05, D-SEC-07; SDD 3.7 D-DSC-05).
//!
//! The pool proxy here is an in-test v2 client built from pool-link's wire types: it dials the
//! reverse listener over raw QUIC, sends a v2 handshake, opens the control stream and serves
//! request streams with a fixed body naming its replica. The real client (pool-link `client`,
//! D-PXY-01) arrives in a parallel slice.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use axum::body::Body;
use axum::http::{HeaderMap, HeaderValue, Method};
use bytes::Bytes;
use futures::StreamExt;
use quinn::{Connection, Endpoint};
use stargate_proto::pb::{
    InferenceServerModelRegistration, InferenceServerRegistration, InferenceServerStatus,
};
use tokio_util::sync::CancellationToken;

use stargate_protocol::control::{
    Ack, ControlFrame, DesiredState, Drain, ModelAnnouncement, ModelState, ModelStats, ModelStatus,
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
    AuthPurpose, AuthRefusal, AuthRefusalReason, AuthResult, PoolIdentity, PoolPrincipal,
    PoolRight, WorkerAuthenticator,
};
use crate::control_plane::{
    RegistrationConnectionConfig, ReverseTunnelRegistrationConfig,
    process_registration_stream_for_test,
};
use crate::drains::tests::entry_yaml;
use crate::drains::{DrainSourceKind, Drains};
use crate::load_balancer::{DrainState, pool_drain_state};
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

/// Test pool authenticator. Tokens:
/// - `pool:<pool id>[@<seconds>][#<routing key>]`: the pool's identity with the identity's
///   current rights ([`Self::set_rights`], both by default), valid one hour (or `<seconds>`)
///   after the test start, bound to `<routing key>` (unscoped without one);
/// - `serve-only:<pool id>`: an identity that only holds `serve`;
/// - `legacy`: a legacy worker token (no pool).
///
/// `authenticate_for` refuses a purpose the identity lacks a right for (`missing_right`), as
/// the real projected authenticator does. Revalidation uses a controllable clock, the current
/// rights and the current declared-model list.
struct PoolTokens {
    start: SystemTime,
    now: parking_lot::Mutex<SystemTime>,
    models: parking_lot::Mutex<Option<BTreeSet<String>>>,
    rights: parking_lot::Mutex<BTreeSet<PoolRight>>,
    revalidation: parking_lot::Mutex<Option<Duration>>,
    revoked: AtomicBool,
    /// Authenticate without checking the purpose's rights, like an authenticator that has no
    /// separate rights; the session must still never widen or keep rights on a refresh.
    ignore_purpose: AtomicBool,
    /// When set, the next revalidation blocks this long: it holds the session inside a
    /// revalidation tick, so a test can make a tick span a freshness transition.
    stall_next_revalidation: parking_lot::Mutex<Option<Duration>>,
}

impl PoolTokens {
    fn new() -> Arc<Self> {
        let start = SystemTime::now();
        Arc::new(Self {
            start,
            now: parking_lot::Mutex::new(start),
            models: parking_lot::Mutex::new(None),
            rights: parking_lot::Mutex::new([PoolRight::Serve, PoolRight::Publish].into()),
            revalidation: parking_lot::Mutex::new(Some(Duration::from_millis(20))),
            revoked: AtomicBool::new(false),
            ignore_purpose: AtomicBool::new(false),
            stall_next_revalidation: parking_lot::Mutex::new(None),
        })
    }

    fn declare_models(&self, models: &[&str]) {
        *self.models.lock() = Some(models.iter().map(|model| (*model).to_owned()).collect());
    }

    fn set_rights(&self, rights: &[PoolRight]) {
        *self.rights.lock() = rights.iter().copied().collect();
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

    fn principal(
        &self,
        pool_id: &str,
        lifetime: Duration,
        rights: BTreeSet<PoolRight>,
        routing_key: Option<&str>,
    ) -> PoolPrincipal {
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
            rights,
            allowed_models: self.allowed_models(),
            allowed_routing_keys: Arc::new(AllowList::Only(
                [routing_key.unwrap_or("").to_string()]
                    .into_iter()
                    .collect(),
            )),
            routing_key: routing_key.map(ToOwned::to_owned),
            expires_at: self.start + lifetime,
            pod_name: None,
            registry_revision: 1,
        }
    }
}

fn refused(reason: AuthRefusalReason) -> anyhow::Error {
    anyhow::Error::new(AuthRefusal::new(reason))
}

#[async_trait::async_trait]
impl WorkerAuthenticator for PoolTokens {
    async fn authenticate(&self, token: Option<&str>) -> anyhow::Result<AuthResult> {
        self.authenticate_for(token, AuthPurpose::ServeAndPublish)
            .await
    }

    async fn authenticate_for(
        &self,
        token: Option<&str>,
        purpose: AuthPurpose,
    ) -> anyhow::Result<AuthResult> {
        let principal = match token {
            Some("legacy") => return Ok(AuthResult::default()),
            Some(token) if token.starts_with("serve-only:") => self.principal(
                &token["serve-only:".len()..],
                Duration::from_secs(3600),
                [PoolRight::Serve].into(),
                None,
            ),
            Some(token) if token.starts_with("pool:") => {
                let rest = &token["pool:".len()..];
                let (rest, routing_key) = match rest.split_once('#') {
                    Some((rest, key)) => (rest, Some(key)),
                    None => (rest, None),
                };
                let (pool_id, lifetime) = match rest.split_once('@') {
                    Some((pool_id, seconds)) => {
                        (pool_id, Duration::from_secs(seconds.parse().unwrap()))
                    }
                    None => (rest, Duration::from_secs(3600)),
                };
                if *self.now.lock() > self.start + lifetime {
                    return Err(refused(AuthRefusalReason::Expired));
                }
                let rights = self.rights.lock().clone();
                self.principal(pool_id, lifetime, rights, routing_key)
            }
            _ => return Err(refused(AuthRefusalReason::BadSignature)),
        };
        if !self.ignore_purpose.load(Ordering::SeqCst)
            && !purpose
                .required_rights()
                .iter()
                .all(|right| principal.rights.contains(right))
        {
            return Err(refused(AuthRefusalReason::MissingRight));
        }
        Ok(AuthResult {
            routing_key: principal.routing_key.clone(),
            pool: Some(Arc::new(principal)),
        })
    }

    fn revalidate_pool(
        &self,
        principal: &Arc<PoolPrincipal>,
    ) -> Result<Arc<PoolPrincipal>, AuthRefusal> {
        let stall = self.stall_next_revalidation.lock().take();
        if let Some(stall) = stall {
            std::thread::sleep(stall);
        }
        if self.revoked.load(Ordering::SeqCst) {
            return Err(AuthRefusal::new(AuthRefusalReason::UnknownIdentity));
        }
        if *self.now.lock() > principal.expires_at {
            return Err(AuthRefusal::new(AuthRefusalReason::Expired));
        }
        if !principal.rights.is_subset(&self.rights.lock()) {
            return Err(AuthRefusal::new(AuthRefusalReason::MissingRight));
        }
        Ok(Arc::new(PoolPrincipal {
            allowed_models: self.allowed_models(),
            ..(**principal).clone()
        }))
    }

    fn revalidation_interval(&self) -> Option<Duration> {
        *self.revalidation.lock()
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
        go_away_drain: Duration::from_millis(500),
        withdraw_tombstone: Duration::from_secs(600),
    }
}

struct Server {
    state: Arc<StargateState>,
    proxy: Arc<QuicHttpProxy>,
    addr: SocketAddr,
    tasks: CriticalTaskGroup,
    metrics: Arc<StargateMetrics>,
    tokens: Arc<PoolTokens>,
    /// The replica's drain set: enabled, both ConfigMaps read and empty at the start.
    drains: Drains,
}

impl Server {
    async fn start() -> Self {
        Self::start_with(test_config()).await
    }

    async fn start_with(pool_control: PoolControlConfig) -> Self {
        install_crypto_provider();
        let metrics = StargateMetrics::new().expect("metrics should initialize");
        // D-SG-23 (SRD MDL-07): every test server runs with drains on, so tests can publish
        // drain entries; with both ConfigMaps empty, nothing drains.
        let drains = crate::drains::tests::enabled(
            pool_control.default_drain_deadline,
            Some(metrics.clone()),
        );
        for source in DrainSourceKind::ALL {
            drains.apply_read(source, None);
        }
        let state =
            Arc::new(StargateState::new_with_metrics(metrics.clone()).with_drains(drains.clone()));
        let tokens = PoolTokens::new();
        let config = QuicTunnelConfig {
            connect_timeout: Duration::from_secs(1),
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
        tasks
            .task_tracker()
            .spawn(crate::drains::run_drain_evaluator(
                state.clone(),
                tasks.shutdown_signal(),
            ));
        tasks.task_tracker().spawn(crate::drains::run_expiry_timer(
            drains.clone(),
            tasks.shutdown_signal(),
        ));
        Self {
            state,
            proxy,
            addr,
            tasks,
            metrics,
            tokens,
            drains,
        }
    }

    /// Publishes a complete read of one drain ConfigMap: `(name, entry YAML)` pairs.
    fn publish_drains(&self, source: DrainSourceKind, entries: &[(&str, String)]) {
        self.drains
            .apply_read(source, Some(&crate::drains::tests::configmap(entries)));
    }

    /// `model`'s cluster of `pool_id`, if routable.
    async fn pool_cluster(&self, model: &str, pool_id: &str) -> Option<RoutedClusterSnapshot> {
        self.clusters(model)
            .await
            .into_iter()
            .find(|cluster| cluster.cluster_id == pool_id)
    }

    /// Waits until `model`'s cluster of `pool_id` satisfies `check`.
    async fn wait_for_pool(
        &self,
        model: &str,
        pool_id: &str,
        what: &str,
        check: impl Fn(Option<&RoutedClusterSnapshot>) -> bool,
    ) {
        let started = Instant::now();
        loop {
            let cluster = self.pool_cluster(model, pool_id).await;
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
    /// Declaration generation sent in `poolHello` (D-PRL-02); `None` by default.
    generation: Option<u64>,
    /// `drain` frames Stargate sent, not yet taken by [`Self::next_drain`] (D-SG-23); they are
    /// not acked, so they can arrive between any two frames.
    drains: std::collections::VecDeque<Drain>,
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
                let Ok(request) = recv.recv_header().await else {
                    return;
                };
                if request
                    .get("x-path")
                    .is_some_and(|path| path.as_bytes() == b"/slow")
                {
                    // Keeps the request in flight until the peer goes away.
                    std::future::pending::<()>().await;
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
        Self::connect_at(addr, token, replica_id, incarnation, PROTOCOL_VERSION).await
    }

    /// [`Self::connect`], offering `protocol_version`.
    async fn connect_at(
        addr: SocketAddr,
        token: &str,
        replica_id: &str,
        incarnation: u64,
        protocol_version: u16,
    ) -> Result<Self, String> {
        let request = HandshakeRequest {
            protocol_version,
            ..v2_request(token, replica_id, incarnation)
        };
        let (endpoint, connection, ack) = handshake(addr, &request).await;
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
            generation: None,
            drains: std::collections::VecDeque::new(),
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
            // Deprecated since protocol 3: writers leave it unset (D-SG-23).
            desired_state: None,
            drain_deadline_unix_ms: None,
            weight: None,
            connected_stargates: vec![STARGATE_ID.to_string()],
            declaration_generation: self.generation,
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

    /// The next frame other than `drain` (those are queued for [`Self::next_drain`]).
    async fn recv(&mut self) -> ControlFrame {
        loop {
            match self.read_frame().await {
                ControlFrame::Drain(drain) => self.drains.push_back(drain),
                frame => return frame,
            }
        }
    }

    async fn read_frame(&mut self) -> ControlFrame {
        let (_, recv) = self.control.as_mut().expect("control stream open");
        tokio::time::timeout(WAIT, read_control_frame(recv))
            .await
            .expect("control frame in time")
            .expect("control frame decodes")
            .expect("control stream open")
    }

    /// The next `drain` frame Stargate sent: a queued one, else the next one read.
    async fn next_drain(&mut self) -> Drain {
        if let Some(drain) = self.drains.pop_front() {
            return drain;
        }
        match self.read_frame().await {
            ControlFrame::Drain(drain) => drain,
            other => panic!("expected a drain frame, got {other}"),
        }
    }

    /// Whether no `drain` frame arrives within `wait` (none queued either).
    async fn no_drain_within(&mut self, wait: Duration) -> bool {
        if !self.drains.is_empty() {
            return false;
        }
        let (_, recv) = self.control.as_mut().expect("control stream open");
        match tokio::time::timeout(wait, read_control_frame(recv)).await {
            Err(_) => true,
            Ok(frame) => panic!("expected no frame, got {frame:?}"),
        }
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
            protocol_version: PROTOCOL_VERSION,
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

// D-DSC-05 (SRD DSC-05, OBS-11): a v2 tunnel counts as one of its pool's serving tunnels from
// the handshake, before any announcement, until it closes; a tunnel whose hello never comes is
// closed after the connect timeout and stops counting.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_v2_tunnel_counts_for_its_pool_while_open() {
    let server = Server::start().await;
    let tunnels = server.state.pools().tunnels().clone();
    let mut replica = Replica::connect(server.addr, &format!("pool:{POOL_A}"), "r1", 100)
        .await
        .expect("v2 handshake accepted");
    wait_until("the tunnel counts", || tunnels.count(POOL_A) == 1).await;
    assert_eq!(
        server.state.pools().member_count(POOL_A),
        None,
        "a tunnel without an announcement"
    );
    let ack = replica.hello(&[MODEL]).await;
    assert_eq!(ack.rejected_reason, None);
    assert_eq!(server.state.pools().member_count(POOL_A), Some(1));
    assert_eq!(tunnels.count(POOL_A), 1, "one tunnel, now announced");

    replica.close();
    wait_until("the closed tunnel stops counting", || {
        tunnels.count(POOL_A) == 0
    })
    .await;

    let _silent = Replica::connect(server.addr, &format!("pool:{POOL_A}"), "r2", 100)
        .await
        .expect("v2 handshake accepted");
    wait_until("the silent tunnel counts", || tunnels.count(POOL_A) == 1).await;
    wait_until("closed without a hello", || tunnels.count(POOL_A) == 0).await;
    server.shutdown();
}

// D-SG-08 (SRD DSC-07), D-PRL-02 (SRD PRL-02): withdraw ends the pool's membership at once,
// every replica included, with no lease; the withdrawn declaration stays fenced, and a replica
// rejoins only with a new hello for a newer declaration.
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
            declaration_generation: None,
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

    // The withdrawn declaration (no generation) stays fenced for r2, whose process started
    // before the withdrawal (D-PRL-02).
    refused_with(
        &r2.hello(&[MODEL]).await,
        "pool withdrawn without a generation after this replica started",
    );
    assert!(!server.state.pools().contains(POOL_A));

    // A recreated declaration rejoins with a new hello (D-PRL-02: a declaration with a
    // generation is newer than the withdrawn one, which had none).
    r2.generation = Some(1);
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

    // A refresh with another pool's credential revokes this stream's credential: refused,
    // routes gone, tunnel closed. Pool B is untouched.
    let ack = a
        .send(ControlFrame::TokenRefresh(TokenRefresh {
            token: format!("pool:{POOL_B}"),
        }))
        .await;
    assert!(
        ack.rejected_reason
            .as_deref()
            .is_some_and(|reason| reason.contains("another pool")),
        "{ack:?}"
    );
    tokio::time::timeout(WAIT, a.connection.closed())
        .await
        .expect("the revoked tunnel closes once idle");
    let started = Instant::now();
    loop {
        let clusters = server.clusters(MODEL).await;
        if clusters.len() == 1 {
            assert_eq!(clusters[0].cluster_id, POOL_B);
            break;
        }
        assert!(started.elapsed() < WAIT, "pool A's routes go: {clusters:?}");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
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

// D-SG-23 (SRD MDL-07, DSC-11, UC-3), D-PERF-03 (SRD PER-07): a drain entry drains a
// connected pool at once, with no frame from it: placement takes no new conversations to it and
// keeps continuing turns, the other pool is untouched; removing the entry restores the pool.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_drain_entry_drains_a_connected_pool_until_it_is_removed() {
    let server = Server::start().await;
    let mut a = Replica::join(server.addr, POOL_A, "a1", 100).await;
    let mut b = Replica::join(server.addr, POOL_B, "b1", 100).await;
    a.update(vec![share(MODEL, 1, 2, 100.0)]).await;
    b.update(vec![share(MODEL, 1, 1, 100.0)]).await;
    server
        .wait_for_pool(MODEL, POOL_A, "pool A routable", |cluster| {
            cluster.is_some()
        })
        .await;
    server
        .wait_for_pool(MODEL, POOL_B, "pool B routable", |cluster| {
            cluster.is_some()
        })
        .await;

    let deadline = now_unix_ms() + 600_000;
    server.publish_drains(
        DrainSourceKind::Managed,
        &[(
            "pool-a-upgrade",
            entry_yaml(&format!("{{pools: [{POOL_A}]}}"), Some(deadline), None),
        )],
    );
    server
        .wait_for_pool(MODEL, POOL_A, "pool A draining", |cluster| {
            cluster.is_some_and(|cluster| cluster.drain_deadline.is_some())
        })
        .await;
    let drained = server.pool_cluster(MODEL, POOL_A).await.unwrap();
    assert_eq!(
        pool_drain_state(&drained),
        DrainState::Draining,
        "no new conversations; continuing turns until the deadline"
    );
    let left = drained
        .drain_deadline
        .unwrap()
        .saturating_duration_since(Instant::now());
    assert!(left > Duration::from_secs(590), "{left:?}");
    let other = server.pool_cluster(MODEL, POOL_B).await.unwrap();
    assert_eq!(pool_drain_state(&other), DrainState::Serving);
    assert_eq!(server.metric("l2_pools_draining", &[]), 1.0);
    assert_eq!(
        server.metric("l2_models_without_capacity", &[]),
        0.0,
        "pool B still serves the model"
    );
    let debug = serde_json::to_value(crate::drains::debug::drains_debug(&server.state)).unwrap();
    let pools = debug["pools"].as_array().unwrap();
    let pool_a = pools
        .iter()
        .find(|pool| pool["pool_id"] == POOL_A)
        .expect("pool A in /debug/state");
    assert_eq!(pool_a["draining"], true);
    assert_eq!(pool_a["names"], serde_json::json!(["pool-a-upgrade"]));
    assert_eq!(pool_a["in_flight"], 2, "the replica's running requests");
    assert_eq!(pool_a["complete"], false);

    server.publish_drains(DrainSourceKind::Managed, &[]);
    server
        .wait_for_pool(MODEL, POOL_A, "pool A restored", |cluster| {
            cluster.is_some_and(|cluster| cluster.drain_deadline.is_none())
        })
        .await;
    assert_eq!(server.metric("l2_pools_draining", &[]), 0.0);
    server.shutdown();
}

// D-SG-23 (SRD MDL-07, MDL-20, UC-3): continuing turns keep a draining pool until the deadline;
// a replica reporting its own `draining` is still offered while the pool drains; at the
// deadline the pool takes nothing. The only pool of the model draining leaves it without
// capacity.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn continuing_turns_stay_until_the_deadline_then_the_pool_takes_nothing() {
    let server = Server::start().await;
    let mut replica = Replica::join(server.addr, POOL_A, "r1", 100).await;
    replica.update(vec![share(MODEL, 2, 2, 100.0)]).await;
    server
        .wait_for(MODEL, "routable", |cluster| cluster.is_some())
        .await;

    server.publish_drains(
        DrainSourceKind::BreakGlass,
        &[(
            "eject-c1",
            entry_yaml(
                "{clusters: [c1]}",
                Some(now_unix_ms() + 1_000),
                Some(now_unix_ms() + 3_600_000),
            ),
        )],
    );
    let mut draining = share(MODEL, 2, 2, 100.0);
    draining.status = Some(ModelStatus::Draining);
    replica.update(vec![draining]).await;
    server
        .wait_for(MODEL, "draining, still offered", |cluster| {
            cluster.is_some_and(|cluster| pool_drain_state(cluster) == DrainState::Draining)
        })
        .await;
    assert_eq!(server.metric("l2_models_without_capacity", &[]), 1.0);
    server
        .wait_for(MODEL, "nothing after the deadline", |cluster| {
            cluster.is_none()
        })
        .await;
    server.shutdown();
}

// D-SG-23 (SRD MDL-07, UC-3): a pool that joins while an entry selects it drains from its first
// routable snapshot; a `models` selector drains the whole pool, every model it serves.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_pool_that_joins_during_a_drain_is_drained() {
    let server = Server::start().await;
    server.publish_drains(
        DrainSourceKind::Managed,
        &[(
            "model-m",
            entry_yaml(
                &format!("{{models: [{MODEL}]}}"),
                Some(now_unix_ms() + 600_000),
                None,
            ),
        )],
    );
    let mut replica = Replica::connect(server.addr, &format!("pool:{POOL_A}"), "r1", 100)
        .await
        .unwrap();
    assert_eq!(replica.hello(&[MODEL, "n"]).await.rejected_reason, None);
    replica
        .update(vec![share(MODEL, 1, 1, 100.0), share("n", 1, 1, 100.0)])
        .await;
    for model in [MODEL, "n"] {
        server
            .wait_for(model, "routable", |cluster| cluster.is_some())
            .await;
        let cluster = server.cluster(model).await.unwrap();
        assert_eq!(
            pool_drain_state(&cluster),
            DrainState::Draining,
            "{model}: drained from the start"
        );
    }
    server.shutdown();
}

// D-SG-23 (SRD DSC-11, MDL-07): an old proxy that still announces `draining` has no effect, and
// one announcing `active` does not end a drain from the set.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_announced_desired_state_has_no_effect() {
    let server = Server::start().await;
    let mut replica = Replica::join(server.addr, POOL_A, "r1", 100).await;
    let mut hello = replica.hello_frame(&[MODEL]);
    hello.desired_state = Some(DesiredState::Draining);
    hello.drain_deadline_unix_ms = Some(now_unix_ms() + 100);
    assert_eq!(
        replica
            .send(ControlFrame::PoolHello(hello))
            .await
            .rejected_reason,
        None
    );
    replica.update(vec![share(MODEL, 1, 1, 100.0)]).await;
    server
        .wait_for(MODEL, "routable", |cluster| cluster.is_some())
        .await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    replica.update(Vec::new()).await;
    let cluster = server.cluster(MODEL).await.expect("still routable");
    assert_eq!(
        cluster.drain_deadline, None,
        "the announced drain is ignored"
    );

    server.publish_drains(
        DrainSourceKind::Managed,
        &[(
            "c1",
            entry_yaml("{clusters: [c1]}", Some(now_unix_ms() + 600_000), None),
        )],
    );
    server
        .wait_for(MODEL, "draining", |cluster| {
            cluster.is_some_and(|cluster| cluster.drain_deadline.is_some())
        })
        .await;
    let mut hello = replica.hello_frame(&[MODEL]);
    hello.desired_state = Some(DesiredState::Active);
    replica.send(ControlFrame::PoolHello(hello)).await;
    replica.update(vec![share(MODEL, 1, 1, 100.0)]).await;
    assert!(
        server
            .cluster(MODEL)
            .await
            .is_some_and(|cluster| cluster.drain_deadline.is_some()),
        "an announced `active` does not end it"
    );
    server.shutdown();
}

// D-SG-23 (SRD MDL-07, UC-3): with entries in both ConfigMaps the earliest deadline wins; an
// entry without a deadline gets the default after this replica first saw it, which a member's
// reconnect does not restart.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_earliest_deadline_wins_and_the_default_counts_from_first_sight() {
    let server = Server::start().await;
    let mut r1 = Replica::join(server.addr, POOL_A, "r1", 100).await;
    let mut r2 = Replica::join(server.addr, POOL_A, "r2", 100).await;
    r1.update(vec![share(MODEL, 1, 1, 100.0)]).await;
    r2.update(vec![share(MODEL, 1, 1, 100.0)]).await;
    server
        .wait_for(MODEL, "routable", |cluster| {
            cluster.is_some_and(|cluster| cluster.active_backend_count == 2)
        })
        .await;

    let published = Instant::now();
    server.publish_drains(
        DrainSourceKind::Managed,
        &[(
            "late",
            entry_yaml("{clusters: [c1]}", Some(now_unix_ms() + 3_600_000), None),
        )],
    );
    server.publish_drains(
        DrainSourceKind::BreakGlass,
        &[(
            "early",
            entry_yaml(
                &format!("{{pools: [{POOL_A}]}}"),
                Some(now_unix_ms() + 30_000),
                Some(now_unix_ms() + 3_600_000),
            ),
        )],
    );
    let near = |deadline: Option<Instant>, expected: Instant| {
        deadline.is_some_and(|deadline| {
            deadline >= expected - Duration::from_millis(500)
                && deadline <= expected + Duration::from_millis(500)
        })
    };
    server
        .wait_for(MODEL, "the earliest deadline", |cluster| {
            cluster.is_some_and(|cluster| {
                near(cluster.drain_deadline, published + Duration::from_secs(30))
            })
        })
        .await;

    let first_seen = Instant::now();
    server.publish_drains(DrainSourceKind::BreakGlass, &[]);
    server.publish_drains(
        DrainSourceKind::Managed,
        &[("defaulted", entry_yaml("{clusters: [c1]}", None, None))],
    );
    server
        .wait_for(MODEL, "the default after first sight", |cluster| {
            cluster.is_some_and(|cluster| {
                near(cluster.drain_deadline, first_seen + Duration::from_secs(60))
            })
        })
        .await;
    let deadline = server.cluster(MODEL).await.unwrap().drain_deadline;

    tokio::time::sleep(Duration::from_millis(50)).await;
    let mut again = Replica::connect(server.addr, &format!("pool:{POOL_A}"), "r1", 100)
        .await
        .unwrap();
    assert_eq!(again.hello(&[MODEL]).await.rejected_reason, None);
    again.update(vec![share(MODEL, 1, 1, 100.0)]).await;
    tokio::time::timeout(WAIT, r1.connection.closed())
        .await
        .expect("the older tunnel is superseded");
    server
        .wait_for(MODEL, "both members again", |cluster| {
            cluster.is_some_and(|cluster| cluster.active_backend_count == 2)
        })
        .await;
    assert_eq!(
        server.cluster(MODEL).await.unwrap().drain_deadline,
        deadline,
        "a reconnect does not restart the default"
    );
    drop(r2);
    server.shutdown();
}

// D-SG-23 (SRD MDL-07, UC-3): an entry stops applying at its endsAt, with no read and no frame;
// the pool serves new conversations again.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_drain_ends_at_its_ends_at() {
    let server = Server::start().await;
    let mut replica = Replica::join(server.addr, POOL_A, "r1", 100).await;
    replica.update(vec![share(MODEL, 1, 1, 100.0)]).await;
    server
        .wait_for(MODEL, "routable", |cluster| cluster.is_some())
        .await;
    server.publish_drains(
        DrainSourceKind::BreakGlass,
        &[(
            "short",
            entry_yaml(
                "{regions: [test]}",
                Some(now_unix_ms() + 600_000),
                Some(now_unix_ms() + 400),
            ),
        )],
    );
    server
        .wait_for(MODEL, "draining", |cluster| {
            cluster.is_some_and(|cluster| cluster.drain_deadline.is_some())
        })
        .await;
    server
        .wait_for(MODEL, "serving after endsAt", |cluster| {
            cluster.is_some_and(|cluster| pool_drain_state(cluster) == DrainState::Serving)
        })
        .await;
    server.shutdown();
}

// D-SG-23 (SRD MDL-07, DSC-11, UC-3), D-API-05 (SRD DSC-11): the proxy learns its pool's drain:
// a `drain` frame right after the ack of the hello that makes it a member (not draining here),
// then one on every change of state, deadline or names, and a not-draining frame (never with a
// deadline) when the drain ends. A member joining a draining pool gets the drain at once.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn drain_frames_follow_the_pool_drain() {
    let server = Server::start().await;
    let mut r1 = Replica::join(server.addr, POOL_A, "r1", 100).await;
    assert_eq!(r1.next_drain().await, Drain::default(), "sent on joining");

    let deadline = now_unix_ms() + 600_000;
    server.publish_drains(
        DrainSourceKind::Managed,
        &[(
            "upgrade",
            entry_yaml(&format!("{{pools: [{POOL_A}]}}"), Some(deadline), None),
        )],
    );
    assert_eq!(
        r1.next_drain().await,
        Drain::in_force(deadline, ["upgrade"])
    );

    let later = deadline + 60_000;
    server.publish_drains(
        DrainSourceKind::Managed,
        &[(
            "upgrade",
            entry_yaml(&format!("{{pools: [{POOL_A}]}}"), Some(later), None),
        )],
    );
    assert_eq!(r1.next_drain().await, Drain::in_force(later, ["upgrade"]));
    server.publish_drains(
        DrainSourceKind::BreakGlass,
        &[(
            "region",
            entry_yaml(
                "{regions: [test]}",
                Some(later),
                Some(now_unix_ms() + 3_600_000),
            ),
        )],
    );
    assert_eq!(
        r1.next_drain().await,
        Drain::in_force(later, ["region", "upgrade"]),
        "the names changed"
    );

    let mut r2 = Replica::join(server.addr, POOL_A, "r2", 100).await;
    assert_eq!(
        r2.next_drain().await,
        Drain::in_force(later, ["region", "upgrade"]),
        "a member joining a draining pool"
    );

    server.publish_drains(DrainSourceKind::Managed, &[]);
    server.publish_drains(DrainSourceKind::BreakGlass, &[]);
    let mut ended = r1.next_drain().await;
    if ended.draining {
        // The two reads may reach the pool view as two changes.
        ended = r1.next_drain().await;
    }
    assert_eq!(ended, Drain::default(), "ended: not draining, no deadline");
    assert_eq!(ended.deadline_unix_ms, None);
    assert!(
        server.metric(
            "pool_control_frames_total",
            &[("frame", "drain"), ("result", "sent")]
        ) >= 6.0
    );
    // Acks still flow: drain frames are not acked.
    assert_eq!(
        r1.update(vec![share(MODEL, 1, 1, 100.0)])
            .await
            .rejected_reason,
        None
    );
    server.shutdown();
}

// D-SG-23 (SRD MDL-07, DSC-11), D-API-05 (SRD DSC-11): a session that leaves its pool and joins
// again (a withdraw, then a hello for the recreated declaration) gets the pool's drain again after
// the new join, although the drain did not change.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_rejoining_session_gets_the_drain_frame_again() {
    let server = Server::start().await;
    let deadline = now_unix_ms() + 600_000;
    server.publish_drains(
        DrainSourceKind::Managed,
        &[("c1", entry_yaml("{clusters: [c1]}", Some(deadline), None))],
    );
    let mut replica = Replica::connect(server.addr, &format!("pool:{POOL_A}"), "r1", 100)
        .await
        .unwrap();
    replica.generation = Some(1);
    assert_eq!(replica.hello(&[MODEL]).await.rejected_reason, None);
    let expected = Drain::in_force(deadline, ["c1"]);
    assert_eq!(replica.next_drain().await, expected, "on joining");

    assert_eq!(
        withdraw_at(&mut replica, Some(1)).await.rejected_reason,
        None
    );
    assert!(
        replica.no_drain_within(Duration::from_millis(100)).await,
        "not a member: no frame"
    );
    replica.generation = Some(2);
    assert_eq!(replica.hello(&[MODEL]).await.rejected_reason, None);
    assert_eq!(
        replica.next_drain().await,
        expected,
        "sent again after the new join"
    );
    server.shutdown();
}

// D-SG-23 (SRD DSC-11), D-API-05 (SRD DSC-11): a proxy that negotiated version 2 cannot read the
// frame and never gets one; its pool still drains in placement.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_version_2_peer_gets_no_drain_frame() {
    let server = Server::start().await;
    let mut replica = Replica::connect_at(server.addr, &format!("pool:{POOL_A}"), "r1", 100, 2)
        .await
        .expect("v2 handshake accepted");
    assert_eq!(replica.ack.protocol_version, 2);
    assert_eq!(replica.hello(&[MODEL]).await.rejected_reason, None);
    replica.update(vec![share(MODEL, 1, 1, 100.0)]).await;
    server
        .wait_for(MODEL, "routable", |cluster| cluster.is_some())
        .await;
    server.publish_drains(
        DrainSourceKind::Managed,
        &[(
            "c1",
            entry_yaml("{clusters: [c1]}", Some(now_unix_ms() + 600_000), None),
        )],
    );
    server
        .wait_for(MODEL, "draining", |cluster| {
            cluster.is_some_and(|cluster| cluster.drain_deadline.is_some())
        })
        .await;
    assert!(replica.no_drain_within(Duration::from_millis(300)).await);
    assert_eq!(
        server.metric(
            "pool_control_frames_total",
            &[("frame", "drain"), ("result", "sent")]
        ),
        0.0
    );
    server.shutdown();
}

// D-API-05 (SRD DSC-11), D-SG-23 (SRD DSC-11): a `drain` frame from a proxy is a protocol
// violation, refused and counted under its own label; the stream goes on.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_inbound_drain_frame_is_refused() {
    let server = Server::start().await;
    let mut replica = Replica::join(server.addr, POOL_A, "r1", 100).await;
    let ack = replica
        .send(ControlFrame::Drain(Drain::in_force(now_unix_ms(), ["x"])))
        .await;
    assert_eq!(
        ack.rejected_reason.as_deref(),
        Some("drain is sent by Stargate only")
    );
    assert_eq!(
        server.metric(
            "pool_control_frames_total",
            &[("frame", "drain"), ("result", "rejected")]
        ),
        1.0
    );
    assert_eq!(
        replica
            .update(vec![share(MODEL, 1, 1, 100.0)])
            .await
            .rejected_reason,
        None
    );
    server.shutdown();
}

// D-SG-23 (SRD MDL-07, UC-3): a deadline at or before now ejects the pool at once: it loses its
// routes (continuing turns move to the next pool and pay one cache miss), while the other pool
// keeps serving; the proxy is told with the past deadline.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_past_deadline_ejects_the_pool_at_once() {
    let server = Server::start().await;
    let mut a = Replica::join(server.addr, POOL_A, "a1", 100).await;
    let mut b = Replica::join(server.addr, POOL_B, "b1", 100).await;
    a.update(vec![share(MODEL, 1, 1, 100.0)]).await;
    b.update(vec![share(MODEL, 1, 1, 100.0)]).await;
    server
        .wait_for_pool(MODEL, POOL_A, "pool A routable", |cluster| {
            cluster.is_some()
        })
        .await;
    server
        .wait_for_pool(MODEL, POOL_B, "pool B routable", |cluster| {
            cluster.is_some()
        })
        .await;
    assert_eq!(a.next_drain().await, Drain::default());

    let past = now_unix_ms() - 60_000;
    let published = Instant::now();
    server.publish_drains(
        DrainSourceKind::Managed,
        &[(
            "eject",
            entry_yaml(&format!("{{pools: [{POOL_A}]}}"), Some(past), None),
        )],
    );
    server
        .wait_for_pool(MODEL, POOL_A, "pool A ejected", |cluster| cluster.is_none())
        .await;
    assert!(
        published.elapsed() < Duration::from_secs(1),
        "at once: {:?}",
        published.elapsed()
    );
    assert!(
        server.pool_cluster(MODEL, POOL_B).await.is_some(),
        "pool B keeps serving"
    );
    let drain = a.next_drain().await;
    assert!(drain.draining);
    assert_eq!(drain.deadline_unix_ms, Some(past));
    server.shutdown();
}

async fn backends(
    server: &Server,
    model: &str,
) -> Vec<crate::routing_state::RoutedInferenceServerSnapshot> {
    server
        .state
        .candidates_for_target(&RoutingTargetKey::new(None, model))
        .await
}

// D-SEC-05 (SRD PSA-08, PSA-09): a projected principal's cluster is always its own pool ID. The
// registry refuses any other, and the gRPC registration path forces it: pool A registering with
// pool B's ID as its cluster (same routing key) neither blocks B's hello nor receives B's
// traffic.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn projected_registration_cannot_occupy_another_pools_cluster() {
    let server = Server::start().await;
    let claim = RegistrationIdentity {
        inference_server_id: "a-0".to_string(),
        cluster_id: POOL_B.to_string(),
        inference_server_url: "http://127.0.0.1:1".to_string(),
        routing_key: None,
        reverse_tunnel: true,
        pool_id: Some(POOL_A.to_string()),
    };
    let status = server
        .state
        .begin_registration(&claim)
        .err()
        .expect("the registry refuses another pool's cluster");
    assert_eq!(status.code(), tonic::Code::InvalidArgument);

    // Pool A's real registration stream claims pool B's ID as its cluster.
    let principal = server.tokens.principal(
        POOL_A,
        Duration::from_secs(3600),
        [PoolRight::Serve, PoolRight::Publish].into(),
        None,
    );
    let update = InferenceServerRegistration {
        inference_server_id: "a-0".to_string(),
        inference_server_url: "http://127.0.0.1:1".to_string(),
        models: HashMap::from([(
            MODEL.to_string(),
            InferenceServerModelRegistration {
                stats: Some(Default::default()),
                status: InferenceServerStatus::Active as i32,
            },
        )]),
        reverse_tunnel: true,
        cluster_id: POOL_B.to_string(),
    };
    let stop = CancellationToken::new();
    let (acks, acked) = flume::bounded(4);
    let registration = tokio::spawn(process_registration_stream_for_test(
        futures::stream::iter([Ok(update)]).chain(futures::stream::pending()),
        server.state.clone(),
        RegistrationConnectionConfig {
            quic_proxy: server.proxy.clone(),
            reverse_tunnel: Some(ReverseTunnelRegistrationConfig {
                target: "stargate:1".to_string(),
                pylon_dial_addr: "stargate:1".to_string(),
                connect_timeout: Duration::from_millis(50),
            }),
        },
        acks,
        AuthResult {
            routing_key: None,
            pool: Some(Arc::new(principal)),
        },
        None,
        stop.clone(),
    ));
    acked
        .recv_async()
        .await
        .expect("registration answered")
        .expect("pool A registers under its own pool ID");
    let registered = server
        .state
        .reverse_tunnel_registration(Some(POOL_A), "a-0")
        .expect("pool A's registration");
    assert_eq!(registered.cluster_id(), POOL_A);

    let mut b = Replica::join(server.addr, POOL_B, "r1", 1).await;
    b.update(vec![share(MODEL, 4, 4, 100.0)]).await;
    server
        .wait_for(MODEL, "pool B routable", |cluster| {
            cluster.is_some_and(|cluster| cluster.cluster_id == POOL_B)
        })
        .await;
    let routed = backends(&server, MODEL).await;
    assert_eq!(routed.len(), 1, "{routed:?}");
    assert_eq!(routed[0].cluster_id, POOL_B);
    assert_eq!(routed[0].inference_server_id, "r1");
    stop.cancel();
    registration.await.unwrap();
    server.shutdown();
}

// D-SEC-03 (SRD PSA-06), D-SEC-05 (SRD PSA-10), D-SEC-06 (SRD PSA-12): a refresh never keeps
// rights the identity lost. The publish right is revoked and a refresh arrives before any
// revalidation tick: the member stops publishing. A refresh that authenticates with fewer
// rights (an authenticator without separate rights) revokes the credential too.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn refresh_after_publish_is_revoked_ends_the_member() {
    let server = Server::start().await;
    *server.tokens.revalidation.lock() = None;
    let mut replica = Replica::join(server.addr, POOL_A, "r1", 100).await;
    replica.update(vec![share(MODEL, 2, 2, 100.0)]).await;
    server
        .wait_for(MODEL, "routable", |cluster| cluster.is_some())
        .await;

    server.tokens.set_rights(&[PoolRight::Serve]);
    let ack = replica
        .send(ControlFrame::TokenRefresh(TokenRefresh {
            token: format!("pool:{POOL_A}"),
        }))
        .await;
    assert!(
        ack.rejected_reason
            .as_deref()
            .is_some_and(|reason| reason.contains("missing_right")),
        "{ack:?}"
    );
    server
        .wait_for(MODEL, "the member stops publishing", |cluster| {
            cluster.is_none()
        })
        .await;
    tokio::time::timeout(WAIT, replica.connection.closed())
        .await
        .expect("the revoked tunnel closes once idle");

    // Without purpose checks in the authenticator, the session's own rights check revokes.
    server
        .tokens
        .set_rights(&[PoolRight::Serve, PoolRight::Publish]);
    let mut replica = Replica::join(server.addr, POOL_A, "r2", 100).await;
    replica.update(vec![share(MODEL, 2, 2, 100.0)]).await;
    server
        .wait_for(MODEL, "routable again", |cluster| cluster.is_some())
        .await;
    server.tokens.ignore_purpose.store(true, Ordering::SeqCst);
    server.tokens.set_rights(&[PoolRight::Serve]);
    let ack = replica
        .send(ControlFrame::TokenRefresh(TokenRefresh {
            token: format!("pool:{POOL_A}"),
        }))
        .await;
    assert!(
        ack.rejected_reason
            .as_deref()
            .is_some_and(|reason| reason.contains("fewer rights")),
        "{ack:?}"
    );
    server
        .wait_for(MODEL, "the member stops publishing", |cluster| {
            cluster.is_none()
        })
        .await;
    tokio::time::timeout(WAIT, replica.connection.closed())
        .await
        .expect("the revoked tunnel closes once idle");
    server.shutdown();
}

// D-SG-08 (SRD DSC-07): two connections of one replica with the same incarnation
// (a reconnect of the same process): both hellos are accepted, the later one wins, and the older tunnel
// closes; concurrent hellos never refuse each other.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn same_incarnation_reconnect_supersedes_in_hello_order() {
    let server = Server::start().await;
    let mut old = Replica::join(server.addr, POOL_A, "r1", 100).await;
    old.update(vec![share(MODEL, 2, 2, 100.0)]).await;
    let mut new = Replica::join(server.addr, POOL_A, "r1", 100).await;
    new.update(vec![share(MODEL, 6, 6, 100.0)]).await;
    server
        .wait_for(MODEL, "the newer share replaces the older", |cluster| {
            cluster.is_some_and(|cluster| {
                cluster.active_backend_count == 1 && cluster.stats.queue_size == 6
            })
        })
        .await;
    tokio::time::timeout(WAIT, old.connection.closed())
        .await
        .expect("the older tunnel closes");

    for round in 0..30_u64 {
        let token = format!("pool:{POOL_A}");
        let mut replicas = Vec::new();
        for _ in 0..3 {
            replicas.push(
                Replica::connect(server.addr, &token, "r2", 200 + round)
                    .await
                    .unwrap(),
            );
        }
        let acks =
            futures::future::join_all(replicas.iter_mut().map(|replica| replica.hello(&[MODEL])))
                .await;
        for ack in &acks {
            assert_eq!(ack.rejected_reason, None, "round {round}: {acks:?}");
        }
        assert_eq!(server.state.pools().member_count(POOL_A), Some(2));
        wait_until("all but one of the tunnels superseded", || {
            replicas
                .iter()
                .filter(|replica| replica.connection.close_reason().is_none())
                .count()
                == 1
        })
        .await;
    }
    server.shutdown();
}

// D-PRL-03 (SRD PRL-03): each entry replaces that model's state and an unlisted model keeps
// its state; a later poolHello that no longer lists a model removes its share at once.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn replace_per_model_and_a_hello_that_drops_a_model() {
    let server = Server::start().await;
    let mut replica = Replica::connect(server.addr, &format!("pool:{POOL_A}"), "r1", 100)
        .await
        .unwrap();
    assert_eq!(replica.hello(&[MODEL, "n"]).await.rejected_reason, None);
    replica
        .update(vec![share(MODEL, 2, 2, 100.0), share("n", 3, 3, 100.0)])
        .await;
    server
        .wait_for("n", "second model routable", |cluster| cluster.is_some())
        .await;
    replica.update(vec![share(MODEL, 7, 7, 100.0)]).await;
    server
        .wait_for(MODEL, "the listed model replaced", |cluster| {
            cluster.is_some_and(|cluster| cluster.stats.queue_size == 7)
        })
        .await;
    assert_eq!(
        server
            .cluster("n")
            .await
            .map(|cluster| cluster.stats.queue_size),
        Some(3),
        "the unlisted model keeps its state"
    );

    assert_eq!(replica.hello(&[MODEL]).await.rejected_reason, None);
    assert!(server.cluster("n").await.is_none(), "dropped at once");
    assert!(backends(&server, "n").await.is_empty());
    assert_eq!(
        server
            .cluster(MODEL)
            .await
            .map(|cluster| cluster.stats.queue_size),
        Some(7)
    );
    server.shutdown();
}

// D-SG-21 (SRD RES-08, SVC-03): with a request in flight at shutdown, the tunnel closes with
// StreamStopCode::GoAway at the goAway drain deadline, inside the process shutdown budget.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn go_away_closes_a_busy_tunnel_at_its_drain_deadline() {
    let server = Server::start().await;
    let mut replica = Replica::join(server.addr, POOL_A, "r1", 100).await;
    replica.update(vec![share(MODEL, 1, 1, 100.0)]).await;
    server
        .wait_for(MODEL, "routable", |cluster| cluster.is_some())
        .await;
    let backend = backends(&server, MODEL).await.remove(0);
    let in_flight = backend
        .registration
        .tunnel_connections()
        .connection_set()
        .expect("tunnel installed")
        .connection(0)
        .in_flight()
        .clone();
    let proxy = server.proxy.clone();
    let request = tokio::spawn(async move {
        let mut headers = HeaderMap::new();
        headers.insert("x-request-id", HeaderValue::from_static("req-slow"));
        headers.insert("x-model", HeaderValue::from_static(MODEL));
        headers.insert("x-input-tokens", HeaderValue::from_static("1"));
        let _ = proxy
            .proxy_request_streaming(
                &backend.registration,
                Method::POST,
                "/slow",
                headers,
                Body::empty(),
            )
            .await;
    });
    wait_until("request in flight", || {
        in_flight.load(Ordering::Acquire) == 1
    })
    .await;

    let shutdown_at = Instant::now();
    server.shutdown();
    assert!(matches!(replica.recv().await, ControlFrame::GoAway(_)));
    let error = tokio::time::timeout(WAIT, replica.connection.closed())
        .await
        .expect("the busy tunnel closes at the drain deadline");
    assert!(
        shutdown_at.elapsed() >= Duration::from_millis(450),
        "the in-flight request kept the tunnel open until the deadline"
    );
    match error {
        quinn::ConnectionError::ApplicationClosed(close) => {
            assert_eq!(close.error_code, quinn::VarInt::from_u32(3));
        }
        other => panic!("expected an application close, got {other:?}"),
    }
    tokio::time::timeout(WAIT, server.tasks.wait())
        .await
        .expect("shutdown completes");
    request.abort();
}

fn over_long_state_update() -> Vec<u8> {
    let mut message = capnp::message::Builder::new_default();
    let root =
        message.init_root::<stargate_protocol::pool_link_capnp::control_frame::Builder<'_>>();
    let mut update = root.init_state_update();
    update.set_revision(1_000);
    update.init_models(stargate_protocol::control::MAX_MODELS_PER_FRAME as u32 + 1);
    capnp::serialize::write_message_to_words(&message)
}

// D-API-05 (SRD PRL-03), D-SG-17 (SRD SEC-L2-08): an over-size frame or a frame with an
// over-long list ends the control stream; the member's routes go and the tunnel closes.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn undecodable_frames_end_the_control_stream() {
    let server = Server::start().await;
    // A segment table that claims about 320 KiB, over the 256 KiB cap.
    let oversize = vec![0, 0, 0, 0, 0x40, 0x9c, 0, 0];
    for (replica_id, bytes) in [("r1", oversize), ("r2", over_long_state_update())] {
        let mut replica = Replica::join(server.addr, POOL_A, replica_id, 100).await;
        replica.update(vec![share(MODEL, 1, 1, 100.0)]).await;
        server
            .wait_for(MODEL, "routable", |cluster| cluster.is_some())
            .await;
        let (send, _) = replica.control.as_mut().unwrap();
        send.write_all(&bytes).await.unwrap();
        tokio::time::timeout(WAIT, replica.connection.closed())
            .await
            .expect("the stream ends and the tunnel closes");
        server
            .wait_for(MODEL, "routes gone", |cluster| cluster.is_none())
            .await;
    }
    assert_eq!(
        server.metric(
            "pool_control_frames_total",
            &[("frame", "undecodable"), ("result", "error")]
        ),
        2.0
    );
    server.shutdown();
}

// D-SG-09 (SRD DSC-12), D-PRL-07 (SRD DSC-12): Stargate never routes to a pool whose backend
// kind it does not know: the announcement is rejected, the pool has no route, and a later
// announcement with a known kind on the same stream is accepted.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_pool_with_an_unknown_backend_kind_is_never_routable() {
    let server = Server::start().await;
    let mut replica = Replica::connect(server.addr, &format!("pool:{POOL_A}"), "r1", 100)
        .await
        .expect("v2 handshake accepted");
    let mut hello = replica.hello_frame(&[MODEL]);
    hello.backend_kind = "triton".to_string();
    let ack = replica.send(ControlFrame::PoolHello(hello)).await;
    let reason = ack
        .rejected_reason
        .expect("an unknown backend kind is rejected");
    assert!(reason.contains("unknown backend kind"), "{reason}");
    // A state update from a replica that never became a member is rejected too.
    let ack = replica.update(vec![share(MODEL, 1, 1, 100.0)]).await;
    assert!(ack.rejected_reason.is_some(), "not a member: {ack:?}");
    assert!(
        server.cluster(MODEL).await.is_none(),
        "the pool has no route"
    );

    let ack = replica.hello(&[MODEL]).await;
    assert_eq!(ack.rejected_reason, None, "a known kind is accepted");
    replica.update(vec![share(MODEL, 1, 1, 100.0)]).await;
    server
        .wait_for(MODEL, "routable with a known kind", |cluster| {
            cluster.is_some()
        })
        .await;
    server.shutdown();
}

// D-SG-17 (SRD SEC-L2-08), D-API-04 (SRD PXY-01, SVC-04): a handshake larger than the 64 KiB cap is refused from its
// segment table, before its body is read: the peer sends only the table, and the connection
// still ends at once (without the cap Stargate would wait for the missing bytes).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_oversize_handshake_is_refused_before_it_is_read() {
    let server = Server::start().await;
    let mut endpoint = Endpoint::client("127.0.0.1:0".parse().unwrap()).expect("client endpoint");
    endpoint.set_default_client_config(
        build_client_config(None, true, TunnelTransportProtocol::RawQuic).expect("client config"),
    );
    // A handshake of one segment of `words` 8-byte words: only the segment table is sent.
    let send_table = |words: u32| {
        let endpoint = endpoint.clone();
        let addr = server.addr;
        async move {
            let connection = endpoint
                .connect(addr, "stargate")
                .expect("connect")
                .await
                .expect("listener accepts the connection");
            let (mut send, recv) = connection.open_bi().await.expect("handshake stream");
            let mut table = 0u32.to_le_bytes().to_vec();
            table.extend_from_slice(&words.to_le_bytes());
            send.write_all(&table).await.unwrap();
            (connection, send, recv)
        }
    };
    // 8193 words (65,544 bytes) is one word over the cap: the connection ends at once.
    let (connection, _send, _recv) = send_table(8193).await;
    tokio::time::timeout(WAIT, connection.closed())
        .await
        .expect("the oversize handshake ends the connection");
    // 8192 words is exactly at the cap: Stargate waits for the missing bytes, so the connection
    // stays up (this pins the test to the cap rather than to any early close).
    let (connection, _send, _recv) = send_table(8192).await;
    assert!(
        tokio::time::timeout(Duration::from_millis(300), connection.closed())
            .await
            .is_err(),
        "a handshake within the cap is read, not refused"
    );
    server.shutdown();
}

// D-SG-30 (SRD PSA-13, MDL-06): a pool in its lease still uses the control stream, so the
// registration stream is refused for it; a v1 tunnel never attaches to a control-stream
// member's registration.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn one_membership_path_holds_during_the_lease_and_for_tunnels() {
    let server = Server::start_with(PoolControlConfig {
        lease: Duration::from_secs(30),
        ..test_config()
    })
    .await;
    let replica = Replica::join(server.addr, POOL_A, "r1", 100).await;
    let (_endpoint, _connection, ack) = handshake(
        server.addr,
        &HandshakeRequest {
            inference_server_id: "r1".to_string(),
            auth_token: Some(format!("pool:{POOL_A}")),
            ..Default::default()
        },
    )
    .await;
    assert!(!ack.accepted, "a v1 tunnel cannot attach to a member");
    assert!(ack.reason.contains("unauthorized"), "{}", ack.reason);

    replica.close();
    wait_until("lease running", || {
        server.state.pools().member_count(POOL_A) == Some(0)
    })
    .await;
    let status = server
        .state
        .begin_registration(&RegistrationIdentity {
            inference_server_id: "grpc-1".to_string(),
            cluster_id: POOL_A.to_string(),
            inference_server_url: "http://127.0.0.1:1".to_string(),
            routing_key: None,
            reverse_tunnel: true,
            pool_id: Some(POOL_A.to_string()),
        })
        .err()
        .expect("refused during the lease");
    assert!(status.message().contains("control stream"), "{status:?}");
    server.shutdown();
}

// D-SG-08 (SRD DSC-07): replicas of one pool must use the routing key its members use.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_replica_with_another_routing_key_is_refused() {
    let server = Server::start().await;
    let mut first = Replica::connect(server.addr, &format!("pool:{POOL_A}#k1"), "r1", 1)
        .await
        .unwrap();
    let mut hello = first.hello_frame(&[MODEL]);
    hello.routing_key = Some("k1".to_string());
    assert_eq!(
        first
            .send(ControlFrame::PoolHello(hello))
            .await
            .rejected_reason,
        None
    );
    let mut second = Replica::connect(server.addr, &format!("pool:{POOL_A}#k2"), "r2", 1)
        .await
        .unwrap();
    let mut hello = second.hello_frame(&[MODEL]);
    hello.routing_key = Some("k2".to_string());
    let ack = second.send(ControlFrame::PoolHello(hello)).await;
    assert!(
        ack.rejected_reason
            .as_deref()
            .is_some_and(|reason| reason.contains("another routing key")),
        "{ack:?}"
    );
    server.shutdown();
}

// D-SG-08 (SRD DSC-07): a lower incarnation stays refused after a withdraw, for a lease.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn stale_incarnation_stays_refused_after_withdraw() {
    let server = Server::start().await;
    let mut replica = Replica::join(server.addr, POOL_A, "r1", 100).await;
    let ack = replica
        .send(ControlFrame::Withdraw(Withdraw {
            reason: "declaration deleted".to_string(),
            declaration_generation: None,
        }))
        .await;
    assert_eq!(ack.rejected_reason, None);
    let zombie = Replica::connect(server.addr, &format!("pool:{POOL_A}"), "r1", 50).await;
    assert!(
        zombie
            .as_ref()
            .err()
            .is_some_and(|reason| reason.contains("stale incarnation")),
        "{:?}",
        zombie.err()
    );
    server.shutdown();
}

// D-API-05 (SRD PRL-01): a session that sends no accepted poolHello within the connect timeout
// is closed.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_session_without_a_hello_is_closed() {
    let server = Server::start().await;
    let mut replica = Replica::connect(server.addr, &format!("pool:{POOL_A}"), "r1", 1)
        .await
        .unwrap();
    let ack = replica.update(vec![share(MODEL, 1, 1, 100.0)]).await;
    assert!(ack.rejected_reason.is_some());
    let opened = Instant::now();
    tokio::time::timeout(WAIT, replica.connection.closed())
        .await
        .expect("closed without a hello");
    assert!(opened.elapsed() >= Duration::from_millis(500));
    server.shutdown();
}

// D-SG-07 (SRD SEL-04): regression for the freshness timer. A value goes stale while the session
// is busy handling a revalidation tick (the authenticator holds the tick across the stale
// instant). The session must still apply that transition when the tick ends: the share stops
// being offered. Before the fix the next wake-up was computed from "now", which skipped a
// transition that had passed during the tick, and the stale share stayed routable.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_stale_transition_during_a_revalidation_tick_is_applied() {
    let server = Server::start().await;
    let mut replica = Replica::join(server.addr, POOL_A, "r1", 100).await;
    replica.update(vec![share(MODEL, 2, 2, 100.0)]).await;
    server
        .wait_for(MODEL, "fresh share routable", |cluster| cluster.is_some())
        .await;
    let freshness = test_config().freshness;
    // The next tick (every 20 ms) starts well before the share goes stale and ends after it.
    let stall = freshness + Duration::from_millis(200);
    *server.tokens.stall_next_revalidation.lock() = Some(stall);
    let stalled_at = Instant::now();
    server
        .wait_for(MODEL, "the stale share stops being offered", |cluster| {
            cluster.is_none()
        })
        .await;
    assert!(
        stalled_at.elapsed() >= Duration::from_millis(400),
        "the transition was applied after the tick, not before it"
    );
    assert!(
        server.tokens.stall_next_revalidation.lock().is_none(),
        "the stalled tick ran"
    );
    server.shutdown();
}

async fn withdraw_at(replica: &mut Replica, generation: Option<u64>) -> Ack {
    replica
        .send(ControlFrame::Withdraw(Withdraw {
            reason: "declaration deleted".to_string(),
            declaration_generation: generation,
        }))
        .await
}

fn refused_with(ack: &Ack, expected: &str) {
    assert_eq!(
        ack.rejected_reason.as_deref(),
        Some(expected),
        "expected the refusal {expected:?}"
    );
}

/// A replica of `pool_id` announcing declaration generation `generation`.
async fn join_at(
    server: &Server,
    pool_id: &str,
    replica_id: &str,
    incarnation: u64,
    generation: Option<u64>,
) -> Replica {
    let mut replica = Replica::connect(
        server.addr,
        &format!("pool:{pool_id}"),
        replica_id,
        incarnation,
    )
    .await
    .expect("v2 handshake accepted");
    replica.generation = generation;
    let ack = replica.hello(&[MODEL]).await;
    assert_eq!(ack.rejected_reason, None, "{replica_id} joins");
    replica
}

// D-PRL-02 (SRD PRL-02, DSC-07), D-SG-08 (SRD DSC-07): the live-run scenario. In a two-replica
// pool whose declaration (generation 7) is deleted, replica A withdraws; replica B has not seen
// the deletion and keeps announcing generation 7, on its stream and on a new connection. The
// tombstone refuses it every time and the pool never returns.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_sibling_still_at_the_withdrawn_generation_cannot_bring_the_pool_back() {
    // A lease long enough that B's session outlives the loop below (a session that is not a
    // member is closed one lease after its pool was withdrawn).
    let server = Server::start_with(PoolControlConfig {
        lease: Duration::from_secs(3),
        ..test_config()
    })
    .await;
    let mut a = join_at(&server, POOL_A, "a", 100, Some(7)).await;
    let mut b = join_at(&server, POOL_A, "b", 100, Some(7)).await;
    a.update(vec![share(MODEL, 1, 1, 100.0)]).await;
    b.update(vec![share(MODEL, 1, 1, 100.0)]).await;
    server
        .wait_for(MODEL, "both routable", |cluster| {
            cluster.is_some_and(|cluster| cluster.active_backend_count == 2)
        })
        .await;

    assert_eq!(withdraw_at(&mut a, Some(7)).await.rejected_reason, None);
    assert_eq!(server.metric("pool_withdraw_tombstones", &[]), 1.0);
    let started = Instant::now();
    while started.elapsed() < Duration::from_millis(400) {
        // B re-announces as its relay does after "not a member".
        let ack = b.update(vec![share(MODEL, 1, 1, 100.0)]).await;
        assert!(ack.rejected_reason.is_some());
        refused_with(&b.hello(&[MODEL]).await, "pool withdrawn at generation 7");
        assert!(
            server.cluster(MODEL).await.is_none(),
            "the pool never returns"
        );
        assert!(!server.state.pools().contains(POOL_A));
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    // B redials (same process) and announces 7 again: still refused.
    let mut redialed = Replica::connect(server.addr, &format!("pool:{POOL_A}"), "b", 100)
        .await
        .unwrap();
    redialed.generation = Some(7);
    refused_with(
        &redialed.hello(&[MODEL]).await,
        "pool withdrawn at generation 7",
    );
    // An older declaration is refused too.
    redialed.generation = Some(6);
    refused_with(
        &redialed.hello(&[MODEL]).await,
        "pool withdrawn at generation 7",
    );
    assert!(server.cluster(MODEL).await.is_none());
    assert!(server.metric("pool_withdraw_refusals_total", &[("reason", "generation")]) >= 3.0);
    server.shutdown();
}

// D-PRL-02 (SRD PRL-02, DSC-07): a recreated declaration (generation N+1) rejoins at once; the
// registration stream stays fenced while the tombstone is held. Review design note 1: the
// tombstone stays as a floor after the rejoin, so a sibling still at N is refused with the
// `pool withdrawn` prefix for the rest of the hold.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_higher_generation_rejoins_and_the_withdrawn_one_stays_fenced() {
    let server = Server::start_with(PoolControlConfig {
        lease: Duration::from_secs(3),
        ..test_config()
    })
    .await;
    let mut b = join_at(&server, POOL_A, "b", 100, Some(7)).await;
    let mut a = join_at(&server, POOL_A, "a", 100, Some(7)).await;
    assert_eq!(withdraw_at(&mut a, Some(7)).await.rejected_reason, None);

    let registered = RegistrationIdentity {
        inference_server_id: "grpc-1".to_string(),
        cluster_id: POOL_A.to_string(),
        inference_server_url: "http://127.0.0.1:1".to_string(),
        routing_key: None,
        reverse_tunnel: true,
        pool_id: Some(POOL_A.to_string()),
    };
    let status = server
        .state
        .begin_registration(&registered)
        .err()
        .expect("the registration stream is fenced too");
    assert_eq!(status.message(), "pool withdrawn at generation 7");
    assert_eq!(
        server.metric(
            "pool_withdraw_refusals_total",
            &[("reason", "registration_stream")]
        ),
        1.0
    );

    a.generation = Some(8);
    assert_eq!(a.hello(&[MODEL]).await.rejected_reason, None);
    a.update(vec![share(MODEL, 2, 2, 100.0)]).await;
    server
        .wait_for(MODEL, "the recreated pool routable", |cluster| {
            cluster.is_some()
        })
        .await;
    assert!(server.state.pools().is_tombstoned(POOL_A), "a floor");
    assert_eq!(server.metric("pool_withdraw_tombstones", &[]), 1.0);

    // B has not seen the deletion or the recreate: still refused, on its stream and redialed.
    let refusal = b.hello(&[MODEL]).await;
    refused_with(&refusal, "pool withdrawn at generation 7");
    assert!(
        refusal.rejected_reason.is_some_and(
            |reason| reason.starts_with(crate::routing_state::WITHDRAWN_REFUSAL_PREFIX)
        )
    );
    let mut redialed = Replica::connect(server.addr, &format!("pool:{POOL_A}"), "b", 100)
        .await
        .unwrap();
    redialed.generation = Some(7);
    refused_with(
        &redialed.hello(&[MODEL]).await,
        "pool withdrawn at generation 7",
    );
    assert_eq!(server.state.pools().member_count(POOL_A), Some(1));
    // Once B reads the recreated declaration it rejoins.
    redialed.generation = Some(8);
    assert_eq!(redialed.hello(&[MODEL]).await.rejected_reason, None);
    assert_eq!(server.state.pools().member_count(POOL_A), Some(2));
    server.shutdown();
}

// D-SG-08 (SRD DSC-07, PRL-02), D-PRL-02 (SRD PRL-02, DSC-07): review finding 1. A and B are
// members at generation 7, and the declaration is replaced by 8. A reads 8 first and
// re-announces on its live stream; B then reads the deletion of 7 and withdraws it. Only B
// leaves: A stays routable, the tombstone is still recorded at 7, and B stays fenced.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_stale_withdraw_keeps_members_announcing_a_newer_generation() {
    let server = Server::start_with(PoolControlConfig {
        lease: Duration::from_secs(3),
        ..test_config()
    })
    .await;
    let mut a = join_at(&server, POOL_A, "a", 100, Some(7)).await;
    let mut b = join_at(&server, POOL_A, "b", 100, Some(7)).await;
    a.update(vec![share(MODEL, 1, 1, 100.0)]).await;
    b.update(vec![share(MODEL, 1, 1, 100.0)]).await;
    server
        .wait_for(MODEL, "both routable", |cluster| {
            cluster.is_some_and(|cluster| cluster.active_backend_count == 2)
        })
        .await;

    a.generation = Some(8);
    assert_eq!(a.hello(&[MODEL]).await.rejected_reason, None);
    assert_eq!(withdraw_at(&mut b, Some(7)).await.rejected_reason, None);

    let pools = server.state.pools();
    assert!(pools.contains(POOL_A), "the pool stays with A");
    assert_eq!(pools.member_count(POOL_A), Some(1));
    assert!(
        pools.is_tombstoned(POOL_A),
        "the tombstone is recorded at 7"
    );
    assert_eq!(server.metric("pool_withdraw_tombstones", &[]), 1.0);
    assert_eq!(server.metric("pool_members", &[("pool_id", POOL_A)]), 1.0);
    server
        .wait_for(MODEL, "only A routable", |cluster| {
            cluster.is_some_and(|cluster| cluster.active_backend_count == 1)
        })
        .await;
    let routed: Vec<String> = backends(&server, MODEL)
        .await
        .into_iter()
        .map(|backend| backend.inference_server_id)
        .collect();
    assert_eq!(routed, ["a"]);
    assert_eq!(
        a.update(vec![share(MODEL, 2, 2, 100.0)])
            .await
            .rejected_reason,
        None,
        "A is still a member"
    );

    let ack = b.update(vec![share(MODEL, 1, 1, 100.0)]).await;
    assert!(ack.rejected_reason.is_some(), "B is no longer a member");
    refused_with(&b.hello(&[MODEL]).await, "pool withdrawn at generation 7");
    server.shutdown();
}

// D-PRL-02 (SRD PRL-02, DSC-07), D-SEC-05 (SRD PSA-10): review finding 3. A withdraw from a
// session that is not a member still fences this Stargate replica: it records the tombstone and
// removes the leased pool. The pool is the session principal's (the frame names none), so other
// pools are untouched, and the principal needs `publish`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_withdraw_from_a_session_that_is_not_a_member_fences_the_pool() {
    let server = Server::start_with(PoolControlConfig {
        lease: Duration::from_secs(3),
        ..test_config()
    })
    .await;
    let a = join_at(&server, POOL_A, "a", 100, Some(3)).await;
    let _other = join_at(&server, POOL_B, "x", 100, Some(3)).await;
    a.close();
    let pools = server.state.pools();
    wait_until("pool A in its lease", || {
        pools.member_count(POOL_A) == Some(0)
    })
    .await;

    // A replica that redialed after its declaration was deleted sends no hello, only withdraw.
    let mut redialed = Replica::connect(server.addr, &format!("pool:{POOL_A}"), "b", 200)
        .await
        .unwrap();
    assert_eq!(
        withdraw_at(&mut redialed, Some(3)).await.rejected_reason,
        None
    );
    assert!(!pools.contains(POOL_A), "the leased pool leaves the view");
    assert!(pools.is_tombstoned(POOL_A));
    assert_eq!(server.metric("pool_withdraw_tombstones", &[]), 1.0);
    let mut sibling = Replica::connect(server.addr, &format!("pool:{POOL_A}"), "c", 300)
        .await
        .unwrap();
    sibling.generation = Some(3);
    refused_with(
        &sibling.hello(&[MODEL]).await,
        "pool withdrawn at generation 3",
    );
    assert_eq!(pools.member_count(POOL_B), Some(1), "pool B is untouched");
    assert!(!pools.is_tombstoned(POOL_B));

    // Without `publish`, a withdraw is refused and fences nothing.
    let mut serve_only = Replica::connect(server.addr, &format!("serve-only:{POOL_C}"), "s", 1)
        .await
        .expect("serving is authorized");
    refused_with(
        &withdraw_at(&mut serve_only, Some(9)).await,
        "identity lacks the publish right",
    );
    assert!(!pools.is_tombstoned(POOL_C));
    assert_eq!(server.metric("pool_withdraw_tombstones", &[]), 1.0);
    server.shutdown();
}

// D-PRL-02 (SRD PRL-02): review finding 4. A pool cycling between a recreated declaration and a
// withdraw keeps one tombstone expiry task: each withdraw aborts the replaced tombstone's task,
// so the number of server tasks does not grow with the cycles, and the gauge stays at one.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn repeated_withdraw_cycles_keep_one_expiry_task() {
    let server = Server::start_with(PoolControlConfig {
        lease: Duration::from_secs(3),
        ..test_config()
    })
    .await;
    let mut a = join_at(&server, POOL_A, "a", 100, Some(1)).await;
    assert_eq!(withdraw_at(&mut a, Some(1)).await.rejected_reason, None);
    let tasks = server.tasks.task_tracker();
    let baseline = tasks.len();
    for generation in 2..=21 {
        a.generation = Some(generation);
        assert_eq!(a.hello(&[MODEL]).await.rejected_reason, None);
        assert_eq!(
            withdraw_at(&mut a, Some(generation)).await.rejected_reason,
            None
        );
    }
    wait_until("the replaced expiry tasks end", || tasks.len() <= baseline).await;
    assert_eq!(server.metric("pool_withdraw_tombstones", &[]), 1.0);
    server.shutdown();
}

// D-PRL-02 (SRD PRL-02, DSC-07): a declaration without a generation falls back to the replica
// incarnation: a process that started before the withdrawal is refused, a newer one admitted.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn without_generations_processes_started_before_the_withdrawal_are_refused() {
    let server = Server::start().await;
    let now = now_unix_ms();
    let started = |unix_ms: u64| stargate_protocol::protocol::incarnation_from_parts(unix_ms, 1);
    let mut a = join_at(&server, POOL_A, "a", started(now - 60_000), None).await;
    assert_eq!(withdraw_at(&mut a, None).await.rejected_reason, None);

    let mut older = Replica::connect(
        server.addr,
        &format!("pool:{POOL_A}"),
        "b",
        started(now - 30_000),
    )
    .await
    .unwrap();
    refused_with(
        &older.hello(&[MODEL]).await,
        "pool withdrawn without a generation after this replica started",
    );
    assert_eq!(
        server.metric("pool_withdraw_refusals_total", &[("reason", "incarnation")]),
        1.0
    );

    let mut newer = Replica::connect(
        server.addr,
        &format!("pool:{POOL_A}"),
        "c",
        started(now_unix_ms() + 1_000),
    )
    .await
    .unwrap();
    assert_eq!(newer.hello(&[MODEL]).await.rejected_reason, None);
    newer.update(vec![share(MODEL, 1, 1, 100.0)]).await;
    server
        .wait_for(MODEL, "the newer process serves", |cluster| {
            cluster.is_some()
        })
        .await;
    refused_with(
        &older.hello(&[MODEL]).await,
        "pool withdrawn without a generation after this replica started",
    );
    server.shutdown();
}

// D-PRL-02 (SRD PRL-02): the tombstone is held for a bounded time, then dropped; the withdrawn
// generation is admitted again afterwards.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_withdraw_tombstone_expires() {
    let server = Server::start_with(PoolControlConfig {
        withdraw_tombstone: Duration::from_millis(300),
        lease: Duration::from_secs(3),
        ..test_config()
    })
    .await;
    let mut a = join_at(&server, POOL_A, "a", 100, Some(5)).await;
    assert_eq!(withdraw_at(&mut a, Some(5)).await.rejected_reason, None);
    refused_with(&a.hello(&[MODEL]).await, "pool withdrawn at generation 5");
    let withdrawn_at = Instant::now();
    let started = Instant::now();
    while server.metric("pool_withdraw_tombstones", &[]) != 0.0 {
        assert!(started.elapsed() < WAIT, "the tombstone expires");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(withdrawn_at.elapsed() >= Duration::from_millis(250));
    assert!(!server.state.pools().is_tombstoned(POOL_A));
    assert_eq!(a.hello(&[MODEL]).await.rejected_reason, None);
    server.shutdown();
}
