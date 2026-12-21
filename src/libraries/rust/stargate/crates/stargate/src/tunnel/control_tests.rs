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

//! Tests of the Stargate side of the pool control stream and the proxies' serving tunnels on
//! wire protocol 4 (SDD 3.8 D-API-04, D-API-05; SDD 3.3 D-SG-07, D-SG-08, D-SG-21; SDD 3.4
//! D-SG-23 top-down drains, end to end from a drain entry to placement; SDD 3.6 D-PRL-01..04,
//! D-PRL-09; SDD 4.7 D-SEC-03, D-SEC-05, D-SEC-07; SDD 3.7 D-DSC-05).
//!
//! The pool relay and the pool proxies here are in-test clients built from pool-link's wire
//! types: a relay dials the reverse listener over raw QUIC with a relay identity (`publish` and
//! a `publishes_for` mapping), sends a v2 handshake and runs the control stream (`poolHello`,
//! `poolState`, `withdraw`, `tokenRefresh`); a proxy dials with a serve identity and serves
//! Stargate's request streams with a fixed body naming its replica. The real relay and proxies
//! (pool-link `relay`, `client`, `feed`) run in the integration suite (`tests/suite/pool_relay.rs`).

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

use dynamo_pool_link::names::ROLE_DECODE;
use stargate_protocol::control::{
    Ack, ControlFrame, DesiredState, Drain, ModelAnnouncement, ModelState, ModelStats, ModelStatus,
    PoolHello, PoolModelState, PoolState, ProxyState, RoleState, StateUpdate, TokenRefresh,
    Withdraw, read_control_frame, write_control_frame,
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
    CoverageTracker, RegistrationConnectionConfig, ReverseTunnelRegistrationConfig, SplitKind,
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
/// pool-link's permanent refusal prefix for an identity that may not announce (code
/// `not_authorized`).
const NOT_AUTHORIZED: &str = "identity lacks the publish right";

fn install_crypto_provider() {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
}

/// Test pool authenticator. Tokens (`<pool id>` is `<cluster>/<namespace>/<proxy account>`):
/// - `relay:<pool id>[@<seconds>][#<routing key>]`: the pool's relay identity (service account
///   `<proxy account>-relay`, `publishes_for: <proxy account>`) with the relay's current rights
///   ([`Self::set_relay_rights`], `publish` by default);
/// - `pool:<pool id>[@<seconds>][#<routing key>]`: a proxy identity of the pool with the proxies'
///   current rights ([`Self::set_rights`], `serve` by default);
/// - `publish-only:<pool id>`: an identity that holds `publish` without a `publishes_for`
///   mapping (a registry entry written before protocol 4);
/// - `legacy`: a legacy worker token (no pool).
///
/// Every token is valid one hour (or `<seconds>`) after the test start and bound to
/// `<routing key>` (unscoped without one). `authenticate_for` refuses a purpose the identity may
/// not use (`AuthPurpose::allows`, `missing_right`), as the real projected authenticator does.
/// Revalidation uses a controllable clock, the current rights, the current relay mapping, the
/// current declared-model list and the current registry region.
struct PoolTokens {
    start: SystemTime,
    now: parking_lot::Mutex<SystemTime>,
    models: parking_lot::Mutex<Option<BTreeSet<String>>>,
    /// The registry region of every pool's cluster (`test` by default).
    region: parking_lot::Mutex<String>,
    rights: parking_lot::Mutex<BTreeSet<PoolRight>>,
    relay_rights: parking_lot::Mutex<BTreeSet<PoolRight>>,
    /// When set, relay identities lost their `publishes_for` mapping.
    mapping_revoked: AtomicBool,
    revalidation: parking_lot::Mutex<Option<Duration>>,
    revoked: AtomicBool,
    /// Authenticate without checking the purpose's rights, like an authenticator that has no
    /// separate rights; the session must still never widen or keep rights on a refresh.
    ignore_purpose: AtomicBool,
    /// When set, the next revalidation of a proxy's principal blocks this long: it holds the
    /// serving-tunnel session inside a revalidation tick, so a test can make a tick span a
    /// freshness transition.
    stall_next_proxy_revalidation: parking_lot::Mutex<Option<Duration>>,
    /// Refusals recorded outside authentication, as `(reason, context)`.
    recorded_refusals: parking_lot::Mutex<Vec<(String, String)>>,
}

impl PoolTokens {
    fn new() -> Arc<Self> {
        let start = SystemTime::now();
        Arc::new(Self {
            start,
            now: parking_lot::Mutex::new(start),
            models: parking_lot::Mutex::new(None),
            region: parking_lot::Mutex::new("test".to_string()),
            rights: parking_lot::Mutex::new([PoolRight::Serve].into()),
            relay_rights: parking_lot::Mutex::new([PoolRight::Publish].into()),
            mapping_revoked: AtomicBool::new(false),
            revalidation: parking_lot::Mutex::new(Some(Duration::from_millis(20))),
            revoked: AtomicBool::new(false),
            ignore_purpose: AtomicBool::new(false),
            stall_next_proxy_revalidation: parking_lot::Mutex::new(None),
            recorded_refusals: parking_lot::Mutex::new(Vec::new()),
        })
    }

    fn declare_models(&self, models: &[&str]) {
        *self.models.lock() = Some(models.iter().map(|model| (*model).to_owned()).collect());
    }

    /// The registry moves every pool's cluster to `region`.
    fn set_region(&self, region: &str) {
        *self.region.lock() = region.to_string();
    }

    fn set_rights(&self, rights: &[PoolRight]) {
        *self.rights.lock() = rights.iter().copied().collect();
    }

    fn set_relay_rights(&self, rights: &[PoolRight]) {
        *self.relay_rights.lock() = rights.iter().copied().collect();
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

    /// A proxy principal of `pool_id` (its identity is the pool's account).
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
            region: self.region.lock().clone(),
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
            issued_at: Some(self.start),
            pod_name: None,
            registry_revision: 1,
            publishes_for: None,
        }
    }

    /// The relay principal of `pool_id`: its own account, publishing for the pool's.
    fn relay_principal(
        &self,
        pool_id: &str,
        lifetime: Duration,
        routing_key: Option<&str>,
    ) -> PoolPrincipal {
        let mut principal = self.principal(
            pool_id,
            lifetime,
            self.relay_rights.lock().clone(),
            routing_key,
        );
        let pool_account = principal.identity.service_account.clone();
        principal.identity.service_account = format!("{pool_account}-relay");
        principal.publishes_for = Some(pool_account);
        principal
    }
}

fn refused(reason: AuthRefusalReason) -> anyhow::Error {
    anyhow::Error::new(AuthRefusal::new(reason))
}

/// `<pool id>[@<seconds>][#<routing key>]`.
fn parse_token(rest: &str) -> (&str, Duration, Option<&str>) {
    let (rest, routing_key) = match rest.split_once('#') {
        Some((rest, key)) => (rest, Some(key)),
        None => (rest, None),
    };
    match rest.split_once('@') {
        Some((pool_id, seconds)) => (
            pool_id,
            Duration::from_secs(seconds.parse().unwrap()),
            routing_key,
        ),
        None => (rest, Duration::from_secs(3600), routing_key),
    }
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
            Some(token) if token.starts_with("publish-only:") => self.principal(
                &token["publish-only:".len()..],
                Duration::from_secs(3600),
                [PoolRight::Publish].into(),
                None,
            ),
            Some(token) if token.starts_with("relay:") || token.starts_with("pool:") => {
                let relay = token.starts_with("relay:");
                let rest = token.split_once(':').map_or("", |(_, rest)| rest);
                let (pool_id, lifetime, routing_key) = parse_token(rest);
                if *self.now.lock() > self.start + lifetime {
                    return Err(refused(AuthRefusalReason::Expired));
                }
                if relay {
                    if self.mapping_revoked.load(Ordering::SeqCst) {
                        let mut principal = self.relay_principal(pool_id, lifetime, routing_key);
                        principal.publishes_for = None;
                        principal
                    } else {
                        self.relay_principal(pool_id, lifetime, routing_key)
                    }
                } else {
                    let rights = self.rights.lock().clone();
                    self.principal(pool_id, lifetime, rights, routing_key)
                }
            }
            _ => return Err(refused(AuthRefusalReason::BadSignature)),
        };
        if !self.ignore_purpose.load(Ordering::SeqCst)
            && !purpose.allows(&principal.rights, principal.publishes_for.is_some())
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
        if principal.publishes_for.is_none() {
            let stall = self.stall_next_proxy_revalidation.lock().take();
            if let Some(stall) = stall {
                std::thread::sleep(stall);
            }
        }
        if self.revoked.load(Ordering::SeqCst) {
            return Err(AuthRefusal::new(AuthRefusalReason::UnknownIdentity));
        }
        if *self.now.lock() > principal.expires_at {
            return Err(AuthRefusal::new(AuthRefusalReason::Expired));
        }
        let current = if principal.publishes_for.is_some() {
            if self.mapping_revoked.load(Ordering::SeqCst) {
                return Err(AuthRefusal::new(AuthRefusalReason::MissingRight));
            }
            self.relay_rights.lock().clone()
        } else {
            self.rights.lock().clone()
        };
        if !principal.rights.is_subset(&current) {
            return Err(AuthRefusal::new(AuthRefusalReason::MissingRight));
        }
        Ok(Arc::new(PoolPrincipal {
            allowed_models: self.allowed_models(),
            region: self.region.lock().clone(),
            ..(**principal).clone()
        }))
    }

    fn revalidation_interval(&self) -> Option<Duration> {
        *self.revalidation.lock()
    }

    fn record_refusal(&self, refusal: &AuthRefusal, context: &str) {
        self.recorded_refusals
            .lock()
            .push((refusal.reason.as_str().to_owned(), context.to_owned()));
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
        rotation_max_drain: Duration::from_secs(60),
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

    /// Waits until `pool_id` has `count` attached proxy replicas.
    async fn wait_attached(&self, pool_id: &str, count: usize) {
        let pools = self.state.pools();
        wait_until(&format!("{count} proxies attached to {pool_id}"), || {
            pools.proxy_count(pool_id) == Some(count)
        })
        .await;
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

/// An in-test pool proxy replica: a serving tunnel only (wire protocol 4).
struct Proxy {
    _endpoint: Endpoint,
    connection: Connection,
    ack: HandshakeAck,
}

impl Proxy {
    /// Handshakes with a proxy identity of `pool_id` and serves requests; `Err` carries the NACK
    /// reason.
    async fn connect(
        addr: SocketAddr,
        pool_id: &str,
        replica_id: &str,
        incarnation: u64,
    ) -> Result<Self, String> {
        Self::connect_with(addr, &format!("pool:{pool_id}"), replica_id, incarnation).await
    }

    async fn connect_with(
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
        Ok(Self {
            _endpoint: endpoint,
            connection,
            ack,
        })
    }

    fn close(&self) {
        self.connection.close(0u32.into(), b"test");
    }
}

/// An in-test pool relay replica: a connection that carries the control stream only.
struct Relay {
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

impl Relay {
    /// Handshakes with the relay identity of `pool_id` and opens the control stream; `Err`
    /// carries the NACK reason.
    async fn connect(
        addr: SocketAddr,
        pool_id: &str,
        replica_id: &str,
        incarnation: u64,
    ) -> Result<Self, String> {
        Self::connect_with(addr, &format!("relay:{pool_id}"), replica_id, incarnation).await
    }

    /// [`Self::connect`] with any token: a control stream on any tunnel.
    async fn connect_with(
        addr: SocketAddr,
        token: &str,
        replica_id: &str,
        incarnation: u64,
    ) -> Result<Self, String> {
        Self::connect_at(addr, token, replica_id, incarnation, PROTOCOL_VERSION).await
    }

    /// [`Self::connect_with`], offering `protocol_version`.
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

    /// Connects and announces `[MODEL]`; the hello is accepted and admits a member.
    async fn join(addr: SocketAddr, pool_id: &str, replica_id: &str, incarnation: u64) -> Self {
        let mut relay = Self::connect(addr, pool_id, replica_id, incarnation)
            .await
            .expect("v2 handshake accepted");
        let ack = relay.hello(&[MODEL]).await;
        assert_eq!(ack.rejected_reason, None, "hello accepted");
        assert!(ack.joined, "the hello admitted a member");
        relay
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

    /// A `poolState` with a new revision: whole entries for `proxies` and pool-level `models`.
    async fn state(&mut self, proxies: Vec<ProxyState>, models: Vec<PoolModelState>) -> Ack {
        self.revision += 1;
        let frame = PoolState {
            revision: self.revision,
            observed_at_unix_ms: Some(now_unix_ms()),
            roster: None,
            proxies,
            models,
        };
        self.send(ControlFrame::PoolState(frame)).await
    }

    /// A `poolState` with a new revision carrying `roster` and whole entries for `proxies`.
    async fn roster_state(&mut self, roster: &[&str], proxies: Vec<ProxyState>) -> Ack {
        self.revision += 1;
        let frame = PoolState {
            revision: self.revision,
            observed_at_unix_ms: Some(now_unix_ms()),
            roster: Some(roster.iter().map(|id| (*id).to_string()).collect()),
            proxies,
            models: Vec::new(),
        };
        self.send(ControlFrame::PoolState(frame)).await
    }

    /// Reports one proxy replica's whole entry, sampled now.
    async fn report(&mut self, replica_id: &str, incarnation: u64, models: Vec<ModelState>) -> Ack {
        self.state(vec![entry(replica_id, incarnation, models)], Vec::new())
            .await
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

/// One model of a proxy replica's accounting: active, with load counters and a capacity.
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

/// A proxy replica's whole entry in a relay's report, sampled now.
fn entry(replica_id: &str, incarnation: u64, models: Vec<ModelState>) -> ProxyState {
    ProxyState {
        replica_id: replica_id.to_string(),
        incarnation: Some(incarnation),
        observed_at_unix_ms: Some(now_unix_ms()),
        models: Some(models),
    }
}

/// A model's pool-level state: `status` observed now, an optional total observed now.
fn pool_model(
    model: &str,
    status: Option<ModelStatus>,
    total: Option<ModelStats>,
) -> PoolModelState {
    PoolModelState {
        model: model.to_string(),
        status,
        status_observed_at_unix_ms: Some(now_unix_ms()),
        total_observed_at_unix_ms: total.as_ref().map(|_| now_unix_ms()),
        total,
        roles: Vec::new(),
    }
}

async fn wait_until(what: &str, mut check: impl FnMut() -> bool) {
    let started = Instant::now();
    while !check() {
        assert!(started.elapsed() < WAIT, "timed out waiting for {what}");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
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

/// A pool announced by relay `relay-a` with proxy replicas `proxies` (incarnation 100) attached
/// and reported with `share(MODEL, 1, 1, 100.0)`.
async fn routable_pool(server: &Server, pool_id: &str, proxies: &[&str]) -> (Relay, Vec<Proxy>) {
    let mut relay = Relay::join(server.addr, pool_id, "relay-a", 100).await;
    let mut connected = Vec::new();
    for replica in proxies {
        connected.push(
            Proxy::connect(server.addr, pool_id, replica, 100)
                .await
                .expect("serving tunnel accepted"),
        );
    }
    server.wait_attached(pool_id, proxies.len()).await;
    let entries = proxies
        .iter()
        .map(|replica| entry(replica, 100, vec![share(MODEL, 1, 1, 100.0)]))
        .collect();
    assert_eq!(relay.state(entries, Vec::new()).await.rejected_reason, None);
    let count = proxies.len();
    server
        .wait_for_pool(MODEL, pool_id, "the pool routable", |cluster| {
            cluster.is_some_and(|cluster| {
                cluster.active_backend_count == count
                    && cluster.stats.num_running_queries == count as u64
            })
        })
        .await;
    (relay, connected)
}

/// Sends a request through `backend`'s tunnel; returns the body.
async fn request_through(
    server: &Server,
    backend: &crate::routing_state::RoutedInferenceServerSnapshot,
) -> String {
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
    String::from_utf8(bytes).unwrap()
}

// D-API-04 (SRD PXY-01, SVC-04): a v2 pool proxy and a relay get the v2 ack; v1 clients get the
// unchanged v1 ack; a v2 offer without a pool identity is served as v1; a malformed v2 handshake
// is refused.
#[tokio::test]
async fn v2_handshake_gets_v2_ack_and_v1_ack_is_unchanged() {
    let server = Server::start().await;
    let v2_ack = HandshakeAck {
        accepted: true,
        reason: String::new(),
        protocol_version: PROTOCOL_VERSION,
        stargate_id: Some(STARGATE_ID.to_string()),
        lease_ms: 400,
        heartbeat_ms: 100,
    };
    let proxy = Proxy::connect(server.addr, POOL_A, "r1", 100)
        .await
        .expect("v2 handshake accepted");
    assert_eq!(proxy.ack, v2_ack);
    assert!(!proxy.ack.is_legacy());
    let relay = Relay::connect(server.addr, POOL_A, "relay-a", 100)
        .await
        .expect("v2 handshake accepted");
    assert_eq!(relay.ack, v2_ack);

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

    // A v2 offer with a legacy token has no pool to bind a session to: served as v1.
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

// D-API-04 (SRD SVC-04), D-PRL-09 (SRD PRL-01): protocol versions 2 and 3 (the relay role
// embedded in every pool proxy) are refused at the handshake; a newer offer negotiates 4.
#[tokio::test]
async fn protocol_versions_2_and_3_are_refused() {
    let server = Server::start().await;
    for (token, version) in [
        (format!("pool:{POOL_A}"), 2),
        (format!("pool:{POOL_A}"), 3),
        (format!("relay:{POOL_A}"), 3),
    ] {
        let (_endpoint, _connection, ack) = handshake(
            server.addr,
            &HandshakeRequest {
                protocol_version: version,
                ..v2_request(&token, "r1", 100)
            },
        )
        .await;
        assert!(!ack.accepted, "version {version}");
        assert!(
            ack.reason
                .starts_with(&format!("unsupported protocol version {version}")),
            "{}",
            ack.reason
        );
    }
    let relay = Relay::connect_at(server.addr, &format!("relay:{POOL_A}"), "relay-a", 100, 9)
        .await
        .expect("a newer offer is accepted");
    assert_eq!(relay.ack.protocol_version, 4);
    server.shutdown();
}

// D-PRL-09 (SRD PRL-01, PRL-04), D-PRL-04 (SRD PRL-04), D-SG-07 (SRD PRL-04): the relay's report
// makes the pool routable as one cluster whose stats are the sum of its two proxy replicas, each
// counted once; requests reach each replica over its own tunnel, and the relay's connection
// serves none.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn proxies_are_routed_by_the_relay_report_without_double_counting() {
    let server = Server::start().await;
    let mut relay = Relay::join(server.addr, POOL_A, "relay-a", 100).await;
    let _p1 = Proxy::connect(server.addr, POOL_A, "p1", 100)
        .await
        .unwrap();
    let _p2 = Proxy::connect(server.addr, POOL_A, "p2", 100)
        .await
        .unwrap();
    server.wait_attached(POOL_A, 2).await;
    let ack = relay
        .state(
            vec![
                entry("p1", 100, vec![share(MODEL, 2, 4, 100.0)]),
                entry("p2", 100, vec![share(MODEL, 3, 5, 200.0)]),
            ],
            Vec::new(),
        )
        .await;
    assert_eq!(ack.rejected_reason, None);
    assert!(!ack.joined, "only a hello's ack can say joined");
    server
        .wait_for(MODEL, "both proxies routed by the report", |cluster| {
            cluster.is_some_and(|cluster| cluster.stats.queue_size == 5)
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

    // Heartbeats and repeated identical reports never count a replica twice.
    for _ in 0..3 {
        let heartbeat = relay
            .send(ControlFrame::PoolState(PoolState {
                revision: relay.revision,
                ..PoolState::default()
            }))
            .await;
        assert_eq!(heartbeat.rejected_reason, None);
        relay
            .report("p1", 100, vec![share(MODEL, 2, 4, 100.0)])
            .await;
    }
    assert_sums(&server.cluster(MODEL).await.unwrap());
    assert_eq!(server.metric("pool_members", &[("pool_id", POOL_A)]), 1.0);
    assert_eq!(
        server.metric("pool_coverage_stargates", &[("pool_id", POOL_A)]),
        1.0
    );

    // Each backend reaches its own replica through its own tunnel.
    let mut reached = BTreeSet::new();
    for backend in backends(&server, MODEL).await {
        let text = request_through(&server, &backend).await;
        assert_eq!(text, format!("replica:{}", backend.inference_server_id));
        reached.insert(text);
    }
    assert_eq!(
        reached,
        BTreeSet::from(["replica:p1".to_owned(), "replica:p2".to_owned()]),
        "never the relay"
    );
    assert!(
        server.metric(
            "pool_control_frames_total",
            &[("frame", "pool_state"), ("result", "applied")]
        ) >= 7.0
    );
    server.shutdown();
}

// D-PRL-03 (SRD PRL-03, PRL-06), Q-12: the ack of a hello that admits a member Stargate held no
// state for carries `joined`: the first hello, a hello after a withdrawal, and a reconnect that
// supersedes the previous stream; a re-announcement on a member's stream does not.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn joined_is_set_when_a_hello_admits_a_member() {
    let server = Server::start_with(PoolControlConfig {
        lease: Duration::from_secs(3),
        ..test_config()
    })
    .await;
    let mut relay = Relay::connect(server.addr, POOL_A, "relay-a", 100)
        .await
        .unwrap();
    relay.generation = Some(1);
    let first = relay.hello(&[MODEL]).await;
    assert_eq!(first.rejected_reason, None);
    assert!(first.joined, "a new member");
    let again = relay.hello(&[MODEL, "n"]).await;
    assert_eq!(again.rejected_reason, None);
    assert!(!again.joined, "a member's re-announcement keeps its state");
    let stale_hello = PoolHello {
        revision: 1,
        ..relay.hello_frame(&[MODEL])
    };
    let stale = relay.send(ControlFrame::PoolHello(stale_hello)).await;
    assert!(!stale.joined, "a stale hello admits nothing");

    assert_eq!(withdraw_at(&mut relay, Some(1)).await.rejected_reason, None);
    relay.generation = Some(2);
    let rejoined = relay.hello(&[MODEL]).await;
    assert_eq!(rejoined.rejected_reason, None);
    assert!(rejoined.joined, "admitted again after the withdrawal");

    let mut reconnected = Relay::connect(server.addr, POOL_A, "relay-a", 100)
        .await
        .unwrap();
    reconnected.generation = Some(2);
    let superseding = reconnected.hello(&[MODEL]).await;
    assert!(superseding.joined, "the new stream starts without state");
    server.shutdown();
}

// D-PRL-04 (SRD PRL-04), D-PRL-09 (SRD PRL-04): across two relay replicas Stargate keeps, per
// proxy replica, the entry with the newest observation time within freshness, whole (no field
// of the older entry survives); losing one relay replica removes nothing while the other reports.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_newest_entry_wins_across_two_relay_replicas() {
    let server = Server::start().await;
    let mut a = Relay::join(server.addr, POOL_A, "relay-a", 100).await;
    let mut b = Relay::join(server.addr, POOL_A, "relay-b", 100).await;
    let _p1 = Proxy::connect(server.addr, POOL_A, "p1", 100)
        .await
        .unwrap();
    server.wait_attached(POOL_A, 1).await;
    let now = now_unix_ms();
    let mut with_capacity = share(MODEL, 7, 7, 100.0);
    with_capacity.stats.as_mut().unwrap().max_input_tps = Some(5000.0);
    let newer = ProxyState {
        observed_at_unix_ms: Some(now),
        ..entry("p1", 100, vec![share(MODEL, 2, 2, 100.0)])
    };
    let older = ProxyState {
        observed_at_unix_ms: Some(now - 100),
        ..entry("p1", 100, vec![with_capacity])
    };
    // The newer entry arrives first; the older one from the other relay changes nothing.
    b.state(vec![newer], Vec::new()).await;
    a.state(vec![older], Vec::new()).await;
    server
        .wait_for(MODEL, "the newest entry", |cluster| {
            cluster.is_some_and(|cluster| cluster.stats.queue_size == 2)
        })
        .await;
    tokio::time::sleep(Duration::from_millis(50)).await;
    let cluster = server.cluster(MODEL).await.unwrap();
    assert_eq!(cluster.stats.queue_size, 2);
    assert_eq!(cluster.stats.max_input_tps, Some(100.0), "never mixed");
    assert_eq!(cluster.active_backend_count, 1, "one backend per proxy");

    // A's next report is newer: it wins. (Each sample below is a few milliseconds later than
    // the one before, as two samples of one proxy are.)
    tokio::time::sleep(Duration::from_millis(5)).await;
    a.report("p1", 100, vec![share(MODEL, 4, 4, 100.0)]).await;
    server
        .wait_for(MODEL, "relay A's newer report", |cluster| {
            cluster.is_some_and(|cluster| cluster.stats.queue_size == 4)
        })
        .await;

    // Relay A leaves: B's report is the only one; nothing is removed.
    a.close();
    tokio::time::sleep(Duration::from_millis(5)).await;
    b.report("p1", 100, vec![share(MODEL, 3, 3, 100.0)]).await;
    server
        .wait_for(MODEL, "relay B alone", |cluster| {
            cluster.is_some_and(|cluster| cluster.stats.queue_size == 3)
        })
        .await;
    wait_until("one relay member", || {
        server.state.pools().member_count(POOL_A) == Some(1)
    })
    .await;
    server.shutdown();
}

// D-PRL-09 (SRD PRL-03, PRL-07): totals are complete or absent. A fresh total gives the pool's
// engine values to every proxy backend; without one the decode role's are used, else the proxy's
// own; a total without an observation time is absent, never zero.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn pool_totals_are_complete_or_absent() {
    let server = Server::start().await;
    let (mut relay, _proxies) = routable_pool(&server, POOL_A, &["p1", "p2"]).await;
    let mut own = share(MODEL, 1, 1, 100.0);
    own.stats.as_mut().unwrap().max_engine_concurrency = Some(8);
    let entries = || {
        vec![
            entry("p1", 100, vec![own.clone()]),
            entry("p2", 100, vec![own.clone()]),
        ]
    };
    let engine = |concurrency: u64, kv: u64| ModelStats {
        max_engine_concurrency: Some(concurrency),
        kv_cache_capacity_tokens: Some(kv),
        ..ModelStats::default()
    };
    let concurrency = |cluster: Option<&RoutedClusterSnapshot>| {
        cluster.map(|cluster| {
            (
                cluster.stats.max_engine_concurrency,
                cluster.stats.kv_cache_capacity_tokens,
            )
        })
    };

    relay
        .state(
            entries(),
            vec![pool_model(
                MODEL,
                Some(ModelStatus::Active),
                Some(engine(64, 4096)),
            )],
        )
        .await;
    server
        .wait_for(MODEL, "the pool total", |cluster| {
            concurrency(cluster) == Some((64, 4096))
        })
        .await;
    assert_eq!(
        server
            .cluster(MODEL)
            .await
            .unwrap()
            .stats
            .num_running_queries,
        2,
        "the summed load is the backends', not the total's"
    );

    // An absent total: the decode role of a disaggregated pool.
    let mut disaggregated = pool_model(MODEL, Some(ModelStatus::Active), None);
    disaggregated.roles = vec![
        RoleState {
            role: "prefill".to_string(),
            stats: Some(engine(999, 1)),
            observed_at_unix_ms: Some(now_unix_ms()),
        },
        RoleState {
            role: ROLE_DECODE.to_string(),
            stats: Some(engine(32, 2048)),
            observed_at_unix_ms: Some(now_unix_ms()),
        },
    ];
    relay.state(entries(), vec![disaggregated]).await;
    server
        .wait_for(MODEL, "the decode role", |cluster| {
            concurrency(cluster) == Some((32, 2048))
        })
        .await;

    // A total without a time is absent: the proxy's own view.
    let mut timeless = pool_model(MODEL, Some(ModelStatus::Active), Some(engine(64, 4096)));
    timeless.total_observed_at_unix_ms = None;
    relay.state(entries(), vec![timeless]).await;
    server
        .wait_for(MODEL, "the proxy's own view", |cluster| {
            concurrency(cluster) == Some((8, 0))
        })
        .await;
    server.shutdown();
}

// D-SG-08 (SRD DSC-07), D-PRL-09 (SRD PRL-04): the relay entry's incarnation against the live
// tunnel's: equal or none uses it; lower is ignored (routable with unknown load); higher keeps
// the old tunnel out of routing until the new process's tunnel arrives, which then serves.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn proxy_incarnation_mismatch_rules() {
    let server = Server::start().await;
    let (mut relay, _proxies) = routable_pool(&server, POOL_A, &["p1"]).await;

    relay
        .report("p1", 50, vec![share(MODEL, 9, 9, 100.0)])
        .await;
    server
        .wait_for(MODEL, "an earlier process's entry is ignored", |cluster| {
            cluster.is_some_and(|cluster| cluster.stats.queue_size == 0)
        })
        .await;

    relay
        .report("p1", 200, vec![share(MODEL, 4, 4, 100.0)])
        .await;
    server
        .wait_for(
            MODEL,
            "a later process's entry: the old tunnel takes nothing",
            |cluster| cluster.is_none(),
        )
        .await;
    let _restarted = Proxy::connect(server.addr, POOL_A, "p1", 200)
        .await
        .unwrap();
    server
        .wait_for(MODEL, "the new process's tunnel serves", |cluster| {
            cluster.is_some_and(|cluster| cluster.stats.queue_size == 4)
        })
        .await;
    assert_eq!(server.state.pools().proxy_count(POOL_A), Some(1));

    let mut no_incarnation = entry("p1", 0, vec![share(MODEL, 6, 6, 100.0)]);
    no_incarnation.incarnation = None;
    relay.state(vec![no_incarnation], Vec::new()).await;
    server
        .wait_for(
            MODEL,
            "an entry without an incarnation matches by ID",
            |cluster| cluster.is_some_and(|cluster| cluster.stats.queue_size == 6),
        )
        .await;
    server.shutdown();
}

// D-PRL-09 (SRD PRL-01), D-DSC-05 (SRD DSC-05, OBS-11), decided 2026-12-10: a pool becomes
// routable only after its relay's announcement. Serving tunnels of an unannounced pool are
// accepted, counted and never routed, and coverage reports them as tunnels without an
// announcement; once the relay announces, they attach and are routable with unknown load until
// the relay reports them; after a withdrawal they are not routed again.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tunnels_without_an_announcement_are_not_routed() {
    let server = Server::start().await;
    let pools = server.state.pools();
    let _p1 = Proxy::connect(server.addr, POOL_A, "p1", 100)
        .await
        .unwrap();
    wait_until("the tunnel counts", || pools.tunnels().count(POOL_A) == 1).await;
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(pools.member_count(POOL_A), None, "not announced");
    assert!(server.cluster(MODEL).await.is_none());
    assert!(
        !server
            .state
            .has_registered_model_for_target(&RoutingTargetKey::new(None, MODEL)),
        "never registered"
    );
    let mut coverage = CoverageTracker::new(Duration::ZERO);
    let splits = coverage.evaluate_splits(
        Instant::now(),
        &pools.coverage_reports(),
        &pools.tunnels().snapshot(),
    );
    assert_eq!(splits.len(), 1);
    assert_eq!(splits[0].pool_id, POOL_A);
    assert_eq!(splits[0].kind, SplitKind::TunnelsWithoutAnnouncement);

    let mut relay = Relay::connect(server.addr, POOL_A, "relay-a", 100)
        .await
        .unwrap();
    relay.generation = Some(1);
    assert!(relay.hello(&[MODEL]).await.joined);
    server.wait_attached(POOL_A, 1).await;
    server
        .wait_for(MODEL, "routable with unknown load", |cluster| {
            cluster.is_some_and(|cluster| {
                cluster.stats.queue_size == 0 && cluster.stats.max_input_tps.is_none()
            })
        })
        .await;
    assert_eq!(
        pools.tunnels().count(POOL_A),
        1,
        "the relay's connection does not count"
    );
    assert!(
        coverage
            .evaluate_splits(
                Instant::now(),
                &pools.coverage_reports(),
                &pools.tunnels().snapshot()
            )
            .is_empty(),
        "announced and served"
    );
    relay
        .report("p1", 100, vec![share(MODEL, 3, 3, 100.0)])
        .await;
    server
        .wait_for(MODEL, "reported", |cluster| {
            cluster.is_some_and(|cluster| cluster.stats.queue_size == 3)
        })
        .await;

    assert_eq!(withdraw_at(&mut relay, Some(1)).await.rejected_reason, None);
    server
        .wait_for(
            MODEL,
            "a withdrawn pool's tunnel is not routed",
            |cluster| cluster.is_none(),
        )
        .await;
    assert_eq!(pools.tunnels().count(POOL_A), 1, "the tunnel stays open");
    relay.generation = Some(2);
    assert!(relay.hello(&[MODEL]).await.joined);
    server
        .wait_for(MODEL, "re-announced: attached again", |cluster| {
            cluster.is_some()
        })
        .await;
    server.shutdown();
}

// D-SG-09 (SRD SEL-01), D-PRL-09 (SRD PRL-03), D-SG-23 (SRD MDL-07), decided 2026-12-10 and
// corrected: inactive on either side blocks a proxy replica for a model; its own draining always
// blocks it; a fresh pool-wide draining (the relay's answer to this replica's drain, at the pool
// level only) admits continuing turns while this replica drains the pool; an absent pool-wide
// value does not block a proxy that reports active, also under a pool drain.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn readiness_combines_pool_wide_and_proxy_status() {
    let server = Server::start().await;
    let (mut relay, _proxies) = routable_pool(&server, POOL_A, &["p1"]).await;
    let report = |own: ModelStatus| {
        let mut model = share(MODEL, 1, 1, 100.0);
        model.status = Some(own);
        vec![entry("p1", 100, vec![model])]
    };
    relay
        .state(
            report(ModelStatus::Active),
            vec![pool_model(MODEL, Some(ModelStatus::Inactive), None)],
        )
        .await;
    server
        .wait_for(MODEL, "pool-wide inactive wins", |cluster| {
            cluster.is_none()
        })
        .await;
    relay
        .state(
            report(ModelStatus::Active),
            vec![pool_model(MODEL, None, None)],
        )
        .await;
    server
        .wait_for(
            MODEL,
            "an absent pool-wide value does not block",
            |cluster| cluster.is_some(),
        )
        .await;
    relay
        .state(
            report(ModelStatus::Inactive),
            vec![pool_model(MODEL, Some(ModelStatus::Active), None)],
        )
        .await;
    server
        .wait_for(MODEL, "the proxy's inactive wins", |cluster| {
            cluster.is_none()
        })
        .await;
    relay
        .state(
            report(ModelStatus::Active),
            vec![pool_model(MODEL, Some(ModelStatus::Draining), None)],
        )
        .await;
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert!(
        server.cluster(MODEL).await.is_none(),
        "draining while this replica does not drain the pool: nothing"
    );
    relay
        .state(
            report(ModelStatus::Active),
            vec![pool_model(MODEL, Some(ModelStatus::Active), None)],
        )
        .await;
    server
        .wait_for(MODEL, "both active", |cluster| cluster.is_some())
        .await;
    relay
        .state(
            report(ModelStatus::Draining),
            vec![pool_model(MODEL, Some(ModelStatus::Active), None)],
        )
        .await;
    server
        .wait_for(MODEL, "the proxy drains on its own", |cluster| {
            cluster.is_none()
        })
        .await;

    // This replica drains the pool (`{clusters: [c1]}` selects pool A; a break-glass entry
    // needs an end).
    server.publish_drains(
        DrainSourceKind::BreakGlass,
        &[(
            "eject-c1",
            entry_yaml(
                "{clusters: [c1]}",
                Some(now_unix_ms() + 600_000),
                Some(now_unix_ms() + 3_600_000),
            ),
        )],
    );
    let cases = [
        (
            ModelStatus::Active,
            Some(ModelStatus::Draining),
            true,
            "the relay's answer to the drain, at the pool level: continuing turns",
        ),
        (
            ModelStatus::Draining,
            Some(ModelStatus::Draining),
            false,
            "the proxy drains on its own while the pool drains",
        ),
        (
            ModelStatus::Active,
            None,
            true,
            "no pool-wide status: the proxy's own active decides",
        ),
        (
            ModelStatus::Draining,
            None,
            false,
            "its own drain, no pool-wide status",
        ),
        (
            ModelStatus::Active,
            Some(ModelStatus::Active),
            true,
            "both active (the relay has not answered the drain yet)",
        ),
        (
            ModelStatus::Draining,
            Some(ModelStatus::Active),
            false,
            "its own drain, the pool-wide status active",
        ),
        (
            ModelStatus::Active,
            Some(ModelStatus::Draining),
            true,
            "continuing turns again",
        ),
        (
            ModelStatus::Inactive,
            Some(ModelStatus::Draining),
            false,
            "the proxy inactive while the pool drains",
        ),
        (
            ModelStatus::Active,
            Some(ModelStatus::Draining),
            true,
            "continuing turns once more",
        ),
        (
            ModelStatus::Active,
            Some(ModelStatus::Inactive),
            false,
            "pool-wide inactive while the pool drains",
        ),
    ];
    for (own, pool, offered, what) in cases {
        relay
            .state(report(own), vec![pool_model(MODEL, pool, None)])
            .await;
        server
            .wait_for(MODEL, what, |cluster| match cluster {
                Some(cluster) => offered && pool_drain_state(cluster) == DrainState::Draining,
                None => !offered,
            })
            .await;
    }
    server.shutdown();
}

/// The proxy replicas routed for [`MODEL`], sorted.
async fn routed_ids(server: &Server) -> Vec<String> {
    let mut ids: Vec<String> = backends(server, MODEL)
        .await
        .into_iter()
        .map(|backend| backend.inference_server_id)
        .collect();
    ids.sort();
    ids
}

/// Waits until exactly `expected` are routed for [`MODEL`].
async fn wait_routed(server: &Server, expected: &[&str]) {
    let started = Instant::now();
    loop {
        let ids = routed_ids(server).await;
        if ids == expected {
            return;
        }
        assert!(
            started.elapsed() < WAIT,
            "routed {ids:?}, expected {expected:?}"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

// D-PRL-09 (SRD PRL-04), roster removal (decided 2026-12-10): a proxy replica a relay's roster
// listed is routed only while the pool's newest roster (across relay replicas) lists it; one it
// dropped (unready or terminating) takes nothing even with its tunnel open, a replica no roster
// listed yet is routable with unknown load, and during a relay outage the last roster stands.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_proxy_dropped_from_the_roster_is_not_routed() {
    let server = Server::start().await;
    let (mut a, proxies) = routable_pool(&server, POOL_A, &["p1", "p2"]).await;
    let mut b = Relay::join(server.addr, POOL_A, "relay-b", 100).await;
    let both = || {
        vec![
            entry("p1", 100, vec![share(MODEL, 1, 1, 100.0)]),
            entry("p2", 100, vec![share(MODEL, 1, 1, 100.0)]),
        ]
    };
    assert_eq!(
        a.roster_state(&["p1", "p2"], both()).await.rejected_reason,
        None
    );
    wait_routed(&server, &["p1", "p2"]).await;

    // Relay B's newer roster drops p1: it takes nothing, its tunnel stays open.
    b.roster_state(
        &["p2"],
        vec![entry("p2", 100, vec![share(MODEL, 1, 1, 100.0)])],
    )
    .await;
    wait_routed(&server, &["p2"]).await;
    assert!(proxies[0].connection.close_reason().is_none());
    // An older relay's entry for p1 does not bring it back; A's newer roster does.
    a.report("p1", 100, vec![share(MODEL, 1, 1, 100.0)]).await;
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert_eq!(routed_ids(&server).await, ["p2"]);
    a.roster_state(&["p1", "p2"], both()).await;
    wait_routed(&server, &["p1", "p2"]).await;
    b.roster_state(
        &["p2"],
        vec![entry("p2", 100, vec![share(MODEL, 1, 1, 100.0)])],
    )
    .await;
    wait_routed(&server, &["p2"]).await;

    // A replica no roster listed yet is routable with unknown load.
    let _p3 = Proxy::connect(server.addr, POOL_A, "p3", 100)
        .await
        .unwrap();
    wait_routed(&server, &["p2", "p3"]).await;

    // A relay outage: the last roster stands, so p1 stays out; the others serve on.
    a.close();
    b.close();
    wait_until("the relays left", || {
        server.state.pools().member_count(POOL_A) == Some(0)
    })
    .await;
    tokio::time::sleep(test_config().freshness).await;
    assert_eq!(routed_ids(&server).await, ["p2", "p3"]);
    server.shutdown();
}

// D-PRL-09 (SRD PRL-01), D-SG-08 (SRD DSC-06, DSC-07), D-SG-22 (SRD RES-03): the proxies'
// tunnels renew the lease, so a relay outage keeps a member pool; its values age out and the
// proxies stay routable with unknown load; a new proxy replica attaches meanwhile. Only when the
// last tunnel goes too does the lease run, and the pool expires after it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_relay_outage_keeps_a_member_pool() {
    let server = Server::start().await;
    let (relay, proxies) = routable_pool(&server, POOL_A, &["p1"]).await;
    let pools = server.state.pools();
    relay.close();
    wait_until("the relay member left", || {
        pools.member_count(POOL_A) == Some(0)
    })
    .await;
    tokio::time::sleep(test_config().lease + Duration::from_millis(200)).await;
    assert!(pools.contains(POOL_A), "the tunnel holds the pool");
    assert_eq!(pools.lease_expires_at(POOL_A), None);
    server
        .wait_for(MODEL, "values age out: unknown load", |cluster| {
            cluster.is_some_and(|cluster| {
                cluster.active_backend_count == 1 && cluster.stats.num_running_queries == 0
            })
        })
        .await;

    let p2 = Proxy::connect(server.addr, POOL_A, "p2", 100)
        .await
        .unwrap();
    server.wait_attached(POOL_A, 2).await;
    server
        .wait_for(MODEL, "a new proxy routable with unknown load", |cluster| {
            cluster.is_some_and(|cluster| cluster.active_backend_count == 2)
        })
        .await;

    for proxy in proxies.iter().chain([&p2]) {
        proxy.close();
    }
    wait_until("the lease runs", || {
        pools.lease_expires_at(POOL_A).is_some()
    })
    .await;
    wait_until("the lease expires", || !pools.contains(POOL_A)).await;
    assert_eq!(
        server.metric("pool_lease_expiries_total", &[("pool_id", POOL_A)]),
        1.0
    );
    server.shutdown();
}

// D-SG-08 (SRD DSC-06, DSC-07), D-PRL-02 (SRD PRL-02): after the last relay stream and proxy
// tunnel close the pool stays a member for the lease, a relay reconnect within it resumes the
// pool, and then it expires.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn lease_outlives_the_last_connection_then_expires() {
    let server = Server::start().await;
    let relay = Relay::join(server.addr, POOL_A, "relay-a", 100).await;
    let pools = server.state.pools();
    relay.close();
    wait_until("lease running", || pools.lease_expires_at(POOL_A).is_some()).await;
    assert!(pools.contains(POOL_A), "leased pool stays in the view");
    assert_eq!(pools.member_count(POOL_A), Some(0));

    // A proxy tunnel within the lease attaches and holds the pool; a relay reconnect resumes it.
    let proxy = Proxy::connect(server.addr, POOL_A, "p1", 100)
        .await
        .unwrap();
    server.wait_attached(POOL_A, 1).await;
    assert_eq!(
        pools.lease_expires_at(POOL_A),
        None,
        "the tunnel renews the lease"
    );
    let back = Relay::join(server.addr, POOL_A, "relay-a", 100).await;
    tokio::time::sleep(Duration::from_millis(600)).await;
    assert!(pools.contains(POOL_A));
    assert_eq!(
        server.metric("pool_lease_expiries_total", &[("pool_id", POOL_A)]),
        0.0
    );

    proxy.close();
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

// D-DSC-05 (SRD DSC-05, OBS-11): a proxy's serving tunnel counts for its pool from the
// handshake until it closes, announced or not; a relay's connection never counts, and one whose
// hello never comes is closed after the connect timeout.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_serving_tunnel_counts_for_its_pool_while_open() {
    let server = Server::start().await;
    let tunnels = server.state.pools().tunnels().clone();
    let proxy = Proxy::connect(server.addr, POOL_A, "p1", 100)
        .await
        .unwrap();
    wait_until("the tunnel counts", || tunnels.count(POOL_A) == 1).await;
    let relay = Relay::join(server.addr, POOL_A, "relay-a", 100).await;
    assert_eq!(
        tunnels.count(POOL_A),
        1,
        "the relay's connection does not count"
    );
    proxy.close();
    wait_until("the closed tunnel stops counting", || {
        tunnels.count(POOL_A) == 0
    })
    .await;
    drop(relay);

    let silent = Relay::connect(server.addr, POOL_B, "relay-b", 100)
        .await
        .unwrap();
    let opened = Instant::now();
    tokio::time::timeout(WAIT, silent.connection.closed())
        .await
        .expect("closed without a hello");
    assert!(opened.elapsed() >= Duration::from_millis(500));
    assert_eq!(tunnels.count(POOL_B), 0);
    server.shutdown();
}

// D-SG-08 (SRD DSC-07), D-PRL-02 (SRD PRL-02): withdraw ends the pool's membership at once,
// every relay replica included, with no lease; the proxies' tunnels stay open but are no longer
// routed. The withdrawn declaration stays fenced, and a relay rejoins only with a new hello for
// a newer declaration, which routes the proxies again.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn withdraw_removes_the_pool_at_once() {
    let server = Server::start().await;
    let (mut r1, proxies) = routable_pool(&server, POOL_A, &["p1"]).await;
    let mut r2 = Relay::join(server.addr, POOL_A, "relay-b", 100).await;
    assert_eq!(server.state.pools().member_count(POOL_A), Some(2));

    let ack = withdraw_at(&mut r1, None).await;
    assert_eq!(ack.rejected_reason, None);
    assert!(
        !server.state.pools().contains(POOL_A),
        "no lease after a withdraw"
    );
    server
        .wait_for(MODEL, "every proxy's routes gone", |cluster| {
            cluster.is_none()
        })
        .await;
    assert!(
        proxies[0].connection.close_reason().is_none(),
        "the proxy's tunnel stays open"
    );
    let ack = r2.report("p1", 100, vec![share(MODEL, 3, 3, 100.0)]).await;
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
    let rejoined = r2.hello(&[MODEL]).await;
    assert_eq!(rejoined.rejected_reason, None);
    assert!(rejoined.joined);
    r2.report("p1", 100, vec![share(MODEL, 3, 3, 100.0)]).await;
    server
        .wait_for(MODEL, "rejoined, the proxy routed again", |cluster| {
            cluster.is_some_and(|cluster| cluster.stats.queue_size == 3)
        })
        .await;
    server.shutdown();
}

// D-SEC-07 (SRD PSA-11), D-PRL-03 (SRD PRL-03): models the namespace does not declare are
// refused, and state for models the relay did not announce is ignored and counted.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn undeclared_models_are_refused() {
    let server = Server::start().await;
    server.tokens.declare_models(&[MODEL]);
    let mut relay = Relay::connect(server.addr, POOL_A, "relay-a", 100)
        .await
        .unwrap();
    assert_eq!(relay.hello(&[MODEL, "x"]).await.rejected_reason, None);
    let _proxy = Proxy::connect(server.addr, POOL_A, "p1", 100)
        .await
        .unwrap();
    server.wait_attached(POOL_A, 1).await;
    relay
        .state(
            vec![entry(
                "p1",
                100,
                vec![
                    share(MODEL, 1, 1, 100.0),
                    share("x", 1, 1, 100.0),
                    share("y", 1, 1, 100.0),
                ],
            )],
            vec![pool_model("z", Some(ModelStatus::Active), None)],
        )
        .await;
    server
        .wait_for(MODEL, "declared model routable", |cluster| {
            cluster.is_some_and(|cluster| cluster.stats.queue_size == 1)
        })
        .await;
    for model in ["x", "y", "z"] {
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
        3.0
    );

    // Narrowing the declaration applies to the live stream at the next revalidation.
    server.tokens.declare_models(&[]);
    server
        .wait_for(MODEL, "narrowed declaration", |cluster| cluster.is_none())
        .await;
    server.shutdown();
}

// D-SEC-05 (SRD PSA-08, PSA-09, PSA-10, DSC-10), D-PRL-09 (SRD PSA-10): the issuer registry's
// `publishes_for` authorizes a relay identity for its pool's control stream and nothing else. A
// proxy identity's control stream is refused (its tunnel keeps serving), and so is an identity
// that holds `publish` without a mapping; a relay identity cannot serve, on v2 or v1.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn publishes_for_authorizes_the_relay_and_nothing_else() {
    let server = Server::start().await;
    let (_relay, proxies) = routable_pool(&server, POOL_A, &["p1"]).await;

    // A serve-only tunnel that opens a control stream: refused with a permanent reason, counted;
    // the tunnel still serves.
    let mut from_proxy = Relay::connect_with(server.addr, &format!("pool:{POOL_A}"), "p2", 100)
        .await
        .expect("the serving tunnel is accepted");
    let ack = from_proxy.hello(&[MODEL]).await;
    assert!(
        ack.rejected_reason
            .as_deref()
            .is_some_and(|reason| reason.starts_with(NOT_AUTHORIZED)),
        "{ack:?}"
    );
    assert_eq!(
        dynamo_pool_link::control::refusal_code(ack.rejected_reason.as_deref().unwrap()),
        "not_authorized"
    );
    assert_eq!(
        server.metric(
            "pool_control_frames_total",
            &[("frame", "control_stream"), ("result", "rejected")]
        ),
        1.0
    );
    assert_eq!(server.state.pools().member_count(POOL_A), Some(1));
    server.wait_attached(POOL_A, 2).await;
    assert!(from_proxy.connection.close_reason().is_none());

    // `publish` without `publishes_for` (a registry entry from before protocol 4): neither a
    // relay nor a proxy.
    let refused = Relay::connect_with(server.addr, &format!("publish-only:{POOL_B}"), "x", 1).await;
    assert_eq!(refused.err().as_deref(), Some("authentication failed"));

    // A relay identity's connection serves no request: only the proxies are backends.
    let routed: BTreeSet<String> = backends(&server, MODEL)
        .await
        .into_iter()
        .map(|backend| backend.inference_server_id)
        .collect();
    assert_eq!(routed, BTreeSet::from(["p1".to_owned(), "p2".to_owned()]));
    // A relay identity cannot attach a v1 tunnel either.
    let (_endpoint, _connection, ack) = handshake(
        server.addr,
        &HandshakeRequest {
            inference_server_id: "relay-a".to_string(),
            auth_token: Some(format!("relay:{POOL_A}")),
            ..Default::default()
        },
    )
    .await;
    assert!(!ack.accepted);
    assert_eq!(ack.reason, "authentication failed");
    assert!(
        server
            .tokens
            .recorded_refusals
            .lock()
            .contains(&("missing_right".to_owned(), "serve".to_owned())),
        "counted as a refusal"
    );
    drop(proxies);
    server.shutdown();
}

// D-SEC-05 (SRD PSA-08, PSA-09, PSA-10, DSC-10): the control stream is bound to the handshake's
// pool: replica IDs are scoped per pool, a hello for another routing key or replica is refused,
// a token refresh for another pool revokes the stream's credential, and a pool uses one
// membership path.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cross_pool_binding_is_refused() {
    let server = Server::start().await;
    let (mut a, _a_proxies) = routable_pool(&server, POOL_A, &["p1"]).await;
    // Pool B uses the same replica IDs: its own backend in its own cluster, A is untouched.
    let (mut b, _b_proxies) = routable_pool(&server, POOL_B, &["p1"]).await;
    b.report("p1", 100, vec![share(MODEL, 5, 5, 100.0)]).await;
    server
        .wait_for_pool(MODEL, POOL_B, "pool B's own state", |cluster| {
            cluster.is_some_and(|cluster| cluster.stats.queue_size == 5)
        })
        .await;
    assert_eq!(
        server
            .pool_cluster(MODEL, POOL_A)
            .await
            .map(|cluster| cluster.stats.queue_size),
        Some(1)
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
        .expect("pool C is not on the control-stream path");
    for refused in [
        Relay::connect(server.addr, POOL_C, "relay-c", 1)
            .await
            .err(),
        Proxy::connect(server.addr, POOL_C, "p7", 1).await.err(),
    ] {
        assert!(
            refused
                .as_deref()
                .is_some_and(|reason| reason.contains("registration stream")),
            "{refused:?}"
        );
    }
    server.state.end_registration(grpc).await;

    // A refresh with another pool's relay credential revokes this stream's credential: refused,
    // the relay leaves, its connection closes. Pool B is untouched.
    let ack = a
        .send(ControlFrame::TokenRefresh(TokenRefresh {
            token: format!("relay:{POOL_B}"),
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
        .expect("the revoked connection closes");
    wait_until("pool A's relay left", || {
        server.state.pools().member_count(POOL_A) == Some(0)
    })
    .await;
    assert_eq!(server.state.pools().member_count(POOL_B), Some(1));
    server.shutdown();
}

// D-SEC-03 (SRD PSA-02, PSA-06): a refreshed relay token moves the connection's expiry forward,
// so the expiry close no longer fires.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn token_refresh_extends_the_connection_expiry() {
    let server = Server::start().await;
    let mut relay =
        Relay::connect_with(server.addr, &format!("relay:{POOL_A}@3600"), "relay-a", 100)
            .await
            .unwrap();
    assert_eq!(relay.hello(&[MODEL]).await.rejected_reason, None);
    let ack = relay
        .send(ControlFrame::TokenRefresh(TokenRefresh {
            token: format!("relay:{POOL_A}@10800"),
        }))
        .await;
    assert_eq!(ack.rejected_reason, None);

    server.tokens.advance(Duration::from_secs(2 * 3600));
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(
        relay.connection.close_reason().is_none(),
        "the refreshed credential keeps the connection open past the old expiry"
    );
    assert_eq!(server.state.pools().member_count(POOL_A), Some(1));
    server.shutdown();
}

// D-SEC-03 (SRD PSA-06), D-SEC-06 (SRD PSA-12): a refused refresh keeps the old credential, so
// the expiry close still fires at its expiry; a proxy's tunnel, which has no control stream to
// refresh on, closes at its token's expiry and its routes go (the proxy redials).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn expired_credentials_close_relay_and_proxy_connections() {
    let server = Server::start().await;
    let mut relay =
        Relay::connect_with(server.addr, &format!("relay:{POOL_A}@3600"), "relay-a", 100)
            .await
            .unwrap();
    assert_eq!(relay.hello(&[MODEL]).await.rejected_reason, None);
    let proxy = Proxy::connect_with(server.addr, &format!("pool:{POOL_A}@3600"), "p1", 100)
        .await
        .unwrap();
    relay
        .report("p1", 100, vec![share(MODEL, 2, 2, 100.0)])
        .await;
    server
        .wait_for(MODEL, "routable", |cluster| cluster.is_some())
        .await;
    let ack = relay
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
        relay.connection.close_reason().is_none(),
        "the current token is still valid"
    );

    server.tokens.advance(Duration::from_secs(2 * 3600));
    tokio::time::timeout(WAIT, relay.connection.closed())
        .await
        .expect("the expired relay connection closes");
    tokio::time::timeout(WAIT, proxy.connection.closed())
        .await
        .expect("the expired serving tunnel closes once idle");
    server
        .wait_for(
            MODEL,
            "routes gone with the expired credential",
            |cluster| cluster.is_none(),
        )
        .await;
    server.shutdown();
}

// D-SEC-06 (SRD PSA-12), D-SEC-05 (SRD PSA-10): a proxy whose `serve` right is revoked stops
// taking requests at once (its tunnel is revalidated like any pool credential) and its tunnel
// closes once idle, with code 0 so the proxy redials; the relay keeps the pool.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_revoked_proxy_credential_stops_routing() {
    let server = Server::start().await;
    let (_relay, proxies) = routable_pool(&server, POOL_A, &["p1"]).await;
    server.tokens.set_rights(&[]);
    server
        .wait_for(MODEL, "no route on the revoked tunnel", |cluster| {
            cluster.is_none()
        })
        .await;
    let error = tokio::time::timeout(WAIT, proxies[0].connection.closed())
        .await
        .expect("the revoked tunnel closes once idle");
    assert!(!dynamo_pool_link::client::is_go_away_close(&error));
    assert_eq!(server.state.pools().member_count(POOL_A), Some(1));
    server.shutdown();
}

fn assert_go_away_close(error: &quinn::ConnectionError) {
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
}

// D-SG-21 (SRD RES-08, DSC-03, SVC-03): on graceful shutdown the relay's control stream gets
// goAway with the drain deadline, the proxies take no new request, and both the relay's
// connection and the idle serving tunnel close with StreamStopCode::GoAway, which a protocol 4
// proxy reads as Stargate's go-away (pool-link `client::is_go_away_close`).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn go_away_on_graceful_shutdown() {
    let server = Server::start().await;
    let (mut relay, proxies) = routable_pool(&server, POOL_A, &["p1"]).await;

    let before = now_unix_ms();
    server.shutdown();
    match relay.recv().await {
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
    let error = tokio::time::timeout(WAIT, proxies[0].connection.closed())
        .await
        .expect("the idle serving tunnel closes");
    assert_go_away_close(&error);
    assert!(dynamo_pool_link::client::is_go_away_close(&error));
    let error = tokio::time::timeout(WAIT, relay.connection.closed())
        .await
        .expect("the relay connection closes");
    assert_go_away_close(&error);
    tokio::time::timeout(WAIT, server.tasks.wait())
        .await
        .expect("shutdown completes");
}

// D-SG-21 (SRD RES-08, DSC-03, SVC-03): a relay connection whose control stream Stargate has not
// accepted yet (the relay sent no frame) also closes with StreamStopCode::GoAway on shutdown, so
// the relay does not redial a replica that is leaving.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn shutdown_before_the_control_stream_closes_with_go_away() {
    let server = Server::start().await;
    let (_endpoint, connection, ack) = handshake(
        server.addr,
        &v2_request(&format!("relay:{POOL_A}"), "relay-a", 1),
    )
    .await;
    assert!(ack.accepted, "{ack:?}");
    server.shutdown();
    let error = tokio::time::timeout(WAIT, connection.closed())
        .await
        .expect("the relay connection closes");
    assert_go_away_close(&error);
    assert!(dynamo_pool_link::client::is_go_away_close(&error));
}

// D-SG-21 (SRD RES-08, SVC-03): with a request in flight at shutdown, the serving tunnel closes
// with StreamStopCode::GoAway at the goAway drain deadline, inside the process shutdown budget.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn go_away_closes_a_busy_tunnel_at_its_drain_deadline() {
    let server = Server::start().await;
    let (_relay, proxies) = routable_pool(&server, POOL_A, &["p1"]).await;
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
    let error = tokio::time::timeout(WAIT, proxies[0].connection.closed())
        .await
        .expect("the busy tunnel closes at the drain deadline");
    assert!(
        shutdown_at.elapsed() >= Duration::from_millis(450),
        "the in-flight request kept the tunnel open until the deadline"
    );
    assert_go_away_close(&error);
    tokio::time::timeout(WAIT, server.tasks.wait())
        .await
        .expect("shutdown completes");
    request.abort();
}

// D-SG-23 (SRD MDL-07, DSC-11, UC-3), D-PERF-03 (SRD PER-07): a drain entry drains a connected
// pool at once, with no frame from it: placement takes no new conversations to it and keeps
// continuing turns, the other pool is untouched; removing the entry restores the pool. Drain
// completion reads the proxies' in-flight counts from the relay's report.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_drain_entry_drains_a_connected_pool_until_it_is_removed() {
    let server = Server::start().await;
    let (mut a, _a_proxies) = routable_pool(&server, POOL_A, &["a1"]).await;
    let (_b, _b_proxies) = routable_pool(&server, POOL_B, &["b1"]).await;
    a.report("a1", 100, vec![share(MODEL, 1, 2, 100.0)]).await;
    server
        .wait_for_pool(MODEL, POOL_A, "pool A's report", |cluster| {
            cluster.is_some_and(|cluster| cluster.stats.num_running_queries == 2)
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
    // A fresh report, so the in-flight count is current however long the waits above took.
    a.report("a1", 100, vec![share(MODEL, 1, 2, 100.0)]).await;
    let pool_a = || {
        let debug =
            serde_json::to_value(crate::drains::debug::drains_debug(&server.state)).unwrap();
        debug["pools"]
            .as_array()
            .unwrap()
            .iter()
            .find(|pool| pool["pool_id"] == POOL_A)
            .cloned()
            .expect("pool A in /debug/state")
    };
    wait_until("the proxy's in-flight count", || pool_a()["in_flight"] == 2).await;
    let pool_a = pool_a();
    assert_eq!(pool_a["draining"], true);
    assert_eq!(pool_a["names"], serde_json::json!(["pool-a-upgrade"]));
    assert_eq!(pool_a["members"], 1);
    assert_eq!(pool_a["proxies"], 1);
    assert_eq!(pool_a["in_flight"], 2, "the proxy's running requests");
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

// D-SG-23 (SRD MDL-07, MDL-20, UC-3), D-PRL-09: continuing turns keep a draining pool until the
// deadline; a proxy that reports itself active under the relay's pool-wide `draining` (its answer
// to Stargate's drain, at the pool level only) is still offered while the pool drains; at the
// deadline the pool takes nothing. The only pool of the model draining leaves it without
// capacity.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn continuing_turns_stay_until_the_deadline_then_the_pool_takes_nothing() {
    let server = Server::start().await;
    let (mut relay, _proxies) = routable_pool(&server, POOL_A, &["p1"]).await;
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
    relay
        .state(
            vec![entry("p1", 100, vec![share(MODEL, 2, 2, 100.0)])],
            vec![pool_model(MODEL, Some(ModelStatus::Draining), None)],
        )
        .await;
    server
        .wait_for(MODEL, "draining, still offered", |cluster| {
            cluster.is_some_and(|cluster| {
                pool_drain_state(cluster) == DrainState::Draining && cluster.stats.queue_size == 2
            })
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
    let mut relay = Relay::connect(server.addr, POOL_A, "relay-a", 100)
        .await
        .unwrap();
    assert_eq!(relay.hello(&[MODEL, "n"]).await.rejected_reason, None);
    let _proxy = Proxy::connect(server.addr, POOL_A, "p1", 100)
        .await
        .unwrap();
    server.wait_attached(POOL_A, 1).await;
    relay
        .report(
            "p1",
            100,
            vec![share(MODEL, 1, 1, 100.0), share("n", 1, 1, 100.0)],
        )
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

// D-SG-23 (SRD DSC-11, MDL-07): a relay that still announces `draining` has no effect, and one
// announcing `active` does not end a drain from the set.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_announced_desired_state_has_no_effect() {
    let server = Server::start().await;
    let (mut relay, _proxies) = routable_pool(&server, POOL_A, &["p1"]).await;
    let mut hello = relay.hello_frame(&[MODEL]);
    hello.desired_state = Some(DesiredState::Draining);
    hello.drain_deadline_unix_ms = Some(now_unix_ms() + 100);
    assert_eq!(
        relay
            .send(ControlFrame::PoolHello(hello))
            .await
            .rejected_reason,
        None
    );
    tokio::time::sleep(Duration::from_millis(200)).await;
    relay
        .report("p1", 100, vec![share(MODEL, 1, 1, 100.0)])
        .await;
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
    let mut hello = relay.hello_frame(&[MODEL]);
    hello.desired_state = Some(DesiredState::Active);
    relay.send(ControlFrame::PoolHello(hello)).await;
    relay
        .report("p1", 100, vec![share(MODEL, 1, 1, 100.0)])
        .await;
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
// entry without a deadline gets the default after this replica first saw it, which a relay's
// reconnect does not restart.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_earliest_deadline_wins_and_the_default_counts_from_first_sight() {
    let server = Server::start().await;
    let (relay, _proxies) = routable_pool(&server, POOL_A, &["p1", "p2"]).await;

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
    let again = Relay::join(server.addr, POOL_A, "relay-a", 100).await;
    tokio::time::timeout(WAIT, relay.connection.closed())
        .await
        .expect("the older relay stream is superseded");
    server
        .wait_for(MODEL, "both proxies still routed", |cluster| {
            cluster.is_some_and(|cluster| cluster.active_backend_count == 2)
        })
        .await;
    assert_eq!(
        server.cluster(MODEL).await.unwrap().drain_deadline,
        deadline,
        "a reconnect does not restart the default"
    );
    drop(again);
    server.shutdown();
}

// D-SG-12 (SRD SEL-07): the pool's registry region reaches placement: the relay's principal
// announces it, the pool view keeps it and the proxies' serving sessions publish it to the pool's
// snapshots. A registry change follows on revalidation; an empty region is unknown.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_pool_region_reaches_placement_from_the_announcement() {
    let server = Server::start().await;
    server.tokens.set_region("eu-1");
    let (_relay, _proxies) = routable_pool(&server, POOL_A, &["p1", "p2"]).await;
    let region = |cluster: Option<&RoutedClusterSnapshot>| {
        cluster.and_then(|cluster| cluster.region.as_deref().map(ToOwned::to_owned))
    };
    assert_eq!(
        region(server.pool_cluster(MODEL, POOL_A).await.as_ref()),
        Some("eu-1".to_owned()),
        "routable with its region from the start"
    );

    server.tokens.set_region("eu-2");
    server
        .wait_for_pool(MODEL, POOL_A, "the new registry region", |cluster| {
            region(cluster).as_deref() == Some("eu-2")
        })
        .await;
    server.tokens.set_region("");
    server
        .wait_for_pool(MODEL, POOL_A, "an empty region: unknown", |cluster| {
            cluster.is_some() && region(cluster).is_none()
        })
        .await;
    server.shutdown();
}

// D-SG-23 (SRD MDL-07, UC-3): an entry stops applying at its endsAt, with no read and no frame;
// the pool serves new conversations again.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_drain_ends_at_its_ends_at() {
    let server = Server::start().await;
    let (_relay, _proxies) = routable_pool(&server, POOL_A, &["p1"]).await;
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

// D-SG-23 (SRD MDL-07, DSC-11, UC-3), D-API-05 (SRD DSC-11): the drain frame goes to the relay's
// control stream: right after the ack of the hello that makes it a member (not draining here),
// then on every change of state, deadline or names, and a not-draining frame (never with a
// deadline) when the drain ends. A relay replica joining a draining pool gets the drain at once.
// Proxies need no drain frame: their tunnels carry none.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn drain_frames_go_to_the_relay() {
    let server = Server::start().await;
    let mut r1 = Relay::join(server.addr, POOL_A, "relay-a", 100).await;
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

    let mut r2 = Relay::join(server.addr, POOL_A, "relay-b", 100).await;
    assert_eq!(
        r2.next_drain().await,
        Drain::in_force(later, ["region", "upgrade"]),
        "a relay replica joining a draining pool"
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
        r1.report("p1", 100, vec![share(MODEL, 1, 1, 100.0)])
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
    let mut relay = Relay::connect(server.addr, POOL_A, "relay-a", 100)
        .await
        .unwrap();
    relay.generation = Some(1);
    assert_eq!(relay.hello(&[MODEL]).await.rejected_reason, None);
    let expected = Drain::in_force(deadline, ["c1"]);
    assert_eq!(relay.next_drain().await, expected, "on joining");

    assert_eq!(withdraw_at(&mut relay, Some(1)).await.rejected_reason, None);
    assert!(
        relay.no_drain_within(Duration::from_millis(100)).await,
        "not a member: no frame"
    );
    relay.generation = Some(2);
    assert_eq!(relay.hello(&[MODEL]).await.rejected_reason, None);
    assert_eq!(
        relay.next_drain().await,
        expected,
        "sent again after the new join"
    );
    server.shutdown();
}

// D-API-05 (SRD DSC-11), D-SG-23 (SRD DSC-11): a `drain` frame from a relay is a protocol
// violation, refused and counted under its own label; the stream goes on. So is a `stateUpdate`
// (protocols 2 and 3 only).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn inbound_drain_and_state_update_frames_are_refused() {
    let server = Server::start().await;
    let mut relay = Relay::join(server.addr, POOL_A, "relay-a", 100).await;
    let ack = relay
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
    relay.revision += 1;
    let ack = relay
        .send(ControlFrame::StateUpdate(StateUpdate {
            revision: relay.revision,
            models: vec![share(MODEL, 1, 1, 100.0)],
            observed_at_unix_ms: Some(now_unix_ms()),
        }))
        .await;
    assert!(
        ack.rejected_reason
            .as_deref()
            .is_some_and(|reason| reason.contains("poolState")),
        "{ack:?}"
    );
    assert_eq!(
        server.metric(
            "pool_control_frames_total",
            &[("frame", "state_update"), ("result", "rejected")]
        ),
        1.0
    );
    assert_eq!(
        relay
            .report("p1", 100, vec![share(MODEL, 1, 1, 100.0)])
            .await
            .rejected_reason,
        None
    );
    server.shutdown();
}

// D-SG-23 (SRD MDL-07, UC-3): a deadline at or before now ejects the pool at once: it loses its
// routes (continuing turns move to the next pool and pay one cache miss), while the other pool
// keeps serving; the relay is told with the past deadline.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_past_deadline_ejects_the_pool_at_once() {
    let server = Server::start().await;
    let (mut a, _a_proxies) = routable_pool(&server, POOL_A, &["a1"]).await;
    let (_b, _b_proxies) = routable_pool(&server, POOL_B, &["b1"]).await;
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

// D-SEC-05 (SRD PSA-08, PSA-09): a projected principal's cluster is always its own pool ID. The
// registry refuses any other, and the gRPC registration path forces it: pool A registering with
// pool B's ID as its cluster (same routing key) neither blocks B's announcement nor receives B's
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

    let (_b, _b_proxies) = routable_pool(&server, POOL_B, &["r1"]).await;
    let routed = backends(&server, MODEL).await;
    assert_eq!(routed.len(), 1, "{routed:?}");
    assert_eq!(routed[0].cluster_id, POOL_B);
    assert_eq!(routed[0].inference_server_id, "r1");
    stop.cancel();
    registration.await.unwrap();
    server.shutdown();
}

// D-SEC-03 (SRD PSA-06), D-SEC-05 (SRD PSA-10), D-SEC-06 (SRD PSA-12): a refresh never keeps
// rights or a mapping the identity lost. The relay's `publish` right is revoked and a refresh
// arrives before any revalidation tick: the member leaves; so does one whose refresh carries no
// `publishes_for` mapping any more. A refresh that authenticates with fewer rights (an
// authenticator without separate rights) revokes the credential too. The proxies' tunnels keep
// the pool, routable with unknown load once the departed relay's values age out.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn refresh_after_publish_is_revoked_ends_the_member() {
    let server = Server::start().await;
    *server.tokens.revalidation.lock() = None;
    let (mut relay, _proxies) = routable_pool(&server, POOL_A, &["p1"]).await;
    let pools = server.state.pools();

    server.tokens.set_relay_rights(&[]);
    let ack = relay
        .send(ControlFrame::TokenRefresh(TokenRefresh {
            token: format!("relay:{POOL_A}"),
        }))
        .await;
    assert!(
        ack.rejected_reason
            .as_deref()
            .is_some_and(|reason| reason.contains("missing_right")),
        "{ack:?}"
    );
    tokio::time::timeout(WAIT, relay.connection.closed())
        .await
        .expect("the revoked connection closes");
    wait_until("the relay member left", || {
        pools.member_count(POOL_A) == Some(0)
    })
    .await;
    assert!(pools.contains(POOL_A), "the proxy's tunnel holds the pool");
    server
        .wait_for(MODEL, "unknown load once the values age out", |cluster| {
            cluster.is_some_and(|cluster| cluster.stats.num_running_queries == 0)
        })
        .await;

    // The mapping went away: the refresh is no relay credential any more.
    server.tokens.set_relay_rights(&[PoolRight::Publish]);
    let mut relay = Relay::join(server.addr, POOL_A, "relay-b", 100).await;
    server.tokens.mapping_revoked.store(true, Ordering::SeqCst);
    let ack = relay
        .send(ControlFrame::TokenRefresh(TokenRefresh {
            token: format!("relay:{POOL_A}"),
        }))
        .await;
    assert!(ack.rejected_reason.is_some(), "{ack:?}");
    tokio::time::timeout(WAIT, relay.connection.closed())
        .await
        .expect("the revoked connection closes");
    server.tokens.mapping_revoked.store(false, Ordering::SeqCst);

    // Without purpose checks in the authenticator, the session's own checks revoke.
    let mut relay = Relay::join(server.addr, POOL_A, "relay-c", 100).await;
    server.tokens.ignore_purpose.store(true, Ordering::SeqCst);
    server.tokens.set_relay_rights(&[]);
    let ack = relay
        .send(ControlFrame::TokenRefresh(TokenRefresh {
            token: format!("relay:{POOL_A}"),
        }))
        .await;
    assert!(
        ack.rejected_reason
            .as_deref()
            .is_some_and(|reason| reason.contains("fewer rights")),
        "{ack:?}"
    );
    tokio::time::timeout(WAIT, relay.connection.closed())
        .await
        .expect("the revoked connection closes");
    server.shutdown();
}

// D-SG-08 (SRD DSC-07): two connections of one relay replica with the same incarnation (a
// reconnect of the same process): both hellos are accepted, the later one wins, and the older
// connection closes; concurrent hellos never refuse each other. The same holds for a proxy
// replica's serving tunnels.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn same_incarnation_reconnect_supersedes_in_arrival_order() {
    let server = Server::start().await;
    let (_relay, proxies) = routable_pool(&server, POOL_A, &["p1"]).await;
    let again = Proxy::connect(server.addr, POOL_A, "p1", 100)
        .await
        .unwrap();
    tokio::time::timeout(WAIT, proxies[0].connection.closed())
        .await
        .expect("the older serving tunnel closes");
    assert_eq!(server.state.pools().proxy_count(POOL_A), Some(1));
    let routed = backends(&server, MODEL).await;
    assert_eq!(routed.len(), 1);
    assert_eq!(request_through(&server, &routed[0]).await, "replica:p1");
    drop(again);

    for round in 0..30_u64 {
        let mut relays = Vec::new();
        for _ in 0..3 {
            relays.push(
                Relay::connect(server.addr, POOL_A, "relay-b", 200 + round)
                    .await
                    .unwrap(),
            );
        }
        let acks =
            futures::future::join_all(relays.iter_mut().map(|relay| relay.hello(&[MODEL]))).await;
        for ack in &acks {
            assert_eq!(ack.rejected_reason, None, "round {round}: {acks:?}");
        }
        assert_eq!(server.state.pools().member_count(POOL_A), Some(2));
        wait_until("all but one of the connections superseded", || {
            relays
                .iter()
                .filter(|relay| relay.connection.close_reason().is_none())
                .count()
                == 1
        })
        .await;
    }
    server.shutdown();
}

// D-PRL-09 (SRD PRL-04), D-PRL-03 (SRD PRL-03): a proxy entry replaces the relay's entry for
// that replica whole (a model it no longer lists is not offered on it); a later poolHello that
// no longer lists a model removes it at once.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn whole_entries_and_a_hello_that_drops_a_model() {
    let server = Server::start().await;
    let mut relay = Relay::connect(server.addr, POOL_A, "relay-a", 100)
        .await
        .unwrap();
    assert_eq!(relay.hello(&[MODEL, "n"]).await.rejected_reason, None);
    let _proxy = Proxy::connect(server.addr, POOL_A, "p1", 100)
        .await
        .unwrap();
    server.wait_attached(POOL_A, 1).await;
    relay
        .report(
            "p1",
            100,
            vec![share(MODEL, 2, 2, 100.0), share("n", 3, 3, 100.0)],
        )
        .await;
    server
        .wait_for("n", "second model routable", |cluster| {
            cluster.is_some_and(|cluster| cluster.stats.queue_size == 3)
        })
        .await;
    relay
        .report("p1", 100, vec![share(MODEL, 7, 7, 100.0)])
        .await;
    server
        .wait_for(MODEL, "the entry replaced", |cluster| {
            cluster.is_some_and(|cluster| cluster.stats.queue_size == 7)
        })
        .await;
    server
        .wait_for("n", "a model the whole entry no longer lists", |cluster| {
            cluster.is_none()
        })
        .await;
    assert!(
        server
            .state
            .has_registered_model_for_target(&RoutingTargetKey::new(None, "n")),
        "still announced: known, not routable"
    );

    relay
        .report(
            "p1",
            100,
            vec![share(MODEL, 2, 2, 100.0), share("n", 3, 3, 100.0)],
        )
        .await;
    server
        .wait_for("n", "listed again", |cluster| cluster.is_some())
        .await;
    assert_eq!(relay.hello(&[MODEL]).await.rejected_reason, None);
    server
        .wait_for("n", "a model the hello drops goes at once", |cluster| {
            cluster.is_none()
        })
        .await;
    assert!(backends(&server, "n").await.is_empty());
    assert!(server.cluster(MODEL).await.is_some());
    server.shutdown();
}

fn over_long_pool_state() -> Vec<u8> {
    let mut message = capnp::message::Builder::new_default();
    let root =
        message.init_root::<stargate_protocol::pool_link_capnp::control_frame::Builder<'_>>();
    let mut state = root.init_pool_state();
    state.set_revision(1_000);
    state.init_proxies(stargate_protocol::control::MAX_PROXY_STATES_PER_FRAME as u32 + 1);
    capnp::serialize::write_message_to_words(&message)
}

// D-API-05 (SRD PRL-03), D-SG-17 (SRD SEC-L2-08): an over-size frame or a `poolState` with an
// over-long list ends the control stream: the relay leaves and its connection closes; the
// proxies' tunnels keep the pool.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn undecodable_frames_end_the_control_stream() {
    let server = Server::start().await;
    let (_first, _proxies) = routable_pool(&server, POOL_A, &["p1"]).await;
    // A segment table that claims about 320 KiB, over the 256 KiB cap.
    let oversize = vec![0, 0, 0, 0, 0x40, 0x9c, 0, 0];
    for (replica_id, bytes) in [("relay-b", oversize), ("relay-c", over_long_pool_state())] {
        let mut relay = Relay::join(server.addr, POOL_A, replica_id, 100).await;
        assert_eq!(server.state.pools().member_count(POOL_A), Some(2));
        let (send, _) = relay.control.as_mut().unwrap();
        send.write_all(&bytes).await.unwrap();
        tokio::time::timeout(WAIT, relay.connection.closed())
            .await
            .expect("the stream ends and the connection closes");
        wait_until("the relay left", || {
            server.state.pools().member_count(POOL_A) == Some(1)
        })
        .await;
    }
    assert_eq!(
        server.metric(
            "pool_control_frames_total",
            &[("frame", "undecodable"), ("result", "error")]
        ),
        2.0
    );
    assert!(
        server.cluster(MODEL).await.is_some(),
        "the pool still serves"
    );
    server.shutdown();
}

// D-SG-09 (SRD DSC-12), D-PRL-07 (SRD DSC-12): Stargate never routes to a pool whose backend
// kind it does not know: the announcement is rejected, the pool is not in the view (its
// proxies' tunnels are not routed), and a later announcement with a known kind on the same
// stream is accepted.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_pool_with_an_unknown_backend_kind_is_never_routable() {
    let server = Server::start().await;
    let _proxy = Proxy::connect(server.addr, POOL_A, "p1", 100)
        .await
        .unwrap();
    let mut relay = Relay::connect(server.addr, POOL_A, "relay-a", 100)
        .await
        .expect("v2 handshake accepted");
    let mut hello = relay.hello_frame(&[MODEL]);
    hello.backend_kind = "triton".to_string();
    let ack = relay.send(ControlFrame::PoolHello(hello)).await;
    let reason = ack
        .rejected_reason
        .expect("an unknown backend kind is rejected");
    assert!(reason.contains("unknown backend kind"), "{reason}");
    // A state frame from a relay that never became a member is rejected too.
    let ack = relay
        .report("p1", 100, vec![share(MODEL, 1, 1, 100.0)])
        .await;
    assert!(
        ack.rejected_reason
            .as_deref()
            .is_some_and(|reason| reason.starts_with("not a member")),
        "{ack:?}"
    );
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(
        server.cluster(MODEL).await.is_none(),
        "the pool has no route"
    );
    assert_eq!(server.state.pools().proxy_count(POOL_A), None);

    let ack = relay.hello(&[MODEL]).await;
    assert_eq!(ack.rejected_reason, None, "a known kind is accepted");
    relay
        .report("p1", 100, vec![share(MODEL, 1, 1, 100.0)])
        .await;
    server
        .wait_for(MODEL, "routable with a known kind", |cluster| {
            cluster.is_some_and(|cluster| cluster.stats.queue_size == 1)
        })
        .await;
    server.shutdown();
}

// D-SG-17 (SRD SEC-L2-08), D-API-04 (SRD PXY-01, SVC-04): a handshake larger than the 64 KiB
// cap is refused from its segment table, before its body is read: the peer sends only the table,
// and the connection still ends at once (without the cap Stargate would wait for the missing
// bytes).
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

// D-SG-30 (SRD PSA-13, MDL-06): a pool in its lease still uses the control-stream path, so the
// registration stream is refused for it; a v1 tunnel never attaches to a proxy backend's
// registration.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn one_membership_path_holds_during_the_lease_and_for_tunnels() {
    let server = Server::start_with(PoolControlConfig {
        lease: Duration::from_secs(30),
        ..test_config()
    })
    .await;
    let (relay, proxies) = routable_pool(&server, POOL_A, &["r1"]).await;
    let (_endpoint, _connection, ack) = handshake(
        server.addr,
        &HandshakeRequest {
            inference_server_id: "r1".to_string(),
            auth_token: Some(format!("pool:{POOL_A}")),
            ..Default::default()
        },
    )
    .await;
    assert!(
        !ack.accepted,
        "a v1 tunnel cannot attach to a proxy backend"
    );
    assert!(ack.reason.contains("unauthorized"), "{}", ack.reason);

    relay.close();
    proxies[0].close();
    wait_until("lease running", || {
        server.state.pools().lease_expires_at(POOL_A).is_some()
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

// D-SG-08 (SRD DSC-07): relay replicas of one pool must use the routing key its members use.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_relay_with_another_routing_key_is_refused() {
    let server = Server::start().await;
    let mut first = Relay::connect_with(server.addr, &format!("relay:{POOL_A}#k1"), "r1", 1)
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
    let mut second = Relay::connect_with(server.addr, &format!("relay:{POOL_A}#k2"), "r2", 1)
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
    // A proxy bound to another routing key stays unattached.
    let _proxy = Proxy::connect_with(server.addr, &format!("pool:{POOL_A}#k2"), "p1", 1)
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(server.state.pools().proxy_count(POOL_A), Some(0));
    server.shutdown();
}

// D-SG-08 (SRD DSC-07): a lower incarnation stays refused after a withdraw, for a lease, for a
// relay replica and a proxy replica alike.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn stale_incarnation_stays_refused_after_withdraw() {
    let server = Server::start().await;
    let (mut relay, _proxies) = routable_pool(&server, POOL_A, &["p1"]).await;
    assert_eq!(withdraw_at(&mut relay, None).await.rejected_reason, None);
    for zombie in [
        Relay::connect(server.addr, POOL_A, "relay-a", 50)
            .await
            .err(),
        Proxy::connect(server.addr, POOL_A, "p1", 50).await.err(),
    ] {
        assert!(
            zombie
                .as_deref()
                .is_some_and(|reason| reason.contains("stale incarnation")),
            "{zombie:?}"
        );
    }
    server.shutdown();
}

// D-SG-08 (SRD DSC-07), D-PRL-09 (SRD PSA-10): relay and proxy replicas keep separate
// incarnation memory: a serve identity that sends its relay's replica ID with a huge incarnation
// cannot lock the relay out (replica IDs are self-declared).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_proxy_cannot_lock_its_relay_out() {
    let server = Server::start().await;
    let (_relay, _proxies) = routable_pool(&server, POOL_A, &["p1"]).await;
    let _squatter = Proxy::connect(server.addr, POOL_A, "relay-a", u64::MAX - 1)
        .await
        .expect("a proxy tunnel under any replica ID");
    server.wait_attached(POOL_A, 2).await;
    let mut restarted = Relay::connect(server.addr, POOL_A, "relay-a", 101)
        .await
        .expect("the relay's next process is not locked out");
    let ack = restarted.hello(&[MODEL]).await;
    assert_eq!(ack.rejected_reason, None);
    let stale = Relay::connect(server.addr, POOL_A, "relay-a", 100)
        .await
        .err();
    assert!(
        stale
            .as_deref()
            .is_some_and(|reason| reason.contains("stale incarnation")),
        "the relay's own memory still holds: {stale:?}"
    );
    server.shutdown();
}

// D-SG-08 (SRD DSC-07): two serving tunnels of the same replica and incarnation wait for the
// pool's announcement (a proxy reconnect before the old connection is seen to die); once the
// relay announces the pool, the later one serves and the older one closes, whichever woke first.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_later_of_two_waiting_tunnels_wins() {
    let server = Server::start().await;
    let older = Proxy::connect(server.addr, POOL_A, "p1", 100)
        .await
        .unwrap();
    let newer = Proxy::connect(server.addr, POOL_A, "p1", 100)
        .await
        .unwrap();
    wait_until("both tunnels open and waiting", || {
        server.state.pools().tunnels().count(POOL_A) == 2
    })
    .await;
    let _relay = Relay::join(server.addr, POOL_A, "relay-a", 100).await;
    server.wait_attached(POOL_A, 1).await;
    tokio::time::timeout(WAIT, older.connection.closed())
        .await
        .expect("the older tunnel closes");
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(
        newer.connection.close_reason().is_none(),
        "the live tunnel stays"
    );
    assert_eq!(server.state.pools().proxy_count(POOL_A), Some(1));
    server
        .wait_for(MODEL, "routed on the live tunnel", |cluster| {
            cluster.is_some()
        })
        .await;
    server.shutdown();
}

// D-API-05 (SRD PRL-01): a relay session that sends no accepted poolHello within the connect
// timeout is closed.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_session_without_a_hello_is_closed() {
    let server = Server::start().await;
    let mut relay = Relay::connect(server.addr, POOL_A, "relay-a", 1)
        .await
        .unwrap();
    let ack = relay.report("p1", 1, vec![share(MODEL, 1, 1, 100.0)]).await;
    assert!(ack.rejected_reason.is_some());
    let opened = Instant::now();
    tokio::time::timeout(WAIT, relay.connection.closed())
        .await
        .expect("closed without a hello");
    assert!(opened.elapsed() >= Duration::from_millis(500));
    server.shutdown();
}

// D-SG-07 (SRD SEL-04): regression for the freshness timer, now on the serving tunnel. A value
// goes stale while the proxy's session is busy handling a revalidation tick (the authenticator
// holds the tick across the stale instant). The session must still apply that transition when
// the tick ends: the reported load gives way to unknown load. Computing the next wake-up from
// "now" would skip a transition that passed during the tick.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_stale_transition_during_a_revalidation_tick_is_applied() {
    let server = Server::start().await;
    let (mut relay, _proxies) = routable_pool(&server, POOL_A, &["p1"]).await;
    relay
        .report("p1", 100, vec![share(MODEL, 2, 2, 100.0)])
        .await;
    server
        .wait_for(MODEL, "fresh report routable", |cluster| {
            cluster.is_some_and(|cluster| cluster.stats.queue_size == 2)
        })
        .await;
    let freshness = test_config().freshness;
    // The next tick (every 20 ms) starts well before the entry goes stale and ends after it.
    let stall = freshness + Duration::from_millis(200);
    *server.tokens.stall_next_proxy_revalidation.lock() = Some(stall);
    let stalled_at = Instant::now();
    server
        .wait_for(
            MODEL,
            "the stale entry gives way to unknown load",
            |cluster| cluster.is_some_and(|cluster| cluster.stats.queue_size == 0),
        )
        .await;
    assert!(
        stalled_at.elapsed() >= Duration::from_millis(400),
        "the transition was applied after the tick, not before it"
    );
    assert!(
        server.tokens.stall_next_proxy_revalidation.lock().is_none(),
        "the stalled tick ran"
    );
    server.shutdown();
}

async fn withdraw_at(relay: &mut Relay, generation: Option<u64>) -> Ack {
    relay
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

/// A relay replica of `pool_id` announcing declaration generation `generation`.
async fn join_at(
    server: &Server,
    pool_id: &str,
    replica_id: &str,
    incarnation: u64,
    generation: Option<u64>,
) -> Relay {
    let mut relay = Relay::connect(server.addr, pool_id, replica_id, incarnation)
        .await
        .expect("v2 handshake accepted");
    relay.generation = generation;
    let ack = relay.hello(&[MODEL]).await;
    assert_eq!(ack.rejected_reason, None, "{replica_id} joins");
    relay
}

// D-PRL-02 (SRD PRL-02, DSC-07), D-SG-08 (SRD DSC-07): the live-run scenario. In a pool with two
// relay replicas whose declaration (generation 7) is deleted, relay A withdraws; relay B has not
// seen the deletion and keeps announcing generation 7, on its stream and on a new connection.
// The tombstone refuses it every time, the pool never returns, and its proxy is never routed.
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
    let _proxy = Proxy::connect(server.addr, POOL_A, "p1", 100)
        .await
        .unwrap();
    server.wait_attached(POOL_A, 1).await;
    b.report("p1", 100, vec![share(MODEL, 1, 1, 100.0)]).await;
    server
        .wait_for(MODEL, "routable", |cluster| cluster.is_some())
        .await;

    assert_eq!(withdraw_at(&mut a, Some(7)).await.rejected_reason, None);
    assert_eq!(server.metric("pool_withdraw_tombstones", &[]), 1.0);
    let started = Instant::now();
    while started.elapsed() < Duration::from_millis(400) {
        // B re-announces as the relay does after "not a member".
        let ack = b.report("p1", 100, vec![share(MODEL, 1, 1, 100.0)]).await;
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
    let mut redialed = Relay::connect(server.addr, POOL_A, "b", 100).await.unwrap();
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
// registration stream stays fenced while the tombstone is held. The tombstone stays as a floor
// after the rejoin, so a sibling still at N is refused with the `pool withdrawn` prefix for the
// rest of the hold.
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
    let _proxy = Proxy::connect(server.addr, POOL_A, "p1", 100)
        .await
        .unwrap();
    server.wait_attached(POOL_A, 1).await;
    a.report("p1", 100, vec![share(MODEL, 2, 2, 100.0)]).await;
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
    let mut redialed = Relay::connect(server.addr, POOL_A, "b", 100).await.unwrap();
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

// D-SG-08 (SRD DSC-07, PRL-02), D-PRL-02 (SRD PRL-02, DSC-07): A and B are members at generation
// 7, and the declaration is replaced by 8. A reads 8 first and re-announces on its live stream;
// B then reads the deletion of 7 and withdraws it. Only B leaves: the pool stays with A, its
// proxy stays routed, the tombstone is still recorded at 7, and B stays fenced.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_stale_withdraw_keeps_members_announcing_a_newer_generation() {
    let server = Server::start_with(PoolControlConfig {
        lease: Duration::from_secs(3),
        ..test_config()
    })
    .await;
    let mut a = join_at(&server, POOL_A, "a", 100, Some(7)).await;
    let mut b = join_at(&server, POOL_A, "b", 100, Some(7)).await;
    let _proxy = Proxy::connect(server.addr, POOL_A, "p1", 100)
        .await
        .unwrap();
    server.wait_attached(POOL_A, 1).await;

    a.generation = Some(8);
    assert_eq!(a.hello(&[MODEL]).await.rejected_reason, None);
    assert_eq!(withdraw_at(&mut b, Some(7)).await.rejected_reason, None);

    let pools = server.state.pools();
    assert!(pools.contains(POOL_A), "the pool stays with A");
    assert_eq!(pools.member_count(POOL_A), Some(1));
    assert_eq!(
        pools.proxy_count(POOL_A),
        Some(1),
        "its proxy stays attached"
    );
    assert!(
        pools.is_tombstoned(POOL_A),
        "the tombstone is recorded at 7"
    );
    assert_eq!(server.metric("pool_withdraw_tombstones", &[]), 1.0);
    assert_eq!(server.metric("pool_members", &[("pool_id", POOL_A)]), 1.0);
    assert_eq!(
        a.report("p1", 100, vec![share(MODEL, 2, 2, 100.0)])
            .await
            .rejected_reason,
        None,
        "A is still a member"
    );
    server
        .wait_for(MODEL, "routed by A's report", |cluster| {
            cluster.is_some_and(|cluster| cluster.stats.queue_size == 2)
        })
        .await;

    let ack = b.report("p1", 100, vec![share(MODEL, 1, 1, 100.0)]).await;
    assert!(ack.rejected_reason.is_some(), "B is no longer a member");
    refused_with(&b.hello(&[MODEL]).await, "pool withdrawn at generation 7");
    server.shutdown();
}

// D-PRL-02 (SRD PRL-02, DSC-07), D-SEC-05 (SRD PSA-10): a withdraw from a relay session that is
// not a member still fences this Stargate replica: it records the tombstone and removes the
// leased pool. The pool is the session principal's (the frame names none), so other pools are
// untouched, and only a relay identity may send it: a proxy identity's control stream is refused
// and fences nothing.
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

    // A relay that redialed after its declaration was deleted sends no hello, only withdraw.
    let mut redialed = Relay::connect(server.addr, POOL_A, "b", 200).await.unwrap();
    assert_eq!(
        withdraw_at(&mut redialed, Some(3)).await.rejected_reason,
        None
    );
    assert!(!pools.contains(POOL_A), "the leased pool leaves the view");
    assert!(pools.is_tombstoned(POOL_A));
    assert_eq!(server.metric("pool_withdraw_tombstones", &[]), 1.0);
    let mut sibling = Relay::connect(server.addr, POOL_A, "c", 300).await.unwrap();
    sibling.generation = Some(3);
    refused_with(
        &sibling.hello(&[MODEL]).await,
        "pool withdrawn at generation 3",
    );
    assert_eq!(pools.member_count(POOL_B), Some(1), "pool B is untouched");
    assert!(!pools.is_tombstoned(POOL_B));

    // A proxy identity's control stream is refused: its withdraw fences nothing.
    let mut from_proxy = Relay::connect_with(server.addr, &format!("pool:{POOL_C}"), "s", 1)
        .await
        .expect("serving is authorized");
    let ack = withdraw_at(&mut from_proxy, Some(9)).await;
    assert!(
        ack.rejected_reason
            .as_deref()
            .is_some_and(|reason| reason.starts_with(NOT_AUTHORIZED)),
        "{ack:?}"
    );
    assert!(!pools.is_tombstoned(POOL_C));
    assert_eq!(server.metric("pool_withdraw_tombstones", &[]), 1.0);
    server.shutdown();
}

// D-PRL-02 (SRD PRL-02): a pool cycling between a recreated declaration and a withdraw keeps one
// tombstone expiry task: each withdraw aborts the replaced tombstone's task, so the number of
// server tasks does not grow with the cycles, and the gauge stays at one.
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

// D-PRL-02 (SRD PRL-02, DSC-07): a declaration without a generation falls back to the relay
// replica's incarnation: a process that started before the withdrawal is refused, a newer one
// admitted.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn without_generations_processes_started_before_the_withdrawal_are_refused() {
    let server = Server::start().await;
    let now = now_unix_ms();
    let started = |unix_ms: u64| stargate_protocol::protocol::incarnation_from_parts(unix_ms, 1);
    let mut a = join_at(&server, POOL_A, "a", started(now - 60_000), None).await;
    assert_eq!(withdraw_at(&mut a, None).await.rejected_reason, None);

    let mut older = Relay::connect(server.addr, POOL_A, "b", started(now - 30_000))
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

    let mut newer = Relay::connect(server.addr, POOL_A, "c", started(now_unix_ms() + 1_000))
        .await
        .unwrap();
    assert_eq!(newer.hello(&[MODEL]).await.rejected_reason, None);
    let _proxy = Proxy::connect(server.addr, POOL_A, "p1", 100)
        .await
        .unwrap();
    server.wait_attached(POOL_A, 1).await;
    newer
        .report("p1", 100, vec![share(MODEL, 1, 1, 100.0)])
        .await;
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

// ---------------------------------------------------------------------------
// Make-before-break rotation of a proxy's serving tunnels (D-SEC-03)

/// Serves Stargate's request streams with `200` and the body `tunnel:<label>`. A request to
/// `/hold` first sends `started;` and finishes only once `release` is cancelled: a long stream.
fn serve_labelled(connection: Connection, label: &'static str, release: CancellationToken) {
    tokio::spawn(async move {
        while let Ok((send, recv)) = connection.accept_bi().await {
            let release = release.clone();
            tokio::spawn(async move {
                let mut recv = RecvStream::new(recv);
                let Ok(request) = recv.recv_header().await else {
                    return;
                };
                let mut send = SendStream::new(send);
                let mut headers = HeaderMap::new();
                headers.insert("x-status", HeaderValue::from_static("200"));
                let _ = send.send_header(headers).await;
                if request
                    .get("x-path")
                    .is_some_and(|path| path.as_bytes() == b"/hold")
                {
                    let _ = send.send_body(Bytes::from_static(b"started;")).await;
                    release.cancelled().await;
                }
                let _ = send.send_body(Bytes::from(format!("tunnel:{label}"))).await;
                let _ = send.finish();
            });
        }
    });
}

/// A proxy replica's serving tunnel with `token`, answering as [`serve_labelled`].
async fn labelled_proxy(
    addr: SocketAddr,
    token: &str,
    replica_id: &str,
    incarnation: u64,
    label: &'static str,
    release: &CancellationToken,
) -> Result<Proxy, String> {
    let (endpoint, connection, ack) =
        handshake(addr, &v2_request(token, replica_id, incarnation)).await;
    if !ack.accepted {
        return Err(ack.reason);
    }
    serve_labelled(connection.clone(), label, release.clone());
    Ok(Proxy {
        _endpoint: endpoint,
        connection,
        ack,
    })
}

/// The replica's only routed backend.
async fn only_backend(server: &Server) -> crate::routing_state::RoutedInferenceServerSnapshot {
    let routed = backends(server, MODEL).await;
    assert_eq!(routed.len(), 1, "one backend per replica: {routed:?}");
    routed.into_iter().next().unwrap()
}

/// Opens a `/hold` stream through `backend` and waits for its first bytes; returns its body.
async fn hold_through(
    server: &Server,
    backend: &crate::routing_state::RoutedInferenceServerSnapshot,
) -> crate::tunnel::StreamingBody {
    let mut headers = HeaderMap::new();
    headers.insert("x-request-id", HeaderValue::from_static("req-hold"));
    headers.insert("x-model", HeaderValue::from_static(MODEL));
    headers.insert("x-input-tokens", HeaderValue::from_static("1"));
    let response = server
        .proxy
        .proxy_request_streaming(
            &backend.registration,
            Method::POST,
            "/hold",
            headers,
            Body::empty(),
        )
        .await
        .expect("a held request through the pool tunnel");
    let mut body = response.body_stream;
    let first = tokio::time::timeout(WAIT, body.recv_body())
        .await
        .expect("the held stream starts")
        .expect("the held stream reads")
        .expect("a first chunk");
    assert_eq!(&first[..], b"started;");
    body
}

/// The rest of a held stream, or the error that ended it.
async fn rest_of(mut body: crate::tunnel::StreamingBody) -> Result<String, String> {
    let mut bytes = Vec::new();
    loop {
        match tokio::time::timeout(WAIT, body.recv_body()).await {
            Err(_) => return Err("the held stream neither ended nor failed".to_string()),
            Ok(Err(error)) => return Err(error.to_string()),
            Ok(Ok(None)) => return Ok(String::from_utf8(bytes).unwrap()),
            Ok(Ok(Some(chunk))) => bytes.extend_from_slice(&chunk),
        }
    }
}

fn assert_code_zero_close(error: &quinn::ConnectionError) {
    match error {
        quinn::ConnectionError::ApplicationClosed(close) => {
            assert_eq!(close.error_code, quinn::VarInt::from_u32(0), "{close:?}");
        }
        other => panic!("expected an application close, got {other:?}"),
    }
}

/// A pool announced by `relay-a` with proxy replica `p1` (incarnation 100) attached on a
/// labelled tunnel `old`, reported and routable.
async fn rotating_pool(
    server: &Server,
    token: &str,
    release: &CancellationToken,
) -> (Relay, Proxy) {
    let mut relay = Relay::join(server.addr, POOL_A, "relay-a", 100).await;
    let old = labelled_proxy(server.addr, token, "p1", 100, "old", release)
        .await
        .expect("serving tunnel accepted");
    server.wait_attached(POOL_A, 1).await;
    relay
        .report("p1", 100, vec![share(MODEL, 1, 1, 100.0)])
        .await;
    server
        .wait_for_pool(MODEL, POOL_A, "p1 routable", |cluster| {
            cluster.is_some_and(|cluster| cluster.active_backend_count == 1)
        })
        .await;
    (relay, old)
}

// D-SEC-03 (SRD PSA-02, PSA-06), D-SG-08 (SRD DSC-07): a second serving tunnel of the same
// replica ID and incarnation (a rotated token) is accepted, never refused as a duplicate. The
// older tunnel drains: a long stream on it finishes, the replica stays routable with one backend
// whose new requests go to the new tunnel, and the older tunnel closes with code 0 (not GoAway)
// once its last stream ended.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_rotated_tunnel_drains_while_the_new_one_serves() {
    let server = Server::start().await;
    let release = CancellationToken::new();
    let (_relay, old) = rotating_pool(&server, &format!("pool:{POOL_A}"), &release).await;
    let held = hold_through(&server, &only_backend(&server).await).await;

    let new = labelled_proxy(
        server.addr,
        &format!("pool:{POOL_A}"),
        "p1",
        100,
        "new",
        &release,
    )
    .await
    .expect("the rotated tunnel is accepted, not a duplicate");
    wait_until("the older tunnel draining", || {
        server.state.pools().draining_count(POOL_A) == 1
    })
    .await;
    assert_eq!(server.state.pools().proxy_count(POOL_A), Some(1));
    assert_eq!(server.state.pools().tunnels().count(POOL_A), 2);
    // No gap: the replica stayed routable, and its new requests use the new tunnel.
    let backend = only_backend(&server).await;
    for _ in 0..3 {
        assert_eq!(request_through(&server, &backend).await, "tunnel:new");
    }
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(
        old.connection.close_reason().is_none(),
        "the older tunnel stays open while its stream runs"
    );

    release.cancel();
    assert_eq!(rest_of(held).await.unwrap(), "tunnel:old");
    let error = tokio::time::timeout(WAIT, old.connection.closed())
        .await
        .expect("the older tunnel closes after its last stream");
    assert_code_zero_close(&error);
    wait_until("the drain forgotten", || {
        server.state.pools().draining_count(POOL_A) == 0
    })
    .await;
    assert!(
        new.connection.close_reason().is_none(),
        "the new tunnel serves on"
    );
    assert_eq!(
        request_through(&server, &only_backend(&server).await).await,
        "tunnel:new"
    );
    server.shutdown();
}

// D-SEC-03 (SRD PSA-06): at most two serving tunnels per replica ID and incarnation: a third
// ends the drain of the oldest (it closes within one lease although its stream still runs), the
// second becomes the draining one (idle, it closes at once), and the third serves.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_third_tunnel_ends_the_oldest_drain() {
    let server = Server::start().await;
    let release = CancellationToken::new();
    let token = format!("pool:{POOL_A}");
    let (_relay, first) = rotating_pool(&server, &token, &release).await;
    let held = hold_through(&server, &only_backend(&server).await).await;
    let second = labelled_proxy(server.addr, &token, "p1", 100, "second", &release)
        .await
        .unwrap();
    wait_until("the first tunnel draining", || {
        server.state.pools().draining_count(POOL_A) == 1
    })
    .await;
    let third = labelled_proxy(server.addr, &token, "p1", 100, "third", &release)
        .await
        .unwrap();
    let started = Instant::now();
    let error = tokio::time::timeout(WAIT, first.connection.closed())
        .await
        .expect("the oldest tunnel closes although its stream runs");
    assert_code_zero_close(&error);
    assert!(
        started.elapsed() < test_config().lease + Duration::from_millis(500),
        "within one lease"
    );
    assert!(rest_of(held).await.is_err(), "its stream was cut");
    tokio::time::timeout(WAIT, second.connection.closed())
        .await
        .expect("the idle second tunnel drained and closed");
    assert!(third.connection.close_reason().is_none());
    assert_eq!(
        request_through(&server, &only_backend(&server).await).await,
        "tunnel:third"
    );
    server.shutdown();
}

// D-SEC-03 (SRD PSA-06): a draining tunnel closes at its token's expiry plus the maximum drain
// time at the latest, although its stream still runs; the newer tunnel, whose token is valid,
// serves on.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_rotated_tunnel_closes_at_the_maximum_drain_past_its_expiry() {
    let max_drain = Duration::from_millis(300);
    let server = Server::start_with(PoolControlConfig {
        rotation_max_drain: max_drain,
        ..test_config()
    })
    .await;
    let release = CancellationToken::new();
    let (_relay, old) = rotating_pool(&server, &format!("pool:{POOL_A}@60"), &release).await;
    let held = hold_through(&server, &only_backend(&server).await).await;
    let new = labelled_proxy(
        server.addr,
        &format!("pool:{POOL_A}@7200"),
        "p1",
        100,
        "new",
        &release,
    )
    .await
    .unwrap();
    wait_until("the older tunnel draining", || {
        server.state.pools().draining_count(POOL_A) == 1
    })
    .await;
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert!(
        old.connection.close_reason().is_none(),
        "before its token expires the stream may run on"
    );

    server.tokens.advance(Duration::from_secs(120));
    let expired_at = Instant::now();
    let error = tokio::time::timeout(WAIT, old.connection.closed())
        .await
        .expect("the draining tunnel closes at the maximum drain time past its expiry");
    assert_code_zero_close(&error);
    let waited = expired_at.elapsed();
    assert!(
        waited >= max_drain,
        "not before the maximum drain: {waited:?}"
    );
    assert!(
        rest_of(held).await.is_err(),
        "the stream that outlived it was cut"
    );
    assert!(new.connection.close_reason().is_none());
    assert_eq!(
        request_through(&server, &only_backend(&server).await).await,
        "tunnel:new"
    );
    server.shutdown();
}

// D-SEC-03 (SRD PSA-06), D-SEC-06 (SRD PSA-12): when the identity or issuer leaves trust, every
// serving tunnel of it closes at once (within the revalidation interval, far below 30 s), the
// draining one too, and the streams on them end with an error; routes go.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn revoked_tunnels_close_at_once_and_their_streams_fail() {
    let server = Server::start().await;
    let release = CancellationToken::new();
    let token = format!("pool:{POOL_A}");
    let (_relay, old) = rotating_pool(&server, &token, &release).await;
    let held_old = hold_through(&server, &only_backend(&server).await).await;
    let new = labelled_proxy(server.addr, &token, "p1", 100, "new", &release)
        .await
        .unwrap();
    wait_until("the older tunnel draining", || {
        server.state.pools().draining_count(POOL_A) == 1
    })
    .await;
    let held_new = hold_through(&server, &only_backend(&server).await).await;

    server.tokens.revoked.store(true, Ordering::SeqCst);
    let revoked_at = Instant::now();
    for (name, proxy) in [("draining", &old), ("current", &new)] {
        let error = tokio::time::timeout(WAIT, proxy.connection.closed())
            .await
            .unwrap_or_else(|_| panic!("the {name} tunnel closes at once"));
        assert_code_zero_close(&error);
    }
    assert!(
        revoked_at.elapsed() < Duration::from_secs(2),
        "closed within the revalidation interval, not after a drain"
    );
    assert!(rest_of(held_old).await.is_err());
    assert!(rest_of(held_new).await.is_err());
    server
        .wait_for(MODEL, "no route on revoked tunnels", |cluster| {
            cluster.is_none()
        })
        .await;
    server.shutdown();
}

// D-SEC-03 (SRD PSA-06), D-SG-08 (SRD DSC-07): a newer process (higher incarnation) still
// supersedes, and ends a drain of the older process's tunnels; a lower incarnation stays refused.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_newer_process_ends_the_drain_and_a_lower_incarnation_is_refused() {
    let server = Server::start().await;
    let release = CancellationToken::new();
    let token = format!("pool:{POOL_A}");
    let (_relay, old) = rotating_pool(&server, &token, &release).await;
    let held = hold_through(&server, &only_backend(&server).await).await;
    let rotated = labelled_proxy(server.addr, &token, "p1", 100, "rotated", &release)
        .await
        .unwrap();
    wait_until("the older tunnel draining", || {
        server.state.pools().draining_count(POOL_A) == 1
    })
    .await;
    let restarted = labelled_proxy(server.addr, &token, "p1", 101, "restarted", &release)
        .await
        .unwrap();
    tokio::time::timeout(WAIT, old.connection.closed())
        .await
        .expect("the older process's draining tunnel closes");
    tokio::time::timeout(WAIT, rotated.connection.closed())
        .await
        .expect("the older process's current tunnel is superseded");
    assert!(rest_of(held).await.is_err());
    assert_eq!(server.state.pools().draining_count(POOL_A), 0);
    assert!(restarted.connection.close_reason().is_none());
    let refused = labelled_proxy(server.addr, &token, "p1", 100, "stale", &release).await;
    assert!(
        refused.is_err_and(|reason| reason.contains("incarnation")),
        "a lower incarnation is refused"
    );
    server.shutdown();
}

// D-SEC-03 (SRD PSA-06), D-SEC-06 (SRD PSA-12): narrowed rights while a tunnel drains do not cut
// it: the current tunnel (idle) closes, the draining one keeps its running stream until it ends,
// then closes with code 0; no route is left.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn narrowed_rights_while_draining_keep_the_running_stream() {
    let server = Server::start().await;
    let release = CancellationToken::new();
    let token = format!("pool:{POOL_A}");
    let (_relay, old) = rotating_pool(&server, &token, &release).await;
    let held = hold_through(&server, &only_backend(&server).await).await;
    let new = labelled_proxy(server.addr, &token, "p1", 100, "new", &release)
        .await
        .unwrap();
    wait_until("the older tunnel draining", || {
        server.state.pools().draining_count(POOL_A) == 1
    })
    .await;

    server.tokens.set_rights(&[]);
    tokio::time::timeout(WAIT, new.connection.closed())
        .await
        .expect("the idle current tunnel closes once its rights narrowed");
    server
        .wait_for(MODEL, "no route with narrowed rights", |cluster| {
            cluster.is_none()
        })
        .await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(
        old.connection.close_reason().is_none(),
        "the draining tunnel keeps its running stream"
    );
    release.cancel();
    assert_eq!(rest_of(held).await.unwrap(), "tunnel:old");
    let error = tokio::time::timeout(WAIT, old.connection.closed())
        .await
        .expect("the draining tunnel closes after its last stream");
    assert_code_zero_close(&error);
    server.shutdown();
}

// D-SEC-03 (SRD PSA-06): the handover fallback. When the older tunnel's registration cannot take
// the newer connection (here it was retired), the newer tunnel ends it and registers anew; the
// replica is routed through the newer tunnel and the older one drains and closes.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_registration_that_cannot_be_handed_over_is_replaced() {
    let server = Server::start().await;
    let release = CancellationToken::new();
    let token = format!("pool:{POOL_A}");
    let (_relay, old) = rotating_pool(&server, &token, &release).await;
    let registration = only_backend(&server).await.registration;
    assert!(registration.tunnel_connections().retire());

    let new = labelled_proxy(server.addr, &token, "p1", 100, "new", &release)
        .await
        .unwrap();
    server
        .wait_for_pool(
            MODEL,
            POOL_A,
            "routed through a new registration",
            |cluster| cluster.is_some_and(|cluster| cluster.active_backend_count == 1),
        )
        .await;
    let backend = only_backend(&server).await;
    assert!(
        !Arc::ptr_eq(&backend.registration, &registration),
        "a new registration"
    );
    assert_eq!(request_through(&server, &backend).await, "tunnel:new");
    tokio::time::timeout(WAIT, old.connection.closed())
        .await
        .expect("the idle older tunnel closes");
    assert!(new.connection.close_reason().is_none());
    server.shutdown();
}

// D-SEC-03 (SRD PSA-06): the newer tunnel ends first. Its registration ends with it, so the
// replica has no route while the older tunnel drains unrouted with its stream. A later tunnel of
// the same incarnation attaches anew (it is not a rotation of a live tunnel, so the drain goes
// on) and serves; the older tunnel closes after its stream.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_newer_tunnel_ending_first_leaves_the_drain_and_a_later_tunnel_serves() {
    let server = Server::start().await;
    let release = CancellationToken::new();
    let token = format!("pool:{POOL_A}");
    let (_relay, old) = rotating_pool(&server, &token, &release).await;
    let held = hold_through(&server, &only_backend(&server).await).await;
    let newer = labelled_proxy(server.addr, &token, "p1", 100, "newer", &release)
        .await
        .unwrap();
    wait_until("the older tunnel draining", || {
        server.state.pools().draining_count(POOL_A) == 1
    })
    .await;

    newer.close();
    server
        .wait_for(MODEL, "no route once the newer tunnel ended", |cluster| {
            cluster.is_none()
        })
        .await;
    assert_eq!(server.state.pools().draining_count(POOL_A), 1);
    assert!(old.connection.close_reason().is_none());

    let later = labelled_proxy(server.addr, &token, "p1", 100, "later", &release)
        .await
        .unwrap();
    server
        .wait_for_pool(MODEL, POOL_A, "the later tunnel routed", |cluster| {
            cluster.is_some_and(|cluster| cluster.active_backend_count == 1)
        })
        .await;
    assert_eq!(
        request_through(&server, &only_backend(&server).await).await,
        "tunnel:later"
    );
    assert_eq!(
        server.state.pools().draining_count(POOL_A),
        1,
        "still draining"
    );
    assert!(old.connection.close_reason().is_none());

    release.cancel();
    assert_eq!(rest_of(held).await.unwrap(), "tunnel:old");
    tokio::time::timeout(WAIT, old.connection.closed())
        .await
        .expect("the older tunnel closes after its last stream");
    wait_until("the drain forgotten", || {
        server.state.pools().draining_count(POOL_A) == 0
    })
    .await;
    assert!(later.connection.close_reason().is_none());
    server.shutdown();
}

// D-SEC-03 (SRD PSA-06), D-SEC-05 (SRD PSA-09, PSA-10): a tunnel of another pool with the same
// replica ID and incarnation is not a rotation: proxies are kept per authenticated pool, so both
// tunnels serve their own pool and nothing drains.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_same_replica_id_in_another_pool_is_not_a_rotation() {
    let server = Server::start().await;
    let release = CancellationToken::new();
    let (_relay_a, in_a) = rotating_pool(&server, &format!("pool:{POOL_A}"), &release).await;
    let mut relay_b = Relay::join(server.addr, POOL_B, "relay-b", 100).await;
    let in_b = labelled_proxy(
        server.addr,
        &format!("pool:{POOL_B}"),
        "p1",
        100,
        "b",
        &release,
    )
    .await
    .unwrap();
    server.wait_attached(POOL_B, 1).await;
    relay_b
        .report("p1", 100, vec![share(MODEL, 1, 1, 100.0)])
        .await;
    server
        .wait_for_pool(MODEL, POOL_B, "pool B routable", |cluster| {
            cluster.is_some_and(|cluster| cluster.active_backend_count == 1)
        })
        .await;
    tokio::time::sleep(Duration::from_millis(200)).await;
    for pool in [POOL_A, POOL_B] {
        assert_eq!(server.state.pools().proxy_count(pool), Some(1), "{pool}");
        assert_eq!(server.state.pools().draining_count(pool), 0, "{pool}");
    }
    assert!(in_a.connection.close_reason().is_none());
    assert!(in_b.connection.close_reason().is_none());
    let mut bodies = Vec::new();
    for backend in backends(&server, MODEL).await {
        bodies.push(request_through(&server, &backend).await);
    }
    bodies.sort();
    assert_eq!(bodies, ["tunnel:b", "tunnel:old"]);
    server.shutdown();
}
