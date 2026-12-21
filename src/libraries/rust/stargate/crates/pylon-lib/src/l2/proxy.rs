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

//! The running pool proxy: pool-link's tunnel client (no control stream since tunnel protocol 4)
//! with Pylon's forwarding as the handler, the accounting feed the pool relay reads (pool-link's
//! `feed::FeedServer`), and the replica's lifecycle (readiness, declaration changes and
//! deletion, SIGTERM drain). See the parent module for the SDD items.

use std::collections::{BTreeMap, HashMap};
use std::future::Future;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use dynamo_pool_link::client::{
    BackoffConfig, ConnectedStargates, ReplicaStatus, ReplicaTarget, TunnelClient,
    TunnelClientConfig, TunnelError, TunnelHandler,
};
use dynamo_pool_link::control::{
    DeclarationFileError, PoolDeclaration, ReadDeclaration, read_declaration,
};
use dynamo_pool_link::discovery::{
    Discovery, DiscoveryConfig, DiscoveryError, DiscoveryStatus, ReplicaKey, TunnelSet, TunnelState,
};
use dynamo_pool_link::feed::{
    FeedError, FeedServer, FeedServerConfig, FeedTokenValidator, RELAY_PUBLISH_GRACE,
};
use dynamo_pool_link::names::BackendKind;
use parking_lot::Mutex;
use stargate_runtime::{OwnedTask, TASK_SHUTDOWN_TIMEOUT};
use tokio::sync::watch;
use tokio::task::{JoinError, JoinSet};
use tokio::time::Instant;
use tokio_util::sync::{CancellationToken, DropGuard};
use tracing::{info, warn};

use crate::drain::{DrainRecorder, DrainSummary};
use crate::quic_http_tunnel::{PylonTunnelHandler, TunnelForwardingConfig};
use crate::runtime_state::PylonRuntimeState;
use crate::stats::StartupReadiness;

use super::load::{DeclaredModels, RuntimeLoadSource};
use super::metrics::PoolPathMetrics;

/// How often the declaration file is read for changes (1 s).
pub const DEFAULT_DECLARATION_POLL_INTERVAL: Duration = Duration::from_secs(1);
/// Longest a SIGTERM waits for every relay connection to take the draining report (2 s, Pylon's
/// former accept window). pool-link's `FeedServer::await_reported`.
pub const DEFAULT_DRAINING_REPORT_TIMEOUT: Duration = Duration::from_secs(2);
/// Consecutive reads that must find the declaration file missing before it counts as deleted.
/// Two, so a file replaced by a non-atomic writer is not taken for a deletion.
const MISSING_READS_BEFORE_WITHDRAW: u32 = 2;

/// The backend kind a Pylon pool declares: one OpenAI-compatible HTTP engine. A declaration
/// file may omit it; any other kind is refused.
pub const PYLON_BACKEND_KIND: BackendKind = BackendKind::OpenAiHttp;

// D-PRL-02 (SRD PRL-02, DSC-07), D-PXY-15 (SRD PXY-07, PRL-07), D-DEP-01 (SRD PRC-03): Pylon
// follows the file (presence and declared models) with the one reader both pool proxies and
// both relays use, pool-link's.
/// Reads the pool declaration file at `path` for this replica with pool-link's shared reader
/// (`control::read_declaration`, also the Dynamo frontend's and both relays'): at most the
/// control-frame cap (256 KiB), strictly UTF-8, parsed for [`PYLON_BACKEND_KIND`] (unknown fields
/// refused, unknown feature names dropped and returned) and checked to fit one `poolHello`.
/// Startup and the watcher both use it, so the watcher never takes what startup would refuse.
/// Blocking.
pub fn read_pool_declaration(
    path: &Path,
    replica_id: &str,
) -> Result<ReadDeclaration, DeclarationFileError> {
    read_declaration(path, PYLON_BACKEND_KIND, replica_id)
}

/// Reads the declaration file at startup ([`read_pool_declaration`]) and logs the feature names
/// this build does not know. An invalid file fails startup.
pub fn load_pool_declaration(
    path: &Path,
    replica_id: &str,
) -> Result<PoolDeclaration, DeclarationFileError> {
    let read = read_pool_declaration(path, replica_id)?;
    warn_unknown_features(path, &read.unknown_features);
    Ok(read.declaration)
}

/// Logs declared feature names this build does not know.
fn warn_unknown_features(path: &Path, unknown: &[String]) {
    if !unknown.is_empty() {
        warn!(
            path = %path.display(),
            unknown = ?unknown,
            "L2 pool declaration names features this build does not know; the pool relay does \
             not announce them"
        );
    }
}

/// The declared model names, in declaration order.
fn model_names(declaration: &PoolDeclaration) -> Vec<String> {
    declaration
        .models
        .iter()
        .map(|model| model.name.clone())
        .collect()
}

// D-DSC-02 (SRD DSC-02), D-DSC-03 (SRD PRL-05, RES-07): where the replicas to dial come from.
/// The Stargate replicas the pool proxy dials.
#[derive(Debug, Clone)]
pub enum StargateReplicas {
    /// A fixed list (`--l2-seed`): for tests, local development and environments without
    /// WatchStargates v2. Each replica is dialed until shutdown; a tunnel task that fails is
    /// started again by Pylon's supervisor with a backoff.
    Static(Vec<ReplicaTarget>),
    /// The environment's replica list, followed from its one seed with pool-link's
    /// WatchStargates v2 follower (`--l2-discovery-seed`). pool-link's `TunnelSet` keeps one
    /// tunnel per listed replica that is not draining, dials new ones, drains removed ones and
    /// keeps everything through a list outage (D-DSC-04). A `None` token is filled in with the
    /// tunnel client's.
    Discovery(Box<DiscoveryConfig>),
}

/// Why the pool proxy could not start.
#[derive(Debug, thiserror::Error)]
pub enum PoolProxyError {
    /// The tunnel client refused its configuration or a replica target.
    #[error("invalid L2 tunnel configuration: {0}")]
    Tunnel(#[from] TunnelError),
    /// No Stargate replica to dial.
    #[error("no Stargate replica to dial: set --l2-seed or --l2-discovery-seed")]
    NoReplicas,
    /// The discovery follower refused its configuration.
    #[error("invalid L2 discovery configuration: {0}")]
    Discovery(#[from] DiscoveryError),
    /// The accounting feed refused its configuration, or its port could not be bound.
    #[error("L2 accounting feed: {0}")]
    Feed(#[from] FeedError),
}

// D-PXY-15 (SRD PXY-07, PRL-07, PRL-10): the feed port and who may read it.
/// The accounting feed the pool relay reads.
pub struct PoolFeed {
    /// The feed port's configuration: listen address, certificate, the relay's service account,
    /// timings. Its `replica_id` and `incarnation` are replaced by the tunnel client's, so the
    /// relay's per-proxy entry joins with this replica's tunnels at Stargate.
    pub config: FeedServerConfig,
    /// Who the relay's token belongs to: the Kubernetes TokenReview API in production
    /// ([`super::TokenReviewValidator`]), pool-link's `feed::StaticTokenValidator` in tests and
    /// local development.
    pub validator: Arc<dyn FeedTokenValidator>,
}

impl std::fmt::Debug for PoolFeed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PoolFeed")
            .field("config", &self.config)
            .finish_non_exhaustive()
    }
}

// D-PXY-01 (SRD PXY-01, RES-07), D-PXY-15 (SRD PXY-07): everything the projected-token path
// needs: the client, the declaration and its file, the replicas to dial, the feed, the timings.
/// Configuration of the projected-token pool path.
#[derive(Debug)]
pub struct PoolProxyConfig {
    /// The tunnel client: replica ID, incarnation, pool token, TLS trust, QUIC transport,
    /// timeouts and reconnect backoff (pool-link's defaults). [`Self::new`] sets its drain
    /// timeout to [`Self::shutdown_drain_timeout`].
    pub client: TunnelClientConfig,
    /// Base URL of the engine Pylon forwards to.
    pub upstream_http_base_url: String,
    /// The declaration file, watched for changes and deletion.
    pub declaration_path: PathBuf,
    /// The declaration read at startup ([`super::load_pool_declaration`]). `None` when the file
    /// did not exist at startup: Pylon dials nothing and stays unready until a valid declaration
    /// appears (D-PRL-02, D-PXY-05).
    pub declaration: Option<PoolDeclaration>,
    /// The Stargate replicas to dial.
    pub replicas: StargateReplicas,
    /// The accounting feed; `None` runs none (the relay then cannot read this replica, so
    /// Stargate sees no load for it and the pool totals stay absent).
    pub feed: Option<PoolFeed>,
    /// How often the declaration file is read.
    pub declaration_poll_interval: Duration,
    /// The SIGTERM budget, counted from the signal: the draining report, the in-flight drain and
    /// the tunnels' close all fit in it (Pylon's `--pylon-shutdown-drain-timeout-ms`).
    pub shutdown_drain_timeout: Duration,
    /// Longest the shutdown waits for every relay connection to take the draining report
    /// ([`DEFAULT_DRAINING_REPORT_TIMEOUT`]); the tunnels serve meanwhile.
    pub drain_report_timeout: Duration,
    /// How long the shutdown then waits for the relays to publish the report to Stargate
    /// (pool-link's `feed::RELAY_PUBLISH_GRACE`, 1 s), when a relay is connected; the tunnels
    /// serve meanwhile.
    pub relay_publish_grace: Duration,
}

impl PoolProxyConfig {
    /// A configuration with the default timings and no feed; `client.drain_timeout` becomes
    /// `shutdown_drain_timeout`.
    pub fn new(
        mut client: TunnelClientConfig,
        upstream_http_base_url: impl Into<String>,
        declaration_path: impl Into<PathBuf>,
        declaration: impl Into<Option<PoolDeclaration>>,
        replicas: StargateReplicas,
        shutdown_drain_timeout: Duration,
    ) -> Self {
        client.drain_timeout = shutdown_drain_timeout;
        Self {
            client,
            upstream_http_base_url: upstream_http_base_url.into(),
            declaration_path: declaration_path.into(),
            declaration: declaration.into(),
            replicas,
            feed: None,
            declaration_poll_interval: DEFAULT_DECLARATION_POLL_INTERVAL,
            shutdown_drain_timeout,
            drain_report_timeout: DEFAULT_DRAINING_REPORT_TIMEOUT,
            relay_publish_grace: RELAY_PUBLISH_GRACE,
        }
    }
}

type ReplicaStatuses = Arc<Mutex<HashMap<ReplicaTarget, watch::Receiver<ReplicaStatus>>>>;

// D-PXY-01 (SRD PXY-01), D-DSC-03 (SRD PRL-05): the tunnels, observable.
/// Who owns the replica tunnels, as readiness, metrics and the handle read them. Cheap to clone;
/// clones share the state.
#[derive(Clone)]
pub(crate) enum ProxyLinks {
    /// Pylon's supervisor, over a static list; its tasks' statuses.
    Supervisor(ReplicaStatuses),
    /// pool-link's discovery follower and the tunnel set it drives.
    Discovery {
        discovery: Discovery,
        tunnel_set: TunnelSet<PylonTunnelHandler>,
    },
}

impl ProxyLinks {
    /// Every tunnel and what it does, keyed by the Stargate replica it goes to: its listed ID
    /// with discovery, its TLS server name with a static list.
    pub(crate) fn tunnels(&self) -> Vec<(String, TunnelState)> {
        match self {
            Self::Supervisor(statuses) => statuses
                .lock()
                .iter()
                .map(|(target, status)| {
                    (
                        target.server_name.clone(),
                        TunnelState::Running(status.borrow().clone()),
                    )
                })
                .collect(),
            Self::Discovery { tunnel_set, .. } => tunnel_set
                .status()
                .into_iter()
                .map(|(key, state)| (key.id, state))
                .collect(),
        }
    }

    // D-PXY-05 (SRD PXY-08): a tunnel Stargate accepted is how a proxy knows it is reachable.
    /// Whether any tunnel is connected now (Stargate accepted its handshake).
    fn any_connected(&self) -> bool {
        self.tunnels()
            .iter()
            .any(|(_, state)| matches!(state, TunnelState::Running(ReplicaStatus::Connected(_))))
    }
}

// D-PXY-05 (SRD PXY-08, MDL-02): readiness gates a rollout on the first connected tunnel, then
// follows Pylon's own state.
/// `GET /ready` on the pool path.
///
/// Until one of this replica's tunnels is first connected (Stargate accepted its handshake), it
/// is not ready, so a rollout waits for each new replica to reach Stargate. From then on
/// readiness follows Pylon's own state only: the engine serves a model, the replica has a
/// declaration and shutdown has not begun. Losing every Stargate replica, or the replica list,
/// after that changes nothing, so a Stargate or discovery outage never takes a pool's replicas
/// out of their Services. A deleted declaration makes the replica unready (Pylon is an L2-only
/// transport: it closes its tunnels and serves nothing); when the declaration comes back, the
/// first-connection rule applies again.
#[derive(Debug)]
pub(crate) struct PoolReadiness {
    links: ProxyLinks,
    connected: ConnectedStargates,
    runtime_state: PylonRuntimeState,
    readiness: StartupReadiness,
    /// The lock also orders a refresh against the close, so a late refresh cannot turn
    /// readiness back on.
    state: Mutex<ReadinessState>,
}

impl std::fmt::Debug for ProxyLinks {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_list().entries(self.tunnels()).finish()
    }
}

#[derive(Debug, Default)]
struct ReadinessState {
    /// Set once by shutdown; readiness stays false from then on.
    shut_down: bool,
    /// Whether the replica has a declaration (and so dials Stargate).
    declared: bool,
    /// Set once a tunnel of this replica was first connected, since startup or since the
    /// declaration came back.
    joined: bool,
}

impl ReadinessState {
    /// Takes in whether a tunnel is connected now (`connected`) and whether Pylon's own state
    /// allows serving (`own_ready`); returns the readiness.
    fn update(&mut self, connected: bool, own_ready: bool) -> bool {
        self.joined |= connected;
        !self.shut_down && self.declared && own_ready && self.joined
    }

    /// A new run of the tunnels (startup with a declaration, or the declaration back after a
    /// deletion): the first-connection rule applies again.
    fn begin_run(&mut self) {
        self.declared = true;
        self.joined = false;
    }
}

impl PoolReadiness {
    /// Readiness for a replica that has a declaration at start (`declared`) or not.
    fn new(
        links: ProxyLinks,
        connected: ConnectedStargates,
        runtime_state: PylonRuntimeState,
        readiness: StartupReadiness,
        declared: bool,
    ) -> Self {
        Self {
            links,
            connected,
            runtime_state,
            readiness,
            state: Mutex::new(ReadinessState {
                declared,
                ..ReadinessState::default()
            }),
        }
    }

    fn refresh(&self) {
        let connected = !self.connected.ids().is_empty() || self.links.any_connected();
        let engine_serves = self.runtime_state.serves_any_model();
        let mut state = self.state.lock();
        let joined_before = state.joined;
        let was_ready = self.readiness.is_ready();
        let ready = state.update(connected, engine_serves);
        if state.joined && !joined_before {
            info!("first L2 tunnel connected; readiness now follows Pylon's own state (D-PXY-05)");
        }
        if ready != was_ready && !state.shut_down && state.declared {
            info!(
                ready,
                connected, engine_serves, "L2 pool proxy readiness changed"
            );
        }
        self.readiness.set_ready(ready);
    }

    /// Shutdown: readiness stays false.
    fn close(&self) {
        let mut state = self.state.lock();
        state.shut_down = true;
        self.readiness.set_ready(false);
    }

    /// The declaration was deleted: not ready until it comes back and a tunnel connects again.
    fn undeclare(&self) {
        let mut state = self.state.lock();
        state.declared = false;
        self.readiness.set_ready(false);
    }

    /// A run of the tunnels begins: ready once a tunnel of it connects.
    fn begin_run(&self) {
        self.state.lock().begin_run();
        self.refresh();
    }

    pub(crate) fn joined(&self) -> bool {
        self.state.lock().joined
    }

    pub(crate) fn declared(&self) -> bool {
        self.state.lock().declared
    }
}

/// The running projected-token pool path. Dropping it aborts every task; call
/// [`Self::shutdown`] for the graceful drain.
pub struct PoolProxyHandle {
    readiness: Arc<PoolReadiness>,
    runs: Arc<TunnelRuns>,
    links: ProxyLinks,
    declared: DeclaredModels,
    feed: Option<(FeedServer, SocketAddr)>,
    /// Ends the feed port when dropped: once the tunnels drained, or with the handle.
    feed_shutdown: DropGuard,
    drain: Arc<DrainRecorder>,
    shutdown_drain_timeout: Duration,
    drain_report_timeout: Duration,
    relay_publish_grace: Duration,
    root: OwnedTask,
}

impl std::fmt::Debug for PoolProxyHandle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PoolProxyHandle")
            .field("ready", &self.is_ready())
            .field("models", &self.declared.names())
            .field("feed", &self.feed_addr())
            .finish_non_exhaustive()
    }
}

// D-PXY-01 (SRD PXY-01, RES-07), D-PXY-02 (SRD PXY-02, PXY-03), D-PXY-15 (SRD PXY-07, PRL-07):
// pool-link's client around Pylon's handler, and the feed port.
/// Starts the projected-token pool path: dials every Stargate replica in `config.replicas` over
/// raw QUIC with handshake v2 (tunnel protocol 4: no control stream; the tunnels carry requests
/// only), serves request streams with Pylon's forwarding (`forwarding`, whose runtime state is
/// also the feed's load source), and binds the accounting feed port (`config.feed`) that the
/// pool relay reads. `readiness` backs `GET /ready`: it waits for the first connected tunnel,
/// then follows Pylon's own state (D-PXY-05, [`PoolProxyHandle::is_ready`]).
///
/// With [`StargateReplicas::Static`] each listed replica is dialed until shutdown by Pylon's
/// supervisor. With [`StargateReplicas::Discovery`] pool-link's follower watches the
/// environment's replica list (WatchStargates v2, presenting the pool token) and its `TunnelSet`
/// owns the tunnels: one per listed replica that is not draining. Without a declaration nothing
/// is dialed until one appears in `config.declaration_path`.
///
/// Fails, starting nothing, when the client configuration, a static replica target, the
/// discovery configuration or the feed configuration is invalid, or the feed port cannot be
/// bound. Must be called inside a Tokio runtime.
pub fn start_pool_proxy(
    config: PoolProxyConfig,
    forwarding: TunnelForwardingConfig,
    readiness: StartupReadiness,
) -> Result<PoolProxyHandle, PoolProxyError> {
    let PoolProxyConfig {
        client: client_config,
        upstream_http_base_url,
        declaration_path,
        declaration,
        mut replicas,
        feed,
        declaration_poll_interval,
        shutdown_drain_timeout,
        drain_report_timeout,
        relay_publish_grace,
    } = config;
    match &mut replicas {
        StargateReplicas::Static(targets) => {
            if targets.is_empty() {
                return Err(PoolProxyError::NoReplicas);
            }
            for target in targets.iter() {
                target.validate()?;
            }
        }
        // D-SEC-03 (SRD PSA-02, PSA-06): the list is read with the pool's own token.
        StargateReplicas::Discovery(discovery) => {
            if discovery.token.is_none() {
                discovery.token = client_config.token.clone();
            }
            discovery.validate()?;
        }
    }
    let runtime_state = forwarding.runtime_state.clone();
    let drain = Arc::new(DrainRecorder::new(
        runtime_state.drain_counters(),
        shutdown_drain_timeout,
    ));
    let declared_at_start = declaration.is_some();
    let declared = DeclaredModels::new(declaration.iter().flat_map(model_names));
    let replica_id = client_config.replica_id.clone();
    let incarnation = client_config.incarnation;
    let backoff = client_config.backoff.clone();
    let handler = PylonTunnelHandler::new(&replica_id, upstream_http_base_url, forwarding);
    // D-PXY-01 (SRD PXY-01): since tunnel protocol 4 the proxy opens no control stream: no
    // control hook. Connected Stargate replicas are tracked for readiness.
    let connected = ConnectedStargates::new();
    let client =
        TunnelClient::new(client_config, handler)?.with_connected_stargates(connected.clone());

    // D-PXY-15 (SRD PXY-07, PRL-07, PRL-10): the feed port, bound now so a port in use fails the
    // start, reporting under the tunnel client's replica ID and incarnation.
    let feed_shutdown = CancellationToken::new();
    let feed = match feed {
        Some(PoolFeed {
            mut config,
            validator,
        }) => {
            config.replica_id = replica_id.clone();
            config.incarnation = incarnation;
            let load = Arc::new(RuntimeLoadSource::new(
                runtime_state.clone(),
                declared.clone(),
            ));
            let server = FeedServer::new(config, validator, load)?;
            let bound = server.bind()?;
            let addr = bound.local_addr();
            info!(%addr, "L2 accounting feed listening for the pool relay");
            tokio::spawn(bound.serve(feed_shutdown.clone()));
            Some((server, addr))
        }
        None => {
            warn!(
                "no L2 accounting feed (--l2-feed-*): the pool relay cannot read this replica, so \
                 Stargate sees no load for it and the pool totals stay absent"
            );
            None
        }
    };

    let (links, tunnel_tasks) = match replicas {
        StargateReplicas::Static(targets) => {
            info!(
                replica_id = %replica_id,
                incarnation,
                replicas = ?targets,
                declaration = %declaration_path.display(),
                "starting the L2 pool proxy (projected-token path, static seeds)"
            );
            let statuses = ReplicaStatuses::default();
            (
                ProxyLinks::Supervisor(statuses.clone()),
                TunnelTasks::Supervisor {
                    client,
                    backoff,
                    targets,
                    statuses,
                },
            )
        }
        StargateReplicas::Discovery(config) => {
            info!(
                replica_id = %replica_id,
                incarnation,
                seed = %config.seed,
                trust = ?config.trust,
                declaration = %declaration_path.display(),
                "starting the L2 pool proxy (projected-token path, WatchStargates v2 discovery)"
            );
            let discovery = Discovery::new(*config)?;
            let tunnel_set = TunnelSet::new(client, discovery.subscribe());
            (
                ProxyLinks::Discovery {
                    discovery: discovery.clone(),
                    tunnel_set: tunnel_set.clone(),
                },
                TunnelTasks::Discovery(discovery, tunnel_set),
            )
        }
    };

    let readiness = Arc::new(PoolReadiness::new(
        links.clone(),
        connected.clone(),
        runtime_state.clone(),
        readiness,
        declared_at_start,
    ));
    // D-DEP-12 (SRD MDL-16, OBS-11): the pool path's series, read at scrape time.
    if let Some(metrics) = runtime_state.metrics() {
        let collector = PoolPathMetrics::new(
            links.clone(),
            readiness.clone(),
            feed.as_ref().map(|(server, _)| server.clone()),
        );
        if let Err(error) = collector.and_then(|collector| collector.register(&metrics.registry()))
        {
            warn!(%error, "L2 pool path metrics not registered");
        }
    }
    readiness.refresh();
    let runs = Arc::new(TunnelRuns::new());
    let (declared_tx, declared_rx) = watch::channel(declared_at_start);
    let feed_server = feed.as_ref().map(|(server, _)| server.clone());

    let root = OwnedTask::spawn("L2 pool proxy", {
        let readiness = readiness.clone();
        let runs = runs.clone();
        let declared = declared.clone();
        move |stop| async move {
            tokio::join!(
                run_tunnels(
                    tunnel_tasks,
                    runs.clone(),
                    declared_rx,
                    readiness.clone(),
                    stop.clone()
                ),
                forward_load_changes(runtime_state, feed_server.clone(), stop.clone()),
                follow_readiness(readiness.clone(), connected, stop.clone()),
                watch_declaration(
                    DeclarationWatch {
                        path: declaration_path,
                        replica_id,
                        poll_interval: declaration_poll_interval,
                        declared,
                        declared_tx,
                        feed: feed_server,
                    },
                    readiness,
                    runs,
                    stop,
                ),
            );
        }
    });

    Ok(PoolProxyHandle {
        readiness,
        runs,
        links,
        declared,
        feed,
        feed_shutdown: feed_shutdown.drop_guard(),
        drain,
        shutdown_drain_timeout,
        drain_report_timeout,
        relay_publish_grace,
        root,
    })
}

impl PoolProxyHandle {
    /// Whether `GET /ready` currently answers 200 (D-PXY-05): before the first connected tunnel
    /// never; from then on while the engine serves a model, the replica has a declaration and
    /// it is not shutting down.
    pub fn is_ready(&self) -> bool {
        self.readiness.readiness.is_ready()
    }

    /// Whether a tunnel of this replica has been connected since startup (or since the
    /// declaration came back), so that readiness follows Pylon's own state (D-PXY-05).
    pub fn has_connected(&self) -> bool {
        self.readiness.joined()
    }

    /// Whether Pylon has a pool declaration and dials Stargate: false before the file appears
    /// and after it is deleted (D-PRL-02).
    pub fn is_declared(&self) -> bool {
        self.readiness.declared()
    }

    /// The model names the pool declaration names now (the feed reports these only).
    pub fn declared_models(&self) -> Vec<String> {
        self.declared.names()
    }

    /// The accounting feed port, when one runs: its counters and its draining switch.
    pub fn feed(&self) -> Option<&FeedServer> {
        self.feed.as_ref().map(|(server, _)| server)
    }

    /// The address the feed port is bound to (useful with port 0).
    pub fn feed_addr(&self) -> Option<SocketAddr> {
        self.feed.as_ref().map(|(_, addr)| *addr)
    }

    /// The status of the tunnel to each Stargate replica being dialed. With discovery, the
    /// replicas whose tunnel runs, at the address and name the list gives.
    pub fn replica_statuses(&self) -> Vec<(ReplicaTarget, ReplicaStatus)> {
        match &self.links {
            ProxyLinks::Supervisor(statuses) => statuses
                .lock()
                .iter()
                .map(|(target, status)| (target.clone(), status.borrow().clone()))
                .collect(),
            ProxyLinks::Discovery {
                discovery,
                tunnel_set,
            } => {
                let list = discovery.list();
                tunnel_set
                    .status()
                    .into_iter()
                    .filter_map(|(key, state)| {
                        let TunnelState::Running(status) = state else {
                            return None;
                        };
                        let target = list.get(&key)?.target()?;
                        Some((target, status))
                    })
                    .collect()
            }
        }
    }

    /// With discovery, the follower's status: whether the seed's list is live, unavailable or
    /// refused. `None` for static seeds.
    pub fn discovery_status(&self) -> Option<DiscoveryStatus> {
        match &self.links {
            ProxyLinks::Discovery { discovery, .. } => Some(discovery.status()),
            ProxyLinks::Supervisor(_) => None,
        }
    }

    /// With discovery, what the tunnel set does about each listed replica (running, stopping,
    /// gone away, restarting after an abnormal end, not dialed). `None` for static seeds.
    pub fn tunnel_states(&self) -> Option<BTreeMap<ReplicaKey, TunnelState>> {
        match &self.links {
            ProxyLinks::Discovery { tunnel_set, .. } => Some(tunnel_set.status()),
            ProxyLinks::Supervisor(_) => None,
        }
    }

    /// Completes only if the pool proxy's task ends on its own (a panic): a critical failure.
    /// A deleted declaration does not end it: the replica keeps watching its declaration, and
    /// dials again when it comes back.
    pub async fn wait_for_exit(&mut self) -> Result<(), JoinError> {
        self.root.wait_for_exit().await
    }

    // D-PXY-06 (SRD PXY-09, MDL-09), D-PXY-15 (SRD PXY-07, PRL-10): a replica's own shutdown,
    // pool-link's proxy sequence.
    /// The replica's graceful shutdown (SIGTERM), bounded by the shutdown drain timeout counted
    /// from this call:
    ///
    /// 1. readiness turns false and the drain summary starts (Pylon's `DrainCounters`);
    /// 2. the feed reports every model `draining` (`FeedServer::set_draining`), and this waits
    ///    until every relay connection wrote that report (`FeedServer::await_reported`, at most
    ///    the drain report timeout, 2 s), then, when a relay is connected, for the relays to
    ///    publish it to Stargate (`feed::RELAY_PUBLISH_GRACE`, 1 s). The tunnels serve normally
    ///    meanwhile: Stargate sends new requests here until it reads the report. Never a
    ///    withdraw: the pool's other replicas keep serving, and a proxy announces nothing;
    /// 3. the tunnels drain: new streams get pool-link's retryable `draining` refusal (Stargate
    ///    retries them on a sibling replica, D-SG-04), in-flight requests finish, the
    ///    connections close after the close linger (1 s);
    /// 4. what is still running at the deadline is cut off; then the feed port closes.
    ///
    /// Returns what the drain did, for Pylon's drain log line.
    pub async fn shutdown(self) -> Option<DrainSummary> {
        let started = Instant::now();
        let deadline = started + self.shutdown_drain_timeout;
        self.drain.start();
        self.readiness.close();
        if let Some((feed, _)) = &self.feed {
            report_draining(
                feed,
                self.drain_report_timeout,
                self.relay_publish_grace,
                deadline,
            )
            .await;
        }
        self.runs.end_all();
        if tokio::time::timeout_at(deadline, self.runs.wait_stopped())
            .await
            .is_err()
        {
            warn!(
                drain_timeout_ms = self.shutdown_drain_timeout.as_millis(),
                "L2 tunnels did not drain before the shutdown drain timeout; cutting them off"
            );
        }
        // Summarize before the tasks stop: stopping drops the requests still running.
        let summary = self.drain.summary();
        // The feed serves until the tunnels drained, so the relays keep reading the draining
        // report meanwhile.
        drop(self.feed_shutdown);
        self.root.shutdown(TASK_SHUTDOWN_TIMEOUT).await;
        summary
    }
}

// D-PXY-06 (SRD PXY-09, MDL-09), D-PXY-15 (SRD PXY-07, PRL-10): pool-link's proxy shutdown
// sequence, before the tunnels drain.
/// Reports every model draining on the feed, waits until every relay connection wrote that
/// report (at most `report_timeout`), then, when a relay is connected, `grace` for the relays
/// to publish it to Stargate; never past `deadline`. Logs a report not written in time.
async fn report_draining(
    feed: &FeedServer,
    report_timeout: Duration,
    grace: Duration,
    deadline: Instant,
) {
    feed.set_draining(true);
    let report_timeout = report_timeout.min(deadline.saturating_duration_since(Instant::now()));
    if !feed.await_reported(report_timeout).await {
        warn!(
            timeout_ms = report_timeout.as_millis(),
            "not every pool relay connection took the draining report in time; draining anyway"
        );
    }
    if feed.stats().open_connections > 0 {
        let grace = grace.min(deadline.saturating_duration_since(Instant::now()));
        tokio::time::sleep(grace).await;
    }
}

/// The future that runs one replica's tunnel until its shutdown token is cancelled.
type TunnelRun = Pin<Box<dyn Future<Output = ()> + Send + 'static>>;

// D-PXY-01 (SRD PXY-01, RES-07): what the supervisor starts for each listed Stargate replica:
// pool-link's client in production, a fake in tests.
/// Starts the long-running tunnel to one Stargate replica.
pub(crate) trait ReplicaRunner: Send + Sync + 'static {
    /// The tunnel's status and the future that runs it, reconnecting, until `shutdown` is
    /// cancelled. Fails for a malformed target.
    fn start(
        &self,
        target: &ReplicaTarget,
        shutdown: CancellationToken,
    ) -> Result<(watch::Receiver<ReplicaStatus>, TunnelRun), TunnelError>;
}

impl<H: TunnelHandler> ReplicaRunner for TunnelClient<H> {
    fn start(
        &self,
        target: &ReplicaTarget,
        shutdown: CancellationToken,
    ) -> Result<(watch::Receiver<ReplicaStatus>, TunnelRun), TunnelError> {
        let (tunnel, status) = self.replica(target.clone())?;
        // The supervisor only needs to know that the run ended. A tunnel built without
        // `stop_after_go_away` ends only on shutdown: after a goAway it redials the same address
        // on its own, which is what a fixed seed wants (the replica comes back there).
        Ok((
            status,
            Box::pin(async move {
                let _ = tunnel.run(shutdown).await;
            }),
        ))
    }
}

// D-PXY-01 (SRD PXY-01, RES-07): with fixed seeds, one long-running tunnel per seed, each
// reconnecting with pool-link's jittered backoff; a tunnel task that panics is started again
// with a backoff of its own. With discovery, pool-link's `TunnelSet` does this instead.
/// Keeps one tunnel task per fixed Stargate replica (`--l2-seed`).
pub(crate) struct ReplicaSupervisor<R> {
    runner: R,
    /// The client's reconnect backoff bounds, reused to space the restarts of a panicked task.
    backoff: BackoffConfig,
    tunnels: CancellationToken,
    statuses: ReplicaStatuses,
    /// Per replica, the token that drains its tunnel.
    running: HashMap<ReplicaTarget, CancellationToken>,
    tasks: JoinSet<()>,
    /// The replica each task runs, and when the task was started.
    task_targets: HashMap<tokio::task::Id, (ReplicaTarget, Instant)>,
    /// Consecutive abnormal ends per replica, for the restart backoff.
    failures: HashMap<ReplicaTarget, u32>,
}

impl<R: ReplicaRunner> ReplicaSupervisor<R> {
    pub(crate) fn new(
        runner: R,
        backoff: BackoffConfig,
        tunnels: CancellationToken,
        statuses: ReplicaStatuses,
    ) -> Self {
        Self {
            runner,
            backoff,
            tunnels,
            statuses,
            running: HashMap::new(),
            tasks: JoinSet::new(),
            task_targets: HashMap::new(),
            failures: HashMap::new(),
        }
    }

    /// Starts a tunnel for every replica that has none.
    fn start_all(&mut self, targets: &[ReplicaTarget]) {
        for target in targets {
            if !self.running.contains_key(target) {
                self.start(target, Duration::ZERO);
            }
        }
    }

    /// Starts `target`'s tunnel after `delay`. The delay ends early, and the tunnel never starts,
    /// when its token is cancelled.
    fn start(&mut self, target: &ReplicaTarget, delay: Duration) {
        let token = self.tunnels.child_token();
        let (status, run) = match self.runner.start(target, token.clone()) {
            Ok(started) => started,
            Err(error) => {
                warn!(
                    server_name = %target.server_name,
                    dial_addr = %target.dial_addr,
                    %error,
                    "skipping a Stargate replica with an invalid target"
                );
                return;
            }
        };
        self.statuses.lock().insert(target.clone(), status);
        let shutdown = token.clone();
        let handle = self.tasks.spawn(async move {
            if !delay.is_zero() {
                tokio::select! {
                    () = shutdown.cancelled() => return,
                    () = tokio::time::sleep(delay) => {}
                }
            }
            run.await;
        });
        self.task_targets
            .insert(handle.id(), (target.clone(), Instant::now()));
        self.running.insert(target.clone(), token);
    }

    /// A tunnel task ended. A task ends normally only after its token was cancelled; any other
    /// end (a panic, or a return it should not make) restarts the replica's tunnel after a
    /// backoff that doubles from the client's initial delay up to its maximum, and starts over
    /// once a task lived the client's reset time.
    fn on_task_end(&mut self, ended: Result<(tokio::task::Id, ()), JoinError>) {
        let (id, panicked) = match &ended {
            Ok((id, ())) => (*id, false),
            Err(error) => (error.id(), error.is_panic()),
        };
        let Some((target, started_at)) = self.task_targets.remove(&id) else {
            return;
        };
        let expected = self
            .running
            .get(&target)
            .is_none_or(CancellationToken::is_cancelled);
        if expected || self.tunnels.is_cancelled() {
            if panicked {
                warn!(
                    server_name = %target.server_name,
                    "L2 replica tunnel task panicked while draining"
                );
            }
            return;
        }
        if started_at.elapsed() >= self.backoff.reset_after {
            self.failures.remove(&target);
        }
        let failures = self.failures.entry(target.clone()).or_default();
        *failures = failures.saturating_add(1);
        let delay = restart_delay(&self.backoff, *failures);
        warn!(
            server_name = %target.server_name,
            dial_addr = %target.dial_addr,
            panicked,
            consecutive_failures = *failures,
            retry_in_ms = delay.as_millis(),
            "L2 replica tunnel task ended abnormally; redialing after a backoff"
        );
        self.start(&target, delay);
    }
}

/// The delay before restarting a tunnel task after `failures` consecutive abnormal ends:
/// `initial * 2^(failures - 1)`, at most `max`.
fn restart_delay(backoff: &BackoffConfig, failures: u32) -> Duration {
    let doubling = 2u32.saturating_pow(failures.saturating_sub(1));
    backoff
        .initial
        .checked_mul(doubling)
        .unwrap_or(backoff.max)
        .min(backoff.max)
}

/// What runs the replica tunnels: Pylon's supervisor over a static list, or pool-link's
/// discovery follower and tunnel set. Each run of the tunnels starts them from these.
enum TunnelTasks {
    Supervisor {
        client: TunnelClient<PylonTunnelHandler>,
        backoff: BackoffConfig,
        targets: Vec<ReplicaTarget>,
        statuses: ReplicaStatuses,
    },
    Discovery(Discovery, TunnelSet<PylonTunnelHandler>),
}

// D-PRL-02 (SRD PRL-02, DSC-07): a deleted declaration ends the tunnels' run, its return starts
// another.
/// The runs of the replica tunnels: one from startup (or from the first declaration) until the
/// declaration is deleted or the replica shuts down, and a new one each time the declaration
/// comes back.
#[derive(Debug)]
struct TunnelRuns {
    state: Mutex<RunsState>,
    /// True while no run's tunnels are up: before the first run, and once a run's tunnels all
    /// ended.
    stopped: watch::Sender<bool>,
}

/// What [`TunnelRuns::begin_if`] did.
#[derive(Debug)]
enum RunStart {
    /// A run started; the token ends it.
    Started(CancellationToken),
    /// Shutdown began: no run starts again.
    Ended,
    /// No declaration: no run started.
    Undeclared,
}

#[derive(Debug)]
struct RunsState {
    /// Cancels the current run: its tunnels drain.
    current: CancellationToken,
    /// Shutdown began: no run starts again.
    ended: bool,
}

impl TunnelRuns {
    fn new() -> Self {
        Self {
            state: Mutex::new(RunsState {
                current: CancellationToken::new(),
                ended: false,
            }),
            stopped: watch::Sender::new(true),
        }
    }

    // D-PRL-02 (SRD PRL-02, DSC-07), D-PXY-05 (SRD PXY-08): a run's start and a deletion are
    // ordered, so readiness never says "declared" for a run a deletion already ended.
    /// Starts a run if shutdown has not begun and `declared()`, then calls `on_start` (the
    /// readiness gate's new run), both under the lock a deletion's [`Self::end_current_with`]
    /// takes: a deletion either comes first (no run starts) or ends the new run after
    /// `on_start`, and its own update wins.
    fn begin_if(&self, declared: impl FnOnce() -> bool, on_start: impl FnOnce()) -> RunStart {
        let mut state = self.state.lock();
        if state.ended {
            return RunStart::Ended;
        }
        if !declared() {
            return RunStart::Undeclared;
        }
        state.current = CancellationToken::new();
        self.stopped.send_replace(false);
        on_start();
        RunStart::Started(state.current.clone())
    }

    /// Whether no run's tunnels are up.
    #[cfg(test)]
    fn is_stopped(&self) -> bool {
        *self.stopped.borrow()
    }

    /// The current run's tunnels ended.
    fn run_stopped(&self) {
        self.stopped.send_replace(true);
    }

    /// The declaration was deleted: calls `on_end` (readiness off, the runner told), then the
    /// current run's tunnels drain, both under the lock [`Self::begin_if`] takes.
    fn end_current_with(&self, on_end: impl FnOnce()) {
        let state = self.state.lock();
        on_end();
        state.current.cancel();
    }

    /// Shutdown: the current run's tunnels drain and no run starts again.
    fn end_all(&self) {
        let mut state = self.state.lock();
        state.ended = true;
        state.current.cancel();
    }

    /// Waits until no run's tunnels are up.
    async fn wait_stopped(&self) {
        let mut stopped = self.stopped.subscribe();
        let _ = stopped.wait_for(|stopped| *stopped).await;
    }
}

// D-PXY-01 (SRD PXY-01, RES-07), D-PRL-02 (SRD PRL-02, DSC-07): the tunnels run while the pool
// is declared.
/// Runs the replica tunnels: a run while the pool is declared, until the declaration is deleted
/// or shutdown begins, waiting for every tunnel to drain; then another run once the declaration
/// is back. Each run starts the readiness gate over (D-PXY-05), after the previous run's tunnels
/// all ended, so a dying tunnel never opens it. Returns once `stop` is cancelled. With
/// discovery, the follower runs only while the tunnels do: an undeclared replica presents its
/// pool token to the seed no more.
async fn run_tunnels(
    tasks: TunnelTasks,
    runs: Arc<TunnelRuns>,
    mut declared: watch::Receiver<bool>,
    readiness: Arc<PoolReadiness>,
    stop: CancellationToken,
) {
    let mut first = true;
    loop {
        let run = match runs.begin_if(|| *declared.borrow_and_update(), || readiness.begin_run()) {
            RunStart::Started(run) => run,
            RunStart::Ended => break,
            RunStart::Undeclared => {
                tokio::select! {
                    () = stop.cancelled() => return,
                    changed = declared.changed() => {
                        if changed.is_err() {
                            stop.cancelled().await;
                            return;
                        }
                        continue;
                    }
                }
            }
        };
        if !first {
            info!("L2 pool declaration present; dialing the Stargate replicas again");
        }
        first = false;
        match &tasks {
            TunnelTasks::Supervisor {
                client,
                backoff,
                targets,
                statuses,
            } => {
                statuses.lock().clear();
                let supervisor = ReplicaSupervisor::new(
                    client.clone(),
                    backoff.clone(),
                    run.clone(),
                    statuses.clone(),
                );
                supervise_replicas(supervisor, targets.clone(), stop.clone()).await;
            }
            // D-DSC-03 (SRD PRL-05, RES-07), D-DSC-04 (SRD DSC-09, RES-03): the follower keeps
            // the list while the tunnels run; the tunnel set drains every tunnel once the run
            // ends and returns when all ended; then the follower stops too.
            TunnelTasks::Discovery(discovery, tunnel_set) => {
                let following = stop.child_token();
                let follow = discovery.run(following.clone());
                let drive = async {
                    tunnel_set.run(run.clone()).await;
                    following.cancel();
                };
                tokio::join!(follow, drive);
            }
        }
        runs.run_stopped();
        if stop.is_cancelled() {
            return;
        }
    }
    stop.cancelled().await;
}

/// Runs one run's fixed-seed tunnels until its token (`supervisor.tunnels`) is cancelled, then
/// waits for every tunnel to drain. Returns early when `stop` is cancelled.
async fn supervise_replicas<R: ReplicaRunner>(
    mut supervisor: ReplicaSupervisor<R>,
    targets: Vec<ReplicaTarget>,
    stop: CancellationToken,
) {
    let tunnels = supervisor.tunnels.clone();
    supervisor.start_all(&targets);
    loop {
        tokio::select! {
            biased;
            () = stop.cancelled() => return,
            () = tunnels.cancelled() => break,
            Some(ended) = supervisor.tasks.join_next_with_id(), if !supervisor.tasks.is_empty() => {
                supervisor.on_task_end(ended);
            }
        }
    }
    // Shutdown or withdraw: every tunnel drains (each run returns after its drain).
    loop {
        tokio::select! {
            biased;
            () = stop.cancelled() => return,
            ended = supervisor.tasks.join_next_with_id() => match ended {
                Some(ended) => supervisor.on_task_end(ended),
                None => return,
            },
        }
    }
}

// D-PXY-15 (SRD PXY-07, PRL-07, PRL-10): change-driven reports from Pylon's accounting. The runtime state signals every change of status or stats, as it does for the
// legacy registration stream; the feed coalesces them (50 ms) and reports at least every second.
async fn forward_load_changes(
    runtime_state: PylonRuntimeState,
    feed: Option<FeedServer>,
    stop: CancellationToken,
) {
    let Some(feed) = feed else {
        stop.cancelled().await;
        return;
    };
    let mut changes = runtime_state.subscribe_registration_changes();
    loop {
        tokio::select! {
            () = stop.cancelled() => return,
            changed = changes.changed() => {
                if changed.is_err() {
                    stop.cancelled().await;
                    return;
                }
                feed.load_changed();
            }
        }
    }
}

// D-PXY-05 (SRD PXY-08, MDL-02): readiness changes as soon as a tunnel connects or the engine's
// state changes.
async fn follow_readiness(
    readiness: Arc<PoolReadiness>,
    connected: ConnectedStargates,
    stop: CancellationToken,
) {
    let mut connected = connected.subscribe();
    let mut engine = readiness.runtime_state.subscribe_registration_changes();
    readiness.refresh();
    loop {
        tokio::select! {
            () = stop.cancelled() => return,
            _ = connected.changed() => readiness.refresh(),
            // The runtime state, which holds the sender, lives as long as `readiness`.
            Ok(()) = engine.changed() => readiness.refresh(),
        }
    }
}

/// What the declaration watcher reads and updates.
struct DeclarationWatch {
    path: PathBuf,
    /// The replica whose `poolHello` the declaration must fit (pool-link's shared check, so a
    /// proxy and its relay accept the same files).
    replica_id: String,
    poll_interval: Duration,
    /// The declared model names the feed reports.
    declared: DeclaredModels,
    /// Whether the pool is declared: the tunnels run while it is.
    declared_tx: watch::Sender<bool>,
    /// Told when the declared names change, so the next report follows at once.
    feed: Option<FeedServer>,
}

// D-PRL-02 (SRD PRL-02, DSC-07), D-PXY-15 (SRD PXY-07, PRL-07): the mounted declaration,
// watched by polling: its presence decides the tunnels, its models what the feed reports.
/// Reads the declaration file every poll interval, starting at once, with the same bounded,
/// strict reader as startup, for as long as the replica runs.
///
/// - A changed, valid file replaces the declared model names, which the feed reports (the pool
///   relay announces the declaration; Pylon only follows it). A file that cannot be read or is
///   invalid keeps the current names (logged once per distinct failure).
/// - A file missing on two reads in a row is a deleted declaration (the pool relay withdraws the
///   pool): readiness turns off and the tunnels drain and close; the feed keeps serving with no
///   model.
/// - A valid file after that (or the first one, when the replica started without) brings the
///   tunnels back once the previous run's tunnels have all ended, and readiness waits for a new
///   first connection. No generation is compared: a proxy tunnel carries no announcement, and
///   fencing a withdrawn generation is the relay's and Stargate's (D-PRL-02).
async fn watch_declaration(
    watch: DeclarationWatch,
    readiness: Arc<PoolReadiness>,
    runs: Arc<TunnelRuns>,
    stop: CancellationToken,
) {
    // Contents already handled, so an unchanged file is not parsed again.
    let mut last_text: Option<String> = None;
    let mut last_error: Option<String> = None;
    let mut missing = 0;
    let mut interval = tokio::time::interval(watch.poll_interval);
    interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        tokio::select! {
            () = stop.cancelled() => return,
            _ = interval.tick() => {}
        }
        let read = {
            let path = watch.path.clone();
            let replica_id = watch.replica_id.clone();
            tokio::task::spawn_blocking(move || read_pool_declaration(&path, &replica_id)).await
        };
        let read = match read {
            Ok(read) => read,
            Err(error) => Err(DeclarationFileError::Read {
                path: watch.path.clone(),
                source: std::io::Error::other(error),
            }),
        };
        let declared = *watch.declared_tx.borrow();
        let note = match read {
            Ok(read) => {
                missing = 0;
                last_error = None;
                if last_text.as_deref() == Some(read.text.as_str()) && declared {
                    continue;
                }
                last_text = Some(read.text);
                let names = model_names(&read.declaration);
                let changed = watch.declared.replace(names.clone());
                if changed || !declared {
                    warn_unknown_features(&watch.path, &read.unknown_features);
                }
                if !declared {
                    info!(
                        path = %watch.path.display(),
                        models = ?names,
                        "L2 pool declaration present; dialing the Stargate replicas"
                    );
                    warn_unserved(&watch.path, &readiness.runtime_state, &names);
                    watch.declared_tx.send_replace(true);
                } else if changed {
                    info!(
                        path = %watch.path.display(),
                        models = ?names,
                        "L2 pool declaration changed; the feed reports its models"
                    );
                    warn_unserved(&watch.path, &readiness.runtime_state, &names);
                }
                if changed && let Some(feed) = &watch.feed {
                    feed.load_changed();
                }
                continue;
            }
            Err(error) if error.is_not_found() => {
                missing += 1;
                last_text = None;
                if declared && missing >= MISSING_READS_BEFORE_WITHDRAW {
                    // D-PRL-02 (SRD PRL-02, DSC-07), D-PXY-05 (SRD PXY-08): the pool relay
                    // withdraws the pool; this replica stops serving it.
                    info!(
                        path = %watch.path.display(),
                        "L2 pool declaration deleted; closing the tunnels until it comes back"
                    );
                    runs.end_current_with(|| {
                        readiness.undeclare();
                        watch.declared_tx.send_replace(false);
                    });
                    if watch.declared.replace(Vec::new())
                        && let Some(feed) = &watch.feed
                    {
                        feed.load_changed();
                    }
                }
                continue;
            }
            Err(error) => {
                // A file that becomes valid again with the old contents is handled again.
                last_text = None;
                if declared {
                    format!("keeping the current L2 pool declaration: {error}")
                } else {
                    format!("not dialing Stargate: {error}")
                }
            }
        };
        if last_error.as_deref() != Some(note.as_str()) {
            warn!("{note}");
            last_error = Some(note);
        }
    }
}

// D-PRL-05 (SRD PRL-07, PRL-09): a declared model this Pylon does not serve has no state in its
// feed; say so instead of leaving a quiet gap.
fn warn_unserved(path: &Path, runtime_state: &PylonRuntimeState, declared: &[String]) {
    let served = runtime_state.advertised_model_ids();
    for model in declared.iter().filter(|model| !served.contains(model)) {
        warn!(
            model = %model,
            served = ?served,
            path = %path.display(),
            "the L2 pool declaration names a model this Pylon does not serve yet; Stargate does \
             not offer it from this replica until it does"
        );
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use stargate_proto::pb::InferenceServerStatus;

    use super::*;

    /// Starts tunnels that panic on their first `panics` starts and otherwise run until their
    /// shutdown token is cancelled; records every start.
    #[derive(Clone)]
    struct FlakyRunner {
        starts: Arc<Mutex<Vec<(ReplicaTarget, Instant)>>>,
        panics: Arc<AtomicUsize>,
        panicking: ReplicaTarget,
    }

    impl ReplicaRunner for FlakyRunner {
        fn start(
            &self,
            target: &ReplicaTarget,
            shutdown: CancellationToken,
        ) -> Result<(watch::Receiver<ReplicaStatus>, TunnelRun), TunnelError> {
            let panic = *target == self.panicking
                && self
                    .panics
                    .fetch_update(Ordering::SeqCst, Ordering::SeqCst, |left| {
                        left.checked_sub(1)
                    })
                    .is_ok();
            let starts = self.starts.clone();
            let target = target.clone();
            let (status_tx, status) = watch::channel(ReplicaStatus::Idle);
            Ok((
                status,
                Box::pin(async move {
                    // Counted when the tunnel runs, after any restart delay.
                    starts.lock().push((target, Instant::now()));
                    let _status = status_tx;
                    if panic {
                        panic!("injected tunnel task panic");
                    }
                    shutdown.cancelled().await;
                }),
            ))
        }
    }

    async fn wait_for(what: &str, mut condition: impl FnMut() -> bool) {
        tokio::time::timeout(Duration::from_secs(5), async {
            while !condition() {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .unwrap_or_else(|_| panic!("timed out waiting for {what}"));
    }

    // D-PXY-01 (SRD PXY-01, RES-07): a tunnel task that panics is logged and redialed through the
    // supervisor with a growing backoff; its sibling is untouched, and a drain still completes.
    #[tokio::test]
    async fn a_panicked_tunnel_task_is_redialed_with_backoff() {
        let flaky = ReplicaTarget::new("127.0.0.1:1", "stargate-0");
        let steady = ReplicaTarget::new("127.0.0.1:2", "stargate-1");
        let runner = FlakyRunner {
            starts: Arc::default(),
            panics: Arc::new(AtomicUsize::new(2)),
            panicking: flaky.clone(),
        };
        let backoff = BackoffConfig {
            initial: Duration::from_millis(40),
            max: Duration::from_millis(80),
            reset_after: Duration::from_secs(60),
        };
        let tunnels = CancellationToken::new();
        let statuses = ReplicaStatuses::default();
        let stop = CancellationToken::new();
        let supervisor = tokio::spawn(supervise_replicas(
            ReplicaSupervisor::new(runner.clone(), backoff, tunnels.clone(), statuses.clone()),
            vec![flaky.clone(), steady.clone()],
            stop.clone(),
        ));

        let starts_of = |target: &ReplicaTarget| -> Vec<Instant> {
            runner
                .starts
                .lock()
                .iter()
                .filter(|(started, _)| started == target)
                .map(|(_, at)| *at)
                .collect()
        };
        wait_for("three starts of the panicking replica", || {
            starts_of(&flaky).len() == 3
        })
        .await;
        let flaky_starts = starts_of(&flaky);
        // First restart after 40 ms, the second after 80 ms.
        assert!(flaky_starts[1] - flaky_starts[0] >= Duration::from_millis(40));
        assert!(flaky_starts[2] - flaky_starts[1] >= Duration::from_millis(80));
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert_eq!(starts_of(&flaky).len(), 3, "a healthy run is not restarted");
        assert_eq!(starts_of(&steady).len(), 1, "the sibling ran once");
        assert_eq!(statuses.lock().len(), 2);

        tunnels.cancel();
        tokio::time::timeout(Duration::from_secs(5), supervisor)
            .await
            .expect("the tunnels drained")
            .unwrap();
        stop.cancel();
    }

    #[test]
    fn restart_delay_doubles_up_to_the_maximum() {
        let backoff = BackoffConfig {
            initial: Duration::from_secs(1),
            max: Duration::from_secs(30),
            reset_after: Duration::from_secs(60),
        };
        let delays: Vec<u64> = (1..=7)
            .map(|failures| restart_delay(&backoff, failures).as_secs())
            .collect();
        assert_eq!(delays, [1, 2, 4, 8, 16, 30, 30]);
        assert_eq!(restart_delay(&backoff, u32::MAX), Duration::from_secs(30));
    }

    const POOL_A: &str = r#"{"models": [{"name": "model-a"}]}"#;
    const POOL_B: &str = r#"{"models": [{"name": "model-b"}]}"#;

    /// A readiness over no tunnels, for the watcher tests.
    fn readiness(runtime_state: PylonRuntimeState) -> Arc<PoolReadiness> {
        Arc::new(PoolReadiness::new(
            ProxyLinks::Supervisor(ReplicaStatuses::default()),
            ConnectedStargates::new(),
            runtime_state,
            StartupReadiness::default(),
            false,
        ))
    }

    struct Watched {
        dir: tempfile::TempDir,
        declared: DeclaredModels,
        declared_rx: watch::Receiver<bool>,
        readiness: Arc<PoolReadiness>,
        runs: Arc<TunnelRuns>,
        /// The run the watcher's first deletion ends.
        first_run: CancellationToken,
        stop: CancellationToken,
        task: tokio::task::JoinHandle<()>,
    }

    impl Watched {
        /// A watcher of a file that now holds `file`, for a replica that started with
        /// `startup`'s models declared (`None`: started without a declaration).
        fn start(startup: Option<&str>, file: Option<&str>) -> Self {
            let dir = tempfile::tempdir().unwrap();
            if let Some(file) = file {
                std::fs::write(dir.path().join("pool.json"), file).unwrap();
            }
            let names = startup
                .map(|json| {
                    model_names(
                        &PoolDeclaration::parse(json, PYLON_BACKEND_KIND)
                            .unwrap()
                            .declaration,
                    )
                })
                .unwrap_or_default();
            let declared = DeclaredModels::new(names);
            let runtime_state = PylonRuntimeState::new(
                InferenceServerStatus::Active,
                &["model-a".to_owned(), "model-b".to_owned()],
            );
            let readiness = readiness(runtime_state);
            let runs = Arc::new(TunnelRuns::new());
            let first_run = match runs.begin_if(|| startup.is_some(), || readiness.begin_run()) {
                RunStart::Started(run) => run,
                _ => CancellationToken::new(),
            };
            let (declared_tx, declared_rx) = watch::channel(startup.is_some());
            let stop = CancellationToken::new();
            let task = tokio::spawn(watch_declaration(
                DeclarationWatch {
                    path: dir.path().join("pool.json"),
                    replica_id: "pod-1".to_owned(),
                    poll_interval: Duration::from_millis(20),
                    declared: declared.clone(),
                    declared_tx,
                    feed: None,
                },
                readiness.clone(),
                runs.clone(),
                stop.clone(),
            ));
            Self {
                dir,
                declared,
                declared_rx,
                readiness,
                runs,
                first_run,
                stop,
                task,
            }
        }

        fn write(&self, contents: impl AsRef<[u8]>) {
            std::fs::write(self.dir.path().join("pool.json"), contents).unwrap();
        }

        fn delete(&self) {
            std::fs::remove_file(self.dir.path().join("pool.json")).unwrap();
        }

        fn is_declared(&self) -> bool {
            *self.declared_rx.borrow()
        }

        async fn finish(self) {
            self.stop.cancel();
            self.task.await.unwrap();
        }
    }

    // D-PXY-15 (SRD PXY-07): a change made while Pylon starts, after its startup read, is not
    // taken for the baseline: the first poll replaces the declared names the feed reports.
    #[tokio::test]
    async fn a_changed_declaration_replaces_the_reported_models() {
        let watched = Watched::start(Some(POOL_A), Some(POOL_B));
        wait_for("the change", || watched.declared.names() == ["model-b"]).await;
        assert!(watched.is_declared());
        assert!(
            !watched.first_run.is_cancelled(),
            "a change keeps the tunnels"
        );
        watched.finish().await;
    }

    // D-PRL-02 (SRD PRL-02, DSC-07): the watcher reads with startup's bounded, strict reader: a
    // non-UTF-8, oversize or invalid file keeps the current declaration; a valid change after
    // them is taken.
    #[tokio::test]
    async fn the_watcher_refuses_what_startup_would_refuse() {
        let watched = Watched::start(Some(POOL_A), Some(POOL_A));
        let mut non_utf8 = br#"{"models": [{"name": "model-"#.to_vec();
        non_utf8.extend([0xff, b'"', b'}', b']', b'}']);
        watched.write(non_utf8);
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert_eq!(watched.declared.names(), ["model-a"]);

        watched.write(format!(
            "{POOL_B}{}",
            " ".repeat(crate::l2::MAX_DECLARATION_FILE_BYTES as usize)
        ));
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert_eq!(watched.declared.names(), ["model-a"]);
        watched.write(r#"{"backend_kind": "dynamo", "models": [{"name": "model-b"}]}"#);
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert_eq!(watched.declared.names(), ["model-a"]);

        watched.write(POOL_B);
        wait_for("the valid change", || {
            watched.declared.names() == ["model-b"]
        })
        .await;
        assert!(watched.is_declared());
        watched.finish().await;
    }

    // D-PRL-02 (SRD PRL-02, DSC-07), D-PXY-05 (SRD PXY-08): a deleted declaration ends the run
    // (the tunnels drain), turns readiness off and empties the reported models; it comes back
    // with any generation (the relay fences generations, not the proxy), and the next run starts
    // the first-connection rule over.
    #[tokio::test]
    async fn a_deleted_declaration_closes_the_tunnels_until_it_comes_back() {
        let generation = |generation: u64| {
            format!(r#"{{"generation": {generation}, "models": [{{"name": "model-a"}}]}}"#)
        };
        let watched = Watched::start(Some(&generation(5)), Some(&generation(5)));
        tokio::time::sleep(Duration::from_millis(60)).await;
        assert!(!watched.first_run.is_cancelled());
        watched.delete();
        wait_for("the deletion", || watched.first_run.is_cancelled()).await;
        assert!(!watched.is_declared());
        assert!(!watched.readiness.declared());
        assert!(!watched.readiness.readiness.is_ready());
        assert!(
            watched.declared.names().is_empty(),
            "the feed reports nothing"
        );
        assert!(
            !watched.runs.state.lock().ended,
            "a deletion is not a shutdown"
        );

        // Back with a lower generation: Pylon dials again (Stargate and the relay fence it).
        watched.write(generation(4));
        wait_for("the declaration back", || watched.is_declared()).await;
        assert_eq!(watched.declared.names(), ["model-a"]);
        watched.finish().await;
    }

    // D-PRL-02 (SRD PRL-02, DSC-07), D-PXY-05 (SRD PXY-08): a replica that started without a
    // declaration dials nothing and is not ready until a valid one appears.
    #[tokio::test]
    async fn a_replica_without_a_declaration_waits_for_one() {
        let watched = Watched::start(None, None);
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert!(!watched.is_declared());
        assert!(watched.runs.is_stopped(), "nothing dialed");
        watched.write("{");
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert!(!watched.is_declared(), "an invalid file declares nothing");
        watched.write(POOL_B);
        wait_for("the first declaration", || watched.is_declared()).await;
        assert_eq!(watched.declared.names(), ["model-b"]);
        watched.finish().await;
    }

    // D-PRL-02 (SRD PRL-02, DSC-07): a run starts only while declared and before shutdown; a
    // deletion ends the current run; the runner starts the next one only once the previous
    // run's tunnels all ended, and each run starts the readiness gate over.
    #[tokio::test]
    async fn runs_follow_the_declaration_and_end_with_the_shutdown() {
        let runs = TunnelRuns::new();
        assert!(runs.is_stopped());
        assert!(matches!(
            runs.begin_if(|| false, || {}),
            RunStart::Undeclared
        ));
        assert!(runs.is_stopped(), "nothing started");
        let RunStart::Started(run) = runs.begin_if(|| true, || {}) else {
            panic!("a run should start");
        };
        assert!(!runs.is_stopped());
        runs.end_current_with(|| {});
        assert!(run.is_cancelled());
        runs.run_stopped();
        assert!(runs.is_stopped());
        runs.end_all();
        assert!(matches!(runs.begin_if(|| true, || {}), RunStart::Ended));

        // The runner, with tunnels that dial nothing listening.
        let runtime_state = PylonRuntimeState::new(InferenceServerStatus::Active, &[]);
        let handler = PylonTunnelHandler::new(
            "pod-1",
            "http://127.0.0.1:9",
            TunnelForwardingConfig {
                runtime_state: runtime_state.clone(),
                ..TunnelForwardingConfig::default()
            },
        );
        let client = TunnelClient::new(
            TunnelClientConfig::new(
                "pod-1",
                dynamo_pool_link::client::TlsTrust::InsecureSkipVerify,
            ),
            handler,
        )
        .unwrap();
        let statuses = ReplicaStatuses::default();
        let tasks = TunnelTasks::Supervisor {
            client,
            backoff: BackoffConfig::default(),
            targets: vec![ReplicaTarget::new("127.0.0.1:9", "stargate")],
            statuses: statuses.clone(),
        };
        let runs = Arc::new(TunnelRuns::new());
        let (declared_tx, declared_rx) = watch::channel(false);
        let readiness = readiness(runtime_state);
        let stop = CancellationToken::new();
        let task = tokio::spawn(run_tunnels(
            tasks,
            runs.clone(),
            declared_rx,
            readiness.clone(),
            stop.clone(),
        ));
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert!(runs.is_stopped(), "no run while undeclared");
        declared_tx.send_replace(true);
        wait_for("the first run", || !runs.is_stopped()).await;
        assert!(readiness.declared());
        wait_for("a tunnel dialed", || statuses.lock().len() == 1).await;
        readiness.state.lock().joined = true;

        // Deleted: the run ends; back: the next run, with the gate closed again.
        declared_tx.send_replace(false);
        runs.end_current_with(|| {});
        wait_for("the run ended", || runs.is_stopped()).await;
        declared_tx.send_replace(true);
        wait_for("the next run", || !runs.is_stopped()).await;
        assert!(
            !readiness.joined(),
            "the first-connection rule applies again"
        );

        runs.end_all();
        wait_for("the run ended", || runs.is_stopped()).await;
        stop.cancel();
        task.await.unwrap();
    }

    // D-PRL-02 (SRD PRL-02, DSC-07), D-PXY-05 (SRD PXY-08): a run's start and a deletion are
    // ordered under the runs' lock, so whichever comes second wins: readiness never reads
    // "declared" for a run a deletion ended, and a tunnel of that cancelled run cannot make the
    // replica ready.
    #[test]
    fn a_deletion_and_a_run_start_are_ordered() {
        let readiness = readiness(PylonRuntimeState::new(
            InferenceServerStatus::Active,
            &["model-a".to_owned()],
        ));
        let runs = TunnelRuns::new();
        let RunStart::Started(run) = runs.begin_if(|| true, || readiness.begin_run()) else {
            panic!("a run should start");
        };
        assert!(readiness.declared());
        runs.end_current_with(|| readiness.undeclare());
        assert!(run.is_cancelled());
        assert!(!readiness.declared(), "the deletion, second, wins");
        // A tunnel of the cancelled run connects: still not ready.
        readiness.state.lock().joined = true;
        readiness.refresh();
        assert!(!readiness.readiness.is_ready());

        // The deletion first: the runner then sees no declaration and starts nothing.
        runs.run_stopped();
        let declared = false;
        assert!(matches!(
            runs.begin_if(|| declared, || readiness.begin_run()),
            RunStart::Undeclared
        ));
        assert!(!readiness.declared());
    }

    // ---------------------------------------------------------------------------------------
    // The declaration file, read with pool-link's shared reader. These are the tests of Pylon's
    // former copy of the parser, unchanged in what they expect: the shared reader keeps every
    // rule for Pylon's backend kind.
    // ---------------------------------------------------------------------------------------

    fn parse(json: &str) -> Result<dynamo_pool_link::control::ParsedDeclaration, String> {
        PoolDeclaration::parse(json, PYLON_BACKEND_KIND)
    }

    // D-DEP-01 (SRD PRC-03): Pylon reads every field of the shared format, `openai_http` as the
    // default kind. D-SG-23 (SRD DSC-11): the deprecated drain keys of older files are accepted
    // and ignored (drains come from Stargate).
    #[test]
    fn pylon_reads_every_field_of_the_shared_format() {
        use dynamo_pool_link::names::Feature;

        let parsed = parse(
            r#"{
                "backend_kind": "openai_http",
                "features": ["stateful_responses", "kv_aware_selection", "from_the_future"],
                "routing_key": "team-a",
                "models": [
                    {"name": "model-a", "metadata": {"z": "1", "a": "2"}},
                    {"name": "model-b"}
                ],
                "desired_state": "draining",
                "drain_started_unix_ms": 1000,
                "weight": 40
            }"#,
        )
        .unwrap();
        let declaration = parsed.declaration;
        assert_eq!(declaration.backend_kind, BackendKind::OpenAiHttp);
        // D-SG-06 (SRD ING-12): `stateful_responses` is no longer an L2 feature (the operator
        // drops it; Stargate refuses stateful requests and does not use it). Pylon has no
        // feature list of its own: it parses with pool-link's, which still names it, so an
        // existing declaration that lists it keeps loading and the name is ignored.
        assert_eq!(
            declaration.features,
            [Feature::KvAwareSelection, Feature::StatefulResponses]
        );
        assert_eq!(parsed.unknown_features, ["from_the_future"]);
        assert_eq!(declaration.routing_key.as_deref(), Some("team-a"));
        assert_eq!(declaration.models.len(), 2);
        assert_eq!(
            declaration.models[0].metadata,
            [
                ("a".to_owned(), "2".to_owned()),
                ("z".to_owned(), "1".to_owned())
            ]
        );
        assert_eq!(declaration.weight, Some(40));

        let minimal = parse(POOL_A).unwrap().declaration;
        assert_eq!(minimal.backend_kind, BackendKind::OpenAiHttp);
        assert!(minimal.features.is_empty());
        assert_eq!(minimal.routing_key, None);
    }

    // D-DEP-01 (SRD PRC-03): each broken rule is refused, a Dynamo declaration included.
    #[test]
    fn pylon_refuses_each_broken_rule() {
        for (json, expected) in [
            (r#"{"models": []}"#, "at least one model"),
            (r#"{"models": [{"name": ""}]}"#, "must not be empty"),
            (
                r#"{"models": [{"name": "a"}, {"name": "a"}]}"#,
                "declared twice",
            ),
            (
                r#"{"backend_kind": "dynamo", "models": [{"name": "a"}]}"#,
                "expected openai_http",
            ),
            (
                r#"{"backend_kind": "triton", "models": [{"name": "a"}]}"#,
                "unknown backend kind",
            ),
            (
                r#"{"routing_key": "", "models": [{"name": "a"}]}"#,
                "routing_key",
            ),
            (r#"{"weight": 101, "models": [{"name": "a"}]}"#, "weight"),
            (
                r#"{"models": [{"name": "a"}], "extra": 1}"#,
                "unknown field",
            ),
            (
                r#"{"models": [{"name": "a", "metadata": {"k": 1}}]}"#,
                "invalid type",
            ),
        ] {
            let error = parse(json).unwrap_err();
            assert!(error.contains(expected), "{json}: {error}");
        }
    }

    #[test]
    fn declaration_file_errors_name_the_path() {
        let missing =
            load_pool_declaration(Path::new("/nonexistent/l2/pool.json"), "pod-1").unwrap_err();
        assert!(matches!(missing, DeclarationFileError::Read { .. }));
        assert!(missing.is_not_found());
        let dir = tempfile::tempdir().unwrap();
        let bad = dir.path().join("pool.json");
        std::fs::write(&bad, "{").unwrap();
        let error = load_pool_declaration(&bad, "pod-1").unwrap_err();
        assert!(!error.is_not_found());
        assert!(error.to_string().contains(bad.to_str().unwrap()), "{error}");
        std::fs::write(&bad, POOL_A).unwrap();
        assert_eq!(
            load_pool_declaration(&bad, "pod-1").unwrap().models[0].name,
            "model-a"
        );
    }

    // D-PRL-02 (SRD PRL-02, DSC-07): the reader is bounded and strict, so the watcher can never
    // announce what startup would refuse.
    #[test]
    fn the_reader_refuses_oversize_and_non_utf8_files() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("pool.json");
        let oversize = format!(
            "{POOL_A}{}",
            " ".repeat(crate::l2::MAX_DECLARATION_FILE_BYTES as usize)
        );
        std::fs::write(&path, oversize).unwrap();
        let error = read_pool_declaration(&path, "pod-1")
            .unwrap_err()
            .to_string();
        assert!(error.contains("larger than 262144 bytes"), "{error}");

        let mut non_utf8 = br#"{"models": [{"name": "model-"#.to_vec();
        non_utf8.extend([0xff, b'"', b'}', b']', b'}']);
        std::fs::write(&path, non_utf8).unwrap();
        let error = read_pool_declaration(&path, "pod-1")
            .unwrap_err()
            .to_string();
        assert!(error.contains("not UTF-8"), "{error}");

        std::fs::write(&path, POOL_A).unwrap();
        let read = read_pool_declaration(&path, "pod-1").unwrap();
        assert_eq!(read.text, POOL_A);
        assert_eq!(read.declaration.models[0].name, "model-a");
    }

    // D-DEP-01 (SRD PRC-03): a declaration that the relay could not announce in one poolHello is
    // refused when it is read.
    #[test]
    fn a_declaration_that_does_not_fit_one_pool_hello_is_refused() {
        let small = parse(POOL_A).unwrap().declaration;
        small.check_announcement_size("pod-uid-1").unwrap();

        // Every rule passes, but the hello would be about 290 KiB.
        let models: Vec<serde_json::Value> = (0..256)
            .map(|index| {
                let metadata: serde_json::Map<String, serde_json::Value> = (0..16)
                    .map(|entry| (format!("key-{entry}"), "v".repeat(40).into()))
                    .collect();
                serde_json::json!({"name": format!("model-{index}"), "metadata": metadata})
            })
            .collect();
        let json = serde_json::json!({"models": models}).to_string();
        assert!(
            json.len() as u64 <= crate::l2::MAX_DECLARATION_FILE_BYTES,
            "{}",
            json.len()
        );
        let large = parse(&json).unwrap().declaration;
        let error = large.check_announcement_size("pod-uid-1").unwrap_err();
        assert!(error.contains("does not fit one poolHello"), "{error}");

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("pool.json");
        std::fs::write(&path, json).unwrap();
        let error = read_pool_declaration(&path, "pod-uid-1")
            .unwrap_err()
            .to_string();
        assert!(error.contains("does not fit one poolHello"), "{error}");
    }

    // ---------------------------------------------------------------------------------------
    // Readiness (D-PXY-05)
    // ---------------------------------------------------------------------------------------

    // D-PXY-05 (SRD PXY-08, MDL-02): not ready before the first connected tunnel (a rollout
    // waits for it); from then on only Pylon's own state counts, so losing every tunnel changes
    // nothing; a deleted declaration turns it off and a new run starts over; a close is final.
    #[test]
    fn readiness_waits_for_the_first_connected_tunnel_then_follows_pylon_state() {
        let mut state = ReadinessState::default();
        assert!(!state.update(true, true), "no declaration, never ready");
        state.begin_run();
        assert!(!state.joined);
        // Rollout: the engine serves, but no tunnel is connected yet.
        assert!(!state.update(false, true));
        // Connected while the engine does not serve: joined, not ready.
        assert!(!state.update(true, false));
        assert!(state.joined);
        assert!(state.update(true, true));
        // Every tunnel, or the replica list, is lost: still ready.
        assert!(state.update(false, true));
        // Pylon's own state: the engine stops serving, then serves again.
        assert!(!state.update(false, false));
        assert!(state.update(false, true));
        // D-PRL-02: the declaration is deleted; back, the first-connection rule applies again.
        state.declared = false;
        assert!(!state.update(true, true));
        state.begin_run();
        assert!(
            !state.update(false, true),
            "not ready before a tunnel connects again"
        );
        assert!(state.update(true, true));
        // Shutdown is final.
        state.shut_down = true;
        assert!(!state.update(true, true));
    }

    // D-PXY-05 (SRD PXY-08, MDL-02): the engine part of readiness: some admitted model is
    // advertised active.
    #[test]
    fn the_engine_serves_while_an_admitted_model_is_active() {
        let state = PylonRuntimeState::new(InferenceServerStatus::Active, &["model-a".to_owned()]);
        assert!(state.serves_any_model());
        state.set_model_bringup_ready("model-a", false);
        assert!(!state.serves_any_model(), "a demoted model does not serve");
        state.set_model_bringup_ready("model-a", true);
        assert!(state.serves_any_model());
        state.set_status(InferenceServerStatus::Inactive);
        assert!(!state.serves_any_model());
        let empty = PylonRuntimeState::new(InferenceServerStatus::Active, &[]);
        assert!(!empty.serves_any_model(), "no model admitted yet");
    }
}
