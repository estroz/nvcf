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

//! The running pool proxy: pool-link's tunnel client with the relay role as its control hook,
//! Pylon's forwarding as the handler, and the replica's lifecycle (readiness, declaration
//! changes, withdraw, SIGTERM drain). See the parent module for the SDD items.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::future::Future;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use dynamo_pool_link::client::{
    BackoffConfig, ReplicaStatus, ReplicaTarget, TunnelClient, TunnelClientConfig, TunnelError,
    TunnelHandler,
};
use dynamo_pool_link::control::{
    DeclarationFileError, MemberState, PoolDeclaration, ReadDeclaration, RelayError, RelayRole,
    RelayTiming, RolePhase, WithdrawnWait, read_declaration,
};
use dynamo_pool_link::discovery::{
    Discovery, DiscoveryConfig, DiscoveryError, DiscoveryStatus, ReplicaKey, TunnelSet, TunnelState,
};
use dynamo_pool_link::names::BackendKind;
use parking_lot::Mutex;
use stargate_runtime::{OwnedTask, TASK_SHUTDOWN_TIMEOUT};
use tokio::sync::watch;
use tokio::task::{JoinError, JoinSet};
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;
use tracing::{info, warn};

use crate::drain::{DrainRecorder, DrainSummary};
use crate::quic_http_tunnel::{PylonTunnelHandler, TunnelForwardingConfig};
use crate::registration::REVERSE_TUNNEL_ACCEPT_WINDOW;
use crate::runtime_state::PylonRuntimeState;
use crate::stats::StartupReadiness;

use super::load::RuntimeLoadSource;

/// How often the declaration file is read for changes (1 s).
pub const DEFAULT_DECLARATION_POLL_INTERVAL: Duration = Duration::from_secs(1);
/// How long a withdraw waits for every Stargate replica's ack before the tunnels shut down (5 s).
pub const DEFAULT_WITHDRAW_TIMEOUT: Duration = Duration::from_secs(5);
/// Consecutive reads that must find the declaration file missing before the pool is withdrawn.
/// Two, so a file replaced by a non-atomic writer is not taken for a deletion.
const MISSING_READS_BEFORE_WITHDRAW: u32 = 2;
/// The `withdraw` reason sent when the declaration file is deleted.
const WITHDRAW_REASON: &str = "pool declaration deleted";
/// The model of the placeholder declaration a Pylon started without a declaration file holds
/// until a valid one appears. It is never announced: no tunnel is dialed before that.
const PENDING_DECLARATION_MODEL: &str = "l2-declaration-pending";

/// The backend kind a Pylon pool declares: one OpenAI-compatible HTTP engine. A declaration
/// file may omit it; any other kind is refused.
pub const PYLON_BACKEND_KIND: BackendKind = BackendKind::OpenAiHttp;

// D-PRL-06 (SRD DSC-11), D-DEP-01 (SRD PRC-03): one reader for both pool proxies, pool-link's.
/// Reads the pool declaration file at `path` for this replica with pool-link's shared reader
/// (`control::read_declaration`, also the Dynamo frontend's): at most the control-frame cap
/// (256 KiB), strictly UTF-8, parsed for [`PYLON_BACKEND_KIND`] (unknown fields refused,
/// unknown feature names dropped and returned) and checked to fit one `poolHello` from
/// `replica_id`. Startup and the watcher both use it, so the watcher never announces what
/// startup would refuse. Blocking.
pub fn read_pool_declaration(
    path: &Path,
    replica_id: &str,
) -> Result<ReadDeclaration, DeclarationFileError> {
    read_declaration(path, PYLON_BACKEND_KIND, replica_id)
}

/// Reads the declaration file at startup ([`read_pool_declaration`]) and logs the feature names
/// this build does not know (they are not announced). An invalid file fails startup.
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
            "L2 pool declaration names features this build does not know; they are not announced"
        );
    }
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
    /// The relay role refused the declaration or its timing.
    #[error("invalid L2 relay configuration: {0}")]
    Relay(#[from] RelayError),
    /// No Stargate replica to dial.
    #[error("no Stargate replica to dial: set --l2-seed or --l2-discovery-seed")]
    NoReplicas,
    /// The discovery follower refused its configuration.
    #[error("invalid L2 discovery configuration: {0}")]
    Discovery(#[from] DiscoveryError),
}

// D-PXY-01 (SRD PXY-01, RES-07), D-PRL-06 (SRD DSC-11): everything the projected-token path
// needs: the client, the declaration and its file, the replicas to dial, the timings.
/// Configuration of the projected-token pool path.
#[derive(Debug, Clone)]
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
    /// did not exist at startup: Pylon starts withdrawn, announcing nothing and dialing nothing,
    /// and joins when a valid declaration appears (D-PRL-02).
    pub declaration: Option<PoolDeclaration>,
    /// The Stargate replicas to dial.
    pub replicas: StargateReplicas,
    /// The relay role's timing (pool-link's defaults: 10 ms coalescing, 1 s heartbeat when the
    /// ack names none, 5 s token retry, 15 s unresponsive bound).
    pub relay_timing: RelayTiming,
    /// How often the declaration file is read.
    pub declaration_poll_interval: Duration,
    /// The SIGTERM budget, counted from the signal: the draining report, the in-flight drain and
    /// the tunnels' close all fit in it (Pylon's `--pylon-shutdown-drain-timeout-ms`).
    pub shutdown_drain_timeout: Duration,
    /// How long shutdown waits for Stargate to acknowledge the draining report before the
    /// tunnels refuse new streams. Pylon's 2 s accept window: in that window the tunnels still
    /// serve the requests Stargate sent before it saw the report.
    pub drain_report_timeout: Duration,
    /// How long a withdraw waits for Stargate's acks before the tunnels shut down.
    pub withdraw_timeout: Duration,
}

impl PoolProxyConfig {
    /// A configuration with the default timings; `client.drain_timeout` becomes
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
            relay_timing: RelayTiming::default(),
            declaration_poll_interval: DEFAULT_DECLARATION_POLL_INTERVAL,
            shutdown_drain_timeout,
            drain_report_timeout: REVERSE_TUNNEL_ACCEPT_WINDOW,
            withdraw_timeout: DEFAULT_WITHDRAW_TIMEOUT,
        }
    }
}

// D-PXY-05 (SRD PXY-08, MDL-02): readiness gates a rollout on the first join, then follows
// Pylon's own state.
/// `GET /ready` on the pool path.
///
/// Until this replica is first a member of a Stargate replica, it is ready only while it is
/// one, so a rollout waits for each new replica to join. From the first join on, readiness
/// follows Pylon's own state only: the engine serves a model, the relay role is serving (not
/// draining, not withdrawn) and shutdown has not begun. A rejoin after a withdraw (D-PRL-02)
/// starts over: not ready until a Stargate replica counts the replica a member again. Losing
/// every Stargate replica, or the
/// replica list, after that changes nothing, so a Stargate or discovery outage never takes a
/// pool's replicas out of their Services. Membership stays visible per Stargate replica in
/// `pylon_l2_stargate_member`.
#[derive(Debug)]
struct PoolReadiness {
    role: RelayRole,
    runtime_state: PylonRuntimeState,
    readiness: StartupReadiness,
    /// The lock also orders a refresh against the close, so a late refresh cannot turn
    /// readiness back on.
    state: Mutex<ReadinessState>,
}

#[derive(Debug, Default)]
struct ReadinessState {
    /// Set once by shutdown; readiness stays false from then on.
    shut_down: bool,
    /// Set by a withdraw, cleared by a rejoin (D-PRL-02).
    withdrawn: bool,
    /// Set once this replica was first a member of a Stargate replica, since startup or since
    /// the last rejoin.
    joined: bool,
    /// The Stargate IDs `pylon_l2_stargate_member` has a series for.
    exported: BTreeSet<String>,
}

impl ReadinessState {
    /// Takes in whether some Stargate replica counts this replica a member now (`member`) and
    /// whether Pylon's own state allows serving (`own_ready`); returns the readiness.
    fn update(&mut self, member: bool, own_ready: bool) -> bool {
        self.joined |= member;
        !self.shut_down && !self.withdrawn && own_ready && self.joined
    }

    /// A rejoin after a withdraw: the first-join rule applies again, so the replica is not
    /// ready until a Stargate replica counts it a member once more.
    fn rejoin(&mut self) {
        self.withdrawn = false;
        self.joined = false;
    }
}

impl PoolReadiness {
    fn new(role: RelayRole, runtime_state: PylonRuntimeState, readiness: StartupReadiness) -> Self {
        Self {
            role,
            runtime_state,
            readiness,
            state: Mutex::new(ReadinessState::default()),
        }
    }

    fn refresh(&self) {
        let status = self.role.status();
        let member = status.values().any(|state| *state == MemberState::Member);
        let serving = self.role.phase() == RolePhase::Serving;
        let engine_serves = self.runtime_state.serves_any_model();
        let mut state = self.state.lock();
        let joined_before = state.joined;
        let was_ready = self.readiness.is_ready();
        let ready = state.update(member, serving && engine_serves);
        if let Some(metrics) = self.runtime_state.metrics() {
            export_membership(metrics, &status, &mut state.exported);
            metrics.observe_l2_joined(state.joined);
        }
        if state.joined && !joined_before {
            info!(
                "first member of a Stargate replica; readiness now follows Pylon's own state \
                 (D-PXY-05)"
            );
        }
        if ready != was_ready && !state.shut_down && !state.withdrawn {
            info!(
                ready,
                member, engine_serves, serving, "L2 pool proxy readiness changed"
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

    /// A withdraw: not ready until a rejoin and a new first join.
    fn withdraw(&self) {
        let mut state = self.state.lock();
        state.withdrawn = true;
        self.readiness.set_ready(false);
    }

    /// A rejoin after a withdraw: ready again once a Stargate replica counts this replica a
    /// member.
    fn rejoin(&self) {
        self.state.lock().rejoin();
        self.refresh();
    }

    fn joined(&self) -> bool {
        self.state.lock().joined
    }
}

/// Sets `pylon_l2_stargate_member` for every Stargate replica in `status` and drops the series
/// of those no longer in it; `exported` tracks the series.
fn export_membership(
    metrics: &crate::PylonMetrics,
    status: &BTreeMap<String, MemberState>,
    exported: &mut BTreeSet<String>,
) {
    exported.retain(|stargate| {
        let listed = status.contains_key(stargate);
        if !listed {
            metrics.forget_l2_stargate(stargate);
        }
        listed
    });
    for (stargate, state) in status {
        metrics.observe_l2_stargate_member(stargate, *state == MemberState::Member);
        exported.insert(stargate.clone());
    }
}

type ReplicaStatuses = Arc<Mutex<HashMap<ReplicaTarget, watch::Receiver<ReplicaStatus>>>>;

/// Who owns the replica tunnels.
enum TunnelOwner {
    /// Pylon's supervisor, over a static list; its tasks' statuses.
    Supervisor(ReplicaStatuses),
    /// pool-link's discovery follower and the tunnel set it drives.
    Discovery {
        discovery: Discovery,
        tunnel_set: TunnelSet<PylonTunnelHandler>,
    },
}

/// The running projected-token pool path. Dropping it aborts every task; call
/// [`Self::shutdown`] for the graceful drain.
pub struct PoolProxyHandle {
    role: RelayRole,
    readiness: Arc<PoolReadiness>,
    runs: Arc<TunnelRuns>,
    owner: TunnelOwner,
    drain: Arc<DrainRecorder>,
    shutdown_drain_timeout: Duration,
    drain_report_timeout: Duration,
    root: OwnedTask,
}

impl std::fmt::Debug for PoolProxyHandle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PoolProxyHandle")
            .field("role", &self.role)
            .field("ready", &self.is_ready())
            .finish_non_exhaustive()
    }
}

// D-PXY-01 (SRD PXY-01, RES-07), D-PXY-02 (SRD PXY-02, PXY-03), D-PRL-01 (SRD PRL-01, DSC-04,
// MDL-09): pool-link's client and relay role around Pylon's handler.
/// Starts the projected-token pool path: dials every Stargate replica in `config.replicas`
/// over raw QUIC with handshake v2, runs the relay role on each tunnel's control stream, and
/// serves request streams with Pylon's forwarding (`forwarding`, whose runtime state is also the
/// relay role's load source). `readiness` backs `GET /ready`: it waits for the first membership,
/// then follows Pylon's own state (D-PXY-05, [`PoolProxyHandle::is_ready`]).
///
/// With [`StargateReplicas::Static`] each listed replica is dialed until shutdown by Pylon's
/// supervisor. With [`StargateReplicas::Discovery`] pool-link's follower watches the
/// environment's replica list (WatchStargates v2, presenting the pool token) and its `TunnelSet`
/// owns the tunnels: one per listed replica that is not draining.
///
/// Fails, starting nothing, when the client configuration, a static replica target, the
/// discovery configuration, the declaration or the relay timing is invalid.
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
        relay_timing,
        declaration_poll_interval,
        shutdown_drain_timeout,
        drain_report_timeout,
        withdraw_timeout,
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

    // D-PRL-02 (SRD PRL-02, DSC-07): without a declaration file at startup, Pylon starts
    // withdrawn: the relay role holds a placeholder that is never announced, because no tunnel
    // is dialed until a valid declaration replaces it (`watch_declaration`).
    let declared = declaration.is_some();
    let declaration = declaration
        .unwrap_or_else(|| PoolDeclaration::new(PYLON_BACKEND_KIND, [PENDING_DECLARATION_MODEL]));
    // D-PRL-05 (SRD PRL-07, PRL-09): the load is Pylon's own accounting.
    let load = Arc::new(RuntimeLoadSource::new(runtime_state.clone()));
    let connected = dynamo_pool_link::client::ConnectedStargates::new();
    let mut role = RelayRole::builder(declaration, load, connected.clone()).timing(relay_timing);
    // D-SEC-03 (SRD PSA-02, PSA-06): the relay role reads the same token file for tokenRefresh.
    if let Some(token) = client_config.token.clone() {
        role = role.token(token);
    }
    let role = role.build()?;
    let replica_id = client_config.replica_id.clone();
    let incarnation = client_config.incarnation;
    let backoff = client_config.backoff.clone();
    let handler = PylonTunnelHandler::new(&replica_id, upstream_http_base_url, forwarding);
    let client = TunnelClient::new(client_config, handler)?
        .with_control_hook(role.hook())
        .with_connected_stargates(connected);

    let readiness = Arc::new(PoolReadiness::new(
        role.clone(),
        runtime_state.clone(),
        readiness,
    ));
    readiness.refresh();
    let runs = Arc::new(TunnelRuns::new(declared));
    let (owner, tunnel_tasks) = match replicas {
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
                TunnelOwner::Supervisor(statuses.clone()),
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
                TunnelOwner::Discovery {
                    discovery: discovery.clone(),
                    tunnel_set: tunnel_set.clone(),
                },
                TunnelTasks::Discovery(discovery, tunnel_set),
            )
        }
    };

    let root = OwnedTask::spawn("L2 pool proxy", {
        let role = role.clone();
        let readiness = readiness.clone();
        let runs = runs.clone();
        move |stop| async move {
            tokio::join!(
                run_tunnels(
                    tunnel_tasks,
                    runs.clone(),
                    role.clone(),
                    withdraw_timeout,
                    stop.clone()
                ),
                export_withdrawal(
                    role.clone(),
                    runs.clone(),
                    runtime_state.clone(),
                    stop.clone()
                ),
                forward_load_changes(runtime_state, role.clone(), stop.clone()),
                follow_membership(readiness.clone(), stop.clone()),
                watch_declaration(
                    DeclarationWatch {
                        path: declaration_path,
                        replica_id,
                        poll_interval: declaration_poll_interval,
                        withdraw_timeout,
                    },
                    role,
                    readiness,
                    runs,
                    stop,
                ),
            );
        }
    });

    Ok(PoolProxyHandle {
        role,
        readiness,
        runs,
        owner,
        drain,
        shutdown_drain_timeout,
        drain_report_timeout,
        root,
    })
}

impl PoolProxyHandle {
    /// The relay role: membership per Stargate replica ([`RelayRole::status`]), its phase and
    /// counters.
    pub fn relay_role(&self) -> &RelayRole {
        &self.role
    }

    /// Whether `GET /ready` currently answers 200 (D-PXY-05): before the first membership only
    /// while a Stargate replica counts this replica a member, from then on while the engine
    /// serves a model and the replica is neither shutting down nor withdrawn.
    pub fn is_ready(&self) -> bool {
        self.readiness.readiness.is_ready()
    }

    /// Whether a Stargate replica has counted this replica a member at least once, so that
    /// readiness follows Pylon's own state (D-PXY-05).
    pub fn has_joined(&self) -> bool {
        self.readiness.joined()
    }

    /// Whether Pylon started without a declaration file and none has appeared yet: it is
    /// withdrawn, dialing and announcing nothing (D-PRL-02).
    pub fn awaiting_declaration(&self) -> bool {
        !self.runs.is_declared()
    }

    /// The status of the tunnel to each Stargate replica being dialed. With discovery, the
    /// replicas whose tunnel runs, at the address and name the list gives.
    pub fn replica_statuses(&self) -> Vec<(ReplicaTarget, ReplicaStatus)> {
        match &self.owner {
            TunnelOwner::Supervisor(statuses) => statuses
                .lock()
                .iter()
                .map(|(target, status)| (target.clone(), status.borrow().clone()))
                .collect(),
            TunnelOwner::Discovery {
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
        match &self.owner {
            TunnelOwner::Discovery { discovery, .. } => Some(discovery.status()),
            TunnelOwner::Supervisor(_) => None,
        }
    }

    /// With discovery, what the tunnel set does about each listed replica (running, stopping,
    /// gone away, restarting after an abnormal end, not dialed). `None` for static seeds.
    pub fn tunnel_states(&self) -> Option<BTreeMap<ReplicaKey, TunnelState>> {
        match &self.owner {
            TunnelOwner::Discovery { tunnel_set, .. } => Some(tunnel_set.status()),
            TunnelOwner::Supervisor(_) => None,
        }
    }

    /// Completes only if the pool proxy's task ends on its own (a panic): a critical failure.
    /// A withdraw does not end it: the replica keeps watching its declaration, and rejoins when
    /// it comes back with a higher generation (D-PRL-02).
    pub async fn wait_for_exit(&mut self) -> Result<(), JoinError> {
        self.root.wait_for_exit().await
    }

    // D-PXY-06 (SRD PXY-09, MDL-08), D-PRL-02 (SRD PRL-02, DSC-07): a replica's own shutdown.
    /// The replica's graceful shutdown (SIGTERM), bounded by the shutdown drain timeout counted
    /// from this call:
    ///
    /// 1. readiness turns false and the drain summary starts (Pylon's `DrainCounters`);
    /// 2. every control stream reports every model `draining`; this waits up to the drain
    ///    report timeout (Pylon's 2 s accept window) for Stargate's acks, while the tunnels still
    ///    serve what Stargate sent before it saw the report. Never `withdraw`, never a draining
    ///    desired state: the pool's other replicas keep serving;
    /// 3. the tunnels drain: new streams get pool-link's retryable `draining` refusal (Stargate
    ///    retries them on a sibling replica, D-SG-04), in-flight requests finish, the control
    ///    streams finish, the connections close after the close linger (1 s);
    /// 4. what is still running at the deadline is cut off.
    ///
    /// Returns what the drain did, for Pylon's drain log line.
    pub async fn shutdown(self) -> Option<DrainSummary> {
        let started = Instant::now();
        let deadline = started + self.shutdown_drain_timeout;
        self.drain.start();
        self.readiness.close();
        let report_timeout = self.drain_report_timeout.min(self.shutdown_drain_timeout);
        if !self.role.report_replica_draining(report_timeout).await {
            warn!(
                timeout_ms = report_timeout.as_millis(),
                "not every Stargate replica acknowledged the draining report; draining anyway"
            );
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
        self.root.shutdown(TASK_SHUTDOWN_TIMEOUT).await;
        summary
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

// D-PRL-02 (SRD PRL-02, DSC-07): a withdraw ends the tunnels' run, a rejoin starts another.
/// The runs of the replica tunnels: one from startup until a withdraw or the shutdown, and a
/// new one for each rejoin after a withdraw (a declaration recreated with a higher generation).
#[derive(Debug)]
struct TunnelRuns {
    state: Mutex<RunsState>,
    /// True while no run's tunnels are up: before the first run, and once a run's tunnels all
    /// ended.
    stopped: watch::Sender<bool>,
    /// True once the relay role holds a declaration read from the file: false while a Pylon that
    /// started without one waits for it.
    declared: watch::Sender<bool>,
}

/// What [`TunnelRuns::begin_if`] did.
#[derive(Debug)]
enum RunStart {
    /// A run started; the token ends it.
    Started(CancellationToken),
    /// Shutdown began: no run starts again.
    Ended,
    /// The relay role is not serving (withdrawn), or holds no declaration yet: no run started.
    NotServing,
}

#[derive(Debug)]
struct RunsState {
    /// Cancels the current run: its tunnels drain.
    current: CancellationToken,
    /// Shutdown began: no run starts again.
    ended: bool,
    /// The declaration watcher is withdrawing the pool: it ends the run itself once every
    /// Stargate replica took the `withdraw` (or the wait timed out).
    withdrawing: bool,
}

impl TunnelRuns {
    /// `declared`: the relay role holds a declaration read from the file; `false` for a Pylon
    /// that started without one, whose first run waits for [`Self::declare`].
    fn new(declared: bool) -> Self {
        Self {
            state: Mutex::new(RunsState {
                current: CancellationToken::new(),
                ended: false,
                withdrawing: false,
            }),
            stopped: watch::Sender::new(true),
            declared: watch::Sender::new(declared),
        }
    }

    /// The token of a new run, or `None` once shutdown began.
    #[cfg(test)]
    fn begin(&self) -> Option<CancellationToken> {
        match self.begin_if(|| true) {
            RunStart::Started(run) => Some(run),
            RunStart::Ended | RunStart::NotServing => None,
        }
    }

    /// Starts a run if shutdown has not begun, the relay role holds a declaration from the file,
    /// and `serving()`, checked under the lock that a withdraw's [`Self::end_current`] takes: a
    /// withdraw after the check ends the new run.
    fn begin_if(&self, serving: impl FnOnce() -> bool) -> RunStart {
        let mut state = self.state.lock();
        if state.ended {
            return RunStart::Ended;
        }
        if !*self.declared.borrow() || !serving() {
            return RunStart::NotServing;
        }
        state.current = CancellationToken::new();
        self.stopped.send_replace(false);
        RunStart::Started(state.current.clone())
    }

    /// The first declaration from the file is in the relay role: the first run may start.
    fn declare(&self) {
        let _state = self.state.lock();
        self.declared.send_replace(true);
    }

    fn is_declared(&self) -> bool {
        *self.declared.borrow()
    }

    fn subscribe_declared(&self) -> watch::Receiver<bool> {
        self.declared.subscribe()
    }

    /// Whether no run's tunnels are up.
    fn is_stopped(&self) -> bool {
        *self.stopped.borrow()
    }

    fn subscribe_stopped(&self) -> watch::Receiver<bool> {
        self.stopped.subscribe()
    }

    /// The current run's tunnels ended.
    fn run_stopped(&self) {
        self.stopped.send_replace(true);
    }

    /// Runs `apply` if a run is up and not ending (no shutdown, no withdraw of the watcher's,
    /// not cancelled), under the lock that [`Self::end_current_if`] takes: a declaration applied
    /// here reaches live tunnels, never draining ones. `None` when no such run is up.
    fn apply_if_live<R>(&self, apply: impl FnOnce() -> R) -> Option<R> {
        let state = self.state.lock();
        let live = !state.ended
            && !state.withdrawing
            && !state.current.is_cancelled()
            && !*self.stopped.borrow();
        live.then(apply)
    }

    /// The declaration watcher starts withdrawing the pool: the run must stay up until the
    /// `withdraw` went out on its control streams ([`Self::end_current`] follows).
    fn begin_withdraw(&self) {
        self.state.lock().withdrawing = true;
    }

    fn is_withdrawing(&self) -> bool {
        self.state.lock().withdrawing
    }

    /// A withdraw: the current run's tunnels drain; a rejoin starts another run.
    fn end_current(&self) {
        let mut state = self.state.lock();
        state.withdrawing = false;
        state.current.cancel();
    }

    /// Ends the current run if `still_withdrawn()`, checked under the lock that
    /// [`Self::apply_if_live`] takes: a declaration that rejoined the role first keeps the run.
    fn end_current_if(&self, still_withdrawn: impl FnOnce() -> bool) -> bool {
        let state = self.state.lock();
        let end = still_withdrawn();
        if end {
            state.current.cancel();
        }
        end
    }

    /// Shutdown: the current run's tunnels drain and no run starts again.
    fn end_all(&self) {
        let mut state = self.state.lock();
        state.ended = true;
        state.current.cancel();
    }

    #[cfg(test)]
    fn has_ended(&self) -> bool {
        self.state.lock().ended
    }

    /// Waits until no run's tunnels are up.
    async fn wait_stopped(&self) {
        let mut stopped = self.stopped.subscribe();
        let _ = stopped.wait_for(|stopped| *stopped).await;
    }
}

/// Runs the replica tunnels: a run until it is ended (shutdown, or the relay role withdrawn),
/// waiting for every tunnel to drain; then, after a withdraw, another run once the relay role
/// rejoins (its phase is `Serving` again, D-PRL-02). Returns once `stop` is cancelled. With
/// discovery, the follower runs only while the tunnels do: a withdrawn replica presents its pool
/// token to the seed no more.
async fn run_tunnels(
    tasks: TunnelTasks,
    runs: Arc<TunnelRuns>,
    role: RelayRole,
    withdraw_timeout: Duration,
    stop: CancellationToken,
) {
    let mut phases = role.phase_watch();
    let mut declared = runs.subscribe_declared();
    let mut first = true;
    loop {
        // The phase is checked under the runs' lock, so a withdraw that lands between the check
        // and the start ends the new run (its `end_current` comes after the phase change).
        let run = match runs.begin_if(|| role.phase() == RolePhase::Serving) {
            RunStart::Started(run) => run,
            RunStart::Ended => break,
            // Withdrawn, or no declaration yet: wait for a rejoin or the first declaration,
            // unless shutdown began.
            RunStart::NotServing => {
                tokio::select! {
                    () = stop.cancelled() => return,
                    _ = phases.changed() => continue,
                    Ok(()) = declared.changed() => continue,
                }
            }
        };
        if !first {
            info!("L2 pool rejoined; dialing the Stargate replicas again");
        }
        first = false;
        let tunnels = async {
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
                // D-DSC-03 (SRD PRL-05, RES-07), D-DSC-04 (SRD DSC-09, RES-03): the follower
                // keeps the list while the tunnels run; the tunnel set drains every tunnel once
                // the run ends and returns when all ended; then the follower stops too.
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
        };
        // D-PRL-02 (SRD PRL-02, DSC-07): whatever withdrew the role, the run ends: a withdrawn
        // role announces nothing, so its tunnels would only be closed by Stargate and redialed.
        // The declaration watcher's own withdraw ends the run itself, once the `withdraw` went
        // out. A withdraw by pool-link (a Stargate replica refused a hello with `pool
        // withdrawn`, its tombstone) ends it here, once the `withdraw` pool-link sent on the
        // other control streams was answered (or the withdraw timeout passed), so Stargate
        // replicas without the tombstone get it before the tunnels close. `await_withdrawn`
        // sends nothing itself. If a recreated declaration rejoined the role meanwhile (the
        // watcher applies it to live tunnels), the run is kept: the tunnels announce it.
        let end_when_withdrawn = async {
            let mut run_phases = role.phase_watch();
            loop {
                if matches!(role.phase(), RolePhase::Withdrawn { .. }) && !runs.is_withdrawing() {
                    info!(
                        generation = ?role.withdrawn_generation(),
                        "a Stargate replica refused the L2 pool as withdrawn; closing the tunnels \
                         once the other Stargate replicas took the withdraw"
                    );
                    let waited = tokio::select! {
                        waited = role.await_withdrawn(withdraw_timeout) => waited,
                        () = run.cancelled() => return,
                    };
                    match waited {
                        WithdrawnWait::NotWithdrawn => {
                            info!(
                                "the L2 pool rejoined during the refusal wait; keeping the tunnels"
                            );
                            continue;
                        }
                        WithdrawnWait::TimedOut => warn!(
                            timeout_ms = withdraw_timeout.as_millis(),
                            "not every Stargate replica acknowledged the withdraw"
                        ),
                        WithdrawnWait::Answered => {}
                    }
                    // The watcher may have rejoined the role since the wait ended: close only a
                    // role that is still withdrawn, checked under the lock the watcher's
                    // rejoin takes.
                    if runs.end_current_if(|| matches!(role.phase(), RolePhase::Withdrawn { .. })) {
                        return;
                    }
                    continue;
                }
                tokio::select! {
                    () = run.cancelled() => return,
                    _ = run_phases.changed() => {}
                }
            }
        };
        tokio::join!(tunnels, end_when_withdrawn);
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

// D-PRL-03 (SRD PRL-03, PRL-06): change-driven publication from Pylon's accounting. The runtime
// state signals every change of status or stats, as it does for the legacy registration stream.
async fn forward_load_changes(
    runtime_state: PylonRuntimeState,
    role: RelayRole,
    stop: CancellationToken,
) {
    let mut changes = runtime_state.subscribe_registration_changes();
    loop {
        tokio::select! {
            () = stop.cancelled() => return,
            changed = changes.changed() => {
                if changed.is_err() {
                    stop.cancelled().await;
                    return;
                }
                role.load_changed();
            }
        }
    }
}

// D-PRL-02 (SRD PRL-02, DSC-07): the withdrawal, visible to operators.
/// The value of `pylon_l2_withdrawn_generation`: 0 while the pool is announced (serving or
/// draining), the withdrawn declaration's generation while withdrawn, and -1 while withdrawn
/// without a generation (also while a Pylon started without a declaration file waits for one).
/// A generation above `i64::MAX` saturates.
fn withdrawn_generation_value(phase: &RolePhase, declared: bool) -> i64 {
    if !declared {
        return -1;
    }
    match phase {
        RolePhase::Withdrawn {
            generation: Some(generation),
            ..
        } => i64::try_from(*generation).unwrap_or(i64::MAX),
        RolePhase::Withdrawn {
            generation: None, ..
        } => -1,
        RolePhase::Serving | RolePhase::ReplicaDraining => 0,
    }
}

/// Keeps `pylon_l2_withdrawn_generation` in step with the relay role's phase.
async fn export_withdrawal(
    role: RelayRole,
    runs: Arc<TunnelRuns>,
    runtime_state: PylonRuntimeState,
    stop: CancellationToken,
) {
    let Some(metrics) = runtime_state.metrics() else {
        stop.cancelled().await;
        return;
    };
    let mut phases = role.phase_watch();
    let mut declared = runs.subscribe_declared();
    loop {
        metrics.observe_l2_withdrawn_generation(withdrawn_generation_value(
            &role.phase(),
            runs.is_declared(),
        ));
        tokio::select! {
            () = stop.cancelled() => return,
            _ = phases.changed() => {}
            Ok(()) = declared.changed() => {}
        }
    }
}

// D-PXY-05 (SRD PXY-08, MDL-02): readiness changes as soon as membership or the engine's state
// does.
async fn follow_membership(readiness: Arc<PoolReadiness>, stop: CancellationToken) {
    let mut status = readiness.role.status_watch();
    let mut engine = readiness.runtime_state.subscribe_registration_changes();
    readiness.refresh();
    loop {
        tokio::select! {
            () = stop.cancelled() => return,
            _ = status.changed() => readiness.refresh(),
            // The runtime state, which holds the sender, lives as long as `readiness`.
            Ok(()) = engine.changed() => readiness.refresh(),
        }
    }
}

struct DeclarationWatch {
    path: PathBuf,
    /// The replica that announces it: a changed declaration must fit its `poolHello`.
    replica_id: String,
    poll_interval: Duration,
    withdraw_timeout: Duration,
}

// D-PRL-06 (SRD DSC-11): the desired state, and every announced field, follow the mounted file.
// D-PRL-02 (SRD PRL-02, DSC-07): a deleted declaration withdraws the pool; one recreated with a
// higher generation rejoins it.
/// Reads the declaration file every poll interval, starting at once, with the same bounded,
/// strict reader as startup, for as long as the replica runs.
///
/// While the pool is announced: a declaration that differs from the one the relay role
/// announces is announced, so a change made while Pylon started, after its startup read, is
/// announced at the first poll instead of being taken for the baseline. A file that cannot be
/// read or is invalid keeps the current declaration (logged once per distinct failure); a file
/// missing on two reads in a row withdraws the pool, and the tunnels close.
///
/// While withdrawn (by this watcher, or by pool-link): a file that comes back with a generation
/// strictly above the withdrawn one (any generation after a withdrawal without one) goes to the
/// relay role, which rejoins, once the withdrawn run's tunnels have stopped (a recreation while
/// they still drain waits for them; [`rejoin`]); the tunnels are then dialed again and readiness
/// waits for a new first join. A file with an equal, lower or no generation leaves the pool
/// withdrawn (logged once per distinct reason): Stargate would refuse it, and a restart
/// announces it.
async fn watch_declaration(
    watch: DeclarationWatch,
    role: RelayRole,
    readiness: Arc<PoolReadiness>,
    runs: Arc<TunnelRuns>,
    stop: CancellationToken,
) {
    // Contents already handled, so an unchanged file is not parsed again.
    let mut last_text: Option<String> = None;
    let mut last_error: Option<String> = None;
    let mut missing = 0;
    // A recreated declaration waits for the withdrawn run's tunnels to stop.
    let mut waiting_for_drain = false;
    let mut stopped = runs.subscribe_stopped();
    let mut interval = tokio::time::interval(watch.poll_interval);
    interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        tokio::select! {
            () = stop.cancelled() => return,
            _ = interval.tick() => {}
            // Read again as soon as the withdrawn run stopped.
            Ok(()) = stopped.changed(), if waiting_for_drain => {}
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
        // D-PRL-02 (SRD PRL-02, DSC-07): a Pylon started without a declaration file is withdrawn
        // until a valid one appears; then it joins, whatever its generation.
        if !runs.is_declared() {
            let note = match read {
                Ok(read) => {
                    if last_text.as_deref() == Some(read.text.as_str()) {
                        continue;
                    }
                    last_text = Some(read.text);
                    warn_unknown_features(&watch.path, &read.unknown_features);
                    match role.set_declaration(read.declaration) {
                        Ok(()) => {
                            info!(
                                path = %watch.path.display(),
                                "L2 pool declaration appeared; joining the pool"
                            );
                            runs.declare();
                            last_error = None;
                            continue;
                        }
                        Err(error) => format!(
                            "staying withdrawn until a valid L2 pool declaration appears: the \
                             relay role refused it: {error}"
                        ),
                    }
                }
                Err(error) if error.is_not_found() => {
                    last_text = None;
                    continue;
                }
                Err(error) => {
                    last_text = None;
                    format!("staying withdrawn until a valid L2 pool declaration appears: {error}")
                }
            };
            if last_error.as_deref() != Some(note.as_str()) {
                warn!("{note}");
                last_error = Some(note);
            }
            continue;
        }
        let withdrawn = matches!(role.phase(), RolePhase::Withdrawn { .. });
        let note = match read {
            Ok(read) => {
                missing = 0;
                if last_text.as_deref() == Some(read.text.as_str()) {
                    continue;
                }
                last_text = Some(read.text);
                if withdrawn {
                    match rejoin(&watch, &role, &readiness, &runs, read.declaration) {
                        Rejoin::Rejoined => {
                            last_error = None;
                            waiting_for_drain = false;
                            continue;
                        }
                        Rejoin::AfterDrain => {
                            // Read the file again once the run stopped: the latest one rejoins.
                            last_text = None;
                            if !waiting_for_drain {
                                info!(
                                    path = %watch.path.display(),
                                    "L2 pool declaration recreated with a higher generation; \
                                     rejoining once the withdrawn tunnels have drained"
                                );
                            }
                            waiting_for_drain = true;
                            continue;
                        }
                        Rejoin::Stays(note) => {
                            waiting_for_drain = false;
                            note
                        }
                        Rejoin::NotWithdrawn => {
                            // The role rejoined meanwhile: read the file again as a change.
                            last_text = None;
                            continue;
                        }
                    }
                } else {
                    last_error = None;
                    if read.declaration == role.declaration() {
                        continue;
                    }
                    warn_unknown_features(&watch.path, &read.unknown_features);
                    // D-PRL-02 (SRD PRL-02, DSC-07): a change reaches live tunnels only. If
                    // pool-link withdrew the role and the run is ending, the file is read again
                    // and handled as a recreation once the run stopped.
                    let declaration = read.declaration;
                    match runs.apply_if_live(|| role.set_declaration(declaration)) {
                        Some(Ok(())) => {
                            info!(
                                path = %watch.path.display(),
                                "L2 pool declaration changed; announcing it"
                            );
                            continue;
                        }
                        Some(Err(error)) => format!(
                            "keeping the current L2 pool declaration: the relay role refused it: \
                             {error}"
                        ),
                        None => {
                            last_text = None;
                            continue;
                        }
                    }
                }
            }
            Err(error) if error.is_not_found() => {
                missing += 1;
                last_text = None;
                if !withdrawn && missing >= MISSING_READS_BEFORE_WITHDRAW {
                    withdraw_pool(&watch, &role, &readiness, &runs).await;
                    last_error = None;
                }
                continue;
            }
            Err(error) => {
                // A file that becomes valid again with the old contents is handled again.
                last_text = None;
                if withdrawn {
                    format!("staying withdrawn: {error}")
                } else {
                    format!("keeping the current L2 pool declaration: {error}")
                }
            }
        };
        if last_error.as_deref() != Some(note.as_str()) {
            warn!("{note}");
            last_error = Some(note);
        }
    }
}

// D-PRL-02 (SRD PRL-02, DSC-07): the pool's declaration was deleted.
/// Withdraws the pool on every Stargate replica, turns readiness off and ends the tunnels' run;
/// the watcher keeps reading the file for a rejoin.
async fn withdraw_pool(
    watch: &DeclarationWatch,
    role: &RelayRole,
    readiness: &PoolReadiness,
    runs: &TunnelRuns,
) {
    info!(
        path = %watch.path.display(),
        "L2 pool declaration deleted; withdrawing the pool"
    );
    readiness.withdraw();
    runs.begin_withdraw();
    if !role.withdraw(WITHDRAW_REASON, watch.withdraw_timeout).await {
        warn!(
            timeout_ms = watch.withdraw_timeout.as_millis(),
            "not every Stargate replica acknowledged the withdraw"
        );
    }
    // The pool is gone from every Stargate replica and this process announces nothing more:
    // close the tunnels, stay up and unready, and keep watching the file.
    runs.end_current();
    match role.withdrawn_generation() {
        Some(generation) => info!(
            generation,
            "L2 pool withdrawn; a declaration with a higher generation rejoins it"
        ),
        None => info!(
            "L2 pool withdrawn; its declaration had no generation, so only a restart rejoins it"
        ),
    }
}

/// What [`rejoin`] did with a declaration read while withdrawn.
enum Rejoin {
    /// Its generation is higher: the pool rejoined.
    Rejoined,
    /// Its generation is higher, but the withdrawn run's tunnels still drain: read it again once
    /// they stopped.
    AfterDrain,
    /// The pool stays withdrawn, for this reason.
    Stays(String),
    /// The role is not withdrawn (it rejoined meanwhile): handle the file as a change.
    NotWithdrawn,
}

// D-PRL-02 (SRD PRL-02, DSC-07): the withdraw fence on the pool side.
/// A declaration read while withdrawn: rejoins when its generation is strictly above the
/// withdrawn one and the withdrawn run's tunnels have stopped. Until they have, the rejoin
/// waits: pool-link would announce the pool again on their still-open control streams, so
/// Stargate would route new requests to tunnels that refuse them with `draining`, and
/// readiness could take a dying stream for the new first join.
fn rejoin(
    watch: &DeclarationWatch,
    role: &RelayRole,
    readiness: &PoolReadiness,
    runs: &TunnelRuns,
    declaration: PoolDeclaration,
) -> Rejoin {
    let generation = declaration.generation;
    // The phase first: `would_rejoin` is false both when the role serves and when the
    // generation is not higher.
    let RolePhase::Withdrawn {
        generation: withdrawn,
        ..
    } = role.phase()
    else {
        return Rejoin::NotWithdrawn;
    };
    if !role.would_rejoin(generation) {
        return Rejoin::Stays(match (withdrawn, generation) {
            (None, _) => "staying withdrawn: neither the withdrawn L2 pool declaration nor this \
                          one has a generation, so only a restart announces the pool again"
                .to_owned(),
            (Some(withdrawn), None) => format!(
                "staying withdrawn: the L2 pool declaration came back without a generation; a \
                 rejoin needs one above the withdrawn generation {withdrawn}"
            ),
            (Some(withdrawn), Some(generation)) => format!(
                "staying withdrawn: the L2 pool declaration came back with generation \
                 {generation}, not above the withdrawn generation {withdrawn}"
            ),
        });
    }
    // After the withdrawn run stopped, the rejoin starts a new run. While pool-link's refusal
    // wait keeps the run up, the rejoin keeps those tunnels: they announce the new
    // declaration, and the wait ends with `NotWithdrawn`. A run that is already draining is
    // waited for.
    let applied = if runs.is_stopped() {
        role.set_declaration(declaration)
    } else {
        match runs.apply_if_live(|| role.set_declaration(declaration)) {
            Some(applied) => applied,
            None => return Rejoin::AfterDrain,
        }
    };
    if let Err(error) = applied {
        return Rejoin::Stays(format!(
            "staying withdrawn: the relay role refused the recreated declaration: {error}"
        ));
    }
    if matches!(role.phase(), RolePhase::Withdrawn { .. }) {
        return Rejoin::Stays(
            "staying withdrawn: the relay role did not take the recreated declaration".to_owned(),
        );
    }
    info!(
        path = %watch.path.display(),
        generation = generation.unwrap_or_default(),
        withdrawn_generation = withdrawn.unwrap_or_default(),
        "L2 pool declaration recreated with a higher generation; rejoining the pool"
    );
    readiness.rejoin();
    Rejoin::Rejoined
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use dynamo_pool_link::client::ConnectedStargates;
    use dynamo_pool_link::control::RolePhase;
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

    struct Watched {
        dir: tempfile::TempDir,
        role: RelayRole,
        readiness: Arc<PoolReadiness>,
        runs: Arc<TunnelRuns>,
        /// The run the watcher's first withdraw ends.
        first_run: CancellationToken,
        stop: CancellationToken,
        task: tokio::task::JoinHandle<()>,
    }

    impl Watched {
        /// A relay role that announces `announced` (the declaration startup read) and a watcher
        /// of a file that now holds `file`.
        fn start(announced: &str, file: &str) -> Self {
            let dir = tempfile::tempdir().unwrap();
            std::fs::write(dir.path().join("pool.json"), file).unwrap();
            let declaration = PoolDeclaration::parse(announced, PYLON_BACKEND_KIND)
                .unwrap()
                .declaration;
            let runtime_state = PylonRuntimeState::new(InferenceServerStatus::Active, &[]);
            let role = RelayRole::builder(
                declaration,
                Arc::new(RuntimeLoadSource::new(runtime_state.clone())),
                ConnectedStargates::new(),
            )
            .build()
            .unwrap();
            let readiness = Arc::new(PoolReadiness::new(
                role.clone(),
                runtime_state,
                StartupReadiness::default(),
            ));
            let runs = Arc::new(TunnelRuns::new(true));
            let first_run = runs.begin().unwrap();
            let stop = CancellationToken::new();
            let task = tokio::spawn(watch_declaration(
                DeclarationWatch {
                    path: dir.path().join("pool.json"),
                    replica_id: "pod-1".to_owned(),
                    poll_interval: Duration::from_millis(20),
                    withdraw_timeout: Duration::from_millis(100),
                },
                role.clone(),
                readiness.clone(),
                runs.clone(),
                stop.clone(),
            ));
            Self {
                dir,
                role,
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

        fn announced_model(&self) -> String {
            self.role.declaration().models[0].name.clone()
        }

        async fn finish(self) {
            self.stop.cancel();
            self.task.await.unwrap();
        }
    }

    // D-PRL-06 (SRD DSC-11): a change made while Pylon starts, after its startup read, is not
    // taken for the baseline: the first poll announces it.
    #[tokio::test]
    async fn a_change_made_during_startup_is_announced() {
        let watched = Watched::start(POOL_A, POOL_B);
        wait_for("the startup-time change announced", || {
            watched.announced_model() == "model-b"
        })
        .await;
        watched.finish().await;
    }

    // D-PRL-06 (SRD DSC-11): the watcher reads with startup's bounded, strict reader: a change to
    // a non-UTF-8, oversize or unannounceable file keeps the current declaration; a valid change
    // after them is announced.
    #[tokio::test]
    async fn the_watcher_refuses_what_startup_would_refuse() {
        let watched = Watched::start(POOL_A, POOL_A);
        let mut non_utf8 = br#"{"models": [{"name": "model-"#.to_vec();
        non_utf8.extend([0xff, b'"', b'}', b']', b'}']);
        watched.write(non_utf8);
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert_eq!(watched.announced_model(), "model-a");

        watched.write(format!(
            "{POOL_B}{}",
            " ".repeat(crate::l2::MAX_DECLARATION_FILE_BYTES as usize)
        ));
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert_eq!(watched.announced_model(), "model-a");

        watched.write(POOL_B);
        wait_for("the valid change announced", || {
            watched.announced_model() == "model-b"
        })
        .await;
        assert_eq!(watched.role.phase(), RolePhase::Serving);
        watched.finish().await;
    }

    // D-PRL-02 (SRD PRL-02, DSC-07): a deleted declaration withdraws the pool, closes readiness
    // and shuts the tunnels down.
    #[tokio::test]
    async fn a_deleted_declaration_withdraws_the_pool() {
        let watched = Watched::start(POOL_A, POOL_A);
        std::fs::remove_file(watched.dir.path().join("pool.json")).unwrap();
        wait_for("the withdraw", || watched.first_run.is_cancelled()).await;
        assert!(matches!(watched.role.phase(), RolePhase::Withdrawn { .. }));
        assert!(watched.readiness.state.lock().withdrawn);
        assert!(!watched.readiness.readiness.is_ready());
        watched.finish().await;
    }

    fn generation_pool(generation: Option<u64>, model: &str) -> String {
        match generation {
            Some(generation) => {
                format!(r#"{{"generation": {generation}, "models": [{{"name": "{model}"}}]}}"#)
            }
            None => format!(r#"{{"models": [{{"name": "{model}"}}]}}"#),
        }
    }

    fn withdrawn_generation(watched: &Watched) -> Option<Option<u64>> {
        match watched.role.phase() {
            RolePhase::Withdrawn { generation, .. } => Some(generation),
            RolePhase::Serving | RolePhase::ReplicaDraining => None,
        }
    }

    // D-PRL-02 (SRD PRL-02, DSC-07): after a withdraw the watcher keeps reading the file. A
    // declaration that comes back with an equal, lower or no generation leaves the pool
    // withdrawn; one with a higher generation rejoins once the withdrawn run's tunnels have
    // stopped: the relay role serves it again, and readiness waits for a new first join. A later
    // deletion withdraws again, at the new generation.
    #[tokio::test]
    async fn a_recreated_declaration_rejoins_only_with_a_higher_generation() {
        let pool = generation_pool(Some(5), "model-a");
        let watched = Watched::start(&pool, &pool);
        std::fs::remove_file(watched.dir.path().join("pool.json")).unwrap();
        wait_for("the withdraw", || watched.first_run.is_cancelled()).await;
        assert_eq!(withdrawn_generation(&watched), Some(Some(5)));
        assert!(!watched.runs.has_ended(), "a withdraw is not a shutdown");

        for generation in [None, Some(5), Some(4)] {
            watched.write(generation_pool(generation, "model-b"));
            tokio::time::sleep(Duration::from_millis(100)).await;
            assert_eq!(
                withdrawn_generation(&watched),
                Some(Some(5)),
                "{generation:?} stays withdrawn"
            );
            assert!(watched.readiness.state.lock().withdrawn);
            assert_eq!(watched.announced_model(), "model-a");
        }

        // The withdrawn run's tunnels still drain: the rejoin waits for them.
        watched.write(generation_pool(Some(6), "model-b"));
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert_eq!(
            withdrawn_generation(&watched),
            Some(Some(5)),
            "waits for the drain"
        );
        assert_eq!(watched.announced_model(), "model-a");
        watched.runs.run_stopped();
        wait_for("the rejoin", || watched.role.phase() == RolePhase::Serving).await;
        assert_eq!(watched.announced_model(), "model-b");
        {
            let state = watched.readiness.state.lock();
            assert!(!state.withdrawn);
            assert!(!state.joined, "the first-join rule applies again");
        }
        assert!(!watched.readiness.readiness.is_ready());

        std::fs::remove_file(watched.dir.path().join("pool.json")).unwrap();
        wait_for("the second withdraw", || {
            withdrawn_generation(&watched) == Some(Some(6))
        })
        .await;
        watched.finish().await;
    }

    // D-PRL-02 (SRD PRL-02, DSC-07): after a withdrawal without a generation, a declaration
    // without one stays withdrawn until a restart; one with any generation rejoins (pool-link's
    // and Stargate's rule: any generation is higher than none).
    #[tokio::test]
    async fn after_a_withdrawal_without_a_generation_any_generation_rejoins() {
        let watched = Watched::start(POOL_A, POOL_A);
        std::fs::remove_file(watched.dir.path().join("pool.json")).unwrap();
        wait_for("the withdraw", || watched.first_run.is_cancelled()).await;
        assert_eq!(withdrawn_generation(&watched), Some(None));
        watched.runs.run_stopped();
        watched.write(generation_pool(None, "model-b"));
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert_eq!(
            withdrawn_generation(&watched),
            Some(None),
            "none stays withdrawn"
        );
        assert_eq!(watched.announced_model(), "model-a");
        watched.write(generation_pool(Some(9), "model-b"));
        wait_for("the rejoin", || watched.role.phase() == RolePhase::Serving).await;
        assert_eq!(watched.announced_model(), "model-b");
        watched.finish().await;
    }

    // D-PRL-02 (SRD PRL-02, DSC-07): the refusal wait closes a run only if the role is still
    // withdrawn, and a declaration reaches a live run only; both under the runs' lock. A Pylon
    // started without a declaration starts its first run once one is declared.
    #[test]
    fn a_run_ends_only_while_withdrawn_and_takes_declarations_only_while_live() {
        let runs = TunnelRuns::new(true);
        let RunStart::Started(run) = runs.begin_if(|| true) else {
            panic!("a run should start");
        };
        assert!(!runs.end_current_if(|| false), "rejoined: the run is kept");
        assert!(!run.is_cancelled());
        assert_eq!(runs.apply_if_live(|| 7), Some(7));
        assert!(runs.end_current_if(|| true));
        assert!(run.is_cancelled());
        assert_eq!(
            runs.apply_if_live(|| 7),
            None,
            "a draining run takes nothing"
        );
        runs.run_stopped();
        assert_eq!(runs.apply_if_live(|| 7), None);

        let pending = TunnelRuns::new(false);
        assert!(!pending.is_declared());
        assert!(matches!(pending.begin_if(|| true), RunStart::NotServing));
        pending.declare();
        assert!(matches!(pending.begin_if(|| true), RunStart::Started(_)));
    }

    // D-PRL-02 (SRD PRL-02, DSC-07): the value of `pylon_l2_withdrawn_generation`.
    #[test]
    fn the_withdrawn_generation_gauge_value() {
        let withdrawn = |generation| RolePhase::Withdrawn {
            reason: "test".to_owned(),
            generation,
        };
        assert_eq!(withdrawn_generation_value(&RolePhase::Serving, true), 0);
        assert_eq!(
            withdrawn_generation_value(&RolePhase::ReplicaDraining, true),
            0
        );
        assert_eq!(withdrawn_generation_value(&withdrawn(Some(5)), true), 5);
        assert_eq!(withdrawn_generation_value(&withdrawn(None), true), -1);
        assert_eq!(
            withdrawn_generation_value(&withdrawn(Some(u64::MAX)), true),
            i64::MAX
        );
        assert_eq!(
            withdrawn_generation_value(&RolePhase::Serving, false),
            -1,
            "no declaration yet"
        );
    }

    // D-PRL-02 (SRD PRL-02, DSC-07): a run starts only while the role serves and before
    // shutdown, checked under the runs' lock; a withdraw ends the current run.
    #[test]
    fn a_run_starts_only_while_serving_and_before_shutdown() {
        let runs = TunnelRuns::new(true);
        assert!(runs.is_stopped());
        assert!(matches!(runs.begin_if(|| false), RunStart::NotServing));
        assert!(runs.is_stopped(), "nothing started");
        let RunStart::Started(run) = runs.begin_if(|| true) else {
            panic!("a run should start");
        };
        assert!(!runs.is_stopped());
        runs.end_current();
        assert!(run.is_cancelled());
        runs.run_stopped();
        assert!(runs.is_stopped());
        runs.end_all();
        assert!(matches!(runs.begin_if(|| true), RunStart::Ended));
    }

    // D-PRL-02 (SRD PRL-02, DSC-07): the declaration watcher's withdraw keeps the run up until it
    // ends the run itself (after the `withdraw` went out); a withdraw that is not the watcher's
    // (here directly, as pool-link does when Stargate refuses a hello because the pool was
    // withdrawn) ends the run at once; a rejoin at a higher generation starts the next run.
    #[tokio::test]
    async fn a_withdrawn_role_ends_the_run_and_a_rejoin_starts_the_next() {
        let declaration = |generation: u64| {
            PoolDeclaration::parse(
                &format!(r#"{{"generation": {generation}, "models": [{{"name": "model-a"}}]}}"#),
                PYLON_BACKEND_KIND,
            )
            .unwrap()
            .declaration
        };
        let runtime_state = PylonRuntimeState::new(InferenceServerStatus::Active, &[]);
        let role = RelayRole::builder(
            declaration(5),
            Arc::new(RuntimeLoadSource::new(runtime_state.clone())),
            ConnectedStargates::new(),
        )
        .build()
        .unwrap();
        let handler = PylonTunnelHandler::new(
            "pod-1",
            "http://127.0.0.1:9",
            TunnelForwardingConfig {
                runtime_state,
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
        let tasks = TunnelTasks::Supervisor {
            client,
            backoff: BackoffConfig::default(),
            // Nothing listens: the tunnel keeps redialing until its run ends.
            targets: vec![ReplicaTarget::new("127.0.0.1:9", "stargate")],
            statuses: ReplicaStatuses::default(),
        };
        let runs = Arc::new(TunnelRuns::new(true));
        let stop = CancellationToken::new();
        let task = tokio::spawn(run_tunnels(
            tasks,
            runs.clone(),
            role.clone(),
            Duration::from_millis(100),
            stop.clone(),
        ));
        wait_for("the first run", || !runs.is_stopped()).await;

        // The watcher's withdraw: the run stays up until the watcher ends it.
        runs.begin_withdraw();
        assert!(role.withdraw("test", Duration::from_millis(100)).await);
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert!(!runs.is_stopped(), "up until the withdraw went out");
        runs.end_current();
        wait_for("the run ended", || runs.is_stopped()).await;
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert!(runs.is_stopped(), "no run while withdrawn");

        role.set_declaration(declaration(6)).unwrap();
        assert_eq!(role.phase(), RolePhase::Serving);
        wait_for("the next run", || !runs.is_stopped()).await;

        // A withdraw that is not the watcher's ends the run by itself.
        assert!(role.withdraw("test", Duration::from_millis(100)).await);
        wait_for("the run ended", || runs.is_stopped()).await;
        role.set_declaration(declaration(7)).unwrap();
        wait_for("the third run", || !runs.is_stopped()).await;

        runs.end_all();
        wait_for("the run ended", || runs.is_stopped()).await;
        stop.cancel();
        task.await.unwrap();
    }

    // ---------------------------------------------------------------------------------------
    // The declaration file, read with pool-link's shared reader. These are the tests of Pylon's
    // former copy of the parser, unchanged in what they expect: the shared reader keeps every
    // rule for Pylon's backend kind.
    // ---------------------------------------------------------------------------------------

    fn parse(json: &str) -> Result<dynamo_pool_link::control::ParsedDeclaration, String> {
        PoolDeclaration::parse(json, PYLON_BACKEND_KIND)
    }

    // D-PRL-01 (SRD PRL-01, DSC-04), D-PRL-06 (SRD DSC-11): every field of the shared format,
    // and `openai_http` as the default kind.
    #[test]
    fn pylon_reads_every_field_of_the_shared_format() {
        use dynamo_pool_link::names::Feature;
        use dynamo_pool_link::wire::control::DesiredState;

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
        assert_eq!(declaration.desired_state, DesiredState::Draining);
        assert_eq!(declaration.drain_deadline_unix_ms, Some(1000 + 300_000));
        assert_eq!(declaration.weight, Some(40));

        let minimal = parse(POOL_A).unwrap().declaration;
        assert_eq!(minimal.backend_kind, BackendKind::OpenAiHttp);
        assert_eq!(minimal.desired_state, DesiredState::Active);
        assert_eq!(minimal.drain_deadline_unix_ms, None);
        assert!(minimal.features.is_empty());
        assert_eq!(minimal.routing_key, None);
    }

    // D-PRL-06 (SRD DSC-11): each broken rule is refused, a Dynamo declaration included.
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
            (
                r#"{"desired_state": "draining", "models": [{"name": "a"}]}"#,
                "draining pool needs",
            ),
            (
                r#"{"drain_deadline_unix_ms": 5, "models": [{"name": "a"}]}"#,
                "need desired_state draining",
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

    // D-PRL-06 (SRD DSC-11): the reader is bounded and strict, so the watcher can never announce
    // what startup would refuse.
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

    // D-PRL-01 (SRD PRL-01, DSC-04): a declaration that cannot be announced in one poolHello is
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

    // D-PXY-05 (SRD PXY-08, MDL-02): not ready before the first join (a rollout waits for it);
    // from then on only Pylon's own state counts, so losing every Stargate replica changes
    // nothing; a close is final.
    #[test]
    fn readiness_waits_for_the_first_join_then_follows_pylon_state() {
        let mut state = ReadinessState::default();
        // Rollout: the engine serves, but no Stargate replica counts the replica yet.
        assert!(!state.update(false, true));
        assert!(!state.joined);
        // A member while the engine does not serve: joined, not ready.
        assert!(!state.update(true, false));
        assert!(state.joined);
        assert!(state.update(true, true));
        // Every Stargate replica, or the replica list, is lost: still ready.
        assert!(state.update(false, true));
        // Pylon's own state: the engine stops serving, then serves again.
        assert!(!state.update(false, false));
        assert!(state.update(false, true));
        // D-PRL-02: a withdraw turns readiness off; a rejoin starts over with the first-join
        // rule.
        state.withdrawn = true;
        assert!(!state.update(true, true));
        state.rejoin();
        assert!(
            !state.update(false, true),
            "not ready before a member again"
        );
        assert!(state.update(true, true));
        assert!(state.update(false, true));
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

    // D-PXY-05 (SRD PXY-08, MDL-02): membership stays visible per Stargate replica; a replica
    // the relay role forgets loses its series.
    #[test]
    fn membership_is_exported_per_stargate_replica() {
        let metrics = crate::PylonMetrics::new().unwrap();
        let mut exported = BTreeSet::new();
        let status = BTreeMap::from([
            ("region-a/sg-0".to_owned(), MemberState::Member),
            ("region-a/sg-1".to_owned(), MemberState::Joining),
        ]);
        export_membership(&metrics, &status, &mut exported);
        metrics.observe_l2_joined(true);
        let text = metrics.gather_text().unwrap();
        assert!(
            text.contains(r#"pylon_l2_stargate_member{stargate="region-a/sg-0"} 1"#),
            "{text}"
        );
        assert!(text.contains(r#"pylon_l2_stargate_member{stargate="region-a/sg-1"} 0"#));
        assert!(text.contains("pylon_l2_joined 1"), "{text}");

        let status = BTreeMap::from([(
            "region-a/sg-0".to_owned(),
            MemberState::NotMember {
                reason: "the control stream ended".to_owned(),
            },
        )]);
        export_membership(&metrics, &status, &mut exported);
        let text = metrics.gather_text().unwrap();
        assert!(text.contains(r#"pylon_l2_stargate_member{stargate="region-a/sg-0"} 0"#));
        assert!(!text.contains("region-a/sg-1"), "{text}");
        assert_eq!(exported, BTreeSet::from(["region-a/sg-0".to_owned()]));
    }
}
