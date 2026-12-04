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

use std::collections::{BTreeMap, HashMap};
use std::future::Future;
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use dynamo_pool_link::client::{
    BackoffConfig, ReplicaStatus, ReplicaTarget, TunnelClient, TunnelClientConfig, TunnelError,
    TunnelHandler,
};
use dynamo_pool_link::control::{
    MemberState, PoolDeclaration, RelayError, RelayRole, RelayTiming, RolePhase,
};
use dynamo_pool_link::discovery::{
    Discovery, DiscoveryConfig, DiscoveryError, DiscoveryStatus, ReplicaKey, TunnelSet, TunnelState,
};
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

use super::declaration::{DeclarationError, read_declaration, warn_unknown_features};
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
    /// The declaration read at startup ([`super::load_pool_declaration`]).
    pub declaration: PoolDeclaration,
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
        declaration: PoolDeclaration,
        replicas: StargateReplicas,
        shutdown_drain_timeout: Duration,
    ) -> Self {
        client.drain_timeout = shutdown_drain_timeout;
        Self {
            client,
            upstream_http_base_url: upstream_http_base_url.into(),
            declaration_path: declaration_path.into(),
            declaration,
            replicas,
            relay_timing: RelayTiming::default(),
            declaration_poll_interval: DEFAULT_DECLARATION_POLL_INTERVAL,
            shutdown_drain_timeout,
            drain_report_timeout: REVERSE_TUNNEL_ACCEPT_WINDOW,
            withdraw_timeout: DEFAULT_WITHDRAW_TIMEOUT,
        }
    }
}

// D-PXY-05 (SRD PXY-08, MDL-02): readiness follows membership.
/// `GET /ready` on the pool path: ready while some Stargate replica counts this replica a
/// member, the relay role is serving (not draining, not withdrawn) and shutdown has not begun.
#[derive(Debug)]
struct MembershipReadiness {
    role: RelayRole,
    readiness: StartupReadiness,
    /// Set once by shutdown or withdraw; readiness stays false from then on. The lock also
    /// orders a refresh against the close, so a late refresh cannot turn readiness back on.
    closed: Mutex<bool>,
}

impl MembershipReadiness {
    fn refresh(&self) {
        let closed = self.closed.lock();
        let member = self
            .role
            .status()
            .values()
            .any(|state| *state == MemberState::Member);
        let ready = !*closed && member && self.role.phase() == RolePhase::Serving;
        self.readiness.set_ready(ready);
    }

    fn close(&self) {
        let mut closed = self.closed.lock();
        *closed = true;
        self.readiness.set_ready(false);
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
    readiness: Arc<MembershipReadiness>,
    tunnels: CancellationToken,
    tunnels_stopped: watch::Receiver<bool>,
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
/// relay role's load source). `readiness` backs `GET /ready` and follows membership.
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

    let readiness = Arc::new(MembershipReadiness {
        role: role.clone(),
        readiness,
        closed: Mutex::new(false),
    });
    readiness.refresh();
    let tunnels = CancellationToken::new();
    let (tunnels_stopped_tx, tunnels_stopped) = watch::channel(false);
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
            let supervisor =
                ReplicaSupervisor::new(client, backoff, tunnels.clone(), statuses.clone());
            (
                TunnelOwner::Supervisor(statuses),
                TunnelTasks::Supervisor(supervisor, targets),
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
        let tunnels = tunnels.clone();
        move |stop| async move {
            tokio::join!(
                run_tunnels(
                    tunnel_tasks,
                    tunnels.clone(),
                    tunnels_stopped_tx,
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
                    tunnels,
                    stop,
                ),
            );
        }
    });

    Ok(PoolProxyHandle {
        role,
        readiness,
        tunnels,
        tunnels_stopped,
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

    /// Whether `GET /ready` currently answers 200 (D-PXY-05).
    pub fn is_ready(&self) -> bool {
        self.readiness.readiness.is_ready()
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
    /// A withdraw does not end it.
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
        self.tunnels.cancel();
        let mut stopped = self.tunnels_stopped.clone();
        if tokio::time::timeout_at(deadline, stopped.wait_for(|stopped| *stopped))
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
/// discovery follower and tunnel set.
enum TunnelTasks {
    Supervisor(
        ReplicaSupervisor<TunnelClient<PylonTunnelHandler>>,
        Vec<ReplicaTarget>,
    ),
    Discovery(Discovery, TunnelSet<PylonTunnelHandler>),
}

/// Runs the replica tunnels until `tunnels` is cancelled (shutdown or withdraw), waits for every
/// tunnel to drain, reports that on `tunnels_stopped`, and returns once `stop` is cancelled. With
/// discovery, the follower stops once the tunnels ended.
async fn run_tunnels(
    tasks: TunnelTasks,
    tunnels: CancellationToken,
    tunnels_stopped: watch::Sender<bool>,
    stop: CancellationToken,
) {
    match tasks {
        TunnelTasks::Supervisor(supervisor, targets) => {
            supervise_replicas(supervisor, targets, tunnels_stopped, stop).await;
        }
        // D-DSC-03 (SRD PRL-05, RES-07), D-DSC-04 (SRD DSC-09, RES-03), D-PRL-02 (SRD PRL-02):
        // the follower keeps the list while the tunnels run; the tunnel set drains every tunnel
        // once `tunnels` is cancelled (shutdown or withdraw) and returns when all ended. Then the
        // follower stops too: a withdrawn replica, which stays up, presents its pool token to
        // the seed no more.
        TunnelTasks::Discovery(discovery, tunnel_set) => {
            let following = stop.child_token();
            let follow = discovery.run(following.clone());
            let drive = async {
                tunnel_set.run(tunnels).await;
                following.cancel();
                tunnels_stopped.send_replace(true);
                stop.cancelled().await;
            };
            tokio::join!(follow, drive);
        }
    }
}

async fn supervise_replicas<R: ReplicaRunner>(
    mut supervisor: ReplicaSupervisor<R>,
    targets: Vec<ReplicaTarget>,
    tunnels_stopped: watch::Sender<bool>,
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
                None => break,
            },
        }
    }
    tunnels_stopped.send_replace(true);
    stop.cancelled().await;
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

// D-PXY-05 (SRD PXY-08, MDL-02): readiness changes as soon as membership does.
async fn follow_membership(readiness: Arc<MembershipReadiness>, stop: CancellationToken) {
    let mut status = readiness.role.status_watch();
    readiness.refresh();
    loop {
        tokio::select! {
            () = stop.cancelled() => return,
            _ = status.changed() => readiness.refresh(),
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
// D-PRL-02 (SRD PRL-02, DSC-07): a deleted declaration withdraws the pool.
/// Reads the declaration file every poll interval, starting at once, with the same bounded,
/// strict reader as startup. A declaration that differs from the one the relay role announces
/// is announced; so a change made while Pylon started, after its startup read, is announced at
/// the first poll instead of being taken for the baseline. A file that cannot be read or is
/// invalid keeps the current declaration (logged once per distinct failure); a file missing on
/// two reads in a row withdraws the pool.
async fn watch_declaration(
    watch: DeclarationWatch,
    role: RelayRole,
    readiness: Arc<MembershipReadiness>,
    tunnels: CancellationToken,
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
            tokio::task::spawn_blocking(move || read_declaration(&path, &replica_id)).await
        };
        let read = match read {
            Ok(read) => read,
            Err(error) => Err(DeclarationError::Read {
                path: watch.path.display().to_string(),
                source: std::io::Error::other(error),
            }),
        };
        let error = match read {
            Ok(read) => {
                missing = 0;
                last_error = None;
                if last_text.as_deref() == Some(read.text.as_str()) {
                    continue;
                }
                last_text = Some(read.text);
                if read.declaration == role.declaration() {
                    continue;
                }
                warn_unknown_features(&watch.path, &read.unknown_features);
                match role.set_declaration(read.declaration) {
                    Ok(()) => {
                        info!(
                            path = %watch.path.display(),
                            "L2 pool declaration changed; announcing it"
                        );
                        continue;
                    }
                    Err(error) => format!("the relay role refused it: {error}"),
                }
            }
            Err(error) if error.is_not_found() => {
                missing += 1;
                last_text = None;
                if missing >= MISSING_READS_BEFORE_WITHDRAW {
                    break;
                }
                continue;
            }
            Err(error) => {
                // A file that becomes valid again with the old contents is handled again.
                last_text = None;
                error.to_string()
            }
        };
        if last_error.as_deref() != Some(error.as_str()) {
            warn!(%error, "keeping the current L2 pool declaration");
            last_error = Some(error);
        }
    }
    info!(
        path = %watch.path.display(),
        "L2 pool declaration deleted; withdrawing the pool"
    );
    readiness.close();
    if !role.withdraw(WITHDRAW_REASON, watch.withdraw_timeout).await {
        warn!(
            timeout_ms = watch.withdraw_timeout.as_millis(),
            "not every Stargate replica acknowledged the withdraw"
        );
    }
    // The pool is gone from every Stargate replica; this process announces nothing more, so it
    // closes its tunnels and stays up, unready, until it is stopped.
    tunnels.cancel();
    stop.cancelled().await;
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use dynamo_pool_link::client::ConnectedStargates;
    use dynamo_pool_link::control::RolePhase;
    use stargate_proto::pb::InferenceServerStatus;

    use super::*;
    use crate::l2::parse_pool_declaration;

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
        let (stopped_tx, mut stopped) = watch::channel(false);
        let stop = CancellationToken::new();
        let supervisor = tokio::spawn(supervise_replicas(
            ReplicaSupervisor::new(runner.clone(), backoff, tunnels.clone(), statuses.clone()),
            vec![flaky.clone(), steady.clone()],
            stopped_tx,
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
        tokio::time::timeout(Duration::from_secs(5), stopped.wait_for(|stopped| *stopped))
            .await
            .expect("the tunnels drained")
            .unwrap();
        stop.cancel();
        supervisor.await.unwrap();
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
        readiness: Arc<MembershipReadiness>,
        tunnels: CancellationToken,
        stop: CancellationToken,
        task: tokio::task::JoinHandle<()>,
    }

    impl Watched {
        /// A relay role that announces `announced` (the declaration startup read) and a watcher
        /// of a file that now holds `file`.
        fn start(announced: &str, file: &str) -> Self {
            let dir = tempfile::tempdir().unwrap();
            std::fs::write(dir.path().join("pool.json"), file).unwrap();
            let (declaration, _) = parse_pool_declaration(announced).unwrap();
            let role = RelayRole::builder(
                declaration,
                Arc::new(RuntimeLoadSource::new(PylonRuntimeState::new(
                    InferenceServerStatus::Active,
                    &[],
                ))),
                ConnectedStargates::new(),
            )
            .build()
            .unwrap();
            let readiness = Arc::new(MembershipReadiness {
                role: role.clone(),
                readiness: StartupReadiness::default(),
                closed: Mutex::new(false),
            });
            let tunnels = CancellationToken::new();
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
                tunnels.clone(),
                stop.clone(),
            ));
            Self {
                dir,
                role,
                readiness,
                tunnels,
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
            " ".repeat(crate::l2::MAX_POOL_DECLARATION_BYTES as usize)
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
        wait_for("the withdraw", || watched.tunnels.is_cancelled()).await;
        assert!(matches!(watched.role.phase(), RolePhase::Withdrawn { .. }));
        assert!(*watched.readiness.closed.lock());
        assert!(!watched.readiness.readiness.is_ready());
        watched.finish().await;
    }
}
