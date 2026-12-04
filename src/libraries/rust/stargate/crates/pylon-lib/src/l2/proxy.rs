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

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use dynamo_pool_link::client::{
    ReplicaStatus, ReplicaTarget, TunnelClient, TunnelClientConfig, TunnelError,
};
use dynamo_pool_link::control::{
    MemberState, PoolDeclaration, RelayError, RelayRole, RelayTiming, RolePhase,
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

use super::declaration::parse_declaration_text;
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

// D-DSC-03 (SRD PRL-05, RES-07): the seam for discovery. A follower publishes the listed
// replicas; the proxy dials every one and drains the ones that leave the list.
/// The Stargate replicas the pool proxy dials.
#[derive(Debug, Clone)]
pub enum StargateReplicas {
    /// A fixed list: the configured seeds (`--l2-seed`). This slice's only source.
    Static(Vec<ReplicaTarget>),
    /// A live list published by a discovery follower (pool-link's WatchStargates v2 follower,
    /// D-DSC-03, is built in a parallel slice). Every listed replica is dialed; one that leaves
    /// the list is drained (its in-flight requests finish, new streams are refused with
    /// `draining`). When the sender is dropped the last list stays (D-DSC-04).
    Watch(watch::Receiver<Vec<ReplicaTarget>>),
}

impl StargateReplicas {
    fn current(&mut self) -> Vec<ReplicaTarget> {
        match self {
            Self::Static(targets) => targets.clone(),
            Self::Watch(receiver) => receiver.borrow_and_update().clone(),
        }
    }

    /// Waits for the next list; never completes for a static list or a closed watch.
    async fn changed(&mut self) -> Vec<ReplicaTarget> {
        match self {
            Self::Static(_) => std::future::pending().await,
            Self::Watch(receiver) => {
                if receiver.changed().await.is_err() {
                    return std::future::pending().await;
                }
                receiver.borrow_and_update().clone()
            }
        }
    }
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
    #[error("no Stargate replica to dial: set --l2-seed")]
    NoReplicas,
}

// D-PXY-01 (SRD PXY-01, RES-07), D-PRL-01..06: everything the projected-token path needs.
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

/// The running projected-token pool path. Dropping it aborts every task; call
/// [`Self::shutdown`] for the graceful drain.
pub struct PoolProxyHandle {
    role: RelayRole,
    readiness: Arc<MembershipReadiness>,
    tunnels: CancellationToken,
    tunnels_stopped: watch::Receiver<bool>,
    statuses: ReplicaStatuses,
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
/// Fails, starting nothing, when the client configuration, a static replica target, the
/// declaration or the relay timing is invalid.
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
    if let StargateReplicas::Static(targets) = &replicas {
        if targets.is_empty() {
            return Err(PoolProxyError::NoReplicas);
        }
        for target in targets {
            target.validate()?;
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
    let statuses = ReplicaStatuses::default();
    info!(
        replica_id = %replica_id,
        incarnation,
        replicas = ?replicas.current(),
        declaration = %declaration_path.display(),
        "starting the L2 pool proxy (projected-token path)"
    );

    let root = OwnedTask::spawn("L2 pool proxy", {
        let role = role.clone();
        let readiness = readiness.clone();
        let tunnels = tunnels.clone();
        let statuses = statuses.clone();
        move |stop| async move {
            tokio::join!(
                supervise_replicas(
                    client,
                    replicas,
                    tunnels.clone(),
                    statuses,
                    tunnels_stopped_tx,
                    stop.clone(),
                ),
                forward_load_changes(runtime_state, role.clone(), stop.clone()),
                follow_membership(readiness.clone(), stop.clone()),
                watch_declaration(
                    DeclarationWatch {
                        path: declaration_path,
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
        statuses,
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

    /// The status of the tunnel to each Stargate replica being dialed.
    pub fn replica_statuses(&self) -> Vec<(ReplicaTarget, ReplicaStatus)> {
        self.statuses
            .lock()
            .iter()
            .map(|(target, status)| (target.clone(), status.borrow().clone()))
            .collect()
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

// D-PXY-01 (SRD PXY-01, RES-07), D-DSC-03 (SRD PRL-05, RES-07): one long-running tunnel per
// listed Stargate replica, each reconnecting with pool-link's jittered backoff.
async fn supervise_replicas(
    client: TunnelClient<PylonTunnelHandler>,
    mut replicas: StargateReplicas,
    tunnels: CancellationToken,
    statuses: ReplicaStatuses,
    tunnels_stopped: watch::Sender<bool>,
    stop: CancellationToken,
) {
    let mut running: HashMap<ReplicaTarget, CancellationToken> = HashMap::new();
    let mut tasks = JoinSet::new();
    let mut targets = replicas.current();
    loop {
        reconcile(
            &client,
            &targets,
            &tunnels,
            &mut running,
            &statuses,
            &mut tasks,
        );
        tokio::select! {
            biased;
            () = stop.cancelled() => return,
            () = tunnels.cancelled() => break,
            next = replicas.changed() => targets = next,
            Some(joined) = tasks.join_next(), if !tasks.is_empty() => log_join(joined),
        }
    }
    // Shutdown or withdraw: every tunnel drains (each run returns after its drain).
    loop {
        tokio::select! {
            biased;
            () = stop.cancelled() => return,
            joined = tasks.join_next() => match joined {
                Some(joined) => log_join(joined),
                None => break,
            },
        }
    }
    tunnels_stopped.send_replace(true);
    stop.cancelled().await;
}

/// Starts a tunnel for every listed replica without one and drains the tunnels of replicas no
/// longer listed. A malformed target from a live list is logged and skipped.
fn reconcile(
    client: &TunnelClient<PylonTunnelHandler>,
    targets: &[ReplicaTarget],
    tunnels: &CancellationToken,
    running: &mut HashMap<ReplicaTarget, CancellationToken>,
    statuses: &ReplicaStatuses,
    tasks: &mut JoinSet<()>,
) {
    running.retain(|target, token| {
        let keep = targets.contains(target);
        if !keep {
            info!(server_name = %target.server_name, dial_addr = %target.dial_addr, "Stargate replica left the list; draining its tunnel");
            token.cancel();
            statuses.lock().remove(target);
        }
        keep
    });
    for target in targets {
        if running.contains_key(target) {
            continue;
        }
        match client.replica(target.clone()) {
            Ok((tunnel, status)) => {
                let token = tunnels.child_token();
                statuses.lock().insert(target.clone(), status);
                tasks.spawn(tunnel.run(token.clone()));
                running.insert(target.clone(), token);
            }
            Err(error) => warn!(
                server_name = %target.server_name,
                dial_addr = %target.dial_addr,
                %error,
                "skipping a Stargate replica with an invalid target"
            ),
        }
    }
}

fn log_join(joined: Result<(), JoinError>) {
    if let Err(error) = joined
        && error.is_panic()
    {
        warn!("L2 replica tunnel task panicked");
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
    poll_interval: Duration,
    withdraw_timeout: Duration,
}

// D-PRL-06 (SRD DSC-11): the desired state, and every announced field, follow the mounted file.
// D-PRL-02 (SRD PRL-02, DSC-07): a deleted declaration withdraws the pool.
async fn watch_declaration(
    watch: DeclarationWatch,
    role: RelayRole,
    readiness: Arc<MembershipReadiness>,
    tunnels: CancellationToken,
    stop: CancellationToken,
) {
    let mut last = tokio::fs::read(&watch.path).await.ok();
    let mut missing = 0;
    let mut interval = tokio::time::interval(watch.poll_interval);
    interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    interval.tick().await;
    loop {
        tokio::select! {
            () = stop.cancelled() => return,
            _ = interval.tick() => {}
        }
        match tokio::fs::read(&watch.path).await {
            Ok(contents) => {
                missing = 0;
                if last.as_ref() == Some(&contents) {
                    continue;
                }
                let text = String::from_utf8_lossy(&contents).into_owned();
                last = Some(contents);
                match parse_declaration_text(&watch.path, &text) {
                    Ok(declaration) => match role.set_declaration(declaration) {
                        Ok(()) => info!(
                            path = %watch.path.display(),
                            "L2 pool declaration changed; announcing it"
                        ),
                        Err(error) => warn!(
                            %error,
                            "L2 relay role refused the changed declaration; keeping the current one"
                        ),
                    },
                    Err(error) => warn!(
                        %error,
                        "keeping the current L2 pool declaration"
                    ),
                }
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                missing += 1;
                if missing >= MISSING_READS_BEFORE_WITHDRAW {
                    break;
                }
            }
            Err(error) => warn!(
                path = %watch.path.display(),
                %error,
                "cannot read the L2 pool declaration; keeping the current one"
            ),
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
