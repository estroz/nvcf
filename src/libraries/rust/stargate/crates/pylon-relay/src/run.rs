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

//! The relay's assembly and its lifecycle: pool-link's relay core on control streams to every
//! Stargate replica, the feed from every proxy in the roster, and the declaration file's watch
//! (SDD 3.6, D-PRL-09, D-PRL-01, D-PRL-02, D-PRL-03; SDD 3.5, D-PXY-15; SDD 3.7, D-DSC-03,
//! D-DSC-04, D-DSC-05; SDD 5, D-DEP-12). SRD PRL-01, PRL-02, PRL-03, PRL-07, PRL-10, PSA-10,
//! DSC-05, DSC-07, MDL-16.
//!
//! [`start`] follows pool-link's assembly (`docs/relay.md`): a `relay::Relay` built from the
//! declaration with the pool-wide state source, as the control-stream hook of a tunnel client
//! whose handler serves no requests (`relay::NoRequests`); the client's tunnels from a
//! `discovery::TunnelSet` that follows the environment's replica list (or one `ReplicaTunnel`,
//! for tests and single-replica setups); and the feed client over the proxy roster
//! (`Relay::run_feed`). Everything runs on tasks tied to the relay's shutdown.
//!
//! The declaration's lifecycle is the embedded role's, moved to the relay (D-PRL-02; pool-link
//! `relay` docs, "the flows are the embedded role's, unchanged"):
//!
//! - The file is read every `declaration_poll` (5 s) on the blocking pool, outside the loop, so
//!   a read that hangs never delays the shutdown. A changed, valid file is announced
//!   (`Relay::set_declaration`, and the state source's declared names follow); an invalid one is
//!   logged once and the last good declaration kept.
//! - Missing on two polls in a row, the declaration is deleted: the relay sends `withdraw` on
//!   every stream (`Relay::withdraw`, bounded by `withdraw_timeout`), closes its tunnels and keeps
//!   reading the file. A declaration that comes back with a higher generation (any after a
//!   withdrawal without one; `Relay::would_rejoin`) rejoins: the tunnels are dialed again, with
//!   discovery after waiting up to [`REJOIN_LIST_WAIT`] for the seed's fresh list.
//! - A Stargate replica that refuses the announcement with `pool withdrawn` (a sibling relay
//!   replica read the deletion first) withdraws the relay on its own; the loop waits for the
//!   other streams' answers (`Relay::await_withdrawn`, which sends nothing) and closes the
//!   tunnels, unless a declaration read meanwhile rejoined.
//! - A declaration file that does not exist at start, in a directory that does (a ConfigMap
//!   volume without the key), starts the relay withdrawn as `undeclared`: nothing is dialed until
//!   a valid declaration appears.
//! - The relay replica's own shutdown (SIGTERM) finishes its streams and withdraws nothing: the
//!   pool is not going away, and the other relay replicas keep it published (D-PRL-02, D-PRL-04).
//!
//! Readiness ([`RelayHandle::is_ready`], D-PRL-09): the relay replica has a declaration and has
//! been a member of at least one Stargate replica (`Relay::has_joined`, sticky), so a rollout
//! waits for a new replica to join, and a Stargate or discovery outage never makes every relay
//! replica unready (D-DSC-04).
//!
//! Compatibility kept: this is the Dynamo relay's assembly and declaration lifecycle
//! (ai-dynamo/dynamo `lib/global/l2-relay/src/run.rs`), copied with the backend kind
//! `openai_http` ([`BACKEND_KIND`]), so both relays treat a declaration file alike.
//!
//! Design note (D-DEP-01): the assembly and the declaration lifecycle need neither Kubernetes
//! nor the Dynamo runtime; they are candidates for pool-link's `relay` module (one copy instead
//! of two). They stay in each binary for this slice, as the Dynamo relay has them.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use dynamo_pool_link::client::{
    ConnectedStargates, ReplicaStatus, ReplicaTarget, TunnelClient, TunnelClientConfig,
};
use dynamo_pool_link::control::{
    DeclarationFileError, PoolDeclaration, REFUSAL_OTHER, REFUSAL_POOL_WITHDRAWN, ReadDeclaration,
    read_declaration, refusal_code,
};
use dynamo_pool_link::discovery::{
    Discovery, DiscoveryConfig, DiscoveryStatus, ReplicaKey, TunnelSet, TunnelState,
};
use dynamo_pool_link::feed::{FeedClient, FeedClientConfig};
use dynamo_pool_link::names::BackendKind;
use dynamo_pool_link::relay::{
    MemberState, NoRequests, PoolStateSource, ProxyRoster, Relay, RelayPhase, RelayTiming,
    WithdrawalCause, WithdrawnWait,
};
use tokio::sync::watch;
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;

use crate::config::StargateTarget;

/// The backend kind of every pool this relay serves: an OpenAI-compatible HTTP engine behind
/// Pylon (D-PRL-07). A declaration of another kind is refused.
pub const BACKEND_KIND: BackendKind = BackendKind::OpenAiHttp;

/// How often the declaration file is read for changes (5 s).
pub const DEFAULT_DECLARATION_POLL: Duration = Duration::from_secs(5);
/// Longest the deletion waits for Stargate to answer `withdraw` (2 s).
pub const DEFAULT_WITHDRAW_TIMEOUT: Duration = Duration::from_secs(2);
/// Consecutive polls that must find the declaration file missing before it counts as deleted.
pub const DELETION_POLLS: u32 = 2;
/// Longest a rejoin waits for the discovery seed's fresh replica list before it dials the list
/// kept from before the withdraw (5 s).
pub const REJOIN_LIST_WAIT: Duration = Duration::from_secs(5);

/// What [`start`] runs.
#[derive(Debug, Clone)]
pub struct RelayStartOptions {
    /// The pool declaration file.
    pub declaration: PathBuf,
    /// The tunnel client's configuration: this relay replica's ID, its Stargate token and trust.
    pub client: TunnelClientConfig,
    /// The Stargate replicas to hold control streams with.
    pub target: StargateTarget,
    /// The feed client's configuration (its token and the proxies' trust).
    pub feed: FeedClientConfig,
    /// The relay's timing.
    pub timing: RelayTiming,
    /// How often the declaration file is read.
    pub declaration_poll: Duration,
    /// Longest wait for Stargate's answers to `withdraw`.
    pub withdraw_timeout: Duration,
}

impl RelayStartOptions {
    /// Options with the default timings.
    pub fn new(
        declaration: PathBuf,
        client: TunnelClientConfig,
        target: StargateTarget,
        feed: FeedClientConfig,
    ) -> Self {
        Self {
            declaration,
            client,
            target,
            feed,
            timing: RelayTiming::default(),
            declaration_poll: DEFAULT_DECLARATION_POLL,
            withdraw_timeout: DEFAULT_WITHDRAW_TIMEOUT,
        }
    }
}

// D-DSC-03 (SRD PRL-05), D-PXY-01 (SRD PXY-01): what the relay's tunnels follow, observable.
/// The Stargate replicas the relay's tunnels go to, for status and metrics. Cheap to clone.
#[derive(Clone)]
pub enum RelayLinks {
    /// One replica: its tunnel's status, reported under its server name.
    Replica {
        /// The key the tunnel is reported under.
        key: ReplicaKey,
        /// The tunnel's status.
        status: watch::Receiver<ReplicaStatus>,
    },
    /// The environment's replica list and one tunnel per listed replica.
    Discovery {
        /// The replica-list follower.
        discovery: Discovery,
        /// The tunnel set it drives.
        tunnels: TunnelSet<NoRequests>,
    },
}

impl RelayLinks {
    /// What is done about each Stargate replica.
    pub fn tunnels(&self) -> BTreeMap<ReplicaKey, TunnelState> {
        match self {
            Self::Replica { key, status } => {
                BTreeMap::from([(key.clone(), TunnelState::Running(status.borrow().clone()))])
            }
            Self::Discovery { tunnels, .. } => tunnels.status(),
        }
    }

    /// The replica-list follower, with a discovery seed.
    pub fn discovery(&self) -> Option<&Discovery> {
        match self {
            Self::Replica { .. } => None,
            Self::Discovery { discovery, .. } => Some(discovery),
        }
    }
}

// D-PRL-09 (SRD PRL-01): the relay replica's readiness.
/// Whether `relay` is ready: it has a declaration and has been a member of at least one
/// Stargate replica (sticky).
pub fn is_ready(relay: &Relay) -> bool {
    relay.has_joined()
        && !matches!(
            relay.withdrawal(),
            Some(withdrawal) if withdrawal.cause == WithdrawalCause::Undeclared
        )
}

/// The running relay. Dropping it stops everything at once (as a shutdown does).
pub struct RelayHandle {
    relay: Relay,
    links: RelayLinks,
    shutdown: CancellationToken,
    task: Option<JoinHandle<()>>,
    feed: Option<JoinHandle<()>>,
}

impl Drop for RelayHandle {
    fn drop(&mut self) {
        self.shutdown.cancel();
    }
}

impl RelayHandle {
    /// The relay core: its declaration, phase, membership, counters and view.
    pub fn relay(&self) -> &Relay {
        &self.relay
    }

    /// The tunnels and the follower.
    pub fn links(&self) -> &RelayLinks {
        &self.links
    }

    /// Whether the relay replica is ready ([`is_ready`]).
    pub fn is_ready(&self) -> bool {
        is_ready(&self.relay)
    }

    /// Shuts the relay replica down: its streams finish and nothing is withdrawn (D-PRL-02).
    /// Waits until the tunnels have ended.
    pub async fn stop(mut self) {
        self.shutdown.cancel();
        if let Some(task) = self.task.take() {
            let _ = task.await;
        }
        if let Some(feed) = self.feed.take() {
            let _ = feed.await;
        }
    }

    /// Waits until the relay ends (its shutdown token was cancelled and the tunnels ended).
    pub async fn wait(mut self) {
        if let Some(task) = self.task.take() {
            let _ = task.await;
        }
        if let Some(feed) = self.feed.take() {
            let _ = feed.await;
        }
    }
}

/// Where [`Links::run`] sends the tunnels.
enum Links {
    Replica {
        client: TunnelClient<NoRequests>,
        target: ReplicaTarget,
        status: watch::Sender<ReplicaStatus>,
    },
    Discovery {
        discovery: Discovery,
        tunnels: TunnelSet<NoRequests>,
    },
}

impl Links {
    // D-DSC-04 (SRD DSC-09, RES-03): the follower and the tunnel set run side by side.
    /// Runs until `shutdown` is cancelled and every tunnel has ended; can run again afterwards.
    /// With `fresh_list` (a rejoin), waits up to [`REJOIN_LIST_WAIT`] for the seed's first answer.
    async fn run(&self, shutdown: CancellationToken, fresh_list: bool) {
        match self {
            Self::Replica {
                client,
                target,
                status,
            } => {
                let (replica, mut current) = match client.replica(target.clone()) {
                    Ok(created) => created,
                    Err(error) => {
                        tracing::error!(%error, "cannot dial the Stargate replica");
                        return;
                    }
                };
                let run = replica.run(shutdown);
                tokio::pin!(run);
                let mut forwarding = true;
                loop {
                    tokio::select! {
                        _ = &mut run => break,
                        changed = current.changed(), if forwarding => {
                            if changed.is_err() {
                                forwarding = false;
                                continue;
                            }
                            status.send_replace(current.borrow_and_update().clone());
                        }
                    }
                }
                status.send_replace(current.borrow().clone());
            }
            Self::Discovery { discovery, tunnels } => {
                let follow = discovery.run(shutdown.clone());
                tokio::pin!(follow);
                if fresh_list {
                    let mut status = discovery.status_watch();
                    let live =
                        status.wait_for(|status| matches!(status, DiscoveryStatus::Live { .. }));
                    tokio::select! {
                        () = &mut follow => return,
                        _ = live => {}
                        () = tokio::time::sleep(REJOIN_LIST_WAIT) => {}
                    }
                }
                tokio::join!(follow, tunnels.run(shutdown));
            }
        }
    }
}

fn declaration_dir(path: &Path) -> &Path {
    match path.parent() {
        Some(dir) if !dir.as_os_str().is_empty() => dir,
        _ => Path::new("."),
    }
}

// D-PRL-01 (SRD PRL-01, DSC-04), D-PRL-02 (SRD PRL-02, DSC-07): the declaration at start.
/// Reads the declaration at start: `Some` when valid; `None` when the file does not exist but its
/// directory does (the relay starts undeclared); an error otherwise (a mistyped path, a volume
/// never mounted, a file that is not a valid declaration).
pub fn read_initial_declaration(
    path: &Path,
    replica_id: &str,
) -> anyhow::Result<Option<PoolDeclaration>> {
    match read_declaration(path, BACKEND_KIND, replica_id) {
        Ok(read) => {
            if !read.unknown_features.is_empty() {
                tracing::warn!(
                    unknown = ?read.unknown_features,
                    "the pool declaration names features this build does not know; they are \
                     not announced"
                );
            }
            Ok(Some(read.declaration))
        }
        Err(error)
            if error.is_not_found()
                && std::fs::metadata(declaration_dir(path)).is_ok_and(|meta| meta.is_dir()) =>
        {
            tracing::warn!(
                path = %path.display(),
                "the pool declaration does not exist yet; the relay announces nothing until it \
                 appears"
            );
            Ok(None)
        }
        Err(error) => Err(error.into()),
    }
}

// D-PRL-09 (SRD PRL-01, PRL-03, PRL-07, PSA-10): the relay, assembled as pool-link documents it.
/// Starts the relay: reads the declaration (see [`read_initial_declaration`]), builds the relay
/// core over `source`, the tunnel client and its links, the feed over `roster`, and the task
/// that runs the tunnels and watches the declaration, until `shutdown`. Sends the declared model
/// names to `declared` now and on every change (the pool-wide state source follows them). Must be
/// called inside a Tokio runtime; spawns two tasks.
pub fn start(
    options: RelayStartOptions,
    source: Arc<dyn PoolStateSource>,
    roster: Arc<dyn ProxyRoster>,
    declared: watch::Sender<Vec<String>>,
    shutdown: CancellationToken,
) -> anyhow::Result<RelayHandle> {
    let replica_id = options.client.replica_id.clone();
    let declaration = read_initial_declaration(&options.declaration, &replica_id)?;
    let connected = ConnectedStargates::new();
    let builder = match declaration {
        Some(declaration) => Relay::builder(declaration, source, connected.clone()),
        None => Relay::builder_undeclared(BACKEND_KIND, source, connected.clone()),
    };
    let mut builder = builder.timing(options.timing.clone());
    if let Some(token) = options.client.token.clone() {
        builder = builder.token(token);
    }
    let relay = builder.build()?;
    declared.send_replace(model_names(&relay.declaration()));

    let client = TunnelClient::new(options.client.clone(), NoRequests)?
        .with_connected_stargates(connected)
        .with_control_hook(relay.hook());
    let (links, view) = match options.target.clone() {
        StargateTarget::Replica(target) => {
            let key = ReplicaKey {
                region: String::new(),
                id: target.server_name.clone(),
            };
            client.replica(target.clone())?;
            let (status, shown) = watch::channel(ReplicaStatus::Idle);
            (
                Links::Replica {
                    client,
                    target,
                    status,
                },
                RelayLinks::Replica { key, status: shown },
            )
        }
        StargateTarget::Discovery(config) => {
            let discovery = discovery_follower(config)?;
            let tunnels = TunnelSet::new(client, discovery.subscribe());
            (
                Links::Discovery {
                    discovery: discovery.clone(),
                    tunnels: tunnels.clone(),
                },
                RelayLinks::Discovery { discovery, tunnels },
            )
        }
    };

    // D-PXY-15 (SRD PXY-07, PRL-07): the relay dials every proxy in the roster.
    let feed_client = FeedClient::new(options.feed.clone())?;
    let feed = tokio::spawn({
        let relay = relay.clone();
        let shutdown = shutdown.clone();
        async move {
            relay
                .run_feed(&feed_client, roster.as_ref(), shutdown)
                .await
        }
    });

    let task = tokio::spawn(run_relay(RelayTask {
        links,
        relay: relay.clone(),
        declared,
        watcher: DeclarationWatcher::new(options.declaration.clone(), replica_id),
        shutdown: shutdown.clone(),
        declaration_poll: options.declaration_poll,
        withdraw_timeout: options.withdraw_timeout,
    }));
    Ok(RelayHandle {
        relay,
        links: view,
        shutdown,
        task: Some(task),
        feed: Some(feed),
    })
}

/// The declared model names, in declaration order.
pub fn model_names(declaration: &PoolDeclaration) -> Vec<String> {
    declaration
        .models
        .iter()
        .map(|model| model.name.clone())
        .collect()
}

fn discovery_follower(config: DiscoveryConfig) -> anyhow::Result<Discovery> {
    Ok(Discovery::new(config)?)
}

/// What a poll of the declaration file found.
#[derive(Debug)]
enum DeclarationEvent {
    /// Same contents as last time, or missing fewer than [`DELETION_POLLS`] times.
    Unchanged,
    /// New, valid contents.
    Changed(PoolDeclaration),
    /// New contents that are not a valid declaration; the last good one stays.
    Invalid(String),
    /// Missing on [`DELETION_POLLS`] polls in a row (reported once per disappearance).
    Deleted,
}

/// The result of one read of the declaration file.
type DeclarationRead = Result<ReadDeclaration, DeclarationFileError>;

// D-PRL-01 (SRD PRL-01, DSC-04), D-PRL-02 (SRD PRL-02): the mounted declaration, watched by
// polling, each read on the blocking pool.
#[derive(Debug)]
struct DeclarationWatcher {
    path: PathBuf,
    replica_id: String,
    last: Option<String>,
    last_error: Option<String>,
    missing: u32,
}

impl DeclarationWatcher {
    fn new(path: PathBuf, replica_id: String) -> Self {
        Self {
            path,
            replica_id,
            last: None,
            last_error: None,
            missing: 0,
        }
    }

    fn start_read(&self) -> JoinHandle<DeclarationRead> {
        let (path, replica_id) = (self.path.clone(), self.replica_id.clone());
        tokio::task::spawn_blocking(move || read_declaration(&path, BACKEND_KIND, &replica_id))
    }

    fn apply(&mut self, read: Result<DeclarationRead, tokio::task::JoinError>) -> DeclarationEvent {
        let read = match read {
            Ok(read) => read,
            Err(error) => return DeclarationEvent::Invalid(error.to_string()),
        };
        match read {
            Err(error) if error.is_not_found() => {
                self.missing += 1;
                if self.missing == DELETION_POLLS {
                    self.last = None;
                    DeclarationEvent::Deleted
                } else {
                    DeclarationEvent::Unchanged
                }
            }
            Err(error) => {
                self.missing = 0;
                let message = error.to_string();
                if self.last_error.as_deref() == Some(message.as_str()) {
                    return DeclarationEvent::Unchanged;
                }
                self.last_error = Some(message.clone());
                DeclarationEvent::Invalid(message)
            }
            Ok(read) => {
                self.missing = 0;
                self.last_error = None;
                if self.last.as_deref() == Some(read.text.as_str()) {
                    return DeclarationEvent::Unchanged;
                }
                self.last = Some(read.text);
                DeclarationEvent::Changed(read.declaration)
            }
        }
    }
}

// D-DEP-12 (SRD MDL-16, OBS-11): each refusal is logged on its first appearance, once per change
// of reason, never once per retry.
#[derive(Debug, Default)]
struct RefusalLog {
    logged: BTreeMap<String, String>,
}

impl RefusalLog {
    fn observe(&mut self, status: &BTreeMap<String, MemberState>) -> Vec<(String, String)> {
        self.logged.retain(|stargate_id, _| {
            status
                .get(stargate_id)
                .is_some_and(|state| *state != MemberState::Member)
        });
        let mut logged = Vec::new();
        for (stargate_id, state) in status {
            let MemberState::NotMember { reason } = state else {
                continue;
            };
            if self.logged.get(stargate_id) == Some(reason) {
                continue;
            }
            let code = refusal_code(reason);
            if code == REFUSAL_OTHER || code == REFUSAL_POOL_WITHDRAWN {
                tracing::info!(%stargate_id, %reason, refusal = code, "a Stargate replica does not count this relay replica a member");
            } else {
                tracing::warn!(
                    %stargate_id,
                    %reason,
                    refusal = code,
                    "a Stargate replica refuses this pool's relay ({code}: {reason}); it routes \
                     nothing to the pool until its configuration or identity is fixed"
                );
            }
            self.logged.insert(stargate_id.clone(), reason.clone());
            logged.push((stargate_id.clone(), reason.clone()));
        }
        logged
    }
}

/// Everything the relay's task owns.
struct RelayTask {
    links: Links,
    relay: Relay,
    declared: watch::Sender<Vec<String>>,
    watcher: DeclarationWatcher,
    shutdown: CancellationToken,
    declaration_poll: Duration,
    withdraw_timeout: Duration,
}

/// Waits for the read in progress, if any; never completes otherwise.
async fn read_done(
    reading: &mut Option<JoinHandle<DeclarationRead>>,
) -> Result<DeclarationRead, tokio::task::JoinError> {
    match reading {
        Some(read) => read.await,
        None => std::future::pending().await,
    }
}

/// What a declaration read means for the tunnels.
enum Applied {
    Continue,
    Withdraw,
    Refused(String),
}

// D-PRL-01 (SRD PRL-01, DSC-04): a changed declaration is announced on every stream.
fn apply_declaration(
    event: DeclarationEvent,
    watcher: &DeclarationWatcher,
    relay: &Relay,
    declared: &watch::Sender<Vec<String>>,
) -> Applied {
    match event {
        DeclarationEvent::Unchanged => Applied::Continue,
        DeclarationEvent::Changed(declaration) => {
            let names = model_names(&declaration);
            match relay.set_declaration(declaration) {
                Ok(()) => {
                    declared.send_if_modified(|current| {
                        if *current == names {
                            return false;
                        }
                        tracing::info!(models = ?names, "pool declaration changed");
                        *current = names;
                        true
                    });
                    Applied::Continue
                }
                Err(error) => Applied::Refused(error.to_string()),
            }
        }
        DeclarationEvent::Invalid(message) => {
            tracing::warn!(path = %watcher.path.display(), %message, "invalid pool declaration; keeping the last good one");
            Applied::Continue
        }
        DeclarationEvent::Deleted => Applied::Withdraw,
    }
}

// D-PRL-02 (SRD PRL-02, DSC-07): while withdrawn, only a recreated declaration is applied.
fn apply_while_withdrawn(
    event: DeclarationEvent,
    watcher: &DeclarationWatcher,
    relay: &Relay,
    declared: &watch::Sender<Vec<String>>,
) -> bool {
    let DeclarationEvent::Changed(declaration) = event else {
        apply_declaration(event, watcher, relay, declared);
        return false;
    };
    let offered = declaration.generation;
    if !relay.would_rejoin(offered) {
        tracing::info!(
            generation = ?offered,
            withdrawn_generation = ?relay.withdrawn_generation(),
            "the pool declaration is back, but not with a higher generation than the withdrawn \
             one; the pool stays withdrawn until a higher generation or a restart"
        );
        return false;
    }
    if let Applied::Refused(reason) = apply_declaration(
        DeclarationEvent::Changed(declaration),
        watcher,
        relay,
        declared,
    ) {
        tracing::warn!(path = %watcher.path.display(), %reason, "recreated pool declaration refused; the pool stays withdrawn");
        return false;
    }
    let rejoined = !matches!(relay.phase(), RelayPhase::Withdrawn { .. });
    if rejoined {
        tracing::info!(generation = ?offered, "pool declaration present; joining Stargate");
    }
    rejoined
}

// D-PRL-01 (SRD PRL-01, DSC-04), D-PRL-02 (SRD PRL-02, DSC-07), D-PRL-09 (SRD PRL-01): the
// tunnels and the declaration's lifecycle, in one task.
/// Runs the relay's tunnels until `shutdown` (the streams finish; nothing is withdrawn), and
/// follows the declaration file: deletion withdraws the pool and closes the tunnels, a refusal as
/// withdrawn does the same after Stargate's answers, a recreated declaration rejoins.
async fn run_relay(task: RelayTask) {
    let RelayTask {
        links,
        relay,
        declared,
        mut watcher,
        shutdown,
        declaration_poll,
        withdraw_timeout,
    } = task;
    let mut poll = tokio::time::interval(declaration_poll);
    poll.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let mut membership = relay.status_watch();
    let mut refusals = RefusalLog::default();
    let mut phase = relay.phase_watch();
    let mut reading: Option<JoinHandle<DeclarationRead>> = None;
    let mut fresh_list = false;
    let mut serving = !matches!(relay.phase(), RelayPhase::Withdrawn { .. });
    loop {
        if serving {
            let session = shutdown.child_token();
            let run = links.run(session.clone(), fresh_list);
            tokio::pin!(run);
            // Runs until the pool is withdrawn; returns on shutdown.
            loop {
                tokio::select! {
                    () = &mut run => return,
                    // D-PRL-02 (SRD PRL-02): one relay replica's shutdown withdraws nothing.
                    () = shutdown.cancelled() => {
                        run.await;
                        return;
                    }
                    status = membership.changed() => {
                        refusals.observe(&status);
                    }
                    // D-PRL-02 (SRD PRL-02, DSC-07): refused as withdrawn by a Stargate replica.
                    now = phase.changed() => {
                        let RelayPhase::Withdrawn { reason, generation } = now else { continue };
                        tracing::warn!(
                            %reason,
                            ?generation,
                            "a Stargate replica refuses this pool as withdrawn; closing the \
                             tunnels until the declaration comes back with a higher generation"
                        );
                        let wait = relay.await_withdrawn(withdraw_timeout);
                        tokio::pin!(wait);
                        let waited = loop {
                            tokio::select! {
                                biased;
                                () = &mut run => return,
                                waited = &mut wait => break Some(waited),
                                () = shutdown.cancelled() => break None,
                                _ = poll.tick(), if reading.is_none() => {
                                    reading = Some(watcher.start_read());
                                }
                                read = read_done(&mut reading) => {
                                    reading = None;
                                    let event = watcher.apply(read);
                                    apply_while_withdrawn(event, &watcher, &relay, &declared);
                                }
                            }
                        };
                        if waited == Some(WithdrawnWait::NotWithdrawn) {
                            tracing::info!("the pool rejoined during the withdrawal; keeping the tunnels");
                            continue;
                        }
                        break;
                    }
                    _ = poll.tick(), if reading.is_none() => {
                        reading = Some(watcher.start_read());
                    }
                    read = read_done(&mut reading) => {
                        reading = None;
                        let event = watcher.apply(read);
                        match apply_declaration(event, &watcher, &relay, &declared) {
                            Applied::Continue => {}
                            Applied::Refused(reason) => {
                                tracing::warn!(path = %watcher.path.display(), %reason, "pool declaration refused; keeping the last good one");
                            }
                            Applied::Withdraw => {
                                // D-PRL-02 (SRD PRL-02, DSC-07): the pool's declaration is gone.
                                tracing::warn!(
                                    path = %watcher.path.display(),
                                    generation = ?relay.declaration().generation,
                                    "pool declaration deleted; withdrawing the pool and closing \
                                     the tunnels"
                                );
                                let withdraw = relay.withdraw("pool declaration deleted", withdraw_timeout);
                                tokio::pin!(withdraw);
                                tokio::select! {
                                    () = &mut run => return,
                                    _ = &mut withdraw => {}
                                    () = shutdown.cancelled() => {}
                                }
                                break;
                            }
                        }
                    }
                }
            }
            session.cancel();
            run.await;
        }
        // D-PRL-02 (SRD PRL-02, DSC-07): a recreated declaration (a higher generation), or the
        // first one, rejoins.
        let rejoin = loop {
            tokio::select! {
                () = shutdown.cancelled() => break false,
                _ = poll.tick(), if reading.is_none() => {
                    reading = Some(watcher.start_read());
                }
                read = read_done(&mut reading) => {
                    reading = None;
                    let event = watcher.apply(read);
                    if apply_while_withdrawn(event, &watcher, &relay, &declared) {
                        break true;
                    }
                }
            }
        };
        if !rejoin {
            return;
        }
        fresh_list = true;
        serving = true;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn not_member(reason: &str) -> MemberState {
        MemberState::NotMember {
            reason: reason.to_owned(),
        }
    }

    // D-DEP-12 (SRD MDL-16, OBS-11): a refusal is logged once per change of reason.
    #[test]
    fn refusals_are_logged_once_per_change_of_reason() {
        let mut log = RefusalLog::default();
        let mut status = BTreeMap::from([("sg-a".to_owned(), not_member("authentication failed"))]);
        assert_eq!(log.observe(&status).len(), 1);
        assert!(log.observe(&status).is_empty());
        status.insert("sg-a".to_owned(), MemberState::Joining);
        assert!(log.observe(&status).is_empty());
        status.insert(
            "sg-a".to_owned(),
            not_member("identity lacks the publish right"),
        );
        assert_eq!(log.observe(&status).len(), 1);
        status.insert("sg-a".to_owned(), MemberState::Member);
        assert!(log.observe(&status).is_empty());
        assert!(log.logged.is_empty());
    }

    // D-PRL-02 (SRD PRL-02, DSC-07): a missing file is a deletion only on the second poll in a
    // row, and an unchanged or invalid file is reported once.
    #[tokio::test]
    async fn the_watcher_reports_changes_once() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("pool.json");
        let mut watcher = DeclarationWatcher::new(path.clone(), "relay-1".to_owned());
        let read = |watcher: &DeclarationWatcher| watcher.start_read();
        std::fs::write(&path, r#"{"models": [{"name": "model-a"}]}"#).unwrap();
        assert!(matches!(
            watcher.apply(read(&watcher).await),
            DeclarationEvent::Changed(_)
        ));
        assert!(matches!(
            watcher.apply(read(&watcher).await),
            DeclarationEvent::Unchanged
        ));
        std::fs::write(&path, "{").unwrap();
        assert!(matches!(
            watcher.apply(read(&watcher).await),
            DeclarationEvent::Invalid(_)
        ));
        assert!(matches!(
            watcher.apply(read(&watcher).await),
            DeclarationEvent::Unchanged
        ));
        std::fs::remove_file(&path).unwrap();
        assert!(matches!(
            watcher.apply(read(&watcher).await),
            DeclarationEvent::Unchanged
        ));
        assert!(matches!(
            watcher.apply(read(&watcher).await),
            DeclarationEvent::Deleted
        ));
    }

    // D-PRL-02 (SRD PRL-02, DSC-07): a missing file in an existing directory starts the relay
    // undeclared; a missing directory fails the start.
    #[test]
    fn a_missing_declaration_starts_undeclared() {
        let dir = tempfile::tempdir().unwrap();
        assert!(
            read_initial_declaration(&dir.path().join("pool.json"), "relay-1")
                .unwrap()
                .is_none()
        );
        assert!(
            read_initial_declaration(&dir.path().join("missing").join("pool.json"), "relay-1")
                .is_err()
        );
    }
}
