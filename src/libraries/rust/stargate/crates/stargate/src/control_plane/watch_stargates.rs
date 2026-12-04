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

//! The WatchStargates publisher and its streams.
//!
//! Implements:
//! - SDD 3.7, D-DSC-01 (SRD DSC-01, DSC-03, DSC-08): the publisher polls discovery (headless
//!   DNS) every `--dns-poll-ms`, follows the other regions' lists and its local peers' own
//!   entries ([`super::replica_follower`]), and publishes one [`ReplicaList`]. Each stream
//!   serves the view its request asks for ([`ListView`]).
//! - SDD 3.3, D-SG-20 (SRD RES-06): every poll also reads whether this replica has fresh
//!   pool state for any model, which sets its state to `READY` (else `WARMING`).
//! - SDD 3.3, D-SG-21 (SRD RES-08, DSC-03, SVC-03): [`ReplicaListHandle::mark_draining`]
//!   publishes this replica as `DRAINING` synchronously; the runtime calls it before it starts
//!   the shutdown that sends `goAway` on every control stream, so the list says so first.
//! - SDD 3.7, D-DSC-04 on the server side (SRD DSC-09, RES-03): a failed DNS lookup keeps the
//!   last set (the local source is marked stale) and the peer followers ([`apply_poll`]); an
//!   unavailable remote source keeps its last set (marked stale), and so does one whose own
//!   DNS is stale; a peer that cannot be read keeps its last report while DNS still lists it.
//!   A replica leaves the list only when a successful lookup or a live remote source stops
//!   returning it. The environment view waits for every remote source to be read once, at
//!   most `--remote-regions-startup-wait-ms`.
//! - SDD 3.7, D-DSC-01 (SRD DSC-01): a duplicate ID across regions is logged and counted
//!   (`watch_stargates_duplicate_replica_ids`), never dropped.
//!
//! Streams send the current view when it changes, and the same view again when nothing was
//! sent for `--watch-heartbeat-ms` (each stream keeps its own heartbeat), so a reader can
//! treat a silent stream as unavailable. A stream sends nothing until the first discovery
//! poll, then never an empty list.
//!
//! Compatibility: a version 0 stream sees exactly the list it saw before WatchStargates v2,
//! built by the same functions (`build_watch_stargates_response`), with remote regions as
//! `watch_stargate_urls` to follow. Changes that only touch the v2 fields (states, peers'
//! reports, remote regions) send nothing on a v1 stream.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::net::SocketAddr;
use std::pin::pin;
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use futures::Stream;
use parking_lot::Mutex;
use stargate_proto::WATCH_STARGATES_VERSION;
use stargate_proto::pb::{
    StargateInfo, WatchStargatesRequest, WatchStargatesResponse, WatchStargatesScope,
    WatchStargatesSourceState,
};
use stargate_protocol::parse_explicit_http_uri;
use stargate_runtime::{CriticalTaskGroup, OwnedTask};
use tokio::sync::{mpsc, watch};
use tokio_util::sync::CancellationToken;
use tonic::Status;
use tracing::{debug, info, warn};
use url::Url;

use super::replica_follower::{FollowUpdate, WatchClient, follow};
use super::replica_list::{
    ListBuilder, ListInputs, LocalSource, MAX_SOURCE_REPLICAS, RemoteSource, ReplicaDescription,
    ReplicaList, SourceState, entry_key,
};
use super::watch_access::AdmittedWatch;
use crate::auth::WorkerAuthenticator;
use crate::discovery::Discovery;
use crate::metrics::StargateMetrics;
use crate::routing_state::StargateState;

/// Most local peers this replica follows; DNS beyond that is listed but not followed.
pub(crate) const MAX_PEER_FOLLOWERS: usize = 64;

/// Default `--remote-regions-startup-wait-ms`: SDD D-DSC-04 server side, Proposed 10 s.
pub const DEFAULT_REMOTE_STARTUP_WAIT: Duration = Duration::from_secs(10);

pub(super) struct WatchStargatesPublisherConfig {
    pub(super) advertise_addr: SocketAddr,
    pub(super) discovery_dns_name: String,
    pub(super) discovery: Box<dyn Discovery>,
    pub(super) remote_watch_stargate_urls: Vec<String>,
    pub(super) grpc_pylon_dial_addr: Option<String>,
    pub(super) discovery_poll_interval: Duration,
    pub(super) tasks: CriticalTaskGroup,
    /// Read every poll for D-SG-20.
    pub(super) state: Arc<StargateState>,
    pub(super) description: ReplicaDescription,
    /// Opens the outbound streams of the followers.
    pub(super) client: Arc<WatchClient>,
    /// Follow local peers' own entries (`--follow-peer-replica-state`).
    pub(super) follow_peers: bool,
    /// Follow the other regions' lists (`--follow-remote-regions`).
    pub(super) follow_remotes: bool,
    /// Configured region of remote seeds by URL (`--remote-region`).
    pub(super) remote_regions: BTreeMap<String, String>,
    /// Longest wait for every remote source to be read once before the environment view is
    /// served anyway (`--remote-regions-startup-wait-ms`).
    pub(super) remote_startup_wait: Duration,
    pub(super) metrics: Option<Arc<StargateMetrics>>,
}

struct ListShared {
    builder: ListBuilder,
    inputs: Mutex<ListInputs>,
    tx: watch::Sender<Arc<ReplicaList>>,
    metrics: Option<Arc<StargateMetrics>>,
    /// IDs last seen listed for more than one region, to log changes once.
    duplicate_ids: Mutex<Vec<String>>,
}

/// The published replica list, shared by the publisher, the gRPC streams, coverage, the
/// operator view and the runtime's shutdown.
#[derive(Clone)]
pub(crate) struct ReplicaListHandle {
    shared: Arc<ListShared>,
}

impl ReplicaListHandle {
    fn new(builder: ListBuilder, metrics: Option<Arc<StargateMetrics>>) -> Self {
        let inputs = ListInputs::default();
        let (tx, _) = watch::channel(Arc::new(builder.build(&inputs)));
        Self {
            shared: Arc::new(ListShared {
                builder,
                inputs: Mutex::new(inputs),
                tx,
                metrics,
                duplicate_ids: Mutex::new(Vec::new()),
            }),
        }
    }

    /// A polled list of `ids` from DNS, this replica being `self_id`.
    #[cfg(test)]
    pub(crate) fn for_test(self_id: &str, ids: &[&str]) -> Self {
        let info = |id: &str| StargateInfo {
            stargate_id: id.to_owned(),
            advertise_addr: format!("{id}:50071"),
            ..StargateInfo::default()
        };
        let handle = Self::new(
            ListBuilder {
                self_info: info(self_id),
                description: ReplicaDescription::default(),
                remote_watch_urls: Vec::new(),
                grpc_pylon_dial_addr: None,
            },
            None,
        );
        handle.update(|inputs| {
            inputs.polled = true;
            inputs.remotes_settled = true;
            inputs.discovered = ids.iter().map(|id| info(id)).collect();
        });
        handle
    }

    /// A receiver of every published list.
    pub(crate) fn subscribe(&self) -> watch::Receiver<Arc<ReplicaList>> {
        self.shared.tx.subscribe()
    }

    /// The current list.
    pub(crate) fn current(&self) -> Arc<ReplicaList> {
        self.shared.tx.borrow().clone()
    }

    /// Changes the inputs and publishes the rebuilt list if it differs.
    fn update(&self, change: impl FnOnce(&mut ListInputs)) {
        let mut inputs = self.shared.inputs.lock();
        change(&mut inputs);
        let list = self.shared.builder.build(&inputs);
        // D-DSC-01 (SRD DSC-01): a duplicate ID across regions is logged and counted, never
        // dropped.
        let duplicates = list.duplicate_ids();
        {
            let mut known = self.shared.duplicate_ids.lock();
            if *known != duplicates {
                if !duplicates.is_empty() {
                    warn!(
                        ids = ?duplicates,
                        "Stargate replica IDs are listed for more than one region; IDs must be \
                         unique across the environment (set --region)"
                    );
                }
                *known = duplicates.clone();
            }
        }
        if let Some(metrics) = &self.shared.metrics {
            metrics.set_watch_stargates_stale_remote_sources(list.stale_remote_sources());
            metrics.set_watch_stargates_duplicate_replica_ids(duplicates.len());
        }
        self.shared.tx.send_if_modified(|current| {
            if **current == list {
                return false;
            }
            *current = Arc::new(list);
            true
        });
    }

    // D-SG-21 (SRD RES-08, DSC-03, SVC-03): the replica first marks itself not ready in
    // WatchStargates; the caller starts the shutdown (goAway) only after this returns.
    /// Publishes this replica as `DRAINING`, synchronously. Idempotent; never undone.
    pub(crate) fn mark_draining(&self) {
        let mut first = false;
        self.update(|inputs| {
            first = !inputs.status.draining;
            inputs.status.draining = true;
        });
        if first {
            info!("marked this replica draining in WatchStargates");
        }
    }
}

/// Which follower an update came from.
#[derive(Clone, Debug)]
enum SourceId {
    /// A remote region's seed URL.
    Remote(String),
    /// A local peer by its DNS key; the generation tells a restarted follower from a stopped
    /// one.
    Peer { key: String, generation: u64 },
}

struct PeerFollower {
    url: String,
    generation: u64,
    _task: OwnedTask,
}

fn unix_ms_now() -> u64 {
    SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .map(|elapsed| u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX))
        .unwrap_or(0)
}

/// Moves a source to `state`, stamping when it entered it; a source already in it keeps its
/// time, so an unchanged list is not republished.
fn enter(state: &mut SourceState, since_unix_ms: &mut u64, next: SourceState) {
    if *state != next {
        *state = next;
        *since_unix_ms = if next == SourceState::Pending {
            0
        } else {
            unix_ms_now()
        };
    }
}

// D-DSC-01 (SRD DSC-01, DSC-08): a remote source's list replaces its set.
/// Applies a list a remote source returned. A source that reports this replica's own
/// region is left out of the views (it would echo local replicas). A source whose own DNS
/// is stale (`local_source`) is stale here too: its entries are its last known set.
fn apply_remote_list(
    source: &mut RemoteSource,
    seed: &str,
    own_region: &str,
    list: WatchStargatesResponse,
) {
    let mut replicas: Vec<StargateInfo> = list
        .stargates
        .into_iter()
        .filter(|info| !entry_key(info).is_empty())
        .collect();
    if replicas.len() > MAX_SOURCE_REPLICAS {
        warn!(
            source = %seed,
            replicas = replicas.len(),
            kept = MAX_SOURCE_REPLICAS,
            "remote WatchStargates source returned too many replicas; keeping the first"
        );
        replicas.truncate(MAX_SOURCE_REPLICAS);
    }
    let v2 = list.version >= WATCH_STARGATES_VERSION;
    // D-DSC-01 (SRD DSC-01), D-DSC-04 (SRD DSC-09): `v2` is sticky per seed. A v1 answer from
    // a seed that answered v2 before is reachable but not authoritative: the source keeps its
    // last v2 set as stale until a v2 answer comes again, so IDs do not flip between the
    // bare and the region-qualified form while the other region upgrades.
    if !v2 && source.v2 {
        if source.state != SourceState::Stale {
            debug!(
                source = %seed,
                "remote WatchStargates source answered v1 after v2; keeping its last v2 list \
                 as stale"
            );
        }
        enter(
            &mut source.state,
            &mut source.since_unix_ms,
            SourceState::Stale,
        );
        return;
    }
    source.v2 = v2;
    // A v1 source has no region; its entries have no v2 fields either.
    source.reported_region = if v2 { list.region } else { String::new() };
    if let Some(configured) = &source.configured_region
        && !source.reported_region.is_empty()
        && source.reported_region != *configured
    {
        warn!(
            source = %seed,
            configured = %configured,
            reported = %source.reported_region,
            "remote WatchStargates source reports another region than configured; using the \
             configured one"
        );
    }
    let own = !own_region.is_empty() && source.region() == own_region;
    if own && !source.own_region {
        warn!(
            source = %seed,
            region = %own_region,
            "remote WatchStargates source answers for this replica's own region; ignoring it"
        );
    }
    source.own_region = own;
    let remote_dns_stale = list
        .local_source
        .is_some_and(|local| local.state() == WatchStargatesSourceState::Stale);
    // D-DSC-04 (SRD DSC-09): a frame from a region whose own DNS is stale (for example a fresh
    // pod whose first lookup failed) only adds to the region's set, as readers apply it.
    source.replicas = if remote_dns_stale && source.state != SourceState::Pending {
        let mut merged: BTreeMap<String, StargateInfo> = std::mem::take(&mut source.replicas)
            .into_iter()
            .map(|info| (entry_key(&info).to_owned(), info))
            .collect();
        for info in replicas {
            merged.insert(entry_key(&info).to_owned(), info);
        }
        merged.into_values().collect()
    } else {
        replicas
    };
    let next = if remote_dns_stale {
        SourceState::Stale
    } else {
        SourceState::Live
    };
    enter(&mut source.state, &mut source.since_unix_ms, next);
}

/// Applies one follower update to the inputs. Updates from a peer follower that was stopped
/// or restarted since are ignored.
fn apply_update(
    inputs: &mut ListInputs,
    peers: &HashMap<String, PeerFollower>,
    own_region: &str,
    id: SourceId,
    update: FollowUpdate,
) {
    match (id, update) {
        (SourceId::Remote(seed), FollowUpdate::List(list)) => {
            let source = inputs
                .remotes
                .entry(seed.clone())
                .or_insert_with(|| RemoteSource::pending(None));
            apply_remote_list(source, &seed, own_region, list);
            settle_if_read(inputs);
        }
        // D-DSC-04 (SRD DSC-09): an outage keeps the last set. A source never read stays
        // pending: it has no set to keep.
        (SourceId::Remote(seed), FollowUpdate::Unavailable) => {
            if let Some(source) = inputs.remotes.get_mut(&seed)
                && source.state == SourceState::Live
            {
                enter(
                    &mut source.state,
                    &mut source.since_unix_ms,
                    SourceState::Stale,
                );
            }
        }
        (SourceId::Peer { key, generation }, update) => {
            if peers.get(&key).map(|peer| peer.generation) != Some(generation) {
                return;
            }
            match update {
                // A v1 peer has no own entry to report.
                FollowUpdate::List(list) if list.version < WATCH_STARGATES_VERSION => {
                    inputs.peer_reports.remove(&key);
                }
                FollowUpdate::List(list) => match list.stargates.into_iter().next() {
                    Some(report) if !entry_key(&report).is_empty() => {
                        inputs.peer_reports.insert(key, report);
                    }
                    _ => {
                        inputs.peer_reports.remove(&key);
                    }
                },
                // The peer keeps its last report while DNS lists it.
                FollowUpdate::Unavailable => {}
            }
        }
    }
}

/// Serves the environment view once every remote source has been read.
fn settle_if_read(inputs: &mut ListInputs) {
    if !inputs.remotes_settled
        && inputs
            .remotes
            .values()
            .all(|source| source.state != SourceState::Pending)
    {
        inputs.remotes_settled = true;
        info!("every remote WatchStargates source was read; serving the environment list");
    }
}

// D-DSC-04 (SRD DSC-09): a failed lookup never shrinks the list.
/// Applies one discovery poll: an answer replaces the DNS set and makes the local source
/// live; a failed lookup keeps the last set and marks it stale (before any answer, this
/// replica alone stands in).
fn apply_poll(
    inputs: &mut ListInputs,
    answer: Option<Vec<StargateInfo>>,
    initial: &[StargateInfo],
) {
    match answer {
        Some(discovered) => {
            if inputs.discovered != discovered {
                debug!(
                    stargate_count = discovered.len(),
                    "discovered Stargate replicas changed"
                );
            }
            inputs.discovered = discovered;
            if inputs.local.state == SourceState::Stale {
                info!("headless DNS lookups succeed again");
            }
            let LocalSource {
                state,
                since_unix_ms,
            } = &mut inputs.local;
            enter(state, since_unix_ms, SourceState::Live);
        }
        None => {
            if !inputs.polled {
                inputs.discovered = normalize_stargates(initial.to_vec());
            }
            if inputs.local.state != SourceState::Stale {
                warn!(
                    stargate_count = inputs.discovered.len(),
                    "Stargate discovery lookup failed; keeping the last known replicas"
                );
            }
            let LocalSource {
                state,
                since_unix_ms,
            } = &mut inputs.local;
            enter(state, since_unix_ms, SourceState::Stale);
        }
    }
    inputs.polled = true;
}

fn spawn_follower(
    client: &Arc<WatchClient>,
    url: String,
    scope: WatchStargatesScope,
    id: SourceId,
    updates: &mpsc::Sender<(SourceId, FollowUpdate)>,
) -> OwnedTask {
    let client = client.clone();
    let updates = updates.clone();
    let request = WatchStargatesRequest {
        version: WATCH_STARGATES_VERSION,
        scope: scope as i32,
    };
    OwnedTask::spawn("WatchStargates follower", move |stop| {
        follow(client, url, request, id, updates, stop)
    })
}

/// Starts the publisher and returns the handle on its list.
pub(super) fn spawn_watch_stargates_publisher(
    WatchStargatesPublisherConfig {
        advertise_addr,
        discovery_dns_name,
        discovery,
        remote_watch_stargate_urls,
        grpc_pylon_dial_addr,
        discovery_poll_interval,
        tasks,
        state,
        description,
        client,
        follow_peers,
        follow_remotes,
        remote_regions,
        remote_startup_wait,
        metrics,
    }: WatchStargatesPublisherConfig,
) -> ReplicaListHandle {
    let local_watch_endpoint_keys = local_watch_endpoint_keys(advertise_addr, &discovery_dns_name);
    let remote_watch_urls =
        normalize_remote_watch_urls(remote_watch_stargate_urls, &local_watch_endpoint_keys);
    let initial = discovery.initial_stargates();
    let own_region = description.region.clone();
    let builder = ListBuilder {
        self_info: initial.first().cloned().unwrap_or_default(),
        description,
        remote_watch_urls: remote_watch_urls.clone(),
        grpc_pylon_dial_addr,
    };
    let self_key = builder.self_key().to_owned();
    let handle = ReplicaListHandle::new(builder, metrics);
    // D-DSC-01 (SRD DSC-01), D-DSC-04 (SRD DSC-09): only seeds with a configured region
    // (`--remote-region`) are followed; `WatchStargatesConfig::validate` refuses them without
    // this replica's own region. A `--remote-stargate-url` without a region stays a v1 Watch
    // URL for released Pylons. A seed configured for this replica's own region would echo
    // the local replicas; validation refuses it, and it is skipped here too.
    let followed: Vec<(String, Option<String>)> = if follow_remotes {
        remote_watch_urls
            .iter()
            .filter_map(|url| {
                let region = remote_regions.get(url)?;
                if own_region.is_empty() || *region == own_region {
                    warn!(
                        source = %url,
                        region = %region,
                        own_region = %own_region,
                        "remote Watch URL cannot be followed (no --region, or this replica's \
                         own region); it stays a v1 Watch URL"
                    );
                    return None;
                }
                Some((url.clone(), Some(region.clone())))
            })
            .collect()
    } else {
        Vec::new()
    };
    let unfollowed = remote_watch_urls.len() - followed.len();
    if follow_remotes && unfollowed > 0 {
        info!(
            unfollowed,
            "remote Watch URLs without --remote-region are handed to v1 readers only"
        );
    }
    handle.update(|inputs| {
        for (url, region) in &followed {
            inputs
                .remotes
                .insert(url.clone(), RemoteSource::pending(region.clone()));
        }
        inputs.remotes_settled = followed.is_empty();
    });

    let publisher = handle.clone();
    tasks.spawn_critical("WatchStargates publisher", move |stop| async move {
        let (updates_tx, mut updates_rx) = mpsc::channel::<(SourceId, FollowUpdate)>(64);
        let _remote_followers: Vec<OwnedTask> = followed
            .iter()
            .map(|(url, _)| {
                spawn_follower(
                    &client,
                    url.clone(),
                    WatchStargatesScope::Region,
                    SourceId::Remote(url.clone()),
                    &updates_tx,
                )
            })
            .collect();
        let mut peers: HashMap<String, PeerFollower> = HashMap::new();
        let mut next_generation = 0_u64;
        let mut poll = tokio::time::interval(discovery_poll_interval);
        poll.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        // D-DSC-04 (SRD DSC-09): the environment view waits for every other region, at most
        // this long.
        let mut settle_bound = pin!(tokio::time::sleep(remote_startup_wait));
        let mut settle_pending = !followed.is_empty();

        loop {
            tokio::select! {
                _ = stop.cancelled() => break,
                Some((id, update)) = updates_rx.recv() => {
                    publisher.update(|inputs| apply_update(inputs, &peers, &own_region, id, update));
                    continue;
                }
                _ = settle_bound.as_mut(), if settle_pending => {
                    settle_pending = false;
                    publisher.update(|inputs| {
                        if !inputs.remotes_settled {
                            let unread: Vec<&str> = inputs
                                .remotes
                                .iter()
                                .filter(|(_, source)| source.state == SourceState::Pending)
                                .map(|(seed, _)| seed.as_str())
                                .collect();
                            warn!(
                                unread = ?unread,
                                wait_ms = remote_startup_wait.as_millis(),
                                "serving the environment list before every remote \
                                 WatchStargates source was read; they are listed as pending"
                            );
                            inputs.remotes_settled = true;
                        }
                    });
                    continue;
                }
                _ = poll.tick() => {}
            }

            let answer = tokio::select! {
                _ = stop.cancelled() => break,
                answer = discovery.discover_stargates_checked() => answer.map(normalize_stargates),
            };
            // D-SG-20 (SRD RES-06): ready once some model has fresh pool state.
            let has_state = state.total_active_backend_count().await > 0;

            // A failed lookup keeps the peer followers as they are (D-DSC-04).
            if follow_peers && let Some(discovered) = &answer {
                let desired: BTreeMap<String, String> = discovered
                    .iter()
                    .filter(|info| entry_key(info) != self_key)
                    .take(MAX_PEER_FOLLOWERS)
                    .filter_map(|info| {
                        discovery
                            .peer_watch_url(info)
                            .map(|url| (entry_key(info).to_owned(), url))
                    })
                    .collect();
                peers.retain(|key, follower| desired.get(key) == Some(&follower.url));
                for (key, url) in desired {
                    if peers.contains_key(&key) {
                        continue;
                    }
                    next_generation += 1;
                    debug!(
                        peer = %key,
                        url = %url,
                        "following a local peer's WatchStargates entry"
                    );
                    let task = spawn_follower(
                        &client,
                        url.clone(),
                        WatchStargatesScope::Replica,
                        SourceId::Peer {
                            key: key.clone(),
                            generation: next_generation,
                        },
                        &updates_tx,
                    );
                    peers.insert(
                        key,
                        PeerFollower {
                            url,
                            generation: next_generation,
                            _task: task,
                        },
                    );
                }
            }

            publisher.update(|inputs| {
                apply_poll(inputs, answer, &initial);
                inputs.status.has_state = has_state;
                inputs.peer_reports.retain(|key, _| peers.contains_key(key));
            });
        }
        Ok(())
    });

    handle
}

/// Waits for the next tick of an optional interval; never resolves without one.
async fn next_tick(interval: &mut Option<tokio::time::Interval>) {
    match interval {
        Some(interval) => {
            interval.tick().await;
        }
        None => std::future::pending().await,
    }
}

// D-DSC-01 (SRD DSC-01, DSC-08): one stream serves its view, on change and as a heartbeat.
/// The stream of one admitted WatchStargates request. Projected-token streams are
/// revalidated every revalidation interval and end with `UNAUTHENTICATED` when the
/// credential lapses (D-SEC-03); the reader reconnects with its refreshed token.
///
/// The stream ends when `stop` (the runtime's shutdown) is cancelled, after it has sent any
/// list published before that: the `DRAINING` list (D-SG-21) is published before the
/// shutdown starts, so every stream sends it before it ends.
pub(super) fn watch_stargates_stream(
    mut rx: watch::Receiver<Arc<ReplicaList>>,
    admitted: AdmittedWatch,
    heartbeat: Duration,
    authenticator: Arc<dyn WorkerAuthenticator>,
    stop: CancellationToken,
) -> impl Stream<Item = Result<WatchStargatesResponse, Status>> + Send + 'static {
    async_stream::stream! {
        let AdmittedWatch { view, mut principal, guard } = admitted;
        let _guard = guard;
        let mut revalidation = principal
            .as_ref()
            .and(authenticator.revalidation_interval())
            .map(|every| {
                let mut interval =
                    tokio::time::interval_at(tokio::time::Instant::now() + every, every);
                interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
                interval
            });
        let mut last: Option<WatchStargatesResponse> = None;
        let initial = rx.borrow_and_update().view(view);
        if watch_response_has_entries(&initial) {
            yield Ok(initial.clone());
            last = Some(initial);
        }
        let mut heartbeat_timer = pin!(tokio::time::sleep(heartbeat));
        loop {
            tokio::select! {
                // A list published before the shutdown is sent first.
                biased;
                changed = rx.changed() => {
                    if changed.is_err() {
                        break;
                    }
                    let current = rx.borrow_and_update().view(view);
                    if !watch_response_has_entries(&current) || last.as_ref() == Some(&current) {
                        continue;
                    }
                    yield Ok(current.clone());
                    last = Some(current);
                    heartbeat_timer.as_mut().reset(tokio::time::Instant::now() + heartbeat);
                }
                _ = stop.cancelled() => break,
                _ = heartbeat_timer.as_mut(), if last.is_some() => {
                    if let Some(last) = &last {
                        yield Ok(last.clone());
                    }
                    heartbeat_timer.as_mut().reset(tokio::time::Instant::now() + heartbeat);
                }
                _ = next_tick(&mut revalidation) => {
                    let Some(current) = principal.as_ref() else {
                        continue;
                    };
                    match authenticator.revalidate_discovery(current) {
                        Ok(refreshed) => principal = Some(refreshed),
                        Err(refusal) => {
                            warn!(
                                pool_id = %current.pool_id,
                                reason = refusal.reason.as_str(),
                                "WatchStargates stream credential no longer valid; closing it"
                            );
                            yield Err(Status::unauthenticated("credential no longer valid"));
                            break;
                        }
                    }
                }
            }
        }
    }
}

pub(super) fn build_watch_stargates_response(
    stargates: Vec<StargateInfo>,
    remote_watch_stargate_urls: &[String],
    grpc_pylon_dial_addr: Option<&str>,
) -> WatchStargatesResponse {
    let mut stargates = normalize_stargates(stargates);
    if let Some(grpc_pylon_dial_addr) = grpc_pylon_dial_addr
        .map(str::trim)
        .filter(|addr| !addr.is_empty())
    {
        for stargate in &mut stargates {
            stargate.grpc_pylon_dial_addr = grpc_pylon_dial_addr.to_string();
        }
    }
    WatchStargatesResponse {
        stargates,
        watch_stargate_urls: remote_watch_stargate_urls.to_vec(),
        ..Default::default()
    }
}

pub(super) fn normalize_stargates(stargates: Vec<StargateInfo>) -> Vec<StargateInfo> {
    let mut by_advertise_addr: BTreeMap<String, StargateInfo> = BTreeMap::new();
    for stargate in stargates {
        by_advertise_addr
            .entry(stargate.advertise_addr.clone())
            .and_modify(|known| {
                if known.stargate_id.is_empty() || !stargate.stargate_id.is_empty() {
                    known.clone_from(&stargate);
                }
            })
            .or_insert(stargate);
    }

    let mut deduped = BTreeMap::new();
    for stargate in by_advertise_addr.into_values() {
        let key = if stargate.stargate_id.is_empty() {
            stargate.advertise_addr.clone()
        } else {
            stargate.stargate_id.clone()
        };
        deduped.insert(key, stargate);
    }
    deduped.into_values().collect()
}

fn normalize_remote_watch_urls(
    urls: Vec<String>,
    excluded_endpoint_keys: &BTreeSet<String>,
) -> Vec<String> {
    let mut deduped: BTreeMap<String, String> = BTreeMap::new();
    for (rejected_watch_url_index, raw_url) in urls.into_iter().enumerate() {
        let url = match parse_explicit_http_uri(&raw_url) {
            Ok(url) => url,
            Err(error) => {
                warn!(
                    rejected_watch_url_index,
                    %error,
                    "ignoring invalid remote Stargate Watch URI"
                );
                continue;
            }
        };
        let key = watch_endpoint_key(&url).unwrap_or_else(|| url.clone());
        if excluded_endpoint_keys.contains(&key) {
            continue;
        }
        deduped.entry(key).or_insert(url);
    }
    deduped.into_values().collect()
}

fn local_watch_endpoint_keys(
    advertise_addr: SocketAddr,
    discovery_dns_name: &str,
) -> BTreeSet<String> {
    let discovery_dns_name = discovery_dns_name.trim();
    let cluster_service_dns_name = discovery_dns_name.replace("-headless.", ".");
    [
        Some(advertise_addr.to_string()),
        Some(format!("{discovery_dns_name}:{}", advertise_addr.port())),
        (cluster_service_dns_name != discovery_dns_name)
            .then(|| format!("{cluster_service_dns_name}:{}", advertise_addr.port())),
    ]
    .into_iter()
    .flatten()
    .filter_map(|endpoint| watch_endpoint_key(&endpoint))
    .collect()
}

fn watch_endpoint_key(endpoint: &str) -> Option<String> {
    let endpoint = endpoint.trim();
    if endpoint.is_empty() {
        return None;
    }
    let url = if endpoint.starts_with("http://") || endpoint.starts_with("https://") {
        endpoint.to_string()
    } else {
        format!("http://{endpoint}")
    };
    let parsed = Url::parse(&url).ok()?;
    let host = parsed.host_str()?;
    let port = parsed.port_or_known_default()?;
    Some(format!("{host}:{port}"))
}

fn watch_response_has_entries(response: &WatchStargatesResponse) -> bool {
    !response.stargates.is_empty() || !response.watch_stargate_urls.is_empty()
}

#[cfg(test)]
mod tests {
    use std::pin::Pin;

    use futures::{FutureExt, StreamExt};
    use stargate_proto::pb::{StargateReplicaState, WatchStargatesSourceStatus};

    use super::super::replica_list::{ListView, ReplicaDescription};
    use super::super::watch_access::StreamGuard;
    use super::*;

    fn stargate(id: &str, advertise_addr: &str, http_addr: &str) -> StargateInfo {
        StargateInfo {
            stargate_id: id.to_string(),
            advertise_addr: advertise_addr.to_string(),
            http_advertise_addr: http_addr.to_string(),
            grpc_pylon_dial_addr: String::new(),
            ..Default::default()
        }
    }

    #[test]
    fn watch_stargates_response_sorts_and_dedupes_local_and_remote_entries() {
        let remote_watch_urls = normalize_remote_watch_urls(
            vec![
                "https://remote-b.stargate:50071".to_string(),
                "https://remote-a.stargate:50071".to_string(),
                "https://remote-b.stargate:50071".to_string(),
            ],
            &BTreeSet::new(),
        );
        let response = build_watch_stargates_response(
            vec![
                stargate("stargate-1", "10.0.0.2:50071", "10.0.0.2:8000"),
                stargate("stargate-0", "10.0.0.1:50071", "10.0.0.1:8000"),
                stargate("stargate-1", "10.0.0.2:50071", "10.0.0.2:8000"),
            ],
            &remote_watch_urls,
            None,
        );

        let ids: Vec<&str> = response
            .stargates
            .iter()
            .map(|info| info.stargate_id.as_str())
            .collect();
        assert_eq!(ids, vec!["stargate-0", "stargate-1"]);
        assert_eq!(
            response.watch_stargate_urls,
            vec![
                "https://remote-a.stargate:50071",
                "https://remote-b.stargate:50071"
            ]
        );
    }

    #[test]
    fn watch_stargates_response_dedupes_empty_id_by_advertise_addr() {
        let response = build_watch_stargates_response(
            vec![
                stargate("", "10.0.0.1:50071", "10.0.0.1:8000"),
                stargate("stargate-0", "10.0.0.1:50071", "10.0.0.1:8000"),
            ],
            &[],
            None,
        );

        assert_eq!(response.stargates.len(), 1);
        assert_eq!(response.stargates[0].stargate_id, "stargate-0");
        assert_eq!(response.stargates[0].advertise_addr, "10.0.0.1:50071");
    }

    #[test]
    fn watch_stargates_response_applies_configured_grpc_pylon_dial_addr() {
        let response = build_watch_stargates_response(
            vec![stargate("stargate-0", "stargate-0.region-a:50071", "")],
            &[],
            Some(" https://stargate-grpc-lb.region-a:443 "),
        );

        assert_eq!(
            response.stargates[0].grpc_pylon_dial_addr,
            "https://stargate-grpc-lb.region-a:443"
        );
    }

    #[test]
    fn remote_watch_urls_are_normalized_and_filter_self_endpoints() {
        let excluded = local_watch_endpoint_keys(
            "10.0.0.1:50071".parse().unwrap(),
            "stargate-headless.ns.svc.cluster.local",
        );
        let urls = normalize_remote_watch_urls(
            vec![
                " https://remote-b:50071 ".to_string(),
                "http://remote-a:50071".to_string(),
                "https://remote-b:50071".to_string(),
                String::new(),
                "http://10.0.0.1:50071".to_string(),
                "https://stargate-headless.ns.svc.cluster.local:50071".to_string(),
                "http://stargate.ns.svc.cluster.local:50071".to_string(),
            ],
            &excluded,
        );

        assert_eq!(
            urls,
            vec!["http://remote-a:50071", "https://remote-b:50071"]
        );
    }

    #[test]
    fn watch_response_has_entries_only_when_local_or_remote_targets_exist() {
        assert!(!watch_response_has_entries(
            &WatchStargatesResponse::default()
        ));
        assert!(watch_response_has_entries(&WatchStargatesResponse {
            stargates: vec![stargate("stargate-0", "10.0.0.1:50071", "10.0.0.1:8000",)],
            watch_stargate_urls: Vec::new(),
            ..Default::default()
        }));
        assert!(watch_response_has_entries(&WatchStargatesResponse {
            stargates: Vec::new(),
            watch_stargate_urls: vec!["remote-a:50071".to_string()],
            ..Default::default()
        }));
    }

    fn test_handle() -> ReplicaListHandle {
        ReplicaListHandle::new(
            ListBuilder {
                self_info: stargate("sg-0", "10.0.0.1:50071", ""),
                description: ReplicaDescription::default(),
                remote_watch_urls: vec!["https://region-b:443".to_owned()],
                grpc_pylon_dial_addr: None,
            },
            None,
        )
    }

    fn admitted(view: ListView) -> AdmittedWatch {
        AdmittedWatch {
            view,
            principal: None,
            guard: StreamGuard::new(None, None, view),
        }
    }

    fn open_stream(
        handle: &ReplicaListHandle,
        view: ListView,
        stop: &CancellationToken,
    ) -> Pin<Box<impl Stream<Item = Result<WatchStargatesResponse, Status>>>> {
        Box::pin(watch_stargates_stream(
            handle.subscribe(),
            admitted(view),
            Duration::from_secs(5),
            Arc::new(crate::auth::OpenAuthenticator),
            stop.clone(),
        ))
    }

    fn poll(
        stream: &mut Pin<Box<impl Stream<Item = Result<WatchStargatesResponse, Status>>>>,
    ) -> Option<Option<WatchStargatesResponse>> {
        stream
            .next()
            .now_or_never()
            .map(|item| item.map(|result| result.expect("no stream error")))
    }

    fn polled(handle: &ReplicaListHandle) {
        handle.update(|inputs| {
            inputs.polled = true;
            inputs.remotes_settled = true;
            inputs.discovered = vec![stargate("sg-0", "10.0.0.1:50071", "")];
        });
    }

    // D-DSC-01 (SRD DSC-01), D-DSC-06 (SRD SVC-04): nothing before the first poll; a v1 stream
    // ignores v2-only changes and keeps its heartbeat; a v2 stream sends each state change.
    #[tokio::test(start_paused = true)]
    async fn streams_send_their_view_on_change_and_heartbeat() {
        let handle = test_handle();
        let stop = CancellationToken::new();
        let mut v1 = open_stream(&handle, ListView::V1, &stop);
        let mut replica = open_stream(&handle, ListView::Replica, &stop);
        assert_eq!(poll(&mut v1), None, "no list before the first poll");
        assert_eq!(poll(&mut replica), None);

        polled(&handle);
        let first_v1 = poll(&mut v1).flatten().expect("the first v1 list");
        assert_eq!(first_v1.watch_stargate_urls, ["https://region-b:443"]);
        let first = poll(&mut replica).flatten().expect("the first v2 list");
        assert_eq!(first.stargates[0].state(), StargateReplicaState::Warming);

        // D-SG-20 (SRD RES-06): a v2-only change.
        handle.update(|inputs| inputs.status.has_state = true);
        let ready = poll(&mut replica).flatten().expect("the state change");
        assert_eq!(ready.stargates[0].state(), StargateReplicaState::Ready);
        assert_eq!(poll(&mut v1), None, "a v1 stream ignores v2-only changes");

        tokio::time::advance(Duration::from_secs(5)).await;
        assert_eq!(
            v1.next().await.unwrap().unwrap(),
            first_v1,
            "the heartbeat repeats the list"
        );
        assert_eq!(replica.next().await.unwrap().unwrap(), ready);
    }

    // D-SG-21 (SRD RES-08, DSC-03): the draining list is sent before a stream ends with the
    // shutdown.
    #[tokio::test(start_paused = true)]
    async fn draining_is_sent_before_the_stream_ends() {
        let handle = test_handle();
        let stop = CancellationToken::new();
        polled(&handle);
        let mut stream = open_stream(&handle, ListView::Environment, &stop);
        assert_eq!(
            stream.next().await.unwrap().unwrap().stargates[0].state(),
            StargateReplicaState::Warming
        );
        handle.mark_draining();
        stop.cancel();
        let draining = stream.next().await.unwrap().unwrap();
        assert_eq!(
            draining.stargates[0].state(),
            StargateReplicaState::Draining
        );
        assert!(stream.next().await.is_none(), "then the stream ends");
        handle.update(|inputs| inputs.status.has_state = true);
        assert_eq!(
            handle.current().self_entry().state(),
            StargateReplicaState::Draining,
            "draining is never undone"
        );
    }

    fn peers_with(key: &str, generation: u64) -> HashMap<String, PeerFollower> {
        HashMap::from([(
            key.to_owned(),
            PeerFollower {
                url: format!("http://{key}:50071"),
                generation,
                _task: OwnedTask::spawn("idle", |stop| async move { stop.cancelled().await }),
            },
        )])
    }

    fn v2_list(stargates: Vec<StargateInfo>, region: &str) -> WatchStargatesResponse {
        WatchStargatesResponse {
            stargates,
            version: WATCH_STARGATES_VERSION,
            region: region.to_owned(),
            ..WatchStargatesResponse::default()
        }
    }

    // D-DSC-04 (SRD DSC-09, RES-03): an unavailable remote source keeps its set (stale); only a
    // list replaces it; a heartbeat does not move its state's time. A v1 source has no
    // region of its own; a pending source stays pending until read. The environment view
    // settles once every source was read.
    #[tokio::test]
    async fn remote_updates_replace_on_list_and_keep_on_outage() {
        let mut inputs = ListInputs::default();
        let peers = HashMap::new();
        let seed = "https://region-b:443".to_owned();
        inputs.remotes.insert(
            seed.clone(),
            RemoteSource::pending(Some("region-b".to_owned())),
        );
        apply_update(
            &mut inputs,
            &peers,
            "region-a",
            SourceId::Remote(seed.clone()),
            FollowUpdate::Unavailable,
        );
        assert_eq!(
            inputs.remotes[&seed].state,
            SourceState::Pending,
            "never read"
        );
        assert!(!inputs.remotes_settled);

        let list = |ids: &[&str]| {
            v2_list(
                ids.iter()
                    .map(|id| stargate(id, &format!("{id}:50071"), ""))
                    .collect(),
                "region-b",
            )
        };
        apply_update(
            &mut inputs,
            &peers,
            "region-a",
            SourceId::Remote(seed.clone()),
            FollowUpdate::List(list(&["sg-b-0", "sg-b-1"])),
        );
        assert!(inputs.remotes_settled, "every source was read once");
        let source = &inputs.remotes[&seed];
        assert_eq!(
            (source.region(), source.state),
            ("region-b", SourceState::Live)
        );
        assert_eq!(source.replicas.len(), 2);
        let readable_since = source.since_unix_ms;
        assert!(readable_since > 0);
        std::thread::sleep(Duration::from_millis(2));
        apply_update(
            &mut inputs,
            &peers,
            "region-a",
            SourceId::Remote(seed.clone()),
            FollowUpdate::List(list(&["sg-b-0", "sg-b-1"])),
        );
        assert_eq!(
            inputs.remotes[&seed].since_unix_ms, readable_since,
            "a heartbeat does not move the state's start"
        );

        apply_update(
            &mut inputs,
            &peers,
            "region-a",
            SourceId::Remote(seed.clone()),
            FollowUpdate::Unavailable,
        );
        let source = &inputs.remotes[&seed];
        assert_eq!(source.state, SourceState::Stale);
        assert_eq!(source.replicas.len(), 2, "the last set stays");
        assert!(
            source.since_unix_ms > readable_since,
            "unavailable since now"
        );

        apply_update(
            &mut inputs,
            &peers,
            "region-a",
            SourceId::Remote(seed.clone()),
            FollowUpdate::List(list(&["sg-b-0"])),
        );
        let source = &inputs.remotes[&seed];
        assert_eq!(source.state, SourceState::Live);
        assert_eq!(source.replicas.len(), 1, "removed by a readable list");

        let many = v2_list(
            (0..MAX_SOURCE_REPLICAS + 5)
                .map(|index| stargate(&format!("sg-{index}"), "", ""))
                .collect(),
            "region-b",
        );
        apply_update(
            &mut inputs,
            &peers,
            "region-a",
            SourceId::Remote(seed.clone()),
            FollowUpdate::List(many),
        );
        assert_eq!(inputs.remotes[&seed].replicas.len(), MAX_SOURCE_REPLICAS);
    }

    // D-DSC-04 (SRD DSC-09): a region whose own DNS is stale is stale here too; a source that
    // answers for this replica's own region is ignored.
    #[tokio::test]
    async fn remote_dns_staleness_propagates_and_own_region_is_ignored() {
        let mut inputs = ListInputs::default();
        let peers = HashMap::new();
        let seed = "https://region-b:443".to_owned();
        let mut stale_b = v2_list(vec![stargate("region-b/sg-0", "b0:50071", "")], "region-b");
        stale_b.local_source = Some(WatchStargatesSourceStatus {
            region: "region-b".to_owned(),
            since_unix_ms: 1,
            state: WatchStargatesSourceState::Stale as i32,
        });
        apply_update(
            &mut inputs,
            &peers,
            "region-a",
            SourceId::Remote(seed.clone()),
            FollowUpdate::List(stale_b),
        );
        assert_eq!(inputs.remotes[&seed].state, SourceState::Stale);
        assert!(!inputs.remotes[&seed].own_region);

        apply_update(
            &mut inputs,
            &peers,
            "region-b",
            SourceId::Remote(seed.clone()),
            FollowUpdate::List(v2_list(vec![], "region-b")),
        );
        assert!(inputs.remotes[&seed].own_region);
    }

    // D-DSC-01 (SRD DSC-01), D-DSC-04 (SRD DSC-09): once a seed answered v2, a v1 answer from
    // it (an old pod during the region's upgrade) keeps the last v2 set as stale; the next
    // v2 answer replaces it.
    #[tokio::test]
    async fn a_v1_answer_after_v2_keeps_the_v2_set_as_stale() {
        let mut inputs = ListInputs::default();
        let peers = HashMap::new();
        let seed = "https://region-b:443".to_owned();
        inputs.remotes.insert(
            seed.clone(),
            RemoteSource::pending(Some("region-b".to_owned())),
        );
        let apply = |inputs: &mut ListInputs, list| {
            apply_update(
                inputs,
                &peers,
                "region-a",
                SourceId::Remote(seed.clone()),
                FollowUpdate::List(list),
            );
        };
        let ids = |inputs: &ListInputs| -> Vec<String> {
            inputs.remotes[&seed]
                .replicas
                .iter()
                .map(|info| info.stargate_id.clone())
                .collect()
        };
        let v2 = |ids: &[&str]| {
            v2_list(
                ids.iter()
                    .map(|id| stargate(id, &format!("{id}:50071"), ""))
                    .collect(),
                "region-b",
            )
        };
        let v1 = WatchStargatesResponse {
            stargates: vec![stargate("b-0", "b-0:50071", "")],
            watch_stargate_urls: vec!["https://region-a:443".to_owned()],
            ..WatchStargatesResponse::default()
        };

        apply(&mut inputs, v2(&["region-b/b-0", "region-b/b-1"]));
        assert_eq!(inputs.remotes[&seed].state, SourceState::Live);
        apply(&mut inputs, v1.clone());
        let source = &inputs.remotes[&seed];
        assert_eq!(
            source.state,
            SourceState::Stale,
            "reachable, not authoritative"
        );
        assert!(source.v2, "sticky");
        assert_eq!(source.reported_region, "region-b");
        assert_eq!(
            ids(&inputs),
            ["region-b/b-0", "region-b/b-1"],
            "IDs do not flip"
        );

        apply(&mut inputs, v2(&["region-b/b-0"]));
        assert_eq!(inputs.remotes[&seed].state, SourceState::Live);
        assert_eq!(
            ids(&inputs),
            ["region-b/b-0"],
            "the next v2 answer replaces it"
        );

        // A seed that never answered v2 is still read as v1.
        let other = "https://region-c:443".to_owned();
        inputs.remotes.insert(
            other.clone(),
            RemoteSource::pending(Some("region-c".to_owned())),
        );
        apply_update(
            &mut inputs,
            &peers,
            "region-a",
            SourceId::Remote(other.clone()),
            FollowUpdate::List(v1),
        );
        let source = &inputs.remotes[&other];
        assert_eq!((source.state, source.v2), (SourceState::Live, false));
        assert_eq!(source.replicas.len(), 1);
        assert_eq!(source.reported_region, "", "a v1 source reports no region");
        assert_eq!(
            source.region(),
            "region-c",
            "the configured one attributes it"
        );
    }

    // D-DSC-04 (SRD DSC-09): a frame from a region whose own DNS is stale only adds to the
    // region's set, as readers apply it; a later live frame replaces it.
    #[tokio::test]
    async fn a_stale_remote_frame_only_adds() {
        let mut inputs = ListInputs::default();
        let peers = HashMap::new();
        let seed = "https://region-b:443".to_owned();
        inputs.remotes.insert(
            seed.clone(),
            RemoteSource::pending(Some("region-b".to_owned())),
        );
        let frame = |ids: &[&str], dns: WatchStargatesSourceState| {
            let mut list = v2_list(
                ids.iter()
                    .map(|id| stargate(id, &format!("{id}:50071"), ""))
                    .collect(),
                "region-b",
            );
            list.local_source = Some(WatchStargatesSourceStatus {
                region: "region-b".to_owned(),
                since_unix_ms: 1,
                state: dns as i32,
            });
            list
        };
        let apply = |inputs: &mut ListInputs, list| {
            apply_update(
                inputs,
                &peers,
                "region-a",
                SourceId::Remote(seed.clone()),
                FollowUpdate::List(list),
            );
        };
        apply(
            &mut inputs,
            frame(&["b-0", "b-1", "b-2"], WatchStargatesSourceState::Live),
        );
        apply(
            &mut inputs,
            frame(&["b-0"], WatchStargatesSourceState::Stale),
        );
        let ids = |inputs: &ListInputs| -> Vec<String> {
            inputs.remotes[&seed]
                .replicas
                .iter()
                .map(|info| info.stargate_id.clone())
                .collect()
        };
        assert_eq!(
            ids(&inputs),
            ["b-0", "b-1", "b-2"],
            "kept: the region's DNS is stale"
        );
        assert_eq!(inputs.remotes[&seed].state, SourceState::Stale);
        apply(
            &mut inputs,
            frame(&["b-0", "b-3"], WatchStargatesSourceState::Stale),
        );
        assert_eq!(ids(&inputs), ["b-0", "b-1", "b-2", "b-3"], "added");
        apply(
            &mut inputs,
            frame(&["b-0"], WatchStargatesSourceState::Live),
        );
        assert_eq!(ids(&inputs), ["b-0"], "a live frame replaces");
    }

    // D-DSC-04 (SRD DSC-09, RES-03): a failed lookup keeps the last set and marks it stale;
    // the first lookup failing stands in this replica alone; an answer makes it live again.
    #[test]
    fn a_failed_lookup_keeps_the_last_set() {
        let me = stargate("sg-0", "sg-0:50071", "");
        let all = vec![
            me.clone(),
            stargate("sg-1", "sg-1:50071", ""),
            stargate("sg-2", "sg-2:50071", ""),
        ];
        let mut inputs = ListInputs::default();
        apply_poll(&mut inputs, None, std::slice::from_ref(&me));
        assert!(inputs.polled);
        assert_eq!(inputs.discovered, std::slice::from_ref(&me));
        assert_eq!(inputs.local.state, SourceState::Stale);

        apply_poll(&mut inputs, Some(all.clone()), std::slice::from_ref(&me));
        assert_eq!(inputs.discovered, all);
        assert_eq!(inputs.local.state, SourceState::Live);
        let live_since = inputs.local.since_unix_ms;

        apply_poll(&mut inputs, None, std::slice::from_ref(&me));
        assert_eq!(inputs.discovered, all, "never shrinks on an error");
        assert_eq!(inputs.local.state, SourceState::Stale);
        assert!(inputs.local.since_unix_ms >= live_since);

        apply_poll(
            &mut inputs,
            Some(all[..2].to_vec()),
            std::slice::from_ref(&me),
        );
        assert_eq!(inputs.discovered.len(), 2, "an answer removes");
        assert_eq!(inputs.local.state, SourceState::Live);
    }

    /// Discovery whose lookups fail while `fail` is set.
    struct FlakyDiscovery {
        me: StargateInfo,
        answer: parking_lot::Mutex<Vec<StargateInfo>>,
        fail: std::sync::atomic::AtomicBool,
    }

    #[async_trait::async_trait]
    impl Discovery for FlakyDiscovery {
        fn initial_stargates(&self) -> Vec<StargateInfo> {
            vec![self.me.clone()]
        }

        async fn discover_stargates(&self) -> Vec<StargateInfo> {
            self.answer.lock().clone()
        }

        async fn discover_stargates_checked(&self) -> Option<Vec<StargateInfo>> {
            (!self.fail.load(std::sync::atomic::Ordering::SeqCst))
                .then(|| self.answer.lock().clone())
        }

        fn peer_watch_url(&self, _peer: &StargateInfo) -> Option<String> {
            None
        }
    }

    // D-DSC-04 (SRD DSC-09, RES-03): through the publisher, a DNS error leaves the region
    // view as it was (marked stale) and recovery applies the next answer.
    #[tokio::test(start_paused = true)]
    async fn publisher_keeps_the_region_through_a_dns_error() {
        let me = stargate("sg-0", "sg-0:50071", "");
        let discovery = Arc::new(FlakyDiscovery {
            me: me.clone(),
            answer: parking_lot::Mutex::new(vec![
                me.clone(),
                stargate("sg-1", "sg-1:50071", ""),
                stargate("sg-2", "sg-2:50071", ""),
            ]),
            fail: std::sync::atomic::AtomicBool::new(false),
        });
        let (tasks, _failures) = CriticalTaskGroup::new("test");
        let handle = spawn_watch_stargates_publisher(WatchStargatesPublisherConfig {
            advertise_addr: "127.0.0.1:50071".parse().unwrap(),
            discovery_dns_name: "stargate-headless".to_owned(),
            discovery: Box::new(SharedFlaky(discovery.clone())),
            remote_watch_stargate_urls: Vec::new(),
            grpc_pylon_dial_addr: None,
            discovery_poll_interval: Duration::from_secs(1),
            tasks: tasks.clone(),
            state: Arc::new(StargateState::new()),
            description: ReplicaDescription::default(),
            client: Arc::new(WatchClient {
                token: None,
                tls_ca_pem: None,
                heartbeat: Duration::from_secs(5),
                idle_timeout: Duration::from_secs(15),
                open_timeout: Duration::from_secs(5),
            }),
            follow_peers: true,
            follow_remotes: true,
            remote_regions: BTreeMap::new(),
            remote_startup_wait: DEFAULT_REMOTE_STARTUP_WAIT,
            metrics: None,
        });
        let region = |handle: &ReplicaListHandle| handle.current().view(ListView::Region);
        tokio::time::sleep(Duration::from_millis(1500)).await;
        let before = region(&handle);
        assert_eq!(before.stargates.len(), 3);
        assert_eq!(
            before.local_source.as_ref().unwrap().state(),
            WatchStargatesSourceState::Live
        );
        assert!(
            !handle
                .current()
                .view(ListView::Environment)
                .stargates
                .is_empty(),
            "no remote source: the environment list is served at once"
        );

        discovery
            .fail
            .store(true, std::sync::atomic::Ordering::SeqCst);
        tokio::time::sleep(Duration::from_secs(2)).await;
        let during = region(&handle);
        assert_eq!(
            during.stargates, before.stargates,
            "unchanged through the error"
        );
        assert_eq!(
            during.local_source.as_ref().unwrap().state(),
            WatchStargatesSourceState::Stale
        );

        discovery.answer.lock().truncate(2);
        discovery
            .fail
            .store(false, std::sync::atomic::Ordering::SeqCst);
        tokio::time::sleep(Duration::from_secs(2)).await;
        let after = region(&handle);
        assert_eq!(after.stargates.len(), 2, "a successful lookup removes");
        assert_eq!(
            after.local_source.as_ref().unwrap().state(),
            WatchStargatesSourceState::Live
        );
        tasks.begin_shutdown();
        tasks.wait().await;
    }

    /// `Box<dyn Discovery>` from a shared [`FlakyDiscovery`].
    struct SharedFlaky(Arc<FlakyDiscovery>);

    #[async_trait::async_trait]
    impl Discovery for SharedFlaky {
        fn initial_stargates(&self) -> Vec<StargateInfo> {
            self.0.initial_stargates()
        }

        async fn discover_stargates(&self) -> Vec<StargateInfo> {
            self.0.discover_stargates().await
        }

        async fn discover_stargates_checked(&self) -> Option<Vec<StargateInfo>> {
            self.0.discover_stargates_checked().await
        }

        fn peer_watch_url(&self, peer: &StargateInfo) -> Option<String> {
            self.0.peer_watch_url(peer)
        }
    }

    // D-SG-20 (SRD RES-06), D-SG-21 (SRD RES-08): a peer's own v2 entry is kept while it is
    // unreachable; a v1 peer has none; an update from a replaced follower is ignored.
    #[tokio::test]
    async fn peer_updates_follow_the_current_follower() {
        let mut inputs = ListInputs::default();
        let peers = peers_with("sg-1", 7);
        let report = StargateInfo {
            state: StargateReplicaState::Draining as i32,
            ..stargate("sg-1", "sg-1:50071", "")
        };
        let peer = |generation| SourceId::Peer {
            key: "sg-1".to_owned(),
            generation,
        };
        apply_update(
            &mut inputs,
            &peers,
            "",
            peer(7),
            FollowUpdate::List(v2_list(vec![report.clone()], "region-a")),
        );
        assert_eq!(inputs.peer_reports["sg-1"], report);
        apply_update(&mut inputs, &peers, "", peer(7), FollowUpdate::Unavailable);
        assert_eq!(
            inputs.peer_reports["sg-1"], report,
            "kept while unreachable"
        );
        apply_update(
            &mut inputs,
            &peers,
            "",
            peer(6),
            FollowUpdate::List(v2_list(Vec::new(), "region-a")),
        );
        assert!(inputs.peer_reports.contains_key("sg-1"), "a stale follower");
        apply_update(
            &mut inputs,
            &peers,
            "",
            peer(7),
            FollowUpdate::List(WatchStargatesResponse {
                stargates: vec![stargate("sg-1", "sg-1:50071", "")],
                ..WatchStargatesResponse::default()
            }),
        );
        assert!(!inputs.peer_reports.contains_key("sg-1"), "a v1 peer");
    }
}
