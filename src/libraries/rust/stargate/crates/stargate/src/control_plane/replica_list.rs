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

//! The Stargate replica list that WatchStargates serves, and its v1 and v2 views.
//!
//! Implements:
//! - SDD 3.7, D-DSC-01 (SRD DSC-01, DSC-03, DSC-08, DSC-10): each replica serves its own list.
//!   It is built from headless DNS in this region (the replica and its local peers) and from
//!   the other regions' own lists (remote sources). Each entry carries the v2 fields: region,
//!   SNI name, ingress address and the replica's state.
//! - SDD 3.7, D-DSC-01 (SRD DSC-01, DSC-08): v2 replica IDs are unique across the environment:
//!   a replica that knows its region lists itself and its DNS peers as `<region>/<id>`
//!   ([`qualify_id`]), and the v2 handshake ack announces the same ID. Entries are merged by
//!   (region, ID); an ID listed for two regions is kept for both and reported
//!   ([`ReplicaList::duplicate_ids`]).
//! - SDD 3.7, D-DSC-04 on the server side (SRD DSC-09, RES-03): every source (this region's
//!   DNS, each other region's seed) is live, stale or pending ([`SourceState`]). A source
//!   that cannot be read keeps its last set and is marked stale; for a region with a live
//!   source only live sources count, so its replicas leave the list only when a readable
//!   source stops returning them. The environment view is held until every remote source was
//!   read once or a startup bound passed, and then lists unread sources as pending with their
//!   configured region. Reader rule: keep the previous entries of a region whose sources are
//!   all pending or stale; drop a replica only when a live source of its region omits it.
//! - SDD 3.7, D-DSC-06 (SRD DSC-13, SVC-04): the view is chosen by the request's version. A
//!   version 0 request (released Pylons) gets the v1 list exactly as before this change.
//! - SDD 3.3, D-SG-20 (SRD RES-06) and D-SG-21 (SRD RES-08, DSC-03, SVC-03): the replica's own
//!   state, `WARMING` until it has fresh pool state for some model, then `READY`, and
//!   `DRAINING` from the start of its graceful shutdown.
//!
//! # Views
//!
//! | Request | List |
//! |---|---|
//! | version 0 (v1) | this region from DNS (as today) plus `watch_stargate_urls` |
//! | version 2, scope `ENVIRONMENT` | this replica, its local peers and every remote source's replicas |
//! | version 2, scope `REGION` | this replica and its local peers |
//! | version 2, scope `REPLICA` | this replica only |
//!
//! A v2 view is complete for its scope: `watch_stargate_urls` is empty. Region and
//! environment views carry `local_source`; the environment view carries `remote_sources`.
//!
//! # Where the v2 fields come from
//!
//! - This replica: `--region`, `--replica-sni-name` (default: the reverse tunnel's advertised
//!   host, the same name the registration ack returns as `reverse_tunnel_target`) and
//!   `--replica-ingress-address` (default: `--reverse-tunnel-pylon-dial-addr`, else the
//!   reverse tunnel target). In direct mode, without a reverse tunnel, SNI and ingress are
//!   empty unless configured.
//! - A local peer: its own replica-scope list when this replica follows it (the peer's report
//!   replaces the DNS entry, so the peer's own ID, fields and state win); otherwise derived:
//!   this replica's region, the SNI name rendered from `--advertised-hostname-template` with
//!   the peer's ID as pod name, the configured `--replica-ingress-address` (regional by
//!   definition), and state `UNSPECIFIED`.
//! - A remote replica: as its own region reported it.
//!
//! Design note (D-SG-20): the SDD says a replica reports ready "per model". The list carries a
//! replica-level state instead, for three reasons. Pools are the list's readers and must
//! connect to a warming replica, because that is how it gets the state it needs (SRD DSC-08,
//! RES-06), so no reader acts on per-model readiness. A per-model list derived from pool
//! membership would show every pool the models other pools serve, which SRD DSC-10 reserves
//! for Stargate replicas and operators. And a per-caller filtered list would not survive the
//! federation between regions. The replica-level `READY` is D-SG-20's condition for at least
//! one model; it is computed live, so a replica whose last pool left goes back to `WARMING`.

use std::collections::{BTreeMap, BTreeSet, HashMap};

use serde::Serialize;
use stargate_forwarding::render_hostname;
use stargate_proto::WATCH_STARGATES_VERSION;
use stargate_proto::pb::{
    StargateInfo, StargateReplicaState, WatchStargatesRequest, WatchStargatesResponse,
    WatchStargatesScope, WatchStargatesSourceState, WatchStargatesSourceStatus,
};

/// Most replicas taken from one remote source; the rest are dropped with a warning
/// (SRD SEC-L2-08: externally supplied objects are bounded).
pub(crate) const MAX_SOURCE_REPLICAS: usize = 1024;

/// The list a WatchStargates stream serves, chosen by its request (D-DSC-06).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) enum ListView {
    /// Version 0: the v1 list, unchanged for released clients.
    V1,
    /// Version 2, every replica of the environment.
    Environment,
    /// Version 2, this replica and its local peers.
    Region,
    /// Version 2, this replica only.
    Replica,
}

impl ListView {
    /// Every view, for metrics.
    pub(crate) const ALL: [Self; 4] = [Self::V1, Self::Environment, Self::Region, Self::Replica];

    // D-DSC-06 (SRD DSC-13, SVC-04): the request's version selects the contract.
    /// The view a request asks for. Version 1 never shipped and reads as v1; versions above 2
    /// are answered with v2 (the response's `version` says so). A scope needs version 2, and an
    /// unknown scope is refused rather than guessed.
    pub(crate) fn from_request(request: &WatchStargatesRequest) -> Result<Self, &'static str> {
        if request.version < WATCH_STARGATES_VERSION {
            if request.scope != WatchStargatesScope::Environment as i32 {
                return Err("a WatchStargates scope requires version 2");
            }
            return Ok(Self::V1);
        }
        match WatchStargatesScope::try_from(request.scope) {
            Ok(WatchStargatesScope::Environment) => Ok(Self::Environment),
            Ok(WatchStargatesScope::Region) => Ok(Self::Region),
            Ok(WatchStargatesScope::Replica) => Ok(Self::Replica),
            Err(_) => Err("unknown WatchStargates scope"),
        }
    }

    /// Stable label for metrics and logs.
    pub(crate) const fn label(self) -> &'static str {
        match self {
            Self::V1 => "v1",
            Self::Environment => "environment",
            Self::Region => "region",
            Self::Replica => "replica",
        }
    }
}

/// Renders a local peer's SNI name from its replica ID (D-DSC-01): the Kubernetes
/// `--advertised-hostname-template` with the peer's ID as `{pod_name}`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PeerSniTemplate {
    /// Template with `{pod_name}` and `{namespace}`.
    pub template: String,
    /// Namespace substituted for `{namespace}`.
    pub namespace: String,
}

/// How this replica describes itself in WatchStargates v2 (D-DSC-01), as configured. Empty or
/// `None` values keep today's behaviour: v1 lists never carry them, and v2 lists fall back to
/// the defaults documented on each field.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ReplicaListConfig {
    /// Region of this replica and of its local peers (`--region`); also the region first-turn
    /// placement prefers (`LoadBalancerContext`, D-SG-12). Empty: not known.
    pub region: String,
    /// This replica's SNI name (`--replica-sni-name`). Default: the reverse tunnel's
    /// advertised host; empty in direct mode.
    pub sni_name: Option<String>,
    /// The regional ingress address, `host:port` for QUIC through stargate-k8s-router
    /// (`--replica-ingress-address`). Shared by every replica of the region, so it is also
    /// used for local peers. Default for this replica: the reverse tunnel's Pylon dial
    /// address, else its target; empty for peers and in direct mode.
    pub ingress_address: Option<String>,
    /// Renders local peers' SNI names; `None` outside Kubernetes.
    pub peer_sni_template: Option<PeerSniTemplate>,
}

/// The reverse tunnel facts this replica's defaults come from.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct ReverseTunnelFacts {
    /// Rendered advertised host: the QUIC SNI routing identity.
    pub(crate) advertised_host: String,
    /// `--reverse-tunnel-pylon-dial-addr`, else the target (`host:port`).
    pub(crate) pylon_dial_addr: String,
}

/// [`ReplicaListConfig`] resolved against this replica's reverse tunnel (D-DSC-01).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct ReplicaDescription {
    pub(crate) region: String,
    /// This replica's SNI name.
    pub(crate) sni_name: String,
    /// This replica's ingress address.
    pub(crate) ingress_address: String,
    /// Configured regional ingress, used for peers.
    pub(crate) regional_ingress_address: String,
    pub(crate) peer_sni_template: Option<PeerSniTemplate>,
}

fn non_empty(value: Option<&str>) -> Option<&str> {
    value.map(str::trim).filter(|value| !value.is_empty())
}

impl ReplicaDescription {
    /// Applies the defaults of [`ReplicaListConfig`].
    pub(crate) fn resolve(
        config: &ReplicaListConfig,
        reverse: Option<&ReverseTunnelFacts>,
    ) -> Self {
        let configured_ingress = non_empty(config.ingress_address.as_deref()).map(str::to_owned);
        Self {
            region: config.region.trim().to_owned(),
            sni_name: non_empty(config.sni_name.as_deref())
                .map(str::to_owned)
                .or_else(|| reverse.map(|reverse| reverse.advertised_host.clone()))
                .unwrap_or_default(),
            ingress_address: configured_ingress
                .clone()
                .or_else(|| reverse.map(|reverse| reverse.pylon_dial_addr.clone()))
                .unwrap_or_default(),
            regional_ingress_address: configured_ingress.unwrap_or_default(),
            peer_sni_template: config.peer_sni_template.clone(),
        }
    }

    /// The v2 fields of a local peer this replica knows only from DNS.
    fn derive_peer(&self, peer: &mut StargateInfo) {
        peer.region.clone_from(&self.region);
        peer.sni_name = match &self.peer_sni_template {
            Some(template) if !peer.stargate_id.is_empty() => {
                render_hostname(&template.template, &peer.stargate_id, &template.namespace)
            }
            _ => String::new(),
        };
        peer.ingress_address
            .clone_from(&self.regional_ingress_address);
        peer.state = StargateReplicaState::Unspecified as i32;
    }
}

/// What this replica knows about its own state (D-SG-20, D-SG-21).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct SelfStatus {
    /// At least one routing target has an active backend: a pool connected and its share is
    /// fresh (D-SG-20).
    pub(crate) has_state: bool,
    /// Graceful shutdown started (D-SG-21). Never cleared.
    pub(crate) draining: bool,
}

impl SelfStatus {
    pub(crate) fn state(self) -> StargateReplicaState {
        if self.draining {
            StargateReplicaState::Draining
        } else if self.has_state {
            StargateReplicaState::Ready
        } else {
            StargateReplicaState::Warming
        }
    }
}

/// The state of one source of the list (proto `WatchStargatesSourceState`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) enum SourceState {
    /// Never read: no entries.
    #[default]
    Pending,
    /// Readable: its entries are current, and only it removes replicas of its region.
    Live,
    /// Read before, unreadable now: its entries are the last set it returned (D-DSC-04).
    Stale,
}

impl SourceState {
    fn wire(self) -> WatchStargatesSourceState {
        match self {
            Self::Pending => WatchStargatesSourceState::Pending,
            Self::Live => WatchStargatesSourceState::Live,
            Self::Stale => WatchStargatesSourceState::Stale,
        }
    }

    fn label(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Live => "live",
            Self::Stale => "stale",
        }
    }
}

/// This region's source, headless DNS (D-DSC-04 on the server side).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct LocalSource {
    /// `Pending` before the first poll, `Stale` while lookups fail (the last answer stays).
    pub(crate) state: SourceState,
    /// When the state was entered, Unix milliseconds.
    pub(crate) since_unix_ms: u64,
}

/// One remote region source: another region's list, read through its seed (D-DSC-01).
#[derive(Clone, Debug, Default, PartialEq)]
pub(crate) struct RemoteSource {
    /// The region configured for the seed (`--remote-region`); it attributes the source
    /// before its first answer and wins over the region the source reports.
    pub(crate) configured_region: Option<String>,
    /// The region the source reported; empty for a v1 source or before its first list.
    pub(crate) reported_region: String,
    /// Its replicas as it last returned them (D-DSC-04: kept while it cannot be read).
    pub(crate) replicas: Vec<StargateInfo>,
    pub(crate) state: SourceState,
    /// When the state was entered, Unix milliseconds; 0 while pending. Unchanged while the
    /// state holds, so a source's heartbeat does not republish the list.
    pub(crate) since_unix_ms: u64,
    /// The seed has answered with a v2 list at least once (sticky). Within a region, a live
    /// v2 source decides; a v1 source (a released Stargate, an older router) can add entries
    /// but never remove those a v2 source of the region listed. A v1 answer from a seed that
    /// answered v2 before (an old pod reached during the region's upgrade) leaves the source
    /// stale with its last v2 set: its bare IDs must not replace the region-qualified ones.
    pub(crate) v2: bool,
    /// The source reported this replica's own region (a seed resolving to this region):
    /// its entries and status are left out, since they would echo local replicas and, while
    /// stale, keep replicas DNS already dropped.
    pub(crate) own_region: bool,
}

impl RemoteSource {
    /// A source that was never read.
    pub(crate) fn pending(configured_region: Option<String>) -> Self {
        Self {
            configured_region,
            ..Self::default()
        }
    }

    /// The region the source covers: configured, else reported.
    pub(crate) fn region(&self) -> &str {
        self.configured_region
            .as_deref()
            .unwrap_or(&self.reported_region)
    }
}

/// Everything a list is built from. Owned by the publisher (`watch_stargates`).
#[derive(Clone, Debug, Default)]
pub(crate) struct ListInputs {
    /// Set by the first discovery poll. Before it every view is empty, so streams wait for
    /// the first real list instead of a self-only placeholder.
    pub(crate) polled: bool,
    /// The DNS list, normalized: this region, this replica included. A failed lookup keeps
    /// the last answer (D-DSC-04).
    pub(crate) discovered: Vec<StargateInfo>,
    pub(crate) local: LocalSource,
    pub(crate) status: SelfStatus,
    /// Each followed local peer's own entry (its replica-scope list), by the peer's DNS key.
    pub(crate) peer_reports: HashMap<String, StargateInfo>,
    /// Remote region sources by seed URL.
    pub(crate) remotes: BTreeMap<String, RemoteSource>,
    /// Every remote source has been read once, or the startup bound passed. Before that
    /// the environment view is empty, so no reader sees a list without other regions.
    pub(crate) remotes_settled: bool,
}

/// The fixed parts of every list this replica builds.
#[derive(Clone, Debug)]
pub(crate) struct ListBuilder {
    /// This replica as discovery describes it (`Discovery::initial_stargates`).
    pub(crate) self_info: StargateInfo,
    pub(crate) description: ReplicaDescription,
    /// Remote Watch URLs for v1 clients, normalized.
    pub(crate) remote_watch_urls: Vec<String>,
    pub(crate) grpc_pylon_dial_addr: Option<String>,
}

/// The dedup key of a list entry: its ID, else its advertised address.
pub(crate) fn entry_key(info: &StargateInfo) -> &str {
    if info.stargate_id.is_empty() {
        &info.advertise_addr
    } else {
        &info.stargate_id
    }
}

// D-DSC-01 (SRD DSC-01, DSC-08): replica IDs are unique across the environment.
/// The v2 list ID of a replica of `region`: `<region>/<id>`. An ID that already carries the
/// prefix, an empty ID, or an unknown region leaves the ID as it is.
pub(crate) fn qualify_id(region: &str, id: &str) -> String {
    if region.is_empty() || id.is_empty() || id.starts_with(&format!("{region}/")) {
        id.to_owned()
    } else {
        format!("{region}/{id}")
    }
}

impl ListBuilder {
    /// The key of this replica's entry in the v1 (DNS) list.
    pub(crate) fn self_key(&self) -> &str {
        entry_key(&self.self_info)
    }

    /// This replica's v2 list ID, which the v2 handshake ack announces as `stargateId`.
    pub(crate) fn self_list_id(&self) -> String {
        qualify_id(&self.description.region, &self.self_info.stargate_id)
    }

    /// Builds the list from `inputs`.
    pub(crate) fn build(&self, inputs: &ListInputs) -> ReplicaList {
        let v1 = super::watch_stargates::build_watch_stargates_response(
            inputs.discovered.clone(),
            &self.remote_watch_urls,
            self.grpc_pylon_dial_addr.as_deref(),
        );
        let region = &self.description.region;
        let self_key = self.self_key();
        let self_list_id = self.self_list_id();
        // D-SG-20 (SRD RES-06), D-SG-21 (SRD RES-08): this replica's own entry and state.
        let mut self_entry = v1
            .stargates
            .iter()
            .find(|info| entry_key(info) == self_key)
            .cloned()
            .unwrap_or_else(|| {
                let mut info = self.self_info.clone();
                if let Some(addr) = non_empty(self.grpc_pylon_dial_addr.as_deref()) {
                    info.grpc_pylon_dial_addr = addr.to_owned();
                }
                info
            });
        self_entry.stargate_id.clone_from(&self_list_id);
        self_entry.region.clone_from(region);
        self_entry.sni_name.clone_from(&self.description.sni_name);
        self_entry
            .ingress_address
            .clone_from(&self.description.ingress_address);
        self_entry.state = inputs.status.state() as i32;

        let mut peers: BTreeMap<String, StargateInfo> = BTreeMap::new();
        for discovered in v1
            .stargates
            .iter()
            .filter(|info| entry_key(info) != self_key)
        {
            let peer = match inputs.peer_reports.get(entry_key(discovered)) {
                // The peer's own report is authoritative for its ID, fields and state.
                Some(report) => report.clone(),
                None => {
                    let mut peer = discovered.clone();
                    self.description.derive_peer(&mut peer);
                    peer.stargate_id = qualify_id(region, &peer.stargate_id);
                    peer
                }
            };
            if entry_key(&peer) == self_list_id {
                continue;
            }
            peers.entry(entry_key(&peer).to_owned()).or_insert(peer);
        }

        ReplicaList {
            polled: inputs.polled,
            region: region.clone(),
            v1,
            self_entry,
            peers: peers.into_values().collect(),
            local: inputs.local,
            remotes: inputs
                .remotes
                .iter()
                .map(|(seed, source)| (seed.clone(), source.clone()))
                .collect(),
            remotes_settled: inputs.remotes_settled,
        }
    }
}

/// One published replica list. Every view is computed from it.
#[derive(Clone, Debug, Default, PartialEq)]
pub(crate) struct ReplicaList {
    polled: bool,
    region: String,
    /// The v1 list, exactly as released servers build it.
    v1: WatchStargatesResponse,
    /// This replica with its v2 fields and state.
    self_entry: StargateInfo,
    /// Local peers with their v2 fields, sorted by key, without this replica.
    peers: Vec<StargateInfo>,
    local: LocalSource,
    /// Remote sources by seed URL.
    remotes: Vec<(String, RemoteSource)>,
    remotes_settled: bool,
}

/// The merge key of an environment entry: (region, ID).
type EntryKey = (String, String);

impl ReplicaList {
    /// This replica's own entry.
    pub(crate) fn self_entry(&self) -> &StargateInfo {
        &self.self_entry
    }

    fn local(&self) -> Vec<StargateInfo> {
        let mut local: BTreeMap<String, StargateInfo> = self
            .peers
            .iter()
            .map(|peer| (entry_key(peer).to_owned(), peer.clone()))
            .collect();
        local.insert(
            entry_key(&self.self_entry).to_owned(),
            self.self_entry.clone(),
        );
        local.into_values().collect()
    }

    /// Remote sources that take part in the views (not echoes of this region).
    fn listed_remotes(&self) -> impl Iterator<Item = &(String, RemoteSource)> {
        self.remotes.iter().filter(|(_, source)| !source.own_region)
    }

    // D-DSC-01 (SRD DSC-01, DSC-03, DSC-08), D-DSC-04 (SRD DSC-09): every replica of the
    // environment.
    /// Every replica of the environment, merged by (region, ID). Local entries win over a
    /// remote echo of them. For each other region:
    /// - with a live v2 source, only its live v2 sources count (a stale source must not keep
    ///   a replica a readable one dropped, and a v1 answer must not decide);
    /// - otherwise, with any v2 source, every source counts: v1 answers add entries but never
    ///   remove those the region's v2 sources listed last (D-DSC-04, mixed versions);
    /// - with only v1 sources, its live sources count when it has one, else its stale sets.
    ///
    /// A remote entry without a region takes its source's region. A source without any
    /// region is a group of its own.
    fn environment(&self) -> Vec<StargateInfo> {
        let mut all: BTreeMap<EntryKey, StargateInfo> = self
            .local()
            .into_iter()
            .map(|info| ((self.region.clone(), entry_key(&info).to_owned()), info))
            .collect();
        let mut groups: BTreeMap<String, Vec<&RemoteSource>> = BTreeMap::new();
        for (seed, source) in self.listed_remotes() {
            let group = if source.region().is_empty() {
                format!("seed:{seed}")
            } else {
                format!("region:{}", source.region())
            };
            groups.entry(group).or_default().push(source);
        }
        for sources in groups.into_values() {
            let live = |source: &&RemoteSource| source.state == SourceState::Live;
            let any_live_v2 = sources.iter().any(|source| live(source) && source.v2);
            let any_v2 = sources.iter().any(|source| source.v2);
            let any_live = sources.iter().any(live);
            let counts = |source: &&RemoteSource| {
                if any_live_v2 {
                    live(source) && source.v2
                } else if any_v2 {
                    true
                } else {
                    !any_live || live(source)
                }
            };
            for source in sources.iter().copied().filter(counts) {
                for replica in &source.replicas {
                    let mut replica = replica.clone();
                    if replica.region.is_empty() {
                        replica.region = source.region().to_owned();
                    }
                    all.entry((replica.region.clone(), entry_key(&replica).to_owned()))
                        .or_insert(replica);
                }
            }
        }
        all.into_values().collect()
    }

    // D-DSC-01 (SRD DSC-01): IDs must be unique across the environment.
    /// IDs listed for more than one region. Every entry stays listed; these are logged and
    /// counted (`watch_stargates_duplicate_replica_ids`).
    pub(crate) fn duplicate_ids(&self) -> Vec<String> {
        let mut regions: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        for info in self.environment() {
            regions
                .entry(info.stargate_id.clone())
                .or_default()
                .insert(info.region);
        }
        regions
            .into_iter()
            .filter(|(id, regions)| !id.is_empty() && regions.len() > 1)
            .map(|(id, _)| id)
            .collect()
    }

    fn local_status(&self) -> WatchStargatesSourceStatus {
        WatchStargatesSourceStatus {
            region: self.region.clone(),
            since_unix_ms: self.local.since_unix_ms,
            state: self.local.state.wire() as i32,
        }
    }

    /// The response for `view`. Before the first discovery poll every view is empty, and the
    /// environment view also until the remote sources settled.
    pub(crate) fn view(&self, view: ListView) -> WatchStargatesResponse {
        if !self.polled {
            return WatchStargatesResponse::default();
        }
        let v2 = |stargates: Vec<StargateInfo>| WatchStargatesResponse {
            stargates,
            version: WATCH_STARGATES_VERSION,
            region: self.region.clone(),
            ..WatchStargatesResponse::default()
        };
        match view {
            ListView::V1 => self.v1.clone(),
            ListView::Replica => v2(vec![self.self_entry.clone()]),
            ListView::Region => WatchStargatesResponse {
                local_source: Some(self.local_status()),
                ..v2(self.local())
            },
            // D-DSC-04 (SRD DSC-09): no environment list before the other regions were read
            // once, or the startup bound passed.
            ListView::Environment if !self.remotes_settled => WatchStargatesResponse::default(),
            ListView::Environment => WatchStargatesResponse {
                remote_sources: self
                    .listed_remotes()
                    .map(|(_, source)| WatchStargatesSourceStatus {
                        region: source.region().to_owned(),
                        since_unix_ms: source.since_unix_ms,
                        state: source.state.wire() as i32,
                    })
                    .collect(),
                local_source: Some(self.local_status()),
                ..v2(self.environment())
            },
        }
    }

    // D-DSC-05 (SRD DSC-05, OBS-11): the replicas a pool is expected to reach.
    /// IDs of the listed replicas a pool should be connected to: every replica of the
    /// environment that is not draining. Entries without an ID cannot be matched with a
    /// pool's report and are left out.
    pub(crate) fn coverage_targets(&self) -> BTreeSet<String> {
        if !self.polled {
            return BTreeSet::new();
        }
        self.environment()
            .into_iter()
            .filter(|info| {
                !info.stargate_id.is_empty() && info.state() != StargateReplicaState::Draining
            })
            .map(|info| info.stargate_id)
            .collect()
    }

    /// Number of remote sources that cannot be read right now.
    pub(crate) fn stale_remote_sources(&self) -> usize {
        self.listed_remotes()
            .filter(|(_, source)| source.state == SourceState::Stale)
            .count()
    }

    /// Operator view for `/debug/state`, served on the restricted operator listener (SDD 3.8,
    /// D-API-06; `operator_api`).
    pub(crate) fn debug(&self) -> ReplicaListDebug {
        let entry = |info: &StargateInfo, source: &str| ReplicaDebug {
            stargate_id: info.stargate_id.clone(),
            advertise_addr: info.advertise_addr.clone(),
            region: info.region.clone(),
            sni_name: info.sni_name.clone(),
            ingress_address: info.ingress_address.clone(),
            state: state_label(info.state()),
            source: source.to_owned(),
        };
        let mut replicas = vec![entry(&self.self_entry, "self")];
        replicas.extend(self.peers.iter().map(|peer| entry(peer, "local")));
        // Keyed like the list, by (region, ID), so a cross-region duplicate stays visible.
        let local: BTreeSet<(String, String)> = replicas
            .iter()
            .map(|replica| (self.region.clone(), replica.stargate_id.clone()))
            .collect();
        for (seed, source) in self.listed_remotes() {
            replicas.extend(
                source
                    .replicas
                    .iter()
                    .filter(|replica| {
                        let region = if replica.region.is_empty() {
                            source.region()
                        } else {
                            &replica.region
                        };
                        !local.contains(&(region.to_owned(), replica.stargate_id.clone()))
                    })
                    .map(|replica| entry(replica, seed)),
            );
        }
        ReplicaListDebug {
            version: WATCH_STARGATES_VERSION,
            polled: self.polled,
            region: self.region.clone(),
            local_source: SourceDebug {
                seed: "dns".to_owned(),
                region: self.region.clone(),
                state: self.local.state.label(),
                since_unix_ms: self.local.since_unix_ms,
                replicas: 1 + self.peers.len(),
                ignored_own_region: false,
            },
            remotes_settled: self.remotes_settled,
            replicas,
            remote_sources: self
                .remotes
                .iter()
                .map(|(seed, source)| SourceDebug {
                    seed: seed.clone(),
                    region: source.region().to_owned(),
                    state: source.state.label(),
                    since_unix_ms: source.since_unix_ms,
                    replicas: source.replicas.len(),
                    ignored_own_region: source.own_region,
                })
                .collect(),
            duplicate_ids: self.duplicate_ids(),
        }
    }
}

/// Stable label of a replica state.
pub(crate) fn state_label(state: StargateReplicaState) -> &'static str {
    match state {
        StargateReplicaState::Unspecified => "unspecified",
        StargateReplicaState::Warming => "warming",
        StargateReplicaState::Ready => "ready",
        StargateReplicaState::Draining => "draining",
    }
}

/// `/debug/state` view of the replica list.
#[derive(Clone, Debug, Serialize)]
pub(crate) struct ReplicaListDebug {
    version: u32,
    polled: bool,
    region: String,
    local_source: SourceDebug,
    /// Whether the environment view is served (every remote source read once, or the
    /// startup bound passed).
    remotes_settled: bool,
    replicas: Vec<ReplicaDebug>,
    remote_sources: Vec<SourceDebug>,
    /// IDs listed for more than one region.
    duplicate_ids: Vec<String>,
}

#[derive(Clone, Debug, Serialize)]
struct ReplicaDebug {
    stargate_id: String,
    advertise_addr: String,
    region: String,
    sni_name: String,
    ingress_address: String,
    state: &'static str,
    /// `self`, `local`, or the remote seed URL it came from.
    source: String,
}

#[derive(Clone, Debug, Serialize)]
struct SourceDebug {
    /// The seed URL, or `dns` for this region.
    seed: String,
    region: String,
    /// `pending`, `live` or `stale`.
    state: &'static str,
    since_unix_ms: u64,
    replicas: usize,
    /// The seed answered for this replica's own region and is left out of the lists.
    ignored_own_region: bool,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn info(id: &str, addr: &str) -> StargateInfo {
        StargateInfo {
            stargate_id: id.to_owned(),
            advertise_addr: addr.to_owned(),
            ..StargateInfo::default()
        }
    }

    fn remote(id: &str, region: &str, state: StargateReplicaState) -> StargateInfo {
        StargateInfo {
            region: region.to_owned(),
            sni_name: format!("{id}.{region}.example"),
            ingress_address: format!("quic.{region}.example:50072"),
            state: state as i32,
            ..info(id, &format!("{id}.{region}.example:50071"))
        }
    }

    fn builder() -> ListBuilder {
        ListBuilder {
            self_info: info("sg-0", "sg-0.a.example:50071"),
            description: ReplicaDescription::resolve(
                &ReplicaListConfig {
                    region: "region-a".to_owned(),
                    sni_name: None,
                    ingress_address: Some("quic.region-a.example:50072".to_owned()),
                    peer_sni_template: Some(PeerSniTemplate {
                        template: "{pod_name}.{namespace}.example".to_owned(),
                        namespace: "a".to_owned(),
                    }),
                },
                Some(&ReverseTunnelFacts {
                    advertised_host: "sg-0.a.example".to_owned(),
                    pylon_dial_addr: "10.0.0.1:50072".to_owned(),
                }),
            ),
            remote_watch_urls: vec!["https://region-b.example:443".to_owned()],
            grpc_pylon_dial_addr: None,
        }
    }

    fn inputs() -> ListInputs {
        ListInputs {
            polled: true,
            discovered: vec![
                info("sg-0", "sg-0.a.example:50071"),
                info("sg-1", "sg-1.a.example:50071"),
            ],
            ..ListInputs::default()
        }
    }

    fn ids(response: &WatchStargatesResponse) -> Vec<&str> {
        response
            .stargates
            .iter()
            .map(|info| info.stargate_id.as_str())
            .collect()
    }

    fn request(version: u32, scope: WatchStargatesScope) -> WatchStargatesRequest {
        WatchStargatesRequest {
            version,
            scope: scope as i32,
        }
    }

    // D-DSC-06 (SRD DSC-13, SVC-04): the request's version selects the view; v1 stays v1.
    #[test]
    fn request_version_and_scope_select_the_view() {
        assert_eq!(
            ListView::from_request(&WatchStargatesRequest::default()),
            Ok(ListView::V1)
        );
        assert_eq!(
            ListView::from_request(&request(1, WatchStargatesScope::Environment)),
            Ok(ListView::V1)
        );
        assert_eq!(
            ListView::from_request(&request(2, WatchStargatesScope::Environment)),
            Ok(ListView::Environment)
        );
        assert_eq!(
            ListView::from_request(&request(2, WatchStargatesScope::Region)),
            Ok(ListView::Region)
        );
        assert_eq!(
            ListView::from_request(&request(7, WatchStargatesScope::Replica)),
            Ok(ListView::Replica),
            "a newer client is answered with v2"
        );
        assert!(ListView::from_request(&request(0, WatchStargatesScope::Region)).is_err());
        assert!(
            ListView::from_request(&WatchStargatesRequest {
                version: 2,
                scope: 9
            })
            .is_err()
        );
    }

    fn source(region: &str, replicas: Vec<StargateInfo>, state: SourceState) -> RemoteSource {
        RemoteSource {
            configured_region: Some(region.to_owned()),
            reported_region: region.to_owned(),
            replicas,
            state,
            since_unix_ms: 42,
            v2: true,
            own_region: false,
        }
    }

    fn settled(mut inputs: ListInputs) -> ListInputs {
        inputs.remotes_settled = true;
        inputs.local = LocalSource {
            state: SourceState::Live,
            since_unix_ms: 7,
        };
        inputs
    }

    // D-DSC-06 (SRD SVC-04): the v1 view is today's response: DNS entries (bare IDs) and
    // remote Watch URLs, no v2 field, no remote replica.
    #[test]
    fn v1_view_is_unchanged() {
        let mut inputs = settled(inputs());
        inputs.remotes.insert(
            "https://region-b.example:443".to_owned(),
            source(
                "region-b",
                vec![remote(
                    "region-b/sg-0",
                    "region-b",
                    StargateReplicaState::Ready,
                )],
                SourceState::Live,
            ),
        );
        inputs.status.has_state = true;
        let list = builder().build(&inputs);
        let v1 = list.view(ListView::V1);
        assert_eq!(
            v1,
            super::super::watch_stargates::build_watch_stargates_response(
                inputs.discovered.clone(),
                &["https://region-b.example:443".to_owned()],
                None,
            )
        );
        assert_eq!(ids(&v1), ["sg-0", "sg-1"]);
        assert_eq!(v1.version, 0);
        assert!(v1.local_source.is_none() && v1.remote_sources.is_empty());
        assert!(v1.stargates.iter().all(|info| info.region.is_empty()
            && info.sni_name.is_empty()
            && info.ingress_address.is_empty()
            && info.state == 0));
        assert_eq!(v1.watch_stargate_urls, ["https://region-b.example:443"]);
    }

    // D-DSC-01 (SRD DSC-01, DSC-03): v2 fields and region-qualified IDs for this replica and
    // for a peer known only from DNS; the environment view adds remote replicas, attributed
    // to their region, and every source's status.
    #[test]
    fn v2_views_fill_the_new_fields() {
        let mut inputs = settled(inputs());
        inputs.remotes.insert(
            "https://region-b.example:443".to_owned(),
            source(
                "region-b",
                vec![
                    remote("region-b/sg-0", "region-b", StargateReplicaState::Ready),
                    // A v1 source's entry has no region: it takes its source's.
                    info("sg-legacy", "sg-legacy.region-b.example:50071"),
                    // An echo of a local replica never replaces the local entry.
                    remote("region-a/sg-1", "region-a", StargateReplicaState::Draining),
                ],
                SourceState::Live,
            ),
        );
        let list = builder().build(&inputs);
        assert_eq!(builder().self_list_id(), "region-a/sg-0");

        let replica = list.view(ListView::Replica);
        assert_eq!(replica.version, 2);
        assert_eq!(replica.region, "region-a");
        let [me] = replica.stargates.as_slice() else {
            panic!("one entry: {replica:?}");
        };
        assert_eq!(
            me.stargate_id, "region-a/sg-0",
            "unique across the environment"
        );
        assert_eq!(me.region, "region-a");
        assert_eq!(
            me.sni_name, "sg-0.a.example",
            "reverse tunnel advertised host"
        );
        assert_eq!(
            me.ingress_address, "quic.region-a.example:50072",
            "configured regional ingress wins over the Pylon dial address"
        );
        assert_eq!(me.state(), StargateReplicaState::Warming);

        let region = list.view(ListView::Region);
        assert_eq!(ids(&region), ["region-a/sg-0", "region-a/sg-1"]);
        let peer = &region.stargates[1];
        assert_eq!(peer.region, "region-a");
        assert_eq!(
            peer.sni_name, "sg-1.a.example",
            "rendered from the pod name, not the list ID"
        );
        assert_eq!(peer.ingress_address, "quic.region-a.example:50072");
        assert_eq!(peer.state(), StargateReplicaState::Unspecified);
        assert!(region.watch_stargate_urls.is_empty());
        assert!(region.remote_sources.is_empty());
        assert_eq!(
            region.local_source,
            Some(WatchStargatesSourceStatus {
                region: "region-a".to_owned(),
                since_unix_ms: 7,
                state: WatchStargatesSourceState::Live as i32,
            })
        );

        let environment = list.view(ListView::Environment);
        assert_eq!(
            ids(&environment),
            [
                "region-a/sg-0",
                "region-a/sg-1",
                "region-b/sg-0",
                "sg-legacy"
            ]
        );
        assert_eq!(
            environment.stargates[1].state(),
            StargateReplicaState::Unspecified,
            "the local entry, not the echo"
        );
        assert_eq!(environment.stargates[3].region, "region-b");
        assert!(environment.watch_stargate_urls.is_empty());
        assert_eq!(
            environment.remote_sources,
            [WatchStargatesSourceStatus {
                region: "region-b".to_owned(),
                since_unix_ms: 42,
                state: WatchStargatesSourceState::Live as i32,
            }]
        );
        assert!(list.duplicate_ids().is_empty());
        assert_eq!(
            list.coverage_targets(),
            [
                "region-a/sg-0",
                "region-a/sg-1",
                "region-b/sg-0",
                "sg-legacy"
            ]
            .into_iter()
            .map(str::to_owned)
            .collect()
        );
    }

    // D-DSC-01 (SRD DSC-01): an ID listed for two regions is listed for both and reported,
    // never dropped; a replica without a region keeps bare IDs.
    #[test]
    fn duplicate_ids_across_regions_are_kept_and_reported() {
        let mut inputs = settled(inputs());
        inputs.remotes.insert(
            "https://region-b.example:443".to_owned(),
            source(
                "region-b",
                vec![remote(
                    "region-a/sg-1",
                    "region-b",
                    StargateReplicaState::Ready,
                )],
                SourceState::Live,
            ),
        );
        let list = builder().build(&inputs);
        let environment = list.view(ListView::Environment);
        let regions: Vec<(&str, &str)> = environment
            .stargates
            .iter()
            .map(|info| (info.stargate_id.as_str(), info.region.as_str()))
            .collect();
        assert_eq!(
            regions,
            [
                ("region-a/sg-0", "region-a"),
                ("region-a/sg-1", "region-a"),
                ("region-a/sg-1", "region-b"),
            ]
        );
        assert_eq!(list.duplicate_ids(), ["region-a/sg-1"]);

        let unregioned = ListBuilder {
            description: ReplicaDescription::default(),
            ..builder()
        };
        let mut bare = settled(self::inputs());
        bare.remotes.insert(
            "https://region-b.example:443".to_owned(),
            source(
                "region-b",
                vec![info("sg-0", "sg-0.b.example:50071")],
                SourceState::Live,
            ),
        );
        let list = unregioned.build(&bare);
        assert_eq!(
            list.self_entry().stargate_id,
            "sg-0",
            "no region, no prefix"
        );
        assert_eq!(list.duplicate_ids(), ["sg-0"]);
        assert_eq!(list.view(ListView::Environment).stargates.len(), 3);
    }

    // D-DSC-04 (SRD DSC-09): for a region with a live source only live sources count, so a
    // stale seed cannot keep a replica a readable seed dropped; with no live source the
    // stale sets stay.
    #[test]
    fn live_sources_decide_their_region() {
        let mut inputs = settled(inputs());
        let b0 = remote("region-b/sg-0", "region-b", StargateReplicaState::Ready);
        let b1 = remote("region-b/sg-1", "region-b", StargateReplicaState::Ready);
        inputs.remotes.insert(
            "https://b-1.example:443".to_owned(),
            source("region-b", vec![b0.clone(), b1.clone()], SourceState::Stale),
        );
        inputs.remotes.insert(
            "https://b-2.example:443".to_owned(),
            source("region-b", vec![b0.clone()], SourceState::Live),
        );
        let environment = builder().build(&inputs).view(ListView::Environment);
        assert!(
            environment
                .stargates
                .iter()
                .any(|info| info.stargate_id == "region-b/sg-0")
        );
        assert!(
            !environment
                .stargates
                .iter()
                .any(|info| info.stargate_id == "region-b/sg-1"),
            "the live seed dropped it"
        );

        inputs
            .remotes
            .get_mut("https://b-2.example:443")
            .unwrap()
            .state = SourceState::Stale;
        let environment = builder().build(&inputs).view(ListView::Environment);
        assert!(
            environment
                .stargates
                .iter()
                .any(|info| info.stargate_id == "region-b/sg-1"),
            "no live seed: the stale sets stay"
        );
    }

    // D-DSC-04 (SRD DSC-09), mixed versions: a v1 answer never removes what a v2 source of the
    // same region listed; a live v2 source decides alone.
    #[test]
    fn v1_answers_never_drop_a_v2_regions_entries() {
        let b0 = remote("region-b/sg-0", "region-b", StargateReplicaState::Ready);
        let b1 = remote("region-b/sg-1", "region-b", StargateReplicaState::Ready);
        let b9 = remote("region-b/sg-9", "region-b", StargateReplicaState::Ready);
        let v1 = |replicas: Vec<StargateInfo>| RemoteSource {
            v2: false,
            ..source("region-b", replicas, SourceState::Live)
        };
        let listed = |inputs: &ListInputs| -> Vec<String> {
            builder()
                .build(inputs)
                .view(ListView::Environment)
                .stargates
                .into_iter()
                .filter(|info| info.region == "region-b")
                .map(|info| info.stargate_id)
                .collect()
        };
        let mut inputs = settled(inputs());
        inputs.remotes.insert(
            "https://b-v2.example:443".to_owned(),
            source("region-b", vec![b0.clone(), b1.clone()], SourceState::Stale),
        );
        inputs
            .remotes
            .insert("https://b-v1.example:443".to_owned(), v1(vec![b0.clone()]));
        assert_eq!(
            listed(&inputs),
            ["region-b/sg-0", "region-b/sg-1"],
            "a shrunk v1 answer does not drop the v2 source's entries"
        );

        inputs.remotes.insert(
            "https://b-v2.example:443".to_owned(),
            source("region-b", vec![b0.clone()], SourceState::Live),
        );
        inputs
            .remotes
            .insert("https://b-v1.example:443".to_owned(), v1(vec![b0, b9]));
        assert_eq!(
            listed(&inputs),
            ["region-b/sg-0"],
            "a live v2 source decides; the v1 answer neither adds nor keeps"
        );
    }

    // D-DSC-04 (SRD DSC-09): no environment list before every remote source was read once
    // (or the bound passed); then an unread source is listed as pending with its configured
    // region and no entry.
    #[test]
    fn environment_list_waits_for_remote_sources() {
        let mut inputs = inputs();
        inputs.remotes.insert(
            "https://region-b.example:443".to_owned(),
            RemoteSource::pending(Some("region-b".to_owned())),
        );
        let list = builder().build(&inputs);
        assert_eq!(
            list.view(ListView::Environment),
            WatchStargatesResponse::default()
        );
        assert_eq!(
            ids(&list.view(ListView::Region)).len(),
            2,
            "region is not held"
        );

        inputs.remotes_settled = true;
        let environment = builder().build(&inputs).view(ListView::Environment);
        assert_eq!(ids(&environment), ["region-a/sg-0", "region-a/sg-1"]);
        assert_eq!(
            environment.remote_sources,
            [WatchStargatesSourceStatus {
                region: "region-b".to_owned(),
                since_unix_ms: 0,
                state: WatchStargatesSourceState::Pending as i32,
            }]
        );
    }

    // D-DSC-01 (SRD DSC-01): a source answering for this replica's own region is left out of
    // the lists and their source statuses.
    #[test]
    fn own_region_source_is_left_out() {
        let mut inputs = settled(inputs());
        let mut echo = source(
            "region-a",
            vec![remote(
                "region-a/sg-9",
                "region-a",
                StargateReplicaState::Ready,
            )],
            SourceState::Stale,
        );
        echo.own_region = true;
        inputs
            .remotes
            .insert("https://region-a.example:443".to_owned(), echo);
        let list = builder().build(&inputs);
        let environment = list.view(ListView::Environment);
        assert_eq!(ids(&environment), ["region-a/sg-0", "region-a/sg-1"]);
        assert!(environment.remote_sources.is_empty());
        assert_eq!(list.stale_remote_sources(), 0);
    }

    // D-DSC-01 (SRD DSC-01): IDs are qualified by region once, and only with a region.
    #[test]
    fn ids_are_qualified_by_region() {
        assert_eq!(qualify_id("us-east", "sg-0"), "us-east/sg-0");
        assert_eq!(qualify_id("us-east", "us-east/sg-0"), "us-east/sg-0");
        assert_eq!(qualify_id("", "sg-0"), "sg-0");
        assert_eq!(qualify_id("us-east", ""), "");
    }

    // D-DSC-01 (SRD DSC-01, DSC-03): a followed peer's own report replaces its DNS entry, ID
    // included.
    #[test]
    fn peer_report_is_authoritative() {
        let mut inputs = settled(inputs());
        inputs.peer_reports.insert(
            "sg-1".to_owned(),
            StargateInfo {
                region: "region-a".to_owned(),
                sni_name: "sg-1.own.example".to_owned(),
                ingress_address: "10.0.0.2:50072".to_owned(),
                state: StargateReplicaState::Draining as i32,
                ..info("region-a/sg-1", "sg-1.a.example:50071")
            },
        );
        let list = builder().build(&inputs);
        let region = list.view(ListView::Region);
        assert_eq!(region.stargates[1].stargate_id, "region-a/sg-1");
        assert_eq!(region.stargates[1].sni_name, "sg-1.own.example");
        assert_eq!(region.stargates[1].state(), StargateReplicaState::Draining);
        assert_eq!(
            list.coverage_targets(),
            ["region-a/sg-0".to_owned()].into_iter().collect(),
            "a draining replica is not a coverage target"
        );
    }

    // D-SG-20 (SRD RES-06), D-SG-21 (SRD RES-08): warming, ready, then draining for good.
    #[test]
    fn self_state_follows_state_and_shutdown() {
        let mut status = SelfStatus::default();
        assert_eq!(status.state(), StargateReplicaState::Warming);
        status.has_state = true;
        assert_eq!(status.state(), StargateReplicaState::Ready);
        status.draining = true;
        assert_eq!(status.state(), StargateReplicaState::Draining);
        status.has_state = false;
        assert_eq!(status.state(), StargateReplicaState::Draining);
    }

    // D-DSC-01 (SRD DSC-01): before the first discovery poll every view is empty, so streams
    // wait.
    #[test]
    fn views_are_empty_before_the_first_poll() {
        let list = builder().build(&ListInputs::default());
        for view in ListView::ALL {
            assert_eq!(list.view(view), WatchStargatesResponse::default());
        }
        assert!(list.coverage_targets().is_empty());
    }

    // D-DSC-01 (SRD DSC-03): defaults without configuration keep today's values; direct mode
    // has no SNI or ingress.
    #[test]
    fn description_defaults() {
        let reverse = ReverseTunnelFacts {
            advertised_host: "sg-0.stargate.external".to_owned(),
            pylon_dial_addr: "sg-0.stargate.external:50072".to_owned(),
        };
        let resolved = ReplicaDescription::resolve(&ReplicaListConfig::default(), Some(&reverse));
        assert_eq!(resolved.region, "");
        assert_eq!(resolved.sni_name, "sg-0.stargate.external");
        assert_eq!(resolved.ingress_address, "sg-0.stargate.external:50072");
        assert_eq!(resolved.regional_ingress_address, "");
        let direct = ReplicaDescription::resolve(&ReplicaListConfig::default(), None);
        assert_eq!(direct.sni_name, "");
        assert_eq!(direct.ingress_address, "");
        let explicit = ReplicaDescription::resolve(
            &ReplicaListConfig {
                sni_name: Some(" sg-0.custom ".to_owned()),
                ingress_address: Some(" ".to_owned()),
                ..ReplicaListConfig::default()
            },
            Some(&reverse),
        );
        assert_eq!(explicit.sni_name, "sg-0.custom");
        assert_eq!(
            explicit.ingress_address, "sg-0.stargate.external:50072",
            "a blank ingress is not configured"
        );
    }
}
