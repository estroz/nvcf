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
//! - SDD 3.7, D-DSC-04 on the server side (SRD DSC-09, RES-03): a remote source that cannot be
//!   read keeps its last set and is marked stale; its replicas leave the list only when a
//!   readable source stops returning them.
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
//! A v2 view is complete for its scope: `watch_stargate_urls` is empty.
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
    WatchStargatesScope, WatchStargatesSourceStatus,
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
    /// Region of this replica and of its local peers (`--region`). Empty: not known.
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

/// One remote region source: another region's list, read through its seed (D-DSC-01).
#[derive(Clone, Debug, Default, PartialEq)]
pub(crate) struct RemoteSource {
    /// The region the source reported; empty for a v1 source or before its first list.
    pub(crate) region: String,
    /// Its replicas as it last returned them (D-DSC-04: kept while it cannot be read).
    pub(crate) replicas: Vec<StargateInfo>,
    /// The source cannot be read right now.
    pub(crate) stale: bool,
    /// When the source became readable, or unavailable; Unix milliseconds, 0 if never read.
    /// Unchanged while the state holds, so a source's heartbeat does not republish the list.
    pub(crate) since_unix_ms: u64,
}

impl RemoteSource {
    /// A source that was never read.
    pub(crate) fn pending() -> Self {
        Self {
            stale: true,
            ..Self::default()
        }
    }
}

/// Everything a list is built from. Owned by the publisher (`watch_stargates`).
#[derive(Clone, Debug, Default)]
pub(crate) struct ListInputs {
    /// Set by the first discovery poll. Before it every view is empty, so streams wait for
    /// the first real list instead of a self-only placeholder.
    pub(crate) polled: bool,
    /// The DNS list, normalized: this region, this replica included.
    pub(crate) discovered: Vec<StargateInfo>,
    pub(crate) status: SelfStatus,
    /// Each followed local peer's own entry (its replica-scope list), by the peer's DNS key.
    pub(crate) peer_reports: HashMap<String, StargateInfo>,
    /// Remote region sources by seed URL.
    pub(crate) remotes: BTreeMap<String, RemoteSource>,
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

impl ListBuilder {
    /// The key of this replica's entry.
    pub(crate) fn self_key(&self) -> &str {
        entry_key(&self.self_info)
    }

    /// Builds the list from `inputs`.
    pub(crate) fn build(&self, inputs: &ListInputs) -> ReplicaList {
        let v1 = super::watch_stargates::build_watch_stargates_response(
            inputs.discovered.clone(),
            &self.remote_watch_urls,
            self.grpc_pylon_dial_addr.as_deref(),
        );
        let self_key = self.self_key();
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
        self_entry.region.clone_from(&self.description.region);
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
                    peer
                }
            };
            if entry_key(&peer) == self_key {
                continue;
            }
            peers.entry(entry_key(&peer).to_owned()).or_insert(peer);
        }

        ReplicaList {
            polled: inputs.polled,
            region: self.description.region.clone(),
            v1,
            self_entry,
            peers: peers.into_values().collect(),
            remotes: inputs
                .remotes
                .iter()
                .map(|(seed, source)| (seed.clone(), source.clone()))
                .collect(),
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
    /// Remote sources by seed URL.
    remotes: Vec<(String, RemoteSource)>,
}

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

    // D-DSC-01 (SRD DSC-01, DSC-03, DSC-08): every replica of the environment, local first.
    fn environment(&self) -> Vec<StargateInfo> {
        let mut all: BTreeMap<String, StargateInfo> = self
            .local()
            .into_iter()
            .map(|info| (entry_key(&info).to_owned(), info))
            .collect();
        for (_, source) in &self.remotes {
            for replica in &source.replicas {
                // A local entry wins over a remote echo of it; among remote sources the first
                // seed (in URL order) wins.
                all.entry(entry_key(replica).to_owned())
                    .or_insert_with(|| replica.clone());
            }
        }
        all.into_values().collect()
    }

    /// The response for `view`. Before the first discovery poll every view is empty.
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
            ListView::Region => v2(self.local()),
            ListView::Environment => WatchStargatesResponse {
                remote_sources: self
                    .remotes
                    .iter()
                    .map(|(_, source)| WatchStargatesSourceStatus {
                        region: source.region.clone(),
                        stale: source.stale,
                        since_unix_ms: source.since_unix_ms,
                    })
                    .collect(),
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
        self.remotes
            .iter()
            .filter(|(_, source)| source.stale)
            .count()
    }

    /// Operator view for `/debug/state` (SDD 3.8, D-API-06 is the restricted listener this
    /// belongs on; today it is the HTTP listener, protected by `--require-upstream-auth`).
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
        let local: BTreeSet<String> = replicas
            .iter()
            .map(|replica| replica.stargate_id.clone())
            .collect();
        for (seed, source) in &self.remotes {
            replicas.extend(
                source
                    .replicas
                    .iter()
                    .filter(|replica| !local.contains(&replica.stargate_id))
                    .map(|replica| entry(replica, seed)),
            );
        }
        ReplicaListDebug {
            version: WATCH_STARGATES_VERSION,
            polled: self.polled,
            region: self.region.clone(),
            replicas,
            remote_sources: self
                .remotes
                .iter()
                .map(|(seed, source)| RemoteSourceDebug {
                    seed: seed.clone(),
                    region: source.region.clone(),
                    stale: source.stale,
                    since_unix_ms: source.since_unix_ms,
                    replicas: source.replicas.len(),
                })
                .collect(),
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
    replicas: Vec<ReplicaDebug>,
    remote_sources: Vec<RemoteSourceDebug>,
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
struct RemoteSourceDebug {
    seed: String,
    region: String,
    stale: bool,
    since_unix_ms: u64,
    replicas: usize,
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

    // D-DSC-06 (SRD SVC-04): the v1 view is today's response: DNS entries and remote Watch
    // URLs, no v2 field, no remote replica.
    #[test]
    fn v1_view_is_unchanged() {
        let mut inputs = inputs();
        inputs.remotes.insert(
            "https://region-b.example:443".to_owned(),
            RemoteSource {
                region: "region-b".to_owned(),
                replicas: vec![remote("sg-b-0", "region-b", StargateReplicaState::Ready)],
                stale: false,
                since_unix_ms: 1,
            },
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
        assert!(v1.stargates.iter().all(|info| info.region.is_empty()
            && info.sni_name.is_empty()
            && info.ingress_address.is_empty()
            && info.state == 0));
        assert_eq!(v1.watch_stargate_urls, ["https://region-b.example:443"]);
    }

    // D-DSC-01 (SRD DSC-01, DSC-03): v2 fields for this replica and for a peer known only from
    // DNS; the environment view adds remote replicas and their source status.
    #[test]
    fn v2_views_fill_the_new_fields() {
        let mut inputs = inputs();
        inputs.remotes.insert(
            "https://region-b.example:443".to_owned(),
            RemoteSource {
                region: "region-b".to_owned(),
                replicas: vec![
                    remote("sg-b-0", "region-b", StargateReplicaState::Ready),
                    // An echo of a local replica never replaces the local entry.
                    remote("sg-1", "region-b", StargateReplicaState::Draining),
                ],
                stale: false,
                since_unix_ms: 42,
            },
        );
        let list = builder().build(&inputs);

        let replica = list.view(ListView::Replica);
        assert_eq!(replica.version, 2);
        assert_eq!(replica.region, "region-a");
        let [me] = replica.stargates.as_slice() else {
            panic!("one entry: {replica:?}");
        };
        assert_eq!(me.stargate_id, "sg-0");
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
        assert_eq!(ids(&region), ["sg-0", "sg-1"]);
        let peer = &region.stargates[1];
        assert_eq!(peer.region, "region-a");
        assert_eq!(
            peer.sni_name, "sg-1.a.example",
            "rendered from the template"
        );
        assert_eq!(peer.ingress_address, "quic.region-a.example:50072");
        assert_eq!(peer.state(), StargateReplicaState::Unspecified);
        assert!(region.watch_stargate_urls.is_empty());
        assert!(region.remote_sources.is_empty());

        let environment = list.view(ListView::Environment);
        assert_eq!(ids(&environment), ["sg-0", "sg-1", "sg-b-0"]);
        assert_eq!(environment.stargates[1].region, "region-a");
        assert_eq!(environment.stargates[2].region, "region-b");
        assert!(environment.watch_stargate_urls.is_empty());
        assert_eq!(
            environment.remote_sources,
            [WatchStargatesSourceStatus {
                region: "region-b".to_owned(),
                stale: false,
                since_unix_ms: 42,
            }]
        );
        assert_eq!(
            list.coverage_targets(),
            ["sg-0", "sg-1", "sg-b-0"]
                .into_iter()
                .map(str::to_owned)
                .collect()
        );
    }

    // D-DSC-01 (SRD DSC-01, DSC-03): a followed peer's own report replaces its DNS entry, ID
    // included.
    #[test]
    fn peer_report_is_authoritative() {
        let mut inputs = inputs();
        inputs.peer_reports.insert(
            "sg-1".to_owned(),
            StargateInfo {
                region: "region-a".to_owned(),
                sni_name: "sg-1.own.example".to_owned(),
                ingress_address: "10.0.0.2:50072".to_owned(),
                state: StargateReplicaState::Draining as i32,
                ..info("sg-1", "sg-1.a.example:50071")
            },
        );
        let list = builder().build(&inputs);
        let region = list.view(ListView::Region);
        assert_eq!(region.stargates[1].sni_name, "sg-1.own.example");
        assert_eq!(region.stargates[1].state(), StargateReplicaState::Draining);
        assert_eq!(
            list.coverage_targets(),
            ["sg-0".to_owned()].into_iter().collect(),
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
