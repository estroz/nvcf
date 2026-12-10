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

//! The pool relays' reports on one Stargate replica, and the routing state each proxy replica's
//! backend derives from them (wire protocol 4).
//!
//! From protocol 4 the pool's state reaches Stargate only from its relay replicas (SDD 3.6,
//! decided 2026-12-09): each relay replica publishes the whole pool keyed by proxy replica
//! (`poolState`), and the proxies' tunnels carry requests only. Each relay member of a pool keeps
//! one [`RelayReport`] in the pool view; each proxy replica with a live tunnel here is one
//! backend of the pool's cluster, routed by a [`ProxyBackend`] merged from the pool's reports.
//!
//! Implements:
//! - SDD 3.6, D-PRL-09 (SRD PRL-01, PRL-03, PRL-04, PRL-07, PRL-10, PSA-10): reading `poolState`
//!   ([`RelayReport::apply`]). `roster` (when present) replaces the relay's set of proxy
//!   replicas: its entries for every other replica are dropped, and entries for replicas outside
//!   it are ignored. A proxy entry with models replaces the relay's entry for that proxy replica,
//!   whole (a model it does not list is unknown for that replica); one without models only
//!   advances the entry's time. Each pool-level model entry (status, total, roles) replaces the
//!   relay's state of that model. Totals are complete or absent (the relay's rule): a total, or
//!   a role's stats, without an observation time is never stored, and one that ages out is
//!   absent, never zero or partial.
//! - SDD 3.6, D-PRL-04 (SRD PRL-04): per proxy replica, the entry with the newest
//!   `observed_at_unix_ms` within freshness across the pool's relay replicas, taken whole, never
//!   mixing fields of two reports ([`ProxyBackend::merge`]); losing a relay replica removes
//!   nothing while another reports.
//! - SDD 3.6, D-PRL-03 (SRD PRL-03, PRL-06, PRL-10), the freshness rule of pool-link
//!   `docs/relay.md`: a relay re-sends a proxy's whole entry only when a value changes and
//!   otherwise advances the entry's time, so a value's age runs from the later of its own group
//!   time and the entry's newest time; an entry without a time has no age and is stale. A relay
//!   heartbeat refreshes nothing by itself.
//! - SDD 3.3, D-SG-08 (SRD DSC-06, DSC-07, PRL-02, DSC-14), the incarnation rule of pool-link
//!   `docs/relay.md`: the chosen entry's incarnation against the live tunnel's. Equal, or none:
//!   use it. Lower (an earlier process of the replica): ignore it, as if there were no entry.
//!   Higher (the tunnel belongs to a process that is going away): do not route on that tunnel
//!   with this state.
//! - SDD 3.3, D-SG-07 (SRD SEL-04, PRL-04, RES-09): every value keeps its observation time; a
//!   stale value is missing, never zero. Each proxy replica is one backend of the pool's
//!   cluster, so the existing `cluster_snapshots` sums aggregate the pool.
//! - SDD 3.4, D-SG-09 (SRD SEL-01, DSC-12) with SDD 3.6, D-PRL-09 and D-SG-23 (SRD MDL-07):
//!   readiness combining (decided 2026-12-10, corrected). Inactive on either side (the relay's
//!   pool-wide readiness, the proxy's own status from its entry) blocks the replica for the
//!   model. A proxy's own draining (SIGTERM) blocks it: the pool's other replicas take its
//!   continuing turns. Only a pool-wide draining, which the relay reports in answer to this
//!   Stargate replica's `drain`, admits continuing turns, and only while this replica drains the
//!   pool. An absent pool-wide value does not block a proxy that reports active.
//!
//!   Design note: pool-link's relay answers a `drain` at the pool level and in every proxy
//!   entry alike (an active model reads draining in both), so under a pool-wide draining a
//!   proxy's draining is read as that answer, not as its own: a proxy draining on its own while
//!   the pool drains still gets continuing turns and refuses them retryably (one wasted hop).
//!   For the same reason, while the pool drains, a model without a fresh pool-wide status takes
//!   no continuing turns (its proxies' draining cannot be told from their own). A relay that
//!   answered the drain at the pool level only would remove both.
//! - SDD 3.6, D-PRL-09, D-SG-22 (SRD RES-03, RES-04) and the decision of 2026-12-10: a proxy
//!   replica of a member pool without a usable relay entry (a new replica the relay has not
//!   reported yet, a relay outage, an entry of an earlier process) is routable with unknown load
//!   (see "Unknown load"), unless the pool-wide status blocks the model.
//! - SDD 3.6, D-PRL-09, roster removal (decided 2026-12-10): unknown load is for a replica no
//!   relay has listed yet. Once a relay's roster listed a proxy replica, it is routed only while
//!   the pool's newest roster still lists it (it left the proxy Service's serving endpoints: it
//!   went unready or is terminating), even with a live tunnel; during a relay outage the last
//!   roster stands. `PoolView` keeps the rosters and passes `dropped` to [`ProxyBackend::merge`].
//! - SDD 3.6, D-PRL-08 (SRD PRL-03, PRL-07, SEL-04, BKD-04): the wire state maps through
//!   pool-link's `PoolShare` into the `ModelStats` fields the load balancers read; the engine
//!   values (KV capacity, use and free, max concurrency) come from the pool total, else from the
//!   decode role of a disaggregated pool, else from the proxy's own entry.
//! - SDD 3.8, D-API-06 (SRD OBS-05), D-OBS-04 (SRD SLO-05): each backend's view age per signal
//!   ([`ProxyBackend::observations`]).
//!
//! # Unknown load
//!
//! Stargate's `ModelStats` has no "unknown" for its load counters. A backend with unknown load
//! is offered with the registration path's "not reported" values: zero counters, no capacity
//! (`last_mean_input_tps` 0 and no `max_input_tps`, so placement weighs the pool by the
//! candidates' median, D-SG-12) and no concurrency limit (`max_engine_concurrency` 0), plus
//! the pool total's engine values when fresh. Admission at the proxy stays final (RES-09), so
//! an optimistic estimate costs efficiency only, never a failed request.
//!
//! Design note (D-SG-07, D-PRL-09): this replaces the stricter rule of the embedded relay role
//! (protocols 2 and 3), under which a replica whose share went stale was not offered at all. With
//! the separate relay, values age out during a relay outage while the proxies' tunnels keep the
//! pool a member (D-PRL-09: "its values then age out after the freshness window and policies
//! fall back"), and the user decision of 2026-12-10 makes a proxy replica without a relay entry
//! routable with unknown load; an aged-out entry is treated the same way. A fresh entry still
//! decides: its model must have a fresh `active` status and fresh load counters.
//!
//! Design note (D-PRL-09): a model a proxy replica's fresh entry does not list is unknown for
//! that replica and is not offered on it: the entry is the proxy's whole accounting, and a proxy
//! reports every model it serves.
//!
//! Design note (D-PRL-09, D-SG-07): the pool total's summed proxy accounting is not read.
//! Stargate sums the backends it can route to (the proxy replicas with a tunnel here, D-SG-07),
//! as before; the total's engine values, which a sum over proxies cannot give, are.

use std::collections::{BTreeMap, BTreeSet};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use dynamo_pool_link::names::ROLE_DECODE;
use dynamo_pool_link::state::{ModelStats as PoolStats, ModelStatus, PoolShare};
use stargate_proto::pb::{
    InferenceServerModelRegistration, InferenceServerRegistration, InferenceServerStatus,
    ModelStats,
};
use stargate_protocol::control::{MAX_POOL_PROXIES, PoolModelState, PoolState, ProxyState};

use super::view_age::{Observation, ViewObservations};

/// When Stargate received a frame, on both clocks.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Receipt {
    /// Monotonic receipt time.
    pub(crate) at: Instant,
    /// Wall-clock receipt time, Unix milliseconds.
    pub(crate) unix_ms: u64,
}

impl Receipt {
    pub(crate) fn now() -> Self {
        Self {
            at: Instant::now(),
            unix_ms: unix_ms(SystemTime::now()),
        }
    }
}

pub(crate) fn unix_ms(time: SystemTime) -> u64 {
    time.duration_since(UNIX_EPOCH)
        .map(|elapsed| u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX))
        .unwrap_or(0)
}

/// When a value stops being fresh, and its age (D-SG-07).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Stamp {
    fresh_until: Instant,
    observed: Observation,
}

impl Stamp {
    // D-SG-07 (SRD SEL-04): the age at receipt (the sender's observation time against Stargate's
    // wall clock, never negative: a time in the future counts as the receipt time), then carried
    // on the monotonic clock.
    fn new(observed_unix_ms: u64, receipt: Receipt, freshness: Duration) -> Self {
        let observed = observed_unix_ms.min(receipt.unix_ms);
        let age = Duration::from_millis(receipt.unix_ms - observed);
        Self {
            fresh_until: receipt.at + freshness.saturating_sub(age),
            observed: Observation {
                received_at: receipt.at,
                age_at_receipt: age,
            },
        }
    }

    fn is_fresh(&self, now: Instant) -> bool {
        now < self.fresh_until
    }

    fn newest(self, other: Self) -> Self {
        Self {
            fresh_until: self.fresh_until.max(other.fresh_until),
            observed: Observation::newest(self.observed, other.observed),
        }
    }
}

fn newest_stamp(current: Option<Stamp>, advanced: Stamp) -> Stamp {
    current.map_or(advanced, |current| current.newest(advanced))
}

/// One model of one proxy replica's entry.
#[derive(Clone, Debug)]
struct ProxyModel {
    share: PoolShare,
    /// Status and admission; `None` when the entry had no time (stale, no age).
    state: Option<Stamp>,
    /// Stats; `None` when the entry had no time.
    stats: Option<Stamp>,
}

impl ProxyModel {
    fn fresh_state(&self, now: Instant) -> bool {
        self.state.is_some_and(|stamp| stamp.is_fresh(now))
    }

    fn fresh_stats(&self, now: Instant) -> bool {
        self.stats.is_some_and(|stamp| stamp.is_fresh(now))
    }

    fn has_load_counters(&self) -> bool {
        let stats = &self.share.stats;
        stats.queue_size.is_some()
            && stats.queued_input_size.is_some()
            && stats.num_running_queries.is_some()
    }
}

/// One relay replica's entry for one proxy replica.
#[derive(Clone, Debug)]
struct ProxyEntry {
    incarnation: Option<u64>,
    /// The newest time the proxy sampled the values, Unix milliseconds (its clock).
    observed_at_unix_ms: Option<u64>,
    /// The entry's freshness, from `observed_at_unix_ms`; `None` without a time (stale).
    stamp: Option<Stamp>,
    models: BTreeMap<String, ProxyModel>,
    /// When Stargate last received this entry or advanced its time.
    received_at: Instant,
}

impl ProxyEntry {
    // D-PRL-04 (SRD PRL-04), D-PRL-09 (SRD PRL-04, PRL-07): a whole entry; its values age from
    // the later of their group time and the entry's time.
    fn whole(
        proxy: &ProxyState,
        models: &[dynamo_pool_link::state::ModelState],
        announced: &BTreeSet<String>,
        receipt: Receipt,
        freshness: Duration,
        unannounced: &mut usize,
    ) -> Self {
        let entry_time = proxy.observed_at_unix_ms;
        let stamp_for = |group: Option<u64>| {
            entry_time.map(|entry| Stamp::new(group.unwrap_or(0).max(entry), receipt, freshness))
        };
        let mut entry_models = BTreeMap::new();
        for model in models {
            if !announced.contains(&model.model) {
                *unannounced += 1;
                continue;
            }
            entry_models.insert(
                model.model.clone(),
                ProxyModel {
                    share: PoolShare::from(model.clone()),
                    state: stamp_for(model.state_observed_at_unix_ms),
                    stats: stamp_for(model.stats_observed_at_unix_ms),
                },
            );
        }
        Self {
            incarnation: proxy.incarnation,
            observed_at_unix_ms: entry_time,
            stamp: entry_time.map(|time| Stamp::new(time, receipt, freshness)),
            models: entry_models,
            received_at: receipt.at,
        }
    }

    /// Whether a time-only entry with `incarnation` is about this entry's process.
    fn same_process(&self, incarnation: Option<u64>) -> bool {
        match (self.incarnation, incarnation) {
            (Some(held), Some(sent)) => held == sent,
            _ => true,
        }
    }

    // D-PRL-03 (SRD PRL-03): every value of the last whole entry is current as of the advanced
    // time.
    fn advance(&mut self, observed_unix_ms: u64, receipt: Receipt, freshness: Duration) {
        let advanced = Stamp::new(observed_unix_ms, receipt, freshness);
        self.observed_at_unix_ms = Some(
            self.observed_at_unix_ms
                .map_or(observed_unix_ms, |held| held.max(observed_unix_ms)),
        );
        self.stamp = Some(newest_stamp(self.stamp, advanced));
        for model in self.models.values_mut() {
            model.state = Some(newest_stamp(model.state, advanced));
            model.stats = Some(newest_stamp(model.stats, advanced));
        }
        self.received_at = receipt.at;
    }

    fn is_fresh(&self, now: Instant) -> bool {
        self.stamp.is_some_and(|stamp| stamp.is_fresh(now))
    }
}

/// One relay replica's pool-level state of one model.
#[derive(Clone, Debug, Default)]
struct PoolModel {
    status: Option<(ModelStatus, Stamp)>,
    /// The pool total; only stored with an observation time.
    total: Option<(PoolStats, Stamp)>,
    /// Role stats by role name; only roles with stats and an observation time.
    roles: BTreeMap<String, (PoolStats, Stamp)>,
}

impl PoolModel {
    // D-PRL-09 (SRD PRL-03, PRL-04, PRL-07): complete or absent. A status without a time is
    // observed at receipt (pool-link's rule for `status_observed_at_unix_ms`); a total or role
    // stats without a time are absent, never "use the receipt time".
    fn new(model: &PoolModelState, receipt: Receipt, freshness: Duration) -> Self {
        let stamp = |time: u64| Stamp::new(time, receipt, freshness);
        Self {
            status: model.status.map(|status| {
                (
                    status,
                    stamp(model.status_observed_at_unix_ms.unwrap_or(receipt.unix_ms)),
                )
            }),
            total: model
                .total
                .clone()
                .zip(model.total_observed_at_unix_ms)
                .map(|(total, time)| (total, stamp(time))),
            roles: model
                .roles
                .iter()
                .filter_map(|role| {
                    let stats = role.stats.clone()?;
                    let time = role.observed_at_unix_ms?;
                    Some((role.role.clone(), (stats, stamp(time))))
                })
                .collect(),
        }
    }
}

/// What applying one `poolState` ignored.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct Applied {
    /// Model entries (in proxy entries or pool-level) for models the relay did not announce.
    pub(crate) unannounced: usize,
    /// Proxy entries ignored: outside the relay's roster, beyond `MAX_POOL_PROXIES` replicas
    /// without a roster, or time-only entries for a replica (or process) the relay has no whole
    /// entry for.
    pub(crate) ignored_proxies: usize,
}

// D-PRL-09 (SRD PRL-03, PRL-04, PRL-07), D-PRL-04 (SRD PRL-04): one relay replica's view of its
// pool, as its control stream published it.
/// One relay member's latest report of its pool: its roster, its entry per proxy replica and its
/// pool-level state per model. Empty when the member joins (Stargate then sets `joined` on the
/// hello's ack, so the relay sends its full state at once, D-PRL-03, Q-12).
#[derive(Debug, Default)]
pub(crate) struct RelayReport {
    roster: Option<BTreeSet<String>>,
    proxies: BTreeMap<String, ProxyEntry>,
    models: BTreeMap<String, PoolModel>,
}

impl RelayReport {
    // D-PRL-09 (SRD PRL-03, PRL-04, PRL-07), D-PRL-03 (SRD PRL-03, PRL-06): the `poolState` rules
    // of pool-link docs/relay.md.
    /// Applies one `poolState` from this relay replica: the roster first, then each proxy entry
    /// (whole, or time-only), then each pool-level model entry. Entries for models outside
    /// `announced` (the member's accepted hello) are ignored. Returns what was ignored.
    pub(crate) fn apply(
        &mut self,
        frame: &PoolState,
        announced: &BTreeSet<String>,
        receipt: Receipt,
        freshness: Duration,
    ) -> Applied {
        let mut applied = Applied::default();
        if let Some(roster) = &frame.roster {
            let roster: BTreeSet<String> = roster.iter().cloned().collect();
            self.proxies
                .retain(|replica_id, _| roster.contains(replica_id));
            self.roster = Some(roster);
        }
        for proxy in &frame.proxies {
            match &proxy.models {
                Some(models) => {
                    if !self.admits(&proxy.replica_id) {
                        applied.ignored_proxies += 1;
                        continue;
                    }
                    let entry = ProxyEntry::whole(
                        proxy,
                        models,
                        announced,
                        receipt,
                        freshness,
                        &mut applied.unannounced,
                    );
                    self.proxies.insert(proxy.replica_id.clone(), entry);
                }
                None => match (
                    self.proxies.get_mut(&proxy.replica_id),
                    proxy.observed_at_unix_ms,
                ) {
                    (Some(entry), Some(time)) if entry.same_process(proxy.incarnation) => {
                        entry.advance(time, receipt, freshness);
                    }
                    _ => applied.ignored_proxies += 1,
                },
            }
        }
        for model in &frame.models {
            if !announced.contains(&model.model) {
                applied.unannounced += 1;
                continue;
            }
            self.models.insert(
                model.model.clone(),
                PoolModel::new(model, receipt, freshness),
            );
        }
        applied
    }

    // D-SG-17 (SRD OVL-06, SEC-L2-08): a relay's entries are bounded by its roster, or by the
    // wire's roster limit while it has sent none.
    fn admits(&self, replica_id: &str) -> bool {
        match &self.roster {
            Some(roster) => roster.contains(replica_id),
            None => self.proxies.contains_key(replica_id) || self.proxies.len() < MAX_POOL_PROXIES,
        }
    }

    // D-PRL-03 (SRD PRL-03): a hello that no longer lists a model drops its state at once.
    /// Drops the state of models outside `announced`.
    pub(crate) fn retain_models(&mut self, announced: &BTreeSet<String>) {
        self.models.retain(|model, _| announced.contains(model));
        for entry in self.proxies.values_mut() {
            entry.models.retain(|model, _| announced.contains(model));
        }
    }

    // D-PRL-09 (SRD PRL-04), D-SG-07 (SRD SEL-04): a departed relay's report is kept only while
    // some of it is fresh.
    /// Whether any value of this report is still fresh at `now`.
    pub(crate) fn has_fresh(&self, now: Instant) -> bool {
        self.proxies.values().any(|entry| entry.is_fresh(now))
            || self.models.values().any(|model| {
                model.status.is_some_and(|(_, stamp)| stamp.is_fresh(now))
                    || model
                        .total
                        .as_ref()
                        .is_some_and(|(_, stamp)| stamp.is_fresh(now))
                    || model.roles.values().any(|(_, stamp)| stamp.is_fresh(now))
            })
    }

    /// Proxy replicas this report holds an entry for.
    #[cfg(test)]
    pub(crate) fn proxy_count(&self) -> usize {
        self.proxies.len()
    }
}

/// The pool-level state of one model merged across the pool's relay replicas: per group, the
/// newest one fresh at merge time.
#[derive(Clone, Debug, Default)]
struct PoolModelView {
    status: Option<(ModelStatus, Stamp)>,
    total: Option<(PoolStats, Stamp)>,
    /// `names::ROLE_DECODE`'s stats (D-PRL-09: concurrency and KV capacity of a disaggregated
    /// pool come from the decode role).
    decode: Option<(PoolStats, Stamp)>,
}

/// What the relays say about one proxy replica, for the tunnel at hand.
#[derive(Clone, Debug)]
enum ProxyReport {
    /// The newest fresh entry, of the tunnel's process (or without an incarnation).
    Reported(ProxyEntry),
    /// No fresh entry of the tunnel's process: routable with unknown load.
    Unknown,
    /// The newest fresh entry is of a later process than the tunnel's: not routed on the tunnel.
    NewerProcess { incarnation: u64, stamp: Stamp },
    /// A relay's roster listed the replica once, and the pool's newest roster no longer does:
    /// not routed, whatever its tunnel (it went unready or is terminating).
    Dropped,
}

/// Who a registration update is for.
pub(crate) struct BackendIdentity<'a> {
    pub(crate) pool_id: &'a str,
    pub(crate) replica_id: &'a str,
    pub(crate) url: &'a str,
}

// D-SG-09 (SRD SEL-01), D-PRL-09 (SRD PRL-03), D-SG-23 (SRD MDL-07): readiness combining,
// decided 2026-12-10 and corrected.
/// Whether a proxy replica may take requests for a model, from its own status (`None`: the
/// relays have not reported the replica) and the fresh pool-wide one (`None`: absent), while
/// this Stargate replica drains the pool (`pool_draining`) or not. See the module docs.
fn readiness_admits(
    own: Option<ModelStatus>,
    pool: Option<ModelStatus>,
    pool_draining: bool,
) -> bool {
    use ModelStatus::{Active, Draining, Inactive};
    match (own, pool) {
        (Some(Inactive), _) | (_, Some(Inactive)) => false,
        // The relay's answer to this replica's drain: continuing turns until the deadline. The
        // relay answers in every proxy entry too, so a proxy's draining here reads as the same.
        (_, Some(Draining)) => pool_draining,
        // The proxy's own drain: the pool's other replicas take its turns.
        (Some(Draining), Some(Active) | None) => false,
        (Some(Active) | None, Some(Active) | None) => true,
    }
}

// D-PRL-04 (SRD PRL-04), D-SG-07 (SRD SEL-04, PRL-04), D-SG-08 (SRD DSC-07): the routing state of
// one proxy replica's backend.
/// One proxy replica's routing state on this Stargate replica, merged from the pool's relay
/// reports at one instant. Rebuilt whenever a report changes, the pool's announcement changes,
/// or [`Self::next_change`] passes.
#[derive(Clone, Debug)]
pub(crate) struct ProxyBackend {
    report: ProxyReport,
    /// The newest entry of the tunnel's process (or without an incarnation), fresh or not: the
    /// view age keeps showing a value that went stale, with its growing age (D-OBS-04).
    observed: Option<ProxyEntry>,
    pool: BTreeMap<String, PoolModelView>,
}

impl ProxyBackend {
    /// Merges `reports` for the proxy replica `replica_id` whose tunnel presented
    /// `incarnation`, at `now`. Of entries with equal times the earlier report's is used.
    /// `dropped`: a relay's roster listed the replica and the pool's newest roster no longer
    /// does (`PoolView` keeps the rosters); the backend is then not routed at all.
    pub(crate) fn merge<'a>(
        reports: impl Iterator<Item = &'a RelayReport> + Clone,
        replica_id: &str,
        incarnation: u64,
        now: Instant,
        dropped: bool,
    ) -> Self {
        // D-PRL-04 (SRD PRL-04): the newest fresh entry across relay replicas, whole. On equal
        // times (the same proxy sample) the first report wins, so callers list current members
        // before departed relays' reports.
        let newest_of = |entries: &mut dyn Iterator<Item = &'a ProxyEntry>| {
            entries.reduce(|best, entry| {
                if entry.observed_at_unix_ms > best.observed_at_unix_ms {
                    entry
                } else {
                    best
                }
            })
        };
        let newest = newest_of(
            &mut reports
                .clone()
                .filter_map(|report| report.proxies.get(replica_id))
                .filter(|entry| entry.is_fresh(now)),
        );
        let observed = newest_of(
            &mut reports
                .clone()
                .filter_map(|report| report.proxies.get(replica_id))
                .filter(|entry| entry.incarnation.is_none_or(|own| own == incarnation)),
        )
        .cloned();
        // D-SG-08 (SRD DSC-07): the entry's incarnation against the tunnel's. D-PRL-09 (SRD
        // PRL-04), decided 2026-12-10: a replica dropped from the roster is not routed.
        let report = match newest {
            _ if dropped => ProxyReport::Dropped,
            None => ProxyReport::Unknown,
            Some(entry) => match entry.incarnation {
                Some(entry_incarnation) if entry_incarnation > incarnation => {
                    ProxyReport::NewerProcess {
                        incarnation: entry_incarnation,
                        stamp: entry.stamp.expect("a fresh entry has a time"),
                    }
                }
                Some(entry_incarnation) if entry_incarnation < incarnation => ProxyReport::Unknown,
                _ => ProxyReport::Reported(entry.clone()),
            },
        };
        let mut pool: BTreeMap<String, PoolModelView> = BTreeMap::new();
        for report in reports {
            for (model, state) in &report.models {
                let view = pool.entry(model.clone()).or_default();
                newer_group(&mut view.status, state.status.as_ref(), now);
                newer_group(&mut view.total, state.total.as_ref(), now);
                newer_group(&mut view.decode, state.roles.get(ROLE_DECODE), now);
            }
        }
        Self {
            report,
            observed,
            pool,
        }
    }

    /// A backend nothing is known about yet: routable with unknown load.
    #[cfg(test)]
    pub(crate) fn unknown() -> Self {
        Self {
            report: ProxyReport::Unknown,
            observed: None,
            pool: BTreeMap::new(),
        }
    }

    /// The incarnation of the newer process the relays report for this replica, when its tunnel
    /// belongs to an earlier one.
    pub(crate) fn newer_process(&self) -> Option<u64> {
        match &self.report {
            ProxyReport::NewerProcess { incarnation, .. } => Some(*incarnation),
            ProxyReport::Reported(_) | ProxyReport::Unknown | ProxyReport::Dropped => None,
        }
    }

    /// Whether the pool's newest roster dropped this replica after listing it.
    pub(crate) fn is_dropped(&self) -> bool {
        matches!(self.report, ProxyReport::Dropped)
    }

    /// Whether a relay reported this replica (a fresh entry of the tunnel's process).
    pub(crate) fn is_reported(&self) -> bool {
        matches!(self.report, ProxyReport::Reported(_))
    }

    /// The fresh pool-level status of `model`.
    fn pool_status(&self, model: &str, now: Instant) -> Option<ModelStatus> {
        self.pool
            .get(model)?
            .status
            .filter(|(_, stamp)| stamp.is_fresh(now))
            .map(|(status, _)| status)
    }

    // D-SG-07 (SRD SEL-04): stale counts as missing; D-SG-23 (SRD MDL-07): drains; D-SG-09 (SRD
    // SEL-01) with D-PRL-09: readiness combining; D-PRL-09 and the 2026-12-10 decision: unknown
    // load for a replica the relays have not reported.
    /// The stats this backend offers for `model` at `now`, or `None` when it must not take
    /// requests for it:
    ///
    /// - the pool is past its drain deadline, or the tunnel belongs to an earlier process;
    /// - a reported replica: its entry does not list the model, or its status or load counters
    ///   are not fresh;
    /// - inactive on either side (the replica's status, the fresh pool-wide one);
    /// - the replica's own draining (SIGTERM): the pool's other replicas take its continuing
    ///   turns;
    /// - a pool-wide draining while this Stargate replica does not drain the pool. While it
    ///   does, the pool-wide draining is the relay's answer to its `drain` and admits continuing
    ///   turns (D-SG-23), with the replica's draining read as the same answer (module docs).
    ///
    /// An absent pool-wide value does not block a replica that reports active. An unreported
    /// replica has no status of its own: only a fresh pool-wide status restricts it, and its
    /// stats are the unknown-load values (module docs).
    fn routable_stats(
        &self,
        model: &str,
        now: Instant,
        pool_drain: Option<Instant>,
    ) -> Option<ModelStats> {
        if pool_drain.is_some_and(|deadline| now >= deadline) {
            return None;
        }
        let (own_status, mut stats) = match &self.report {
            ProxyReport::NewerProcess { .. } | ProxyReport::Dropped => return None,
            ProxyReport::Reported(entry) => {
                let model = entry.models.get(model)?;
                if !model.fresh_state(now) || !model.fresh_stats(now) || !model.has_load_counters()
                {
                    return None;
                }
                (Some(model.share.status?), legacy_model_stats(&model.share))
            }
            ProxyReport::Unknown => (None, ModelStats::default()),
        };
        if !readiness_admits(
            own_status,
            self.pool_status(model, now),
            pool_drain.is_some(),
        ) {
            return None;
        }
        self.overlay_engine(model, &mut stats, now);
        Some(stats)
    }

    // D-PRL-09 (SRD PRL-03, PRL-07): engine values from the complete-or-absent total, else from
    // the decode role, else the proxy's own view.
    fn overlay_engine(&self, model: &str, stats: &mut ModelStats, now: Instant) {
        let Some(view) = self.pool.get(model) else {
            return;
        };
        let fresh = |group: &Option<(PoolStats, Stamp)>| {
            group
                .as_ref()
                .filter(|(_, stamp)| stamp.is_fresh(now))
                .map(|(stats, _)| stats.clone())
        };
        let total = fresh(&view.total);
        let decode = fresh(&view.decode);
        let pick = |field: fn(&PoolStats) -> Option<u64>| {
            total
                .as_ref()
                .and_then(field)
                .or_else(|| decode.as_ref().and_then(field))
        };
        if let Some(value) = pick(|stats| stats.kv_cache_capacity_tokens) {
            stats.kv_cache_capacity_tokens = value;
        }
        if let Some(value) = pick(|stats| stats.kv_cache_used_tokens) {
            stats.kv_cache_used_tokens = value;
        }
        if let Some(value) = pick(|stats| stats.kv_cache_free_tokens) {
            stats.kv_cache_free_tokens = value;
        }
        if let Some(value) = pick(|stats| stats.max_engine_concurrency) {
            stats.max_engine_concurrency = value;
        }
    }

    /// The registration update for this backend at `now`: every announced model, active with
    /// its stats when [`Self::routable_stats`] offers it, else inactive (registered, known, not
    /// routable).
    pub(crate) fn registration_update(
        &self,
        identity: &BackendIdentity<'_>,
        announced: &BTreeSet<String>,
        now: Instant,
        pool_drain: Option<Instant>,
    ) -> InferenceServerRegistration {
        let models = announced
            .iter()
            .map(|model| {
                let (status, stats) = match self.routable_stats(model, now, pool_drain) {
                    Some(stats) => (InferenceServerStatus::Active, stats),
                    None => (InferenceServerStatus::Inactive, ModelStats::default()),
                };
                (
                    model.clone(),
                    InferenceServerModelRegistration {
                        stats: Some(stats),
                        status: status as i32,
                    },
                )
            })
            .collect();
        InferenceServerRegistration {
            inference_server_id: identity.replica_id.to_owned(),
            inference_server_url: identity.url.to_owned(),
            models,
            reverse_tunnel: true,
            cluster_id: identity.pool_id.to_owned(),
        }
    }

    /// When Stargate last received the entry used (for reservations' soft expiry); `None` when
    /// no entry is used.
    pub(crate) fn received_at(&self) -> Option<Instant> {
        match &self.report {
            ProxyReport::Reported(entry) => Some(entry.received_at),
            ProxyReport::Unknown | ProxyReport::NewerProcess { .. } | ProxyReport::Dropped => None,
        }
    }

    // D-SG-23 (SRD SLO-07): drain completion counts the replica's running requests.
    /// The replica's running requests at `now`: `num_running_queries` summed over `announced`
    /// from its fresh entry, or `None` when it has none or some model has no current count.
    pub(crate) fn in_flight(&self, announced: &BTreeSet<String>, now: Instant) -> Option<u64> {
        let ProxyReport::Reported(entry) = &self.report else {
            return None;
        };
        // Saturating: the counts are the proxy's, untrusted.
        announced.iter().try_fold(0u64, |sum, model| {
            let model = entry.models.get(model)?;
            if !model.fresh_stats(now) {
                return None;
            }
            Some(sum.saturating_add(model.share.stats.num_running_queries?))
        })
    }

    // D-SG-23 (SRD MDL-20): the capacity a drain of the pool removes.
    /// The replica's input capacity per announced model at `now`, tokens per second: the fresh
    /// `max_input_tps`, else `last_mean_input_tps`. Models without a fresh finite value, and every
    /// model of a replica without a fresh entry, are left out.
    pub(crate) fn capacity(
        &self,
        announced: &BTreeSet<String>,
        now: Instant,
    ) -> BTreeMap<String, f64> {
        let ProxyReport::Reported(entry) = &self.report else {
            return BTreeMap::new();
        };
        announced
            .iter()
            .filter_map(|model| {
                let state = entry.models.get(model)?;
                if !state.fresh_stats(now) {
                    return None;
                }
                let stats = &state.share.stats;
                let tps = stats
                    .max_input_tps
                    .or(stats.last_mean_input_tps)
                    .filter(|tps| tps.is_finite() && *tps >= 0.0)?;
                Some((model.clone(), tps))
            })
            .collect()
    }

    // D-API-06 (SRD OBS-05), D-OBS-04 (SRD SLO-05): the view age per signal.
    /// The oldest value held for this replica per signal over `announced`, and how many announced
    /// models hold one: `readiness` when the newest entry of the tunnel's process gives the model
    /// a status, `load` when its stats carry the load counters. A value that went stale is still
    /// held, and its age keeps growing; a replica without an entry (or only one without a time)
    /// holds none.
    pub(crate) fn observations(&self, announced: &BTreeSet<String>) -> ViewObservations {
        let Some(entry) = self.observed.as_ref().filter(|_| !self.is_dropped()) else {
            return ViewObservations::default();
        };
        announced
            .iter()
            .filter_map(|model| entry.models.get(model))
            .fold(ViewObservations::default(), |oldest, model| {
                let readiness = model.share.status.and(model.state);
                let load = model.stats.filter(|_| model.has_load_counters());
                oldest.oldest(ViewObservations {
                    readiness: readiness.map(|stamp| stamp.observed),
                    load: load.map(|stamp| stamp.observed),
                    readiness_held: usize::from(readiness.is_some()),
                    load_held: usize::from(load.is_some()),
                })
            })
    }

    /// The first instant after `after` at which routability can change without a new frame: a
    /// value going stale, or the pool's drain deadline.
    pub(crate) fn next_change(
        &self,
        after: Instant,
        pool_drain: Option<Instant>,
    ) -> Option<Instant> {
        let mut instants: Vec<Instant> = Vec::new();
        match &self.report {
            ProxyReport::Reported(entry) => {
                instants.extend(entry.stamp.map(|stamp| stamp.fresh_until));
                for model in entry.models.values() {
                    instants.extend(model.state.map(|stamp| stamp.fresh_until));
                    instants.extend(model.stats.map(|stamp| stamp.fresh_until));
                }
            }
            ProxyReport::NewerProcess { stamp, .. } => instants.push(stamp.fresh_until),
            ProxyReport::Unknown | ProxyReport::Dropped => {}
        }
        for view in self.pool.values() {
            instants.extend(view.status.map(|(_, stamp)| stamp.fresh_until));
            instants.extend(view.total.as_ref().map(|(_, stamp)| stamp.fresh_until));
            instants.extend(view.decode.as_ref().map(|(_, stamp)| stamp.fresh_until));
        }
        instants
            .into_iter()
            .chain(pool_drain)
            .filter(|instant| *instant > after)
            .min()
    }
}

/// Keeps in `current` the newer of it and `candidate` among the groups fresh at `now`.
fn newer_group<T: Clone>(
    current: &mut Option<(T, Stamp)>,
    candidate: Option<&(T, Stamp)>,
    now: Instant,
) {
    let Some((value, stamp)) = candidate.filter(|(_, stamp)| stamp.is_fresh(now)) else {
        return;
    };
    let newer = match current {
        Some((_, held)) => stamp.observed.age(now) < held.observed.age(now),
        None => true,
    };
    if newer {
        *current = Some((value.clone(), *stamp));
    }
}

// D-PRL-08 (SRD PRL-03, SEL-04): PoolShare -> Stargate ModelStats through the one conversion in
// pool-link; unknown optional fields become their existing "not reported" encoding.
fn legacy_model_stats(share: &PoolShare) -> ModelStats {
    let (_, legacy) = share.to_legacy();
    ModelStats {
        last_mean_input_tps: legacy.last_mean_input_tps,
        output_tps: legacy.output_tps,
        queue_size: legacy.queue_size,
        queued_input_size: legacy.queued_input_size,
        max_output_tps: legacy.max_output_tps,
        kv_cache_capacity_tokens: legacy.kv_cache_capacity_tokens,
        kv_cache_used_tokens: legacy.kv_cache_used_tokens,
        kv_cache_free_tokens: legacy.kv_cache_free_tokens,
        num_running_queries: legacy.num_running_queries,
        max_engine_concurrency: legacy.max_engine_concurrency,
        total_query_input_size: legacy.total_query_input_size,
        queue_time_estimate_ms_by_priority: legacy
            .queue_time_estimate_ms_by_priority
            .into_iter()
            .collect(),
        input_processing_queries: legacy.input_processing_queries,
        output_generation_queries: legacy.output_generation_queries,
        stats_observed_at_unix_ms: legacy.stats_observed_at_unix_ms,
        stats_capabilities: legacy.stats_capabilities,
        stats_sources: legacy.stats_sources,
        max_input_tps: legacy.max_input_tps,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use dynamo_pool_link::state::ModelState;
    use stargate_protocol::control::RoleState;

    const FRESHNESS: Duration = Duration::from_secs(5);
    const MODEL: &str = "m";
    const TUNNEL: u64 = 100;

    fn announced(models: &[&str]) -> BTreeSet<String> {
        models.iter().map(|model| (*model).to_owned()).collect()
    }

    /// A receipt at `unix_ms` on the wall clock and `at` on the monotonic clock.
    fn receipt(at: Instant, unix_ms: u64) -> Receipt {
        Receipt { at, unix_ms }
    }

    fn model(status: ModelStatus, queue: u64, running: u64) -> ModelState {
        ModelState {
            model: MODEL.to_owned(),
            status: Some(status),
            stats: Some(PoolStats {
                queue_size: Some(queue),
                queued_input_size: Some(queue * 10),
                num_running_queries: Some(running),
                last_mean_input_tps: Some(1000.0),
                max_engine_concurrency: Some(8),
                kv_cache_capacity_tokens: Some(111),
                ..PoolStats::default()
            }),
            ..ModelState::default()
        }
    }

    fn whole(
        replica: &str,
        incarnation: Option<u64>,
        time: Option<u64>,
        models: Vec<ModelState>,
    ) -> ProxyState {
        ProxyState {
            replica_id: replica.to_owned(),
            incarnation,
            observed_at_unix_ms: time,
            models: Some(models),
        }
    }

    fn time_only(replica: &str, incarnation: Option<u64>, time: u64) -> ProxyState {
        ProxyState {
            replica_id: replica.to_owned(),
            incarnation,
            observed_at_unix_ms: Some(time),
            models: None,
        }
    }

    fn frame(proxies: Vec<ProxyState>) -> PoolState {
        PoolState {
            revision: 1,
            proxies,
            ..PoolState::default()
        }
    }

    fn apply(report: &mut RelayReport, frame: &PoolState, at: Instant, unix_ms: u64) -> Applied {
        report.apply(frame, &announced(&[MODEL]), receipt(at, unix_ms), FRESHNESS)
    }

    fn backend(reports: &[&RelayReport], replica: &str, now: Instant) -> ProxyBackend {
        ProxyBackend::merge(reports.iter().copied(), replica, TUNNEL, now, false)
    }

    fn stats(backend: &ProxyBackend, now: Instant, drain: Option<Instant>) -> Option<ModelStats> {
        backend.routable_stats(MODEL, now, drain)
    }

    // D-PRL-04 (SRD PRL-04), D-PRL-09 (SRD PRL-04): across two relay replicas the entry with the
    // newest observation time wins, whole: no field of the older entry survives.
    #[test]
    fn the_newest_fresh_entry_wins_across_relay_replicas_whole() {
        let t0 = Instant::now();
        let mut a = RelayReport::default();
        let mut b = RelayReport::default();
        let mut older = model(ModelStatus::Active, 7, 3);
        older.stats.as_mut().unwrap().max_input_tps = Some(5000.0);
        apply(
            &mut a,
            &frame(vec![whole("p1", Some(TUNNEL), Some(1_000), vec![older])]),
            t0,
            1_000,
        );
        apply(
            &mut b,
            &frame(vec![whole(
                "p1",
                Some(TUNNEL),
                Some(1_200),
                vec![model(ModelStatus::Active, 2, 1)],
            )]),
            t0,
            1_200,
        );
        for order in [[&a, &b], [&b, &a]] {
            let merged = backend(&order, "p1", t0);
            let stats = stats(&merged, t0, None).expect("routable");
            assert_eq!((stats.queue_size, stats.num_running_queries), (2, 1));
            assert_eq!(
                stats.max_input_tps, None,
                "never mixed with the older entry"
            );
        }
        // Once B's entry is stale, A's is no fresher: both age from their own times.
        let later = t0 + FRESHNESS;
        assert!(!backend(&[&a, &b], "p1", later).is_reported());
    }

    // D-PRL-03 (SRD PRL-03), D-PRL-09: an idle proxy's values stay fresh while time-only entries
    // advance the entry's time: their age runs from the later of the group time and the entry's.
    #[test]
    fn time_only_entries_keep_an_idle_proxy_fresh() {
        let t0 = Instant::now();
        let mut report = RelayReport::default();
        let mut idle = model(ModelStatus::Active, 0, 0);
        idle.state_observed_at_unix_ms = Some(1_000);
        idle.stats_observed_at_unix_ms = Some(1_000);
        apply(
            &mut report,
            &frame(vec![whole("p1", Some(TUNNEL), Some(1_000), vec![idle])]),
            t0,
            1_000,
        );
        let t1 = t0 + Duration::from_secs(4);
        apply(
            &mut report,
            &frame(vec![time_only("p1", Some(TUNNEL), 5_000)]),
            t1,
            5_000,
        );
        let t2 = t0 + Duration::from_secs(8);
        let merged = backend(&[&report], "p1", t2);
        assert!(merged.is_reported(), "fresh as of the advanced time");
        assert!(stats(&merged, t2, None).is_some());
        assert_eq!(
            merged.observations(&announced(&[MODEL])).ages(t2),
            [Some(Duration::from_secs(4)), Some(Duration::from_secs(4))],
            "ages run from the entry's newest time"
        );
        // A time-only entry of another process, or for a replica without an entry, changes nothing.
        let ignored = apply(
            &mut report,
            &frame(vec![
                time_only("p1", Some(TUNNEL + 1), 9_000),
                time_only("p2", None, 9_000),
            ]),
            t2,
            9_000,
        );
        assert_eq!(ignored.ignored_proxies, 2);
        assert!(!backend(&[&report], "p1", t0 + Duration::from_secs(9)).is_reported());
    }

    // D-PRL-09, D-SG-07 (SRD SEL-04): an entry without a time has no age: its values are stale,
    // and the replica counts as unreported (routable with unknown load).
    #[test]
    fn an_entry_without_a_time_is_stale() {
        let t0 = Instant::now();
        let mut report = RelayReport::default();
        apply(
            &mut report,
            &frame(vec![whole(
                "p1",
                Some(TUNNEL),
                None,
                vec![model(ModelStatus::Inactive, 9, 9)],
            )]),
            t0,
            1_000,
        );
        let merged = backend(&[&report], "p1", t0);
        assert!(!merged.is_reported());
        let stats = stats(&merged, t0, None).expect("unknown load is routable");
        assert_eq!(
            stats,
            ModelStats::default(),
            "unknown load: not-reported values"
        );
    }

    // D-SG-08 (SRD DSC-07): the entry's incarnation against the tunnel's: equal or none uses it,
    // lower ignores it, higher keeps the old tunnel out of routing.
    #[test]
    fn incarnation_rules() {
        let t0 = Instant::now();
        for (incarnation, expect) in [
            (Some(TUNNEL), "reported"),
            (None, "reported"),
            (Some(TUNNEL - 1), "unknown"),
            (Some(TUNNEL + 1), "newer"),
        ] {
            let mut report = RelayReport::default();
            apply(
                &mut report,
                &frame(vec![whole(
                    "p1",
                    incarnation,
                    Some(1_000),
                    vec![model(ModelStatus::Active, 4, 2)],
                )]),
                t0,
                1_000,
            );
            let merged = backend(&[&report], "p1", t0);
            let routed = stats(&merged, t0, None);
            match expect {
                "reported" => assert_eq!(routed.map(|stats| stats.queue_size), Some(4)),
                "unknown" => {
                    assert_eq!(routed, Some(ModelStats::default()), "ignored: unknown load")
                }
                _ => {
                    assert_eq!(merged.newer_process(), Some(TUNNEL + 1));
                    assert_eq!(routed, None, "the old tunnel takes nothing");
                }
            }
        }
    }

    // D-PRL-09 (SRD PRL-04, PRL-07): the roster replaces the relay's proxy set; entries outside
    // it are ignored; without a roster the entries are capped.
    #[test]
    fn the_roster_replaces_the_relays_proxy_set() {
        let t0 = Instant::now();
        let mut report = RelayReport::default();
        apply(
            &mut report,
            &frame(vec![
                whole(
                    "p1",
                    None,
                    Some(1_000),
                    vec![model(ModelStatus::Active, 1, 1)],
                ),
                whole(
                    "p2",
                    None,
                    Some(1_000),
                    vec![model(ModelStatus::Active, 1, 1)],
                ),
            ]),
            t0,
            1_000,
        );
        assert_eq!(report.proxy_count(), 2);
        let applied = apply(
            &mut report,
            &PoolState {
                roster: Some(vec!["p2".to_owned(), "p3".to_owned()]),
                proxies: vec![whole(
                    "p4",
                    None,
                    Some(1_100),
                    vec![model(ModelStatus::Active, 1, 1)],
                )],
                ..frame(Vec::new())
            },
            t0,
            1_100,
        );
        assert_eq!(applied.ignored_proxies, 1, "p4 is not in the roster");
        assert_eq!(report.proxy_count(), 1);
        assert!(
            !backend(&[&report], "p1", t0).is_reported(),
            "dropped with the roster"
        );
        assert!(backend(&[&report], "p2", t0).is_reported());

        let mut unbounded = RelayReport::default();
        let many: Vec<ProxyState> = (0..=MAX_POOL_PROXIES)
            .map(|index| whole(&format!("p{index}"), None, Some(1_000), Vec::new()))
            .collect();
        let applied = apply(&mut unbounded, &frame(many), t0, 1_000);
        assert_eq!(applied.ignored_proxies, 1);
        assert_eq!(unbounded.proxy_count(), MAX_POOL_PROXIES);
    }

    // D-PRL-09 (SRD PRL-03, PRL-07): totals are complete or absent. A fresh total gives the
    // engine values; without one the decode role's are used, then the proxy's own; a stale total
    // or one without a time is absent, never zero.
    #[test]
    fn complete_or_absent_totals_and_the_decode_role() {
        let t0 = Instant::now();
        let pool_model = |total: Option<PoolStats>,
                          total_time: Option<u64>,
                          decode: Option<PoolStats>| PoolModelState {
            model: MODEL.to_owned(),
            status: Some(ModelStatus::Active),
            status_observed_at_unix_ms: Some(1_000),
            total,
            total_observed_at_unix_ms: total_time,
            roles: decode
                .into_iter()
                .map(|stats| RoleState {
                    role: ROLE_DECODE.to_owned(),
                    stats: Some(stats),
                    observed_at_unix_ms: Some(1_000),
                })
                .chain([RoleState {
                    role: "prefill".to_owned(),
                    stats: Some(PoolStats {
                        max_engine_concurrency: Some(999),
                        ..PoolStats::default()
                    }),
                    observed_at_unix_ms: Some(1_000),
                }])
                .collect(),
        };
        let engine = |concurrency: u64, kv: u64| PoolStats {
            max_engine_concurrency: Some(concurrency),
            kv_cache_capacity_tokens: Some(kv),
            ..PoolStats::default()
        };
        let routed = |pool: PoolModelState, at: Instant| {
            let mut report = RelayReport::default();
            apply(
                &mut report,
                &PoolState {
                    proxies: vec![whole(
                        "p1",
                        None,
                        Some(1_000),
                        vec![model(ModelStatus::Active, 1, 1)],
                    )],
                    models: vec![pool],
                    ..frame(Vec::new())
                },
                t0,
                1_000,
            );
            let merged = backend(&[&report], "p1", at);
            let stats = stats(&merged, at, None).expect("routable");
            (stats.max_engine_concurrency, stats.kv_cache_capacity_tokens)
        };
        assert_eq!(
            routed(
                pool_model(Some(engine(32, 4096)), Some(1_000), Some(engine(16, 2048))),
                t0
            ),
            (32, 4096)
        );
        assert_eq!(
            routed(pool_model(None, None, Some(engine(16, 2048))), t0),
            (16, 2048),
            "decode role, never prefill"
        );
        assert_eq!(
            routed(pool_model(Some(engine(32, 4096)), None, None), t0),
            (8, 111),
            "a total without a time is absent"
        );
        assert_eq!(
            routed(pool_model(Some(engine(32, 4096)), Some(1_000), None), t0),
            (32, 4096)
        );
        // An old total ages out (here 4 s old on receipt, fresh 1 s more).
        let old = PoolModelState {
            total_observed_at_unix_ms: Some(1_000),
            ..pool_model(Some(engine(32, 4096)), Some(1_000), None)
        };
        let mut report = RelayReport::default();
        apply(
            &mut report,
            &PoolState {
                proxies: vec![whole(
                    "p1",
                    None,
                    Some(5_000),
                    vec![model(ModelStatus::Active, 1, 1)],
                )],
                models: vec![old],
                ..frame(Vec::new())
            },
            t0,
            5_000,
        );
        let later = t0 + Duration::from_secs(2);
        let stats = stats(&backend(&[&report], "p1", later), later, None).expect("routable");
        assert_eq!(
            (stats.max_engine_concurrency, stats.kv_cache_capacity_tokens),
            (8, 111)
        );
    }

    // D-SG-09 (SRD SEL-01), D-PRL-09 (SRD PRL-03), D-SG-23 (SRD MDL-07): readiness combining:
    // inactive on either side blocks; the replica's own draining blocks; only a pool-wide
    // draining admits continuing turns, while this replica drains the pool; an absent pool-wide
    // value does not block a replica that reports active.
    #[test]
    fn readiness_combines_pool_wide_and_proxy_status() {
        let t0 = Instant::now();
        let drain = Some(t0 + Duration::from_secs(60));
        let case =
            |pool: Option<ModelStatus>, own: Option<ModelStatus>, pool_drain: Option<Instant>| {
                let mut report = RelayReport::default();
                let proxies = own
                    .map(|own| vec![whole("p1", None, Some(1_000), vec![model(own, 1, 1)])])
                    .unwrap_or_default();
                apply(
                    &mut report,
                    &PoolState {
                        proxies,
                        models: vec![PoolModelState {
                            model: MODEL.to_owned(),
                            status: pool,
                            status_observed_at_unix_ms: None,
                            ..PoolModelState::default()
                        }],
                        ..frame(Vec::new())
                    },
                    t0,
                    1_000,
                );
                stats(&backend(&[&report], "p1", t0), t0, pool_drain).is_some()
            };
        use ModelStatus::{Active, Draining, Inactive};
        assert!(
            case(None, Some(Active), None),
            "absent pool-wide value does not block"
        );
        assert!(case(Some(Active), Some(Active), None));
        assert!(
            !case(Some(Inactive), Some(Active), None),
            "pool-wide inactive wins"
        );
        assert!(
            !case(Some(Active), Some(Inactive), None),
            "the replica's inactive wins"
        );
        assert!(
            !case(Some(Draining), Some(Active), None),
            "pool-wide draining, and the pool does not drain here"
        );
        assert!(
            case(Some(Draining), Some(Active), drain),
            "pool-wide draining while the pool drains: continuing turns"
        );
        assert!(
            case(Some(Draining), Some(Draining), drain),
            "the relay's answer to the drain, at both levels"
        );
        assert!(!case(Some(Draining), Some(Draining), None));
        // Inactive on either side blocks, also while the pool drains.
        assert!(
            !case(Some(Inactive), Some(Draining), drain),
            "pool-wide inactive, the replica terminating"
        );
        assert!(!case(Some(Inactive), Some(Draining), None));
        assert!(!case(Some(Draining), Some(Inactive), drain));
        assert!(!case(Some(Inactive), Some(Active), drain));
        // The replica's own draining blocks: the pool's other replicas take its turns.
        assert!(
            !case(Some(Active), Some(Draining), drain),
            "the replica drains on its own while the pool drains"
        );
        assert!(!case(Some(Active), Some(Draining), None));
        assert!(
            !case(None, Some(Draining), None),
            "absent pool-wide value, the replica draining on its own"
        );
        assert!(
            !case(None, Some(Draining), drain),
            "no pool-wide answer to the drain"
        );
        // An unreported replica: only the pool-wide value restricts it.
        assert!(case(None, None, None), "unknown load");
        assert!(case(Some(Active), None, None));
        assert!(!case(Some(Inactive), None, None));
        assert!(!case(Some(Draining), None, None));
        assert!(case(Some(Draining), None, drain));
    }

    // D-SG-07 (SRD SEL-04), D-PRL-09: a fresh entry decides; a model it does not list is not
    // offered on that replica, and stale values make the replica unreported again.
    #[test]
    fn a_fresh_entry_decides_and_stale_values_fall_back_to_unknown_load() {
        let t0 = Instant::now();
        let mut report = RelayReport::default();
        let mut no_counters = model(ModelStatus::Active, 1, 1);
        no_counters.model = "other".to_owned();
        no_counters.stats.as_mut().unwrap().queue_size = None;
        report.apply(
            &frame(vec![whole(
                "p1",
                None,
                Some(1_000),
                vec![model(ModelStatus::Active, 3, 2), no_counters],
            )]),
            &announced(&[MODEL, "other", "third"]),
            receipt(t0, 1_000),
            FRESHNESS,
        );
        let merged = backend(&[&report], "p1", t0);
        assert!(merged.routable_stats(MODEL, t0, None).is_some());
        assert!(
            merged.routable_stats("other", t0, None).is_none(),
            "no load counters"
        );
        assert!(
            merged.routable_stats("third", t0, None).is_none(),
            "not listed: not offered"
        );
        let all = announced(&[MODEL, "other", "third"]);
        assert_eq!(merged.in_flight(&announced(&[MODEL]), t0), Some(2));
        assert_eq!(merged.in_flight(&all, t0), None);
        assert_eq!(
            merged.capacity(&all, t0),
            BTreeMap::from([(MODEL.to_owned(), 1000.0), ("other".to_owned(), 1000.0)])
        );
        assert_eq!(merged.next_change(t0, None), Some(t0 + FRESHNESS));
        let stale = t0 + FRESHNESS;
        let merged = backend(&[&report], "p1", stale);
        assert_eq!(
            merged.routable_stats("third", stale, None),
            Some(ModelStats::default())
        );
        assert_eq!(merged.in_flight(&announced(&[MODEL]), stale), None);
        // D-OBS-04 (SRD SLO-05): the stale values are still held, and their age keeps growing.
        let observed = merged.observations(&announced(&[MODEL]));
        assert_eq!((observed.readiness_held, observed.load_held), (1, 1));
        assert_eq!(observed.ages(stale)[1], Some(FRESHNESS));
    }

    // D-PRL-03 (SRD PRL-03), D-SEC-07 (SRD PSA-11): entries for models the relay did not announce
    // are ignored and counted; a hello that drops a model drops its state.
    #[test]
    fn unannounced_models_are_ignored_and_dropped_models_forgotten() {
        let t0 = Instant::now();
        let mut report = RelayReport::default();
        let mut stray = model(ModelStatus::Active, 1, 1);
        stray.model = "stray".to_owned();
        let applied = apply(
            &mut report,
            &PoolState {
                proxies: vec![whole(
                    "p1",
                    None,
                    Some(1_000),
                    vec![model(ModelStatus::Active, 1, 1), stray],
                )],
                models: vec![PoolModelState {
                    model: "stray".to_owned(),
                    ..PoolModelState::default()
                }],
                ..frame(Vec::new())
            },
            t0,
            1_000,
        );
        assert_eq!(applied.unannounced, 2);
        report.retain_models(&announced(&[]));
        let merged = backend(&[&report], "p1", t0);
        assert!(merged.is_reported());
        assert_eq!(
            merged.routable_stats(MODEL, t0, None),
            None,
            "the model's state is gone"
        );
    }

    // D-PRL-09 (SRD PRL-04), roster removal: a replica the pool's newest roster dropped after
    // listing it is not routed, whatever its entries; one never listed keeps the other rules.
    #[test]
    fn a_dropped_replica_is_not_routed() {
        let t0 = Instant::now();
        let mut report = RelayReport::default();
        apply(
            &mut report,
            &frame(vec![whole(
                "p1",
                Some(TUNNEL),
                Some(1_000),
                vec![model(ModelStatus::Active, 1, 1)],
            )]),
            t0,
            1_000,
        );
        let dropped = ProxyBackend::merge([&report].into_iter(), "p1", TUNNEL, t0, true);
        assert!(dropped.is_dropped());
        assert_eq!(dropped.routable_stats(MODEL, t0, None), None);
        assert_eq!(dropped.in_flight(&announced(&[MODEL]), t0), None);
        assert_eq!(
            dropped.observations(&announced(&[MODEL])),
            ViewObservations::default()
        );
        assert_eq!(dropped.next_change(t0, None), None);
        let unlisted = ProxyBackend::merge([&report].into_iter(), "p2", TUNNEL, t0, false);
        assert_eq!(
            unlisted.routable_stats(MODEL, t0, None),
            Some(ModelStats::default())
        );
    }

    // D-SG-23 (SRD MDL-07): past the pool's drain deadline nothing is routable; before it the
    // relay's answer to the drain admits continuing turns, only while the pool drains here.
    #[test]
    fn the_drain_deadline_ejects() {
        let t0 = Instant::now();
        let mut report = RelayReport::default();
        // The relay's answer to a drain: draining at the pool level and in the entry.
        apply(
            &mut report,
            &PoolState {
                models: vec![PoolModelState {
                    model: MODEL.to_owned(),
                    status: Some(ModelStatus::Draining),
                    status_observed_at_unix_ms: Some(1_000),
                    ..PoolModelState::default()
                }],
                ..frame(vec![whole(
                    "p1",
                    None,
                    Some(1_000),
                    vec![model(ModelStatus::Draining, 1, 1)],
                )])
            },
            t0,
            1_000,
        );
        let merged = backend(&[&report], "p1", t0);
        assert!(
            stats(&merged, t0, None).is_none(),
            "the pool does not drain here"
        );
        let deadline = t0 + Duration::from_secs(1);
        assert!(stats(&merged, t0, Some(deadline)).is_some());
        assert!(stats(&merged, deadline, Some(deadline)).is_none());
        assert!(
            ProxyBackend::unknown()
                .routable_stats(MODEL, deadline, Some(deadline))
                .is_none()
        );
    }
}
