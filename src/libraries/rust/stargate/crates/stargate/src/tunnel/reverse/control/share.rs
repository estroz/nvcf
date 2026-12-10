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

//! One pool proxy replica's share of each model's state, with per-value freshness, and its
//! mapping to the registration update Stargate's routing state applies.
//!
//! Implements, for the Stargate side of the control stream:
//! - SDD 3.6, D-PRL-03 (SRD PRL-03, PRL-06, PRL-10): each `stateUpdate` entry replaces that
//!   model's state; models not listed keep their state; an update with no entries is a
//!   heartbeat; entries for models the replica has not announced are ignored and counted.
//! - SDD 3.3, D-SG-07 (SRD SEL-04, PRL-04, RES-09): every value keeps its observation time; a
//!   value older than the freshness window is missing, never zero. Each replica becomes one
//!   backend of its pool's cluster, so the existing `cluster_snapshots` sums aggregate the pool.
//! - SDD 3.6, D-PRL-08 (SRD PRL-03, PRL-07, SEL-04, BKD-04): the wire state maps through
//!   pool-link's `PoolShare` into the `ModelStats` fields the load balancers already read.
//! - SDD 3.8, D-API-06 (SRD OBS-05), D-OBS-04 (SRD SLO-05): each group also keeps when its
//!   value was observed, so the operator metrics can export the view age per pool and signal
//!   ([`ReplicaShares::observations`], `routing_state::view_age`).
//!
//! # Freshness
//!
//! A share has two observation-time groups (status and admission; stats). For each group the
//! governing time is the entry's own time, else the update's `observedAtUnixMs`, else the time
//! Stargate received the update (pool-link `StateUpdate::state_observed_at` and
//! `stats_observed_at`). A group is fresh until that time plus the freshness window. An
//! update also refreshes every model it does not list to the update's time (heartbeat).
//!
//! Observation times are the pool proxy's wall clock; ages are measured against Stargate's
//! wall clock at receipt and then carried on Stargate's monotonic clock. A time in the future
//! counts as the receipt time.
//!
//! # Missing values
//!
//! Stargate's `ModelStats` has no "unknown" for its load counters (`queue_size`,
//! `queued_input_size`, `num_running_queries`), so a share whose stats group is stale, or that
//! does not report those counters, is not offered for the model at all; a share whose status
//! group is stale has no readiness and is not offered either. This is the fallback the
//! registration path already uses for a model without stats (status inactive). The model stays
//! registered (known, so `503` rather than `404`). Every other field maps through
//! `PoolShare::to_legacy` to its existing "not reported" encoding (0 rates, 0
//! `max_engine_concurrency`, 0 KV capacity, an empty queue-time map, `None` `max_input_tps`).
//!
//! Design note (D-SG-07, SEL-04): this is stricter than "policies use their stated fallback" for
//! the counters, because no policy has a fallback for an unknown in-flight count. Wiring
//! per-field presence into the load balancers would let such a share stay routable.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use dynamo_pool_link::state::{ModelStatus, PoolShare};
use stargate_proto::pb::{
    InferenceServerModelRegistration, InferenceServerRegistration, InferenceServerStatus,
    ModelStats,
};
use stargate_protocol::control::StateUpdate;

use crate::routing_state::{Observation, ViewObservations};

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

struct ModelShareState {
    share: PoolShare,
    /// Status and admission are fresh until then.
    state_fresh_until: Instant,
    /// Stats are fresh until then.
    stats_fresh_until: Instant,
    /// When the status and admission values were observed (the `readiness` view age).
    state_observed: Observation,
    /// When the stats were observed (the `load` view age).
    stats_observed: Observation,
}

/// One replica's latest share of each announced model (D-PRL-03, D-SG-07).
pub(crate) struct ReplicaShares {
    freshness: Duration,
    models: HashMap<String, ModelShareState>,
    last_received_at: Option<Instant>,
}

impl ReplicaShares {
    pub(crate) fn new(freshness: Duration) -> Self {
        Self {
            freshness,
            models: HashMap::new(),
            last_received_at: None,
        }
    }

    /// Forgets every share (membership ended).
    pub(crate) fn clear(&mut self) {
        self.models.clear();
        self.last_received_at = None;
    }

    /// Receipt time of the last applied update; the routing state compares it with routing
    /// reservations' soft expiry.
    pub(crate) fn last_received_at(&self) -> Option<Instant> {
        self.last_received_at
    }

    // D-SG-07 (SRD SEL-04): age at receipt, carried on the monotonic clock.
    fn fresh_until(&self, observed_unix_ms: Option<u64>, receipt: Receipt) -> Instant {
        let observed = observed_unix_ms
            .unwrap_or(receipt.unix_ms)
            .min(receipt.unix_ms);
        let age = Duration::from_millis(receipt.unix_ms - observed);
        receipt.at + self.freshness.saturating_sub(age)
    }

    // D-API-06 (SRD OBS-05), D-OBS-04 (SRD SLO-05): the same age rule as freshness.
    fn observation(observed_unix_ms: Option<u64>, receipt: Receipt) -> Observation {
        let observed = observed_unix_ms
            .unwrap_or(receipt.unix_ms)
            .min(receipt.unix_ms);
        Observation {
            received_at: receipt.at,
            age_at_receipt: Duration::from_millis(receipt.unix_ms - observed),
        }
    }

    // D-PRL-03 (SRD PRL-03, PRL-06): replace-per-model, heartbeat refresh, unannounced entries
    // ignored.
    /// Applies `update`: each entry for an announced model replaces that model's share, and
    /// every model the update does not list is refreshed to the update's observation time.
    /// Returns how many entries named models outside `announced` and were ignored.
    pub(crate) fn apply(
        &mut self,
        update: &StateUpdate,
        announced: &BTreeSet<String>,
        receipt: Receipt,
    ) -> usize {
        let listed: BTreeSet<&str> = update
            .models
            .iter()
            .map(|entry| entry.model.as_str())
            .collect();
        let heartbeat_until = self.fresh_until(update.observed_at_unix_ms, receipt);
        let heartbeat_observed = Self::observation(update.observed_at_unix_ms, receipt);
        for (model, state) in &mut self.models {
            if !listed.contains(model.as_str()) {
                state.state_fresh_until = state.state_fresh_until.max(heartbeat_until);
                state.stats_fresh_until = state.stats_fresh_until.max(heartbeat_until);
                state.state_observed =
                    Observation::newest(state.state_observed, heartbeat_observed);
                state.stats_observed =
                    Observation::newest(state.stats_observed, heartbeat_observed);
            }
        }
        let mut ignored = 0;
        for entry in &update.models {
            if !announced.contains(&entry.model) {
                ignored += 1;
                continue;
            }
            let state_fresh_until = self.fresh_until(update.state_observed_at(entry), receipt);
            let stats_fresh_until = self.fresh_until(update.stats_observed_at(entry), receipt);
            self.models.insert(
                entry.model.clone(),
                ModelShareState {
                    share: PoolShare::from(entry.clone()),
                    state_fresh_until,
                    stats_fresh_until,
                    state_observed: Self::observation(update.state_observed_at(entry), receipt),
                    stats_observed: Self::observation(update.stats_observed_at(entry), receipt),
                },
            );
        }
        self.last_received_at = Some(receipt.at);
        ignored
    }

    // D-PRL-03 (SRD PRL-03): a hello that no longer lists a model drops its state at once.
    /// Drops the shares of models outside `announced`.
    pub(crate) fn retain(&mut self, announced: &BTreeSet<String>) {
        self.models.retain(|model, _| announced.contains(model));
    }

    // D-SG-07 (SRD SEL-04): stale counts as missing; D-SG-23 (SRD MDL-07): drains.
    // D-SG-09 (SRD SEL-01): a pool replica reports a model ready only with a fresh `active`
    // status (a missing, stale, `inactive` or self-`draining` status is not ready).
    /// The stats this replica offers for `model` at `now`, or `None` when it must not take
    /// requests for it: no share, stale or non-ready status, stale stats, unknown load counters,
    /// or the pool past its drain deadline. A replica reporting `draining` is offered only while
    /// the pool itself drains (it then takes continuing turns, D-SG-23); a replica draining on
    /// its own (for example on SIGTERM) leaves the work to the pool's other replicas.
    fn routable_stats(
        &self,
        model: &str,
        now: Instant,
        pool_drain: Option<Instant>,
    ) -> Option<ModelStats> {
        let state = self.models.get(model)?;
        if pool_drain.is_some_and(|deadline| now >= deadline) || now >= state.state_fresh_until {
            return None;
        }
        match state.share.status {
            Some(ModelStatus::Active) => {}
            Some(ModelStatus::Draining) if pool_drain.is_some() => {}
            Some(ModelStatus::Draining | ModelStatus::Inactive) | None => return None,
        }
        let stats = &state.share.stats;
        if now >= state.stats_fresh_until
            || stats.queue_size.is_none()
            || stats.queued_input_size.is_none()
            || stats.num_running_queries.is_none()
        {
            return None;
        }
        Some(legacy_model_stats(&state.share))
    }

    // D-API-06 (SRD OBS-05), D-OBS-04 (SRD SLO-05): the view age per signal.
    /// The oldest value this replica holds per signal over `announced` (stale ones included:
    /// their age keeps growing), and how many announced models hold one: `readiness` when the
    /// model's share has a status, `load` when its stats have the load counters routing needs.
    pub(crate) fn observations(&self, announced: &BTreeSet<String>) -> ViewObservations {
        announced
            .iter()
            .filter_map(|model| self.models.get(model))
            .fold(ViewObservations::default(), |oldest, state| {
                let readiness = state.share.status.is_some();
                let stats = &state.share.stats;
                let load = stats.queue_size.is_some()
                    && stats.queued_input_size.is_some()
                    && stats.num_running_queries.is_some();
                oldest.oldest(ViewObservations {
                    readiness: readiness.then_some(state.state_observed),
                    load: load.then_some(state.stats_observed),
                    readiness_held: usize::from(readiness),
                    load_held: usize::from(load),
                })
            })
    }

    // D-SG-23 (SRD SLO-07): drain completion counts the replica's running requests.
    /// The replica's running requests at `now`: `num_running_queries` summed over `announced`,
    /// or `None` when some announced model has no current count.
    pub(crate) fn in_flight(&self, announced: &BTreeSet<String>, now: Instant) -> Option<u64> {
        // Saturating: the counts are the proxy's, untrusted.
        announced.iter().try_fold(0u64, |sum, model| {
            let state = self.models.get(model)?;
            if now >= state.stats_fresh_until {
                return None;
            }
            Some(sum.saturating_add(state.share.stats.num_running_queries?))
        })
    }

    // D-SG-23 (SRD MDL-20): the capacity a drain of this replica's pool removes.
    /// The replica's input capacity per announced model at `now`, tokens per second: the fresh
    /// `max_input_tps`, else `last_mean_input_tps` (the weight placement ranks pools by). Models
    /// without a fresh finite value are left out.
    pub(crate) fn capacity(
        &self,
        announced: &BTreeSet<String>,
        now: Instant,
    ) -> BTreeMap<String, f64> {
        announced
            .iter()
            .filter_map(|model| {
                let state = self.models.get(model)?;
                if now >= state.stats_fresh_until {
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

    /// The registration update for this replica at `now`: every announced model, active with
    /// its stats when [`Self::routable_stats`] offers it, else inactive (registered, not
    /// routable).
    pub(crate) fn registration_update(
        &self,
        identity: &ReplicaIdentity<'_>,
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

    /// The first instant after `after` at which some model's routability can change without a
    /// new frame: a group going stale, or the pool's drain deadline.
    pub(crate) fn next_change(
        &self,
        after: Instant,
        pool_drain: Option<Instant>,
    ) -> Option<Instant> {
        self.models
            .values()
            .flat_map(|state| [state.state_fresh_until, state.stats_fresh_until])
            .chain(pool_drain)
            .filter(|instant| *instant > after)
            .min()
    }
}

/// Who a registration update is for.
pub(crate) struct ReplicaIdentity<'a> {
    pub(crate) pool_id: &'a str,
    pub(crate) replica_id: &'a str,
    pub(crate) url: &'a str,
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
    use stargate_protocol::control::{ModelState, ModelStats as WireStats};

    const FRESHNESS: Duration = Duration::from_secs(5);

    fn announced(models: &[&str]) -> BTreeSet<String> {
        models.iter().map(|model| (*model).to_owned()).collect()
    }

    fn active(model: &str, queue: u64) -> ModelState {
        ModelState {
            model: model.to_owned(),
            status: Some(ModelStatus::Active),
            stats: Some(WireStats {
                queue_size: Some(queue),
                queued_input_size: Some(queue * 100),
                num_running_queries: Some(queue + 1),
                last_mean_input_tps: Some(1000.0),
                ..WireStats::default()
            }),
            ..ModelState::default()
        }
    }

    fn update(models: Vec<ModelState>, observed_at_unix_ms: Option<u64>) -> StateUpdate {
        StateUpdate {
            revision: 1,
            models,
            observed_at_unix_ms,
        }
    }

    // D-SG-07 (SRD SEL-04): a value older than the window is missing, never zero.
    // D-SG-09 (SRD SEL-01): a model whose status is stale is not ready, so not a candidate.
    #[test]
    fn stale_values_are_missing_not_zero() {
        let mut shares = ReplicaShares::new(FRESHNESS);
        let receipt = Receipt::now();
        let models = announced(&["m"]);
        shares.apply(
            &update(vec![active("m", 3)], Some(receipt.unix_ms)),
            &models,
            receipt,
        );
        let stats = shares
            .routable_stats("m", receipt.at, None)
            .expect("fresh share is routable");
        assert_eq!(stats.queue_size, 3);
        let later = receipt.at + FRESHNESS;
        assert_eq!(
            shares.routable_stats("m", later, None),
            None,
            "a stale share is not offered with zeros"
        );
        assert_eq!(shares.next_change(receipt.at, None), Some(later));

        // Observed long before receipt: stale on arrival.
        let mut old = ReplicaShares::new(FRESHNESS);
        old.apply(
            &update(vec![active("m", 3)], Some(receipt.unix_ms - 10_000)),
            &models,
            receipt,
        );
        assert_eq!(old.routable_stats("m", receipt.at, None), None);
    }

    // D-PRL-03 (SRD PRL-03): an empty update is a heartbeat that renews every value.
    #[test]
    fn heartbeat_renews_unlisted_models() {
        let mut shares = ReplicaShares::new(FRESHNESS);
        let first = Receipt::now();
        let models = announced(&["m"]);
        shares.apply(&update(vec![active("m", 3)], None), &models, first);
        let later = Receipt {
            at: first.at + Duration::from_secs(4),
            unix_ms: first.unix_ms + 4_000,
        };
        shares.apply(&update(Vec::new(), None), &models, later);
        assert!(
            shares
                .routable_stats("m", first.at + Duration::from_secs(8), None)
                .is_some()
        );
    }

    // D-API-06 (SRD OBS-05), D-OBS-04 (SRD SLO-05): each group keeps its observation time; the
    // replica reports the oldest per signal over its announced models, a heartbeat renews the
    // models it does not list, and a model without a share has no value.
    #[test]
    fn observations_follow_the_freshness_groups() {
        let mut shares = ReplicaShares::new(FRESHNESS);
        let first = Receipt::now();
        let models = announced(&["m", "n", "silent"]);
        assert_eq!(shares.observations(&models), ViewObservations::default());
        let mut m = active("m", 1);
        m.stats_observed_at_unix_ms = Some(first.unix_ms - 3_000);
        shares.apply(
            &update(vec![m, active("n", 1)], Some(first.unix_ms - 1_000)),
            &models,
            first,
        );
        let at = |seconds| first.at + Duration::from_secs(seconds);
        let view = shares.observations(&models);
        assert_eq!(
            view.ages(at(2)),
            [Some(Duration::from_secs(3)), Some(Duration::from_secs(5))],
            "readiness from the update's time; load from m's own older stats time"
        );

        // A heartbeat 4 s later renews both models to its own time.
        let later = Receipt {
            at: at(4),
            unix_ms: first.unix_ms + 4_000,
        };
        shares.apply(&update(Vec::new(), Some(later.unix_ms)), &models, later);
        assert_eq!(
            shares.observations(&models).ages(at(6)),
            [Some(Duration::from_secs(2)), Some(Duration::from_secs(2))]
        );
        assert_eq!(
            shares.observations(&announced(&["silent"])),
            ViewObservations::default()
        );
        let view = shares.observations(&models);
        assert_eq!(
            view.missing(models.len()),
            [1, 1],
            "the silent model holds no value"
        );

        // A share without a status or without the load counters holds no value for that signal.
        let mut no_status = active("n", 1);
        no_status.status = None;
        no_status.stats.as_mut().unwrap().num_running_queries = None;
        shares.apply(&update(vec![no_status], None), &models, later);
        let view = shares.observations(&models);
        assert_eq!((view.readiness_held, view.load_held), (1, 1));
        assert_eq!(view.missing(models.len()), [2, 2]);
    }

    // D-PRL-03 (SRD PRL-03): unannounced entries are ignored and counted; a missing load
    // counter keeps the share out of routing.
    #[test]
    fn unannounced_entries_and_unknown_counters() {
        let mut shares = ReplicaShares::new(FRESHNESS);
        let receipt = Receipt::now();
        let models = announced(&["m"]);
        let mut unknown_queue = active("m", 1);
        unknown_queue.stats.as_mut().unwrap().queue_size = None;
        let ignored = shares.apply(
            &update(vec![active("x", 1), unknown_queue], None),
            &models,
            receipt,
        );
        assert_eq!(ignored, 1);
        assert_eq!(shares.routable_stats("x", receipt.at, None), None);
        assert_eq!(shares.routable_stats("m", receipt.at, None), None);
    }

    // D-SG-09 (SRD SEL-01): only a fresh `active` status makes a model ready: `inactive`, no
    // status and a status the pool never reported are all not routable, and the registration
    // update then lists the model inactive (registered, not a candidate).
    #[test]
    fn only_an_active_status_makes_a_model_routable() {
        let mut shares = ReplicaShares::new(FRESHNESS);
        let receipt = Receipt::now();
        let models = announced(&["on", "off", "unset", "silent"]);
        let mut inactive = active("off", 1);
        inactive.status = Some(ModelStatus::Inactive);
        let mut unset = active("unset", 1);
        unset.status = None;
        shares.apply(
            &update(vec![active("on", 1), inactive, unset], None),
            &models,
            receipt,
        );
        assert!(shares.routable_stats("on", receipt.at, None).is_some());
        for model in ["off", "unset", "silent"] {
            assert_eq!(
                shares.routable_stats(model, receipt.at, None),
                None,
                "{model}"
            );
        }
        let registration = shares.registration_update(
            &ReplicaIdentity {
                pool_id: "pool",
                replica_id: "replica",
                url: "quic://127.0.0.1:1",
            },
            &models,
            receipt.at,
            None,
        );
        let status = |model: &str| registration.models[model].status;
        assert_eq!(status("on"), InferenceServerStatus::Active as i32);
        for model in ["off", "unset", "silent"] {
            assert_eq!(
                status(model),
                InferenceServerStatus::Inactive as i32,
                "{model}"
            );
        }
    }

    // D-SG-23 (SRD MDL-07): a draining replica serves only while its pool drains, and nothing
    // after the deadline.
    // D-SG-09 (SRD SEL-01): the replica-draining half of eligibility.
    #[test]
    fn draining_status_follows_the_pool_drain() {
        let mut shares = ReplicaShares::new(FRESHNESS);
        let receipt = Receipt::now();
        let models = announced(&["m"]);
        let mut draining = active("m", 1);
        draining.status = Some(ModelStatus::Draining);
        shares.apply(&update(vec![draining], None), &models, receipt);
        assert_eq!(shares.routable_stats("m", receipt.at, None), None);
        let deadline = receipt.at + Duration::from_secs(1);
        assert!(
            shares
                .routable_stats("m", receipt.at, Some(deadline))
                .is_some()
        );
        assert_eq!(shares.routable_stats("m", deadline, Some(deadline)), None);
    }
}
