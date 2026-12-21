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

//! First-turn placement: the `first-turn-rendezvous` load balancer.
//!
//! Implements SDD 3.4 D-SG-12 (SRD SEL-05, SEL-06, SEL-07, SEL-15) on the
//! existing `LoadBalancer` trait, as D-SG-13 requires, together with the
//! affinity precedence of D-SG-32, the continuing-turn drain rule of D-SG-23
//! and the ramp weight of D-SG-25. Each candidate `RoutedClusterSnapshot` is
//! one pool: in the new design the pool ID is the snapshot's `cluster_id`
//! (SDD 3.3, D-SG-07).
//!
//! # Decision, in order
//!
//! 1. Hint (D-SG-12 step 1, D-SG-32): when `LoadBalancerRequest::last_cluster`
//!    names a candidate that is eligible, use it. Label `hint`. Eligible means
//!    not already tried and not hard-full, and for drains (D-SG-23, D-SG-09):
//!    a continuing turn (`continuing_turn`) may use a draining pool until its
//!    deadline; any other request (a new conversation, or unknown) only a pool
//!    that is not draining.
//! 2. Conversation key (D-SG-12 step 2): rank pools by capacity-weighted
//!    rendezvous hashing on `LoadBalancerRequest::conversation_key`, with the
//!    same scorer and hash layout as `pulsar`. The proxy fills the key and
//!    `continuing_turn` before placement (`http_proxy::body_inspection`):
//!    the request's `ck2` key, else `sk1` of its caller session key
//!    (D-SG-31, D-SG-32).
//!    - A continuing turn takes the first pool in that order that is not
//!      hard-full and not past its drain deadline. Draining pools stay
//!      eligible until the deadline (D-SG-23).
//!    - A new conversation takes the first pool that is not draining, whose
//!      admission is open and whose load is within the bound
//!      (`load_bound_factor` times its capacity-weighted share, consistent
//!      hashing with bounded loads). If none is, it spills: the least-loaded
//!      of the first `top_d` open pools in the order, else the least-loaded
//!      of the first `top_d` new-full pools; never a hard-full or draining
//!      pool. Label `spill`.
//!    - Labels `home` (rank 1 of the order) and `walk` (a later rank).
//!    - Local pools first (SRD SEL-07): the step runs over the pools in the
//!      receiving replica's region, and over every pool in scope only when
//!      none of them has headroom (see the Design note on region below).
//! 3. No key, or step 2 found no pool (every ranked pool is tried,
//!    hard-full or draining, or every pool's ramp weight is zero): delegate to
//!    the configured fallback algorithm, default `power-of-n`. Label
//!    `fallback`.
//!
//! Retries exclude pools already tried (D-SG-04) at every step.
//!
//! When every pool is hard-full, placement does not refuse by itself: the
//! fallback algorithm decides, so the request queues, waits or is refused
//! exactly as with that algorithm and its wait budget (D-SG-16: refuse only
//! when the expected wait exceeds the wait budget).
//!
//! # Determinism (SRD SEL-06)
//!
//! The order depends only on the key, the routing key, the model, each pool's
//! `cluster_id` and its weight, never on candidate order or replica-local
//! state, so every Stargate replica computes the same order from the same pool
//! set. While every pool reports a capacity, removing a pool moves only the
//! keys whose home it was, and adding one moves only keys to it. While some
//! pool is on the default weight (see the Design note on it below), that
//! weight is the median of the other pools' capacities, so adding or
//! removing a rated pool, or a replica momentarily missing one, also moves
//! keys between the defaulted pools and the rest, in proportion to the
//! median's shift. Such keys move only between the defaulted pools and the
//! rated ones, never between two rated pools. Example: rated pools of 1000,
//! 3000 and 5000 and one defaulted pool; without the 5000 pool, the
//! defaulted pool's weight drops from 3000 to 2000, and about 6 percent of
//! the keys that were never the 5000 pool's move from it to the others
//! (tested). Load, admission and drain only gate pools while walking that
//! order. The receiving replica's region only restricts which pools of that
//! order the keyed step tries first, never the order itself: replicas of one
//! region place a key alike, and a replica of another region starts with its
//! own region's pools (see the Design note on region below).
//!
//! The weight is the most stable capacity a pool reports: a declared pool
//! capacity when one exists (seam `pool_declared_capacity`, none today),
//! else `max_input_tps`, which Pylon keeps fixed for a model generation.
//! Unlike `pulsar`, the `last-mean-input-tps` weight mode is not offered. A
//! pool that reports no capacity at all gets the default weight (see the
//! Design note on it below), so it is ranked like the others.
//! Caveat: a pool that reports no `max_input_tps` (older Pylons and relays,
//! or before the first max-eligible sample) falls back to
//! `last_mean_input_tps`, a live measurement that replicas sample at
//! different times. While such a pool is in the set, keys near its boundary
//! can rank differently across replicas and over time, and a conversation
//! that moves pays a full re-prefill. Rolling updates that change a pool's
//! `max_input_tps` (D-SG-26) re-home keys the same way.
//!
//! # Cost (SRD PER-03, D-PERF-01)
//!
//! One decision is O(N) in the candidate count: one pass for the load totals,
//! one hashing pass, and one pass to compute the chosen rank. It allocates the
//! scorer's hash buffer and one `Vec<Option<f64>>` of scores; the `top_d`
//! spill sets are fixed stack arrays. Every keyed decision makes one more
//! non-allocating pass to check whether some pool lacks a capacity; when one
//! does (with a pool that never reports a rate, on every keyed request),
//! another pass collects the known capacities into a `Vec<f64>` and selects
//! their median in O(N) (`select_nth_unstable_by`). Each weight lookup
//! re-reads the pool's capacity (a seam call, then `pulsar_weight`), three to
//! four times per candidate per decision. Nothing is cached across requests;
//! the default could be computed once per routing snapshot instead if this
//! ever shows up in the D-PERF-01 budget. The region check compares two short
//! strings per candidate; when some candidate is in another region and no
//! local pool has headroom, the keyed step runs once more over every pool in
//! scope (a second hashing pass and score vector). On a replica with a region,
//! each pool without one also costs a lookup in the set of pools already
//! reported (`warn_unknown_region_once`).
//!
//! # Deviations and seams
//!
//! Design note: pool admission (`open`, `new-full`, `hard-full`) is not yet in
//! the snapshots; the pool control stream (D-PRL-*) will publish it. Until
//! then `provisional_admission` derives it from engine stats. Replace that one
//! function when the field exists.
//!
//! Drain state and deadline (D-SG-23) come from the snapshot's
//! `drain_deadline`, which the pool control sessions fill from the replica's
//! top-down drain set, never from the pool (`pool_drain_state`). They change the hint step
//! and the keyed step as D-SG-23 requires (see above). Past its deadline a
//! pool also loses its routes in the routing state, so every algorithm stops
//! using it.
//!
//! Every placement path applies the drain rule before any load balancer runs
//! (`drain_admits`, applied by `http_proxy::run` as cluster exclusions): a
//! draining pool takes no new conversation from the hint, the keyed step, the
//! fallback, keyless requests or another algorithm; only a continuing turn may
//! reach it, until its deadline. The checks in this module stay for the
//! continuing-turn and hint rules.
//!
//! Design note: only this algorithm reads the turn (`continuing_turn` comes from
//! the `ck2` scan, which runs for `first-turn-rendezvous` only). With another
//! algorithm, and for requests whose turn is unknown (no key, or a session key
//! only), a request counts as a new conversation, so a draining pool gets none
//! of them, continuing turns included: they move to another pool at once and
//! pay one cache miss, instead of staying until the deadline.
//!
//! Design note: region (D-SG-12 "receiving Stargate's region", SRD SEL-07).
//! Each snapshot carries its pool's region (`RoutedClusterSnapshot::region`:
//! `PoolPrincipal::region` from the issuer registry, as the pool view learns
//! it from the pool's announcements, the same value drain selectors match),
//! and the balancer carries the receiving replica's own (`--region`, through
//! `LoadBalancerContext`). `pool_in_local_region` counts a pool as local when
//! the two are equal, and also when either is unknown or empty:
//! registration-stream clusters carry no region, and a replica without
//! `--region` counts every pool as local, so single-region setups and legacy
//! pools are placed exactly as before regions were known. The keyed step runs
//! on local pools first and widens to all pools in scope only when no local
//! pool has headroom (a `home` or `walk` placement); with every pool local
//! the widening pass never runs. Restricting the rendezvous set to one region
//! keeps the relative order of its pools, so widening does not break
//! determinism. Decided 2026-12-11 (SDD D-SG-12): the last-pool hint applies
//! in any region in the request's scope, before the region preference,
//! because a continuing turn's cache miss (hundreds of ms at 8k tokens,
//! seconds at 100k) costs more than a cross-region round trip; so `takes_hint`
//! has no region check. SRD SEL-07's local-first rule covers only requests no
//! affinity holds. A continuing turn without a hint follows the local-first
//! order: a conversation placed in another region (because its own had no
//! headroom) returns to its local home on a later turn only when the hint is
//! dropped or its pool can no longer take the turn (hard-full, past its drain
//! deadline, already tried, or gone), paying one miss.
//!
//! Design note: the ramp weight (D-SG-25) is not in the snapshots yet.
//! `pool_ramp_weight` returns `1.0`; the decision already multiplies each
//! pool's capacity by it, and a weight of `0` removes the pool from the order.
//!
//! Design note: the D-SG-12 register title mentions sticky spill on a
//! secondary key k2 (SDD Appendix D). This slice implements the SDD 3.4 text:
//! a spilled conversation stays on its spill pool through the last-pool hint
//! (step 1), and there is no k2.
//!
//! Design note: SDD 3.4 does not say where a new conversation goes when no
//! pool is within the bound. This slice spills among open pools first, then
//! new-full pools (coordinator decision), using the `top_d` least-loaded rule
//! of SDD Appendix D.
//!
//! Design note (D-SG-12, D-SG-13; SRD SEL-06, BKD-04, BKD-08): the default
//! weight. A capacity signal is optional (a declared capacity, `max_input_tps`
//! and `last_mean_input_tps` are all optional: the Dynamo frontend reports no
//! input rate), and an optional signal must never decide eligibility. So a
//! pool that reports none is not skipped, unlike in `pulsar`: it gets the
//! median of the known capacities among the candidates, or `1.0` when no
//! candidate reports one, and is ranked, bounded and spilled with that weight
//! exactly like any other (the D-SG-25 ramp still multiplies it). The SDD
//! does not say what a pool without a capacity weighs; the median keeps such
//! a pool at a typical share instead of the smallest or the largest. The
//! default comes only from the candidate set, never from load, so every
//! replica that sees the same pools computes the same order. It does move
//! with the known capacities: when they change, or a rated pool joins or
//! leaves the set, a defaulted pool's weight follows their median and keys
//! move between it and the other pools (see the Determinism section for the
//! bound). When the only defaulted pool starts reporting a rate, only its own
//! weight changes, so only keys to or from it move; with other pools still
//! defaulted, their weights follow the new median too. When the total weight
//! is not finite (absurd capacities), or every pool's ramp weight is zero,
//! the keyed step cannot rank and the fallback algorithm chooses (label
//! `fallback`).
//!
//! Design note (D-SG-12; SRD SEL-06): a declared capacity, once pools
//! declare one, must be in the unit of `max_input_tps`, input tokens per
//! second. It takes precedence over the measured capacity and enters the
//! median beside measured ones, so a declared capacity in another unit would
//! rank and default pools on incomparable numbers. Normalize it to input
//! tokens per second where the seam (`pool_declared_capacity`) is wired.
//!
//! Design note: the fallback is built with its algorithm's default settings;
//! D-SG-13's per-model tuning of the load policy is not available inside
//! `first-turn-rendezvous` yet.

use std::cmp::Ordering;
use std::fmt;
use std::sync::{Arc, LazyLock};

use tracing::warn;

use super::pulsar::{PulsarScorer, compare_ranked_candidate, pulsar_weight};
use super::{
    FirstTurnRendezvousAlgorithmConfig, LastClusterHint, LoadBalancer, LoadBalancerAlgorithmConfig,
    LoadBalancerCandidateChoice, LoadBalancerContext, LoadBalancerDecision, LoadBalancerRequest,
    MAX_FIRST_TURN_TOP_D, PlacementLabel, PulsarRendezvousWeight, create_load_balancer,
};
use crate::routing_state::RoutedClusterSnapshot;

/// Provisional hard-full threshold (Proposed, not derived from any SDD
/// value): a pool with no free engine slot whose queue-time estimate for the
/// request priority exceeds this many milliseconds is hard-full. Hard-full
/// only steers placement away from the pool; when every pool is hard-full the
/// fallback algorithm still decides, so this threshold never refuses a
/// request by itself. It is the same order of magnitude as Pylon's
/// queue-mismatch minimum delta (`DEFAULT_QUEUE_MISMATCH_MIN_DELTA_MS`,
/// 10 s), but Pylon's rule is different: Pylon rejects only when its own
/// estimate exceeds Stargate's by at least that delta and by at least 4x.
pub const PROVISIONAL_HARD_FULL_QUEUE_MS: u64 = 10_000;

/// D-SG-12 (SRD SEL-05, SEL-06): a pool's coarse admission state, as the
/// research for D-SG-12 recommends (SDD Appendix D): one bit every replica
/// sees the same way, instead of each replica's own load estimate.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Admission {
    /// Takes new conversations and continuing turns.
    Open,
    /// Takes continuing turns only; new conversations walk on.
    NewFull,
    /// Takes nothing; every request walks on, and the hint is ignored.
    HardFull,
}

/// D-SG-12 (SRD SEL-05): provisional admission state of `candidate` for a
/// request of `priority`, derived from engine stats until the pool control
/// stream publishes the real field.
///
/// Rule:
/// - `max_engine_concurrency == 0` (not reported) or a free engine slot
///   (`num_running_queries < max_engine_concurrency`): `Open`. An unreported
///   maximum never counts as full, as in the other algorithms.
/// - No free slot and a queue-time estimate above
///   `PROVISIONAL_HARD_FULL_QUEUE_MS`: `HardFull`. The estimate is the
///   published per-priority estimate, else queued input tokens over
///   `last_mean_input_tps` (`queue_time_estimate_ms_for_priority`).
/// - No free slot otherwise, including a missing estimate: `NewFull`. Missing
///   data never escalates a pool to hard-full (SRD SEL-04).
///
/// `num_running_queries` includes Stargate's pending local reservations, so a
/// burst from this replica fills the pool before its stats catch up.
pub fn provisional_admission(candidate: &RoutedClusterSnapshot, priority: u32) -> Admission {
    let stats = &candidate.stats;
    if stats.max_engine_concurrency == 0 || stats.num_running_queries < stats.max_engine_concurrency
    {
        return Admission::Open;
    }
    match crate::queue_estimate::queue_time_estimate_ms_for_priority(stats, priority) {
        Some(queue_ms) if queue_ms > PROVISIONAL_HARD_FULL_QUEUE_MS => Admission::HardFull,
        _ => Admission::NewFull,
    }
}

/// D-SG-23 (SRD MDL-07, UC-3): a pool's drain state for placement.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum DrainState {
    /// Not draining.
    Serving,
    /// Draining, before its deadline: continuing turns only.
    Draining,
    /// Draining, past its deadline: nothing; continuing turns move to the
    /// next pool in their order and pay one cache miss.
    PastDeadline,
}

// D-SG-23 (SRD MDL-07, UC-3): drain state from the pool's drain deadline, which the control
// sessions fill from the replica's effective drain set.
/// Drain state of `candidate` from its snapshot's `drain_deadline`: `Serving`
/// without one, `Draining` before it, `PastDeadline` from it on.
pub(crate) fn pool_drain_state(candidate: &RoutedClusterSnapshot) -> DrainState {
    match candidate.drain_deadline {
        None => DrainState::Serving,
        Some(deadline) if std::time::Instant::now() >= deadline => DrainState::PastDeadline,
        Some(_) => DrainState::Draining,
    }
}

// D-SG-09 (SRD SEL-01), D-SG-23 (SRD MDL-07, UC-3): the drain rule every placement path
// applies before any load balancer sees the candidates (`http_proxy::run`).
/// Whether a draining `candidate` may take a request: a pool not draining takes any; a draining
/// pool only a continuing turn (`continuing_turn`), until its deadline; a pool past its deadline
/// nothing.
pub(crate) fn drain_admits(candidate: &RoutedClusterSnapshot, continuing_turn: bool) -> bool {
    match pool_drain_state(candidate) {
        DrainState::Serving => true,
        DrainState::Draining => continuing_turn,
        DrainState::PastDeadline => false,
    }
}

// D-SG-12 (SRD SEL-07): local pools first; an unknown region on either side keeps today's
// placement (see the module's Design note on region).
/// Whether `candidate` is in the receiving replica's region `local_region`:
/// when the two regions are equal, and also when either is unknown or empty.
fn pool_in_local_region(candidate: &RoutedClusterSnapshot, local_region: Option<&str>) -> bool {
    let known = |region: &str| !region.is_empty();
    match (
        candidate.region.as_deref().filter(|region| known(region)),
        local_region.filter(|region| known(region)),
    ) {
        (Some(pool_region), Some(local_region)) => pool_region == local_region,
        _ => true,
    }
}

/// Pool IDs already reported by [`warn_unknown_region_once`]: one entry per pool without a region
/// that a replica with a region has seen, for the life of the process.
static UNKNOWN_REGION_WARNED: LazyLock<scc::HashSet<String>> = LazyLock::new(scc::HashSet::new);

// D-SG-12 (SRD SEL-07): a pool without a region counts as local; say so once per pool, so a pool
// whose registry region is missing, or a registration-stream cluster, is visible.
/// Logs a warning the first time a replica in `local_region` sees `candidate` without a region.
/// Returns whether it warned now.
fn warn_unknown_region_once(candidate: &RoutedClusterSnapshot, local_region: &str) -> bool {
    if candidate
        .region
        .as_deref()
        .is_some_and(|region| !region.is_empty())
        || UNKNOWN_REGION_WARNED.contains_sync(candidate.cluster_id.as_str())
        || UNKNOWN_REGION_WARNED
            .insert_sync(candidate.cluster_id.clone())
            .is_err()
    {
        return false;
    }
    warn!(
        cluster_id = %candidate.cluster_id,
        local_region,
        "pool has no region (none in the issuer registry, or a registration-stream cluster); \
         first-turn placement counts it as local"
    );
    true
}

/// D-SG-12 (SRD SEL-06) seam: a declared, stable pool capacity that takes
/// precedence over measured throughput for the rendezvous weight, in input
/// tokens per second like `max_input_tps` (see the module's Design note on
/// units). Pools do not declare one yet, so `None`.
fn pool_declared_capacity(_candidate: &RoutedClusterSnapshot) -> Option<f64> {
    None
}

/// Weight mode for the measured capacity: `max_input_tps`, falling back to
/// `last_mean_input_tps` only when the maximum is absent (see the module's
/// Determinism section).
const MEASURED_CAPACITY: PulsarRendezvousWeight = PulsarRendezvousWeight::MaxInputTps;

/// Weight of a pool that reports no capacity when no candidate reports one.
const DEFAULT_WEIGHT_WITHOUT_KNOWN_CAPACITY: f64 = 1.0;

/// Where a pool's rendezvous capacity comes from (D-SG-12). Recorded in the
/// `selected_inst.pulsar_weight_source` span field.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum WeightSource {
    /// A declared pool capacity (seam `pool_declared_capacity`, none today).
    Declared,
    /// `max_input_tps`.
    MaxInputTps,
    /// `last_mean_input_tps`, because the maximum is absent.
    LastMeanInputTpsFallback,
    /// No capacity reported: the default weight (the candidates' median).
    Default,
}

impl WeightSource {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::Declared => "declared",
            Self::MaxInputTps => "max-input-tps",
            Self::LastMeanInputTpsFallback => "last-mean-input-tps-fallback",
            Self::Default => "default",
        }
    }
}

/// The capacity `candidate` reports, and where it comes from: a positive,
/// finite declared capacity, else the measured one. `None` when it reports
/// none.
fn known_capacity(
    declared_capacity: fn(&RoutedClusterSnapshot) -> Option<f64>,
    candidate: &RoutedClusterSnapshot,
) -> Option<(f64, WeightSource)> {
    if let Some(capacity) =
        declared_capacity(candidate).filter(|capacity| *capacity > 0.0 && capacity.is_finite())
    {
        return Some((capacity, WeightSource::Declared));
    }
    let capacity = pulsar_weight(MEASURED_CAPACITY, candidate)?;
    let source = if candidate.stats.max_input_tps.is_some() {
        WeightSource::MaxInputTps
    } else {
        WeightSource::LastMeanInputTpsFallback
    };
    Some((capacity, source))
}

/// D-SG-12 (SRD SEL-06): where the weight `first-turn-rendezvous` gives
/// `candidate` comes from, with the production seams. For the trace.
pub(crate) fn weight_source(candidate: &RoutedClusterSnapshot) -> WeightSource {
    known_capacity(pool_declared_capacity, candidate)
        .map_or(WeightSource::Default, |(_, source)| source)
}

// D-SG-12 (SRD SEL-06), D-SG-13 (SRD BKD-04, BKD-08): a missing optional capacity signal never
// decides eligibility; the pool weighs the candidates' median capacity.
/// The weight of a pool that reports no capacity: the median of the known
/// capacities among `candidates`, or `1.0` when none is known. Computed from
/// the candidate set only, never from load, so every replica agrees. For an
/// even count, the mean of the two middle values.
fn default_capacity(
    declared_capacity: fn(&RoutedClusterSnapshot) -> Option<f64>,
    candidates: &[RoutedClusterSnapshot],
) -> f64 {
    let mut known: Vec<f64> = candidates
        .iter()
        .filter_map(|candidate| known_capacity(declared_capacity, candidate))
        .map(|(capacity, _)| capacity)
        .collect();
    if known.is_empty() {
        return DEFAULT_WEIGHT_WITHOUT_KNOWN_CAPACITY;
    }
    let middle = known.len() / 2;
    let odd = known.len() % 2 == 1;
    let (lower, upper, _) = known.select_nth_unstable_by(middle, f64::total_cmp);
    let upper = *upper;
    if odd {
        return upper;
    }
    let lower = lower
        .iter()
        .copied()
        .max_by(f64::total_cmp)
        .expect("an even, non-empty set has a lower half");
    // The midpoint without overflow (two huge capacities) or underflow (two
    // subnormal ones): `upper - lower` is finite and non-negative.
    lower + (upper - lower) / 2.0
}

/// D-SG-25 (SRD MDL-03) seam: the declared ramp weight from 0.0 to 1.0 that
/// multiplies the pool's rendezvous weight. Not declared yet, so `1.0`.
fn pool_ramp_weight(_candidate: &RoutedClusterSnapshot) -> f64 {
    1.0
}

/// The per-pool signals placement derives from a snapshot or reads through a
/// seam. Production uses the functions above; tests substitute their own. The
/// region is not one of them: tests set it on the snapshots and the balancer.
#[derive(Clone, Copy)]
pub(super) struct PoolSignals {
    pub(super) admission: fn(&RoutedClusterSnapshot, u32) -> Admission,
    pub(super) drain: fn(&RoutedClusterSnapshot) -> DrainState,
    pub(super) ramp_weight: fn(&RoutedClusterSnapshot) -> f64,
    pub(super) declared_capacity: fn(&RoutedClusterSnapshot) -> Option<f64>,
}

impl Default for PoolSignals {
    fn default() -> Self {
        Self {
            admission: provisional_admission,
            drain: pool_drain_state,
            ramp_weight: pool_ramp_weight,
            declared_capacity: pool_declared_capacity,
        }
    }
}

/// D-SG-12 (SRD SEL-05, SEL-06, SEL-07, SEL-15): first-turn placement.
pub(super) struct FirstTurnRendezvousLoadBalancer {
    settings: FirstTurnRendezvousAlgorithmConfig,
    fallback: Arc<dyn LoadBalancer>,
    signals: PoolSignals,
    /// The receiving replica's region (`LoadBalancerContext`); `None` when
    /// unset, and then every pool is local.
    local_region: Option<Arc<str>>,
}

impl_display!(FirstTurnRendezvousLoadBalancer, "first-turn-rendezvous");

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Scope {
    Local,
    All,
}

/// Result of the keyed step (D-SG-12 step 2) in one scope.
enum Keyed {
    Chosen(LoadBalancerCandidateChoice),
    /// Every ranked pool is tried, hard-full or (for new conversations)
    /// draining.
    NoEligiblePool,
    /// No pool in scope has a rendezvous weight (every ramp weight is zero),
    /// or total weight is not finite.
    Unranked,
}

/// Result of one placement before the fallback algorithm runs.
enum Placement {
    Chosen(LoadBalancerCandidateChoice),
    /// No candidates at all.
    Refused,
    Delegate,
}

impl FirstTurnRendezvousLoadBalancer {
    pub(super) fn from_algorithm_config(
        config: &LoadBalancerAlgorithmConfig,
        context: &LoadBalancerContext,
    ) -> anyhow::Result<Self> {
        let settings = config
            .first_turn_rendezvous_settings()
            .cloned()
            .unwrap_or_default();
        settings.validate().map_err(anyhow::Error::msg)?;
        // The fallback uses its algorithm's defaults. Request requirements
        // and input-work admission come from this algorithm's own config,
        // which the proxy checks before choosing.
        let fallback_config = LoadBalancerAlgorithmConfig::from(settings.fallback);
        let fallback = create_load_balancer(&fallback_config, context)?;
        Ok(Self {
            settings,
            fallback,
            signals: PoolSignals::default(),
            local_region: context.local_region().cloned(),
        })
    }

    #[cfg(test)]
    pub(super) fn with_signals(mut self, signals: PoolSignals) -> Self {
        self.signals = signals;
        self
    }

    /// D-SG-12 (SRD SEL-06): rendezvous weight, the most stable capacity the
    /// pool reports (declared, else `max_input_tps`, else
    /// `last_mean_input_tps`), else `default_capacity` (the candidates'
    /// median, see `default_capacity`), times the D-SG-25 ramp weight. `None`
    /// only when the ramp weight is zero or the product is not finite.
    fn weight(&self, candidate: &RoutedClusterSnapshot, default_capacity: f64) -> Option<f64> {
        let capacity = known_capacity(self.signals.declared_capacity, candidate)
            .map_or(default_capacity, |(capacity, _)| capacity);
        let weight = capacity * (self.signals.ramp_weight)(candidate).clamp(0.0, 1.0);
        (weight > 0.0 && weight.is_finite()).then_some(weight)
    }

    /// The default capacity for this decision's candidates; only computed
    /// when some candidate reports no capacity.
    fn default_capacity(&self, candidates: &[RoutedClusterSnapshot]) -> f64 {
        let declared = self.signals.declared_capacity;
        if candidates
            .iter()
            .all(|candidate| known_capacity(declared, candidate).is_some())
        {
            // Unused: every pool has its own capacity.
            return DEFAULT_WEIGHT_WITHOUT_KNOWN_CAPACITY;
        }
        default_capacity(declared, candidates)
    }

    /// Whether a continuing turn may use `candidate`: not tried, not
    /// hard-full, not past its drain deadline (D-SG-12, D-SG-23).
    fn takes_continuing_turn(
        &self,
        request: &LoadBalancerRequest<'_>,
        candidate: &RoutedClusterSnapshot,
    ) -> bool {
        !request.excludes_cluster(&candidate.cluster_id)
            && (self.signals.admission)(candidate, request.priority) != Admission::HardFull
            && (self.signals.drain)(candidate) != DrainState::PastDeadline
    }

    /// D-SG-12 step 1, D-SG-23 (SRD SEL-05, MDL-07): whether the last-pool
    /// hint may use `candidate`. A continuing turn may use a draining pool
    /// until its deadline; any other request (a new conversation, or
    /// unknown) only a pool that is not draining.
    fn takes_hint(
        &self,
        request: &LoadBalancerRequest<'_>,
        candidate: &RoutedClusterSnapshot,
    ) -> bool {
        self.takes_continuing_turn(request, candidate)
            && (request.continuing_turn || (self.signals.drain)(candidate) == DrainState::Serving)
    }

    /// D-SG-12 (SRD SEL-07): whether `candidate` is in this replica's region.
    fn in_local_region(&self, candidate: &RoutedClusterSnapshot) -> bool {
        pool_in_local_region(candidate, self.local_region.as_deref())
    }

    fn in_scope(&self, scope: Scope, candidate: &RoutedClusterSnapshot) -> bool {
        scope == Scope::All || self.in_local_region(candidate)
    }

    fn place(
        &self,
        request: &LoadBalancerRequest<'_>,
        candidates: &[RoutedClusterSnapshot],
    ) -> Placement {
        if candidates.is_empty() {
            return Placement::Refused;
        }
        let default_capacity = request
            .conversation_key
            .map_or(DEFAULT_WEIGHT_WITHOUT_KNOWN_CAPACITY, |_| {
                self.default_capacity(candidates)
            });

        // D-SG-12 step 1, D-SG-32 (SRD SEL-05): the last-pool hint wins
        // while its pool can take the turn. It is advisory: without it only
        // cache hits change (SEL-06).
        let hint_index = request
            .last_cluster
            .and_then(LastClusterHint::last_cluster_id)
            .and_then(|id| {
                candidates
                    .iter()
                    .position(|candidate| candidate.cluster_id == id)
            });
        if let Some(index) = hint_index
            && self.takes_hint(request, &candidates[index])
        {
            let rank_depth = request
                .conversation_key
                .and_then(|key| {
                    self.rank_in_order(key, request, candidates, index, default_capacity)
                })
                .unwrap_or(1);
            return Placement::Chosen(choice(index, rank_depth, PlacementLabel::Hint));
        }

        // D-SG-12 step 3: no key, the per-model load policy chooses.
        let Some(key) = request.conversation_key else {
            return Placement::Delegate;
        };

        // D-SG-12 step 2 (SRD SEL-07): local pools first; all pools in scope
        // only when no local pool has headroom.
        // D-SG-18 (SRD RES-11): under shortage this step relaxes locality before affinity:
        // local pools first, every pool in scope only when no local pool has headroom; a walk
        // or spill then gives up the key's home pool (affinity); with no pool left, the load
        // policy waits or refuses. It only ranks the candidates it is given, so relaxing
        // locality cannot widen a routing scope once the filter of D-SG-10 narrows them.
        // Shedding low priority is not part of it.
        if let Some(local_region) = self.local_region.as_deref() {
            for candidate in candidates {
                warn_unknown_region_once(candidate, local_region);
            }
        }
        let local = self.place_by_key(key, request, candidates, Scope::Local, default_capacity);
        if matches!(&local, Keyed::Chosen(choice) if has_headroom(choice))
            || candidates
                .iter()
                .all(|candidate| self.in_local_region(candidate))
        {
            return local.into_placement();
        }
        match self.place_by_key(key, request, candidates, Scope::All, default_capacity) {
            Keyed::Chosen(choice) if has_headroom(&choice) => Placement::Chosen(choice),
            widened => match local {
                Keyed::Chosen(choice) => Placement::Chosen(choice),
                Keyed::NoEligiblePool | Keyed::Unranked => widened.into_placement(),
            },
        }
    }

    /// D-SG-12 step 2 (SRD SEL-06, SEL-15): walk the key's capacity-weighted
    /// rendezvous order within `scope`. O(N): no sort, one score vector.
    fn place_by_key(
        &self,
        key: u64,
        request: &LoadBalancerRequest<'_>,
        candidates: &[RoutedClusterSnapshot],
        scope: Scope,
        default_capacity: f64,
    ) -> Keyed {
        // Load bound inputs: total in-flight load and total weight of the
        // ranked pools in scope, tried and full pools included, since they
        // still hold their share of the work.
        let mut total_load = 0.0;
        let mut total_weight = 0.0;
        for candidate in candidates {
            if self.in_scope(scope, candidate)
                && let Some(weight) = self.weight(candidate, default_capacity)
            {
                total_load += pool_load(candidate);
                total_weight += weight;
            }
        }
        // Guard the bound arithmetic: absurd capacities can overflow the sum.
        if total_weight <= 0.0 || !total_weight.is_finite() || !total_load.is_finite() {
            return Keyed::Unranked;
        }

        let hex = conversation_key_hex(key);
        let mut scorer = scorer_for_key(request, &hex);
        let mut scores = Vec::with_capacity(candidates.len());
        let mut continuing: Option<Ranked> = None;
        let mut bounded: Option<Ranked> = None;
        // D-SG-12 (SRD SEL-05): spill to open pools first, then
        // new-full pools, never hard-full or draining ones.
        let mut spill_open = TopD::new(self.settings.top_d);
        let mut spill_new_full = TopD::new(self.settings.top_d);
        for (index, candidate) in candidates.iter().enumerate() {
            let weight = self
                .in_scope(scope, candidate)
                .then(|| self.weight(candidate, default_capacity))
                .flatten();
            let score = weight.and_then(|weight| scorer.score_with_weight(candidate, weight));
            scores.push(score);
            let (Some(weight), Some(score)) = (weight, score) else {
                continue;
            };
            let ranked = Ranked { score, index };

            // D-SG-18 (SRD OVL-05): later turns of an accepted session are ahead of new sessions
            // of the same priority at a pool with little headroom: a new-full pool still takes
            // continuing turns, while new conversations use only open pools (spill reaches
            // new-full pools only when no open pool qualifies). Priority itself plays no part
            // here.
            if request.continuing_turn {
                // D-SG-12, D-SG-23 (SRD SEL-05): a continuing turn stays on
                // the first pool that can take it; draining pools qualify
                // until their deadline.
                if self.takes_continuing_turn(request, candidate) {
                    keep_better(&mut continuing, ranked, candidates);
                }
                continue;
            }

            // D-SG-23 (SRD MDL-07): draining pools take no new conversations.
            let admission = (self.signals.admission)(candidate, request.priority);
            if request.excludes_cluster(&candidate.cluster_id)
                || admission == Admission::HardFull
                || (self.signals.drain)(candidate) != DrainState::Serving
            {
                continue;
            }
            if admission == Admission::Open {
                spill_open.offer(ranked, candidates);
            } else {
                spill_new_full.offer(ranked, candidates);
            }
            // D-SG-12 (SRD SEL-05): bounded load for new conversations.
            // D-SG-15 (SRD OVL-11): the headroom half of admission by session growth: a new
            // conversation takes a pool only while it is open and within its weighted share of
            // the load. The expected growth of the sessions already accepted there, and a
            // ramp for a pool that just joined or recovered, are not modelled (the ramp weight
            // is 1.0).
            if admission == Admission::Open
                && within_load_bound(
                    pool_load(candidate),
                    weight,
                    total_load,
                    total_weight,
                    self.settings.load_bound_factor,
                )
            {
                keep_better(&mut bounded, ranked, candidates);
            }
        }

        let chosen = if request.continuing_turn {
            continuing.map(|ranked| (ranked, None))
        } else {
            let weight =
                |candidate: &RoutedClusterSnapshot| self.weight(candidate, default_capacity);
            bounded.map(|ranked| (ranked, None)).or_else(|| {
                spill_open
                    .least_loaded(candidates, weight)
                    .or_else(|| spill_new_full.least_loaded(candidates, weight))
                    .map(|ranked| (ranked, Some(PlacementLabel::Spill)))
            })
        };
        let Some((ranked, label)) = chosen else {
            return Keyed::NoEligiblePool;
        };
        let rank_depth = rank_of(&scores, candidates, ranked);
        let label = label.unwrap_or(if rank_depth == 1 {
            PlacementLabel::Home
        } else {
            PlacementLabel::Walk
        });
        Keyed::Chosen(choice(ranked.index, rank_depth, label))
    }

    /// 1-based rank of `index` in the key's order over all candidates, or
    /// `None` when it has no rendezvous weight (a zero ramp weight). Used for
    /// the hint's rank depth.
    fn rank_in_order(
        &self,
        key: u64,
        request: &LoadBalancerRequest<'_>,
        candidates: &[RoutedClusterSnapshot],
        index: usize,
        default_capacity: f64,
    ) -> Option<usize> {
        let hex = conversation_key_hex(key);
        let mut scorer = scorer_for_key(request, &hex);
        let target = &candidates[index];
        let target_score =
            scorer.score_with_weight(target, self.weight(target, default_capacity)?)?;
        let mut rank = 1;
        for candidate in candidates {
            if let Some(score) = self
                .weight(candidate, default_capacity)
                .and_then(|weight| scorer.score_with_weight(candidate, weight))
                && compare_ranked_candidate(score, candidate, target_score, target).is_lt()
            {
                rank += 1;
            }
        }
        Some(rank)
    }
}

impl LoadBalancer for FirstTurnRendezvousLoadBalancer {
    fn choose_candidate(
        &self,
        request: &LoadBalancerRequest<'_>,
        candidates: &[RoutedClusterSnapshot],
    ) -> Option<LoadBalancerCandidateChoice> {
        match self.place(request, candidates) {
            Placement::Chosen(choice) => Some(choice),
            Placement::Refused => None,
            Placement::Delegate => self
                .fallback
                .choose_candidate(request, candidates)
                .map(label_fallback),
        }
    }

    /// Keeps the fallback algorithm's timed waits (for example
    /// `wait-and-widen`) for keyless requests.
    fn decide(
        &self,
        request: &LoadBalancerRequest<'_>,
        candidates: &[RoutedClusterSnapshot],
    ) -> LoadBalancerDecision {
        match self.place(request, candidates) {
            Placement::Chosen(choice) => LoadBalancerDecision::Selected(choice),
            Placement::Refused => LoadBalancerDecision::Unavailable,
            Placement::Delegate => match self.fallback.decide(request, candidates) {
                LoadBalancerDecision::Selected(choice) => {
                    LoadBalancerDecision::Selected(label_fallback(choice))
                }
                other => other,
            },
        }
    }
}

impl fmt::Debug for FirstTurnRendezvousLoadBalancer {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("FirstTurnRendezvousLoadBalancer")
            .field("settings", &self.settings)
            .field("fallback", &self.fallback.to_string())
            .field("local_region", &self.local_region)
            .finish()
    }
}

impl Keyed {
    fn into_placement(self) -> Placement {
        match self {
            Self::Chosen(choice) => Placement::Chosen(choice),
            // D-SG-12 step 3, D-SG-16 (SRD OVL-01): with no eligible or ranked
            // pool the load policy decides, with its own wait and refusal
            // semantics, instead of refusing here.
            Self::NoEligiblePool | Self::Unranked => Placement::Delegate,
        }
    }
}

/// A keyed choice has headroom when it did not spill: the region-widening
/// rule (SRD SEL-07) widens only when the local region has none.
fn has_headroom(choice: &LoadBalancerCandidateChoice) -> bool {
    matches!(
        choice.placement,
        Some(PlacementLabel::Home | PlacementLabel::Walk)
    )
}

fn choice(
    candidate_index: usize,
    rank_depth: usize,
    label: PlacementLabel,
) -> LoadBalancerCandidateChoice {
    LoadBalancerCandidateChoice {
        candidate_index,
        rank_depth,
        selected_after_kv_free_tokens_skip: false,
        placement: Some(label),
    }
}

fn label_fallback(mut choice: LoadBalancerCandidateChoice) -> LoadBalancerCandidateChoice {
    choice.placement = Some(PlacementLabel::Fallback);
    choice
}

/// In-flight requests on the pool, including this replica's pending
/// reservations (D-SG-07 sums replica shares into `num_running_queries`).
fn pool_load(candidate: &RoutedClusterSnapshot) -> f64 {
    candidate.stats.num_running_queries as f64
}

/// Consistent hashing with bounded loads (Mirrokni, Thorup, Zadimoghaddam):
/// a pool may take one more request while `load + 1` stays within
/// `ceil(factor * (total_load + 1) * weight / total_weight)`, its
/// capacity-weighted share of all work including this request. The ceiling
/// lets an idle fleet place one request on any pool.
fn within_load_bound(
    load: f64,
    weight: f64,
    total_load: f64,
    total_weight: f64,
    factor: f64,
) -> bool {
    // Divide first: `weight / total_weight` is in (0, 1], so the product
    // stays finite for any finite factor and load. A non-finite bound (only
    // from non-finite inputs) never admits.
    let allowed = (factor * (total_load + 1.0) * (weight / total_weight)).ceil();
    allowed.is_finite() && load + 1.0 <= allowed
}

/// The conversation key as 16 lowercase hex digits, without allocating. The
/// scorer hashes these bytes in Pulsar's `cache_affinity_key` slot, so a
/// `pulsar` request whose cache-affinity key is this hex ranks pools the same
/// way.
fn conversation_key_hex(key: u64) -> [u8; 16] {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut hex = [0; 16];
    for (position, digit) in hex.iter_mut().enumerate() {
        let shift = 60 - 4 * position;
        *digit = DIGITS[((key >> shift) & 0xf) as usize];
    }
    hex
}

fn scorer_for_key(request: &LoadBalancerRequest<'_>, hex: &[u8; 16]) -> PulsarScorer {
    let hex = std::str::from_utf8(hex).expect("hex digits are ASCII");
    PulsarScorer::for_affinity_key(None, request.routing_target, Some(hex), MEASURED_CAPACITY)
}

#[derive(Clone, Copy, Debug)]
struct Ranked {
    score: f64,
    index: usize,
}

/// True when `a` comes before `b` in the rendezvous order.
fn ranks_before(a: Ranked, b: Ranked, candidates: &[RoutedClusterSnapshot]) -> bool {
    compare_ranked_candidate(a.score, &candidates[a.index], b.score, &candidates[b.index]).is_lt()
}

fn keep_better(best: &mut Option<Ranked>, ranked: Ranked, candidates: &[RoutedClusterSnapshot]) {
    if best.is_none_or(|current| ranks_before(ranked, current, candidates)) {
        *best = Some(ranked);
    }
}

/// 1-based position of `chosen` among the scored candidates.
fn rank_of(scores: &[Option<f64>], candidates: &[RoutedClusterSnapshot], chosen: Ranked) -> usize {
    1 + scores
        .iter()
        .enumerate()
        .filter(|(index, score)| {
            score.is_some_and(|score| {
                ranks_before(
                    Ranked {
                        score,
                        index: *index,
                    },
                    chosen,
                    candidates,
                )
            })
        })
        .count()
}

/// The first `d` eligible pools of the rendezvous order, kept in a fixed
/// array so a decision does not allocate per candidate.
struct TopD {
    entries: [Option<Ranked>; MAX_FIRST_TURN_TOP_D],
    len: usize,
    d: usize,
}

impl TopD {
    fn new(d: usize) -> Self {
        Self {
            entries: [None; MAX_FIRST_TURN_TOP_D],
            len: 0,
            d: d.clamp(1, MAX_FIRST_TURN_TOP_D),
        }
    }

    fn offer(&mut self, ranked: Ranked, candidates: &[RoutedClusterSnapshot]) {
        if self.len < self.d {
            self.entries[self.len] = Some(ranked);
            self.len += 1;
            return;
        }
        // Replace the last-ranked entry when the new one ranks before it.
        let mut worst = 0;
        for slot in 1..self.len {
            if ranks_before(self.at(worst), self.at(slot), candidates) {
                worst = slot;
            }
        }
        if ranks_before(ranked, self.at(worst), candidates) {
            self.entries[worst] = Some(ranked);
        }
    }

    fn at(&self, slot: usize) -> Ranked {
        self.entries[slot].expect("slots below len are filled")
    }

    /// The entry with the lowest load per unit weight; ties go to the
    /// earlier rank, so the choice is the same on every replica that sees the
    /// same loads.
    fn least_loaded(
        &self,
        candidates: &[RoutedClusterSnapshot],
        weight: impl Fn(&RoutedClusterSnapshot) -> Option<f64>,
    ) -> Option<Ranked> {
        let mut best: Option<(f64, Ranked)> = None;
        for slot in 0..self.len {
            let ranked = self.at(slot);
            let candidate = &candidates[ranked.index];
            let Some(weight) = weight(candidate) else {
                continue;
            };
            let relative_load = pool_load(candidate) / weight;
            let better = match best {
                None => true,
                Some((best_load, best_ranked)) => match relative_load.total_cmp(&best_load) {
                    Ordering::Less => true,
                    Ordering::Equal => ranks_before(ranked, best_ranked, candidates),
                    Ordering::Greater => false,
                },
            };
            if better {
                best = Some((relative_load, ranked));
            }
        }
        best.map(|(_, ranked)| ranked)
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;
    use std::time::{Duration, Instant};

    use rand::rngs::StdRng;
    use rand::seq::SliceRandom;
    use rand::{Rng, SeedableRng};
    use stargate_proto::pb::{InferenceServerStatus, ModelStats};

    use super::*;
    use crate::load_balancer::expression::RoutingExpression;
    use crate::load_balancer::pulsar::pulsar_ranked_indices;
    use crate::load_balancer::{
        LoadBalancerAlgorithm, LoadBalancerAlgorithmSettings, LoadBalancerConfig,
        LoadBalancerRouter,
    };
    use crate::routing_state::RoutingTargetKey;

    const CONCURRENCY: u64 = 100;

    fn pool(id: &str, capacity: f64) -> RoutedClusterSnapshot {
        RoutedClusterSnapshot {
            cluster_id: id.to_owned(),
            stats: ModelStats {
                last_mean_input_tps: capacity,
                max_input_tps: Some(capacity),
                max_engine_concurrency: CONCURRENCY,
                ..ModelStats::default()
            },
            rtt: Duration::from_millis(1),
            snapshot_updated_at: Instant::now(),
            status: InferenceServerStatus::Active,
            active_backend_count: 1,
            drain_deadline: None,
            region: None,
        }
    }

    fn pools(ids: &[&str]) -> Vec<RoutedClusterSnapshot> {
        ids.iter().map(|id| pool(id, 1000.0)).collect()
    }

    /// Pools whose IDs start with `local` are in region `a`, those starting with
    /// `remote` in region `b`; any other has no region.
    fn regional_pools(ids: &[&str]) -> Vec<RoutedClusterSnapshot> {
        let mut candidates = pools(ids);
        for candidate in &mut candidates {
            candidate.region = if candidate.cluster_id.starts_with("local") {
                Some(Arc::from("a"))
            } else if candidate.cluster_id.starts_with("remote") {
                Some(Arc::from("b"))
            } else {
                None
            };
        }
        candidates
    }

    fn set_running(candidates: &mut [RoutedClusterSnapshot], id: &str, running: u64) {
        candidates
            .iter_mut()
            .find(|candidate| candidate.cluster_id == id)
            .expect("pool exists")
            .stats
            .num_running_queries = running;
    }

    /// No free slot and a queue estimate far above the hard-full threshold.
    fn make_hard_full(candidates: &mut [RoutedClusterSnapshot], id: &str) {
        let candidate = candidates
            .iter_mut()
            .find(|candidate| candidate.cluster_id == id)
            .expect("pool exists");
        candidate.stats.num_running_queries = CONCURRENCY;
        candidate.stats.queued_input_size = (candidate.stats.last_mean_input_tps as u64) * 60; // 60 s of work
    }

    /// No free slot, short queue.
    fn make_new_full(candidates: &mut [RoutedClusterSnapshot], id: &str) {
        set_running(candidates, id, CONCURRENCY);
    }

    fn target() -> RoutingTargetKey {
        RoutingTargetKey::new(Some("rk".to_owned()), "model-a")
    }

    fn request<'a>(target: &'a RoutingTargetKey, key: Option<u64>) -> LoadBalancerRequest<'a> {
        LoadBalancerRequest {
            routing_target: target,
            cache_affinity_key: None,
            input_tokens: Some(100),
            priority: 0,
            received_at: Instant::now(),
            request_slo: None,
            excluded_cluster_ids: None,
            last_cluster: None,
            conversation_key: key,
            continuing_turn: false,
        }
    }

    fn balancer() -> FirstTurnRendezvousLoadBalancer {
        balancer_with(FirstTurnRendezvousAlgorithmConfig::default())
    }

    fn balancer_with(
        settings: FirstTurnRendezvousAlgorithmConfig,
    ) -> FirstTurnRendezvousLoadBalancer {
        balancer_on(settings, &LoadBalancerContext::default())
    }

    /// The default balancer on a replica in `region` (`--region`).
    fn balancer_in_region(region: &str) -> FirstTurnRendezvousLoadBalancer {
        balancer_on(
            FirstTurnRendezvousAlgorithmConfig::default(),
            &LoadBalancerContext::in_region(region),
        )
    }

    fn balancer_on(
        settings: FirstTurnRendezvousAlgorithmConfig,
        context: &LoadBalancerContext,
    ) -> FirstTurnRendezvousLoadBalancer {
        let mut config =
            LoadBalancerAlgorithmConfig::from(LoadBalancerAlgorithm::FirstTurnRendezvous);
        config.settings = LoadBalancerAlgorithmSettings::FirstTurnRendezvous(settings);
        FirstTurnRendezvousLoadBalancer::from_algorithm_config(&config, context)
            .expect("valid config")
    }

    #[derive(Debug, PartialEq)]
    struct Picked {
        id: String,
        label: PlacementLabel,
        rank: usize,
    }

    fn pick(
        lb: &FirstTurnRendezvousLoadBalancer,
        request: &LoadBalancerRequest<'_>,
        candidates: &[RoutedClusterSnapshot],
    ) -> Option<Picked> {
        lb.choose_candidate(request, candidates)
            .map(|choice| Picked {
                id: candidates[choice.candidate_index].cluster_id.clone(),
                label: choice
                    .placement
                    .expect("first-turn-rendezvous labels every choice"),
                rank: choice.rank_depth,
            })
    }

    /// The key's order as Pulsar computes it for a cache-affinity key equal
    /// to the key's hex: the reference for every walk below.
    fn pulsar_order(key: u64, candidates: &[RoutedClusterSnapshot]) -> Vec<String> {
        let target = target();
        let hex = conversation_key_hex(key);
        let hex = std::str::from_utf8(&hex).unwrap();
        let request = LoadBalancerRequest {
            cache_affinity_key: Some(hex),
            ..request(&target, None)
        };
        pulsar_ranked_indices(
            None,
            PulsarRendezvousWeight::MaxInputTps,
            &request,
            candidates,
        )
        .into_iter()
        .map(|index| candidates[index].cluster_id.clone())
        .collect()
    }

    fn home(
        lb: &FirstTurnRendezvousLoadBalancer,
        key: u64,
        candidates: &[RoutedClusterSnapshot],
    ) -> String {
        let target = target();
        let request = LoadBalancerRequest {
            continuing_turn: true,
            ..request(&target, Some(key))
        };
        pick(lb, &request, candidates).expect("a pool is chosen").id
    }

    /// First key whose order starts with `id`.
    fn key_homed_on(id: &str, candidates: &[RoutedClusterSnapshot]) -> u64 {
        (0..10_000u64)
            .find(|key| pulsar_order(*key, candidates)[0] == id)
            .expect("some key homes on every pool")
    }

    #[test]
    fn conversation_key_hex_is_fixed_width_lowercase() {
        assert_eq!(&conversation_key_hex(0), b"0000000000000000");
        assert_eq!(&conversation_key_hex(0xdead_beef), b"00000000deadbeef");
        assert_eq!(&conversation_key_hex(u64::MAX), b"ffffffffffffffff");
    }

    // D-SG-12 (SRD SEL-06): the order is Pulsar's capacity-weighted rendezvous
    // order, so walking it follows that ranking pool by pool.
    #[test]
    fn walks_the_pulsar_rendezvous_order() {
        let lb = balancer();
        let target = target();
        let mut candidates = pools(&["a", "b", "c", "d", "e"]);
        candidates[1] = pool("b", 3000.0);
        for key in [1, 42, 0xfeed, u64::MAX] {
            let order = pulsar_order(key, &candidates);
            let mut full = candidates.clone();
            for (depth, expected) in order.iter().enumerate() {
                let request = LoadBalancerRequest {
                    continuing_turn: true,
                    ..request(&target, Some(key))
                };
                let picked = pick(&lb, &request, &full).expect("a pool is chosen");
                assert_eq!(picked.id, *expected, "key {key} depth {depth}");
                assert_eq!(picked.rank, depth + 1);
                let label = if depth == 0 {
                    PlacementLabel::Home
                } else {
                    PlacementLabel::Walk
                };
                assert_eq!(picked.label, label);
                make_hard_full(&mut full, expected);
            }
            // D-SG-16 (SRD OVL-01): every pool hard-full does not refuse
            // here; the fallback algorithm decides with its wait semantics.
            for continuing_turn in [false, true] {
                let request = LoadBalancerRequest {
                    continuing_turn,
                    ..request(&target, Some(key))
                };
                let picked = pick(&lb, &request, &full).expect("power-of-n still queues");
                assert_eq!(picked.label, PlacementLabel::Fallback);
                assert!(matches!(
                    lb.decide(&request, &full),
                    LoadBalancerDecision::Selected(_)
                ));
            }
        }
    }

    // D-SG-12 step 1, D-SG-32 (SRD SEL-05): the hint wins over the key's home.
    #[test]
    fn hint_wins_while_its_pool_can_take_the_turn() {
        let lb = balancer();
        let target = target();
        let mut candidates = pools(&["a", "b", "c"]);
        let key = key_homed_on("a", &candidates);
        let order = pulsar_order(key, &candidates);
        let hint = LastClusterHint::new(Some(order[2].clone()));
        let hinted = LoadBalancerRequest {
            last_cluster: Some(&hint),
            ..request(&target, Some(key))
        };
        assert_eq!(
            pick(&lb, &hinted, &candidates),
            Some(Picked {
                id: order[2].clone(),
                label: PlacementLabel::Hint,
                rank: 3
            })
        );

        // New-full does not stop the hint: the session continues there.
        make_new_full(&mut candidates, &order[2]);
        assert_eq!(
            pick(&lb, &hinted, &candidates).unwrap().label,
            PlacementLabel::Hint
        );

        // Hard-full, tried or unknown hints fall through to the key.
        make_hard_full(&mut candidates, &order[2]);
        assert_eq!(pick(&lb, &hinted, &candidates).unwrap().id, "a");
        let candidates = pools(&["a", "b", "c"]);
        let tried = HashSet::from([order[2].clone()]);
        let retry = LoadBalancerRequest {
            excluded_cluster_ids: Some(&tried),
            ..hinted.clone()
        };
        assert_eq!(
            pick(&lb, &retry, &candidates).unwrap().label,
            PlacementLabel::Home
        );
        let stale = LastClusterHint::new(Some("gone".to_owned()));
        let stale_request = LoadBalancerRequest {
            last_cluster: Some(&stale),
            ..request(&target, Some(key))
        };
        assert_eq!(pick(&lb, &stale_request, &candidates).unwrap().id, "a");

        // Without a key the hint still applies, with rank depth 1.
        let keyless = LoadBalancerRequest {
            last_cluster: Some(&hint),
            ..request(&target, None)
        };
        assert_eq!(
            pick(&lb, &keyless, &candidates),
            Some(Picked {
                id: order[2].clone(),
                label: PlacementLabel::Hint,
                rank: 1
            })
        );
    }

    // D-SG-12 (SRD SEL-05): a continuing turn stays home through new-full and
    // load above the bound; only hard-full moves it.
    // D-SG-18 (SRD OVL-05): the later-turns half: a new-full pool still takes the continuing
    // turn that new conversations are kept away from (next test).
    #[test]
    fn continuing_turn_stays_home_until_hard_full() {
        let lb = balancer();
        let target = target();
        let mut candidates = pools(&["a", "b", "c"]);
        let key = key_homed_on("a", &candidates);
        let continuing = LoadBalancerRequest {
            continuing_turn: true,
            ..request(&target, Some(key))
        };
        make_new_full(&mut candidates, "a");
        assert_eq!(
            pick(&lb, &continuing, &candidates).unwrap(),
            Picked {
                id: "a".to_owned(),
                label: PlacementLabel::Home,
                rank: 1
            }
        );
        make_hard_full(&mut candidates, "a");
        let picked = pick(&lb, &continuing, &candidates).unwrap();
        assert_eq!(picked.id, pulsar_order(key, &candidates)[1]);
        assert_eq!(picked.label, PlacementLabel::Walk);
    }

    // D-SG-12 (SRD SEL-05): a new conversation needs open admission and load
    // within the bound; it walks the order otherwise.
    // D-SG-15 (SRD OVL-11): the headroom half of admission by session growth: a pool with no
    // free slot, or above its share of the load, takes no new conversation.
    // D-SG-18 (SRD OVL-05): new conversations stay off a new-full pool.
    #[test]
    fn new_conversation_walks_past_new_full_and_overloaded_pools() {
        let lb = balancer();
        let target = target();
        let candidates = pools(&["a", "b", "c", "d"]);
        let key = key_homed_on("a", &candidates);
        let order = pulsar_order(key, &candidates);
        let new = request(&target, Some(key));
        assert_eq!(
            pick(&lb, &new, &candidates).unwrap().label,
            PlacementLabel::Home
        );

        let mut new_full = candidates.clone();
        make_new_full(&mut new_full, "a");
        let picked = pick(&lb, &new, &new_full).unwrap();
        assert_eq!(
            (picked.id.as_str(), picked.label),
            (order[1].as_str(), PlacementLabel::Walk)
        );

        // Home at 40 of 60 in flight: its share bound is
        // ceil(1.25 * 61 / 4) = 20, so the request walks on.
        let mut loaded = candidates.clone();
        set_running(&mut loaded, "a", 40);
        set_running(&mut loaded, &order[1], 20);
        let picked = pick(&lb, &new, &loaded).unwrap();
        assert_eq!((picked.id.as_str(), picked.rank), (order[2].as_str(), 3));
        assert_eq!(picked.label, PlacementLabel::Walk);
    }

    // D-SG-12 (SDD Appendix D): no pool within the bound spills to the
    // least-loaded of the first top_d eligible pools.
    #[test]
    fn spills_to_the_least_loaded_of_the_top_d() {
        let lb = balancer_with(FirstTurnRendezvousAlgorithmConfig {
            load_bound_factor: 1.0,
            top_d: 2,
            ..FirstTurnRendezvousAlgorithmConfig::default()
        });
        let target = target();
        let mut candidates = pools(&["a", "b", "c", "d"]);
        let key = key_homed_on("a", &candidates);
        let order = pulsar_order(key, &candidates);
        // Every pool new-full: nothing is open, so the request spills.
        for (load, id) in [99, 98, 1, 0].into_iter().zip(&order) {
            make_new_full(&mut candidates, id);
            candidates
                .iter_mut()
                .find(|candidate| candidate.cluster_id == *id)
                .unwrap()
                .stats
                .num_running_queries = CONCURRENCY + load;
        }
        let picked = pick(&lb, &request(&target, Some(key)), &candidates).unwrap();
        // Only order[0] and order[1] are in the top 2; order[1] has less load.
        assert_eq!(
            picked,
            Picked {
                id: order[1].clone(),
                label: PlacementLabel::Spill,
                rank: 2
            }
        );
        // Hard-full pools leave the spill set, so the top 2 move down.
        make_hard_full(&mut candidates, &order[1]);
        let picked = pick(&lb, &request(&target, Some(key)), &candidates).unwrap();
        assert_eq!(picked.id, order[2]);
        assert_eq!(picked.label, PlacementLabel::Spill);
    }

    // D-SG-12 (SRD SEL-05, SLO-06): a hot key fills its home to the bound,
    // then walks the order by load. Each pool stays within its bound.
    // D-SG-15 (SRD OVL-11): new sessions fill a pool only up to its weighted share.
    #[test]
    fn hot_key_fills_home_to_the_bound_then_walks() {
        let lb = balancer();
        let target = target();
        let ids = ["a", "b", "c", "d"];
        let mut candidates = pools(&ids);
        for candidate in &mut candidates {
            candidate.stats.max_engine_concurrency = 0; // never new-full
        }
        let key = 7;
        let order = pulsar_order(key, &candidates);
        let mut first_use = Vec::new();
        for placed in 0..400u64 {
            let picked = pick(&lb, &request(&target, Some(key)), &candidates).unwrap();
            assert_ne!(picked.label, PlacementLabel::Spill, "request {placed}");
            if !first_use.contains(&picked.id) {
                first_use.push(picked.id.clone());
            }
            let candidate = candidates
                .iter_mut()
                .find(|candidate| candidate.cluster_id == picked.id)
                .unwrap();
            candidate.stats.num_running_queries += 1;
            // Bounded loads: no pool exceeds ceil(1.25 * total / 4).
            let total = placed + 1;
            let bound = (1.25 * total as f64 / 4.0).ceil() as u64;
            for candidate in &candidates {
                assert!(candidate.stats.num_running_queries <= bound.max(1));
            }
        }
        // Pools come into use in rendezvous order, and home carries the most.
        assert_eq!(first_use, order);
        let home_load = candidates
            .iter()
            .find(|candidate| candidate.cluster_id == order[0])
            .unwrap()
            .stats
            .num_running_queries;
        assert!(
            candidates
                .iter()
                .all(|candidate| candidate.stats.num_running_queries <= home_load)
        );
    }

    // D-SG-23 (SRD MDL-07, UC-3): the production drain signal reads the
    // snapshot's drain deadline, which the pool control stream fills.
    #[test]
    fn drain_state_follows_the_snapshot_drain_deadline() {
        let mut candidate = pool("p", 1000.0);
        assert_eq!(pool_drain_state(&candidate), DrainState::Serving);
        candidate.drain_deadline = Some(Instant::now() + Duration::from_secs(60));
        assert_eq!(pool_drain_state(&candidate), DrainState::Draining);
        candidate.drain_deadline = Some(Instant::now() - Duration::from_millis(1));
        assert_eq!(pool_drain_state(&candidate), DrainState::PastDeadline);
    }

    // D-SG-23 (SRD MDL-07, UC-3): draining pools take continuing turns until
    // their deadline and no new conversations.
    #[test]
    fn draining_pool_keeps_continuing_turns_until_its_deadline() {
        fn drain(candidate: &RoutedClusterSnapshot) -> DrainState {
            match candidate.cluster_id.as_str() {
                id if id.starts_with("drain") => DrainState::Draining,
                id if id.starts_with("expired") => DrainState::PastDeadline,
                _ => DrainState::Serving,
            }
        }
        let lb = balancer().with_signals(PoolSignals {
            drain,
            ..PoolSignals::default()
        });
        let target = target();
        for draining in ["drain-a", "expired-a"] {
            let candidates = pools(&[draining, "b", "c"]);
            let key = key_homed_on(draining, &candidates);
            let order = pulsar_order(key, &candidates);
            let continuing = LoadBalancerRequest {
                continuing_turn: true,
                ..request(&target, Some(key))
            };
            let new = request(&target, Some(key));
            let continuing_pick = pick(&lb, &continuing, &candidates).unwrap();
            let new_pick = pick(&lb, &new, &candidates).unwrap();
            assert_eq!(
                new_pick.id, order[1],
                "{draining}: new conversations skip it"
            );
            if draining == "drain-a" {
                assert_eq!(continuing_pick.id, draining);
                assert_eq!(continuing_pick.label, PlacementLabel::Home);
            } else {
                assert_eq!(continuing_pick.id, order[1]);
                assert_eq!(continuing_pick.label, PlacementLabel::Walk);
            }
            // The hint follows the same rule: a continuing turn may use a
            // draining pool until its deadline; a new conversation (with or
            // without a key) never uses a draining pool.
            let hint = LastClusterHint::new(Some(draining.to_owned()));
            for key in [Some(key), None] {
                let hinted_new = LoadBalancerRequest {
                    last_cluster: Some(&hint),
                    ..request(&target, key)
                };
                let picked = pick(&lb, &hinted_new, &candidates).unwrap();
                assert_ne!(
                    picked.label,
                    PlacementLabel::Hint,
                    "{draining}: new, key {key:?}"
                );
                let hinted_continuing = LoadBalancerRequest {
                    continuing_turn: true,
                    ..hinted_new.clone()
                };
                let picked = pick(&lb, &hinted_continuing, &candidates).unwrap();
                assert_eq!(
                    picked.label == PlacementLabel::Hint,
                    draining == "drain-a",
                    "{draining}: continuing, key {key:?}"
                );
            }
        }
    }

    // D-SG-04 (SRD SEL-08): retries exclude pools already tried and walk on.
    #[test]
    fn retry_skips_tried_pools() {
        let lb = balancer();
        let target = target();
        let candidates = pools(&["a", "b", "c"]);
        let key = key_homed_on("a", &candidates);
        let order = pulsar_order(key, &candidates);
        let tried = HashSet::from(["a".to_owned()]);
        for continuing_turn in [false, true] {
            let retry = LoadBalancerRequest {
                excluded_cluster_ids: Some(&tried),
                continuing_turn,
                ..request(&target, Some(key))
            };
            let picked = pick(&lb, &retry, &candidates).unwrap();
            assert_eq!(
                (picked.id.as_str(), picked.label),
                (order[1].as_str(), PlacementLabel::Walk)
            );
        }
    }

    // D-SG-12 step 3 (SRD SEL-03): no key, or no ranked pool, delegates to
    // the fallback algorithm.
    #[test]
    fn keyless_requests_use_the_fallback_algorithm() {
        let target = target();
        let candidates = pools(&["a", "b", "c"]);
        let lb = balancer_with(FirstTurnRendezvousAlgorithmConfig {
            fallback: LoadBalancerAlgorithm::RoundRobin,
            ..FirstTurnRendezvousAlgorithmConfig::default()
        });
        assert_eq!(lb.fallback.to_string(), "round-robin");
        let mut seen = HashSet::new();
        for _ in 0..3 {
            let picked = pick(&lb, &request(&target, None), &candidates).unwrap();
            assert_eq!(picked.label, PlacementLabel::Fallback);
            seen.insert(picked.id);
        }
        assert_eq!(seen.len(), 3, "round-robin visits every pool");

        // Every ramp weight zero: nothing can be ranked, the fallback chooses.
        fn no_ramp(_candidate: &RoutedClusterSnapshot) -> f64 {
            0.0
        }
        let unranked = balancer().with_signals(PoolSignals {
            ramp_weight: no_ramp,
            ..PoolSignals::default()
        });
        let picked = pick(&unranked, &request(&target, Some(5)), &pools(&["a", "b"])).unwrap();
        assert_eq!(picked.label, PlacementLabel::Fallback);
        assert_eq!(balancer().fallback.to_string(), "power-of-n");
    }

    // D-SG-12 (SRD SEL-07): local pools first; other regions only when no
    // local pool has headroom.
    // D-SG-18 (SRD RES-11): locality is relaxed (other regions used) only when the local pools
    // have no headroom.
    #[test]
    fn widens_to_other_regions_only_without_local_headroom() {
        let lb = balancer_in_region("a");
        let target = target();
        let mut candidates = regional_pools(&["local-a", "local-b", "remote-c", "remote-d"]);
        let key = key_homed_on("remote-c", &candidates);
        let local_order: Vec<_> = pulsar_order(key, &candidates)
            .into_iter()
            .filter(|id| id.starts_with("local"))
            .collect();
        let picked = pick(&lb, &request(&target, Some(key)), &candidates).unwrap();
        assert_eq!(
            (picked.id.as_str(), picked.label),
            (local_order[0].as_str(), PlacementLabel::Home)
        );

        // Both local pools hard-full: the remote home takes it.
        make_hard_full(&mut candidates, "local-a");
        make_hard_full(&mut candidates, "local-b");
        let picked = pick(&lb, &request(&target, Some(key)), &candidates).unwrap();
        assert_eq!(
            (picked.id.as_str(), picked.label),
            ("remote-c", PlacementLabel::Home)
        );
    }

    // D-SG-12 (SRD SEL-05, SEL-07; decided 2026-12-11): the hint is applied before the region
    // preference, so a continuing turn follows it to a pool in another region.
    #[test]
    fn hint_crosses_regions() {
        let lb = balancer_in_region("a");
        let target = target();
        let candidates = regional_pools(&["local-a", "local-b", "remote-c"]);
        // The key's home over all pools is remote, so the unhinted turn below
        // shows the local-first order, not just the key's home.
        let key = key_homed_on("remote-c", &candidates);
        let hint = LastClusterHint::new(Some("remote-c".to_owned()));
        let hinted = LoadBalancerRequest {
            last_cluster: Some(&hint),
            continuing_turn: true,
            ..request(&target, Some(key))
        };
        let picked = pick(&lb, &hinted, &candidates).unwrap();
        assert_eq!(
            (picked.id.as_str(), picked.label),
            ("remote-c", PlacementLabel::Hint)
        );

        // Without the hint the same turn stays local.
        let unhinted = LoadBalancerRequest {
            continuing_turn: true,
            ..request(&target, Some(key))
        };
        assert!(
            pick(&lb, &unhinted, &candidates)
                .unwrap()
                .id
                .starts_with("local")
        );
    }

    // D-SG-12 (SRD SEL-05, SEL-07; decided 2026-12-11): a hint to a pool in another region is
    // followed for every kind of request while that pool can take it, local headroom or not;
    // only when it cannot does the request fall back to the local-first order.
    #[test]
    fn a_hint_to_another_region_is_followed() {
        let lb = balancer_in_region("a");
        let target = target();
        let mut candidates = regional_pools(&["local-a", "local-b", "remote-c"]);
        let key = key_homed_on("local-a", &candidates);
        let hint = LastClusterHint::new(Some("remote-c".to_owned()));
        for (key, continuing_turn) in [(Some(key), false), (Some(key), true), (None, false)] {
            let hinted = LoadBalancerRequest {
                last_cluster: Some(&hint),
                continuing_turn,
                ..request(&target, key)
            };
            let picked = pick(&lb, &hinted, &candidates).unwrap();
            assert_eq!(
                (picked.id.as_str(), picked.label),
                ("remote-c", PlacementLabel::Hint),
                "key {key:?}, continuing {continuing_turn}"
            );
        }

        // New-full does not stop the hint of a continuing turn there either.
        make_new_full(&mut candidates, "remote-c");
        let continuing = LoadBalancerRequest {
            last_cluster: Some(&hint),
            continuing_turn: true,
            ..request(&target, Some(key))
        };
        assert_eq!(
            pick(&lb, &continuing, &candidates).unwrap().label,
            PlacementLabel::Hint
        );

        // Hard-full: the turn falls back to the key's local home.
        make_hard_full(&mut candidates, "remote-c");
        assert_eq!(
            pick(&lb, &continuing, &candidates).unwrap(),
            Picked {
                id: "local-a".to_owned(),
                label: PlacementLabel::Home,
                rank: 1
            }
        );
    }

    // D-SG-12 (SRD SEL-07): a pool of unknown region (a registration-stream cluster, or an empty
    // registry region) counts as local: it is ranked with the local pools, never only after the
    // local pools run out of headroom.
    #[test]
    fn unknown_pool_region_counts_as_local() {
        let lb = balancer_in_region("a");
        let target = target();
        let mut candidates = regional_pools(&["local-a", "unknown", "empty", "remote-c"]);
        candidates[2].region = Some(Arc::from(""));
        for id in ["unknown", "empty"] {
            let key = key_homed_on(id, &candidates);
            let picked = pick(&lb, &request(&target, Some(key)), &candidates).unwrap();
            assert_eq!(
                (picked.id.as_str(), picked.label),
                (id, PlacementLabel::Home)
            );
        }
        let key = key_homed_on("remote-c", &candidates);
        let picked = pick(&lb, &request(&target, Some(key)), &candidates).unwrap();
        assert_ne!(
            picked.id, "remote-c",
            "the remote home is used only without local headroom"
        );

        let in_local_region = |region: Option<&str>, local_region: Option<&str>| {
            let mut candidate = pool("p", 1000.0);
            candidate.region = region.map(Arc::from);
            pool_in_local_region(&candidate, local_region)
        };
        assert!(in_local_region(Some("a"), Some("a")));
        assert!(!in_local_region(Some("b"), Some("a")));
        assert!(
            !in_local_region(Some("A"), Some("a")),
            "regions are exact names"
        );
        assert!(in_local_region(None, Some("a")));
        assert!(in_local_region(Some(""), Some("a")));
        assert!(in_local_region(Some("b"), None));
        assert!(in_local_region(Some("b"), Some("")));
    }

    // D-SG-12 (SRD SEL-07): a pool without a region is reported once, and only when it has none.
    #[test]
    fn a_pool_without_a_region_is_reported_once() {
        let mut candidate = pool("unknown-region-reported-once", 1000.0);
        assert!(warn_unknown_region_once(&candidate, "a"));
        assert!(!warn_unknown_region_once(&candidate, "a"), "once per pool");
        candidate.cluster_id = "empty-region-reported-once".to_owned();
        candidate.region = Some(Arc::from(""));
        assert!(warn_unknown_region_once(&candidate, "a"));
        candidate.cluster_id = "known-region-never-reported".to_owned();
        candidate.region = Some(Arc::from("b"));
        assert!(!warn_unknown_region_once(&candidate, "a"));
        assert!(!UNKNOWN_REGION_WARNED.contains_sync("known-region-never-reported"));
        // Placement reports through the keyed step on a replica with a region only.
        let target = target();
        let candidates = vec![pool("placed-unknown-region", 1000.0)];
        pick(&balancer(), &request(&target, Some(1)), &candidates).unwrap();
        assert!(!UNKNOWN_REGION_WARNED.contains_sync("placed-unknown-region"));
        pick(
            &balancer_in_region("a"),
            &request(&target, Some(1)),
            &candidates,
        )
        .unwrap();
        assert!(UNKNOWN_REGION_WARNED.contains_sync("placed-unknown-region"));
    }

    // D-SG-12 (SRD SEL-06, SEL-07): a replica without `--region` (or with a blank one) counts
    // every pool as local, so it places every key on its home over all pools, as before
    // regions were known.
    #[test]
    fn unset_local_region_treats_every_pool_as_local() {
        let target = target();
        let candidates = regional_pools(&["local-a", "local-b", "remote-c", "remote-d"]);
        for lb in [balancer(), balancer_in_region(""), balancer_in_region("  ")] {
            assert_eq!(lb.local_region, None);
            for key in 0..64 {
                let picked = pick(&lb, &request(&target, Some(key)), &candidates).unwrap();
                assert_eq!(
                    picked,
                    Picked {
                        id: pulsar_order(key, &candidates)[0].clone(),
                        label: PlacementLabel::Home,
                        rank: 1
                    },
                    "key {key}"
                );
            }
        }
        assert_eq!(
            balancer_in_region(" a ").local_region.as_deref(),
            Some("a"),
            "the replica's region is trimmed"
        );
    }

    // D-SG-12 (SRD SEL-07): the router passes the replica's region to every first-turn balancer
    // it builds, routing expressions included.
    #[test]
    fn the_router_passes_the_replica_region_to_placement() {
        let target = target();
        let candidates = regional_pools(&["local-a", "remote-c"]);
        let key = key_homed_on("remote-c", &candidates);
        let request = request(&target, Some(key));
        let config = LoadBalancerConfig {
            default: LoadBalancerAlgorithm::FirstTurnRendezvous,
            ..LoadBalancerConfig::permissive_default()
        };
        for (context, expected) in [
            (LoadBalancerContext::default(), "remote-c"),
            (LoadBalancerContext::in_region("a"), "local-a"),
            (LoadBalancerContext::in_region("b"), "remote-c"),
        ] {
            let router = LoadBalancerRouter::from_config_with_context(&config, &context).unwrap();
            let state = crate::load_balancer::LoadBalancerTargetState::default();
            let choice = router
                .choose_candidate(&state, &request, &candidates)
                .unwrap();
            assert_eq!(candidates[choice.candidate_index].cluster_id, expected);
            let compiled = RoutingExpression::parse("first-turn-rendezvous;top_d=2")
                .and_then(|expression| expression.compile(&router, "model-a"))
                .unwrap();
            let choice = state
                .load_balancer(&compiled)
                .choose_candidate(&request, &candidates)
                .unwrap();
            assert_eq!(
                candidates[choice.candidate_index].cluster_id, expected,
                "routing expression"
            );
        }
    }

    // D-SG-25 (SRD MDL-03): the ramp weight multiplies the rendezvous weight;
    // zero removes the pool from every key's order.
    #[test]
    fn zero_ramp_weight_takes_no_keys() {
        fn ramp(candidate: &RoutedClusterSnapshot) -> f64 {
            if candidate.cluster_id == "new" {
                0.0
            } else {
                1.0
            }
        }
        let lb = balancer().with_signals(PoolSignals {
            ramp_weight: ramp,
            ..PoolSignals::default()
        });
        let candidates = pools(&["a", "b", "new"]);
        for key in 0..500 {
            assert_ne!(home(&lb, key, &candidates), "new");
        }
    }

    // D-SG-12 (SRD SEL-06): weight is capacity, so homes split by capacity.
    #[test]
    fn homes_split_in_proportion_to_capacity() {
        let lb = balancer();
        let candidates = vec![pool("small", 1000.0), pool("large", 3000.0)];
        let keys = 4000;
        let small = (0..keys)
            .filter(|key| home(&lb, *key, &candidates) == "small")
            .count();
        let share = small as f64 / keys as f64;
        assert!((0.2..0.3).contains(&share), "small share {share}");
    }

    // D-SG-12 (SRD SEL-06): same key and pool set give the same placement in
    // any candidate order (every replica agrees), and adding or removing a
    // pool moves only that pool's keys.
    #[test]
    fn placement_is_deterministic_and_minimally_disruptive() {
        let lb = balancer();
        let mut rng = StdRng::seed_from_u64(0x5eed);
        for fleet in 0..20 {
            let size = rng.random_range(2..24);
            let mut candidates: Vec<_> = (0..size)
                .map(|index| {
                    pool(
                        &format!("pool-{fleet}-{index}"),
                        rng.random_range(100.0..5000.0),
                    )
                })
                .collect();
            let keys: Vec<u64> = (0..300).map(|_| rng.random()).collect();
            let homes: Vec<_> = keys
                .iter()
                .map(|key| home(&lb, *key, &candidates))
                .collect();

            let mut shuffled = candidates.clone();
            shuffled.shuffle(&mut rng);
            for (key, expected) in keys.iter().zip(&homes) {
                assert_eq!(
                    &home(&lb, *key, &shuffled),
                    expected,
                    "fleet {fleet}: order-independent"
                );
            }

            let removed = candidates
                .remove(rng.random_range(0..candidates.len()))
                .cluster_id;
            for (key, before) in keys.iter().zip(&homes) {
                let after = home(&lb, *key, &candidates);
                if *before != removed {
                    assert_eq!(
                        &after, before,
                        "fleet {fleet}: removing {removed} moved key {key}"
                    );
                }
            }

            candidates.push(pool(&format!("pool-{fleet}-added"), 2000.0));
            for (key, before) in keys.iter().zip(&homes) {
                let after = home(&lb, *key, &candidates);
                if *before != removed {
                    assert!(
                        &after == before || after.ends_with("-added"),
                        "fleet {fleet}: adding a pool moved key {key} from {before} to {after}"
                    );
                }
            }
        }
    }

    // D-PERF-01 (SRD PER-03): a decision over 100 pools stays well under 1 ms.
    #[test]
    fn decision_over_100_pools_is_well_under_a_millisecond() {
        let lb = balancer();
        let target = target();
        let mut rng = StdRng::seed_from_u64(7);
        let candidates: Vec<_> = (0..100)
            .map(|index| {
                let mut candidate = pool(&format!("pool-{index}"), rng.random_range(500.0..4000.0));
                candidate.stats.num_running_queries = rng.random_range(0..CONCURRENCY + 20);
                candidate
            })
            .collect();
        let hint = LastClusterHint::new(Some("not-a-candidate".to_owned()));
        let decisions = 2000;
        let started = Instant::now();
        for decision in 0..decisions {
            let request = LoadBalancerRequest {
                last_cluster: Some(&hint),
                continuing_turn: decision % 2 == 0,
                ..request(&target, Some(rng.random()))
            };
            assert!(lb.choose_candidate(&request, &candidates).is_some());
        }
        let per_decision = started.elapsed() / decisions;
        // Generous for unoptimized test builds (about 56 us measured); a
        // release build measured about 3 us.
        assert!(
            per_decision < Duration::from_micros(500),
            "{per_decision:?} per decision"
        );
    }

    // D-SG-12 (SRD SEL-05): spill prefers open pools over new-full ones
    // (review F-placement-r1, finding 1).
    #[test]
    fn spill_prefers_an_open_pool_over_saturated_ones() {
        let lb = balancer();
        let target = target();
        let candidates = pools(&["a", "b", "c", "d"]);
        let key = 11;
        let order = pulsar_order(key, &candidates);
        // order[0..3]: 100 of 100 slots busy, short queue (new-full).
        // order[3]: 141 of 1000 busy (open) but over the bound:
        // T = 441, bound = ceil(1.25 * 442 / 4) = 139.
        let mut candidates = candidates;
        for id in &order[..3] {
            make_new_full(&mut candidates, id);
        }
        let open = candidates
            .iter_mut()
            .find(|candidate| candidate.cluster_id == order[3])
            .unwrap();
        open.stats.max_engine_concurrency = 1000;
        open.stats.num_running_queries = 141;
        assert_eq!(
            pick(&lb, &request(&target, Some(key)), &candidates).unwrap(),
            Picked {
                id: order[3].clone(),
                label: PlacementLabel::Spill,
                rank: 4
            }
        );
    }

    // D-SG-12 (SRD SEL-07): widening also happens when local pools could
    // only take a spill.
    #[test]
    fn widens_when_the_local_region_only_spills() {
        let lb = balancer_in_region("a");
        let target = target();
        let mut candidates = regional_pools(&["local-a", "local-b", "remote-c"]);
        make_new_full(&mut candidates, "local-a");
        make_new_full(&mut candidates, "local-b");
        let picked = pick(&lb, &request(&target, Some(3)), &candidates).unwrap();
        assert_eq!(picked.id, "remote-c");
        assert_ne!(picked.label, PlacementLabel::Spill);
    }

    // D-SG-12 (SRD SEL-05): the bound arithmetic never yields NaN or
    // infinity, and absurd capacities fall back instead of spilling silently.
    #[test]
    fn load_bound_arithmetic_stays_finite() {
        assert!(within_load_bound(0.0, 1.0, 0.0, 3.0, 1.25));
        assert!(within_load_bound(0.0, f64::MAX, 0.0, f64::MAX, 1.25));
        assert!(!within_load_bound(0.0, 1.0, 0.0, f64::INFINITY, 1.25));
        assert!(!within_load_bound(0.0, 1.0, f64::NAN, 1.0, 1.25));
        // A huge finite factor gives an infinite bound, which never admits;
        // validation caps the factor at MAX_FIRST_TURN_LOAD_BOUND_FACTOR, so
        // this is only a guard.
        assert!(!within_load_bound(0.0, 1.0, 1.0, 1.0, f64::MAX));

        let target = target();
        let huge = vec![pool("a", 1e308), pool("b", 1e308)];
        let picked = pick(&balancer(), &request(&target, Some(9)), &huge).unwrap();
        assert_eq!(picked.label, PlacementLabel::Fallback);
    }

    /// A pool that reports no input rate (no declared capacity, no
    /// `max_input_tps`, no `last_mean_input_tps`), as the Dynamo frontend.
    fn no_rate(id: &str) -> RoutedClusterSnapshot {
        let mut candidate = pool(id, 1000.0);
        candidate.stats.last_mean_input_tps = 0.0;
        candidate.stats.max_input_tps = None;
        candidate
    }

    fn home_shares(
        lb: &FirstTurnRendezvousLoadBalancer,
        candidates: &[RoutedClusterSnapshot],
        keys: u64,
    ) -> std::collections::BTreeMap<String, f64> {
        let mut shares = std::collections::BTreeMap::new();
        for key in 0..keys {
            *shares.entry(home(lb, key, candidates)).or_insert(0.0) += 1.0 / keys as f64;
        }
        shares
    }

    // D-SG-12 (SRD SEL-06), D-SG-13 (SRD BKD-04, BKD-08): the default weight is the median of the
    // known capacities, else 1.0; declared capacities count as known.
    #[test]
    fn default_capacity_is_the_median_of_the_known_capacities() {
        let declared = pool_declared_capacity;
        assert_eq!(default_capacity(declared, &[]), 1.0);
        assert_eq!(default_capacity(declared, &[no_rate("a")]), 1.0);
        assert_eq!(
            default_capacity(declared, &[pool("a", 1000.0), no_rate("b")]),
            1000.0
        );
        assert_eq!(
            default_capacity(
                declared,
                &[pool("a", 3000.0), no_rate("b"), pool("c", 1000.0)]
            ),
            2000.0
        );
        assert_eq!(
            default_capacity(
                declared,
                &[
                    pool("a", 7000.0),
                    pool("b", 1000.0),
                    pool("c", 2000.0),
                    no_rate("d")
                ]
            ),
            2000.0
        );
        assert_eq!(
            default_capacity(declared, &[pool("a", f64::MAX), pool("b", f64::MAX)]),
            f64::MAX,
            "no overflow"
        );
        let tiny = f64::from_bits(1);
        assert_eq!(
            default_capacity(declared, &[pool("a", tiny), pool("b", tiny), no_rate("c")]),
            tiny,
            "no underflow to a zero weight"
        );
        fn declared_big(candidate: &RoutedClusterSnapshot) -> Option<f64> {
            (candidate.cluster_id == "b").then_some(5000.0)
        }
        assert_eq!(
            default_capacity(
                declared_big,
                &[pool("a", 1000.0), no_rate("b"), no_rate("c")]
            ),
            3000.0
        );
    }

    // D-SG-12 (SRD SEL-06), D-SG-13 (SRD BKD-04, BKD-08): a pool that reports no rate is not
    // skipped: it weighs the median of the others and is placed exactly like a pool of that
    // capacity, for continuing turns and, through the bounded-load arithmetic, for new
    // conversations; keys spread over every pool in proportion.
    #[test]
    fn a_pool_without_a_rate_is_placed_with_the_median_weight() {
        let lb = balancer();
        let target = target();
        let defaulted = vec![pool("a", 1000.0), pool("b", 3000.0), no_rate("c")];
        let as_median = vec![pool("a", 1000.0), pool("b", 3000.0), pool("c", 2000.0)];
        for key in 0..2000 {
            assert_eq!(
                home(&lb, key, &defaulted),
                home(&lb, key, &as_median),
                "key {key}"
            );
        }
        let shares = home_shares(&lb, &defaulted, 6000);
        let expected = [("a", 1.0 / 6.0), ("b", 0.5), ("c", 1.0 / 3.0)];
        for (id, share) in expected {
            let got = shares.get(id).copied().unwrap_or(0.0);
            assert!(
                (got - share).abs() < 0.03,
                "{id}: {got} for {share}: {shares:?}"
            );
        }

        // New conversations under load: the default weight enters the load bound like any
        // other, so every placement matches the one with the median capacity.
        let mut rng = StdRng::seed_from_u64(0xdefa);
        for _ in 0..50 {
            let mut loaded = defaulted.clone();
            let mut reference = as_median.clone();
            for id in ["a", "b", "c"] {
                let running = rng.random_range(0..CONCURRENCY + 5);
                set_running(&mut loaded, id, running);
                set_running(&mut reference, id, running);
            }
            for key in 0..40 {
                assert_eq!(
                    pick(&lb, &request(&target, Some(key)), &loaded),
                    pick(&lb, &request(&target, Some(key)), &reference),
                    "key {key}"
                );
            }
        }
    }

    // D-SG-12 (SRD SEL-06), D-SG-13 (SRD BKD-04, BKD-08): with no pool reporting a rate,
    // placement still ranks (no fallback), the same in any candidate order, and evenly.
    #[test]
    fn pools_without_any_rate_are_placed_deterministically_and_evenly() {
        let lb = balancer();
        let target = target();
        let ids = ["a", "b", "c", "d"];
        let unrated: Vec<_> = ids.iter().map(|id| no_rate(id)).collect();
        let picked = pick(&lb, &request(&target, Some(1)), &unrated).unwrap();
        assert_ne!(picked.label, PlacementLabel::Fallback);
        let mut shuffled = unrated.clone();
        shuffled.reverse();
        let equal = pools(&ids);
        for key in 0..2000 {
            let home_unrated = home(&lb, key, &unrated);
            assert_eq!(home_unrated, home(&lb, key, &shuffled), "key {key}");
            assert_eq!(home_unrated, home(&lb, key, &equal), "key {key}");
        }
        let shares = home_shares(&lb, &unrated, 8000);
        assert_eq!(shares.len(), 4, "{shares:?}");
        for (id, share) in &shares {
            assert!((share - 0.25).abs() < 0.03, "{id}: {share}");
        }
    }

    // D-SG-12 (SRD SEL-06), D-SG-13 (SRD BKD-04, BKD-08): when the one defaulted pool starts
    // reporting a rate, only its weight changes, so only keys to or from it move, about as many
    // as its share changed.
    #[test]
    fn a_rate_appearing_moves_only_that_pools_keys() {
        let lb = balancer();
        let before = vec![
            pool("a", 1000.0),
            pool("b", 2000.0),
            pool("c", 3000.0),
            no_rate("d"),
        ];
        let mut after = before.clone();
        after[3] = pool("d", 4000.0);
        let keys = 8000;
        let mut moved = 0;
        for key in 0..keys {
            let (was, is) = (home(&lb, key, &before), home(&lb, key, &after));
            if was != is {
                // d's weight rose from the median (2000) to 4000: keys only move to it.
                assert_eq!(is, "d", "key {key} moved from {was} to {is}");
                moved += 1;
            }
        }
        // d's share goes from 2000 / 8000 to 4000 / 10000: 15 percent of the keys move.
        let fraction = moved as f64 / keys as f64;
        assert!((0.12..0.18).contains(&fraction), "{fraction}");
    }

    // D-SG-12 (SRD SEL-06): with a defaulted pool, removing a rated pool also moves keys that
    // were never its own, between the defaulted pool and the rest, in proportion to the median's
    // shift: here the defaulted pool's weight drops from 3000 to 2000, and about 6 percent of the
    // other keys move, all away from it, none between two rated pools.
    #[test]
    fn removing_a_rated_pool_shifts_a_defaulted_pools_keys_by_the_median() {
        let lb = balancer();
        let all = vec![
            pool("a", 1000.0),
            pool("b", 3000.0),
            no_rate("c"),
            pool("d", 5000.0),
        ];
        let without_d: Vec<_> = all
            .iter()
            .filter(|candidate| candidate.cluster_id != "d")
            .cloned()
            .collect();
        let (mut others, mut moved) = (0, 0);
        for key in 0..8000 {
            let before = home(&lb, key, &all);
            if before == "d" {
                continue;
            }
            others += 1;
            let after = home(&lb, key, &without_d);
            if after != before {
                // c's weight fell from 3000 to 2000: keys only move away from it.
                assert_eq!(before, "c", "key {key} moved from {before} to {after}");
                moved += 1;
            }
        }
        // About 6 percent (measured): c's weight fell by a third, and the keys it loses are
        // those it held by a narrow margin.
        let fraction = moved as f64 / others as f64;
        assert!((0.04..0.09).contains(&fraction), "{fraction}");
    }

    // D-SG-12 (SRD SEL-06): a declared capacity outranks measured throughput.
    #[test]
    fn declared_capacity_is_the_preferred_weight() {
        fn declared(candidate: &RoutedClusterSnapshot) -> Option<f64> {
            (candidate.cluster_id == "big").then_some(1e9)
        }
        let lb = balancer().with_signals(PoolSignals {
            declared_capacity: declared,
            ..PoolSignals::default()
        });
        let candidates = pools(&["big", "b", "c"]);
        let homed_big = (0..200)
            .filter(|key| home(&lb, *key, &candidates) == "big")
            .count();
        assert!(homed_big > 190, "{homed_big} of 200 keys");
    }

    #[test]
    fn provisional_admission_follows_the_documented_rule() {
        let mut candidate = pool("a", 1000.0);
        assert_eq!(provisional_admission(&candidate, 0), Admission::Open);
        candidate.stats.num_running_queries = CONCURRENCY;
        assert_eq!(provisional_admission(&candidate, 0), Admission::NewFull);
        // 10 s of queued work is not above the threshold; 10.001 s is.
        candidate.stats.queued_input_size = 10_000;
        assert_eq!(provisional_admission(&candidate, 0), Admission::NewFull);
        candidate.stats.queued_input_size = 10_001;
        assert_eq!(provisional_admission(&candidate, 0), Admission::HardFull);
        // A published per-priority estimate wins over the aggregate.
        candidate
            .stats
            .queue_time_estimate_ms_by_priority
            .insert(0, 500);
        assert_eq!(provisional_admission(&candidate, 0), Admission::NewFull);
        // An unreported maximum never counts as full.
        candidate.stats.max_engine_concurrency = 0;
        assert_eq!(provisional_admission(&candidate, 0), Admission::Open);
    }

    #[test]
    fn config_parses_defaults_and_rejects_invalid_values() {
        let parsed: LoadBalancerAlgorithmConfig =
            serde_json::from_value(serde_json::json!({"algorithm": "first-turn-rendezvous"}))
                .unwrap();
        assert_eq!(
            parsed.first_turn_rendezvous_settings(),
            Some(&FirstTurnRendezvousAlgorithmConfig::default())
        );
        let parsed: LoadBalancerAlgorithmConfig = serde_json::from_value(serde_json::json!({
            "algorithm": "first-turn-rendezvous",
            "load_bound_factor": 1.5,
            "top_d": 2,
            "fallback": "pulsar",
        }))
        .unwrap();
        assert_eq!(
            parsed.first_turn_rendezvous_settings(),
            Some(&FirstTurnRendezvousAlgorithmConfig {
                load_bound_factor: 1.5,
                top_d: 2,
                fallback: LoadBalancerAlgorithm::Pulsar,
            })
        );
        // The weight source is fixed to the stable maximum (SRD SEL-06).
        assert_eq!(
            parsed.rendezvous_weight,
            PulsarRendezvousWeight::MaxInputTps
        );
        for invalid in [
            serde_json::json!({"load_bound_factor": 0.9}),
            serde_json::json!({"load_bound_factor": 1e308}),
            serde_json::json!({"top_d": 0}),
            serde_json::json!({"top_d": MAX_FIRST_TURN_TOP_D + 1}),
            serde_json::json!({"fallback": "first-turn-rendezvous"}),
            serde_json::json!({"seed": "x"}),
            serde_json::json!({"sample_count": 2}),
            serde_json::json!({"rendezvous_weight": "last-mean-input-tps"}),
        ] {
            let mut value = invalid.clone();
            value["algorithm"] = "first-turn-rendezvous".into();
            assert!(
                serde_json::from_value::<LoadBalancerAlgorithmConfig>(value).is_err(),
                "{invalid}"
            );
        }
    }

    #[test]
    fn routing_expression_overrides_first_turn_parameters() {
        let router =
            LoadBalancerRouter::from_config(&LoadBalancerConfig::permissive_default()).unwrap();
        let compiled = RoutingExpression::parse(
            "first-turn-rendezvous;load_bound_factor=1.5;top_d=2;fallback=wait-and-widen",
        )
        .and_then(|expression| expression.compile(&router, "model"))
        .unwrap();
        assert_eq!(
            compiled.config().first_turn_rendezvous_settings(),
            Some(&FirstTurnRendezvousAlgorithmConfig {
                load_bound_factor: 1.5,
                top_d: 2,
                fallback: LoadBalancerAlgorithm::WaitAndWiden,
            })
        );
        for invalid in [
            "first-turn-rendezvous;load_bound_factor=0.5",
            "first-turn-rendezvous;load_bound_factor=101",
            "first-turn-rendezvous;top_d=0",
            "first-turn-rendezvous;top_d=17",
            "first-turn-rendezvous;fallback=first-turn-rendezvous",
            "first-turn-rendezvous;fallback=nope",
        ] {
            let error = RoutingExpression::parse(invalid)
                .and_then(|expression| expression.compile(&router, "model"))
                .expect_err(invalid);
            assert!(
                matches!(error.class, "invalid_value" | "inert_value"),
                "{invalid}: {error}"
            );
        }
        let error = RoutingExpression::parse("pulsar;top_d=2")
            .and_then(|expression| expression.compile(&router, "model"))
            .expect_err("top_d is first-turn-rendezvous only");
        assert_eq!(error.class, "not_applicable");
    }
}
