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

//! Connection coverage, the Stargate side (SDD 3.7, D-DSC-05; SRD DSC-05, OBS-11).
//!
//! Each control stream reports the Stargate replicas its pool relay replica is connected to
//! (`poolHello.connectedStargates`, kept per member in the pool view; from wire protocol 4 only
//! relay replicas hold control streams, D-PRL-09). For every pool with a control-stream member on
//! this replica, the replicas the pool reaches are the union of its members' reports, plus this
//! replica (the pool holds a control stream here). A replica in
//! this replica's environment list (WatchStargates v2, D-DSC-01), not draining, that the pool
//! has not reached is missing; once it has been missing longer than the coverage grace
//! (`--pool-coverage-grace-ms`, SDD Proposed 30 s) it is reported:
//!
//! - as the gauge `pool_coverage_missing_stargates{pool_id}` (pool IDs are bounded by the
//!   issuer registry, like the other per-pool gauges; replica IDs are never labels);
//! - in `/debug/state` under `replica_discovery.coverage`, with each missing replica and how
//!   long it has been missing.
//!
//! A missing replica recovers as soon as a member reports it, it leaves the list, or it
//! starts draining; a pool that leaves the view (or has no member left) is dropped from
//! the report.
//!
//! A member's report holds at most pool-link's `MAX_CONNECTED_STARGATES` (256) IDs. A report
//! at that limit may have been cut short, so its pool is listed as `truncated` with no gap
//! (its gauge is 0) instead of reporting every unreported replica as missing.
//!
//! Design note (D-DSC-05): coverage is per pool, as the SDD words it ("a listed replica the
//! pool has not reached"), so one relay replica that cannot reach a Stargate replica is not
//! reported while another replica of the same pool reaches it. A replica a pool cannot reach
//! at all never learns of the pool (SDD Appendix B, Q-03); the replicas the pool does reach
//! report it.
//!
//! Design note (D-DSC-05): the grace counts from when this replica first saw the gap: a
//! replica newly listed, a pool newly joined, or a report that dropped a replica. A
//! connectedStargates report changes only with a new `poolHello`, so a pool relay must send
//! one when its set of connections changes (docs/pool-control-stream.md, step 6).
//!
//! # Announcement and tunnels
//!
//! The same evaluation compares, per pool, its announcement here (relay members in the pool
//! view) with its proxies' open serving tunnels here (`routing_state::PoolTunnels`; a relay's
//! connection is not one). Once one
//! side has been present without the other for longer than the split grace
//! ([`pool_split_grace`]: the coverage grace plus the pool lease, 60 s by default), the pool is
//! reported (SDD D-DSC-05: "an announcement with no tunnels and tunnels with no announcement"):
//!
//! - `announcement_without_tunnels`: members, but no serving tunnel, so no request can reach the
//!   pool from this replica (for example the relay reaches it and the proxies do not);
//! - `tunnels_without_announcement`: serving tunnels, but no member: the pool was never
//!   announced here (the proxies reach this replica and the relay does not, or its hello is
//!   refused), so its tunnels are accepted and not routed; or the relay is away while the
//!   tunnels hold the pool, which then serves with aging values (D-PRL-09).
//!
//! Each is the gauge `pool_coverage_split{pool_id, kind}` (1 while reported, removed when it
//! clears), a `warn` log when it is first reported and an `info` log when it clears, and
//! `/debug/state` `replica_discovery.coverage.splits` (also while still within the grace).
//!
//! Design note (D-DSC-05): the SDD sets no bound for these reports. The split grace adds one
//! pool lease to the coverage grace because a split may legitimately last a lease: after a
//! withdrawal, or once a pool's members are gone, a relay session that is not a member keeps its
//! connection open for up to one lease before it closes, and a relay replica that restarts is
//! away for a moment. With the grace alone (30 s, the same as the default lease) every
//! withdrawal would raise a report.
//!
//! Design note (D-DSC-05): from wire protocol 4 the proxies' tunnels and the relay's control
//! connections are separate, so these reports are the main split signal: a withdrawn pool's
//! proxies keep their tunnels open (unrouted) until their own declaration handling stops them,
//! and a relay outage leaves tunnels without a member; either lasting past the split grace is
//! reported.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::Arc;
use std::time::{Duration, Instant};

use parking_lot::Mutex;
use serde::Serialize;
use tokio::sync::watch;
use tokio_util::sync::CancellationToken;
use tracing::{info, warn};

use super::replica_list::ReplicaList;
use crate::metrics::StargateMetrics;
use crate::routing_state::{CoverageReportInput, StargateState};

/// Default `--pool-coverage-grace-ms`: SDD D-DSC-05, Proposed 30 s.
pub const DEFAULT_POOL_COVERAGE_GRACE: Duration = Duration::from_secs(30);

// D-DSC-05 (SRD DSC-05, OBS-11): a split may legitimately last one lease.
/// How long a pool's announcement and serving tunnels may disagree before that is reported:
/// the coverage grace plus the pool lease (`--pool-lease-ms`), so a session that outlives its
/// membership by up to a lease (after a withdrawal) is never reported.
pub fn pool_split_grace(coverage_grace: Duration, lease: Duration) -> Duration {
    coverage_grace.saturating_add(lease)
}
/// How often coverage is evaluated.
pub(crate) const COVERAGE_INTERVAL: Duration = Duration::from_secs(1);

/// One listed replica a pool has not reached for longer than the grace.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub(crate) struct MissingReplica {
    pub(crate) stargate_id: String,
    /// How long the pool has been missing it, milliseconds.
    pub(crate) missing_for_ms: u64,
}

/// One pool's coverage on this replica.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub(crate) struct PoolCoverage {
    pub(crate) pool_id: String,
    /// Listed replicas the pool should reach (not draining).
    pub(crate) listed: usize,
    /// Of those, the ones it reaches.
    pub(crate) reached: usize,
    /// Missing, but still within the grace.
    pub(crate) pending: usize,
    /// Missing for longer than the grace, by replica ID.
    pub(crate) missing: Vec<MissingReplica>,
    /// A member's report held the wire's limit of IDs (pool-link `MAX_CONNECTED_STARGATES`)
    /// and may have been cut short, so the pool's coverage is unknown: nothing is reported
    /// missing.
    pub(crate) truncated: bool,
}

/// How a pool's announcement and its serving tunnels disagree on this replica (D-DSC-05).
#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum SplitKind {
    /// Members (an accepted announcement), but no open serving tunnel.
    AnnouncementWithoutTunnels,
    /// Open serving tunnels, but no member.
    TunnelsWithoutAnnouncement,
}

impl SplitKind {
    /// The `kind` label of `pool_coverage_split`.
    pub(crate) fn label(self) -> &'static str {
        match self {
            Self::AnnouncementWithoutTunnels => "announcement_without_tunnels",
            Self::TunnelsWithoutAnnouncement => "tunnels_without_announcement",
        }
    }
}

/// One pool whose announcement and serving tunnels disagree here.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub(crate) struct PoolSplit {
    pub(crate) pool_id: String,
    pub(crate) kind: SplitKind,
    /// Members of the pool here.
    pub(crate) members: usize,
    /// Open serving tunnels of the pool here.
    pub(crate) tunnels: usize,
    /// How long the disagreement has lasted, milliseconds.
    pub(crate) for_ms: u64,
    /// Longer than the split grace: reported in the gauge and the log.
    pub(crate) reported: bool,
}

/// The latest coverage evaluation.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub(crate) struct CoverageReport {
    pub(crate) grace_ms: u64,
    pub(crate) pools: Vec<PoolCoverage>,
    /// How long a split may last before it is reported.
    pub(crate) split_grace_ms: u64,
    /// Pools whose announcement and serving tunnels disagree, by pool ID and kind.
    pub(crate) splits: Vec<PoolSplit>,
}

/// Tracks since when each pool misses each listed replica. Time is passed in, so tests drive
/// it with their own instants.
#[derive(Debug)]
pub(crate) struct CoverageTracker {
    grace: Duration,
    /// The split grace ([`pool_split_grace`]).
    split_grace: Duration,
    missing_since: HashMap<String, HashMap<String, Instant>>,
    /// Since when each pool's announcement and tunnels disagree, by kind.
    split_since: HashMap<(String, SplitKind), Instant>,
}

impl CoverageTracker {
    /// A tracker with `grace` for unreached replicas and for splits.
    pub(crate) fn new(grace: Duration) -> Self {
        Self {
            grace,
            split_grace: grace,
            missing_since: HashMap::new(),
            split_since: HashMap::new(),
        }
    }

    /// Uses `split_grace` for splits.
    pub(crate) fn with_split_grace(mut self, split_grace: Duration) -> Self {
        self.split_grace = split_grace;
        self
    }

    // D-DSC-05 (SRD DSC-05, OBS-11): an announcement with no tunnels, tunnels with no
    // announcement.
    /// Compares, at `now`, each pool's members here (`pools`, the pools with at least one) with
    /// its open serving tunnels here (`tunnels`, by pool ID). A pool with members and no tunnel,
    /// or tunnels and no member, is listed, and marked reported once that has lasted longer than
    /// the split grace. Sorted by pool ID, then kind.
    pub(crate) fn evaluate_splits(
        &mut self,
        now: Instant,
        pools: &[CoverageReportInput],
        tunnels: &BTreeMap<String, usize>,
    ) -> Vec<PoolSplit> {
        let members: BTreeMap<&str, usize> = pools
            .iter()
            .map(|pool| (pool.pool_id.as_str(), pool.members))
            .collect();
        let pool_ids: BTreeSet<&str> = members
            .keys()
            .copied()
            .chain(tunnels.keys().map(String::as_str))
            .collect();
        let mut splits = Vec::new();
        for pool_id in pool_ids {
            let members = members.get(pool_id).copied().unwrap_or(0);
            let tunnels = tunnels.get(pool_id).copied().unwrap_or(0);
            let kind = match (members > 0, tunnels > 0) {
                (true, false) => SplitKind::AnnouncementWithoutTunnels,
                (false, true) => SplitKind::TunnelsWithoutAnnouncement,
                _ => continue,
            };
            let since = *self
                .split_since
                .entry((pool_id.to_owned(), kind))
                .or_insert(now);
            let lasted = now.saturating_duration_since(since);
            splits.push(PoolSplit {
                pool_id: pool_id.to_owned(),
                kind,
                members,
                tunnels,
                for_ms: millis(lasted),
                reported: lasted > self.split_grace,
            });
        }
        self.split_since.retain(|(pool_id, kind), _| {
            splits
                .iter()
                .any(|split| split.pool_id == *pool_id && split.kind == *kind)
        });
        splits
    }

    // D-DSC-05 (SRD DSC-05, OBS-11): compare each pool's reports with the list.
    /// Evaluates coverage at `now`. `listed` is the list's coverage targets, `self_id` this
    /// replica's ID, and `pools` each pool with a member here and the union of its members'
    /// reports. A pool whose report may be truncated is listed as `truncated`, with no gap.
    pub(crate) fn evaluate(
        &mut self,
        now: Instant,
        self_id: &str,
        listed: &BTreeSet<String>,
        pools: &[CoverageReportInput],
    ) -> CoverageReport {
        self.missing_since.retain(|pool_id, _| {
            pools
                .iter()
                .any(|pool| pool.pool_id == *pool_id && !pool.truncated)
        });
        let mut report = CoverageReport {
            grace_ms: millis(self.grace),
            pools: Vec::with_capacity(pools.len()),
            split_grace_ms: millis(self.split_grace),
            splits: Vec::new(),
        };
        for CoverageReportInput {
            pool_id,
            reached: reported,
            truncated,
            ..
        } in pools
        {
            if *truncated {
                report.pools.push(PoolCoverage {
                    pool_id: pool_id.clone(),
                    listed: listed.len(),
                    reached: listed.iter().filter(|id| reported.contains(*id)).count(),
                    pending: 0,
                    missing: Vec::new(),
                    truncated: true,
                });
                continue;
            }
            let since = self.missing_since.entry(pool_id.clone()).or_default();
            let gaps: BTreeSet<&String> = listed
                .iter()
                .filter(|id| id.as_str() != self_id && !reported.contains(*id))
                .collect();
            since.retain(|id, _| gaps.contains(id));
            let mut missing = Vec::new();
            for id in &gaps {
                let first = *since.entry((*id).clone()).or_insert(now);
                let missing_for = now.saturating_duration_since(first);
                if missing_for > self.grace {
                    missing.push(MissingReplica {
                        stargate_id: (*id).clone(),
                        missing_for_ms: millis(missing_for),
                    });
                }
            }
            report.pools.push(PoolCoverage {
                pool_id: pool_id.clone(),
                listed: listed.len(),
                reached: listed.len() - gaps.len(),
                pending: gaps.len() - missing.len(),
                missing,
                truncated: false,
            });
        }
        report.pools.sort_by(|a, b| a.pool_id.cmp(&b.pool_id));
        report
    }
}

/// Whether `report` reports `pool_id`'s split of `kind`.
fn is_reported(report: &CoverageReport, pool_id: &str, kind: SplitKind) -> bool {
    report
        .splits
        .iter()
        .any(|split| split.reported && split.pool_id == pool_id && split.kind == kind)
}

fn millis(duration: Duration) -> u64 {
    u64::try_from(duration.as_millis()).unwrap_or(u64::MAX)
}

/// Publishes a report: per-pool gauges (set, and removed for pools that left), the shared
/// report for `/debug/state`, and a log line when a pool's missing set or a reported split
/// changes.
fn publish(
    report: CoverageReport,
    previous: &CoverageReport,
    metrics: Option<&StargateMetrics>,
    shared: &Mutex<CoverageReport>,
) {
    if let Some(metrics) = metrics {
        for pool in &report.pools {
            metrics.set_pool_coverage_missing_stargates(&pool.pool_id, pool.missing.len());
        }
        for gone in previous
            .pools
            .iter()
            .filter(|old| !report.pools.iter().any(|pool| pool.pool_id == old.pool_id))
        {
            metrics.remove_pool_coverage_missing_stargates(&gone.pool_id);
        }
        // D-DSC-05 (SRD OBS-11): a split's series exists while it is reported.
        for split in report.splits.iter().filter(|split| split.reported) {
            metrics.set_pool_coverage_split(&split.pool_id, split.kind.label());
        }
        for cleared in previous
            .splits
            .iter()
            .filter(|old| old.reported && !is_reported(&report, &old.pool_id, old.kind))
        {
            metrics.remove_pool_coverage_split(&cleared.pool_id, cleared.kind.label());
        }
    }
    for split in report.splits.iter().filter(|split| split.reported) {
        if !is_reported(previous, &split.pool_id, split.kind) {
            warn!(
                pool_id = %split.pool_id,
                kind = split.kind.label(),
                members = split.members,
                tunnels = split.tunnels,
                split_grace_ms = report.split_grace_ms,
                "pool's announcement and serving tunnels disagree on this replica for longer \
                 than the split grace"
            );
        }
    }
    for cleared in previous
        .splits
        .iter()
        .filter(|old| old.reported && !is_reported(&report, &old.pool_id, old.kind))
    {
        info!(
            pool_id = %cleared.pool_id,
            kind = cleared.kind.label(),
            "pool's announcement and serving tunnels agree on this replica again"
        );
    }
    for pool in &report.pools {
        let ids = |pool: &PoolCoverage| -> Vec<String> {
            pool.missing
                .iter()
                .map(|missing| missing.stargate_id.clone())
                .collect()
        };
        let now_missing = ids(pool);
        let before = previous
            .pools
            .iter()
            .find(|old| old.pool_id == pool.pool_id)
            .map(ids)
            .unwrap_or_default();
        if now_missing == before {
            continue;
        }
        if now_missing.is_empty() {
            info!(pool_id = %pool.pool_id, "pool reaches every listed Stargate replica again");
        } else {
            warn!(
                pool_id = %pool.pool_id,
                missing = ?now_missing,
                grace_ms = report.grace_ms,
                "pool has not reached listed Stargate replicas within the coverage grace"
            );
        }
    }
    *shared.lock() = report;
}

/// Runs the coverage evaluation every [`COVERAGE_INTERVAL`] until `stop`, with `grace` for
/// unreached replicas and `split_grace` for splits.
pub(crate) async fn run_coverage(
    state: Arc<StargateState>,
    list: watch::Receiver<Arc<ReplicaList>>,
    grace: Duration,
    split_grace: Duration,
    metrics: Option<Arc<StargateMetrics>>,
    shared: Arc<Mutex<CoverageReport>>,
    stop: CancellationToken,
) {
    let mut tracker = CoverageTracker::new(grace).with_split_grace(split_grace);
    let mut previous = CoverageReport::default();
    let mut tick = tokio::time::interval(COVERAGE_INTERVAL);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    loop {
        tokio::select! {
            _ = stop.cancelled() => return,
            _ = tick.tick() => {}
        }
        let (self_id, listed) = {
            let list = list.borrow();
            (
                list.self_entry().stargate_id.clone(),
                list.coverage_targets(),
            )
        };
        let pools = state.pools().coverage_reports();
        let tunnels = state.pools().tunnels().snapshot();
        // Tokio's clock, so paused-time tests control the grace.
        let now = tokio::time::Instant::now().into_std();
        let mut report = tracker.evaluate(now, &self_id, &listed, &pools);
        report.splits = tracker.evaluate_splits(now, &pools, &tunnels);
        publish(report.clone(), &previous, metrics.as_deref(), &shared);
        previous = report;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn set(ids: &[&str]) -> BTreeSet<String> {
        ids.iter().map(|id| (*id).to_owned()).collect()
    }

    const GRACE: Duration = Duration::from_secs(30);

    fn input(pool_id: &str, reached: &[&str]) -> CoverageReportInput {
        CoverageReportInput {
            pool_id: pool_id.to_owned(),
            members: 1,
            reached: set(reached),
            truncated: false,
        }
    }

    // D-DSC-05 (SRD OBS-11): a report at the wire's ID limit may be cut short; its pool is
    // listed as truncated and reports no gap.
    #[test]
    fn a_truncated_report_reports_no_gap() {
        let mut tracker = CoverageTracker::new(GRACE);
        let t0 = Instant::now();
        let listed = set(&["sg-0", "sg-1", "sg-2"]);
        let pools = vec![CoverageReportInput {
            truncated: true,
            ..input("c/ns/pool", &["sg-1"])
        }];
        tracker.evaluate(t0, "sg-0", &listed, &pools);
        let report = tracker.evaluate(t0 + GRACE * 2, "sg-0", &listed, &pools);
        let pool = &report.pools[0];
        assert!(pool.truncated);
        assert!(pool.missing.is_empty() && pool.pending == 0);
        assert!(tracker.missing_since.is_empty(), "no gap tracked");
    }

    // D-DSC-05 (SRD DSC-05, OBS-11): a listed replica the pool has not reached is reported
    // only after the grace, and recovers as soon as a member reports it.
    #[test]
    fn missing_after_the_grace_and_recovered_when_reached() {
        let mut tracker = CoverageTracker::new(GRACE);
        let t0 = Instant::now();
        let listed = set(&["sg-0", "sg-1", "sg-b-0"]);
        let pools = vec![input("c/ns/pool", &["sg-1"])];

        let report = tracker.evaluate(t0, "sg-0", &listed, &pools);
        let pool = &report.pools[0];
        assert_eq!((pool.listed, pool.reached, pool.pending), (3, 2, 1));
        assert!(pool.missing.is_empty(), "within the grace");

        let report = tracker.evaluate(t0 + GRACE, "sg-0", &listed, &pools);
        assert!(
            report.pools[0].missing.is_empty(),
            "exactly the grace is not longer than it"
        );

        let later = t0 + GRACE + Duration::from_millis(1);
        let report = tracker.evaluate(later, "sg-0", &listed, &pools);
        assert_eq!(
            report.pools[0].missing,
            [MissingReplica {
                stargate_id: "sg-b-0".to_owned(),
                missing_for_ms: 30_001,
            }]
        );

        let reached = vec![input("c/ns/pool", &["sg-1", "sg-b-0"])];
        let report = tracker.evaluate(later, "sg-0", &listed, &reached);
        let pool = &report.pools[0];
        assert!(pool.missing.is_empty());
        assert_eq!((pool.reached, pool.pending), (3, 0));

        // Dropped again: the grace starts over.
        let report = tracker.evaluate(later + GRACE, "sg-0", &listed, &pools);
        assert!(report.pools[0].missing.is_empty());
        assert_eq!(report.pools[0].pending, 1);
    }

    // D-DSC-05 (SRD DSC-05, OBS-11): this replica counts as reached (the pool holds a control
    // stream here), a replica that leaves the list stops being missing, and a pool that leaves
    // is dropped.
    #[test]
    fn self_list_changes_and_departed_pools() {
        let mut tracker = CoverageTracker::new(GRACE);
        let t0 = Instant::now();
        let pools = vec![input("a", &[]), input("b", &["sg-1"])];
        tracker.evaluate(t0, "sg-0", &set(&["sg-0", "sg-1"]), &pools);
        let report = tracker.evaluate(t0 + GRACE * 2, "sg-0", &set(&["sg-0", "sg-1"]), &pools);
        assert_eq!(report.pools[0].pool_id, "a");
        assert_eq!(report.pools[0].missing.len(), 1, "sg-1 only, never itself");
        assert!(report.pools[1].missing.is_empty());

        let report = tracker.evaluate(t0 + GRACE * 3, "sg-0", &set(&["sg-0"]), &pools[..1]);
        assert_eq!(report.pools.len(), 1);
        assert!(report.pools[0].missing.is_empty(), "sg-1 left the list");
        assert!(!tracker.missing_since.contains_key("b"));

        // Re-listed: a fresh grace.
        let report = tracker.evaluate(t0 + GRACE * 3, "sg-0", &set(&["sg-0", "sg-1"]), &pools[..1]);
        assert!(report.pools[0].missing.is_empty());
        assert_eq!(report.pools[0].pending, 1);
    }

    // D-DSC-05 (SRD DSC-05, OBS-11): the task against a real pool view and list, on paused
    // time: a gap is reported after the grace, then recovers when a member reports the
    // replica, and the pool's series goes when its last member leaves.
    #[tokio::test(start_paused = true)]
    async fn coverage_task_reports_gaps_from_the_pool_view() {
        use crate::routing_state::{MemberAdmission, MemberAnnouncement};

        let metrics = StargateMetrics::new().unwrap();
        let state = Arc::new(StargateState::new_with_metrics(metrics.clone()));
        let list = super::super::ReplicaListHandle::for_test("sg-0", &["sg-0", "sg-1"]);
        let shared = Arc::new(Mutex::new(CoverageReport::default()));
        let stop = CancellationToken::new();
        let task = tokio::spawn(run_coverage(
            state.clone(),
            list.subscribe(),
            GRACE,
            GRACE,
            Some(metrics.clone()),
            shared.clone(),
            stop.clone(),
        ));
        let admitted = state
            .pools()
            .admit(
                MemberAdmission {
                    pool_id: "c/ns/pool",
                    replica_id: "r-1",
                    incarnation: 1,
                    routing_key: None,
                    declaration_generation: None,
                },
                |_| false,
            )
            .unwrap();
        let announce = |connected: &[&str]| {
            state.pools().announce(
                &admitted.member,
                MemberAnnouncement {
                    connected_stargates: set(connected),
                    ..MemberAnnouncement::default()
                },
            )
        };
        announce(&["sg-0"]);
        let missing = || {
            shared
                .lock()
                .pools
                .first()
                .map(|pool| (pool.pending, pool.missing.len()))
        };
        let gauge = || {
            metrics
                .registry()
                .gather()
                .into_iter()
                .find(|family| family.name() == "stargate_pool_coverage_missing_stargates")
                .map(|family| family.get_metric().len())
                .unwrap_or(0)
        };

        tokio::time::sleep(Duration::from_secs(2)).await;
        assert_eq!(missing(), Some((1, 0)), "within the grace");
        tokio::time::sleep(GRACE).await;
        assert_eq!(missing(), Some((0, 1)), "missing after the grace");
        assert_eq!(shared.lock().pools[0].missing[0].stargate_id, "sg-1");
        assert_eq!(gauge(), 1);

        announce(&["sg-0", "sg-1"]);
        tokio::time::sleep(Duration::from_secs(2)).await;
        assert_eq!(missing(), Some((0, 0)), "recovered when reached");

        state
            .pools()
            .release(&admitted.member, Duration::from_secs(30));
        tokio::time::sleep(Duration::from_secs(2)).await;
        assert_eq!(missing(), None, "a pool without members is not evaluated");
        assert_eq!(gauge(), 0, "its series is removed");

        stop.cancel();
        task.await.unwrap();
    }

    // D-DSC-05 (SRD OBS-11): the gauge follows the report and a departed pool's series goes.
    #[test]
    fn publish_sets_and_removes_the_gauge() {
        let metrics = StargateMetrics::new().unwrap();
        let shared = Mutex::new(CoverageReport::default());
        let report = |missing: usize| CoverageReport {
            grace_ms: 30_000,
            split_grace_ms: 30_000,
            pools: vec![PoolCoverage {
                pool_id: "c/ns/pool".to_owned(),
                listed: 3,
                reached: 3 - missing,
                pending: 0,
                missing: (0..missing)
                    .map(|index| MissingReplica {
                        stargate_id: format!("sg-{index}"),
                        missing_for_ms: 31_000,
                    })
                    .collect(),
                truncated: false,
            }],
            splits: Vec::new(),
        };
        let gauge = |metrics: &StargateMetrics| {
            metrics
                .registry()
                .gather()
                .into_iter()
                .find(|family| family.name() == "stargate_pool_coverage_missing_stargates")
                .map(|family| {
                    family
                        .get_metric()
                        .iter()
                        .map(|metric| metric.get_gauge().value())
                        .collect::<Vec<_>>()
                })
                .unwrap_or_default()
        };
        publish(
            report(2),
            &CoverageReport::default(),
            Some(&metrics),
            &shared,
        );
        assert_eq!(gauge(&metrics), [2.0]);
        assert_eq!(shared.lock().pools[0].missing.len(), 2);
        publish(
            CoverageReport::default(),
            &report(2),
            Some(&metrics),
            &shared,
        );
        assert!(
            gauge(&metrics).is_empty(),
            "the departed pool's series is removed"
        );
    }

    fn split_gauges(metrics: &StargateMetrics) -> Vec<(String, String, f64)> {
        metrics
            .registry()
            .gather()
            .into_iter()
            .filter(|family| family.name() == "stargate_pool_coverage_split")
            .flat_map(|family| family.get_metric().to_vec())
            .map(|metric| {
                let label = |name: &str| {
                    metric
                        .get_label()
                        .iter()
                        .find(|label| label.name() == name)
                        .map(|label| label.value().to_owned())
                        .unwrap_or_default()
                };
                (label("pool_id"), label("kind"), metric.get_gauge().value())
            })
            .collect()
    }

    // D-DSC-05 (SRD DSC-05, OBS-11): members without a tunnel and tunnels without a member are
    // listed at once and reported only after the grace; a pool with both, or neither, is not
    // listed; a split that resolves starts its grace over.
    #[test]
    fn splits_compare_announcements_with_tunnels() {
        let mut tracker = CoverageTracker::new(GRACE);
        let t0 = Instant::now();
        let pools = vec![input("c/ns/announced", &[]), input("c/ns/both", &[])];
        let tunnels = BTreeMap::from([("c/ns/both".to_owned(), 2), ("c/ns/tunnels".to_owned(), 1)]);
        let splits = tracker.evaluate_splits(t0, &pools, &tunnels);
        let kinds: Vec<(&str, SplitKind, bool)> = splits
            .iter()
            .map(|split| (split.pool_id.as_str(), split.kind, split.reported))
            .collect();
        assert_eq!(
            kinds,
            [
                (
                    "c/ns/announced",
                    SplitKind::AnnouncementWithoutTunnels,
                    false
                ),
                ("c/ns/tunnels", SplitKind::TunnelsWithoutAnnouncement, false),
            ]
        );
        assert_eq!((splits[0].members, splits[0].tunnels), (1, 0));
        assert_eq!((splits[1].members, splits[1].tunnels), (0, 1));

        let splits = tracker.evaluate_splits(t0 + GRACE, &pools, &tunnels);
        assert!(
            splits.iter().all(|split| !split.reported),
            "exactly the grace is not longer than it"
        );
        let later = t0 + GRACE + Duration::from_millis(1);
        let splits = tracker.evaluate_splits(later, &pools, &tunnels);
        assert!(splits.iter().all(|split| split.reported));
        assert_eq!(splits[0].for_ms, 30_001);

        // The announced pool's tunnel arrives; the tunnels' pool announces: both resolve.
        let pools = vec![
            input("c/ns/announced", &[]),
            input("c/ns/both", &[]),
            input("c/ns/tunnels", &[]),
        ];
        let all = BTreeMap::from([
            ("c/ns/announced".to_owned(), 1),
            ("c/ns/both".to_owned(), 2),
            ("c/ns/tunnels".to_owned(), 1),
        ]);
        assert!(tracker.evaluate_splits(later, &pools, &all).is_empty());
        assert!(tracker.split_since.is_empty());
        // The tunnel goes again: a fresh grace.
        let splits = tracker.evaluate_splits(later + GRACE, &pools, &tunnels);
        assert_eq!(splits.len(), 1);
        assert_eq!(splits[0].kind, SplitKind::AnnouncementWithoutTunnels);
        assert!(!splits[0].reported);
    }

    // D-DSC-05 (SRD OBS-11): splits wait the split grace (the coverage grace plus a lease), so a
    // session that outlives its membership by a lease is not reported; unreached replicas wait
    // the coverage grace only.
    #[test]
    fn splits_wait_the_split_grace() {
        let split_grace = pool_split_grace(GRACE, Duration::from_secs(30));
        assert_eq!(split_grace, Duration::from_secs(60));
        let mut tracker = CoverageTracker::new(GRACE).with_split_grace(split_grace);
        let t0 = Instant::now();
        let pools = vec![input("c/ns/pool", &[])];
        let listed = set(&["sg-0", "sg-1"]);
        let no_tunnels = BTreeMap::new();
        tracker.evaluate(t0, "sg-0", &listed, &pools);
        tracker.evaluate_splits(t0, &pools, &no_tunnels);

        let later = t0 + GRACE + Duration::from_secs(1);
        let report = tracker.evaluate(later, "sg-0", &listed, &pools);
        assert_eq!(report.pools[0].missing.len(), 1, "past the coverage grace");
        assert_eq!(report.split_grace_ms, 60_000);
        let splits = tracker.evaluate_splits(later, &pools, &no_tunnels);
        assert!(!splits[0].reported, "a split may last a lease");
        let splits = tracker.evaluate_splits(
            t0 + split_grace + Duration::from_millis(1),
            &pools,
            &no_tunnels,
        );
        assert!(splits[0].reported, "past the split grace");
    }

    // D-DSC-05 (SRD OBS-11): a reported split has a series (1) until it clears; one still
    // within the grace has none.
    #[test]
    fn publish_follows_reported_splits() {
        let metrics = StargateMetrics::new().unwrap();
        let shared = Mutex::new(CoverageReport::default());
        let split = |reported: bool| PoolSplit {
            pool_id: "c/ns/pool".to_owned(),
            kind: SplitKind::TunnelsWithoutAnnouncement,
            members: 0,
            tunnels: 1,
            for_ms: if reported { 31_000 } else { 1_000 },
            reported,
        };
        let report = |splits: Vec<PoolSplit>| CoverageReport {
            grace_ms: 30_000,
            split_grace_ms: 60_000,
            pools: Vec::new(),
            splits,
        };
        let pending = report(vec![split(false)]);
        publish(
            pending.clone(),
            &CoverageReport::default(),
            Some(&metrics),
            &shared,
        );
        assert!(split_gauges(&metrics).is_empty(), "within the grace");
        assert_eq!(shared.lock().splits.len(), 1, "but shown in /debug/state");
        let reported = report(vec![split(true)]);
        publish(reported.clone(), &pending, Some(&metrics), &shared);
        assert_eq!(
            split_gauges(&metrics),
            [(
                "c/ns/pool".to_owned(),
                "tunnels_without_announcement".to_owned(),
                1.0
            )]
        );
        publish(report(Vec::new()), &reported, Some(&metrics), &shared);
        assert!(split_gauges(&metrics).is_empty(), "cleared");
    }

    // D-DSC-05 (SRD DSC-05, OBS-11): the task reads the pool view's tunnels: a tunnel whose pool
    // never announces is reported after the grace, and clears when the pool joins.
    #[tokio::test(start_paused = true)]
    async fn coverage_task_reports_tunnels_without_announcement() {
        use crate::routing_state::{MemberAdmission, MemberAnnouncement};

        let metrics = StargateMetrics::new().unwrap();
        let state = Arc::new(StargateState::new_with_metrics(metrics.clone()));
        let list = super::super::ReplicaListHandle::for_test("sg-0", &["sg-0"]);
        let shared = Arc::new(Mutex::new(CoverageReport::default()));
        let stop = CancellationToken::new();
        let task = tokio::spawn(run_coverage(
            state.clone(),
            list.subscribe(),
            GRACE,
            GRACE,
            Some(metrics.clone()),
            shared.clone(),
            stop.clone(),
        ));
        let tunnel = state.pools().tunnels().track("c/ns/pool");
        tokio::time::sleep(Duration::from_secs(2)).await;
        assert_eq!(shared.lock().splits.len(), 1);
        assert!(split_gauges(&metrics).is_empty(), "within the grace");
        tokio::time::sleep(GRACE).await;
        assert!(shared.lock().splits[0].reported);
        assert_eq!(split_gauges(&metrics).len(), 1);

        let admitted = state
            .pools()
            .admit(
                MemberAdmission {
                    pool_id: "c/ns/pool",
                    replica_id: "r-1",
                    incarnation: 1,
                    routing_key: None,
                    declaration_generation: None,
                },
                |_| false,
            )
            .unwrap();
        state
            .pools()
            .announce(&admitted.member, MemberAnnouncement::default());
        tokio::time::sleep(Duration::from_secs(2)).await;
        assert!(shared.lock().splits.is_empty(), "announced, with a tunnel");
        assert!(split_gauges(&metrics).is_empty());

        drop(tunnel);
        tokio::time::sleep(GRACE + Duration::from_secs(2)).await;
        let splits = shared.lock().splits.clone();
        assert_eq!(splits.len(), 1);
        assert_eq!(splits[0].kind, SplitKind::AnnouncementWithoutTunnels);
        assert!(splits[0].reported);

        stop.cancel();
        task.await.unwrap();
    }
}
