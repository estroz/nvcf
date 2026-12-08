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
//! Each control stream reports the Stargate replicas its pool proxy replica is connected to
//! (`poolHello.connectedStargates`, kept per member in the pool view). For every pool with a
//! control-stream member on this replica, the replicas the pool reaches are the union of its
//! members' reports, plus this replica (the pool holds a control stream here). A replica in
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
//! pool has not reached"), so one proxy replica that cannot reach a Stargate replica is not
//! reported while another replica of the same pool reaches it. A replica a pool cannot reach
//! at all never learns of the pool (SDD Appendix B, Q-03); the replicas the pool does reach
//! report it.
//!
//! Design note (D-DSC-05): the grace counts from when this replica first saw the gap: a
//! replica newly listed, a pool newly joined, or a report that dropped a replica. A
//! connectedStargates report changes only with a new `poolHello`, so a pool proxy must send
//! one when its set of connections changes (docs/pool-control-stream.md, step 6).

use std::collections::{BTreeSet, HashMap};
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

/// The latest coverage evaluation.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub(crate) struct CoverageReport {
    pub(crate) grace_ms: u64,
    pub(crate) pools: Vec<PoolCoverage>,
}

/// Tracks since when each pool misses each listed replica. Time is passed in, so tests drive
/// it with their own instants.
#[derive(Debug)]
pub(crate) struct CoverageTracker {
    grace: Duration,
    missing_since: HashMap<String, HashMap<String, Instant>>,
}

impl CoverageTracker {
    pub(crate) fn new(grace: Duration) -> Self {
        Self {
            grace,
            missing_since: HashMap::new(),
        }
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
        };
        for CoverageReportInput {
            pool_id,
            reached: reported,
            truncated,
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

fn millis(duration: Duration) -> u64 {
    u64::try_from(duration.as_millis()).unwrap_or(u64::MAX)
}

/// Publishes a report: per-pool gauges (set, and removed for pools that left), the shared
/// report for `/debug/state`, and a log line when a pool's missing set changes.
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

/// Runs the coverage evaluation every [`COVERAGE_INTERVAL`] until `stop`.
pub(crate) async fn run_coverage(
    state: Arc<StargateState>,
    list: watch::Receiver<Arc<ReplicaList>>,
    grace: Duration,
    metrics: Option<Arc<StargateMetrics>>,
    shared: Arc<Mutex<CoverageReport>>,
    stop: CancellationToken,
) {
    let mut tracker = CoverageTracker::new(grace);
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
        // Tokio's clock, so paused-time tests control the grace.
        let now = tokio::time::Instant::now().into_std();
        let report = tracker.evaluate(now, &self_id, &listed, &pools);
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
}
