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

//! The `drains` section of `/debug/state`: the drain set, its sources, and each pool's drain
//! and completion.
//!
//! Implements the drain part of SDD 3.8, D-API-06 (SRD OBS-05) and the completion reporting
//! of SDD 3.4, D-SG-23 (SRD SLO-07, MDL-20, UC-3). `/debug/state` stands in for the operator
//! read API in the POC; it is behind `--require-upstream-auth` when that is set (D-SEC-09).
//!
//! A pool's drain is complete when every member reports zero running requests, or once its
//! deadline has passed. A pool with no member (in its lease) has nothing in flight here.
//!
//! Times are RFC 3339 in UTC, as the entries state them. Shape:
//!
//! ```json
//! {
//!   "enabled": true,
//!   "synced": true,
//!   "sources": [{"source": "managed", "configmap": "l2-drains", "synced": true,
//!                "last_sync": "...", "watch_errors": 0}],
//!   "entries": [{"name": "cluster-a-upgrade", "source": "managed", "reason": "...",
//!                "deadline": "...", "endsAt": null, "first_seen": "...",
//!                "state": "in_force", "applies": true}],
//!   "pools": [{"pool_id": "c1/team-a/pool", "draining": true, "deadline": "...",
//!              "names": ["cluster-a-upgrade"], "members": 2, "in_flight": 3,
//!              "complete": false}],
//!   "models_without_capacity": []
//! }
//! ```

use serde::Serialize;

use super::entry::rfc3339;
use super::{DrainSourceKind, unix_now_ms};
use crate::routing_state::StargateState;

/// `/debug/state` `drains`.
#[derive(Clone, Debug, Serialize)]
pub(crate) struct DrainsDebug {
    /// Whether a drain source is configured (`--drain-configmaps`).
    pub(crate) enabled: bool,
    /// Whether both sources were read at least once (the readiness gate).
    pub(crate) synced: bool,
    pub(crate) sources: Vec<SourceDebug>,
    pub(crate) entries: Vec<EntryDebug>,
    pub(crate) pools: Vec<PoolDebug>,
    /// Models every pool of which drains (MDL-20).
    pub(crate) models_without_capacity: Vec<String>,
}

/// One drain ConfigMap's read status.
#[derive(Clone, Debug, Serialize)]
pub(crate) struct SourceDebug {
    pub(crate) source: &'static str,
    pub(crate) configmap: String,
    pub(crate) synced: bool,
    pub(crate) last_sync: Option<String>,
    pub(crate) watch_errors: u64,
}

/// One entry. For an `invalid` entry, `reason`, `deadline` and `endsAt` are those of the last
/// valid value still in force for its key, if any.
#[derive(Clone, Debug, Serialize)]
pub(crate) struct EntryDebug {
    pub(crate) name: String,
    pub(crate) source: &'static str,
    pub(crate) reason: Option<String>,
    /// The deadline in force: the entry's own, or the default after first sight.
    pub(crate) deadline: Option<String>,
    #[serde(rename = "endsAt")]
    pub(crate) ends_at: Option<String>,
    /// When this replica first saw a valid value of the entry.
    pub(crate) first_seen: Option<String>,
    /// `in_force`, `expired` or `invalid`.
    pub(crate) state: &'static str,
    /// Whether the entry drains the pools it selects now (an invalid entry's last valid value
    /// may).
    pub(crate) applies: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) error: Option<String>,
}

/// One pool in the view.
#[derive(Clone, Debug, Serialize)]
pub(crate) struct PoolDebug {
    pub(crate) pool_id: String,
    pub(crate) draining: bool,
    pub(crate) deadline: Option<String>,
    /// Names of the entries that select the pool.
    pub(crate) names: Vec<String>,
    pub(crate) members: usize,
    /// The members' reported running requests, summed; `null` when a member's count is not
    /// known.
    pub(crate) in_flight: Option<u64>,
    /// Draining, and every member reports zero in flight or the deadline has passed.
    pub(crate) complete: bool,
}

// D-API-06 (SRD OBS-05), D-SG-23 (SRD SLO-07, MDL-20, UC-3): the operator view of drains.
/// The `drains` section for `state` now.
pub(crate) fn drains_debug(state: &StargateState) -> DrainsDebug {
    let drains = state.drains();
    let now = unix_now_ms();
    let snapshot = drains.snapshot();
    let sources = if drains.is_enabled() {
        DrainSourceKind::ALL
            .iter()
            .map(|source| {
                let status = drains.source_status(*source);
                SourceDebug {
                    source: source.label(),
                    configmap: status.configmap,
                    synced: status.synced,
                    last_sync: status.last_read_unix_ms.map(rfc3339),
                    watch_errors: status.watch_errors,
                }
            })
            .collect()
    } else {
        Vec::new()
    };
    let entries = snapshot
        .entries
        .iter()
        .map(|entry| {
            let applied = entry.applied.as_ref();
            EntryDebug {
                name: entry.name.clone(),
                source: entry.source.label(),
                reason: applied.map(|applied| applied.entry.reason.clone()),
                deadline: applied.map(|applied| rfc3339(applied.deadline_unix_ms)),
                ends_at: applied.and_then(|applied| applied.entry.ends_at_unix_ms.map(rfc3339)),
                first_seen: entry.first_seen_unix_ms.map(rfc3339),
                state: entry.state(now).label(),
                applies: applied.is_some_and(|applied| applied.in_force(now)),
                error: entry.error.clone(),
            }
        })
        .collect();
    let pools = state
        .pools()
        .drain_report()
        .into_iter()
        .map(|report| {
            let complete = report
                .drain
                .as_ref()
                .is_some_and(|drain| now >= drain.deadline_unix_ms || report.in_flight == Some(0));
            PoolDebug {
                pool_id: report.pool_id,
                draining: report.drain.is_some(),
                deadline: report
                    .drain
                    .as_ref()
                    .map(|drain| rfc3339(drain.deadline_unix_ms)),
                names: report.drain.map(|drain| drain.names).unwrap_or_default(),
                members: report.members,
                in_flight: report.in_flight,
                complete,
            }
        })
        .collect();
    DrainsDebug {
        enabled: drains.is_enabled(),
        synced: drains.is_synced(),
        sources,
        entries,
        pools,
        models_without_capacity: state.pools().models_without_capacity(),
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::time::Duration;

    use super::*;
    use crate::drains::EntryState;
    use crate::drains::tests::{configmap, enabled, entry_yaml};
    use crate::drains::{Drains, PoolAttributes};
    use crate::metrics::StargateMetrics;
    use crate::routing_state::MemberAdmission;

    fn known_state(label: &str) -> bool {
        EntryState::ALL.iter().any(|state| state.label() == label)
    }

    // D-API-06 (SRD OBS-05), D-SG-23 (SRD SLO-07, UC-3): the section's shape, with an invalid
    // entry, a draining pool and its completion.
    #[test]
    fn the_drains_section_reports_entries_pools_and_completion() {
        let off = drains_debug(&StargateState::new());
        let json = serde_json::to_value(&off).unwrap();
        assert_eq!(json["enabled"], false);
        assert_eq!(json["synced"], true);
        assert_eq!(json["entries"], serde_json::json!([]));

        let metrics = StargateMetrics::new().unwrap();
        let drains: Drains = enabled(Duration::from_secs(300), Some(metrics.clone()));
        let state = Arc::new(StargateState::new_with_metrics(metrics).with_drains(drains.clone()));
        let deadline = unix_now_ms() + 60_000;
        drains.apply_read(
            DrainSourceKind::Managed,
            Some(&configmap(&[
                (
                    "upgrade",
                    entry_yaml("{clusters: [c1]}", Some(deadline), None),
                ),
                ("typo", "reason: r\nselect: {region: [x]}".to_owned()),
            ])),
        );
        let admitted = state
            .pools()
            .admit(
                MemberAdmission {
                    pool_id: "c1/ns/pool",
                    replica_id: "r1",
                    incarnation: 1,
                    routing_key: None,
                    declaration_generation: None,
                },
                |_| false,
            )
            .unwrap();
        let models = std::collections::BTreeSet::from(["m".to_owned()]);
        let drain = drains.snapshot().drain_for(
            &PoolAttributes {
                pool_id: "c1/ns/pool",
                cluster_id: "c1",
                region: "r",
                routing_key: None,
                models: &models,
            },
            unix_now_ms(),
        );
        state
            .pools()
            .set_member_drain(&admitted.member, drain, &models);
        admitted.member.set_in_flight(Some(2));

        let json = serde_json::to_value(drains_debug(&state)).unwrap();
        assert_eq!(json["enabled"], true);
        assert_eq!(json["synced"], false, "the break-glass set was not read");
        assert_eq!(json["sources"][0]["configmap"], "l2-drains");
        assert_eq!(json["sources"][0]["synced"], true);
        assert_eq!(json["sources"][1]["synced"], false);
        let entries = json["entries"].as_array().unwrap();
        let typo = &entries[0];
        assert_eq!(typo["name"], "typo");
        assert_eq!(typo["state"], "invalid");
        assert_eq!(typo["applies"], false);
        assert!(
            typo["error"]
                .as_str()
                .unwrap()
                .contains("not a drain entry")
        );
        let upgrade = &entries[1];
        assert_eq!(upgrade["state"], "in_force");
        assert_eq!(upgrade["applies"], true);
        assert_eq!(upgrade["source"], "managed");
        assert_eq!(upgrade["reason"], "test drain");
        assert_eq!(upgrade["deadline"], rfc3339(deadline));
        assert_eq!(upgrade["endsAt"], serde_json::Value::Null);
        assert!(upgrade.get("error").is_none());
        for entry in entries {
            assert!(known_state(entry["state"].as_str().unwrap()));
        }
        let pool = &json["pools"][0];
        assert_eq!(pool["pool_id"], "c1/ns/pool");
        assert_eq!(pool["draining"], true);
        assert_eq!(pool["names"], serde_json::json!(["upgrade"]));
        assert_eq!(pool["in_flight"], 2);
        assert_eq!(pool["complete"], false);
        assert_eq!(json["models_without_capacity"], serde_json::json!(["m"]));

        admitted.member.set_in_flight(Some(0));
        let json = serde_json::to_value(drains_debug(&state)).unwrap();
        assert_eq!(json["pools"][0]["complete"], true, "nothing in flight");
    }
}
