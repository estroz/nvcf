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

//! The `drains` section of `/debug/state`: the drain set, its sources, every known pool with
//! its attributes, drain, completion and capacity, and per model the share drained.
//!
//! Implements the drain part of SDD 3.8, D-API-06 (SRD OBS-05) and the completion and impact
//! reporting of SDD 3.4, D-SG-23 (SRD SLO-07, MDL-20, UC-3). `/debug/state` is the per-replica
//! inspection part of the operator read API, on the restricted listener (`operator_api`,
//! D-SEC-09). The `pools` list carries what a drain selector matches (cluster, region, routing
//! key, models), so an impact check (SDD 5, D-DEP-17) can evaluate a proposed entry against it
//! and add up the capacity it would remove; the same per-model impact ([`model_impact`]) is
//! exported as metrics (`operator_api::pool_metrics`), which the impact check reads from the
//! global metrics view.
//!
//! Semantics:
//! - `pools` lists every pool in this replica's view (members, or its lease running) and the
//!   pools remembered after they left it (`in_view: false`, at most 4096), with their last
//!   known attributes. A pool without members keeps its drain. `members` counts the pool's relay
//!   replicas holding a control stream here, `proxies` its proxy replicas whose serving tunnel
//!   is attached here (wire protocol 4, D-PRL-09).
//! - A pool's drain is complete when every attached proxy replica reports zero running requests
//!   (in its relays' newest fresh entry), or once its deadline has passed. A pool with no
//!   attached proxy has nothing in flight here.
//! - `capacity_input_tps`: per model, the attached proxies' reported input capacity in input
//!   tokens per second (fresh `max_input_tps`, else `last_mean_input_tps`, the weight placement
//!   ranks pools by), summed. A model without a fresh value is absent.
//! - `models`: per model served by a pool held by a relay member or an attached proxy: those
//!   pools, the draining ones, and their capacity; `drained_pool_share` and
//!   `drained_capacity_share` are the drained fraction, 0 to 1 (`null` when no capacity is
//!   reported).
//! - Times are RFC 3339 in UTC, as the entries state them. Lists are sorted (pools by ID,
//!   models by name); fields are only added, never renamed, so the shape stays stable.
//!
//! ```json
//! {
//!   "enabled": true,
//!   "synced": true,
//!   "enforced": true,
//!   "sources": [{"source": "managed", "configmap": "l2-drains", "synced": true,
//!                "last_sync": "...", "watch_errors": 0}],
//!   "entries": [{"name": "cluster-a-upgrade", "source": "managed", "reason": "...",
//!                "deadline": "...", "default_deadline_ms": null, "endsAt": null,
//!                "first_seen": "...", "state": "in_force", "applies": true}],
//!   "pools": [{"pool_id": "c1/team-a/pool", "cluster": "c1", "region": "us-west-2",
//!              "routing_key": null, "models": ["m"], "members": 2, "proxies": 3,
//!              "in_view": true,
//!              "draining": true, "deadline": "...", "names": ["cluster-a-upgrade"],
//!              "in_flight": 3, "complete": false, "capacity_input_tps": {"m": 1500.0}}],
//!   "models": [{"model": "m", "pools": 2, "pools_draining": 1, "drained_pool_share": 0.5,
//!               "capacity_input_tps": 3000.0, "capacity_input_tps_draining": 1500.0,
//!               "drained_capacity_share": 0.5}],
//!   "models_without_capacity": []
//! }
//! ```

use std::collections::BTreeMap;

use serde::Serialize;

use super::entry::rfc3339;
use super::{DrainSourceKind, unix_now_ms};
use crate::routing_state::{PoolReport, StargateState};

/// `/debug/state` `drains`.
#[derive(Clone, Debug, Serialize)]
pub(crate) struct DrainsDebug {
    /// Whether a drain source is configured (`--drain-configmaps`).
    pub(crate) enabled: bool,
    /// Whether both sources were read at least once.
    pub(crate) synced: bool,
    /// Whether the synced set has been applied to every pool (the readiness and request gate).
    pub(crate) enforced: bool,
    pub(crate) sources: Vec<SourceDebug>,
    pub(crate) entries: Vec<EntryDebug>,
    pub(crate) pools: Vec<PoolDebug>,
    pub(crate) models: Vec<ModelDebug>,
    /// Models every pool of which (with a connected member) drains (MDL-20).
    pub(crate) models_without_capacity: Vec<String>,
}

/// One drain ConfigMap's read status.
#[derive(Clone, Debug, Serialize)]
pub(crate) struct SourceDebug {
    pub(crate) source: &'static str,
    pub(crate) configmap: String,
    pub(crate) synced: bool,
    /// The last successful list, watch event or bookmark.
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
    /// The entry's own deadline; `null` when each pool gets the default grace instead.
    pub(crate) deadline: Option<String>,
    /// The default grace in milliseconds, from the entry's first match of each pool, when the
    /// entry has no deadline; `null` otherwise.
    pub(crate) default_deadline_ms: Option<u64>,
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

/// One known pool.
#[derive(Clone, Debug, Serialize)]
pub(crate) struct PoolDebug {
    pub(crate) pool_id: String,
    pub(crate) cluster: String,
    pub(crate) region: String,
    pub(crate) routing_key: Option<String>,
    /// The members' models; the last known ones while it has no member.
    pub(crate) models: Vec<String>,
    /// Relay replicas holding an accepted control stream here (D-PRL-09).
    pub(crate) members: usize,
    /// Proxy replicas whose serving tunnel is attached here, routed by the relays' reports.
    pub(crate) proxies: usize,
    /// `false` for a pool remembered after it left the view.
    pub(crate) in_view: bool,
    pub(crate) draining: bool,
    pub(crate) deadline: Option<String>,
    /// Names of the entries that select the pool.
    pub(crate) names: Vec<String>,
    /// The members' reported running requests, summed; `null` when a member's count is not
    /// known.
    pub(crate) in_flight: Option<u64>,
    /// Draining, and every member reports zero in flight or the deadline has passed.
    pub(crate) complete: bool,
    /// Per model, input tokens per second.
    pub(crate) capacity_input_tps: BTreeMap<String, f64>,
}

/// One model served by a pool with a connected member.
#[derive(Clone, Debug, Serialize)]
pub(crate) struct ModelDebug {
    pub(crate) model: String,
    pub(crate) pools: usize,
    pub(crate) pools_draining: usize,
    pub(crate) drained_pool_share: f64,
    /// Input tokens per second over the pools that report one.
    pub(crate) capacity_input_tps: f64,
    pub(crate) capacity_input_tps_draining: f64,
    pub(crate) drained_capacity_share: Option<f64>,
}

#[derive(Default)]
struct ModelTotals {
    pools: usize,
    pools_draining: usize,
    capacity: f64,
    capacity_draining: f64,
}

// D-API-06 (SRD OBS-05), D-SG-23 (SRD SLO-07, MDL-20, UC-3): the operator view of drains and
// their impact.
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
                reason: applied.map(|applied| applied.reason.clone()),
                deadline: applied.and_then(|applied| applied.deadline_unix_ms.map(rfc3339)),
                default_deadline_ms: applied
                    .filter(|applied| applied.deadline_unix_ms.is_none())
                    .map(|_| snapshot.default_deadline_ms),
                ends_at: applied.and_then(|applied| applied.ends_at_unix_ms.map(rfc3339)),
                first_seen: entry.first_seen_unix_ms.map(rfc3339),
                state: entry.state(now).label(),
                applies: entry.applies(now),
                error: entry.error.clone(),
            }
        })
        .collect();
    let reports = state.pools().pool_reports();
    let models = model_impact(&reports);
    let pools = reports
        .into_iter()
        .map(|report| {
            let draining = report.drain.is_some();
            let complete = report
                .drain
                .as_ref()
                .is_some_and(|drain| now >= drain.deadline_unix_ms || report.in_flight == Some(0));
            PoolDebug {
                pool_id: report.pool_id,
                cluster: report.known.cluster_id,
                region: report.known.region,
                routing_key: report.known.routing_key,
                models: report.known.models.into_iter().collect(),
                members: report.members,
                proxies: report.proxies,
                in_view: report.in_view,
                draining,
                deadline: report
                    .drain
                    .as_ref()
                    .map(|drain| rfc3339(drain.deadline_unix_ms)),
                names: report.drain.map(|drain| drain.names).unwrap_or_default(),
                in_flight: report.in_flight,
                complete,
                capacity_input_tps: report.capacity_input_tps,
            }
        })
        .collect();
    DrainsDebug {
        enabled: drains.is_enabled(),
        synced: drains.is_synced(),
        enforced: drains.is_enforced(),
        sources,
        entries,
        pools,
        models,
        models_without_capacity: state.pools().models_without_capacity(),
    }
}

// D-SG-23 (SRD MDL-20), D-API-06 (SRD OBS-05): the per-model impact, shared by `/debug/state`
// and the operator metrics (`operator_api`), so both report the same numbers.
/// Per model served by a pool with a connected member: those pools, the draining ones, their
/// summed input capacity (pools without a fresh value count 0) and the drained shares. Sorted
/// by model.
pub(crate) fn model_impact(reports: &[PoolReport]) -> Vec<ModelDebug> {
    let mut models: BTreeMap<String, ModelTotals> = BTreeMap::new();
    // D-PRL-09 (SRD PRL-01): a pool its proxies' tunnels hold through a relay outage still serves.
    for report in reports
        .iter()
        .filter(|report| report.members > 0 || report.proxies > 0)
    {
        let draining = report.drain.is_some();
        for model in &report.known.models {
            let totals = models.entry(model.clone()).or_default();
            let capacity = report
                .capacity_input_tps
                .get(model)
                .copied()
                .unwrap_or_default();
            totals.pools += 1;
            totals.capacity += capacity;
            if draining {
                totals.pools_draining += 1;
                totals.capacity_draining += capacity;
            }
        }
    }
    models
        .into_iter()
        .map(|(model, totals)| ModelDebug {
            model,
            pools: totals.pools,
            pools_draining: totals.pools_draining,
            drained_pool_share: share(totals.pools_draining as f64, totals.pools as f64)
                .unwrap_or_default(),
            capacity_input_tps: totals.capacity,
            capacity_input_tps_draining: totals.capacity_draining,
            drained_capacity_share: share(totals.capacity_draining, totals.capacity),
        })
        .collect()
}

/// `part / whole`, `None` when `whole` is not positive.
fn share(part: f64, whole: f64) -> Option<f64> {
    (whole > 0.0).then(|| part / whole)
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::time::Duration;

    use super::*;
    use crate::drains::EntryState;
    use crate::drains::tests::{configmap, enabled, entry_yaml};
    use crate::metrics::StargateMetrics;
    use crate::routing_state::{AdmittedMember, MemberAdmission, MemberAnnouncement};

    fn known_state(label: &str) -> bool {
        EntryState::ALL.iter().any(|state| state.label() == label)
    }

    fn join(state: &StargateState, pool_id: &str, models: &[&str]) -> AdmittedMember {
        let admitted = state
            .pools()
            .admit(
                MemberAdmission {
                    pool_id,
                    replica_id: "r1",
                    incarnation: 1,
                    routing_key: None,
                    declaration_generation: None,
                },
                |_| false,
            )
            .unwrap();
        state.pools().announce(
            &admitted.member,
            MemberAnnouncement {
                models: models.iter().map(|model| (*model).to_owned()).collect(),
                cluster_id: pool_id.split('/').next().unwrap().to_owned(),
                region: "us-west-2".to_owned(),
                ..MemberAnnouncement::default()
            },
        );
        admitted
    }

    // D-API-06 (SRD OBS-05), D-SG-23 (SRD SLO-07, MDL-20, UC-3): the section's shape: an invalid
    // entry, every known pool with its attributes and capacity, a draining pool and its
    // completion, the per-model shares, and a pool remembered after it left the view.
    #[test]
    fn the_drains_section_reports_entries_pools_models_and_completion() {
        let off = drains_debug(&StargateState::new());
        let json = serde_json::to_value(&off).unwrap();
        assert_eq!(json["enabled"], false);
        assert_eq!(json["synced"], true);
        assert_eq!(json["enforced"], true);
        assert_eq!(json["entries"], serde_json::json!([]));
        assert_eq!(json["pools"], serde_json::json!([]));

        let metrics = StargateMetrics::new().unwrap();
        let drains = enabled(Duration::from_secs(300), Some(metrics.clone()));
        let state = Arc::new(StargateState::new_with_metrics(metrics).with_drains(drains.clone()));
        let deadline = unix_now_ms() + 60_000;
        drains.apply_read(
            DrainSourceKind::Managed,
            Some(&configmap(&[
                (
                    "upgrade",
                    entry_yaml("{clusters: [c1]}", Some(deadline), None),
                ),
                ("defaulted", entry_yaml("{clusters: [c9]}", None, None)),
                ("typo", "reason: r\nselect: {region: [x]}".to_owned()),
            ])),
        );
        let drained = join(&state, "c1/ns/pool", &["m", "n"]);
        let _other = join(&state, "c2/ns/pool", &["m"]);
        // D-PRL-09 (SRD PRL-04): in-flight counts and capacity come from the attached proxies.
        let drained_proxy = state.pools().attach_test_proxy("c1/ns/pool", "proxy-1");
        let other_proxy = state.pools().attach_test_proxy("c2/ns/pool", "proxy-1");
        drained_proxy.set_in_flight(Some(2));
        drained_proxy.set_capacity([("m".to_owned(), 1000.0), ("n".to_owned(), 500.0)].into());
        other_proxy.set_in_flight(Some(1));
        other_proxy.set_capacity([("m".to_owned(), 3000.0)].into());

        let json = serde_json::to_value(drains_debug(&state)).unwrap();
        assert_eq!(json["enabled"], true);
        assert_eq!(json["synced"], false, "the break-glass set was not read");
        assert_eq!(json["sources"][0]["configmap"], "l2-drains");
        assert_eq!(json["sources"][0]["synced"], true);
        assert_eq!(json["sources"][1]["synced"], false);
        let entries = json["entries"].as_array().unwrap();
        let names: Vec<&str> = entries
            .iter()
            .map(|entry| entry["name"].as_str().unwrap())
            .collect();
        assert_eq!(names, ["defaulted", "typo", "upgrade"]);
        assert_eq!(entries[0]["deadline"], serde_json::Value::Null);
        assert_eq!(entries[0]["default_deadline_ms"], 300_000);
        let typo = &entries[1];
        assert_eq!(typo["state"], "invalid");
        assert_eq!(typo["applies"], false);
        assert!(
            typo["error"]
                .as_str()
                .unwrap()
                .contains("not a drain entry")
        );
        let upgrade = &entries[2];
        assert_eq!(upgrade["state"], "in_force");
        assert_eq!(upgrade["applies"], true);
        assert_eq!(upgrade["source"], "managed");
        assert_eq!(upgrade["reason"], "test drain");
        assert_eq!(upgrade["deadline"], rfc3339(deadline));
        assert_eq!(upgrade["default_deadline_ms"], serde_json::Value::Null);
        assert_eq!(upgrade["endsAt"], serde_json::Value::Null);
        assert!(upgrade.get("error").is_none());
        for entry in entries {
            assert!(known_state(entry["state"].as_str().unwrap()));
        }

        let pools = json["pools"].as_array().unwrap();
        assert_eq!(pools.len(), 2);
        let pool = &pools[0];
        assert_eq!(pool["pool_id"], "c1/ns/pool");
        assert_eq!(pool["cluster"], "c1");
        assert_eq!(pool["region"], "us-west-2");
        assert_eq!(pool["routing_key"], serde_json::Value::Null);
        assert_eq!(pool["models"], serde_json::json!(["m", "n"]));
        assert_eq!(pool["members"], 1);
        assert_eq!(pool["proxies"], 1);
        assert_eq!(pool["in_view"], true);
        assert_eq!(pool["draining"], true);
        assert_eq!(pool["deadline"], rfc3339(deadline));
        assert_eq!(pool["names"], serde_json::json!(["upgrade"]));
        assert_eq!(pool["in_flight"], 2);
        assert_eq!(pool["complete"], false);
        assert_eq!(
            pool["capacity_input_tps"],
            serde_json::json!({"m": 1000.0, "n": 500.0})
        );
        assert_eq!(pools[1]["draining"], false);
        assert_eq!(pools[1]["complete"], false);

        let models = json["models"].as_array().unwrap();
        assert_eq!(models[0]["model"], "m");
        assert_eq!(models[0]["pools"], 2);
        assert_eq!(models[0]["pools_draining"], 1);
        assert_eq!(models[0]["drained_pool_share"], 0.5);
        assert_eq!(models[0]["capacity_input_tps"], 4000.0);
        assert_eq!(models[0]["capacity_input_tps_draining"], 1000.0);
        assert_eq!(models[0]["drained_capacity_share"], 0.25);
        assert_eq!(models[1]["model"], "n");
        assert_eq!(models[1]["drained_pool_share"], 1.0);
        assert_eq!(json["models_without_capacity"], serde_json::json!(["n"]));

        drained_proxy.set_in_flight(Some(0));
        let json = serde_json::to_value(drains_debug(&state)).unwrap();
        assert_eq!(json["pools"][0]["complete"], true, "nothing in flight");

        // The drained pool's proxy and member leave and its lease expires: it is remembered, and
        // still reported as selected, with nothing in flight.
        assert!(
            state
                .pools()
                .release_proxy(&drained_proxy, Duration::from_secs(30))
                .lease
                .is_none(),
            "the relay member still holds the pool"
        );
        let released = state
            .pools()
            .release(&drained.member, Duration::from_secs(30));
        assert!(
            state
                .pools()
                .expire_lease("c1/ns/pool", released.lease.unwrap(), Duration::ZERO)
        );
        let json = serde_json::to_value(drains_debug(&state)).unwrap();
        let pool = &json["pools"][0];
        assert_eq!(pool["pool_id"], "c1/ns/pool");
        assert_eq!(pool["in_view"], false);
        assert_eq!(pool["members"], 0);
        assert_eq!(pool["models"], serde_json::json!(["m", "n"]));
        assert_eq!(pool["draining"], true);
        assert_eq!(pool["complete"], true);
        assert_eq!(
            json["models"].as_array().unwrap().len(),
            1,
            "only m is served"
        );
        assert_eq!(
            json["models"][0]["pools"], 1,
            "a remembered pool has no capacity"
        );
    }
}
