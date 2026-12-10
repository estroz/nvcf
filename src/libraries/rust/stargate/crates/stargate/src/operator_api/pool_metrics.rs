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

//! The pool and model series of the operator read API, computed from the pool view at scrape
//! time.
//!
//! Implements the metrics of SDD 3.8, D-API-06 (SRD OBS-05, SEC-L2-09), with the view age of
//! SDD 4.6, D-OBS-04 (SRD OBS-04, SLO-05) and the drain impact of SDD 3.4, D-SG-23 (SRD MDL-20,
//! SLO-07). Names carry the metrics prefix (`stargate_` by default):
//!
//! | Series | Labels | Value |
//! |---|---|---|
//! | `l2_pool_info` | `pool_id`, `cluster`, `region`, `routing_key`, `model` | 1 for every pool in the view (members, or its lease running) and each of its models |
//! | `l2_pool_capacity_input_tps` | `pool_id`, `model` | The attached proxy replicas' input capacity, tokens per second, summed (fresh `max_input_tps`, else `last_mean_input_tps`, from the relays' newest fresh entry); absent while none has a fresh value |
//! | `l2_pool_draining` | `pool_id`, `model` | 1 while a drain entry in force selects the pool (drains apply to the whole pool), else 0 |
//! | `l2_pool_members` | `pool_id`, `model` | Members (relay replicas' control streams) announcing the model |
//! | `l2_pool_tunnels` | `pool_id`, `model` | The pool's open serving tunnels on this replica (tunnels carry every model of the pool) |
//! | `l2_pool_view_age_seconds` | `pool_id`, `signal` (`readiness`, `load`) | Age of the oldest value used for the pool, over its attached proxy replicas and models; absent with no value |
//! | `l2_pool_view_missing` | `pool_id`, `signal` | Attached proxy and announced-model pairs holding no value for the signal (a proxy without a fresh relay entry holds none); 0 when every one does |
//! | `l2_model_pools` | `model` | Pools held by a relay member or an attached proxy that serve the model |
//! | `l2_model_pools_draining` | `model` | Of those, the draining ones |
//! | `l2_model_drained_pool_share` | `model` | Draining over serving pools, 0 to 1 |
//! | `l2_model_capacity_input_tps` | `model` | Input capacity of the serving pools, tokens per second (a pool without a fresh value counts 0) |
//! | `l2_model_capacity_input_tps_draining` | `model` | Of which in draining pools |
//! | `l2_model_drained_capacity_share` | `model` | Draining over serving capacity, 0 to 1; absent when no capacity is reported |
//! | `l2_model_without_capacity` | `model` | 1 when every serving pool drains (MDL-20), else 0 |
//!
//! The per-model numbers are those of `/debug/state` `drains.models` (`drains::debug::
//! model_impact`), so the GitOps impact check reads the same values from the global metrics
//! view as from every replica's `/debug/state`. Coverage gaps (`pool_coverage_missing_stargates`,
//! `pool_coverage_split`, D-DSC-05) and the drain metrics (`l2_drain_*`, `l2_pools_draining`,
//! `l2_models_without_capacity`, D-SG-23) are kept where they are computed.
//!
//! Labels (SEC-L2-09): `pool_id` is the authenticated principal's pool ID; `cluster` and
//! `region` come from its issuer registry entry; `routing_key` is the key the registry binds the
//! pool to (`""` for unscoped); `model` is an announced model that the namespace's `models`
//! allowlist admits (D-SEC-07). Nothing comes from a request, a conversation or a frame field
//! the registry does not bound, so clients cannot add series.
//!
//! Design note (D-API-06): series are computed when scraped, from one copy of the pool view
//! (`PoolView::pool_reports_in_view`, the copy `/debug/state` uses without the remembered pools),
//! so a pool that leaves the view leaves every series at the next scrape, with no stale value; a
//! scrape costs O(pools x models). A pool the replica remembers after it left the view (for
//! drains) is not exported: it has no members, tunnels or capacity here, and skipping it spares
//! each scrape up to 4096 drain evaluations.
//!
//! Design note (D-API-06, D-SEC-07): with `models: ["*"]` in a namespace, or the test escape
//! hatch `--allow-undeclared-models`, the `model` label is bounded only by what the pool
//! announces (pool-link caps the models per hello), not by a registry list.
//!
//! Design note (D-API-06): the SDD names the pool's attributes `cluster` and `region`, which are
//! also common names for the scraping side's own labels. A target label of the same name (scrape
//! configuration or relabelling, `honor_labels: false`) makes Prometheus rename the series'
//! label to `exported_cluster` / `exported_region`; an external label of the same name leaves
//! the series' value in Prometheus, while Thanos and Mimir apply their own conflict rules. The
//! scraping side must name its own cluster and region otherwise (for example
//! `stargate_cluster`, `stargate_region`) or scrape with `honor_labels: true`; readers that
//! select by these labels (the drain impact job) fail closed on an empty or `exported_*` one.
//!
//! Design note (D-OBS-04): a value never received has no age, so `l2_pool_view_age_seconds`
//! alone would make a pool with a silent proxy or model look fresh; `l2_pool_view_missing`
//! counts the proxy and model pairs without a value, and an SLO-05 sample is fresh only when
//! it is 0 and the age is below the freshness window (`routing_state::view_age`).
//!
//! These series name pools, models and routing keys, and the metrics port has no
//! authentication: it must be reachable only by the collector (SRD SEC-L2-09), or the series
//! are served only on the restricted operator listener (`--pool-metrics-listener operator`).

use std::sync::{Arc, Weak};
use std::time::Instant;

use parking_lot::Mutex;
use prometheus::core::{Collector, Desc};
use prometheus::proto::MetricFamily;
use prometheus::{GaugeVec, IntGaugeVec, Opts, Registry};

use crate::drains::debug::model_impact;
use crate::routing_state::{StargateState, VIEW_SIGNALS};

/// The pool and model series, filled from the pool view on every scrape.
pub(crate) struct PoolMetricsCollector {
    /// The state owns the metrics registry, which owns this collector: a strong reference
    /// would cycle.
    state: Weak<StargateState>,
    /// Serializes scrapes: each one resets and refills the vectors.
    collecting: Mutex<()>,
    pool_info: IntGaugeVec,
    pool_capacity: GaugeVec,
    pool_draining: IntGaugeVec,
    pool_members: IntGaugeVec,
    pool_tunnels: IntGaugeVec,
    pool_view_age: GaugeVec,
    pool_view_missing: IntGaugeVec,
    model_pools: IntGaugeVec,
    model_pools_draining: IntGaugeVec,
    model_drained_pool_share: GaugeVec,
    model_capacity: GaugeVec,
    model_capacity_draining: GaugeVec,
    model_drained_capacity_share: GaugeVec,
    model_without_capacity: IntGaugeVec,
}

const POOL_MODEL: [&str; 2] = ["pool_id", "model"];
const MODEL: [&str; 1] = ["model"];

// D-API-06 (SRD OBS-05, SEC-L2-09): the pool and model series of the operator read API.
/// Registers the pool and model series of `state`'s pool view, named with `prefix`, in
/// `registry`: the metrics port's (`StargateMetrics::registry`) or the operator listener's.
pub(crate) fn register_pool_metrics(
    registry: &Registry,
    prefix: &str,
    state: &Arc<StargateState>,
) -> anyhow::Result<()> {
    registry.register(Box::new(PoolMetricsCollector::new(prefix, state)?))?;
    Ok(())
}

impl PoolMetricsCollector {
    fn new(prefix: &str, state: &Arc<StargateState>) -> anyhow::Result<Self> {
        let opts = |name: &str, help: &str| Opts::new(format!("{prefix}{name}"), help);
        Ok(Self {
            state: Arc::downgrade(state),
            collecting: Mutex::new(()),
            pool_info: IntGaugeVec::new(
                opts(
                    "l2_pool_info",
                    "1 for every pool in this replica's view and each of its models, with the \
                     pool's cluster, region and routing key from the issuer registry",
                ),
                &["pool_id", "cluster", "region", "routing_key", "model"],
            )?,
            pool_capacity: GaugeVec::new(
                opts(
                    "l2_pool_capacity_input_tps",
                    "A pool's input capacity for a model, input tokens per second, summed over \
                     its members; absent while no member reports a fresh value",
                ),
                &POOL_MODEL,
            )?,
            pool_draining: IntGaugeVec::new(
                opts(
                    "l2_pool_draining",
                    "1 while a drain entry in force selects the pool, else 0",
                ),
                &POOL_MODEL,
            )?,
            pool_members: IntGaugeVec::new(
                opts(
                    "l2_pool_members",
                    "Pool proxy replicas holding an accepted control stream here that announce \
                     the model",
                ),
                &POOL_MODEL,
            )?,
            pool_tunnels: IntGaugeVec::new(
                opts(
                    "l2_pool_tunnels",
                    "The pool's open serving tunnels on this replica",
                ),
                &POOL_MODEL,
            )?,
            pool_view_age: GaugeVec::new(
                opts(
                    "l2_pool_view_age_seconds",
                    "Age of the oldest value this replica holds for the pool, by signal \
                     (readiness: status and admission; load: stats)",
                ),
                &["pool_id", "signal"],
            )?,
            pool_view_missing: IntGaugeVec::new(
                opts(
                    "l2_pool_view_missing",
                    "Member and announced-model pairs of the pool holding no value for the signal; \
                     a view age sample is fresh only when this is 0",
                ),
                &["pool_id", "signal"],
            )?,
            model_pools: IntGaugeVec::new(
                opts(
                    "l2_model_pools",
                    "Pools with a connected member that serve the model",
                ),
                &MODEL,
            )?,
            model_pools_draining: IntGaugeVec::new(
                opts(
                    "l2_model_pools_draining",
                    "Pools with a connected member that serve the model and drain",
                ),
                &MODEL,
            )?,
            model_drained_pool_share: GaugeVec::new(
                opts(
                    "l2_model_drained_pool_share",
                    "Draining pools over the pools serving the model, 0 to 1",
                ),
                &MODEL,
            )?,
            model_capacity: GaugeVec::new(
                opts(
                    "l2_model_capacity_input_tps",
                    "Input capacity of the pools serving the model, input tokens per second",
                ),
                &MODEL,
            )?,
            model_capacity_draining: GaugeVec::new(
                opts(
                    "l2_model_capacity_input_tps_draining",
                    "Input capacity of the draining pools serving the model, input tokens per \
                     second",
                ),
                &MODEL,
            )?,
            model_drained_capacity_share: GaugeVec::new(
                opts(
                    "l2_model_drained_capacity_share",
                    "Draining capacity over the capacity serving the model, 0 to 1; absent \
                     when no capacity is reported",
                ),
                &MODEL,
            )?,
            model_without_capacity: IntGaugeVec::new(
                opts(
                    "l2_model_without_capacity",
                    "1 while every pool serving the model drains (no capacity for new \
                     conversations), else 0",
                ),
                &MODEL,
            )?,
        })
    }

    fn int_vecs(&self) -> [&IntGaugeVec; 8] {
        [
            &self.pool_info,
            &self.pool_draining,
            &self.pool_members,
            &self.pool_tunnels,
            &self.pool_view_missing,
            &self.model_pools,
            &self.model_pools_draining,
            &self.model_without_capacity,
        ]
    }

    fn float_vecs(&self) -> [&GaugeVec; 6] {
        [
            &self.pool_capacity,
            &self.pool_view_age,
            &self.model_drained_pool_share,
            &self.model_capacity,
            &self.model_capacity_draining,
            &self.model_drained_capacity_share,
        ]
    }

    /// Sets every series from `state` at `now`; the vectors are empty before.
    fn fill(&self, state: &StargateState, now: Instant) {
        let reports = state.pools().pool_reports_in_view();
        let tunnels = state.pools().tunnels().snapshot();
        for report in &reports {
            let pool_id = report.pool_id.as_str();
            let known = &report.known;
            let routing_key = known.routing_key.as_deref().unwrap_or("");
            let draining = i64::from(report.drain.is_some());
            let pool_tunnels = count(tunnels.get(pool_id).copied().unwrap_or(0));
            for model in &known.models {
                let pool_model = [pool_id, model.as_str()];
                self.pool_info
                    .with_label_values(&[
                        pool_id,
                        known.cluster_id.as_str(),
                        known.region.as_str(),
                        routing_key,
                        model.as_str(),
                    ])
                    .set(1);
                if let Some(tps) = report.capacity_input_tps.get(model) {
                    self.pool_capacity.with_label_values(&pool_model).set(*tps);
                }
                self.pool_draining
                    .with_label_values(&pool_model)
                    .set(draining);
                self.pool_members.with_label_values(&pool_model).set(count(
                    report.members_by_model.get(model).copied().unwrap_or(0),
                ));
                self.pool_tunnels
                    .with_label_values(&pool_model)
                    .set(pool_tunnels);
            }
            // D-OBS-04 (SRD SLO-05): the view age per pool and signal, and the values missing
            // from it.
            for ((signal, age), missing) in VIEW_SIGNALS
                .iter()
                .zip(report.view.ages(now))
                .zip(report.view_missing)
            {
                if let Some(age) = age {
                    self.pool_view_age
                        .with_label_values(&[pool_id, signal])
                        .set(age.as_secs_f64());
                }
                self.pool_view_missing
                    .with_label_values(&[pool_id, signal])
                    .set(count(missing));
            }
        }
        // D-SG-23 (SRD MDL-20): the per-model impact, as `/debug/state` `drains.models`.
        for model in model_impact(&reports) {
            let label = [model.model.as_str()];
            self.model_pools
                .with_label_values(&label)
                .set(count(model.pools));
            self.model_pools_draining
                .with_label_values(&label)
                .set(count(model.pools_draining));
            self.model_drained_pool_share
                .with_label_values(&label)
                .set(model.drained_pool_share);
            self.model_capacity
                .with_label_values(&label)
                .set(model.capacity_input_tps);
            self.model_capacity_draining
                .with_label_values(&label)
                .set(model.capacity_input_tps_draining);
            if let Some(share) = model.drained_capacity_share {
                self.model_drained_capacity_share
                    .with_label_values(&label)
                    .set(share);
            }
            self.model_without_capacity
                .with_label_values(&label)
                .set(i64::from(
                    model.pools > 0 && model.pools_draining == model.pools,
                ));
        }
    }
}

fn count(value: usize) -> i64 {
    value.try_into().unwrap_or(i64::MAX)
}

impl Collector for PoolMetricsCollector {
    fn desc(&self) -> Vec<&Desc> {
        let mut descs: Vec<&Desc> = self
            .int_vecs()
            .into_iter()
            .flat_map(|vec| vec.desc())
            .collect();
        descs.extend(self.float_vecs().into_iter().flat_map(|vec| vec.desc()));
        descs
    }

    fn collect(&self) -> Vec<MetricFamily> {
        let _scrape = self.collecting.lock();
        for vec in self.int_vecs() {
            vec.reset();
        }
        for vec in self.float_vecs() {
            vec.reset();
        }
        if let Some(state) = self.state.upgrade() {
            self.fill(&state, Instant::now());
        }
        let mut families: Vec<MetricFamily> = self
            .int_vecs()
            .into_iter()
            .flat_map(|vec| vec.collect())
            .collect();
        families.extend(self.float_vecs().into_iter().flat_map(|vec| vec.collect()));
        families
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::time::Duration;

    use super::*;
    use crate::drains::DrainSourceKind;
    use crate::drains::tests::{configmap, enabled, entry_yaml};
    use crate::metrics::StargateMetrics;
    use crate::routing_state::{
        AdmittedMember, MemberAdmission, MemberAnnouncement, Observation, ViewObservations,
    };

    fn join(
        state: &StargateState,
        pool_id: &str,
        replica_id: &str,
        routing_key: Option<&str>,
        models: &[&str],
    ) -> AdmittedMember {
        let admitted = state
            .pools()
            .admit(
                MemberAdmission {
                    pool_id,
                    replica_id,
                    incarnation: 1,
                    routing_key,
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

    /// The labels of each series, in the order the module docs list them.
    fn label_names(name: &str) -> &'static [&'static str] {
        match name {
            "l2_pool_info" => &["pool_id", "cluster", "region", "routing_key", "model"],
            "l2_pool_view_age_seconds" | "l2_pool_view_missing" => &["pool_id", "signal"],
            name if name.starts_with("l2_pool_") => &POOL_MODEL,
            _ => &MODEL,
        }
    }

    /// `stargate_<name>` series: label values in [`label_names`] order, joined by `|`, to value.
    /// Fails on a series with other labels.
    fn series(metrics: &StargateMetrics, name: &str) -> BTreeMap<String, f64> {
        let names = label_names(name);
        let family_name = format!("stargate_{name}");
        metrics
            .registry()
            .gather()
            .into_iter()
            .filter(|family| family.name() == family_name)
            .flat_map(|family| family.get_metric().to_vec())
            .map(|metric| {
                let labels = metric.get_label();
                assert_eq!(labels.len(), names.len(), "{name} labels");
                let values: Vec<&str> = names
                    .iter()
                    .map(|wanted| {
                        labels
                            .iter()
                            .find(|label| label.name() == *wanted)
                            .unwrap_or_else(|| panic!("{name} has no {wanted} label"))
                            .value()
                    })
                    .collect();
                (values.join("|"), metric.get_gauge().value())
            })
            .collect()
    }

    fn values(pairs: &[(&str, f64)]) -> BTreeMap<String, f64> {
        pairs
            .iter()
            .map(|(labels, value)| ((*labels).to_owned(), *value))
            .collect()
    }

    fn observed(age_secs: u64) -> Option<Observation> {
        Some(Observation {
            received_at: Instant::now(),
            age_at_receipt: Duration::from_secs(age_secs),
        })
    }

    // D-API-06 (SRD OBS-05, SEC-L2-09), D-OBS-04 (SRD SLO-05), D-SG-23 (SRD MDL-20): every pool
    // in the view and model gets its info, capacity, draining, members and tunnels; each pool
    // its view age per signal; each model its pools, shares and capacity. Labels come only from
    // the principals' attributes and the declared models, and a pool that leaves the view
    // leaves every series.
    #[test]
    fn pool_and_model_series_follow_the_pool_view() {
        let metrics = StargateMetrics::new().unwrap();
        let drains = enabled(Duration::from_secs(300), Some(metrics.clone()));
        let state =
            Arc::new(StargateState::new_with_metrics(metrics.clone()).with_drains(drains.clone()));
        register_pool_metrics(&metrics.registry(), metrics.prefix(), &state).unwrap();
        drains.apply_read(
            DrainSourceKind::Managed,
            Some(&configmap(&[(
                "upgrade",
                entry_yaml("{clusters: [c1]}", None, None),
            )])),
        );
        drains.apply_read(DrainSourceKind::BreakGlass, None);

        let _r1 = join(&state, "c1/ns/pool", "r1", Some("tenant-a"), &["m", "n"]);
        let _r2 = join(&state, "c1/ns/pool", "r2", Some("tenant-a"), &["m"]);
        let other = join(&state, "c2/ns/pool", "r1", None, &["m"]);
        // D-PRL-09 (SRD PRL-04): capacity and view age come from the attached proxy replicas.
        let p1 = state.pools().attach_test_proxy("c1/ns/pool", "p1");
        let p2 = state.pools().attach_test_proxy("c1/ns/pool", "p2");
        let other_proxy = state.pools().attach_test_proxy("c2/ns/pool", "p1");
        p1.set_capacity([("m".to_owned(), 1000.0), ("n".to_owned(), 500.0)].into());
        p2.set_capacity([("m".to_owned(), 500.0)].into());
        other_proxy.set_capacity([("m".to_owned(), 3000.0)].into());
        p1.set_observed(ViewObservations {
            readiness: observed(2),
            load: observed(5),
            readiness_held: 2,
            load_held: 1,
        });
        p2.set_observed(ViewObservations {
            readiness: observed(1),
            load: None,
            readiness_held: 1,
            load_held: 0,
        });
        let tunnels = state.pools().tunnels();
        let _tunnels = [
            tunnels.track("c1/ns/pool"),
            tunnels.track("c1/ns/pool"),
            tunnels.track("c2/ns/pool"),
        ];

        assert_eq!(
            series(&metrics, "l2_pool_info"),
            values(&[
                ("c1/ns/pool|c1|us-west-2|tenant-a|m", 1.0),
                ("c1/ns/pool|c1|us-west-2|tenant-a|n", 1.0),
                ("c2/ns/pool|c2|us-west-2||m", 1.0),
            ]),
            "labels: pool_id, cluster, region, routing_key, model"
        );
        assert_eq!(
            series(&metrics, "l2_pool_capacity_input_tps"),
            values(&[
                ("c1/ns/pool|m", 1500.0),
                ("c1/ns/pool|n", 500.0),
                ("c2/ns/pool|m", 3000.0),
            ])
        );
        assert_eq!(
            series(&metrics, "l2_pool_draining"),
            values(&[
                ("c1/ns/pool|m", 1.0),
                ("c1/ns/pool|n", 1.0),
                ("c2/ns/pool|m", 0.0),
            ])
        );
        assert_eq!(
            series(&metrics, "l2_pool_members"),
            values(&[
                ("c1/ns/pool|m", 2.0),
                ("c1/ns/pool|n", 1.0),
                ("c2/ns/pool|m", 1.0),
            ])
        );
        assert_eq!(
            series(&metrics, "l2_pool_tunnels"),
            values(&[
                ("c1/ns/pool|m", 2.0),
                ("c1/ns/pool|n", 2.0),
                ("c2/ns/pool|m", 1.0),
            ])
        );
        let ages = series(&metrics, "l2_pool_view_age_seconds");
        assert_eq!(
            ages.keys().collect::<Vec<_>>(),
            ["c1/ns/pool|load", "c1/ns/pool|readiness"],
            "a pool with no value has no view age"
        );
        assert!(
            (2.0..3.0).contains(&ages["c1/ns/pool|readiness"]),
            "the oldest member's"
        );
        assert!((5.0..6.0).contains(&ages["c1/ns/pool|load"]));
        // D-OBS-04 (SRD SLO-05): values a proxy replica never got for a pool model are counted:
        // p1 holds no load for one of c1's two models, p2 no readiness for one and no load for
        // either; c2's proxy holds nothing.
        assert_eq!(
            series(&metrics, "l2_pool_view_missing"),
            values(&[
                ("c1/ns/pool|load", 3.0),
                ("c1/ns/pool|readiness", 1.0),
                ("c2/ns/pool|load", 1.0),
                ("c2/ns/pool|readiness", 1.0),
            ])
        );

        assert_eq!(
            series(&metrics, "l2_model_pools"),
            values(&[("m", 2.0), ("n", 1.0)])
        );
        assert_eq!(
            series(&metrics, "l2_model_pools_draining"),
            values(&[("m", 1.0), ("n", 1.0)])
        );
        assert_eq!(
            series(&metrics, "l2_model_drained_pool_share"),
            values(&[("m", 0.5), ("n", 1.0)])
        );
        assert_eq!(
            series(&metrics, "l2_model_capacity_input_tps"),
            values(&[("m", 4500.0), ("n", 500.0)])
        );
        assert_eq!(
            series(&metrics, "l2_model_capacity_input_tps_draining"),
            values(&[("m", 1500.0), ("n", 500.0)])
        );
        assert_eq!(
            series(&metrics, "l2_model_drained_capacity_share"),
            values(&[("m", 1500.0 / 4500.0), ("n", 1.0)])
        );
        assert_eq!(
            series(&metrics, "l2_model_without_capacity"),
            values(&[("m", 0.0), ("n", 1.0)])
        );

        // c2's only proxy and member leave and its lease expires: none of its series remain, and
        // m is served by the draining pool only.
        state
            .pools()
            .release_proxy(&other_proxy, Duration::from_secs(30));
        let released = state
            .pools()
            .release(&other.member, Duration::from_secs(30));
        assert!(
            state
                .pools()
                .expire_lease("c2/ns/pool", released.lease.unwrap(), Duration::ZERO)
        );
        for name in [
            "l2_pool_info",
            "l2_pool_capacity_input_tps",
            "l2_pool_draining",
            "l2_pool_members",
            "l2_pool_tunnels",
        ] {
            assert!(
                series(&metrics, name)
                    .keys()
                    .all(|labels| !labels.starts_with("c2/")),
                "{name} kept the departed pool"
            );
        }
        assert_eq!(
            series(&metrics, "l2_model_without_capacity"),
            values(&[("m", 1.0), ("n", 1.0)])
        );
    }

    // D-API-06 (SRD OBS-05), D-SG-23 (SRD MDL-20): the model series are `/debug/state`'s
    // `drains.models`, number for number (absent where the share is null), and the models with
    // `l2_model_without_capacity` 1 are `drains.models_without_capacity`, as many as the
    // incrementally kept `l2_models_without_capacity` counts.
    #[test]
    fn model_series_match_the_debug_state_impact() {
        let metrics = StargateMetrics::new().unwrap();
        let drains = enabled(Duration::from_secs(300), Some(metrics.clone()));
        let state =
            Arc::new(StargateState::new_with_metrics(metrics.clone()).with_drains(drains.clone()));
        register_pool_metrics(&metrics.registry(), metrics.prefix(), &state).unwrap();
        drains.apply_read(
            DrainSourceKind::Managed,
            Some(&configmap(&[(
                "two",
                entry_yaml("{clusters: [c1, c3]}", None, None),
            )])),
        );
        drains.apply_read(DrainSourceKind::BreakGlass, None);
        let _c1 = join(&state, "c1/ns/pool", "r1", None, &["m", "n"]);
        let _c2 = join(&state, "c2/ns/pool", "r1", None, &["m"]);
        let _c3 = join(&state, "c3/ns/pool", "r1", None, &["n", "o"]);
        state
            .pools()
            .attach_test_proxy("c1/ns/pool", "p1")
            .set_capacity([("m".to_owned(), 1000.0), ("n".to_owned(), 400.0)].into());
        state
            .pools()
            .attach_test_proxy("c2/ns/pool", "p1")
            .set_capacity([("m".to_owned(), 3000.0)].into());

        let debug = serde_json::to_value(crate::drains::debug::drains_debug(&state)).unwrap();
        let models = debug["models"].as_array().unwrap();
        assert_eq!(models.len(), 3);
        for (field, name) in [
            ("pools", "l2_model_pools"),
            ("pools_draining", "l2_model_pools_draining"),
            ("drained_pool_share", "l2_model_drained_pool_share"),
            ("capacity_input_tps", "l2_model_capacity_input_tps"),
            (
                "capacity_input_tps_draining",
                "l2_model_capacity_input_tps_draining",
            ),
            ("drained_capacity_share", "l2_model_drained_capacity_share"),
        ] {
            let expected: BTreeMap<String, f64> = models
                .iter()
                .filter_map(|model| {
                    let value = model[field].as_f64()?;
                    Some((model["model"].as_str().unwrap().to_owned(), value))
                })
                .collect();
            assert_eq!(
                series(&metrics, name),
                expected,
                "{name} vs drains.models {field}"
            );
        }
        assert!(
            !series(&metrics, "l2_model_drained_capacity_share").contains_key("o"),
            "o reports no capacity: null in /debug/state, absent here"
        );

        let without: Vec<String> = series(&metrics, "l2_model_without_capacity")
            .into_iter()
            .filter(|(_, value)| *value == 1.0)
            .map(|(model, _)| model)
            .collect();
        assert_eq!(without, ["n", "o"]);
        assert_eq!(
            serde_json::to_value(&without).unwrap(),
            debug["models_without_capacity"]
        );
        let incremental = metrics
            .registry()
            .gather()
            .into_iter()
            .find(|family| family.name() == "stargate_l2_models_without_capacity")
            .map(|family| family.get_metric()[0].get_gauge().value())
            .unwrap();
        assert_eq!(incremental, without.len() as f64);
    }

    // D-API-06 (SRD OBS-05): a model without a fresh capacity value has no pool capacity series
    // and no drained capacity share; a pool in its lease keeps its info with no members.
    #[test]
    fn unknown_capacity_and_leased_pools() {
        let metrics = StargateMetrics::new().unwrap();
        let state = Arc::new(StargateState::new_with_metrics(metrics.clone()));
        register_pool_metrics(&metrics.registry(), metrics.prefix(), &state).unwrap();
        let member = join(&state, "c1/ns/pool", "r1", None, &["m"]);
        assert!(series(&metrics, "l2_pool_capacity_input_tps").is_empty());
        assert!(series(&metrics, "l2_model_drained_capacity_share").is_empty());
        assert_eq!(
            series(&metrics, "l2_model_drained_pool_share"),
            values(&[("m", 0.0)])
        );
        assert_eq!(
            series(&metrics, "l2_model_without_capacity"),
            values(&[("m", 0.0)]),
            "drains off: nothing drains"
        );

        state
            .pools()
            .release(&member.member, Duration::from_secs(30));
        assert_eq!(
            series(&metrics, "l2_pool_info"),
            values(&[("c1/ns/pool|c1|us-west-2||m", 1.0)]),
            "known while its lease runs"
        );
        assert_eq!(
            series(&metrics, "l2_pool_members"),
            values(&[("c1/ns/pool|m", 0.0)])
        );
        assert!(
            series(&metrics, "l2_model_pools").is_empty(),
            "a pool with no member serves nothing"
        );
    }

    // D-API-06 (SRD OBS-05): the collector holds the state weakly (the state owns the registry);
    // once the state is gone a scrape has none of these series and does not fail.
    #[test]
    fn a_dropped_state_yields_no_series() {
        let metrics = StargateMetrics::new().unwrap();
        let state = Arc::new(StargateState::new_with_metrics(metrics.clone()));
        register_pool_metrics(&metrics.registry(), metrics.prefix(), &state).unwrap();
        let _member = join(&state, "c1/ns/pool", "r1", None, &["m"]);
        assert_eq!(series(&metrics, "l2_pool_info").len(), 1);
        drop(_member);
        drop(state);
        assert!(series(&metrics, "l2_pool_info").is_empty());
        assert!(series(&metrics, "l2_model_pools").is_empty());
    }
}
