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

//! The pool view's side of top-down drains: each pool's last known attributes, its drain, and
//! the per-model drain counts.
//!
//! Implements the pool level of SDD 3.4, D-SG-23 (SRD MDL-07, MDL-20, SLO-07, UC-3):
//!
//! - [`KnownPool`]: what drain selectors match (cluster, region, routing key, models), learned
//!   from the pool's members and kept while it has none and after it leaves the view, so a
//!   selected pool stays reported as drained, and a pool that comes back is drained before it
//!   gets a route. It also holds when each entry first selected the pool, for the default
//!   deadline (`drains::set`).
//! - [`PoolDrain`]: a pool's drain as placement and the control sessions see it.
//! - [`DrainCounts`]: per model, the pools with a connected member that serve it and how many
//!   of them drain, kept incrementally from each pool's [`Contribution`]: an event costs
//!   O(models of the pool that changed), never a rescan of the view. A model whose every such
//!   pool drains has no capacity for new conversations (`l2_models_without_capacity`, MDL-20).

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::time::Instant;

use tracing::{info, warn};

use crate::drains::{
    DrainSnapshot, EffectiveDrain, FirstMatched, PoolAttributes, instant_at_unix_ms,
};

/// A pool's effective drain (D-SG-23), published to its members' sessions, which pass the
/// deadline to placement (`PoolDrainDeadline`) and send it to their proxy in a `drain` frame.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct PoolDrain {
    /// When continuing turns stop, on the monotonic clock: fixed when the drain is published.
    pub(crate) deadline: Instant,
    /// The same deadline as the drain entries state it, Unix milliseconds.
    pub(crate) deadline_unix_ms: u64,
    /// Names of the entries that select the pool, sorted.
    pub(crate) names: Vec<String>,
}

impl PoolDrain {
    pub(crate) fn from_effective(drain: EffectiveDrain) -> Self {
        Self {
            deadline: instant_at_unix_ms(drain.deadline_unix_ms),
            deadline_unix_ms: drain.deadline_unix_ms,
            names: drain.names,
        }
    }

    /// Whether this is the same drain as `drain`: the same deadline and names.
    pub(crate) fn same_as(&self, drain: &EffectiveDrain) -> bool {
        self.deadline_unix_ms == drain.deadline_unix_ms && self.names == drain.names
    }
}

// D-SG-23 (SRD MDL-07, UC-3): what selectors match, kept while the pool has no member.
/// A pool's last known attributes for drain selectors, and its first-match times.
#[derive(Clone, Debug, Default)]
pub(crate) struct KnownPool {
    /// `PoolIdentity::cluster_id` of the pool's principal.
    pub(crate) cluster_id: String,
    /// `PoolPrincipal::region`, from the issuer registry.
    pub(crate) region: String,
    /// The routing key the pool's connections are bound to; `None` is unscoped.
    pub(crate) routing_key: Option<String>,
    /// The union of the members' models; the last union while the pool has no member.
    pub(crate) models: BTreeSet<String>,
    /// When each drain entry first selected the pool on this replica (the default deadline).
    pub(crate) first_matched: FirstMatched,
    /// Whether a member announced the pool yet; before that, selectors match nothing.
    pub(crate) announced: bool,
}

impl KnownPool {
    /// The attributes drain selectors match.
    pub(crate) fn attributes<'a>(&'a self, pool_id: &'a str) -> PoolAttributes<'a> {
        PoolAttributes {
            pool_id,
            cluster_id: &self.cluster_id,
            region: &self.region,
            routing_key: self.routing_key.as_deref(),
            models: &self.models,
        }
    }

    /// The pool's drain under `snapshot` at `now_unix_ms`; records new first matches.
    pub(crate) fn evaluate(
        &mut self,
        pool_id: &str,
        snapshot: &DrainSnapshot,
        now_unix_ms: u64,
    ) -> Option<EffectiveDrain> {
        if !self.announced {
            return None;
        }
        let mut first_matched = std::mem::take(&mut self.first_matched);
        let drain = snapshot.evaluate(&self.attributes(pool_id), &mut first_matched, now_unix_ms);
        self.first_matched = first_matched;
        drain
    }
}

/// What one pool counts for in [`DrainCounts`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct Contribution {
    /// Models the pool's connected members serve; empty while it has none.
    pub(crate) models: BTreeSet<String>,
    /// Whether the pool's drain is in force.
    pub(crate) draining: bool,
}

#[derive(Clone, Copy, Debug, Default)]
struct ModelCount {
    pools: usize,
    draining: usize,
}

impl ModelCount {
    fn without_capacity(self) -> bool {
        self.pools > 0 && self.draining == self.pools
    }
}

// D-SG-23 (SRD MDL-20, SLO-07): the drain gauges, kept incrementally.
/// Draining pools, and per model the pools with a connected member that serve it and the
/// draining ones among them.
#[derive(Debug, Default)]
pub(crate) struct DrainCounts {
    models: HashMap<String, ModelCount>,
    draining_pools: usize,
    without_capacity: BTreeSet<String>,
}

impl DrainCounts {
    /// Replaces one pool's contribution `before` with `after`; logs the models that lose or
    /// regain capacity for new conversations.
    pub(crate) fn update(&mut self, before: &Contribution, after: &Contribution) {
        if before == after {
            return;
        }
        if before.draining != after.draining {
            if after.draining {
                self.draining_pools += 1;
            } else {
                self.draining_pools = self.draining_pools.saturating_sub(1);
            }
        }
        let touched: BTreeSet<&String> = before.models.union(&after.models).collect();
        for model in touched {
            let count = self.models.entry(model.clone()).or_default();
            if before.models.contains(model) {
                count.pools = count.pools.saturating_sub(1);
                if before.draining {
                    count.draining = count.draining.saturating_sub(1);
                }
            }
            if after.models.contains(model) {
                count.pools += 1;
                if after.draining {
                    count.draining += 1;
                }
            }
            let without = count.without_capacity();
            if count.pools == 0 {
                self.models.remove(model);
            }
            if without && self.without_capacity.insert(model.clone()) {
                warn!(
                    model_id = %model,
                    "every pool serving this model drains: no capacity for new conversations"
                );
            } else if !without && self.without_capacity.remove(model) {
                info!(model_id = %model, "the model has a pool that does not drain again");
            }
        }
    }

    /// Pools in the view whose drain is in force.
    pub(crate) fn draining_pools(&self) -> usize {
        self.draining_pools
    }

    /// Models whose every pool with a connected member drains, sorted.
    pub(crate) fn without_capacity(&self) -> &BTreeSet<String> {
        &self.without_capacity
    }
}

/// One pool, as `/debug/state` reports it (D-SG-23, D-API-06).
#[derive(Clone, Debug, PartialEq)]
pub(crate) struct PoolReport {
    pub(crate) pool_id: String,
    /// Whether the pool is in the view (members, or its lease runs); `false` for a pool that
    /// left the view and is only remembered.
    pub(crate) in_view: bool,
    pub(crate) known: KnownPoolAttributes,
    /// Relay replicas holding an accepted control stream here (D-PRL-09).
    pub(crate) members: usize,
    /// Proxy replicas whose serving tunnel is attached here (D-PRL-09).
    pub(crate) proxies: usize,
    pub(crate) drain: Option<PoolDrain>,
    /// The attached proxies' running requests, summed (saturating); `None` when a proxy's count
    /// is not known.
    pub(crate) in_flight: Option<u64>,
    /// Per model, the attached proxies' reported input capacity, tokens per second, summed.
    pub(crate) capacity_input_tps: BTreeMap<String, f64>,
    /// Per model, the relay members announcing it (D-API-06).
    pub(crate) members_by_model: BTreeMap<String, usize>,
    /// The oldest value held per signal over the attached proxies (D-API-06, D-OBS-04); none
    /// for a remembered pool.
    pub(crate) view: super::view_age::ViewObservations,
    /// Per signal (`view_age::VIEW_SIGNALS` order), the attached proxy and announced-model pairs
    /// that hold no value.
    pub(crate) view_missing: [usize; 2],
}

/// The attributes part of [`KnownPool`], without the first-match times.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct KnownPoolAttributes {
    pub(crate) cluster_id: String,
    pub(crate) region: String,
    pub(crate) routing_key: Option<String>,
    pub(crate) models: BTreeSet<String>,
}

impl From<&KnownPool> for KnownPoolAttributes {
    fn from(known: &KnownPool) -> Self {
        Self {
            cluster_id: known.cluster_id.clone(),
            region: known.region.clone(),
            routing_key: known.routing_key.clone(),
            models: known.models.clone(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn contribution(models: &[&str], draining: bool) -> Contribution {
        Contribution {
            models: models.iter().map(|model| (*model).to_owned()).collect(),
            draining,
        }
    }

    // D-SG-23 (SRD MDL-20): counts follow each pool's contribution; a model is without
    // capacity while every pool serving it drains.
    #[test]
    fn counts_follow_contributions() {
        let mut counts = DrainCounts::default();
        let none = Contribution::default();
        let p = contribution(&["m", "n"], false);
        let q = contribution(&["m"], false);
        counts.update(&none, &p);
        counts.update(&none, &q);
        assert_eq!(counts.draining_pools(), 0);
        assert!(counts.without_capacity().is_empty());

        let p_draining = contribution(&["m", "n"], true);
        counts.update(&p, &p_draining);
        assert_eq!(counts.draining_pools(), 1);
        assert_eq!(
            counts.without_capacity().iter().collect::<Vec<_>>(),
            ["n"],
            "q still serves m"
        );
        let q_draining = contribution(&["m"], true);
        counts.update(&q, &q_draining);
        assert_eq!(counts.without_capacity().len(), 2);

        // q's members leave; it still drains (memberless), but serves nothing.
        let q_gone = contribution(&[], true);
        counts.update(&q_draining, &q_gone);
        assert_eq!(counts.draining_pools(), 2);
        assert_eq!(
            counts.without_capacity().len(),
            2,
            "p drains and serves both"
        );
        counts.update(&p_draining, &p);
        assert!(counts.without_capacity().is_empty());
        counts.update(&q_gone, &none);
        counts.update(&p, &none);
        assert_eq!(counts.draining_pools(), 0);
        assert!(
            counts.models.is_empty(),
            "no entry is kept for a model no pool serves"
        );
    }
}
