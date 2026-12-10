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

//! Pylon's load source for the accounting feed: this replica's accounting of each declared model,
//! read from the runtime state that Pylon's stats collector and queue admission keep (SDD 3.5,
//! D-PXY-15, D-PXY-03, D-PXY-04; SDD 3.6, D-PRL-05, D-PRL-08).
//!
//! Implements:
//! - D-PXY-15 (SRD PXY-07, PRL-07, PRL-10): the feed reports, per model, the requests queued and
//!   in flight by phase, the token rates, the queue-time estimates by priority, the admission
//!   state, the readiness and the max engine concurrency as this replica sees it. pool-link's
//!   `feed::FeedServer` reads it for every report on every relay connection, at most once per
//!   coalescing window (50 ms) and once per heartbeat (1 s).
//! - D-PRL-05 (SRD PRL-07, PRL-09): the load is the proxy's own accounting. Pylon's stats
//!   collector (request observations, the engine stats stream when present, KV polling) and its
//!   queue tracking write every model's stats into `PylonRuntimeState`; the legacy registration
//!   stream publishes the same values (`advertised_models`). Reading them is a lock and a copy,
//!   well inside the 250 ms gathering budget (PRL-10).
//! - D-PXY-04 (SRD PXY-07): per model, requests queued (`queue_size`, `queued_input_size`), in
//!   flight (`num_running_queries`, `total_query_input_size`), in prefill and in generation, the
//!   token rates and the queue-time estimates, as Pylon already accounts them.
//! - D-PRL-08 (SRD PRL-03, PRL-07, SEL-04, BKD-04): the conversion into pool-link's `PoolShare`
//!   is `PoolShare::from_legacy`, the one place that decides which protobuf zeros mean "not
//!   reported". Pylon's stats have exactly the protobuf `ModelStats` shape and conventions
//!   (0 rates, 0 engine concurrency, 0 KV capacity and an empty estimate map mean unknown), so
//!   the counters Stargate requires (`queue_size`, `queued_input_size`,
//!   `num_running_queries`) are always known and every unknown stays unknown.
//! - D-PXY-03 (SRD PXY-04, OVL-03): the admission state. Pylon's queue admission decides per
//!   request against Stargate's own estimate (`QueueAdmissionDecision`) and has no coarse
//!   "new conversations full" state, so the share reports `open` while the model serves (status
//!   `active`) and `hard_full` otherwise (a model whose generation is not admitted answers
//!   every request with a `model_generation_unavailable` refusal).
//!
//! Only the models the pool declaration names are reported ([`DeclaredModels`]): the relay
//! combines the declared models, and a proxy entry lists what its pool announces, as the Dynamo
//! frontend's feed does. Without a declaration (none yet, or deleted) nothing is reported.
//!
//! The feed server reports every model as `draining` during the replica's shutdown
//! (`FeedServer::set_draining`, D-PXY-06); this source does not need to.
//!
//! Compatibility kept: the trait is pool-link's `feed::LoadSource`, the one the embedded relay
//! role read (`control::LoadSource` before tunnel protocol 4), so the conversion is unchanged.
//!
//! Design note (D-PXY-03): `new_full` is never reported. Pylon cannot tell new conversations
//! from continuing turns, and refusing only one of them is a pool-level decision (D-SG-12) that
//! its per-request queue check does not make.

use std::collections::BTreeSet;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use dynamo_pool_link::feed::LoadSource;
use dynamo_pool_link::state::{Admission, LegacyModelStats, LegacyStatus, ModelStatus, PoolShare};
use parking_lot::RwLock;
use stargate_proto::pb::{InferenceServerStatus, ModelStats};

use crate::runtime_state::PylonRuntimeState;

// D-PXY-15 (SRD PXY-07, PRL-07): the feed reports what the pool declares.
/// The model names the pool declaration names now; empty while there is none. Cheap to clone;
/// clones share the set. The declaration watcher replaces it; the load source reads it.
#[derive(Debug, Clone, Default)]
pub(crate) struct DeclaredModels(Arc<RwLock<BTreeSet<String>>>);

impl DeclaredModels {
    /// A set holding `names`.
    pub(crate) fn new(names: impl IntoIterator<Item = String>) -> Self {
        Self(Arc::new(RwLock::new(names.into_iter().collect())))
    }

    /// Replaces the set; returns whether it changed.
    pub(crate) fn replace(&self, names: impl IntoIterator<Item = String>) -> bool {
        let names: BTreeSet<String> = names.into_iter().collect();
        let mut current = self.0.write();
        if *current == names {
            return false;
        }
        *current = names;
        true
    }

    /// The names, sorted.
    pub(crate) fn names(&self) -> Vec<String> {
        self.0.read().iter().cloned().collect()
    }

    fn contains(&self, model: &str) -> bool {
        self.0.read().contains(model)
    }
}

// D-PRL-05 (SRD PRL-07, PRL-09), D-PXY-15 (SRD PXY-07): Pylon's accounting is the load the feed
// reports.
/// The feed's [`LoadSource`] over Pylon's runtime state, limited to the declared models.
#[derive(Debug, Clone)]
pub(crate) struct RuntimeLoadSource {
    runtime_state: PylonRuntimeState,
    declared: DeclaredModels,
}

impl RuntimeLoadSource {
    pub(crate) fn new(runtime_state: PylonRuntimeState, declared: DeclaredModels) -> Self {
        Self {
            runtime_state,
            declared,
        }
    }
}

impl LoadSource for RuntimeLoadSource {
    fn shares(&self) -> Vec<PoolShare> {
        let observed_at = unix_ms(SystemTime::now());
        let mut shares: Vec<PoolShare> = self
            .runtime_state
            .advertised_models()
            .into_iter()
            .filter(|(model, _)| self.declared.contains(model))
            .map(|(model, registration)| {
                let status = InferenceServerStatus::try_from(registration.status)
                    .unwrap_or(InferenceServerStatus::Unknown);
                share(
                    model,
                    status,
                    registration.stats.unwrap_or_default(),
                    observed_at,
                )
            })
            .collect();
        // A stable order, so equal accounting is an equal report.
        shares.sort_by(|a, b| a.model.cmp(&b.model));
        shares
    }
}

/// One model's share: the legacy conversion, Pylon's admission state, and both observation
/// times set to `observed_at` (the counters are read now).
fn share(
    model: String,
    status: InferenceServerStatus,
    stats: ModelStats,
    observed_at: u64,
) -> PoolShare {
    let status = match status {
        InferenceServerStatus::Active => LegacyStatus::Active,
        InferenceServerStatus::Inactive => LegacyStatus::Inactive,
        InferenceServerStatus::Unknown => LegacyStatus::Unknown,
    };
    let mut share = PoolShare::from_legacy(model, status, legacy_stats(stats));
    // D-PXY-03 (SRD PXY-04, OVL-03): Pylon admits per request; coarse admission follows serving.
    share.admission = share.status.map(|status| match status {
        ModelStatus::Active => Admission::Open,
        ModelStatus::Inactive | ModelStatus::Draining => Admission::HardFull,
    });
    share.state_observed_at_unix_ms = Some(observed_at);
    share.stats_observed_at_unix_ms = Some(observed_at);
    share
}

/// The protobuf `ModelStats` as pool-link's field-for-field mirror.
fn legacy_stats(stats: ModelStats) -> LegacyModelStats {
    LegacyModelStats {
        last_mean_input_tps: stats.last_mean_input_tps,
        output_tps: stats.output_tps,
        queue_size: stats.queue_size,
        queued_input_size: stats.queued_input_size,
        max_output_tps: stats.max_output_tps,
        kv_cache_capacity_tokens: stats.kv_cache_capacity_tokens,
        kv_cache_used_tokens: stats.kv_cache_used_tokens,
        kv_cache_free_tokens: stats.kv_cache_free_tokens,
        num_running_queries: stats.num_running_queries,
        max_engine_concurrency: stats.max_engine_concurrency,
        total_query_input_size: stats.total_query_input_size,
        queue_time_estimate_ms_by_priority: stats
            .queue_time_estimate_ms_by_priority
            .into_iter()
            .collect(),
        input_processing_queries: stats.input_processing_queries,
        output_generation_queries: stats.output_generation_queries,
        stats_observed_at_unix_ms: stats.stats_observed_at_unix_ms,
        stats_capabilities: stats.stats_capabilities,
        stats_sources: stats.stats_sources,
        max_input_tps: stats.max_input_tps,
    }
}

fn unix_ms(time: SystemTime) -> u64 {
    time.duration_since(UNIX_EPOCH)
        .map(|elapsed| u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX))
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;

    use crate::CurrentModelStats;

    use super::*;

    // D-PRL-05 (SRD PRL-07, PRL-09), D-PRL-08 (SRD SEL-04): the counters Stargate needs are always
    // known, Pylon's unknowns stay unknown, and admission follows serving.
    #[test]
    fn shares_carry_pylon_accounting_with_unknowns_kept_unknown() {
        let runtime_state =
            PylonRuntimeState::new(InferenceServerStatus::Active, &["model-a".to_owned()]);
        runtime_state.set_model_stats(
            "model-a",
            CurrentModelStats {
                last_mean_input_tps: 1500.0,
                output_tps: 40.0,
                queue_size: 3,
                queued_input_size: 900,
                num_running_queries: 5,
                total_query_input_size: 1200,
                max_engine_concurrency: Some(16),
                queue_time_estimate_ms_by_priority: Some(HashMap::from([(0, 25)])),
                input_processing_queries: 3,
                output_generation_queries: 2,
                ..CurrentModelStats::default()
            },
        );
        let declared = DeclaredModels::new(["model-a".to_owned()]);
        let shares = RuntimeLoadSource::new(runtime_state.clone(), declared.clone()).shares();
        assert_eq!(shares.len(), 1);
        let share = &shares[0];
        assert_eq!(share.model, "model-a");
        assert_eq!(share.status, Some(ModelStatus::Active));
        assert_eq!(share.admission, Some(Admission::Open));
        assert!(share.state_observed_at_unix_ms.is_some());
        assert!(share.stats_observed_at_unix_ms.is_some());
        let stats = &share.stats;
        assert_eq!(stats.queue_size, Some(3));
        assert_eq!(stats.queued_input_size, Some(900));
        assert_eq!(stats.num_running_queries, Some(5));
        assert_eq!(stats.total_query_input_size, Some(1200));
        assert_eq!(stats.last_mean_input_tps, Some(1500.0));
        assert_eq!(stats.max_engine_concurrency, Some(16));
        assert_eq!(
            stats.queue_time_estimate_ms_by_priority,
            Some([(0, 25)].into_iter().collect())
        );
        // Not reported by this Pylon: no KV capacity, no max rates.
        assert_eq!(stats.kv_cache_capacity_tokens, None);
        assert_eq!(stats.kv_cache_free_tokens, None);
        assert_eq!(stats.max_output_tps, None);

        // An inactive replica refuses every request.
        runtime_state.set_status(InferenceServerStatus::Inactive);
        let shares = RuntimeLoadSource::new(runtime_state, declared).shares();
        assert_eq!(shares[0].status, Some(ModelStatus::Inactive));
        assert_eq!(shares[0].admission, Some(Admission::HardFull));
    }

    // Models still being brought up are not advertised, so they publish no share; the relay
    // then reports them as unknown for this replica, which Stargate does not offer.
    #[test]
    fn unpublished_models_have_no_share() {
        let runtime_state = PylonRuntimeState::new(InferenceServerStatus::Active, &[]);
        let declared = DeclaredModels::new(["model-a".to_owned()]);
        assert!(
            RuntimeLoadSource::new(runtime_state, declared)
                .shares()
                .is_empty()
        );
    }

    // D-PXY-15 (SRD PXY-07, PRL-07): only declared models are reported; without a declaration,
    // nothing; a changed declaration is read at the next report.
    #[test]
    fn only_declared_models_are_reported() {
        let runtime_state = PylonRuntimeState::new(
            InferenceServerStatus::Active,
            &["model-a".to_owned(), "model-b".to_owned()],
        );
        let declared = DeclaredModels::default();
        let source = RuntimeLoadSource::new(runtime_state, declared.clone());
        assert!(source.shares().is_empty(), "no declaration, no report");
        assert!(declared.replace(["model-b".to_owned(), "model-c".to_owned()]));
        let models: Vec<String> = source
            .shares()
            .into_iter()
            .map(|share| share.model)
            .collect();
        assert_eq!(models, ["model-b"]);
        assert!(!declared.replace(["model-c".to_owned(), "model-b".to_owned()]));
        assert!(declared.replace(["model-a".to_owned(), "model-b".to_owned()]));
        let models: Vec<String> = source
            .shares()
            .into_iter()
            .map(|share| share.model)
            .collect();
        assert_eq!(models, ["model-a", "model-b"]);
        assert_eq!(declared.names(), ["model-a", "model-b"]);
    }
}
