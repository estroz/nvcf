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

use std::collections::HashMap;

use crate::routing_state::RoutedClusterSnapshot;

use super::target_state::LoadBalancerDefinition;
use super::{
    LoadBalancerAlgorithm, LoadBalancerAlgorithmConfig, LoadBalancerAlgorithmOverride,
    LoadBalancerCandidateChoice, LoadBalancerConfig, LoadBalancerContext, LoadBalancerDecision,
    LoadBalancerModelConfig, LoadBalancerRequest, LoadBalancerRoutingAlgorithmError,
    LoadBalancerTargetState, RequestTimeDefaults, StatefulRequests,
};

#[cfg(test)]
use super::tests::{SelectedCandidateForTest, SelectedClusterForTest};

struct LoadBalancerAlgorithmConfigSet {
    configured: LoadBalancerDefinition,
    request_algorithms: HashMap<LoadBalancerAlgorithm, LoadBalancerDefinition>,
}

pub struct LoadBalancerRouter {
    default_config: LoadBalancerAlgorithmConfigSet,
    per_model_config: HashMap<String, LoadBalancerAlgorithmConfigSet>,
}

#[derive(Clone, Debug)]
pub struct LoadBalancerCandidateSelection {
    pub choice: LoadBalancerCandidateChoice,
    pub effective_algorithm: LoadBalancerAlgorithm,
    pub requested_algorithm: Option<String>,
}

#[derive(Clone, Debug)]
pub struct LoadBalancerAlgorithmResolution {
    pub(crate) definition: LoadBalancerDefinition,
    pub(crate) requested_algorithm: Option<String>,
}

impl LoadBalancerAlgorithmResolution {
    pub fn config(&self) -> &LoadBalancerAlgorithmConfig {
        self.definition.config()
    }

    pub(crate) fn selection(
        &self,
        choice: LoadBalancerCandidateChoice,
    ) -> LoadBalancerCandidateSelection {
        LoadBalancerCandidateSelection {
            choice,
            effective_algorithm: self.config().algorithm(),
            requested_algorithm: self.requested_algorithm.clone(),
        }
    }
}

impl LoadBalancerRouter {
    /// [`Self::from_config_with_context`] for a replica without a region: it ignores the region,
    /// so `first-turn-rendezvous` counts every pool as local, as with `--region` unset. Stargate
    /// itself builds its router with the replica's context; this is for tests and the benchmarks.
    pub fn from_config(config: &LoadBalancerConfig) -> anyhow::Result<Self> {
        Self::from_config_with_context(config, &LoadBalancerContext::default())
    }

    /// [`Self::from_config`] on the replica `context` describes: every load balancer the router
    /// builds, routing expressions included, sees it.
    pub fn from_config_with_context(
        config: &LoadBalancerConfig,
        context: &LoadBalancerContext,
    ) -> anyhow::Result<Self> {
        let default_config = Self::build_algorithm_config_set(
            LoadBalancerAlgorithmConfig::from(config.default),
            &config.request_algorithms,
            context,
        )?;
        let mut per_model_config = HashMap::new();
        for (model_id, model_config) in &config.models {
            let mut algorithm_config = model_config.clone().into_algorithm_config();
            let request_algorithms = std::mem::take(&mut algorithm_config.request_algorithms);
            let config_set =
                Self::build_algorithm_config_set(algorithm_config, &request_algorithms, context)?;
            per_model_config.insert(model_id.clone(), config_set);
        }
        Ok(Self {
            default_config,
            per_model_config,
        })
    }

    fn build_algorithm_config_set(
        configured: LoadBalancerAlgorithmConfig,
        request_algorithms: &HashMap<LoadBalancerAlgorithm, LoadBalancerModelConfig>,
        context: &LoadBalancerContext,
    ) -> anyhow::Result<LoadBalancerAlgorithmConfigSet> {
        let configured = LoadBalancerDefinition::new(configured, context.clone())?;
        let request_algorithms =
            Self::build_request_algorithm_configs(request_algorithms, context)?;
        Ok(LoadBalancerAlgorithmConfigSet {
            configured,
            request_algorithms,
        })
    }

    fn build_request_algorithm_configs(
        request_algorithms: &HashMap<LoadBalancerAlgorithm, LoadBalancerModelConfig>,
        context: &LoadBalancerContext,
    ) -> anyhow::Result<HashMap<LoadBalancerAlgorithm, LoadBalancerDefinition>> {
        let mut configs = HashMap::new();
        for (algorithm, model_config) in request_algorithms {
            let mut algorithm_config = model_config.clone().into_algorithm_config();
            if algorithm_config.algorithm() != *algorithm {
                anyhow::bail!(
                    "request_algorithms key {algorithm} does not match configured algorithm {}",
                    algorithm_config.algorithm()
                );
            }
            // D-SG-06 (SRD ING-12): a model setting, so an override cannot drop it.
            if algorithm_config.stateful_requests != StatefulRequests::Pass {
                anyhow::bail!(
                    "request_algorithms entry {algorithm} sets stateful_requests; it is a model setting, set it on the model's configuration"
                );
            }
            // D-SG-03 (SRD ING-09): model settings too.
            if algorithm_config.request_time_defaults != RequestTimeDefaults::default() {
                anyhow::bail!(
                    "request_algorithms entry {algorithm} sets default_max_wait_ms or default_request_timeout_ms; they are model settings, set them on the model's configuration"
                );
            }
            algorithm_config.request_algorithms.clear();
            configs.insert(
                *algorithm,
                LoadBalancerDefinition::new(algorithm_config, context.clone())?,
            );
        }
        Ok(configs)
    }

    fn algorithm_config_set(&self, model_id: &str) -> &LoadBalancerAlgorithmConfigSet {
        self.per_model_config
            .get(model_id)
            .unwrap_or(&self.default_config)
    }

    fn request_algorithm_config_for_override<'a>(
        &'a self,
        config_set: &'a LoadBalancerAlgorithmConfigSet,
        algorithm_override: &LoadBalancerAlgorithmOverride,
    ) -> Result<&'a LoadBalancerDefinition, LoadBalancerRoutingAlgorithmError> {
        let raw = algorithm_override.requested_algorithm();
        let algorithm = algorithm_override.algorithm();

        if config_set.configured.config().algorithm() == algorithm {
            return Ok(&config_set.configured);
        }

        if let Some(definition) = config_set.request_algorithms.get(&algorithm) {
            return Ok(definition);
        }

        if !std::ptr::eq(config_set, &self.default_config)
            && let Some(definition) = self.default_config.request_algorithms.get(&algorithm)
        {
            return Ok(definition);
        }

        Err(LoadBalancerRoutingAlgorithmError::Unavailable {
            raw: raw.to_string(),
            algorithm,
        })
    }

    pub fn choose_candidate(
        &self,
        target_state: &LoadBalancerTargetState,
        request: &LoadBalancerRequest<'_>,
        candidates: &[RoutedClusterSnapshot],
    ) -> Option<LoadBalancerCandidateChoice> {
        if candidates.is_empty() {
            return None;
        }

        let definition = &self
            .algorithm_config_set(&request.routing_target.model_id)
            .configured;
        let lb = target_state.load_balancer(definition);
        lb.choose_candidate(request, candidates)
    }

    pub fn choose_candidate_with_algorithm_override(
        &self,
        target_state: &LoadBalancerTargetState,
        request: &LoadBalancerRequest<'_>,
        candidates: &[RoutedClusterSnapshot],
        algorithm_override: Option<&LoadBalancerAlgorithmOverride>,
    ) -> Result<Option<LoadBalancerCandidateSelection>, LoadBalancerRoutingAlgorithmError> {
        let resolution =
            self.resolve_algorithm_override(&request.routing_target.model_id, algorithm_override)?;
        Ok(self.choose_candidate_with_algorithm_resolution(
            target_state,
            request,
            candidates,
            &resolution,
        ))
    }

    pub fn choose_candidate_with_algorithm_resolution(
        &self,
        target_state: &LoadBalancerTargetState,
        request: &LoadBalancerRequest<'_>,
        candidates: &[RoutedClusterSnapshot],
        resolution: &LoadBalancerAlgorithmResolution,
    ) -> Option<LoadBalancerCandidateSelection> {
        self.decide_with_algorithm_resolution(target_state, request, candidates, resolution)
            .selected()
            .map(|choice| resolution.selection(choice))
    }

    /// Evaluate the resolved algorithm and preserve timed waits for the caller.
    pub fn decide_with_algorithm_resolution(
        &self,
        target_state: &LoadBalancerTargetState,
        request: &LoadBalancerRequest<'_>,
        candidates: &[RoutedClusterSnapshot],
        resolution: &LoadBalancerAlgorithmResolution,
    ) -> LoadBalancerDecision {
        if candidates.is_empty() {
            return LoadBalancerDecision::Unavailable;
        }

        let lb = target_state.load_balancer(&resolution.definition);
        lb.decide(request, candidates)
    }

    pub fn algorithm_name(&self, model_id: &str) -> String {
        self.algorithm_config(model_id).algorithm().to_string()
    }

    pub fn algorithm_config(&self, model_id: &str) -> &LoadBalancerAlgorithmConfig {
        self.algorithm_config_set(model_id).configured.config()
    }

    // D-SG-06 (SRD ING-12): the model's setting, whatever the request's algorithm.
    /// The model's stateful request setting, from its configured algorithm
    /// (`pass` for models without a configuration). Per-request algorithm
    /// overrides and routing expressions do not change it.
    pub fn stateful_requests(&self, model_id: &str) -> StatefulRequests {
        self.algorithm_config(model_id).stateful_requests
    }

    // D-SG-03 (SRD ING-09): the model's defaults, whatever the request's algorithm.
    /// The model's wait-budget and first-byte defaults, from its configured algorithm (none for
    /// models without a configuration). Per-request algorithm overrides and routing expressions
    /// do not change them.
    pub fn request_time_defaults(&self, model_id: &str) -> RequestTimeDefaults {
        self.algorithm_config(model_id).request_time_defaults
    }

    pub fn resolve_algorithm_override(
        &self,
        model_id: &str,
        algorithm_override: Option<&LoadBalancerAlgorithmOverride>,
    ) -> Result<LoadBalancerAlgorithmResolution, LoadBalancerRoutingAlgorithmError> {
        let config_set = self.algorithm_config_set(model_id);
        let definition = if let Some(algorithm_override) = algorithm_override {
            self.request_algorithm_config_for_override(config_set, algorithm_override)?
        } else {
            &config_set.configured
        };
        Ok(LoadBalancerAlgorithmResolution {
            definition: definition.clone(),
            requested_algorithm: algorithm_override
                .map(LoadBalancerAlgorithmOverride::requested_algorithm)
                .map(ToOwned::to_owned),
        })
    }
}

#[cfg(test)]
impl LoadBalancerRouter {
    pub(super) fn choose_for_test(
        &self,
        target_state: &LoadBalancerTargetState,
        request: &LoadBalancerRequest<'_>,
        candidates: &[RoutedClusterSnapshot],
    ) -> Option<SelectedCandidateForTest> {
        self.choose_candidate(target_state, request, candidates)
            .map(|choice| SelectedCandidateForTest {
                candidate: SelectedClusterForTest {
                    cluster_id: candidates[choice.candidate_index].cluster_id.clone(),
                },
                rank_depth: choice.rank_depth,
                selected_after_kv_free_tokens_skip: choice.selected_after_kv_free_tokens_skip,
            })
    }
}
