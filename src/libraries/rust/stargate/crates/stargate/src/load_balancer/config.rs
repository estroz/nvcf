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

use std::collections::{BTreeMap, HashMap};
use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Deserializer, Serialize};

use super::ClusterComparator;

#[derive(Clone, Debug)]
pub enum LoadBalancerModelConfig {
    Name(LoadBalancerAlgorithm),
    Detailed(Box<LoadBalancerAlgorithmConfig>),
}

impl<'de> Deserialize<'de> for LoadBalancerModelConfig {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        match serde_json::Value::deserialize(deserializer)? {
            serde_json::Value::String(name) => name
                .parse()
                .map(Self::Name)
                .map_err(serde::de::Error::custom),
            value @ serde_json::Value::Object(_) => serde_json::from_value(value)
                .map(|config| Self::Detailed(Box::new(config)))
                .map_err(serde::de::Error::custom),
            _ => Err(serde::de::Error::custom(
                "load-balancer model config must be an algorithm name or detailed config object",
            )),
        }
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Deserialize, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum LoadBalancerAlgorithm {
    #[default]
    #[serde(
        alias = "power-of-two",
        alias = "powerOf2",
        alias = "powerOfN",
        alias = "powerof2",
        alias = "powerofn"
    )]
    PowerOfN,
    #[serde(alias = "groq-multiregion")]
    WaitAndWiden,
    RoundRobin,
    Random,
    Pulsar,
    #[serde(alias = "pulsar-multiregion")]
    PulsarWaitAndWiden,
    /// D-SG-12 (SRD SEL-05, SEL-06, SEL-07, SEL-15): last-pool hint, then
    /// capacity-weighted rendezvous on the conversation key with bounded load,
    /// then the configured fallback algorithm. See `first_turn_rendezvous`.
    FirstTurnRendezvous,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Deserialize, Serialize)]
#[serde(rename_all = "kebab-case")]
pub(crate) enum PulsarRendezvousWeight {
    LastMeanInputTps,
    #[default]
    MaxInputTps,
}

impl LoadBalancerAlgorithm {
    pub const ALL: [Self; 7] = [
        Self::PowerOfN,
        Self::WaitAndWiden,
        Self::RoundRobin,
        Self::Random,
        Self::Pulsar,
        Self::PulsarWaitAndWiden,
        Self::FirstTurnRendezvous,
    ];
}

impl fmt::Display for LoadBalancerAlgorithm {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let name = match self {
            Self::PowerOfN => "power-of-n",
            Self::WaitAndWiden => "wait-and-widen",
            Self::RoundRobin => "round-robin",
            Self::Random => "random",
            Self::Pulsar => "pulsar",
            Self::PulsarWaitAndWiden => "pulsar-wait-and-widen",
            Self::FirstTurnRendezvous => "first-turn-rendezvous",
        };
        f.write_str(name)
    }
}

impl FromStr for LoadBalancerAlgorithm {
    type Err = serde::de::value::Error;

    fn from_str(name: &str) -> Result<Self, Self::Err> {
        Self::deserialize(serde::de::value::StrDeserializer::<serde::de::value::Error>::new(name))
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LoadBalancerAlgorithmOverride {
    raw: String,
    algorithm: LoadBalancerAlgorithm,
}

impl LoadBalancerAlgorithmOverride {
    pub fn parse(value: &str) -> Result<Self, LoadBalancerRoutingAlgorithmError> {
        value.parse()
    }

    pub fn requested_algorithm(&self) -> &str {
        &self.raw
    }

    pub fn algorithm(&self) -> LoadBalancerAlgorithm {
        self.algorithm
    }
}

impl FromStr for LoadBalancerAlgorithmOverride {
    type Err = LoadBalancerRoutingAlgorithmError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        let raw = value.trim();
        let algorithm = raw
            .to_ascii_lowercase()
            .replace('_', "-")
            .parse()
            .map_err(|_| LoadBalancerRoutingAlgorithmError::Unknown {
                raw: raw.to_string(),
            })?;

        Ok(Self {
            raw: raw.to_string(),
            algorithm,
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LoadBalancerRoutingAlgorithmError {
    Unknown {
        raw: String,
    },
    Unavailable {
        raw: String,
        algorithm: LoadBalancerAlgorithm,
    },
}

impl LoadBalancerRoutingAlgorithmError {
    pub fn requested_algorithm(&self) -> &str {
        match self {
            Self::Unknown { raw } | Self::Unavailable { raw, .. } => raw,
        }
    }

    pub fn reason(&self) -> &'static str {
        match self {
            Self::Unknown { .. } => "unknown",
            Self::Unavailable { .. } => "unavailable",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LoadBalancerSeedError {
    Unsupported { algorithm: LoadBalancerAlgorithm },
}

impl fmt::Display for LoadBalancerSeedError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let Self::Unsupported { algorithm } = self;
        write!(f, "seed is not supported for {algorithm}")
    }
}

impl std::error::Error for LoadBalancerSeedError {}

// D-SG-06 (SRD ING-12): the per-model switch for stateful Responses requests.
/// What Stargate does with a Responses request that needs stored state
/// (`previous_response_id` or `conversation`, SDD 3.2 D-SG-06), per model.
///
/// Set with `"stateful_requests"` on a model's configuration in `models`;
/// models without one, and `request_algorithms` entries, use [`Self::Pass`].
/// It is a model setting: `x-routing-method` overrides and routing
/// expressions do not change it.
///
/// Design note (D-SG-06), a deviation for compatibility: the SDD refuses
/// stateful requests for every model. The default here is `pass` so
/// deployments that are not L2 keep today's behaviour exactly (no read of the
/// body before placement, no scan, no refusal), in the spirit of SRD PRC-03
/// and D-PXY-13 (L2 additions are off outside L2). L2 model configurations
/// set `refuse`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Deserialize, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum StatefulRequests {
    /// Forward stateful requests as any other request. Stargate does not read
    /// the body for them, except under `first-turn-rendezvous`, which reads it
    /// anyway and then places a stateful request without its key. The default.
    #[default]
    Pass,
    /// Refuse stateful requests with `400 stateful_request_unsupported` before
    /// placement, unless the model's pools declare `stateful_responses`.
    Refuse,
}

impl StatefulRequests {
    /// The configuration value.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Pass => "pass",
            Self::Refuse => "refuse",
        }
    }
}

// D-SG-03 (SRD ING-09): the model's defaults for a request that sends no deadline or budget.
/// A model's defaults for the time limits a request may set itself (SDD 3.2, D-SG-03), set on
/// the model's configuration in `models` as `default_max_wait_ms` and
/// `default_request_timeout_ms`. Like `stateful_requests`, they are model settings:
/// `x-routing-method` overrides and routing expressions do not change them, and a
/// `request_algorithms` entry may not set them.
///
/// `None` keeps Stargate's behaviour without a default: placement waits only as the load policy
/// asks, up to the 60 s cap, and the first-byte deadline is `--quic-request-timeout-ms`. The SDD
/// proposes 0 s and 300 s (OQ-7); a deployment sets them per model. Both are capped by
/// Stargate's own limits when used (the 60 s wait cap and `--quic-request-timeout-ms`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RequestTimeDefaults {
    /// Wait budget, in milliseconds, for a request without `x-max-wait-ms` (and without the
    /// legacy `x-stargate-max-wait-ms`).
    pub max_wait_ms: Option<u64>,
    /// First-byte deadline, in milliseconds after arrival, for a request without
    /// `x-request-timeout-ms`.
    pub request_timeout_ms: Option<u64>,
}

#[derive(Debug, Clone, Default, PartialEq)]
pub struct LoadBalancerRequestPolicy {
    pub require_cache_affinity_key: bool,
    pub require_input_tokens: bool,
    pub consider_kv_free_tokens: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Deserialize, Serialize)]
pub struct WaitAndWidenAlgorithmConfig {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub seed: Option<String>,
    #[serde(
        default,
        deserialize_with = "deserialize_present_comparator",
        skip_serializing_if = "Option::is_none"
    )]
    pub comparator: Option<ClusterComparator>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cache_affinity_virtual_nodes: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cache_affinity_backend_selection_count: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cache_affinity_input_tokens_scale: Option<f64>,
    /// Keep public buckets closed for this many milliseconds after request arrival.
    /// Defaults to zero. Queue and TTFT selection still apply within the affinity group.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cache_affinity_wait_ms: Option<u64>,
    /// Pulsar wait-and-widen only: time between ranking-band openings after
    /// the affinity wait. Defaults to `cache_affinity_wait_ms`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub band_widen_interval_ms: Option<u64>,
    /// Pulsar wait-and-widen only: `max_queued` for open-set selection after
    /// the affinity wait. Defaults to `0`, so overflow needs a free engine slot.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fallback_max_queued: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_queue_time_floor_ms: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_queue_time_ceil_ms: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ttft_bucket_size_ms: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub next_bucket_unlock_factor: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub n: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_queued: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ignore_queue_time: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ignore_input_processing_time: Option<bool>,
    /// Use `x-stargate-last-cluster-id` to tell new sessions from returning
    /// ones. New sessions skip the affinity wait and prefill discount;
    /// returning sessions put their last cluster first in the affinity order.
    /// Defaults to `false`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_cluster_affinity: Option<bool>,
}

impl WaitAndWidenAlgorithmConfig {
    pub(crate) fn validated_cache_affinity_input_tokens_scale(&self) -> Result<f64, String> {
        let scale = self.cache_affinity_input_tokens_scale.unwrap_or(1.0);
        if !(0.0..=1.0).contains(&scale) {
            return Err(format!(
                "cache_affinity_input_tokens_scale must be between 0.0 and 1.0, got {scale}"
            ));
        }
        Ok(scale)
    }
}

fn deserialize_present_comparator<'de, D>(
    deserializer: D,
) -> Result<Option<ClusterComparator>, D::Error>
where
    D: Deserializer<'de>,
{
    ClusterComparator::deserialize(deserializer).map(Some)
}

const DEFAULT_POWER_OF_N_SAMPLE_COUNT: usize = 2;
pub const MAX_POWER_OF_N_SAMPLE_COUNT: usize = 64;

#[derive(Debug, Clone, PartialEq, Deserialize, Serialize)]
#[serde(default)]
pub struct PowerOfNAlgorithmConfig {
    pub sample_count: usize,
    pub comparator: ClusterComparator,
}

impl Default for PowerOfNAlgorithmConfig {
    fn default() -> Self {
        Self {
            sample_count: DEFAULT_POWER_OF_N_SAMPLE_COUNT,
            comparator: ClusterComparator::default(),
        }
    }
}

impl PowerOfNAlgorithmConfig {
    pub(crate) fn validated_sample_count(&self) -> Result<usize, String> {
        let sample_count = self.sample_count;
        if !(1..=MAX_POWER_OF_N_SAMPLE_COUNT).contains(&sample_count) {
            return Err(format!(
                "power-of-n sample_count must be between 1 and {MAX_POWER_OF_N_SAMPLE_COUNT}, got {sample_count}"
            ));
        }
        Ok(sample_count)
    }
}

/// Default `load_bound_factor` of `first-turn-rendezvous` (SDD 3.4, D-SG-12:
/// Proposed 1.25 times the weighted mean load).
pub const DEFAULT_FIRST_TURN_LOAD_BOUND_FACTOR: f64 = 1.25;
/// Default `top_d` of `first-turn-rendezvous` (SDD Appendix D: d = 3).
pub const DEFAULT_FIRST_TURN_TOP_D: usize = 3;
/// Largest accepted `load_bound_factor`. Useful values are 1.25 to 2; the cap
/// keeps the bound arithmetic finite, so a large factor means "nearly
/// unbounded" rather than overflowing into "never within the bound".
pub const MAX_FIRST_TURN_LOAD_BOUND_FACTOR: f64 = 100.0;
/// Largest accepted `top_d`. The spill set lives in a fixed stack array so a
/// decision never allocates per candidate (SRD PER-03).
pub const MAX_FIRST_TURN_TOP_D: usize = 16;

/// D-SG-12 (SRD SEL-05, SEL-06, SEL-15): settings of `first-turn-rendezvous`.
///
/// The conversation key, continuing-turn flag and last-pool hint come from
/// the request (`LoadBalancerRequest::conversation_key`,
/// `LoadBalancerRequest::continuing_turn`, `LoadBalancerRequest::last_cluster`).
#[derive(Debug, Clone, PartialEq, Deserialize, Serialize)]
#[serde(default)]
pub struct FirstTurnRendezvousAlgorithmConfig {
    /// A new conversation may land on a pool only while its in-flight load,
    /// counting this request, stays within this multiple of its
    /// capacity-weighted share of the total (consistent hashing with bounded
    /// loads). From `1.0` through `MAX_FIRST_TURN_LOAD_BOUND_FACTOR`. Default `1.25`.
    pub load_bound_factor: f64,
    /// When no pool in the key's order is within the bound, a new
    /// conversation goes to the least-loaded of the first `top_d` eligible
    /// pools in that order. From `1` through `MAX_FIRST_TURN_TOP_D`. Default `3`.
    pub top_d: usize,
    /// Algorithm for requests without a conversation key (D-SG-12 step 3, the
    /// per-model load policy of D-SG-13). Built with its default settings.
    /// Must not be `first-turn-rendezvous`. Default `power-of-n`.
    pub fallback: LoadBalancerAlgorithm,
}

impl Default for FirstTurnRendezvousAlgorithmConfig {
    fn default() -> Self {
        Self {
            load_bound_factor: DEFAULT_FIRST_TURN_LOAD_BOUND_FACTOR,
            top_d: DEFAULT_FIRST_TURN_TOP_D,
            fallback: LoadBalancerAlgorithm::PowerOfN,
        }
    }
}

impl FirstTurnRendezvousAlgorithmConfig {
    /// Checks the ranges documented on each field.
    pub(crate) fn validate(&self) -> Result<(), String> {
        let factor = self.load_bound_factor;
        if !(1.0..=MAX_FIRST_TURN_LOAD_BOUND_FACTOR).contains(&factor) {
            return Err(format!(
                "first-turn-rendezvous load_bound_factor must be between 1.0 and {MAX_FIRST_TURN_LOAD_BOUND_FACTOR}, got {factor}"
            ));
        }
        let top_d = self.top_d;
        if !(1..=MAX_FIRST_TURN_TOP_D).contains(&top_d) {
            return Err(format!(
                "first-turn-rendezvous top_d must be between 1 and {MAX_FIRST_TURN_TOP_D}, got {top_d}"
            ));
        }
        if self.fallback == LoadBalancerAlgorithm::FirstTurnRendezvous {
            return Err("first-turn-rendezvous fallback must be another algorithm".to_owned());
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq)]
pub enum LoadBalancerAlgorithmSettings {
    PowerOfN(PowerOfNAlgorithmConfig),
    WaitAndWiden(WaitAndWidenAlgorithmConfig),
    RoundRobin,
    Random,
    Pulsar(Option<String>),
    PulsarWaitAndWiden(WaitAndWidenAlgorithmConfig),
    FirstTurnRendezvous(FirstTurnRendezvousAlgorithmConfig),
}

impl Default for LoadBalancerAlgorithmSettings {
    fn default() -> Self {
        Self::PowerOfN(PowerOfNAlgorithmConfig::default())
    }
}

impl LoadBalancerAlgorithmSettings {
    fn algorithm(&self) -> LoadBalancerAlgorithm {
        match self {
            Self::PowerOfN(_) => LoadBalancerAlgorithm::PowerOfN,
            Self::WaitAndWiden(_) => LoadBalancerAlgorithm::WaitAndWiden,
            Self::RoundRobin => LoadBalancerAlgorithm::RoundRobin,
            Self::Random => LoadBalancerAlgorithm::Random,
            Self::Pulsar(_) => LoadBalancerAlgorithm::Pulsar,
            Self::PulsarWaitAndWiden(_) => LoadBalancerAlgorithm::PulsarWaitAndWiden,
            Self::FirstTurnRendezvous(_) => LoadBalancerAlgorithm::FirstTurnRendezvous,
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct LoadBalancerAlgorithmConfig {
    pub request_policy: LoadBalancerRequestPolicy,
    pub max_input_work_seconds: Option<f64>,
    pub request_algorithms: HashMap<LoadBalancerAlgorithm, LoadBalancerModelConfig>,
    pub settings: LoadBalancerAlgorithmSettings,
    pub(crate) rendezvous_weight: PulsarRendezvousWeight,
    /// D-SG-06 (SRD ING-12): the model's stateful request setting.
    /// Read only from the model's configured algorithm, never from a
    /// per-request override (`LoadBalancerRouter::stateful_requests`).
    pub stateful_requests: StatefulRequests,
    /// D-SG-03 (SRD ING-09): the model's wait-budget and first-byte defaults, read only from the
    /// model's configured algorithm (`LoadBalancerRouter::request_time_defaults`).
    pub request_time_defaults: RequestTimeDefaults,
}

impl LoadBalancerAlgorithmConfig {
    pub fn algorithm(&self) -> LoadBalancerAlgorithm {
        self.settings.algorithm()
    }

    pub fn requires_cache_affinity_key(&self) -> bool {
        self.request_policy.require_cache_affinity_key
    }

    pub fn requires_input_tokens(&self) -> bool {
        self.request_policy.require_input_tokens || self.considers_kv_free_tokens()
    }

    pub fn considers_kv_free_tokens(&self) -> bool {
        self.request_policy.consider_kv_free_tokens
    }

    pub(crate) fn comparator(&self) -> Option<ClusterComparator> {
        match &self.settings {
            LoadBalancerAlgorithmSettings::PowerOfN(config) => Some(config.comparator),
            LoadBalancerAlgorithmSettings::WaitAndWiden(config) => {
                Some(config.comparator.unwrap_or_default())
            }
            LoadBalancerAlgorithmSettings::RoundRobin
            | LoadBalancerAlgorithmSettings::Random
            | LoadBalancerAlgorithmSettings::Pulsar(_)
            | LoadBalancerAlgorithmSettings::PulsarWaitAndWiden(_)
            | LoadBalancerAlgorithmSettings::FirstTurnRendezvous(_) => None,
        }
    }

    pub fn request_policy_mut(&mut self) -> &mut LoadBalancerRequestPolicy {
        &mut self.request_policy
    }

    pub fn seed(&self) -> Option<&str> {
        match &self.settings {
            LoadBalancerAlgorithmSettings::Pulsar(seed) => seed.as_deref(),
            LoadBalancerAlgorithmSettings::WaitAndWiden(config)
            | LoadBalancerAlgorithmSettings::PulsarWaitAndWiden(config) => config.seed.as_deref(),
            LoadBalancerAlgorithmSettings::PowerOfN(_)
            | LoadBalancerAlgorithmSettings::RoundRobin
            | LoadBalancerAlgorithmSettings::Random
            | LoadBalancerAlgorithmSettings::FirstTurnRendezvous(_) => None,
        }
    }

    pub fn set_seed(
        &mut self,
        seed: impl Into<Option<String>>,
    ) -> Result<(), LoadBalancerSeedError> {
        let seed = seed.into();
        let algorithm = self.algorithm();
        match &mut self.settings {
            LoadBalancerAlgorithmSettings::Pulsar(current_seed) => {
                *current_seed = seed;
                Ok(())
            }
            LoadBalancerAlgorithmSettings::WaitAndWiden(config)
            | LoadBalancerAlgorithmSettings::PulsarWaitAndWiden(config) => {
                config.seed = seed;
                Ok(())
            }
            LoadBalancerAlgorithmSettings::PowerOfN(_)
            | LoadBalancerAlgorithmSettings::RoundRobin
            | LoadBalancerAlgorithmSettings::Random
            | LoadBalancerAlgorithmSettings::FirstTurnRendezvous(_) => {
                Err(LoadBalancerSeedError::Unsupported { algorithm })
            }
        }
    }

    pub fn wait_and_widen_settings(&self) -> Option<&WaitAndWidenAlgorithmConfig> {
        match &self.settings {
            LoadBalancerAlgorithmSettings::WaitAndWiden(config)
            | LoadBalancerAlgorithmSettings::PulsarWaitAndWiden(config) => Some(config),
            LoadBalancerAlgorithmSettings::PowerOfN(_)
            | LoadBalancerAlgorithmSettings::RoundRobin
            | LoadBalancerAlgorithmSettings::Random
            | LoadBalancerAlgorithmSettings::Pulsar(_)
            | LoadBalancerAlgorithmSettings::FirstTurnRendezvous(_) => None,
        }
    }

    pub fn wait_and_widen_settings_mut(&mut self) -> Option<&mut WaitAndWidenAlgorithmConfig> {
        match &mut self.settings {
            LoadBalancerAlgorithmSettings::WaitAndWiden(config)
            | LoadBalancerAlgorithmSettings::PulsarWaitAndWiden(config) => Some(config),
            LoadBalancerAlgorithmSettings::PowerOfN(_)
            | LoadBalancerAlgorithmSettings::RoundRobin
            | LoadBalancerAlgorithmSettings::Random
            | LoadBalancerAlgorithmSettings::Pulsar(_)
            | LoadBalancerAlgorithmSettings::FirstTurnRendezvous(_) => None,
        }
    }

    pub fn power_of_n_settings(&self) -> Option<&PowerOfNAlgorithmConfig> {
        match &self.settings {
            LoadBalancerAlgorithmSettings::PowerOfN(config) => Some(config),
            LoadBalancerAlgorithmSettings::WaitAndWiden(_)
            | LoadBalancerAlgorithmSettings::RoundRobin
            | LoadBalancerAlgorithmSettings::Random
            | LoadBalancerAlgorithmSettings::Pulsar(_)
            | LoadBalancerAlgorithmSettings::PulsarWaitAndWiden(_)
            | LoadBalancerAlgorithmSettings::FirstTurnRendezvous(_) => None,
        }
    }

    /// Settings of `first-turn-rendezvous`; `None` for other algorithms.
    pub fn first_turn_rendezvous_settings(&self) -> Option<&FirstTurnRendezvousAlgorithmConfig> {
        match &self.settings {
            LoadBalancerAlgorithmSettings::FirstTurnRendezvous(config) => Some(config),
            _ => None,
        }
    }

    pub fn power_of_n_settings_mut(&mut self) -> Option<&mut PowerOfNAlgorithmConfig> {
        match &mut self.settings {
            LoadBalancerAlgorithmSettings::PowerOfN(config) => Some(config),
            LoadBalancerAlgorithmSettings::WaitAndWiden(_)
            | LoadBalancerAlgorithmSettings::RoundRobin
            | LoadBalancerAlgorithmSettings::Random
            | LoadBalancerAlgorithmSettings::Pulsar(_)
            | LoadBalancerAlgorithmSettings::PulsarWaitAndWiden(_)
            | LoadBalancerAlgorithmSettings::FirstTurnRendezvous(_) => None,
        }
    }
}

impl From<LoadBalancerAlgorithm> for LoadBalancerAlgorithmConfig {
    fn from(algorithm: LoadBalancerAlgorithm) -> Self {
        Self {
            settings: LoadBalancerAlgorithmSettings::from(algorithm),
            ..Self::default()
        }
    }
}

impl From<LoadBalancerAlgorithm> for LoadBalancerAlgorithmSettings {
    fn from(algorithm: LoadBalancerAlgorithm) -> Self {
        match algorithm {
            LoadBalancerAlgorithm::PowerOfN => Self::PowerOfN(Default::default()),
            LoadBalancerAlgorithm::WaitAndWiden => Self::WaitAndWiden(Default::default()),
            LoadBalancerAlgorithm::RoundRobin => Self::RoundRobin,
            LoadBalancerAlgorithm::Random => Self::Random,
            LoadBalancerAlgorithm::Pulsar => Self::Pulsar(None),
            LoadBalancerAlgorithm::PulsarWaitAndWiden => {
                Self::PulsarWaitAndWiden(Default::default())
            }
            LoadBalancerAlgorithm::FirstTurnRendezvous => {
                Self::FirstTurnRendezvous(Default::default())
            }
        }
    }
}

#[derive(Debug, Default, Deserialize)]
struct RawCommonAlgorithmConfig {
    require_cache_affinity_key: Option<bool>,
    require_input_tokens: Option<bool>,
    max_input_work_seconds: Option<f64>,
    stateful_requests: Option<StatefulRequests>,
    default_max_wait_ms: Option<u64>,
    default_request_timeout_ms: Option<u64>,
    #[serde(default)]
    request_algorithms: HashMap<LoadBalancerAlgorithm, LoadBalancerModelConfig>,
    #[serde(flatten)]
    unsupported_fields: BTreeMap<String, serde_json::Value>,
}

impl RawCommonAlgorithmConfig {
    fn into_config(
        self,
        settings: LoadBalancerAlgorithmSettings,
        consider_kv_free_tokens: Option<bool>,
        rendezvous_weight: PulsarRendezvousWeight,
    ) -> Result<LoadBalancerAlgorithmConfig, String> {
        let algorithm = settings.algorithm();
        if !self.unsupported_fields.is_empty() {
            return Err(format!(
                "{} config does not support field(s): {}",
                algorithm,
                self.unsupported_fields
                    .keys()
                    .map(String::as_str)
                    .collect::<Vec<_>>()
                    .join(", ")
            ));
        }
        Ok(LoadBalancerAlgorithmConfig {
            request_policy: LoadBalancerRequestPolicy {
                require_cache_affinity_key: self.require_cache_affinity_key.unwrap_or_default(),
                require_input_tokens: self.require_input_tokens.unwrap_or_default(),
                consider_kv_free_tokens: consider_kv_free_tokens.unwrap_or_default(),
            },
            max_input_work_seconds: self.max_input_work_seconds,
            request_algorithms: self.request_algorithms,
            settings,
            rendezvous_weight,
            stateful_requests: self.stateful_requests.unwrap_or_default(),
            request_time_defaults: RequestTimeDefaults {
                max_wait_ms: self.default_max_wait_ms,
                request_timeout_ms: self.default_request_timeout_ms,
            },
        })
    }
}

#[derive(Debug, Deserialize)]
#[serde(tag = "algorithm", rename_all = "kebab-case")]
enum RawLoadBalancerAlgorithmConfig {
    // Technical debt: these aliases duplicate LoadBalancerAlgorithm because serde parses this
    // tagged detailed-config enum independently. Keep both lists in sync until NVIDIA/nvcf#831
    // centralizes algorithm-name parsing.
    #[serde(
        alias = "power-of-two",
        alias = "powerOf2",
        alias = "powerOfN",
        alias = "powerof2",
        alias = "powerofn"
    )]
    PowerOfN {
        #[serde(flatten)]
        settings: PowerOfNAlgorithmConfig,
        #[serde(flatten)]
        common: RawCommonAlgorithmConfig,
    },
    #[serde(alias = "groq-multiregion")]
    WaitAndWiden {
        #[serde(flatten)]
        settings: WaitAndWidenAlgorithmConfig,
        #[serde(flatten)]
        common: RawCommonAlgorithmConfig,
    },
    RoundRobin(RawCommonAlgorithmConfig),
    Random(RawCommonAlgorithmConfig),
    Pulsar {
        seed: Option<String>,
        consider_kv_free_tokens: Option<bool>,
        #[serde(default)]
        rendezvous_weight: PulsarRendezvousWeight,
        #[serde(flatten)]
        common: RawCommonAlgorithmConfig,
    },
    #[serde(alias = "pulsar-multiregion")]
    PulsarWaitAndWiden {
        #[serde(flatten)]
        settings: WaitAndWidenAlgorithmConfig,
        consider_kv_free_tokens: Option<bool>,
        #[serde(default)]
        rendezvous_weight: PulsarRendezvousWeight,
        #[serde(flatten)]
        common: RawCommonAlgorithmConfig,
    },
    // No `rendezvous_weight`: first-turn placement always prefers the stable
    // `max_input_tps` (SRD SEL-06), see `first_turn_rendezvous`.
    FirstTurnRendezvous {
        #[serde(flatten)]
        settings: FirstTurnRendezvousAlgorithmConfig,
        #[serde(flatten)]
        common: RawCommonAlgorithmConfig,
    },
}

impl RawLoadBalancerAlgorithmConfig {
    fn normalized(
        self,
    ) -> (
        RawCommonAlgorithmConfig,
        LoadBalancerAlgorithmSettings,
        Option<bool>,
        PulsarRendezvousWeight,
    ) {
        match self {
            Self::PowerOfN { settings, common } => (
                common,
                LoadBalancerAlgorithmSettings::PowerOfN(settings),
                None,
                PulsarRendezvousWeight::default(),
            ),
            Self::WaitAndWiden { settings, common } => (
                common,
                LoadBalancerAlgorithmSettings::WaitAndWiden(settings),
                None,
                PulsarRendezvousWeight::default(),
            ),
            Self::RoundRobin(common) => (
                common,
                LoadBalancerAlgorithmSettings::RoundRobin,
                None,
                PulsarRendezvousWeight::default(),
            ),
            Self::Random(common) => (
                common,
                LoadBalancerAlgorithmSettings::Random,
                None,
                PulsarRendezvousWeight::default(),
            ),
            Self::Pulsar {
                seed,
                consider_kv_free_tokens,
                rendezvous_weight,
                common,
            } => (
                common,
                LoadBalancerAlgorithmSettings::Pulsar(seed),
                consider_kv_free_tokens,
                rendezvous_weight,
            ),
            Self::PulsarWaitAndWiden {
                settings,
                consider_kv_free_tokens,
                rendezvous_weight,
                common,
            } => (
                common,
                LoadBalancerAlgorithmSettings::PulsarWaitAndWiden(settings),
                consider_kv_free_tokens,
                rendezvous_weight,
            ),
            Self::FirstTurnRendezvous { settings, common } => (
                common,
                LoadBalancerAlgorithmSettings::FirstTurnRendezvous(settings),
                None,
                PulsarRendezvousWeight::MaxInputTps,
            ),
        }
    }

    fn into_config(self) -> Result<LoadBalancerAlgorithmConfig, String> {
        let (common, settings, consider_kv_free_tokens, rendezvous_weight) = self.normalized();
        match &settings {
            LoadBalancerAlgorithmSettings::PowerOfN(config) => {
                config.validated_sample_count()?;
            }
            LoadBalancerAlgorithmSettings::WaitAndWiden(config)
            | LoadBalancerAlgorithmSettings::PulsarWaitAndWiden(config) => {
                config.validated_cache_affinity_input_tokens_scale()?;
            }
            LoadBalancerAlgorithmSettings::FirstTurnRendezvous(config) => {
                config.validate()?;
            }
            LoadBalancerAlgorithmSettings::RoundRobin
            | LoadBalancerAlgorithmSettings::Random
            | LoadBalancerAlgorithmSettings::Pulsar(_) => {}
        }
        common.into_config(settings, consider_kv_free_tokens, rendezvous_weight)
    }
}

impl<'de> Deserialize<'de> for LoadBalancerAlgorithmConfig {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        RawLoadBalancerAlgorithmConfig::deserialize(deserializer)?
            .into_config()
            .map_err(serde::de::Error::custom)
    }
}

impl LoadBalancerModelConfig {
    pub fn into_algorithm_config(self) -> LoadBalancerAlgorithmConfig {
        match self {
            Self::Name(algorithm) => LoadBalancerAlgorithmConfig::from(algorithm),
            Self::Detailed(config) => *config,
        }
    }
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LoadBalancerConfig {
    #[serde(default)]
    pub default: LoadBalancerAlgorithm,
    #[serde(default)]
    pub request_algorithms: HashMap<LoadBalancerAlgorithm, LoadBalancerModelConfig>,
    #[serde(default)]
    pub models: HashMap<String, LoadBalancerModelConfig>,
}

impl LoadBalancerConfig {
    /// Config used when no config file is given: `power-of-n` by default,
    /// and any built-in algorithm can be selected per request.
    pub fn permissive_default() -> Self {
        Self {
            request_algorithms: LoadBalancerAlgorithm::ALL
                .iter()
                .map(|algorithm| (*algorithm, LoadBalancerModelConfig::Name(*algorithm)))
                .collect(),
            ..Self::default()
        }
    }
}
