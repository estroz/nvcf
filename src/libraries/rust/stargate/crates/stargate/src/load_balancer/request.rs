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

use std::collections::HashSet;
use std::time::{Duration, Instant};

use super::LastClusterHint;
use crate::routing_state::RoutingTargetKey;

#[derive(Clone, Debug)]
pub struct LoadBalancerRequest<'a> {
    pub routing_target: &'a RoutingTargetKey,
    pub cache_affinity_key: Option<&'a str>,
    pub input_tokens: Option<u64>,
    pub priority: u32,
    pub received_at: Instant,
    pub request_slo: Option<Duration>,
    pub excluded_cluster_ids: Option<&'a HashSet<String>>,
    /// Last-cluster hint for session-aware affinity. `None` outside the proxy.
    /// `first-turn-rendezvous` reads it as the last-pool hint (D-SG-12 step 1).
    pub last_cluster: Option<&'a LastClusterHint>,
    /// D-SG-12 (SRD SEL-15): the conversation key that placement ranks on
    /// (`ck2` of D-SG-11, an XXH3-64 of the leading run), when the request has
    /// one; without one, the caller's session key as the 64-bit `sk1`
    /// placement key (D-SG-31, D-SG-32). `None` means no key:
    /// `first-turn-rendezvous` then uses its fallback algorithm. Other
    /// algorithms ignore it. The key is computed outside the load balancer
    /// (`http_proxy::body_inspection`); this field only carries it.
    pub conversation_key: Option<u64>,
    /// D-SG-12, D-SG-23 (SRD SEL-05): true when the request continues a
    /// conversation: the `ck2` turn flag (pool-link `conversation_key::Turn`)
    /// is `Continuing`, because the element after the leading run of system,
    /// developer and user messages is an assistant, tool or function message
    /// or a non-message Responses item. A
    /// continuing turn stays on the first pool of its key's order that is
    /// not hard-full; a new
    /// conversation also needs open admission and load within the bound.
    /// It also decides whether the last-pool hint may name a draining pool:
    /// only a continuing turn may (until the drain deadline), with or without
    /// a key. `false` when unknown, which is treated as a new conversation.
    pub continuing_turn: bool,
}

impl LoadBalancerRequest<'_> {
    pub(crate) fn has_excluded_clusters(&self) -> bool {
        self.excluded_cluster_ids
            .is_some_and(|excluded| !excluded.is_empty())
    }

    pub(crate) fn excludes_cluster(&self, cluster_id: &str) -> bool {
        self.excluded_cluster_ids
            .is_some_and(|excluded| excluded.contains(cluster_id))
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct LoadBalancerCandidateChoice {
    // Hot-path routing returns the slice index so the proxy can borrow the
    // selected snapshot instead of cloning every load-balancer decision.
    pub candidate_index: usize,
    pub rank_depth: usize,
    pub selected_after_kv_free_tokens_skip: bool,
    /// D-OBS-03 (SRD OBS-03): which placement step chose the candidate. Set
    /// only by `first-turn-rendezvous`; `None` for every other algorithm. The
    /// proxy records it as the `routing.placement` span field and as the
    /// `selection` label of the routing-selection metric.
    pub placement: Option<PlacementLabel>,
}

impl LoadBalancerCandidateChoice {
    pub(crate) fn with_rank_depth_1(candidate_index: usize) -> Self {
        Self {
            candidate_index,
            rank_depth: 1,
            selected_after_kv_free_tokens_skip: false,
            placement: None,
        }
    }
}

/// D-SG-12 (SRD SEL-05, SEL-06, SLO-06): the placement step that chose a pool,
/// as a stable label for the routing decision log (D-OBS-03) and for
/// retention metrics.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum PlacementLabel {
    /// The request's last-pool hint (step 1).
    Hint,
    /// The first pool in the conversation key's rendezvous order (step 2).
    Home,
    /// A later pool in that order: the home pool was hard-full, draining,
    /// beyond the load bound or already tried (step 2).
    Walk,
    /// A new conversation found no pool within the load bound and went to the
    /// least-loaded of the first `top_d` eligible pools (step 2).
    Spill,
    /// No conversation key, or no pool reports capacity: the configured
    /// fallback algorithm chose (step 3).
    Fallback,
}

impl PlacementLabel {
    pub const ALL: [Self; 5] = [
        Self::Hint,
        Self::Home,
        Self::Walk,
        Self::Spill,
        Self::Fallback,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Hint => "hint",
            Self::Home => "home",
            Self::Walk => "walk",
            Self::Spill => "spill",
            Self::Fallback => "fallback",
        }
    }
}

/// A routing decision distinguishes a timed wait from unavailable capacity.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LoadBalancerDecision {
    Selected(LoadBalancerCandidateChoice),
    Wait(Duration),
    Unavailable,
}

impl LoadBalancerDecision {
    /// Extract an immediate choice; timed waits and unavailable capacity return None.
    pub fn selected(self) -> Option<LoadBalancerCandidateChoice> {
        match self {
            Self::Selected(choice) => Some(choice),
            Self::Wait(_) | Self::Unavailable => None,
        }
    }
}

impl From<Option<LoadBalancerCandidateChoice>> for LoadBalancerDecision {
    fn from(choice: Option<LoadBalancerCandidateChoice>) -> Self {
        choice.map_or(Self::Unavailable, Self::Selected)
    }
}
