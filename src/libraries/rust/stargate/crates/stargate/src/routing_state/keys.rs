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

// D-SG-09 (SRD SEL-01): a pool is a candidate for a request only under the request's exact model
// and routing key: every candidate list is keyed by this pair (no prefix, alias or wildcard
// match), and a request without a routing key never reaches a keyed pool.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct RoutingTargetKey {
    pub routing_key: Option<String>,
    pub model_id: String,
}

impl RoutingTargetKey {
    pub(crate) fn new(routing_key: Option<String>, model_id: impl Into<String>) -> Self {
        Self {
            routing_key,
            model_id: model_id.into(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct RegistrationIdentity {
    pub(crate) inference_server_id: String,
    pub(crate) cluster_id: String,
    pub(crate) inference_server_url: String,
    pub(crate) routing_key: Option<String>,
    pub(crate) reverse_tunnel: bool,
    /// Authenticated pool ID for projected-token registrations; `None` for
    /// legacy worker-token (and development open) registrations. Part of the
    /// registration key, so `inference_server_id` is scoped per pool.
    // D-SEC-05 (SRD PSA-09): pool-chosen IDs are scoped by the authenticated pool.
    pub(crate) pool_id: Option<String>,
}

/// Key of a live registration: the authenticating pool (or `None` for
/// legacy) and the pool-chosen `inference_server_id`.
pub(crate) type RegistrationKey = (Option<String>, String);

impl RegistrationIdentity {
    pub(crate) fn registration_key(&self) -> RegistrationKey {
        (self.pool_id.clone(), self.inference_server_id.clone())
    }
}
