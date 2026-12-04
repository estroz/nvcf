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

//! The required tunnel headers of a forwarded request.
//!
//! D-PXY-12 (SRD ING-11, PXY-06): the check is pool-link's `validate_required_headers`, which
//! keeps Pylon's former semantics exactly: strings trimmed, empty or non-ASCII values missing,
//! numeric headers trimmed and parsed as decimals (malformed is invalid, not missing), checked in
//! the order request ID, model, input tokens, priority. The error and its message are pool-link's
//! (`missing required <name> header`, `invalid <name> header`), the messages Pylon sent.

use std::time::Instant;

use dynamo_pool_link::headers::validate_required_headers;
use reqwest::header::HeaderMap;

pub(crate) use dynamo_pool_link::headers::RequiredHeaderError as MissingRequiredHeaderError;
#[cfg(test)]
pub(crate) use dynamo_pool_link::headers::RequiredHeaderErrorKind;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct RequiredTunnelHeaders {
    pub request_id: String,
    pub routing_key: Option<String>,
    pub model_id: String,
    pub priority: Option<u32>,
    pub input_tokens: u64,
    pub(crate) accepted_at: Instant,
}

impl RequiredTunnelHeaders {
    /// Priority for queue accounting and observation, where unconfigured
    /// counts as 0. The engine derivation reads `priority` directly instead.
    pub(crate) fn queue_priority(&self) -> u32 {
        self.priority.unwrap_or_default()
    }
}

// D-PXY-12 (SRD ING-11, PXY-06): one required-header check for both pool proxies.
pub(crate) fn validate_required_tunnel_headers(
    request_headers: &HeaderMap,
) -> Result<RequiredTunnelHeaders, MissingRequiredHeaderError> {
    let required = validate_required_headers(request_headers)?;
    Ok(RequiredTunnelHeaders {
        request_id: required.request_id.to_owned(),
        routing_key: required.routing_key.map(ToOwned::to_owned),
        model_id: required.model.to_owned(),
        priority: required.priority,
        input_tokens: required.input_tokens,
        accepted_at: Instant::now(),
    })
}
