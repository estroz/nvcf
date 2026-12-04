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

//! Upstream inference-server dialects.
//!
//! Pylon speaks the platform tunnel contract upward and translates it into
//! the dialect of the engine it fronts. All engine-specific header names and
//! encodings live in this module.

use std::fmt;
use std::str::FromStr;

/// Which engine dialect pylon speaks to its local upstream. Future engines
/// add a variant and a submodule here, never a new CLI flag.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum UpstreamBackend {
    /// Forward requests unchanged; derive nothing. Inbound engine priority
    /// headers are still stripped.
    Passthrough,
    /// Derive the engine priority headers from `x-priority`, and mark a 404
    /// with `content-length: 0` retryable.
    #[default]
    Dynamo,
}

impl fmt::Display for UpstreamBackend {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Passthrough => "passthrough",
            Self::Dynamo => "dynamo",
        })
    }
}

impl FromStr for UpstreamBackend {
    type Err = String;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value.trim().to_ascii_lowercase().as_str() {
            "passthrough" => Ok(Self::Passthrough),
            "dynamo" => Ok(Self::Dynamo),
            other => Err(format!(
                "unknown upstream backend {other:?}; expected \"passthrough\" or \"dynamo\""
            )),
        }
    }
}

/// Default priority band ceiling; see [`dynamo::request_priority`]. The same value as pool-link's
/// `headers::DEFAULT_PRIORITY_CEILING`.
pub const DEFAULT_PRIORITY_CEILING: u32 = dynamo_pool_link::headers::DEFAULT_PRIORITY_CEILING;

// D-PXY-07 (SRD PXY-05), D-PXY-12 (SRD PXY-05, PXY-06): the priority mapping lives once, in
// pool-link's header policy; it is Pylon's former mapping rule for rule. Inbound engine priority
// headers are stripped by the shared request filter in every backend mode, so Pylon stays their
// only writer.
pub(crate) mod dynamo {
    use reqwest::header::HeaderMap;

    /// Map the platform rank (lower wins, absent = unconfigured) to the
    /// engine value (higher wins, read as seconds of queue head start):
    /// `max(0, ceiling - rank)`, with absent as the lowest value. The head
    /// start is bounded so prioritized traffic cannot starve the rest.
    #[cfg(test)]
    pub(crate) fn request_priority(priority: Option<u32>, ceiling: u32) -> i32 {
        dynamo_pool_link::headers::dynamo_request_priority(priority, ceiling)
    }

    /// Emit both priority headers (`x-dynamo-request-priority` and
    /// `x-dynamo-request-strict-priority: 0`) on every inference request.
    pub(crate) fn apply_priority_headers(
        priority: Option<u32>,
        ceiling: u32,
        upstream_headers: &mut HeaderMap,
    ) -> i32 {
        dynamo_pool_link::headers::apply_dynamo_priority_headers(
            priority,
            ceiling,
            upstream_headers,
        )
    }
}
