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

//! Stargate's tunnel wire protocol: a thin re-export of `dynamo_pool_link::wire`.
//!
//! The framing code (Cap'n Proto schema, handshake, request-stream and body framing, HTTP/3 and
//! WebTransport helpers, tunnel contract constants) moved to the shared `dynamo-pool-link` crate
//! (ai-dynamo/dynamo, `lib/global/pool-link`) so that Stargate, Pylon and the Dynamo frontend run
//! the same wire code. This crate keeps its name and its public paths, so no downstream import
//! changes.
//!
//! SDD items: D-DEP-01 and D-DEP-07 (SDD 2.1: one shared crate, `wire` module), D-API-04
//! (tunnel wire protocol v2, SDD 3.8). SRD requirements: PXY-01 (one tunnel format for every pool
//! proxy), SVC-04 (versioned interface, compatibility with released peers).
//!
//! # What changed for nvcf code
//!
//! - `HandshakeRequest` and `HandshakeAck` gained the handshake v2 fields; struct literals use
//!   `..Default::default()` (see `stargate::tunnel::reverse::handshake` and
//!   `pylon_lib::quic_http_tunnel::reverse`). Pylon still sends a v1 handshake for now.
//! - The handshake read is capped at 64 KiB (`protocol::MAX_HANDSHAKE_BYTES`) instead of the
//!   1 GB traversal limit (SEC-L2-08).
//! - `protocol::ALPN_PROTOCOL` is removed; nothing in nvcf referenced it.
//!
//! # Where the tests are
//!
//! The released-contract fixtures (v0.19.2 handshakes and raw QUIC frames, released schema field
//! checks), the framing round-trip tests and the public-API tests moved with the code, to
//! `dynamo-pool-link` (`src/wire/released_contract_fixtures.rs`, `tests/wire_public_api.rs`).
//! Run them there: `cargo test -p dynamo-pool-link`. This crate keeps one test
//! (`tests/reexport.rs`) that pins the re-exported paths nvcf crates import.
//!
//! # Build systems
//!
//! The dependency on `dynamo-pool-link` is a local path outside this repository, so this POC
//! builds with Cargo only; the Bazel target in `BUILD.bazel` does not work until the dependency
//! becomes a git or registry dependency.

pub use dynamo_pool_link::wire::*;
