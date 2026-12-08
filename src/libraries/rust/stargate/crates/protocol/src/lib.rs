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
//! SDD items and the SRD requirements they satisfy:
//!
//! - D-DEP-01 (SDD 2.1: one shared crate) and D-DEP-07 (the `wire` module of it): PRC-03 and
//!   SVC-07 (adopt shared crates one part at a time; this is the first part, the wire). The
//!   shared crate's `dynamo` feature stays off here (PRC-03, PXY-12).
//! - D-API-04 (tunnel wire protocol v2, SDD 3.8): PXY-01 (one tunnel format for every pool
//!   proxy) and SVC-04 (versioned interface, compatibility with released peers).
//! - D-DSC-06 (contract tests, SDD 3.7): DSC-13 and SVC-04. The released-contract tests also
//!   run here, against the re-exported types (see below).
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
//! The framing code's unit and round-trip tests moved with it to `dynamo-pool-link`
//! (`cargo test -p dynamo-pool-link`, run from the dynamo checkout). This crate keeps consumer
//! tests, so that each repository's CI checks the released contract it ships
//! (D-DSC-06):
//!
//! - `tests/released_contract_fixtures.rs`: the v0.19.2 handshakes and raw QUIC frames must
//!   decode, released schema fields and tunnel strings must stay defined;
//! - `tests/public_api.rs`: the public paths and signatures the old crate exposed;
//! - `tests/reexport.rs`: the names nvcf crates import, and the v1 handshake literals.
//!
//! Run them with `cargo test --locked -p stargate-protocol`. The two fixture and API files
//! duplicate pool-link's on purpose.
//!
//! The dependency is pinned by an exact version in the workspace `Cargo.toml` (and so in
//! `Cargo.lock`), but that version does not follow pool-link's wire: the wire contract is its
//! `PROTOCOL_VERSION`. `scripts/select_matrix_releases.py` hashes pool-link's Cap'n Proto
//! schema, its `tunnel_contract.rs` and its `PROTOCOL_VERSION` line, read from the dependency's
//! source, into the release-matrix contract digest.
//!
//! # Build systems
//!
//! The dependency on `dynamo-pool-link` is a local path outside this repository, so this POC
//! builds with Cargo only; the Bazel target in `BUILD.bazel` does not work until the dependency
//! becomes a git or registry dependency.

pub use dynamo_pool_link::wire::*;
