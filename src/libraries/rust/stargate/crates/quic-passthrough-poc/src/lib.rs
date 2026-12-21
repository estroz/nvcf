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

//! Proof of concept for the regional QUIC passthrough ingress.
//!
//! One regional UDP address fronts passthrough routers that forward QUIC to Stargate replicas
//! without terminating TLS:
//!
//! - First packets: the router decrypts the client's Initial packets (their keys derive from the
//!   client's destination connection ID and the version salt), reassembles the TLS ClientHello
//!   from CRYPTO frames across Initials, reads the server name and picks the backend by name
//!   ([`router::RouterCore`]). It remembers the client's original DCID until the client switches
//!   to the backend's connection IDs.
//! - Later packets: every backend issues fixed-length connection IDs that carry its server ID in
//!   plaintext (QUIC-LB draft, plaintext layout; [`cid`]). The router decodes the server ID from
//!   the DCID of any packet and forwards it, with no per-connection routing state.
//! - Return path: per client flow the router owns one socket towards the backend and relays the
//!   backend's replies to the client ([`server::PassthroughRouter`]).
//!
//! Also here: a test backend ([`backend`]), a mini load balancer that moves a flow between
//! routers at runtime ([`lb`]), the terminating baseline built on
//! `stargate_forwarding::forward_quic_connection_until_shutdown` ([`terminating`]), and helpers
//! for synthetic Initial floods ([`synth`]). The `qpp-router` binary runs either router; the
//! `qpp-bench` binary produces the numbers in `RESULTS.md`.
//!
//! This is a POC: readable over fast, IPv4 loopback in the measurements, no metrics export.
//!
//! Design: SDD 1.3, D-DEP-18 (regional ingress; SRD DSC-01, DSC-03, RES-01, RES-08, PSA-01,
//! SEC-L2-02, SEC-L2-11, PER-05). Bounds that follow the SDD at revision 0.74:
//!
//! - Flow table of 65,536 flows per router pod, in two reserved sets that never evict each other
//!   ([`server`]): every new flow is unverified (16,384, evicted least recently active first
//!   within the set); a flow is verified (49,152, left only by idle timeout) once the client
//!   echoes a connection ID the backend sent it (return routability). One socket per flow needs a
//!   widened ephemeral port range and file descriptor limit at that size.
//! - A retransmitted Initial whose CRYPTO bytes are already held is dropped, so it neither takes
//!   one of the 2 held datagrams (3,000 bytes) nor rejects the pending ClientHello ([`router`]).
//! - 16-bit server IDs: a 2-bit deployment color over a 14-bit StatefulSet ordinal
//!   ([`cid::ServerId`]).
//!
//! Design note: the SDD calls flows opened by a routed ClientHello verified; a ClientHello proves
//! nothing about its source address, so verification here is return routability (see
//! [`server`]).
//!
//! Not built here: the configurable QUIC-to-TCP fallback timer (a pool-side setting) and the
//! TCP carrier listener.

pub mod backend;
pub mod bounded;
pub mod certs;
pub mod cid;
pub mod client;
pub mod crypto;
pub mod first_flight;
pub mod lb;
pub mod packet;
pub mod probe;
pub mod router;
pub mod server;
pub mod synth;
pub mod terminating;
pub mod tls;
