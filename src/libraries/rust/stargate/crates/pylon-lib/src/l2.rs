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

//! Pylon as an L2 pool proxy: the projected-token path.
//!
//! When Pylon is given a projected service-account token file and a pool declaration file, it
//! joins L2 as a pool proxy replica instead of registering over gRPC: it dials each Stargate
//! replica with pool-link's tunnel client (handshake v2), runs pool-link's relay role on every
//! tunnel's control stream, and serves the request streams with its own forwarding. The legacy
//! path (worker tokens, gRPC registration, HTTP/3 and WebTransport, D-SEC-08) is unchanged and
//! stays the default; the two are never active together (the `pylon` binary chooses).
//!
//! Implements (L2 SDD; requirements in parentheses):
//!
//! - SDD 3.5, D-PXY-01 (PXY-01, RES-07): pool-link's [`TunnelClient`](dynamo_pool_link::client::TunnelClient):
//!   raw QUIC with the replica's name as SNI, handshake v2 (version, pool token, replica ID,
//!   incarnation), client-side keep-alive, one stream per request, reconnects with jittered
//!   backoff from 1 s to 30 s ([`start_pool_proxy`]). A replica's tunnel task that panics is
//!   logged and started again by the supervisor, after a backoff of its own.
//! - SDD 3.5, D-PXY-02 (PXY-02, PXY-03, BKD-01, BKD-02, BKD-03): the handler is Pylon's
//!   `forward_tunnel_request` ([`PylonTunnelHandler`]).
//! - SDD 3.5, D-PXY-03 (PXY-04, OVL-03), D-PXY-07 (PXY-05), D-PXY-08 (PXY-14), D-PXY-12 (PXY-05,
//!   PXY-06, ING-11): Pylon's admission, header policy and refusals inside the handler
//!   (`quic_http_tunnel/core.rs` lists what the pool path changes).
//! - SDD 3.5, D-PXY-04 (PXY-07), SDD 3.6, D-PRL-05 (PRL-07, PRL-09): the relay role's load is
//!   Pylon's own accounting (`load.rs`).
//! - SDD 3.5, D-PXY-05 (PXY-08, MDL-02): `GET /ready` answers 200 only while at least one
//!   Stargate replica counts this replica a member, and turns back when none does, on shutdown
//!   and after a withdraw. A permanent `poolHello` refusal (identity, routing key, declaration)
//!   therefore leaves the replica unready.
//! - SDD 3.5, D-PXY-06 (PXY-09, MDL-08), SDD 3.6, D-PRL-02 (PRL-02, DSC-07): SIGTERM reports
//!   every model `draining`, then drains the tunnels, within Pylon's drain timing; Pylon's
//!   `DrainCounters` summarize it ([`PoolProxyHandle::shutdown`]).
//! - SDD 3.6, D-PRL-01 (PRL-01, DSC-04, MDL-09), D-PRL-03 (PRL-03, PRL-06, PRL-10), D-PRL-04
//!   (PRL-04): pool-link's relay role, one per replica, each reporting only its own share;
//!   changes are published as Pylon's runtime state signals them.
//! - SDD 3.6, D-PRL-06 (DSC-11): the declaration file (`declaration.rs`, the Dynamo frontend's
//!   format) is read by one bounded, strict reader (at most the control-frame cap, UTF-8, must
//!   fit one `poolHello`) at startup and by the watcher; a change is announced at once, a
//!   deletion withdraws the pool.
//! - SDD 4.7, D-SEC-03 (PSA-02, PSA-06): pool-link's token provider reads the projected token
//!   file on every handshake and for `tokenRefresh`.
//! - SDD 2.1, D-DEP-01 (PRC-03, SVC-07): the shared code is pool-link's; engine forwarding,
//!   queue admission, calibration and stats collection stay in Pylon. HTTP/3 and WebTransport
//!   stay Pylon-only and legacy-only.
//!
//! # Mapping from the legacy configuration
//!
//! | Legacy | Pool path |
//! |---|---|
//! | `--inference-server-id` | the replica ID (`--l2-replica-id`, else `POD_UID`, else `HOSTNAME`, else `--inference-server-id`) |
//! | `--tls-cert-path` (trust anchor) | `TlsTrust::from_pem` |
//! | `--quic-insecure` | `TlsTrust::InsecureSkipVerify` |
//! | reverse-tunnel target from the registration ack, SNI override | `--l2-seed ADDR[=SERVER_NAME]`, a `ReplicaTarget` |
//! | `--auth-token`, `--auth-token-file` (worker token) | `--l2-token-file` (projected token, pool-link `TokenProvider::File`) |
//! | `--pylon-shutdown-drain-timeout-ms` | the same budget ([`PoolProxyConfig::shutdown_drain_timeout`]) |
//!
//! # Deviations and design notes
//!
//! - Design note (D-DSC-03): the replicas come from `--l2-seed` (one or more). Pylon's
//!   WatchStargates v1 follower is not used for this path: v1 entries carry only gRPC addresses
//!   (the reverse-tunnel address came from the registration ack), and with an issuer registry
//!   Stargate serves v1 lists only to unauthenticated readers it explicitly allows (D-SEC-08).
//!   [`StargateReplicas::Watch`] is the seam for pool-link's WatchStargates v2 follower.
//! - Design note (D-PXY-06): the legacy accept window (keep accepting for 2 s after the
//!   registration closes, because routers keep sending until they see the close) becomes the
//!   wait for Stargate's ack of the draining report: until then the tunnels serve normally;
//!   afterwards Stargate sends nothing new, and what it still sends is refused with `draining`
//!   and retried on a sibling replica.
//! - Design note (D-PRL-02): after a withdraw the process announces nothing again (pool-link's
//!   relay role makes it final), so Pylon closes its tunnels and stays up, unready, until the
//!   pod is stopped. Rejoining needs a restart with a declaration file present.
//! - Design note (D-PXY-05): the legacy `StartupReadiness` never turns back; the pool path sets
//!   it both ways ([`crate::StartupReadiness::set_ready`]).

mod declaration;
mod load;
mod proxy;

pub use crate::quic_http_tunnel::PylonTunnelHandler;
pub use declaration::{
    ANNOUNCEMENT_STARGATE_ID_BYTES, DeclarationError, MAX_POOL_DECLARATION_BYTES, ReadDeclaration,
    check_announcement_size, load_pool_declaration, parse_pool_declaration, read_declaration,
};
pub use dynamo_pool_link::auth::TokenProvider;
pub use dynamo_pool_link::client::{
    BackoffConfig, QuicTransportSettings, ReplicaStatus, ReplicaTarget, TlsTrust,
    TunnelClientConfig,
};
pub use dynamo_pool_link::control::{MemberState, PoolDeclaration, RelayTiming, RolePhase};
pub use proxy::{
    DEFAULT_DECLARATION_POLL_INTERVAL, DEFAULT_WITHDRAW_TIMEOUT, PoolProxyConfig, PoolProxyError,
    PoolProxyHandle, StargateReplicas, start_pool_proxy,
};
