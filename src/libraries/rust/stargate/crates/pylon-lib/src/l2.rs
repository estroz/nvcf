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
//! joins L2 as a pool proxy replica instead of registering over gRPC: it follows the
//! environment's Stargate replica list from one seed (pool-link's WatchStargates v2 follower),
//! dials each listed replica with pool-link's tunnel client (handshake v2), runs pool-link's
//! relay role on every tunnel's control stream, and serves the request streams with its own
//! forwarding. The legacy
//! path (worker tokens, gRPC registration, HTTP/3 and WebTransport, D-SEC-08) is unchanged and
//! stays the default; the two are never active together (the `pylon` binary chooses).
//!
//! Implements (L2 SDD; requirements in parentheses):
//!
//! - SDD 3.5, D-PXY-01 (PXY-01, RES-07): pool-link's [`TunnelClient`](dynamo_pool_link::client::TunnelClient):
//!   raw QUIC with the replica's name as SNI, handshake v2 (version, pool token, replica ID,
//!   incarnation), client-side keep-alive, one stream per request, reconnects with jittered
//!   backoff from 1 s to 30 s ([`start_pool_proxy`]).
//! - SDD 3.7, D-DSC-02 (DSC-02), D-DSC-03 (PRL-05, RES-07), D-DSC-04 (DSC-09, RES-03): with
//!   [`StargateReplicas::Discovery`] (`--l2-discovery-seed`), pool-link's
//!   [`Discovery`](dynamo_pool_link::discovery::Discovery) follows the environment's list from
//!   one seed (WatchStargates v2, presenting the pool token), and its
//!   [`TunnelSet`](dynamo_pool_link::discovery::TunnelSet) owns the tunnels: one per listed
//!   replica that is not `DRAINING`, dialed at the listed ingress address with the listed SNI
//!   name; a removed or draining replica's tunnel drains; a list outage changes nothing.
//!   [`StargateReplicas::Static`] (`--l2-seed`) stays for tests and local development.
//! - SDD 4.7, D-SEC-02 (SEC-L2-02, PSA-01): the seed's TLS is verified against the L2 CA bundle
//!   (or the platform roots); the `pylon` binary installs aws-lc-rs as the process's rustls
//!   provider before any connection, so the discovery follower's tonic channel uses it too.
//! - SDD 3.5, D-PXY-02 (PXY-02, PXY-03, BKD-01, BKD-02, BKD-03): the handler is Pylon's
//!   `forward_tunnel_request` ([`PylonTunnelHandler`]).
//! - SDD 3.5, D-PXY-03 (PXY-04, OVL-03), D-PXY-07 (PXY-05), D-PXY-08 (PXY-14), D-PXY-12 (PXY-05,
//!   PXY-06, ING-11): Pylon's admission, header policy and refusals inside the handler
//!   (`quic_http_tunnel/core.rs` lists what the pool path changes).
//! - SDD 3.5, D-PXY-04 (PXY-07), SDD 3.6, D-PRL-05 (PRL-07, PRL-09): the relay role's load is
//!   Pylon's own accounting (`load.rs`).
//! - SDD 3.5, D-PXY-05 (PXY-08, MDL-02): `GET /ready` answers 503 until a Stargate replica
//!   first counts this replica a member, so a rollout waits for each new replica to join (a
//!   permanent `poolHello` refusal therefore leaves a new replica unready). From the first join
//!   on, readiness follows Pylon's own state only: 200 while the engine serves a model (an
//!   admitted model advertised active, so its health check and canaries pass) and the replica
//!   is neither shutting down nor withdrawn. A Stargate or discovery outage never makes the pool
//!   unready (D-DSC-04). Membership per Stargate replica is exported as
//!   `pylon_l2_stargate_member{stargate, refusal}`, and `pylon_l2_joined` shows the first join
//!   (`metrics.rs` lists every pool path metric).
//! - SDD 3.5, D-PXY-06 (PXY-09, MDL-09), SDD 3.6, D-PRL-02 (PRL-02, DSC-07): SIGTERM reports
//!   every model `draining`, then drains the tunnels, within Pylon's drain timing; Pylon's
//!   `DrainCounters` summarize it ([`PoolProxyHandle::shutdown`]).
//! - SDD 3.6, D-PRL-01 (PRL-01, DSC-04, MDL-10), D-PRL-03 (PRL-03, PRL-06, PRL-10), D-PRL-04
//!   (PRL-04): pool-link's relay role, one per replica, each reporting only its own share;
//!   changes are published as Pylon's runtime state signals them.
//! - SDD 3.6, D-PRL-01 (PRL-01, DSC-04), D-DEP-01 (PRC-03): the declaration file is read with
//!   pool-link's shared reader (`control::read_declaration`, also the Dynamo frontend's), so both
//!   pool proxies parse it identically: bounded by the control-frame cap, strictly UTF-8,
//!   `backend_kind` `openai_http` ([`PYLON_BACKEND_KIND`]), and checked to fit one `poolHello`
//!   ([`read_pool_declaration`]). It is read at startup and by the watcher; a change is
//!   announced at once, a deletion withdraws the pool.
//! - SDD 4.7, D-SEC-03 (PSA-02, PSA-06): pool-link's token provider reads the projected token
//!   file on every handshake, for `tokenRefresh` and for every WatchStargates v2 call.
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
//! | `--stargate-address` and the WatchStargates v1 follower | `--l2-discovery-seed URL` (WatchStargates v2), a `DiscoveryConfig` |
//! | `--grpc-tls-ca-cert-path` | the seed's trust (`SeedTrust::from_pem`), else `--tls-cert-path`'s bundle |
//! | reverse-tunnel target from the registration ack, SNI override | the listed `ingress_address` and `sni_name`; for tests `--l2-seed ADDR[=SERVER_NAME]`, a `ReplicaTarget` |
//! | `--auth-token`, `--auth-token-file` (worker token) | `--l2-token-file` (projected token, pool-link `TokenProvider::File`) |
//! | `--pylon-shutdown-drain-timeout-ms` | the same budget ([`PoolProxyConfig::shutdown_drain_timeout`]) |
//!
//! # Deviations and design notes
//!
//! - Design note (D-DSC-03): Pylon's own WatchStargates v1 follower is not used on this path:
//!   v1 entries carry only gRPC addresses (the reverse-tunnel address came from the registration
//!   ack), and with an issuer registry Stargate serves v1 lists only to unauthenticated readers
//!   it explicitly allows (D-SEC-08). pool-link's follower asks for v2 and reads a v1 answer
//!   only as its fallback (D-DSC-06).
//! - Design note (D-DSC-03, D-PXY-01): on the discovery path `TunnelSet` alone restarts a
//!   replica tunnel whose task panicked, or ended while its replica is still listed: after a
//!   per-replica jittered backoff from 1 s to 30 s, reset once a tunnel ran for 60 s
//!   (`TunnelState::Restarting`), never in a tight loop. Pylon does not wrap `TunnelSet` with
//!   its supervisor, which could only restart the whole set. A panic in Pylon's request handler
//!   or in the relay role never ends a tunnel (pool-link runs each in its own task), so only a
//!   pool-link fault can panic a tunnel task; a panic of the whole set ends the pool proxy's
//!   task, which the `pylon` binary treats as critical (it exits). The supervisor, with the same
//!   doubling schedule, stays for `--l2-seed`.
//! - Design note (D-DSC-02): a `None` discovery token is filled in with the tunnel client's, so
//!   the list and the tunnels present the same projected token.
//! - Design note (D-PXY-06): the legacy accept window (keep accepting for 2 s after the
//!   registration closes, because routers keep sending until they see the close) becomes the
//!   wait for Stargate's ack of the draining report: until then the tunnels serve normally;
//!   afterwards Stargate sends nothing new, and what it still sends is refused with `draining`
//!   and retried on a sibling replica.
//! - SDD 3.6, D-PRL-02 (PRL-02, DSC-07), the withdraw fence: after a withdraw Pylon closes its
//!   tunnels, stops the discovery follower and stays up, unready, but keeps watching its
//!   declaration file. A file that comes back at a generation that would rejoin
//!   (`RelayRole::would_rejoin`: strictly above the withdrawn one, or any generation after a
//!   withdrawal without one) goes to `RelayRole::set_declaration` once the withdrawn tunnels have
//!   drained (so the pool is never announced again on a dying tunnel), which rejoins: Pylon dials
//!   its tunnels again (a new run of the supervisor or the tunnel set, and of the follower) and
//!   readiness waits for a new first join (D-PXY-05). A file with an equal, lower or no generation
//!   leaves the pool withdrawn, logged once. The tunnels' run ends whenever the relay role is
//!   withdrawn, also when pool-link withdrew it on a Stargate replica's `pool withdrawn` refusal;
//!   Pylon then waits with `RelayRole::await_withdrawn` until the `withdraw` pool-link sent on the
//!   other control streams was answered, and closes the tunnels only if the role is still
//!   withdrawn: a declaration recreated during that wait is applied to the live tunnels, which are
//!   kept. A declaration file missing at startup, in a directory that exists, starts the replica
//!   withdrawn (`RelayRole::builder_undeclared`); it joins when a valid declaration appears. A
//!   missing directory fails startup (the `pylon` binary).
//!   `pylon_l2_withdrawn{cause}` and `pylon_l2_withdrawn_generation` show the withdrawal, read
//!   from `RelayRole::withdrawal`.
//! - Design note (D-PXY-05): the legacy `StartupReadiness` never turns back; the pool path sets
//!   it both ways ([`crate::StartupReadiness::set_ready`]), for the engine's state and the
//!   replica's shutdown.
//! - Design note (D-PXY-05): the SDD keeps a withdrawn Dynamo frontend ready for its direct
//!   clients. A withdrawn Pylon closes its tunnels and has no other ingress on this path, so it
//!   serves nothing and turns unready.

mod load;
mod metrics;
mod proxy;
mod relay_compat;

pub use crate::quic_http_tunnel::PylonTunnelHandler;
pub use dynamo_pool_link::auth::TokenProvider;
pub use dynamo_pool_link::client::{
    BackoffConfig, QuicTransportSettings, ReplicaStatus, ReplicaTarget, TlsTrust,
    TunnelClientConfig,
};
pub use dynamo_pool_link::control::{
    ANNOUNCEMENT_STARGATE_ID_BYTES, DeclarationFileError, MAX_DECLARATION_FILE_BYTES,
    PoolDeclaration, ReadDeclaration,
};
pub use dynamo_pool_link::discovery::{
    DiscoveryConfig, DiscoveryStatus, ReplicaKey, SeedTrust, TunnelState,
};
pub use proxy::{
    DEFAULT_DECLARATION_POLL_INTERVAL, DEFAULT_WITHDRAW_TIMEOUT, PYLON_BACKEND_KIND,
    PoolProxyConfig, PoolProxyError, PoolProxyHandle, StargateReplicas, load_pool_declaration,
    read_pool_declaration, start_pool_proxy,
};
pub use relay_compat::{MemberState, RelayTiming, RolePhase};
