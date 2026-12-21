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
//! dials each listed replica with pool-link's tunnel client (handshake v2, tunnel protocol 4),
//! serves the request streams with its own forwarding, and publishes its accounting on a feed
//! port that the pool's relay reads. The legacy path (worker tokens, gRPC registration, HTTP/3
//! and WebTransport, D-SEC-08) is unchanged and stays the default; the two are never active
//! together (the `pylon` binary chooses).
//!
//! Since the separate pool relay (SDD 0.68, D-PRL-09, decided 2026-12-09) Pylon runs no relay
//! role: its tunnels carry requests only (no control stream), it announces nothing, publishes
//! nothing to Stargate and never withdraws the pool. The Pylon relay (its own Deployment, the
//! `pylon-relay` binary in `crates/pylon-relay`) announces the pool, holds its lease, reads every
//! Pylon replica's feed and publishes the pool keyed by Pylon replica.
//!
//! Implements (L2 SDD; requirements in parentheses):
//!
//! - SDD 3.5, D-PXY-01 (PXY-01, RES-07): pool-link's [`TunnelClient`](dynamo_pool_link::client::TunnelClient):
//!   raw QUIC with the replica's name as SNI, handshake v2 (version, pool token, replica ID,
//!   incarnation), client-side keep-alive, one stream per request, reconnects with jittered
//!   backoff from 1 s to 30 s ([`start_pool_proxy`]). No control stream: a tunnel built without
//!   a control hook is a version 4 serving tunnel; Stargate ends it with the GoAway close code
//!   after draining it, which stops the tunnel (`client::is_go_away_close`).
//! - SDD 3.7, D-DSC-02 (DSC-02), D-DSC-03 (PRL-05, RES-07), D-DSC-04 (DSC-09, RES-03): with
//!   [`StargateReplicas::Discovery`] (`--l2-discovery-seed`), pool-link's
//!   [`Discovery`](dynamo_pool_link::discovery::Discovery) follows the environment's list from
//!   one seed (WatchStargates v2, presenting the pool token), and its
//!   [`TunnelSet`](dynamo_pool_link::discovery::TunnelSet) owns the tunnels: one per listed
//!   replica that is not `DRAINING`, dialed at the listed ingress address with the listed SNI
//!   name; a removed or draining replica's tunnel drains; a list outage changes nothing.
//!   [`StargateReplicas::Static`] (`--l2-seed`) stays for tests and local development.
//! - SDD 3.5, D-PXY-15 (PXY-07, PRL-07, PRL-10): the accounting feed ([`PoolFeed`]):
//!   pool-link's `feed::FeedServer` on the feed port, TLS with the certificate the pod mounts,
//!   reading this replica's accounting of every declared model (`load.rs`), under the tunnel
//!   client's replica ID and incarnation, so the relay's per-proxy entry joins with this
//!   replica's tunnels at Stargate. Only the configured relay service account may read it: the
//!   relay's projected token (audience `l2-feed`) is checked with the Kubernetes TokenReview API
//!   ([`TokenReviewValidator`]). Every change of Pylon's accounting tells the feed
//!   (`FeedServer::load_changed`); the feed coalesces (50 ms) and reports at least every second.
//!   The replica ID must be the pod UID when the feed runs (the `pylon` binary checks it): the
//!   relay's roster keys on the EndpointSlice's `targetRef.uid`.
//! - SDD 4.7, D-SEC-02 (SEC-L2-02, PSA-01): the seed's TLS is verified against the L2 CA bundle
//!   (or the platform roots); the `pylon` binary installs aws-lc-rs as the process's rustls
//!   provider before any connection, so the discovery follower's tonic channel uses it too. The
//!   feed is TLS 1.3 only. `--production-config-check` refuses insecure settings (the `pylon`
//!   binary).
//! - SDD 3.5, D-PXY-02 (PXY-02, PXY-03, BKD-01, BKD-02, BKD-03): the handler is Pylon's
//!   `forward_tunnel_request` ([`PylonTunnelHandler`]).
//! - SDD 3.5, D-PXY-03 (PXY-04, OVL-03), D-PXY-07 (PXY-05), D-PXY-08 (PXY-14), D-PXY-12 (PXY-05,
//!   PXY-06, ING-11): Pylon's admission, header policy, session header and refusals inside the
//!   handler (`quic_http_tunnel/core.rs` lists what the pool path changes).
//! - SDD 3.5, D-PXY-04 (PXY-07), SDD 3.6, D-PRL-05 (PRL-07, PRL-09): the feed's load is
//!   Pylon's own accounting (`load.rs`).
//! - SDD 3.5, D-PXY-05 (PXY-08, MDL-02): `GET /ready` answers 503 until one of this replica's
//!   tunnels is first connected (Stargate accepted its handshake), so a rollout waits for each
//!   new replica to reach Stargate. From then on readiness follows Pylon's own state only: 200
//!   while the engine serves a model (an admitted model advertised active, so its health check
//!   and canaries pass), the replica has a declaration and is not shutting down. A Stargate or
//!   discovery outage never makes the pool unready (D-DSC-04). `metrics.rs` lists the pool
//!   path's metrics.
//! - SDD 3.5, D-PXY-06 (PXY-09, MDL-09): SIGTERM runs pool-link's proxy sequence while the
//!   tunnels still serve: the feed reports every model `draining`, Pylon waits until every relay
//!   connection wrote that report (2 s at most) and then `feed::RELAY_PUBLISH_GRACE` (1 s) for
//!   the relays to publish it; only then do the tunnels drain, within Pylon's drain timing;
//!   Pylon's `DrainCounters` summarize it ([`PoolProxyHandle::shutdown`]).
//! - SDD 3.6, D-PRL-02 (PRL-02, DSC-07): the declaration file is read with pool-link's shared
//!   reader (`control::read_declaration`, also the Dynamo frontend's and both relays'), at startup
//!   and every second. Its model names are what the feed reports. A deleted declaration (the file
//!   missing on two reads in a row) closes the tunnels and turns readiness off (the relay
//!   withdraws the pool); when a valid declaration appears again, Pylon dials again. A file
//!   missing at startup, in a directory that exists, starts the replica undeclared: it dials
//!   nothing until a valid declaration appears.
//! - SDD 4.7, D-SEC-03 (PSA-02, PSA-06): pool-link's token provider reads the projected token
//!   file on every handshake and for every WatchStargates v2 call.
//! - SDD 2.1, D-DEP-01 (PRC-03, SVC-07): the shared code is pool-link's; engine forwarding,
//!   queue admission, calibration and stats collection stay in Pylon. HTTP/3 and WebTransport
//!   stay Pylon-only and legacy-only.
//!
//! # Mapping from the legacy configuration
//!
//! | Legacy | Pool path |
//! |---|---|
//! | `--inference-server-id` | the replica ID (`--l2-replica-id`, else `POD_UID`, else `HOSTNAME`, else `--inference-server-id`; `POD_UID` required with the feed) |
//! | `--tls-cert-path` (trust anchor, hot-reloaded) | `TlsTrust::from_pem_file` |
//! | `--quic-insecure` | `TlsTrust::InsecureSkipVerify` |
//! | `--stargate-address` and the WatchStargates v1 follower | `--l2-discovery-seed URL` (WatchStargates v2), a `DiscoveryConfig` |
//! | `--grpc-tls-ca-cert-path` | the seed's trust (`SeedTrust::from_pem`), else `--tls-cert-path`'s bundle |
//! | reverse-tunnel target from the registration ack, SNI override | the listed `ingress_address` and `sni_name`; for tests `--l2-seed ADDR[=SERVER_NAME]`, a `ReplicaTarget` |
//! | `--auth-token`, `--auth-token-file` (worker token) | `--l2-token-file` (projected token, pool-link `TokenProvider::File`) |
//! | `--pylon-shutdown-drain-timeout-ms` | the same budget ([`PoolProxyConfig::shutdown_drain_timeout`]) |
//! | the registration stream's stats | the accounting feed (`--l2-feed-*`), read by the Pylon relay |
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
//!   never ends a tunnel (pool-link runs each in its own task), so only a pool-link fault can
//!   panic a tunnel task; a panic of the whole set ends the pool proxy's task, which the `pylon`
//!   binary treats as critical (it exits). The supervisor, with the same doubling schedule,
//!   stays for `--l2-seed`.
//! - Design note (D-DSC-02): a `None` discovery token is filled in with the tunnel client's, so
//!   the list and the tunnels present the same projected token.
//! - Design note (D-PXY-05): the SDD's first-join rule (unready until an accepted member of a
//!   Stargate replica) becomes the first connected tunnel: without a control stream a proxy no
//!   longer sees membership, which is the relay's (pool-link `docs/relay.md`). A tunnel
//!   Stargate accepted is what a proxy can see of being reachable; the relay's own readiness
//!   waits for membership. Stargate accepts a serving tunnel of a pool that is not announced
//!   yet but routes nothing to it, so a new pool's first Pylon replicas may turn ready before
//!   the relay's announcement is accepted; they serve once it is.
//! - Design note (D-PXY-06): the legacy accept window (keep accepting for 2 s after the
//!   registration closes) becomes the wait for the relays to take the draining report and
//!   publish it: until then the tunnels serve normally; afterwards Stargate sends nothing new,
//!   and what it still sends is refused with `draining` and retried on a sibling replica.
//!   Without a feed there is nobody to tell, and the tunnels drain at once.
//! - Design note (D-PRL-02): Pylon no longer compares declaration generations. A rejoin is the
//!   relay's to fence (Stargate refuses a withdrawn generation's announcement); a proxy tunnel
//!   carries no announcement, so redialing whenever a valid declaration is present is safe, as
//!   on the Dynamo frontend.
//! - Design note (D-PXY-05): the legacy `StartupReadiness` never turns back; the pool path sets
//!   it both ways ([`crate::StartupReadiness::set_ready`]), for the engine's state, the
//!   declaration and the replica's shutdown. The SDD keeps a withdrawn Dynamo frontend ready for
//!   its direct clients; Pylon without a declaration closes its tunnels and has no other
//!   ingress on this path, so it serves nothing and turns unready.

mod load;
mod metrics;
mod proxy;
mod session;
#[cfg(test)]
mod tests;
mod token_review;

pub use crate::quic_http_tunnel::PylonTunnelHandler;
pub use dynamo_pool_link::auth::TokenProvider;
pub use dynamo_pool_link::client::{
    BackoffConfig, DEFAULT_TOKEN_ROTATION_CHECK, QuicTransportSettings, ReplicaStatus,
    ReplicaTarget, TlsTrust, TunnelClientConfig,
};
pub use dynamo_pool_link::control::{
    ANNOUNCEMENT_STARGATE_ID_BYTES, DeclarationFileError, MAX_DECLARATION_FILE_BYTES,
    PoolDeclaration, ReadDeclaration,
};
pub use dynamo_pool_link::discovery::{
    DiscoveryConfig, DiscoveryStatus, ReplicaKey, SeedTrust, TunnelState,
};
pub use dynamo_pool_link::feed::{
    FeedServer, FeedServerConfig, FeedServerStats, FeedServerTls, FeedTokenValidator,
    RELAY_PUBLISH_GRACE, ServiceAccountName, StaticTokenValidator,
};
pub use metrics::{FEED_EVENTS, MEMBER_STATES};
pub use proxy::{
    DEFAULT_DECLARATION_POLL_INTERVAL, DEFAULT_DRAINING_REPORT_TIMEOUT, PYLON_BACKEND_KIND,
    PoolFeed, PoolProxyConfig, PoolProxyError, PoolProxyHandle, StargateReplicas,
    load_pool_declaration, read_pool_declaration, start_pool_proxy,
};
pub use session::SessionHeader;
pub use token_review::{
    IN_CLUSTER_CA_PATH, IN_CLUSTER_TOKEN_PATH, TOKEN_REVIEW_TIMEOUT, TokenReviewError,
    TokenReviewValidator,
};
