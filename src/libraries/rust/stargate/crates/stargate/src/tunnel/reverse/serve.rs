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

//! A pool proxy replica's serving tunnel on the protocol 4 path.
//!
//! From wire protocol 4 a pool proxy's tunnel carries requests only (SDD 3.6, D-PRL-09): the
//! pool is announced, leased and published by its relay replicas' control streams
//! (`super::control`). After a v2 handshake from an identity with the `serve` right (and no
//! relay mapping), this session attaches the tunnel to its pool once the pool is in the view,
//! routes it as one backend of the pool's cluster by the relays' reports, and closes it when
//! Stargate leaves.
//!
//! Implements:
//! - SDD 3.6, D-PRL-09 (SRD PRL-01, PRL-04, PSA-10) and the decision of 2026-12-10: a pool
//!   becomes routable only after its relay's announcement was accepted. A tunnel of a pool that
//!   is not announced (yet, or any more after a withdrawal or lease expiry) is accepted, counted
//!   as a serving tunnel, and never routed to; coverage reports it as a tunnel without an
//!   announcement (D-DSC-05). It attaches as soon as the pool enters the view.
//! - SDD 3.3, D-SG-08 (SRD DSC-06, DSC-07, PRL-02, DSC-14) and D-PRL-09: an attached tunnel
//!   renews the pool's lease, so a relay outage alone does not remove a pool with live tunnels;
//!   a higher incarnation of the replica supersedes its older tunnel, and a lower one is
//!   refused; of two tunnels of the same incarnation (the same process) the later handshake
//!   wins, also when both waited for the announcement and the older one attaches first.
//! - SDD 3.6, D-PRL-04 (SRD PRL-04), SDD 3.3, D-SG-07 (SRD SEL-04, PRL-04, RES-09): the backend's
//!   state is the newest fresh relay entry for the replica, joined with this live tunnel
//!   (`routing_state::relay_state`): a replica without a tunnel here is never chosen, and one
//!   without a usable entry is routable with unknown load until a relay's roster lists it; once
//!   listed, it is routed only while the pool's newest roster lists it (D-PRL-09, roster
//!   removal), whatever its tunnel.
//! - SDD 3.4, D-SG-23 (SRD MDL-07, UC-3): the pool's drain deadline goes to placement through the
//!   backend's registration (`PoolDrainDeadline`), and drain completion and impact read the
//!   replica's in-flight count and capacity from its entry.
//! - SDD 3.3, D-SG-21 (SRD RES-08, DSC-03, SVC-03): on graceful shutdown the session stops new
//!   requests on the tunnel (its registration ends first), lets the in-flight ones finish within
//!   the goAway drain, then closes the tunnel with `StreamStopCode::GoAway`, which a protocol 4
//!   proxy reads as Stargate's go-away (pool-link `client::is_go_away_close`).
//! - SDD 4.7, D-SEC-05 (SRD PSA-10) and wire protocol 4: a control stream on a serve-only tunnel
//!   is refused: its first frame is answered with an `ack` carrying a permanent refusal
//!   (`identity lacks the publish right ...`, refusal code `not_authorized`), and the stream
//!   ends; the tunnel keeps serving.
//! - SDD 4.7, D-SEC-03 (SRD PSA-06), D-SEC-06 (SRD PSA-12): the tunnel's principal is
//!   revalidated every revalidation interval; an expired one takes no new requests and closes
//!   once idle within the expiry close grace, a revoked one within the revoked drain.
//!
//! Design note (D-SEC-03): a protocol 4 proxy has no control stream, so it cannot send
//! `tokenRefresh`: its tunnel closes when its token expires (once idle, within the expiry close
//! grace) and the proxy redials with its current token file. The SDD's in-band refresh applies
//! to the relays' control streams only.

use std::sync::Arc;
use std::time::{Duration, Instant};

use quinn::{Connection, VarInt};
use tokio::sync::watch;
use tracing::{debug, info, warn};

use stargate_protocol::StreamStopCode;
use stargate_protocol::control::{Ack, ControlFrame, read_control_frame, write_control_frame};

use crate::auth::{AuthRefusal, AuthRefusalReason, PoolPrincipal};
use crate::routing_state::{
    AdmitRefusal, BackendIdentity, MemberEnd, PoolDrain, PoolProxy, ProxyAdmission, ProxySlot,
    RegistrationIdentity, ReplicaRole,
};

use super::super::connection::TunnelConnection;
use super::super::raw_quic::RawQuicConnectionHandle;
use super::control::{
    ControlRuntime, NOT_A_RELAY, cancelled_or_pending, revalidation_ticker, sleep_until_or_pending,
    tick_or_pending,
};
use super::{REVOKED_TUNNEL_DRAIN, close_connection_when_idle};

/// How long a tunnel waits before attaching again after its registration could not be created.
const ATTACH_RETRY: Duration = Duration::from_secs(1);

/// The accepted v2 handshake of a pool proxy replica.
pub(super) struct ServeHandshake {
    pub(super) connection: Connection,
    /// The handshake's authenticated pool (D-SEC-05): an identity with `serve`.
    pub(super) principal: Arc<PoolPrincipal>,
    pub(super) replica_id: String,
    pub(super) incarnation: u64,
    /// The handshake's accept order (`ProxyAdmission::accepted`, D-SG-08).
    pub(super) accepted: u64,
}

/// Why a serving tunnel's session stopped.
enum Exit {
    /// Stargate is shutting down (D-SG-21).
    Shutdown,
    ConnectionClosed,
    /// A newer tunnel of the same replica took over.
    Superseded,
    /// The view has seen a higher incarnation of this replica (D-SG-08).
    StaleIncarnation,
    /// Revalidation refused the tunnel's credential.
    CredentialRefused(AuthRefusal),
}

/// The tunnel's attachment to its announced pool.
struct Attachment {
    proxy: Arc<PoolProxy>,
    drain: watch::Receiver<Option<PoolDrain>>,
    drain_open: bool,
    changes: watch::Receiver<u64>,
    changes_open: bool,
}

struct ServeSession {
    runtime: ControlRuntime,
    connection: Connection,
    /// The tunnel connection installed into each registration of this replica, shared so its
    /// in-flight count spans them.
    tunnel: TunnelConnection,
    principal: Arc<PoolPrincipal>,
    replica_id: String,
    incarnation: u64,
    /// The handshake's accept order (D-SG-08).
    accepted: u64,
    url: String,
    attached: Option<Attachment>,
    /// When routability next changes without an event (a value going stale, the drain
    /// deadline), from the last evaluation.
    next_change: Option<Instant>,
    /// When to try attaching again after a failed registration.
    retry_at: Option<Instant>,
    /// Whether "not announced" was logged since the last attachment.
    waiting_logged: bool,
    /// The newer process last logged for this tunnel (D-SG-08).
    newer_logged: Option<u64>,
    /// Whether the replica's drop from the pool's roster was logged (D-PRL-09).
    dropped_logged: bool,
}

// D-PRL-09 (SRD PRL-01, PRL-04), D-SG-08 (SRD DSC-06, DSC-07): one proxy replica's serving
// tunnel, from its handshake to its close.
/// Runs the session of one pool proxy replica's serving tunnel until the connection ends, the
/// replica is superseded or stale, its credential is refused, or Stargate shuts down; then
/// detaches it from its pool and closes the tunnel. See the module docs.
pub(super) async fn run_serve_session(runtime: ControlRuntime, handshake: ServeHandshake) {
    let ServeHandshake {
        connection,
        principal,
        replica_id,
        incarnation,
        accepted,
    } = handshake;
    // D-DSC-05 (SRD DSC-05, OBS-11): the serving tunnel counts for its pool while it is open,
    // announced or not, so coverage can report tunnels without an announcement.
    let _tunnel_guard = runtime.state.pools().tunnels().track(&principal.pool_id);
    spawn_control_stream_refusal(&runtime, &connection, &principal.pool_id, &replica_id);
    let session = ServeSession {
        tunnel: TunnelConnection::RawQuic(RawQuicConnectionHandle::new(connection.clone())),
        url: format!("l2-pool://{}/{}", principal.pool_id, replica_id),
        runtime,
        connection,
        principal,
        replica_id,
        incarnation,
        accepted,
        attached: None,
        next_change: None,
        retry_at: None,
        waiting_logged: false,
        newer_logged: None,
        dropped_logged: false,
    };
    session.run().await;
}

// D-SEC-05 (SRD PSA-10), D-PRL-09 (SRD PRL-01): a serve-only tunnel carries no control stream.
/// Refuses every stream the proxy opens on its serving tunnel, one at a time: its first frame
/// (if it sends one within the connect timeout) is answered with a permanent refusal, then the
/// stream ends. The tunnel itself keeps serving.
fn spawn_control_stream_refusal(
    runtime: &ControlRuntime,
    connection: &Connection,
    pool_id: &str,
    replica_id: &str,
) {
    let connection = connection.clone();
    let metrics = runtime.metrics.clone();
    let timeout = runtime.proxy.config.connect_timeout;
    let pool_id = pool_id.to_owned();
    let replica_id = replica_id.to_owned();
    runtime.task_tracker.spawn(async move {
        let mut warned = false;
        while let Ok((mut send, mut recv)) = connection.accept_bi().await {
            metrics
                .pool_control_frames_total("control_stream", "rejected")
                .inc();
            if !std::mem::replace(&mut warned, true) {
                warn!(
                    pool_id = %pool_id,
                    replica_id = %replica_id,
                    "a serve-only pool tunnel opened a control stream; refusing it (from \
                     protocol 4 only the pool relay's identity announces the pool)"
                );
            }
            let _ = tokio::time::timeout(timeout, read_control_frame(&mut recv)).await;
            let refusal = ControlFrame::Ack(Ack {
                accepted_revision: 0,
                rejected_reason: Some(NOT_A_RELAY.to_string()),
                joined: false,
            });
            let _ = tokio::time::timeout(timeout, write_control_frame(&mut send, &refusal)).await;
            let _ = send.finish();
            let _ = recv.stop(VarInt::from_u32(0));
        }
    });
}

async fn changed_or_pending(receiver: Option<&mut watch::Receiver<u64>>) -> bool {
    match receiver {
        Some(receiver) => receiver.changed().await.is_ok(),
        None => std::future::pending().await,
    }
}

/// Waits until the attached pool's drain or state changes (a closed channel is marked and not
/// waited on again); pending while not attached.
async fn attachment_changed(attachment: Option<&mut Attachment>) {
    let Some(Attachment {
        drain,
        drain_open,
        changes,
        changes_open,
        ..
    }) = attachment
    else {
        return std::future::pending().await;
    };
    let (watch_drain, watch_changes) = (*drain_open, *changes_open);
    let drain_changed = async {
        if watch_drain {
            drain.changed().await.is_ok()
        } else {
            std::future::pending().await
        }
    };
    let state_changed = async {
        if watch_changes {
            changes.changed().await.is_ok()
        } else {
            std::future::pending().await
        }
    };
    tokio::select! {
        open = drain_changed => *drain_open = open,
        open = state_changed => *changes_open = open,
    }
}

impl ServeSession {
    fn pool_id(&self) -> &str {
        &self.principal.pool_id
    }

    async fn run(mut self) {
        let mut revalidation = revalidation_ticker(&self.runtime);
        let mut announcements = self.runtime.state.pools().subscribe_announcements();
        let shutdown = self.runtime.shutdown.clone();
        let closed_connection = self.connection.clone();
        let exit = loop {
            if self.attached.is_none() && self.retry_at.is_none_or(|at| Instant::now() >= at) {
                announcements.borrow_and_update();
                self.retry_at = None;
                if let Err(exit) = self.attach().await {
                    break exit;
                }
            }
            let wake = match (self.next_change, self.retry_at) {
                (Some(change), Some(retry)) => Some(change.min(retry)),
                (change, retry) => change.or(retry),
            };
            let ended = self
                .attached
                .as_ref()
                .map(|attachment| attachment.proxy.ended().clone());
            let waiting = self.attached.is_none();
            tokio::select! {
                biased;
                _ = shutdown.cancelled() => break Exit::Shutdown,
                _ = closed_connection.closed() => break Exit::ConnectionClosed,
                _ = cancelled_or_pending(ended) => {
                    if let Some(exit) = self.on_proxy_ended() {
                        break exit;
                    }
                }
                // D-SG-23 (SRD MDL-07, DSC-11), D-PERF-03 (SRD PER-07): the pool's drain changed;
                // D-PRL-09 (SRD PRL-03, PRL-04): a relay report or the announced models changed.
                _ = attachment_changed(self.attached.as_mut()) => self.reapply().await,
                _ = sleep_until_or_pending(wake) => self.reapply().await,
                // D-PRL-09 (SRD PRL-01): a pool entered the view; try attaching again.
                _ = changed_or_pending(waiting.then_some(&mut announcements)) => {}
                _ = tick_or_pending(revalidation.as_mut()) => {
                    if let Err(refusal) = self.revalidate() {
                        break Exit::CredentialRefused(refusal);
                    }
                }
            }
        };
        self.finish(exit).await;
    }

    // D-PRL-09 (SRD PRL-01, PRL-04), D-SG-08 (SRD DSC-06, DSC-07), D-SG-19 (SRD SEL-13): attach
    // to the announced pool as one backend of its cluster.
    /// Tries to attach the tunnel to its pool. Not announced: stays waiting (`Ok`). Stale
    /// incarnation: the session ends (`Err`).
    async fn attach(&mut self) -> Result<(), Exit> {
        let state = self.runtime.state.clone();
        let _admission = state
            .pools()
            .lock_admission(
                &self.principal.pool_id,
                ReplicaRole::Proxy,
                &self.replica_id,
            )
            .await;
        let attached = match state.pools().attach_proxy(ProxyAdmission {
            pool_id: &self.principal.pool_id,
            replica_id: &self.replica_id,
            incarnation: self.incarnation,
            routing_key: self.principal.routing_key.as_deref(),
            accepted: self.accepted,
        }) {
            Ok(attached) => attached,
            // D-SG-08 (SRD DSC-07): a later tunnel of the same process attached first (both
            // waited for the announcement); this older one is superseded.
            Err(AdmitRefusal::NewerTunnel) => {
                info!(
                    pool_id = %self.pool_id(),
                    replica_id = %self.replica_id,
                    incarnation = self.incarnation,
                    "a newer serving tunnel of this proxy replica is attached; closing this one"
                );
                return Err(Exit::Superseded);
            }
            Err(AdmitRefusal::StaleIncarnation { highest }) => {
                warn!(
                    pool_id = %self.pool_id(),
                    replica_id = %self.replica_id,
                    incarnation = self.incarnation,
                    highest,
                    "a newer process of this proxy replica is known; closing its older tunnel"
                );
                return Err(Exit::StaleIncarnation);
            }
            Err(refusal) => {
                if !std::mem::replace(&mut self.waiting_logged, true) {
                    info!(
                        pool_id = %self.pool_id(),
                        replica_id = %self.replica_id,
                        reason = %refusal,
                        "serving tunnel accepted but not routed until its pool's relay \
                         announces the pool"
                    );
                }
                return Ok(());
            }
        };
        if let Some(previous) = &attached.superseded {
            info!(
                pool_id = %self.pool_id(),
                replica_id = %self.replica_id,
                previous_incarnation = previous.incarnation,
                incarnation = self.incarnation,
                "replacing the proxy replica's previous serving tunnel"
            );
            if let Some(generation) = state.end_pool_proxy(previous, MemberEnd::Superseded).await {
                generation.tunnel_connections().retire();
            }
        }
        let identity = RegistrationIdentity {
            inference_server_id: self.replica_id.clone(),
            cluster_id: self.principal.pool_id.clone(),
            inference_server_url: self.url.clone(),
            routing_key: self.principal.routing_key.clone(),
            reverse_tunnel: true,
            pool_id: Some(self.principal.pool_id.clone()),
        };
        let running = match state.begin_control_stream_registration(&identity) {
            Ok(running) => running,
            Err(status) => {
                warn!(
                    pool_id = %self.pool_id(),
                    replica_id = %self.replica_id,
                    error = %status.message(),
                    "could not register the proxy replica's backend; retrying"
                );
                self.release(&attached.proxy);
                self.retry_at = Some(Instant::now() + ATTACH_RETRY);
                return Ok(());
            }
        };
        let generation = running.generation();
        generation
            .set_pool_drain_deadline(attached.drain.borrow().as_ref().map(|drain| drain.deadline));
        generation.set_pool_region(&attached.region);
        let installed = generation
            .begin_reverse_connection_install()
            .is_some_and(|install| install.finish(self.tunnel.clone()));
        let mut slot = attached.proxy.slot().await;
        if !installed || !matches!(*slot, ProxySlot::Pending) {
            *slot = ProxySlot::Ended;
            drop(slot);
            state.end_registration(running).await;
            generation.tunnel_connections().retire();
            self.release(&attached.proxy);
            self.retry_at = Some(Instant::now() + ATTACH_RETRY);
            return Ok(());
        }
        *slot = ProxySlot::Active(running);
        drop(slot);
        info!(
            pool_id = %self.pool_id(),
            replica_id = %self.replica_id,
            incarnation = self.incarnation,
            "proxy replica's serving tunnel attached to its announced pool"
        );
        self.waiting_logged = false;
        self.attached = Some(Attachment {
            proxy: attached.proxy,
            drain: attached.drain,
            drain_open: true,
            changes: attached.changes,
            changes_open: true,
        });
        self.reapply().await;
        Ok(())
    }

    fn on_proxy_ended(&mut self) -> Option<Exit> {
        let attachment = self.attached.take()?;
        self.next_change = None;
        match attachment.proxy.end_reason() {
            Some(MemberEnd::Superseded) => {
                info!(
                    pool_id = %self.pool_id(),
                    replica_id = %self.replica_id,
                    incarnation = self.incarnation,
                    "serving tunnel superseded by a newer one from the same proxy replica"
                );
                Some(Exit::Superseded)
            }
            // D-PRL-09 (SRD PRL-01): the pool was withdrawn; the tunnel stays, unrouted, and
            // attaches again when a relay announces the pool again.
            Some(MemberEnd::Withdrawn | MemberEnd::Left) | None => {
                self.release(&attachment.proxy);
                None
            }
        }
    }

    // D-SG-07 (SRD SEL-04, PRL-04), D-PRL-04 (SRD PRL-04), D-PRL-08 (SRD PRL-03): publish this
    // replica's backend state into its registration; the pool's cluster sums the replicas.
    async fn reapply(&mut self) {
        let Some(attachment) = self.attached.as_mut() else {
            return;
        };
        let drain = attachment
            .drain
            .borrow_and_update()
            .as_ref()
            .map(|drain| drain.deadline);
        attachment.changes.borrow_and_update();
        let proxy = attachment.proxy.clone();
        let now = Instant::now();
        let Some(routing) = self.runtime.state.pools().proxy_routing(&proxy, now) else {
            return;
        };
        let backend = &routing.backend;
        self.next_change = backend.next_change(now, drain);
        // D-SG-08 (SRD DSC-07): a newer process of this replica is reported: this tunnel takes
        // no new requests while it waits for that process's tunnel.
        let newer = backend.newer_process();
        if newer.is_some() && self.newer_logged != newer {
            info!(
                pool_id = %self.pool_id(),
                replica_id = %self.replica_id,
                incarnation = self.incarnation,
                reported_incarnation = ?newer,
                "the relays report a newer process of this proxy replica; not routing on its \
                 older tunnel"
            );
        }
        self.newer_logged = newer;
        // D-PRL-09 (SRD PRL-04), roster removal: listed once, dropped since; no new requests.
        let dropped = backend.is_dropped();
        if dropped && !self.dropped_logged {
            info!(
                pool_id = %self.pool_id(),
                replica_id = %self.replica_id,
                "the pool's newest roster no longer lists this proxy replica (unready or \
                 terminating); not routing on its tunnel"
            );
        }
        self.dropped_logged = dropped;
        // D-SG-23 (SRD SLO-07, MDL-20), D-API-06 (SRD OBS-05), D-OBS-04 (SRD SLO-05): the
        // replica's in-flight count, capacity and view age for drains and the operator API.
        proxy.set_in_flight(backend.in_flight(&routing.models, now));
        proxy.set_capacity(backend.capacity(&routing.models, now));
        proxy.set_observed(backend.observations(&routing.models));
        let update = backend.registration_update(
            &BackendIdentity {
                pool_id: &self.principal.pool_id,
                replica_id: &self.replica_id,
                url: &self.url,
            },
            &routing.models,
            now,
            drain,
        );
        let received_at = backend.received_at().unwrap_or(now);
        let slot = proxy.slot().await;
        if let ProxySlot::Active(running) = &*slot {
            running.generation().set_pool_drain_deadline(drain);
            // D-SG-12 (SRD SEL-07): set before the update, which rebuilds the cluster's snapshots.
            running.generation().set_pool_region(&routing.region);
            self.runtime
                .state
                .apply_received_registration_update(
                    running,
                    &update,
                    true,
                    Some(self.connection.rtt()),
                    received_at,
                )
                .await;
        }
        debug!(
            pool_id = %self.pool_id(),
            replica_id = %self.replica_id,
            reported = backend.is_reported(),
            models = routing.models.len(),
            "proxy replica's backend state applied"
        );
    }

    // D-SEC-03 (SRD PSA-06), D-SEC-07 (SRD PSA-11): revalidate the tunnel's principal.
    fn revalidate(&mut self) -> Result<(), AuthRefusal> {
        let current = self
            .runtime
            .proxy
            .authenticator()
            .revalidate_pool(&self.principal)?;
        self.principal = current;
        Ok(())
    }

    /// Detaches `proxy` from its pool; starts the lease when nothing else holds the pool.
    fn release(&self, proxy: &PoolProxy) {
        let released = self
            .runtime
            .state
            .pools()
            .release_proxy(proxy, self.runtime.proxy.pool_control.lease);
        if let Some(ticket) = released.lease {
            self.runtime.spawn_lease_expiry(&self.principal, ticket);
        }
    }

    /// Ends the tunnel's registration (no new request from here on) and detaches it.
    async fn detach(&mut self) {
        let Some(attachment) = self.attached.take() else {
            return;
        };
        if let Some(generation) = self
            .runtime
            .state
            .end_pool_proxy(&attachment.proxy, MemberEnd::Left)
            .await
        {
            generation.tunnel_connections().retire();
        }
        self.release(&attachment.proxy);
    }

    async fn finish(mut self, exit: Exit) {
        // No new request from here on: the registration ends first (D-SG-21: stop opening
        // streams on a tunnel Stargate is leaving).
        self.detach().await;
        let pool_control = self.runtime.proxy.pool_control.clone();
        let (grace, code, reason): (Option<Duration>, VarInt, &'static [u8]) = match &exit {
            // D-SG-21 (SRD RES-08, DSC-03, SVC-03): finish the in-flight requests within the
            // goAway drain, then close with the GoAway code so the proxy does not redial.
            Exit::Shutdown => (
                Some(pool_control.go_away_drain),
                StreamStopCode::GoAway.into(),
                b"stargate shutting down",
            ),
            Exit::ConnectionClosed => (None, VarInt::from_u32(0), b""),
            Exit::Superseded => (Some(pool_control.lease), VarInt::from_u32(0), b"superseded"),
            Exit::StaleIncarnation => (
                Some(Duration::ZERO),
                VarInt::from_u32(0),
                b"stale incarnation",
            ),
            Exit::CredentialRefused(refusal) if refusal.reason == AuthRefusalReason::Expired => (
                Some(self.runtime.proxy.authenticator().expiry_close_grace()),
                VarInt::from_u32(0),
                b"pool credential expired",
            ),
            Exit::CredentialRefused(_) => (
                Some(REVOKED_TUNNEL_DRAIN),
                VarInt::from_u32(0),
                b"pool credential revoked",
            ),
        };
        if let Exit::CredentialRefused(refusal) = &exit {
            warn!(
                pool_id = %self.principal.pool_id,
                replica_id = %self.replica_id,
                reason = refusal.reason.as_str(),
                "pool credential no longer valid; closing the serving tunnel once idle"
            );
        }
        if let Some(grace) = grace {
            let in_flight = self.tunnel.in_flight().clone();
            close_connection_when_idle(&self.connection, &in_flight, grace, code, reason).await;
        }
        debug!(
            pool_id = %self.principal.pool_id,
            replica_id = %self.replica_id,
            "serving tunnel session ended"
        );
    }
}
