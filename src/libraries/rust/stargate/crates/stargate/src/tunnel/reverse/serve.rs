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
//!   is the replica's current one, also when both waited for the announcement and the older one
//!   attaches first (the older one then drains, below).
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
//! - SDD 4.7, D-SEC-03 (SRD PSA-02, PSA-06), make-before-break rotation: when a newer serving
//!   tunnel of the same replica ID and incarnation authenticates and attaches (the proxy rotated
//!   its projected token, pool-link `client::ReplicaTunnel::run`), the older tunnel is marked
//!   draining (`MemberEnd::Rotated`). Its session hands the replica's registration to the newer
//!   tunnel, which installs its connection in place of the older one, so the replica stays
//!   routable without a gap and keeps its in-flight accounting; the older tunnel takes no new
//!   request and its streams finish. Its session closes it with code 0 (never GoAway, so the
//!   proxy's other tunnel serves on) when its last stream ends, or at the expiry of the token
//!   it presented plus the maximum drain time (`PoolControlConfig::rotation_max_drain`,
//!   Proposed 30 min) at the latest. At most two serving tunnels per replica ID and
//!   incarnation: a third ends the drain of the oldest, which then closes once idle or within
//!   one lease. A second tunnel of the same incarnation is never refused as a duplicate; a lower
//!   incarnation stays refused (`handshake`).
//! - SDD 4.7, D-SEC-03 (SRD PSA-06), D-SEC-06 (SRD PSA-12): the tunnel's principal is
//!   revalidated every revalidation interval (at most 30 s), also while it drains
//!   (`super::CredentialEnd`). An expired one takes no new requests and closes once idle
//!   within the expiry close grace (draining after a rotation: within the maximum drain time
//!   past the expiry). One whose identity or issuer left trust closes at once, so within 30 s
//!   of the revocation, and its streams end with an error (the caller's stream breaks; see
//!   `http_proxy::upstream` for the SSE error event). One whose rights narrowed keeps its
//!   streams until they finish, within the revoked drain.
//!
//! D-SEC-03's bound of the maximum drain time past the old token's expiry applies to the older
//! tunnel of a rotation, whose replica is routed through the newer one; it is used up to 0.6 of
//! the token's lifetime (`rotation_max_drain_for`). A tunnel that expires without a newer one
//! (a proxy that does not rotate: rotation off, or an older pool-link) keeps the POC-state
//! expiry close grace, so the proxy, which redials only after Stargate closed the tunnel, is
//! routable again promptly; a stream longer than that grace is cut, as before this slice.

use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant, SystemTime};

use quinn::{Connection, VarInt};
use tokio::sync::watch;
use tracing::{debug, info, warn};

use stargate_protocol::StreamStopCode;
use stargate_protocol::control::{Ack, ControlFrame, read_control_frame, write_control_frame};

use crate::auth::{AuthRefusal, PoolPrincipal};
use crate::routing_state::{
    AdmitRefusal, AttachedProxy, BackendIdentity, MemberEnd, PoolDrain, PoolProxy, ProxyAdmission,
    ProxySlot, RegistrationIdentity, ReplicaRole,
};

use super::super::connection::TunnelConnection;
use super::super::raw_quic::RawQuicConnectionHandle;
use super::control::{
    ControlRuntime, NOT_A_RELAY, cancelled_or_pending, revalidation_ticker, sleep_until_or_pending,
    tick_or_pending,
};
use super::{CLOSE_IDLE_POLL, CredentialEnd, REVOKED_TUNNEL_DRAIN, close_connection_when_idle};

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
    // D-SEC-03 (SRD PSA-02, PSA-06): make-before-break.
    /// A newer tunnel of the same replica and incarnation attached (a token rotation): this one
    /// drains; its registration went to the newer tunnel.
    Rotated(Arc<PoolProxy>),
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
        let mut handed_over = None;
        match &attached.superseded {
            // D-SEC-03 (SRD PSA-02, PSA-06): the same process dialed again with a rotated token:
            // the older tunnel drains, and its registration moves to this one.
            Some(previous) if attached.rotated => {
                info!(
                    pool_id = %self.pool_id(),
                    replica_id = %self.replica_id,
                    incarnation = self.incarnation,
                    "a newer serving tunnel of this proxy replica authenticated; the older one \
                     drains"
                );
                handed_over = state
                    .take_pool_proxy_registration(previous, MemberEnd::Rotated)
                    .await;
            }
            Some(previous) => {
                info!(
                    pool_id = %self.pool_id(),
                    replica_id = %self.replica_id,
                    previous_incarnation = previous.incarnation,
                    incarnation = self.incarnation,
                    "replacing the proxy replica's previous serving tunnel"
                );
                if let Some(generation) =
                    state.end_pool_proxy(previous, MemberEnd::Superseded).await
                {
                    generation.tunnel_connections().retire();
                }
            }
            None => {}
        }
        // D-SEC-03 (SRD PSA-06): no gap in routing; requests choose this tunnel from now on.
        if let Some(running) = handed_over {
            let generation = running.generation();
            if generation.replace_reverse_connection(self.tunnel.clone()) {
                let mut slot = attached.proxy.slot().await;
                if matches!(*slot, ProxySlot::Pending) {
                    *slot = ProxySlot::Active(running);
                    drop(slot);
                    self.attached_to(attached).await;
                    return Ok(());
                }
                *slot = ProxySlot::Ended;
            }
            // The registration was retired, or this attachment ended meanwhile: end the
            // handed-over registration and register anew below.
            state.end_registration(running).await;
            generation.tunnel_connections().retire();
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
        self.attached_to(attached).await;
        Ok(())
    }

    /// Records the attachment whose registration is now active and applies the backend state.
    async fn attached_to(&mut self, attached: AttachedProxy) {
        info!(
            pool_id = %self.pool_id(),
            replica_id = %self.replica_id,
            incarnation = self.incarnation,
            rotated = attached.rotated,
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
    }

    fn on_proxy_ended(&mut self) -> Option<Exit> {
        let attachment = self.attached.take()?;
        self.next_change = None;
        match attachment.proxy.end_reason() {
            // D-SEC-03 (SRD PSA-06): a newer tunnel of this replica and incarnation attached.
            Some(MemberEnd::Rotated) => {
                info!(
                    pool_id = %self.pool_id(),
                    replica_id = %self.replica_id,
                    incarnation = self.incarnation,
                    in_flight = self.tunnel.in_flight().load(Ordering::Acquire),
                    "serving tunnel draining: a newer one from the same proxy replica took over \
                     its requests"
                );
                Some(Exit::Rotated(attachment.proxy))
            }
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

    /// Detaches `proxy` from its pool; starts the lease when nothing else holds the pool. Also
    /// forgets it as its replica's draining tunnel, should a rotation have recorded it while it
    /// was ending (D-SEC-03), so no end path leaves an entry behind.
    fn release(&self, proxy: &PoolProxy) {
        self.runtime.state.pools().release_draining(proxy);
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

    // D-SEC-03 (SRD PSA-02, PSA-06): rotation drains, bounded; revocation closes.
    /// Drains this tunnel after a newer one of the same replica and incarnation took its
    /// registration (it takes no new request), then closes it with code 0:
    ///
    /// - when its last stream ends (polled every [`CLOSE_IDLE_POLL`]);
    /// - at the expiry of the token it presented plus `rotation_max_drain` at the latest; the
    ///   expiry is the principal's `exp`, and also the moment revalidation first reports it
    ///   expired (an authenticator's own clock), whichever deadline is earlier;
    /// - at once when revalidation finds its identity or issuer left trust (its streams end
    ///   with an error); within the revoked drain when its rights narrowed;
    /// - within one lease when a third tunnel of the replica and incarnation, or a newer
    ///   process, attached ([`PoolProxy::draining_stopped`]).
    ///
    /// On Stargate's shutdown it closes with the GoAway code after the goAway drain, as every
    /// tunnel does (D-SG-21). Returns once the connection is closed.
    async fn drain_rotated(&mut self, proxy: &PoolProxy) {
        let pool_control = self.runtime.proxy.pool_control.clone();
        let max_drain = rotation_max_drain_for(
            pool_control.rotation_max_drain,
            self.principal.expires_at,
            self.principal.issued_at,
        );
        if max_drain < pool_control.rotation_max_drain
            && !ROTATION_DRAIN_CLAMP_WARNED.swap(true, Ordering::Relaxed)
        {
            warn!(
                pool_id = %self.principal.pool_id,
                configured_ms = pool_control.rotation_max_drain.as_millis() as u64,
                used_ms = max_drain.as_millis() as u64,
                "--pool-rotation-max-drain-ms is above 0.6 of this pool's token lifetime; \
                 rotated tunnels drain for at most 0.6 of the lifetime (logged once)"
            );
        }
        let mut deadline = rotation_drain_deadline(
            self.principal.expires_at,
            SystemTime::now(),
            Instant::now(),
            max_drain,
        );
        let in_flight = self.tunnel.in_flight().clone();
        let connection = self.connection.clone();
        let shutdown = self.runtime.shutdown.clone();
        let stop = proxy.draining_stopped().clone();
        let mut revalidation = revalidation_ticker(&self.runtime);
        let mut expiry_seen = false;
        let mut stopped = false;
        // One timer across iterations: a sleep made anew in each iteration would never fire
        // while revalidation ticks more often than it.
        let mut idle_poll = tokio::time::interval_at(
            tokio::time::Instant::now() + CLOSE_IDLE_POLL,
            CLOSE_IDLE_POLL,
        );
        idle_poll.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        let (end, reason): (&str, &'static [u8]) = loop {
            tokio::select! {
                biased;
                _ = connection.closed() => {
                    debug!(
                        pool_id = %self.principal.pool_id,
                        replica_id = %self.replica_id,
                        "draining serving tunnel closed by the proxy"
                    );
                    return;
                }
                // D-SG-21 (SRD RES-08, SVC-03): Stargate leaves; GoAway as for every tunnel.
                _ = shutdown.cancelled() => {
                    close_connection_when_idle(
                        &connection,
                        &in_flight,
                        pool_control.go_away_drain,
                        StreamStopCode::GoAway.into(),
                        b"stargate shutting down",
                    )
                    .await;
                    return;
                }
                // D-SEC-03 (SRD PSA-06): a third tunnel, or a newer process, attached.
                _ = stop.cancelled(), if !stopped => {
                    stopped = true;
                    deadline = deadline.min(Instant::now() + pool_control.lease);
                    info!(
                        pool_id = %self.principal.pool_id,
                        replica_id = %self.replica_id,
                        incarnation = self.incarnation,
                        "another serving tunnel of this proxy replica attached; the oldest stops \
                         draining and closes once idle or within one lease"
                    );
                }
                _ = tick_or_pending(revalidation.as_mut()) => match self.revalidate() {
                    Ok(()) => {}
                    Err(refusal) => match CredentialEnd::of(refusal.reason) {
                        CredentialEnd::Expired => {
                            if !std::mem::replace(&mut expiry_seen, true) {
                                deadline = deadline.min(instant_after(Instant::now(), max_drain));
                            }
                        }
                        CredentialEnd::RightsRevoked => {
                            deadline = deadline.min(Instant::now() + REVOKED_TUNNEL_DRAIN);
                        }
                        // D-SEC-03 (SRD PSA-06): closed within the revalidation interval.
                        CredentialEnd::TrustRevoked => {
                            warn!(
                                pool_id = %self.principal.pool_id,
                                replica_id = %self.replica_id,
                                reason = refusal.reason.as_str(),
                                in_flight = in_flight.load(Ordering::Acquire),
                                "pool credential revoked; closing the draining serving tunnel now"
                            );
                            break ("revoked", CredentialEnd::TrustRevoked.close_reason());
                        }
                    },
                },
                _ = idle_poll.tick() => {
                    if in_flight.load(Ordering::Acquire) == 0 {
                        break ("drained", b"rotated: drained");
                    }
                    if Instant::now() >= deadline {
                        warn!(
                            pool_id = %self.principal.pool_id,
                            replica_id = %self.replica_id,
                            in_flight = in_flight.load(Ordering::Acquire),
                            "rotated serving tunnel reached its maximum drain time; closing it"
                        );
                        break ("deadline", b"rotated: maximum drain time");
                    }
                }
            }
        };
        connection.close(VarInt::from_u32(0), reason);
        info!(
            pool_id = %self.principal.pool_id,
            replica_id = %self.replica_id,
            incarnation = self.incarnation,
            end,
            "rotated serving tunnel closed"
        );
    }

    async fn finish(mut self, exit: Exit) {
        // D-SEC-03 (SRD PSA-06): whatever ends the session, its tunnel is not left recorded as
        // a draining one.
        if let Some(attachment) = &self.attached {
            self.runtime
                .state
                .pools()
                .release_draining(&attachment.proxy);
        }
        // No new request from here on: the registration ends first (D-SG-21: stop opening
        // streams on a tunnel Stargate is leaving).
        self.detach().await;
        // D-SEC-03 (SRD PSA-02, PSA-06): the older tunnel of a rotation drains, bounded.
        if let Exit::Rotated(proxy) = &exit {
            self.drain_rotated(proxy).await;
            self.runtime.state.pools().release_draining(proxy);
            debug!(
                pool_id = %self.principal.pool_id,
                replica_id = %self.replica_id,
                "serving tunnel session ended"
            );
            return;
        }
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
            // D-SEC-03 (SRD PSA-06), D-SEC-06 (SRD PSA-12): expired: once idle within the
            // expiry close grace; identity or issuer left trust: at once; rights narrowed: once
            // idle within the revoked drain.
            Exit::CredentialRefused(refusal) => {
                let end = CredentialEnd::of(refusal.reason);
                (
                    Some(end.close_grace(
                        self.runtime.proxy.authenticator().expiry_close_grace(),
                        self.principal.expires_at <= SystemTime::now(),
                    )),
                    VarInt::from_u32(0),
                    end.close_reason(),
                )
            }
            Exit::Rotated(_) => unreachable!("drained above"),
        };
        if let Exit::CredentialRefused(refusal) = &exit {
            let end = CredentialEnd::of(refusal.reason);
            warn!(
                pool_id = %self.principal.pool_id,
                replica_id = %self.replica_id,
                reason = refusal.reason.as_str(),
                in_flight = self.tunnel.in_flight().load(Ordering::Acquire),
                closes = if end == CredentialEnd::TrustRevoked { "now" } else { "once idle" },
                "pool credential no longer valid; closing the serving tunnel"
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

/// Whether the clamp of [`rotation_max_drain_for`] was logged in this process.
static ROTATION_DRAIN_CLAMP_WARNED: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);

// D-SEC-03 (SRD PSA-02, PSA-06): the drain must end before the newer tunnel's token rotates.
/// The maximum drain past expiry for a rotated tunnel whose token runs from `issued_at` to
/// `expires_at`: `configured`, at most 0.6 of the token's lifetime.
///
/// Why 0.6: the kubelet rotates a token at 0.8 of its lifetime L, so the newer tunnel's token
/// was issued about 0.2 L before the older one's expiry, and rotates again 0.8 L after that,
/// that is 0.6 L past the older one's expiry. pool-link dials a rotation only while one tunnel
/// serves (at most two per replica), so a drain longer than 0.6 L would delay that rotation, and
/// one longer than 0.8 L would let the newer token expire while it is the only routed tunnel.
/// Without `iat` (or an `iat` not before `exp`) the lifetime is unknown and `configured` is used.
fn rotation_max_drain_for(
    configured: Duration,
    expires_at: SystemTime,
    issued_at: Option<SystemTime>,
) -> Duration {
    match issued_at.and_then(|issued| expires_at.duration_since(issued).ok()) {
        Some(lifetime) if !lifetime.is_zero() => configured.min((lifetime / 5).saturating_mul(3)),
        _ => configured,
    }
}

// D-SEC-03 (SRD PSA-02, PSA-06): the bound on a rotated tunnel's drain.
/// When a rotated tunnel closes at the latest: the expiry of the token it presented
/// (`expires_at`, read against the wall clock `now_system`) plus `max_drain`, as an instant
/// relative to `now`. A token already expired counts from `now`.
fn rotation_drain_deadline(
    expires_at: SystemTime,
    now_system: SystemTime,
    now: Instant,
    max_drain: Duration,
) -> Instant {
    let until_expiry = expires_at
        .duration_since(now_system)
        .unwrap_or(Duration::ZERO);
    instant_after(now, until_expiry.saturating_add(max_drain))
}

/// `now + after`, or a far-future instant when that does not fit (an absurd expiry or drain).
fn instant_after(now: Instant, after: Duration) -> Instant {
    const FAR: Duration = Duration::from_secs(10 * 365 * 24 * 3600);
    now.checked_add(after.min(FAR))
        .or_else(|| now.checked_add(Duration::from_secs(24 * 3600)))
        .unwrap_or(now)
}

#[cfg(test)]
mod tests {
    use super::*;

    // D-SEC-03 (SRD PSA-06), D-SEC-06 (SRD PSA-12): what each refusal does to a tunnel.
    #[test]
    fn credential_ends_by_refusal_reason() {
        use crate::auth::AuthRefusalReason as Reason;
        let grace = Duration::from_secs(30);
        for (reason, end) in [
            (Reason::Expired, CredentialEnd::Expired),
            (Reason::UnknownIssuer, CredentialEnd::TrustRevoked),
            (Reason::UnknownIdentity, CredentialEnd::TrustRevoked),
            (Reason::BadSignature, CredentialEnd::TrustRevoked),
            (Reason::MissingRight, CredentialEnd::RightsRevoked),
            (Reason::RoutingKeyRevoked, CredentialEnd::RightsRevoked),
        ] {
            assert_eq!(CredentialEnd::of(reason), end, "{reason:?}");
        }
        assert_eq!(CredentialEnd::Expired.close_grace(grace, true), grace);
        assert_eq!(
            CredentialEnd::TrustRevoked.close_grace(grace, false),
            Duration::ZERO
        );
        assert_eq!(
            CredentialEnd::RightsRevoked.close_grace(grace, false),
            REVOKED_TUNNEL_DRAIN
        );
        assert_eq!(
            CredentialEnd::RightsRevoked.close_grace(grace, true),
            grace,
            "expired too: the shorter expiry grace"
        );
        assert_eq!(
            CredentialEnd::Expired.close_reason(),
            b"pool credential expired"
        );
        assert_eq!(
            CredentialEnd::TrustRevoked.close_reason(),
            b"pool credential revoked"
        );
    }

    // D-SEC-03 (SRD PSA-06): the maximum drain is at most 0.6 of the token's lifetime.
    #[test]
    fn rotation_max_drain_is_at_most_0_6_of_the_token_lifetime() {
        let issued = SystemTime::UNIX_EPOCH + Duration::from_secs(1_000_000);
        let configured = Duration::from_secs(30 * 60);
        // A 1 h token: 0.6 h is 36 min, so the configured 30 min stand.
        assert_eq!(
            rotation_max_drain_for(configured, issued + Duration::from_secs(3600), Some(issued)),
            configured
        );
        // A 10 min token (the kubelet's minimum): 6 min.
        assert_eq!(
            rotation_max_drain_for(configured, issued + Duration::from_secs(600), Some(issued)),
            Duration::from_secs(360)
        );
        // Unknown lifetime: no iat, or an iat not before exp.
        assert_eq!(
            rotation_max_drain_for(configured, issued + Duration::from_secs(600), None),
            configured
        );
        assert_eq!(
            rotation_max_drain_for(configured, issued, Some(issued)),
            configured
        );
    }

    // D-SEC-03 (SRD PSA-06): the drain ends at the old token's expiry plus the maximum drain
    // time; a token already expired counts from now.
    #[test]
    fn rotation_drain_deadline_is_expiry_plus_max_drain() {
        let now = Instant::now();
        let wall = SystemTime::UNIX_EPOCH + Duration::from_secs(1_000_000);
        let max = Duration::from_secs(30 * 60);
        assert_eq!(
            rotation_drain_deadline(wall + Duration::from_secs(600), wall, now, max),
            now + Duration::from_secs(600) + max
        );
        assert_eq!(
            rotation_drain_deadline(wall - Duration::from_secs(600), wall, now, max),
            now + max
        );
    }
}
