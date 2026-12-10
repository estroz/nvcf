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

//! The Stargate side of the pool control stream.
//!
//! After a v2 handshake from a pool proxy replica with a projected pool identity, the replica
//! opens one more bidirectional stream on the tunnel: the control stream (SDD 3.8, D-API-05).
//! This module accepts it, binds it to the handshake's authenticated pool, applies its frames to
//! the pool view and answers each with an `ack`.
//!
//! Implements:
//! - SDD 3.8, D-API-05 (SRD PRL-01, PRL-03, DSC-04, DSC-07, DSC-11, DSC-12): the control stream,
//!   frame by frame, with an `ack` per proxy frame.
//! - SDD 4.7, D-SEC-05 (SRD PSA-08, PSA-09, PSA-10, DSC-10): the stream belongs to the pool the
//!   handshake authenticated. The pool ID never comes from a frame; `poolHello` must repeat the
//!   handshake's replica ID and incarnation and the connection's bound routing key, and needs
//!   the `publish` right (so does every `stateUpdate`). A `tokenRefresh` that authenticates
//!   another pool or routing key revokes the stream's credential.
//! - SDD 4.7, D-SEC-07 (SRD PSA-11): announced models outside the namespace's declared models
//!   are ignored and counted; revalidation narrows them on live streams.
//! - SDD 4.7, D-SEC-03 (SRD PSA-02, PSA-06), server side, and D-SEC-06 (SRD PSA-12):
//!   `tokenRefresh` keeps the connection alive across token rotation. It is verified for the
//!   rights the stream uses (`serve`, plus `publish` for a member). With the same pool, routing
//!   key and at least the same rights it becomes the stream's principal, so the expiry the
//!   revalidation checks moves forward. With another pool, routing key or fewer rights it
//!   revokes the stream's credential; the old rights are never kept. A refresh that does not
//!   verify leaves the current principal, which is revalidated at once. Token contents are
//!   never logged.
//! - SDD 3.6, D-PRL-01 (SRD PRL-01, DSC-04, MDL-10): `poolHello` announces models, backend kind,
//!   features, routing key, weight and connected Stargates. Its `desiredState` and
//!   `drainDeadlineUnixMs` are ignored: drains come from the L2 control plane (D-SG-23).
//! - SDD 3.6, D-PRL-02 (SRD PRL-02, DSC-07) and SDD 3.3, D-SG-08 (SRD DSC-06, DSC-07, PRL-02,
//!   DSC-14): membership, leases, incarnations and revisions (with the member table in
//!   `routing_state::pool_view`).
//! - SDD 3.6, D-PRL-03 (SRD PRL-03, PRL-06, PRL-10), D-PRL-04 (SRD PRL-04) and SDD 3.3, D-SG-07
//!   (SRD SEL-04, PRL-04, RES-09): state publication into one backend per replica of the pool's
//!   cluster, with per-value freshness ([`share`]).
//! - SDD 3.3, D-SG-21 (SRD RES-08, DSC-03, SVC-03): `goAway` with the drain deadline on graceful
//!   shutdown, then no new requests, in-flight requests finish, and the tunnel closes with
//!   `StreamStopCode::GoAway` at the latest at the deadline. The goAway drain has its own
//!   budget, shorter than the process shutdown budget.
//! - SDD 3.4, D-SG-23 (SRD MDL-07, DSC-11, UC-3) and SDD 3.8, D-API-05 (SRD DSC-11): drains
//!   managed top-down. Each `poolHello` gives the pool view the member's declared models and
//!   its principal's cluster ID and region; the pool view evaluates the pool's drain from the
//!   replica's drain set (`crate::drains`), whatever the pool reports, and re-evaluates it when
//!   the set changes, with no frame from the proxy. The session follows the pool's drain:
//!   placement reads its deadline (`PoolDrainDeadline`), and the session sends it to the proxy
//!   in a `drain` frame after the ack of the hello that makes the session a member, and again
//!   whenever it changes (state, deadline or names). The frame goes only to a peer that
//!   negotiated protocol version 3 or later (`DRAIN_PROTOCOL_VERSION`); it is not acked.
//! - SDD 3.7, D-DSC-05 (SRD DSC-05, OBS-11): the Stargate replicas each member reports reaching.
//!
//! # Frame rules
//!
//! | Frame | Not a member | Member |
//! |---|---|---|
//! | `poolHello` | validated, fenced by a withdrawal tombstone, then admitted (joins the pool) | revision newer: replaces the announcement; else acked, not applied |
//! | `stateUpdate` | rejected (`ack` with a reason) | needs `publish`; revision newer, or equal with no entries (a heartbeat): applied; else acked, not applied |
//! | `withdraw` | needs `publish`; applied as for a member (a leased pool leaves the view) | needs `publish`; every member announcing the withdrawn declaration generation or lower, or none, leaves at once (this one included), members announcing a higher one stay, and the pool leaves the view when none remain; a tombstone fences the withdrawn generation (D-PRL-02) |
//! | `tokenRefresh` | verified | verified |
//! | `ack`, `goAway`, `drain` | rejected (Stargate sends them; a protocol violation, acked with a reason) | rejected |
//!
//! The `ack` carries the highest revision applied on this stream (`acceptedRevision`) and, for a
//! rejected frame, the reason. A frame that does not decode (including over-size frames and
//! over-long lists) ends the stream. A session that is not a member is closed unless a
//! `poolHello` is accepted within the connect timeout of the tunnel opening (or within one lease
//! after its membership was withdrawn); a `withdraw` from a session that is not a member does not
//! extend that.
//!
//! Design note (D-PRL-02, D-SG-08): a `withdraw` is applied whether or not the session is a
//! member. A proxy replica sends it on every control stream it holds, and one that is not a
//! member on some Stargate replica at that moment (it just redialed and its declaration is
//! already gone, or its pool is in its lease there) must still fence that replica. The pool is
//! the stream's authenticated pool, never one named in a frame, and the principal must hold
//! `publish` for it, so a `withdraw` cannot reach another pool.
//!
//! Design note (D-SG-08): revisions are compared per control stream. Across streams of one
//! replica the newest accepted `poolHello` wins: it supersedes the older stream's membership
//! (same incarnation: the same process reconnected, for example before Stargate noticed the old
//! tunnel was gone) or its older incarnation.
//!
//! Design note (D-PRL-03): pool-link documents a revision as increasing "with every frame that
//! changes state", so a heartbeat may repeat the last revision. An empty `stateUpdate` with the
//! current revision is therefore applied as a heartbeat (it renews freshness); any other frame
//! whose revision is not newer is acked without being applied.
//!
//! Design note (D-SEC-07): the handshake binds the connection to the namespace's single
//! declared routing key (`auth::projected`), so `poolHello` must announce exactly that key. A
//! namespace with several keys still cannot serve over v2; letting the hello pick one of them
//! needs the handshake to authenticate without binding a key first.
//!
//! Compatibility: only raw QUIC tunnels carry a control stream. A v2 handshake over HTTP/3, or
//! from a legacy worker token or the development open authenticator (no pool identity), is
//! served exactly like a v1 handshake and needs a gRPC registration (D-SG-30).

mod share;

use std::collections::BTreeSet;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use anyhow::{Result, bail};
use quinn::{Connection, RecvStream, SendStream, VarInt};
use tokio::sync::{mpsc, watch};
use tokio_util::sync::CancellationToken;
use tokio_util::task::TaskTracker;
use tracing::{debug, info, warn};

use dynamo_pool_link::names::{BackendKind, parse_declared_features};
use stargate_protocol::control::{
    Ack, ControlFrame, Drain, GoAway, PoolHello, StateUpdate, TokenRefresh, Withdraw,
    read_control_frame, write_control_frame,
};
use stargate_protocol::{DRAIN_PROTOCOL_VERSION, ProtocolError, StreamStopCode};

use crate::auth::projected::WarnedClaims;
use crate::auth::{AuthPurpose, AuthRefusal, AuthRefusalReason, PoolPrincipal, PoolRight};
use crate::metrics::StargateMetrics;
use crate::routing_state::{
    LeaseTicket, MemberAdmission, MemberAnnouncement, MemberEnd, MemberSlot, PoolDrain, PoolMember,
    RegistrationIdentity, StargateState, TombstoneTicket, WithdrawFence,
};

use super::super::QuicHttpProxy;
use super::super::connection::TunnelConnection;
use super::super::raw_quic::RawQuicConnectionHandle;
use super::{REVOKED_TUNNEL_DRAIN, close_connection_when_idle};

use share::{Receipt, ReplicaIdentity, ReplicaShares};

/// Frames buffered between the stream reader and the session. The reader stops reading when
/// it is full, so QUIC flow control slows a sender the session cannot keep up with. Every frame
/// needs an ack anyway, so read-ahead buys little; a decoded frame can reach about 2 MiB.
const CONTROL_FRAME_QUEUE: usize = 2;

/// Pool control-stream and pool-view settings (SDD 3.3, 3.6).
///
/// The lease and heartbeat travel to the pool proxy in the v2 handshake ack (`leaseMs`,
/// `heartbeatMs`), so both must fit in `u32` milliseconds.
// D-SG-08 (SRD DSC-06, DSC-07), D-SG-07 (SRD SEL-04), D-PRL-03 (SRD PRL-03): the configurable
// lease, freshness and heartbeat values, with the SDD's proposed defaults.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PoolControlConfig {
    /// How long a pool stays a member after its last control stream closes (D-SG-08).
    pub lease: Duration,
    /// How long a reported value counts as current after its observation time; older values
    /// are missing, never zero (D-SG-07).
    pub freshness: Duration,
    /// The `stateUpdate` heartbeat interval announced to pool proxies (D-PRL-03).
    pub heartbeat: Duration,
    /// Deadline of a drain entry without one, counted from when this replica first saw the
    /// entry (D-SG-23).
    pub default_drain_deadline: Duration,
    /// Drain period announced in `goAway` on graceful shutdown, and the longest time a tunnel
    /// keeps its in-flight requests after it (D-SG-21). Must be shorter than the process
    /// shutdown budget (`--shutdown-drain-timeout-ms`), so every tunnel closes with
    /// `StreamStopCode::GoAway` before the process exits.
    pub go_away_drain: Duration,
    /// How long a `withdraw` tombstone fences the withdrawn declaration (D-PRL-02): longer than
    /// the slowest delivery of a declaration's deletion to the pool's replicas.
    pub withdraw_tombstone: Duration,
}

impl PoolControlConfig {
    /// SDD D-SG-08: lease after the last control stream closes (Proposed 30 s).
    pub const DEFAULT_LEASE: Duration = Duration::from_secs(30);
    /// SDD D-SG-07: per-value freshness window (Proposed 5 s).
    pub const DEFAULT_FRESHNESS: Duration = Duration::from_secs(5);
    /// SDD D-PRL-03 and D-SG-08: state heartbeat (1 s).
    pub const DEFAULT_HEARTBEAT: Duration = Duration::from_secs(1);
    /// SDD D-SG-23: default drain deadline, after first sight of the entry (Proposed 5 min).
    pub const DEFAULT_DRAIN_DEADLINE: Duration = Duration::from_secs(5 * 60);
    /// SDD D-PRL-02: how long a withdrawal tombstone is held (Proposed 10 min).
    pub const DEFAULT_WITHDRAW_TOMBSTONE: Duration = Duration::from_secs(10 * 60);
    /// Default goAway drain: 25 s, under Stargate's default 30 s `--shutdown-drain-timeout-ms`.
    pub const DEFAULT_GO_AWAY_DRAIN: Duration = Duration::from_secs(25);

    /// Extra time the reverse listener gives control sessions, beyond the goAway drain, before
    /// it closes every remaining tunnel on shutdown: enough for a session's last idle poll and
    /// its GoAway close. The goAway drain must leave at least this much of the process shutdown
    /// budget.
    pub const LISTENER_SHUTDOWN_SLACK: Duration = Duration::from_millis(250);

    /// The goAway drain for a process shutdown budget when none is configured: five sixths of
    /// it (25 s of the default 30 s), and at most the budget less
    /// [`Self::LISTENER_SHUTDOWN_SLACK`]. A budget too small for the slack gets half of it.
    pub fn go_away_drain_for(shutdown_budget: Duration) -> Duration {
        let drain = (shutdown_budget.saturating_mul(5) / 6)
            .min(shutdown_budget.saturating_sub(Self::LISTENER_SHUTDOWN_SLACK));
        if drain.is_zero() {
            shutdown_budget / 2
        } else {
            drain
        }
    }

    /// Checks an explicitly configured goAway drain against the process shutdown budget: the
    /// listener's slack must still fit after it.
    pub fn check_go_away_drain(
        go_away_drain: Duration,
        shutdown_budget: Duration,
    ) -> std::result::Result<(), String> {
        if go_away_drain + Self::LISTENER_SHUTDOWN_SLACK > shutdown_budget {
            return Err(format!(
                "--pool-go-away-drain-ms ({} ms) must be at least {} ms below \
                 --shutdown-drain-timeout-ms ({} ms): the listener needs that long after the \
                 goAway drain to close the remaining tunnels before the process exits",
                go_away_drain.as_millis(),
                Self::LISTENER_SHUTDOWN_SLACK.as_millis(),
                shutdown_budget.as_millis()
            ));
        }
        Ok(())
    }

    /// Checks the values: each is non-zero, the lease and heartbeat fit the ack's `u32`
    /// milliseconds, and the heartbeat is shorter than the freshness window (otherwise a
    /// healthy pool's values would go stale between heartbeats).
    pub fn validate(&self) -> std::result::Result<(), String> {
        for (name, value) in [
            ("pool lease", self.lease),
            ("pool state freshness", self.freshness),
            ("pool heartbeat", self.heartbeat),
            ("pool default drain deadline", self.default_drain_deadline),
            ("pool goAway drain", self.go_away_drain),
            ("pool withdraw tombstone", self.withdraw_tombstone),
        ] {
            if value.is_zero() {
                return Err(format!("{name} must be greater than zero"));
            }
        }
        for (name, value) in [
            ("pool lease", self.lease),
            ("pool heartbeat", self.heartbeat),
        ] {
            if u32::try_from(value.as_millis()).is_err() {
                return Err(format!("{name} must fit in u32 milliseconds"));
            }
        }
        if self.heartbeat >= self.freshness {
            return Err("pool heartbeat must be shorter than the pool state freshness".to_string());
        }
        Ok(())
    }

    pub(crate) fn lease_ms(&self) -> u32 {
        u32::try_from(self.lease.as_millis()).unwrap_or(u32::MAX)
    }

    pub(crate) fn heartbeat_ms(&self) -> u32 {
        u32::try_from(self.heartbeat.as_millis()).unwrap_or(u32::MAX)
    }
}

impl Default for PoolControlConfig {
    fn default() -> Self {
        Self {
            lease: Self::DEFAULT_LEASE,
            freshness: Self::DEFAULT_FRESHNESS,
            heartbeat: Self::DEFAULT_HEARTBEAT,
            default_drain_deadline: Self::DEFAULT_DRAIN_DEADLINE,
            go_away_drain: Self::DEFAULT_GO_AWAY_DRAIN,
            withdraw_tombstone: Self::DEFAULT_WITHDRAW_TOMBSTONE,
        }
    }
}

/// What the listener provides to every control session.
#[derive(Clone)]
pub(super) struct ControlRuntime {
    pub(super) proxy: Arc<QuicHttpProxy>,
    pub(super) state: Arc<StargateState>,
    pub(super) metrics: Arc<StargateMetrics>,
    pub(super) task_tracker: TaskTracker,
    /// Cancelled when Stargate starts its graceful shutdown (D-SG-21).
    pub(super) shutdown: CancellationToken,
}

/// The accepted v2 handshake a control session starts from.
pub(super) struct ControlHandshake {
    pub(super) connection: Connection,
    /// The handshake's authenticated pool (D-SEC-05).
    pub(super) principal: Arc<PoolPrincipal>,
    pub(super) replica_id: String,
    pub(super) incarnation: u64,
    /// The protocol version negotiated in the handshake (D-API-04). The `drain` frame (D-SG-23,
    /// D-API-05) goes only to a peer at `DRAIN_PROTOCOL_VERSION` or later.
    pub(super) protocol_version: u16,
}

/// Why a session stopped.
enum Exit {
    /// Stargate is shutting down; `goAway` was sent (D-SG-21).
    Shutdown,
    ConnectionClosed,
    /// The proxy finished or reset its control stream, or a frame did not decode.
    StreamEnded,
    /// An `ack` could not be written.
    SendFailed,
    /// A newer control stream of the same replica took over.
    Superseded,
    /// Revalidation, or a `tokenRefresh`, refused the stream's credential.
    CredentialRefused(AuthRefusal),
    /// No `poolHello` was accepted in time while the session was not a member.
    NoHello,
}

/// What happened to one proxy frame.
enum FrameOutcome {
    Applied,
    /// Not newer than what was applied; acked without being applied.
    Stale,
    Rejected(String),
}

impl FrameOutcome {
    fn label(&self) -> &'static str {
        match self {
            Self::Applied => "applied",
            Self::Stale => "stale",
            Self::Rejected(_) => "rejected",
        }
    }
}

/// The announcement a member last made, after D-SEC-07 filtering.
struct AcceptedHello {
    /// Model names as announced, before filtering, for re-filtering when the principal's
    /// declared models change.
    announced: Vec<String>,
    /// Announced models the namespace declares: the models this replica registers.
    models: BTreeSet<String>,
    /// Generation of the announced declaration (D-PRL-02); `None` when it has none.
    generation: Option<u64>,
}

struct Membership {
    member: Arc<PoolMember>,
    /// The pool's drain from the member table (D-SG-23).
    drain: watch::Receiver<Option<PoolDrain>>,
    drain_open: bool,
}

struct ControlSession {
    runtime: ControlRuntime,
    connection: Connection,
    /// The tunnel connection installed into each registration of this replica, shared so its
    /// in-flight count spans them.
    tunnel: TunnelConnection,
    principal: Arc<PoolPrincipal>,
    replica_id: String,
    incarnation: u64,
    /// See [`ControlHandshake::protocol_version`].
    protocol_version: u16,
    url: String,
    send: SendStream,
    membership: Option<Membership>,
    /// The pool drain last sent in a `drain` frame during this membership (D-SG-23): the
    /// deadline and names, or `None` for not draining. `None` outside: nothing sent yet.
    drain_sent: Option<Option<(u64, Vec<String>)>>,
    hello: Option<AcceptedHello>,
    shares: ReplicaShares,
    /// Highest revision applied on this stream.
    revision: u64,
    warned: WarnedClaims,
    revalidate_now: bool,
    /// Set when a `tokenRefresh` revoked the stream's credential; the session ends after the
    /// ack (D-SEC-03, D-SEC-06).
    revoked: Option<AuthRefusal>,
    /// While the session is not a member, when it is closed unless a `poolHello` is accepted.
    hello_deadline: Option<Instant>,
    /// The instant the routing state was last computed for. The next freshness or drain
    /// transition is the first one after it, so a transition that passes while another event
    /// is handled is still applied.
    evaluated_at: Instant,
}

// D-API-05 (SRD PRL-01, PRL-03): accept and serve the control stream of one v2 tunnel.
/// Runs the control session of one v2 tunnel until the stream or connection ends, the replica
/// is superseded, its credential is refused, or Stargate shuts down; then releases its
/// membership and closes the tunnel once it is idle. See the module docs.
pub(super) async fn run_control_session(runtime: ControlRuntime, handshake: ControlHandshake) {
    let ControlHandshake {
        connection,
        principal,
        replica_id,
        incarnation,
        protocol_version,
    } = handshake;
    let tunnel = TunnelConnection::RawQuic(RawQuicConnectionHandle::new(connection.clone()));
    let accept = tokio::select! {
        biased;
        _ = runtime.shutdown.cancelled() => None,
        accepted = tokio::time::timeout(
            runtime.proxy.config.connect_timeout,
            connection.accept_bi(),
        ) => accepted.ok().and_then(Result::ok),
    };
    let Some((send, recv)) = accept else {
        warn!(
            pool_id = %principal.pool_id,
            replica_id = %replica_id,
            "v2 tunnel opened no control stream; closing it"
        );
        connection.close(VarInt::from_u32(0), b"no control stream");
        return;
    };
    let url = format!("l2-pool://{}/{}", principal.pool_id, replica_id);
    let freshness = runtime.proxy.pool_control.freshness;
    let hello_deadline = Some(Instant::now() + runtime.proxy.config.connect_timeout);
    let session = ControlSession {
        runtime,
        connection,
        tunnel,
        principal,
        replica_id,
        incarnation,
        protocol_version,
        url,
        send,
        membership: None,
        drain_sent: None,
        hello: None,
        shares: ReplicaShares::new(freshness),
        revision: 0,
        warned: WarnedClaims::default(),
        revalidate_now: false,
        revoked: None,
        hello_deadline,
        evaluated_at: Instant::now(),
    };
    session.run(recv).await;
}

/// Reads frames off the stream in their own task: a capnp read is not cancel-safe, and the
/// session waits on several events at once.
///
// D-SG-17 (SRD SEC-L2-08): every announcement and state frame is size-capped before it is
// parsed: pool-link's `read_control_frame` refuses a frame over its 256 KiB cap from the segment
// table, before allocating it, and a list longer than its per-list limit; either error ends the
// stream. The caps live in pool-link, not here.
fn spawn_frame_reader(
    tracker: &TaskTracker,
    mut recv: RecvStream,
) -> (
    mpsc::Receiver<Result<Option<ControlFrame>, ProtocolError>>,
    tokio::task::JoinHandle<()>,
) {
    let (frames, received) = mpsc::channel(CONTROL_FRAME_QUEUE);
    let reader = tracker.spawn(async move {
        loop {
            let frame = read_control_frame(&mut recv).await;
            let last = !matches!(frame, Ok(Some(_)));
            if frames.send(frame).await.is_err() || last {
                return;
            }
        }
    });
    (received, reader)
}

async fn cancelled_or_pending(token: Option<CancellationToken>) {
    match token {
        Some(token) => token.cancelled_owned().await,
        None => std::future::pending().await,
    }
}

async fn sleep_until_or_pending(deadline: Option<Instant>) {
    match deadline {
        Some(deadline) => tokio::time::sleep_until(deadline.into()).await,
        None => std::future::pending().await,
    }
}

async fn tick_or_pending(interval: Option<&mut tokio::time::Interval>) {
    match interval {
        Some(interval) => {
            interval.tick().await;
        }
        None => std::future::pending().await,
    }
}

async fn drain_changed_or_pending(membership: Option<&mut Membership>) -> bool {
    match membership {
        Some(membership) if membership.drain_open => membership.drain.changed().await.is_ok(),
        _ => std::future::pending().await,
    }
}

impl ControlSession {
    fn pool_id(&self) -> &str {
        &self.principal.pool_id
    }

    async fn run(mut self, recv: RecvStream) {
        let (mut frames, reader) = spawn_frame_reader(&self.runtime.task_tracker, recv);
        let mut revalidation = self
            .runtime
            .proxy
            .authenticator()
            .revalidation_interval()
            .map(|period| {
                let mut interval =
                    tokio::time::interval_at(tokio::time::Instant::now() + period, period);
                interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
                interval
            });
        let shutdown = self.runtime.shutdown.clone();
        let closed_connection = self.connection.clone();
        let exit = loop {
            if std::mem::take(&mut self.revalidate_now)
                && let Err(refusal) = self.revalidate().await
            {
                break Exit::CredentialRefused(refusal);
            }
            let wake = self.next_wake();
            let ended = self
                .membership
                .as_ref()
                .map(|membership| membership.member.ended().clone());
            tokio::select! {
                biased;
                _ = shutdown.cancelled() => break Exit::Shutdown,
                _ = closed_connection.closed() => break Exit::ConnectionClosed,
                _ = cancelled_or_pending(ended) => {
                    if let Some(exit) = self.on_member_ended() {
                        break exit;
                    }
                }
                // D-SG-23 (SRD MDL-07, DSC-11), D-PERF-03 (SRD PER-07): the pool's drain changed
                // (the drain set did, or the pool's attributes): placement first, then the proxy.
                changed = drain_changed_or_pending(self.membership.as_mut()) => {
                    if !changed && let Some(membership) = self.membership.as_mut() {
                        membership.drain_open = false;
                    }
                    self.reapply().await;
                    if let Some(exit) = self.sync_drain_frame().await {
                        break exit;
                    }
                }
                _ = sleep_until_or_pending(wake) => self.reapply().await,
                _ = sleep_until_or_pending(self.hello_deadline) => break Exit::NoHello,
                _ = tick_or_pending(revalidation.as_mut()) => {
                    if let Err(refusal) = self.revalidate().await {
                        break Exit::CredentialRefused(refusal);
                    }
                }
                frame = frames.recv() => match frame {
                    Some(Ok(Some(frame))) => {
                        if let Some(exit) = self.on_frame(frame).await {
                            break exit;
                        }
                    }
                    Some(Ok(None)) | None => break Exit::StreamEnded,
                    Some(Err(error)) => {
                        self.runtime
                            .metrics
                            .pool_control_frames_total("undecodable", "error")
                            .inc();
                        warn!(
                            pool_id = %self.pool_id(),
                            replica_id = %self.replica_id,
                            error = %error,
                            "control stream frame did not decode; closing the control stream"
                        );
                        break Exit::StreamEnded;
                    }
                },
            }
        };
        reader.abort();
        self.finish(exit).await;
    }

    /// The next instant at which routability changes without a frame: the first transition
    /// after the last evaluation. It may already have passed (another event was handled at
    /// that moment); the timer then fires at once.
    fn next_wake(&self) -> Option<Instant> {
        let membership = self.membership.as_ref()?;
        let deadline = membership
            .drain
            .borrow()
            .as_ref()
            .map(|drain| drain.deadline);
        self.shares.next_change(self.evaluated_at, deadline)
    }

    fn on_member_ended(&mut self) -> Option<Exit> {
        let membership = self.membership.take()?;
        self.hello = None;
        self.shares.clear();
        // D-SG-23 (SRD MDL-07): a later membership sends its drain again.
        self.drain_sent = None;
        match membership.member.end_reason() {
            Some(MemberEnd::Superseded) => {
                info!(
                    pool_id = %self.pool_id(),
                    replica_id = %self.replica_id,
                    incarnation = self.incarnation,
                    "control stream superseded by a newer one from the same replica"
                );
                Some(Exit::Superseded)
            }
            Some(MemberEnd::Withdrawn) => {
                info!(
                    pool_id = %self.pool_id(),
                    replica_id = %self.replica_id,
                    "pool withdrawn by another replica; this replica is no longer a member"
                );
                self.hello_deadline = Some(Instant::now() + self.runtime.proxy.pool_control.lease);
                None
            }
            Some(MemberEnd::Left) | None => None,
        }
    }

    async fn send_frame(&mut self, frame: &ControlFrame) -> Result<()> {
        match tokio::time::timeout(
            self.runtime.proxy.config.connect_timeout,
            write_control_frame(&mut self.send, frame),
        )
        .await
        {
            Ok(result) => Ok(result?),
            Err(_) => bail!("timed out writing a control frame"),
        }
    }

    async fn on_frame(&mut self, frame: ControlFrame) -> Option<Exit> {
        let receipt = Receipt::now();
        let (label, outcome) = match frame {
            ControlFrame::PoolHello(hello) => ("pool_hello", self.on_hello(hello).await),
            ControlFrame::StateUpdate(update) => {
                ("state_update", self.on_state_update(update, receipt).await)
            }
            ControlFrame::Withdraw(withdraw) => ("withdraw", self.on_withdraw(withdraw).await),
            ControlFrame::TokenRefresh(refresh) => {
                ("token_refresh", self.on_token_refresh(refresh).await)
            }
            ControlFrame::Ack(_) | ControlFrame::GoAway(_) => (
                "unexpected",
                FrameOutcome::Rejected("ack and goAway are sent by Stargate only".to_string()),
            ),
            // D-API-05 (SRD DSC-11), D-SG-23 (SRD DSC-11): a proxy never sends a drain.
            ControlFrame::Drain(_) => (
                "drain",
                FrameOutcome::Rejected("drain is sent by Stargate only".to_string()),
            ),
        };
        self.runtime
            .metrics
            .pool_control_frames_total(label, outcome.label())
            .inc();
        let ack = Ack {
            accepted_revision: self.revision,
            rejected_reason: match outcome {
                FrameOutcome::Rejected(reason) => Some(reason),
                FrameOutcome::Applied | FrameOutcome::Stale => None,
            },
        };
        if let Err(error) = self.send_frame(&ControlFrame::Ack(ack)).await {
            warn!(
                pool_id = %self.pool_id(),
                replica_id = %self.replica_id,
                error = %error,
                "failed to write a control-stream ack"
            );
            return Some(Exit::SendFailed);
        }
        if let Some(exit) = self.revoked.take().map(Exit::CredentialRefused) {
            return Some(exit);
        }
        // D-SG-23 (SRD MDL-07, DSC-11): after the ack of the hello that made the session a
        // member, the proxy learns the pool's drain (also when it does not drain).
        self.sync_drain_frame().await
    }

    // D-SG-23 (SRD MDL-07, DSC-11, UC-3), D-API-05 (SRD DSC-11): the `drain` frame, on joining
    // and on every change of the pool's drain, only to a peer that reads it.
    /// Sends the pool's drain to the proxy when it differs from the last one sent during this
    /// membership: `Drain::in_force(deadline, names)`, or `Drain::default()` when the pool does
    /// not drain (never with a deadline). Nothing when the session is not a member or the peer
    /// negotiated a version below `DRAIN_PROTOCOL_VERSION`. A write error ends the session.
    async fn sync_drain_frame(&mut self) -> Option<Exit> {
        if self.protocol_version < DRAIN_PROTOCOL_VERSION {
            return None;
        }
        let current = self
            .membership
            .as_ref()?
            .drain
            .borrow()
            .as_ref()
            .map(|drain| (drain.deadline_unix_ms, drain.names.clone()));
        if self.drain_sent.as_ref() == Some(&current) {
            return None;
        }
        let frame = match &current {
            Some((deadline_unix_ms, names)) => Drain::in_force(*deadline_unix_ms, names.clone()),
            None => Drain::default(),
        };
        let result = self.send_frame(&ControlFrame::Drain(frame)).await;
        self.runtime
            .metrics
            .pool_control_frames_total("drain", if result.is_ok() { "sent" } else { "error" })
            .inc();
        match result {
            Ok(()) => {
                debug!(
                    pool_id = %self.pool_id(),
                    replica_id = %self.replica_id,
                    draining = current.is_some(),
                    drains = ?current.as_ref().map(|(_, names)| names),
                    "drain frame sent"
                );
                self.drain_sent = Some(current);
                None
            }
            Err(error) => {
                warn!(
                    pool_id = %self.pool_id(),
                    replica_id = %self.replica_id,
                    error = %error,
                    "failed to write a drain frame"
                );
                Some(Exit::SendFailed)
            }
        }
    }

    // D-SEC-07 (SRD PSA-11): only declared models are registered.
    fn declared_models(&mut self, announced: &[String]) -> BTreeSet<String> {
        let mut models = BTreeSet::new();
        for model in announced {
            if self.principal.is_model_allowed(model) {
                models.insert(model.clone());
                continue;
            }
            self.runtime
                .metrics
                .pool_control_ignored_models_total(&self.principal.pool_id, "undeclared")
                .inc();
            if self.warned.first(format!("model:{model}")) {
                warn!(
                    pool_id = %self.principal.pool_id,
                    replica_id = %self.replica_id,
                    model_id = %model,
                    "ignoring announced model not declared for this pool's namespace"
                );
            }
        }
        models
    }

    // D-PRL-01 (SRD PRL-01, DSC-04, MDL-10), D-SEC-05 (SRD PSA-09, PSA-10), D-SEC-07 (SRD
    // PSA-11), D-PRL-07 (SRD DSC-12): validate and apply an announcement.
    async fn on_hello(&mut self, hello: PoolHello) -> FrameOutcome {
        if hello.replica_id != self.replica_id || hello.incarnation != self.incarnation {
            return FrameOutcome::Rejected(
                "poolHello replica_id and incarnation must match the handshake".to_string(),
            );
        }
        // D-SEC-05 (SRD PSA-10): announcing state needs the publish right.
        if !self.principal.has_right(PoolRight::Publish) {
            self.runtime.proxy.authenticator().record_refusal(
                &AuthRefusal::new(AuthRefusalReason::MissingRight),
                "pool_hello",
            );
            return FrameOutcome::Rejected("identity lacks the publish right".to_string());
        }
        // D-SEC-07 (SRD PSA-11): the announced routing key is the one the namespace declares and
        // the handshake bound.
        if hello.routing_key != self.principal.routing_key
            || !self
                .principal
                .is_routing_key_allowed(hello.routing_key.as_deref())
        {
            return FrameOutcome::Rejected(
                "routing key is not the one declared for this pool".to_string(),
            );
        }
        // D-PRL-07 (SRD DSC-12, BKD-05), D-SG-09 (SRD DSC-12): never route to an unknown
        // backend kind: the announcement is rejected before the pool joins, so it has no
        // candidates. (Feature names the request needs are not checked at selection yet.)
        let backend_kind = match hello.backend_kind.parse::<BackendKind>() {
            Ok(kind) => kind,
            Err(error) => return FrameOutcome::Rejected(error.to_string()),
        };
        if self.membership.is_some() && hello.revision <= self.revision {
            return FrameOutcome::Stale;
        }
        let features = parse_declared_features(&hello.features);
        for unknown in &features.unknown {
            if self.warned.first(format!("feature:{unknown}")) {
                warn!(
                    pool_id = %self.pool_id(),
                    feature = %unknown,
                    "pool declares a feature this Stargate does not know; ignoring it"
                );
            }
        }
        let announced: Vec<String> = hello
            .models
            .iter()
            .map(|model| model.name.clone())
            .collect();
        let models = self.declared_models(&announced);
        if self.membership.is_none()
            && let Err(reason) = self.join(hello.declaration_generation).await
        {
            return FrameOutcome::Rejected(reason);
        }
        self.revision = self.revision.max(hello.revision);
        self.shares.retain(&models);
        self.hello = Some(AcceptedHello {
            announced,
            models: models.clone(),
            generation: hello.declaration_generation,
        });
        let connected: BTreeSet<String> = hello.connected_stargates.iter().cloned().collect();
        let mut draining = None;
        if let Some(membership) = &self.membership {
            // D-PRL-02 (SRD PRL-02, DSC-07): the member's announced generation, recorded on
            // every hello, decides whether a later withdrawal ends it. D-SG-23 (SRD MDL-07):
            // the pool view evaluates the pool's drain from the models and the principal's
            // attributes, so a pool that joins while an entry selects it drains from its first
            // hello, before any route.
            draining = self
                .runtime
                .state
                .pools()
                .announce(
                    &membership.member,
                    MemberAnnouncement {
                        models,
                        cluster_id: self.principal.identity.cluster_id.clone(),
                        region: self.principal.region.clone(),
                        connected_stargates: connected,
                        declaration_generation: hello.declaration_generation,
                    },
                )
                .flatten()
                .map(|drain| drain.names);
        }
        info!(
            pool_id = %self.pool_id(),
            replica_id = %self.replica_id,
            incarnation = self.incarnation,
            revision = hello.revision,
            backend_kind = %backend_kind,
            features = ?features.known,
            models = ?self.hello.as_ref().map(|hello| &hello.models),
            drains = ?draining,
            weight = ?hello.weight,
            protocol_version = self.protocol_version,
            connected_stargates = hello.connected_stargates.len(),
            declaration_generation = ?hello.declaration_generation,
            "pool announcement applied"
        );
        self.reapply().await;
        FrameOutcome::Applied
    }

    // D-SG-08 (SRD DSC-06, DSC-07, PRL-02), D-SG-19 (SRD SEL-13), D-PRL-04 (SRD PRL-04): join
    // the pool view as one backend of the pool's cluster. D-PRL-02 (SRD PRL-02): a withdrawn
    // pool's tombstone fences announcements of the withdrawn declaration.
    async fn join(
        &mut self,
        declaration_generation: Option<u64>,
    ) -> std::result::Result<(), String> {
        let state = self.runtime.state.clone();
        // D-SG-08 (SRD DSC-07): the replica's admissions run one at a time, so a newer hello
        // supersedes a finished older one instead of racing it for the registration key.
        let _admission = state
            .pools()
            .lock_admission(&self.principal.pool_id, &self.replica_id)
            .await;
        let admitted = state
            .admit_pool_member(MemberAdmission {
                pool_id: &self.principal.pool_id,
                replica_id: &self.replica_id,
                incarnation: self.incarnation,
                routing_key: self.principal.routing_key.as_deref(),
                declaration_generation,
            })
            .map_err(|refusal| refusal.to_string())?;
        if let Some(previous) = &admitted.superseded {
            info!(
                pool_id = %self.pool_id(),
                replica_id = %self.replica_id,
                previous_incarnation = previous.incarnation,
                incarnation = self.incarnation,
                "replacing the replica's previous control stream"
            );
            if let Some(generation) = state.end_pool_member(previous, MemberEnd::Superseded).await {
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
                self.release(&admitted.member);
                return Err(status.message().to_string());
            }
        };
        let generation = running.generation();
        generation
            .set_pool_drain_deadline(admitted.drain.borrow().as_ref().map(|drain| drain.deadline));
        let installed = generation
            .begin_reverse_connection_install()
            .is_some_and(|install| install.finish(self.tunnel.clone()));
        let mut slot = admitted.member.slot().await;
        if !installed || !matches!(*slot, MemberSlot::Pending) {
            *slot = MemberSlot::Ended;
            drop(slot);
            state.end_registration(running).await;
            generation.tunnel_connections().retire();
            self.release(&admitted.member);
            return Err("membership ended while joining; send poolHello again".to_string());
        }
        *slot = MemberSlot::Active(running);
        drop(slot);
        debug!(
            pool_id = %self.principal.pool_id,
            replica_id = %self.replica_id,
            incarnation = self.incarnation,
            members = admitted.members,
            "replica admitted to its pool"
        );
        if admitted.joined {
            // D-SG-19 (SRD SEL-13): a pool joins by connecting; logged with the verified
            // identity that caused it.
            info!(
                pool_id = %self.principal.pool_id,
                issuer = %self.principal.issuer,
                namespace = %self.principal.identity.namespace,
                service_account = %self.principal.identity.service_account,
                replica_id = %self.replica_id,
                "pool joined the pool view"
            );
        }
        self.membership = Some(Membership {
            member: admitted.member,
            drain: admitted.drain,
            drain_open: true,
        });
        self.hello_deadline = None;
        Ok(())
    }

    /// Releases `member` from the member table and, when it was the pool's last member,
    /// schedules the lease expiry.
    fn release(&self, member: &PoolMember) {
        let released = self
            .runtime
            .state
            .pools()
            .release(member, self.runtime.proxy.pool_control.lease);
        if let Some(ticket) = released.lease {
            self.spawn_lease_expiry(ticket);
        }
    }

    // D-SG-08 (SRD DSC-06, DSC-07): the pool expires one lease after its last control stream.
    fn spawn_lease_expiry(&self, ticket: LeaseTicket) {
        let state = self.runtime.state.clone();
        let shutdown = self.runtime.shutdown.clone();
        let lease = self.runtime.proxy.pool_control.lease;
        let principal = self.principal.clone();
        self.runtime.task_tracker.spawn(async move {
            tokio::select! {
                _ = shutdown.cancelled() => return,
                _ = tokio::time::sleep(lease) => {}
            }
            if state
                .pools()
                .expire_lease(&principal.pool_id, ticket, lease)
            {
                info!(
                    pool_id = %principal.pool_id,
                    issuer = %principal.issuer,
                    namespace = %principal.identity.namespace,
                    service_account = %principal.identity.service_account,
                    lease_ms = lease.as_millis() as u64,
                    "pool lease expired; removed from the pool view"
                );
            }
        });
    }

    // D-PRL-03 (SRD PRL-03, PRL-06), D-SG-07 (SRD SEL-04): apply state.
    async fn on_state_update(&mut self, update: StateUpdate, receipt: Receipt) -> FrameOutcome {
        let (Some(_), Some(hello)) = (&self.membership, &self.hello) else {
            return FrameOutcome::Rejected("not a member: send poolHello first".to_string());
        };
        // D-SEC-05 (SRD PSA-10): publishing state needs the publish right, every frame.
        if !self.principal.has_right(PoolRight::Publish) {
            return FrameOutcome::Rejected("identity lacks the publish right".to_string());
        }
        let heartbeat = update.models.is_empty() && update.revision == self.revision;
        if update.revision <= self.revision && !heartbeat {
            return FrameOutcome::Stale;
        }
        let ignored = self.shares.apply(&update, &hello.models, receipt);
        if ignored > 0 {
            self.runtime
                .metrics
                .pool_control_ignored_models_total(&self.principal.pool_id, "unannounced")
                .inc_by(ignored as u64);
            debug!(
                pool_id = %self.pool_id(),
                replica_id = %self.replica_id,
                ignored,
                "ignoring state entries for models this replica did not announce"
            );
        }
        self.revision = self.revision.max(update.revision);
        self.reapply().await;
        FrameOutcome::Applied
    }

    // D-SG-08 (SRD DSC-07, PRL-02), D-PRL-02 (SRD PRL-02, DSC-07): withdraw ends the withdrawn
    // declaration's membership at once and fences it with a tombstone, whether or not this
    // session is a member (see the module docs).
    async fn on_withdraw(&mut self, withdraw: Withdraw) -> FrameOutcome {
        // D-SEC-05 (SRD PSA-10): a withdrawal changes the pool's state, so it needs the publish
        // right, as an announcement does. The pool is the principal's, never the frame's.
        if !self.principal.has_right(PoolRight::Publish) {
            self.runtime.proxy.authenticator().record_refusal(
                &AuthRefusal::new(AuthRefusalReason::MissingRight),
                "withdraw",
            );
            return FrameOutcome::Rejected("identity lacks the publish right".to_string());
        }
        let state = self.runtime.state.clone();
        let lease = self.runtime.proxy.pool_control.lease;
        // The fence covers the declaration being withdrawn: the generation the withdraw names,
        // and at least the one this replica announced, so a member's withdrawal always ends its
        // own membership.
        let announced = self.hello.as_ref().and_then(|hello| hello.generation);
        let generation = withdraw.declaration_generation.max(announced);
        let withdrawn = state.pools().withdraw(
            &self.principal.pool_id,
            lease,
            WithdrawFence {
                generation,
                withdrawn_at_unix_ms: share::unix_ms(std::time::SystemTime::now()),
                hold: self.runtime.proxy.pool_control.withdraw_tombstone,
            },
        );
        self.spawn_tombstone_expiry(withdrawn.tombstone);
        let members = withdrawn.members;
        for member in &members {
            if let Some(generation) = state.end_pool_member(member, MemberEnd::Withdrawn).await {
                generation.tunnel_connections().retire();
            }
        }
        let was_member = self.membership.take().is_some();
        self.hello = None;
        self.shares.clear();
        self.drain_sent = None;
        // One lease to announce a newer declaration; a session that is not a member keeps its
        // deadline, so repeated withdraws never keep it open.
        self.hello_deadline
            .get_or_insert_with(|| Instant::now() + lease);
        info!(
            pool_id = %self.principal.pool_id,
            issuer = %self.principal.issuer,
            namespace = %self.principal.identity.namespace,
            service_account = %self.principal.identity.service_account,
            replica_id = %self.replica_id,
            from_member = was_member,
            members = members.len(),
            remaining = withdrawn.remaining,
            reason = %withdraw.reason,
            declaration_generation = ?withdrawn.generation,
            "pool declaration withdrawn; holding its tombstone"
        );
        FrameOutcome::Applied
    }

    // D-PRL-02 (SRD PRL-02): a tombstone is held for a bounded time, then dropped. One task per
    // tombstone: a newer withdrawal of the pool aborts it, so a pool cycling between a higher
    // generation and a withdraw never accumulates timers.
    fn spawn_tombstone_expiry(&self, ticket: TombstoneTicket) {
        let state = self.runtime.state.clone();
        let shutdown = self.runtime.shutdown.clone();
        let hold = self.runtime.proxy.pool_control.withdraw_tombstone;
        let pool_id = self.principal.pool_id.clone();
        let task = self.runtime.task_tracker.spawn(async move {
            tokio::select! {
                _ = shutdown.cancelled() => return,
                _ = tokio::time::sleep(hold) => {}
            }
            if state.pools().expire_tombstone(&pool_id, ticket) {
                info!(
                    pool_id = %pool_id,
                    hold_ms = hold.as_millis() as u64,
                    "pool withdrawal tombstone dropped"
                );
            }
        });
        self.runtime.state.pools().arm_tombstone_expiry(
            &self.principal.pool_id,
            ticket,
            task.abort_handle(),
        );
    }

    // D-SEC-03 (SRD PSA-02, PSA-06), D-SEC-05 (SRD PSA-09, PSA-10), D-SEC-06 (SRD PSA-12):
    // in-band token refresh, verified for the rights the session uses and bound to the same pool.
    /// Verifies a refreshed token for `serve`, plus `publish` when the session is a member.
    ///
    /// - It authenticates the same pool and routing key with at least the current rights: it
    ///   becomes the session's credential (the expiry moves forward), and the declared models it
    ///   carries filter the member's models at once (D-SEC-07).
    /// - It authenticates, but another pool, another routing key, no pool, or fewer rights: the
    ///   stream's credential is revoked. The frame is refused, the member's routes go and the
    ///   tunnel closes once idle, as for a revalidation failure. The old rights are never kept.
    /// - It does not authenticate: the frame is refused, the current credential stays and is
    ///   revalidated at once, so a trust change on the identity (for example a withdrawn
    ///   `publish` right) still ends the member through the revalidation path.
    async fn on_token_refresh(&mut self, refresh: TokenRefresh) -> FrameOutcome {
        let purpose = if self.membership.is_some() {
            AuthPurpose::ServeAndPublish
        } else {
            AuthPurpose::Serve
        };
        let authenticator = self.runtime.proxy.authenticator().clone();
        match authenticator
            .authenticate_for(Some(&refresh.token), purpose)
            .await
        {
            Ok(result) => {
                let revoked = match &result.pool {
                    None => Some((
                        AuthRefusalReason::UnknownIdentity,
                        "token refresh is not a pool credential",
                    )),
                    Some(principal) if principal.pool_id != self.principal.pool_id => Some((
                        AuthRefusalReason::UnknownIdentity,
                        "token refresh authenticates another pool",
                    )),
                    Some(principal) if principal.routing_key != self.principal.routing_key => {
                        Some((
                            AuthRefusalReason::RoutingKeyRevoked,
                            "token refresh binds another routing key",
                        ))
                    }
                    Some(principal) if !self.principal.rights.is_subset(&principal.rights) => {
                        Some((
                            AuthRefusalReason::MissingRight,
                            "token refresh carries fewer rights",
                        ))
                    }
                    Some(_) => None,
                };
                if let Some((reason, message)) = revoked {
                    let refusal = AuthRefusal::new(reason);
                    authenticator.record_refusal(&refusal, "token_refresh");
                    warn!(
                        pool_id = %self.principal.pool_id,
                        replica_id = %self.replica_id,
                        presented_pool_id = result.pool.as_ref().map_or("", |pool| pool.pool_id.as_str()),
                        reason = reason.as_str(),
                        "{message}; revoking the control stream's credential"
                    );
                    self.revoked = Some(refusal);
                    return FrameOutcome::Rejected(format!("{message}: credential revoked"));
                }
                let principal = result.pool.expect("checked above");
                debug!(
                    pool_id = %self.principal.pool_id,
                    replica_id = %self.replica_id,
                    "pool token refreshed on the control stream"
                );
                self.principal = principal;
                self.refilter_models().await;
                FrameOutcome::Applied
            }
            Err(error) => {
                let reason = AuthRefusal::from_error(&error)
                    .map_or("refused", |refusal| refusal.reason.as_str());
                warn!(
                    pool_id = %self.principal.pool_id,
                    replica_id = %self.replica_id,
                    reason,
                    "token refresh refused; revalidating the current credential"
                );
                // D-SEC-03: the revalidation path decides what happens to the connection.
                self.revalidate_now = true;
                FrameOutcome::Rejected(format!("token refresh refused: {reason}"))
            }
        }
    }

    // D-SEC-03 (SRD PSA-06), D-SEC-07 (SRD PSA-11): revalidate the stream's principal.
    async fn revalidate(&mut self) -> std::result::Result<(), AuthRefusal> {
        let current = self
            .runtime
            .proxy
            .authenticator()
            .revalidate_pool(&self.principal)?;
        self.principal = current;
        self.refilter_models().await;
        Ok(())
    }

    // D-SEC-07 (SRD PSA-11): narrowed declared models apply to the live stream.
    async fn refilter_models(&mut self) {
        let Some(announced) = self.hello.as_ref().map(|hello| hello.announced.clone()) else {
            return;
        };
        let models: BTreeSet<String> = announced
            .iter()
            .filter(|model| self.principal.is_model_allowed(model))
            .cloned()
            .collect();
        let Some(hello) = self.hello.as_mut() else {
            return;
        };
        if hello.models != models {
            hello.models = models;
            self.shares.retain(&hello.models);
            self.reapply().await;
        }
        // D-SG-23 (SRD MDL-07): narrowed models, or a changed region in the registry, change
        // what the drain set selects.
        if let (Some(membership), Some(hello)) = (&self.membership, &self.hello) {
            self.runtime.state.pools().set_member_models(
                &membership.member,
                &hello.models,
                &self.principal.region,
            );
        }
    }

    // D-SG-07 (SRD SEL-04, PRL-04), D-PRL-08 (SRD PRL-03): publish this replica's share into its
    // registration; the pool's cluster sums it with the other replicas' shares.
    async fn reapply(&mut self) {
        let (Some(membership), Some(hello)) = (self.membership.as_mut(), self.hello.as_ref())
        else {
            return;
        };
        let drain = membership
            .drain
            .borrow_and_update()
            .as_ref()
            .map(|drain| drain.deadline);
        let now = Instant::now();
        self.evaluated_at = now;
        // D-SG-23 (SRD SLO-07, MDL-20): the replica's in-flight count and input capacity, for
        // drain completion and impact.
        membership
            .member
            .set_in_flight(self.shares.in_flight(&hello.models, now));
        membership
            .member
            .set_capacity(self.shares.capacity(&hello.models, now));
        // D-API-06 (SRD OBS-05), D-OBS-04 (SRD SLO-05): the view age per signal.
        membership
            .member
            .set_observed(self.shares.observations(&hello.models));
        let update = self.shares.registration_update(
            &ReplicaIdentity {
                pool_id: &self.principal.pool_id,
                replica_id: &self.replica_id,
                url: &self.url,
            },
            &hello.models,
            now,
            drain,
        );
        let received_at = self.shares.last_received_at().unwrap_or(now);
        let slot = membership.member.slot().await;
        if let MemberSlot::Active(running) = &*slot {
            running.generation().set_pool_drain_deadline(drain);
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
    }

    /// Ends this replica's own membership, if it still has one.
    async fn leave(&mut self) {
        let Some(membership) = self.membership.take() else {
            return;
        };
        if let Some(generation) = self
            .runtime
            .state
            .end_pool_member(&membership.member, MemberEnd::Left)
            .await
        {
            generation.tunnel_connections().retire();
        }
        let released = self
            .runtime
            .state
            .pools()
            .release(&membership.member, self.runtime.proxy.pool_control.lease);
        if let Some(ticket) = released.lease {
            self.spawn_lease_expiry(ticket);
        }
    }

    async fn finish(mut self, exit: Exit) {
        let pool_control = self.runtime.proxy.pool_control.clone();
        let mut close_code = VarInt::from_u32(0);
        let (grace, reason): (Option<Duration>, &'static [u8]) = match &exit {
            Exit::Shutdown => {
                // D-SG-21 (SRD RES-08, DSC-03, SVC-03): announce the drain deadline first.
                let deadline = share::unix_ms(std::time::SystemTime::now()).saturating_add(
                    u64::try_from(pool_control.go_away_drain.as_millis()).unwrap_or(u64::MAX),
                );
                let go_away = ControlFrame::GoAway(GoAway {
                    reason: "stargate shutting down".to_string(),
                    drain_deadline_unix_ms: Some(deadline),
                });
                let result = if self.send_frame(&go_away).await.is_ok() {
                    "sent"
                } else {
                    "error"
                };
                self.runtime
                    .metrics
                    .pool_control_frames_total("go_away", result)
                    .inc();
                close_code = StreamStopCode::GoAway.into();
                (Some(pool_control.go_away_drain), b"stargate shutting down")
            }
            Exit::ConnectionClosed => (None, b""),
            Exit::Superseded => (Some(pool_control.lease), b"superseded"),
            Exit::CredentialRefused(refusal) if refusal.reason == AuthRefusalReason::Expired => (
                Some(self.runtime.proxy.authenticator().expiry_close_grace()),
                b"pool credential expired",
            ),
            Exit::CredentialRefused(_) => (Some(REVOKED_TUNNEL_DRAIN), b"pool credential revoked"),
            Exit::StreamEnded | Exit::SendFailed => {
                (Some(pool_control.lease), b"control stream closed")
            }
            Exit::NoHello => {
                warn!(
                    pool_id = %self.principal.pool_id,
                    replica_id = %self.replica_id,
                    "no poolHello accepted in time; closing the v2 tunnel"
                );
                (Some(pool_control.lease), b"no poolHello")
            }
        };
        if let Exit::CredentialRefused(refusal) = &exit {
            warn!(
                pool_id = %self.principal.pool_id,
                replica_id = %self.replica_id,
                reason = refusal.reason.as_str(),
                "pool credential no longer valid; closing the v2 tunnel once idle"
            );
        }
        // No new request from here on: the member's registration ends first (D-SG-21: stop
        // opening streams on a tunnel Stargate is leaving).
        self.leave().await;
        let _ = self.send.finish();
        if let Some(grace) = grace {
            let in_flight: Arc<AtomicUsize> = self.tunnel.in_flight().clone();
            close_connection_when_idle(&self.connection, &in_flight, grace, close_code, reason)
                .await;
        }
        debug!(
            pool_id = %self.principal.pool_id,
            replica_id = %self.replica_id,
            in_flight = self.tunnel.in_flight().load(Ordering::Acquire),
            "control session ended"
        );
    }
}
