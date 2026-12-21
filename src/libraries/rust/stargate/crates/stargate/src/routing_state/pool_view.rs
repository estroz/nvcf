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

//! Pool membership on one Stargate replica: the member table of the pool view.
//!
//! Implements SDD 3.3, D-SG-08 (membership, leases, incarnations; SRD DSC-06, DSC-07, PRL-02,
//! DSC-14), the Stargate side of SDD 3.6, D-PRL-02 (lease lifecycle; SRD PRL-02, DSC-07),
//! D-SG-19 (pools join and leave by connecting and withdrawing; SRD SEL-13), the pool
//! level of SDD 3.4, D-SG-23 (top-down drains; SRD MDL-07, MDL-20, SLO-07, UC-3), D-DSC-05
//! (coverage; SRD DSC-05, OBS-11) and D-SG-30 (one membership path per pool; SRD PSA-13,
//! MDL-06).
//!
//! Drains (D-SG-23): the pool view evaluates each pool's drain from the replica's effective
//! drain set (`crate::drains`) and the pool's last known attributes ([`KnownPool`]: cluster,
//! region and routing key from the members' principals, the union of the members' models),
//! never from the pool's own announcement. A `models` selector that matches any member's model
//! drains the whole pool, as the SDD asks. Evaluation runs for one pool when its members
//! announce, join or leave, and over every pool when the drain set changes
//! ([`PoolView::reevaluate_drains`], O(pools x entries) per change, coalesced). A pool keeps its
//! attributes, and so its drain, while it has no member, and they are remembered after it
//! leaves the view (bounded), so a pool that comes back is drained before it gets a route. The
//! drain gauges (`l2_pools_draining`, `l2_models_without_capacity`) are kept incrementally
//! ([`DrainCounts`]); with drains off, none of this runs. Each member also records its
//! reported in-flight count and input capacity for `/debug/state`.
//!
//! A pool is identified by the pool ID of its authenticated principal (D-SEC-05). From wire
//! protocol 4 (SDD 3.6, D-PRL-09) the pool's relay replicas announce it: a pool enters this
//! replica's view when a relay replica's `poolHello` is accepted, and each relay replica holding
//! an accepted control stream here is one [`PoolMember`] with its [`RelayReport`]. The pool's
//! proxy replicas serve over their own tunnels: once the pool is in the view, each proxy
//! replica's serving tunnel attaches as one [`PoolProxy`] ([`PoolView::attach_proxy`]); a tunnel
//! of a pool that is not in the view waits, accepted but never routed, and attaches when a relay
//! announces the pool ([`PoolView::subscribe_announcements`]). The lease is held by the members
//! and the attached proxies together (D-PRL-09: "renewed by the relay's control connections and
//! by the proxies' serving tunnels"): when the last of both leaves, the pool stays in the view
//! for the lease and then expires; a `withdraw` from any relay replica of the pool ends, at once,
//! every member announcing the withdrawn declaration, and when none remains the pool leaves the
//! view and its proxies are detached ([`PoolView::withdraw`]).
//!
//! This table holds membership and the relays' reports. Each attached proxy's routing state
//! lives in an ordinary registration (one backend per proxy replica, `cluster_id` = pool ID),
//! owned by the proxy's serving-tunnel session and guarded by [`PoolProxy::slot`], so the
//! existing cluster aggregation sums the proxy replicas (D-SG-07, D-PRL-04). The session routes
//! its backend by [`PoolView::proxy_routing`]: the relays' reports merged for its replica ID and
//! tunnel incarnation (`relay_state`). A relay replica whose control stream ended leaves its last
//! report behind until it is wholly stale, so a relay outage lets the values age out rather than
//! drop at once (D-PRL-09). The pool also keeps the newest roster any relay sent and which proxy
//! replicas a roster ever listed: a listed replica that the newest roster no longer lists is not
//! routed, even with a live tunnel; the last roster stands through a relay outage (D-PRL-09,
//! roster removal, decided 2026-12-10).
//!
//! Lock order: this table's mutex is taken before the registration registry's lock, never
//! after, so a pool's membership path can be checked and claimed atomically (D-SG-30).
//!
//! Design note (D-SG-08): the SDD leaves open what a member pool with no connected replica means
//! for routing. Here a leased pool keeps its incarnation memory and its place in the view (so a
//! reconnecting replica resumes it and a stale incarnation stays refused), but it has no backend
//! and so receives no request: every route rides on a tunnel, and its tunnels are gone. Models
//! stay known (`503`, not `404`) through the existing deregistered-model grace.
//!
//! Design note (D-SG-08, D-PRL-02): `withdraw` ends the pool's membership, not just the sending
//! replica's, as the SDD and the wire's `Withdraw` docs say ("ends this pool's membership at
//! once"). Every replica reads the same pool declaration, so all of them withdraw together. The
//! SDD does not say what happens to a member that already announces a newer declaration when a
//! slower sibling withdraws the old one: here a withdrawal at generation N ends only the members
//! announcing N or lower, or no generation, and members announcing a higher generation stay (the
//! pool leaves the view only when no member remains). Each member's announced generation is
//! recorded on every `poolHello`. A replica's own shutdown is never a withdraw (see
//! `docs/pool-control-stream.md`).
//!
//! Design note (D-SG-08): "anything from a lower incarnation is dropped" must survive the pool
//! leaving the view, or a zombie process of a restarted pod could rejoin right after a withdraw
//! or a lease expiry. The pool's incarnation memory is therefore kept for one more lease after
//! the pool leaves ([`PoolView::withdraw`], [`PoolView::expire_lease`]).
//!
//! Withdrawal fence (SDD 3.6, D-PRL-02; SDD 3.3, D-SG-08; SRD PRL-02, DSC-07): a `withdraw`
//! leaves a tombstone for the pool, keyed by the withdrawn declaration's generation, for a
//! bounded time ([`PoolView::withdraw`]). While it is held, admissions of the pool at that
//! generation or lower are refused, so a sibling replica that has not yet seen the deletion
//! cannot bring the pool back; a declaration without a generation falls back to the replica's
//! incarnation (refused if the process started before the withdrawal). A higher generation is
//! admitted, and any generation is admitted after a withdrawal without one.
//!
//! Design note (D-PRL-02): the tombstone is a floor. Admitting a higher generation does not drop
//! it, so a sibling still at the withdrawn generation stays out for the whole hold, also after
//! the recreated declaration rejoined ("however late its copy of the declaration changes"; the
//! SDD does not say whether the fence outlives a recreate). Admission only reads tombstones,
//! so a refused admission never weakens the fence; only a withdrawal (which replaces the pool's
//! tombstone, keeping the higher generation) and the expiry at the end of the hold change them.
//!
//! Tombstones are in memory, per Stargate replica, and not shared: a `withdraw` reaches every
//! replica the pool's relays connect to, because every relay replica sends it on every control
//! stream, member or not, and each Stargate replica fences itself. A restarted or newly scaled-out
//! Stargate replica holds none; what covers it is the relay-side rule that a `pool withdrawn`
//! refusal from any Stargate replica becomes a local withdraw, sent on every stream. The table
//! holds one tombstone per pool, with one expiry task ([`PoolView::arm_tombstone_expiry`]), so
//! both are bounded by the pools the issuer registry admits.
//!
//! Admissions of one replica are serialized ([`PoolView::lock_admission`]): a replica that
//! reconnects with the same incarnation (the same process) always replaces the older control
//! stream, in the order the hellos arrive, and never races it for the registration key. A proxy
//! replica's serving tunnels attach in their handshakes' order instead (a tunnel may wait for its
//! pool's announcement): of two tunnels of the same process, the later handshake wins, whichever
//! attaches first ([`ProxyAdmission::accepted`]).
//!
//! Tunnel rotation (SDD 4.7, D-SEC-03; SRD PSA-02, PSA-06): a pool proxy rotates its projected
//! token make-before-break, dialing a second serving tunnel with the new token and the same
//! replica ID and incarnation. When that tunnel attaches ([`PoolView::attach_proxy`]), the older
//! one is not superseded: it is marked draining ([`MemberEnd::Rotated`], recorded per pool and
//! replica ID), and its session hands the replica's registration to the new tunnel, so the
//! replica stays routable through it with its in-flight count. The older tunnel takes no new
//! request and its session closes it after its last stream, bounded by its token's expiry plus
//! the maximum drain time (`tunnel::reverse::serve`). At most two serving tunnels of one replica
//! ID and incarnation exist at once: a third ends the drain of the oldest
//! ([`PoolProxy::draining_stopped`]). A higher incarnation supersedes as before, and ends a drain
//! of an older incarnation too.
//!
//! Relay replicas and proxy replicas are kept apart by role ([`ReplicaRole`]): incarnation memory
//! and admission locks are per role and replica ID. Replica IDs are self-declared (D-SEC-05 binds
//! the pool, not the pod), so a serve identity that sends its relay's replica ID with a huge
//! incarnation cannot lock the relay out (the publish and serve rights stay apart).

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fmt;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use parking_lot::Mutex;
use tokio::sync::{OwnedMutexGuard, watch};
use tokio::task::AbortHandle;
use tokio_util::sync::CancellationToken;
use tracing::info;

use super::RunningRegistration;
use super::pool_drains::{
    Contribution, DrainCounts, KnownPool, KnownPoolAttributes, PoolDrain, PoolReport,
};
use super::pool_tunnels::PoolTunnels;
use super::relay_state::{Applied, ProxyBackend, Receipt, RelayReport};
use super::view_age::ViewObservations;
use crate::drains::{DrainSnapshot, Drains, EffectiveDrain, unix_now_ms};
use crate::metrics::StargateMetrics;
use stargate_protocol::control::PoolState;

/// Most incarnations remembered per pool for replicas that are not members. Pod UIDs (replica
/// IDs) change with every new pod, so without a bound the memory of a long-lived pool grows
/// with its restarts; the lowest incarnations (the oldest process starts) are forgotten first.
pub(crate) const MAX_REMEMBERED_INCARNATIONS: usize = 1024;

/// Most pools whose attributes are remembered after they left the view (D-SG-23); the one that
/// left first is forgotten first. Pool IDs come from the issuer registry, so this is a bound on
/// churn, not on the fleet.
pub(crate) const MAX_REMEMBERED_POOLS: usize = 4096;

// D-PRL-09 (SRD PSA-10), D-SG-08 (SRD DSC-07): relays and proxies are separate replica sets.
/// Which replica set of a pool a replica ID belongs to: its relay replicas (control streams) or
/// its proxy replicas (serving tunnels).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) enum ReplicaRole {
    Relay,
    Proxy,
}

/// Why a member's membership, or an attached proxy's registration, ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum MemberEnd {
    /// A newer connection of the same replica took over: a higher incarnation (a restart), or,
    /// for a relay member, the same one (a reconnect of the same process).
    Superseded,
    // D-SEC-03 (SRD PSA-02, PSA-06): make-before-break; the older tunnel drains, never cut.
    /// A newer serving tunnel of the same proxy replica and incarnation attached (a token
    /// rotation, or a reconnect of the same process): this older tunnel drains. It takes no new
    /// request, its registration moves to the newer tunnel, and its streams finish.
    Rotated,
    /// A relay replica of the pool sent `withdraw`. For an attached proxy: its pool left the view
    /// (withdrawn), so its tunnel is no longer routed until the pool is announced again.
    Withdrawn,
    /// The session ended: stream or connection closed, credential refused, or Stargate shutting
    /// down.
    Left,
}

/// Routing state of one attached proxy replica, owned by its serving-tunnel session.
pub(crate) enum ProxySlot {
    /// Attached; the session is creating its registration.
    Pending,
    /// The proxy replica's registration: one backend per announced model.
    Active(RunningRegistration),
    /// Ended; see [`PoolProxy::end_reason`].
    Ended,
}

// D-SG-08 (SRD DSC-06, DSC-07, PRL-02), D-PRL-09 (SRD PRL-01): a member is a relay replica.
/// One pool relay replica holding an accepted control stream to this Stargate replica (wire
/// protocol 4). It holds the pool's membership and lease and publishes the pool's state
/// ([`RelayReport`], kept in the member table); it serves no requests, so it has no
/// registration: the pool's proxy replicas are routed through their own tunnels ([`PoolProxy`]).
pub(crate) struct PoolMember {
    /// Authenticated pool ID (D-SEC-05): the pool the relay identity publishes for.
    pub(crate) pool_id: String,
    /// Replica ID from the handshake and `poolHello` (the relay pod's UID).
    pub(crate) replica_id: String,
    /// Incarnation from the handshake and `poolHello` (D-SG-08).
    pub(crate) incarnation: u64,
    session: u64,
    ended: CancellationToken,
    end_reason: Mutex<Option<MemberEnd>>,
}

impl PoolMember {
    fn new(admission: &MemberAdmission<'_>, session: u64) -> Self {
        Self {
            pool_id: admission.pool_id.to_owned(),
            replica_id: admission.replica_id.to_owned(),
            incarnation: admission.incarnation,
            session,
            ended: CancellationToken::new(),
            end_reason: Mutex::new(None),
        }
    }

    /// Cancelled once the member ended, by its own session or by another one.
    pub(crate) fn ended(&self) -> &CancellationToken {
        &self.ended
    }

    /// The first reason the member ended for; `None` while it is a member.
    pub(crate) fn end_reason(&self) -> Option<MemberEnd> {
        *self.end_reason.lock()
    }

    /// Marks the member ended; the first reason wins.
    pub(crate) fn end(&self, reason: MemberEnd) {
        self.end_reason.lock().get_or_insert(reason);
        self.ended.cancel();
    }
}

impl fmt::Debug for PoolMember {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("PoolMember")
            .field("pool_id", &self.pool_id)
            .field("replica_id", &self.replica_id)
            .field("incarnation", &self.incarnation)
            .field("session", &self.session)
            .field("end_reason", &self.end_reason())
            .finish()
    }
}

// D-PRL-09 (SRD PRL-04), D-SG-07 (SRD SEL-04, PRL-04): each proxy replica with a live serving
// tunnel to an announced pool is one backend of the pool's cluster.
/// One pool proxy replica whose serving tunnel is attached to its announced pool on this
/// Stargate replica (wire protocol 4). Its tunnel renews the pool's lease (D-PRL-09, DSC-06).
///
/// Its registration is in [`Self::slot`]. The owning session holds the slot's async lock while
/// it applies state, and anyone ending the proxy takes the registration out under the same lock,
/// so an update and an end never interleave (the registry panics on updates to an ended
/// registration).
pub(crate) struct PoolProxy {
    /// Authenticated pool ID (D-SEC-05).
    pub(crate) pool_id: String,
    /// Replica ID from the tunnel handshake (pod UID): the key of the relays' entries.
    pub(crate) replica_id: String,
    /// Incarnation from the tunnel handshake (D-SG-08).
    pub(crate) incarnation: u64,
    /// The tunnel handshake's accept order ([`ProxyAdmission::accepted`]).
    accepted: u64,
    session: u64,
    slot: tokio::sync::Mutex<ProxySlot>,
    ended: CancellationToken,
    end_reason: Mutex<Option<MemberEnd>>,
    /// The replica's reported running requests, summed over its models; [`UNKNOWN_IN_FLIGHT`]
    /// when not known (D-SG-23 completion).
    in_flight: AtomicU64,
    /// The replica's reported input capacity per model, tokens per second (D-SG-23 impact).
    capacity: Mutex<BTreeMap<String, f64>>,
    /// The oldest value used for the replica per signal (D-API-06 view age).
    observed: Mutex<ViewObservations>,
    /// Cancelled when this tunnel, draining after a rotation ([`MemberEnd::Rotated`]), must
    /// close without waiting for its streams: a third tunnel of the replica and incarnation
    /// attached, or a higher incarnation did (D-SEC-03).
    drain_stop: CancellationToken,
}

/// [`PoolProxy::in_flight`] when the replica has no current report for every model.
const UNKNOWN_IN_FLIGHT: u64 = u64::MAX;

impl PoolProxy {
    fn new(admission: &ProxyAdmission<'_>, session: u64) -> Self {
        Self {
            pool_id: admission.pool_id.to_owned(),
            replica_id: admission.replica_id.to_owned(),
            incarnation: admission.incarnation,
            accepted: admission.accepted,
            session,
            slot: tokio::sync::Mutex::new(ProxySlot::Pending),
            ended: CancellationToken::new(),
            end_reason: Mutex::new(None),
            in_flight: AtomicU64::new(UNKNOWN_IN_FLIGHT),
            capacity: Mutex::new(BTreeMap::new()),
            observed: Mutex::new(ViewObservations::default()),
            drain_stop: CancellationToken::new(),
        }
    }

    // D-SEC-03 (SRD PSA-06): at most two serving tunnels per replica ID and incarnation.
    /// Cancelled when this tunnel's rotation drain must end now (see [`PoolView::attach_proxy`]).
    pub(crate) fn draining_stopped(&self) -> &CancellationToken {
        &self.drain_stop
    }

    // D-SG-23 (SRD MDL-20): the input capacity a drain removes.
    /// Records the replica's reported input capacity per model, tokens per second (fresh
    /// `max_input_tps`, else `last_mean_input_tps`; models without one are left out).
    pub(crate) fn set_capacity(&self, capacity: BTreeMap<String, f64>) {
        let mut current = self.capacity.lock();
        if *current != capacity {
            *current = capacity;
        }
    }

    /// The replica's last recorded input capacity per model.
    pub(crate) fn capacity(&self) -> BTreeMap<String, f64> {
        self.capacity.lock().clone()
    }

    // D-API-06 (SRD OBS-05), D-OBS-04 (SRD SLO-05): the view age per pool and signal.
    /// Records the oldest value the replica's session holds per signal.
    pub(crate) fn set_observed(&self, observed: ViewObservations) {
        *self.observed.lock() = observed;
    }

    /// The oldest value the replica's session holds per signal.
    pub(crate) fn observed(&self) -> ViewObservations {
        *self.observed.lock()
    }

    // D-SG-23 (SRD SLO-07): drain completion reads the replicas' in-flight counts.
    /// Records the replica's running requests (`num_running_queries` summed over its models),
    /// `None` when some model has no current report.
    pub(crate) fn set_in_flight(&self, in_flight: Option<u64>) {
        self.in_flight.store(
            in_flight.map_or(UNKNOWN_IN_FLIGHT, |count| count.min(UNKNOWN_IN_FLIGHT - 1)),
            Ordering::Relaxed,
        );
    }

    /// The replica's last recorded running requests; `None` when not known.
    pub(crate) fn in_flight(&self) -> Option<u64> {
        match self.in_flight.load(Ordering::Relaxed) {
            UNKNOWN_IN_FLIGHT => None,
            count => Some(count),
        }
    }

    /// Locks the proxy replica's routing state.
    pub(crate) async fn slot(&self) -> tokio::sync::MutexGuard<'_, ProxySlot> {
        self.slot.lock().await
    }

    /// Cancelled once the proxy's attachment ended, by its own session or by another one.
    pub(crate) fn ended(&self) -> &CancellationToken {
        &self.ended
    }

    /// The first reason the attachment ended for; `None` while attached.
    pub(crate) fn end_reason(&self) -> Option<MemberEnd> {
        *self.end_reason.lock()
    }

    /// Marks the attachment ended (the first reason wins) and takes its registration out, if it
    /// had one, for the caller to end.
    pub(super) async fn take(&self, reason: MemberEnd) -> Option<RunningRegistration> {
        let mut slot = self.slot.lock().await;
        self.end_reason.lock().get_or_insert(reason);
        self.ended.cancel();
        match std::mem::replace(&mut *slot, ProxySlot::Ended) {
            ProxySlot::Active(running) => Some(running),
            ProxySlot::Pending | ProxySlot::Ended => None,
        }
    }
}

impl fmt::Debug for PoolProxy {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("PoolProxy")
            .field("pool_id", &self.pool_id)
            .field("replica_id", &self.replica_id)
            .field("incarnation", &self.incarnation)
            .field("session", &self.session)
            .field("end_reason", &self.end_reason())
            .finish()
    }
}

/// A replica asking to become a member, from its handshake and `poolHello`.
#[derive(Clone, Copy, Debug)]
pub(crate) struct MemberAdmission<'a> {
    /// Authenticated pool ID (never taken from a frame, D-SEC-05).
    pub(crate) pool_id: &'a str,
    pub(crate) replica_id: &'a str,
    pub(crate) incarnation: u64,
    /// Routing key the connection is bound to.
    pub(crate) routing_key: Option<&'a str>,
    /// Generation of the declaration the replica announces (D-PRL-02); `None` when it has none.
    pub(crate) declaration_generation: Option<u64>,
}

/// A proxy replica's serving tunnel asking to attach to its pool, from its tunnel handshake.
#[derive(Clone, Copy, Debug)]
pub(crate) struct ProxyAdmission<'a> {
    /// Authenticated pool ID (never taken from a frame, D-SEC-05).
    pub(crate) pool_id: &'a str,
    pub(crate) replica_id: &'a str,
    pub(crate) incarnation: u64,
    /// Routing key the connection is bound to.
    pub(crate) routing_key: Option<&'a str>,
    /// When this replica of Stargate accepted the tunnel's handshake, in order
    /// ([`PoolView::next_tunnel_sequence`]): of two tunnels of the same replica and incarnation,
    /// the later handshake wins, whichever attaches first.
    pub(crate) accepted: u64,
}

/// An accepted proxy attachment.
pub(crate) struct AttachedProxy {
    /// The attached proxy replica; its slot is [`ProxySlot::Pending`].
    pub(crate) proxy: Arc<PoolProxy>,
    /// The proxy replica's previous attachment (same replica ID, a lower incarnation, or the same
    /// one from an earlier handshake), for the caller to end before creating the new
    /// registration, or, when [`Self::rotated`], to take its registration over.
    pub(crate) superseded: Option<Arc<PoolProxy>>,
    // D-SEC-03 (SRD PSA-02, PSA-06): make-before-break.
    /// Whether `superseded` has the same incarnation: a rotation. The caller ends it with
    /// [`MemberEnd::Rotated`] and moves its registration to the new tunnel; it is recorded as
    /// the replica's draining tunnel until its session calls [`PoolView::release_draining`].
    pub(crate) rotated: bool,
    /// The pool's drain, updated whenever the pool view re-evaluates it to a new value.
    pub(crate) drain: watch::Receiver<Option<PoolDrain>>,
    /// The pool's region at the attachment (`PoolPrincipal::region`; empty when unknown); later
    /// changes arrive with [`ProxyRouting::region`].
    // D-SG-12 (SRD SEL-07): set on the registration with the drain, before it becomes routable.
    pub(crate) region: String,
    /// Changes whenever the pool's announced models, its region or a relay report change: the
    /// backend's routing state is to be computed again ([`PoolView::proxy_routing`]).
    pub(crate) changes: watch::Receiver<u64>,
}

/// What a proxy replica's backend routes by, at one instant (D-PRL-09, D-PRL-04).
pub(crate) struct ProxyRouting {
    /// The pool's announced models (the relays' accepted announcements; the last ones while no
    /// relay is a member).
    pub(crate) models: BTreeSet<String>,
    /// The relays' reports merged for this replica and tunnel.
    pub(crate) backend: ProxyBackend,
    /// The pool's region (`PoolPrincipal::region` of its relays' principals, the last one known
    /// while no relay is a member); empty when the registry gives none.
    // D-SG-12 (SRD SEL-07): the region placement prefers, from the same source as drains.
    pub(crate) region: String,
}

/// What a member announced in its latest accepted `poolHello`, with its principal's
/// attributes.
#[derive(Clone, Debug, Default)]
pub(crate) struct MemberAnnouncement {
    /// The announced models the namespace declares (D-SEC-07).
    pub(crate) models: BTreeSet<String>,
    /// `PoolIdentity::cluster_id` of the member's principal (D-SG-23 selectors).
    pub(crate) cluster_id: String,
    /// `PoolPrincipal::region` of the member's principal (D-SG-23 selectors).
    pub(crate) region: String,
    /// Stargate replica IDs the member reports reaching (D-DSC-05).
    pub(crate) connected_stargates: BTreeSet<String>,
    /// Generation of the announced declaration (D-PRL-02); `None` when it has none.
    pub(crate) declaration_generation: Option<u64>,
}

/// An accepted admission.
pub(crate) struct AdmittedMember {
    /// The new member (a relay replica), with an empty report.
    pub(crate) member: Arc<PoolMember>,
    /// The member this one replaced (same replica ID, same or lower incarnation), for the
    /// caller to end; its report was dropped (the relay sends its full state on `joined`).
    pub(crate) superseded: Option<Arc<PoolMember>>,
    /// The pool's drain, updated whenever the pool view re-evaluates it to a new value.
    pub(crate) drain: watch::Receiver<Option<PoolDrain>>,
    /// Members of the pool after this admission.
    pub(crate) members: usize,
    /// Whether the pool entered the view with this admission (it was neither a member nor
    /// leased before).
    pub(crate) joined: bool,
}

/// Why an admission was refused.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub(crate) enum AdmitRefusal {
    // D-SG-08 (SRD DSC-07, PRL-02): a lower incarnation never replaces a higher one.
    #[error("stale incarnation: this replica was seen with incarnation {highest}")]
    StaleIncarnation { highest: u64 },
    // D-SG-30 (SRD PSA-13): one membership path per pool.
    #[error("pool already registers over the registration stream")]
    RegistrationPath,
    #[error("pool is a member under another routing key")]
    RoutingKeyConflict,
    // D-PRL-02 (SRD PRL-02, DSC-07): the withdrawal fence. Both messages start with
    // `WITHDRAWN_REFUSAL_PREFIX`, which pool proxies treat as a permanent refusal (only a higher
    // declaration generation, or a new process when there are no generations, can rejoin).
    #[error("pool withdrawn at generation {generation}")]
    WithdrawnAtGeneration { generation: u64 },
    #[error("pool withdrawn without a generation after this replica started")]
    WithdrawnAfterStart,
    // D-PRL-09 (SRD PRL-01), decided 2026-12-10: a proxy's tunnel is routed only once the
    // pool's relay announced it.
    #[error("pool not announced by its relay")]
    NotAnnounced,
    // D-SG-08 (SRD DSC-07): of two tunnels of the same process, the later handshake wins.
    #[error("a newer serving tunnel of this replica is attached")]
    NewerTunnel,
}

/// The prefix of every refusal the withdrawal fence gives (D-PRL-02), on the control stream and
/// on the registration stream. Pool proxies treat a `poolHello` refusal with this prefix as
/// permanent for the declaration they announced.
pub(crate) const WITHDRAWN_REFUSAL_PREFIX: &str = "pool withdrawn";

impl AdmitRefusal {
    /// The `reason` label of `pool_withdraw_refusals_total` for a fence refusal.
    fn fence_label(&self) -> Option<&'static str> {
        match self {
            Self::WithdrawnAtGeneration { .. } => Some("generation"),
            Self::WithdrawnAfterStart => Some("incarnation"),
            Self::StaleIncarnation { .. }
            | Self::RegistrationPath
            | Self::RoutingKeyConflict
            | Self::NotAnnounced
            | Self::NewerTunnel => None,
        }
    }
}

/// The process start time (Unix milliseconds) an incarnation encodes: incarnations are
/// `(start_unix_ms << 16) | 16 random bits` (pool-link `incarnation_from_parts`).
fn incarnation_start_unix_ms(incarnation: u64) -> u64 {
    incarnation >> 16
}

// D-PRL-02 (SRD PRL-02, DSC-07): which declarations a withdrawal covers.
/// Whether a withdrawal at generation `withdrawn` covers a declaration announced at
/// `announced`: the same generation or a lower one, or no generation. A declaration with a
/// generation is newer than a withdrawal without one. The withdrawal ends the members it covers
/// ([`PoolView::withdraw`]), and its tombstone refuses the announcements it covers
/// (`PoolTable::fence`; without generations on either side, by process start time).
fn withdrawal_covers(withdrawn: Option<u64>, announced: Option<u64>) -> bool {
    match (withdrawn, announced) {
        (Some(withdrawn), Some(announced)) => announced <= withdrawn,
        (None, Some(_)) => false,
        (_, None) => true,
    }
}

/// What a `withdraw` fences (D-PRL-02).
#[derive(Clone, Copy, Debug)]
pub(crate) struct WithdrawFence {
    /// Generation of the withdrawn declaration; `None` when it had none.
    pub(crate) generation: Option<u64>,
    /// When Stargate applied the withdrawal, Unix milliseconds (compared with incarnations).
    pub(crate) withdrawn_at_unix_ms: u64,
    /// How long the tombstone is held.
    pub(crate) hold: Duration,
}

/// Identifies one tombstone; a newer withdrawal or a rejoin invalidates it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct TombstoneTicket(u64);

/// A withdrawal's outcome.
pub(crate) struct Withdrawn {
    /// The members the withdrawal ended (those announcing the withdrawn generation or lower, or
    /// none), for the caller to end.
    pub(crate) members: Vec<Arc<PoolMember>>,
    /// The proxies attached to the pool when it left the view (no member remained), for the
    /// caller to detach: their tunnels stay open, unrouted, until the pool is announced again.
    pub(crate) proxies: Vec<Arc<PoolProxy>>,
    /// Members left in the pool: those announcing a higher generation. When none remain, the
    /// pool left the view.
    pub(crate) remaining: usize,
    /// The tombstone now held. The caller attaches the task that drops it after its hold with
    /// [`PoolView::arm_tombstone_expiry`]; that task calls [`PoolView::expire_tombstone`].
    pub(crate) tombstone: TombstoneTicket,
    /// The generation the tombstone fences (the highest withdrawn within its hold).
    pub(crate) generation: Option<u64>,
}

/// Why the registration stream may not register a pool now (D-SG-30, D-PRL-02).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum RegistrationBlock {
    /// The pool is a member through the control stream, or its lease runs.
    InView,
    /// The pool was withdrawn and its tombstone is held, at this generation.
    Withdrawn(Option<u64>),
}

struct Tombstone {
    generation: Option<u64>,
    withdrawn_at_unix_ms: u64,
    until: Instant,
    ticket: TombstoneTicket,
    /// The task that drops this tombstone at `until`; aborted when a newer withdrawal replaces
    /// the tombstone, so each pool has at most one.
    expiry: Option<AbortHandle>,
}

/// Outcome of a member leaving.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct Released {
    /// Set when this was the pool's last member: the lease started, and the caller expires it
    /// with [`PoolView::expire_lease`] after the lease duration.
    pub(crate) lease: Option<LeaseTicket>,
    /// Members left in the pool.
    pub(crate) members: usize,
}

/// Identifies one lease of one pool; a reconnect or a newer lease invalidates it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct LeaseTicket(u64);

struct MemberRecord {
    member: Arc<PoolMember>,
    /// The member's announced and declared models. A member that supersedes another of the same
    /// replica starts with that member's models, so a reconnect does not change the pool's.
    models: BTreeSet<String>,
    /// Whether `models` comes from a hello (this member's, or the replica's previous member's).
    /// A member admitted before its first hello has none, and does not count for the pool's
    /// known models (D-SG-23).
    announced: bool,
    /// Stargate replica IDs this member reported (D-DSC-05).
    connected_stargates: BTreeSet<String>,
    /// Generation of the declaration this member announces, from its latest `poolHello`
    /// (D-PRL-02); `None` when it has none. A withdrawal ends the member only when it covers it.
    generation: Option<u64>,
    /// The relay replica's latest report of the pool (D-PRL-09); empty when it joins.
    report: RelayReport,
}

struct PoolEntry {
    routing_key: Option<String>,
    /// Relay replicas holding an accepted control stream, by replica ID.
    members: HashMap<String, MemberRecord>,
    /// Proxy replicas whose serving tunnel is attached, by replica ID.
    proxies: HashMap<String, Arc<PoolProxy>>,
    /// The last report of each relay replica whose control stream ended, kept while some of it
    /// is fresh, so a relay outage lets the values age out (D-PRL-09) rather than drop them.
    retired: HashMap<String, RelayReport>,
    /// The newest roster any relay member sent (the last one received); `None` until one
    /// arrives. It stands while no relay reports (a relay outage), D-PRL-09.
    roster: Option<BTreeSet<String>>,
    /// Proxy replicas a roster has listed, with when one last did; at most
    /// [`MAX_REMEMBERED_INCARNATIONS`], the longest unlisted forgotten first.
    listed: HashMap<String, Instant>,
    /// Bumped when the announced models or a relay report change (see [`AttachedProxy`]).
    changes: watch::Sender<u64>,
    /// Highest incarnation seen per role and replica ID while the pool is in the view.
    incarnations: HashMap<(ReplicaRole, String), u64>,
    lease: Option<(LeaseTicket, Instant)>,
    drain: watch::Sender<Option<PoolDrain>>,
    /// The pool's last known attributes for drain selectors (D-SG-23).
    known: KnownPool,
    /// What the pool counts for in the drain gauges now.
    contribution: Contribution,
}

impl PoolEntry {
    fn new(
        routing_key: Option<&str>,
        incarnations: HashMap<(ReplicaRole, String), u64>,
        known: KnownPool,
    ) -> Self {
        Self {
            routing_key: routing_key.map(ToOwned::to_owned),
            members: HashMap::new(),
            proxies: HashMap::new(),
            retired: HashMap::new(),
            roster: None,
            listed: HashMap::new(),
            changes: watch::Sender::new(0),
            incarnations,
            lease: None,
            drain: watch::Sender::new(None),
            known,
            contribution: Contribution::default(),
        }
    }

    /// The union of the members' models.
    fn member_models(&self) -> BTreeSet<String> {
        self.members
            .values()
            .flat_map(|record| record.models.iter().cloned())
            .collect()
    }

    // D-SG-23 (SRD MDL-07): a reconnect (a member with no hello yet, or none at all) never
    // drops the pool's models, so a `models` selector keeps matching and the drain, with its
    // first-match times, holds.
    /// Refreshes the known models from the members that announced; kept as they were while no
    /// member has announced (no member, or only members admitted before their hello).
    fn learn_models(&mut self) {
        let mut announced = self
            .members
            .values()
            .filter(|record| record.announced)
            .peekable();
        if announced.peek().is_some() {
            self.known.models = announced
                .flat_map(|record| record.models.iter().cloned())
                .collect();
        }
    }

    // D-SG-23 (SRD MDL-07, UC-3): the deadline instant is fixed when the drain changes, so
    // every session of the pool publishes the same value to placement. Logged once per change.
    /// Publishes `drain` as the pool's drain; returns whether it changed.
    fn publish_drain(&mut self, pool_id: &str, drain: Option<EffectiveDrain>) -> bool {
        self.drain.send_if_modified(|current| {
            let unchanged = match (current.as_ref(), drain.as_ref()) {
                (None, None) => true,
                (Some(current), Some(drain)) => current.same_as(drain),
                _ => false,
            };
            if unchanged {
                return false;
            }
            *current = drain.map(PoolDrain::from_effective);
            match current {
                Some(drain) => info!(
                    pool_id = %pool_id,
                    drains = ?drain.names,
                    deadline_unix_ms = drain.deadline_unix_ms,
                    "pool draining: no new conversations; continuing turns until the deadline"
                ),
                None => info!(pool_id = %pool_id, "pool no longer draining"),
            }
            true
        })
    }

    fn is_draining(&self) -> bool {
        self.drain.borrow().is_some()
    }

    // D-SG-23 (SRD MDL-20), D-PRL-09 (SRD PRL-01): a pool that only its proxies' tunnels hold (its
    // relays are away) still serves its last announced models.
    /// The models the pool serves for the drain gauges: its members' models; the last announced
    /// ones while only attached proxies hold it; none while nothing holds it.
    fn serving_models(&self) -> BTreeSet<String> {
        if !self.members.is_empty() {
            self.member_models()
        } else if !self.proxies.is_empty() {
            self.known.models.clone()
        } else {
            BTreeSet::new()
        }
    }

    /// Whether relay members or attached proxies hold the pool (no lease runs).
    fn is_held(&self) -> bool {
        !self.members.is_empty() || !self.proxies.is_empty()
    }

    // D-PRL-09 (SRD PRL-04), D-SG-07 (SRD SEL-04): a departed relay's values age out.
    /// Keeps `report`, of the relay replica `replica_id` that left, while some of it is fresh;
    /// drops retired reports that are wholly stale.
    fn retire_report(&mut self, replica_id: &str, report: RelayReport, now: Instant) {
        self.retired.retain(|_, report| report.has_fresh(now));
        if report.has_fresh(now) {
            self.retired.insert(replica_id.to_owned(), report);
        }
    }

    // D-PRL-09 (SRD PRL-04), roster removal (decided 2026-12-10): across relay replicas the newest
    // roster wins; a replica it listed once is routed only while the newest roster lists it.
    /// Takes `roster`, just received from a relay member, as the pool's newest roster.
    fn set_roster(&mut self, roster: &[String], now: Instant) {
        let roster: BTreeSet<String> = roster.iter().cloned().collect();
        for replica_id in &roster {
            self.listed.insert(replica_id.clone(), now);
        }
        while self.listed.len() > MAX_REMEMBERED_INCARNATIONS {
            let Some(oldest) = self
                .listed
                .iter()
                .filter(|(replica_id, _)| !roster.contains(*replica_id))
                .min_by_key(|(_, at)| **at)
                .map(|(replica_id, _)| replica_id.clone())
            else {
                break;
            };
            self.listed.remove(&oldest);
        }
        self.roster = Some(roster);
    }

    /// Whether a roster listed `replica_id` once and the pool's newest roster no longer does.
    fn dropped_from_roster(&self, replica_id: &str) -> bool {
        self.listed.contains_key(replica_id)
            && self
                .roster
                .as_ref()
                .is_some_and(|roster| !roster.contains(replica_id))
    }

    /// Tells the attached proxies' sessions to compute their routing state again.
    fn changed(&self) {
        self.changes
            .send_modify(|version| *version = version.wrapping_add(1));
    }

    /// What the pool counts for in the drain gauges now.
    fn current_contribution(&self) -> Contribution {
        Contribution {
            models: self.serving_models(),
            draining: self.is_draining(),
        }
    }

    fn coverage(&self) -> usize {
        self.members
            .values()
            .flat_map(|record| record.connected_stargates.iter())
            .collect::<BTreeSet<_>>()
            .len()
    }

    fn remember_incarnation(&mut self, role: ReplicaRole, replica_id: &str, incarnation: u64) {
        let highest = self
            .incarnations
            .entry((role, replica_id.to_owned()))
            .or_insert(0);
        *highest = (*highest).max(incarnation);
        if self.incarnations.len() > MAX_REMEMBERED_INCARNATIONS {
            let members = &self.members;
            let proxies = &self.proxies;
            if let Some(oldest) = self
                .incarnations
                .iter()
                .filter(|((role, replica), _)| match role {
                    ReplicaRole::Relay => !members.contains_key(replica),
                    ReplicaRole::Proxy => !proxies.contains_key(replica),
                })
                .min_by_key(|(_, incarnation)| **incarnation)
                .map(|(key, _)| key.clone())
            {
                self.incarnations.remove(&oldest);
            }
        }
    }
}

/// Incarnation memory of a pool that left the view, kept until `until` (D-SG-08).
struct Departed {
    incarnations: HashMap<(ReplicaRole, String), u64>,
    until: Instant,
}

#[derive(Default)]
struct PoolTable {
    pools: HashMap<String, PoolEntry>,
    // D-SEC-03 (SRD PSA-06): the older tunnel of a rotation, per (pool ID, replica ID), while it
    // drains; kept apart from the pool's entry so a drain outlives the pool leaving the view.
    /// The serving tunnel each proxy replica is draining after a rotation, at most one.
    draining: HashMap<(String, String), Arc<PoolProxy>>,
    departed: HashMap<String, Departed>,
    /// One per withdrawn pool, while held (D-PRL-02).
    tombstones: HashMap<String, Tombstone>,
    /// Attributes of pools that left the view, with when they left (D-SG-23); at most
    /// [`MAX_REMEMBERED_POOLS`].
    remembered: HashMap<String, (KnownPool, Instant)>,
    /// The drain gauges' counts (D-SG-23).
    counts: DrainCounts,
    /// The version of the newest drain set applied (D-SG-23); an older one is never applied.
    drain_set_version: u64,
}

impl PoolTable {
    /// The tombstone of `pool_id` while it is held. An expired one is ignored here; its expiry
    /// task, or the next withdrawal of the pool, removes it.
    fn tombstone(&self, pool_id: &str, now: Instant) -> Option<&Tombstone> {
        self.tombstones
            .get(pool_id)
            .filter(|tombstone| now < tombstone.until)
    }

    // D-PRL-02 (SRD PRL-02, DSC-07), D-SG-08 (SRD DSC-07): the withdrawal fence.
    /// Decides an admission against the pool's tombstone, and changes nothing: the tombstone is
    /// a floor that stays for its whole hold, whatever is admitted. With a tombstone at
    /// generation N, a generation above N is admitted, and N or lower, or none, refused. With a
    /// tombstone without a generation, any generation is admitted; without one, a replica whose
    /// process started before the withdrawal is refused and a newer one admitted.
    fn fence(&self, admission: &MemberAdmission<'_>, now: Instant) -> Result<(), AdmitRefusal> {
        let Some(tombstone) = self.tombstone(admission.pool_id, now) else {
            return Ok(());
        };
        if !withdrawal_covers(tombstone.generation, admission.declaration_generation) {
            return Ok(());
        }
        match tombstone.generation {
            Some(generation) => Err(AdmitRefusal::WithdrawnAtGeneration { generation }),
            None if incarnation_start_unix_ms(admission.incarnation)
                < tombstone.withdrawn_at_unix_ms =>
            {
                Err(AdmitRefusal::WithdrawnAfterStart)
            }
            None => Ok(()),
        }
    }

    /// Highest incarnation seen for `replica_id` among `pool_id`'s replicas of `role`, in the
    /// view or remembered after it left.
    fn highest_incarnation(
        &self,
        pool_id: &str,
        role: ReplicaRole,
        replica_id: &str,
        now: Instant,
    ) -> Option<u64> {
        let key = (role, replica_id.to_owned());
        match self.pools.get(pool_id) {
            Some(pool) => pool.incarnations.get(&key).copied(),
            None => self
                .departed
                .get(pool_id)
                .filter(|departed| now < departed.until)
                .and_then(|departed| departed.incarnations.get(&key).copied()),
        }
    }

    /// Removes `pool_id` from the view, remembering its incarnations for `remember_for`, and,
    /// with `remember_known`, its drain attributes until [`MAX_REMEMBERED_POOLS`] newer
    /// departures push them out.
    fn remove(
        &mut self,
        pool_id: &str,
        remember_for: Duration,
        now: Instant,
        remember_known: bool,
    ) -> Option<PoolEntry> {
        let mut pool = self.pools.remove(pool_id)?;
        self.departed.insert(
            pool_id.to_owned(),
            Departed {
                incarnations: std::mem::take(&mut pool.incarnations),
                until: now + remember_for,
            },
        );
        // D-SG-23 (SRD MDL-07): a departed pool no longer counts, but its attributes stay known.
        self.counts
            .update(&pool.contribution, &Contribution::default());
        if remember_known && pool.known.announced {
            self.remembered
                .insert(pool_id.to_owned(), (std::mem::take(&mut pool.known), now));
            if self.remembered.len() > MAX_REMEMBERED_POOLS
                && let Some(oldest) = self
                    .remembered
                    .iter()
                    .min_by_key(|(_, (_, left))| *left)
                    .map(|(pool_id, _)| pool_id.clone())
            {
                self.remembered.remove(&oldest);
            }
        }
        Some(pool)
    }

    // D-SG-23 (SRD MDL-07, MDL-20, UC-3): one pool's drain and its share of the gauges; costs
    // O(entries + the pool's members and models).
    /// Re-evaluates the drain of `pool_id` under `snapshot` at `now_unix_ms`, publishes it, and
    /// updates the counts with the pool's new contribution.
    fn refresh_drain(&mut self, pool_id: &str, snapshot: &DrainSnapshot, now_unix_ms: u64) {
        // D-SG-23 (SRD MDL-07): applications are ordered; a set older than one already applied
        // would roll a pool's drain back.
        if snapshot.version < self.drain_set_version {
            return;
        }
        self.drain_set_version = snapshot.version;
        let Some(pool) = self.pools.get_mut(pool_id) else {
            return;
        };
        let drain = pool.known.evaluate(pool_id, snapshot, now_unix_ms);
        pool.publish_drain(pool_id, drain);
        let contribution = pool.current_contribution();
        let before = std::mem::replace(&mut pool.contribution, contribution.clone());
        self.counts.update(&before, &contribution);
    }
}

/// One pool's reports, for the coverage evaluation (D-DSC-05).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct CoverageReportInput {
    pub(crate) pool_id: String,
    /// Members of the pool here: replicas whose announcement (`poolHello`) was accepted.
    pub(crate) members: usize,
    /// Union of the members' `connectedStargates`.
    pub(crate) reached: BTreeSet<String>,
    /// A member's report holds the wire's limit of IDs (pool-link
    /// `MAX_CONNECTED_STARGATES`), so it may have been cut short: the pool's coverage is
    /// unknown, not missing.
    pub(crate) truncated: bool,
}

/// `(pool ID, role, replica ID)`.
type ReplicaKey = (String, ReplicaRole, String);
type AdmissionLock = Arc<tokio::sync::Mutex<()>>;

/// The member table of this replica's pool view. See the module docs.
#[derive(Default)]
pub(crate) struct PoolView {
    table: Mutex<PoolTable>,
    /// One async lock per `(pool ID, role, replica ID)` with an admission in progress.
    admissions: Mutex<HashMap<ReplicaKey, AdmissionLock>>,
    next_id: AtomicU64,
    metrics: Option<Arc<StargateMetrics>>,
    /// The replica's drain set (D-SG-23); disabled unless the state is built with one.
    drains: Drains,
    /// Open serving tunnels per pool (D-DSC-05, D-API-06), apart from membership.
    tunnels: PoolTunnels,
    /// Bumped whenever a pool enters the view, so serving tunnels waiting for their pool's
    /// announcement try to attach again ([`Self::subscribe_announcements`]).
    announced: watch::Sender<u64>,
}

impl fmt::Debug for PoolView {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("PoolView")
            .field("pools", &self.table.lock().pools.len())
            .finish()
    }
}

/// Holds the admission lock of one replica; see [`PoolView::lock_admission`].
pub(crate) struct AdmissionGuard<'a> {
    view: &'a PoolView,
    key: ReplicaKey,
    guard: Option<OwnedMutexGuard<()>>,
}

impl Drop for AdmissionGuard<'_> {
    fn drop(&mut self) {
        self.guard.take();
        let mut admissions = self.view.admissions.lock();
        // Only the table holds the lock now: nobody else is admitting this replica.
        if admissions
            .get(&self.key)
            .is_some_and(|lock| Arc::strong_count(lock) == 1)
        {
            admissions.remove(&self.key);
        }
    }
}

impl PoolView {
    pub(super) fn new(metrics: Option<Arc<StargateMetrics>>) -> Self {
        Self {
            metrics,
            ..Self::default()
        }
    }

    fn next_id(&self) -> u64 {
        self.next_id.fetch_add(1, Ordering::Relaxed) + 1
    }

    /// The next serving tunnel's accept order ([`ProxyAdmission::accepted`]): increasing over
    /// the replica's lifetime.
    pub(crate) fn next_tunnel_sequence(&self) -> u64 {
        self.next_id()
    }

    fn publish_members(&self, pool_id: &str, pool: Option<&PoolEntry>) {
        let Some(metrics) = &self.metrics else {
            return;
        };
        match pool {
            Some(pool) => {
                metrics.set_pool_members(pool_id, pool.members.len());
                metrics.set_pool_coverage_stargates(pool_id, pool.coverage());
            }
            None => metrics.remove_pool_series(pool_id),
        }
    }

    /// Uses `drains` as the replica's drain set.
    pub(super) fn set_drains(&mut self, drains: Drains) {
        self.drains = drains;
    }

    // D-DSC-05 (SRD DSC-05, OBS-11), D-API-06 (SRD OBS-05): serving tunnels, apart from
    // membership.
    /// The pools' open serving tunnels on this replica.
    pub(crate) fn tunnels(&self) -> &PoolTunnels {
        &self.tunnels
    }

    // D-SG-23 (SRD MDL-07, MDL-20, SLO-07): after any change of a pool's members, models or
    // attributes; nothing when drains are off.
    /// Re-evaluates `pool_id`'s drain and republishes the drain gauges.
    fn refresh_drain(&self, table: &mut PoolTable, pool_id: &str) {
        if !self.drains.is_enabled() {
            return;
        }
        table.refresh_drain(pool_id, &self.drains.snapshot(), unix_now_ms());
        self.publish_drain_gauges(table);
    }

    fn publish_drain_gauges(&self, table: &PoolTable) {
        if let Some(metrics) = &self.metrics {
            metrics.set_l2_pools_draining(table.counts.draining_pools());
            metrics.set_l2_models_without_capacity(table.counts.without_capacity().len());
        }
    }

    // D-SG-23 (SRD MDL-07, DSC-11, UC-3), D-PERF-03 (SRD PER-07): a drain-set change reaches
    // every pool in one pass, O(pools x entries), with no frame from the pools.
    /// Re-evaluates every pool's drain under the current drain set (it changed, or an `endsAt`
    /// passed).
    pub(crate) fn reevaluate_drains(&self) {
        if !self.drains.is_enabled() {
            return;
        }
        let mut table = self.table.lock();
        // Read under the table lock, as every per-pool evaluation does, so the sets applied only
        // move forward in lock order.
        let snapshot = self.drains.snapshot();
        self.apply_drain_set(&mut table, &snapshot);
    }

    /// Evaluates every pool under `snapshot`, unless a newer set was already applied.
    fn apply_drain_set(&self, table: &mut PoolTable, snapshot: &DrainSnapshot) {
        let now = unix_now_ms();
        let pool_ids: Vec<String> = table.pools.keys().cloned().collect();
        for pool_id in &pool_ids {
            table.refresh_drain(pool_id, snapshot, now);
        }
        self.publish_drain_gauges(table);
    }

    /// [`Self::reevaluate_drains`] with a given, possibly stale, set.
    #[cfg(test)]
    fn reevaluate_drains_with(&self, snapshot: &DrainSnapshot) {
        let mut table = self.table.lock();
        self.apply_drain_set(&mut table, snapshot);
    }

    // D-SG-08 (SRD DSC-07): the newest hello of a replica wins, in arrival order.
    /// Serializes admissions of one replica of one pool (relays and proxies apart): a session
    /// holds this from its admission until its registration is active (or it gave up), so a
    /// second connection of the same replica admits only after the first one finished.
    pub(crate) async fn lock_admission(
        &self,
        pool_id: &str,
        role: ReplicaRole,
        replica_id: &str,
    ) -> AdmissionGuard<'_> {
        let key = (pool_id.to_owned(), role, replica_id.to_owned());
        let lock = self
            .admissions
            .lock()
            .entry(key.clone())
            .or_default()
            .clone();
        AdmissionGuard {
            view: self,
            key,
            guard: Some(lock.lock_owned().await),
        }
    }

    // D-SG-08 (SRD DSC-07): early check, so a stale incarnation is refused at the handshake.
    /// Refuses `incarnation` when the view has seen a higher one for this replica of this pool
    /// in `role`, including within one lease after the pool left the view.
    pub(crate) fn check_incarnation(
        &self,
        pool_id: &str,
        role: ReplicaRole,
        replica_id: &str,
        incarnation: u64,
    ) -> Result<(), AdmitRefusal> {
        match self
            .table
            .lock()
            .highest_incarnation(pool_id, role, replica_id, Instant::now())
        {
            Some(highest) if highest > incarnation => {
                Err(AdmitRefusal::StaleIncarnation { highest })
            }
            _ => Ok(()),
        }
    }

    // D-SG-08 (SRD DSC-06, DSC-07, PRL-02): admission with incarnation ordering and lease
    // renewal; D-SG-19 (SRD SEL-13): a pool joins by connecting; D-SG-30 (SRD PSA-13): one
    // membership path per pool.
    /// Admits a replica as a member of its pool.
    ///
    /// Refuses a lower incarnation than the highest seen for the replica (also within one lease
    /// after the pool left the view), a pool that registers over the gRPC registration stream
    /// (`uses_registration_path`, evaluated under this table's lock), and a routing key that
    /// differs from the one the pool's current members use. A same-or-higher incarnation of a
    /// current member supersedes it: the old member is returned for the caller to end. Admission
    /// cancels a running lease. Callers hold [`Self::lock_admission`] for the replica.
    pub(crate) fn admit(
        &self,
        admission: MemberAdmission<'_>,
        uses_registration_path: impl FnOnce(&str) -> bool,
    ) -> Result<AdmittedMember, AdmitRefusal> {
        let now = Instant::now();
        let mut table = self.table.lock();
        table.departed.retain(|_, departed| now < departed.until);
        if uses_registration_path(admission.pool_id) {
            return Err(AdmitRefusal::RegistrationPath);
        }
        // D-PRL-02 (SRD PRL-02, DSC-07): the fence only decides. Admission never changes a
        // tombstone, so an admission refused by a later check (a stale incarnation, a routing
        // key conflict) leaves the fence exactly as it was.
        if let Err(refusal) = table.fence(&admission, now) {
            if let (Some(metrics), Some(label)) = (&self.metrics, refusal.fence_label()) {
                metrics.pool_withdraw_refusals_total(label).inc();
            }
            return Err(refusal);
        }
        if let Some(highest) = table.highest_incarnation(
            admission.pool_id,
            ReplicaRole::Relay,
            admission.replica_id,
            now,
        ) && highest > admission.incarnation
        {
            return Err(AdmitRefusal::StaleIncarnation { highest });
        }
        if let Some(pool) = table.pools.get(admission.pool_id)
            && !pool.members.is_empty()
            && pool.routing_key.as_deref() != admission.routing_key
        {
            return Err(AdmitRefusal::RoutingKeyConflict);
        }
        let session = self.next_id();
        let joined = !table.pools.contains_key(admission.pool_id);
        let (remembered, known) = if joined {
            (
                table
                    .departed
                    .remove(admission.pool_id)
                    .map(|departed| departed.incarnations)
                    .unwrap_or_default(),
                // D-SG-23 (SRD MDL-07): a pool that comes back starts from its last known
                // attributes, so it is drained before its first route.
                table
                    .remembered
                    .remove(admission.pool_id)
                    .map(|(known, _)| known)
                    .unwrap_or_default(),
            )
        } else {
            (HashMap::new(), KnownPool::default())
        };
        let pool = table
            .pools
            .entry(admission.pool_id.to_owned())
            .or_insert_with(|| PoolEntry::new(admission.routing_key, remembered, known));
        pool.routing_key = admission.routing_key.map(ToOwned::to_owned);
        pool.known.routing_key = pool.routing_key.clone();
        pool.lease = None;
        let member = Arc::new(PoolMember::new(&admission, session));
        // D-SG-23 (SRD MDL-07): the replica's last models carry over to the member that
        // replaces it, so a reconnect does not change the pool's models before its hello.
        let previous = pool.members.remove(admission.replica_id);
        let (models, announced, connected_stargates) = previous
            .as_ref()
            .map(|record| {
                (
                    record.models.clone(),
                    record.announced,
                    record.connected_stargates.clone(),
                )
            })
            .unwrap_or_default();
        pool.members.insert(
            admission.replica_id.to_owned(),
            MemberRecord {
                member: member.clone(),
                models,
                announced,
                connected_stargates,
                generation: admission.declaration_generation,
                // D-PRL-03 (SRD PRL-03), Q-12: a new member starts without state; the session
                // sets `joined` on the hello's ack so the relay sends its full state at once.
                report: RelayReport::default(),
            },
        );
        let superseded = previous.map(|record| record.member);
        // The relay sends its full state on `joined`; a report kept from its previous stream
        // would only be older.
        pool.retired.remove(admission.replica_id);
        pool.retired.retain(|_, report| report.has_fresh(now));
        pool.remember_incarnation(
            ReplicaRole::Relay,
            admission.replica_id,
            admission.incarnation,
        );
        pool.learn_models();
        pool.changed();
        let members = pool.members.len();
        self.publish_members(admission.pool_id, Some(pool));
        self.refresh_drain(&mut table, admission.pool_id);
        if joined {
            // D-PRL-09 (SRD PRL-01): serving tunnels waiting for this pool's announcement attach.
            self.announced
                .send_modify(|version| *version = version.wrapping_add(1));
        }
        let drain = table
            .pools
            .get(admission.pool_id)
            .map(|pool| pool.drain.subscribe())
            .expect("the admitted pool is in the view");
        Ok(AdmittedMember {
            member,
            superseded,
            drain,
            members,
            joined,
        })
    }

    // D-SG-23 (SRD MDL-07, UC-3); D-DSC-05 (SRD DSC-05, OBS-11); D-PRL-02 (SRD PRL-02, DSC-07).
    /// Records a member's latest announcement: its models and its principal's cluster and
    /// region (the pool's drain attributes), the Stargate replicas it reports, and the generation
    /// of the declaration it announces (which decides whether a later withdrawal ends it); then
    /// re-evaluates the pool's drain. Returns the pool's drain, or `None` when `member` is no
    /// longer current.
    pub(crate) fn announce(
        &self,
        member: &PoolMember,
        announcement: MemberAnnouncement,
    ) -> Option<Option<PoolDrain>> {
        let mut table = self.table.lock();
        let pool = table.pools.get_mut(&member.pool_id)?;
        let record = pool
            .members
            .get_mut(&member.replica_id)
            .filter(|record| record.member.session == member.session)?;
        record.models = announcement.models;
        record.announced = true;
        record.connected_stargates = announcement.connected_stargates;
        record.generation = announcement.declaration_generation;
        record.report.retain_models(&record.models);
        pool.known.cluster_id = announcement.cluster_id;
        pool.known.region = announcement.region;
        pool.known.announced = true;
        pool.learn_models();
        pool.changed();
        self.publish_members(&member.pool_id, Some(pool));
        self.refresh_drain(&mut table, &member.pool_id);
        Some(table.pools.get(&member.pool_id)?.drain.borrow().clone())
    }

    // D-SG-23 (SRD MDL-07, UC-3): narrowed models or a new region reach the pool's drain
    // without a hello.
    /// Records `member`'s models and region as its session revalidated them, and re-evaluates
    /// the pool's drain when they changed. Returns whether anything changed; `false` also when
    /// `member` is no longer current.
    pub(crate) fn set_member_models(
        &self,
        member: &PoolMember,
        models: &BTreeSet<String>,
        region: &str,
    ) -> bool {
        let mut table = self.table.lock();
        let Some(pool) = table.pools.get_mut(&member.pool_id) else {
            return false;
        };
        let Some(record) = pool
            .members
            .get_mut(&member.replica_id)
            .filter(|record| record.member.session == member.session)
        else {
            return false;
        };
        if record.models == *models && pool.known.region == region {
            return false;
        }
        record.models.clone_from(models);
        record.announced = true;
        record.report.retain_models(models);
        pool.known.region = region.to_owned();
        pool.learn_models();
        pool.changed();
        self.refresh_drain(&mut table, &member.pool_id);
        true
    }

    // D-PRL-09 (SRD PRL-03, PRL-04, PRL-07), D-PRL-04 (SRD PRL-04): a relay member's `poolState`.
    /// Applies `frame` to `member`'s report (D-PRL-09 rules in [`RelayReport::apply`]), with
    /// its accepted models, and tells the attached proxies' sessions. Returns what was ignored,
    /// or `None` when `member` is no longer current.
    pub(crate) fn apply_pool_state(
        &self,
        member: &PoolMember,
        frame: &PoolState,
        receipt: Receipt,
        freshness: Duration,
    ) -> Option<Applied> {
        let mut table = self.table.lock();
        let pool = table.pools.get_mut(&member.pool_id)?;
        let record = pool
            .members
            .get_mut(&member.replica_id)
            .filter(|record| record.member.session == member.session)?;
        let applied = record
            .report
            .apply(frame, &record.models, receipt, freshness);
        if let Some(roster) = &frame.roster {
            pool.set_roster(roster, receipt.at);
        }
        pool.changed();
        Some(applied)
    }

    // D-PRL-09 (SRD PRL-01), decided 2026-12-10: tunnels of an unannounced pool wait here.
    /// Changes whenever a pool enters the view; a serving tunnel whose pool is not announced
    /// waits on it and then tries [`Self::attach_proxy`] again.
    pub(crate) fn subscribe_announcements(&self) -> watch::Receiver<u64> {
        self.announced.subscribe()
    }

    // D-PRL-09 (SRD PRL-01, PRL-04), D-SG-08 (SRD DSC-06, DSC-07): a proxy replica's tunnel
    // joins its announced pool's backends and renews its lease; D-SG-19 (SRD SEL-13).
    /// Attaches a proxy replica's serving tunnel to its pool.
    ///
    /// Refused when the pool is not in the view (never announced by a relay, withdrawn, or its
    /// lease expired: [`AdmitRefusal::NotAnnounced`]), when the view has seen a higher
    /// incarnation of the replica (also within one lease after the pool left the view), when the
    /// attached tunnel of the same incarnation came from a later handshake
    /// ([`AdmitRefusal::NewerTunnel`]), and when the tunnel is bound to another routing key than
    /// the pool's. A higher incarnation, or the same one from a later handshake, supersedes the
    /// attached tunnel (returned for the caller to end). Attaching cancels a running lease: live
    /// tunnels hold the pool. Callers hold [`Self::lock_admission`] for the replica.
    pub(crate) fn attach_proxy(
        &self,
        admission: ProxyAdmission<'_>,
    ) -> Result<AttachedProxy, AdmitRefusal> {
        let now = Instant::now();
        let mut table = self.table.lock();
        if !table.pools.contains_key(admission.pool_id) {
            return Err(AdmitRefusal::NotAnnounced);
        }
        if let Some(highest) = table.highest_incarnation(
            admission.pool_id,
            ReplicaRole::Proxy,
            admission.replica_id,
            now,
        ) && highest > admission.incarnation
        {
            return Err(AdmitRefusal::StaleIncarnation { highest });
        }
        let session = self.next_id();
        let pool = table
            .pools
            .get_mut(admission.pool_id)
            .expect("checked above");
        if pool.routing_key.as_deref() != admission.routing_key {
            return Err(AdmitRefusal::RoutingKeyConflict);
        }
        // D-SG-08 (SRD DSC-07): two tunnels of the same process waited for the announcement; the
        // later handshake is the live one, whichever woke first.
        if pool
            .proxies
            .get(admission.replica_id)
            .is_some_and(|current| {
                current.incarnation == admission.incarnation
                    && current.accepted > admission.accepted
            })
        {
            return Err(AdmitRefusal::NewerTunnel);
        }
        pool.lease = None;
        let proxy = Arc::new(PoolProxy::new(&admission, session));
        let superseded = pool
            .proxies
            .insert(admission.replica_id.to_owned(), proxy.clone());
        pool.remember_incarnation(
            ReplicaRole::Proxy,
            admission.replica_id,
            admission.incarnation,
        );
        // A previous tunnel that is already ending (its session is closing it, or its pool
        // left the view) does not drain: it has no registration to hand over.
        let rotated = superseded.as_ref().is_some_and(|previous| {
            previous.incarnation == admission.incarnation && previous.end_reason().is_none()
        });
        let attached = AttachedProxy {
            proxy,
            superseded,
            rotated,
            drain: pool.drain.subscribe(),
            region: pool.known.region.clone(),
            changes: pool.changes.subscribe(),
        };
        // D-SEC-03 (SRD PSA-02, PSA-06): at most two serving tunnels per replica ID and
        // incarnation. A rotation makes the attached tunnel the replica's draining one, so a
        // tunnel already draining (the oldest of three) stops draining now; a drain of an older
        // incarnation stops when a newer process attaches.
        let key = (
            admission.pool_id.to_owned(),
            admission.replica_id.to_owned(),
        );
        let stopped = match &attached.superseded {
            Some(previous) if rotated => table.draining.insert(key, previous.clone()),
            _ => match table.draining.get(&key) {
                Some(draining) if draining.incarnation < admission.incarnation => {
                    table.draining.remove(&key)
                }
                _ => None,
            },
        };
        if let Some(oldest) = stopped {
            oldest.drain_stop.cancel();
        }
        // D-SG-23 (SRD MDL-20): a pool held only by its proxies counts as serving.
        self.refresh_drain(&mut table, admission.pool_id);
        Ok(attached)
    }

    // D-PRL-04 (SRD PRL-04), D-PRL-09 (SRD PRL-04, PRL-07): the newest fresh relay entry for the
    // replica, joined with its live tunnel.
    /// What `proxy`'s backend routes by at `now`: the pool's announced models and the relays'
    /// reports merged for its replica ID and its tunnel's incarnation. `None` when `proxy` is
    /// no longer attached.
    pub(crate) fn proxy_routing(&self, proxy: &PoolProxy, now: Instant) -> Option<ProxyRouting> {
        let table = self.table.lock();
        let pool = table.pools.get(&proxy.pool_id)?;
        pool.proxies
            .get(&proxy.replica_id)
            .filter(|current| current.session == proxy.session)?;
        let backend = ProxyBackend::merge(
            pool.members
                .values()
                .map(|record| &record.report)
                .chain(pool.retired.values()),
            &proxy.replica_id,
            proxy.incarnation,
            now,
            pool.dropped_from_roster(&proxy.replica_id),
        );
        Some(ProxyRouting {
            models: pool.known.models.clone(),
            backend,
            region: pool.known.region.clone(),
        })
    }

    // D-SG-08 (SRD DSC-06, DSC-07): the lease starts when the last relay member and the last
    // proxy tunnel are gone.
    /// Detaches `proxy` if it is still attached. When nothing else holds the pool (no relay
    /// member, no other proxy), the lease of `lease` starts and its ticket is returned.
    pub(crate) fn release_proxy(&self, proxy: &PoolProxy, lease: Duration) -> Released {
        let mut table = self.table.lock();
        let Some(pool) = table.pools.get_mut(&proxy.pool_id) else {
            return Released::default();
        };
        let current = pool
            .proxies
            .get(&proxy.replica_id)
            .is_some_and(|current| current.session == proxy.session);
        if !current {
            return Released {
                lease: None,
                members: pool.members.len(),
            };
        }
        pool.proxies.remove(&proxy.replica_id);
        let lease = (!pool.is_held()).then(|| {
            let ticket = LeaseTicket(self.next_id.fetch_add(1, Ordering::Relaxed) + 1);
            pool.lease = Some((ticket, Instant::now() + lease));
            ticket
        });
        let released = Released {
            lease,
            members: pool.members.len(),
        };
        self.refresh_drain(&mut table, &proxy.pool_id);
        released
    }

    // D-SEC-03 (SRD PSA-06): a rotated tunnel's drain ended.
    /// Forgets `proxy` as its replica's draining tunnel, if it still is (its session closed
    /// it); a later rotation's tunnel is left alone.
    pub(crate) fn release_draining(&self, proxy: &PoolProxy) {
        let mut table = self.table.lock();
        let key = (proxy.pool_id.clone(), proxy.replica_id.clone());
        if table
            .draining
            .get(&key)
            .is_some_and(|draining| draining.session == proxy.session)
        {
            table.draining.remove(&key);
        }
    }

    /// Serving tunnels of `pool_id` draining after a rotation (D-SEC-03).
    #[cfg(test)]
    pub(crate) fn draining_count(&self, pool_id: &str) -> usize {
        self.table
            .lock()
            .draining
            .keys()
            .filter(|(pool, _)| pool == pool_id)
            .count()
    }

    // D-SG-23 (SRD SLO-07, MDL-20), D-API-06 (SRD OBS-05): every known pool with its attributes,
    // drain, members (per model too), in-flight count, capacity and view age, for the operator
    // view, the operator metrics and the impact check.
    /// Every pool in the view (members or lease), then the remembered ones that left it, by pool
    /// ID. A remembered pool's drain is evaluated now from its last known attributes, after the
    /// table lock is released: the lock is held only to copy what the reports need, so a
    /// `/debug/state` call never holds admissions and hellos for up to
    /// [`MAX_REMEMBERED_POOLS`] evaluations.
    pub(crate) fn pool_reports(&self) -> Vec<PoolReport> {
        self.reports(true)
    }

    // D-API-06 (SRD OBS-05): the operator metrics export the pools in the view only, so a
    // scrape skips the remembered pools' drain evaluations.
    /// [`Self::pool_reports`] without the remembered pools: every pool in the view, by pool ID.
    pub(crate) fn pool_reports_in_view(&self) -> Vec<PoolReport> {
        self.reports(false)
    }

    fn reports(&self, with_remembered: bool) -> Vec<PoolReport> {
        let (mut reports, remembered) = {
            let table = self.table.lock();
            let reports: Vec<PoolReport> = table
                .pools
                .iter()
                .map(|(pool_id, pool)| {
                    let mut capacity: BTreeMap<String, f64> = BTreeMap::new();
                    let mut members_by_model: BTreeMap<String, usize> = BTreeMap::new();
                    let mut view = ViewObservations::default();
                    let mut view_missing = [0usize; 2];
                    // D-API-06 (SRD OBS-05): relay members announcing each model.
                    for record in pool.members.values() {
                        for model in &record.models {
                            *members_by_model.entry(model.clone()).or_default() += 1;
                        }
                    }
                    // D-SG-23 (SRD MDL-20), D-PRL-09 (SRD PRL-04): capacity and view age come
                    // from the proxy replicas routed here, each counted once.
                    for proxy in pool.proxies.values() {
                        for (model, tps) in proxy.capacity() {
                            *capacity.entry(model).or_default() += tps;
                        }
                        // D-OBS-04 (SRD SLO-05): a proxy or model without a value is counted,
                        // so the age of the values held does not hide it.
                        let observed = proxy.observed();
                        for (sum, missing) in view_missing
                            .iter_mut()
                            .zip(observed.missing(pool.known.models.len()))
                        {
                            *sum += missing;
                        }
                        view = view.oldest(observed);
                    }
                    PoolReport {
                        pool_id: pool_id.clone(),
                        in_view: true,
                        known: KnownPoolAttributes::from(&pool.known),
                        members: pool.members.len(),
                        proxies: pool.proxies.len(),
                        drain: pool.drain.borrow().clone(),
                        // D-SG-23 (SRD SLO-07): saturating, and unknown when any attached
                        // proxy's count is.
                        in_flight: pool.proxies.values().try_fold(0u64, |sum, proxy| {
                            proxy
                                .in_flight()
                                .map(|in_flight| sum.saturating_add(in_flight))
                        }),
                        capacity_input_tps: capacity,
                        members_by_model,
                        view,
                        view_missing,
                    }
                })
                .collect();
            let remembered: Vec<(String, KnownPool)> = table
                .remembered
                .iter()
                .filter(|_| with_remembered)
                .map(|(pool_id, (known, _))| (pool_id.clone(), known.clone()))
                .collect();
            (reports, remembered)
        };
        let snapshot = self.drains.is_enabled().then(|| self.drains.snapshot());
        let now = unix_now_ms();
        for (pool_id, mut known) in remembered {
            let drain = snapshot
                .as_ref()
                .and_then(|snapshot| known.evaluate(&pool_id, snapshot, now))
                .map(PoolDrain::from_effective);
            reports.push(PoolReport {
                known: KnownPoolAttributes::from(&known),
                pool_id,
                in_view: false,
                members: 0,
                proxies: 0,
                drain,
                in_flight: Some(0),
                capacity_input_tps: BTreeMap::new(),
                members_by_model: BTreeMap::new(),
                view: ViewObservations::default(),
                view_missing: [0; 2],
            });
        }
        reports.sort_by(|left, right| left.pool_id.cmp(&right.pool_id));
        reports
    }

    /// Models whose every pool with a connected member drains (MDL-20), sorted.
    pub(crate) fn models_without_capacity(&self) -> Vec<String> {
        self.table
            .lock()
            .counts
            .without_capacity()
            .iter()
            .cloned()
            .collect()
    }

    // D-DSC-05 (SRD DSC-05, OBS-11): the Stargate replicas each pool reports reaching.
    /// Each pool with at least one member, with the union of its members' reported Stargate
    /// replicas (`connectedStargates`). Pools in their lease have no member and are left out.
    pub(crate) fn coverage_reports(&self) -> Vec<CoverageReportInput> {
        self.table
            .lock()
            .pools
            .iter()
            .filter(|(_, pool)| !pool.members.is_empty())
            .map(|(pool_id, pool)| CoverageReportInput {
                pool_id: pool_id.clone(),
                members: pool.members.len(),
                reached: pool
                    .members
                    .values()
                    .flat_map(|record| record.connected_stargates.iter().cloned())
                    .collect(),
                truncated: pool.members.values().any(|record| {
                    record.connected_stargates.len()
                        >= stargate_protocol::control::MAX_CONNECTED_STARGATES
                }),
            })
            .collect()
    }

    // D-SG-08 (SRD DSC-06, DSC-07), D-PRL-09 (SRD PRL-01): the lease starts when the last relay
    // member leaves and no proxy tunnel holds the pool.
    /// Removes `member` if it is still current. When nothing holds the pool any more (no relay
    /// member, no attached proxy), the lease of `lease` starts and its ticket is returned. The
    /// member's report goes with it, so attached proxies compute their routing again.
    pub(crate) fn release(&self, member: &PoolMember, lease: Duration) -> Released {
        let mut table = self.table.lock();
        let Some(pool) = table.pools.get_mut(&member.pool_id) else {
            return Released::default();
        };
        let current = pool
            .members
            .get(&member.replica_id)
            .is_some_and(|record| record.member.session == member.session);
        if !current {
            return Released {
                lease: None,
                members: pool.members.len(),
            };
        }
        let now = Instant::now();
        if let Some(record) = pool.members.remove(&member.replica_id) {
            pool.retire_report(&member.replica_id, record.report, now);
        }
        pool.learn_models();
        pool.changed();
        let lease = (!pool.is_held()).then(|| {
            let ticket = LeaseTicket(self.next_id.fetch_add(1, Ordering::Relaxed) + 1);
            pool.lease = Some((ticket, now + lease));
            ticket
        });
        let released = Released {
            lease,
            members: pool.members.len(),
        };
        self.publish_members(&member.pool_id, Some(pool));
        self.refresh_drain(&mut table, &member.pool_id);
        released
    }

    // D-SG-08 (SRD DSC-07, PRL-02): lease expiry removes the pool from the view.
    /// Removes the pool if `ticket` is still its running lease (no member reconnected and no
    /// newer lease started), remembering its incarnations for `remember_for`. Returns whether it
    /// expired.
    pub(crate) fn expire_lease(
        &self,
        pool_id: &str,
        ticket: LeaseTicket,
        remember_for: Duration,
    ) -> bool {
        let mut table = self.table.lock();
        let expired = table.pools.get(pool_id).is_some_and(|pool| {
            !pool.is_held() && pool.lease.is_some_and(|(current, _)| current == ticket)
        });
        if expired {
            table.remove(pool_id, remember_for, Instant::now(), true);
            self.publish_members(pool_id, None);
            self.publish_drain_gauges(&table);
            if let Some(metrics) = &self.metrics {
                metrics.pool_lease_expiries_total(pool_id).inc();
            }
        }
        expired
    }

    // D-SG-08 (SRD DSC-07, PRL-02), D-PRL-02 (SRD PRL-02, DSC-07): withdraw ends the withdrawn
    // declaration's membership at once and fences it.
    /// Withdraws the pool's declaration as `fence` says, whoever sent it (a member or not; the
    /// caller authorizes the sender for `pool_id`).
    ///
    /// The tombstone is one per pool: a newer withdrawal replaces it, keeping the higher
    /// generation while the previous one is held, and aborts the previous one's expiry task. Its
    /// generation N decides which members end: every member announcing N or lower, or no
    /// generation, ends at once, and members announcing a higher generation stay. When no
    /// member remains (also for a leased pool), the pool leaves the view, its incarnations
    /// remembered for `remember_for`. Returns the ended members for the caller to end.
    pub(crate) fn withdraw(
        &self,
        pool_id: &str,
        remember_for: Duration,
        fence: WithdrawFence,
    ) -> Withdrawn {
        let now = Instant::now();
        let mut table = self.table.lock();
        let previous = table.tombstones.remove(pool_id);
        let held = previous
            .as_ref()
            .filter(|tombstone| now < tombstone.until)
            .map(|tombstone| tombstone.generation);
        if let Some(expiry) = previous.and_then(|tombstone| tombstone.expiry) {
            expiry.abort();
        }
        let generation = match held {
            Some(held) => held.max(fence.generation),
            None => fence.generation,
        };
        let (members, remaining) = match table.pools.get_mut(pool_id) {
            Some(pool) => {
                let members: Vec<Arc<PoolMember>> = pool
                    .members
                    .extract_if(|_, record| withdrawal_covers(generation, record.generation))
                    .map(|(_, record)| record.member)
                    .collect();
                (members, pool.members.len())
            }
            None => (Vec::new(), 0),
        };
        let mut proxies = Vec::new();
        if remaining == 0 {
            // A withdrawn pool's declaration is gone: its attributes are not remembered.
            // D-PRL-09 (SRD PRL-01): its proxies' tunnels stay open but are no longer routed.
            if let Some(mut pool) = table.remove(pool_id, remember_for, now, false) {
                proxies.extend(pool.proxies.drain().map(|(_, proxy)| proxy));
                self.publish_members(pool_id, None);
            }
            self.publish_drain_gauges(&table);
        } else if let Some(pool) = table.pools.get_mut(pool_id) {
            // The withdrawn declaration's reports go with it; the remaining members report.
            pool.retired.clear();
            pool.learn_models();
            pool.changed();
            self.publish_members(pool_id, Some(pool));
            self.refresh_drain(&mut table, pool_id);
        }
        let ticket = TombstoneTicket(self.next_id());
        table.tombstones.insert(
            pool_id.to_owned(),
            Tombstone {
                generation,
                withdrawn_at_unix_ms: fence.withdrawn_at_unix_ms,
                until: now + fence.hold,
                ticket,
                expiry: None,
            },
        );
        self.publish_tombstones(&table);
        Withdrawn {
            members,
            proxies,
            remaining,
            tombstone: ticket,
            generation,
        }
    }

    // D-PRL-02 (SRD PRL-02): one expiry task per held tombstone, so at most one per pool.
    /// Attaches `expiry`, the task that drops the tombstone `ticket` names at the end of its
    /// hold, so a newer withdrawal can abort it. When that tombstone is no longer held (a newer
    /// withdrawal replaced it, or it already expired), `expiry` is aborted at once instead.
    /// Returns whether it was attached.
    pub(crate) fn arm_tombstone_expiry(
        &self,
        pool_id: &str,
        ticket: TombstoneTicket,
        expiry: AbortHandle,
    ) -> bool {
        let mut table = self.table.lock();
        match table.tombstones.get_mut(pool_id) {
            Some(tombstone) if tombstone.ticket == ticket => {
                if let Some(previous) = tombstone.expiry.replace(expiry) {
                    previous.abort();
                }
                true
            }
            _ => {
                expiry.abort();
                false
            }
        }
    }

    // D-PRL-02 (SRD PRL-02): tombstones are held for a bounded time.
    /// Drops the tombstone of `pool_id` if `ticket` is still the one held (its expiry task calls
    /// this at the end of the hold). Returns whether it was dropped.
    pub(crate) fn expire_tombstone(&self, pool_id: &str, ticket: TombstoneTicket) -> bool {
        let mut table = self.table.lock();
        let held = table
            .tombstones
            .get(pool_id)
            .is_some_and(|tombstone| tombstone.ticket == ticket);
        if held {
            table.tombstones.remove(pool_id);
            self.publish_tombstones(&table);
        }
        held
    }

    fn publish_tombstones(&self, table: &PoolTable) {
        if let Some(metrics) = &self.metrics {
            metrics.set_pool_withdraw_tombstones(table.tombstones.len());
        }
    }

    // D-SG-30 (SRD PSA-13, MDL-06): the registration path's side of the exclusivity check;
    // D-PRL-02 (SRD PRL-02): a withdrawn pool stays out of the registration path too.
    /// Runs `begin` with this table locked, unless `pool_id` is in the view (a member or
    /// leased) or holds a withdrawal tombstone. The registration stream carries no declaration
    /// generation or incarnation, so any held tombstone of the pool refuses it, also after a
    /// higher generation rejoined over the control stream (the tombstone is a floor).
    pub(crate) fn begin_unless_blocked<T>(
        &self,
        pool_id: &str,
        begin: impl FnOnce() -> T,
    ) -> Result<T, RegistrationBlock> {
        let table = self.table.lock();
        if table.pools.contains_key(pool_id) {
            return Err(RegistrationBlock::InView);
        }
        let withdrawn = table
            .tombstone(pool_id, Instant::now())
            .map(|tombstone| tombstone.generation);
        if let Some(generation) = withdrawn {
            if let Some(metrics) = &self.metrics {
                metrics
                    .pool_withdraw_refusals_total("registration_stream")
                    .inc();
            }
            return Err(RegistrationBlock::Withdrawn(generation));
        }
        Ok(begin())
    }

    /// Attaches a proxy replica of `pool_id` (incarnation 1, the pool's routing key), for tests
    /// of what attached proxies report.
    #[cfg(test)]
    pub(crate) fn attach_test_proxy(&self, pool_id: &str, replica_id: &str) -> Arc<PoolProxy> {
        let routing_key = self
            .table
            .lock()
            .pools
            .get(pool_id)
            .and_then(|pool| pool.routing_key.clone());
        self.attach_proxy(ProxyAdmission {
            pool_id,
            replica_id,
            incarnation: 1,
            routing_key: routing_key.as_deref(),
            accepted: self.next_tunnel_sequence(),
        })
        .expect("the pool is in the view")
        .proxy
    }

    /// Whether `pool_id` holds a live withdrawal tombstone.
    #[cfg(test)]
    pub(crate) fn is_tombstoned(&self, pool_id: &str) -> bool {
        self.table
            .lock()
            .tombstone(pool_id, Instant::now())
            .is_some()
    }

    /// Whether `pool_id` is in the view, as a member or within its lease.
    #[cfg(test)]
    pub(crate) fn contains(&self, pool_id: &str) -> bool {
        self.table.lock().pools.contains_key(pool_id)
    }

    /// Members of `pool_id`; `None` when the pool is not in the view.
    #[cfg(test)]
    pub(crate) fn member_count(&self, pool_id: &str) -> Option<usize> {
        self.table
            .lock()
            .pools
            .get(pool_id)
            .map(|pool| pool.members.len())
    }

    /// Proxy replicas attached to `pool_id`; `None` when the pool is not in the view.
    #[cfg(test)]
    pub(crate) fn proxy_count(&self, pool_id: &str) -> Option<usize> {
        self.table
            .lock()
            .pools
            .get(pool_id)
            .map(|pool| pool.proxies.len())
    }

    /// When the running lease of `pool_id` ends; `None` when the pool is held or is not in the
    /// view.
    #[cfg(test)]
    pub(crate) fn lease_expires_at(&self, pool_id: &str) -> Option<Instant> {
        self.table
            .lock()
            .pools
            .get(pool_id)
            .and_then(|pool| pool.lease.map(|(_, expires_at)| expires_at))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const LEASE: Duration = Duration::from_secs(30);

    fn admission<'a>(
        pool_id: &'a str,
        replica_id: &'a str,
        incarnation: u64,
    ) -> MemberAdmission<'a> {
        MemberAdmission {
            pool_id,
            replica_id,
            incarnation,
            routing_key: None,
            declaration_generation: None,
        }
    }

    /// A withdrawal at `generation`, at Unix time 0 (so no incarnation started before it).
    fn fence(generation: Option<u64>) -> WithdrawFence {
        WithdrawFence {
            generation,
            withdrawn_at_unix_ms: 0,
            hold: Duration::from_secs(600),
        }
    }

    fn announcing<'a>(
        replica_id: &'a str,
        incarnation: u64,
        generation: Option<u64>,
    ) -> MemberAdmission<'a> {
        MemberAdmission {
            declaration_generation: generation,
            ..admission("p", replica_id, incarnation)
        }
    }

    // D-PRL-02 (SRD PRL-02, DSC-07): a withdrawal at generation N refuses announcements at N or
    // lower (and without a generation), from any replica and on the registration path; a higher
    // generation rejoins, and the tombstone stays as a floor.
    #[test]
    fn tombstone_fences_the_withdrawn_generation() {
        let view = PoolView::default();
        view.admit(announcing("a", 1, Some(5)), |_| false).unwrap();
        view.admit(announcing("b", 1, Some(5)), |_| false).unwrap();
        let withdrawn = view.withdraw("p", LEASE, fence(Some(5)));
        assert_eq!(withdrawn.members.len(), 2);
        assert_eq!(withdrawn.generation, Some(5));
        assert!(view.is_tombstoned("p"));
        for generation in [Some(5), Some(4), None] {
            let refusal = view
                .admit(announcing("b", 2, generation), |_| false)
                .err()
                .expect("fenced");
            assert_eq!(
                refusal,
                AdmitRefusal::WithdrawnAtGeneration { generation: 5 }
            );
            assert_eq!(refusal.to_string(), "pool withdrawn at generation 5");
            assert!(refusal.to_string().starts_with(WITHDRAWN_REFUSAL_PREFIX));
        }
        assert!(!view.contains("p"), "the pool stays gone");
        assert_eq!(
            view.begin_unless_blocked("p", || ()),
            Err(RegistrationBlock::Withdrawn(Some(5)))
        );
        view.admit(announcing("a", 2, Some(6)), |_| false)
            .expect("a recreated declaration rejoins");
        assert!(view.is_tombstoned("p"), "the tombstone stays as a floor");
        view.admit(announcing("b", 3, Some(6)), |_| false).unwrap();
    }

    // D-PRL-02 (SRD PRL-02, DSC-07): review design note 1, the generation floor. After a
    // higher generation rejoined, a sibling still at the withdrawn generation (or without one)
    // stays refused for the rest of the hold.
    #[test]
    fn the_withdrawn_generation_stays_fenced_after_a_higher_one_rejoins() {
        let view = PoolView::default();
        view.admit(announcing("a", 1, Some(5)), |_| false).unwrap();
        view.withdraw("p", LEASE, fence(Some(5)));
        view.admit(announcing("a", 2, Some(6)), |_| false)
            .expect("the recreated declaration rejoins");
        assert!(view.contains("p"));
        for generation in [Some(5), Some(4), None] {
            let refusal = view
                .admit(announcing("b", 1, generation), |_| false)
                .err()
                .expect("a sibling at the withdrawn declaration stays out");
            assert_eq!(
                refusal,
                AdmitRefusal::WithdrawnAtGeneration { generation: 5 }
            );
            assert!(refusal.to_string().starts_with(WITHDRAWN_REFUSAL_PREFIX));
        }
        assert_eq!(view.member_count("p"), Some(1), "only the recreated member");
    }

    // D-PRL-02 (SRD PRL-02, DSC-07): review finding 2. The fence only decides: an admission
    // above the tombstone's generation that a later check refuses (here a stale incarnation, a
    // zombie process announcing the recreated declaration) leaves the tombstone in place, so a
    // sibling at the withdrawn generation stays refused.
    #[test]
    fn a_refused_admission_leaves_the_tombstone_in_place() {
        let view = PoolView::default();
        view.admit(announcing("a", 20, Some(5)), |_| false).unwrap();
        view.withdraw("p", LEASE, fence(Some(5)));
        assert_eq!(
            view.admit(announcing("a", 10, Some(6)), |_| false).err(),
            Some(AdmitRefusal::StaleIncarnation { highest: 20 })
        );
        assert!(view.is_tombstoned("p"));
        assert_eq!(
            view.admit(announcing("b", 1, Some(5)), |_| false).err(),
            Some(AdmitRefusal::WithdrawnAtGeneration { generation: 5 })
        );
        assert!(!view.contains("p"));
    }

    // D-SG-08 (SRD DSC-07, PRL-02), D-PRL-02 (SRD PRL-02, DSC-07): review finding 1. A stale
    // withdrawal (generation N) ends only the members announcing N or lower, or none; a member
    // that already announces N+1 stays, and so does the pool. When no member remains, the pool
    // leaves the view.
    #[test]
    fn a_withdrawal_ends_only_the_members_it_covers() {
        let view = PoolView::default();
        let a = view.admit(announcing("a", 1, Some(7)), |_| false).unwrap();
        view.admit(announcing("b", 1, Some(7)), |_| false).unwrap();
        view.admit(announcing("c", 1, None), |_| false).unwrap();
        // A reads the recreated declaration first and re-announces on its live stream.
        view.announce(
            &a.member,
            MemberAnnouncement {
                declaration_generation: Some(8),
                ..MemberAnnouncement::default()
            },
        )
        .expect("current member");

        let withdrawn = view.withdraw("p", LEASE, fence(Some(7)));
        let mut ended: Vec<&str> = withdrawn
            .members
            .iter()
            .map(|member| member.replica_id.as_str())
            .collect();
        ended.sort_unstable();
        assert_eq!(ended, ["b", "c"]);
        assert_eq!(withdrawn.remaining, 1);
        assert_eq!(withdrawn.generation, Some(7));
        assert!(view.contains("p"), "the pool stays with its newer member");
        assert_eq!(view.member_count("p"), Some(1));
        assert!(view.is_tombstoned("p"), "the tombstone is still recorded");
        assert_eq!(
            view.admit(announcing("b", 2, Some(7)), |_| false).err(),
            Some(AdmitRefusal::WithdrawnAtGeneration { generation: 7 })
        );

        // A withdrawal of the newer declaration ends the last member and the pool.
        let withdrawn = view.withdraw("p", LEASE, fence(Some(8)));
        assert_eq!(withdrawn.members.len(), 1);
        assert_eq!(withdrawn.remaining, 0);
        assert!(!view.contains("p"));
    }

    // D-SG-08 (SRD DSC-07), D-PRL-02 (SRD PRL-02, DSC-07): a withdrawal without a generation is
    // older than any declaration with one, so it ends only the members announcing none.
    #[test]
    fn a_withdrawal_without_a_generation_keeps_members_with_one() {
        let view = PoolView::default();
        view.admit(announcing("a", 1, Some(1)), |_| false).unwrap();
        view.admit(announcing("b", 1, None), |_| false).unwrap();
        let withdrawn = view.withdraw("p", LEASE, fence(None));
        assert_eq!(withdrawn.members.len(), 1);
        assert_eq!(withdrawn.members[0].replica_id, "b");
        assert_eq!(view.member_count("p"), Some(1));
    }

    // D-PRL-02 (SRD PRL-02, DSC-07): review finding 3. A withdrawal of a pool with no member
    // (here leased) records the tombstone and removes the pool.
    #[test]
    fn a_withdrawal_removes_a_leased_pool() {
        let view = PoolView::default();
        let a = view.admit(announcing("a", 1, Some(3)), |_| false).unwrap();
        assert!(view.release(&a.member, LEASE).lease.is_some());
        let withdrawn = view.withdraw("p", LEASE, fence(Some(3)));
        assert!(withdrawn.members.is_empty());
        assert!(!view.contains("p"), "the leased pool leaves the view");
        assert!(view.is_tombstoned("p"));
        assert_eq!(
            view.admit(announcing("a", 1, Some(3)), |_| false).err(),
            Some(AdmitRefusal::WithdrawnAtGeneration { generation: 3 })
        );
    }

    // D-PRL-02 (SRD PRL-02): review finding 4. A pool has at most one tombstone expiry task: a
    // newer withdrawal aborts the replaced tombstone's task, and a task armed for a tombstone
    // that is no longer held is aborted at once.
    #[tokio::test]
    async fn a_replaced_tombstone_aborts_its_expiry_task() {
        async fn aborted(task: tokio::task::JoinHandle<()>) -> bool {
            tokio::time::timeout(Duration::from_secs(1), task)
                .await
                .is_ok_and(|ended| ended.is_err_and(|error| error.is_cancelled()))
        }
        let view = PoolView::default();
        let first = view.withdraw("p", LEASE, fence(Some(5)));
        let first_task = tokio::spawn(std::future::pending::<()>());
        assert!(view.arm_tombstone_expiry("p", first.tombstone, first_task.abort_handle()));
        let second = view.withdraw("p", LEASE, fence(Some(6)));
        assert!(aborted(first_task).await, "the replaced tombstone's task");

        let late = tokio::spawn(std::future::pending::<()>());
        assert!(!view.arm_tombstone_expiry("p", first.tombstone, late.abort_handle()));
        assert!(aborted(late).await, "a task armed for a replaced tombstone");

        let second_task = tokio::spawn(std::future::pending::<()>());
        assert!(view.arm_tombstone_expiry("p", second.tombstone, second_task.abort_handle()));
        assert!(view.expire_tombstone("p", second.tombstone));
        assert!(
            !second_task.is_finished(),
            "expiry does not abort the running task"
        );
        second_task.abort();
    }

    // D-PRL-02 (SRD PRL-02, DSC-07): without generations the tombstone refuses replicas whose
    // process started before the withdrawal and admits newer ones, keeping the fence for the
    // older ones; a declaration with a generation is admitted, and the fence stays for the
    // older generation-less processes.
    #[test]
    fn without_generations_the_tombstone_fences_older_processes() {
        let view = PoolView::default();
        let withdrawn_at: u64 = 1_764_720_000_000;
        let started = |unix_ms: u64| (unix_ms << 16) | 7;
        view.admit(
            announcing("a", started(withdrawn_at - 60_000), None),
            |_| false,
        )
        .unwrap();
        view.withdraw(
            "p",
            LEASE,
            WithdrawFence {
                generation: None,
                withdrawn_at_unix_ms: withdrawn_at,
                hold: Duration::from_secs(600),
            },
        );
        let older = view
            .admit(announcing("b", started(withdrawn_at - 1), None), |_| false)
            .err()
            .expect("started before the withdrawal");
        assert_eq!(older, AdmitRefusal::WithdrawnAfterStart);
        assert_eq!(
            older.to_string(),
            "pool withdrawn without a generation after this replica started"
        );
        view.admit(announcing("c", started(withdrawn_at + 1), None), |_| false)
            .expect("a process started after the withdrawal");
        assert!(
            view.is_tombstoned("p"),
            "the fence stays for older processes"
        );
        assert_eq!(
            view.admit(announcing("d", started(withdrawn_at - 5), None), |_| false)
                .err(),
            Some(AdmitRefusal::WithdrawnAfterStart)
        );
        view.admit(announcing("d", started(withdrawn_at - 5), Some(1)), |_| {
            false
        })
        .expect("a declaration with a generation is newer than one without");
        assert!(view.is_tombstoned("p"));
        assert_eq!(
            view.admit(announcing("e", started(withdrawn_at - 5), None), |_| false)
                .err(),
            Some(AdmitRefusal::WithdrawnAfterStart)
        );
    }

    // D-PRL-02 (SRD PRL-02): one tombstone per pool, the highest generation kept; held for a
    // bounded time.
    #[test]
    fn tombstones_are_bounded_per_pool_and_in_time() {
        let view = PoolView::default();
        let first = view.withdraw("p", LEASE, fence(Some(5)));
        let second = view.withdraw("p", LEASE, fence(Some(3)));
        assert_eq!(second.generation, Some(5), "the higher generation is kept");
        assert_eq!(view.table.lock().tombstones.len(), 1);
        assert!(!view.expire_tombstone("p", first.tombstone), "replaced");
        assert!(view.expire_tombstone("p", second.tombstone));
        assert!(!view.is_tombstoned("p"));

        view.withdraw(
            "p",
            LEASE,
            WithdrawFence {
                hold: Duration::ZERO,
                ..fence(Some(5))
            },
        );
        view.admit(announcing("a", 1, Some(5)), |_| false)
            .expect("an expired tombstone fences nothing");
    }

    // D-SG-08 (SRD DSC-07, PRL-02): a higher incarnation supersedes, a lower one is refused.
    #[test]
    fn incarnations_are_ordered_per_replica() {
        let view = PoolView::default();
        let first = view.admit(admission("p", "r", 10), |_| false).unwrap();
        assert!(first.joined);
        assert!(first.superseded.is_none());
        let restarted = view.admit(admission("p", "r", 20), |_| false).unwrap();
        assert!(!restarted.joined);
        assert_eq!(
            restarted
                .superseded
                .as_ref()
                .map(|member| member.incarnation),
            Some(10)
        );
        assert_eq!(
            view.admit(admission("p", "r", 15), |_| false).err(),
            Some(AdmitRefusal::StaleIncarnation { highest: 20 })
        );
        assert_eq!(
            view.check_incarnation("p", ReplicaRole::Relay, "r", 15),
            Err(AdmitRefusal::StaleIncarnation { highest: 20 })
        );
        assert_eq!(view.member_count("p"), Some(1));
        // A superseded member's release changes nothing.
        assert_eq!(
            view.release(&first.member, LEASE),
            Released {
                lease: None,
                members: 1
            }
        );
    }

    // D-SG-08 (SRD DSC-07): a lower incarnation stays refused for one lease after the pool left
    // the view, by withdraw or by lease expiry.
    #[test]
    fn incarnation_memory_outlives_the_pool_for_a_lease() {
        let view = PoolView::default();
        view.admit(admission("p", "r", 20), |_| false).unwrap();
        view.withdraw("p", LEASE, fence(None));
        assert!(!view.contains("p"));
        assert_eq!(
            view.check_incarnation("p", ReplicaRole::Relay, "r", 10),
            Err(AdmitRefusal::StaleIncarnation { highest: 20 })
        );
        assert_eq!(
            view.admit(admission("p", "r", 10), |_| false).err(),
            Some(AdmitRefusal::StaleIncarnation { highest: 20 })
        );
        let back = view.admit(admission("p", "r", 30), |_| false).unwrap();
        assert!(back.joined);
        let ticket = view.release(&back.member, LEASE).lease.unwrap();
        assert!(view.expire_lease("p", ticket, Duration::ZERO));
        assert_eq!(
            view.check_incarnation("p", ReplicaRole::Relay, "r", 10),
            Ok(()),
            "the memory ends with its own lease"
        );
    }

    // D-SG-08 (SRD DSC-06, DSC-07): the lease starts with the last member and a reconnect
    // cancels it.
    #[test]
    fn lease_starts_with_last_member_and_reconnect_cancels_it() {
        let view = PoolView::default();
        let a = view.admit(admission("p", "a", 1), |_| false).unwrap();
        let b = view.admit(admission("p", "b", 1), |_| false).unwrap();
        assert_eq!(view.release(&a.member, LEASE).lease, None);
        let ticket = view
            .release(&b.member, LEASE)
            .lease
            .expect("last member starts the lease");
        assert!(view.contains("p"));
        assert!(view.lease_expires_at("p").is_some());
        let back = view.admit(admission("p", "a", 2), |_| false).unwrap();
        assert!(
            !back.joined,
            "a reconnect within the lease resumes the pool"
        );
        assert!(
            !view.expire_lease("p", ticket, LEASE),
            "the reconnect cancelled the lease"
        );
        let ticket = view.release(&back.member, LEASE).lease.unwrap();
        assert!(view.expire_lease("p", ticket, LEASE));
        assert!(!view.contains("p"));
    }

    // D-SG-30 (SRD PSA-13): a pool on the registration path is not admitted, and a member pool
    // blocks the registration path.
    #[test]
    fn membership_paths_are_exclusive() {
        let view = PoolView::default();
        assert_eq!(
            view.admit(admission("p", "r", 1), |_| true).err(),
            Some(AdmitRefusal::RegistrationPath)
        );
        assert!(!view.contains("p"), "a refused admission leaves no entry");
        view.admit(admission("p", "r", 1), |_| false).unwrap();
        assert_eq!(
            view.begin_unless_blocked("p", || ()),
            Err(RegistrationBlock::InView)
        );
        assert_eq!(view.begin_unless_blocked("q", || 7), Ok(7));
    }

    // D-SG-08 (SRD DSC-07): a member with another routing key is refused while the pool has
    // members.
    #[test]
    fn routing_key_conflicts_are_refused() {
        let view = PoolView::default();
        view.admit(admission("p", "a", 1), |_| false).unwrap();
        let other_key = MemberAdmission {
            routing_key: Some("tenant-b"),
            ..admission("p", "b", 1)
        };
        assert_eq!(
            view.admit(other_key, |_| false).err(),
            Some(AdmitRefusal::RoutingKeyConflict)
        );
    }

    fn models(names: &[&str]) -> BTreeSet<String> {
        names.iter().map(|name| (*name).to_owned()).collect()
    }

    /// A view with drains on, its drain set holding `entries` (managed) and nothing else.
    fn view_with_drains(
        metrics: Option<Arc<StargateMetrics>>,
        entries: &[(&str, String)],
    ) -> (PoolView, Drains) {
        let drains = crate::drains::tests::enabled(Duration::from_secs(300), metrics.clone());
        drains.apply_read(
            crate::drains::DrainSourceKind::Managed,
            Some(&crate::drains::tests::configmap(entries)),
        );
        let mut view = PoolView::new(metrics);
        view.set_drains(drains.clone());
        (view, drains)
    }

    fn announce_models(view: &PoolView, member: &PoolMember, cluster: &str, served: &[&str]) {
        view.announce(
            member,
            MemberAnnouncement {
                models: models(served),
                cluster_id: cluster.to_owned(),
                region: "us-west-2".to_owned(),
                ..MemberAnnouncement::default()
            },
        )
        .expect("current member");
    }

    fn entry(select: &str, deadline: Option<u64>) -> String {
        crate::drains::tests::entry_yaml(select, deadline, None)
    }

    // D-SG-23 (SRD MDL-07, UC-3): the pool drains from its attributes as its members announce
    // them; a model one member serves drains the whole pool; the earliest deadline and every
    // matching entry's name; the drain stays while the pool has no member.
    #[test]
    fn a_pool_drains_from_its_announced_attributes() {
        let now = crate::drains::unix_now_ms();
        let (view, drains) = view_with_drains(
            None,
            &[
                ("late", entry("{clusters: [c1]}", Some(now + 600_000))),
                ("early", entry("{models: [n]}", Some(now + 30_000))),
            ],
        );
        let a = view.admit(admission("p", "a", 1), |_| false).unwrap();
        assert_eq!(*a.drain.borrow(), None, "nothing announced yet");
        announce_models(&view, &a.member, "c1", &["m"]);
        let drain = a
            .drain
            .borrow()
            .clone()
            .expect("the cluster entry selects it");
        assert_eq!(drain.deadline_unix_ms, now + 600_000);
        assert_eq!(drain.names, ["late"]);

        let b = view.admit(admission("p", "b", 1), |_| false).unwrap();
        announce_models(&view, &b.member, "c1", &["n"]);
        let drain = a.drain.borrow().clone().unwrap();
        assert_eq!(
            drain.deadline_unix_ms,
            now + 30_000,
            "the earliest deadline"
        );
        assert_eq!(drain.names, ["early", "late"]);
        let left = drain.deadline.saturating_duration_since(Instant::now());
        assert!(
            left > Duration::from_secs(29) && left <= Duration::from_secs(30),
            "{left:?}"
        );

        // Both members leave: the pool keeps its attributes, and so its drain.
        view.release(&a.member, LEASE);
        let released = view.release(&b.member, LEASE);
        assert!(released.lease.is_some());
        assert_eq!(view.member_count("p"), Some(0));
        assert!(
            b.drain.borrow().is_some(),
            "a memberless pool keeps its drain"
        );

        // The entries go away: the drain ends, also without a member.
        drains.apply_read(crate::drains::DrainSourceKind::Managed, None);
        view.reevaluate_drains();
        assert_eq!(*b.drain.borrow(), None);
    }

    // D-SG-23 (SRD MDL-07): a pool that left the view and comes back is drained at its
    // admission, before its hello, from its remembered attributes; a withdrawn pool is not
    // remembered.
    #[test]
    fn a_returning_pool_is_drained_before_its_hello() {
        let now = crate::drains::unix_now_ms();
        let (view, _drains) = view_with_drains(
            None,
            &[("c1", entry("{clusters: [c1]}", Some(now + 60_000)))],
        );
        let a = view.admit(admission("p", "a", 1), |_| false).unwrap();
        announce_models(&view, &a.member, "c1", &["m"]);
        let ticket = view.release(&a.member, LEASE).lease.unwrap();
        assert!(view.expire_lease("p", ticket, Duration::ZERO));
        let reports = view.pool_reports();
        assert_eq!(reports.len(), 1);
        assert!(!reports[0].in_view);
        assert!(reports[0].drain.is_some(), "remembered and still selected");

        let back = view.admit(admission("p", "a", 2), |_| false).unwrap();
        assert!(back.joined);
        assert!(
            back.drain.borrow().is_some(),
            "drained before its first hello"
        );

        view.withdraw("p", LEASE, fence(None));
        assert!(
            view.pool_reports().is_empty(),
            "a withdrawn pool is forgotten"
        );
    }

    // D-SG-23 (SRD MDL-07): drain-set applications are ordered. A set older than one already
    // applied (an evaluator that read it before a hello applied a newer one) is not applied, so
    // a pool's drain never rolls back.
    #[test]
    fn an_older_drain_set_never_rolls_a_pool_back() {
        let now = crate::drains::unix_now_ms();
        let (view, drains) = view_with_drains(None, &[]);
        let a = view.admit(admission("p", "a", 1), |_| false).unwrap();
        announce_models(&view, &a.member, "c1", &["m"]);
        let older = drains.snapshot();
        drains.apply_read(
            crate::drains::DrainSourceKind::Managed,
            Some(&crate::drains::tests::configmap(&[(
                "c1",
                entry("{clusters: [c1]}", Some(now + 60_000)),
            )])),
        );
        assert!(drains.snapshot().version > older.version);
        // A hello applies the newer set first.
        announce_models(&view, &a.member, "c1", &["m"]);
        let drained = a.drain.borrow().clone();
        assert!(drained.is_some());
        view.reevaluate_drains_with(&older);
        assert_eq!(*a.drain.borrow(), drained, "the older set is not applied");
        view.reevaluate_drains();
        assert_eq!(*a.drain.borrow(), drained);
    }

    // D-SG-23 (SRD MDL-07, UC-3): reconnecting every member keeps a `models` drain and its
    // default deadline: no member, a member before its hello, and a pool that left the view and
    // came back all keep the pool's last known models and first-match times.
    #[test]
    fn reconnecting_every_member_keeps_the_drain_and_its_deadline() {
        let (view, _drains) = view_with_drains(None, &[("m1", entry("{models: [m1]}", None))]);
        let deadline = |admitted: &AdmittedMember| {
            admitted
                .drain
                .borrow()
                .as_ref()
                .map(|drain| drain.deadline_unix_ms)
        };
        let a = view.admit(admission("p", "a", 1), |_| false).unwrap();
        announce_models(&view, &a.member, "c1", &["m1", "m2"]);
        let first = deadline(&a).expect("the models entry selects the pool");
        std::thread::sleep(Duration::from_millis(5));

        assert!(view.release(&a.member, LEASE).lease.is_some());
        assert_eq!(deadline(&a), Some(first), "no member: the drain holds");
        let b = view.admit(admission("p", "b", 1), |_| false).unwrap();
        assert_eq!(deadline(&b), Some(first), "a member before its hello");
        announce_models(&view, &b.member, "c1", &["m1"]);
        assert_eq!(deadline(&b), Some(first), "its hello keeps the first match");

        let ticket = view.release(&b.member, LEASE).lease.unwrap();
        assert!(view.expire_lease("p", ticket, Duration::ZERO));
        std::thread::sleep(Duration::from_millis(5));
        let c = view.admit(admission("p", "c", 1), |_| false).unwrap();
        assert_eq!(deadline(&c), Some(first), "a pool that comes back");
        announce_models(&view, &c.member, "c1", &["m1"]);
        assert_eq!(deadline(&c), Some(first));
    }

    // D-SG-23 (SRD MDL-07): a reconnect of a member keeps the pool's drain, deadline instant
    // included.
    #[test]
    fn a_reconnect_does_not_flap_the_pool_drain() {
        let now = crate::drains::unix_now_ms();
        let (view, _drains) = view_with_drains(
            None,
            &[("d", entry("{clusters: [c1]}", Some(now + 60_000)))],
        );
        let a = view.admit(admission("p", "r1", 1), |_| false).unwrap();
        announce_models(&view, &a.member, "c1", &["m"]);
        let before = a.drain.borrow().clone();
        assert!(before.is_some());
        let again = view.admit(admission("p", "r1", 1), |_| false).unwrap();
        assert_eq!(*again.drain.borrow(), before, "same drain, same instant");
        announce_models(&view, &again.member, "c1", &["m"]);
        assert_eq!(
            *again.drain.borrow(),
            before,
            "the same drain is not republished"
        );
    }

    // D-SG-23 (SRD MDL-20, SLO-07): the drain gauges, kept incrementally; a model whose every
    // connected pool drains has no capacity; in-flight sums saturate.
    #[test]
    fn drain_gauges_and_reports() {
        let metrics = StargateMetrics::new().unwrap();
        let now = crate::drains::unix_now_ms();
        let (view, drains) = view_with_drains(Some(metrics.clone()), &[]);
        let gauge = |name: &str| {
            metrics
                .registry()
                .gather()
                .iter()
                .find(|family| family.name() == format!("stargate_{name}"))
                .map(|family| family.get_metric()[0].get_gauge().value())
        };
        let p = view.admit(admission("p", "a", 1), |_| false).unwrap();
        let p2 = view.admit(admission("p", "b", 1), |_| false).unwrap();
        let q = view.admit(admission("q", "a", 1), |_| false).unwrap();
        announce_models(&view, &p.member, "c1", &["m", "n"]);
        announce_models(&view, &p2.member, "c1", &["m"]);
        announce_models(&view, &q.member, "c2", &["m"]);
        // D-PRL-09 (SRD PRL-04): in-flight counts come from the attached proxy replicas.
        let pa = view.attach_test_proxy("p", "pa");
        let pb = view.attach_test_proxy("p", "pb");
        let qa = view.attach_test_proxy("q", "qa");
        assert_eq!(gauge("l2_pools_draining"), Some(0.0));

        drains.apply_read(
            crate::drains::DrainSourceKind::Managed,
            Some(&crate::drains::tests::configmap(&[(
                "c1",
                entry("{clusters: [c1]}", Some(now + 60_000)),
            )])),
        );
        view.reevaluate_drains();
        assert_eq!(gauge("l2_pools_draining"), Some(1.0));
        assert_eq!(gauge("l2_models_without_capacity"), Some(1.0));
        assert_eq!(view.models_without_capacity(), ["n"]);

        drains.apply_read(
            crate::drains::DrainSourceKind::Managed,
            Some(&crate::drains::tests::configmap(&[(
                "all",
                entry("{regions: [us-west-2]}", Some(now)),
            )])),
        );
        view.reevaluate_drains();
        assert_eq!(view.models_without_capacity(), ["m", "n"]);
        assert_eq!(gauge("l2_pools_draining"), Some(2.0));

        // Untrusted counts: the sum saturates instead of overflowing.
        pa.set_in_flight(Some(u64::MAX - 1));
        pb.set_in_flight(Some(u64::MAX - 1));
        let reports = view.pool_reports();
        assert_eq!(reports.len(), 2);
        assert_eq!(reports[0].pool_id, "p");
        assert_eq!((reports[0].members, reports[0].proxies), (2, 2));
        assert_eq!(reports[0].in_flight, Some(u64::MAX));
        assert_eq!(reports[1].in_flight, None, "q never reported");

        // q's only proxy and member leave: it still drains (memberless) but no longer serves m.
        assert!(view.release_proxy(&qa, LEASE).lease.is_none());
        view.release(&q.member, LEASE);
        assert_eq!(view.models_without_capacity(), ["m", "n"], "p still drains");
        assert_eq!(gauge("l2_pools_draining"), Some(2.0));
        let reports = view.pool_reports();
        assert_eq!((reports[1].members, reports[1].proxies), (0, 0));
        assert_eq!(reports[1].in_flight, Some(0), "no proxy, nothing in flight");
    }

    // D-PRL-09 (SRD PRL-01, PRL-04), D-SG-08 (SRD DSC-06, DSC-07): the lease is held by the relay
    // members and the attached proxies' tunnels. A relay outage alone keeps the pool, which still
    // serves its last announced models; the lease starts only when the last tunnel goes too.
    #[test]
    fn proxy_tunnels_hold_the_lease_through_a_relay_outage() {
        let (view, _drains) = view_with_drains(None, &[]);
        assert_eq!(
            view.attach_proxy(ProxyAdmission {
                pool_id: "p",
                replica_id: "px",
                incarnation: 1,
                routing_key: None,
                accepted: view.next_tunnel_sequence(),
            })
            .err(),
            Some(AdmitRefusal::NotAnnounced),
            "a pool is routable only after its relay's announcement"
        );
        let relay = view.admit(admission("p", "relay-a", 1), |_| false).unwrap();
        announce_models(&view, &relay.member, "c1", &["m"]);
        let proxy = view.attach_test_proxy("p", "px");
        assert!(
            view.release(&relay.member, LEASE).lease.is_none(),
            "the tunnel holds it"
        );
        assert!(view.contains("p"));
        assert_eq!(view.lease_expires_at("p"), None);
        assert!(view.models_without_capacity().is_empty());
        assert_eq!(
            view.table.lock().pools["p"].serving_models(),
            BTreeSet::from(["m".to_owned()]),
            "the last announced models"
        );
        let routing = view
            .proxy_routing(&proxy, Instant::now())
            .expect("attached");
        assert_eq!(routing.models, BTreeSet::from(["m".to_owned()]));
        assert!(
            !routing.backend.is_reported(),
            "no relay report: unknown load"
        );

        // A newer process of the replica supersedes the tunnel; an older one is refused.
        let newer = view
            .attach_proxy(ProxyAdmission {
                pool_id: "p",
                replica_id: "px",
                incarnation: 2,
                routing_key: None,
                accepted: view.next_tunnel_sequence(),
            })
            .unwrap();
        assert!(
            newer
                .superseded
                .is_some_and(|old| Arc::ptr_eq(&old, &proxy))
        );
        assert!(view.proxy_routing(&proxy, Instant::now()).is_none());
        assert!(matches!(
            view.attach_proxy(ProxyAdmission {
                pool_id: "p",
                replica_id: "px",
                incarnation: 1,
                routing_key: None,
                accepted: view.next_tunnel_sequence(),
            }),
            Err(AdmitRefusal::StaleIncarnation { highest: 2 })
        ));
        assert!(
            view.release_proxy(&proxy, LEASE).lease.is_none(),
            "not current"
        );
        let ticket = view
            .release_proxy(&newer.proxy, LEASE)
            .lease
            .expect("the last holder");
        assert!(view.expire_lease("p", ticket, LEASE));
        assert!(!view.contains("p"));
    }

    // D-SG-08 (SRD DSC-07), D-PRL-09 (SRD PSA-10): relay and proxy replicas keep separate
    // incarnation memory, in the view and after the pool left it: a proxy tunnel that sends its
    // relay's replica ID with a huge incarnation does not lock the relay out, nor the reverse.
    #[test]
    fn relays_and_proxies_keep_separate_incarnation_memory() {
        let (view, _drains) = view_with_drains(None, &[]);
        let relay = view
            .admit(admission("p", "relay-a", 10), |_| false)
            .unwrap();
        announce_models(&view, &relay.member, "c1", &["m"]);
        let squatter = view
            .attach_proxy(ProxyAdmission {
                pool_id: "p",
                replica_id: "relay-a",
                incarnation: u64::MAX,
                routing_key: None,
                accepted: view.next_tunnel_sequence(),
            })
            .expect("a proxy replica of that ID");
        assert_eq!(
            view.check_incarnation("p", ReplicaRole::Relay, "relay-a", 11),
            Ok(())
        );
        let restarted = view
            .admit(admission("p", "relay-a", 11), |_| false)
            .expect("the relay's next process is not locked out");
        assert!(
            restarted
                .superseded
                .is_some_and(|member| Arc::ptr_eq(&member, &relay.member))
        );
        assert_eq!(
            view.check_incarnation("p", ReplicaRole::Relay, "relay-a", 10),
            Err(AdmitRefusal::StaleIncarnation { highest: 11 }),
            "the relay's own memory still holds"
        );
        assert_eq!(
            view.check_incarnation("p", ReplicaRole::Proxy, "relay-a", 11),
            Err(AdmitRefusal::StaleIncarnation { highest: u64::MAX })
        );
        // A relay's incarnation does not refuse a proxy replica of the same ID either.
        assert_eq!(
            view.check_incarnation("p", ReplicaRole::Proxy, "relay-b", 1),
            Ok(())
        );
        view.admit(admission("p", "relay-b", 50), |_| false)
            .unwrap();
        assert_eq!(
            view.check_incarnation("p", ReplicaRole::Proxy, "relay-b", 1),
            Ok(())
        );
        // After the pool left the view, for a lease.
        view.withdraw("p", LEASE, fence(None));
        assert!(!view.contains("p"));
        assert_eq!(
            view.check_incarnation("p", ReplicaRole::Relay, "relay-a", 12),
            Ok(())
        );
        assert_eq!(
            view.check_incarnation("p", ReplicaRole::Relay, "relay-a", 10),
            Err(AdmitRefusal::StaleIncarnation { highest: 11 })
        );
        assert_eq!(
            view.check_incarnation("p", ReplicaRole::Proxy, "relay-a", 12),
            Err(AdmitRefusal::StaleIncarnation { highest: u64::MAX })
        );
        drop(squatter);
    }

    // D-SG-08 (SRD DSC-07): two serving tunnels of the same replica and incarnation (a proxy
    // reconnect before the old connection is seen to die) both wait for the announcement; the
    // later handshake wins whichever attaches first.
    #[test]
    fn the_later_of_two_tunnels_of_one_process_wins() {
        let (view, _drains) = view_with_drains(None, &[]);
        let relay = view.admit(admission("p", "relay-a", 1), |_| false).unwrap();
        announce_models(&view, &relay.member, "c1", &["m"]);
        let tunnel = |accepted: u64| ProxyAdmission {
            pool_id: "p",
            replica_id: "px",
            incarnation: 7,
            routing_key: None,
            accepted,
        };
        let older = view.next_tunnel_sequence();
        let newer = view.next_tunnel_sequence();

        // The live (newer) tunnel attaches first: the older one is refused.
        let live = view.attach_proxy(tunnel(newer)).unwrap();
        assert!(live.superseded.is_none());
        assert_eq!(
            view.attach_proxy(tunnel(older)).err(),
            Some(AdmitRefusal::NewerTunnel)
        );
        assert!(
            view.proxy_routing(&live.proxy, Instant::now()).is_some(),
            "the live tunnel stays attached"
        );
        assert!(view.release_proxy(&live.proxy, LEASE).lease.is_none());

        // The older one attaches first: the newer one supersedes it.
        let stale = view.attach_proxy(tunnel(older)).unwrap();
        let live = view.attach_proxy(tunnel(newer)).unwrap();
        assert!(
            live.superseded
                .is_some_and(|old| Arc::ptr_eq(&old, &stale.proxy))
        );
        assert!(view.proxy_routing(&stale.proxy, Instant::now()).is_none());
        assert!(view.proxy_routing(&live.proxy, Instant::now()).is_some());

        // A higher incarnation supersedes whatever its handshake order.
        let restarted = view
            .attach_proxy(ProxyAdmission {
                incarnation: 8,
                ..tunnel(older)
            })
            .unwrap();
        assert!(
            restarted
                .superseded
                .is_some_and(|old| Arc::ptr_eq(&old, &live.proxy))
        );
    }

    // D-SEC-03 (SRD PSA-02, PSA-06): a rotation records the older tunnel as the replica's draining
    // one until its session releases it; a third tunnel stops the oldest drain; a previous tunnel
    // that is already ending is not a rotation, so no end path leaves an entry behind.
    #[tokio::test]
    async fn rotation_drains_are_recorded_bounded_and_always_released() {
        let (view, _drains) = view_with_drains(None, &[]);
        let relay = view.admit(admission("p", "relay-a", 1), |_| false).unwrap();
        announce_models(&view, &relay.member, "c1", &["m"]);
        let tunnel = |accepted: u64| ProxyAdmission {
            pool_id: "p",
            replica_id: "px",
            incarnation: 7,
            routing_key: None,
            accepted,
        };
        let first = view
            .attach_proxy(tunnel(view.next_tunnel_sequence()))
            .unwrap();
        assert!(!first.rotated);
        let second = view
            .attach_proxy(tunnel(view.next_tunnel_sequence()))
            .unwrap();
        assert!(second.rotated);
        assert_eq!(view.draining_count("p"), 1);
        let third = view
            .attach_proxy(tunnel(view.next_tunnel_sequence()))
            .unwrap();
        assert!(third.rotated);
        assert!(
            first.proxy.draining_stopped().is_cancelled(),
            "a third tunnel stops the oldest drain"
        );
        assert!(!second.proxy.draining_stopped().is_cancelled());
        assert_eq!(
            view.draining_count("p"),
            1,
            "at most one draining per replica"
        );
        // A stale release (the stopped oldest) leaves the current drain alone.
        view.release_draining(&first.proxy);
        assert_eq!(view.draining_count("p"), 1);
        view.release_draining(&second.proxy);
        assert_eq!(view.draining_count("p"), 0);

        // The attached tunnel is already ending (its session is closing it) when a newer one of
        // the same incarnation attaches: no drain is recorded.
        let _ = third.proxy.take(MemberEnd::Left).await;
        let fourth = view
            .attach_proxy(tunnel(view.next_tunnel_sequence()))
            .unwrap();
        assert!(!fourth.rotated);
        assert!(
            fourth
                .superseded
                .is_some_and(|previous| Arc::ptr_eq(&previous, &third.proxy))
        );
        assert_eq!(view.draining_count("p"), 0);

        // A drain recorded just before the older tunnel started ending is released by its
        // session's release, whatever ended it.
        let fifth = view
            .attach_proxy(tunnel(view.next_tunnel_sequence()))
            .unwrap();
        assert!(fifth.rotated);
        assert_eq!(view.draining_count("p"), 1);
        let _ = fourth.proxy.take(MemberEnd::Left).await;
        view.release_proxy(&fourth.proxy, LEASE);
        view.release_draining(&fourth.proxy);
        assert_eq!(view.draining_count("p"), 0);

        // A newer process stops a drain of the older one.
        let sixth = view
            .attach_proxy(tunnel(view.next_tunnel_sequence()))
            .unwrap();
        assert_eq!(view.draining_count("p"), 1);
        let restarted = view
            .attach_proxy(ProxyAdmission {
                incarnation: 8,
                ..tunnel(view.next_tunnel_sequence())
            })
            .unwrap();
        assert!(!restarted.rotated);
        assert!(fifth.proxy.draining_stopped().is_cancelled());
        assert_eq!(view.draining_count("p"), 0);
        drop(sixth);
    }

    // D-PRL-09 (SRD PRL-04), roster removal: across relay replicas the newest roster wins; a proxy
    // it listed once is dropped when a newer roster omits it, a never-listed one is not, and the
    // last roster stands when the relay leaves.
    #[test]
    fn the_newest_roster_decides_which_listed_proxies_are_routed() {
        let (view, _drains) = view_with_drains(None, &[]);
        let a = view.admit(admission("p", "relay-a", 1), |_| false).unwrap();
        let b = view.admit(admission("p", "relay-b", 1), |_| false).unwrap();
        announce_models(&view, &a.member, "c1", &["m"]);
        announce_models(&view, &b.member, "c1", &["m"]);
        let listed = view.attach_test_proxy("p", "p1");
        let fresh = view.attach_test_proxy("p", "p2");
        let roster = |ids: &[&str]| PoolState {
            revision: 1,
            roster: Some(ids.iter().map(|id| (*id).to_owned()).collect()),
            ..PoolState::default()
        };
        let freshness = Duration::from_secs(5);
        let dropped = |proxy: &PoolProxy| {
            view.proxy_routing(proxy, Instant::now())
                .unwrap()
                .backend
                .is_dropped()
        };
        view.apply_pool_state(&a.member, &roster(&["p1"]), Receipt::now(), freshness)
            .unwrap();
        assert!(!dropped(&listed) && !dropped(&fresh), "p2 was never listed");
        view.apply_pool_state(&b.member, &roster(&[]), Receipt::now(), freshness)
            .unwrap();
        assert!(dropped(&listed), "relay B's newer roster dropped p1");
        assert!(!dropped(&fresh));
        view.apply_pool_state(&a.member, &roster(&["p1", "p2"]), Receipt::now(), freshness)
            .unwrap();
        assert!(!dropped(&listed), "the newest roster lists it again");
        view.apply_pool_state(&a.member, &roster(&["p2"]), Receipt::now(), freshness)
            .unwrap();
        view.release(&a.member, LEASE);
        view.release(&b.member, LEASE);
        assert!(
            dropped(&listed),
            "the last roster stands through a relay outage"
        );
        assert!(!dropped(&fresh));
    }

    // D-PRL-09 (SRD PRL-01), D-PRL-02 (SRD PRL-02, DSC-07): a withdrawal that removes the pool
    // detaches its proxies; their tunnels attach again only when a relay announces the pool.
    #[test]
    fn a_withdrawal_detaches_the_pools_proxies() {
        let (view, _drains) = view_with_drains(None, &[]);
        let relay = view
            .admit(announcing("relay-a", 1, Some(3)), |_| false)
            .unwrap();
        announce_models(&view, &relay.member, "c1", &["m"]);
        let proxy = view.attach_test_proxy("p", "px");
        let withdrawn = view.withdraw("p", LEASE, fence(Some(3)));
        assert_eq!(withdrawn.proxies.len(), 1);
        assert!(Arc::ptr_eq(&withdrawn.proxies[0], &proxy));
        assert!(!view.contains("p"));
        assert!(view.proxy_routing(&proxy, Instant::now()).is_none());
        assert!(matches!(
            view.attach_proxy(ProxyAdmission {
                pool_id: "p",
                replica_id: "px",
                incarnation: 1,
                routing_key: None,
                accepted: view.next_tunnel_sequence(),
            }),
            Err(AdmitRefusal::NotAnnounced)
        ));
        let mut announcements = view.subscribe_announcements();
        announcements.borrow_and_update();
        let again = view
            .admit(announcing("relay-a", 2, Some(4)), |_| false)
            .unwrap();
        assert!(again.joined);
        assert!(
            announcements.has_changed().unwrap(),
            "waiting tunnels learn of it"
        );
        view.attach_test_proxy("p", "px");
    }

    // D-SG-23 (SRD MDL-07): with drains off, the view does no drain work at all.
    #[test]
    fn drains_off_does_no_drain_work() {
        let metrics = StargateMetrics::new().unwrap();
        let view = PoolView::new(Some(metrics.clone()));
        let a = view.admit(admission("p", "a", 1), |_| false).unwrap();
        announce_models(&view, &a.member, "c1", &["m"]);
        view.reevaluate_drains();
        assert_eq!(*a.drain.borrow(), None);
        assert!(view.table.lock().counts.without_capacity().is_empty());
        assert_eq!(view.table.lock().counts.draining_pools(), 0);
    }

    // D-SG-08 (SRD DSC-07): admissions of one replica are serialized.
    #[tokio::test]
    async fn admissions_of_one_replica_are_serialized() {
        let view = Arc::new(PoolView::default());
        let first = view.lock_admission("p", ReplicaRole::Relay, "r").await;
        let waiting = {
            let view = view.clone();
            tokio::spawn(async move {
                let _second = view.lock_admission("p", ReplicaRole::Relay, "r").await;
            })
        };
        let other = view.lock_admission("p", ReplicaRole::Relay, "other").await;
        // A proxy replica of the same ID is another replica (D-PRL-09: roles apart).
        let proxy = tokio::time::timeout(
            Duration::from_secs(1),
            view.lock_admission("p", ReplicaRole::Proxy, "r"),
        )
        .await
        .expect("relays and proxies do not share admission locks");
        tokio::time::sleep(Duration::from_millis(20)).await;
        assert!(!waiting.is_finished(), "the same replica waits");
        drop(proxy);
        drop(other);
        drop(first);
        waiting.await.unwrap();
        assert!(view.admissions.lock().is_empty(), "idle locks are dropped");
    }

    #[test]
    fn incarnation_memory_is_bounded() {
        let view = PoolView::default();
        let member = view.admit(admission("p", "live", 1), |_| false).unwrap();
        for index in 0..(MAX_REMEMBERED_INCARNATIONS + 10) {
            let replica = format!("gone-{index}");
            let admitted = view
                .admit(admission("p", &replica, index as u64 + 2), |_| false)
                .unwrap();
            view.release(&admitted.member, LEASE);
        }
        let table = view.table.lock();
        let pool = table.pools.get("p").unwrap();
        assert!(pool.incarnations.len() <= MAX_REMEMBERED_INCARNATIONS);
        assert!(
            pool.incarnations
                .contains_key(&(ReplicaRole::Relay, "live".to_owned())),
            "members keep their incarnation"
        );
        drop(table);
        drop(member);
    }
}
