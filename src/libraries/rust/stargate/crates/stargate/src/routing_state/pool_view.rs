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
//! Drains (D-SG-23): each member's session computes the member's drain from the replica's
//! effective drain set (`crate::drains`), never from the pool's own announcement, and records
//! it here with the member's models. The pool drains while any member's drain is set, with the
//! earliest deadline ([`PoolDrain`]); every member of a pool shares the pool's attributes, so
//! only a `models` selector can match some members and not others, and then the whole pool
//! drains, as the SDD asks. The pool view also keeps the drain gauges (`l2_pools_draining`,
//! `l2_models_without_capacity`) and each member's reported in-flight count for drain
//! completion.
//!
//! A pool is identified by the pool ID of its authenticated principal (D-SEC-05). It is a member
//! of this replica's view while at least one of its proxy replicas holds an accepted control
//! stream here; each such replica is one [`PoolMember`]. When the last member leaves, the pool
//! stays in the view for the lease and then expires; a `withdraw` from any replica of the pool
//! ends, at once, every member announcing the withdrawn declaration ([`PoolView::withdraw`]).
//!
//! This table holds membership only. Each member's routing state lives in an ordinary
//! registration (one backend per replica, `cluster_id` = pool ID), owned by the member's
//! control-stream session and guarded by [`PoolMember::slot`], so the existing cluster
//! aggregation sums the replicas' shares (D-SG-07, D-PRL-04).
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
//! replica the pool's proxies connect to, because every proxy replica sends it on every control
//! stream, member or not, and each Stargate replica fences itself. A restarted or newly scaled-out
//! Stargate replica holds none; what covers it is the relay-side rule that a `pool withdrawn`
//! refusal from any Stargate replica becomes a local withdraw, sent on every stream. The table
//! holds one tombstone per pool, with one expiry task ([`PoolView::arm_tombstone_expiry`]), so
//! both are bounded by the pools the issuer registry admits.
//!
//! Admissions of one replica are serialized ([`PoolView::lock_admission`]): a replica that
//! reconnects with the same incarnation (the same process) always replaces the older control
//! stream, in the order the hellos arrive, and never races it for the registration key.

use std::collections::{BTreeSet, HashMap};
use std::fmt;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use parking_lot::Mutex;
use tokio::sync::{OwnedMutexGuard, watch};
use tokio::task::AbortHandle;
use tokio_util::sync::CancellationToken;
use tracing::{info, warn};

use super::RunningRegistration;
use crate::drains::{MemberDrain, instant_at_unix_ms};
use crate::metrics::StargateMetrics;

/// Most incarnations remembered per pool for replicas that are not members. Pod UIDs (replica
/// IDs) change with every new pod, so without a bound the memory of a long-lived pool grows
/// with its restarts; the lowest incarnations (the oldest process starts) are forgotten first.
pub(crate) const MAX_REMEMBERED_INCARNATIONS: usize = 1024;

/// Why a member's registration ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum MemberEnd {
    /// A newer control stream of the same replica, with the same or a higher incarnation, took
    /// over (a restart, or a reconnect of the same process).
    Superseded,
    /// A replica of the pool sent `withdraw`.
    Withdrawn,
    /// The member's own session ended: stream or connection closed, credential refused, or
    /// Stargate shutting down.
    Left,
}

/// Routing state of one member, owned by its control-stream session.
pub(crate) enum MemberSlot {
    /// Admitted; the session is creating its registration.
    Pending,
    /// The member's registration: one backend per announced model.
    Active(RunningRegistration),
    /// Ended; see [`PoolMember::end_reason`].
    Ended,
}

/// One pool proxy replica holding an accepted control stream to this Stargate replica.
///
/// Its registration is in [`Self::slot`]. The owning session holds the slot's async lock while
/// it applies state, and anyone ending the member takes the registration out under the same
/// lock, so an update and an end never interleave (the registry panics on updates to an ended
/// registration).
pub(crate) struct PoolMember {
    /// Authenticated pool ID (D-SEC-05).
    pub(crate) pool_id: String,
    /// Replica ID from the handshake and `poolHello` (pod UID).
    pub(crate) replica_id: String,
    /// Incarnation from the handshake and `poolHello` (D-SG-08).
    pub(crate) incarnation: u64,
    session: u64,
    slot: tokio::sync::Mutex<MemberSlot>,
    ended: CancellationToken,
    end_reason: Mutex<Option<MemberEnd>>,
    /// The replica's reported running requests, summed over its models; [`UNKNOWN_IN_FLIGHT`]
    /// when not known (D-SG-23 completion).
    in_flight: AtomicU64,
}

/// [`PoolMember::in_flight`] when the replica has no current report for every model.
const UNKNOWN_IN_FLIGHT: u64 = u64::MAX;

impl PoolMember {
    fn new(admission: &MemberAdmission<'_>, session: u64) -> Self {
        Self {
            pool_id: admission.pool_id.to_owned(),
            replica_id: admission.replica_id.to_owned(),
            incarnation: admission.incarnation,
            session,
            slot: tokio::sync::Mutex::new(MemberSlot::Pending),
            ended: CancellationToken::new(),
            end_reason: Mutex::new(None),
            in_flight: AtomicU64::new(UNKNOWN_IN_FLIGHT),
        }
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

    /// Locks the member's routing state.
    pub(crate) async fn slot(&self) -> tokio::sync::MutexGuard<'_, MemberSlot> {
        self.slot.lock().await
    }

    /// Cancelled once the member ended, by its own session or by another one.
    pub(crate) fn ended(&self) -> &CancellationToken {
        &self.ended
    }

    /// The first reason the member ended for; `None` while it is a member.
    pub(crate) fn end_reason(&self) -> Option<MemberEnd> {
        *self.end_reason.lock()
    }

    /// Marks the member ended (the first reason wins) and takes its registration out, if it had
    /// one, for the caller to end.
    pub(super) async fn take(&self, reason: MemberEnd) -> Option<RunningRegistration> {
        let mut slot = self.slot.lock().await;
        self.end_reason.lock().get_or_insert(reason);
        self.ended.cancel();
        match std::mem::replace(&mut *slot, MemberSlot::Ended) {
            MemberSlot::Active(running) => Some(running),
            MemberSlot::Pending | MemberSlot::Ended => None,
        }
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

/// A pool's effective drain (D-SG-23), published to its members' sessions, which pass the
/// deadline to placement (`PoolDrainDeadline`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct PoolDrain {
    /// When continuing turns stop, on the monotonic clock: fixed when the drain is published.
    pub(crate) deadline: Instant,
    /// The same deadline as the drain entries state it, Unix milliseconds.
    pub(crate) deadline_unix_ms: u64,
    /// Names of the entries that select the pool, sorted.
    pub(crate) names: Vec<String>,
}

/// What a member announced in its latest accepted `poolHello`, with the drain its session
/// computed for it.
#[derive(Clone, Debug, Default)]
pub(crate) struct MemberAnnouncement {
    /// The member's drain from the effective drain set; `None`: not draining (D-SG-23).
    pub(crate) drain: Option<MemberDrain>,
    /// The announced models the namespace declares (D-SEC-07).
    pub(crate) models: BTreeSet<String>,
    /// Stargate replica IDs the member reports reaching (D-DSC-05).
    pub(crate) connected_stargates: BTreeSet<String>,
    /// Generation of the announced declaration (D-PRL-02); `None` when it has none.
    pub(crate) declaration_generation: Option<u64>,
}

/// One pool's drain as `/debug/state` reports it (D-SG-23, D-API-06).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct PoolDrainReport {
    pub(crate) pool_id: String,
    pub(crate) drain: Option<PoolDrain>,
    pub(crate) members: usize,
    /// The members' running requests, summed; `None` when a member's count is not known.
    pub(crate) in_flight: Option<u64>,
}

/// An accepted admission.
pub(crate) struct AdmittedMember {
    /// The new member; its slot is [`MemberSlot::Pending`].
    pub(crate) member: Arc<PoolMember>,
    /// The member this one replaced (same replica ID, same or lower incarnation). The caller
    /// ends it before creating the new registration, so the replica is never counted twice.
    pub(crate) superseded: Option<Arc<PoolMember>>,
    /// The pool's drain, updated whenever any member's drain changes it.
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
            Self::StaleIncarnation { .. } | Self::RegistrationPath | Self::RoutingKeyConflict => {
                None
            }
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
    /// This member's drain, as its session computed it from the effective drain set; `None`:
    /// not draining. A member that supersedes another of the same replica starts with that
    /// member's drain and models, so a reconnect does not flap the pool's drain.
    drain: Option<MemberDrain>,
    /// The member's announced and declared models.
    models: BTreeSet<String>,
    /// Stargate replica IDs this member reported (D-DSC-05).
    connected_stargates: BTreeSet<String>,
    /// Generation of the declaration this member announces, from its latest `poolHello`
    /// (D-PRL-02); `None` when it has none. A withdrawal ends the member only when it covers it.
    generation: Option<u64>,
}

struct PoolEntry {
    routing_key: Option<String>,
    members: HashMap<String, MemberRecord>,
    /// Highest incarnation seen per replica ID while the pool is in the view.
    incarnations: HashMap<String, u64>,
    lease: Option<(LeaseTicket, Instant)>,
    drain: watch::Sender<Option<PoolDrain>>,
}

impl PoolEntry {
    fn new(routing_key: Option<&str>, incarnations: HashMap<String, u64>) -> Self {
        Self {
            routing_key: routing_key.map(ToOwned::to_owned),
            members: HashMap::new(),
            incarnations,
            lease: None,
            drain: watch::Sender::new(None),
        }
    }

    // D-SG-23 (SRD MDL-07, UC-3): the pool drains while any member's drain is set, with the
    // earliest deadline and every matching entry's name. Only the members' drains from the
    // effective set enter; the deadline instant is fixed when the drain changes, so every
    // session of the pool publishes the same value to placement. Logged once per pool change.
    fn publish_drain(&mut self, pool_id: &str) {
        let mut deadline_unix_ms: Option<u64> = None;
        let mut names = BTreeSet::new();
        for drain in self
            .members
            .values()
            .filter_map(|record| record.drain.as_ref())
        {
            deadline_unix_ms = Some(deadline_unix_ms.map_or(drain.deadline_unix_ms, |current| {
                current.min(drain.deadline_unix_ms)
            }));
            names.extend(drain.names.iter());
        }
        let wanted = deadline_unix_ms.map(|deadline_unix_ms| {
            (
                deadline_unix_ms,
                names.into_iter().cloned().collect::<Vec<_>>(),
            )
        });
        self.drain.send_if_modified(|current| {
            let unchanged = match (current.as_ref(), wanted.as_ref()) {
                (None, None) => true,
                (Some(current), Some((deadline_unix_ms, names))) => {
                    current.deadline_unix_ms == *deadline_unix_ms && current.names == *names
                }
                _ => false,
            };
            if unchanged {
                return false;
            }
            *current = wanted.map(|(deadline_unix_ms, names)| PoolDrain {
                deadline: instant_at_unix_ms(deadline_unix_ms),
                deadline_unix_ms,
                names,
            });
            match current {
                Some(drain) => info!(
                    pool_id = %pool_id,
                    drains = ?drain.names,
                    deadline_unix_ms = drain.deadline_unix_ms,
                    "pool draining: no new conversations; continuing turns until the deadline"
                ),
                None => info!(
                    pool_id = %pool_id,
                    "pool drain cleared: no connected member is selected by a drain entry"
                ),
            }
            true
        });
    }

    fn is_draining(&self) -> bool {
        self.drain.borrow().is_some()
    }

    fn coverage(&self) -> usize {
        self.members
            .values()
            .flat_map(|record| record.connected_stargates.iter())
            .collect::<BTreeSet<_>>()
            .len()
    }

    fn remember_incarnation(&mut self, replica_id: &str, incarnation: u64) {
        let highest = self.incarnations.entry(replica_id.to_owned()).or_insert(0);
        *highest = (*highest).max(incarnation);
        if self.incarnations.len() > MAX_REMEMBERED_INCARNATIONS {
            let members = &self.members;
            if let Some(oldest) = self
                .incarnations
                .iter()
                .filter(|(replica, _)| !members.contains_key(*replica))
                .min_by_key(|(_, incarnation)| **incarnation)
                .map(|(replica, _)| replica.clone())
            {
                self.incarnations.remove(&oldest);
            }
        }
    }
}

/// Incarnation memory of a pool that left the view, kept until `until` (D-SG-08).
struct Departed {
    incarnations: HashMap<String, u64>,
    until: Instant,
}

#[derive(Default)]
struct PoolTable {
    pools: HashMap<String, PoolEntry>,
    departed: HashMap<String, Departed>,
    /// One per withdrawn pool, while held (D-PRL-02).
    tombstones: HashMap<String, Tombstone>,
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

    /// Highest incarnation seen for `replica_id` of `pool_id`, in the view or remembered after
    /// it left.
    fn highest_incarnation(&self, pool_id: &str, replica_id: &str, now: Instant) -> Option<u64> {
        match self.pools.get(pool_id) {
            Some(pool) => pool.incarnations.get(replica_id).copied(),
            None => self
                .departed
                .get(pool_id)
                .filter(|departed| now < departed.until)
                .and_then(|departed| departed.incarnations.get(replica_id).copied()),
        }
    }

    /// Removes `pool_id` from the view, remembering its incarnations for `remember_for`.
    fn remove(&mut self, pool_id: &str, remember_for: Duration, now: Instant) -> Option<PoolEntry> {
        let mut pool = self.pools.remove(pool_id)?;
        self.departed.insert(
            pool_id.to_owned(),
            Departed {
                incarnations: std::mem::take(&mut pool.incarnations),
                until: now + remember_for,
            },
        );
        Some(pool)
    }
}

/// One pool's reports, for the coverage evaluation (D-DSC-05).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct CoverageReportInput {
    pub(crate) pool_id: String,
    /// Union of the members' `connectedStargates`.
    pub(crate) reached: BTreeSet<String>,
    /// A member's report holds the wire's limit of IDs (pool-link
    /// `MAX_CONNECTED_STARGATES`), so it may have been cut short: the pool's coverage is
    /// unknown, not missing.
    pub(crate) truncated: bool,
}

/// `(pool ID, replica ID)`.
type ReplicaKey = (String, String);
type AdmissionLock = Arc<tokio::sync::Mutex<()>>;

/// The member table of this replica's pool view. See the module docs.
#[derive(Default)]
pub(crate) struct PoolView {
    table: Mutex<PoolTable>,
    /// One async lock per `(pool ID, replica ID)` with an admission in progress.
    admissions: Mutex<HashMap<ReplicaKey, AdmissionLock>>,
    next_id: AtomicU64,
    metrics: Option<Arc<StargateMetrics>>,
    /// Models every pool of which drains, as last published (D-SG-23, MDL-20). Locked only
    /// with `table` held, after it.
    without_capacity: Mutex<BTreeSet<String>>,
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

    // D-SG-23 (SRD MDL-20, SLO-07): draining pools, and models left without capacity (every
    // pool serving them drains), after any change of members, models or drains.
    fn publish_drains(&self, table: &PoolTable) {
        let mut served: HashMap<&str, bool> = HashMap::new();
        let mut draining = 0;
        for pool in table.pools.values() {
            let pool_draining = pool.is_draining();
            draining += usize::from(pool_draining);
            for model in pool
                .members
                .values()
                .flat_map(|record| record.models.iter())
            {
                served
                    .entry(model.as_str())
                    .and_modify(|all_draining| *all_draining &= pool_draining)
                    .or_insert(pool_draining);
            }
        }
        let without: BTreeSet<String> = served
            .into_iter()
            .filter(|(_, all_draining)| *all_draining)
            .map(|(model, _)| model.to_owned())
            .collect();
        let mut previous = self.without_capacity.lock();
        for model in without.difference(&previous) {
            warn!(
                model_id = %model,
                "every pool serving this model drains: no capacity for new conversations"
            );
        }
        for model in previous.difference(&without) {
            info!(model_id = %model, "a pool serving this model no longer drains");
        }
        if let Some(metrics) = &self.metrics {
            metrics.set_l2_pools_draining(draining);
            metrics.set_l2_models_without_capacity(without.len());
        }
        *previous = without;
    }

    // D-SG-08 (SRD DSC-07): the newest hello of a replica wins, in arrival order.
    /// Serializes admissions of one replica of one pool: a session holds this from its
    /// admission until its registration is active (or it gave up), so a second connection of
    /// the same replica admits only after the first one finished, and then supersedes it.
    pub(crate) async fn lock_admission(
        &self,
        pool_id: &str,
        replica_id: &str,
    ) -> AdmissionGuard<'_> {
        let key = (pool_id.to_owned(), replica_id.to_owned());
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
    /// Refuses `incarnation` when the view has seen a higher one for this replica of this pool,
    /// including within one lease after the pool left the view.
    pub(crate) fn check_incarnation(
        &self,
        pool_id: &str,
        replica_id: &str,
        incarnation: u64,
    ) -> Result<(), AdmitRefusal> {
        match self
            .table
            .lock()
            .highest_incarnation(pool_id, replica_id, Instant::now())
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
        if let Some(highest) =
            table.highest_incarnation(admission.pool_id, admission.replica_id, now)
            && highest > admission.incarnation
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
        let remembered = if joined {
            table
                .departed
                .remove(admission.pool_id)
                .map(|departed| departed.incarnations)
                .unwrap_or_default()
        } else {
            HashMap::new()
        };
        let pool = table
            .pools
            .entry(admission.pool_id.to_owned())
            .or_insert_with(|| PoolEntry::new(admission.routing_key, remembered));
        pool.routing_key = admission.routing_key.map(ToOwned::to_owned);
        pool.lease = None;
        let member = Arc::new(PoolMember::new(&admission, session));
        // D-SG-23 (SRD MDL-07): the replica's last drain and models carry over to the member
        // that replaces it, so a reconnect does not flap the pool's drain before the new
        // member's hello.
        let previous = pool.members.remove(admission.replica_id);
        let (drain, models, connected_stargates) = previous
            .as_ref()
            .map(|record| {
                (
                    record.drain.clone(),
                    record.models.clone(),
                    record.connected_stargates.clone(),
                )
            })
            .unwrap_or_default();
        pool.members.insert(
            admission.replica_id.to_owned(),
            MemberRecord {
                member: member.clone(),
                drain,
                models,
                connected_stargates,
                generation: admission.declaration_generation,
            },
        );
        let superseded = previous.map(|record| record.member);
        pool.remember_incarnation(admission.replica_id, admission.incarnation);
        pool.publish_drain(admission.pool_id);
        let admitted = AdmittedMember {
            member,
            superseded,
            drain: pool.drain.subscribe(),
            members: pool.members.len(),
            joined,
        };
        self.publish_members(admission.pool_id, Some(pool));
        self.publish_drains(&table);
        Ok(admitted)
    }

    // D-SG-23 (SRD MDL-07, UC-3); D-DSC-05 (SRD DSC-05, OBS-11); D-PRL-02 (SRD PRL-02, DSC-07).
    /// Records a member's latest announcement: its drain, models, the Stargate replicas it
    /// reports, and the generation of the declaration it announces (which decides whether a
    /// later withdrawal ends it). Returns the pool's drain, or `None` when `member` is no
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
        record.drain = announcement.drain;
        record.models = announcement.models;
        record.connected_stargates = announcement.connected_stargates;
        record.generation = announcement.declaration_generation;
        pool.publish_drain(&member.pool_id);
        let drain = pool.drain.borrow().clone();
        self.publish_members(&member.pool_id, Some(pool));
        self.publish_drains(&table);
        Some(drain)
    }

    // D-SG-23 (SRD MDL-07, UC-3): a re-evaluated drain (the drain set changed, or the member's
    // models or attributes did) reaches the pool without a hello.
    /// Records `member`'s drain and models as its session re-evaluated them. Returns whether
    /// anything changed; `false` also when `member` is no longer current.
    pub(crate) fn set_member_drain(
        &self,
        member: &PoolMember,
        drain: Option<MemberDrain>,
        models: &BTreeSet<String>,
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
        if record.drain == drain && record.models == *models {
            return false;
        }
        record.drain = drain;
        record.models.clone_from(models);
        pool.publish_drain(&member.pool_id);
        self.publish_drains(&table);
        true
    }

    // D-SG-23 (SRD SLO-07, MDL-20), D-API-06 (SRD OBS-05): drain state and completion inputs per
    // pool, for the operator view.
    /// Every pool in the view (members or lease) with its drain, members and summed in-flight
    /// count, by pool ID.
    pub(crate) fn drain_report(&self) -> Vec<PoolDrainReport> {
        let table = self.table.lock();
        let mut reports: Vec<PoolDrainReport> = table
            .pools
            .iter()
            .map(|(pool_id, pool)| PoolDrainReport {
                pool_id: pool_id.clone(),
                drain: pool.drain.borrow().clone(),
                members: pool.members.len(),
                in_flight: pool
                    .members
                    .values()
                    .map(|record| record.member.in_flight())
                    .sum(),
            })
            .collect();
        reports.sort_by(|left, right| left.pool_id.cmp(&right.pool_id));
        reports
    }

    /// Models every pool of which drains (MDL-20), sorted.
    pub(crate) fn models_without_capacity(&self) -> Vec<String> {
        self.without_capacity.lock().iter().cloned().collect()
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

    // D-SG-08 (SRD DSC-06, DSC-07): the lease starts when the last member leaves.
    /// Removes `member` if it is still current. When it was the pool's last member, the lease
    /// of `lease` starts and its ticket is returned.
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
        pool.members.remove(&member.replica_id);
        pool.publish_drain(&member.pool_id);
        let lease = pool.members.is_empty().then(|| {
            let ticket = LeaseTicket(self.next_id.fetch_add(1, Ordering::Relaxed) + 1);
            pool.lease = Some((ticket, now + lease));
            ticket
        });
        let released = Released {
            lease,
            members: pool.members.len(),
        };
        self.publish_members(&member.pool_id, Some(pool));
        self.publish_drains(&table);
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
            pool.members.is_empty() && pool.lease.is_some_and(|(current, _)| current == ticket)
        });
        if expired {
            table.remove(pool_id, remember_for, Instant::now());
            self.publish_members(pool_id, None);
            self.publish_drains(&table);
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
        if remaining == 0 {
            if table.remove(pool_id, remember_for, now).is_some() {
                self.publish_members(pool_id, None);
            }
        } else if let Some(pool) = table.pools.get_mut(pool_id) {
            pool.publish_drain(pool_id);
            self.publish_members(pool_id, Some(pool));
        }
        self.publish_drains(&table);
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

    /// When the running lease of `pool_id` ends; `None` when the pool has members or is not in
    /// the view.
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
            view.check_incarnation("p", "r", 15),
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
            view.check_incarnation("p", "r", 10),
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
            view.check_incarnation("p", "r", 10),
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

    fn drain(deadline_unix_ms: u64, names: &[&str]) -> Option<MemberDrain> {
        Some(MemberDrain {
            deadline_unix_ms,
            names: names.iter().map(|name| (*name).to_owned()).collect(),
        })
    }

    fn models(names: &[&str]) -> BTreeSet<String> {
        names.iter().map(|name| (*name).to_owned()).collect()
    }

    // D-SG-23 (SRD MDL-07, UC-3): the pool drains while any member's drain is set, with the
    // earliest deadline and every matching entry's name; it ends when no member's is.
    #[test]
    fn pool_drain_is_the_earliest_member_drain() {
        let view = PoolView::default();
        let a = view.admit(admission("p", "a", 1), |_| false).unwrap();
        let b = view.admit(admission("p", "b", 1), |_| false).unwrap();
        let now = crate::drains::unix_now_ms();
        let served = models(&["m"]);
        assert!(view.set_member_drain(&a.member, drain(now + 600_000, &["late"]), &served));
        assert!(view.set_member_drain(&b.member, drain(now + 30_000, &["early"]), &served));
        let pool = a.drain.borrow().clone().expect("draining");
        assert_eq!(pool.deadline_unix_ms, now + 30_000);
        assert_eq!(pool.names, ["early", "late"]);
        let left = pool.deadline.saturating_duration_since(Instant::now());
        assert!(
            left > Duration::from_secs(29) && left <= Duration::from_secs(30),
            "{left:?}"
        );
        assert!(
            !view.set_member_drain(&b.member, drain(now + 30_000, &["early"]), &served),
            "an unchanged drain changes nothing"
        );
        view.set_member_drain(&a.member, None, &served);
        view.set_member_drain(&b.member, None, &served);
        assert_eq!(*a.drain.borrow(), None);
    }

    // D-SG-23 (SRD MDL-07): a reconnect of the only draining member keeps the pool's drain
    // (and its deadline instant) until the new member's own drain replaces it.
    #[test]
    fn a_reconnect_does_not_flap_the_pool_drain() {
        let view = PoolView::default();
        let served = models(&["m"]);
        let a = view.admit(admission("p", "r1", 1), |_| false).unwrap();
        let now = crate::drains::unix_now_ms();
        view.set_member_drain(&a.member, drain(now + 60_000, &["d"]), &served);
        let before = a.drain.borrow().clone();
        let again = view.admit(admission("p", "r1", 1), |_| false).unwrap();
        assert_eq!(*again.drain.borrow(), before, "inherited, same instant");
        view.announce(
            &again.member,
            MemberAnnouncement {
                drain: drain(now + 60_000, &["d"]),
                models: served.clone(),
                ..MemberAnnouncement::default()
            },
        )
        .expect("current member");
        assert_eq!(
            *again.drain.borrow(),
            before,
            "the same drain is not republished"
        );
    }

    // D-SG-23 (SRD MDL-20, SLO-07): the drain gauges, and a model whose every pool drains has
    // no capacity; completion inputs per pool.
    #[test]
    fn drain_gauges_and_report() {
        let metrics = StargateMetrics::new().unwrap();
        let view = PoolView::new(Some(metrics.clone()));
        let gauge = |name: &str| {
            metrics
                .registry()
                .gather()
                .iter()
                .find(|family| family.name() == format!("stargate_{name}"))
                .map(|family| family.get_metric()[0].get_gauge().value())
        };
        let p = view.admit(admission("p", "a", 1), |_| false).unwrap();
        let q = view.admit(admission("q", "a", 1), |_| false).unwrap();
        let now = crate::drains::unix_now_ms();
        view.set_member_drain(&p.member, None, &models(&["m", "n"]));
        view.set_member_drain(&q.member, None, &models(&["m"]));
        assert_eq!(gauge("l2_pools_draining"), Some(0.0));
        view.set_member_drain(&p.member, drain(now + 60_000, &["d"]), &models(&["m", "n"]));
        assert_eq!(gauge("l2_pools_draining"), Some(1.0));
        assert_eq!(gauge("l2_models_without_capacity"), Some(1.0));
        assert_eq!(view.models_without_capacity(), ["n"]);
        view.set_member_drain(&q.member, drain(now, &["d"]), &models(&["m"]));
        assert_eq!(view.models_without_capacity(), ["m", "n"]);
        assert_eq!(gauge("l2_pools_draining"), Some(2.0));

        p.member.set_in_flight(Some(3));
        let report = view.drain_report();
        assert_eq!(report.len(), 2);
        assert_eq!(report[0].pool_id, "p");
        assert_eq!(report[0].in_flight, Some(3));
        assert_eq!(report[1].in_flight, None, "q never reported");
        assert_eq!(
            report[1].drain.as_ref().map(|drain| drain.names.clone()),
            Some(vec!["d".to_owned()])
        );

        view.release(&q.member, LEASE);
        assert_eq!(view.models_without_capacity(), ["m", "n"], "p still drains");
        assert_eq!(
            gauge("l2_pools_draining"),
            Some(1.0),
            "a leased pool has no drain"
        );
        let report = view.drain_report();
        assert_eq!(report[1].members, 0);
        assert_eq!(report[1].in_flight, Some(0), "no member, nothing in flight");
    }

    // D-SG-08 (SRD DSC-07): admissions of one replica are serialized.
    #[tokio::test]
    async fn admissions_of_one_replica_are_serialized() {
        let view = Arc::new(PoolView::default());
        let first = view.lock_admission("p", "r").await;
        let waiting = {
            let view = view.clone();
            tokio::spawn(async move {
                let _second = view.lock_admission("p", "r").await;
            })
        };
        let other = view.lock_admission("p", "other").await;
        tokio::time::sleep(Duration::from_millis(20)).await;
        assert!(!waiting.is_finished(), "the same replica waits");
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
            pool.incarnations.contains_key("live"),
            "members keep their incarnation"
        );
        drop(table);
        drop(member);
    }
}
