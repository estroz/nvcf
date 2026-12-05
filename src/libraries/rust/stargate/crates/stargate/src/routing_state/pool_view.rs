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
//! level of D-SG-23 (drains from desired state; SRD MDL-07, UC-3), D-DSC-05 (coverage; SRD
//! DSC-05, OBS-11) and D-SG-30 (one membership path per pool; SRD PSA-13, MDL-06).
//!
//! A pool is identified by the pool ID of its authenticated principal (D-SEC-05). It is a member
//! of this replica's view while at least one of its proxy replicas holds an accepted control
//! stream here; each such replica is one [`PoolMember`]. When the last member leaves, the pool
//! stays in the view for the lease and then expires; a `withdraw` from any replica removes it at
//! once ([`PoolView::withdraw`]).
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
//! Design note (D-SG-08, D-PRL-02): `withdraw` ends the whole pool's membership, not just the
//! sending replica's, as the SDD and the wire's `Withdraw` docs say ("ends this pool's membership
//! at once"). Every replica reads the same pool declaration, so all of them withdraw together;
//! a replica that still has a stale view rejoins with a new `poolHello`. A replica's own
//! shutdown is never a withdraw (see `docs/pool-control-stream.md`).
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
//! incarnation (refused if the process started before the withdrawal). A higher generation
//! clears the tombstone. Tombstones are per Stargate replica and not shared: a `withdraw` reaches
//! every replica the pool's proxies connect to, because every proxy replica sends it on every
//! control stream, so each Stargate replica fences itself. The table holds one tombstone per
//! pool, so its size is bounded by the pools the issuer registry admits.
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
use tokio_util::sync::CancellationToken;

use super::RunningRegistration;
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
}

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

/// A member's announced desired state (D-SG-23, from `poolHello`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) enum AnnouncedDrain {
    /// Desired state `active`.
    #[default]
    Active,
    /// Desired state `draining`, with the announced deadline; `None` when the announcement had
    /// none, and the pool's default deadline applies, counted from the pool's first drain
    /// announcement.
    Draining(Option<Instant>),
}

/// An accepted admission.
pub(crate) struct AdmittedMember {
    /// The new member; its slot is [`MemberSlot::Pending`].
    pub(crate) member: Arc<PoolMember>,
    /// The member this one replaced (same replica ID, same or lower incarnation). The caller
    /// ends it before creating the new registration, so the replica is never counted twice.
    pub(crate) superseded: Option<Arc<PoolMember>>,
    /// The pool's drain deadline, updated whenever any member's announcement changes it.
    pub(crate) drain: watch::Receiver<Option<Instant>>,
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
    /// The pool's members, for the caller to end.
    pub(crate) members: Vec<Arc<PoolMember>>,
    /// The tombstone now held; the caller drops it with [`PoolView::expire_tombstone`] after
    /// its hold.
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
    /// This member's announced desired state; `None` until it announces. A member that
    /// supersedes another of the same replica starts with that member's announcement.
    drain: Option<AnnouncedDrain>,
    /// Stargate replica IDs this member reported (D-DSC-05).
    connected_stargates: BTreeSet<String>,
}

struct PoolEntry {
    routing_key: Option<String>,
    members: HashMap<String, MemberRecord>,
    /// Highest incarnation seen per replica ID while the pool is in the view.
    incarnations: HashMap<String, u64>,
    lease: Option<(LeaseTicket, Instant)>,
    drain: watch::Sender<Option<Instant>>,
    /// When a member of the pool first announced the current drain. Cleared only when no member
    /// announces a drain and at least one member has announced `active`: it survives a member
    /// leaving, the lease, and the re-admission of a draining member.
    drain_started_at: Option<Instant>,
    /// Deadline after `drain_started_at` for drains announced without one.
    default_drain_deadline: Duration,
}

impl PoolEntry {
    fn new(routing_key: Option<&str>, incarnations: HashMap<String, u64>) -> Self {
        Self {
            routing_key: routing_key.map(ToOwned::to_owned),
            members: HashMap::new(),
            incarnations,
            lease: None,
            drain: watch::Sender::new(None),
            drain_started_at: None,
            default_drain_deadline: Duration::ZERO,
        }
    }

    // D-SG-23 (SRD MDL-07): the pool drains while any member announces a drain; the earliest
    // deadline wins, so a drain stops new conversations as soon as the first replica reads the
    // new declaration (D-PERF-03). A drain without a deadline ends the pool's default deadline
    // after the pool's first drain announcement, the same for every member, and it does not
    // restart when a draining member reconnects.
    fn publish_drain(&mut self, now: Instant) {
        let announced = |wanted: fn(&AnnouncedDrain) -> bool| {
            self.members
                .values()
                .any(|record| record.drain.as_ref().is_some_and(wanted))
        };
        let draining = announced(|drain| matches!(drain, AnnouncedDrain::Draining(_)));
        let declared_active = announced(|drain| matches!(drain, AnnouncedDrain::Active));
        if draining {
            self.drain_started_at.get_or_insert(now);
        } else if declared_active {
            self.drain_started_at = None;
        }
        let default_deadline = self
            .drain_started_at
            .map(|started| started + self.default_drain_deadline);
        let drain = self
            .members
            .values()
            .filter_map(|record| match record.drain? {
                AnnouncedDrain::Active => None,
                AnnouncedDrain::Draining(Some(deadline)) => Some(deadline),
                AnnouncedDrain::Draining(None) => default_deadline,
            })
            .min();
        self.drain.send_if_modified(|current| {
            let changed = *current != drain;
            *current = drain;
            changed
        });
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
    /// The live tombstone of `pool_id`; an expired one is dropped.
    fn tombstone(&mut self, pool_id: &str, now: Instant) -> Option<&Tombstone> {
        if self
            .tombstones
            .get(pool_id)
            .is_some_and(|tombstone| now >= tombstone.until)
        {
            self.tombstones.remove(pool_id);
        }
        self.tombstones.get(pool_id)
    }

    // D-PRL-02 (SRD PRL-02, DSC-07), D-SG-08 (SRD DSC-07): the withdrawal fence.
    /// Checks an admission against the pool's tombstone. A higher generation (or any generation
    /// after a withdrawal without one) clears the tombstone and is admitted; a generation at
    /// or below the withdrawn one, or none after a withdrawal with one, is refused; without
    /// generations on either side, a replica whose process started before the withdrawal is
    /// refused and a newer one admitted (the tombstone stays for the older ones).
    fn fence(&mut self, admission: &MemberAdmission<'_>, now: Instant) -> Result<(), AdmitRefusal> {
        let Some(tombstone) = self.tombstone(admission.pool_id, now) else {
            return Ok(());
        };
        match (tombstone.generation, admission.declaration_generation) {
            (Some(withdrawn), Some(generation)) if generation > withdrawn => {}
            (Some(withdrawn), _) => {
                return Err(AdmitRefusal::WithdrawnAtGeneration {
                    generation: withdrawn,
                });
            }
            (None, Some(_)) => {}
            (None, None) => {
                return if incarnation_start_unix_ms(admission.incarnation)
                    < tombstone.withdrawn_at_unix_ms
                {
                    Err(AdmitRefusal::WithdrawnAfterStart)
                } else {
                    Ok(())
                };
            }
        }
        self.tombstones.remove(admission.pool_id);
        Ok(())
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
        let tombstones = table.tombstones.len();
        let fenced = table.fence(&admission, now);
        if table.tombstones.len() != tombstones {
            self.publish_tombstones(&table);
        }
        if let Err(refusal) = fenced {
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
        // D-SG-23 (SRD MDL-07): the replica's last announcement carries over to the member that
        // replaces it, so a reconnect neither flaps the pool's drain nor restarts its default.
        let previous = pool.members.remove(admission.replica_id);
        let (drain, connected_stargates) = previous
            .as_ref()
            .map(|record| (record.drain, record.connected_stargates.clone()))
            .unwrap_or_default();
        pool.members.insert(
            admission.replica_id.to_owned(),
            MemberRecord {
                member: member.clone(),
                drain,
                connected_stargates,
            },
        );
        let superseded = previous.map(|record| record.member);
        pool.remember_incarnation(admission.replica_id, admission.incarnation);
        pool.publish_drain(now);
        let admitted = AdmittedMember {
            member,
            superseded,
            drain: pool.drain.subscribe(),
            members: pool.members.len(),
            joined,
        };
        self.publish_members(admission.pool_id, Some(pool));
        Ok(admitted)
    }

    // D-SG-23 (SRD MDL-07, UC-3); D-DSC-05 (SRD DSC-05, OBS-11).
    /// Records a member's latest announcement: its desired state and the Stargate replicas it
    /// reports. `default_drain_deadline` applies to drains announced without a deadline.
    /// Returns the pool's drain deadline, or `None` when `member` is no longer current.
    pub(crate) fn announce(
        &self,
        member: &PoolMember,
        drain: AnnouncedDrain,
        default_drain_deadline: Duration,
        connected_stargates: BTreeSet<String>,
    ) -> Option<Option<Instant>> {
        let mut table = self.table.lock();
        let pool = table.pools.get_mut(&member.pool_id)?;
        let record = pool
            .members
            .get_mut(&member.replica_id)
            .filter(|record| record.member.session == member.session)?;
        record.drain = Some(drain);
        record.connected_stargates = connected_stargates;
        pool.default_drain_deadline = default_drain_deadline;
        pool.publish_drain(Instant::now());
        let drain = *pool.drain.borrow();
        self.publish_members(&member.pool_id, Some(pool));
        Some(drain)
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
        pool.publish_drain(now);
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
            if let Some(metrics) = &self.metrics {
                metrics.pool_lease_expiries_total(pool_id).inc();
            }
        }
        expired
    }

    // D-SG-08 (SRD DSC-07), D-PRL-02 (SRD PRL-02): withdraw ends membership at once and fences
    // the withdrawn declaration.
    /// Removes the pool from the view, remembering its incarnations for `remember_for`, and
    /// holds a tombstone for it as `fence` says (one per pool: a newer withdrawal replaces it,
    /// keeping the higher generation). Returns the pool's members for the caller to end.
    pub(crate) fn withdraw(
        &self,
        pool_id: &str,
        remember_for: Duration,
        fence: WithdrawFence,
    ) -> Withdrawn {
        let now = Instant::now();
        let mut table = self.table.lock();
        let members = match table.remove(pool_id, remember_for, now) {
            Some(pool) => {
                self.publish_members(pool_id, None);
                pool.members
                    .into_values()
                    .map(|record| record.member)
                    .collect()
            }
            None => Vec::new(),
        };
        let previous = table
            .tombstone(pool_id, now)
            .map(|tombstone| tombstone.generation);
        let generation = match previous {
            Some(previous) => previous.max(fence.generation),
            None => fence.generation,
        };
        let ticket = TombstoneTicket(self.next_id());
        table.tombstones.insert(
            pool_id.to_owned(),
            Tombstone {
                generation,
                withdrawn_at_unix_ms: fence.withdrawn_at_unix_ms,
                until: now + fence.hold,
                ticket,
            },
        );
        self.publish_tombstones(&table);
        Withdrawn {
            members,
            tombstone: ticket,
            generation,
        }
    }

    // D-PRL-02 (SRD PRL-02): tombstones are held for a bounded time.
    /// Drops the tombstone of `pool_id` if `ticket` is still the one held. Returns whether it
    /// was dropped.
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
    /// generation or incarnation, so any tombstone of the pool refuses it.
    pub(crate) fn begin_unless_blocked<T>(
        &self,
        pool_id: &str,
        begin: impl FnOnce() -> T,
    ) -> Result<T, RegistrationBlock> {
        let mut table = self.table.lock();
        if table.pools.contains_key(pool_id) {
            return Err(RegistrationBlock::InView);
        }
        let tombstones = table.tombstones.len();
        let withdrawn = table
            .tombstone(pool_id, Instant::now())
            .map(|tombstone| tombstone.generation);
        if table.tombstones.len() != tombstones {
            self.publish_tombstones(&table);
        }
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
    // generation rejoins and clears the tombstone.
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
        assert!(!view.is_tombstoned("p"));
        view.admit(announcing("b", 3, Some(6)), |_| false).unwrap();
    }

    // D-PRL-02 (SRD PRL-02, DSC-07): without generations the tombstone refuses replicas whose
    // process started before the withdrawal and admits newer ones, keeping the fence for the
    // older ones; a declaration with a generation clears it.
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
        assert!(!view.is_tombstoned("p"));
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

    // D-SG-23 (SRD MDL-07): the earliest drain deadline is the pool's; a drain without one
    // counts the default from the pool's first drain announcement, for every member.
    #[test]
    fn pool_drain_is_the_earliest_member_drain() {
        let view = PoolView::default();
        let a = view.admit(admission("p", "a", 1), |_| false).unwrap();
        let b = view.admit(admission("p", "b", 1), |_| false).unwrap();
        let default = Duration::from_secs(300);
        let now = Instant::now();
        let late = now + Duration::from_secs(600);
        let early = now + Duration::from_secs(30);
        let announce = |member: &PoolMember, drain| {
            view.announce(member, drain, default, BTreeSet::new())
                .expect("current member")
        };
        assert_eq!(
            announce(&a.member, AnnouncedDrain::Draining(Some(late))),
            Some(late)
        );
        assert_eq!(
            announce(&b.member, AnnouncedDrain::Draining(Some(early))),
            Some(early)
        );
        assert_eq!(*a.drain.borrow(), Some(early));
        let defaulted = announce(&b.member, AnnouncedDrain::Draining(None))
            .expect("draining with the default deadline");
        assert!(defaulted < late && defaulted >= now + default);
        // A later member without a deadline gets the same default: it counts from the pool's
        // first drain announcement.
        let c = view.admit(admission("p", "c", 1), |_| false).unwrap();
        std::thread::sleep(Duration::from_millis(5));
        announce(&c.member, AnnouncedDrain::Draining(None));
        assert_eq!(*c.drain.borrow(), Some(defaulted));
        for member in [&a.member, &b.member, &c.member] {
            announce(member, AnnouncedDrain::Active);
        }
        assert_eq!(*a.drain.borrow(), None);
    }

    // D-SG-23 (SRD MDL-07): the pool-wide default deadline does not restart when the only
    // draining member reconnects (while still registered, or within the lease); an explicit
    // `active` declaration ends the drain, and so does the last draining member leaving while
    // another member declares `active`.
    #[test]
    fn drain_start_survives_reconnects_of_the_draining_member() {
        let view = PoolView::default();
        let default = Duration::from_secs(300);
        let announce = |member: &PoolMember, drain| {
            view.announce(member, drain, default, BTreeSet::new())
                .expect("current member")
        };
        let a = view.admit(admission("p", "r1", 1), |_| false).unwrap();
        let b = view.admit(admission("p", "r2", 1), |_| false).unwrap();
        announce(&b.member, AnnouncedDrain::Active);
        let first = announce(&a.member, AnnouncedDrain::Draining(None)).expect("draining");

        // Reconnect while the old member is still registered: no flap, same deadline.
        let a2 = view.admit(admission("p", "r1", 1), |_| false).unwrap();
        assert_eq!(*a2.drain.borrow(), Some(first), "inherited announcement");
        std::thread::sleep(Duration::from_millis(5));
        assert_eq!(
            announce(&a2.member, AnnouncedDrain::Draining(None)),
            Some(first)
        );

        // Every member gone (lease), then the draining replica returns.
        view.release(&b.member, LEASE);
        assert!(view.release(&a2.member, LEASE).lease.is_some());
        let a3 = view.admit(admission("p", "r1", 2), |_| false).unwrap();
        assert_eq!(
            announce(&a3.member, AnnouncedDrain::Draining(None)),
            Some(first)
        );

        // An explicit active declaration ends the drain; a new drain starts afresh.
        assert_eq!(announce(&a3.member, AnnouncedDrain::Active), None);
        std::thread::sleep(Duration::from_millis(5));
        let restarted = announce(&a3.member, AnnouncedDrain::Draining(None)).unwrap();
        assert!(restarted > first);

        // The last draining member leaving while another declares active ends it too.
        let b2 = view.admit(admission("p", "r2", 2), |_| false).unwrap();
        announce(&b2.member, AnnouncedDrain::Active);
        view.release(&a3.member, LEASE);
        std::thread::sleep(Duration::from_millis(5));
        let fresh = announce(&b2.member, AnnouncedDrain::Draining(None)).unwrap();
        assert!(fresh > restarted);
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
