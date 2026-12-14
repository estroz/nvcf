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

use super::keys::{RegistrationIdentity, RegistrationKey, RoutingTargetKey};
use super::*;
use parking_lot::RwLock;
use std::collections::{HashMap, hash_map::Entry};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use crate::tunnel::RegistrationConnections;

pub const DEFAULT_DEREGISTERED_MODEL_GRACE: Duration = Duration::from_secs(15 * 60);

#[derive(Debug)]
pub(super) struct RegistrationRegistry {
    membership: RwLock<RegistrationMembership>,
}

impl Default for RegistrationRegistry {
    fn default() -> Self {
        Self::new(DEFAULT_DEREGISTERED_MODEL_GRACE)
    }
}

#[derive(Debug, Default)]
struct RegistrationMembership {
    /// Keyed by `(pool ID, inference_server_id)`: projected pools cannot
    /// occupy or attach to each other's IDs, nor to legacy registrations.
    registrations_by_id: HashMap<RegistrationKey, RegistrationRecord>,
    active_clusters: HashMap<RegistrationClusterKey, ActiveRegistrationCluster>,
    advertised_targets: HashMap<RoutingTargetKey, usize>,
    /// Expiry per target whose last advertiser left; keeps it known while a replacement registers.
    recently_advertised: HashMap<RoutingTargetKey, Instant>,
    deregistered_model_grace: Duration,
    /// Membership path and live registration count per authenticated pool.
    // D-SG-30 (SRD PSA-13, MDL-06): a pool uses the registration stream or the control stream,
    // never both at once.
    pool_sources: HashMap<String, (RegistrationSource, usize)>,
}

/// Which surface created a registration.
// D-SG-30 (SRD PSA-13, MDL-06): the legacy registration path and the control stream coexist
// per Stargate replica but never for one pool.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum RegistrationSource {
    /// The gRPC `RegisterInferenceServer` stream (legacy and projected Pylons).
    Registration,
    /// The control-stream path (wire protocol 4): a pool proxy replica's serving tunnel,
    /// attached once the pool's relay announced it on its control stream (D-API-05, D-PRL-09).
    ControlStream,
}

impl RegistrationSource {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Registration => "registration stream",
            Self::ControlStream => "control stream",
        }
    }
}

/// Aggregation key of a capacity domain: routing key, cluster ID and the
/// authenticating principal (pool ID, or `None` for legacy).
///
/// Invariant relied on by the routing-target cluster map, which is keyed by
/// cluster ID alone (per routing key): one `(routing key, cluster ID)` belongs
/// to one principal at a time. [`RegistrationMembership::begin`] enforces it:
/// a legacy registration may not use a cluster ID containing `/` (reserved
/// for pool IDs), and no registration may join a cluster ID that is active
/// under another principal. The map's "different active generations"
/// assertion is therefore unreachable by construction.
// D-SEC-05 (SRD PSA-09): registrations of different principals never share a cluster.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct RegistrationClusterKey(Option<String>, String, Option<String>);

impl RegistrationClusterKey {
    fn of(identity: &RegistrationIdentity) -> Self {
        Self(
            identity.routing_key.clone(),
            identity.cluster_id.clone(),
            identity.pool_id.clone(),
        )
    }
}

#[derive(Debug)]
struct RegistrationRecord {
    state: Arc<RegistrationGeneration>,
    models: RegisteredModelState,
    source: RegistrationSource,
}

#[derive(Debug)]
struct ActiveRegistrationCluster {
    generation: Arc<RegistrationClusterGeneration>,
    registration_count: usize,
}

#[derive(Debug, Default)]
pub(super) struct RegistrationClusterGeneration {
    retired: AtomicBool,
    pub(super) capacity: CapacityDomain,
    /// The pool's drain deadline, shared by every model the cluster serves; see
    /// [`PoolDrainDeadline`].
    pub(super) drain: PoolDrainDeadline,
    /// The pool's region, shared by every model the cluster serves; see [`PoolRegion`].
    pub(super) region: PoolRegion,
}

/// A pool's drain deadline (D-SG-23), read lock-free on every routing snapshot.
///
/// Stored as milliseconds after a process-wide base instant, plus one, so `0` means "not
/// draining". Millisecond resolution is enough for a deadline measured in minutes.
// D-SG-23 (SRD MDL-07, UC-3): the drain placement reads, from the replica's drain set.
#[derive(Debug, Default)]
pub(super) struct PoolDrainDeadline(AtomicU64);

fn drain_base() -> Instant {
    static BASE: std::sync::OnceLock<Instant> = std::sync::OnceLock::new();
    *BASE.get_or_init(Instant::now)
}

impl PoolDrainDeadline {
    pub(super) fn set(&self, deadline: Option<Instant>) {
        let encoded = deadline.map_or(0, |deadline| {
            u64::try_from(deadline.saturating_duration_since(drain_base()).as_millis())
                .unwrap_or(u64::MAX - 1)
                .saturating_add(1)
        });
        self.0.store(encoded, Ordering::Release);
    }

    pub(super) fn get(&self) -> Option<Instant> {
        match self.0.load(Ordering::Acquire) {
            0 => None,
            encoded => Some(drain_base() + Duration::from_millis(encoded - 1)),
        }
    }
}

/// A pool's region (D-SG-12): `PoolPrincipal::region` from the issuer registry, as the pool view
/// knows it. `None` (unknown) until a control-stream session sets it, so always for
/// registration-stream clusters, and when the region is empty. Read when a cluster snapshot is
/// rebuilt (on each backend update, under the routing target's generation lock), never on the
/// routing read path, which only clones the snapshot.
// D-SG-12 (SRD SEL-07): the region first-turn placement compares with the replica's own.
#[derive(Debug, Default)]
pub(super) struct PoolRegion(RwLock<Option<Arc<str>>>);

impl PoolRegion {
    /// Sets the region, trimmed; an empty one is unknown. Takes the write lock only when the
    /// region changes, so the control sessions can set it on every state update.
    pub(super) fn set(&self, region: &str) {
        let region = Some(region.trim()).filter(|region| !region.is_empty());
        if self.0.read().as_deref() == region {
            return;
        }
        *self.0.write() = region.map(Arc::from);
    }

    pub(super) fn get(&self) -> Option<Arc<str>> {
        self.0.read().clone()
    }
}

/// Engine load of one capacity domain, `(routing_key, cluster_id)`, shared
/// by every model name it serves. Pylon counts each request under exactly one
/// name, so the sum over names is the engine's running count.
#[derive(Debug, Default)]
pub(super) struct CapacityDomain {
    // The running counts that each routed target state last reported, plus
    // reservations routed under any name and not yet settled. One atomic, so
    // a reader never combines two counts taken at different times.
    running_queries: AtomicU64,
}

#[derive(Debug)]
pub(crate) struct RegistrationGeneration {
    pub(super) identity: RegistrationIdentity,
    pub(super) cluster_generation: Arc<RegistrationClusterGeneration>,
    tunnel_connections: RegistrationConnections,
}

#[derive(Debug)]
enum RegisteredModelState {
    Stable(BTreeSet<String>),
    Applying {
        previous: BTreeSet<String>,
        advertised: BTreeSet<String>,
    },
}

pub(crate) struct RunningRegistration(Arc<RegistrationGeneration>);

pub(super) struct EndedRegistration {
    pub(super) registration: Arc<RegistrationGeneration>,
    pub(super) cleanup_model_ids: BTreeSet<String>,
}

impl RunningRegistration {
    pub(crate) fn identity(&self) -> &RegistrationIdentity {
        &self.0.identity
    }

    #[cfg(test)]
    pub(super) fn cluster_generation(&self) -> &Arc<RegistrationClusterGeneration> {
        &self.0.cluster_generation
    }

    pub(crate) fn generation(&self) -> Arc<RegistrationGeneration> {
        self.0.clone()
    }
}

impl RegistrationGeneration {
    pub(crate) fn inference_server_id(&self) -> &str {
        &self.identity.inference_server_id
    }

    pub(crate) fn inference_server_url(&self) -> &str {
        &self.identity.inference_server_url
    }

    pub(crate) fn cluster_id(&self) -> &str {
        &self.identity.cluster_id
    }

    pub(crate) fn routing_key(&self) -> &Option<String> {
        &self.identity.routing_key
    }

    pub(crate) fn reverse_tunnel(&self) -> bool {
        self.identity.reverse_tunnel
    }

    /// Key of this registration, `(pool ID, inference_server_id)`.
    pub(crate) fn registration_key(&self) -> RegistrationKey {
        self.identity.registration_key()
    }

    /// Authenticated pool ID, `None` for legacy registrations.
    pub(crate) fn pool_id(&self) -> Option<&str> {
        self.identity.pool_id.as_deref()
    }

    /// Publishes the drain deadline of this registration's pool to every routing snapshot of
    /// its cluster; `None` means not draining. All registrations of one pool share the cluster,
    /// so the last writer wins, and every control-stream session of the pool writes the same
    /// pool-level value.
    // D-SG-23 (SRD MDL-07, UC-3): placement reads the pool's drain from its snapshots.
    pub(crate) fn set_pool_drain_deadline(&self, deadline: Option<Instant>) {
        self.cluster_generation.drain.set(deadline);
    }

    /// Publishes the region of this registration's pool to the routing snapshots of its cluster;
    /// an empty region is unknown. Unlike the drain deadline, a snapshot takes it when it is next
    /// rebuilt, so the control sessions set it right before they apply a backend update. Every
    /// control-stream session of the pool writes the same pool-level value.
    // D-SG-12 (SRD SEL-07): placement reads the pool's region from its snapshots.
    pub(crate) fn set_pool_region(&self, region: &str) {
        self.cluster_generation.region.set(region);
    }

    pub(crate) fn tunnel_connections(&self) -> &RegistrationConnections {
        &self.tunnel_connections
    }
}

impl RegistrationClusterGeneration {
    fn retire(&self) {
        assert!(
            !self.retired.swap(true, Ordering::AcqRel),
            "registration cluster generation retired more than once"
        );
    }

    pub(super) fn is_retired(&self) -> bool {
        self.retired.load(Ordering::Acquire)
    }
}

impl CapacityDomain {
    /// Running requests on the engine: reported by its backends, plus
    /// requests routed to it that no backend has reported yet.
    pub(super) fn running_queries(&self) -> u64 {
        self.running_queries.load(Ordering::Acquire)
    }

    /// Replaces one routed target state's share of the reported running
    /// count. `share` holds that state's last published value.
    pub(super) fn replace_reported_running(&self, share: &mut u64, running: u64) {
        // Bounding each share keeps the sum from wrapping, so every share can
        // be subtracted exactly. Adding first means a reader can only see a
        // brief overcount, which errs toward rejecting.
        let running = running.min(u64::from(u32::MAX));
        self.running_queries.fetch_add(running, Ordering::AcqRel);
        self.running_queries.fetch_sub(*share, Ordering::AcqRel);
        *share = running;
    }

    pub(super) fn reservation_started(&self) {
        self.running_queries.fetch_add(1, Ordering::AcqRel);
    }

    pub(super) fn reservation_ended(&self) {
        self.running_queries.fetch_sub(1, Ordering::AcqRel);
    }
}

impl RegisteredModelState {
    fn begin_update(
        &mut self,
        advertised: BTreeSet<String>,
    ) -> (BTreeSet<String>, BTreeSet<String>) {
        let Self::Stable(previous) = self else {
            panic!("registration model update started while another update is applying");
        };
        let previous = std::mem::take(previous);
        let added = advertised.difference(&previous).cloned().collect();
        let removed = previous.difference(&advertised).cloned().collect();
        *self = Self::Applying {
            previous,
            advertised,
        };
        (added, removed)
    }

    fn finish_update(&mut self) {
        let Self::Applying { advertised, .. } = self else {
            panic!("registration model update finished without an applying update");
        };
        let advertised = std::mem::take(advertised);
        *self = Self::Stable(advertised);
    }

    fn cleanup_model_ids(&self) -> BTreeSet<String> {
        match self {
            Self::Stable(advertised) => advertised.clone(),
            Self::Applying {
                previous,
                advertised,
            } => previous.union(advertised).cloned().collect(),
        }
    }
}

impl RegistrationRegistry {
    pub(super) fn new(deregistered_model_grace: Duration) -> Self {
        Self {
            membership: RwLock::new(RegistrationMembership {
                deregistered_model_grace,
                ..RegistrationMembership::default()
            }),
        }
    }

    pub(super) fn begin_registration(
        &self,
        identity: &RegistrationIdentity,
        source: RegistrationSource,
    ) -> Result<RunningRegistration, Status> {
        self.membership.write().begin(identity, source)
    }

    /// Whether `pool_id` has a live registration created by `source`.
    pub(super) fn has_pool_source(&self, pool_id: &str, source: RegistrationSource) -> bool {
        self.membership
            .read()
            .pool_sources
            .get(pool_id)
            .is_some_and(|(current, _)| *current == source)
    }

    pub(super) fn end_registration(
        &self,
        running: RunningRegistration,
        now: Instant,
    ) -> Option<EndedRegistration> {
        self.membership.write().end(running, now)
    }

    pub(super) fn begin_advertised_model_update(
        &self,
        running: &RunningRegistration,
        advertised_models: BTreeSet<String>,
        now: Instant,
    ) -> BTreeSet<String> {
        let mut membership = self.membership.write();
        let registration = &running.0;
        let (added, removed) = {
            let record = membership.running_record_mut(registration);
            record.models.begin_update(advertised_models)
        };
        membership.remove_advertised_targets(&registration.identity.routing_key, &removed, now);
        membership.add_advertised_targets(&registration.identity.routing_key, &added);
        removed
    }

    pub(super) fn finish_advertised_model_update(&self, running: &RunningRegistration) {
        let mut membership = self.membership.write();
        let record = membership.running_record_mut(&running.0);
        record.models.finish_update();
    }

    #[cfg(test)]
    pub(super) fn cleanup_model_ids(&self, running: &RunningRegistration) -> BTreeSet<String> {
        let membership = self.membership.read();
        let record = membership
            .registrations_by_id
            .get(&running.0.identity.registration_key())
            .expect("running registration must remain indexed for cleanup inspection");
        assert!(
            Arc::ptr_eq(&record.state, &running.0),
            "cleanup inspection must target the exact running registration"
        );
        record.models.cleanup_model_ids()
    }

    pub(super) fn has_registered_model_for_target(
        &self,
        target: &RoutingTargetKey,
        now: Instant,
    ) -> bool {
        let membership = self.membership.read();
        membership.advertised_targets.contains_key(target)
            || membership
                .recently_advertised
                .get(target)
                .is_some_and(|expires_at| now < *expires_at)
    }

    #[cfg(test)]
    pub(super) fn recently_advertised_target_count(&self) -> usize {
        self.membership.read().recently_advertised.len()
    }

    /// The reverse-tunnel registration a v1 handshake may attach to: one made by the
    /// registration stream. A control-stream member's registration owns its tunnel (D-SG-30), so
    /// a v1 handshake never attaches to it.
    pub(super) fn reverse_tunnel_registration(
        &self,
        pool_id: Option<&str>,
        inference_server_id: &str,
    ) -> Option<Arc<RegistrationGeneration>> {
        let membership = self.membership.read();
        membership
            .registrations_by_id
            .get(&(pool_id.map(str::to_owned), inference_server_id.to_owned()))
            .filter(|record| {
                record.state.identity.reverse_tunnel
                    && record.source == RegistrationSource::Registration
            })
            .map(|record| record.state.clone())
    }
}

impl RegistrationMembership {
    fn begin(
        &mut self,
        identity: &RegistrationIdentity,
        source: RegistrationSource,
    ) -> Result<RunningRegistration, Status> {
        let RegistrationMembership {
            registrations_by_id,
            active_clusters,
            pool_sources,
            ..
        } = self;
        // D-SG-30 (SRD PSA-13, MDL-06): one membership path per pool.
        if let Some(pool_id) = &identity.pool_id
            && let Some((current, _)) = pool_sources.get(pool_id)
            && *current != source
        {
            warn!(
                inference_server_id = %identity.inference_server_id,
                pool_id = %pool_id,
                current = current.as_str(),
                requested = source.as_str(),
                "pool already uses the other membership path; denying registration"
            );
            return Err(Status::failed_precondition(format!(
                "pool already registers over the {}",
                current.as_str()
            )));
        }
        // D-SEC-05 (SRD PSA-09): one principal per cluster ID. Cluster IDs with `/` are
        // reserved for pool IDs, and an authenticated pool's cluster is always its own pool
        // ID, so no principal can occupy, or block, another pool's cluster.
        if identity.pool_id.is_none() && identity.cluster_id.contains('/') {
            return Err(Status::invalid_argument(
                "cluster_id must not contain '/': reserved for authenticated pool IDs",
            ));
        }
        if let Some(pool_id) = &identity.pool_id
            && identity.cluster_id != *pool_id
        {
            warn!(
                inference_server_id = %identity.inference_server_id,
                cluster_id = %identity.cluster_id,
                pool_id = %pool_id,
                "authenticated pool claims another cluster; denying registration"
            );
            return Err(Status::invalid_argument(
                "cluster_id of an authenticated pool must be its pool ID",
            ));
        }
        if active_clusters.keys().any(|key| {
            key.0 == identity.routing_key
                && key.1 == identity.cluster_id
                && key.2 != identity.pool_id
        }) {
            warn!(
                inference_server_id = %identity.inference_server_id,
                cluster_id = %identity.cluster_id,
                pool_id = identity.pool_id.as_deref().unwrap_or(""),
                "cluster_id is active under another principal; denying registration"
            );
            return Err(Status::invalid_argument(
                "cluster_id is in use by another authenticated principal",
            ));
        }
        let registration_entry = match registrations_by_id.entry(identity.registration_key()) {
            Entry::Occupied(existing) => {
                let existing = &existing.get().state;
                warn!(
                    inference_server_id = %identity.inference_server_id,
                    pool_id = identity.pool_id.as_deref().unwrap_or(""),
                    existing_url = %existing.identity.inference_server_url,
                    existing_reverse_tunnel = existing.identity.reverse_tunnel,
                    "duplicate inference_server_id: another stream already registered this id"
                );
                return Err(Status::already_exists(format!(
                    "inference_server_id '{}' is already registered",
                    identity.inference_server_id
                )));
            }
            Entry::Vacant(vacant) => vacant,
        };

        let cluster_key = RegistrationClusterKey::of(identity);
        let cluster_generation = match active_clusters.entry(cluster_key) {
            Entry::Occupied(mut existing) => {
                let cluster = existing.get_mut();
                cluster.registration_count = cluster
                    .registration_count
                    .checked_add(1)
                    .expect("registration cluster generation count overflow");
                cluster.generation.clone()
            }
            Entry::Vacant(vacant) => {
                let generation = Arc::new(RegistrationClusterGeneration::default());
                vacant.insert(ActiveRegistrationCluster {
                    generation: generation.clone(),
                    registration_count: 1,
                });
                generation
            }
        };
        let state = Arc::new(RegistrationGeneration {
            identity: identity.clone(),
            cluster_generation,
            tunnel_connections: RegistrationConnections::new(),
        });
        registration_entry.insert(RegistrationRecord {
            state: state.clone(),
            models: RegisteredModelState::Stable(BTreeSet::new()),
            source,
        });
        if let Some(pool_id) = &identity.pool_id {
            let (_, count) = pool_sources.entry(pool_id.clone()).or_insert((source, 0));
            *count = count
                .checked_add(1)
                .expect("pool registration count overflow");
        }
        Ok(RunningRegistration(state))
    }

    fn end(&mut self, running: RunningRegistration, now: Instant) -> Option<EndedRegistration> {
        let registration = running.0;
        let key = registration.identity.registration_key();
        self.registrations_by_id
            .get(&key)
            .filter(|current| Arc::ptr_eq(&current.state, &registration))?;

        let removed = self
            .registrations_by_id
            .remove(&key)
            .expect("exact registration should remain present until removal");

        self.remove_advertised_targets(
            &registration.identity.routing_key,
            match &removed.models {
                RegisteredModelState::Stable(models)
                | RegisteredModelState::Applying {
                    advertised: models, ..
                } => models,
            },
            now,
        );
        let cleanup_model_ids = removed.models.cleanup_model_ids();
        if let Some(pool_id) = &registration.identity.pool_id
            && let Entry::Occupied(mut sources) = self.pool_sources.entry(pool_id.clone())
        {
            let (source, count) = sources.get_mut();
            debug_assert_eq!(
                *source, removed.source,
                "pool source must match its records"
            );
            *count = count.saturating_sub(1);
            if *count == 0 {
                sources.remove();
            }
        }

        let cluster_key = RegistrationClusterKey::of(&registration.identity);
        let Entry::Occupied(mut cluster_entry) = self.active_clusters.entry(cluster_key) else {
            panic!("live registration must retain its active cluster generation");
        };

        let cluster = cluster_entry.get_mut();
        assert!(
            Arc::ptr_eq(&cluster.generation, &registration.cluster_generation),
            "active cluster entry must match exact registration generation"
        );
        if cluster.registration_count == 1 {
            cluster.generation.retire();
            cluster_entry.remove();
        } else {
            cluster.registration_count = cluster
                .registration_count
                .checked_sub(1)
                .expect("registration cluster generation count underflow");
        }

        Some(EndedRegistration {
            registration,
            cleanup_model_ids,
        })
    }
    fn running_record_mut(
        &mut self,
        registration: &Arc<RegistrationGeneration>,
    ) -> &mut RegistrationRecord {
        let record = self
            .registrations_by_id
            .get_mut(&registration.identity.registration_key())
            .expect("running registration must remain indexed during model update");
        assert!(
            Arc::ptr_eq(&record.state, registration),
            "model update must target the exact running registration"
        );
        record
    }

    fn add_advertised_targets(
        &mut self,
        routing_key: &Option<String>,
        model_ids: &BTreeSet<String>,
    ) {
        for model_id in model_ids {
            let target = RoutingTargetKey::new(routing_key.clone(), model_id);
            self.recently_advertised.remove(&target);
            let advertiser_count = self.advertised_targets.entry(target).or_default();
            *advertiser_count = advertiser_count
                .checked_add(1)
                .expect("registered target advertiser count overflow");
        }
    }

    fn remove_advertised_targets(
        &mut self,
        routing_key: &Option<String>,
        model_ids: &BTreeSet<String>,
        now: Instant,
    ) {
        let mut retired = Vec::new();
        for model_id in model_ids {
            let target = RoutingTargetKey::new(routing_key.clone(), model_id);
            let advertiser_count = self.advertised_targets.get_mut(&target).unwrap_or_else(|| {
                panic!("registered target advertiser removed without active membership")
            });
            *advertiser_count = advertiser_count
                .checked_sub(1)
                .expect("registered target advertiser count underflow");
            if *advertiser_count == 0 {
                self.advertised_targets.remove(&target);
                retired.push(target);
            }
        }
        self.remember_retired_targets(retired, now);
    }

    fn remember_retired_targets(&mut self, targets: Vec<RoutingTargetKey>, now: Instant) {
        if targets.is_empty() {
            return;
        }
        let Some(expires_at) = now
            .checked_add(self.deregistered_model_grace)
            .filter(|expires_at| now < *expires_at)
        else {
            return;
        };
        self.recently_advertised
            .retain(|_, retained_until| now < *retained_until);
        self.recently_advertised
            .extend(targets.into_iter().map(|target| (target, expires_at)));
    }
}

#[cfg(test)]
pub(crate) fn test_registration_generation(
    identity: RegistrationIdentity,
) -> Arc<RegistrationGeneration> {
    test_registration_generation_in_cluster(
        identity,
        Arc::new(RegistrationClusterGeneration::default()),
    )
}

#[cfg(test)]
pub(super) fn test_registration_generation_in_cluster(
    identity: RegistrationIdentity,
    cluster_generation: Arc<RegistrationClusterGeneration>,
) -> Arc<RegistrationGeneration> {
    Arc::new(RegistrationGeneration {
        identity,
        cluster_generation,
        tunnel_connections: RegistrationConnections::new(),
    })
}
