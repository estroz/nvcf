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

use scc::HashMap as SccHashMap;
use std::collections::{BTreeSet, HashSet};
use std::sync::Arc;
use std::sync::atomic::AtomicUsize;
use std::time::{Duration, Instant};
use tonic::Status;
use tracing::warn;

use crate::drains::Drains;
use crate::metrics::StargateMetrics;
use stargate_proto::pb::{InferenceServerRegistration, InferenceServerStatus, ModelStats};

mod cluster_snapshots;
mod clusters;
mod keys;
mod pool_drains;
mod pool_tunnels;
mod pool_view;
mod registration;
mod relay_state;
mod reservations;
mod snapshots;
mod view_age;

pub use keys::RoutingTargetKey;
pub use snapshots::{RoutedClusterSnapshot, RoutedInferenceServerSnapshot};
pub(crate) use snapshots::{RoutingTargetSnapshot, SelectedRoutedCluster};

pub(crate) use keys::{RegistrationIdentity, RegistrationKey};
pub(crate) use pool_drains::{PoolDrain, PoolReport};
pub(crate) use pool_view::{
    AdmitRefusal, AdmittedMember, AttachedProxy, CoverageReportInput, LeaseTicket, MemberAdmission,
    MemberAnnouncement, MemberEnd, PoolMember, PoolProxy, PoolView, ProxyAdmission, ProxySlot,
    RegistrationBlock, ReplicaRole, TombstoneTicket, WITHDRAWN_REFUSAL_PREFIX, WithdrawFence,
};
pub use registration::DEFAULT_DEREGISTERED_MODEL_GRACE;
#[cfg(test)]
pub(crate) use registration::test_registration_generation;
pub(crate) use registration::{RegistrationGeneration, RunningRegistration};
pub(crate) use relay_state::{BackendIdentity, Receipt, unix_ms};
pub(crate) use reservations::RoutingReservation;
pub use reservations::apply_reservation;
pub(crate) use view_age::VIEW_SIGNALS;
#[cfg(test)]
pub(crate) use view_age::{Observation, ViewObservations};

#[cfg(test)]
use snapshots::RoutingTargetState;

#[derive(Debug, Default)]
pub struct StargateState {
    registrations: registration::RegistrationRegistry,
    routing: clusters::RoutingLifecycle,
    /// Pools that are members through their relays' control streams, and the proxy tunnels
    /// attached to them (D-SG-08, D-PRL-09).
    pools: PoolView,
    /// The replica's drain set (D-SG-23); disabled unless the runtime configures a source.
    drains: Drains,
}

impl StargateState {
    pub(crate) fn forget_load_balancer_instance(
        &self,
        target: &RoutingTargetKey,
        definition: &crate::load_balancer::LoadBalancerDefinition,
    ) {
        self.routing
            .forget_load_balancer_instance(target, definition);
    }

    pub fn new() -> Self {
        Self::default()
    }

    pub fn new_with_metrics(metrics: Arc<StargateMetrics>) -> Self {
        Self {
            registrations: registration::RegistrationRegistry::default(),
            routing: clusters::RoutingLifecycle::new(Some(metrics.clone())),
            pools: PoolView::new(Some(metrics)),
            drains: Drains::disabled(),
        }
    }

    // D-SG-23 (SRD MDL-07, DSC-11): every control session reads its member's drain from here.
    /// Uses `drains` as the replica's drain set.
    pub(crate) fn with_drains(mut self, drains: Drains) -> Self {
        self.pools.set_drains(drains.clone());
        self.drains = drains;
        self
    }

    /// The replica's drain set (D-SG-23).
    pub(crate) fn drains(&self) -> &Drains {
        &self.drains
    }

    /// How long a model stays known (`503`, not `404`) after its last backend leaves; zero disables.
    pub fn with_deregistered_model_grace(mut self, grace: Duration) -> Self {
        self.registrations = registration::RegistrationRegistry::new(grace);
        self
    }

    /// Begins a registration from the gRPC registration stream.
    ///
    /// A projected pool that is in the pool view (it has control-stream members, or its lease
    /// runs) is refused: a pool uses one membership path at a time. So is one whose withdrawal
    /// tombstone is held (D-PRL-02). Legacy registrations carry no pool ID and are never fenced.
    pub(crate) fn begin_registration(
        &self,
        identity: &RegistrationIdentity,
    ) -> Result<RunningRegistration, Status> {
        let source = registration::RegistrationSource::Registration;
        let Some(pool_id) = identity.pool_id.as_deref() else {
            return self.registrations.begin_registration(identity, source);
        };
        // D-SG-30 (SRD PSA-13, MDL-06): one membership path per pool; checked and claimed
        // under the pool view's lock. D-PRL-02 (SRD PRL-02): a withdrawn pool stays out of the
        // registration path while its tombstone is held (the stream has no declaration
        // generation to show a newer declaration).
        match self.pools.begin_unless_blocked(pool_id, || {
            self.registrations.begin_registration(identity, source)
        }) {
            Ok(begun) => begun,
            Err(RegistrationBlock::InView) => {
                warn!(
                    inference_server_id = %identity.inference_server_id,
                    pool_id = %pool_id,
                    "pool is a member through the control stream; denying registration"
                );
                Err(Status::failed_precondition(
                    "pool already registers over the control stream",
                ))
            }
            Err(RegistrationBlock::Withdrawn(generation)) => {
                let message = match generation {
                    Some(generation) => {
                        format!("{WITHDRAWN_REFUSAL_PREFIX} at generation {generation}")
                    }
                    None => format!("{WITHDRAWN_REFUSAL_PREFIX} without a generation"),
                };
                warn!(
                    inference_server_id = %identity.inference_server_id,
                    pool_id = %pool_id,
                    generation = ?generation,
                    "pool was withdrawn; denying registration while its tombstone is held"
                );
                Err(Status::failed_precondition(message))
            }
        }
    }

    /// The pool view's member table (D-SG-08).
    pub(crate) fn pools(&self) -> &PoolView {
        &self.pools
    }

    // D-SG-08 (SRD DSC-06, DSC-07, PRL-02), D-SG-30 (SRD PSA-13): admission of a control-stream
    // member; the registration-path check runs under the pool view's lock.
    /// Admits a pool relay replica as a member of its pool. See [`PoolView::admit`].
    pub(crate) fn admit_pool_member(
        &self,
        admission: MemberAdmission<'_>,
    ) -> Result<AdmittedMember, AdmitRefusal> {
        self.pools.admit(admission, |pool_id| {
            self.registrations
                .has_pool_source(pool_id, registration::RegistrationSource::Registration)
        })
    }

    /// Whether `pool_id` has live registrations from the gRPC registration stream.
    // D-SG-30 (SRD PSA-13, MDL-06): a pool on the registration path cannot use the control
    // stream at the same time.
    pub(crate) fn pool_uses_registration_stream(&self, pool_id: &str) -> bool {
        self.registrations
            .has_pool_source(pool_id, registration::RegistrationSource::Registration)
    }

    // D-PRL-09 (SRD PRL-04), D-SG-07 (SRD PRL-04): one backend per proxy replica, in the pool's
    // cluster.
    /// Begins the registration of an attached proxy replica (the control-stream path: its pool
    /// was announced by a relay's control stream): one backend for the replica in the cluster
    /// `identity.cluster_id` (the pool ID).
    pub(crate) fn begin_control_stream_registration(
        &self,
        identity: &RegistrationIdentity,
    ) -> Result<RunningRegistration, Status> {
        self.registrations
            .begin_registration(identity, registration::RegistrationSource::ControlStream)
    }

    // D-SEC-03 (SRD PSA-02, PSA-06): make-before-break hands the registration over.
    /// Ends `proxy`'s attachment for `reason` and returns its registration, still running, for
    /// a newer tunnel of the same replica to take over (a rotation); `None` when it had none.
    pub(crate) async fn take_pool_proxy_registration(
        &self,
        proxy: &PoolProxy,
        reason: MemberEnd,
    ) -> Option<RunningRegistration> {
        proxy.take(reason).await
    }

    /// Ends `proxy`'s attachment for `reason` and removes its routes. Returns its registration
    /// generation, for the caller to retire its tunnel; `None` when it had no registration (it
    /// was still pending or had already ended).
    pub(crate) async fn end_pool_proxy(
        &self,
        proxy: &PoolProxy,
        reason: MemberEnd,
    ) -> Option<Arc<RegistrationGeneration>> {
        let running = proxy.take(reason).await?;
        let generation = running.generation();
        self.end_registration(running).await;
        Some(generation)
    }

    /// Ends `running` and removes its routes. Returns the model ids that were
    /// routable through this registration so callers can report routing impact.
    pub(crate) async fn end_registration(&self, running: RunningRegistration) -> BTreeSet<String> {
        let Some(ended) = self.registrations.end_registration(running, Instant::now()) else {
            return BTreeSet::new();
        };

        let registration = ended.registration;
        let model_ids = ended.cleanup_model_ids;
        let targets: HashSet<RoutingTargetKey> = model_ids
            .iter()
            .map(|model_id| {
                RoutingTargetKey::new(registration.identity.routing_key.clone(), model_id)
            })
            .collect();
        self.routing
            .remove_inference_server_targets(&registration, &targets)
            .await;
        model_ids
    }

    /// Applies an update as if it had just been received.
    #[cfg(test)]
    pub(crate) async fn apply_registration_update(
        &self,
        running: &RunningRegistration,
        update: &InferenceServerRegistration,
        reverse_connected: bool,
        rtt: Option<Duration>,
    ) {
        self.apply_received_registration_update(
            running,
            update,
            reverse_connected,
            rtt,
            Instant::now(),
        )
        .await;
    }

    /// Applies an update received from the registration stream at
    /// `received_at`. Reservations compare that receipt time, not the later
    /// apply time, with their soft expiry.
    pub(crate) async fn apply_received_registration_update(
        &self,
        running: &RunningRegistration,
        update: &InferenceServerRegistration,
        reverse_connected: bool,
        rtt: Option<Duration>,
        received_at: Instant,
    ) {
        let registration = running.generation();
        let identity = &registration.identity;
        let routing_key = &identity.routing_key;

        // Publish the full heartbeat membership before per-target awaits while
        // retaining the cleanup union until every routing mutation commits.
        let current_models: BTreeSet<String> = update.models.keys().cloned().collect();
        let removed_models = self.registrations.begin_advertised_model_update(
            running,
            current_models,
            Instant::now(),
        );
        let removed_targets: HashSet<RoutingTargetKey> = removed_models
            .iter()
            .map(|model_id| RoutingTargetKey::new(routing_key.clone(), model_id))
            .collect();
        self.routing
            .remove_inference_server_targets(&registration, &removed_targets)
            .await;

        for (model_id, model) in &update.models {
            // Identical stats across consecutive updates are expected because
            // heartbeat sends carry full registration snapshots.
            let target = RoutingTargetKey::new(routing_key.clone(), model_id);
            let stats = model.stats.clone().unwrap_or_default();
            let model_status = InferenceServerStatus::try_from(model.status)
                .unwrap_or(InferenceServerStatus::Unknown);
            // D-SG-09 (SRD SEL-01): a model is routable through a backend only when the backend
            // is active for it, is connected, reports stats for it and has a measured RTT (below);
            // any other state removes the backend from the model's candidates.
            let effective_status = if identity.reverse_tunnel && !reverse_connected {
                InferenceServerStatus::Inactive
            } else if model.stats.is_none() {
                warn!(
                    inference_server_id = %identity.inference_server_id,
                    model_id = %model_id,
                    "missing model stats in registration; setting model status to inactive"
                );
                InferenceServerStatus::Inactive
            } else {
                model_status
            };

            if effective_status == InferenceServerStatus::Active {
                let Some(current_rtt) = rtt else {
                    warn!(
                        inference_server_id = %identity.inference_server_id,
                        model_id = %model_id,
                        "active model registration missing connection RTT; skipping routing update"
                    );
                    self.routing
                        .remove_inference_server_from_target(&registration, &target)
                        .await;
                    continue;
                };
                self.routing
                    .upsert_inference_server_target(
                        &target,
                        RoutedInferenceServerSnapshot::new(
                            registration.clone(),
                            stats,
                            current_rtt,
                            Instant::now(),
                            effective_status,
                        )
                        .with_update_received_at(received_at),
                    )
                    .await;
            } else {
                self.routing
                    .remove_inference_server_from_target(&registration, &target)
                    .await;
            }
        }

        self.registrations.finish_advertised_model_update(running);
    }

    /// Returns active snapshots for a `(routing_key, model_id)` pair for proxy load balancing.
    pub async fn candidates_for_target(
        &self,
        target: &RoutingTargetKey,
    ) -> Vec<RoutedInferenceServerSnapshot> {
        self.routing.candidates_for_target(target).await
    }

    pub async fn cluster_candidates_for_target(
        &self,
        target: &RoutingTargetKey,
    ) -> Vec<RoutedClusterSnapshot> {
        self.routing.cluster_candidates_for_target(target).await
    }

    pub(crate) async fn routing_target_snapshot(
        &self,
        target: &RoutingTargetKey,
    ) -> Option<RoutingTargetSnapshot> {
        self.routing.routing_target_snapshot(target).await
    }

    pub fn has_registered_model_for_target(&self, target: &RoutingTargetKey) -> bool {
        self.registrations
            .has_registered_model_for_target(target, Instant::now())
    }

    pub async fn list_active_models(
        &self,
        routing_key: Option<&str>,
        model_ids: &[String],
    ) -> Vec<String> {
        self.routing
            .list_active_models(routing_key, model_ids)
            .await
    }

    pub(crate) async fn list_active_models_for_debug(&self) -> Vec<String> {
        self.routing.list_active_models_for_debug().await
    }

    /// Returns the total number of active backends across all routing targets.
    /// Called by the startup warmup stabilization sampler once per sample interval.
    pub async fn total_active_backend_count(&self) -> usize {
        self.routing.total_active_backend_count().await
    }

    /// Looks up a registered reverse-tunnel server during QUIC handshake validation, returning its auth-derived routing key for comparison with handshake auth; returns `None` for missing or direct registrations.
    /// `pool_id` is the handshake's authenticated pool (`None` for legacy
    /// tokens): a handshake finds only registrations made by the same
    /// principal, and only ones the registration stream made (a control-stream
    /// member's registration is owned by its own tunnel).
    // D-SEC-05 (SRD PSA-09): a tunnel attaches only to its own pool's registration.
    // D-SG-30 (SRD PSA-13, MDL-06): one membership path per pool also covers tunnels.
    pub(crate) fn reverse_tunnel_registration(
        &self,
        pool_id: Option<&str>,
        inference_server_id: &str,
    ) -> Option<Arc<RegistrationGeneration>> {
        self.registrations
            .reverse_tunnel_registration(pool_id, inference_server_id)
    }
}

#[cfg(test)]
mod tests;
