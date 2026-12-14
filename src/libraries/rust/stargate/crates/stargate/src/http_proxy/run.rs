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

use std::collections::HashSet;
use std::sync::Arc;
use std::time::{Duration, Instant};

use axum::body::Body;
use axum::http::{HeaderMap, Method, StatusCode};
use axum::response::Response;
use tracing::Span;

use crate::load_balancer::{
    LoadBalancerAlgorithmResolution, LoadBalancerCandidateSelection, LoadBalancerDecision,
    LoadBalancerRequest, drain_admits,
};
use crate::metrics::StargateMetrics;
use crate::routing_state::{
    RegistrationKey, RoutedClusterSnapshot, RoutedInferenceServerSnapshot, RoutingTargetKey,
    RoutingTargetSnapshot, SelectedRoutedCluster,
};

use super::ProxyAppState;
use super::attempt::{ProxyAttemptCounters, ProxyAttemptOutcome};
use super::deadline::FirstByteDeadline;
use super::request::ProxyRequestInputs;
use super::retry::ReplayableRequestBody;
use super::routing::{
    NoRoutingChoiceAction, NoRoutingChoiceInputs, NoRoutingFinalization,
    NoRoutingFinalizationContext, classify_no_routing_choice, eligible_cluster_candidate_count,
    finalize_no_routing_choice, input_work_admission_rejection_reason,
    input_work_admission_rejection_response, routing_retry_deadline, routing_wait_deadline,
    routing_wait_delay, should_retry_routing, sleep_before_routing_retry,
};
use super::scope::{RequestScope, RoutingScopes};
use super::trace::{RoutingTraceFields, record_routing_to_span};

pub(super) struct PreparedProxyRequest {
    pub(super) request_inputs: ProxyRequestInputs,
    pub(super) lb_resolution: LoadBalancerAlgorithmResolution,
    pub(super) endpoint_name: &'static str,
    pub(super) method: Method,
    pub(super) path_and_query: String,
    pub(super) forwarded_headers: HeaderMap,
    /// No retry of a refused or failed attempt starts after this instant: the first-byte
    /// deadline, or earlier by the legacy retry budget (`retry::retry_budget_deadline`).
    pub(super) retry_deadline: Option<Instant>,
    pub(super) request_start: Instant,
    /// D-PERF-01 (SRD PER-01): when the `x-max-wait-ms` routing budget starts:
    /// `request_start`, or the end of the body prefetch for requests that
    /// `body_inspection` reads before placement, so a slow upload is not
    /// charged to the wait for capacity.
    pub(super) wait_budget_start: Instant,
    pub(super) replay_body: ReplayableRequestBody,
    /// The upstream that `auth::upstream` verified, `None` when upstream authentication is off.
    /// D-API-02 (SRD ING-11): its identity salts the conversation key of a request without
    /// `x-caller-account`.
    pub(super) upstream_caller: Option<crate::auth::upstream::UpstreamCaller>,
    /// D-SG-10 (SRD SEL-02): the request's routing scope; filters candidates on every attempt
    /// when `ProxyAppState::routing_scopes` is set.
    pub(super) routing_scope: RequestScope,
    /// D-SG-03 (SRD ING-09): the request's first-byte deadline; every wait and attempt ends by
    /// it, and each attempt sends it to the pool proxy (`deadline`).
    pub(super) first_byte_deadline: FirstByteDeadline,
}

pub(super) struct ProxyRequestRun<'a> {
    pub(super) app: &'a ProxyAppState,
    pub(super) request: PreparedProxyRequest,
    routing_started_at: Option<Instant>,
    routing_retry_deadline: Option<Instant>,
    routing_wait_deadline: Instant,
    routing_retry_attempts: u64,
    /// Backends that failed this run, by registration key: replica IDs are
    /// scoped per pool, so a bare ID could exclude other pools' replicas.
    // D-SEC-05 (SRD PSA-09): retry exclusion is scoped by pool like registrations.
    pub(super) failed_backend_ids: HashSet<RegistrationKey>,
    failed_cluster_ids: HashSet<String>,
    /// Clusters this request already hopped to a sibling replica in, after a replica-level
    /// refusal (D-SG-04): a second such refusal in the cluster excludes it.
    pub(super) sibling_hops: HashSet<String>,
    /// The clusters placement must not use in this routing attempt: the failed ones, and the
    /// pools a drain closes to this request (D-SG-23).
    routing_exclusions: HashSet<String>,
    pub(super) attempt_counters: ProxyAttemptCounters,
    pub(super) last_attempt_capacity_rejected: bool,
    routing_capacity_rejected: bool,
}

impl<'a> ProxyRequestRun<'a> {
    pub(super) fn new(app: &'a ProxyAppState, request: PreparedProxyRequest) -> Self {
        // D-SG-03 (SRD ING-09): placement waits end at the wait budget, and never after the
        // first-byte deadline.
        let first_byte_deadline = request.first_byte_deadline.at;
        let routing_retry_deadline = routing_retry_deadline(
            request.wait_budget_start,
            request.request_inputs.max_wait_ms,
        )
        .map(|deadline| deadline.min(first_byte_deadline));
        let routing_wait_deadline = routing_wait_deadline(
            request.wait_budget_start,
            request.request_inputs.max_wait_ms,
        )
        .min(first_byte_deadline);
        Self {
            app,
            request,
            routing_started_at: Some(Instant::now()),
            routing_retry_deadline,
            routing_wait_deadline,
            routing_retry_attempts: 0,
            failed_backend_ids: HashSet::new(),
            failed_cluster_ids: HashSet::new(),
            sibling_hops: HashSet::new(),
            routing_exclusions: HashSet::new(),
            attempt_counters: ProxyAttemptCounters::default(),
            last_attempt_capacity_rejected: false,
            routing_capacity_rejected: false,
        }
    }

    pub(super) async fn execute(mut self) -> Result<Response<Body>, StatusCode> {
        loop {
            if let Some(response) = self.run_routing_attempt().await {
                return response;
            }
        }
    }

    fn excluded_cluster_ids(&self) -> Option<&HashSet<String>> {
        (!self.routing_exclusions.is_empty()).then_some(&self.routing_exclusions)
    }

    // D-SG-09 (SRD SEL-01), D-SG-23 (SRD MDL-07, UC-3): a draining pool takes no new
    // conversation from any placement path, and only continuing turns until its deadline.
    // D-SG-10 (SRD SEL-02, UC-5): every attempt, retries included, excludes the pools outside
    // the request's scope, so a retry never widens it.
    /// Recomputes the exclusions of this routing attempt from `candidates`: the failed clusters,
    /// every candidate a drain closes to this request (`drain_admits`), and, with scope
    /// enforcement on, every candidate outside the request's routing scope. Every algorithm
    /// honours exclusions, so no fallback or keyless path reaches an excluded pool. Returns how
    /// many candidates are in scope (all of them without enforcement).
    fn refresh_routing_exclusions(
        &mut self,
        candidates: &[RoutedClusterSnapshot],
        penalised_clusters: &HashSet<String>,
    ) -> usize {
        self.routing_exclusions.clone_from(&self.failed_cluster_ids);
        let continuing_turn = self.request.request_inputs.continuing_turn;
        let registry = self
            .app
            .routing_scopes
            .as_ref()
            .map(|scopes| scopes.snapshot());
        let scope = self.request.routing_scope.name.as_str();
        let mut in_scope = 0;
        for candidate in candidates {
            let candidate_in_scope = registry.as_ref().is_none_or(|registry| {
                RoutingScopes::pool_in_scope(registry, &candidate.cluster_id, scope)
            });
            in_scope += usize::from(candidate_in_scope);
            if !candidate_in_scope || !drain_admits(candidate, continuing_turn) {
                self.routing_exclusions.insert(candidate.cluster_id.clone());
            }
        }
        // D-SG-15 (SRD SEL-11): a pool whose every replica refused within the penalty window is
        // left out, unless that would leave no pool to try: the last replica of the only
        // eligible pool is used rather than refused.
        if !penalised_clusters.is_empty() {
            let mut with_penalties = self.routing_exclusions.clone();
            with_penalties.extend(penalised_clusters.iter().cloned());
            if eligible_cluster_candidate_count(candidates, Some(&with_penalties)) > 0 {
                self.routing_exclusions = with_penalties;
            }
        }
        in_scope
    }

    // `&mut self` keeps the request future `Send`: the run state is not `Sync`.
    // D-SG-10 (SRD SEL-02): a pool outside the request's scope is never an untried cluster.
    pub(super) async fn has_untried_cluster(&mut self, current_cluster_id: &str) -> bool {
        let registry = self
            .app
            .routing_scopes
            .as_ref()
            .map(|scopes| scopes.snapshot());
        self.app
            .state
            .routing_target_snapshot(&self.request.request_inputs.target)
            .await
            .is_some_and(|snapshot| {
                let continuing_turn = self.request.request_inputs.continuing_turn;
                let scope = self.request.routing_scope.name.as_str();
                snapshot.clusters().iter().any(|candidate| {
                    candidate.cluster_id != current_cluster_id
                        && !self.failed_cluster_ids.contains(&candidate.cluster_id)
                        && drain_admits(candidate, continuing_turn)
                        && registry.as_ref().is_none_or(|registry| {
                            RoutingScopes::pool_in_scope(registry, &candidate.cluster_id, scope)
                        })
                })
            })
    }

    fn load_balancer_request(&self) -> LoadBalancerRequest<'_> {
        let request_inputs = &self.request.request_inputs;
        LoadBalancerRequest {
            routing_target: &request_inputs.target,
            cache_affinity_key: request_inputs.cache_affinity_key.as_deref(),
            input_tokens: Some(request_inputs.input_tokens),
            priority: request_inputs.priority,
            received_at: self.request.request_start,
            request_slo: request_inputs.request_slo_ms.map(Duration::from_millis),
            excluded_cluster_ids: self.excluded_cluster_ids(),
            last_cluster: Some(&request_inputs.last_cluster),
            conversation_key: request_inputs.conversation_key,
            continuing_turn: request_inputs.continuing_turn,
        }
    }

    // D-SG-18 (SRD OVL-10): a request is dispatched or refused by its own routing attempts, at
    // arrival and after each refused attempt; Stargate has no request buffer, so nothing is
    // held for a higher-priority arrival, and no placement path cancels accepted work. (Priority
    // therefore orders nothing among waiting requests; each polls the load policy on its own.)
    async fn run_routing_attempt(&mut self) -> Option<Result<Response<Body>, StatusCode>> {
        self.routing_capacity_rejected = false;
        let target_snapshot = self
            .app
            .state
            .routing_target_snapshot(&self.request.request_inputs.target)
            .await;
        let candidates = target_snapshot
            .as_ref()
            .map(|snapshot| snapshot.clusters())
            .unwrap_or_default();
        let num_candidates = candidates.len();
        let penalised = self
            .app
            .replica_penalties
            .active_for(&self.request.request_inputs.target.model_id);
        let penalised_clusters = target_snapshot
            .as_ref()
            .map(|snapshot| snapshot.fully_penalised_clusters(&penalised))
            .unwrap_or_default();
        let in_scope = self.refresh_routing_exclusions(candidates, &penalised_clusters);
        if num_candidates > 0 && in_scope == 0 {
            return Some(self.refuse_out_of_scope());
        }
        let eligible_candidate_count =
            eligible_cluster_candidate_count(candidates, self.excluded_cluster_ids());
        if eligible_candidate_count == 0 {
            return self.resolve_no_routing_choice(num_candidates, 0).await;
        }
        let decision = {
            let lb_request = self.load_balancer_request();
            let lb_config = self.request.lb_resolution.config();
            if let Some(limit_seconds) = lb_config.max_input_work_seconds
                && let Some(reason) = input_work_admission_rejection_reason(
                    lb_config,
                    &lb_request,
                    candidates,
                    limit_seconds,
                )
            {
                return Some(Ok(input_work_admission_rejection_response(
                    self.app.metrics.as_ref(),
                    &self.request.request_inputs.target,
                    reason,
                )));
            }
            target_snapshot
                .as_ref()
                .map_or(LoadBalancerDecision::Unavailable, |snapshot| {
                    self.app.lb_router.decide_with_algorithm_resolution(
                        snapshot.load_balancers(),
                        &lb_request,
                        candidates,
                        &self.request.lb_resolution,
                    )
                })
        };
        // Before any wait or rejection, so a request that times out or is
        // rejected still carries its session state.
        crate::load_balancer::record_session_state(&self.request.request_inputs.last_cluster);

        if let LoadBalancerDecision::Wait(remaining) = decision
            && let Some(delay) =
                routing_wait_delay(remaining, Some(self.routing_wait_deadline), Instant::now())
        {
            self.routing_retry_attempts += 1;
            Span::current().record("routing.retry_attempts", self.routing_retry_attempts);
            tracing::debug!(
                remaining_ms = remaining.as_millis() as u64,
                "waiting for routing bucket eligibility"
            );
            tokio::time::sleep(delay).await;
            return None;
        }
        let Some(choice) = decision.selected() else {
            self.routing_capacity_rejected = true;
            return self
                .resolve_no_routing_choice(num_candidates, eligible_candidate_count)
                .await;
        };
        let selected_cluster = SelectedClusterRun::new(
            target_snapshot.expect("a selected candidate must come from a routing target snapshot"),
            self.request.lb_resolution.selection(choice),
            self.request.request_inputs.priority,
        );
        self.run_selected_cluster(&selected_cluster).await
    }

    async fn run_selected_cluster(
        &mut self,
        selected_cluster: &SelectedClusterRun,
    ) -> Option<Result<Response<Body>, StatusCode>> {
        let mut chosen = self.select_unfailed_backend(selected_cluster)?;
        selected_cluster.record_selection_metrics(
            self.app.metrics.as_ref(),
            &self.request.request_inputs.target,
        );
        crate::load_balancer::record_session_selection(
            self.app.metrics.as_ref(),
            self.request.lb_resolution.config(),
            &selected_cluster.routing_algorithm,
            &self.request.request_inputs.request_id,
            &self.request.request_inputs.target,
            &self.request.request_inputs.last_cluster,
            &selected_cluster.cluster.snapshot().cluster_id,
            selected_cluster.selection.choice.rank_depth,
        );
        let comparator = self.request.lb_resolution.config().comparator();

        loop {
            self.record_routing_selection(RoutingTraceFields {
                routing_algorithm: &selected_cluster.routing_algorithm,
                requested_algorithm: selected_cluster.selection.requested_algorithm.as_deref(),
                num_candidates: selected_cluster.num_candidates,
                rank_depth: selected_cluster.selection.choice.rank_depth,
                selected_after_kv_free_tokens_skip: selected_cluster
                    .selection
                    .choice
                    .selected_after_kv_free_tokens_skip,
                comparator,
                placement: selected_cluster.selection.choice.placement,
                cluster: selected_cluster.cluster.snapshot(),
                chosen: &chosen,
            });

            let outcome = self.run_proxy_attempt(selected_cluster, &chosen).await;
            match outcome {
                ProxyAttemptOutcome::ReturnFinal(response) => return Some(Ok(response)),
                ProxyAttemptOutcome::ProxyError(status) => return Some(Err(status)),
                ProxyAttemptOutcome::RetrySameBackend(retry_backend) => chosen = retry_backend,
                ProxyAttemptOutcome::RetryAlternateBackend(registration_key) => {
                    self.failed_backend_ids.insert(registration_key);
                    chosen = self.select_unfailed_backend(selected_cluster)?;
                }
                // D-SG-04 (SRD ING-08, SEL-08): at most one sibling hop per pool for a
                // replica-level refusal; when the sibling refuses too, the pool is excluded and
                // the request moves to another pool, so a pool whose replicas all refuse (none
                // admits the model yet) cannot spend the whole attempt bound.
                ProxyAttemptOutcome::RetrySiblingAfterRefusal(registration_key) => {
                    self.failed_backend_ids.insert(registration_key);
                    let cluster_id = selected_cluster.cluster.snapshot().cluster_id.clone();
                    if !self.sibling_hops.insert(cluster_id.clone()) {
                        self.failed_cluster_ids.insert(cluster_id);
                        return None;
                    }
                    chosen = self.select_unfailed_backend(selected_cluster)?;
                }
                ProxyAttemptOutcome::RetryAlternateCluster(cluster_id) => {
                    self.failed_cluster_ids.insert(cluster_id);
                    return None;
                }
            }
        }
    }

    // D-SG-04 (SRD ING-08, SEL-08): a refusal retried on a sibling (queue mismatch, a draining
    // replica) tries the cluster's other backends first; when none is left, the cluster is
    // excluded and the request moves to another cluster (pool) through a new routing attempt.
    /// The next backend of `selected_cluster` that has not failed this request. With none left,
    /// marks the cluster failed and returns `None`, so routing picks another cluster.
    fn select_unfailed_backend(
        &mut self,
        selected_cluster: &SelectedClusterRun,
    ) -> Option<Arc<RoutedInferenceServerSnapshot>> {
        // D-SG-15 (SRD SEL-11): a replica that refused lately is picked only when no other
        // unfailed replica of the pool is left.
        let penalised = self
            .app
            .replica_penalties
            .active_for(&self.request.request_inputs.target.model_id);
        let chosen = selected_cluster
            .cluster
            .select_backend_avoiding(&self.failed_backend_ids, &penalised);
        if chosen.is_none() {
            self.failed_cluster_ids
                .insert(selected_cluster.cluster.snapshot().cluster_id.clone());
        }
        chosen
    }

    // D-SG-10 (SRD SEL-02, UC-5): no pool of the model in scope is a refusal, never a widening.
    /// The answer when the model has pools but none is in the request's routing scope: the
    /// model is not routable in that scope, `404 no_eligible_candidates` (the alias of the SDD's
    /// `model_not_routable`), the same answer as a model with no pool at all, so the refusal
    /// does not reveal pools outside the caller's scope. Counted and logged with the scope.
    fn refuse_out_of_scope(&mut self) -> Result<Response<Body>, StatusCode> {
        self.app.input_metrics.record_routing_scope_refusal();
        tracing::warn!(
            request_id = %self.request.request_inputs.request_id,
            routing_key = ?self.request.request_inputs.target.routing_key,
            model_id = %self.request.request_inputs.target.model_id,
            routing_scope = %self.request.routing_scope.name,
            "no pool of the model is in the request's routing scope"
        );
        finalize_no_routing_choice(NoRoutingFinalizationContext {
            metrics: self.app.metrics.as_ref(),
            target: &self.request.request_inputs.target,
            finalization: NoRoutingFinalization::NoCandidatesNotFound,
            failed_backend_count: self.failed_backend_ids.len(),
            failed_cluster_count: self.failed_cluster_ids.len(),
            routing_retry_attempts: self.routing_retry_attempts,
            capacity_rejected: false,
            routing_capacity_rejected: false,
        })
    }

    async fn resolve_no_routing_choice(
        &mut self,
        num_candidates: usize,
        eligible_candidate_count: usize,
    ) -> Option<Result<Response<Body>, StatusCode>> {
        let target_registered = num_candidates == 0
            && self
                .app
                .state
                .has_registered_model_for_target(&self.request.request_inputs.target);

        match classify_no_routing_choice(NoRoutingChoiceInputs {
            num_candidates,
            eligible_candidate_count,
            target_registered,
            failed_backend_count: self.failed_backend_ids.len(),
            failed_cluster_count: self.failed_cluster_ids.len(),
            retry_allowed: should_retry_routing(self.routing_retry_deadline),
        }) {
            NoRoutingChoiceAction::RetryRouting => {
                self.routing_retry_attempts += 1;
                Span::current().record("routing.retry_attempts", self.routing_retry_attempts);
                sleep_before_routing_retry(self.routing_retry_deadline).await;
                None
            }
            NoRoutingChoiceAction::Finalize(finalization) => {
                Some(finalize_no_routing_choice(NoRoutingFinalizationContext {
                    metrics: self.app.metrics.as_ref(),
                    target: &self.request.request_inputs.target,
                    finalization,
                    failed_backend_count: self.failed_backend_ids.len(),
                    failed_cluster_count: self.failed_cluster_ids.len(),
                    routing_retry_attempts: self.routing_retry_attempts,
                    capacity_rejected: self.last_attempt_capacity_rejected,
                    routing_capacity_rejected: self.routing_capacity_rejected,
                }))
            }
        }
    }

    fn record_routing_selection(&mut self, routing: RoutingTraceFields<'_>) {
        let span = Span::current();
        span.record("routing.retry_attempts", self.routing_retry_attempts);
        record_routing_to_span(&span, routing, self.request.lb_resolution.config());
        let Some(routing_started_at) = self.routing_started_at.take() else {
            return;
        };

        self.app
            .metrics
            .routing_duration_seconds(
                self.request.request_inputs.target.routing_key.as_deref(),
                &self.request.request_inputs.target.model_id,
            )
            .observe(routing_started_at.elapsed().as_secs_f64());
    }
}

pub(super) struct SelectedClusterRun {
    pub(super) cluster: SelectedRoutedCluster,
    pub(super) routing_algorithm: String,
    pub(super) selection: LoadBalancerCandidateSelection,
    num_candidates: usize,
    pub(super) expected_queue_ms: Option<u64>,
}

impl SelectedClusterRun {
    pub(super) fn new(
        target_snapshot: RoutingTargetSnapshot,
        selection: LoadBalancerCandidateSelection,
        priority: u32,
    ) -> Self {
        let num_candidates = target_snapshot.clusters().len();
        let cluster = target_snapshot.into_selected_cluster(selection.choice.candidate_index);
        let expected_queue_ms = crate::queue_estimate::queue_time_estimate_ms_for_priority(
            &cluster.snapshot().stats,
            priority,
        );
        Self {
            cluster,
            routing_algorithm: selection.effective_algorithm.to_string(),
            selection,
            num_candidates,
            expected_queue_ms,
        }
    }

    fn record_selection_metrics(&self, metrics: &StargateMetrics, target: &RoutingTargetKey) {
        // D-OBS-03 (SRD OBS-03): first-turn placement labels its own step
        // (hint, home, walk, spill, fallback); rank depth would count a hint
        // at rank 3 as a fallback.
        let selection_class = match self.selection.choice.placement {
            Some(placement) => placement.as_str(),
            None if self.selection.choice.rank_depth > 1 => "fallback",
            None => "primary",
        };
        metrics
            .routing_selections_total(
                target.routing_key.as_deref(),
                &target.model_id,
                &self.routing_algorithm,
                selection_class,
            )
            .inc();
        if self.selection.choice.selected_after_kv_free_tokens_skip {
            metrics
                .routing_kv_free_token_fallback_selections_total(
                    target.routing_key.as_deref(),
                    &target.model_id,
                    &self.routing_algorithm,
                )
                .inc();
        }
    }
}

#[cfg(test)]
mod tests {
    use prometheus::Encoder;
    use stargate_proto::pb::{InferenceServerStatus, ModelStats};

    use super::super::upstream::headers_for_upstream_attempt;
    use super::*;
    use crate::load_balancer::{
        LoadBalancerAlgorithm, LoadBalancerCandidateChoice, LoadBalancerCandidateSelection,
    };
    use crate::routing_state::{
        RegistrationIdentity, RoutedClusterSnapshot, RoutedInferenceServerSnapshot,
        test_registration_generation,
    };

    fn cluster_candidate(cluster_id: &str) -> RoutedClusterSnapshot {
        RoutedClusterSnapshot {
            cluster_id: cluster_id.to_string(),
            stats: ModelStats::default(),
            rtt: Duration::from_millis(1),
            snapshot_updated_at: Instant::now(),
            status: InferenceServerStatus::Active,
            active_backend_count: 1,
            drain_deadline: None,
            region: None,
        }
    }

    fn target() -> RoutingTargetKey {
        RoutingTargetKey::new(Some("tenant-a".to_string()), "model-a")
    }

    fn request_inputs() -> ProxyRequestInputs {
        ProxyRequestInputs {
            request_id: "req-1".to_string(),
            target: target(),
            input_tokens: 128,
            input_tokens_source: crate::http_proxy::inputs::InputTokensSource::Header,
            priority: 0,
            max_wait_ms: None,
            request_timeout_ms: None,
            request_slo_ms: None,
            cache_affinity_key: None,
            routing_algorithm_override: None,
            routing_expression: None,
            last_cluster: Default::default(),
            conversation_key: None,
            continuing_turn: false,
        }
    }

    fn routed_instance_snapshot(
        cluster_id: &str,
        inference_server_id: &str,
    ) -> RoutedInferenceServerSnapshot {
        let registration = test_registration_generation(RegistrationIdentity {
            inference_server_id: inference_server_id.to_string(),
            cluster_id: cluster_id.to_string(),
            inference_server_url: "quic://127.0.0.1:5000".to_string(),
            routing_key: None,
            reverse_tunnel: false,
            pool_id: None,
        });
        RoutedInferenceServerSnapshot {
            registration,
            cluster_id: cluster_id.to_string(),
            inference_server_id: inference_server_id.to_string(),
            inference_server_url: "quic://127.0.0.1:5000".to_string(),
            stats: ModelStats::default(),
            rtt: Duration::from_millis(1),
            snapshot_updated_at: Instant::now(),
            update_received_at: Instant::now(),
            status: InferenceServerStatus::Active,
            reverse_tunnel: false,
        }
    }

    fn metrics_text(metrics: &crate::metrics::StargateMetrics) -> String {
        let metric_families = metrics.registry().gather();
        let mut buffer = Vec::new();
        prometheus::TextEncoder::new()
            .encode(&metric_families, &mut buffer)
            .expect("metrics should encode");
        String::from_utf8(buffer).expect("Prometheus text should be UTF-8")
    }

    fn prepared_request(
        app: &ProxyAppState,
        request_inputs: ProxyRequestInputs,
    ) -> PreparedProxyRequest {
        let headers = HeaderMap::new();
        let lb_resolution = app
            .lb_router
            .resolve_algorithm_override(&request_inputs.target.model_id, None)
            .expect("default load-balancer algorithm should resolve");
        PreparedProxyRequest {
            request_inputs,
            lb_resolution,
            endpoint_name: "chat_completions",
            method: Method::POST,
            path_and_query: "/v1/chat/completions".to_string(),
            forwarded_headers: HeaderMap::new(),
            retry_deadline: None,
            request_start: Instant::now(),
            wait_budget_start: Instant::now(),
            upstream_caller: None,
            routing_scope: Default::default(),
            first_byte_deadline: crate::http_proxy::deadline::FirstByteDeadline::for_test(),
            replay_body: ReplayableRequestBody::new(
                &headers,
                Body::empty(),
                app.retry.max_replay_body_bytes,
            )
            .expect("empty request body should be replayable"),
        }
    }

    #[tokio::test]
    async fn routing_selection_duration_metric_preserves_routing_key_label() {
        let app = super::super::test_support::test_proxy_app_state();
        let mut proxy_run = ProxyRequestRun::new(&app, prepared_request(&app, request_inputs()));
        let cluster = cluster_candidate("cluster-a");
        let chosen = routed_instance_snapshot("cluster-a", "inst-a");

        proxy_run.record_routing_selection(RoutingTraceFields {
            routing_algorithm: "round_robin",
            requested_algorithm: None,
            num_candidates: 1,
            rank_depth: 0,
            selected_after_kv_free_tokens_skip: false,
            comparator: None,
            placement: None,
            cluster: &cluster,
            chosen: &chosen,
        });

        let body = metrics_text(&app.metrics);
        assert!(
            body.contains(
                r#"stargate_routing_duration_seconds_count{model="model-a",routing_key="tenant-a"} 1"#
            ),
            "routing duration metric should include keyed route label, got:\n{body}"
        );
    }

    #[tokio::test]
    async fn selected_cluster_records_selection_metric_labels() {
        let app = super::super::test_support::test_proxy_app_state();
        let target = target();
        let selection = LoadBalancerCandidateSelection {
            choice: LoadBalancerCandidateChoice {
                candidate_index: 0,
                rank_depth: 1,
                selected_after_kv_free_tokens_skip: false,
                placement: None,
            },
            effective_algorithm: LoadBalancerAlgorithm::PowerOfN,
            requested_algorithm: None,
        };
        let selected_cluster = SelectedClusterRun::new(
            RoutingTargetSnapshot::for_test(vec![cluster_candidate("cluster-a")]),
            selection,
            0,
        );

        selected_cluster.record_selection_metrics(app.metrics.as_ref(), &target);

        let body = metrics_text(&app.metrics);
        assert!(
            body.contains(
                r#"stargate_routing_selections_total{algorithm="power-of-n",model="model-a",routing_key="tenant-a",selection="primary"} 1"#
            ),
            "selected cluster should preserve routing selection metric labels, got:\n{body}"
        );
    }

    // D-OBS-03 (SRD OBS-03): a first-turn hint at rank 3 counts as `hint`,
    // not as a rank-depth fallback.
    #[tokio::test]
    async fn first_turn_placement_label_is_the_selection_class() {
        let app = super::super::test_support::test_proxy_app_state();
        let target = target();
        let selection = LoadBalancerCandidateSelection {
            choice: LoadBalancerCandidateChoice {
                candidate_index: 0,
                rank_depth: 3,
                selected_after_kv_free_tokens_skip: false,
                placement: Some(crate::load_balancer::PlacementLabel::Hint),
            },
            effective_algorithm: LoadBalancerAlgorithm::FirstTurnRendezvous,
            requested_algorithm: None,
        };
        SelectedClusterRun::new(
            RoutingTargetSnapshot::for_test(vec![cluster_candidate("cluster-a")]),
            selection,
            0,
        )
        .record_selection_metrics(app.metrics.as_ref(), &target);

        let body = metrics_text(&app.metrics);
        assert!(
            body.contains(
                r#"stargate_routing_selections_total{algorithm="first-turn-rendezvous",model="model-a",routing_key="tenant-a",selection="hint"} 1"#
            ),
            "placement label should be the selection class, got:\n{body}"
        );
    }

    #[tokio::test]
    async fn upstream_expected_queue_header_includes_an_active_reservation() {
        let app = super::super::test_support::test_proxy_app_state();
        let target = target();
        let identity = RegistrationIdentity {
            inference_server_id: "inst-a".to_string(),
            cluster_id: "cluster-a".to_string(),
            inference_server_url: "quic://127.0.0.1:5000".to_string(),
            routing_key: target.routing_key.clone(),
            reverse_tunnel: false,
            pool_id: None,
        };
        let registration = app.state.begin_registration(&identity).unwrap();
        let update = stargate_proto::pb::InferenceServerRegistration {
            inference_server_id: identity.inference_server_id.clone(),
            cluster_id: identity.cluster_id.clone(),
            inference_server_url: identity.inference_server_url.clone(),
            models: std::collections::HashMap::from([(
                target.model_id.clone(),
                stargate_proto::pb::InferenceServerModelRegistration {
                    stats: Some(ModelStats {
                        last_mean_input_tps: 100.0,
                        max_engine_concurrency: 1,
                        queue_time_estimate_ms_by_priority: std::collections::HashMap::from([(
                            0, 0,
                        )]),
                        ..ModelStats::default()
                    }),
                    status: InferenceServerStatus::Active.into(),
                },
            )]),
            reverse_tunnel: false,
        };
        app.state
            .apply_registration_update(
                &registration,
                &update,
                true,
                Some(Duration::from_millis(10)),
            )
            .await;

        let before = app
            .state
            .routing_target_snapshot(&target)
            .await
            .expect("registered backend should be routable")
            .into_selected_cluster(0);
        let _reservation = before
            .reserve_backend(&registration.generation(), 10, 0)
            .expect("active backend should accept reservation");
        let resolution = app
            .lb_router
            .resolve_algorithm_override(&target.model_id, None)
            .unwrap();
        let selected = SelectedClusterRun::new(
            app.state
                .routing_target_snapshot(&target)
                .await
                .expect("target should remain routable"),
            resolution.selection(LoadBalancerCandidateChoice::with_rank_depth_1(0)),
            0,
        );
        let expected_queue_ms = selected
            .expected_queue_ms
            .expect("reservation should contribute a queue estimate");
        assert!(expected_queue_ms > 0);
        let headers = headers_for_upstream_attempt(
            &HeaderMap::new(),
            &tracing::info_span!("reservation_queue_header_test"),
            Some(expected_queue_ms),
            1,
        );

        assert_eq!(
            headers
                .get(stargate_protocol::tunnel_contract::HEADER_STARGATE_EXPECTED_QUEUE_MS)
                .unwrap()
                .to_str()
                .unwrap(),
            expected_queue_ms.to_string()
        );
        app.state.end_registration(registration).await;
    }

    // D-PERF-01 (SRD PER-01): the `x-max-wait-ms` routing budget counts from
    // `wait_budget_start` (the end of a body prefetch), not from arrival.
    #[tokio::test]
    async fn routing_wait_budget_counts_from_wait_budget_start() {
        let app = super::super::test_support::test_proxy_app_state();
        let mut inputs = request_inputs();
        inputs.max_wait_ms = Some(1_000);
        let mut prepared = prepared_request(&app, inputs);
        prepared.request_start = Instant::now()
            .checked_sub(Duration::from_secs(2))
            .expect("the clock is past two seconds");
        prepared.wait_budget_start = Instant::now();

        let run = ProxyRequestRun::new(&app, prepared);

        assert!(should_retry_routing(run.routing_retry_deadline));
        assert!(run.routing_wait_deadline > Instant::now() + Duration::from_millis(500));
    }

    #[tokio::test]
    async fn load_balancer_request_excludes_failed_clusters() {
        let app = super::super::test_support::test_proxy_app_state();
        let mut proxy_run = ProxyRequestRun::new(&app, prepared_request(&app, request_inputs()));

        proxy_run.failed_cluster_ids.insert("cluster-a".to_string());
        proxy_run.refresh_routing_exclusions(&[], &HashSet::new());
        let request = proxy_run.load_balancer_request();
        let excluded = request
            .excluded_cluster_ids
            .expect("failed cluster should be excluded from subsequent routing");

        assert_eq!(excluded.len(), 1);
        assert!(excluded.contains("cluster-a"));
    }

    fn cluster(id: &str, drain_deadline: Option<Instant>) -> RoutedClusterSnapshot {
        RoutedClusterSnapshot {
            cluster_id: id.to_owned(),
            stats: Default::default(),
            rtt: Duration::ZERO,
            snapshot_updated_at: Instant::now(),
            status: stargate_proto::pb::InferenceServerStatus::Active,
            active_backend_count: 1,
            drain_deadline,
            region: None,
        }
    }

    // D-SG-23 (SRD MDL-07, UC-3), D-SG-09 (SRD SEL-01): a draining pool is excluded for a new
    // (or unknown) conversation, a pool past its deadline for every request; failed clusters
    // stay excluded.
    #[tokio::test]
    async fn drains_exclude_pools_from_every_placement_path() {
        let app = super::super::test_support::test_proxy_app_state();
        let now = Instant::now();
        let candidates = [
            cluster("serving", None),
            cluster("draining", Some(now + Duration::from_secs(60))),
            cluster("ejected", Some(now - Duration::from_millis(1))),
        ];
        for (continuing_turn, expected) in [
            (false, vec!["draining", "ejected", "failed"]),
            (true, vec!["ejected", "failed"]),
        ] {
            let mut inputs = request_inputs();
            inputs.continuing_turn = continuing_turn;
            let mut run = ProxyRequestRun::new(&app, prepared_request(&app, inputs));
            run.failed_cluster_ids.insert("failed".to_owned());
            run.refresh_routing_exclusions(&candidates, &HashSet::new());
            let mut excluded: Vec<&str> = run
                .load_balancer_request()
                .excluded_cluster_ids
                .expect("exclusions")
                .iter()
                .map(String::as_str)
                .collect();
            excluded.sort_unstable();
            assert_eq!(excluded, expected, "continuing turn: {continuing_turn}");
        }
    }

    #[tokio::test]
    async fn permanent_exclusions_finalize_without_affinity_wait() {
        let config: crate::load_balancer::LoadBalancerConfig = serde_json::from_str(
            r#"{"models":{"model-a":{"algorithm":"wait-and-widen","cache_affinity_backend_selection_count":1,"cache_affinity_wait_ms":60000}}}"#,
        ).unwrap();
        let app = super::super::test_support::test_proxy_app_state_with_lb_config(config);
        let registration = app
            .state
            .begin_registration(&RegistrationIdentity {
                inference_server_id: "inst-a".to_string(),
                cluster_id: "cluster-a".to_string(),
                inference_server_url: "quic://127.0.0.1:5000".to_string(),
                routing_key: target().routing_key,
                reverse_tunnel: false,
                pool_id: None,
            })
            .unwrap();
        let update = stargate_proto::pb::InferenceServerRegistration {
            models: std::collections::HashMap::from([(
                "model-a".to_string(),
                stargate_proto::pb::InferenceServerModelRegistration {
                    status: InferenceServerStatus::Active.into(),
                    stats: Some(ModelStats {
                        last_mean_input_tps: 1_000.0,
                        max_engine_concurrency: 1,
                        ..Default::default()
                    }),
                },
            )]),
            ..Default::default()
        };
        app.state
            .apply_registration_update(
                &registration,
                &update,
                false,
                Some(Duration::from_millis(1)),
            )
            .await;
        assert_eq!(
            app.state
                .routing_target_snapshot(&target())
                .await
                .unwrap()
                .clusters()
                .len(),
            1
        );
        for affinity_key in [None, Some("prefix".to_string())] {
            let mut inputs = request_inputs();
            inputs.cache_affinity_key = affinity_key;
            let mut run = ProxyRequestRun::new(&app, prepared_request(&app, inputs));
            run.failed_cluster_ids.insert("cluster-a".to_string());
            let response = run
                .run_routing_attempt()
                .await
                .expect("permanent exclusions should finalize")
                .expect("permanent exclusions should return a response");
            assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
            assert_eq!(
                response.headers()[super::super::HEADER_STARGATE_ERROR_CODE],
                "no_ready_backends"
            );
        }
        app.state.end_registration(registration).await;
    }
}
