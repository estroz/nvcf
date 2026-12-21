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

use std::sync::Arc;

use axum::Router;
use axum::extract::State;
use axum::http::{StatusCode, header};
use axum::response::IntoResponse;
use axum::routing::get;
use prometheus::core::{AtomicU64, Collector, GenericCounter};
use prometheus::{
    Encoder, Histogram, HistogramOpts, HistogramVec, IntCounterVec, IntGaugeVec, Opts, Registry,
    TextEncoder,
};
use tokio::net::TcpListener;
use tokio_util::sync::CancellationToken;
use tracing::{error, info};

pub const DEFAULT_PREFIX: &str = "stargate_";

/// `frame` label values of `pool_control_frames_total` for frames a pool relay sends
/// (`state_update` is protocols 2 and 3 only and always rejected), and `control_stream` for a
/// control stream a pool proxy's serve-only tunnel opened (always rejected, wire protocol 4).
const POOL_CONTROL_FRAMES: [&str; 8] = [
    "pool_hello",
    "pool_state",
    "state_update",
    "withdraw",
    "token_refresh",
    "unexpected",
    "undecodable",
    "control_stream",
];
/// `result` label values of `pool_control_frames_total` for relay frames.
const POOL_CONTROL_RESULTS: [&str; 4] = ["applied", "stale", "rejected", "error"];
/// `reason` label values of `pool_withdraw_refusals_total`: a `poolHello` at or below the
/// withdrawn generation (or without one after a withdrawal with one); a `poolHello` without a
/// generation from a process that started before a withdrawal without one; a registration-stream
/// registration of a withdrawn pool.
const POOL_WITHDRAW_REFUSAL_REASONS: [&str; 3] =
    ["generation", "incarnation", "registration_stream"];

macro_rules! define_stargate_metrics {
    (
        counters { $($counter:ident($counter_name:literal, $counter_help:literal, [$($counter_label:literal),*]);)* }
        histograms { $($histogram:ident($histogram_name:literal, $histogram_help:literal, [$($histogram_label:literal),*], [$($bucket:expr),*]);)* }
        gauges { $($gauge:ident($gauge_name:literal, $gauge_help:literal, [$($gauge_label:literal),*]);)* }
    ) => {
        /// Per-process metrics with a private [`Registry`] that isolates parallel runtimes.
        #[derive(Debug)]
        pub struct StargateMetrics {
            prefix: String,
            registry: Arc<Registry>,
            tls_identity: Arc<stargate_tls::TlsIdentityStatus>,
            $($counter: IntCounterVec,)*
            $($histogram: HistogramVec,)*
            $($gauge: IntGaugeVec,)*
        }

        impl StargateMetrics {
            fn register(prefix: &str) -> anyhow::Result<Self> {
                let registry = Arc::new(Registry::new());
                $(
                    let $counter = register_collector(
                        &registry,
                        IntCounterVec::new(
                            Opts::new(format!("{prefix}{}", $counter_name), $counter_help),
                            &[$($counter_label),*],
                        )?,
                    )?;
                )*
                $(
                    let $histogram = register_collector(
                        &registry,
                        HistogramVec::new(
                            HistogramOpts::new(
                                format!("{prefix}{}", $histogram_name),
                                $histogram_help,
                            )
                            .buckets(vec![$($bucket),*]),
                            &[$($histogram_label),*],
                        )?,
                    )?;
                )*
                $(
                    let $gauge = register_collector(
                        &registry,
                        IntGaugeVec::new(
                            Opts::new(format!("{prefix}{}", $gauge_name), $gauge_help),
                            &[$($gauge_label),*],
                        )?,
                    )?;
                )*
                Ok(Self {
                    prefix: prefix.to_owned(),
                    registry,
                    tls_identity: stargate_tls::TlsIdentityStatus::new(),
                    $($counter,)*
                    $($histogram,)*
                    $($gauge,)*
                })
            }
        }
    };
}

define_stargate_metrics! {
    counters {
        requests_total("requests_total", "Total number of proxied requests", ["routing_key", "model", "inference_server_id", "status"]);
        proxy_attempts_total("proxy_attempts_total", "Total number of upstream proxy attempts", ["routing_key", "model", "inference_server_id", "result"]);
        proxy_retries_total("proxy_retries_total", "Total number of proxy retries", ["routing_key", "model", "reason"]);
        routing_selections_total("routing_selections_total", "Total number of primary and ranked fallback cluster choices used for upstream attempts", ["routing_key", "model", "algorithm", "selection"]);
        routing_kv_free_token_fallback_selections_total("routing_kv_free_token_fallback_selections_total", "Total number of selected routes reached after a higher-ranked candidate was skipped by KV free-token eligibility", ["routing_key", "model", "algorithm"]);
        routing_session_selections_total("routing_session_selections_total", "Total number of cluster choices for session-classified requests by session state and whether the session's primary target was chosen", ["routing_key", "model", "algorithm", "session_state", "selection"]);
        proxy_retry_exhausted_total("proxy_retry_exhausted_total", "Total number of proxy requests that exhausted retry options", ["routing_key", "model", "reason"]);
        proxy_ambiguous_delivery_total("proxy_ambiguous_delivery_total", "Total number of proxy requests stopped because delivery may have occurred", []);
        admission_rejections_total("admission_rejections_total", "Total number of requests rejected by local admission control", ["routing_key", "model", "reason"]);
        quic_connection_evictions_total("quic_connection_evictions_total", "Total number of QUIC connection pool evictions", ["inference_server_id", "reason"]);
        quic_hot_path_reconnect_total("quic_hot_path_reconnect_total", "Total number of direct QUIC reconnects attempted on the proxy hot path", ["inference_server_id", "result"]);
        tls_reloads_total("tls_reloads_total", "TLS material reload attempts by material type and result", ["material_type", "result"]);
        routing_expressions_total("routing_expressions_total", "Accepted routing expressions by algorithm and cache result", ["algorithm", "cache"]);
        pool_control_frames_total("pool_control_frames_total", "Pool control-stream frames by frame type and result", ["frame", "result"]);
        pool_control_ignored_models_total("pool_control_ignored_models_total", "Model entries ignored on pool control streams, by pool and reason", ["pool_id", "reason"]);
        pool_lease_expiries_total("pool_lease_expiries_total", "Pools removed from the pool view because their membership lease expired", ["pool_id"]);
        // D-PRL-02 (SRD PRL-02, DSC-07): announcements and registrations the withdrawal fence refused.
        pool_withdraw_refusals_total("pool_withdraw_refusals_total", "Pool announcements and registrations refused by a withdrawal tombstone, by reason", ["reason"]);
        // D-SG-11, D-SG-32 (SRD SEL-15, SEL-06): bounded labels only, see body_inspection.
        conversation_keys_total("conversation_keys_total", "Placement keys decided for first-turn-rendezvous requests by key source (ck2, sk1 or none), ck2 result and turn", ["routing_key", "model", "source", "result", "turn"]);
        // D-SG-06 (SRD ING-12): stateful requests by member and action.
        stateful_requests_total("stateful_requests_total", "Requests that need stored state (a stateful top-level member of a Responses body, or a stored-response route), or whose stateful scan was undetermined, by member and action", ["routing_key", "model", "member", "action"]);
        // D-DSC-01 (SRD DSC-10), D-SG-17 (SRD OVL-06): WatchStargates admission, bounded labels.
        watch_stargates_streams_total("watch_stargates_streams_total", "WatchStargates streams accepted, by list view and how the caller authenticated", ["view", "auth"]);
        watch_stargates_refusals_total("watch_stargates_refusals_total", "WatchStargates requests refused, by reason", ["reason"]);
        // D-SG-23 (SRD RES-12): watch errors on the drain ConfigMaps; the last set stays.
        l2_drain_watch_errors_total("l2_drain_watch_errors_total", "Watch errors on a drain ConfigMap, by source (managed, breakglass); the last drain set stays in force", ["source"]);
        // D-SG-15 (SRD SEL-11): the first step of outlier ejection, see `http_proxy::penalty`.
        proxy_replica_penalties_total("proxy_replica_penalties_total", "Proxy replicas penalised for a window after a replica-level refusal, by model and retry reason", ["model", "reason"]);
        // D-SG-23 (SRD RES-12): inference requests refused before the drain set was enforced.
        // D-SG-06, D-SG-17 (SRD ING-12, OVL-06): requests refused because the bodies held whole
        // before placement reached the process-wide budget.
        prefetch_budget_refusals_total("prefetch_budget_refusals_total", "Requests answered 503 stargate_overloaded because the process-wide budget for bodies read whole before placement was exhausted", []);
        l2_drain_gate_refusals_total("l2_drain_gate_refusals_total", "Inference requests answered 503 drains_not_synced because the drain set was not yet read and applied to every pool", []);
        // D-SEC-06 (SRD PSA-04, PSA-12): audit events by sink and result; drops are counted here.
        l2_audit_events_total("l2_audit_events_total", "Audit events (CloudEvents) by sink (log, http) and result (emitted, delivered, dropped_queue_full, dropped_sink_error)", ["sink", "result"]);
    }
    histograms {
        proxy_replay_buffer_bytes("proxy_replay_buffer_bytes", "Bytes currently retained for proxied request body replay", ["model"], [0.0, 1024.0, 4096.0, 16_384.0, 65_536.0, 262_144.0, 1_048_576.0, 4_194_304.0, 16_777_216.0, 67_108_864.0]);
        proxy_duration_seconds("proxy_duration_seconds", "Time to first byte from upstream", ["routing_key", "model", "inference_server_id"], [0.001, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0, 30.0, 60.0, 120.0]);
        routing_duration_seconds("routing_duration_seconds", "Time spent selecting an inference server", ["routing_key", "model"], [0.0001, 0.0005, 0.001, 0.005, 0.01, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0, 30.0, 60.0, 120.0]);
        routing_reservation_ttl_seconds("routing_reservation_ttl_seconds", "Soft TTL assigned to each routing reservation at dispatch; once that long has passed after the request is sent, a registration update from its backend ends it", ["routing_key", "model"], [0.001, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0]);
        // D-PERF-01 (SRD PER-01): the first-turn parse budget is 0.1 ms at p99. D-SG-06 (SRD ING-12):
        // whole Responses bodies scan at up to about 2.3 ms per MiB, hence the buckets up to
        // 0.25 s.
        request_body_scan_seconds("request_body_scan_seconds", "Time spent scanning a request body before placement (stateful detection and conversation key), excluding the wait for the body bytes", ["model"], [0.000_005, 0.000_01, 0.000_025, 0.000_05, 0.000_1, 0.000_25, 0.000_5, 0.001, 0.002_5, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25]);
    }
    gauges {
        active_inference_servers("active_inference_servers", "Active inference servers available for a routing target", ["routing_key", "model"]);
        routing_reservations_active("routing_reservations_active", "Routing reservations not yet released or pruned; a reservation counts until its backend reports at or after the soft TTL, or until the backend is removed", ["routing_key", "model"]);
        // D-SG-15 (SRD SEL-11): replicas not offered for new requests for now.
        proxy_penalised_replicas("proxy_penalised_replicas", "Proxy replicas currently penalised after a replica-level refusal: not offered for new requests while another replica or pool can take them", []);
        tls_certificate_expiry_seconds("tls_certificate_expiry_seconds", "Unix timestamp when the active TLS certificate expires", ["material_type"]);
        pool_members("pool_members", "Pool relay replicas holding an accepted control stream to this replica, per pool", ["pool_id"]);
        // D-PRL-02 (SRD PRL-02, DSC-07): withdrawal tombstones held by this replica.
        pool_withdraw_tombstones("pool_withdraw_tombstones", "Withdrawal tombstones held by this replica: one per pool withdrawn within the tombstone hold", []);
        pool_coverage_stargates("pool_coverage_stargates", "Distinct Stargate replicas a pool's members report being connected to", ["pool_id"]);
        // D-DSC-05 (SRD DSC-05, OBS-11): listed replicas a pool has not reached within the grace.
        pool_coverage_missing_stargates("pool_coverage_missing_stargates", "Listed Stargate replicas a pool with a member here has not reached for longer than the coverage grace", ["pool_id"]);
        // D-DSC-05 (SRD DSC-05, OBS-11): announcement and serving tunnels disagree past the grace.
        pool_coverage_split("pool_coverage_split", "1 while a pool's announcement and its serving tunnels on this replica have disagreed for longer than the split grace (coverage grace plus pool lease), by kind: announcement_without_tunnels or tunnels_without_announcement", ["pool_id", "kind"]);
        // D-DSC-01 (SRD DSC-01): open WatchStargates streams by list view.
        watch_stargates_active_streams("watch_stargates_active_streams", "Open WatchStargates streams, by list view", ["view"]);
        // D-DSC-04 (SRD DSC-09): remote region sources serving their last known list.
        watch_stargates_stale_remote_sources("watch_stargates_stale_remote_sources", "Remote region WatchStargates sources that cannot be read; their replicas stay listed as last returned", []);
        // D-DSC-01 (SRD DSC-01): replica IDs must be unique across the environment.
        watch_stargates_duplicate_replica_ids("watch_stargates_duplicate_replica_ids", "Stargate replica IDs listed for more than one region in the environment list", []);
        // D-SG-23 (SRD MDL-07, MDL-20, RES-12, SLO-07): top-down drains.
        l2_drain_entries("l2_drain_entries", "Drain entries by source (managed, breakglass) and state (in_force, expired, invalid)", ["source", "state"]);
        l2_pools_draining("l2_pools_draining", "Pools in this replica's view that a drain entry in force selects", []);
        l2_drain_last_sync_timestamp_seconds("l2_drain_last_sync_timestamp_seconds", "Unix time of the last complete read of a drain ConfigMap, by source", ["source"]);
        l2_drain_synced("l2_drain_synced", "1 once both drain ConfigMaps were read; until then the replica is not ready", []);
        l2_drain_sync_overdue("l2_drain_sync_overdue", "1 while the first read of the drain ConfigMaps is later than --drain-sync-alert-ms", []);
        l2_models_without_capacity("l2_models_without_capacity", "Models whose every pool in this replica's view drains (no capacity for new conversations)", []);
    }
}

fn register_collector<C>(registry: &Registry, collector: C) -> anyhow::Result<C>
where
    C: Collector + Clone + 'static,
{
    registry.register(Box::new(collector.clone()))?;
    Ok(collector)
}

macro_rules! metric_accessors {
    ($($return_type:ty, $name:ident($($arg:ident: $arg_type:ty),*) => [$($label:expr),*];)*) => {
        $(
            #[inline]
            pub fn $name(&self, $($arg: $arg_type),*) -> $return_type {
                self.$name.with_label_values::<&str>(&[$($label),*])
            }
        )*
    };
}

impl StargateMetrics {
    pub fn new() -> anyhow::Result<Arc<Self>> {
        Self::new_with_prefix(DEFAULT_PREFIX)
    }

    pub fn new_with_prefix(prefix: &str) -> anyhow::Result<Arc<Self>> {
        let metrics = Arc::new(Self::register(prefix)?);
        metrics.requests_total(None, "", "", "404").inc_by(0);
        metrics.proxy_ambiguous_delivery_total().inc_by(0);
        for outcome in stargate_tls::TlsReloadOutcome::ALL {
            metrics
                .tls_reloads_total
                .with_label_values(&[stargate_tls::SERVER_IDENTITY_MATERIAL, outcome.as_str()])
                .inc_by(0);
        }
        // D-API-05 (SRD PRL-01, PRL-03): every control-stream frame and result starts at zero.
        for frame in POOL_CONTROL_FRAMES {
            for result in POOL_CONTROL_RESULTS {
                metrics.pool_control_frames_total(frame, result).inc_by(0);
            }
        }
        for result in ["sent", "error"] {
            metrics
                .pool_control_frames_total("go_away", result)
                .inc_by(0);
        }
        // D-SG-23 (SRD MDL-07, DSC-11), D-API-05 (SRD DSC-11): drain frames sent or not
        // written, and drain frames a proxy wrongly sent.
        for result in ["sent", "error", "rejected"] {
            metrics.pool_control_frames_total("drain", result).inc_by(0);
        }
        // D-PRL-02 (SRD PRL-02, DSC-07): every fence refusal reason starts at zero.
        for reason in POOL_WITHDRAW_REFUSAL_REASONS {
            metrics.pool_withdraw_refusals_total(reason).inc_by(0);
        }
        metrics.set_pool_withdraw_tombstones(0);
        // D-DSC-01 (SRD DSC-10), D-SG-17 (SRD OVL-06): every view, auth mode and refusal
        // reason starts at zero.
        for view in crate::control_plane::ListView::ALL {
            for auth in crate::control_plane::WATCH_STREAM_AUTH {
                metrics
                    .watch_stargates_streams_total(view.label(), auth)
                    .inc_by(0);
            }
            metrics.watch_stargates_active_streams(view.label()).set(0);
        }
        for reason in crate::control_plane::WATCH_REFUSAL_REASONS {
            metrics.watch_stargates_refusals_total(reason).inc_by(0);
        }
        metrics.set_watch_stargates_stale_remote_sources(0);
        metrics.set_watch_stargates_duplicate_replica_ids(0);
        // D-SG-23 (SRD MDL-20, SLO-07): the pool view's drain gauges exist with or without a
        // drain source; the drain set's own series start when it is enabled.
        metrics.set_l2_pools_draining(0);
        metrics.set_l2_models_without_capacity(0);
        metrics.l2_drain_gate_refusals_total().inc_by(0);
        metrics.prefetch_budget_refusals_total().inc_by(0);
        metrics.set_proxy_penalised_replicas(0);
        for algorithm in crate::load_balancer::LoadBalancerAlgorithm::ALL {
            for cache in crate::load_balancer::dynamic_config::Outcome::ALL {
                metrics
                    .routing_expressions_total(&algorithm.to_string(), cache.as_str())
                    .inc_by(0);
            }
        }
        Ok(metrics)
    }

    /// Returns the expiry state the TLS reload task publishes to.
    pub fn tls_identity(&self) -> Arc<stargate_tls::TlsIdentityStatus> {
        self.tls_identity.clone()
    }

    /// Republishes the active expiry to the gauge from the shared status.
    ///
    /// The reload task publishes to the status before it reports an outcome, so
    /// calling this from the outcome hook keeps the gauge and readiness aligned.
    /// A component serving a generated identity has no expiry, so it publishes
    /// no series rather than a placeholder timestamp.
    pub fn refresh_tls_certificate_expiry(&self) {
        if let Some(not_after) = self.tls_identity.active_expiry_unix_seconds() {
            self.tls_certificate_expiry_seconds
                .with_label_values(&[stargate_tls::SERVER_IDENTITY_MATERIAL])
                .set(not_after);
        }
    }

    /// Reports whether the active server identity is still inside its validity window.
    pub fn tls_identity_is_ready(&self) -> bool {
        self.tls_identity.is_ready()
    }

    pub fn registry(&self) -> Arc<Registry> {
        self.registry.clone()
    }

    /// Metric name prefix, for collectors registered after construction.
    pub(crate) fn prefix(&self) -> &str {
        &self.prefix
    }

    // One row is one public accessor signature and its ordered Prometheus labels.
    #[rustfmt::skip]
    metric_accessors! {
        GenericCounter<AtomicU64>, requests_total(routing_key: Option<&str>, model: &str, inference_server_id: &str, status: &str) => [routing_key.unwrap_or(""), model, inference_server_id, status];
        GenericCounter<AtomicU64>, proxy_attempts_total(routing_key: Option<&str>, model: &str, inference_server_id: &str, result: &str) => [routing_key.unwrap_or(""), model, inference_server_id, result];
        GenericCounter<AtomicU64>, proxy_retries_total(routing_key: Option<&str>, model: &str, reason: &str) => [routing_key.unwrap_or(""), model, reason];
        GenericCounter<AtomicU64>, routing_selections_total(routing_key: Option<&str>, model: &str, algorithm: &str, selection: &str) => [routing_key.unwrap_or(""), model, algorithm, selection];
        GenericCounter<AtomicU64>, routing_kv_free_token_fallback_selections_total(routing_key: Option<&str>, model: &str, algorithm: &str) => [routing_key.unwrap_or(""), model, algorithm];
        GenericCounter<AtomicU64>, routing_session_selections_total(routing_key: Option<&str>, model: &str, algorithm: &str, session_state: &str, selection: &str) => [routing_key.unwrap_or(""), model, algorithm, session_state, selection];
        GenericCounter<AtomicU64>, proxy_retry_exhausted_total(routing_key: Option<&str>, model: &str, reason: &str) => [routing_key.unwrap_or(""), model, reason];
        GenericCounter<AtomicU64>, proxy_ambiguous_delivery_total() => [];
        GenericCounter<AtomicU64>, admission_rejections_total(routing_key: Option<&str>, model: &str, reason: &str) => [routing_key.unwrap_or(""), model, reason];
        GenericCounter<AtomicU64>, quic_connection_evictions_total(inference_server_id: &str, reason: &str) => [inference_server_id, reason];
        GenericCounter<AtomicU64>, quic_hot_path_reconnect_total(inference_server_id: &str, result: &str) => [inference_server_id, result];
        GenericCounter<AtomicU64>, tls_reloads_total(outcome: stargate_tls::TlsReloadOutcome) => [stargate_tls::SERVER_IDENTITY_MATERIAL, outcome.as_str()];
        GenericCounter<AtomicU64>, routing_expressions_total(algorithm: &str, cache: &str) => [algorithm, cache];
        GenericCounter<AtomicU64>, pool_control_frames_total(frame: &str, result: &str) => [frame, result];
        GenericCounter<AtomicU64>, pool_control_ignored_models_total(pool_id: &str, reason: &str) => [pool_id, reason];
        GenericCounter<AtomicU64>, pool_lease_expiries_total(pool_id: &str) => [pool_id];
        GenericCounter<AtomicU64>, pool_withdraw_refusals_total(reason: &str) => [reason];
        GenericCounter<AtomicU64>, conversation_keys_total(routing_key: Option<&str>, model: &str, source: &str, result: &str, turn: &str) => [routing_key.unwrap_or(""), model, source, result, turn];
        GenericCounter<AtomicU64>, stateful_requests_total(routing_key: Option<&str>, model: &str, member: &str, action: &str) => [routing_key.unwrap_or(""), model, member, action];
        GenericCounter<AtomicU64>, watch_stargates_streams_total(view: &str, auth: &str) => [view, auth];
        GenericCounter<AtomicU64>, watch_stargates_refusals_total(reason: &str) => [reason];
        GenericCounter<AtomicU64>, l2_drain_watch_errors_total(source: &str) => [source];
        GenericCounter<AtomicU64>, proxy_replica_penalties_total(model: &str, reason: &str) => [model, reason];
        GenericCounter<AtomicU64>, l2_drain_gate_refusals_total() => [];
        GenericCounter<AtomicU64>, l2_audit_events_total(sink: &str, result: &str) => [sink, result];
        GenericCounter<AtomicU64>, prefetch_budget_refusals_total() => [];
        Histogram, proxy_replay_buffer_bytes(model: &str) => [model];
        Histogram, proxy_duration_seconds(routing_key: Option<&str>, model: &str, inference_server_id: &str) => [routing_key.unwrap_or(""), model, inference_server_id];
        Histogram, routing_duration_seconds(routing_key: Option<&str>, model: &str) => [routing_key.unwrap_or(""), model];
        Histogram, routing_reservation_ttl_seconds(routing_key: Option<&str>, model: &str) => [routing_key.unwrap_or(""), model];
        Histogram, request_body_scan_seconds(model: &str) => [model];
    }

    pub(crate) fn inc_routing_reservations_active(&self, routing_key: Option<&str>, model: &str) {
        self.routing_reservations_active
            .with_label_values(&[routing_key.unwrap_or(""), model])
            .inc();
    }

    pub(crate) fn dec_routing_reservations_active(&self, routing_key: Option<&str>, model: &str) {
        self.routing_reservations_active
            .with_label_values(&[routing_key.unwrap_or(""), model])
            .dec();
    }

    // D-SG-15 (SRD SEL-11): replicas currently penalised.
    pub(crate) fn set_proxy_penalised_replicas(&self, replicas: usize) {
        self.proxy_penalised_replicas
            .with_label_values::<&str>(&[])
            .set(replicas.try_into().unwrap_or(i64::MAX));
    }

    // D-PRL-02 (SRD PRL-02, DSC-07): tombstones held.
    pub(crate) fn set_pool_withdraw_tombstones(&self, tombstones: usize) {
        self.pool_withdraw_tombstones
            .with_label_values::<&str>(&[])
            .set(tombstones.try_into().unwrap_or(i64::MAX));
    }

    // D-SG-08 (SRD DSC-06, DSC-07): members per pool.
    pub(crate) fn set_pool_members(&self, pool_id: &str, members: usize) {
        self.pool_members
            .with_label_values(&[pool_id])
            .set(members.try_into().unwrap_or(i64::MAX));
    }

    // D-DSC-05 (SRD DSC-05, OBS-11): Stargate replicas a pool reports reaching.
    pub(crate) fn set_pool_coverage_stargates(&self, pool_id: &str, stargates: usize) {
        self.pool_coverage_stargates
            .with_label_values(&[pool_id])
            .set(stargates.try_into().unwrap_or(i64::MAX));
    }

    /// Drops the per-pool gauge series of a pool that left the view, so a departed pool does
    /// not keep reporting its last values.
    pub(crate) fn remove_pool_series(&self, pool_id: &str) {
        let _ = self.pool_members.remove_label_values(&[pool_id]);
        let _ = self.pool_coverage_stargates.remove_label_values(&[pool_id]);
        self.remove_pool_coverage_missing_stargates(pool_id);
    }

    // D-DSC-05 (SRD DSC-05, OBS-11): listed replicas a pool has not reached within the grace.
    pub(crate) fn set_pool_coverage_missing_stargates(&self, pool_id: &str, missing: usize) {
        self.pool_coverage_missing_stargates
            .with_label_values(&[pool_id])
            .set(missing.try_into().unwrap_or(i64::MAX));
    }

    // D-DSC-05 (SRD DSC-05, OBS-11): a reported split of a pool's announcement and tunnels.
    pub(crate) fn set_pool_coverage_split(&self, pool_id: &str, kind: &str) {
        self.pool_coverage_split
            .with_label_values(&[pool_id, kind])
            .set(1);
    }

    /// Drops a split's series once it cleared.
    pub(crate) fn remove_pool_coverage_split(&self, pool_id: &str, kind: &str) {
        let _ = self
            .pool_coverage_split
            .remove_label_values(&[pool_id, kind]);
    }

    /// Drops a pool's coverage series once it has no member here.
    pub(crate) fn remove_pool_coverage_missing_stargates(&self, pool_id: &str) {
        let _ = self
            .pool_coverage_missing_stargates
            .remove_label_values(&[pool_id]);
    }

    // D-DSC-01 (SRD DSC-01): open WatchStargates streams per view.
    pub(crate) fn watch_stargates_active_streams(&self, view: &str) -> prometheus::IntGauge {
        self.watch_stargates_active_streams
            .with_label_values(&[view])
    }

    // D-DSC-01 (SRD DSC-01): IDs listed for more than one region.
    pub(crate) fn set_watch_stargates_duplicate_replica_ids(&self, duplicates: usize) {
        self.watch_stargates_duplicate_replica_ids
            .with_label_values::<&str>(&[])
            .set(duplicates.try_into().unwrap_or(i64::MAX));
    }

    // D-DSC-04 (SRD DSC-09): remote sources serving their last known list.
    pub(crate) fn set_watch_stargates_stale_remote_sources(&self, stale: usize) {
        self.watch_stargates_stale_remote_sources
            .with_label_values::<&str>(&[])
            .set(stale.try_into().unwrap_or(i64::MAX));
    }

    // D-SG-23 (SRD MDL-07, RES-12): drain entries per source and state.
    pub(crate) fn set_l2_drain_entries(&self, source: &str, state: &str, entries: usize) {
        self.l2_drain_entries
            .with_label_values(&[source, state])
            .set(entries.try_into().unwrap_or(i64::MAX));
    }

    // D-SG-23 (SRD SLO-07): draining pools in the view.
    pub(crate) fn set_l2_pools_draining(&self, pools: usize) {
        self.l2_pools_draining
            .with_label_values::<&str>(&[])
            .set(pools.try_into().unwrap_or(i64::MAX));
    }

    // D-SG-23 (SRD MDL-20): the alert input for a drain that leaves a model without capacity.
    pub(crate) fn set_l2_models_without_capacity(&self, models: usize) {
        self.l2_models_without_capacity
            .with_label_values::<&str>(&[])
            .set(models.try_into().unwrap_or(i64::MAX));
    }

    // D-SG-23 (SRD RES-12): when each drain ConfigMap was last read.
    pub(crate) fn set_l2_drain_last_sync_timestamp_seconds(&self, source: &str, unix_seconds: u64) {
        self.l2_drain_last_sync_timestamp_seconds
            .with_label_values(&[source])
            .set(unix_seconds.try_into().unwrap_or(i64::MAX));
    }

    // D-SG-23 (SRD RES-12): the readiness gate's state.
    pub(crate) fn set_l2_drain_synced(&self, synced: bool) {
        self.l2_drain_synced
            .with_label_values::<&str>(&[])
            .set(i64::from(synced));
    }

    // D-SG-23 (SRD RES-12): the startup-bound alert.
    pub(crate) fn set_l2_drain_sync_overdue(&self, overdue: bool) {
        self.l2_drain_sync_overdue
            .with_label_values::<&str>(&[])
            .set(i64::from(overdue));
    }

    #[inline]
    pub fn set_active_inference_servers(
        &self,
        routing_key: Option<&str>,
        model: &str,
        count: usize,
    ) {
        self.active_inference_servers
            .with_label_values(&[routing_key.unwrap_or(""), model])
            .set(count.try_into().unwrap_or(i64::MAX));
    }
}

// -- Metrics HTTP server -----------------------------------------------------

struct MetricsServerState {
    registry: Arc<Registry>,
}

async fn get_metrics(
    State(state): State<Arc<MetricsServerState>>,
) -> Result<impl IntoResponse, StatusCode> {
    let metric_families = state.registry.gather();
    let mut buffer = vec![];
    let encoder = TextEncoder::new();
    encoder.encode(&metric_families, &mut buffer).map_err(|e| {
        error!("failed to encode metrics: {}", e);
        StatusCode::INTERNAL_SERVER_ERROR
    })?;
    Ok((
        StatusCode::OK,
        [(header::CONTENT_TYPE, encoder.format_type().to_string())],
        buffer,
    ))
}

pub async fn start_metrics_server(
    listener: TcpListener,
    registry: Arc<Registry>,
    shutdown: CancellationToken,
) -> anyhow::Result<()> {
    let router = Router::new()
        .route("/metrics", get(get_metrics))
        .with_state(Arc::new(MetricsServerState { registry }));

    let addr = listener.local_addr()?;
    info!(addr = %addr, "metrics server listening");

    axum::serve(listener, router)
        .with_graceful_shutdown(shutdown.cancelled_owned())
        .await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::load_balancer::routing_methods::{UPDATE_HINT, routing_methods};

    impl StargateMetrics {
        fn gather_text(&self) -> anyhow::Result<String> {
            let mut buffer = vec![];
            TextEncoder::new().encode(&self.registry.gather(), &mut buffer)?;
            String::from_utf8(buffer).map_err(Into::into)
        }
    }

    #[test]
    fn metrics_prefix_is_applied_to_registered_collectors() {
        let metrics = StargateMetrics::new_with_prefix("llm_request_router_")
            .expect("metrics should initialize");

        metrics
            .requests_total(Some("routing-a"), "model-a", "server-a", "200")
            .inc();
        metrics
            .proxy_retries_total(Some("routing-a"), "model-a", "retryable_status")
            .inc();
        metrics
            .routing_selections_total(
                Some("routing-a"),
                "model-a",
                "pulsar-wait-and-widen",
                "fallback",
            )
            .inc();
        metrics
            .routing_kv_free_token_fallback_selections_total(
                Some("routing-a"),
                "model-a",
                "pulsar-wait-and-widen",
            )
            .inc();

        let body = metrics.gather_text().expect("metrics should encode");
        assert!(
            body.contains("llm_request_router_requests_total"),
            "custom requests counter prefix missing:\n{body}"
        );
        assert!(
            body.contains("llm_request_router_proxy_retries_total"),
            "custom retry counter prefix missing:\n{body}"
        );
        assert!(
            body.contains("llm_request_router_routing_selections_total"),
            "custom routing-selection counter prefix missing:\n{body}"
        );
        assert!(
            body.contains(r#"selection="fallback""#),
            "routing-selection class label missing:\n{body}"
        );
        assert!(
            body.contains("llm_request_router_routing_kv_free_token_fallback_selections_total"),
            "custom KV-free-token fallback counter prefix missing:\n{body}"
        );
        assert!(
            !body.contains("stargate_requests_total"),
            "default stargate prefix leaked into custom metric output:\n{body}"
        );
    }

    #[test]
    fn routing_reservation_metrics_use_routing_target_labels() {
        let metrics = StargateMetrics::new().expect("metrics should initialize");
        metrics.inc_routing_reservations_active(Some("routing-a"), "model-a");
        metrics
            .routing_reservation_ttl_seconds(Some("routing-a"), "model-a")
            .observe(0.06);

        let body = metrics.gather_text().expect("metrics should encode");
        assert!(body.contains(
            "stargate_routing_reservations_active{model=\"model-a\",routing_key=\"routing-a\"} 1"
        ));
        assert!(body.contains("stargate_routing_reservation_ttl_seconds_count{model=\"model-a\",routing_key=\"routing-a\"} 1"));
    }

    #[test]
    fn default_metrics_prefix_keeps_stargate_metric_names() {
        let metrics = StargateMetrics::new().expect("metrics should initialize");
        let initial = metrics.gather_text().expect("metrics should encode");
        assert!(initial.contains("stargate_proxy_ambiguous_delivery_total 0\n"));

        metrics
            .requests_total(None, "model-a", "server-a", "200")
            .inc();

        let body = metrics.gather_text().expect("metrics should encode");
        assert!(
            body.contains("stargate_requests_total"),
            "default stargate requests counter missing:\n{body}"
        );
    }

    #[test]
    fn routing_expression_series_start_at_zero() {
        let metrics = StargateMetrics::new().expect("metrics should initialize");
        let mut series = metrics
            .registry
            .gather()
            .iter()
            .filter(|family| family.name() == "stargate_routing_expressions_total")
            .flat_map(|family| family.get_metric())
            .map(|metric| {
                assert_eq!(metric.get_counter().value(), 0.0);
                metric
                    .get_label()
                    .iter()
                    .map(|label| label.value().to_owned())
                    .collect::<Vec<_>>()
                    .join("|")
            })
            .collect::<Vec<_>>();
        series.sort();

        // Every routing method gets a series, so the label list cannot drift.
        let mut expected = Vec::new();
        for algorithm in routing_methods().names() {
            for cache in ["hit", "build", "rebuild"] {
                expected.push(format!("{algorithm}|{cache}"));
            }
        }
        expected.sort();
        assert_eq!(series, expected, "{UPDATE_HINT}");
    }

    #[test]
    fn duration_histograms_distinguish_affinity_holds_and_long_request_waits() {
        let metrics = StargateMetrics::new().expect("metrics should initialize");
        for histogram in [
            metrics.routing_duration_seconds(Some("routing-a"), "model-a"),
            metrics.proxy_duration_seconds(Some("routing-a"), "model-a", "server-a"),
        ] {
            for seconds in [0.2, 2.0, 60.0] {
                histogram.observe(seconds);
            }
        }
        let families = metrics.registry.gather();
        for name in [
            "stargate_routing_duration_seconds",
            "stargate_proxy_duration_seconds",
        ] {
            let family = families
                .iter()
                .find(|family| family.name() == name)
                .unwrap();
            let histogram = family.get_metric()[0].get_histogram();
            for (bound, count) in [(0.1, 0), (1.0, 1), (10.0, 2), (60.0, 3)] {
                let bucket = histogram
                    .get_bucket()
                    .iter()
                    .find(|bucket| bucket.upper_bound() == bound)
                    .expect("finite bucket should cover request waits");
                assert_eq!(bucket.cumulative_count(), count, "{name} at {bound}s");
            }
        }
    }
}
