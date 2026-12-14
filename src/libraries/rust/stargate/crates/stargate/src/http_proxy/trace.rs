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

use axum::http::HeaderMap;
use tracing::{Span, field};
use tracing_opentelemetry::OpenTelemetrySpanExt;

use crate::load_balancer::{
    ClusterComparator, LoadBalancerAlgorithm, LoadBalancerAlgorithmConfig, PlacementLabel,
    PulsarRendezvousWeight, first_turn_weight_source,
};
use crate::routing_state::{RoutedClusterSnapshot, RoutedInferenceServerSnapshot};
use crate::telemetry::parent_context_from_headers;

macro_rules! record_fields {
    ($span:expr; $($name:literal = $value:expr),+ $(,)?) => {
        $($span.record($name, $value);)+
    };
}

// D-SG-02 (SRD ING-05): the request span takes its parent from the caller's `traceparent`.
pub(super) fn proxy_openai_request_span(headers: &HeaderMap) -> Span {
    let span = tracing::info_span!(
        "proxy_openai_request",
        // D-SG-02 (SRD ING-04): the request ID, given or created, on every request span.
        request.id = field::Empty,
        request.endpoint = field::Empty,
        request.routing_key = field::Empty,
        request.model_id = field::Empty,
        request.path = field::Empty,
        request.input_tokens = field::Empty,
        // D-API-02 (SRD ING-11): `header`, or the source of Stargate's estimate.
        request.input_tokens_source = field::Empty,
        // D-SG-10 (SRD SEL-02): the request's routing scope (given or `ec`).
        request.routing_scope = field::Empty,
        request.priority = field::Empty,
        request.max_wait_ms = field::Empty,
        // D-SG-03 (SRD ING-09): the first-byte timeout after defaults and caps, and its source.
        request.timeout_ms = field::Empty,
        request.timeout_source = field::Empty,
        request.slo_ms = field::Empty,
        request.cache_affinity_key_present = field::Empty,
        request.body_prefetch = field::Empty,
        request.stateful.member = field::Empty,
        request.stateful.undetermined = field::Empty,
        request.stateful.action = field::Empty,
        routing.requested_algorithm = field::Empty,
        routing.invalid_requested_algorithm = field::Empty,
        selected_cluster.id = field::Empty,
        // D-SG-12 (SRD SEL-07): the chosen pool's region, when known.
        selected_cluster.region = field::Empty,
        selected_inst.id = field::Empty,
        selected_inst.output_tps = field::Empty,
        selected_inst.last_mean_input_tps = field::Empty,
        selected_inst.max_input_tps = field::Empty,
        selected_inst.pulsar_weight_source = field::Empty,
        selected_inst.max_output_tps = field::Empty,
        selected_inst.queue_size = field::Empty,
        selected_inst.queued_input_size = field::Empty,
        selected_inst.num_running_queries = field::Empty,
        selected_inst.max_engine_concurrency = field::Empty,
        selected_inst.total_query_input_size = field::Empty,
        selected_inst.kv_cache_capacity_tokens = field::Empty,
        selected_inst.kv_cache_used_tokens = field::Empty,
        selected_inst.kv_cache_free_tokens = field::Empty,
        selected_inst.rtt_ms = field::Empty,
        selected_inst.snapshot_age_ms = field::Empty,
        routing.algorithm = field::Empty,
        routing.num_candidates = field::Empty,
        routing.sample_count_configured = field::Empty,
        routing.sample_count_effective = field::Empty,
        routing.comparator = field::Empty,
        routing.rank_depth = field::Empty,
        routing.selected_after_kv_free_tokens_skip = field::Empty,
        routing.session_state = field::Empty,
        routing.placement = field::Empty,
        routing.conversation_key.value = field::Empty,
        routing.conversation_key.source = field::Empty,
        routing.conversation_key.result = field::Empty,
        routing.conversation_key.turn = field::Empty,
        routing.body_scan_us = field::Empty,
        routing.retry_attempts = field::Empty,
        routing.admission_rejection_reason = field::Empty,
        proxy.upstream_status = field::Empty,
        proxy.time_to_first_byte_ms = field::Empty,
        proxy.attempt = field::Empty,
        proxy.connect_attempts = field::Empty,
        proxy.request_retries = field::Empty,
        proxy.failed_backends = field::Empty,
        proxy.queue.expected_ms = field::Empty,
        proxy.retry_reason = field::Empty,
        proxy.replay_body_bytes = field::Empty,
    );
    let _ = span.set_parent(parent_context_from_headers(headers));
    span
}

pub(super) struct RequestTraceFields<'a> {
    pub(super) routing_key: Option<&'a str>,
    pub(super) model_id: &'a str,
    pub(super) request_path: &'a str,
    pub(super) input_tokens: u64,
    pub(super) priority: u32,
    pub(super) max_wait_ms: Option<u64>,
    pub(super) request_slo_ms: Option<u64>,
    pub(super) cache_affinity_key_present: bool,
}

pub(super) fn record_request_to_span(span: &Span, fields: RequestTraceFields<'_>) {
    record_fields!(span;
        "request.routing_key" = fields.routing_key.unwrap_or(""),
        "request.model_id" = fields.model_id,
        "request.path" = fields.request_path,
        "request.input_tokens" = fields.input_tokens,
        "request.priority" = fields.priority,
        "request.max_wait_ms" = fields.max_wait_ms.unwrap_or(0),
        "request.slo_ms" = fields.request_slo_ms.unwrap_or(0),
        "request.cache_affinity_key_present" = fields.cache_affinity_key_present,
    );
}

pub(super) struct RoutingTraceFields<'a> {
    pub(super) routing_algorithm: &'a str,
    pub(super) requested_algorithm: Option<&'a str>,
    pub(super) num_candidates: usize,
    pub(super) rank_depth: usize,
    pub(super) selected_after_kv_free_tokens_skip: bool,
    pub(super) comparator: Option<ClusterComparator>,
    /// First-turn placement step; `None` for other algorithms.
    pub(super) placement: Option<PlacementLabel>,
    pub(super) cluster: &'a RoutedClusterSnapshot,
    pub(super) chosen: &'a RoutedInferenceServerSnapshot,
}

pub(super) fn record_routing_to_span(
    span: &Span,
    routing: RoutingTraceFields<'_>,
    config: &LoadBalancerAlgorithmConfig,
) {
    let stats = &routing.cluster.stats;
    let weight_source = pulsar_weight_source(config, routing.placement, routing.cluster);
    record_fields!(span;
        "routing.algorithm" = routing.routing_algorithm,
        "routing.requested_algorithm" = routing.requested_algorithm.unwrap_or(""),
        "routing.num_candidates" = routing.num_candidates,
        "routing.rank_depth" = routing.rank_depth as i64,
        "routing.selected_after_kv_free_tokens_skip" = routing.selected_after_kv_free_tokens_skip,
        "selected_cluster.id" = &routing.cluster.cluster_id,
        "selected_inst.id" = routing.chosen.inference_server_id.as_str(),
        "selected_inst.output_tps" = stats.output_tps,
        "selected_inst.last_mean_input_tps" = stats.last_mean_input_tps,
        "selected_inst.max_input_tps" = stats.max_input_tps,
        "selected_inst.pulsar_weight_source" = weight_source,
        "selected_inst.max_output_tps" = stats.max_output_tps,
        "selected_inst.queue_size" = stats.queue_size,
        "selected_inst.queued_input_size" = stats.queued_input_size,
        "selected_inst.num_running_queries" = stats.num_running_queries,
        "selected_inst.max_engine_concurrency" = stats.max_engine_concurrency,
        "selected_inst.total_query_input_size" = stats.total_query_input_size,
        "selected_inst.kv_cache_capacity_tokens" = stats.kv_cache_capacity_tokens,
        "selected_inst.kv_cache_used_tokens" = stats.kv_cache_used_tokens,
        "selected_inst.kv_cache_free_tokens" = stats.kv_cache_free_tokens,
        "selected_inst.rtt_ms" = routing.cluster.rtt.as_secs_f64() * 1000.0,
        "selected_inst.snapshot_age_ms" = routing.cluster.snapshot_updated_at.elapsed().as_secs_f64() * 1000.0,
    );

    if let Some(region) = &routing.cluster.region {
        span.record("selected_cluster.region", &**region);
    }
    if let Some(comparator) = routing.comparator {
        span.record("routing.comparator", comparator.as_str());
    }
    // D-OBS-03 (SRD OBS-03): the first-turn placement step.
    if let Some(placement) = routing.placement {
        span.record("routing.placement", placement.as_str());
    }
}

fn pulsar_weight_source(
    config: &LoadBalancerAlgorithmConfig,
    placement: Option<PlacementLabel>,
    cluster: &RoutedClusterSnapshot,
) -> Option<&'static str> {
    let stats = &cluster.stats;
    // A first-turn fallback choice came from the fallback algorithm, which
    // used no rendezvous weight.
    if placement == Some(PlacementLabel::Fallback) {
        return None;
    }
    match config.algorithm() {
        LoadBalancerAlgorithm::Pulsar | LoadBalancerAlgorithm::PulsarWaitAndWiden => {}
        // D-SG-12 (SRD SEL-06), D-SG-13 (SRD BKD-04, BKD-08): first-turn placement weighs a pool
        // without a capacity signal with the default (`default`), never skips it. Only the
        // keyed steps choose by weight; a hint pick used none.
        LoadBalancerAlgorithm::FirstTurnRendezvous => {
            return matches!(
                placement,
                Some(PlacementLabel::Home | PlacementLabel::Walk | PlacementLabel::Spill)
            )
            .then(|| first_turn_weight_source(cluster).as_str());
        }
        _ => return None,
    }
    Some(match config.rendezvous_weight {
        PulsarRendezvousWeight::LastMeanInputTps => "last-mean-input-tps",
        PulsarRendezvousWeight::MaxInputTps if stats.max_input_tps.is_none() => {
            "last-mean-input-tps-fallback"
        }
        PulsarRendezvousWeight::MaxInputTps => "max-input-tps",
    })
}

#[cfg(test)]
mod tests {
    use super::{proxy_openai_request_span, pulsar_weight_source};
    use crate::load_balancer::{
        LoadBalancerAlgorithm, LoadBalancerAlgorithmConfig, PlacementLabel, PulsarRendezvousWeight,
    };
    use crate::routing_state::RoutedClusterSnapshot;
    use crate::telemetry::parent_context_from_headers;
    use axum::http::{HeaderMap, HeaderName, HeaderValue};
    use opentelemetry::global;
    use opentelemetry::trace::TraceContextExt;
    use opentelemetry_sdk::propagation::TraceContextPropagator;

    // D-SG-02 (SRD ING-05): the caller's traceparent becomes the remote parent.
    #[test]
    fn traceparent_header_extracts_remote_parent_context() {
        global::set_text_map_propagator(TraceContextPropagator::new());

        let mut headers = HeaderMap::new();
        headers.insert(
            HeaderName::from_static("traceparent"),
            HeaderValue::from_static("00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01"),
        );

        let parent_context = parent_context_from_headers(&headers);
        let span_context = parent_context.span().span_context().clone();

        assert!(span_context.is_valid());
        assert!(span_context.is_remote());
        assert_eq!(
            span_context.trace_id().to_string(),
            "4bf92f3577b34da6a3ce929d0e0e4736"
        );
        assert_eq!(span_context.span_id().to_string(), "00f067aa0ba902b7");
    }

    #[test]
    fn proxy_span_declares_load_balancer_fields() {
        let span = proxy_openai_request_span(&HeaderMap::new());
        let fields = span
            .metadata()
            .expect("proxy span should have static metadata")
            .fields();

        assert!(fields.field("routing.sample_count_configured").is_some());
        assert!(fields.field("routing.sample_count_effective").is_some());
        assert!(fields.field("routing.comparator").is_some());
        assert!(fields.field("routing.session_state").is_some());
        assert!(fields.field("routing.placement").is_some());
        assert!(fields.field("selected_inst.pulsar_weight_source").is_some());
        assert!(fields.field("selected_cluster.region").is_some());
    }

    fn cluster(stats: stargate_proto::pb::ModelStats) -> RoutedClusterSnapshot {
        RoutedClusterSnapshot {
            cluster_id: "pool-a".to_owned(),
            stats,
            rtt: std::time::Duration::from_millis(1),
            snapshot_updated_at: std::time::Instant::now(),
            status: stargate_proto::pb::InferenceServerStatus::Active,
            active_backend_count: 1,
            drain_deadline: None,
            region: None,
        }
    }

    #[test]
    fn pulsar_weight_source_distinguishes_fallback_from_explicit_mean() {
        use stargate_proto::pb::ModelStats;

        for algorithm in [
            LoadBalancerAlgorithm::Pulsar,
            LoadBalancerAlgorithm::PulsarWaitAndWiden,
            LoadBalancerAlgorithm::FirstTurnRendezvous,
        ] {
            // First-turn placement reports the weight of its keyed steps only.
            let placement = (algorithm == LoadBalancerAlgorithm::FirstTurnRendezvous)
                .then_some(PlacementLabel::Home);
            let mut config = LoadBalancerAlgorithmConfig::from(algorithm);
            let mut stats = ModelStats {
                max_input_tps: Some(2000.0),
                last_mean_input_tps: 1500.0,
                ..Default::default()
            };
            assert_eq!(
                pulsar_weight_source(&config, placement, &cluster(stats.clone())),
                Some("max-input-tps")
            );
            stats.max_input_tps = None;
            assert_eq!(
                pulsar_weight_source(&config, placement, &cluster(stats.clone())),
                Some("last-mean-input-tps-fallback")
            );
            if algorithm != LoadBalancerAlgorithm::FirstTurnRendezvous {
                // First-turn placement does not accept the mean mode.
                config.rendezvous_weight = PulsarRendezvousWeight::LastMeanInputTps;
                assert_eq!(
                    pulsar_weight_source(&config, None, &cluster(stats)),
                    Some("last-mean-input-tps")
                );
            }
        }
        assert_eq!(
            pulsar_weight_source(
                &LoadBalancerAlgorithmConfig::from(LoadBalancerAlgorithm::PowerOfN),
                None,
                &cluster(ModelStats::default()),
            ),
            None
        );
        for no_weight in [
            None,
            Some(PlacementLabel::Fallback),
            Some(PlacementLabel::Hint),
        ] {
            assert_eq!(
                pulsar_weight_source(
                    &LoadBalancerAlgorithmConfig::from(LoadBalancerAlgorithm::FirstTurnRendezvous),
                    no_weight,
                    &cluster(ModelStats::default()),
                ),
                None,
                "{no_weight:?}: no weight chose the pool"
            );
        }
    }

    // D-SG-12 (SRD SEL-06), D-SG-13 (SRD BKD-04, BKD-08): a pool that reports no capacity is
    // placed with the default weight, and the trace says so.
    #[test]
    fn first_turn_weight_source_reports_the_default_weight() {
        use stargate_proto::pb::ModelStats;

        let config = LoadBalancerAlgorithmConfig::from(LoadBalancerAlgorithm::FirstTurnRendezvous);
        assert_eq!(
            pulsar_weight_source(
                &config,
                Some(PlacementLabel::Home),
                &cluster(ModelStats::default())
            ),
            Some("default")
        );
        let invalid = ModelStats {
            max_input_tps: Some(f64::NAN),
            last_mean_input_tps: 1000.0,
            ..Default::default()
        };
        assert_eq!(
            pulsar_weight_source(&config, Some(PlacementLabel::Spill), &cluster(invalid)),
            Some("default"),
            "an invalid maximum is no capacity, as in the weight"
        );
    }

    #[derive(Clone, Default)]
    struct CapturedLogs(std::sync::Arc<std::sync::Mutex<Vec<u8>>>);

    impl std::io::Write for CapturedLogs {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(bytes);
            Ok(bytes.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn session_state_records_span_field_and_debug_event() {
        use crate::load_balancer::{
            LastClusterHint, LoadBalancerAlgorithm, LoadBalancerAlgorithmConfig,
            SessionClassification, SessionState, record_session_selection, record_session_state,
        };
        use crate::routing_state::RoutingTargetKey;

        let logs = CapturedLogs::default();
        let writer = logs.clone();
        let subscriber = tracing_subscriber::fmt()
            .with_ansi(false)
            .with_max_level(tracing::Level::DEBUG)
            .with_writer(move || writer.clone())
            .finish();
        let hint = LastClusterHint::classified(
            Some("cluster-b"),
            SessionClassification {
                state: SessionState::Returning,
                promoted: true,
            },
        );

        tracing::subscriber::with_default(subscriber, || {
            let span = proxy_openai_request_span(&HeaderMap::new());
            let _entered = span.enter();
            record_session_state(&hint);
            record_session_selection(
                &crate::metrics::StargateMetrics::new().unwrap(),
                &LoadBalancerAlgorithmConfig::from(LoadBalancerAlgorithm::PulsarWaitAndWiden),
                "pulsar-wait-and-widen",
                "req-42",
                &RoutingTargetKey::new(Some("tenant-a".to_string()), "model-a"),
                &hint,
                "cluster-b",
                1,
            );
        });

        let output = String::from_utf8(logs.0.lock().unwrap().clone()).unwrap();
        for field in [
            "DEBUG",
            "routing.session_state=\"returning\"",
            "request_id=req-42",
            "model_id=model-a",
            "routing_key=Some(\"tenant-a\")",
            " session_state=\"returning\"",
            "last_cluster_promoted=true",
        ] {
            assert!(output.contains(field), "missing {field} in {output}");
        }
    }
}
