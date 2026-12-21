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

use axum::http::{HeaderMap, StatusCode, header};
use stargate_protocol::tunnel_contract::{
    HEADER_INPUT_TOKENS, HEADER_MODEL, HEADER_PRIORITY, HEADER_REQUEST_ID, HEADER_ROUTING_KEY,
    HEADER_STARGATE_LAST_CLUSTER_ID,
};
use tracing::{Span, warn};

use dynamo_pool_link::headers::HEADER_REQUEST_TIMEOUT_MS;

use super::ProxyRequestError;
use super::inputs::{InputTokensSource, estimate_input_tokens};
use crate::load_balancer::expression::RejectionError;
use crate::load_balancer::{
    LastClusterHint, LoadBalancerAlgorithmConfig, LoadBalancerAlgorithmOverride,
};
use crate::routing_state::RoutingTargetKey;

use super::{
    HEADER_CACHE_AFFINITY_KEY, HEADER_MAX_WAIT_MS, HEADER_REQUEST_SLO_MS, HEADER_ROUTING_METHOD,
};

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct ProxyRequestInputs {
    pub(super) request_id: String,
    pub(super) target: RoutingTargetKey,
    /// The caller's `x-input-tokens`, or Stargate's estimate (`input_tokens_source`); `0` while
    /// the source is `Pending`.
    pub(super) input_tokens: u64,
    /// D-API-02 (SRD ING-11): where `input_tokens` comes from.
    pub(super) input_tokens_source: InputTokensSource,
    pub(super) priority: u32,
    /// The wait budget: `x-max-wait-ms` as parsed here; after `prepare_proxy_request`, the
    /// request's one wait budget (`deadline::wait_budget_ms`: the legacy header folded in, else
    /// the model default).
    pub(super) max_wait_ms: Option<u64>,
    /// D-SG-03 (SRD ING-09): `x-request-timeout-ms`, the time allowed to the first byte.
    pub(super) request_timeout_ms: Option<u64>,
    pub(super) request_slo_ms: Option<u64>,
    pub(super) cache_affinity_key: Option<String>,
    pub(super) routing_algorithm_override: Option<LoadBalancerAlgorithmOverride>,
    pub(super) routing_expression: Option<String>,
    /// Consumed here; `x-stargate-*` headers are never forwarded upstream.
    pub(super) last_cluster: LastClusterHint,
    /// D-SG-11, D-SG-32 (SRD SEL-15, SEL-06): the key placement ranks on:
    /// the request's `ck2` key, else `sk1` of its caller session key, else `None`.
    /// `None` when parsed here; `body_inspection` fills it before placement,
    /// for `first-turn-rendezvous` only.
    pub(super) conversation_key: Option<u64>,
    /// D-SG-12 (SRD SEL-15): the `ck2` turn flag is `Continuing`. `false`
    /// when parsed here; `body_inspection` fills it with `conversation_key`.
    pub(super) continuing_turn: bool,
}

// D-API-02 (SRD ING-11): reads the model, routing key, priority, wait budget and deadline from the
// caller's headers (the gateway's trust is checked before this, by `with_upstream_auth`); the
// routing scope is read by `prepare_proxy_request` (`scope`), which knows whether the request was
// authenticated. `x-stargate-last-pool-id` is not read yet (only the legacy last-cluster name).
// D-SG-02 (SRD ING-04): `x-request-id` is used as given (trimmed, for logs and tracing). The
// handler has already given a request without a usable one a UUIDv7 (`inputs::ensure_request_id`),
// so it is never refused for a missing ID.
// D-SG-03 (SRD ING-09): `x-max-wait-ms` is the wait budget and `x-request-timeout-ms` the time to
// the first byte; an unparsable value of either is a 400. Defaults and caps are applied by
// `prepare_proxy_request` (`deadline`).
// D-API-02 (SRD ING-11): without `x-input-tokens` the input tokens are estimated from the body
// length: the declared `content-length` here, else the body read before placement
// (`InputTokensSource::Pending`, resolved by `body_inspection`). A present but unparsable value
// is still a 400.
pub(super) fn parse_proxy_request_inputs(
    headers: &HeaderMap,
) -> Result<ProxyRequestInputs, ProxyRequestError> {
    if let Some(value) = headers.get(HEADER_ROUTING_METHOD) {
        Span::current().record(
            "routing.requested_algorithm",
            value.to_str().unwrap_or("<invalid-utf8>"),
        );
    }
    // Direct callers that skipped `ensure_request_id` (unit tests) still get an ID to log.
    let request_id = get_optional_header(headers, HEADER_REQUEST_ID).unwrap_or_else(|| {
        super::inputs::new_request_id()
            .to_str()
            .expect("a UUID is ASCII")
            .to_owned()
    });
    let (input_tokens, input_tokens_source) =
        match parse_optional_numeric_header(headers, HEADER_INPUT_TOKENS)? {
            Some(tokens) => (tokens, InputTokensSource::Header),
            None => match declared_body_length(headers) {
                Some(bytes) => (
                    estimate_input_tokens(bytes),
                    InputTokensSource::ContentLength,
                ),
                None => (0, InputTokensSource::Pending),
            },
        };
    let target = RoutingTargetKey::new(
        get_optional_header(headers, HEADER_ROUTING_KEY),
        get_optional_header(headers, HEADER_MODEL).ok_or(StatusCode::BAD_REQUEST)?,
    );
    let routing_algorithm_override = parse_routing_algorithm_override(headers, &target)?;
    Ok(ProxyRequestInputs {
        request_id,
        target,
        input_tokens,
        input_tokens_source,
        priority: parse_optional_numeric_header(headers, HEADER_PRIORITY)?.unwrap_or(0),
        max_wait_ms: parse_optional_numeric_header(headers, HEADER_MAX_WAIT_MS)?,
        request_timeout_ms: parse_optional_numeric_header(headers, HEADER_REQUEST_TIMEOUT_MS)?,
        request_slo_ms: parse_optional_numeric_header(headers, HEADER_REQUEST_SLO_MS)?,
        cache_affinity_key: get_optional_header(headers, HEADER_CACHE_AFFINITY_KEY),
        routing_algorithm_override,
        routing_expression: headers
            .get(HEADER_ROUTING_METHOD)
            .and_then(|value| value.to_str().ok())
            .filter(|raw| raw.contains(';'))
            .map(ToOwned::to_owned),
        // Blank or non-UTF-8 values read as absent, so a bad hint never fails
        // the request.
        last_cluster: LastClusterHint::new(get_optional_header(
            headers,
            HEADER_STARGATE_LAST_CLUSTER_ID,
        )),
        conversation_key: None,
        continuing_turn: false,
    })
}

/// The request body's declared length, when `content-length` is a single valid number.
fn declared_body_length(headers: &HeaderMap) -> Option<u64> {
    let mut values = headers.get_all(header::CONTENT_LENGTH).iter();
    let value = values.next()?;
    if values.next().is_some() {
        return None;
    }
    value.to_str().ok()?.trim().parse().ok()
}

fn parse_routing_algorithm_override(
    headers: &HeaderMap,
    target: &RoutingTargetKey,
) -> Result<Option<LoadBalancerAlgorithmOverride>, ProxyRequestError> {
    let Some(value) = headers.get(HEADER_ROUTING_METHOD) else {
        return Ok(None);
    };
    let raw = value.to_str().map_err(|_| {
        reject_invalid_routing_algorithm(
            target,
            &RejectionError::new(
                "unknown_method",
                "routing method header is not valid text",
                "<invalid-utf8>",
            ),
        )
    })?;
    if raw.contains(';') {
        return Ok(None);
    }
    raw.parse::<LoadBalancerAlgorithmOverride>()
        .map(Some)
        .map_err(|error| {
            reject_invalid_routing_algorithm(target, &RejectionError::algorithm(error, raw))
        })
}

pub(super) fn validate_load_balancer_request_requirements(
    lb_config: &LoadBalancerAlgorithmConfig,
    request_inputs: &ProxyRequestInputs,
) -> Result<(), StatusCode> {
    let target = &request_inputs.target;
    let model_id = target.model_id.as_str();
    if lb_config.requires_cache_affinity_key() && request_inputs.cache_affinity_key.is_none() {
        warn!(
            routing_key = ?target.routing_key,
            model_id = %model_id,
            "missing cache affinity key for load-balanced proxy request"
        );
        return Err(StatusCode::BAD_REQUEST);
    }
    // D-API-02 (SRD ING-11): a model whose configuration requires input tokens keeps refusing a
    // request that did not send them, rather than placing it by an estimate.
    if lb_config.request_policy.require_input_tokens
        && request_inputs.input_tokens_source != InputTokensSource::Header
    {
        warn!(
            request_id = %request_inputs.request_id,
            routing_key = ?target.routing_key,
            model_id = %model_id,
            "missing x-input-tokens for a model that requires it"
        );
        return Err(StatusCode::BAD_REQUEST);
    }
    Ok(())
}

pub(super) fn reject_invalid_routing_algorithm(
    target: &RoutingTargetKey,
    error: &RejectionError,
) -> ProxyRequestError {
    let requested_algorithm = error.requested.as_str();
    Span::current().record("routing.requested_algorithm", requested_algorithm);
    Span::current().record("routing.invalid_requested_algorithm", requested_algorithm);
    warn!(
        routing_key = ?target.routing_key,
        model_id = %target.model_id,
        requested_algorithm = %requested_algorithm,
        rejection_reason = error.class,
        error = %error.message,
        "invalid routing algorithm header"
    );
    ProxyRequestError::Routing(error.clone())
}

fn get_optional_header(headers: &HeaderMap, name: &'static str) -> Option<String> {
    headers
        .get(name)
        .and_then(|value| value.to_str().ok())
        .map(|value| value.trim())
        .filter(|value| !value.is_empty())
        .map(ToOwned::to_owned)
}

fn parse_optional_numeric_header<T>(
    headers: &HeaderMap,
    name: &'static str,
) -> Result<Option<T>, StatusCode>
where
    T: std::str::FromStr,
{
    let Some(value) = headers.get(name) else {
        return Ok(None);
    };
    let value = value.to_str().map_err(|_| StatusCode::BAD_REQUEST)?.trim();
    if value.is_empty() {
        return Err(StatusCode::BAD_REQUEST);
    }
    value
        .parse::<T>()
        .map(Some)
        .map_err(|_| StatusCode::BAD_REQUEST)
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;

    use axum::http::{HeaderName, HeaderValue};

    use super::*;
    use crate::load_balancer::{
        LoadBalancerAlgorithm, LoadBalancerConfig, LoadBalancerModelConfig, LoadBalancerRouter,
    };

    fn proxy_headers() -> HeaderMap {
        [
            (HEADER_REQUEST_ID, "req-test"),
            (HEADER_MODEL, "model-a"),
            (HEADER_INPUT_TOKENS, "128"),
        ]
        .into_iter()
        .map(|(name, value)| {
            (
                HeaderName::from_static(name),
                HeaderValue::from_static(value),
            )
        })
        .collect()
    }

    fn set_header(headers: &mut HeaderMap, name: &'static str, value: &'static str) {
        headers.insert(
            HeaderName::from_static(name),
            HeaderValue::from_static(value),
        );
    }

    #[test]
    fn last_cluster_header_is_trimmed_and_unusable_values_read_as_absent() {
        for (value, expected) in [
            (HeaderValue::from_static("  cluster-b  "), Some("cluster-b")),
            (HeaderValue::from_static(""), None),
            (HeaderValue::from_static("   "), None),
            (HeaderValue::from_bytes(b"\xff\xfe").unwrap(), None),
        ] {
            let mut headers = proxy_headers();
            headers.insert(
                HeaderName::from_static(HEADER_STARGATE_LAST_CLUSTER_ID),
                value,
            );

            let inputs = parse_proxy_request_inputs(&headers)
                .expect("an unusable hint must not fail the request");
            assert_eq!(inputs.last_cluster.last_cluster_id(), expected);
        }
    }

    // D-SG-03 (SRD ING-09): an unparsable `x-max-wait-ms` is refused, never guessed.
    #[test]
    fn optional_u64_proxy_headers_reject_invalid_values() {
        for header in [
            HEADER_INPUT_TOKENS,
            HEADER_MAX_WAIT_MS,
            HEADER_REQUEST_TIMEOUT_MS,
            HEADER_REQUEST_SLO_MS,
        ] {
            let mut headers = HeaderMap::new();
            set_header(&mut headers, header, "bad");

            assert_eq!(
                parse_optional_numeric_header::<u64>(&headers, header),
                Err(StatusCode::BAD_REQUEST)
            );
        }
    }

    #[test]
    fn optional_u32_proxy_headers_reject_invalid_values() {
        let mut headers = HeaderMap::new();
        set_header(&mut headers, HEADER_PRIORITY, "bad");

        assert_eq!(
            parse_optional_numeric_header::<u32>(&headers, HEADER_PRIORITY),
            Err(StatusCode::BAD_REQUEST)
        );
    }

    #[test]
    fn optional_numeric_proxy_headers_parse_valid_or_absent_values() {
        let mut headers = HeaderMap::new();
        set_header(&mut headers, HEADER_INPUT_TOKENS, "42");
        set_header(&mut headers, HEADER_PRIORITY, "7");

        assert_eq!(
            parse_optional_numeric_header::<u64>(&headers, HEADER_INPUT_TOKENS),
            Ok(Some(42))
        );
        assert_eq!(
            parse_optional_numeric_header::<u32>(&headers, HEADER_PRIORITY),
            Ok(Some(7))
        );
        assert_eq!(
            parse_optional_numeric_header::<u64>(&headers, HEADER_MAX_WAIT_MS),
            Ok(None)
        );
    }

    // D-API-02 (SRD ING-11): model, routing key, priority and wait budget come from the headers.
    #[test]
    fn proxy_request_inputs_parse_routing_and_control_headers() {
        let mut headers = proxy_headers();
        for (name, value) in [
            (HEADER_ROUTING_KEY, "tenant-a"),
            (HEADER_PRIORITY, "4"),
            (HEADER_MAX_WAIT_MS, "250"),
            (HEADER_REQUEST_TIMEOUT_MS, "1500"),
            (HEADER_REQUEST_SLO_MS, "900"),
            (HEADER_CACHE_AFFINITY_KEY, "cache-key-a"),
            (HEADER_ROUTING_METHOD, "round_robin"),
        ] {
            set_header(&mut headers, name, value);
        }

        let inputs = parse_proxy_request_inputs(&headers).expect("headers should parse");

        assert_eq!(inputs.target.routing_key.as_deref(), Some("tenant-a"));
        assert_eq!(inputs.target.model_id, "model-a");
        assert_eq!(inputs.input_tokens, 128);
        assert_eq!(inputs.priority, 4);
        assert_eq!(inputs.max_wait_ms, Some(250));
        assert_eq!(inputs.request_timeout_ms, Some(1500));
        assert_eq!(inputs.request_slo_ms, Some(900));
        assert_eq!(inputs.cache_affinity_key.as_deref(), Some("cache-key-a"));
        assert!(inputs.routing_algorithm_override.is_some());
    }

    #[test]
    fn proxy_missing_routing_method_uses_configured_default_algorithm() {
        let lb_router = LoadBalancerRouter::from_config(&LoadBalancerConfig {
            default: LoadBalancerAlgorithm::RoundRobin,
            request_algorithms: HashMap::new(),
            models: HashMap::new(),
        })
        .expect("load balancer should initialize");
        let headers = proxy_headers();
        let inputs = parse_proxy_request_inputs(&headers).expect("headers should parse");

        let config = lb_router
            .resolve_algorithm_override(
                &inputs.target.model_id,
                inputs.routing_algorithm_override.as_ref(),
            )
            .expect("missing routing method should use configured default");

        assert_eq!(
            config.config().algorithm(),
            LoadBalancerAlgorithm::RoundRobin
        );
    }

    #[test]
    fn proxy_valid_configured_routing_method_uses_request_algorithm() {
        let lb_router = LoadBalancerRouter::from_config(&LoadBalancerConfig {
            default: LoadBalancerAlgorithm::PowerOfN,
            request_algorithms: HashMap::from([(
                LoadBalancerAlgorithm::RoundRobin,
                LoadBalancerModelConfig::Name(LoadBalancerAlgorithm::RoundRobin),
            )]),
            models: HashMap::new(),
        })
        .expect("load balancer should initialize");
        let mut headers = proxy_headers();
        set_header(&mut headers, HEADER_ROUTING_METHOD, "round_robin");
        let inputs = parse_proxy_request_inputs(&headers).expect("headers should parse");

        let config = lb_router
            .resolve_algorithm_override(
                &inputs.target.model_id,
                inputs.routing_algorithm_override.as_ref(),
            )
            .expect("configured routing method should be available");

        assert_eq!(
            config.config().algorithm(),
            LoadBalancerAlgorithm::RoundRobin
        );
    }

    #[test]
    fn proxy_unknown_routing_method_returns_bad_request() {
        let mut headers = proxy_headers();
        set_header(&mut headers, HEADER_ROUTING_METHOD, "sticky");

        let error = parse_proxy_request_inputs(&headers).unwrap_err();
        assert!(matches!(
            error,
            ProxyRequestError::Routing(RejectionError {
                class: "unknown_method",
                ref message,
                ..
            }) if message == "unknown routing method 'sticky'"
        ));
    }

    #[test]
    fn proxy_blank_routing_method_returns_bad_request() {
        let mut headers = proxy_headers();
        set_header(&mut headers, HEADER_ROUTING_METHOD, "   ");

        let error = parse_proxy_request_inputs(&headers).unwrap_err();
        assert!(matches!(
            error,
            ProxyRequestError::Routing(RejectionError {
                class: "unknown_method",
                ..
            })
        ));
    }

    #[test]
    fn proxy_known_unconfigured_routing_method_returns_bad_request() {
        let lb_router = LoadBalancerRouter::from_config(&LoadBalancerConfig::default())
            .expect("load balancer should initialize");
        let mut headers = proxy_headers();
        set_header(&mut headers, HEADER_ROUTING_METHOD, "round-robin");
        let inputs = parse_proxy_request_inputs(&headers).expect("headers should parse");
        let error = lb_router
            .resolve_algorithm_override(
                &inputs.target.model_id,
                inputs.routing_algorithm_override.as_ref(),
            )
            .expect_err("unconfigured routing method should fail");

        assert_eq!(error.reason(), "unavailable");
        let rejection = RejectionError::algorithm(error, "round-robin");
        assert_eq!(
            reject_invalid_routing_algorithm(&inputs.target, &rejection),
            ProxyRequestError::Routing(rejection)
        );
    }

    // D-API-02 (SRD ING-11): a missing model is refused (400) before routing; it is the only
    // required header (request ID and input tokens have defaults).
    #[test]
    fn proxy_request_inputs_reject_a_missing_model() {
        let mut headers = proxy_headers();
        headers.remove(HEADER_MODEL);
        assert_eq!(
            parse_proxy_request_inputs(&headers),
            Err(ProxyRequestError::Status(StatusCode::BAD_REQUEST)),
        );
        let mut headers = proxy_headers();
        headers.remove(HEADER_REQUEST_ID);
        headers.remove(HEADER_INPUT_TOKENS);
        assert!(parse_proxy_request_inputs(&headers).is_ok());
    }

    // D-SG-02 (SRD ING-04): a request without `x-request-id` is not refused; it is logged under
    // a UUIDv7 (the handler forwards the same value, see `inputs`).
    #[test]
    fn a_missing_request_id_is_not_refused() {
        let mut headers = proxy_headers();
        headers.remove(HEADER_REQUEST_ID);

        let inputs = parse_proxy_request_inputs(&headers).expect("headers should parse");

        let id = uuid::Uuid::parse_str(&inputs.request_id).expect("a UUID");
        assert_eq!(id.get_version_num(), 7);
    }

    // D-API-02 (SRD ING-11): without `x-input-tokens`, a declared length is the estimate (a quarter
    // of the bytes, rounded up); without either, the estimate waits for the body. The header
    // wins over the length; a malformed header is still refused.
    #[test]
    fn missing_input_tokens_are_estimated_from_the_body_length() {
        let mut headers = proxy_headers();
        headers.remove(HEADER_INPUT_TOKENS);
        let inputs = parse_proxy_request_inputs(&headers).expect("headers should parse");
        assert_eq!(
            (inputs.input_tokens, inputs.input_tokens_source),
            (0, InputTokensSource::Pending)
        );

        set_header(&mut headers, "content-length", "4097");
        let inputs = parse_proxy_request_inputs(&headers).expect("headers should parse");
        assert_eq!(
            (inputs.input_tokens, inputs.input_tokens_source),
            (1025, InputTokensSource::ContentLength)
        );

        for unusable in ["", "x", "-1"] {
            headers.insert(
                header::CONTENT_LENGTH,
                HeaderValue::from_str(unusable).unwrap(),
            );
            let inputs = parse_proxy_request_inputs(&headers).expect("headers should parse");
            assert_eq!(
                inputs.input_tokens_source,
                InputTokensSource::Pending,
                "{unusable:?}"
            );
        }

        set_header(&mut headers, "content-length", "4097");
        set_header(&mut headers, HEADER_INPUT_TOKENS, "7");
        let inputs = parse_proxy_request_inputs(&headers).expect("headers should parse");
        assert_eq!(
            (inputs.input_tokens, inputs.input_tokens_source),
            (7, InputTokensSource::Header)
        );
        set_header(&mut headers, HEADER_INPUT_TOKENS, "many");
        assert_eq!(
            parse_proxy_request_inputs(&headers),
            Err(ProxyRequestError::Status(StatusCode::BAD_REQUEST))
        );
    }

    // D-API-02 (SRD ING-11): `require_input_tokens` keeps its meaning: such a model refuses a
    // request without `x-input-tokens` instead of estimating.
    #[test]
    fn a_model_that_requires_input_tokens_refuses_an_estimate() {
        let mut config = LoadBalancerAlgorithmConfig::from(LoadBalancerAlgorithm::PowerOfN);
        config.request_policy_mut().require_input_tokens = true;
        let mut headers = proxy_headers();
        assert_eq!(
            validate_load_balancer_request_requirements(
                &config,
                &parse_proxy_request_inputs(&headers).unwrap()
            ),
            Ok(())
        );
        headers.remove(HEADER_INPUT_TOKENS);
        set_header(&mut headers, "content-length", "100");
        assert_eq!(
            validate_load_balancer_request_requirements(
                &config,
                &parse_proxy_request_inputs(&headers).unwrap()
            ),
            Err(StatusCode::BAD_REQUEST)
        );
        config.request_policy_mut().require_input_tokens = false;
        assert_eq!(
            validate_load_balancer_request_requirements(
                &config,
                &parse_proxy_request_inputs(&headers).unwrap()
            ),
            Ok(())
        );
    }

    #[test]
    fn load_balancer_request_requirements_reject_missing_cache_affinity_key() {
        let headers = proxy_headers();
        let inputs = parse_proxy_request_inputs(&headers).expect("headers should parse");
        let mut config = LoadBalancerAlgorithmConfig::from(LoadBalancerAlgorithm::Pulsar);
        config.request_policy_mut().require_cache_affinity_key = true;

        assert_eq!(
            validate_load_balancer_request_requirements(&config, &inputs),
            Err(StatusCode::BAD_REQUEST)
        );
    }

    #[test]
    fn load_balancer_request_requirements_accept_satisfied_controls() {
        let mut headers = proxy_headers();
        set_header(&mut headers, HEADER_CACHE_AFFINITY_KEY, "cache-key-a");
        let inputs = parse_proxy_request_inputs(&headers).expect("headers should parse");
        let mut config = LoadBalancerAlgorithmConfig::from(LoadBalancerAlgorithm::Pulsar);
        config.request_policy_mut().require_cache_affinity_key = true;
        config.request_policy_mut().require_input_tokens = true;

        assert_eq!(
            validate_load_balancer_request_requirements(&config, &inputs),
            Ok(())
        );
    }
}
