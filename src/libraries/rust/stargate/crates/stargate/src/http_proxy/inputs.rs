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

//! Request inputs Stargate fills in when a caller omits them, and the counters that show how
//! often it does.
//!
//! SDD 3.1 D-API-02 decides how Stargate treats a client that omits or misuses an input
//! (Q-06): L2 accepts any client that follows the contract, so no input may be assumed present.
//! This module implements the defaults that need more than a constant:
//!
//! - SDD 3.2, D-SG-02 (SRD ING-04): a request without a usable `x-request-id` gets a UUIDv7
//!   ([`ensure_request_id`]), used for logs and tracing and forwarded to the pool proxy and the
//!   engine like a caller's own ID. Every inference response carries the request's ID
//!   ([`echo_request_id`]), errors and refusals included, whether Stargate generated the
//!   response or passed the engine's through.
//!
//! - SDD 3.1, D-API-02 (SRD ING-11): a request without `x-input-tokens` gets an estimate from
//!   its body length ([`InputTokensSource`], [`estimate_input_tokens`]): the declared
//!   `content-length`, else the bytes `body_inspection` reads before placement. The estimate is
//!   used where the header would be (load accounting and placement) and is forwarded to the pool
//!   proxy as `x-input-tokens` ([`forward_estimated_input_tokens`]): the tunnel contract requires
//!   that header (pool-link `REQUIRED_REQUEST_HEADERS`, Pylon's `validate_required_tunnel_headers`),
//!   so released pool proxies would refuse the request without it.
//! - SDD 3.1, D-API-02 and SDD 3.4, D-SG-11 (SRD SEL-15): a request without `x-caller-account`
//!   has its conversation key salted with the authenticated upstream identity instead
//!   ([`CallerAccountSalt`]); without upstream authentication (development) it stays unsalted.
//!
//! Every default is counted in [`RequestInputMetrics`], with bounded labels, so an operator sees
//! which callers do not follow the contract.
//!
//! Compatibility: requests without `x-request-id` or `x-input-tokens` were refused with `400`
//! before this change (the gateway contract listed both as required); they are now served.
//! Callers that send them see no change, except that their request ID is now also echoed on the
//! response. A model whose configuration sets `require_input_tokens` keeps refusing a request
//! without `x-input-tokens` (`request::validate_load_balancer_request_requirements`).

use std::sync::Arc;

use axum::body::Body;
use axum::http::{HeaderMap, HeaderName, HeaderValue};
use axum::response::Response;
use prometheus::{IntCounter, IntCounterVec, IntGauge, Opts};
use stargate_protocol::tunnel_contract::{HEADER_INPUT_TOKENS, HEADER_REQUEST_ID};

use crate::metrics::StargateMetrics;

/// Counters of the inputs Stargate filled in for its callers (SDD D-API-02). Registered in the
/// replica's [`StargateMetrics`] registry next to its other series.
#[derive(Clone, Debug)]
pub(crate) struct RequestInputMetrics {
    request_ids_created: IntCounter,
    input_tokens_estimated: IntCounterVec,
    caller_account_defaulted: IntCounterVec,
    routing_scope_defaulted: IntCounterVec,
    routing_scope_refusals: IntCounter,
    routing_scope_clusters: IntGauge,
}

impl RequestInputMetrics {
    /// Registers the counters in `metrics`' registry, each at zero. Fails if they are already
    /// registered there.
    pub(crate) fn register(metrics: &StargateMetrics) -> anyhow::Result<Arc<Self>> {
        let registry = metrics.registry();
        let prefix = metrics.prefix();
        let request_ids_created = IntCounter::with_opts(Opts::new(
            format!("{prefix}request_ids_created_total"),
            "Inference requests that arrived without a usable x-request-id and got a UUIDv7 \
             from Stargate (D-SG-02)",
        ))?;
        registry.register(Box::new(request_ids_created.clone()))?;
        let input_tokens_estimated = IntCounterVec::new(
            Opts::new(
                format!("{prefix}input_tokens_estimated_total"),
                "Inference requests without x-input-tokens whose input tokens Stargate estimated \
                 from the body length, by source of the length (D-API-02)",
            ),
            &["source"],
        )?;
        registry.register(Box::new(input_tokens_estimated.clone()))?;
        let caller_account_defaulted = IntCounterVec::new(
            Opts::new(
                format!("{prefix}caller_account_defaulted_total"),
                "Conversation keys computed for requests without x-caller-account, by the salt \
                 used instead: upstream_identity, or none without upstream authentication \
                 (D-API-02, D-SG-11)",
            ),
            &["salt"],
        )?;
        registry.register(Box::new(caller_account_defaulted.clone()))?;
        let routing_scope_defaulted = IntCounterVec::new(
            Opts::new(
                format!("{prefix}routing_scope_defaulted_total"),
                "Inference requests without one trusted, usable x-routing-scope, routed in the \
                 export-controlled scope ec while scope enforcement is on, by reason: absent, \
                 untrusted, unusable, repeated (D-SG-10)",
            ),
            &["reason"],
        )?;
        registry.register(Box::new(routing_scope_defaulted.clone()))?;
        for reason in super::scope::ScopeDefault::ALL {
            routing_scope_defaulted
                .with_label_values(&[reason.as_str()])
                .inc_by(0);
        }
        let routing_scope_clusters = IntGauge::with_opts(Opts::new(
            format!("{prefix}routing_scope_clusters"),
            "Issuer registry clusters that serve at least one routing scope, while scope \
             enforcement is on; 0 means every request is refused (D-SG-10)",
        ))?;
        registry.register(Box::new(routing_scope_clusters.clone()))?;
        let routing_scope_refusals = IntCounter::with_opts(Opts::new(
            format!("{prefix}routing_scope_refusals_total"),
            "Inference requests refused because no pool of the model is in the request's \
             routing scope (D-SG-10)",
        ))?;
        registry.register(Box::new(routing_scope_refusals.clone()))?;
        for source in InputTokensSource::ESTIMATES {
            input_tokens_estimated
                .with_label_values(&[source.as_str()])
                .inc_by(0);
        }
        for salt in CallerAccountSalt::DEFAULTS {
            caller_account_defaulted
                .with_label_values(&[salt.as_str()])
                .inc_by(0);
        }
        Ok(Arc::new(Self {
            request_ids_created,
            input_tokens_estimated,
            caller_account_defaulted,
            routing_scope_defaulted,
            routing_scope_refusals,
            routing_scope_clusters,
        }))
    }

    /// Counts a request routed in the default scope, by why it got it (D-SG-10).
    pub(crate) fn record_routing_scope_defaulted(&self, reason: super::scope::ScopeDefault) {
        self.routing_scope_defaulted
            .with_label_values(&[reason.as_str()])
            .inc();
    }

    /// Sets how many registry clusters serve at least one routing scope (D-SG-10).
    pub(crate) fn set_routing_scope_clusters(&self, clusters: usize) {
        self.routing_scope_clusters
            .set(i64::try_from(clusters).unwrap_or(i64::MAX));
    }

    /// Counts a request refused because no pool of its model is in its scope (D-SG-10).
    pub(crate) fn record_routing_scope_refusal(&self) {
        self.routing_scope_refusals.inc();
    }

    /// Counts a request whose input tokens were estimated from `source`; `Header` and
    /// `Pending` are not estimates and are not counted.
    pub(crate) fn record_input_tokens(&self, source: InputTokensSource) {
        if source.is_estimate() {
            self.input_tokens_estimated
                .with_label_values(&[source.as_str()])
                .inc();
        }
    }

    /// Counts a conversation key whose salt was not the caller's `x-caller-account`.
    pub(crate) fn record_caller_account(&self, salt: &CallerAccountSalt<'_>) {
        if !matches!(salt, CallerAccountSalt::Header) {
            self.caller_account_defaulted
                .with_label_values(&[salt.as_str()])
                .inc();
        }
    }
}

// D-API-02 (SRD ING-11): bytes of request body per estimated input token.
/// Request body bytes counted as one input token when `x-input-tokens` is absent.
///
/// Byte-pair tokenizers average about four bytes of English text per token; the body also
/// holds JSON syntax, roles and parameters, so the estimate overstates a text prompt, which
/// errs towards conservative placement. Media sent inline (base64 images) is overstated much
/// more; callers that send media should send `x-input-tokens`.
pub(crate) const BODY_BYTES_PER_INPUT_TOKEN: u64 = 4;

/// The input-token estimate for a body of `body_bytes` bytes: `ceil(body_bytes / 4)`.
pub(crate) fn estimate_input_tokens(body_bytes: u64) -> u64 {
    body_bytes.div_ceil(BODY_BYTES_PER_INPUT_TOKEN)
}

// D-API-02 (SRD ING-11): the tunnel contract requires `x-input-tokens`; an estimate fills it.
/// Sets `x-input-tokens` in the headers forwarded to the pool proxy to Stargate's estimate.
/// Only called for an estimate: a caller's own value is forwarded unchanged.
pub(crate) fn forward_estimated_input_tokens(forwarded_headers: &mut HeaderMap, tokens: u64) {
    forwarded_headers.insert(
        HeaderName::from_static(HEADER_INPUT_TOKENS),
        HeaderValue::from(tokens),
    );
}

/// Where a request's input-token count comes from (SDD D-API-02).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum InputTokensSource {
    /// The caller's `x-input-tokens`.
    Header,
    /// Estimated from the declared `content-length`, the exact body length.
    ContentLength,
    /// Estimated from the whole body, read before placement.
    Body,
    /// Estimated from the part of the body read before placement: the body goes on past the
    /// inspection window (256 KiB), or the rest did not arrive before the prefetch deadline. A
    /// lower bound.
    BodyPrefix,
    /// Not known yet: no `x-input-tokens` and no `content-length`. `body_inspection` reads the
    /// start of the body before placement and replaces this with `Body` or `BodyPrefix`.
    Pending,
}

impl InputTokensSource {
    /// The sources that are estimates, each a label value of `input_tokens_estimated_total`.
    pub(crate) const ESTIMATES: [Self; 3] = [Self::ContentLength, Self::Body, Self::BodyPrefix];

    /// The metric label value.
    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::Header => "header",
            Self::ContentLength => "content_length",
            Self::Body => "body",
            Self::BodyPrefix => "body_prefix",
            Self::Pending => "pending",
        }
    }

    /// Whether Stargate estimated the count instead of reading it from the caller.
    pub(crate) const fn is_estimate(self) -> bool {
        matches!(self, Self::ContentLength | Self::Body | Self::BodyPrefix)
    }
}

/// The salt of a request's conversation key (SDD D-SG-11 `k1`, D-API-02).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum CallerAccountSalt<'a> {
    /// The caller's `x-caller-account`, as the `ck2` spec defines it (and `sk1`, as raw bytes).
    Header,
    /// No `x-caller-account`: the authenticated upstream identity,
    /// `<cluster>/<namespace>/<service account>` (`auth::upstream::UpstreamCaller::identity`).
    UpstreamIdentity(&'a str),
    /// No `x-caller-account` and no authenticated upstream (development): the empty salt.
    None,
}

impl CallerAccountSalt<'_> {
    /// The defaulted salts, each a label value of `caller_account_defaulted_total`.
    pub(crate) const DEFAULTS: [CallerAccountSalt<'static>; 2] = [
        CallerAccountSalt::UpstreamIdentity(""),
        CallerAccountSalt::None,
    ];

    /// The metric label value.
    pub(crate) const fn as_str(&self) -> &'static str {
        match self {
            Self::Header => "header",
            Self::UpstreamIdentity(_) => "upstream_identity",
            Self::None => "none",
        }
    }
}

/// A request ID value the caller sent, if it is usable: visible ASCII and not blank.
fn usable_request_id(headers: &HeaderMap) -> Option<&HeaderValue> {
    headers
        .get(HEADER_REQUEST_ID)
        .filter(|value| value.to_str().is_ok_and(|text| !text.trim().is_empty()))
}

/// A new request ID: a UUIDv7 in its hyphenated lowercase form (36 characters). UUIDv7 starts
/// with the Unix time in milliseconds, so IDs sort by creation time in logs.
pub(crate) fn new_request_id() -> HeaderValue {
    HeaderValue::from_str(&uuid::Uuid::now_v7().hyphenated().to_string())
        .expect("a hyphenated UUID is a valid header value")
}

// D-SG-02 (SRD ING-04): accept the caller's request ID, or create a UUIDv7.
/// Makes sure `headers` carries a usable `x-request-id` and returns it.
///
/// A usable caller value (visible ASCII, not blank) is kept exactly as sent, so the pool proxy,
/// the engine and the response see the caller's bytes. An absent or unusable value is replaced
/// by [`new_request_id`] (every value of the header is replaced), counted in
/// `request_ids_created_total`. The returned value is what [`echo_request_id`] puts on the
/// response.
pub(crate) fn ensure_request_id(
    headers: &mut HeaderMap,
    metrics: &RequestInputMetrics,
) -> HeaderValue {
    if let Some(value) = usable_request_id(headers) {
        return value.clone();
    }
    let value = new_request_id();
    headers.insert(HeaderName::from_static(HEADER_REQUEST_ID), value.clone());
    metrics.request_ids_created.inc();
    value
}

/// The request ID to echo on a response Stargate sends before [`ensure_request_id`] ran (an
/// upstream authentication refusal): the caller's usable value, else a new UUIDv7. Not counted:
/// the refusal itself is counted by the authentication layer.
pub(crate) fn request_id_for_refusal(headers: &HeaderMap) -> HeaderValue {
    usable_request_id(headers)
        .cloned()
        .unwrap_or_else(new_request_id)
}

// D-SG-02 (SRD ING-04), D-API-09 (SRD ING-13): every response carries the request's ID.
/// Sets `x-request-id` on `response` to `request_id`, replacing any value the engine sent, so
/// the caller always sees the ID Stargate logged and forwarded.
pub(crate) fn echo_request_id(response: &mut Response<Body>, request_id: &HeaderValue) {
    response.headers_mut().insert(
        HeaderName::from_static(HEADER_REQUEST_ID),
        request_id.clone(),
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    // D-API-02 (SRD ING-11): ceil(bytes / 4), and an empty body estimates zero tokens.
    #[test]
    fn input_tokens_are_a_quarter_of_the_body_length_rounded_up() {
        for (bytes, tokens) in [
            (0, 0),
            (1, 1),
            (4, 1),
            (5, 2),
            (4096, 1024),
            (u64::MAX, u64::MAX / 4 + 1),
        ] {
            assert_eq!(estimate_input_tokens(bytes), tokens, "{bytes} bytes");
        }
    }

    // D-API-02 (SRD ING-11): every estimate source and defaulted salt is exported from the start,
    // and the caller's own values are never counted.
    #[test]
    fn defaults_are_counted_by_bounded_labels() {
        let (stargate, inputs) = metrics();
        let series = |name: &str| -> Vec<(String, u64)> {
            let mut series: Vec<_> = stargate
                .registry()
                .gather()
                .iter()
                .filter(|family| family.name() == name)
                .flat_map(|family| family.get_metric().iter())
                .map(|metric| {
                    (
                        metric.get_label()[0].value().to_owned(),
                        metric.get_counter().value() as u64,
                    )
                })
                .collect();
            series.sort();
            series
        };
        assert_eq!(
            series("stargate_input_tokens_estimated_total"),
            [
                ("body".to_owned(), 0),
                ("body_prefix".to_owned(), 0),
                ("content_length".to_owned(), 0)
            ]
        );
        inputs.record_input_tokens(InputTokensSource::Header);
        inputs.record_input_tokens(InputTokensSource::Pending);
        inputs.record_input_tokens(InputTokensSource::ContentLength);
        inputs.record_input_tokens(InputTokensSource::BodyPrefix);
        assert_eq!(
            series("stargate_input_tokens_estimated_total"),
            [
                ("body".to_owned(), 0),
                ("body_prefix".to_owned(), 1),
                ("content_length".to_owned(), 1)
            ]
        );
        inputs.record_caller_account(&CallerAccountSalt::Header);
        inputs.record_caller_account(&CallerAccountSalt::UpstreamIdentity("c/ns/gateway"));
        inputs.record_caller_account(&CallerAccountSalt::None);
        inputs.record_caller_account(&CallerAccountSalt::None);
        assert_eq!(
            series("stargate_caller_account_defaulted_total"),
            [("none".to_owned(), 2), ("upstream_identity".to_owned(), 1)]
        );
    }

    fn metrics() -> (Arc<StargateMetrics>, Arc<RequestInputMetrics>) {
        let stargate = StargateMetrics::new().expect("metrics should initialize");
        let inputs = RequestInputMetrics::register(&stargate).expect("counters should register");
        (stargate, inputs)
    }

    fn created(stargate: &StargateMetrics) -> u64 {
        stargate
            .registry()
            .gather()
            .iter()
            .find(|family| family.name() == "stargate_request_ids_created_total")
            .map(|family| family.get_metric()[0].get_counter().value() as u64)
            .expect("the counter is exported from the start")
    }

    // D-SG-02 (SRD ING-04): a usable caller ID is kept byte for byte and not counted.
    #[test]
    fn a_caller_request_id_is_kept_as_sent() {
        let (stargate, inputs) = metrics();
        let mut headers = HeaderMap::new();
        headers.insert(HEADER_REQUEST_ID, HeaderValue::from_static(" caller-id-1 "));

        let id = ensure_request_id(&mut headers, &inputs);

        assert_eq!(id, " caller-id-1 ");
        assert_eq!(headers[HEADER_REQUEST_ID], " caller-id-1 ");
        assert_eq!(created(&stargate), 0);
    }

    // D-SG-02 (SRD ING-04): an absent, blank or non-ASCII ID is replaced by a UUIDv7, counted.
    #[test]
    fn a_missing_or_unusable_request_id_gets_a_uuid_v7() {
        let (stargate, inputs) = metrics();
        let mut seen = std::collections::HashSet::new();
        for value in [
            None,
            Some(HeaderValue::from_static("")),
            Some(HeaderValue::from_static("   ")),
            Some(HeaderValue::from_bytes(b"\xff\xfe").unwrap()),
        ] {
            let mut headers = HeaderMap::new();
            if let Some(value) = value {
                headers.insert(HEADER_REQUEST_ID, value.clone());
                headers.append(HEADER_REQUEST_ID, value);
            }

            let id = ensure_request_id(&mut headers, &inputs);

            let parsed = uuid::Uuid::parse_str(id.to_str().unwrap()).expect("a UUID");
            assert_eq!(parsed.get_version_num(), 7);
            assert_eq!(id.len(), 36);
            assert_eq!(
                headers
                    .get_all(HEADER_REQUEST_ID)
                    .iter()
                    .collect::<Vec<_>>(),
                [&id],
                "the created ID replaces every value and is forwarded"
            );
            assert!(seen.insert(id), "each request gets its own ID");
        }
        assert_eq!(created(&stargate), 4);
    }

    // D-SG-02 (SRD ING-04): created IDs sort by creation time.
    #[test]
    fn created_request_ids_sort_by_time() {
        let first = new_request_id();
        std::thread::sleep(std::time::Duration::from_millis(2));
        let second = new_request_id();
        assert!(first.to_str().unwrap() < second.to_str().unwrap());
    }

    // D-SG-02 (SRD ING-04): the echo replaces an engine's own ID.
    #[test]
    fn the_echo_replaces_an_engine_request_id() {
        let mut response = Response::new(Body::empty());
        response
            .headers_mut()
            .insert(HEADER_REQUEST_ID, HeaderValue::from_static("engine-id"));
        echo_request_id(&mut response, &HeaderValue::from_static("l2-id"));
        assert_eq!(
            response
                .headers()
                .get_all(HEADER_REQUEST_ID)
                .iter()
                .collect::<Vec<_>>(),
            ["l2-id"]
        );
    }

    #[test]
    fn a_refusal_echoes_a_usable_id_or_creates_one() {
        let mut headers = HeaderMap::new();
        headers.insert(HEADER_REQUEST_ID, HeaderValue::from_static("caller-id"));
        assert_eq!(request_id_for_refusal(&headers), "caller-id");
        headers.insert(HEADER_REQUEST_ID, HeaderValue::from_static(" "));
        let created = request_id_for_refusal(&headers);
        assert_eq!(
            uuid::Uuid::parse_str(created.to_str().unwrap())
                .unwrap()
                .get_version_num(),
            7
        );
    }
}
