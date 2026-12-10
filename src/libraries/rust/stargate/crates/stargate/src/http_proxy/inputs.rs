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
//! Every default is counted in [`RequestInputMetrics`], with bounded labels, so an operator sees
//! which callers do not follow the contract.
//!
//! Compatibility: a request without `x-request-id` was refused with `400` before this change
//! (the gateway contract listed it as required); it is now served. Callers that send it see no
//! change, except that their ID is now also echoed on the response.

use std::sync::Arc;

use axum::body::Body;
use axum::http::{HeaderMap, HeaderName, HeaderValue};
use axum::response::Response;
use prometheus::{IntCounter, Opts};
use stargate_protocol::tunnel_contract::HEADER_REQUEST_ID;

use crate::metrics::StargateMetrics;

/// Counters of the inputs Stargate filled in for its callers (SDD D-API-02). Registered in the
/// replica's [`StargateMetrics`] registry next to its other series.
#[derive(Clone, Debug)]
pub(crate) struct RequestInputMetrics {
    request_ids_created: IntCounter,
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
        Ok(Arc::new(Self {
            request_ids_created,
        }))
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
