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

//! The Anthropic form of L2-generated errors: SDD 3.1, D-API-03 (SRD ING-06, ING-07).
//!
//! Every L2-generated error is an OpenAI error object, or an Anthropic error object on Anthropic
//! endpoints; Stargate picks the shape from the request path. This module builds the Anthropic
//! form for `/v1/messages`:
//!
//! ```json
//! {"type":"error",
//!  "error":{"type":"overloaded_error","message":"...","code":"capacity_exhausted",
//!           "origin":"l2","model":"<model>"},
//!  "request_id":"..."}
//! ```
//!
//! The error object carries the same fields as the OpenAI one: `code` (the
//! `x-stargate-error-code` value), `origin` (always, `l2` or `engine`) and `model` (on capacity
//! refusals, and whenever the L2 body already named one). `type` is an Anthropic error type
//! ([`anthropic_error_type`]). `request_id` is the request's ID, the value echoed in
//! `x-request-id`. Headers are kept, including `x-stargate-error-code` and `Retry-After`.
//!
//! # Which responses are converted
//!
//! [`to_anthropic_error`] runs on the finished response of a `/v1/messages` request. It
//! converts only errors that L2 generated, recognised by `x-stargate-error-code`:
//!
//! - Errors Stargate answers itself (no `x-inference-server-id`, so no pool answered): always,
//!   whatever the OpenAI-form body was (an OpenAI error object, the legacy
//!   `{"error":"<text>","code":...}` form, or an empty body). The message is the body's, else
//!   the catalog's default message for the code.
//! - Errors a pool proxy generated and Stargate relays (for example a pool's
//!   `503 upstream_overloaded` when no other pool is left): the body, a tunnel stream of
//!   unknown length, is read up to [`MAX_CONVERTED_BODY_BYTES`]; when it is a pool-link L2
//!   error object (an `error` object with `origin`) it is converted, keeping its `origin`,
//!   `message` and `model`. Any other relayed body is the engine's own answer (an Anthropic
//!   engine already answers `/v1/messages` errors in the Anthropic form) and is relayed
//!   unchanged, as is a body longer than the cap, one that does not end within
//!   [`CONVERTED_BODY_READ_TIMEOUT`] (2 s; L2 error bodies are written whole), or one that fails
//!   to read: the bytes read are relayed first, then the rest of the stream (or its error).
//!
//! Compatibility kept: OpenAI endpoints are unchanged; the error code header and status are
//! unchanged on `/v1/messages`.
//!
//! Design note (D-API-03): the error catalog and the OpenAI body builder live in pool-link's
//! `refusal` module (D-API-10), which has no Anthropic builder yet. Since Stargate decides
//! which error applies and pool-link is not changed in this slice, the Anthropic form is built
//! here, at Stargate's edge, from the OpenAI form; moving it into pool-link would let pool
//! proxies build it too. Upstream authentication refusals (`401`, `403`) are answered by the
//! authentication layer before the request reaches the proxy and keep their empty body.

use axum::body::{Body, Bytes};
use axum::http::{HeaderValue, StatusCode, header};
use axum::response::Response;
use dynamo_pool_link::refusal::{ErrorCode, STATUS_OVERLOADED};
use futures::StreamExt;
use serde::Serialize;
use stargate_protocol::tunnel_contract::{HEADER_INFERENCE_SERVER_ID, HEADER_STARGATE_ERROR_CODE};

/// The largest error body that is read to convert it. L2 error bodies are a few hundred bytes.
pub(super) const MAX_CONVERTED_BODY_BYTES: usize = 64 * 1024;

/// How long an error body is read before deciding (D-API-03): L2 error bodies are written whole,
/// so a body still arriving after this is not one of them, and the caller must not wait for its
/// response head behind a stalled stream.
pub(super) const CONVERTED_BODY_READ_TIMEOUT: std::time::Duration =
    std::time::Duration::from_secs(2);

/// The message of an L2 error whose code is not in the catalog and whose body has none.
const FALLBACK_MESSAGE: &str = "The request failed.";

/// An Anthropic error response body (D-API-03).
#[derive(Debug, Serialize)]
pub(super) struct AnthropicErrorBody<'a> {
    #[serde(rename = "type")]
    kind: &'static str,
    error: AnthropicError<'a>,
    request_id: &'a str,
}

/// The `error` object of [`AnthropicErrorBody`].
#[derive(Debug, Serialize)]
struct AnthropicError<'a> {
    #[serde(rename = "type")]
    error_type: &'static str,
    message: &'a str,
    code: &'a str,
    origin: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    model: Option<&'a str>,
}

impl<'a> AnthropicErrorBody<'a> {
    // D-API-03 (SRD ING-06): the Anthropic error object, with code, origin and model.
    /// The body for an L2 error: `status` and `openai_type` choose the Anthropic `type`
    /// ([`anthropic_error_type`]); `origin` is `l2` or `engine`.
    pub(super) fn new(
        status: StatusCode,
        openai_type: Option<&str>,
        code: &'a str,
        message: &'a str,
        origin: &'a str,
        model: Option<&'a str>,
        request_id: &'a str,
    ) -> Self {
        Self {
            kind: "error",
            error: AnthropicError {
                error_type: anthropic_error_type(status, openai_type),
                message,
                code,
                origin,
                model,
            },
            request_id,
        }
    }

    /// The JSON bytes.
    pub(super) fn to_vec(&self) -> Vec<u8> {
        serde_json::to_vec(self).expect("serializing borrowed strings cannot fail")
    }
}

// D-API-03 (SRD ING-06): Anthropic error types by status, keeping L2's overload classification.
/// The Anthropic error `type` for an L2 error with `status` and, when known, its OpenAI `type`:
/// `400` `invalid_request_error`, `401` `authentication_error`, `403` `permission_error`, `404`
/// `not_found_error`, `413` `request_too_large`, `429` `rate_limit_error`, `529`
/// `overloaded_error`, `504` `timeout_error`, a `503` whose OpenAI type is `overloaded_error`
/// (Stargate's capacity refusal today, which the gateway maps to `529`) `overloaded_error`,
/// any other `5xx` `api_error` and any other `4xx` `invalid_request_error`.
pub(super) fn anthropic_error_type(status: StatusCode, openai_type: Option<&str>) -> &'static str {
    match status.as_u16() {
        400 => "invalid_request_error",
        401 => "authentication_error",
        403 => "permission_error",
        404 => "not_found_error",
        413 => "request_too_large",
        429 => "rate_limit_error",
        STATUS_OVERLOADED => "overloaded_error",
        504 => "timeout_error",
        503 if openai_type == Some("overloaded_error") => "overloaded_error",
        500..=599 => "api_error",
        _ => "invalid_request_error",
    }
}

/// What an L2 OpenAI-form body says, as far as the Anthropic form needs it.
#[derive(Debug, Default, PartialEq, Eq)]
struct L2Body {
    message: Option<String>,
    openai_type: Option<String>,
    origin: Option<String>,
    model: Option<String>,
}

impl L2Body {
    /// Reads an OpenAI error object (`{"error":{...}}`) or the legacy `{"error":"<text>"}`;
    /// anything else (including an empty body) gives nothing.
    fn parse(bytes: &[u8]) -> Self {
        let Ok(serde_json::Value::Object(body)) = serde_json::from_slice(bytes) else {
            return Self::default();
        };
        let text = |object: &serde_json::Map<String, serde_json::Value>, name: &str| {
            object
                .get(name)
                .and_then(serde_json::Value::as_str)
                .map(str::to_owned)
        };
        match body.get("error") {
            Some(serde_json::Value::Object(error)) => Self {
                message: text(error, "message"),
                openai_type: text(error, "type"),
                origin: text(error, "origin"),
                model: text(error, "model"),
            },
            Some(serde_json::Value::String(message)) => Self {
                message: Some(message.clone()),
                ..Self::default()
            },
            _ => Self::default(),
        }
    }
}

// D-API-03 (SRD ING-06, ING-07): `/v1/messages` errors that L2 generated get the Anthropic body.
/// Converts `response`, the finished response of a `/v1/messages` request, to the Anthropic
/// error form when L2 generated it (module docs); returns it unchanged otherwise.
///
/// `request_id` is the request's ID; `model` the request's `x-model` value, put in the body of
/// a capacity refusal (`capacity_exhausted` or its alias `overloaded_error`, or status `529`)
/// when the L2 body does not already name one.
pub(super) async fn to_anthropic_error(
    response: Response<Body>,
    request_id: &str,
    model: Option<&str>,
) -> Response<Body> {
    let status = response.status();
    if !(status.is_client_error() || status.is_server_error()) {
        return response;
    }
    let Some(code) = response
        .headers()
        .get(HEADER_STARGATE_ERROR_CODE)
        .and_then(|value| value.to_str().ok())
        .map(str::to_owned)
    else {
        return response;
    };
    let relayed = response.headers().contains_key(HEADER_INFERENCE_SERVER_ID);
    let (mut parts, body) = response.into_parts();
    // A relayed body is the tunnel stream, whose length is unknown: read up to the cap before
    // deciding, and relay the bytes read unchanged when it is not an L2 error object.
    let bytes = match read_capped(body, MAX_CONVERTED_BODY_BYTES, CONVERTED_BODY_READ_TIMEOUT).await
    {
        CappedBody::Whole(bytes) => bytes,
        CappedBody::Unchanged(body) => return Response::from_parts(parts, body),
    };
    let parsed = L2Body::parse(&bytes);
    if relayed && parsed.origin.is_none() {
        // The engine's own body: relayed unchanged.
        return Response::from_parts(parts, Body::from(bytes));
    }
    let catalog = code.parse::<ErrorCode>().ok();
    let capacity_refusal = status.as_u16() == STATUS_OVERLOADED
        || catalog.is_some_and(|code| code.canonical() == ErrorCode::CapacityExhausted);
    let message = parsed
        .message
        .as_deref()
        .unwrap_or_else(|| catalog.map_or(FALLBACK_MESSAGE, ErrorCode::default_message));
    let openai_type = parsed
        .openai_type
        .as_deref()
        .or_else(|| catalog.map(ErrorCode::error_type));
    let model = parsed
        .model
        .as_deref()
        .or(model.filter(|_| capacity_refusal));
    let body = AnthropicErrorBody::new(
        status,
        openai_type,
        &code,
        message,
        parsed.origin.as_deref().unwrap_or("l2"),
        model,
        request_id,
    )
    .to_vec();
    parts.headers.remove(header::CONTENT_LENGTH);
    parts.headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/json"),
    );
    Response::from_parts(parts, Body::from(body))
}

/// A body read up to a cap.
enum CappedBody {
    /// The whole body, within the cap.
    Whole(Bytes),
    /// The body went past the cap, did not end within the read timeout, or failed to read: the
    /// bytes read, then the rest (or the read error), to relay unchanged.
    Unchanged(Body),
}

// D-API-03 (SRD ING-06): an error body is read only up to a small cap, never buffered whole.
/// Reads `body` until it ends, holds more than `cap` bytes, or `timeout` passes. Past the cap,
/// after the timeout, or on a read error, the bytes read are chained back in front of the rest
/// of the stream (or the error), so nothing is lost or reordered. Trailers, which error bodies
/// do not carry, are not kept.
async fn read_capped(body: Body, cap: usize, timeout: std::time::Duration) -> CappedBody {
    let deadline = tokio::time::Instant::now() + timeout;
    let mut stream = body.into_data_stream();
    let mut chunks: Vec<Bytes> = Vec::new();
    let mut len = 0usize;
    loop {
        let Ok(next) = tokio::time::timeout_at(deadline, stream.next()).await else {
            // D-API-03 (SRD ING-06): a stalled body is relayed as it is, without waiting more.
            let head = futures::stream::iter(chunks.into_iter().map(Ok));
            return CappedBody::Unchanged(Body::from_stream(head.chain(stream)));
        };
        match next {
            None => {
                let mut whole = Vec::with_capacity(len);
                for chunk in &chunks {
                    whole.extend_from_slice(chunk);
                }
                return CappedBody::Whole(Bytes::from(whole));
            }
            Some(Ok(chunk)) => {
                len = len.saturating_add(chunk.len());
                chunks.push(chunk);
                if len > cap {
                    let head = futures::stream::iter(chunks.into_iter().map(Ok));
                    return CappedBody::Unchanged(Body::from_stream(head.chain(stream)));
                }
            }
            Some(Err(error)) => {
                let head = futures::stream::iter(chunks.into_iter().map(Ok));
                let failed = futures::stream::iter([Err::<Bytes, _>(error)]);
                return CappedBody::Unchanged(Body::from_stream(head.chain(failed)));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use axum::http::HeaderName;
    use dynamo_pool_link::refusal::{capacity_exhausted, l2_error_response};

    use super::*;

    fn response(status: StatusCode, headers: &[(&str, &str)], body: Body) -> Response<Body> {
        let mut response = Response::new(body);
        *response.status_mut() = status;
        for (name, value) in headers {
            response.headers_mut().insert(
                HeaderName::from_bytes(name.as_bytes()).unwrap(),
                HeaderValue::from_str(value).unwrap(),
            );
        }
        response
    }

    fn from_pool_link(error: dynamo_pool_link::refusal::ErrorResponse) -> Response<Body> {
        let mut response = Response::new(Body::from(error.body));
        *response.status_mut() = error.status;
        *response.headers_mut() = error.headers;
        response
    }

    async fn convert(response: Response<Body>, model: Option<&str>) -> (Response<()>, Vec<u8>) {
        let (parts, body) = to_anthropic_error(response, "req-1", model)
            .await
            .into_parts();
        let body = axum::body::to_bytes(body, usize::MAX).await.unwrap();
        (Response::from_parts(parts, ()), body.to_vec())
    }

    fn json(bytes: &[u8]) -> serde_json::Value {
        serde_json::from_slice(bytes).unwrap()
    }

    // D-API-03 (SRD ING-06, ING-07): the Anthropic error JSON shape, with code, origin and the
    // model on a 529 capacity refusal.
    #[tokio::test]
    async fn capacity_refusal_has_the_anthropic_shape_with_the_model() {
        let (parts, body) = convert(
            from_pool_link(capacity_exhausted("req-1", "model-a", 2_500)),
            Some("model-a"),
        )
        .await;

        assert_eq!(parts.status().as_u16(), 529);
        assert_eq!(
            parts.headers()["x-stargate-error-code"],
            "capacity_exhausted"
        );
        assert_eq!(parts.headers()["retry-after"], "3");
        assert_eq!(parts.headers()["content-type"], "application/json");
        assert_eq!(
            json(&body),
            serde_json::json!({
                "type": "error",
                "error": {
                    "type": "overloaded_error",
                    "message": "Inference capacity is temporarily unavailable.",
                    "code": "capacity_exhausted",
                    "origin": "l2",
                    "model": "model-a"
                },
                "request_id": "req-1"
            })
        );
    }

    // D-API-03 (SRD ING-07): Stargate's capacity answer today (503 overloaded_error, no model in
    // its body) still names the request's model.
    #[tokio::test]
    async fn stargate_overloaded_answer_names_the_model() {
        let (parts, body) = convert(super::super::routing::overloaded_response(), Some("m")).await;
        assert_eq!(parts.status(), StatusCode::SERVICE_UNAVAILABLE);
        let body = json(&body);
        assert_eq!(body["type"], "error");
        assert_eq!(body["error"]["type"], "overloaded_error");
        assert_eq!(body["error"]["code"], "overloaded_error");
        assert_eq!(body["error"]["origin"], "l2");
        assert_eq!(body["error"]["model"], "m");
        assert_eq!(body["request_id"], "req-1");
    }

    // D-API-03 (SRD ING-06): bare and legacy Stargate errors get a body; `model` only on
    // capacity refusals.
    #[tokio::test]
    async fn bare_and_legacy_errors_are_converted() {
        let (parts, body) = convert(
            response(
                StatusCode::GATEWAY_TIMEOUT,
                &[("x-stargate-error-code", "upstream_timeout")],
                Body::empty(),
            ),
            Some("m"),
        )
        .await;
        assert_eq!(parts.status(), StatusCode::GATEWAY_TIMEOUT);
        assert_eq!(
            json(&body),
            serde_json::json!({
                "type": "error",
                "error": {
                    "type": "timeout_error",
                    "message": "The serving pool did not respond in time.",
                    "code": "upstream_timeout",
                    "origin": "l2"
                },
                "request_id": "req-1"
            })
        );

        let (_, body) = convert(
            response(
                StatusCode::NOT_FOUND,
                &[("x-stargate-error-code", "no_eligible_candidates")],
                Body::from(r#"{"error":"no eligible candidates","code":"no_eligible_candidates"}"#),
            ),
            Some("m"),
        )
        .await;
        let body = json(&body);
        assert_eq!(body["error"]["type"], "not_found_error");
        assert_eq!(body["error"]["message"], "no eligible candidates");
        assert_eq!(body["error"]["code"], "no_eligible_candidates");
        assert!(body["error"].get("model").is_none());

        let (_, body) = convert(
            response(
                StatusCode::SERVICE_UNAVAILABLE,
                &[("x-stargate-error-code", "drains_not_synced")],
                Body::empty(),
            ),
            None,
        )
        .await;
        let body = json(&body);
        assert_eq!(body["error"]["type"], "api_error");
        assert_eq!(body["error"]["message"], FALLBACK_MESSAGE);
    }

    // D-API-03 (SRD ING-06): a pool-link body relayed from a pool keeps its origin, message and
    // model; an engine body is relayed unchanged.
    #[tokio::test]
    async fn relayed_pool_refusals_convert_and_engine_bodies_do_not() {
        let mut pool = from_pool_link(l2_error_response(
            ErrorCode::InvalidRequest,
            Some("req-1"),
            Some("m"),
            Some("bad body"),
            None,
        ));
        pool.headers_mut().insert(
            HEADER_INFERENCE_SERVER_ID,
            HeaderValue::from_static("srv-1"),
        );
        let (parts, body) = convert(pool, None).await;
        assert_eq!(parts.headers()[HEADER_INFERENCE_SERVER_ID], "srv-1");
        let body = json(&body);
        assert_eq!(body["error"]["type"], "invalid_request_error");
        assert_eq!(body["error"]["message"], "bad body");
        assert_eq!(body["error"]["origin"], "l2");
        assert_eq!(body["error"]["model"], "m");

        let engine_body =
            r#"{"type":"error","error":{"type":"invalid_request_error","message":"max_tokens"}}"#;
        let (_, body) = convert(
            response(
                StatusCode::BAD_REQUEST,
                &[
                    ("x-stargate-error-code", "upstream_unavailable"),
                    (HEADER_INFERENCE_SERVER_ID, "srv-1"),
                ],
                Body::from(engine_body),
            ),
            Some("m"),
        )
        .await;
        assert_eq!(body, engine_body.as_bytes());
    }

    #[tokio::test]
    async fn successes_and_unmarked_errors_are_unchanged() {
        for (status, headers) in [
            (StatusCode::OK, vec![("x-stargate-error-code", "x")]),
            (StatusCode::BAD_REQUEST, vec![]),
        ] {
            let (parts, body) =
                convert(response(status, &headers, Body::from("engine")), Some("m")).await;
            assert_eq!(parts.status(), status);
            assert_eq!(body, b"engine");
        }
    }

    // D-API-03 (SRD ING-06): a relayed body that stalls is relayed unchanged once the read
    // timeout passes: the bytes read first, then the rest as it arrives.
    #[tokio::test]
    async fn a_stalled_relayed_body_is_relayed_after_the_timeout() {
        let (sender, receiver) = tokio::sync::mpsc::channel::<Result<Bytes, std::io::Error>>(4);
        sender
            .send(Ok(Bytes::from_static(b"{\"error\":")))
            .await
            .unwrap();
        let stream = futures::stream::unfold(receiver, |mut receiver| async move {
            receiver.recv().await.map(|item| (item, receiver))
        });
        let started = std::time::Instant::now();
        let CappedBody::Unchanged(body) = read_capped(
            Body::from_stream(stream),
            MAX_CONVERTED_BODY_BYTES,
            std::time::Duration::from_millis(50),
        )
        .await
        else {
            panic!("a stalled body is not read whole");
        };
        assert!(started.elapsed() >= std::time::Duration::from_millis(50));
        sender.send(Ok(Bytes::from_static(b"{}}"))).await.unwrap();
        drop(sender);
        let bytes = axum::body::to_bytes(body, usize::MAX).await.unwrap();
        assert_eq!(&bytes[..], b"{\"error\":{}}");
    }

    #[test]
    fn anthropic_types_follow_the_status() {
        for (status, openai_type, expected) in [
            (400, None, "invalid_request_error"),
            (401, None, "authentication_error"),
            (403, None, "permission_error"),
            (404, None, "not_found_error"),
            (413, None, "request_too_large"),
            (429, None, "rate_limit_error"),
            (529, None, "overloaded_error"),
            (504, None, "timeout_error"),
            (503, Some("overloaded_error"), "overloaded_error"),
            (503, None, "api_error"),
            (502, None, "api_error"),
            (500, None, "api_error"),
            (409, None, "invalid_request_error"),
        ] {
            assert_eq!(
                anthropic_error_type(StatusCode::from_u16(status).unwrap(), openai_type),
                expected,
                "{status}"
            );
        }
    }
}
