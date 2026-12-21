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

//! Stateful request refusal: SDD 3.1 and 3.2, D-SG-06 and D-API-01 (SRD ING-12, ING-01).
//!
//! Stargate keeps no conversation state, and in Phase 2 no pool is assumed to keep it either. So
//! every request that needs stored state is refused with `400 stateful_request_unsupported`
//! before placement, for every model and every load policy:
//!
//! - a `POST /v1/responses` body with a stateful top-level member ([`scan_stateful_members`]);
//! - `GET`, `DELETE` and `POST /v1/responses/{id}` and the paths below it
//!   ([`refuse_stored_response`]), which read, delete or act on a stored response (for example
//!   `POST /v1/responses/{id}/cancel`). Stargate routes them only to refuse them with the distinct code, instead
//!   of axum's empty `404` (D-API-01).
//!
//! The refusal uses the L2 error catalog in pool-link (SDD 3.1, D-API-03, D-API-10): an OpenAI
//! error object with `x-stargate-error-code`, `x-request-id`, origin `l2` and, when known, the
//! model.
//!
//! There is no `stateful_requests: pass` setting and no `stateful_responses` pool feature path
//! in Phase 2 (SDD D-SG-06); passing stateful requests to pools that keep state is future work.
//! Configuration files that still set `stateful_requests` load with a warning and the key has
//! no effect (`load_balancer::config`, compatibility with released configurations).
//!
//! # What counts as stateful
//!
//! Only top-level members of a `POST /v1/responses` body:
//!
//! - `previous_response_id` with any value other than `null` or `""`;
//! - `conversation` with any value other than `null` or `""` (an ID string or an object such as
//!   `{"id": "conv_..."}`).
//!
//! A create with `store: true` alone is not stateful and passes (SDD D-SG-06).
//!
//! Member names match exactly (case-sensitive, after JSON unescaping), as OpenAI-compatible
//! servers read them. When a member occurs more than once, any stateful occurrence counts: a
//! server may honour either occurrence, so the scan takes the side that keeps state out of L2.
//! Members nested inside other values (for example `metadata.previous_response_id`) do not
//! count, and nested values are skipped without building a tree.
//!
//! # Scan
//!
//! The scan reads the whole body that `body_inspection` buffered before placement, which is the
//! whole request body up to the replay limit (`ProxyRetryConfig::max_replay_body_bytes`, 64 MiB
//! by default; the gateways cap bodies at 50 MiB). A body over the replay limit is refused with
//! `413` before the scan (`body_inspection`). Every top-level member is visited, so a stateful
//! member after any amount of other input (for example 300 KiB of `input` before
//! `previous_response_id`) is found. The scan uses the validation rules of the conversation key
//! (pool-link `conversation_key`, D-SG-31): `serde_json` with strings, escapes and numbers
//! validated. It stops at the first stateful member. The conversation key itself is still
//! computed only from the first 256 KiB (pool-link `PARSE_WINDOW_BYTES`).
//!
//! pool-link has no helper for this scan, so it is written here, the same way as pool-link's (a
//! `serde_json` deserializer with hand-written visitors that skip unused values).
//!
//! When the scan cannot decide, the request is [`StatefulScan::Undetermined`] and fails closed
//! (SRD ING-12 is a P0 compliance requirement, so no request that might need stored state is
//! ever placed unscanned); [`undetermined_refusal`] answers it:
//!
//! - the body is not exactly one JSON object: `400 invalid_request` (the catalog's code for a
//!   malformed request, not `stateful_request_unsupported`, which would name the wrong cause).
//!   `serde_json` is stricter than some engines' readers, so this also refuses bodies such an
//!   engine would accept: not an object (array, string, empty); a UTF-8 byte order mark or a
//!   body that is not UTF-8 (UTF-16, compressed); invalid or truncated JSON; anything but
//!   whitespace after the top-level object (a second object a lenient reader might take); a
//!   lone surrogate escape; `NaN`, `Infinity` or a number outside the `f64` range; nesting past
//!   `serde_json`'s recursion limit (128). The scan stops at the first stateful member, so a
//!   defect after it is not seen and the request gets `stateful_request_unsupported`;
//! - the body did not arrive whole within the prefetch deadline (Proposed 10 s, capped at the
//!   request's first-byte deadline; about 40 Mbit/s for a 50 MiB body): `408` with
//!   `x-stargate-error-code: request_body_timeout` ([`ERROR_REQUEST_BODY_TIMEOUT`]). When the
//!   first-byte deadline itself ends the read, the answer stays `504 upstream_timeout`
//!   (`body_inspection`).
//!
//! Both are counted as `member="undetermined"`, `action="refused"`, with the reason on the span
//! (`request.stateful.undetermined`).
//!
//! # Measured cost (D-PERF-01)
//!
//! Release build, one core, the ignored test `stateful_scan_cost` on the development
//! workstation (December 2026); times are per scan:
//!
//! | Body | Size | Time |
//! |---|---|---|
//! | Typical: six input messages, eight tools | 1.4 KB | 2 us |
//! | Long stateless history | 255 KiB | 0.17 ms |
//! | One escaped string | 256 KiB | 0.29 ms |
//! | Numbers | 256 KiB | 0.36 ms |
//! | Long stateless history, at the gateways' cap | 50 MiB | 34 ms |
//! | One escaped string | 50 MiB | 60 ms |
//! | Numbers | 50 MiB | 73 ms |
//! | Worst: many one-letter strings (`{"input":["a","a",...]}`) | 50 MiB | 116 ms |
//!
//! The cost is linear in the body: about 0.7 ms per MiB for a realistic history and about
//! 2.3 ms per MiB in the worst case measured. So `body_inspection` scans a body over 256 KiB
//! (about 0.6 ms at worst) on tokio's blocking pool, never on an async worker, and the bodies
//! held for it are bounded by the process-wide prefetch budget (`prefetch_budget`). Design note
//! (D-PERF-01): the SDD's D-PERF-01 table budgets 0.1 ms for this scan; a body past about
//! 40 KiB (worst case) or 150 KiB (realistic) exceeds it. The SDD should give a per-MiB cost
//! instead. Only Responses requests pay it.

use std::cell::Cell;
use std::fmt;

use axum::body::Body;
use axum::extract::{Request, State};
use axum::http::header::CONTENT_TYPE;
use axum::http::{HeaderValue, StatusCode};
use axum::response::Response;
use dynamo_pool_link::refusal::{ErrorCode, ErrorOrigin, OpenAiError, l2_error_response};
use serde::de::{self, DeserializeSeed, MapAccess, SeqAccess, Visitor};
use stargate_protocol::tunnel_contract::{
    HEADER_MODEL, HEADER_REQUEST_ID, HEADER_STARGATE_ERROR_CODE,
};
use tracing::debug;

use super::ProxyAppState;
use super::inputs::{echo_request_id, ensure_request_id};

/// What makes a request stateful (D-SG-06).
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub(crate) enum StatefulMember {
    /// The top-level body member `previous_response_id`: continues a stored response.
    PreviousResponseId,
    /// The top-level body member `conversation`: continues a stored conversation.
    Conversation,
    /// `GET` or `DELETE /v1/responses/{id}`: reads or deletes a stored response. Not a body
    /// member; never returned by [`scan_stateful_members`].
    StoredResponse,
}

impl StatefulMember {
    /// The body members [`scan_stateful_members`] looks for.
    pub(crate) const BODY_MEMBERS: [Self; 2] = [Self::PreviousResponseId, Self::Conversation];

    /// Every value, a `member` metric label.
    #[cfg(test)]
    pub(crate) const ALL: [Self; 3] = [
        Self::PreviousResponseId,
        Self::Conversation,
        Self::StoredResponse,
    ];

    /// The member name (`stored_response` for the stored-response routes), also the `member`
    /// metric label.
    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::PreviousResponseId => "previous_response_id",
            Self::Conversation => "conversation",
            Self::StoredResponse => "stored_response",
        }
    }

    fn from_name(name: &str) -> Option<Self> {
        Self::BODY_MEMBERS
            .into_iter()
            .find(|member| member.as_str() == name)
    }
}

/// Why the stateful scan could not decide.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub(crate) enum Undetermined {
    /// The body does not start (after JSON whitespace) with `{`.
    NotAnObject,
    /// The JSON is invalid before the stop point (including a truncated body and nesting
    /// past `serde_json`'s recursion limit).
    InvalidJson,
    /// The prefetch deadline passed before the whole body arrived.
    BodyUnavailable,
}

impl Undetermined {
    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::NotAnObject => "not_an_object",
            Self::InvalidJson => "invalid_json",
            Self::BodyUnavailable => "body_unavailable",
        }
    }
}

/// The result of [`scan_stateful_members`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum StatefulScan {
    /// The top-level object ended without a stateful member.
    Stateless,
    /// The first stateful member in body order.
    Stateful(StatefulMember),
    /// The scan could not decide; the request is refused ([`undetermined_refusal`]).
    Undetermined(Undetermined),
}

impl StatefulScan {
    /// The `request.stateful.member` span value: the member, `none` or `undetermined`.
    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::Stateless => "none",
            Self::Stateful(member) => member.as_str(),
            Self::Undetermined(_) => "undetermined",
        }
    }
}

// D-SG-06 (SRD ING-12): Stargate's own scan of the top-level members of the whole body, before
// placement, for every model and policy; nested values are skipped.
/// Scans the top-level members of a whole Responses body for stateful members.
///
/// `body` must be the whole request body: a prefix scans as [`Undetermined::InvalidJson`] when
/// it ends inside the top-level object. Pure; stops at the first stateful member, else reads
/// to the end, where only JSON whitespace may follow the top-level object. See the module docs
/// for the rules.
pub(crate) fn scan_stateful_members(body: &[u8]) -> StatefulScan {
    let first = body
        .iter()
        .find(|byte| !matches!(byte, b' ' | b'\t' | b'\n' | b'\r'));
    if first != Some(&b'{') {
        return StatefulScan::Undetermined(Undetermined::NotAnObject);
    }
    let found = Cell::new(None);
    let mut deserializer = serde_json::Deserializer::from_slice(body);
    let result = TopLevel { found: &found }.deserialize(&mut deserializer);
    if let Some(member) = found.get() {
        return StatefulScan::Stateful(member);
    }
    // D-SG-06 (SRD ING-12): anything but whitespace after the top-level object (for example a
    // second object a lenient parser might read) fails closed as invalid JSON.
    match result.and_then(|()| deserializer.end()) {
        Ok(()) => StatefulScan::Stateless,
        Err(_) => StatefulScan::Undetermined(Undetermined::InvalidJson),
    }
}

// D-SG-06 (SRD ING-12), D-API-03 (SRD ING-06): 400 stateful_request_unsupported from the catalog.
/// The refusal for a request that needs stored state.
///
/// Built by pool-link's `l2_error_response`, so the body is the OpenAI error object of the L2
/// catalog (`type` `invalid_request_error`, origin `l2`) with
/// `x-stargate-error-code: stateful_request_unsupported`. The message names the member or the
/// route, never a value. `model` is left out of the body when unknown. A `/v1/messages`-style
/// Anthropic body is never needed here: only Responses routes are stateful.
pub(crate) fn stateful_request_unsupported(
    request_id: &str,
    model: Option<&str>,
    member: StatefulMember,
) -> Response<Body> {
    let message = match member {
        StatefulMember::StoredResponse => {
            "Stateful requests are not supported: this router keeps no stored responses, so \
             they cannot be read or deleted."
                .to_owned()
        }
        member => format!(
            "Stateful requests are not supported: `{}` needs stored state, which this router \
             does not keep. Send the whole conversation instead.",
            member.as_str()
        ),
    };
    let error = l2_error_response(
        ErrorCode::StatefulRequestUnsupported,
        Some(request_id),
        model,
        Some(&message),
        None,
    );
    let mut response = Response::new(Body::from(error.body));
    *response.status_mut() = error.status;
    *response.headers_mut() = error.headers;
    response
}

/// `x-stargate-error-code` (and body `code`) of a Responses request whose body did not arrive
/// whole within the prefetch deadline: `408`. A stable wire value; not in pool-link's catalog
/// yet (Design note in [`undetermined_refusal`]).
pub(crate) const ERROR_REQUEST_BODY_TIMEOUT: &str = "request_body_timeout";

// D-SG-06 (SRD ING-12): an undetermined scan fails closed; nothing unscanned is placed.
/// The refusal of a Responses request whose stateful scan could not decide: `400
/// invalid_request` for a body that is not a JSON object or is invalid JSON, `408
/// request_body_timeout` for a body that did not arrive within the prefetch deadline. Both are
/// OpenAI error objects with origin `l2`, `x-request-id` and the model.
///
/// Design note (D-SG-06, D-API-03): the SDD's error catalog has no row for a body that arrives
/// too slowly to scan; `request_body_timeout` (408) is added here and built with pool-link's
/// `OpenAiError` because pool-link's `ErrorCode` does not have it. It should join the catalog
/// (D-API-03, D-API-10).
pub(crate) fn undetermined_refusal(
    request_id: &str,
    model: &str,
    reason: Undetermined,
) -> Response<Body> {
    let (status, code, error_type, message) = match reason {
        Undetermined::NotAnObject | Undetermined::InvalidJson => (
            ErrorCode::InvalidRequest.status(),
            ErrorCode::InvalidRequest.as_str(),
            ErrorCode::InvalidRequest.error_type(),
            "The request body is not a valid JSON object.",
        ),
        Undetermined::BodyUnavailable => (
            StatusCode::REQUEST_TIMEOUT,
            ERROR_REQUEST_BODY_TIMEOUT,
            "invalid_request_error",
            "The request body did not arrive in time to be checked.",
        ),
    };
    let body = OpenAiError {
        message,
        error_type,
        param: "",
        code,
        origin: ErrorOrigin::L2,
        request_id: Some(request_id),
        model: Some(model),
    }
    .to_body();
    let mut response = Response::new(Body::from(body));
    *response.status_mut() = status;
    let headers = response.headers_mut();
    headers.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
    headers.insert(HEADER_STARGATE_ERROR_CODE, HeaderValue::from_static(code));
    if let Ok(value) = HeaderValue::from_str(request_id) {
        headers.insert(HEADER_REQUEST_ID, value);
    }
    response
}

// D-SG-06 (SRD ING-12), D-API-01 (SRD ING-01): GET and DELETE /v1/responses/{id} are routed only
// to be refused with the distinct code.
/// The handler of `GET`, `DELETE` and `POST /v1/responses/{id}` (and anything below it, such as
/// `/v1/responses/{id}/input_items` and `POST /v1/responses/{id}/cancel`): always
/// `400 stateful_request_unsupported`, before anything else, and nothing reaches a pool.
///
/// The request ID is the caller's or a new UUIDv7 (D-SG-02), echoed on the response. The model
/// in the body is the `x-model` value when one is sent; the counter
/// (`stargate_stateful_requests_total{member="stored_response",action="refused"}`) is labelled
/// with an empty routing key and model, since nothing on this route is validated and the
/// labels must stay bounded.
pub(crate) async fn refuse_stored_response(
    State(app): State<ProxyAppState>,
    request: Request,
) -> Response<Body> {
    let (mut parts, _body) = request.into_parts();
    let request_id = ensure_request_id(&mut parts.headers, &app.input_metrics);
    let model = parts
        .headers
        .get(HEADER_MODEL)
        .and_then(|value| value.to_str().ok())
        .map(str::trim)
        .filter(|model| !model.is_empty());
    app.metrics
        .stateful_requests_total(None, "", StatefulMember::StoredResponse.as_str(), "refused")
        .inc();
    debug!(
        request_id = request_id.to_str().unwrap_or_default(),
        method = %parts.method,
        "refusing a stored-response request: this router keeps no stored responses"
    );
    let mut response = stateful_request_unsupported(
        request_id.to_str().unwrap_or_default(),
        model,
        StatefulMember::StoredResponse,
    );
    echo_request_id(&mut response, &request_id);
    response
}

/// Sentinel error that ends the scan once a stateful member is found.
const STOP: &str = "stateful scan stopped";

/// The top-level object: reads member names, checks the stateful members and
/// skips every other value.
struct TopLevel<'a> {
    found: &'a Cell<Option<StatefulMember>>,
}

impl<'de> DeserializeSeed<'de> for TopLevel<'_> {
    type Value = ();

    fn deserialize<D: de::Deserializer<'de>>(self, deserializer: D) -> Result<(), D::Error> {
        deserializer.deserialize_map(self)
    }
}

impl<'de> Visitor<'de> for TopLevel<'_> {
    type Value = ();

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("a JSON object")
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<(), A::Error> {
        while let Some(member) = map.next_key_seed(MemberName)? {
            let Some(member) = member else {
                map.next_value_seed(Skip)?;
                continue;
            };
            if map.next_value_seed(MemberValue(member))? {
                self.found.set(Some(member));
                return Err(de::Error::custom(STOP));
            }
        }
        Ok(())
    }
}

/// A member name, decoded: the stateful member it names, if any.
struct MemberName;

impl<'de> DeserializeSeed<'de> for MemberName {
    type Value = Option<StatefulMember>;

    fn deserialize<D: de::Deserializer<'de>>(
        self,
        deserializer: D,
    ) -> Result<Self::Value, D::Error> {
        deserializer.deserialize_str(self)
    }
}

impl<'de> Visitor<'de> for MemberName {
    type Value = Option<StatefulMember>;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("a member name")
    }

    fn visit_str<E: de::Error>(self, name: &str) -> Result<Self::Value, E> {
        Ok(StatefulMember::from_name(name))
    }
}

/// The value of a stateful member: `true` when it makes the request stateful,
/// which every value except `null` and `""` does. Nested values are skipped
/// with full validation.
struct MemberValue(StatefulMember);

impl<'de> DeserializeSeed<'de> for MemberValue {
    type Value = bool;

    fn deserialize<D: de::Deserializer<'de>>(self, deserializer: D) -> Result<bool, D::Error> {
        deserializer.deserialize_any(self)
    }
}

impl<'de> Visitor<'de> for MemberValue {
    type Value = bool;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "a value of {}", self.0.as_str())
    }

    fn visit_bool<E: de::Error>(self, _: bool) -> Result<bool, E> {
        Ok(true)
    }

    fn visit_i64<E: de::Error>(self, _: i64) -> Result<bool, E> {
        Ok(true)
    }

    fn visit_u64<E: de::Error>(self, _: u64) -> Result<bool, E> {
        Ok(true)
    }

    fn visit_f64<E: de::Error>(self, _: f64) -> Result<bool, E> {
        Ok(true)
    }

    fn visit_str<E: de::Error>(self, value: &str) -> Result<bool, E> {
        Ok(!value.is_empty())
    }

    fn visit_unit<E: de::Error>(self) -> Result<bool, E> {
        Ok(false)
    }

    fn visit_none<E: de::Error>(self) -> Result<bool, E> {
        Ok(false)
    }

    fn visit_seq<A: SeqAccess<'de>>(self, seq: A) -> Result<bool, A::Error> {
        Skip.visit_seq(seq)?;
        Ok(true)
    }

    fn visit_map<A: MapAccess<'de>>(self, map: A) -> Result<bool, A::Error> {
        Skip.visit_map(map)?;
        Ok(true)
    }
}

/// Skips any JSON value while `serde_json` validates it (strings, escapes,
/// numbers, nesting), without building a tree. `IgnoredAny` is not used: it
/// skips strings without validating UTF-8 or surrogate escapes, and the
/// `ck2` validation rules require both (pool-link `conversation_key`).
#[derive(Clone, Copy)]
struct Skip;

impl<'de> DeserializeSeed<'de> for Skip {
    type Value = ();

    fn deserialize<D: de::Deserializer<'de>>(self, deserializer: D) -> Result<(), D::Error> {
        deserializer.deserialize_any(self)
    }
}

impl<'de> Visitor<'de> for Skip {
    type Value = ();

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("any JSON value")
    }

    fn visit_bool<E: de::Error>(self, _: bool) -> Result<(), E> {
        Ok(())
    }

    fn visit_i64<E: de::Error>(self, _: i64) -> Result<(), E> {
        Ok(())
    }

    fn visit_u64<E: de::Error>(self, _: u64) -> Result<(), E> {
        Ok(())
    }

    fn visit_f64<E: de::Error>(self, _: f64) -> Result<(), E> {
        Ok(())
    }

    fn visit_str<E: de::Error>(self, _: &str) -> Result<(), E> {
        Ok(())
    }

    fn visit_unit<E: de::Error>(self) -> Result<(), E> {
        Ok(())
    }

    fn visit_none<E: de::Error>(self) -> Result<(), E> {
        Ok(())
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<(), A::Error> {
        while seq.next_element_seed(Skip)?.is_some() {}
        Ok(())
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<(), A::Error> {
        while map.next_key_seed(Skip)?.is_some() {
            map.next_value_seed(Skip)?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use dynamo_pool_link::conversation_key::PARSE_WINDOW_BYTES;

    use super::*;

    fn scan(body: &str) -> StatefulScan {
        scan_stateful_members(body.as_bytes())
    }

    fn stateful(member: StatefulMember) -> StatefulScan {
        StatefulScan::Stateful(member)
    }

    // D-SG-06 (SRD ING-12): the three stateful members and the values that make them stateful.
    #[test]
    fn stateful_members_and_values() {
        for (body, expected) in [
            (
                r#"{"previous_response_id":"resp_1","input":"And then?"}"#,
                stateful(StatefulMember::PreviousResponseId),
            ),
            (
                r#"{"input":"And then?","previous_response_id":"resp_1"}"#,
                stateful(StatefulMember::PreviousResponseId),
            ),
            (
                r#"{"conversation":"conv_1","input":"Hi"}"#,
                stateful(StatefulMember::Conversation),
            ),
            (
                r#"{"conversation":{"id":"conv_1"},"input":"Hi"}"#,
                stateful(StatefulMember::Conversation),
            ),
            // A malformed but present value still names stored state.
            (
                r#"{"previous_response_id":7}"#,
                stateful(StatefulMember::PreviousResponseId),
            ),
            (
                r#"{"conversation":["conv_1"]}"#,
                stateful(StatefulMember::Conversation),
            ),
            // Absent, null or empty values are not stateful.
            (r#"{"input":"Hi"}"#, StatefulScan::Stateless),
            (
                r#"{"previous_response_id":null,"conversation":null}"#,
                StatefulScan::Stateless,
            ),
            (
                r#"{"previous_response_id":"","conversation":""}"#,
                StatefulScan::Stateless,
            ),
            // D-SG-06 (SRD ING-12): a create with `store: true` alone is not stateful.
            (r#"{"input":"Hi","store":true}"#, StatefulScan::Stateless),
            (r#"{"store":false,"input":"Hi"}"#, StatefulScan::Stateless),
            (r#"{}"#, StatefulScan::Stateless),
        ] {
            assert_eq!(scan(body), expected, "{body}");
        }
    }

    // D-SG-06 (SRD ING-12): top-level members only, exact names after unescaping.
    #[test]
    fn only_top_level_members_with_exact_names_count() {
        for (body, expected) in [
            (
                r#"{"metadata":{"previous_response_id":"resp_1","conversation":"c"},"input":[{"role":"user","content":"previous_response_id"}]}"#,
                StatefulScan::Stateless,
            ),
            (
                r#"{"Previous_Response_Id":"resp_1","CONVERSATION":"c"}"#,
                StatefulScan::Stateless,
            ),
            (
                r#"{"previous_response_id":"resp_1"}"#,
                stateful(StatefulMember::PreviousResponseId),
            ),
        ] {
            assert_eq!(scan(body), expected, "{body}");
        }
    }

    // D-SG-06 (SRD ING-12): any stateful occurrence of a repeated member counts, and the
    // first stateful member in body order is reported.
    #[test]
    fn repeated_members_and_order() {
        assert_eq!(
            scan(r#"{"previous_response_id":null,"previous_response_id":"resp_1"}"#),
            stateful(StatefulMember::PreviousResponseId)
        );
        assert_eq!(
            scan(r#"{"previous_response_id":"resp_1","previous_response_id":null}"#),
            stateful(StatefulMember::PreviousResponseId)
        );
        assert_eq!(
            scan(r#"{"conversation":"conv_1","previous_response_id":"resp_1"}"#),
            stateful(StatefulMember::Conversation)
        );
    }

    // D-SG-06, D-SG-31 (SRD ING-12, SVC-04): the conversation key's validation rules.
    #[test]
    fn undetermined_bodies_follow_the_ck2_validation_rules() {
        let undetermined = StatefulScan::Undetermined;
        for (body, expected) in [
            ("", undetermined(Undetermined::NotAnObject)),
            (" [1]", undetermined(Undetermined::NotAnObject)),
            ("\u{feff}{}", undetermined(Undetermined::NotAnObject)),
            (r#"{"input":"Hi""#, undetermined(Undetermined::InvalidJson)),
            (
                r#"{"input":"Hi",}"#,
                undetermined(Undetermined::InvalidJson),
            ),
            // Validation of skipped values: an unpaired surrogate, a number
            // that overflows a 64-bit float.
            (
                r#"{"input":"\ud800","previous_response_id":"resp_1"}"#,
                undetermined(Undetermined::InvalidJson),
            ),
            (
                r#"{"temperature":1e400,"conversation":"conv_1"}"#,
                undetermined(Undetermined::InvalidJson),
            ),
            // Bytes after the stop point are not read.
            (
                r#"{"conversation":"conv_1","input":"#,
                stateful(StatefulMember::Conversation),
            ),
            // D-SG-06 (SRD ING-12): trailing data fails closed; trailing whitespace does not.
            (
                r#"{"input":"Hi"} trailing"#,
                undetermined(Undetermined::InvalidJson),
            ),
            (
                r#"{"input":"x"}{"previous_response_id":"r"}"#,
                undetermined(Undetermined::InvalidJson),
            ),
            ("{\"input\":\"Hi\"} \r\n\t", StatefulScan::Stateless),
            // Leading whitespace is skipped; a UTF-8 BOM is not JSON.
            (
                " \n\t{\"conversation\":\"c\"}",
                stateful(StatefulMember::Conversation),
            ),
            // Escaped member names are matched after unescaping.
            (
                r#"{"previous\u005fresponse_id":"resp_1"}"#,
                stateful(StatefulMember::PreviousResponseId),
            ),
            (
                r#"{"\u0063onversation":{"id":"c"}}"#,
                stateful(StatefulMember::Conversation),
            ),
        ] {
            assert_eq!(scan(body), expected, "{body:?}");
        }
        // Invalid UTF-8 inside a skipped string.
        let mut body = br#"{"input":""#.to_vec();
        body.extend_from_slice(&[0xff, b'"', b'}']);
        assert_eq!(
            scan_stateful_members(&body),
            undetermined(Undetermined::InvalidJson)
        );
    }

    // D-SG-06 (SRD ING-12): the whole body is scanned, so a member after 300 KiB of input (past
    // the 256 KiB conversation-key window) is found.
    #[test]
    fn a_member_after_300_kib_of_input_is_found() {
        let long_input = "x".repeat(300 * 1024);
        let late = format!(r#"{{"input":"{long_input}","previous_response_id":"resp_1"}}"#);
        assert!(late.len() > PARSE_WINDOW_BYTES);
        assert_eq!(scan(&late), stateful(StatefulMember::PreviousResponseId));
        let history = vec![r#"{"role":"user","content":"Hi"}"#; 12_000].join(",");
        let late_conversation =
            format!(r#"{{"input":[{history}],"tools":[],"conversation":{{"id":"conv_1"}}}}"#);
        assert!(late_conversation.len() > 300 * 1024);
        assert_eq!(
            scan(&late_conversation),
            stateful(StatefulMember::Conversation)
        );
        // A prefix of a body is truncated JSON, never stateless.
        assert_eq!(
            scan_stateful_members(&late.as_bytes()[..PARSE_WINDOW_BYTES]),
            StatefulScan::Undetermined(Undetermined::InvalidJson)
        );
        let early = format!(r#"{{"previous_response_id":"resp_1","input":"{long_input}"}}"#);
        assert_eq!(scan(&early), stateful(StatefulMember::PreviousResponseId));
        let stateless = format!(r#"{{"store":true,"input":"{long_input}"}}"#);
        assert_eq!(scan(&stateless), StatefulScan::Stateless);
    }

    // D-SG-06, D-API-03 (SRD ING-12, ING-06): the refusal comes from the L2 error catalog.
    #[tokio::test]
    async fn refusal_is_the_catalog_error_without_the_member_value() {
        for (member, model, named) in [
            (
                StatefulMember::PreviousResponseId,
                Some("model-a"),
                "previous_response_id",
            ),
            (
                StatefulMember::Conversation,
                Some("model-a"),
                "conversation",
            ),
            (StatefulMember::StoredResponse, None, "stored responses"),
        ] {
            let response = stateful_request_unsupported("req-7", model, member);

            assert_eq!(response.status(), axum::http::StatusCode::BAD_REQUEST);
            let headers = response.headers();
            assert_eq!(
                headers["x-stargate-error-code"],
                "stateful_request_unsupported"
            );
            assert_eq!(headers["x-request-id"], "req-7");
            assert_eq!(headers["content-type"], "application/json");
            let body = axum::body::to_bytes(response.into_body(), usize::MAX)
                .await
                .unwrap();
            let body: serde_json::Value = serde_json::from_slice(&body).unwrap();
            let error = &body["error"];
            assert_eq!(error["code"], "stateful_request_unsupported");
            assert_eq!(error["type"], "invalid_request_error");
            assert_eq!(error["origin"], "l2");
            assert_eq!(error["request_id"], "req-7");
            match model {
                Some(model) => assert_eq!(error["model"], model),
                None => assert!(error.get("model").is_none(), "{body}"),
            }
            let message = error["message"].as_str().unwrap();
            assert!(message.contains(named), "{message}");
        }
    }

    #[test]
    fn member_labels_are_distinct() {
        let labels = StatefulMember::ALL.map(StatefulMember::as_str);
        let unique: std::collections::HashSet<_> = labels.iter().collect();
        assert_eq!(unique.len(), labels.len());
        assert_eq!(StatefulMember::from_name("stored_response"), None);
    }

    // D-PERF-01 (SRD PER-01): measured cost of the scan, for the module docs. Run with
    // `cargo test --release -p stargate --lib -- --ignored --nocapture stateful_scan_cost`.
    #[test]
    #[ignore = "manual measurement; run in release"]
    fn stateful_scan_cost() {
        let message =
            r#"{"role":"user","content":"Please refactor the parser and keep the tests green."}"#;
        let typical = format!(
            r#"{{"model":"m","input":[{}],"tools":[{}],"stream":true,"store":false}}"#,
            [message; 6].join(","),
            [r#"{"type":"function","name":"read_file","parameters":{"type":"object","properties":{"path":{"type":"string"}}}}"#; 8].join(",")
        );
        let history_items = (PARSE_WINDOW_BYTES - 1024) / (message.len() + 1);
        let long_history = format!(
            r#"{{"input":[{}],"store":false}}"#,
            vec![message; history_items].join(",")
        );
        let escaped = format!(
            r#"{{"input":"{}","store":false}}"#,
            "\\u00e9".repeat((PARSE_WINDOW_BYTES - 64) / 6)
        );
        let numbers = format!(
            r#"{{"logit_bias":[{}],"store":false}}"#,
            vec!["1.5e-3"; (PARSE_WINDOW_BYTES - 64) / 7].join(",")
        );
        // D-SG-06: the whole body is scanned, up to the gateways' 50 MiB cap.
        let gateway_cap_history = format!(
            r#"{{"input":[{}],"store":false}}"#,
            vec![message; 50 * 1024 * 1024 / (message.len() + 1)].join(",")
        );
        const CAP: usize = 50 * 1024 * 1024;
        let cap_escaped = format!(
            r#"{{"input":"{}","store":false}}"#,
            "\\u00e9".repeat(CAP / 6)
        );
        let cap_numbers = format!(
            r#"{{"logit_bias":[{}],"store":false}}"#,
            vec!["1.5e-3"; CAP / 7].join(",")
        );
        let cap_tiny_strings = format!(
            r#"{{"input":[{}],"store":false}}"#,
            vec![r#""a""#; CAP / 4].join(",")
        );
        for (name, body) in [
            ("typical", &typical),
            ("long history", &long_history),
            ("escaped string", &escaped),
            ("numbers", &numbers),
            ("50 MiB history", &gateway_cap_history),
            ("50 MiB escaped string", &cap_escaped),
            ("50 MiB numbers", &cap_numbers),
            ("50 MiB tiny strings", &cap_tiny_strings),
        ] {
            let iterations = if body.len() > 1024 * 1024 { 10 } else { 1000 };
            let started = std::time::Instant::now();
            for _ in 0..iterations {
                std::hint::black_box(scan_stateful_members(std::hint::black_box(body.as_bytes())));
            }
            let per_scan = started.elapsed() / iterations;
            println!(
                "{name}: {} bytes, {:?} per scan, {:?}",
                body.len(),
                per_scan,
                scan_stateful_members(body.as_bytes())
            );
        }
    }
}
