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

//! Stateful request detection: SDD 3.2, D-SG-06 (SRD ING-12).
//!
//! Stargate keeps no conversation state. A Responses request that needs
//! stored state is refused with `400 stateful_request_unsupported` before
//! placement, unless the model's pools declare the feature
//! `stateful_responses` (SDD 3.4, D-SG-24; the name comes from
//! `dynamo_pool_link::names`). Then it passes through unchanged and is never
//! placed by the conversation key (the hint and the load policy place it).
//! The refusal uses the L2 error catalog in pool-link (SDD 3.1, D-API-03,
//! D-API-10): an OpenAI error object with `x-stargate-error-code`,
//! `x-request-id`, origin `l2` and the model.
//!
//! # What counts as stateful
//!
//! Only `POST /v1/responses` bodies are scanned, and only their top-level
//! members:
//!
//! - `previous_response_id` with any value other than `null` or `""`;
//! - `conversation` with any value other than `null` or `""` (an ID string
//!   or an object such as `{"id": "conv_..."}`);
//! - `store` with the value `true`.
//!
//! Member names match exactly (case-sensitive, after JSON unescaping), as
//! OpenAI-compatible servers read them. When a member occurs more than once,
//! any stateful occurrence counts: a server may honour either occurrence, so
//! the scan takes the side that keeps state out of L2.
//!
//! Design note (D-SG-06): the SDD lists "`store: true` reads" without
//! defining them further. Stargate routes no read endpoint for stored
//! objects (`GET /v1/responses/{id}` and friends are not proxied at all), so
//! the only request that can ask for stored state through Stargate is a
//! create request. This slice reads the item as "requests that create state
//! for a later read" and refuses an explicit `"store": true`: it asks the
//! serving pool to retain the response so a later request can name it, and
//! ING-12 traces to L1's zero data retention requirement (R-CMP-02), so a
//! pool that retains state must say so by declaring `stateful_responses`. An
//! absent `store` is not refused, although OpenAI's default for it is
//! `true`: refusing it would refuse nearly every Responses request, and
//! engines behind L2 pools do not retain responses unless configured to.
//!
//! # Scan
//!
//! The scan uses the parse window and validation rules of the `ck1`
//! conversation key (pool-link `conversation_key`, D-SG-31): only the first
//! `PARSE_WINDOW_BYTES` (256 KiB) are read, as JSON, from the first byte to
//! the stop point, and everything read must be valid JSON (`serde_json`, with
//! strings, escapes and numbers validated). The stop point is the first
//! stateful member, else the end of the top-level object. Bytes after the
//! stop point are not read. pool-link has no helper for this scan, so it is
//! written here, the same way as pool-link's (a `serde_json` deserializer
//! with hand-written visitors that skip unused values without building a
//! tree).
//!
//! When the scan cannot decide (the body is not a JSON object, the JSON is
//! invalid before the stop point, or the window ends inside the top-level
//! object), the request is [`StatefulScan::Undetermined`]: it is not refused.
//!
//! Design note (D-SG-06): pool-link's `conversation_key` docs say Stargate
//! detects stateful requests "over the whole body". This scan stops at the
//! 256 KiB window instead, so a stateful member that follows more than
//! 256 KiB of other members (for example a client that writes a long `input`
//! before `previous_response_id`) is not seen. Reading past the window would
//! mean buffering and parsing up to the 50 MiB body limit before placement,
//! far outside the D-PERF-01 budget. Such a request passes through
//! unrefused: the pool sees `previous_response_id` and answers as it would
//! today. Undetermined scans are counted (`member="undetermined"`), so the
//! gap is visible.
//!
//! # Measured cost (D-PERF-01)
//!
//! Release build, one core, the ignored test `stateful_scan_cost` on the
//! development workstation (December 2026); times are per scan:
//!
//! | Body | Size | Time |
//! |---|---|---|
//! | Typical: six input messages, eight tools | 1.4 KB | 2 us |
//! | Long stateless history filling the window | 255 KiB | 0.18 ms |
//! | Worst: one escaped string filling the window | 256 KiB | 0.30 ms |
//! | Worst: numbers filling the window | 256 KiB | 0.37 ms |
//!
//! Design note (D-PERF-01): the SDD budgets 0.1 ms at p99 for the first-turn
//! parse and has no line for D-SG-06. Unlike the `ck1` scan, which stops at
//! the first user message, this scan must read every top-level member, so
//! its cost grows with the body up to the window: a stateless client that
//! resends a long history (for example a coding agent with `store: false`)
//! pays up to about 0.2 ms per request, and a crafted body up to about
//! 0.4 ms, on top of the `ck1` scan. Both fit in the 3.6 ms reserve of the
//! D-PERF-01 table but not in the 0.1 ms parse line. A way to remove the
//! cost, for the SDD to decide: a trusted gateway header that marks stateful
//! requests (the LLM gateway already decodes Responses bodies and knows
//! `previous_response_id` and `conversation`), so Stargate would not scan.
//!
//! # Pool features
//!
//! Pools do not announce optimization features to Stargate yet; they arrive
//! with the pool control stream (SDD 3.6, D-PRL-01). [`PoolFeatures`] is the
//! seam: in production it reports every feature as not declared, so every
//! stateful request is refused until that slice wires it. Design note
//! (D-SG-06, D-SG-09): when it is wired, a passed-through stateful request
//! must also be limited to the pools that declare `stateful_responses`
//! (D-SG-09 eligibility); this slice has no such pools to filter.

use std::cell::Cell;
use std::fmt;

use axum::body::Body;
use axum::response::Response;
use dynamo_pool_link::conversation_key::PARSE_WINDOW_BYTES;
use dynamo_pool_link::names::Feature;
use dynamo_pool_link::refusal::{ErrorCode, l2_error_response};
use serde::de::{self, DeserializeSeed, MapAccess, SeqAccess, Visitor};

use crate::routing_state::{RoutingTargetKey, StargateState};

/// A top-level Responses member that needs stored state (D-SG-06).
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub(crate) enum StatefulMember {
    /// `previous_response_id`: continues a stored response.
    PreviousResponseId,
    /// `conversation`: continues a stored conversation.
    Conversation,
    /// `store: true`: asks the server to retain the response.
    Store,
}

impl StatefulMember {
    pub(crate) const ALL: [Self; 3] = [Self::PreviousResponseId, Self::Conversation, Self::Store];

    /// The member name, also the `member` metric label.
    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::PreviousResponseId => "previous_response_id",
            Self::Conversation => "conversation",
            Self::Store => "store",
        }
    }

    fn from_name(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|member| member.as_str() == name)
    }
}

/// Why the stateful scan could not decide.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub(crate) enum Undetermined {
    /// The window does not start (after JSON whitespace) with `{`.
    NotAnObject,
    /// The JSON is invalid before the stop point.
    InvalidJson,
    /// The window ended inside the top-level object.
    WindowExceeded,
    /// The body could not be read before placement.
    BodyUnavailable,
}

impl Undetermined {
    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::NotAnObject => "not_an_object",
            Self::InvalidJson => "invalid_json",
            Self::WindowExceeded => "window_exceeded",
            Self::BodyUnavailable => "body_unavailable",
        }
    }
}

/// The result of [`scan_stateful_members`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum StatefulScan {
    /// The top-level object ended inside the window without a stateful member.
    Stateless,
    /// The first stateful member in body order.
    Stateful(StatefulMember),
    /// The scan could not decide; the request is not refused.
    Undetermined(Undetermined),
}

impl StatefulScan {
    /// The `request.stateful.member` span value: the member, `none` or
    /// `undetermined`.
    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::Stateless => "none",
            Self::Stateful(member) => member.as_str(),
            Self::Undetermined(_) => "undetermined",
        }
    }
}

// D-SG-06 (SRD ING-12): Stargate's own scan of the top-level members, before placement.
/// Scans the top-level members of a Responses body for stateful members.
///
/// `body` is the request body, or a prefix of it longer than
/// `PARSE_WINDOW_BYTES` (the bytes past the window are never read; the
/// length only tells a window that ends inside the object from a truncated
/// body). Pure; reads at most the window. See the module docs for the rules.
pub(crate) fn scan_stateful_members(body: &[u8]) -> StatefulScan {
    let window = &body[..body.len().min(PARSE_WINDOW_BYTES)];
    let first = window
        .iter()
        .find(|byte| !matches!(byte, b' ' | b'\t' | b'\n' | b'\r'));
    if first != Some(&b'{') {
        return StatefulScan::Undetermined(Undetermined::NotAnObject);
    }
    let found = Cell::new(None);
    let mut deserializer = serde_json::Deserializer::from_slice(window);
    let result = TopLevel { found: &found }.deserialize(&mut deserializer);
    if let Some(member) = found.get() {
        return StatefulScan::Stateful(member);
    }
    match result {
        Ok(()) => StatefulScan::Stateless,
        Err(error) if error.is_eof() && body.len() > window.len() => {
            StatefulScan::Undetermined(Undetermined::WindowExceeded)
        }
        Err(_) => StatefulScan::Undetermined(Undetermined::InvalidJson),
    }
}

// D-SG-24 (SRD BKD-05, BKD-07): the feature check is a seam until pools announce features.
/// Whether the pools serving a model declare an optimization feature that
/// the model's configuration turns on (D-SG-24).
///
/// Production uses [`pools_declare_nothing`]: pool features are not visible
/// to Stargate yet (see the module docs). Tests substitute their own
/// function, like `first_turn_rendezvous::PoolSignals`.
#[derive(Clone, Copy)]
pub(crate) struct PoolFeatures {
    declares: fn(&StargateState, &RoutingTargetKey, Feature) -> bool,
}

impl Default for PoolFeatures {
    fn default() -> Self {
        Self {
            declares: pools_declare_nothing,
        }
    }
}

impl fmt::Debug for PoolFeatures {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("PoolFeatures")
    }
}

impl PoolFeatures {
    /// Whether `target`'s pools declare `feature` and its configuration
    /// enables it.
    pub(crate) fn declares(
        &self,
        state: &StargateState,
        target: &RoutingTargetKey,
        feature: Feature,
    ) -> bool {
        (self.declares)(state, target, feature)
    }

    #[cfg(test)]
    pub(crate) fn from_fn(
        declares: fn(&StargateState, &RoutingTargetKey, Feature) -> bool,
    ) -> Self {
        Self { declares }
    }
}

/// D-SG-24 seam: no pool declares any feature yet, because pools do not
/// announce features to Stargate before the pool control stream slice
/// (D-PRL-01). Replace this with a read of the declared features in the
/// routing target's pool view.
fn pools_declare_nothing(
    _state: &StargateState,
    _target: &RoutingTargetKey,
    _feature: Feature,
) -> bool {
    false
}

// D-SG-06 (SRD ING-12), D-API-03 (SRD ING-06): 400 stateful_request_unsupported from the catalog.
/// The refusal for a stateful request whose model's pools keep no state.
///
/// Built by pool-link's `l2_error_response`, so the body is the OpenAI error
/// object of the L2 catalog (`type` `invalid_request_error`, origin `l2`)
/// with `x-stargate-error-code: stateful_request_unsupported`. The message
/// names the member, never its value.
pub(crate) fn stateful_request_unsupported(
    request_id: &str,
    model: &str,
    member: StatefulMember,
) -> Response<Body> {
    let message = format!(
        "Stateful requests are not supported for this model: `{}` needs stored state, and no pool serving the model keeps it.",
        member.as_str()
    );
    let error = l2_error_response(
        ErrorCode::StatefulRequestUnsupported,
        Some(request_id),
        Some(model),
        Some(&message),
        None,
    );
    let mut response = Response::new(Body::from(error.body));
    *response.status_mut() = error.status;
    *response.headers_mut() = error.headers;
    response
}

/// Sentinel error that ends the scan once a stateful member is found.
const STOP: &str = "stateful scan stopped";

/// The top-level object: reads member names, checks the three stateful
/// members and skips every other value.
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

/// The value of a stateful member: `true` when it makes the request stateful.
/// Nested values are skipped with full validation.
struct MemberValue(StatefulMember);

impl<'de> DeserializeSeed<'de> for MemberValue {
    type Value = bool;

    fn deserialize<D: de::Deserializer<'de>>(self, deserializer: D) -> Result<bool, D::Error> {
        deserializer.deserialize_any(self)
    }
}

impl MemberValue {
    /// Whether a present, non-null value of this member is stateful: for
    /// `store` only `true` is; for the others any value but `""` is.
    fn present(self, is_true: bool, is_empty_string: bool) -> bool {
        match self.0 {
            StatefulMember::Store => is_true,
            StatefulMember::PreviousResponseId | StatefulMember::Conversation => !is_empty_string,
        }
    }
}

impl<'de> Visitor<'de> for MemberValue {
    type Value = bool;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("any JSON value")
    }

    fn visit_bool<E: de::Error>(self, value: bool) -> Result<bool, E> {
        Ok(self.present(value, false))
    }

    fn visit_i64<E: de::Error>(self, _: i64) -> Result<bool, E> {
        Ok(self.present(false, false))
    }

    fn visit_u64<E: de::Error>(self, _: u64) -> Result<bool, E> {
        Ok(self.present(false, false))
    }

    fn visit_f64<E: de::Error>(self, _: f64) -> Result<bool, E> {
        Ok(self.present(false, false))
    }

    fn visit_str<E: de::Error>(self, value: &str) -> Result<bool, E> {
        Ok(self.present(false, value.is_empty()))
    }

    fn visit_unit<E: de::Error>(self) -> Result<bool, E> {
        Ok(false)
    }

    fn visit_none<E: de::Error>(self) -> Result<bool, E> {
        Ok(false)
    }

    fn visit_seq<A: SeqAccess<'de>>(self, seq: A) -> Result<bool, A::Error> {
        Skip.visit_seq(seq)?;
        Ok(self.present(false, false))
    }

    fn visit_map<A: MapAccess<'de>>(self, map: A) -> Result<bool, A::Error> {
        Skip.visit_map(map)?;
        Ok(self.present(false, false))
    }
}

/// Skips any JSON value while `serde_json` validates it (strings, escapes,
/// numbers, nesting), without building a tree. `IgnoredAny` is not used: it
/// skips strings without validating UTF-8 or surrogate escapes, and the
/// `ck1` validation rules require both (pool-link `conversation_key`).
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
            (
                r#"{"input":"Hi","store":true}"#,
                stateful(StatefulMember::Store),
            ),
            // A malformed but present value still names stored state.
            (
                r#"{"previous_response_id":7}"#,
                stateful(StatefulMember::PreviousResponseId),
            ),
            // Absent, null or empty values are not stateful; only `store: true` is.
            (r#"{"input":"Hi"}"#, StatefulScan::Stateless),
            (
                r#"{"previous_response_id":null,"conversation":null,"store":null}"#,
                StatefulScan::Stateless,
            ),
            (
                r#"{"previous_response_id":"","conversation":""}"#,
                StatefulScan::Stateless,
            ),
            (r#"{"store":false,"input":"Hi"}"#, StatefulScan::Stateless),
            (r#"{"store":"true"}"#, StatefulScan::Stateless),
            (r#"{"store":1}"#, StatefulScan::Stateless),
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
                r#"{"metadata":{"previous_response_id":"resp_1","store":true},"input":[{"role":"user","content":"previous_response_id"}]}"#,
                StatefulScan::Stateless,
            ),
            (
                r#"{"Previous_Response_Id":"resp_1","STORE":true}"#,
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
            scan(r#"{"store":false,"store":true}"#),
            stateful(StatefulMember::Store)
        );
        assert_eq!(
            scan(r#"{"store":true,"store":false}"#),
            stateful(StatefulMember::Store)
        );
        assert_eq!(
            scan(r#"{"store":true,"previous_response_id":"resp_1"}"#),
            stateful(StatefulMember::Store)
        );
    }

    // D-SG-06, D-SG-31 (SRD ING-12, SVC-04): the ck1 window and validation rules.
    #[test]
    fn undetermined_bodies_follow_the_ck1_window_and_validation_rules() {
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
                r#"{"temperature":1e400,"store":true}"#,
                undetermined(Undetermined::InvalidJson),
            ),
            // Bytes after the stop point are not read.
            (r#"{"store":true,"input":"#, stateful(StatefulMember::Store)),
            (r#"{"input":"Hi"} trailing"#, StatefulScan::Stateless),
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

    // D-SG-06, D-PERF-01 (SRD ING-12, PER-01): the scan reads at most the window.
    #[test]
    fn the_window_bounds_the_scan() {
        let long_input = "x".repeat(PARSE_WINDOW_BYTES);
        let late = format!(r#"{{"input":"{long_input}","previous_response_id":"resp_1"}}"#);
        assert_eq!(
            scan(&late),
            StatefulScan::Undetermined(Undetermined::WindowExceeded)
        );
        // The same body cut at the window, with nothing after it, is truncated JSON.
        assert_eq!(
            scan_stateful_members(&late.as_bytes()[..PARSE_WINDOW_BYTES]),
            StatefulScan::Undetermined(Undetermined::InvalidJson)
        );
        let early = format!(r#"{{"previous_response_id":"resp_1","input":"{long_input}"}}"#);
        assert_eq!(scan(&early), stateful(StatefulMember::PreviousResponseId));
        let stateless = format!(r#"{{"store":false,"input":"{}"}}"#, "x".repeat(1000));
        assert_eq!(scan(&stateless), StatefulScan::Stateless);
    }

    // D-SG-06, D-API-03 (SRD ING-12, ING-06): the refusal comes from the L2 error catalog.
    #[tokio::test]
    async fn refusal_is_the_catalog_error_without_the_member_value() {
        let response =
            stateful_request_unsupported("req-7", "model-a", StatefulMember::PreviousResponseId);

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
        assert_eq!(error["model"], "model-a");
        assert_eq!(error["request_id"], "req-7");
        let message = error["message"].as_str().unwrap();
        assert!(message.contains("previous_response_id"), "{message}");
    }

    #[test]
    fn production_seam_declares_no_feature() {
        let state = StargateState::new();
        let target = RoutingTargetKey::new(None, "model-a");
        for feature in Feature::ALL {
            assert!(!PoolFeatures::default().declares(&state, &target, feature));
        }
        let declared = PoolFeatures::from_fn(|_, _, feature| feature == Feature::StatefulResponses);
        assert!(declared.declares(&state, &target, Feature::StatefulResponses));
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
        for (name, body) in [
            ("typical", &typical),
            ("long history", &long_history),
            ("escaped string", &escaped),
            ("numbers", &numbers),
        ] {
            let iterations = 1000;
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
