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

//! Request inspection before placement: the conversation key and turn flag,
//! the session-key fallback, and stateful detection.
//!
//! [`inspect_request_body`] runs once per request, after the request headers
//! are checked and before the load balancer runs. It implements:
//!
//! - SDD 3.4, D-SG-11 (SRD SEL-15, UC-1): the conversation key `ck2` of chat
//!   completions, Responses, completions and Anthropic Messages requests, from
//!   pool-link's `conversation_key::scan` over the request body bytes, which fills
//!   `ProxyRequestInputs::conversation_key`, the input of
//!   `LoadBalancerRequest::conversation_key`.
//! - SDD 3.4, D-SG-12 (SRD SEL-15): the turn flag from the same scan:
//!   `continuing_turn` is true for `Turn::Continuing` and false for `First`
//!   and `Unknown`, as the placement docs (`first_turn_rendezvous`) define.
//! - SDD 3.4, D-SG-31 (SRD SEL-06, SVC-04): the key goes to the pool as
//!   `x-stargate-conversation-key: ck2:<16 hex>` (pool-link
//!   `ConversationKey::to_header_value`); the session placement key `sk1` is
//!   specified below ("Session placement key `sk1`").
//! - SDD 3.4, D-SG-32 (SRD SEL-05, SEL-06, PXY-14, ING-17, UC-1): affinity
//!   precedence between the hint, `ck2` and `sk1` (below).
//! - SDD 3.2, D-SG-06 (SRD ING-12): stateful Responses requests are detected
//!   first, over the whole body, and refused (see `stateful`), for every model
//!   and every load policy.
//! - SDD 4.3, D-PERF-01 (SRD PER-01): the body is read and scanned only when
//!   the result is used (the conversation key within the 256 KiB window, the
//!   stateful scan over the whole Responses body), and never buffered twice.
//! - SDD 4.6, D-OBS-01 (SRD OBS-01, UC-6) and D-OBS-02 (SRD OBS-02): the
//!   outcome is recorded on the request span and counted with bounded labels
//!   (never a key, a session ID or a caller account).
//! - SDD 3.1, D-API-02 (SRD ING-11): a request without `x-input-tokens` and
//!   without `content-length` has its input tokens estimated from the body
//!   read here (`inputs::InputTokensSource::Pending`), and a request without
//!   `x-caller-account` has its key salted with the authenticated upstream
//!   identity ([`caller_account_salt`]).
//!
//! The span field `routing.conversation_key.value` carries the request's
//! `ck2` key (`ck2:<16 hex>`), the same value the pool receives as a header,
//! so a trace can follow one conversation across turns, replicas and pools.
//! It is a fingerprint of the first turn, not its content, and safe to log as
//! a correlation ID, but it is not a secret: the salt (`x-caller-account`) is
//! not secret either, so anyone who can read traces can confirm a guessed
//! short first turn (a known system prompt plus "Hi") offline. It never
//! appears in metrics.
//!
//! # When the body is read (D-PERF-01)
//!
//! | Algorithm and endpoint | Read before placement | Scans |
//! |---|---|---|
//! | any algorithm; Responses | the whole body, up to the replay limit (64 MiB by default) | stateful; and `ck2` under `first-turn-rendezvous` |
//! | `first-turn-rendezvous`; chat completions, completions, Messages | up to 256 KiB + 1 byte | `ck2` |
//! | `first-turn-rendezvous`; other endpoints | nothing | none; the session key comes from headers |
//! | another algorithm, no `x-input-tokens` and no `content-length`; other endpoints | up to 256 KiB + 1 byte | none; the length is the input-token estimate |
//! | another algorithm; other endpoints | nothing | none |
//!
//! The algorithm is the resolved one: the model's configuration, an
//! `x-routing-method` override or a routing expression. In the last row
//! [`inspect_request_body`] returns before it touches the request: the body
//! stays the unread `Body`, the first attempt streams it as it arrives, and
//! nothing is scanned, recorded or added, so those requests are handled
//! exactly as before this slice.
//!
//! The bytes come from the replay buffer: `ReplayableRequestBody::prefetch`
//! reads the start of the body (for Responses, the whole body) once, and the
//! same bytes are scanned, sent to the first pool and kept for retries. The
//! `ck2` scan reads only the first `PARSE_WINDOW_BYTES` (256 KiB); the one
//! extra byte tells a body that ends at the window from one that goes on
//! (`NoKey::WindowExceeded`). The stateful scan reads the whole Responses
//! body; one that goes on past the replay limit
//! (`ProxyRetryConfig::max_replay_body_bytes`) is refused with
//! `413 request_too_large` before placement, as a declared length over it
//! already is (D-SG-17), since it can be neither scanned whole nor replayed. The body is
//! never rewritten (D-API-01). The request is placed once that much of the
//! body, or all of it, has arrived; for typical requests the body arrives
//! with the headers. The scan time, without the wait for the bytes, is the
//! `stargate_request_body_scan_seconds` histogram and the
//! `routing.body_scan_us` span field.
//!
//! # Prefetch deadlines and failures (D-PERF-01)
//!
//! - The prefetch waits at most `ProxyAppState::prefetch_timeout`
//!   ([`DEFAULT_PREFETCH_TIMEOUT`], Proposed 10 s) from the request's arrival.
//!   Then a chat or completions request is placed without inspection
//!   (`body_unavailable`, unkeyed) and the rest of the body streams in the
//!   first attempt as without a prefetch. A Responses request is refused
//!   instead with `408 request_body_timeout` (D-SG-06 fails closed; SDD
//!   D-SG-06 gives the stateful scan's read this deadline, Proposed 10 s,
//!   capped at the first-byte deadline).
//! - It never waits past the request's first-byte deadline (SDD D-SG-03,
//!   `deadline`: arrival plus `x-request-timeout-ms`, the model default or
//!   `--quic-request-timeout-ms`), which also ends an upload that stalls
//!   during an attempt. Reaching it answers `504 upstream_timeout`, as that
//!   stalled attempt does, without placing the request.
//! - A body that fails to read (the client aborts, the framing breaks) is
//!   answered with `502 upstream_unreachable`, what Stargate answers today
//!   when the body fails during the attempt, and is never placed: Stargate
//!   knows before placement that the request cannot succeed.
//! - The routing wait budget (`x-max-wait-ms`) starts when the prefetch ends
//!   (`PreparedProxyRequest::wait_budget_start`), so a slow upload is not
//!   charged to the wait for capacity; before this slice the upload ran after
//!   placement and was not charged either. The retry budget
//!   (`x-stargate-max-wait-ms`) still counts from arrival; it always included
//!   the first attempt's upload.
//!
//! The span field `request.body_prefetch` records `complete`, `failed`,
//! `prefetch_deadline` or `request_deadline`.
//!
//! # Added time to first byte (D-PERF-01)
//!
//! Reading the body first means Stargate opens the pool stream once the
//! first 256 KiB (or the whole body) have arrived, instead of while they
//! arrive. Measured with the ignored test `prefetch_time_to_first_byte`
//! (`body_inspection_tests`; release build, loopback, one warm HTTP/1
//! connection from the client and one warm QUIC tunnel to a mock pool,
//! medians of 500 requests, December 2026). "Added" is against the same body
//! on `power-of-n` for chat, which reads nothing:
//!
//! | Body | Pool reads the whole body first | Pool answers on the request head |
//! |---|---|---|
//! | 2.2 KB | +2 to +6 us (of 0.22 ms) | +7 to +8 us |
//! | 66 KB | +20 to +50 us (of 1.1 ms) | +0.13 ms (of 0.95 ms) |
//! | 205 KB | within noise (of 3.1 ms) | +2.6 ms (of 1.0 ms) |
//!
//! The first column is the real case and the same for `first-turn-rendezvous`
//! chat requests and for Responses (measured before D-SG-06 read every
//! Responses body whole; for bodies under 256 KiB the read is the same): Pylon buffers the whole
//! body before it calls the engine, and an LLM engine reads the whole prompt
//! before its first token, so the body has to reach the pool before the
//! first byte anyway; the prefetch only stops overlapping the upload to
//! Stargate with the send to the pool. The second column is the bound for a
//! pool that answers before it has the body: the prefetch then adds the time
//! the body takes to reach Stargate. Over a real network the first column
//! grows by at most the time to send the prefetched bytes from Stargate to
//! the pool, which the prefetch no longer overlaps with the upload. Requests
//! outside the table's first three rows are not affected at all.
//!
//! # Key inputs
//!
//! The `ck2` spec (pool-link `conversation_key`) takes the endpoint, the
//! caller account, the model and the body:
//!
//! - Endpoint: the route's path (`Endpoint::from_path`).
//! - Caller account (the salt, [`caller_account_salt`]): the
//!   `x-caller-account` value as the spec defines it. It is a trusted header
//!   from the authenticated upstream (D-API-02). Without it, the salt is the
//!   authenticated upstream identity (D-SEC-01, `auth::upstream::UpstreamCaller`,
//!   `<cluster>/<namespace>/<service account>`), as SDD D-API-02 decides, and
//!   with upstream authentication off (development) the empty string. Both
//!   defaults are counted (`stargate_caller_account_defaulted_total`). The
//!   routing key (`x-routing-key`) was not chosen: it scopes pools, not
//!   callers, many accounts share one, and it already enters the rendezvous
//!   ranking of `first-turn-rendezvous`; as the salt it would also make
//!   Stargate's keys differ from every other implementation of the spec
//!   (D-SG-31: the gateway can compute the same key from the golden
//!   vectors, given the salt above). A value that is not UTF-8 gives no key
//!   (`invalid_caller_account`), since the spec's salt is UTF-8.
//! - Model: the `x-model` value (`RoutingTargetKey::model_id`); the body's
//!   `model` member is not read.
//! - Body: the prefetched bytes, exactly as received.
//!
//! Design note (D-SG-11, D-API-02): until the gateway sends
//! `x-caller-account`, every key of one gateway identity has the same salt,
//! so callers with identical first turns of one model share a home pool. The
//! bounded load of D-SG-12 limits the hot key; placement stays correct. The
//! upstream identity as the salt only separates the key spaces of different
//! gateways (for example an EC and a non-EC gateway account).
//!
//! # Affinity precedence (D-SG-32)
//!
//! Stargate chooses the pool and the pool proxy chooses the replica, from the
//! same inputs in different orders:
//!
//! | Layer | Order |
//! |---|---|
//! | Stargate (pool) | last-pool hint, then `ck2`, then `sk1` (the caller's session key), then the load policy |
//! | Pool proxy (replica) | the caller's session key, then `ck2` (D-PXY-08, pool-link `headers::engine_session_id`) |
//!
//! A caller session key therefore takes priority over `ck2` for the replica
//! only. D-SG-32: "When a caller sends a session key and the request also has
//! a ck2, ck2 places the pool (sub-agents that share one session id would
//! otherwise pile onto one pool) and the session key steers the replica."
//! Stargate forwards the session headers unchanged (they are not internal)
//! and adds `x-stargate-conversation-key` whenever it has a `ck2`, so the
//! pool proxy applies its own order; Stargate never writes
//! `x-dynamo-session-id`. The hint is step 1 of `first_turn_rendezvous`.
//!
//! Without a `ck2`, the session key places the pool (D-SG-11: such requests
//! "use the session key (sk1, D-SG-31) if present, else plain load-based
//! selection"). It is read with pool-link's `caller_session_key` (Dynamo's
//! precedence over `x-dynamo-session-id`, the agent session headers and
//! `x-session-id`; for Claude Code, `x-claude-code-agent-id` replaces the root
//! `x-claude-code-session-id` when both are present, so sub-agents spread) from
//! the headers Stargate forwards, so Stargate and the pool proxy agree on
//! which value is the session key. It reaches placement as the same
//! `LoadBalancerRequest::conversation_key` that `ck2` would fill, as the
//! 64-bit [`session_placement_key`] (`sk1`), so `first-turn-rendezvous` ranks
//! pools by the same capacity-weighted rendezvous and every replica of a
//! region sends a session to the same pool (SRD SEL-06). Its turn is unknown
//! (`continuing_turn` false): for drain admission and new-full it counts as a
//! new conversation, so a draining pool gets none of them (SDD D-SG-12). No
//! `x-stargate-conversation-key` is sent for it: the value is not a `ck2`
//! key, and the pool proxy reads the session headers itself. Since `ck2`
//! keys `/v1/messages`, the session key places only requests without a `ck2`
//! (no key in the body, or an endpoint without a key).
//!
//! # Session placement key `sk1` (D-SG-31)
//!
//! `sk1` is a versioned specification, like `ck2`: every Stargate replica must
//! compute the same value, also during rolling upgrades, or a session's turns
//! split over pools. Version 1:
//!
//! - Inputs: the caller account (the same salt as `ck2`, [`caller_account_salt`],
//!   as raw header bytes: a value that is not UTF-8 is hashed as it is, where
//!   `ck2` gives no key), the model (`x-model`), and the session key
//!   (pool-link `caller_session_key` over the forwarded headers, as above).
//! - Layout: `B = FIELD(caller account) FIELD(model) FIELD(session key)`, where
//!   `FIELD(x)` is the bytes of `x` followed by one zero byte, as in `ck2`.
//! - Value: XXH3-64 of `B` with the fixed seed [`SK1_SEED`]
//!   (`0x73657373696f6e31`, ASCII `session1`), which keeps `sk1` values apart
//!   from `ck2` values of the same bytes (`ck2` uses seed 0).
//! - Used only when the request has no `ck2` key; never sent to a pool and
//!   never logged or counted by value (the metric label is `source="sk1"`).
//! - Golden values: the unit test `sk1_golden_values` pins the layout and the
//!   value of fixed inputs; a change to any of them is a new version (`sk2`),
//!   enabled only once every replica computes it, as D-SG-31 requires for
//!   conversation keys.
//!
//! Compatibility kept: the `sk1` derivation is the session placement key this
//! slice already computed (same layout, seed and header precedence), now named
//! and versioned, so introducing the name re-homes no session.
//!
//! # Internal header
//!
//! `x-stargate-conversation-key` is internal (prefix `x-stargate-`, pool-link
//! `headers::is_internal_header`): `prepare_forwarded_headers` drops a
//! caller-supplied value on entry with every other `x-stargate-*` header
//! (D-API-02), and the pool proxy removes it before the engine (pool-link
//! `engine_request_headers`; Pylon `should_forward_header`). Stargate inserts
//! its own value only when it has a `ck2`.
//!
//! # Compatibility
//!
//! Every Responses request is now read whole and scanned before placement,
//! for every model (D-SG-06): the earlier per-model `stateful_requests`
//! setting (default `pass`, no scan) is gone, and a configuration that still
//! sets it loads with a warning (`load_balancer::config`). A stateful request
//! is never passed through, so it is never keyed or placed. Requests on other
//! endpoints are unchanged.
//!
//! # Undetermined stateful scans (D-SG-06)
//!
//! When the stateful scan cannot decide (`stateful::StatefulScan::Undetermined`),
//! the request fails closed and is never placed (SRD ING-12 is a P0
//! compliance row): a body that is not a JSON object, is invalid JSON or
//! nests past `serde_json`'s recursion limit before a stateful member gets
//! `400 invalid_request`; a body that did not arrive whole within the
//! prefetch deadline gets `408 request_body_timeout` (`stateful::undetermined_refusal`).
//! The case is visible: `request.stateful.member="undetermined"` and
//! `request.stateful.undetermined=<reason>` on the span, and
//! `stargate_stateful_requests_total{member="undetermined",action="refused"}`.
//! Unlike before the whole-body scan, a long stateless history is never
//! undetermined: it is scanned to its end.
//!
//! Design note (D-API-01): Stargate had no `/v1/completions` route. This
//! slice adds it (`OpenAiProxyEndpoint::COMPLETIONS`) so completions are
//! keyed as the `ck2` spec covers them.
//!
//! # Changes from `ck1` (D-SG-11, D-SG-31)
//!
//! Stargate computes `ck2` (pool-link `KeyVersion::CURRENT`) and sends
//! `ck2:<hex>`; the metric and span label of a conversation key is `ck2`, of a
//! session placement key `sk1` (were `ck1` and `session`). `/v1/messages` is
//! now keyed (were placed by the session key only, `unsupported_endpoint`).
//! Changing ck1 to ck2 re-homes conversations once, during the rollout of the
//! Stargate version that computes it (accepted by D-SG-31); pool-link keeps the
//! byte layout and seed, so first turns whose leading run is what ck1 hashed
//! keep their value.

use std::sync::{Arc, OnceLock};
use std::time::Instant;

use tokio::sync::Semaphore;

use axum::body::Body;
use axum::http::{HeaderMap, HeaderName, StatusCode};
use axum::response::{IntoResponse, Response};
use dynamo_pool_link::conversation_key::{
    ConversationKey, Endpoint, NoKey, PARSE_WINDOW_BYTES, Turn, scan,
};
use dynamo_pool_link::headers::{
    HEADER_CALLER_ACCOUNT, HEADER_STARGATE_CONVERSATION_KEY, caller_session_key,
};
use dynamo_pool_link::refusal::{ErrorCode, l2_error_response};
use tracing::{Span, debug};
use xxhash_rust::xxh3::Xxh3;

use super::inputs::{
    CallerAccountSalt, InputTokensSource, estimate_input_tokens, forward_estimated_input_tokens,
};
use super::prefetch_budget::{BUDGET_EXHAUSTED_RETRY_AFTER_MS, BudgetCharge};
use super::retry::PrefetchOutcome;
use super::run::PreparedProxyRequest;
use super::stateful::{self, StatefulScan, Undetermined};
use super::{OpenAiProxyEndpoint, ProxyAppState, ProxyRequestError};
use crate::load_balancer::LoadBalancerAlgorithm;
use crate::routing_state::RoutingTargetKey;

/// Bytes read before placement: the parse window and one more byte, so a
/// scan can tell a body that ends at the window from one that goes on.
pub(super) const PREFETCH_BYTES: usize = PARSE_WINDOW_BYTES + 1;

/// Default `ProxyAppState::prefetch_timeout` (Proposed): how long the
/// prefetch waits for the start of a body, counted from the request's
/// arrival, before the request is placed without inspection. A body from the
/// gateway in the same region arrives in milliseconds; 256 KiB at 1 Mbit/s
/// takes about 2 s.
pub(crate) const DEFAULT_PREFETCH_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);

// D-SG-31 (SRD SEL-06, SVC-04): the session placement key is a versioned spec.
/// The version name of [`session_placement_key`] (module docs, "Session
/// placement key `sk1`"): the `source` metric label of session-placed requests.
pub(super) const SESSION_KEY_VERSION: &str = "sk1";

/// Seed of [`session_placement_key`] under `sk1`: keeps session placement
/// keys apart from `ck2` keys of the same bytes (`ck2` uses seed 0). ASCII
/// `session1`. Part of the versioned spec: changing it is a new version.
pub(super) const SK1_SEED: u64 = 0x7365_7373_696f_6e31;

/// Where the key placement ranks on came from (D-SG-32).
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub(super) enum KeySource {
    /// The request's `ck2` conversation key.
    Ck2,
    /// No `ck2`; the caller's session key, as `sk1`.
    Sk1,
    /// Neither: the hint, else the load policy, places the request.
    None,
}

impl KeySource {
    #[cfg(test)]
    pub(super) const ALL: [Self; 3] = [Self::Ck2, Self::Sk1, Self::None];

    /// The `source` metric label and `routing.conversation_key.source` span
    /// value: the key's version name (`ck2`, `sk1`), or `none`.
    pub(super) const fn as_str(self) -> &'static str {
        match self {
            Self::Ck2 => "ck2",
            Self::Sk1 => SESSION_KEY_VERSION,
            Self::None => "none",
        }
    }
}

/// The outcome of computing the `ck2` key: keyed, or why there is no key.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub(super) enum KeyResult {
    /// The request has a `ck2` key.
    Keyed,
    /// The `ck2` spec gives no key, for this reason (pool-link `NoKey`).
    NoKey(NoKey),
    /// The endpoint has no `ck2` key (any route other than chat completions,
    /// Responses, completions and Messages).
    UnsupportedEndpoint,
    /// The prefetch deadline passed before the body covered the window, so
    /// the request is placed without inspection.
    BodyUnavailable,
    /// `x-caller-account` is not UTF-8.
    InvalidCallerAccount,
}

impl KeyResult {
    /// Every value, for label tests.
    #[cfg(test)]
    pub(super) const ALL: [Self; 12] = [
        Self::Keyed,
        Self::NoKey(NoKey::NotAnObject),
        Self::NoKey(NoKey::InvalidJson),
        Self::NoKey(NoKey::WindowExceeded),
        Self::NoKey(NoKey::NoUserMessage),
        Self::NoKey(NoKey::EmptyText),
        Self::NoKey(NoKey::ToolCallBeforeUser),
        Self::NoKey(NoKey::TooManyEntries),
        Self::NoKey(NoKey::UnsupportedContent),
        Self::UnsupportedEndpoint,
        Self::BodyUnavailable,
        Self::InvalidCallerAccount,
    ];

    /// The `result` metric label and `routing.conversation_key.result` span
    /// value: `keyed`, a pool-link `NoKey` label, or one of Stargate's own.
    pub(super) const fn as_str(self) -> &'static str {
        match self {
            Self::Keyed => "keyed",
            Self::NoKey(reason) => reason.as_str(),
            Self::UnsupportedEndpoint => "unsupported_endpoint",
            Self::BodyUnavailable => "body_unavailable",
            Self::InvalidCallerAccount => "invalid_caller_account",
        }
    }
}

/// What placement gets from one request (D-SG-11, D-SG-32).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct PlacementKey {
    pub(super) source: KeySource,
    pub(super) result: KeyResult,
    /// The `ck2` turn flag; `Unknown` without a `ck2` key.
    pub(super) turn: Turn,
    /// The 64-bit value placement ranks on; `None` when `source` is `None`.
    pub(super) value: Option<u64>,
    /// The `ck2` key, sent as `x-stargate-conversation-key`; only when
    /// `source` is `Ck2`.
    pub(super) ck2: Option<ConversationKey>,
}

impl PlacementKey {
    /// No key at all, for `result`.
    fn none(result: KeyResult) -> Self {
        Self {
            source: KeySource::None,
            result,
            turn: Turn::Unknown,
            value: None,
            ck2: None,
        }
    }

    // D-SG-12 (SRD SEL-15): Continuing => true; First and Unknown => false.
    /// The `continuing_turn` input of placement.
    pub(super) fn continuing_turn(&self) -> bool {
        self.turn == Turn::Continuing
    }
}

// D-SG-11 (SRD SEL-15, UC-1), D-SG-31 (SRD SEL-06, SVC-04), D-SG-32 (SRD SEL-05, SEL-06,
// PXY-14, ING-17): ck2, else sk1 of the caller's session key, else nothing.
/// Decides the key placement ranks on. Pure.
///
/// `key_endpoint` is the route's `ck2` endpoint (`None` for routes without
/// a key); `body` is the prefetched body (`None` when it could not be read);
/// `headers` are the headers forwarded to the pool; `model` is the `x-model`
/// value; `salt` is [`caller_account_salt`] of the same headers. See the
/// module docs for the inputs and the precedence.
pub(super) fn placement_key(
    key_endpoint: Option<Endpoint>,
    body: Option<&[u8]>,
    headers: &HeaderMap,
    model: &str,
    salt: &CallerAccountSalt<'_>,
) -> PlacementKey {
    let caller_account = match salt {
        CallerAccountSalt::Header => headers
            .get(HEADER_CALLER_ACCOUNT)
            .map_or(&b""[..], |value| value.as_bytes()),
        CallerAccountSalt::UpstreamIdentity(identity) => identity.as_bytes(),
        CallerAccountSalt::None => b"",
    };
    let mut turn = Turn::Unknown;
    let result = match (key_endpoint, body, std::str::from_utf8(caller_account)) {
        (None, _, _) => KeyResult::UnsupportedEndpoint,
        (Some(_), None, _) => KeyResult::BodyUnavailable,
        (Some(_), Some(_), Err(_)) => KeyResult::InvalidCallerAccount,
        (Some(endpoint), Some(body), Ok(caller_account)) => {
            let scanned = scan(endpoint, body, caller_account, model);
            match scanned.key {
                Ok(key) => {
                    return PlacementKey {
                        source: KeySource::Ck2,
                        result: KeyResult::Keyed,
                        turn: scanned.turn,
                        value: Some(key.value()),
                        ck2: Some(key),
                    };
                }
                Err(reason) => {
                    turn = scanned.turn;
                    KeyResult::NoKey(reason)
                }
            }
        }
    };
    match caller_session_key(headers) {
        // D-SG-12 (SRD SEL-15): turn Unknown, placed like a new conversation (a draining pool
        // takes none); `turn` is the ck2 scan's, which is Unknown whenever there is no key.
        Some(session_key) => PlacementKey {
            source: KeySource::Sk1,
            result,
            turn,
            value: Some(session_placement_key(caller_account, model, session_key)),
            ck2: None,
        },
        None => PlacementKey {
            turn,
            ..PlacementKey::none(result)
        },
    }
}

// D-API-02 (SRD ING-11), D-SG-11 (SRD SEL-15): the caller's account, else the authenticated
// upstream identity, else nothing.
/// The salt of the request's conversation key: `x-caller-account` when the caller sent one
/// (even empty, as the `ck2` spec reads it), else `upstream_identity` (the identity of the
/// upstream `auth::upstream` verified), else none (development, without upstream
/// authentication).
pub(super) fn caller_account_salt<'a>(
    headers: &HeaderMap,
    upstream_identity: Option<&'a str>,
) -> CallerAccountSalt<'a> {
    if headers.contains_key(HEADER_CALLER_ACCOUNT) {
        CallerAccountSalt::Header
    } else if let Some(identity) = upstream_identity {
        CallerAccountSalt::UpstreamIdentity(identity)
    } else {
        CallerAccountSalt::None
    }
}

// D-SG-31 (SRD SEL-06, SVC-04), D-SG-32 (SRD SEL-06, PXY-14): the versioned session placement
// key sk1, the same on every replica.
/// The `sk1` session placement key of a caller session key: XXH3-64 with seed
/// [`SK1_SEED`] over `FIELD(caller_account) FIELD(model) FIELD(session_key)`,
/// where `FIELD(x)` is the bytes of `x` then one zero byte, as in `ck2`. The
/// specification is in the module docs ("Session placement key `sk1`").
///
/// It never leaves Stargate (no header, no log, no metric value), but it is a
/// versioned spec all the same: every replica must compute the same value, so
/// changing the derivation is a new version (`sk2`) rolled out as D-SG-31 says
/// for conversation keys, and re-homes session-placed conversations once. The
/// caller account salts it so that two accounts that happen to use the same
/// session ID do not share a home pool.
pub(super) fn session_placement_key(caller_account: &[u8], model: &str, session_key: &str) -> u64 {
    let mut hasher = Xxh3::with_seed(SK1_SEED);
    for field in [caller_account, model.as_bytes(), session_key.as_bytes()] {
        hasher.update(field);
        hasher.update(&[0]);
    }
    hasher.digest()
}

// D-SG-06, D-SG-11, D-SG-12, D-SG-31, D-SG-32, D-PERF-01 (SRD ING-12, SEL-15, SEL-06, PER-01):
// request inspection before placement.
/// Inspects the request before placement and fills what placement reads.
///
/// Returns at once, without touching the request, unless the endpoint is Responses, the
/// resolved algorithm is `first-turn-rendezvous`, or the input tokens must be estimated from the
/// body. Otherwise, in order:
///
/// 1. Reads the body when a scan needs it (module table), until [`prefetch_deadline`]: the
///    whole body, up to the replay limit, for Responses; the first 256 KiB and one byte
///    otherwise. A body that fails to read is answered with `502 upstream_unreachable`, as
///    Stargate answers a body read failure during an attempt, and is never placed. When the
///    request's first-byte deadline passes first, the answer is `504 upstream_timeout`, as for
///    an upload that stalls during an attempt. A Responses body over the replay limit is
///    answered with `413 request_too_large`. When only the prefetch's own deadline passes,
///    nothing is inspected and the request goes on unkeyed. The routing wait budget
///    (`x-max-wait-ms`) starts after the read.
/// 2. For Responses, detects stateful requests (D-SG-06) and returns the
///    `400 stateful_request_unsupported` response to send.
/// 3. For `first-turn-rendezvous`, decides the placement key ([`placement_key`]), fills
///    `conversation_key` and `continuing_turn` on the request inputs, and adds
///    `x-stargate-conversation-key` for a `ck2` key.
///
/// Records the outcome on the current (request) span and in the metrics. An unscannable body
/// only means no key.
pub(super) async fn inspect_request_body(
    app: &ProxyAppState,
    request: &mut PreparedProxyRequest,
    endpoint: OpenAiProxyEndpoint,
) -> Result<(), Response<Body>> {
    let keyed_algorithm =
        request.lb_resolution.config().algorithm() == LoadBalancerAlgorithm::FirstTurnRendezvous;
    // D-SG-06 (SRD ING-12): every Responses request, for every model and load policy.
    let stateful_check = endpoint.path == OpenAiProxyEndpoint::RESPONSES.path;
    // D-API-02 (SRD ING-11): no `x-input-tokens` and no declared length: the input-token
    // estimate needs the body.
    let estimates_input_tokens =
        request.request_inputs.input_tokens_source == InputTokensSource::Pending;
    // D-PERF-01 (SRD PER-01): everything else pays nothing and is handled exactly as
    // before: no read before placement, no scan.
    if !keyed_algorithm && !stateful_check && !estimates_input_tokens {
        return Ok(());
    }
    // D-SG-11 (SRD SEL-15): chat completions, Responses, completions and Messages have a ck2.
    let key_endpoint = keyed_algorithm
        .then(|| Endpoint::from_path(endpoint.path))
        .flatten();
    let scans_body = stateful_check || key_endpoint.is_some();
    let reads_body = scans_body || estimates_input_tokens;
    let replay_limit = app.retry.max_replay_body_bytes;
    let span = Span::current();
    if reads_body {
        let (deadline, request_deadline) =
            prefetch_deadline(app, request.request_start, request.first_byte_deadline.at);
        // D-SG-06 (SRD ING-12): the stateful scan needs the whole body; one byte past the
        // replay limit tells a body over it.
        let min_bytes = if stateful_check {
            PREFETCH_BYTES.max(replay_limit.saturating_add(1))
        } else {
            PREFETCH_BYTES
        };
        // D-SG-06, D-SG-17 (SRD ING-12, OVL-06): a whole Responses body is charged to the
        // process-wide prefetch budget until the request is placed or ends.
        let budget = stateful_check.then(|| app.prefetch_budget.as_ref());
        let outcome = request
            .replay_body
            .prefetch_charged(min_bytes, deadline, budget)
            .await;
        // D-PERF-01 (SRD PER-01): the upload is not charged to the wait for capacity.
        request.wait_budget_start = Instant::now();
        if outcome == PrefetchOutcome::OverBudget {
            span.record("request.body_prefetch", prefetch_label(outcome, None));
            return Err(prefetch_budget_refusal(app, request));
        }
        let status = match outcome {
            // D-SG-06, D-SG-17 (SRD ING-12, PER-10): a Responses body over the replay limit
            // cannot be scanned whole or replayed.
            PrefetchOutcome::Complete
                if stateful_check
                    && (!request.replay_body.prefetch_reached_end()
                        || request.replay_body.prefetched_len() > replay_limit) =>
            {
                Some(StatusCode::PAYLOAD_TOO_LARGE)
            }
            PrefetchOutcome::Complete => None,
            // D-SG-06 (SRD ING-12): a body that cannot be read is never placed.
            PrefetchOutcome::Failed => Some(StatusCode::BAD_GATEWAY),
            PrefetchOutcome::Incomplete if deadline >= request_deadline => {
                Some(StatusCode::GATEWAY_TIMEOUT)
            }
            PrefetchOutcome::Incomplete | PrefetchOutcome::OverBudget => None,
        };
        span.record("request.body_prefetch", prefetch_label(outcome, status));
        if let Some(status) = status {
            let target = &request.request_inputs.target;
            app.metrics
                .requests_total(
                    target.routing_key.as_deref(),
                    &target.model_id,
                    "",
                    status.as_str(),
                )
                .inc();
            debug!(
                request_id = %request.request_inputs.request_id,
                routing_key = ?target.routing_key,
                model_id = %target.model_id,
                status = status.as_u16(),
                "request body could not be read before placement"
            );
            return Err(ProxyRequestError::Status(status).into_response());
        }
    }
    if estimates_input_tokens {
        estimate_input_tokens_from_body(app, request, &span);
    }
    let scan_started = Instant::now();

    if stateful_check {
        let scan = match request.replay_body.prefetched_bytes() {
            None => StatefulScan::Undetermined(Undetermined::BodyUnavailable),
            Some(body) => {
                let charge = request.replay_body.take_budget_charge();
                let (scan, charge) = scan_off_the_workers(body, charge).await;
                request.replay_body.restore_budget_charge(charge);
                scan
            }
        };
        span.record("request.stateful.member", scan.as_str());
        if let StatefulScan::Undetermined(reason) = scan {
            span.record("request.stateful.undetermined", reason.as_str());
        }
        let target = &request.request_inputs.target;
        match scan {
            StatefulScan::Stateless => {}
            // D-SG-06 (SRD ING-12): fails closed: 400 for a body that is not a JSON object,
            // 408 for one that did not arrive in time (module docs, "Undetermined stateful
            // scans").
            StatefulScan::Undetermined(reason) => {
                record_stateful(app, target, scan.as_str(), "refused");
                observe_scan_time(app, target, scan_started, &span);
                let response = stateful::undetermined_refusal(
                    &request.request_inputs.request_id,
                    &target.model_id,
                    reason,
                );
                app.metrics
                    .requests_total(
                        target.routing_key.as_deref(),
                        &target.model_id,
                        "",
                        response.status().as_str(),
                    )
                    .inc();
                debug!(
                    request_id = %request.request_inputs.request_id,
                    routing_key = ?target.routing_key,
                    model_id = %target.model_id,
                    reason = reason.as_str(),
                    "refusing a Responses request whose body could not be checked for stored state"
                );
                return Err(response);
            }
            // D-SG-06 (SRD ING-12): always refused before placement; no setting passes it.
            StatefulScan::Stateful(member) => {
                record_stateful(app, target, member.as_str(), "refused");
                observe_scan_time(app, target, scan_started, &span);
                app.metrics
                    .requests_total(target.routing_key.as_deref(), &target.model_id, "", "400")
                    .inc();
                // Counted above; debug only, so a client that retries in a loop
                // does not flood the log.
                debug!(
                    request_id = %request.request_inputs.request_id,
                    routing_key = ?target.routing_key,
                    model_id = %target.model_id,
                    member = member.as_str(),
                    "refusing stateful request: this router keeps no conversation state"
                );
                return Err(stateful::stateful_request_unsupported(
                    &request.request_inputs.request_id,
                    Some(&target.model_id),
                    member,
                ));
            }
        }
    }

    if keyed_algorithm {
        let upstream_identity = request
            .upstream_caller
            .as_ref()
            .map(crate::auth::upstream::UpstreamCaller::identity);
        let salt = caller_account_salt(&request.forwarded_headers, upstream_identity.as_deref());
        let key = placement_key(
            key_endpoint,
            request.replay_body.prefetched(),
            &request.forwarded_headers,
            &request.request_inputs.target.model_id,
            &salt,
        );
        // D-API-02 (SRD ING-11): a key made with a defaulted salt is counted.
        if key.value.is_some() {
            app.input_metrics.record_caller_account(&salt);
        }
        apply_placement_key(request, &key);
        record_placement_key(app, &request.request_inputs.target, &key, &span);
    }
    if scans_body {
        observe_scan_time(app, &request.request_inputs.target, scan_started, &span);
    }
    Ok(())
}

// D-API-02 (SRD ING-11): the input-token estimate from the body read before placement.
/// Replaces a `Pending` input-token count with the estimate from the bytes the prefetch read:
/// `Body` when they are the whole body (always for a Responses body that was read whole for the
/// stateful scan), else `BodyPrefix` (the body goes on past the window, or the rest did not
/// arrive before the prefetch deadline), a lower bound. Forwarded as
/// `x-input-tokens`, counted and recorded on the request span.
fn estimate_input_tokens_from_body(
    app: &ProxyAppState,
    request: &mut PreparedProxyRequest,
    span: &Span,
) {
    // The head read so far: kept even when the replay buffer dropped it (a replay limit under
    // the window), so the estimate is never 0 for a body that sent bytes.
    let (bytes, source) = match request.replay_body.prefetched() {
        Some(head) if request.replay_body.prefetch_reached_end() => {
            (head.len(), InputTokensSource::Body)
        }
        _ => (
            request.replay_body.prefetched_len(),
            InputTokensSource::BodyPrefix,
        ),
    };
    let inputs = &mut request.request_inputs;
    inputs.input_tokens = estimate_input_tokens(bytes as u64);
    inputs.input_tokens_source = source;
    forward_estimated_input_tokens(&mut request.forwarded_headers, inputs.input_tokens);
    app.input_metrics.record_input_tokens(source);
    span.record("request.input_tokens", inputs.input_tokens);
    span.record("request.input_tokens_source", source.as_str());
}

// D-PERF-01 (SRD PER-01): the prefetch's own deadline, capped at the request's.
// D-SG-03 (SRD ING-09): the request's deadline is its first-byte deadline.
/// When the prefetch stops waiting for the body, and the request's
/// first-byte deadline.
///
/// The prefetch waits at most `ProxyAppState::prefetch_timeout` from the
/// request's arrival, and never past `request_deadline`, the request's
/// first-byte deadline (`deadline::FirstByteDeadline`: `x-request-timeout-ms`,
/// the model default or `--quic-request-timeout-ms`): a request whose upload
/// stalls during an attempt gets `504` at that point, and so does one whose
/// upload stalls in the prefetch.
pub(super) fn prefetch_deadline(
    app: &ProxyAppState,
    request_start: Instant,
    request_deadline: Instant,
) -> (Instant, Instant) {
    let own = request_start + app.prefetch_timeout;
    (own.min(request_deadline), request_deadline)
}

/// The `request.body_prefetch` span value.
fn prefetch_label(outcome: PrefetchOutcome, status: Option<StatusCode>) -> &'static str {
    match (outcome, status) {
        (PrefetchOutcome::Complete, _) => "complete",
        (PrefetchOutcome::Failed, _) => "failed",
        (PrefetchOutcome::Incomplete, Some(_)) => "request_deadline",
        (PrefetchOutcome::Incomplete, None) => "prefetch_deadline",
        (PrefetchOutcome::OverBudget, _) => "over_budget",
    }
}

/// Largest body the stateful scan reads on the async worker; a longer one is scanned on the
/// blocking pool (D-PERF-01). At the measured worst case (about 2.3 ms per MiB, `stateful`)
/// 256 KiB is about 0.6 ms.
pub(super) const INLINE_SCAN_MAX_BYTES: usize = 256 * 1024;

/// Off-worker scans that may run at once: the available parallelism (at least 1), so whole-body
/// scans never take more cores than the host has, nor crowd the blocking pool that other
/// `spawn_blocking` users (such as the issuer registry's key reload) share. Waiting for a slot
/// is short (at worst about 2.3 ms per MiB per scan ahead), and the bytes waiting are already
/// bounded by the prefetch budget.
fn off_worker_scan_slots() -> Arc<Semaphore> {
    static SLOTS: OnceLock<Arc<Semaphore>> = OnceLock::new();
    Arc::clone(SLOTS.get_or_init(|| {
        let slots = std::thread::available_parallelism().map_or(1, std::num::NonZeroUsize::get);
        Arc::new(Semaphore::new(slots))
    }))
}

// D-SG-06, D-PERF-01 (SRD ING-12, PER-01): a long body is scanned off the async workers, so
// other requests' streams on the same worker do not stall behind it.
// D-SG-17 (SRD OVL-06): the request's budget charge moves with the body into the blocking task,
// so the bytes stay charged until the scan ends, even when the request is reset meanwhile.
/// [`stateful::scan_stateful_members`] of `body`: inline up to [`INLINE_SCAN_MAX_BYTES`],
/// else on tokio's blocking pool, at most [`off_worker_scan_slots`] at once. Returns the scan
/// and `charge`, which the blocking task holds while it holds the body. A panic in the scan is
/// resumed here, as inline; a task cancelled by runtime shutdown fails closed
/// (`body_unavailable`).
async fn scan_off_the_workers(
    body: axum::body::Bytes,
    charge: BudgetCharge,
) -> (StatefulScan, BudgetCharge) {
    if body.len() <= INLINE_SCAN_MAX_BYTES {
        return (stateful::scan_stateful_members(&body), charge);
    }
    let Ok(slot) = off_worker_scan_slots().acquire_owned().await else {
        return (
            StatefulScan::Undetermined(Undetermined::BodyUnavailable),
            charge,
        );
    };
    let scan = tokio::task::spawn_blocking(move || {
        let scan = stateful::scan_stateful_members(&body);
        drop(body);
        drop(slot);
        (scan, charge)
    })
    .await;
    match scan {
        Ok(result) => result,
        Err(error) => match error.try_into_panic() {
            Ok(payload) => std::panic::resume_unwind(payload),
            // Cancelled (runtime shutdown): the charge went with the task; fail closed.
            Err(_) => (
                StatefulScan::Undetermined(Undetermined::BodyUnavailable),
                BudgetCharge::default(),
            ),
        },
    }
}

// D-SG-06, D-SG-17 (SRD ING-12, OVL-06): Stargate's own limit: 503 stargate_overloaded.
/// The refusal of a request whose body did not fit the process-wide prefetch budget
/// (`prefetch_budget`): `503 stargate_overloaded` with `Retry-After`, counted in
/// `stargate_prefetch_budget_refusals_total` and in the request counter.
fn prefetch_budget_refusal(app: &ProxyAppState, request: &PreparedProxyRequest) -> Response<Body> {
    let target = &request.request_inputs.target;
    app.metrics.prefetch_budget_refusals_total().inc();
    app.metrics
        .requests_total(target.routing_key.as_deref(), &target.model_id, "", "503")
        .inc();
    tracing::warn!(
        request_id = %request.request_inputs.request_id,
        model_id = %target.model_id,
        budget_bytes = app.prefetch_budget.bytes(),
        available_bytes = app.prefetch_budget.available(),
        "refusing a request: the budget for bodies held before placement is exhausted"
    );
    let error = l2_error_response(
        ErrorCode::StargateOverloaded,
        Some(&request.request_inputs.request_id),
        Some(&target.model_id),
        Some("The router holds too many request bodies; retry later."),
        Some(BUDGET_EXHAUSTED_RETRY_AFTER_MS),
    );
    let mut response = Response::new(Body::from(error.body));
    *response.status_mut() = error.status;
    *response.headers_mut() = error.headers;
    response
}

/// Fills the load balancer inputs and the pool header from `key`.
fn apply_placement_key(request: &mut PreparedProxyRequest, key: &PlacementKey) {
    request.request_inputs.conversation_key = key.value;
    request.request_inputs.continuing_turn = key.continuing_turn();
    // D-SG-31 (SRD SEL-06), D-SG-32 (SRD PXY-14, ING-17): the key travels to the pool as
    // ck2:<16 hex>, for the pool proxy's replica affinity, on every keyed route (Messages too).
    if let Some(ck2) = key.ck2 {
        request.forwarded_headers.insert(
            HeaderName::from_static(HEADER_STARGATE_CONVERSATION_KEY),
            ck2.to_header_value(),
        );
    }
}

// D-OBS-01 (SRD OBS-01, UC-6), D-OBS-02 (SRD OBS-02): the key decision on the span and in metrics.
fn record_placement_key(
    app: &ProxyAppState,
    target: &RoutingTargetKey,
    key: &PlacementKey,
    span: &Span,
) {
    span.record("routing.conversation_key.source", key.source.as_str());
    span.record("routing.conversation_key.result", key.result.as_str());
    span.record("routing.conversation_key.turn", key.turn.as_str());
    if let Some(ck2) = key.ck2 {
        span.record("routing.conversation_key.value", ck2.to_string().as_str());
    }
    app.metrics
        .conversation_keys_total(
            target.routing_key.as_deref(),
            &target.model_id,
            key.source.as_str(),
            key.result.as_str(),
            key.turn.as_str(),
        )
        .inc();
}

fn record_stateful(app: &ProxyAppState, target: &RoutingTargetKey, member: &str, action: &str) {
    Span::current().record("request.stateful.action", action);
    app.metrics
        .stateful_requests_total(
            target.routing_key.as_deref(),
            &target.model_id,
            member,
            action,
        )
        .inc();
}

// D-PERF-01 (SRD PER-01): scan time, without the wait for the bytes.
fn observe_scan_time(
    app: &ProxyAppState,
    target: &RoutingTargetKey,
    scan_started: Instant,
    span: &Span,
) {
    let elapsed = scan_started.elapsed();
    span.record("routing.body_scan_us", elapsed.as_micros() as u64);
    app.metrics
        .request_body_scan_seconds(&target.model_id)
        .observe(elapsed.as_secs_f64());
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;

    use axum::http::HeaderValue;
    use dynamo_pool_link::conversation_key::ck2;
    use dynamo_pool_link::headers::{
        HEADER_CLAUDE_CODE_AGENT_ID, HEADER_CLAUDE_CODE_SESSION_ID, HEADER_DYNAMO_SESSION_ID,
        HEADER_SESSION_ID,
    };

    use super::*;

    const MODEL: &str = "model-a";
    const FIRST_TURN: &str =
        r#"{"messages":[{"role":"system","content":"Be brief."},{"role":"user","content":"Hi"}]}"#;
    const CONTINUING_TURN: &str = r#"{"messages":[{"role":"system","content":"Be brief."},{"role":"user","content":"Hi"},{"role":"assistant","content":"Hello"},{"role":"user","content":"Bye"}]}"#;
    const TOOL_CALL_FIRST: &str = r#"{"messages":[{"role":"tool","tool_call_id":"c1","content":"42"},{"role":"user","content":"Hi"}]}"#;

    fn headers(entries: &[(&'static str, &str)]) -> HeaderMap {
        let mut headers = HeaderMap::new();
        for (name, value) in entries {
            headers.append(
                HeaderName::from_static(name),
                HeaderValue::from_str(value).unwrap(),
            );
        }
        headers
    }

    fn chat_key(body: &str, headers: &HeaderMap) -> PlacementKey {
        placement_key(
            Some(Endpoint::ChatCompletions),
            Some(body.as_bytes()),
            headers,
            MODEL,
            &caller_account_salt(headers, None),
        )
    }

    // D-SG-11, D-SG-12 (SRD SEL-15): the key is pool-link's ck2 of the body, salted with
    // x-caller-account, and the turn flag maps to continuing_turn.
    #[test]
    fn ck2_key_and_turn_come_from_the_body_and_caller_account() {
        let caller = headers(&[(HEADER_CALLER_ACCOUNT, "acct-1")]);
        let first = chat_key(FIRST_TURN, &caller);
        let expected = ck2(
            Endpoint::ChatCompletions,
            FIRST_TURN.as_bytes(),
            "acct-1",
            MODEL,
        )
        .unwrap();
        assert_eq!(first.source, KeySource::Ck2);
        assert_eq!(first.result, KeyResult::Keyed);
        assert_eq!(first.ck2, Some(expected));
        assert_eq!(first.value, Some(expected.value()));
        assert_eq!(first.turn, Turn::First);
        assert!(!first.continuing_turn());

        let continuing = chat_key(CONTINUING_TURN, &caller);
        assert_eq!(continuing.ck2, Some(expected));
        assert_eq!(continuing.turn, Turn::Continuing);
        assert!(continuing.continuing_turn());

        // The salt is the header, empty when absent.
        let unsalted = chat_key(FIRST_TURN, &HeaderMap::new());
        assert_eq!(
            unsalted.ck2,
            ck2(Endpoint::ChatCompletions, FIRST_TURN.as_bytes(), "", MODEL).ok()
        );
        assert_ne!(unsalted.ck2, first.ck2);
    }

    // D-SG-12 (SRD SEL-15): Unknown maps to false, like First.
    #[test]
    fn unknown_turn_is_not_continuing() {
        let body =
            r#"{"messages":[{"role":"user","content":"Hi"},{"role":"critic","content":"?"}]}"#;
        let key = chat_key(body, &HeaderMap::new());
        assert_eq!(key.source, KeySource::Ck2);
        assert_eq!(key.turn, Turn::Unknown);
        assert!(!key.continuing_turn());
    }

    // D-SG-32 (SRD SEL-05, SEL-06, PXY-14): ck2 places the pool even with a session key.
    #[test]
    fn ck2_wins_over_the_session_key_for_placement() {
        let without = chat_key(FIRST_TURN, &HeaderMap::new());
        for name in [
            HEADER_DYNAMO_SESSION_ID,
            HEADER_SESSION_ID,
            HEADER_CLAUDE_CODE_SESSION_ID,
        ] {
            let with = chat_key(FIRST_TURN, &headers(&[(name, "sess-1")]));
            assert_eq!(with, without, "{name}");
        }
    }

    // D-SG-11, D-SG-31, D-SG-32 (SRD UC-1, SEL-06): without ck2 the caller's session key places
    // the request as sk1, with Dynamo's header precedence.
    #[test]
    fn session_key_places_requests_without_ck2() {
        let session = headers(&[
            (HEADER_CALLER_ACCOUNT, "acct-1"),
            (HEADER_SESSION_ID, "generic"),
            (HEADER_DYNAMO_SESSION_ID, "dynamo"),
        ]);
        let key = chat_key(TOOL_CALL_FIRST, &session);
        assert_eq!(key.source, KeySource::Sk1);
        assert_eq!(key.result, KeyResult::NoKey(NoKey::ToolCallBeforeUser));
        assert_eq!(key.turn, Turn::Unknown);
        assert!(!key.continuing_turn());
        assert_eq!(key.ck2, None);
        assert_eq!(
            key.value,
            Some(session_placement_key(b"acct-1", MODEL, "dynamo")),
            "x-dynamo-session-id comes first"
        );

        // Claude Code: the agent header refines the session, as in Dynamo.
        let agent = headers(&[
            (HEADER_CLAUDE_CODE_SESSION_ID, "root"),
            (HEADER_CLAUDE_CODE_AGENT_ID, "agent-2"),
        ]);
        assert_eq!(
            placement_key(
                None,
                None,
                &agent,
                MODEL,
                &caller_account_salt(&agent, None)
            )
            .value,
            Some(session_placement_key(b"", MODEL, "agent-2"))
        );

        // Endpoints without ck2 (for example `/v1/embeddings`) use the session key without
        // reading the body.
        let unkeyed_route = placement_key(
            None,
            None,
            &session,
            MODEL,
            &caller_account_salt(&session, None),
        );
        assert_eq!(unkeyed_route.source, KeySource::Sk1);
        assert_eq!(unkeyed_route.result, KeyResult::UnsupportedEndpoint);
        assert_eq!(unkeyed_route.value, key.value);
    }

    #[test]
    fn requests_without_ck2_or_session_key_have_no_key() {
        for (key, result) in [
            (
                chat_key(TOOL_CALL_FIRST, &HeaderMap::new()),
                KeyResult::NoKey(NoKey::ToolCallBeforeUser),
            ),
            (
                placement_key(
                    None,
                    None,
                    &HeaderMap::new(),
                    MODEL,
                    &CallerAccountSalt::None,
                ),
                KeyResult::UnsupportedEndpoint,
            ),
            (
                placement_key(
                    Some(Endpoint::Responses),
                    None,
                    &HeaderMap::new(),
                    MODEL,
                    &CallerAccountSalt::None,
                ),
                KeyResult::BodyUnavailable,
            ),
            (
                // A blank session header counts as absent (pool-link `caller_session_key`).
                chat_key(TOOL_CALL_FIRST, &headers(&[(HEADER_SESSION_ID, "  ")])),
                KeyResult::NoKey(NoKey::ToolCallBeforeUser),
            ),
        ] {
            assert_eq!(key, PlacementKey::none(result));
        }
    }

    // D-API-02 (SRD ING-11), D-SG-11 (SRD SEL-15): the caller's account wins, even empty; without
    // it the authenticated upstream identity is the salt, and without that the salt is empty.
    #[test]
    fn the_salt_is_the_caller_account_else_the_upstream_identity() {
        let caller = headers(&[(HEADER_CALLER_ACCOUNT, "acct-1")]);
        let empty = headers(&[(HEADER_CALLER_ACCOUNT, "")]);
        let none = HeaderMap::new();
        let gateway = Some("us-east-a/llm-gateway/gateway");
        assert_eq!(
            caller_account_salt(&caller, gateway),
            CallerAccountSalt::Header
        );
        assert_eq!(
            caller_account_salt(&empty, gateway),
            CallerAccountSalt::Header
        );
        assert_eq!(
            caller_account_salt(&none, gateway),
            CallerAccountSalt::UpstreamIdentity("us-east-a/llm-gateway/gateway")
        );
        assert_eq!(caller_account_salt(&none, None), CallerAccountSalt::None);

        let salted = placement_key(
            Some(Endpoint::ChatCompletions),
            Some(FIRST_TURN.as_bytes()),
            &none,
            MODEL,
            &caller_account_salt(&none, gateway),
        );
        let as_header = chat_key(
            FIRST_TURN,
            &headers(&[(HEADER_CALLER_ACCOUNT, "us-east-a/llm-gateway/gateway")]),
        );
        assert_eq!(
            salted.ck2, as_header.ck2,
            "the identity is the salt, as the header would be"
        );
        assert_ne!(salted.ck2, chat_key(FIRST_TURN, &none).ck2);

        let session = headers(&[(HEADER_SESSION_ID, "sess-1")]);
        let session_key = placement_key(
            None,
            None,
            &session,
            MODEL,
            &caller_account_salt(&session, gateway),
        );
        assert_eq!(
            session_key.value,
            Some(session_placement_key(
                b"us-east-a/llm-gateway/gateway",
                MODEL,
                "sess-1"
            )),
            "session keys use the same salt"
        );
    }

    // D-SG-31 (SRD SVC-04): the ck2 spec's salt is UTF-8; any other value gives no ck2, while
    // sk1, whose spec takes the raw header bytes, still hashes them.
    #[test]
    fn non_utf8_caller_account_gives_no_ck2() {
        let mut invalid = HeaderMap::new();
        invalid.insert(
            HeaderName::from_static(HEADER_CALLER_ACCOUNT),
            HeaderValue::from_bytes(b"acct-\xff").unwrap(),
        );
        assert_eq!(
            chat_key(FIRST_TURN, &invalid),
            PlacementKey::none(KeyResult::InvalidCallerAccount)
        );
        invalid.insert(
            HeaderName::from_static(HEADER_SESSION_ID),
            HeaderValue::from_static("sess-1"),
        );
        let key = chat_key(FIRST_TURN, &invalid);
        assert_eq!(key.source, KeySource::Sk1);
        assert_eq!(
            key.value,
            Some(session_placement_key(b"acct-\xff", MODEL, "sess-1"))
        );
    }

    // D-SG-31, D-SG-32 (SRD SEL-06): sk1 is salted, fixed and apart from ck2.
    #[test]
    fn session_placement_key_is_salted_and_stable() {
        let key = session_placement_key(b"acct-1", MODEL, "sess-1");
        assert_eq!(key, session_placement_key(b"acct-1", MODEL, "sess-1"));
        assert_ne!(key, session_placement_key(b"acct-2", MODEL, "sess-1"));
        assert_ne!(key, session_placement_key(b"acct-1", "model-b", "sess-1"));
        assert_ne!(key, session_placement_key(b"acct-1", MODEL, "sess-2"));
        // Fields are separated: moving bytes between fields changes the key.
        assert_ne!(
            session_placement_key(b"ab", "c", "d"),
            session_placement_key(b"a", "bc", "d")
        );
        let layout = b"acct-1\0model-a\0sess-1\0";
        assert_eq!(key, xxhash_rust::xxh3::xxh3_64_with_seed(layout, SK1_SEED));
        assert_ne!(key, xxhash_rust::xxh3::xxh3_64(layout));
    }

    // D-SG-31 (SRD SEL-06, SVC-04): sk1 golden values. The layout and the values of these fixed
    // inputs are the versioned spec (module docs, "Session placement key `sk1`"); a change to any
    // of them is a new version, never an edit.
    #[test]
    fn sk1_golden_values() {
        assert_eq!(SESSION_KEY_VERSION, "sk1");
        assert_eq!(SK1_SEED, 0x7365_7373_696f_6e31);
        assert_eq!(&SK1_SEED.to_be_bytes(), b"session1");
        for (caller_account, model, session_key, expected) in [
            (&b"acct-1"[..], "model-a", "sess-1", SK1_GOLDEN[0]),
            (b"", "llama-3.1-70b", "claude-session", SK1_GOLDEN[1]),
            (b"acct-7f3a", "llama-3.1-70b", "agent-2", SK1_GOLDEN[2]),
        ] {
            assert_eq!(
                format!(
                    "{:016x}",
                    session_placement_key(caller_account, model, session_key)
                ),
                expected,
                "{caller_account:?} {model} {session_key}"
            );
        }
    }

    /// `sk1` of the inputs in `sk1_golden_values`, in order.
    const SK1_GOLDEN: [&str; 3] = ["e694d69a98e73492", "852db094a71ca49f", "d77c310344327dda"];

    // D-SG-11, D-SG-12, D-SG-31 (SRD SEL-15, SEL-06): `/v1/messages` is keyed by ck2, with the
    // turn flag, and its key wins over the caller's session key for placement (D-SG-32).
    #[test]
    fn messages_are_keyed_by_ck2() {
        const FIRST: &str = r#"{"model":"claude","max_tokens":64,"system":"Be brief.","messages":[{"role":"user","content":"Hi"}]}"#;
        const NEXT: &str = r#"{"model":"claude","max_tokens":64,"system":"Be brief.","messages":[{"role":"user","content":"Hi"},{"role":"assistant","content":[{"type":"text","text":"Hello"}]},{"role":"user","content":"Bye"}]}"#;
        let session = headers(&[
            (HEADER_CALLER_ACCOUNT, "acct-1"),
            (HEADER_CLAUDE_CODE_SESSION_ID, "root"),
        ]);
        let key = |body: &str, headers: &HeaderMap| {
            placement_key(
                Some(Endpoint::Messages),
                Some(body.as_bytes()),
                headers,
                MODEL,
                &caller_account_salt(headers, None),
            )
        };
        let expected = ck2(Endpoint::Messages, FIRST.as_bytes(), "acct-1", MODEL).unwrap();
        let first = key(FIRST, &session);
        assert_eq!(first.source, KeySource::Ck2);
        assert_eq!(first.result, KeyResult::Keyed);
        assert_eq!(first.ck2, Some(expected));
        assert_eq!(first.value, Some(expected.value()));
        assert_eq!(first.turn, Turn::First);
        assert!(expected.to_string().starts_with("ck2:"));

        let next = key(NEXT, &session);
        assert_eq!(next.ck2, Some(expected));
        assert_eq!(next.turn, Turn::Continuing);
        assert!(
            next.continuing_turn(),
            "drain admission sees a continuing turn"
        );

        // No ck2 in the body (an assistant message first): sk1 of the session key places it.
        let keyless =
            r#"{"messages":[{"role":"assistant","content":"Hi"},{"role":"user","content":"x"}]}"#;
        let fallback = key(keyless, &session);
        assert_eq!(fallback.source, KeySource::Sk1);
        assert_eq!(fallback.result, KeyResult::NoKey(NoKey::NoUserMessage));
        assert_eq!(fallback.turn, Turn::Unknown);
        assert!(!fallback.continuing_turn());
        assert_eq!(
            fallback.value,
            Some(session_placement_key(b"acct-1", MODEL, "root"))
        );
        assert_eq!(fallback.ck2, None);
    }

    // D-OBS-02 (SRD OBS-02): metric label values are a fixed, small set.
    #[test]
    fn label_values_are_bounded_and_distinct() {
        let results: HashSet<_> = KeyResult::ALL
            .iter()
            .map(|result| result.as_str())
            .collect();
        assert_eq!(results.len(), KeyResult::ALL.len());
        let sources: HashSet<_> = KeySource::ALL
            .iter()
            .map(|source| source.as_str())
            .collect();
        assert_eq!(sources.len(), KeySource::ALL.len());
        for label in results.iter().chain(&sources) {
            assert!(
                label
                    .bytes()
                    .all(|byte| byte.is_ascii_lowercase() || byte == b'_' || byte.is_ascii_digit()),
                "{label}"
            );
        }
    }

    #[derive(Clone, Default)]
    struct CapturedLogs(std::sync::Arc<parking_lot::Mutex<Vec<u8>>>);

    impl std::io::Write for CapturedLogs {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.0.lock().extend_from_slice(bytes);
            Ok(bytes.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    const SPAN_FIELDS: [&str; 9] = [
        "request.body_prefetch",
        "routing.conversation_key.value",
        "routing.conversation_key.source",
        "routing.conversation_key.result",
        "routing.conversation_key.turn",
        "routing.body_scan_us",
        "request.stateful.member",
        "request.stateful.undetermined",
        "request.stateful.action",
    ];

    // D-OBS-01 (SRD OBS-01): the request span declares every field inspection records.
    #[test]
    fn request_span_declares_the_inspection_fields() {
        let span = super::super::trace::proxy_openai_request_span(&HeaderMap::new());
        let fields = span
            .metadata()
            .expect("proxy span should have static metadata")
            .fields();
        for name in SPAN_FIELDS {
            assert!(fields.field(name).is_some(), "{name}");
        }
    }

    // D-OBS-01, D-OBS-02 (SRD OBS-01, OBS-02): the key decision and the stateful outcome
    // are recorded on the span and counted. A test-local span with the same fields keeps
    // the check independent of other tests that use the request span's callsite.
    // A runtime only because the test app's QUIC proxy needs one to start.
    #[tokio::test]
    async fn the_key_decision_is_recorded_on_the_span_and_counted() {
        let app = super::super::test_support::test_proxy_app_state();
        let target = RoutingTargetKey::new(None, MODEL);
        let key = chat_key(CONTINUING_TURN, &HeaderMap::new());
        let logs = CapturedLogs::default();
        let writer = logs.clone();
        let subscriber = tracing_subscriber::fmt()
            .with_ansi(false)
            .with_span_events(tracing_subscriber::fmt::format::FmtSpan::CLOSE)
            .with_writer(move || writer.clone())
            .finish();

        tracing::subscriber::with_default(subscriber, || {
            let span = tracing::info_span!(
                "inspection_test",
                routing.conversation_key.value = tracing::field::Empty,
                routing.conversation_key.source = tracing::field::Empty,
                routing.conversation_key.result = tracing::field::Empty,
                routing.conversation_key.turn = tracing::field::Empty,
                routing.body_scan_us = tracing::field::Empty,
                request.stateful.member = tracing::field::Empty,
                request.stateful.undetermined = tracing::field::Empty,
                request.stateful.action = tracing::field::Empty,
            );
            let entered = span.enter();
            span.record("request.stateful.member", "conversation");
            record_stateful(&app, &target, "conversation", "refused");
            record_placement_key(&app, &target, &key, &span);
            observe_scan_time(&app, &target, Instant::now(), &span);
            drop(entered);
        });

        let output = String::from_utf8(logs.0.lock().clone()).unwrap();
        let value = key.ck2.unwrap().to_string();
        for field in [
            "routing.conversation_key.source=\"ck2\"".to_owned(),
            "routing.conversation_key.result=\"keyed\"".to_owned(),
            "routing.conversation_key.turn=\"continuing\"".to_owned(),
            format!("routing.conversation_key.value=\"{value}\""),
            "routing.body_scan_us=".to_owned(),
            "request.stateful.member=\"conversation\"".to_owned(),
            "request.stateful.action=\"refused\"".to_owned(),
        ] {
            assert!(output.contains(&field), "missing {field} in {output}");
        }
        let metrics = &app.metrics;
        assert_eq!(
            metrics
                .conversation_keys_total(None, MODEL, "ck2", "keyed", "continuing")
                .get(),
            1
        );
        assert_eq!(
            metrics
                .stateful_requests_total(None, MODEL, "conversation", "refused")
                .get(),
            1
        );
        assert_eq!(
            metrics.request_body_scan_seconds(MODEL).get_sample_count(),
            1
        );
    }
}
