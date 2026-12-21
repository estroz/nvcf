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

//! The session header of an OpenAI HTTP pool: the header in which Pylon hands the session key to
//! the backend's own router (SDD 3.5, D-PXY-08, decided 2026-12-09 as Q-10; SDD 5, D-DEP-09;
//! SRD PXY-14).
//!
//! Pylon never picks an engine replica: it forwards every request unchanged to the engine's
//! Service, and replica choice belongs to the backend's router. Body-based prefix routing needs
//! no header; a header-based session router (vLLM production-stack's session router, Dynamo's
//! `x-dynamo-session-id`) reads the header the pool declares. Pylon then adds the session key in
//! that header ([`SessionHeader`], `--l2-session-header`, none by default), on the pool path
//! only, for inference requests only (never health probes):
//!
//! 1. the caller's own value in the declared header, when it sent one (non-blank): kept, also on
//!    routes whose allowlist would drop it (`/v1/messages`);
//! 2. else the caller's session key (pool-link's `headers::caller_session_key`: the session
//!    headers Dynamo recognises, in Dynamo's precedence);
//! 3. else the conversation key Stargate derived (`x-stargate-conversation-key`, `ck2:<hex>`,
//!    which Stargate sends only under the cache-affine policy, D-SG-12);
//! 4. else nothing: the backend's router works from the body.
//!
//! Without a declared header nothing is added (the Dynamo dialect's `x-dynamo-session-id` rule in
//! `core.rs` is separate and unchanged).
//!
//! Design note (D-PXY-08, D-DEP-09): the SDD names `session_header` a declaration field the
//! pylon-operator renders from the InferenceEndpoint. The declaration file is pool-link's shared
//! format (unknown keys refused, the Dynamo operator writes it too) and announces the pool to
//! Stargate; the session header is announced to nobody and only Pylon reads it. So it is a Pylon
//! setting (`--l2-session-header`, `PYLON_L2_SESSION_HEADER`) that the pylon-operator renders
//! from the InferenceEndpoint's `spec.l2.session_header`; changing it rolls the Pylon pods,
//! where a declaration field would reach them through the file watch (D-DEP-11). Moving it into
//! the declaration is an additive pool-link change if owners need to tune it without a rollout.

use dynamo_pool_link::headers::{
    HEADER_DYNAMO_REQUEST_PRIORITY, HEADER_DYNAMO_REQUEST_STRICT_PRIORITY, HEADER_INPUT_TOKENS,
    HEADER_MODEL, HEADER_PRIORITY, HEADER_REQUEST_ID, HEADER_ROUTING_KEY,
    HEADER_STARGATE_CONVERSATION_KEY, caller_session_key, is_hop_by_hop_header, is_internal_header,
};
use reqwest::header::{HeaderMap, HeaderName, HeaderValue};

/// Headers that carry something else than a session key, or that Pylon or the HTTP client write
/// themselves: refused as a session header.
const RESERVED: &[&str] = &[
    "host",
    "content-length",
    "content-type",
    "content-encoding",
    "accept",
    "accept-encoding",
    "authorization",
    "proxy-authorization",
    "cookie",
    "x-api-key",
    "traceparent",
    "tracestate",
    "x-method",
    "x-path",
    HEADER_REQUEST_ID,
    HEADER_MODEL,
    HEADER_INPUT_TOKENS,
    HEADER_PRIORITY,
    HEADER_ROUTING_KEY,
    HEADER_DYNAMO_REQUEST_PRIORITY,
    HEADER_DYNAMO_REQUEST_STRICT_PRIORITY,
];

// D-PXY-08 (SRD PXY-14): the header the pool declares for its backend's router.
/// A validated session header name: a lowercase HTTP header name that is neither hop-by-hop,
/// internal (`x-stargate-*`), a credential, nor one of the headers the tunnel contract or the
/// engine request already use.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionHeader(HeaderName);

impl SessionHeader {
    /// Parses and checks `name` (trimmed, matched case-insensitively). The error says why it is
    /// refused.
    pub fn parse(name: &str) -> Result<Self, String> {
        let trimmed = name.trim();
        if trimmed.is_empty() {
            return Err("the session header name is empty".to_owned());
        }
        let header = HeaderName::from_bytes(trimmed.to_ascii_lowercase().as_bytes())
            .map_err(|_| format!("{trimmed:?} is not an HTTP header name"))?;
        if is_internal_header(&header) {
            return Err(format!(
                "{header} is an internal L2 header (x-stargate-*), removed before the engine"
            ));
        }
        if is_hop_by_hop_header(&header) || RESERVED.contains(&header.as_str()) {
            return Err(format!(
                "{header} carries something else than a session key and cannot be the session \
                 header"
            ));
        }
        Ok(Self(header))
    }

    /// The header name.
    pub fn name(&self) -> &HeaderName {
        &self.0
    }

    // D-PXY-08 (SRD PXY-14): the session key, never a replica choice.
    /// The value to send the engine in this header for a request with `inbound` headers (see
    /// the module docs for the order); `None` when there is no session key.
    pub fn value(&self, inbound: &HeaderMap) -> Option<HeaderValue> {
        let usable =
            |value: &&HeaderValue| value.to_str().is_ok_and(|text| !text.trim().is_empty());
        if let Some(own) = inbound.get(&self.0).filter(usable) {
            return Some(own.clone());
        }
        if let Some(key) = caller_session_key(inbound) {
            return HeaderValue::from_str(key).ok();
        }
        inbound
            .get(HEADER_STARGATE_CONVERSATION_KEY)
            .filter(usable)
            .cloned()
    }

    /// Writes the session key into `engine_headers` (the headers already filtered for the
    /// engine), replacing any value there; returns whether a key was written.
    pub fn apply(&self, inbound: &HeaderMap, engine_headers: &mut HeaderMap) -> bool {
        match self.value(inbound) {
            Some(value) => {
                engine_headers.insert(self.0.clone(), value);
                true
            }
            None => false,
        }
    }
}

impl std::fmt::Display for SessionHeader {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.0.as_str())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn headers(entries: &[(&'static str, &'static str)]) -> HeaderMap {
        entries
            .iter()
            .map(|(name, value)| {
                (
                    HeaderName::from_static(name),
                    HeaderValue::from_static(value),
                )
            })
            .collect()
    }

    // D-PXY-08 (SRD PXY-14): a header name is accepted only when it can carry nothing but a
    // session key; case is folded.
    #[test]
    fn only_a_plain_header_can_be_the_session_header() {
        assert_eq!(
            SessionHeader::parse(" X-User-Session ")
                .unwrap()
                .to_string(),
            "x-user-session"
        );
        assert!(SessionHeader::parse("x-session-id").is_ok());
        assert!(SessionHeader::parse("x-dynamo-session-id").is_ok());
        for refused in [
            "",
            "  ",
            "not a header",
            "x-stargate-conversation-key",
            "X-Stargate-Anything",
            "connection",
            "transfer-encoding",
            "host",
            "authorization",
            "cookie",
            "x-api-key",
            "x-request-id",
            "x-model",
            "x-input-tokens",
            "x-priority",
            "x-dynamo-request-priority",
            "content-length",
            "traceparent",
        ] {
            assert!(SessionHeader::parse(refused).is_err(), "{refused:?}");
        }
    }

    // D-PXY-08 (SRD PXY-14), D-SG-12 (SRD SEL-05, SEL-06): the caller's own value in the declared
    // header, else its session key, else the conversation key, else nothing.
    #[test]
    fn the_session_key_comes_from_the_caller_first_then_stargate() {
        let header = SessionHeader::parse("x-user-session").unwrap();
        let conversation = ("x-stargate-conversation-key", "ck2:0123456789abcdef");
        assert_eq!(header.value(&headers(&[])), None);
        assert_eq!(
            header.value(&headers(&[conversation])).unwrap(),
            "ck2:0123456789abcdef"
        );
        assert_eq!(
            header
                .value(&headers(&[conversation, ("x-session-id", "opencode-1")]))
                .unwrap(),
            "opencode-1"
        );
        assert_eq!(
            header
                .value(&headers(&[
                    conversation,
                    ("x-session-id", "opencode-1"),
                    ("x-user-session", "own")
                ]))
                .unwrap(),
            "own"
        );
        // Blank values count as absent.
        assert_eq!(
            header
                .value(&headers(&[conversation, ("x-user-session", "  ")]))
                .unwrap(),
            "ck2:0123456789abcdef"
        );
        assert_eq!(
            header.value(&headers(&[("x-stargate-conversation-key", "")])),
            None
        );

        let mut engine = headers(&[("x-user-session", "stale")]);
        assert!(header.apply(&headers(&[conversation]), &mut engine));
        assert_eq!(engine["x-user-session"], "ck2:0123456789abcdef");
        assert!(!header.apply(&headers(&[]), &mut HeaderMap::new()));
    }
}
