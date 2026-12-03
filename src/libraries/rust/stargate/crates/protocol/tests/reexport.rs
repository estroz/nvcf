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

//! D-DEP-07 (SRD PXY-01, SVC-04): pins the paths nvcf crates import from `stargate_protocol`, which
//! are now re-exports of `dynamo_pool_link::wire`. The protocol tests live in `dynamo-pool-link`.

use stargate_protocol::protocol::{QuicBody, QuicMessage};
use stargate_protocol::{
    HTTP3_ALPN, HandshakeAck, HandshakeRequest, ProtocolError, WEBTRANSPORT_BIDI_STREAM_TYPE,
    parse_explicit_http_uri,
};

#[test]
fn nvcf_import_paths_resolve_to_the_shared_wire_crate() {
    assert_eq!(HTTP3_ALPN, b"h3");
    assert_eq!(WEBTRANSPORT_BIDI_STREAM_TYPE, 0x41);
    assert!(parse_explicit_http_uri("https://stargate:443").is_ok());
    let message = QuicMessage::Body(QuicBody {
        content: bytes::Bytes::from_static(b"body"),
    });
    assert_eq!(message.to_string(), "Body");
}

// D-API-04 (SRD PXY-01, SVC-04): the v1 handshake literals nvcf writes compile with
// `..Default::default()` and leave the v2 fields at their v1 meaning.
#[test]
fn handshake_literals_with_defaults_are_v1_shaped() {
    let request = HandshakeRequest {
        inference_server_id: "pylon-1".to_owned(),
        auth_token: None,
        ..Default::default()
    };
    let ack = HandshakeAck {
        accepted: true,
        reason: String::new(),
        ..Default::default()
    };
    assert!(stargate_protocol::is_legacy_protocol_version(
        request.protocol_version
    ));
    assert!(ack.accepted);
}

// D-API-04 (SRD SVC-04): `ProtocolError` keeps the four variants nvcf matches on. This match is
// exhaustive on purpose: a removed or added variant breaks this nvcf-side test.
#[test]
fn protocol_error_variants_are_stable() {
    let kind = |error: &ProtocolError| match error {
        ProtocolError::Io(_) => "io",
        ProtocolError::Capnp(_) => "capnp",
        ProtocolError::InvalidHeader(_) => "invalid header",
        ProtocolError::ProtocolViolation(_) => "protocol violation",
    };
    assert_eq!(
        kind(&ProtocolError::InvalidHeader("x".to_owned())),
        "invalid header"
    );
    assert_eq!(
        kind(&ProtocolError::ProtocolViolation("x".to_owned())),
        "protocol violation"
    );
    assert_eq!(kind(&ProtocolError::from(std::io::Error::other("x"))), "io");
    assert_eq!(
        kind(&ProtocolError::from(capnp::Error::failed("x".to_owned()))),
        "capnp"
    );
}
