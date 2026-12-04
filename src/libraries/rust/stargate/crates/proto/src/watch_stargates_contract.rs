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

//! Contract tests of WatchStargates v2 (SDD 3.7, D-DSC-01, D-DSC-06; SRD DSC-13, SVC-04).
//!
//! - A v1 reader (released Pylon, released Stargate, the k8s router) decodes a v2 response
//!   with every v1 field intact and the v2 fields skipped, and a v2 reader decodes a v1
//!   response with the v2 fields at their defaults (version 0, state unspecified).
//! - A released client's empty request reads as a v1 request.
//! - The v2 frame is frozen: field numbers and enum values are the wire contract for pool
//!   proxies (pool-link) and other regions' Stargates, so a renumbering fails here.
//!
//! The v1 types below are copies of the v0.19.2 schema (the oldest supported release, see
//! `released_wire_fixtures`), written as prost messages so the test needs no second `.proto`.

use prost::Message;

use crate::WATCH_STARGATES_VERSION;
use crate::pb::{
    StargateInfo, StargateReplicaState, WatchStargatesRequest, WatchStargatesResponse,
    WatchStargatesScope, WatchStargatesSourceState, WatchStargatesSourceStatus,
};

/// `StargateInfo` as released (fields 1-4).
#[derive(Clone, PartialEq, Message)]
struct V1StargateInfo {
    #[prost(string, tag = "1")]
    stargate_id: String,
    #[prost(string, tag = "2")]
    advertise_addr: String,
    #[prost(string, tag = "3")]
    http_advertise_addr: String,
    #[prost(string, tag = "4")]
    grpc_pylon_dial_addr: String,
}

/// `WatchStargatesResponse` as released (fields 1-2).
#[derive(Clone, PartialEq, Message)]
struct V1WatchStargatesResponse {
    #[prost(message, repeated, tag = "1")]
    stargates: Vec<V1StargateInfo>,
    #[prost(string, repeated, tag = "2")]
    watch_stargate_urls: Vec<String>,
}

/// `WatchStargatesRequest` as released: no fields.
#[derive(Clone, PartialEq, Message)]
struct V1WatchStargatesRequest {}

fn v2_response() -> WatchStargatesResponse {
    WatchStargatesResponse {
        stargates: vec![
            StargateInfo {
                stargate_id: "sg-a-0".to_string(),
                advertise_addr: "sg-a-0.region-a.example:50071".to_string(),
                http_advertise_addr: String::new(),
                grpc_pylon_dial_addr: "https://grpc.region-a.example:443".to_string(),
                region: "region-a".to_string(),
                sni_name: "sg-a-0.region-a.example".to_string(),
                ingress_address: "quic.region-a.example:50072".to_string(),
                state: StargateReplicaState::Ready as i32,
            },
            StargateInfo {
                stargate_id: "sg-b-0".to_string(),
                advertise_addr: "sg-b-0.region-b.example:50071".to_string(),
                region: "region-b".to_string(),
                sni_name: "sg-b-0.region-b.example".to_string(),
                ingress_address: "quic.region-b.example:50072".to_string(),
                state: StargateReplicaState::Draining as i32,
                ..Default::default()
            },
        ],
        watch_stargate_urls: Vec::new(),
        version: WATCH_STARGATES_VERSION,
        region: "region-a".to_string(),
        remote_sources: vec![
            WatchStargatesSourceStatus {
                region: "region-b".to_string(),
                since_unix_ms: 1_800_000_000_000,
                state: WatchStargatesSourceState::Stale as i32,
            },
            WatchStargatesSourceStatus {
                region: "region-c".to_string(),
                since_unix_ms: 0,
                state: WatchStargatesSourceState::Pending as i32,
            },
        ],
        local_source: Some(WatchStargatesSourceStatus {
            region: "region-a".to_string(),
            since_unix_ms: 1_799_999_000_000,
            state: WatchStargatesSourceState::Live as i32,
        }),
    }
}

/// The v2 response above, encoded by this candidate. Frozen: do not regenerate. A change
/// here is a wire change for every v2 reader. (Regenerated once before any release, when
/// review round 1 replaced the source status's `stale` flag with `state` and added
/// `local_source`.)
const V2_WATCH: &str = concat!(
    "0a8c010a0673672d612d30121d73672d612d302e726567696f6e2d612e6578616d706c653a353030",
    "3731222168747470733a2f2f677270632e726567696f6e2d612e6578616d706c653a3434332a0872",
    "6567696f6e2d61321773672d612d302e726567696f6e2d612e6578616d706c653a1b717569632e72",
    "6567696f6e2d612e6578616d706c653a353030373240020a690a0673672d622d30121d73672d622d",
    "302e726567696f6e2d622e6578616d706c653a35303037312a08726567696f6e2d62321773672d62",
    "2d302e726567696f6e2d622e6578616d706c653a1b717569632e726567696f6e2d622e6578616d70",
    "6c653a3530303732400318022208726567696f6e2d612a130a08726567696f6e2d621880a0f1c2b1",
    "3420022a0c0a08726567696f6e2d63200332130a08726567696f6e2d6118c09bb4c2b1342001",
);

fn bytes(hex: &str) -> Vec<u8> {
    (0..hex.len())
        .step_by(2)
        .map(|index| u8::from_str_radix(&hex[index..index + 2], 16).unwrap())
        .collect()
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

// D-DSC-06 (SRD DSC-13, SVC-04): v1 readers keep every v1 field of a v2 response.
#[test]
fn v1_reader_decodes_v2_response_with_v1_fields_intact() {
    let frame = v2_response().encode_to_vec();
    let v1 = V1WatchStargatesResponse::decode(frame.as_slice()).unwrap();
    assert_eq!(v1.stargates.len(), 2);
    assert_eq!(v1.stargates[0].stargate_id, "sg-a-0");
    assert_eq!(
        v1.stargates[0].advertise_addr,
        "sg-a-0.region-a.example:50071"
    );
    assert_eq!(
        v1.stargates[0].grpc_pylon_dial_addr,
        "https://grpc.region-a.example:443"
    );
    assert_eq!(v1.stargates[1].stargate_id, "sg-b-0");
    assert!(v1.watch_stargate_urls.is_empty());
}

// D-DSC-06 (SRD DSC-13, SVC-04): a v2 reader sees a v1 response as version 0 with every
// replica's state unspecified, which it treats as serving.
#[test]
fn v2_reader_decodes_v1_response_as_version_zero() {
    let v1 = V1WatchStargatesResponse {
        stargates: vec![V1StargateInfo {
            stargate_id: "sg-0".to_string(),
            advertise_addr: "sg-0.example:50071".to_string(),
            http_advertise_addr: "sg-0.example:8000".to_string(),
            grpc_pylon_dial_addr: String::new(),
        }],
        watch_stargate_urls: vec!["https://remote.example:50071".to_string()],
    };
    let decoded = WatchStargatesResponse::decode(v1.encode_to_vec().as_slice()).unwrap();
    assert_eq!(decoded.version, 0);
    assert!(decoded.region.is_empty());
    assert!(decoded.remote_sources.is_empty());
    let [stargate] = decoded.stargates.as_slice() else {
        panic!("one replica: {decoded:?}");
    };
    assert_eq!(stargate.stargate_id, "sg-0");
    assert_eq!(stargate.state(), StargateReplicaState::Unspecified);
    assert!(stargate.region.is_empty() && stargate.sni_name.is_empty());
    assert_eq!(
        decoded.watch_stargate_urls,
        ["https://remote.example:50071"]
    );
}

// D-DSC-06 (SRD SVC-04): a released client's empty request is a v1 request, and a released
// server reads a v2 request as the empty request it knows.
#[test]
fn released_request_is_v1_and_v2_request_is_readable_by_released_servers() {
    let released = V1WatchStargatesRequest {}.encode_to_vec();
    assert!(released.is_empty());
    let request = WatchStargatesRequest::decode(released.as_slice()).unwrap();
    assert_eq!(request.version, 0);
    assert_eq!(request.scope(), WatchStargatesScope::Environment);

    let v2 = WatchStargatesRequest {
        version: WATCH_STARGATES_VERSION,
        scope: WatchStargatesScope::Region as i32,
    };
    assert_eq!(
        V1WatchStargatesRequest::decode(v2.encode_to_vec().as_slice()).unwrap(),
        V1WatchStargatesRequest {}
    );
}

// D-DSC-06 (SRD DSC-13): the v2 frame is frozen.
#[test]
fn v2_response_wire_is_frozen() {
    let frame = v2_response().encode_to_vec();
    assert_eq!(hex(&frame), V2_WATCH, "the v2 wire changed");
    let decoded = WatchStargatesResponse::decode(bytes(V2_WATCH).as_slice()).unwrap();
    assert_eq!(decoded, v2_response());
    assert_eq!(decoded.stargates[1].state(), StargateReplicaState::Draining);
    assert_eq!(WATCH_STARGATES_VERSION, 2);
}

// D-DSC-06 (SRD DSC-13, SVC-04): the enum values are part of the contract.
#[test]
fn v2_enum_values_are_frozen() {
    assert_eq!(WatchStargatesScope::Environment as i32, 0);
    assert_eq!(WatchStargatesScope::Region as i32, 1);
    assert_eq!(WatchStargatesScope::Replica as i32, 2);
    assert_eq!(StargateReplicaState::Unspecified as i32, 0);
    assert_eq!(StargateReplicaState::Warming as i32, 1);
    assert_eq!(StargateReplicaState::Ready as i32, 2);
    assert_eq!(StargateReplicaState::Draining as i32, 3);
    assert_eq!(WatchStargatesSourceState::Unspecified as i32, 0);
    assert_eq!(WatchStargatesSourceState::Live as i32, 1);
    assert_eq!(WatchStargatesSourceState::Stale as i32, 2);
    assert_eq!(WatchStargatesSourceState::Pending as i32, 3);
}
