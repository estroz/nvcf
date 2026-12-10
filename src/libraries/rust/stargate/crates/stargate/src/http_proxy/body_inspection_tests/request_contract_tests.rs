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

//! Proxy-level tests of the request contract's defaults and limits: SDD 3.1 D-API-02 and SDD 3.2
//! D-SG-02, D-SG-03 (SRD ING-04, ING-09, ING-11, SEC-L2-07).
//!
//! They reuse the `Fleet` of the parent module (pools registered with one proxy app, each a raw
//! QUIC endpoint that records what it receives) and send requests through
//! `proxy_openai_request`, the inference handler. Like `selection_tests`, this module is a child
//! of `body_inspection_tests` only to use that harness's private items.

use axum::http::StatusCode;

use super::*;

/// `request` without the named headers.
fn without(mut request: Request, names: &[&str]) -> Request {
    for name in names {
        request.headers_mut().remove(*name);
    }
    request
}

/// `request` with its `x-request-id` set to `id`.
fn with_id(mut request: Request, id: &'static str) -> Request {
    request
        .headers_mut()
        .insert(HEADER_REQUEST_ID, HeaderValue::from_static(id));
    request
}

/// Sends `request` through the inference handler and drains the response.
async fn send_request(fleet: &Fleet, endpoint: OpenAiProxyEndpoint, request: Request) -> Sent {
    let response = proxy_openai_request(fleet.app.clone(), request, endpoint).await;
    let status = response.status();
    let headers = response.headers().clone();
    let _ = axum::body::to_bytes(response.into_body(), usize::MAX).await;
    Sent { status, headers }
}

fn request_ids_created(fleet: &Fleet) -> u64 {
    fleet
        .app
        .metrics
        .registry()
        .gather()
        .iter()
        .find(|family| family.name() == "stargate_request_ids_created_total")
        .map_or(0, |family| {
            family.get_metric()[0].get_counter().value() as u64
        })
}

fn uuid_v7(value: &HeaderValue) -> uuid::Uuid {
    let id = uuid::Uuid::parse_str(value.to_str().unwrap()).expect("a UUID");
    assert_eq!(id.get_version_num(), 7, "{id}");
    id
}

// D-SG-02 (SRD ING-04): a request without `x-request-id` is served, not refused: Stargate gives
// it a UUIDv7, sends that to the pool proxy and returns it on the response, and counts it. A
// caller's ID passes unchanged both ways and is not counted.
#[tokio::test]
async fn a_request_without_an_id_gets_a_uuid_v7_end_to_end() {
    let fleet = Fleet::start(1, Reply::AfterBody).await;

    let request = without(
        fleet.request(CHAT, PLAIN, &[], first_turn(1).into()),
        &[HEADER_REQUEST_ID],
    );
    let sent = send_request(&fleet, CHAT, request).await;
    assert_eq!(sent.status, StatusCode::OK);
    let echoed = uuid_v7(&sent.headers[HEADER_REQUEST_ID]);
    let received = fleet.last_received(&sent.pool());
    assert_eq!(
        received
            .headers
            .get_all(HEADER_REQUEST_ID)
            .iter()
            .collect::<Vec<_>>(),
        [&HeaderValue::from_str(&echoed.to_string()).unwrap()],
        "the pool proxy gets the same ID the caller sees"
    );
    assert_eq!(request_ids_created(&fleet), 1);

    let request = with_id(
        fleet.request(CHAT, PLAIN, &[], first_turn(2).into()),
        "caller-id-7",
    );
    let sent = send_request(&fleet, CHAT, request).await;
    assert_eq!(sent.status, StatusCode::OK);
    assert_eq!(sent.headers[HEADER_REQUEST_ID], "caller-id-7");
    assert_eq!(
        fleet.last_received(&sent.pool()).headers[HEADER_REQUEST_ID],
        "caller-id-7"
    );
    assert_eq!(
        request_ids_created(&fleet),
        1,
        "a caller's ID is not counted"
    );
    fleet.shutdown().await;
}

// D-SG-02 (SRD ING-04): every response Stargate generates itself carries the request ID too:
// invalid requests (400), an unknown model (404), a capacity refusal (503) and a stateful
// refusal (400), whether the caller sent the ID or Stargate created it.
#[tokio::test]
async fn stargate_generated_responses_carry_the_request_id() {
    let fleet = Fleet::start(1, Reply::AfterBody).await;
    let cases: [(&str, Request, OpenAiProxyEndpoint, StatusCode); 4] = [
        (
            "missing model",
            without(
                fleet.request(CHAT, PLAIN, &[], first_turn(1).into()),
                &[HEADER_MODEL],
            ),
            CHAT,
            StatusCode::BAD_REQUEST,
        ),
        (
            "unknown routing method",
            fleet.request(
                CHAT,
                PLAIN,
                &[("x-routing-method", "sticky")],
                first_turn(1).into(),
            ),
            CHAT,
            StatusCode::BAD_REQUEST,
        ),
        (
            "unknown model",
            fleet.request(CHAT, "no-such-model", &[], first_turn(1).into()),
            CHAT,
            StatusCode::NOT_FOUND,
        ),
        (
            "stateful refusal",
            fleet.request(
                RESPONSES,
                REFUSING,
                &[],
                r#"{"input":"hi","previous_response_id":"resp-1"}"#.into(),
            ),
            RESPONSES,
            StatusCode::BAD_REQUEST,
        ),
    ];
    for (why, request, endpoint, status) in cases {
        let given = request.headers()[HEADER_REQUEST_ID].clone();
        let sent = send_request(&fleet, endpoint, request).await;
        assert_eq!(sent.status, status, "{why}");
        assert_eq!(sent.headers[HEADER_REQUEST_ID], given, "{why}");
    }

    for (_, mock, _) in &fleet.pools {
        mock.refuse.store(true, Ordering::SeqCst);
    }
    let request = without(
        fleet.request(CHAT, PLAIN, &[], first_turn(2).into()),
        &[HEADER_REQUEST_ID],
    );
    let sent = send_request(&fleet, CHAT, request).await;
    assert_eq!(sent.status, StatusCode::SERVICE_UNAVAILABLE);
    let created = uuid_v7(&sent.headers[HEADER_REQUEST_ID]);
    let received = fleet.last_received(&fleet.pools[0].0);
    assert_eq!(
        received.headers[HEADER_REQUEST_ID],
        created.to_string(),
        "the refused attempt carried the same ID"
    );
    fleet.shutdown().await;
}

// D-SG-02 (SRD ING-04), D-SG-23 (SRD RES-12): the refusal of a replica that has not read its
// drain set carries the request ID as well.
#[tokio::test]
async fn the_drain_gate_refusal_carries_the_request_id() {
    let drains = crate::drains::tests::enabled(Duration::from_secs(300), None);
    let state = Arc::new(crate::routing_state::StargateState::new().with_drains(drains));
    let fleet = Fleet::start_with_state(1, Reply::AfterBody, Duration::from_secs(5), state).await;

    let request = with_id(
        fleet.request(CHAT, PLAIN, &[], first_turn(1).into()),
        "drain-gated",
    );
    let sent = send_request(&fleet, CHAT, request).await;
    assert_eq!(sent.status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(sent.headers["x-stargate-error-code"], "drains_not_synced");
    assert_eq!(sent.headers[HEADER_REQUEST_ID], "drain-gated");
    fleet.shutdown().await;
}
