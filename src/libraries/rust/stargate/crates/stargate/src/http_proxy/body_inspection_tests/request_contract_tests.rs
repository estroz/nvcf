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

//! Proxy-level tests of the request contract's defaults and limits:
//!
//! - SDD 3.2, D-SG-02 (SRD ING-04): request ID creation and echo;
//! - SDD 3.2, D-SG-03 (SRD ING-09): the first-byte deadline and the one wait budget;
//! - SDD 3.1, D-API-02 (SRD ING-11): the input-token estimate and the k1 salt fallback.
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
                PLAIN,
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

/// One labelled series of a request input counter.
fn input_counter(fleet: &Fleet, name: &str, label: &str) -> u64 {
    fleet
        .app
        .metrics
        .registry()
        .gather()
        .iter()
        .filter(|family| family.name() == name)
        .flat_map(|family| family.get_metric())
        .find(|metric| metric.get_label()[0].value() == label)
        .map_or(0, |metric| metric.get_counter().value() as u64)
}

/// The input tokens of the routing reservations pending on `model`'s only pool. Pools report
/// an empty queue, so every queued input token is a reservation Stargate made for a request.
async fn reserved_input_tokens(fleet: &Fleet, model: &str) -> u64 {
    let target = crate::routing_state::RoutingTargetKey::new(None, model);
    let snapshot = fleet
        .app
        .state
        .routing_target_snapshot(&target)
        .await
        .expect("the model is routable");
    snapshot.clusters()[0].stats.queued_input_size
}

/// A chat body of exactly `len` bytes.
fn body_of_len(len: usize) -> String {
    let prefix = r#"{"stream":true,"messages":[{"role":"user","content":""#;
    let suffix = r#""}]}"#;
    let filler = len - prefix.len() - suffix.len();
    format!("{prefix}{}{suffix}", "a".repeat(filler))
}

// D-API-02 (SRD ING-11): a request without `x-input-tokens` is served, not refused. Its input
// tokens are estimated from the body length (a quarter of the bytes, rounded up): the declared
// `content-length`, else the body read before placement, a lower bound when the body goes on past
// the 256 KiB window. The estimate is what placement reserves, it reaches the pool proxy as
// `x-input-tokens` (the tunnel requires it), and each source is counted. A caller's value is
// used as given.
#[tokio::test]
async fn missing_input_tokens_are_estimated_from_the_body_length() {
    let window = super::super::body_inspection::PREFETCH_BYTES;
    let cases: [(&str, usize, bool, u64); 4] = [
        ("content_length", 4000, true, 1000),
        ("body", 1001, false, 251),
        (
            "body_prefix",
            window + 4096,
            false,
            (window as u64 + 4096).div_ceil(4),
        ),
        ("header", 4000, true, 7),
    ];
    for (source, len, declared, expected) in cases {
        let fleet = Fleet::start(1, Reply::AfterBody).await;
        let body = body_of_len(len);
        let mut request = fleet.request(CHAT, PLAIN, &[], Body::from(body.clone()));
        if source == "header" {
            request
                .headers_mut()
                .insert(HEADER_INPUT_TOKENS, HeaderValue::from(expected));
        } else {
            request.headers_mut().remove(HEADER_INPUT_TOKENS);
        }
        if declared {
            request
                .headers_mut()
                .insert("content-length", HeaderValue::from(len));
        }

        let sent = send_request(&fleet, CHAT, request).await;

        assert_eq!(sent.status, StatusCode::OK, "{source}");
        assert_eq!(
            reserved_input_tokens(&fleet, PLAIN).await,
            expected,
            "{source}: placement reserved the estimate"
        );
        let received = fleet.last_received(&sent.pool());
        assert_eq!(
            received.headers[HEADER_INPUT_TOKENS],
            expected.to_string(),
            "{source}: the pool proxy gets a valid x-input-tokens"
        );
        assert_eq!(
            received.body,
            body.as_bytes(),
            "{source}: the body is unchanged"
        );
        for counted in ["content_length", "body", "body_prefix"] {
            assert_eq!(
                input_counter(&fleet, "stargate_input_tokens_estimated_total", counted),
                u64::from(counted == source),
                "{source}: {counted}"
            );
        }
        fleet.shutdown().await;
    }
}

// D-API-02 (SRD ING-11): an `x-input-tokens` value that is present but not a number is still
// refused before routing (400, nothing sent to a pool); only an absent value is estimated. (A
// model that sets `require_input_tokens` refuses an absent value too:
// `request::tests::a_model_that_requires_input_tokens_refuses_an_estimate`.)
#[tokio::test]
async fn a_malformed_input_tokens_value_is_refused_before_routing() {
    let fleet = Fleet::start(1, Reply::AfterBody).await;
    let mut malformed = fleet.request(CHAT, PLAIN, &[], first_turn(1).into());
    malformed
        .headers_mut()
        .insert(HEADER_INPUT_TOKENS, HeaderValue::from_static("many"));
    let sent = send_request(&fleet, CHAT, malformed).await;
    assert_eq!(sent.status, StatusCode::BAD_REQUEST);
    assert_eq!(sent.headers["x-stargate-error-code"], "invalid_request");
    assert_eq!(fleet.total_received(), 0);
    fleet.shutdown().await;
}

/// The `ck2` header value pool-link's spec gives `body` with `salt`.
fn expected_ck2(body: &str, salt: &str, model: &str) -> HeaderValue {
    dynamo_pool_link::conversation_key::scan(
        Endpoint::ChatCompletions,
        body.as_bytes(),
        salt,
        model,
    )
    .key
    .expect("a first turn is keyed")
    .to_header_value()
}

fn gateway() -> crate::auth::upstream::UpstreamCaller {
    crate::auth::upstream::UpstreamCaller {
        cluster_id: "us-east-a".to_owned(),
        namespace: "llm-gateway".to_owned(),
        service_account: "gateway-ec".to_owned(),
    }
}

// D-API-02 (SRD ING-11), D-SG-11 (SRD SEL-15): without `x-caller-account`, the conversation key is
// salted with the authenticated upstream identity (`<cluster>/<namespace>/<service account>`),
// counted as `upstream_identity`; with upstream authentication off it is unsalted, counted as
// `none`; a caller's `x-caller-account` wins and is not counted. The identity is never sent to
// the pool as `x-caller-account`.
#[tokio::test]
async fn the_conversation_key_salt_defaults_to_the_upstream_identity() {
    let fleet = Fleet::start(2, Reply::AfterBody).await;
    let body = first_turn(7);
    let identity = gateway().identity();
    assert_eq!(identity, "us-east-a/llm-gateway/gateway-ec");
    let cases: [(&str, Option<&str>, bool, &str); 3] = [
        ("upstream_identity", None, true, identity.as_str()),
        ("none", None, false, ""),
        ("header", Some("acct-1"), true, "acct-1"),
    ];
    for (salt, caller_account, authenticated, expected_salt) in cases {
        let mut request = fleet.request(CHAT, KEYED, &[], Body::from(body.clone()));
        if let Some(account) = caller_account {
            request.headers_mut().insert(
                HEADER_CALLER_ACCOUNT,
                HeaderValue::from_str(account).unwrap(),
            );
        }
        if authenticated {
            request.extensions_mut().insert(gateway());
        }

        let sent = send_request(&fleet, CHAT, request).await;

        assert_eq!(sent.status, StatusCode::OK, "{salt}");
        let received = fleet.last_received(&sent.pool());
        assert_eq!(
            received.conversation_keys(),
            [&expected_ck2(&body, expected_salt, KEYED)],
            "{salt}"
        );
        assert_eq!(
            received
                .headers
                .get(HEADER_CALLER_ACCOUNT)
                .map(|value| value.to_str().unwrap()),
            caller_account,
            "{salt}: only the caller's own account is forwarded"
        );
    }
    assert_eq!(
        input_counter(
            &fleet,
            "stargate_caller_account_defaulted_total",
            "upstream_identity"
        ),
        1
    );
    assert_eq!(
        input_counter(&fleet, "stargate_caller_account_defaulted_total", "none"),
        1
    );
    assert_ne!(
        expected_ck2(&body, &identity, KEYED),
        expected_ck2(&body, "", KEYED),
        "the identity changes the key"
    );
    fleet.shutdown().await;
}

/// Replaces the fleet's load-balancer configuration: `PLAIN` (power-of-n) and `WAITING`
/// (wait-and-widen) with the given model settings, as JSON members.
fn set_model_settings(fleet: &mut Fleet, plain: &str, waiting: &str) {
    let config: crate::load_balancer::LoadBalancerConfig = serde_json::from_str(&format!(
        r#"{{"default": "power-of-n", "models": {{
            "{PLAIN}": {{"algorithm": "power-of-n"{plain}}},
            "{WAITING}": {{"algorithm": "wait-and-widen"{waiting}}}
        }}}}"#
    ))
    .expect("test config parses");
    fleet.app.lb_router = Arc::new(
        crate::load_balancer::LoadBalancerRouter::from_config(&config).expect("test config builds"),
    );
}

fn unix_now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64
}

/// The `x-stargate-deadline-ms` the pool proxy got for a request with `headers`, and the
/// window, in Unix ms, in which the request was sent.
async fn deadline_sent(fleet: &Fleet, headers: &[(&str, &str)]) -> (u64, u64, u64) {
    let before = unix_now_ms();
    let sent = fleet.send(CHAT, PLAIN, headers, first_turn(1)).await;
    let after = unix_now_ms();
    assert_eq!(sent.status, StatusCode::OK, "{headers:?}");
    let received = fleet.last_received(&sent.pool());
    let values: Vec<_> = received
        .headers
        .get_all("x-stargate-deadline-ms")
        .iter()
        .collect();
    assert_eq!(values.len(), 1, "one deadline, Stargate's: {values:?}");
    (values[0].to_str().unwrap().parse().unwrap(), before, after)
}

// D-SG-03 (SRD ING-09), D-SG-14 (SRD SEL-09): every attempt tells the pool proxy the request's
// first-byte deadline as `x-stargate-deadline-ms`, absolute Unix ms: arrival plus
// `x-request-timeout-ms`, else plus the model's `default_request_timeout_ms`, else plus
// `--quic-request-timeout-ms` (5 s in this fleet), never later than the last. A caller's own
// `x-stargate-deadline-ms` is dropped.
#[tokio::test]
async fn each_attempt_carries_the_first_byte_deadline() {
    let mut fleet = Fleet::start(1, Reply::AfterBody).await;
    let within = |(deadline, before, after): (u64, u64, u64), timeout_ms: u64| {
        assert!(
            deadline >= before + timeout_ms && deadline <= after + timeout_ms,
            "deadline {deadline} not within [{before}, {after}] + {timeout_ms}"
        );
    };
    within(
        deadline_sent(&fleet, &[("x-request-timeout-ms", "2000")]).await,
        2_000,
    );
    within(deadline_sent(&fleet, &[]).await, 5_000);
    within(
        deadline_sent(&fleet, &[("x-request-timeout-ms", "600000")]).await,
        5_000,
    );
    within(
        deadline_sent(&fleet, &[("x-stargate-deadline-ms", "1")]).await,
        5_000,
    );

    set_model_settings(&mut fleet, r#", "default_request_timeout_ms": 1500"#, "");
    within(deadline_sent(&fleet, &[]).await, 1_500);
    within(
        deadline_sent(&fleet, &[("x-request-timeout-ms", "2500")]).await,
        2_500,
    );
    fleet.shutdown().await;
}

// D-SG-03 (SRD ING-09): Stargate answers 504 `upstream_timeout` at the request's own first-byte
// deadline (here far shorter than `--quic-request-timeout-ms`), from the header or the model
// default; a deadline that has already passed when placement ends sends nothing to a pool; an
// unparsable `x-request-timeout-ms` is a 400.
#[tokio::test]
async fn the_first_byte_deadline_is_enforced_per_request() {
    let mut fleet = Fleet::start(1, Reply::AfterBody).await;
    fleet.pools[0].1.hold.send_replace(true);

    let started = Instant::now();
    let sent = fleet
        .send(
            CHAT,
            PLAIN,
            &[("x-request-timeout-ms", "300")],
            first_turn(1),
        )
        .await;
    let waited = started.elapsed();
    assert_eq!(sent.status, StatusCode::GATEWAY_TIMEOUT);
    assert_eq!(sent.headers["x-stargate-error-code"], "upstream_timeout");
    assert!(
        waited >= Duration::from_millis(250) && waited < Duration::from_secs(3),
        "answered after {waited:?}"
    );

    set_model_settings(&mut fleet, r#", "default_request_timeout_ms": 300"#, "");
    let started = Instant::now();
    let sent = fleet.send(CHAT, PLAIN, &[], first_turn(2)).await;
    assert_eq!(sent.status, StatusCode::GATEWAY_TIMEOUT);
    assert!(started.elapsed() < Duration::from_secs(3));
    fleet.pools[0].1.hold.send_replace(false);

    let before = fleet.total_received();
    let sent = fleet
        .send(CHAT, PLAIN, &[("x-request-timeout-ms", "0")], first_turn(3))
        .await;
    assert_eq!(sent.status, StatusCode::GATEWAY_TIMEOUT);
    assert_eq!(
        fleet.total_received(),
        before,
        "no attempt after the deadline"
    );

    let sent = fleet
        .send(
            CHAT,
            PLAIN,
            &[("x-request-timeout-ms", "soon")],
            first_turn(4),
        )
        .await;
    assert_eq!(sent.status, StatusCode::BAD_REQUEST);
    assert_eq!(fleet.total_received(), before);
    fleet.shutdown().await;
}

// D-SG-03 (SRD ING-09, OVL-04): one wait budget. With the model's `default_max_wait_ms: 0` (the
// SDD's proposed default) a request that no pool can take is refused at once instead of waiting
// for the load policy (without the setting, wait-and-widen waits up to 60 s). The legacy
// `x-stargate-max-wait-ms` is folded in: alone it is the budget, and with `x-max-wait-ms` the
// smaller wins. No refused request reaches a pool.
#[tokio::test]
async fn one_wait_budget_with_a_model_default_and_the_legacy_header_folded_in() {
    let mut fleet = Fleet::start(2, Reply::AfterBody).await;
    set_model_settings(&mut fleet, "", r#", "default_max_wait_ms": 0"#);
    for index in 0..2 {
        fleet.report(index, new_full_stats()).await;
    }
    for (headers, min_ms, max_ms) in [
        (&[][..], 0, 250),
        (&[("x-stargate-max-wait-ms", "300")][..], 250, 3_000),
        (
            &[("x-max-wait-ms", "5000"), ("x-stargate-max-wait-ms", "300")][..],
            250,
            3_000,
        ),
        (&[("x-max-wait-ms", "300")][..], 250, 3_000),
    ] {
        let started = Instant::now();
        let refused = fleet.send(CHAT, WAITING, headers, first_turn(1)).await;
        let waited = started.elapsed();
        assert_eq!(
            refused.status,
            StatusCode::SERVICE_UNAVAILABLE,
            "{headers:?}"
        );
        assert_eq!(refused.headers["x-stargate-error-code"], "overloaded_error");
        assert!(
            waited >= Duration::from_millis(min_ms) && waited < Duration::from_millis(max_ms),
            "{headers:?}: refused after {waited:?}"
        );
    }
    assert_eq!(fleet.total_received(), 0);
    fleet.shutdown().await;
}

// D-API-03 (SRD ING-06): on `/v1/messages`, the errors Stargate generates carry the Anthropic
// error body (with code, origin and the request ID); the same errors on an OpenAI endpoint keep
// their OpenAI-form body.
#[tokio::test]
async fn anthropic_endpoint_errors_use_the_anthropic_body() {
    const MESSAGES: OpenAiProxyEndpoint = OpenAiProxyEndpoint::MESSAGES;
    let fleet = Fleet::start(1, Reply::AfterBody).await;
    let body = r#"{"model":"m","max_tokens":8,"messages":[{"role":"user","content":"Hi"}]}"#;
    let read = |response: axum::response::Response| async move {
        let status = response.status();
        let headers = response.headers().clone();
        let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        (status, headers, bytes)
    };

    for (why, request, status, code, error_type) in [
        (
            "unknown model",
            with_id(
                fleet.request(MESSAGES, "no-such-model", &[], body.into()),
                "anthropic-1",
            ),
            StatusCode::NOT_FOUND,
            "no_eligible_candidates",
            "not_found_error",
        ),
        (
            "missing model",
            with_id(
                without(
                    fleet.request(MESSAGES, PLAIN, &[], body.into()),
                    &[HEADER_MODEL],
                ),
                "anthropic-1",
            ),
            StatusCode::BAD_REQUEST,
            "invalid_request",
            "invalid_request_error",
        ),
    ] {
        let response = proxy_openai_request(fleet.app.clone(), request, MESSAGES).await;
        let (sent_status, headers, bytes) = read(response).await;
        assert_eq!(sent_status, status, "{why}");
        assert_eq!(headers["x-stargate-error-code"], code, "{why}");
        assert_eq!(headers[HEADER_REQUEST_ID], "anthropic-1", "{why}");
        assert_eq!(headers["content-type"], "application/json", "{why}");
        let json: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(json["type"], "error", "{why}: {json}");
        assert_eq!(json["request_id"], "anthropic-1", "{why}");
        assert_eq!(json["error"]["type"], error_type, "{why}");
        assert_eq!(json["error"]["code"], code, "{why}");
        assert_eq!(json["error"]["origin"], "l2", "{why}");
        assert!(json["error"]["message"].is_string(), "{why}");
    }

    // The same refusal on chat completions keeps the OpenAI-side body.
    let request = fleet.request(CHAT, "no-such-model", &[], first_turn(1).into());
    let response = proxy_openai_request(fleet.app.clone(), request, CHAT).await;
    let (status, _, bytes) = read(response).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let json: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    assert!(json.get("type").is_none(), "{json}");
    assert_eq!(json["code"], "no_eligible_candidates");

    // A successful Messages response is untouched.
    let request = fleet.request(MESSAGES, PLAIN, &[], body.into());
    let response = proxy_openai_request(fleet.app.clone(), request, MESSAGES).await;
    let (status, _, bytes) = read(response).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(&bytes[..], b"{}");
    fleet.shutdown().await;
}

/// A pool-link L2 error body (`OpenAiError`), as a pool proxy sends it.
fn pool_link_body(code: &str, message: &str, model: &str) -> Vec<u8> {
    dynamo_pool_link::refusal::OpenAiError {
        message,
        error_type: "overloaded_error",
        param: "",
        code,
        origin: dynamo_pool_link::refusal::ErrorOrigin::L2,
        request_id: Some("pool-side"),
        model: Some(model),
    }
    .to_body()
}

// D-API-03 (SRD ING-06): a pool's refusal relayed through a real tunnel stream (a body of
// unknown length, in several frames) on `/v1/messages`: a pool-link L2 body is converted to the
// Anthropic form, an engine body and a body past the cap are relayed byte for byte, and a
// retryable refusal with no pool left gets Stargate's own error in the Anthropic form.
#[tokio::test]
async fn relayed_pool_refusals_on_messages_through_the_tunnel() {
    const MESSAGES: OpenAiProxyEndpoint = OpenAiProxyEndpoint::MESSAGES;
    let fleet = Fleet::start(1, Reply::AfterBody).await;
    let body = r#"{"model":"m","max_tokens":8,"messages":[{"role":"user","content":"Hi"}]}"#;
    let set_answer = |answer: Option<Answer>| *fleet.pools[0].1.answer.lock() = answer;
    let refusal = |retryable: &str, code: &str, chunks: Vec<Bytes>| Answer {
        status: 503,
        headers: vec![
            ("content-type", "application/json".to_owned()),
            ("x-stargate-retryable", retryable.to_owned()),
            ("x-stargate-retry-reason", code.to_owned()),
            ("x-stargate-error-code", code.to_owned()),
        ],
        chunks,
    };
    let split = |bytes: Vec<u8>| {
        let middle = bytes.len() / 2;
        vec![
            Bytes::copy_from_slice(&bytes[..middle]),
            Bytes::copy_from_slice(&bytes[middle..]),
        ]
    };
    let fleet_ref = &fleet;
    let send = |endpoint: OpenAiProxyEndpoint| {
        let request = with_id(
            fleet_ref.request(endpoint, PLAIN, &[], body.into()),
            "relay-1",
        );
        let app = fleet_ref.app.clone();
        async move {
            let response = proxy_openai_request(app, request, endpoint).await;
            let status = response.status();
            let headers = response.headers().clone();
            let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
                .await
                .unwrap();
            (status, headers, bytes)
        }
    };

    // The review's case: a non-retryable 503 upstream_overloaded with the pool-link body.
    let l2_body = pool_link_body("upstream_overloaded", "pool busy", PLAIN);
    set_answer(Some(refusal(
        "false",
        "upstream_overloaded",
        split(l2_body.clone()),
    )));
    let (status, headers, bytes) = send(MESSAGES).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(headers["x-stargate-error-code"], "upstream_overloaded");
    assert!(
        headers.contains_key("x-inference-server-id"),
        "relayed from the pool"
    );
    let json: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(
        json,
        serde_json::json!({
            "type": "error",
            "error": {
                "type": "overloaded_error",
                "message": "pool busy",
                "code": "upstream_overloaded",
                "origin": "l2",
                "model": PLAIN
            },
            "request_id": "relay-1"
        })
    );
    // The same refusal on chat completions keeps the pool-link body.
    let (_, _, bytes) = send(CHAT).await;
    assert_eq!(&bytes[..], &l2_body[..]);

    // An engine's own body (no `origin`) is relayed unchanged.
    let engine = br#"{"type":"error","error":{"type":"overloaded_error","message":"engine busy"}}"#;
    set_answer(Some(refusal(
        "false",
        "upstream_unavailable",
        split(engine.to_vec()),
    )));
    let (status, _, bytes) = send(MESSAGES).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(&bytes[..], &engine[..]);

    // A body past the 64 KiB cap is relayed byte for byte, the bytes read first.
    let long = pool_link_body("upstream_overloaded", &"x".repeat(80 * 1024), PLAIN);
    let chunks = long.chunks(16 * 1024).map(Bytes::copy_from_slice).collect();
    set_answer(Some(refusal("false", "upstream_overloaded", chunks)));
    let (_, _, bytes) = send(MESSAGES).await;
    assert_eq!(&bytes[..], &long[..]);

    // Retryable, with no other pool left: Stargate's own refusal, in the Anthropic form.
    set_answer(Some(refusal(
        "true",
        "upstream_overloaded",
        split(pool_link_body("upstream_overloaded", "pool busy", PLAIN)),
    )));
    let (status, headers, bytes) = send(MESSAGES).await;
    assert!(status.is_server_error(), "{status}");
    assert!(headers.contains_key("x-stargate-error-code"));
    let json: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(json["type"], "error", "{json}");
    assert_eq!(json["error"]["origin"], "l2");
    assert_eq!(json["request_id"], "relay-1");
    set_answer(None);
    fleet.shutdown().await;
}
