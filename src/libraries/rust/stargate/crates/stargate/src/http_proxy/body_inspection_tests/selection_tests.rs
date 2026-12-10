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

//! Proxy-level tests that verify what today's Stargate already does for pool selection and
//! overload: SDD 3.4 D-SG-09, D-SG-14, D-SG-16, D-SG-17, D-SG-18 (SRD SEL-01, SEL-09, OVL-01,
//! OVL-02, OVL-10, PER-10).
//!
//! They reuse the `Fleet` of the parent module: pools registered with one proxy app, each a raw
//! QUIC endpoint that records the requests it receives. This module is a child of
//! `body_inspection_tests` only to use that harness's private items; the tests are about
//! selection and overload, not request inspection.
//!
//! Each test states the part of the item it covers. The parts the code does not meet (a fleet
//! retry budget, `529 capacity_exhausted`, `Retry-After`, priority shedding, per-replica caps)
//! have no test here; see `VERIFY-REPORT.md`.

use std::time::{Duration, Instant};

use axum::http::StatusCode;

use super::*;

/// A pool's refusal of every request: retryable `503`, before any response byte.
fn refuse_everywhere(fleet: &Fleet) {
    for (_, mock, _) in &fleet.pools {
        mock.refuse.store(true, Ordering::SeqCst);
    }
}

fn set_hold(fleet: &Fleet, pool: &str, held: bool) {
    fleet
        .pools
        .iter()
        .find(|(cluster_id, _, _)| cluster_id == pool)
        .expect("known pool")
        .1
        .hold
        .send_replace(held);
}

fn received_by(fleet: &Fleet, pool: &str) -> usize {
    fleet
        .pools
        .iter()
        .find(|(cluster_id, _, _)| cluster_id == pool)
        .expect("known pool")
        .1
        .received()
        .len()
}

// D-SG-14 (SRD SEL-09): a request is attempted at most 3 times when pools keep refusing it,
// though more pools remain; and with a deadline (`x-stargate-max-wait-ms`) that has passed, a
// refusal is final: no further attempt.
#[tokio::test]
async fn refused_attempts_stop_at_three_and_at_the_deadline() {
    let mut fleet = Fleet::start(5, Reply::AfterBody).await;
    refuse_everywhere(&fleet);
    // The fleet's pools are dialed on first use, and each dial spends one of the separate
    // `max_connect_retries`; raise it so that only the request retry bound is measured.
    fleet.app.retry.max_connect_retries = 10;

    let refused = fleet.send(CHAT, PLAIN, &[], first_turn(1)).await;
    assert_eq!(refused.status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(
        fleet.total_received(),
        3,
        "the third refusal is final with 5 pools"
    );
    assert!(
        fleet
            .pools
            .iter()
            .all(|(_, mock, _)| mock.received().len() <= 1),
        "each attempt goes to a pool not yet tried"
    );

    let before = fleet.total_received();
    let refused = fleet
        .send(
            CHAT,
            PLAIN,
            &[("x-stargate-max-wait-ms", "0")],
            first_turn(2),
        )
        .await;
    assert_eq!(refused.status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(
        fleet.total_received() - before,
        1,
        "the deadline had passed, so the first refusal ends the request"
    );

    // With time left on the deadline the retries run as without one.
    let before = fleet.total_received();
    fleet
        .send(
            CHAT,
            PLAIN,
            &[("x-stargate-max-wait-ms", "60000")],
            first_turn(3),
        )
        .await;
    assert_eq!(fleet.total_received() - before, 3);
    fleet.shutdown().await;
}

// D-SG-16 (SRD OVL-01, OVL-02): with a zero wait budget and no pool with capacity, the request
// is refused at once, before any byte, with no attempt at any pool; the same request is served
// when a pool has capacity. The refusal is today's 503 `overloaded_error`, not 529
// `capacity_exhausted` (see `overloaded_response`), and carries no `Retry-After`.
// OVL-02's 50 ms p99 is logged here for this algorithm only (`wait-and-widen`); the assertion is
// loose (250 ms) so a busy host cannot flake it.
#[tokio::test]
async fn zero_wait_budget_refuses_when_no_pool_has_capacity() {
    let fleet = Fleet::start(3, Reply::AfterBody).await;
    let zero_budget = [("x-max-wait-ms", "0")];

    let served = fleet.send(CHAT, WAITING, &zero_budget, first_turn(0)).await;
    assert_eq!(served.status, StatusCode::OK, "a pool has capacity");
    let served_by = fleet.total_received();
    assert_eq!(served_by, 1);

    for index in 0..3 {
        fleet.report(index, new_full_stats()).await;
    }
    let mut latencies = Vec::new();
    for round in 0..200 {
        let started = Instant::now();
        let refused = fleet
            .send(CHAT, WAITING, &zero_budget, first_turn(round))
            .await;
        latencies.push(started.elapsed());
        assert_eq!(
            refused.status,
            StatusCode::SERVICE_UNAVAILABLE,
            "round {round}"
        );
        assert_eq!(
            refused.headers.get("x-stargate-error-code").unwrap(),
            "overloaded_error"
        );
        assert!(
            refused.headers.get("retry-after").is_none(),
            "no Retry-After today (OVL-07 is not met)"
        );
    }
    assert_eq!(
        fleet.total_received(),
        served_by,
        "no refused request reached a pool"
    );
    latencies.sort();
    let p99 = latencies[latencies.len() * 99 / 100];
    eprintln!("zero-budget refusal p99: {p99:?} (OVL-02 proposes 50 ms)");
    assert!(p99 < Duration::from_millis(250), "refusal p99 {p99:?}");
    fleet.shutdown().await;
}

// D-SG-16 (SRD OVL-01): with no pool able to take the request, the load policy waits within the
// request's wait budget and refuses when the budget ends: a pool that frees capacity during the
// wait takes the request, and without one the request is refused (503 `overloaded_error` today)
// after about the budget, before any byte and with no attempt at any pool.
#[tokio::test]
async fn a_full_fleet_is_waited_on_within_the_budget_then_refused() {
    let fleet = Fleet::start(2, Reply::AfterBody).await;
    for index in 0..2 {
        fleet.report(index, new_full_stats()).await;
    }
    let budget = [("x-max-wait-ms", "300")];

    let started = Instant::now();
    let refused = fleet.send(CHAT, WAITING, &budget, first_turn(1)).await;
    let waited = started.elapsed();
    assert_eq!(refused.status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(
        refused.headers.get("x-stargate-error-code").unwrap(),
        "overloaded_error"
    );
    assert!(
        waited >= Duration::from_millis(250),
        "refused after {waited:?}"
    );
    assert!(waited < Duration::from_secs(5), "refused after {waited:?}");
    assert_eq!(fleet.total_received(), 0, "no attempt was made");

    let freed = async {
        tokio::time::sleep(Duration::from_millis(100)).await;
        fleet.set_stats("pool-1", idle_stats()).await;
    };
    let (served, ()) = tokio::join!(fleet.send(CHAT, WAITING, &budget, first_turn(2)), freed);
    assert_eq!(
        served.status,
        StatusCode::OK,
        "capacity freed within the budget"
    );
    assert_eq!(served.pool(), "pool-1");
    fleet.shutdown().await;
}

// D-SG-18 (SRD OVL-10): a request is decided by its own routing attempts, within its own wait
// budget: a more urgent request (a LOWER `x-priority` number; 0 is the most urgent) that finds the
// pool full is neither held beyond its budget nor served by displacing work, and the less urgent
// request the pool had already accepted is not cancelled: it completes. Stargate has no priority
// queue, so "not held" is only observable as "decided within the arrival's own wait budget".
#[tokio::test]
async fn a_more_urgent_arrival_is_decided_within_its_budget_and_preempts_nothing() {
    const BUDGET: Duration = Duration::from_millis(400);
    let fleet = Fleet::start(1, Reply::AfterBody).await;
    set_hold(&fleet, "pool-0", true);

    let accepted = fleet.send(CHAT, WAITING, &[("x-priority", "9")], first_turn(1));
    let arrival = async {
        // Wait until the pool has the first request in flight, then fill it.
        let started = Instant::now();
        while received_by(&fleet, "pool-0") == 0 {
            assert!(
                started.elapsed() < Duration::from_secs(5),
                "request not accepted"
            );
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        fleet.set_stats("pool-0", new_full_stats()).await;

        let started = Instant::now();
        let refused = fleet
            .send(
                CHAT,
                WAITING,
                &[("x-priority", "0"), ("x-max-wait-ms", "400")],
                first_turn(2),
            )
            .await;
        let waited = started.elapsed();
        assert_eq!(refused.status, StatusCode::SERVICE_UNAVAILABLE);
        assert!(
            waited < BUDGET + Duration::from_secs(1),
            "held past its own budget: {waited:?}"
        );
        assert_eq!(
            received_by(&fleet, "pool-0"),
            1,
            "the arrival was not sent, and displaced nothing"
        );
        set_hold(&fleet, "pool-0", false);
    };
    let (accepted, ()) = tokio::join!(accepted, arrival);
    assert_eq!(
        accepted.status,
        StatusCode::OK,
        "accepted work continues after a more urgent arrival"
    );
    fleet.shutdown().await;
}

// D-SG-17 (SRD PER-10): a body of 50 MiB, the largest the gateways allow, is accepted and
// reaches the pool intact; a body that declares more than the 64 MiB buffer cap is refused with
// 413 before any pool is asked.
#[tokio::test]
async fn bodies_up_to_the_gateway_limit_are_accepted_and_larger_ones_refused() {
    const GATEWAY_LIMIT: usize = 50 * 1024 * 1024;
    let fleet = Fleet::start(1, Reply::AfterBody).await;
    assert!(fleet.app.retry.max_replay_body_bytes >= GATEWAY_LIMIT);

    let body = vec![b'x'; GATEWAY_LIMIT];
    let length = GATEWAY_LIMIT.to_string();
    let sent = fleet
        .send(CHAT, PLAIN, &[("content-length", length.as_str())], body)
        .await;
    assert_eq!(sent.status, StatusCode::OK);
    assert_eq!(
        fleet.last_received("pool-0").body.len(),
        GATEWAY_LIMIT,
        "the pool received the whole body"
    );

    let before = fleet.total_received();
    let declared = (fleet.app.retry.max_replay_body_bytes + 1).to_string();
    let refused = fleet
        .send(
            CHAT,
            PLAIN,
            &[("content-length", declared.as_str())],
            first_turn(1),
        )
        .await;
    assert_eq!(refused.status, StatusCode::PAYLOAD_TOO_LARGE);
    assert_eq!(fleet.total_received(), before, "refused before any attempt");
    fleet.shutdown().await;
}

const US_EC: &str = "us-ec/team-a/pool";
const EU_OPEN: &str = "eu-open/team-b/pool";
const LEGACY: &str = "legacy-pool";

/// Three pools with scope enforcement on (`scope::TEST_REGISTRY`): `US_EC` serves `ec` and
/// `global`, `EU_OPEN` serves `global` only, `LEGACY` (no pool ID) serves no scope.
async fn scoped_fleet() -> Fleet {
    let mut fleet = Fleet::start(0, Reply::AfterBody).await;
    fleet.app.routing_scopes = Some(super::super::scope::test_routing_scopes(
        super::super::scope::TEST_REGISTRY,
        fleet.app.input_metrics.clone(),
    ));
    for pool in [US_EC, EU_OPEN, LEGACY] {
        fleet.add_pool(pool, Reply::AfterBody).await;
    }
    fleet
}

/// A request from the authenticated gateway, with `x-routing-scope: scope` when given.
fn scoped_request(
    fleet: &Fleet,
    model: &str,
    scope: Option<&'static str>,
    headers: &[(&str, &str)],
    body: String,
) -> Request {
    let mut request = fleet.request(CHAT, model, headers, body.into());
    if let Some(scope) = scope {
        request
            .headers_mut()
            .insert("x-routing-scope", HeaderValue::from_static(scope));
    }
    request
        .extensions_mut()
        .insert(crate::auth::upstream::UpstreamCaller {
            cluster_id: "us-ec".to_owned(),
            namespace: "llm-gateway".to_owned(),
            service_account: "gateway".to_owned(),
        });
    request
}

async fn send_scoped(fleet: &Fleet, request: Request) -> Sent {
    let response = proxy_openai_request(fleet.app.clone(), request, CHAT).await;
    let status = response.status();
    let headers = response.headers().clone();
    let _ = axum::body::to_bytes(response.into_body(), usize::MAX).await;
    Sent { status, headers }
}

fn scope_counter(fleet: &Fleet, name: &str) -> u64 {
    fleet
        .app
        .metrics
        .registry()
        .gather()
        .iter()
        .find(|family| family.name() == name)
        .map_or(0, |family| {
            family.get_metric()[0].get_counter().value() as u64
        })
}

// D-SG-10 (SRD SEL-02, UC-5): with enforcement on, a request without a scope is EC and reaches
// only pools whose cluster the registry marks `ec`; `x-routing-scope: global` reaches every pool
// in that scope; a legacy pool, in no scope, is never reached; a scope header from an
// unauthenticated caller is ignored, and a repeated one is not resolved (both EC). Defaults are
// counted by reason.
#[tokio::test]
async fn requests_reach_only_pools_in_their_routing_scope() {
    let fleet = scoped_fleet().await;
    for conversation in 0..20 {
        let sent = send_scoped(
            &fleet,
            scoped_request(&fleet, PLAIN, None, &[], first_turn(conversation)),
        )
        .await;
        assert_eq!(sent.status, StatusCode::OK);
        assert_eq!(sent.pool(), US_EC, "no scope means EC");
    }

    let mut served = HashSet::new();
    for conversation in 0..40 {
        let sent = send_scoped(
            &fleet,
            scoped_request(&fleet, PLAIN, Some("global"), &[], first_turn(conversation)),
        )
        .await;
        assert_eq!(sent.status, StatusCode::OK);
        served.insert(sent.pool());
    }
    assert_eq!(
        served,
        HashSet::from([US_EC.to_owned(), EU_OPEN.to_owned()]),
        "every pool in scope serves, the legacy pool never"
    );
    assert_eq!(received_by(&fleet, LEGACY), 0);

    for _ in 0..10 {
        let request = scoped_request(&fleet, PLAIN, Some("global"), &[], first_turn(1));
        let (mut parts, body) = request.into_parts();
        parts.extensions = Default::default();
        let sent = send_scoped(&fleet, Request::from_parts(parts, body)).await;
        assert_eq!(
            sent.pool(),
            US_EC,
            "an unauthenticated scope header is ignored"
        );
    }
    // A repeated header is never resolved to one of its values: EC.
    for _ in 0..10 {
        let mut request = scoped_request(&fleet, PLAIN, Some("global"), &[], first_turn(1));
        request
            .headers_mut()
            .append("x-routing-scope", HeaderValue::from_static("global"));
        let sent = send_scoped(&fleet, request).await;
        assert_eq!(sent.pool(), US_EC, "a repeated scope header means EC");
    }
    let defaulted = |reason: &str| {
        fleet
            .app
            .metrics
            .registry()
            .gather()
            .iter()
            .filter(|family| family.name() == "stargate_routing_scope_defaulted_total")
            .flat_map(|family| family.get_metric())
            .find(|metric| metric.get_label()[0].value() == reason)
            .map_or(0, |metric| metric.get_counter().value() as u64)
    };
    assert_eq!(defaulted("absent"), 20);
    assert_eq!(defaulted("untrusted"), 10);
    assert_eq!(defaulted("repeated"), 10);
    fleet.shutdown().await;
}

// D-SG-10 (SRD SEL-02, UC-5): a model with no pool in the request's scope is refused as not
// routable (404, as for an unknown model), counted, and nothing is sent to any pool.
#[tokio::test]
async fn a_request_with_no_pool_in_scope_is_refused_not_widened() {
    let fleet = scoped_fleet().await;
    let sent = send_scoped(
        &fleet,
        scoped_request(&fleet, PLAIN, Some("restricted"), &[], first_turn(1)),
    )
    .await;
    assert_eq!(sent.status, StatusCode::NOT_FOUND);
    assert_eq!(
        sent.headers["x-stargate-error-code"],
        "no_eligible_candidates"
    );
    assert_eq!(
        scope_counter(&fleet, "stargate_routing_scope_refusals_total"),
        1
    );
    assert_eq!(fleet.total_received(), 0);
    fleet.shutdown().await;
}

// D-SG-10 (SRD SEL-02, UC-5): retries never widen the scope. When the only EC pool refuses, the
// request is not retried on the other pools (out of scope) and ends with a refusal; the same
// request in scope `global` moves on to the next pool in scope.
#[tokio::test]
async fn a_retry_never_leaves_the_routing_scope() {
    let fleet = scoped_fleet().await;
    fleet.set_refusing(US_EC, true);

    let sent = send_scoped(
        &fleet,
        scoped_request(&fleet, PLAIN, None, &[], first_turn(1)),
    )
    .await;
    assert_eq!(sent.status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(received_by(&fleet, US_EC), 1);
    assert_eq!(received_by(&fleet, EU_OPEN), 0, "no retry outside EC");
    assert_eq!(received_by(&fleet, LEGACY), 0);

    let sent = send_scoped(
        &fleet,
        scoped_request(&fleet, PLAIN, Some("global"), &[], first_turn(2)),
    )
    .await;
    assert_eq!(sent.status, StatusCode::OK);
    assert_eq!(sent.pool(), EU_OPEN);
    assert_eq!(received_by(&fleet, LEGACY), 0);
    fleet.shutdown().await;
}

// D-SG-10 (SRD SEL-02), D-API-02: the last-pool hint and first-turn placement never pick a pool
// outside the request's scope: an EC conversation whose hint names the non-EC pool, under the
// cache-affine policy, is placed on the EC pool.
#[tokio::test]
async fn the_last_pool_hint_cannot_leave_the_routing_scope() {
    let fleet = scoped_fleet().await;
    for conversation in 0..10 {
        let sent = send_scoped(
            &fleet,
            scoped_request(
                &fleet,
                KEYED,
                None,
                &[("x-stargate-last-cluster-id", EU_OPEN)],
                continuing_turn(conversation),
            ),
        )
        .await;
        assert_eq!(sent.status, StatusCode::OK);
        assert_eq!(sent.pool(), US_EC);
    }
    assert_eq!(received_by(&fleet, EU_OPEN), 0);
    fleet.shutdown().await;
}
