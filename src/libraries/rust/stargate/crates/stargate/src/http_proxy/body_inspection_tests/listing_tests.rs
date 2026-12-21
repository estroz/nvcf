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

//! Tests of the routable model listing, SDD 3.1 D-API-07 (SRD ING-14, ING-15): `GET /v1/models`
//! and `GET /v1/models/{id}` in the OpenAI and Anthropic formats, scope filtering and Anthropic
//! paging. They reuse the parent module's `Fleet` (every pool serves every test model) and send
//! requests through the proxy router. A child of `body_inspection_tests` only to use that
//! harness's private items.

use axum::http::StatusCode;
use tower::ServiceExt;

use super::*;

/// Every test model, in the listing's ascending order.
fn sorted_models() -> Vec<String> {
    let mut models = MODELS.map(str::to_owned).to_vec();
    models.sort();
    models
}

/// A `GET` from the authenticated gateway (so `x-routing-scope` is trusted) with `headers`.
fn get(path: &str, headers: &[(&str, &str)]) -> Request {
    let mut builder = Request::builder().method(Method::GET).uri(path);
    for (name, value) in headers {
        builder = builder.header(*name, *value);
    }
    let mut request = builder.body(Body::empty()).unwrap();
    request
        .extensions_mut()
        .insert(crate::auth::upstream::UpstreamCaller {
            cluster_id: "us-ec".to_owned(),
            namespace: "llm-gateway".to_owned(),
            service_account: "gateway".to_owned(),
        });
    request
}

async fn call(fleet: &Fleet, request: Request) -> (StatusCode, HeaderMap, serde_json::Value) {
    let response = make_router(fleet.app.clone())
        .oneshot(request)
        .await
        .unwrap();
    let status = response.status();
    let headers = response.headers().clone();
    let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap();
    let json = serde_json::from_slice(&bytes).unwrap_or(serde_json::Value::Null);
    (status, headers, json)
}

fn ids(list: &serde_json::Value) -> Vec<String> {
    list["data"]
        .as_array()
        .unwrap()
        .iter()
        .map(|model| model["id"].as_str().unwrap().to_owned())
        .collect()
}

const ANTHROPIC: (&str, &str) = ("anthropic-version", "2023-06-01");

// D-API-07 (SRD ING-14, ING-15): the OpenAI format for the list and one model, the legacy
// `model_ids` field and filter, and 404 model_not_routable for a model that is not routable.
#[tokio::test]
async fn openai_listing_and_one_model() {
    let fleet = Fleet::start(1, Reply::AfterBody).await;
    let all = sorted_models();

    let (status, headers, list) = call(&fleet, get("/v1/models", &[("x-request-id", "l-1")])).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(headers[HEADER_REQUEST_ID], "l-1");
    assert_eq!(list["object"], "list");
    assert_eq!(ids(&list), all);
    assert_eq!(
        list["model_ids"],
        serde_json::json!(all),
        "legacy field kept"
    );
    assert_eq!(
        list["data"][0],
        serde_json::json!({"id": all[0], "object": "model", "created": 0, "owned_by": "nvidia"})
    );

    // The legacy filter, trimmed; a blank value is 400.
    let (status, _, list) = call(
        &fleet,
        get(
            &format!("/v1/models?model_ids=%20{PLAIN}%20&model_ids=no-such"),
            &[],
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(ids(&list), [PLAIN]);
    assert_eq!(list["model_ids"], serde_json::json!([PLAIN]));
    let (status, headers, error) = call(&fleet, get("/v1/models?model_ids=%20", &[])).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(headers["x-stargate-error-code"], "invalid_request");
    assert_eq!(error["error"]["origin"], "l2");

    let (status, _, model) = call(&fleet, get(&format!("/v1/models/{PLAIN}"), &[])).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        model,
        serde_json::json!({"id": PLAIN, "object": "model", "created": 0, "owned_by": "nvidia"})
    );

    for path in ["/v1/models/no-such-model", "/v1/models/team%2Fmodel"] {
        let (status, headers, error) = call(&fleet, get(path, &[("x-request-id", "l-2")])).await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{path}");
        assert_eq!(headers["x-stargate-error-code"], "model_not_routable");
        assert_eq!(headers[HEADER_REQUEST_ID], "l-2");
        assert_eq!(error["error"]["code"], "model_not_routable");
        assert_eq!(error["error"]["type"], "not_found_error");
        assert_eq!(error["error"]["request_id"], "l-2");
    }
    let (_, _, error) = call(&fleet, get("/v1/models/team%2Fmodel", &[])).await;
    assert_eq!(error["error"]["model"], "team/model", "the path is decoded");

    // A routing key no pool serves lists nothing.
    let (_, _, list) = call(&fleet, get("/v1/models", &[("x-routing-key", "other")])).await;
    assert_eq!(ids(&list), Vec::<String>::new());
    fleet.shutdown().await;
}

// D-API-07 (SRD ING-15): the Anthropic format with `anthropic-version`, `limit`, `after_id` and
// `before_id` paging, and Anthropic error bodies.
#[tokio::test]
async fn anthropic_listing_and_paging() {
    let fleet = Fleet::start(1, Reply::AfterBody).await;
    let all = sorted_models();
    assert_eq!(all.len(), 6);

    let (status, _, list) = call(&fleet, get("/v1/models", &[ANTHROPIC])).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(ids(&list), all);
    assert_eq!(list["has_more"], false);
    assert_eq!(list["first_id"], all[0]);
    assert_eq!(list["last_id"], all[5]);
    assert!(list.get("object").is_none(), "{list}");
    assert_eq!(
        list["data"][0],
        serde_json::json!({
            "type": "model",
            "id": all[0],
            "display_name": all[0],
            "created_at": "1970-01-01T00:00:00Z"
        })
    );

    let page = |query: String| {
        let fleet = &fleet;
        async move {
            let (status, _, list) =
                call(fleet, get(&format!("/v1/models?{query}"), &[ANTHROPIC])).await;
            assert_eq!(status, StatusCode::OK, "{query}");
            (ids(&list), list["has_more"].as_bool().unwrap(), list)
        }
    };
    let (first, more, _) = page("limit=2".to_owned()).await;
    assert_eq!((first.as_slice(), more), (&all[0..2], true));
    let (next, more, _) = page(format!("limit=2&after_id={}", all[1])).await;
    assert_eq!((next.as_slice(), more), (&all[2..4], true));
    let (last, more, _) = page(format!("limit=2&after_id={}", all[3])).await;
    assert_eq!((last.as_slice(), more), (&all[4..6], false));
    let (before, more, _) = page(format!("limit=2&before_id={}", all[4])).await;
    assert_eq!((before.as_slice(), more), (&all[2..4], true));
    let (before, more, _) = page(format!("limit=5&before_id={}", all[2])).await;
    assert_eq!((before.as_slice(), more), (&all[0..2], false));
    let (empty, more, list) = page(format!("before_id={}", all[0])).await;
    assert!(empty.is_empty() && !more);
    assert_eq!(list["first_id"], serde_json::Value::Null);
    assert_eq!(list["last_id"], serde_json::Value::Null);

    for query in ["limit=0", "limit=1001", "limit=x", "before_id=a&after_id=b"] {
        let (status, headers, error) = call(
            &fleet,
            get(
                &format!("/v1/models?{query}"),
                &[ANTHROPIC, ("x-request-id", "l-3")],
            ),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{query}");
        assert_eq!(headers["x-stargate-error-code"], "invalid_request");
        assert_eq!(error["type"], "error", "{error}");
        assert_eq!(error["error"]["type"], "invalid_request_error");
        assert_eq!(error["error"]["code"], "invalid_request");
        assert_eq!(error["request_id"], "l-3");
    }

    let (status, _, model) = call(&fleet, get(&format!("/v1/models/{PLAIN}"), &[ANTHROPIC])).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(model["type"], "model");
    assert_eq!(model["id"], PLAIN);
    let (status, _, error) = call(&fleet, get("/v1/models/no-such-model", &[ANTHROPIC])).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(error["type"], "error");
    assert_eq!(error["error"]["type"], "not_found_error");
    assert_eq!(error["error"]["code"], "model_not_routable");
    assert_eq!(error["error"]["origin"], "l2");
    assert_eq!(error["error"]["model"], "no-such-model");
    fleet.shutdown().await;
}

// D-API-07, D-SG-10 (SRD ING-14, SEL-02): with scope enforcement on, only models with a pool in
// the caller's trusted scope are listed; a scope header from an unauthenticated caller is
// ignored (EC). A pool past its drain deadline does not make a model routable (D-SG-23).
#[tokio::test]
async fn listing_is_filtered_to_the_routing_scope_and_eligible_pools() {
    let mut fleet = Fleet::start(0, Reply::AfterBody).await;
    fleet.app.routing_scopes = Some(super::super::scope::test_routing_scopes(
        super::super::scope::TEST_REGISTRY,
        fleet.app.input_metrics.clone(),
    ));
    // `eu-open` serves `global` only; the legacy pool serves no scope.
    fleet
        .add_pool("eu-open/team-b/pool", Reply::AfterBody)
        .await;
    fleet.add_pool("legacy-pool", Reply::AfterBody).await;

    let (_, _, list) = call(&fleet, get("/v1/models", &[])).await;
    assert_eq!(ids(&list), Vec::<String>::new(), "no scope means EC");
    let (_, _, list) = call(&fleet, get("/v1/models", &[("x-routing-scope", "global")])).await;
    assert_eq!(ids(&list), sorted_models());
    let (status, _, _) = call(
        &fleet,
        get(&format!("/v1/models/{PLAIN}"), &[("x-routing-scope", "ec")]),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let (status, _, _) = call(
        &fleet,
        get(
            &format!("/v1/models/{PLAIN}"),
            &[("x-routing-scope", "global")],
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    // Unauthenticated: the header is not trusted, so the scope is EC.
    let mut untrusted = get("/v1/models", &[("x-routing-scope", "global")]);
    untrusted
        .extensions_mut()
        .remove::<crate::auth::upstream::UpstreamCaller>();
    let (_, _, list) = call(&fleet, untrusted).await;
    assert_eq!(ids(&list), Vec::<String>::new());

    // The only in-scope pool past its drain deadline: nothing is routable in `global`.
    fleet.set_drain(
        "eu-open/team-b/pool",
        Some(std::time::Instant::now() - Duration::from_secs(1)),
    );
    let (_, _, list) = call(&fleet, get("/v1/models", &[("x-routing-scope", "global")])).await;
    assert_eq!(ids(&list), Vec::<String>::new());
    fleet.shutdown().await;
}

// D-API-07 (SRD ING-15): Anthropic page selection over ascending IDs.
#[test]
fn anthropic_pages_follow_the_cursors() {
    use super::super::models::AnthropicPage;

    let ids: Vec<String> = ["a", "c", "e", "g"].map(str::to_owned).to_vec();
    let page = |before, after, limit| {
        AnthropicPage::select(&ids, before, after, limit)
            .map(|page| format!("{page:?}"))
            .unwrap_or_else(|error| error)
    };
    let expect = |start: usize, end: usize, has_more: bool| {
        format!("AnthropicPage {{ start: {start}, end: {end}, has_more: {has_more} }}")
    };
    assert_eq!(page(None, None, None), expect(0, 4, false));
    assert_eq!(
        page(None, Some("b"), Some("2")),
        expect(1, 3, true),
        "unlisted cursor"
    );
    assert_eq!(page(None, Some("g"), None), expect(4, 4, false));
    assert_eq!(page(Some("f"), None, Some("2")), expect(1, 3, true));
    assert_eq!(page(Some("a"), None, None), expect(0, 0, false));
    assert!(page(Some("a"), Some("b"), None).contains("together"));
    assert!(page(None, None, Some("0")).contains("limit"));
}
