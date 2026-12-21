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

//! Routable model listing: SDD 3.1, D-API-07 (SRD ING-14, ING-15).
//!
//! Stargate serves `GET /v1/models` and `GET /v1/models/{id}` on the proxy listener, behind
//! upstream authentication like every other route there (the gateways authenticate the
//! caller). The models listed are the routable models of ING-14: a model is listed when at
//! least one of its pools ([`model_is_routable`]):
//!
//! - has an active, ready inference server (a cluster in the model's routing snapshot with
//!   `active_backend_count > 0`, the same source as `ListModels`);
//! - is in the caller's routing scope, read from the trusted `x-routing-scope` header (SDD
//!   D-SG-10, `scope::RequestScope`), when Stargate enforces scopes (`--enforce-routing-scope`);
//!   without enforcement nothing is filtered, as for inference requests;
//! - takes requests at all: a pool past its drain deadline does not (D-SG-23,
//!   `drain_admits` for a continuing turn).
//!
//! The routing key is the request's `x-routing-key` (SRD SEL-01: without one, only models
//! served without a routing key), as for inference requests.
//!
//! # Formats
//!
//! - OpenAI, the default: `{"object":"list","data":[{"id","object":"model","created",
//!   "owned_by":"nvidia"}]}` and, for one model, the model object.
//! - Anthropic, when the request carries `anthropic-version`: `{"data":[{"type":"model","id",
//!   "display_name","created_at"}],"has_more","first_id","last_id"}` and, for one model, the
//!   model object, with `before_id`, `after_id` and `limit` paging ([`AnthropicPage`]).
//!
//! Errors use the L2 catalog: `404 model_not_routable` for `GET /v1/models/{id}` of a model
//! that is not routable in scope, `400 invalid_request` for bad paging or filter parameters,
//! as an OpenAI error object or, with `anthropic-version`, an Anthropic one (D-API-03).
//!
//! Compatibility kept: `GET /v1/models` was the HTTP mirror of `ListModels`, answering
//! `{"model_ids":[...]}` and accepting a repeatable `model_ids` filter. The OpenAI form keeps
//! both: the response also carries `model_ids` (the same IDs as `data`), and `model_ids`
//! filters still apply (an empty value is still `400`). Callers that send no `x-routing-key`
//! and run without scope enforcement get the same IDs as before; models whose only pools are
//! past their drain deadline are no longer listed.
//!
//! Design note (D-API-07): the SDD gives `created` (Unix seconds) and `created_at` (RFC 3339)
//! but Stargate does not know when a model was published; a value that differs per replica or
//! per restart would make listings unstable. Both are the Unix epoch (`0`,
//! `1970-01-01T00:00:00Z`). `display_name` is the model ID. Anthropic lists models newest
//! first; Stargate has no release order, so both formats list IDs in ascending byte order and
//! the Anthropic cursors (`before_id`, `after_id`) compare IDs in that order, which also gives
//! a stable page for an ID that is no longer listed.

use std::collections::BTreeSet;

use axum::Json;
use axum::body::Body;
use axum::extract::{Path, Request, State};
use axum::http::request::Parts;
use axum::http::{HeaderMap, HeaderValue};
use axum::response::{IntoResponse, Response};
use dynamo_pool_link::refusal::{ErrorCode, l2_error_response};
use serde::Serialize;
use stargate_protocol::tunnel_contract::HEADER_ROUTING_KEY;
use url::form_urlencoded;

use super::ProxyAppState;
use super::anthropic_error::to_anthropic_error;
use super::inputs::{echo_request_id, ensure_request_id};
use super::scope::{RequestScope, RoutingScopes};
use crate::load_balancer::drain_admits;
use crate::routing_state::RoutingTargetKey;

/// The header that selects the Anthropic format.
pub(crate) const HEADER_ANTHROPIC_VERSION: &str = "anthropic-version";

/// `owned_by` of every OpenAI model object.
const OWNED_BY: &str = "nvidia";

/// `created` and `created_at` of every model: the Unix epoch (module docs, Design note).
const CREATED_UNIX: u64 = 0;
const CREATED_AT: &str = "1970-01-01T00:00:00Z";

/// Default and largest Anthropic page size, as the Anthropic Models API.
pub(crate) const DEFAULT_PAGE_LIMIT: usize = 20;
pub(crate) const MAX_PAGE_LIMIT: usize = 1000;

/// One request's view: who asks, in which format.
struct ListingRequest {
    /// The caller's request ID or a new UUIDv7 (D-SG-02), echoed on the response.
    request_id: HeaderValue,
    anthropic: bool,
    routing_key: Option<String>,
    scope: RequestScope,
    query: Option<String>,
}

impl ListingRequest {
    fn new(app: &ProxyAppState, parts: &mut Parts) -> Self {
        let request_id = ensure_request_id(&mut parts.headers, &app.input_metrics);
        let authenticated = parts
            .extensions
            .get::<crate::auth::upstream::UpstreamCaller>()
            .is_some();
        Self {
            request_id,
            anthropic: parts.headers.contains_key(HEADER_ANTHROPIC_VERSION),
            routing_key: header_text(&parts.headers, HEADER_ROUTING_KEY),
            scope: RequestScope::from_request(&parts.headers, authenticated),
            query: parts.uri.query().map(str::to_owned),
        }
    }

    /// An L2 catalog error in this request's format.
    async fn error(&self, code: ErrorCode, model: Option<&str>, message: &str) -> Response<Body> {
        let request_id = self.request_id.to_str().unwrap_or_default();
        let error = l2_error_response(code, Some(request_id), model, Some(message), None);
        let mut response = Response::new(Body::from(error.body));
        *response.status_mut() = error.status;
        *response.headers_mut() = error.headers;
        if self.anthropic {
            response = to_anthropic_error(response, request_id, model).await;
        }
        response
    }
}

fn header_text(headers: &HeaderMap, name: &str) -> Option<String> {
    headers
        .get(name)
        .and_then(|value| value.to_str().ok())
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(str::to_owned)
}

// D-API-07 (SRD ING-14), D-SG-10 (SRD SEL-02): a model is routable when one of its pools is
// ready, in scope and not past its drain deadline.
/// Whether `model_id` has at least one eligible, ready pool for `request` (module docs).
async fn model_is_routable(app: &ProxyAppState, request: &ListingRequest, model_id: &str) -> bool {
    let target = RoutingTargetKey::new(request.routing_key.clone(), model_id);
    let registry = app.routing_scopes.as_ref().map(|scopes| scopes.snapshot());
    app.state
        .cluster_candidates_for_target(&target)
        .await
        .iter()
        .any(|pool| {
            pool.active_backend_count > 0
                && drain_admits(pool, true)
                && registry.as_ref().is_none_or(|registry| {
                    RoutingScopes::pool_in_scope(registry, &pool.cluster_id, &request.scope.name)
                })
        })
}

/// The routable model IDs for `request`, among `filter` when it is not empty, in ascending
/// order.
async fn routable_models(
    app: &ProxyAppState,
    request: &ListingRequest,
    filter: &[String],
) -> Vec<String> {
    let mut routable = Vec::new();
    for model_id in app
        .state
        .list_active_models(request.routing_key.as_deref(), filter)
        .await
        .into_iter()
        .collect::<BTreeSet<_>>()
    {
        if model_is_routable(app, request, &model_id).await {
            routable.push(model_id);
        }
    }
    routable
}

/// An OpenAI model object.
#[derive(Debug, Serialize)]
struct OpenAiModel<'a> {
    id: &'a str,
    object: &'static str,
    created: u64,
    owned_by: &'static str,
}

impl<'a> OpenAiModel<'a> {
    fn new(id: &'a str) -> Self {
        Self {
            id,
            object: "model",
            created: CREATED_UNIX,
            owned_by: OWNED_BY,
        }
    }
}

/// The OpenAI list, with the legacy `model_ids` (module docs, Compatibility kept).
#[derive(Debug, Serialize)]
struct OpenAiModelList<'a> {
    object: &'static str,
    data: Vec<OpenAiModel<'a>>,
    model_ids: &'a [String],
}

/// An Anthropic model object.
#[derive(Debug, Serialize)]
struct AnthropicModel<'a> {
    #[serde(rename = "type")]
    kind: &'static str,
    id: &'a str,
    display_name: &'a str,
    created_at: &'static str,
}

impl<'a> AnthropicModel<'a> {
    fn new(id: &'a str) -> Self {
        Self {
            kind: "model",
            id,
            display_name: id,
            created_at: CREATED_AT,
        }
    }
}

/// An Anthropic list page.
#[derive(Debug, Serialize)]
struct AnthropicModelList<'a> {
    data: Vec<AnthropicModel<'a>>,
    has_more: bool,
    first_id: Option<&'a str>,
    last_id: Option<&'a str>,
}

/// The query parameters of `GET /v1/models`.
#[derive(Debug, Default, PartialEq, Eq)]
struct ListQuery {
    /// The legacy repeatable `model_ids` filter, trimmed.
    model_ids: Vec<String>,
    before_id: Option<String>,
    after_id: Option<String>,
    limit: Option<String>,
}

impl ListQuery {
    /// Parses the query; a blank `model_ids` value is an error (as `ListModels`).
    fn parse(query: Option<&str>) -> Result<Self, &'static str> {
        let mut parsed = Self::default();
        for (key, value) in query
            .into_iter()
            .flat_map(|query| form_urlencoded::parse(query.as_bytes()))
        {
            match key.as_ref() {
                "model_ids" => {
                    let value = value.trim();
                    if value.is_empty() {
                        return Err("model_ids must not contain empty values");
                    }
                    parsed.model_ids.push(value.to_owned());
                }
                "before_id" => parsed.before_id = Some(value.into_owned()),
                "after_id" => parsed.after_id = Some(value.into_owned()),
                "limit" => parsed.limit = Some(value.into_owned()),
                _ => {}
            }
        }
        Ok(parsed)
    }
}

// D-API-07 (SRD ING-15): Anthropic paging with `before_id`, `after_id` and `limit`.
/// One Anthropic page over IDs in ascending order.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct AnthropicPage {
    /// The index range of the page in the full list.
    start: usize,
    end: usize,
    /// Whether more IDs lie beyond the page in the paging direction: after it for a first
    /// page or `after_id`, before it for `before_id`.
    has_more: bool,
}

impl AnthropicPage {
    /// The page of `ids` (ascending) for the cursors and `limit` (1 to [`MAX_PAGE_LIMIT`],
    /// default [`DEFAULT_PAGE_LIMIT`]). `after_id` returns the IDs after it, `before_id` the
    /// `limit` IDs immediately before it; an ID need not be listed, it is compared in order.
    /// Both cursors at once, or a bad limit, is an error.
    pub(crate) fn select(
        ids: &[String],
        before_id: Option<&str>,
        after_id: Option<&str>,
        limit: Option<&str>,
    ) -> Result<Self, String> {
        let limit = match limit {
            None => DEFAULT_PAGE_LIMIT,
            Some(raw) => raw
                .trim()
                .parse::<usize>()
                .ok()
                .filter(|limit| (1..=MAX_PAGE_LIMIT).contains(limit))
                .ok_or_else(|| {
                    format!("limit must be an integer from 1 to {MAX_PAGE_LIMIT}, got `{raw}`")
                })?,
        };
        match (before_id, after_id) {
            (Some(_), Some(_)) => Err("before_id and after_id cannot be used together".to_owned()),
            (Some(before), None) => {
                let end = ids.partition_point(|id| id.as_str() < before);
                let start = end.saturating_sub(limit);
                Ok(Self {
                    start,
                    end,
                    has_more: start > 0,
                })
            }
            (None, after) => {
                let start = after.map_or(0, |after| ids.partition_point(|id| id.as_str() <= after));
                let end = (start + limit).min(ids.len());
                Ok(Self {
                    start,
                    end,
                    has_more: end < ids.len(),
                })
            }
        }
    }
}

// D-API-07 (SRD ING-14, ING-15): GET /v1/models in the OpenAI or the Anthropic format.
/// `GET /v1/models`: the routable models in the caller's routing key and scope (module docs).
pub(crate) async fn list_models(State(app): State<ProxyAppState>, request: Request) -> Response {
    let (mut parts, _body) = request.into_parts();
    let listing = ListingRequest::new(&app, &mut parts);
    let mut response = match ListQuery::parse(listing.query.as_deref()) {
        Err(message) => {
            listing
                .error(ErrorCode::InvalidRequest, None, message)
                .await
        }
        Ok(query) => {
            let ids = routable_models(&app, &listing, &query.model_ids).await;
            if listing.anthropic {
                match AnthropicPage::select(
                    &ids,
                    query.before_id.as_deref(),
                    query.after_id.as_deref(),
                    query.limit.as_deref(),
                ) {
                    Ok(page) => {
                        let page_ids = &ids[page.start..page.end];
                        Json(AnthropicModelList {
                            data: page_ids.iter().map(|id| AnthropicModel::new(id)).collect(),
                            has_more: page.has_more,
                            first_id: page_ids.first().map(String::as_str),
                            last_id: page_ids.last().map(String::as_str),
                        })
                        .into_response()
                    }
                    Err(message) => {
                        listing
                            .error(ErrorCode::InvalidRequest, None, &message)
                            .await
                    }
                }
            } else {
                Json(OpenAiModelList {
                    object: "list",
                    data: ids.iter().map(|id| OpenAiModel::new(id)).collect(),
                    model_ids: &ids,
                })
                .into_response()
            }
        }
    };
    echo_request_id(&mut response, &listing.request_id);
    response
}

// D-API-07 (SRD ING-14, ING-15): GET /v1/models/{id}; 404 model_not_routable outside scope.
/// `GET /v1/models/{id}`: one routable model, or `404 model_not_routable`.
pub(crate) async fn get_model(
    State(app): State<ProxyAppState>,
    Path(model_id): Path<String>,
    request: Request,
) -> Response {
    let (mut parts, _body) = request.into_parts();
    let listing = ListingRequest::new(&app, &mut parts);
    let routable = !model_id.is_empty()
        && !routable_models(&app, &listing, std::slice::from_ref(&model_id))
            .await
            .is_empty();
    let mut response = if !routable {
        listing
            .error(
                ErrorCode::ModelNotRoutable,
                Some(&model_id),
                ErrorCode::ModelNotRoutable.default_message(),
            )
            .await
    } else if listing.anthropic {
        Json(AnthropicModel::new(&model_id)).into_response()
    } else {
        Json(OpenAiModel::new(&model_id)).into_response()
    };
    echo_request_id(&mut response, &listing.request_id);
    response
}
