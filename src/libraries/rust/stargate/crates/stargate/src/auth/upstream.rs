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

//! Upstream (LLM Gateway) authentication on the HTTP ingress.
//!
//! SDD 4.7, D-SEC-01 (SRD SEC-L2-01): Stargate accepts inference requests
//! only from the LLM Gateway, authenticated by a projected service-account
//! token with audience `stargate-ingress`, verified like pool tokens
//! (D-SEC-04) by the shared [`TokenVerifier`]. The caller's
//! `<namespace>/<service account>` must be listed in its cluster's
//! `ingress_callers`.
//!
//! [`with_upstream_auth`] wraps the proxy router. When enabled it checks
//! `Authorization: Bearer <token>` on every route except the explicit list
//! [`OPEN_PATHS`] (`/healthz`, `/readyz`), so routes added later are
//! protected by default and `/debug/state` is protected too (D-SEC-09).
//! Missing or invalid tokens get `401` with
//! `x-stargate-error-code: unauthenticated`; a valid token from an identity
//! that is not an ingress caller gets `403` with `forbidden`; when the
//! issuer's keys are unavailable the answer is `503` with
//! `auth_keys_unavailable`, so the gateway sees an outage rather than bad
//! credentials. Refusals are counted as `surface="upstream"` and logged with
//! the presented identity (truncated), never the token or the request path.
//! Each refusal carries `x-request-id`: the caller's value, or a new UUIDv7
//! (SDD 3.2, D-SG-02; SRD ING-04).
//! The verified `Authorization` header is removed before the request is
//! forwarded, so the gateway's credential never reaches a pool.
//!
//! Deviation: TLS on this hop (also part of D-SEC-01) is not added here; the
//! HTTP listener is still plain HTTP and TLS is expected from the mesh or a
//! later slice (D-SEC-02).

use std::sync::Arc;

use axum::Router;
use axum::extract::{Request, State};
use axum::http::{HeaderValue, StatusCode, header};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use stargate_protocol::tunnel_contract::{HEADER_REQUEST_ID, HEADER_STARGATE_ERROR_CODE};
use tracing::debug;

use super::projected::TokenVerifier;
use super::refusal::{AuthRefusal, AuthRefusalMetrics, AuthRefusalReason, AuthSurface};

/// Routes reachable without the gateway token: the health probes.
pub const OPEN_PATHS: [&str; 2] = ["/healthz", "/readyz"];

/// A verified upstream caller.
///
/// [`with_upstream_auth`] attaches it to every request it lets through as a request extension,
/// so the proxy can tell an authenticated upstream from an open ingress (SDD D-API-02: trusted
/// headers are accepted only from an authenticated upstream).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UpstreamCaller {
    /// Cluster of the caller's issuer.
    pub cluster_id: String,
    /// Caller namespace.
    pub namespace: String,
    /// Caller service account.
    pub service_account: String,
}

impl UpstreamCaller {
    // D-API-02 (SRD ING-11), D-SG-11 (SRD SEL-15): the conversation key's salt when the caller
    // sends no `x-caller-account`.
    /// The caller's identity, `<cluster>/<namespace>/<service account>`, in the form of a pool
    /// ID (`PoolIdentity::pool_id`). Stable across the gateway's pods and token renewals.
    pub fn identity(&self) -> String {
        format!(
            "{}/{}/{}",
            self.cluster_id, self.namespace, self.service_account
        )
    }
}

/// Verifies the gateway's bearer token.
// D-SEC-01 (SRD SEC-L2-01): upstream token with audience stargate-ingress, verified like pool tokens.
pub struct UpstreamAuthenticator {
    verifier: Arc<TokenVerifier>,
    metrics: Arc<AuthRefusalMetrics>,
}

impl UpstreamAuthenticator {
    /// Creates the verifier; refusals are counted in `metrics`.
    pub fn new(verifier: Arc<TokenVerifier>, metrics: Arc<AuthRefusalMetrics>) -> Self {
        Self { verifier, metrics }
    }

    /// Verifies an `Authorization` header value. Does not count or log.
    pub fn verify_authorization(
        &self,
        authorization: Option<&HeaderValue>,
    ) -> Result<UpstreamCaller, AuthRefusal> {
        let token = authorization
            .and_then(|value| value.to_str().ok())
            .and_then(|value| {
                let (scheme, token) = value.trim().split_once(' ')?;
                scheme.eq_ignore_ascii_case("bearer").then(|| token.trim())
            })
            .filter(|token| !token.is_empty())
            .ok_or_else(|| AuthRefusal::new(AuthRefusalReason::MissingToken))?;
        let verified = self.verifier.verify(token, AuthSurface::Upstream)?;
        if !verified
            .cluster
            .is_ingress_caller(&verified.namespace, &verified.service_account)
        {
            return Err(AuthRefusal::with_presented(
                AuthRefusalReason::MissingRight,
                verified.presented,
            ));
        }
        Ok(UpstreamCaller {
            cluster_id: verified.cluster.config.cluster_id.clone(),
            namespace: verified.namespace,
            service_account: verified.service_account,
        })
    }
}

/// Wraps `router` with upstream authentication when `auth` is set; returns it
/// unchanged otherwise.
pub fn with_upstream_auth(router: Router, auth: Option<Arc<UpstreamAuthenticator>>) -> Router {
    match auth {
        Some(auth) => router.layer(axum::middleware::from_fn_with_state(
            auth,
            require_upstream_auth,
        )),
        None => router,
    }
}

async fn require_upstream_auth(
    State(auth): State<Arc<UpstreamAuthenticator>>,
    mut request: Request,
    next: Next,
) -> Response {
    if OPEN_PATHS.contains(&request.uri().path()) {
        return next.run(request).await;
    }
    // D-API-02 (SRD ING-11, SEC-L2-07): the routing inputs of a request are read only after its
    // sender is verified, and the verified gateway token is removed before the request moves on.
    match auth.verify_authorization(request.headers().get(header::AUTHORIZATION)) {
        Ok(caller) => {
            debug!(
                caller_cluster = %caller.cluster_id,
                caller_namespace = %caller.namespace,
                caller_service_account = %caller.service_account,
                "upstream caller authenticated"
            );
            request.headers_mut().remove(header::AUTHORIZATION);
            request.extensions_mut().insert(caller);
            next.run(request).await
        }
        Err(refusal) => {
            auth.metrics
                .record(AuthSurface::Upstream, &refusal, "ingress");
            // D-SG-02 (SRD ING-04): a refusal carries the request ID too.
            let request_id = crate::http_proxy::request_id_for_refusal(request.headers());
            let (status, code) = match refusal.reason {
                AuthRefusalReason::MissingRight => (StatusCode::FORBIDDEN, "forbidden"),
                AuthRefusalReason::KeysUnavailable => {
                    (StatusCode::SERVICE_UNAVAILABLE, "auth_keys_unavailable")
                }
                _ => (StatusCode::UNAUTHORIZED, "unauthenticated"),
            };
            let mut response = (
                status,
                [
                    (HEADER_STARGATE_ERROR_CODE, code),
                    (header::WWW_AUTHENTICATE.as_str(), "Bearer"),
                ],
            )
                .into_response();
            response.headers_mut().insert(HEADER_REQUEST_ID, request_id);
            response
        }
    }
}
