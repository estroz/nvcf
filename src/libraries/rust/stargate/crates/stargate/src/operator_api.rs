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

//! The operator read API: metrics for CI and SREs, and the per-replica inspection endpoint on
//! a restricted listener.
//!
//! Implements SDD 3.8, D-API-06 (SRD OBS-05, SEC-L2-09) and the restricted-surface part of
//! SDD 4.7, D-SEC-09 (SRD SEC-L2-09).
//!
//! # Metrics
//!
//! Metrics are the primary read interface (SDD D-API-06): the pool and model series in
//! [`pool_metrics`] (`l2_pool_info`, per pool and model capacity, draining, members and
//! tunnels, view age per pool and signal, and per model the pools, drained shares and
//! capacity), next to the coverage and drain series that `control_plane::coverage` and
//! `drains` keep. They are scraped from the metrics port (`--metrics-port`) and read across
//! regions through the global metrics view; there is no aggregate API.
//!
//! The metrics port has no authentication and carries pool IDs, model names and routing keys,
//! so it must be restricted to the metrics collector (a NetworkPolicy; SRD SEC-L2-09). With
//! `--pool-metrics-listener operator` ([`PoolMetricsListener::Operator`]) the pool and model
//! series leave the metrics port and are served at `GET /metrics` on this restricted listener
//! instead, for a collector inside the Pod.
//!
//! # Restricted listener
//!
//! `GET /debug/state` (the replica's view: configuration, active models, the WatchStargates
//! list and pool coverage, drains and every known pool with its capacity) is served only on its
//! own listener, `--debug-listen-addr` (env `STARGATE_DEBUG_LISTEN_ADDR`), never on the proxy
//! HTTP listener. The default, [`DEFAULT_DEBUG_LISTEN_ADDR`], is loopback: in Kubernetes the
//! endpoint is reachable only from inside the Pod, so an operator reads it with `kubectl
//! port-forward` (or `exec`), which the cluster's RBAC (`pods/portforward`) authorizes.
//! `off` (or an empty value) disables the listener. The content is unchanged from the proxy
//! listener's `/debug/state` (`http_proxy::diagnostics`); only the listener moved.
//!
//! The listener has no authentication of its own: neither the LLM Gateway's ingress token nor a
//! pool's token grants access to it (SRD PSA-10). `--production-config-check` therefore
//! rejects a listener bound to anything but a loopback address.
//!
//! Design note (D-API-06): the SDD asks for the endpoint to be "authenticated per 3.2 AA rows"
//! (human OIDC login, SRD AA-1 to AA-3). In the POC the restriction is the loopback bind plus
//! the Kubernetes API's own authentication and RBAC on port-forward, which is how a human or an
//! automation account reaches a Pod; an OIDC-authenticated endpoint reachable over the network
//! is not built.
//!
//! Compatibility: `/debug/state` is no longer on the proxy HTTP listener (port 8000 in the
//! chart); callers move to the debug listener (port 8001 in the Pod, loopback). Its JSON shape
//! is kept.

use std::net::SocketAddr;
use std::sync::Arc;

use anyhow::Context;
use axum::Router;
use axum::http::{StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use prometheus::{Encoder, Registry, TextEncoder};
use tokio_util::sync::CancellationToken;
use tracing::info;

use crate::http_proxy::{ProxyAppState, debug_state};

pub(crate) mod pool_metrics;
pub(crate) use pool_metrics::register_pool_metrics;

/// Default `--debug-listen-addr`: loopback only, so `/debug/state` is reachable only from
/// inside the Pod (D-API-06, D-SEC-09).
pub const DEFAULT_DEBUG_LISTEN_ADDR: &str = "127.0.0.1:8001";

/// Value of `--debug-listen-addr` that disables the listener (an empty value does too).
pub const DEBUG_LISTENER_OFF: &str = "off";

/// Where the pool and model series ([`pool_metrics`]) are served (`--pool-metrics-listener`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum PoolMetricsListener {
    /// With every other series, on the metrics port (`--metrics-port`).
    #[default]
    Metrics,
    /// Only on the restricted operator listener, at `GET /metrics`; needs
    /// `--debug-listen-addr`.
    Operator,
}

impl PoolMetricsListener {
    /// Parses `metrics` or `operator`.
    pub fn parse(value: &str) -> Result<Self, String> {
        match value.trim() {
            "metrics" => Ok(Self::Metrics),
            "operator" => Ok(Self::Operator),
            other => Err(format!("expected `metrics` or `operator`, got `{other}`")),
        }
    }
}

// D-API-06 (SRD OBS-05, SEC-L2-09): the operator read API is served only on its own listener.
/// The router of the restricted operator listener: `GET /debug/state`, and `GET /metrics` with
/// the pool and model series when they are served here (`pool_metrics`).
pub(crate) fn make_debug_router(app: ProxyAppState, pool_metrics: Option<Arc<Registry>>) -> Router {
    let router = Router::new().route("/debug/state", get(debug_state));
    let router = match pool_metrics {
        Some(registry) => router.route(
            "/metrics",
            get(move || std::future::ready(encode_registry(&registry))),
        ),
        None => router,
    };
    router.with_state(app)
}

/// `registry` in the Prometheus text format.
fn encode_registry(registry: &Registry) -> Response {
    let encoder = TextEncoder::new();
    let mut body = Vec::new();
    match encoder.encode(&registry.gather(), &mut body) {
        Ok(()) => (
            StatusCode::OK,
            [(header::CONTENT_TYPE, encoder.format_type().to_owned())],
            body,
        )
            .into_response(),
        Err(error) => {
            tracing::error!(%error, "failed to encode the pool and model series");
            StatusCode::INTERNAL_SERVER_ERROR.into_response()
        }
    }
}

/// Serves `router` on the restricted operator listener until `shutdown`.
pub(crate) async fn start_debug_server(
    listener: tokio::net::TcpListener,
    router: Router,
    shutdown: CancellationToken,
) -> anyhow::Result<()> {
    let addr = listener.local_addr()?;
    info!(addr = %addr, "operator read API (/debug/state) listening");
    axum::serve(listener, router)
        .with_graceful_shutdown(shutdown.cancelled_owned())
        .await
        .context("operator read API server failed")
}

/// Whether `addr` keeps the operator listener inside the host or Pod (a loopback address).
pub fn is_restricted_debug_listen_addr(addr: &SocketAddr) -> bool {
    addr.ip().is_loopback()
}

/// Parses `--debug-listen-addr`: `off` or an empty value disables the listener.
pub fn parse_debug_listen_addr(value: &str) -> Result<Option<SocketAddr>, String> {
    let value = value.trim();
    if value.is_empty() || value.eq_ignore_ascii_case(DEBUG_LISTENER_OFF) {
        return Ok(None);
    }
    value
        .parse()
        .map(Some)
        .map_err(|error| format!("expected IP:PORT or `{DEBUG_LISTENER_OFF}`: {error}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    // D-API-06 (SRD SEC-L2-09): the default is loopback; `off` and empty disable the listener.
    #[test]
    fn debug_listen_addr_parses_and_defaults_to_loopback() {
        let default = parse_debug_listen_addr(DEFAULT_DEBUG_LISTEN_ADDR)
            .unwrap()
            .expect("on by default");
        assert!(is_restricted_debug_listen_addr(&default));
        assert_eq!(parse_debug_listen_addr("off"), Ok(None));
        assert_eq!(parse_debug_listen_addr(" OFF "), Ok(None));
        assert_eq!(parse_debug_listen_addr(""), Ok(None));
        let any = parse_debug_listen_addr("0.0.0.0:8001").unwrap().unwrap();
        assert!(!is_restricted_debug_listen_addr(&any));
        assert!(is_restricted_debug_listen_addr(
            &parse_debug_listen_addr("[::1]:8001").unwrap().unwrap()
        ));
        assert!(parse_debug_listen_addr("localhost:8001").is_err());
        assert!(parse_debug_listen_addr("8001").is_err());
        assert_eq!(
            PoolMetricsListener::parse("metrics"),
            Ok(PoolMetricsListener::Metrics)
        );
        assert_eq!(
            PoolMetricsListener::parse(" operator "),
            Ok(PoolMetricsListener::Operator)
        );
        assert!(PoolMetricsListener::parse("debug").is_err());
    }
}
