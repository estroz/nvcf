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

//! Pylon's handler for pool-link's tunnel client: every request stream that pool-link accepts
//! is served by Pylon's own forwarding ([`super::core::forward_tunnel_request`]).
//!
//! Implements SDD 3.5, D-PXY-02 (SRD PXY-02, PXY-03, BKD-01, BKD-02, BKD-03): "Pylon: the handler
//! is today's `forward_tunnel_request`". [`PylonTunnelHandler`] is a pool-link
//! [`TunnelHandler`]; it adapts pool-link's request and response halves to Pylon's
//! `TunnelRequestTransport`, as pool-link's handler docs map them:
//!
//! | Pylon `TunnelRequestTransport` | pool-link |
//! |---|---|
//! | `read_request_body` | [`RequestBody::collect`] |
//! | `send_response_head` | [`TunnelResponse::send_head`] |
//! | `send_body_event` | [`TunnelResponse::send_body`] |
//! | `finish_response` | [`TunnelResponse::finish`] |
//! | `response_stopped` | [`TunnelResponse::stopped`] |
//!
//! Engine forwarding, request validation, generation gating, queue admission (D-PXY-03), the
//! stream timeouts and the accounting the stats collector reads (D-PXY-04) all stay in Pylon,
//! unchanged (SDD 2.1, D-DEP-01: "Pylon's request forwarding, queue admission, calibration and
//! stats collection" stay in nvcf). The app serves [`TunnelPath::PoolLink`], so its own
//! refusals use pool-link's refusal format and the L2 header additions apply (see `core.rs`).
//!
//! Compatibility kept: the request body is read in full before the engine is called, with the
//! same limit (`TunnelForwardingConfig::max_request_body_bytes`, 64 MiB) and the same early
//! `content-length` check as Pylon's raw QUIC transport. A handler error resets the stream as
//! Pylon's transports did; pool-link waits for the delivery of a finished response as Pylon's
//! raw QUIC transport did.

use std::future::Future;

use anyhow::{Context, Result, anyhow};
use dynamo_pool_link::client::{
    HandlerError, RequestBody, TunnelHandler, TunnelRequest, TunnelResponse,
};
use reqwest::StatusCode;
use reqwest::header::HeaderMap;

use super::core::{
    ResponseBodyEventSink, TunnelForwardingConfig, TunnelPath, TunnelRequestParts,
    TunnelRequestTransport, TunnelServerApp, forward_tunnel_request, request_body_capacity,
};

// D-PXY-02 (SRD PXY-02, PXY-03, BKD-01, BKD-03): the Pylon adapter of pool-link's handler trait.
/// Serves pool-link tunnel requests with Pylon's forwarding to its engine.
///
/// Cheap to clone. Building one opens nothing; the engine is called only for requests.
#[derive(Clone)]
pub struct PylonTunnelHandler {
    app: TunnelServerApp,
}

impl std::fmt::Debug for PylonTunnelHandler {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PylonTunnelHandler")
            .field("replica_id", &self.app.inference_server_id)
            .field("upstream_http_base_url", &self.app.upstream_http_base_url)
            .finish_non_exhaustive()
    }
}

impl PylonTunnelHandler {
    /// A handler that forwards to `upstream_http_base_url` with `forwarding`'s settings and
    /// runtime state. `replica_id` labels logs and metrics, as the inference server ID does on
    /// the legacy path.
    pub fn new(
        replica_id: impl Into<String>,
        upstream_http_base_url: impl Into<String>,
        forwarding: TunnelForwardingConfig,
    ) -> Self {
        Self {
            app: TunnelServerApp::new(replica_id.into(), upstream_http_base_url.into(), forwarding)
                .with_path(TunnelPath::PoolLink),
        }
    }
}

impl TunnelHandler for PylonTunnelHandler {
    async fn handle(
        &self,
        request: TunnelRequest,
        response: &mut TunnelResponse,
    ) -> Result<(), HandlerError> {
        let TunnelRequest { head, body } = request;
        let mut transport = PoolLinkTransport {
            body: Some(body),
            response,
        };
        forward_tunnel_request(
            &self.app,
            TunnelRequestParts {
                method: head.method,
                path_and_query: head.path_and_query,
                headers: head.headers,
            },
            &mut transport,
        )
        .await
        .map_err(HandlerError::from)
    }
}

/// Pylon's transport over pool-link's request and response halves.
struct PoolLinkTransport<'a> {
    /// Taken by the one `read_request_body` call; a body dropped unread is discarded by
    /// pool-link until Stargate ends its upload (never stopped early).
    body: Option<RequestBody>,
    response: &'a mut TunnelResponse,
}

impl ResponseBodyEventSink for PoolLinkTransport<'_> {
    async fn send_body_event(&mut self, event: bytes::Bytes) -> Result<()> {
        self.response
            .send_body(event)
            .await
            .context("failed to send response body event")
    }
}

impl TunnelRequestTransport for PoolLinkTransport<'_> {
    async fn read_request_body(
        &mut self,
        request_headers: &HeaderMap,
        max_request_body_bytes: usize,
    ) -> Result<Vec<u8>> {
        // Pylon refuses an announced length over the limit before reading, as its raw QUIC
        // transport does.
        request_body_capacity(request_headers, max_request_body_bytes)?;
        let body = self
            .body
            .take()
            .ok_or_else(|| anyhow!("request body already read"))?;
        let bytes = body
            .collect(max_request_body_bytes)
            .await
            .map_err(|error| match error {
                dynamo_pool_link::client::StreamError::BodyTooLarge { .. } => {
                    anyhow!("request body too large")
                }
                error => anyhow::Error::new(error).context("failed to read request body"),
            })?;
        // One copy of the body (at most `max_request_body_bytes`), into the `Vec` that Pylon's
        // forwarding takes on every path; it is consumed once by the upstream request.
        Ok(bytes.to_vec())
    }

    async fn send_response_head(&mut self, status: StatusCode, headers: HeaderMap) -> Result<()> {
        self.response
            .send_head(status, headers)
            .await
            .context("failed to send response headers")
    }

    async fn finish_response(&mut self) -> Result<()> {
        self.response
            .finish()
            .context("failed to finish response stream")
    }

    fn response_stopped(&self) -> impl Future<Output = ()> + Send + 'static {
        self.response.stopped()
    }
}
