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

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use anyhow::{Context, Result};
use axum::body::Body;
use axum::http::{HeaderMap, StatusCode};
use bytes::Buf;
use futures::StreamExt;
use tracing::warn;

use stargate_protocol::{RecvStream, SendStream, WebTransportHttpResponseHead};

use super::StreamingResponse;
use super::http3::{
    H3ClientRequestRecvStream, H3ClientRequestSendStream, H3ClientRequestStream,
    Http3ConnectionHandle, h3_error,
};
use super::webtransport::WebTransportConnectionHandle;

mod upload;

pub(super) use upload::RequestBodySendTask;
use upload::{ResponseHeadRaceBias, ResponseHeadRaceConfig, race_request_body_and_response_head};

// D-SG-17 (SRD SEC-L2-08): a response head from a pool proxy is size-capped before it is decoded.
/// Largest response head Stargate reads from a pool proxy, in bytes: 1 MiB, the same cap pool
/// proxies apply to the request heads Stargate sends them (pool-link
/// `protocol::MAX_REQUEST_HEAD_BYTES`, SDD D-SG-04 "Request and response heads on the tunnel are
/// capped (Proposed 1 MiB) before allocation").
///
/// Raw QUIC heads are checked from the Cap'n Proto segment table before the frame is allocated
/// (pool-link `RecvStream::recv_header_with_limit`); HTTP/3 heads through the h3 client's
/// `max_field_section_size` (decoded field section size, RFC 9114 section 4.2.2); WebTransport
/// heads already have the same 1 MiB cap in pool-link's head reader. A head over the cap fails
/// the attempt like any other broken response (`502`).
///
/// Gap (D-SG-17): only heads are capped. Body and trailer frames keep pool-link's released
/// 1 GB Cap'n Proto reader limit, so the SDD's "Response heads and body frames from pool proxies
/// get the same treatment" is met for heads only; capping streamed body frames (a non-streaming
/// response may arrive as one large frame) is left out of this slice.
pub(crate) const MAX_RESPONSE_HEAD_BYTES: usize =
    stargate_protocol::protocol::MAX_REQUEST_HEAD_BYTES;

/// The tunnel peer sent no response headers before the request timeout.
#[derive(Debug, thiserror::Error)]
#[error("quic request timed out waiting for response headers")]
pub struct ResponseHeaderTimeout;

pub struct StreamingBody {
    inner: StreamingBodyInner,
    request_body_send_task: Option<RequestBodySendTask>,
    /// Counts this request as in flight on its connection until the body is
    /// dropped (tracked tunnels only).
    in_flight: Option<InFlightGuard>,
}

/// Counts one request as in flight on a tracked connection; decrements on
/// drop. Used to close an expired pool tunnel once it is idle (D-SEC-03).
pub(super) struct InFlightGuard(Arc<AtomicUsize>);

impl InFlightGuard {
    pub(super) fn new(counter: Arc<AtomicUsize>) -> Self {
        counter.fetch_add(1, Ordering::AcqRel);
        Self(counter)
    }
}

impl Drop for InFlightGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

enum StreamingBodyInner {
    RawQuic {
        recv_stream: RecvStream,
    },
    Http3 {
        stream: Box<H3ClientRequestRecvStream>,
        _connection_handle: Http3ConnectionHandle,
    },
    WebTransport {
        recv_stream: quinn::RecvStream,
        _connection_handle: WebTransportConnectionHandle,
    },
}

impl StreamingBody {
    pub async fn recv_body(&mut self) -> Result<Option<bytes::Bytes>> {
        let next_chunk = match &mut self.inner {
            StreamingBodyInner::RawQuic { recv_stream } => recv_stream
                .recv_body()
                .await
                .context("failed to receive raw QUIC tunnel response body")
                .map(|frame| frame.into_body()),
            StreamingBodyInner::Http3 { stream, .. } => Ok(stream
                .recv_data()
                .await
                .map_err(h3_error)
                .context("failed to receive h3 response body")?
                .map(|mut chunk| chunk.copy_to_bytes(chunk.remaining()))),
            StreamingBodyInner::WebTransport { recv_stream, .. } => {
                stargate_protocol::read_webtransport_http_body_chunk(recv_stream)
                    .await
                    .context("failed to receive WebTransport response body")
            }
        };

        match next_chunk {
            Ok(Some(chunk)) => Ok(Some(chunk)),
            Ok(None) => {
                if let Some(task) = self.request_body_send_task.take() {
                    task.finish().await?;
                }
                Ok(None)
            }
            Err(error) => {
                if let Some(task) = self.request_body_send_task.take() {
                    task.abort();
                }
                Err(error)
            }
        }
    }
}

pub struct OpenStreamingRequest {
    pub(super) inner: OpenStreamingRequestInner,
    pub(super) response_header_timeout: Duration,
    pub(super) in_flight: Option<InFlightGuard>,
}

pub(super) enum OpenStreamingRequestInner {
    RawQuic {
        send_stream: SendStream,
        recv_stream: RecvStream,
    },
    Http3 {
        stream: Box<H3ClientRequestStream>,
        connection_handle: Http3ConnectionHandle,
    },
    WebTransport {
        send_stream: quinn::SendStream,
        recv_stream: quinn::RecvStream,
        connection_handle: WebTransportConnectionHandle,
    },
}

impl OpenStreamingRequest {
    pub async fn send_body_and_recv_response(self, body: Body) -> Result<StreamingResponse> {
        let in_flight = self.in_flight;
        let response = match self.inner {
            OpenStreamingRequestInner::RawQuic {
                send_stream,
                recv_stream,
            } => {
                Self::send_raw_quic_body_and_recv_response(
                    send_stream,
                    recv_stream,
                    self.response_header_timeout,
                    body,
                )
                .await
            }
            OpenStreamingRequestInner::Http3 {
                stream,
                connection_handle,
            } => {
                Self::send_h3_body_and_recv_response(
                    stream,
                    self.response_header_timeout,
                    body,
                    connection_handle,
                )
                .await
            }
            OpenStreamingRequestInner::WebTransport {
                send_stream,
                recv_stream,
                connection_handle,
            } => {
                Self::send_webtransport_body_and_recv_response(
                    send_stream,
                    recv_stream,
                    self.response_header_timeout,
                    body,
                    connection_handle,
                )
                .await
            }
        };
        response.map(|mut response| {
            response.body_stream.in_flight = in_flight;
            response
        })
    }

    async fn send_raw_quic_body_and_recv_response(
        send_stream: SendStream,
        mut recv_stream: RecvStream,
        response_header_timeout: Duration,
        body: Body,
    ) -> Result<StreamingResponse> {
        let race = race_request_body_and_response_head(
            ResponseHeadRaceConfig {
                upload_label: "raw QUIC request body",
                response_header_timeout,
                bias: ResponseHeadRaceBias::SendFirst,
            },
            body,
            |body| send_raw_quic_request_body(send_stream, body),
            |deadline| recv_raw_quic_response_headers_until(deadline, &mut recv_stream),
        )
        .await?;

        let status_code = race
            .head
            .get("x-status")
            .and_then(|value| value.to_str().ok()?.parse::<u16>().ok())
            .unwrap_or_else(|| {
                warn!(
                    response_headers = ?race.head,
                    "raw QUIC tunnel response missing or invalid x-status header"
                );
                502
            });
        let status = StatusCode::from_u16(status_code).unwrap_or(StatusCode::BAD_GATEWAY);
        let (mut response_headers, request_body_send_task) =
            race.request_body_send_task_if_success(status);
        response_headers.remove("x-status");

        Ok(StreamingResponse {
            status,
            headers: response_headers,
            body_stream: StreamingBody {
                inner: StreamingBodyInner::RawQuic { recv_stream },
                request_body_send_task,
                in_flight: None,
            },
        })
    }

    async fn send_webtransport_body_and_recv_response(
        send_stream: quinn::SendStream,
        mut recv_stream: quinn::RecvStream,
        response_header_timeout: Duration,
        body: Body,
        connection_handle: WebTransportConnectionHandle,
    ) -> Result<StreamingResponse> {
        let race = race_request_body_and_response_head(
            ResponseHeadRaceConfig {
                upload_label: "WebTransport request body",
                response_header_timeout,
                bias: ResponseHeadRaceBias::ResponseFirst,
            },
            body,
            |body| send_webtransport_request_body(send_stream, body),
            |deadline| recv_webtransport_response_head_until(deadline, &mut recv_stream),
        )
        .await?;
        let status = race.head.status;
        let (response_head, request_body_send_task) =
            race.request_body_send_task_if_success(status);

        Ok(StreamingResponse {
            status: response_head.status,
            headers: response_head.headers,
            body_stream: StreamingBody {
                inner: StreamingBodyInner::WebTransport {
                    recv_stream,
                    _connection_handle: connection_handle,
                },
                request_body_send_task,
                in_flight: None,
            },
        })
    }

    async fn send_h3_body_and_recv_response(
        stream: Box<H3ClientRequestStream>,
        response_header_timeout: Duration,
        body: Body,
        connection_handle: Http3ConnectionHandle,
    ) -> Result<StreamingResponse> {
        let (mut send_stream, mut recv_stream) = stream.split();
        let race = race_request_body_and_response_head(
            ResponseHeadRaceConfig {
                upload_label: "h3 request body",
                response_header_timeout,
                bias: ResponseHeadRaceBias::ResponseFirst,
            },
            body,
            move |body| async move { send_h3_request_body(&mut send_stream, body).await },
            |deadline| recv_h3_response_until(deadline, &mut recv_stream),
        )
        .await?;
        let status = race.head.status();
        let (response, request_body_send_task) = race.request_body_send_task_if_success(status);
        let (response, ()) = response.into_parts();
        Ok(StreamingResponse {
            status: response.status,
            headers: response.headers,
            body_stream: StreamingBody {
                inner: StreamingBodyInner::Http3 {
                    stream: Box::new(recv_stream),
                    _connection_handle: connection_handle,
                },
                request_body_send_task,
                in_flight: None,
            },
        })
    }
}

async fn send_raw_quic_request_body(mut send_stream: SendStream, body: Body) -> Result<()> {
    let mut body_stream = body.into_data_stream();
    while let Some(chunk_result) = body_stream.next().await {
        let chunk = chunk_result.context("failed to read request body chunk")?;
        send_stream
            .send_body(chunk)
            .await
            .context("failed to send request body chunk")?;
    }
    send_stream.finish().context("failed to finish send stream")
}

async fn send_webtransport_request_body(
    mut send_stream: quinn::SendStream,
    body: Body,
) -> Result<()> {
    let mut body_stream = body.into_data_stream();
    while let Some(chunk_result) = body_stream.next().await {
        let chunk = chunk_result.context("failed to read request body chunk")?;
        stargate_protocol::write_webtransport_http_body(&mut send_stream, chunk)
            .await
            .context("failed to send WebTransport request body chunk")?;
    }
    stargate_protocol::finish_webtransport_http_stream(&mut send_stream)
        .context("failed to finish WebTransport request stream")
}

async fn recv_raw_quic_response_headers_until(
    deadline: tokio::time::Instant,
    recv_stream: &mut RecvStream,
) -> Result<HeaderMap> {
    tokio::time::timeout_at(
        deadline,
        recv_stream.recv_header_with_limit(MAX_RESPONSE_HEAD_BYTES),
    )
    .await
    .map_err(|_| ResponseHeaderTimeout)?
    .context("failed to receive response headers")
}

async fn recv_webtransport_response_head_until(
    deadline: tokio::time::Instant,
    recv_stream: &mut quinn::RecvStream,
) -> Result<WebTransportHttpResponseHead> {
    tokio::time::timeout_at(
        deadline,
        stargate_protocol::read_webtransport_http_response_head(recv_stream),
    )
    .await
    .map_err(|_| ResponseHeaderTimeout)?
    .context("failed to receive WebTransport response head")
}

async fn send_h3_request_body(
    send_stream: &mut H3ClientRequestSendStream,
    body: Body,
) -> Result<()> {
    let mut body_stream = body.into_data_stream();
    while let Some(chunk_result) = body_stream.next().await {
        let chunk = chunk_result.context("failed to read request body chunk")?;
        send_stream
            .send_data(chunk)
            .await
            .map_err(h3_error)
            .context("failed to send h3 request body chunk")?;
    }
    send_stream
        .finish()
        .await
        .map_err(h3_error)
        .context("failed to finish h3 request stream")
}

async fn recv_h3_response_until(
    deadline: tokio::time::Instant,
    recv_stream: &mut H3ClientRequestRecvStream,
) -> Result<http::Response<()>> {
    tokio::time::timeout_at(deadline, recv_stream.recv_response())
        .await
        .map_err(|_| ResponseHeaderTimeout)?
        .map_err(h3_error)
        .context("failed to receive h3 response headers")
}

pub(super) fn remaining_request_timeout(
    started_at: Instant,
    request_timeout: Duration,
) -> Duration {
    request_timeout.saturating_sub(started_at.elapsed())
}
