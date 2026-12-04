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

use std::time::Duration;

use axum::http::{HeaderMap, StatusCode};

use stargate_protocol::TunnelTransportProtocol;
use stargate_tls::{ServerIdentityReloader, ServerTlsIdentity};

mod body;
mod connection;
mod direct;
mod endpoint;
mod http3;
mod raw_quic;
mod registration_tunnel;
mod request;
mod reverse;
mod webtransport;

pub use body::{ResponseHeaderTimeout, StreamingBody};
pub(crate) use connection::RegistrationConnections;
pub use direct::QuicHttpProxy;
pub(crate) use direct::parse_quic_addr;
pub use registration_tunnel::{EnsureConnectedResult, RegistrationTunnel};
pub use reverse::PoolControlConfig;

#[derive(Clone, Debug)]
pub struct QuicTunnelConfig {
    pub connect_timeout: Duration,
    pub request_timeout: Duration,
    pub direct_quic_connections: usize,
    pub tls_cert_pem: Option<Vec<u8>>,
    pub server_tls_identity: ServerTlsIdentity,
    /// Reloads the reverse-listener identity when one is mounted.
    pub server_identity_reloader: Option<ServerIdentityReloader>,
    pub tls_reload_interval: Duration,
    pub quic_insecure: bool,
    pub tunnel_protocol: TunnelTransportProtocol,
    /// QUIC liveness settings applied to the reverse tunnel listener.
    pub reverse_tunnel_liveness: ReverseTunnelLiveness,
}

/// QUIC liveness settings for reverse tunnels accepted from Pylon.
///
/// QUIC peers use the smaller of their two idle timeouts, so when Pylon connects
/// directly to Stargate the Stargate value bounds how long a Pylon that vanished
/// without closing its tunnel keeps receiving requests, plus up to one keep-alive
/// interval (see `docs/tunnel-transports.md`). Behind `stargate-k8s-router` it
/// covers only the router to Stargate connection; detecting a Pylon that vanished
/// behind the router follows the router's own idle timeout. Stargate also sends
/// the keep-alive itself, so quiet but healthy tunnels stay open under the
/// shorter timeout whatever the Pylon sends.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ReverseTunnelLiveness {
    pub keep_alive_interval: Duration,
    pub max_idle_timeout: Duration,
}

impl ReverseTunnelLiveness {
    pub const DEFAULT_KEEP_ALIVE_INTERVAL: Duration = Duration::from_secs(5);
    pub const DEFAULT_MAX_IDLE_TIMEOUT: Duration = Duration::from_secs(15);
}

impl Default for ReverseTunnelLiveness {
    fn default() -> Self {
        Self {
            keep_alive_interval: Self::DEFAULT_KEEP_ALIVE_INTERVAL,
            max_idle_timeout: Self::DEFAULT_MAX_IDLE_TIMEOUT,
        }
    }
}

pub struct StreamingResponse {
    pub status: StatusCode,
    pub headers: HeaderMap,
    pub body_stream: StreamingBody,
}

#[cfg(test)]
mod control_tests;
#[cfg(test)]
mod tests;
