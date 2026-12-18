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

//! Clients as a pool proxy builds them: pool-link's `build_quic_client_config` with the process
//! default rustls provider (pool-link falls back to ring when none is installed).

use std::net::{Ipv4Addr, SocketAddr};
use std::time::Duration;

use dynamo_pool_link::client::{QuicTransportSettings, TlsTrust, build_quic_client_config};
use rustls::pki_types::CertificateDer;

/// pool-link's client configuration trusting `ca`, with pool-link's default transport.
pub fn pool_client_config(ca: CertificateDer<'static>) -> anyhow::Result<quinn::ClientConfig> {
    pool_client_config_with(ca, QuicTransportSettings::default())
}

/// pool-link's client configuration with a shorter idle timeout (tests that expect a timeout).
pub fn pool_client_config_with_idle(
    ca: CertificateDer<'static>,
    idle: Duration,
) -> anyhow::Result<quinn::ClientConfig> {
    let transport = QuicTransportSettings {
        max_idle_timeout: idle,
        keep_alive_interval: idle / 3,
        ..QuicTransportSettings::default()
    };
    pool_client_config_with(ca, transport)
}

fn pool_client_config_with(
    ca: CertificateDer<'static>,
    transport: QuicTransportSettings,
) -> anyhow::Result<quinn::ClientConfig> {
    build_quic_client_config(&TlsTrust::Roots(vec![ca]), &transport)
        .map_err(|error| anyhow::anyhow!("pool-link client config: {error}"))
}

/// A client endpoint on an ephemeral IPv4 loopback port (pool-link binds one per connection).
pub fn client_endpoint(config: quinn::ClientConfig) -> anyhow::Result<quinn::Endpoint> {
    let mut endpoint = quinn::Endpoint::client(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))?;
    endpoint.set_default_client_config(config);
    Ok(endpoint)
}

/// A fresh loopback UDP socket, for [`quinn::Endpoint::rebind`].
pub fn loopback_socket() -> std::io::Result<std::net::UdpSocket> {
    std::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
}
