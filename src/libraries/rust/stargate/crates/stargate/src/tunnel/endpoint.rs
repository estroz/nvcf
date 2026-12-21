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

use anyhow::{Context, Result};
use quinn::ClientConfig;

use stargate_protocol::TunnelTransportProtocol;

use super::ReverseTunnelLiveness;

pub(super) fn build_client_config(
    cert_pem: Option<&[u8]>,
    insecure: bool,
    tunnel_protocol: TunnelTransportProtocol,
) -> Result<ClientConfig> {
    stargate_tls::build_quic_client_config(
        cert_pem,
        insecure,
        tunnel_protocol.alpn_protocols(),
        "TLS cert required when --quic-insecure is not set",
    )
}

/// Builds a reverse-listener QUIC server config for one fixed identity (tests).
///
/// The listener itself uses [`build_server_config_with_resolver`]; this applies the same
/// liveness settings to a fixed identity.
#[cfg(test)]
pub(super) fn build_server_config(
    tls_identity: &stargate_tls::ServerTlsIdentity,
    tunnel_protocol: TunnelTransportProtocol,
    liveness: ReverseTunnelLiveness,
) -> Result<quinn::ServerConfig> {
    let mut config =
        stargate_tls::build_quic_server_config(tls_identity, tunnel_protocol.alpn_protocols())?;
    config.transport_config(reverse_listener_transport(liveness)?);
    Ok(config)
}

// D-SEC-02 (SRD SEC-L2-02, PSA-01): the listener's certificate comes from a resolver that the TLS
// reload task updates, so a renewed certificate file needs no restart and no new server config.
/// Builds the reverse listener's QUIC server config around a certificate resolver.
///
/// The config is built once: a reload swaps the certified key inside `resolver`, so the ALPN
/// and liveness settings set here hold for every connection, before and after a rotation.
pub(super) fn build_server_config_with_resolver(
    resolver: Arc<stargate_tls::ReloadingCertResolver>,
    tunnel_protocol: TunnelTransportProtocol,
    liveness: ReverseTunnelLiveness,
) -> Result<quinn::ServerConfig> {
    let mut config = stargate_tls::build_quic_server_config_with_resolver(
        resolver,
        tunnel_protocol.alpn_protocols(),
    )?;
    config.transport_config(reverse_listener_transport(liveness)?);
    Ok(config)
}

/// Builds a QUIC client config that verifies peers with `verifier` (a trust that reloads).
pub(super) fn build_client_config_with_verifier(
    verifier: Arc<stargate_tls::ReloadingTrustVerifier>,
    tunnel_protocol: TunnelTransportProtocol,
) -> Result<ClientConfig> {
    stargate_tls::build_quic_client_config_with_verifier(verifier, tunnel_protocol.alpn_protocols())
}

fn reverse_listener_transport(
    liveness: ReverseTunnelLiveness,
) -> Result<Arc<quinn::TransportConfig>> {
    let mut transport = quinn::TransportConfig::default();
    transport.max_idle_timeout(Some(
        liveness
            .max_idle_timeout
            .try_into()
            .context("reverse tunnel max idle timeout must fit QUIC transport parameters")?,
    ));
    transport.keep_alive_interval(Some(liveness.keep_alive_interval));
    Ok(Arc::new(transport))
}
