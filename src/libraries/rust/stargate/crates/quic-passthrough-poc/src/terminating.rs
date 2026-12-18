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

//! The terminating baseline: today's `stargate-k8s-router` raw QUIC path outside Kubernetes.
//!
//! It accepts the client's connection with its own certificate (it must hold a key for every
//! replica name), reads the server name, dials the replica, and relays every stream with the
//! real `stargate_forwarding::forward_quic_connection_until_shutdown`. The server and client
//! configurations are built as the router builds them (`stargate-k8s-router` `tls.rs`:
//! `stargate_tls` configs with the relay transport of `stargate_forwarding`). Only the
//! EndpointSlice lookup is replaced by a static name table.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::time::Duration;

use stargate_forwarding::{
    PeerTarget, RelayEndpointConfig, build_relay_endpoints, build_relay_transport_config,
    forward_quic_connection_until_shutdown,
};
use tokio::task::JoinHandle;

/// The router's upstream connect timeout default.
const PEER_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);

pub struct TerminatingRelay {
    endpoint: quinn::Endpoint,
    relayed: Arc<AtomicU64>,
    task: JoinHandle<()>,
}

impl TerminatingRelay {
    /// Starts the relay. `routes` maps server names to backend addresses; `cert_pem` and
    /// `key_pem` are the relay's own identity for those names; `ca_pem` is the trust for the
    /// upstream leg. A process default rustls provider must be installed (the router installs
    /// aws-lc-rs).
    pub async fn start(
        listen: SocketAddr,
        routes: HashMap<String, SocketAddr>,
        cert_pem: &str,
        key_pem: &str,
        ca_pem: &str,
    ) -> anyhow::Result<Self> {
        anyhow::ensure!(
            rustls::crypto::CryptoProvider::get_default().is_some(),
            "install a default rustls provider first (stargate_tls::install_default_crypto_provider)"
        );
        let relay_config = RelayEndpointConfig::default();
        let mut server_config = stargate_tls::build_quic_server_config_from_pem(
            cert_pem.as_bytes(),
            key_pem.as_bytes(),
            Vec::new(),
        )?;
        server_config.transport_config(build_relay_transport_config(relay_config)?);
        let client_config = stargate_tls::build_trusted_quic_client_config_with_alpn(
            ca_pem.as_bytes(),
            Vec::new(),
        )?;
        let endpoints = Arc::new(build_relay_endpoints(relay_config, client_config)?);
        let endpoint = quinn::Endpoint::server(server_config, listen)?;
        let relayed = Arc::new(AtomicU64::new(0));
        let task = tokio::spawn(accept_loop(
            endpoint.clone(),
            Arc::new(routes),
            endpoints,
            relayed.clone(),
        ));
        Ok(Self {
            endpoint,
            relayed,
            task,
        })
    }

    pub fn local_addr(&self) -> anyhow::Result<SocketAddr> {
        Ok(self.endpoint.local_addr()?)
    }

    /// Connections handed to the relay function so far.
    pub fn relayed(&self) -> u64 {
        self.relayed.load(Relaxed)
    }
}

impl Drop for TerminatingRelay {
    fn drop(&mut self) {
        self.task.abort();
        self.endpoint.close(0u32.into(), b"relay stopped");
    }
}

async fn accept_loop(
    endpoint: quinn::Endpoint,
    routes: Arc<HashMap<String, SocketAddr>>,
    endpoints: Arc<stargate_forwarding::RelayEndpoints>,
    relayed: Arc<AtomicU64>,
) {
    while let Some(incoming) = endpoint.accept().await {
        let routes = routes.clone();
        let endpoints = endpoints.clone();
        let relayed = relayed.clone();
        tokio::spawn(async move {
            let Ok(connection) = incoming.await else {
                return;
            };
            let server_name = connection
                .handshake_data()
                .and_then(|data| data.downcast::<quinn::crypto::rustls::HandshakeData>().ok())
                .and_then(|data| data.server_name);
            let Some((server_name, addr)) =
                server_name.and_then(|name| routes.get(&name).copied().map(|addr| (name, addr)))
            else {
                connection.close(0u32.into(), b"unknown server name");
                return;
            };
            relayed.fetch_add(1, Relaxed);
            let peer = PeerTarget {
                dial_addr: addr.to_string(),
                server_name,
            };
            if let Err(error) = forward_quic_connection_until_shutdown(
                connection,
                &peer,
                &endpoints,
                PEER_CONNECT_TIMEOUT,
                std::future::pending(),
            )
            .await
            {
                tracing::warn!(%error, "terminating relay failed");
            }
        });
    }
}
