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

//! A test backend standing in for a Stargate replica: a quinn server with its own certificate
//! and the QUIC-LB connection ID generator, running a small stream service.
//!
//! Every bidirectional stream starts with one opcode byte:
//!
//! - [`OP_ECHO`]: reads the request to its end, writes it back, finishes.
//! - [`OP_PINGPONG`]: copies the stream back as it arrives, until the client finishes.
//! - [`OP_DOWNLOAD`]: writes data until the client stops the stream or the connection ends.
//! - [`OP_UPLOAD`]: reads until the client finishes, then writes the byte count (u64 BE).
//! - [`OP_CLOSE`]: reads a u64 BE code and closes the connection with that application code.
//! - [`OP_NAME`]: writes the backend's name.

use std::net::{Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::Context;
use rustls::pki_types::CertificateDer;
use tokio::task::JoinHandle;

use crate::certs::Identity;
use crate::cid::{CidLayout, endpoint_config};

pub const OP_ECHO: u8 = b'E';
pub const OP_PINGPONG: u8 = b'P';
pub const OP_DOWNLOAD: u8 = b'S';
pub const OP_UPLOAD: u8 = b'R';
pub const OP_CLOSE: u8 = b'C';
pub const OP_NAME: u8 = b'N';

/// Reason sent with an [`OP_CLOSE`] close.
pub const CLOSE_REASON: &[u8] = b"backend closing";

/// A rustls server configuration as Stargate builds it: aws-lc-rs (what Stargate installs),
/// TLS 1.3, no ALPN (raw QUIC).
pub fn server_config(identity: &Identity) -> anyhow::Result<quinn::ServerConfig> {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let tls = rustls::ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_no_client_auth()
        .with_single_cert(vec![identity.cert_der.clone()], identity.private_key())?;
    let crypto = quinn::crypto::rustls::QuicServerConfig::try_from(tls)?;
    let mut config = quinn::ServerConfig::with_crypto(Arc::new(crypto));
    // Stargate's reverse listener liveness (5 s keep-alive, 15 s idle) and a large stream limit.
    let mut transport = quinn::TransportConfig::default();
    transport.keep_alive_interval(Some(Duration::from_secs(5)));
    transport.max_idle_timeout(Some(quinn::IdleTimeout::try_from(Duration::from_secs(15))?));
    transport.max_concurrent_bidi_streams(16_384u32.into());
    config.transport_config(Arc::new(transport));
    Ok(config)
}

/// A running test backend.
pub struct TestBackend {
    pub name: String,
    pub server_id: u64,
    pub cert_der: CertificateDer<'static>,
    endpoint: quinn::Endpoint,
    connections: Arc<Mutex<Vec<quinn::Connection>>>,
    task: JoinHandle<()>,
}

impl TestBackend {
    /// Starts a backend for `name` with `server_id` on an ephemeral loopback port.
    pub async fn start(
        name: &str,
        server_id: u64,
        layout: CidLayout,
        identity: &Identity,
    ) -> anyhow::Result<Self> {
        let socket = std::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))?;
        let endpoint = quinn::Endpoint::new(
            endpoint_config(layout, server_id)?,
            Some(server_config(identity)?),
            socket,
            quinn::default_runtime().context("no async runtime")?,
        )?;
        let connections = Arc::new(Mutex::new(Vec::new()));
        let task = tokio::spawn(accept_loop(
            endpoint.clone(),
            Arc::from(name),
            connections.clone(),
        ));
        Ok(Self {
            name: name.to_owned(),
            server_id,
            cert_der: identity.cert_der.clone(),
            endpoint,
            connections,
            task,
        })
    }

    pub fn addr(&self) -> SocketAddr {
        self.endpoint
            .local_addr()
            .unwrap_or(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
    }

    /// Connections accepted so far (closed ones included).
    pub fn connections(&self) -> Vec<quinn::Connection> {
        self.connections
            .lock()
            .map(|connections| connections.clone())
            .unwrap_or_default()
    }

    /// UDP datagrams and bytes the backend sent and received, over all its connections.
    pub fn udp_totals(&self) -> UdpTotals {
        let mut totals = UdpTotals::default();
        for connection in self.connections() {
            totals.add(&connection.stats());
        }
        totals
    }
}

impl Drop for TestBackend {
    fn drop(&mut self) {
        self.task.abort();
        self.endpoint.close(0u32.into(), b"backend stopped");
    }
}

/// Summed UDP statistics of some quinn connections.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct UdpTotals {
    pub tx_datagrams: u64,
    pub tx_bytes: u64,
    pub rx_datagrams: u64,
    pub rx_bytes: u64,
}

impl UdpTotals {
    pub fn add(&mut self, stats: &quinn::ConnectionStats) {
        self.tx_datagrams += stats.udp_tx.datagrams;
        self.tx_bytes += stats.udp_tx.bytes;
        self.rx_datagrams += stats.udp_rx.datagrams;
        self.rx_bytes += stats.udp_rx.bytes;
    }

    pub fn since(self, earlier: UdpTotals) -> UdpTotals {
        UdpTotals {
            tx_datagrams: self.tx_datagrams.saturating_sub(earlier.tx_datagrams),
            tx_bytes: self.tx_bytes.saturating_sub(earlier.tx_bytes),
            rx_datagrams: self.rx_datagrams.saturating_sub(earlier.rx_datagrams),
            rx_bytes: self.rx_bytes.saturating_sub(earlier.rx_bytes),
        }
    }
}

async fn accept_loop(
    endpoint: quinn::Endpoint,
    name: Arc<str>,
    connections: Arc<Mutex<Vec<quinn::Connection>>>,
) {
    while let Some(incoming) = endpoint.accept().await {
        let name = name.clone();
        let connections = connections.clone();
        tokio::spawn(async move {
            let Ok(connection) = incoming.await else {
                return;
            };
            if let Ok(mut list) = connections.lock() {
                list.push(connection.clone());
            }
            while let Ok(stream) = connection.accept_bi().await {
                let connection = connection.clone();
                let name = name.clone();
                tokio::spawn(async move {
                    let _ = serve_stream(connection, name, stream).await;
                });
            }
        });
    }
}

async fn serve_stream(
    connection: quinn::Connection,
    name: Arc<str>,
    (mut send, mut recv): (quinn::SendStream, quinn::RecvStream),
) -> anyhow::Result<()> {
    let mut op = [0u8; 1];
    recv.read_exact(&mut op).await?;
    match op[0] {
        OP_ECHO => {
            let body = recv.read_to_end(1 << 20).await?;
            send.write_all(&body).await?;
            send.finish()?;
        }
        OP_PINGPONG => {
            tokio::io::copy(&mut recv, &mut send).await?;
            send.finish()?;
        }
        OP_DOWNLOAD => {
            let chunk = vec![0x5au8; 64 * 1024];
            while send.write_all(&chunk).await.is_ok() {}
        }
        OP_UPLOAD => {
            let mut buf = vec![0u8; 64 * 1024];
            let mut total = 0u64;
            while let Some(read) = recv.read(&mut buf).await? {
                total += read as u64;
            }
            send.write_all(&total.to_be_bytes()).await?;
            send.finish()?;
        }
        OP_CLOSE => {
            let mut code = [0u8; 8];
            recv.read_exact(&mut code).await?;
            connection.close(
                quinn::VarInt::from_u64(u64::from_be_bytes(code))?,
                CLOSE_REASON,
            );
        }
        OP_NAME => {
            send.write_all(name.as_bytes()).await?;
            send.finish()?;
        }
        other => anyhow::bail!("unknown opcode {other}"),
    }
    Ok(())
}

/// A raw UDP socket that counts what reaches it: a backend address for flood tests, where
/// nothing may arrive.
pub struct UdpSink {
    addr: SocketAddr,
    received: Arc<AtomicU64>,
    task: JoinHandle<()>,
}

impl UdpSink {
    pub async fn start() -> anyhow::Result<Self> {
        let socket = tokio::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await?;
        let addr = socket.local_addr()?;
        let received = Arc::new(AtomicU64::new(0));
        let counter = received.clone();
        let task = tokio::spawn(async move {
            let mut buf = vec![0u8; 65_535];
            while socket.recv_from(&mut buf).await.is_ok() {
                counter.fetch_add(1, Relaxed);
            }
        });
        Ok(Self {
            addr,
            received,
            task,
        })
    }

    pub fn addr(&self) -> SocketAddr {
        self.addr
    }

    pub fn received(&self) -> u64 {
        self.received.load(Relaxed)
    }
}

impl Drop for UdpSink {
    fn drop(&mut self) {
        self.task.abort();
    }
}
