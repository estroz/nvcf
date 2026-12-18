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

//! Shared setup: a region of test backends behind passthrough routers, and pool-link clients.

#![allow(dead_code)]

use std::net::{Ipv4Addr, SocketAddr};
use std::time::Duration;

use quic_passthrough_poc::backend::{OP_ECHO, OP_NAME, TestBackend};
use quic_passthrough_poc::certs::TestCa;
use quic_passthrough_poc::cid::CidLayout;
use quic_passthrough_poc::client::{client_endpoint, pool_client_config};
use quic_passthrough_poc::router::BackendSpec;
use quic_passthrough_poc::server::{PassthroughRouter, RouterConfig};

pub const NAMES: [&str; 2] = ["replica-0.l2.test", "replica-1.l2.test"];

/// Installs aws-lc-rs as the process default, as Pylon and Stargate do.
pub fn install_aws_lc_rs() {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
}

pub struct Region {
    pub ca: TestCa,
    pub layout: CidLayout,
    pub backends: Vec<TestBackend>,
}

impl Region {
    /// One backend per name, server IDs 1, 2, ...
    pub async fn start(names: &[&str]) -> Self {
        let ca = TestCa::new().unwrap();
        let layout = CidLayout::default();
        let mut backends = Vec::new();
        for (index, name) in names.iter().enumerate() {
            let identity = ca.issue(&[name]).unwrap();
            backends.push(
                TestBackend::start(name, index as u64 + 1, layout, &identity)
                    .await
                    .unwrap(),
            );
        }
        Self {
            ca,
            layout,
            backends,
        }
    }

    pub fn specs(&self) -> Vec<BackendSpec> {
        self.backends
            .iter()
            .map(|backend| BackendSpec {
                name: backend.name.clone(),
                server_id: backend.server_id,
                addr: backend.addr(),
            })
            .collect()
    }

    pub async fn router(&self) -> PassthroughRouter {
        PassthroughRouter::start(RouterConfig::new(loopback(), self.specs()))
            .await
            .unwrap()
    }

    pub fn client_config(&self) -> quinn::ClientConfig {
        pool_client_config(self.ca.cert_der()).unwrap()
    }

    pub fn client(&self) -> quinn::Endpoint {
        client_endpoint(self.client_config()).unwrap()
    }
}

pub fn loopback() -> SocketAddr {
    SocketAddr::from((Ipv4Addr::LOCALHOST, 0))
}

pub async fn connect(
    client: &quinn::Endpoint,
    addr: SocketAddr,
    name: &str,
) -> anyhow::Result<quinn::Connection> {
    let connecting = client.connect(addr, name)?;
    Ok(tokio::time::timeout(Duration::from_secs(10), connecting).await??)
}

/// One request on a new stream: `op`, then `body`; returns the whole response.
pub async fn request(
    connection: &quinn::Connection,
    op: u8,
    body: &[u8],
) -> anyhow::Result<Vec<u8>> {
    let (mut send, mut recv) = connection.open_bi().await?;
    send.write_all(&[op]).await?;
    send.write_all(body).await?;
    send.finish()?;
    Ok(recv.read_to_end(1 << 20).await?)
}

pub async fn echo(connection: &quinn::Connection, body: &[u8]) -> Vec<u8> {
    request(connection, OP_ECHO, body).await.unwrap()
}

pub async fn backend_name(connection: &quinn::Connection) -> String {
    String::from_utf8(request(connection, OP_NAME, b"").await.unwrap()).unwrap()
}
