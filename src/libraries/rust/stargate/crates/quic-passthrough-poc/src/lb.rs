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

//! A mini UDP passthrough load balancer: one address in front of several routers, with the
//! target switchable at runtime to simulate a cloud load balancer moving a flow (a router pod
//! failed, or the backend set changed).
//!
//! Like a cloud load balancer that preserves the client's address, it keeps one upstream socket
//! per client flow and keeps using it after a switch, so every router sees the same source
//! address for the flow. Replies from any router go back to the client from the LB's address.

use std::collections::HashMap;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering::Relaxed};

use tokio::net::UdpSocket;
use tokio::task::JoinHandle;

pub struct MiniLb {
    local_addr: SocketAddr,
    target: Arc<AtomicUsize>,
    forwarded: Arc<AtomicU64>,
    task: JoinHandle<()>,
}

impl MiniLb {
    /// Starts the LB on an ephemeral loopback port, sending to `targets[0]`.
    pub async fn start(targets: Vec<SocketAddr>) -> anyhow::Result<Self> {
        anyhow::ensure!(!targets.is_empty(), "the load balancer needs a target");
        let listener = Arc::new(UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await?);
        let local_addr = listener.local_addr()?;
        let target = Arc::new(AtomicUsize::new(0));
        let forwarded = Arc::new(AtomicU64::new(0));
        let task = tokio::spawn(run(listener, targets, target.clone(), forwarded.clone()));
        Ok(Self {
            local_addr,
            target,
            forwarded,
            task,
        })
    }

    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    /// Sends every flow's next datagrams to target `index`.
    pub fn switch_to(&self, index: usize) {
        self.target.store(index, Relaxed);
    }

    /// Client datagrams forwarded so far.
    pub fn forwarded(&self) -> u64 {
        self.forwarded.load(Relaxed)
    }
}

impl Drop for MiniLb {
    fn drop(&mut self) {
        self.task.abort();
    }
}

struct LbFlow {
    socket: Arc<UdpSocket>,
    reply_task: JoinHandle<()>,
}

impl Drop for LbFlow {
    fn drop(&mut self) {
        self.reply_task.abort();
    }
}

async fn run(
    listener: Arc<UdpSocket>,
    targets: Vec<SocketAddr>,
    target: Arc<AtomicUsize>,
    forwarded: Arc<AtomicU64>,
) {
    let mut flows: HashMap<SocketAddr, LbFlow> = HashMap::new();
    let mut buf = vec![0u8; 65_535];
    loop {
        let Ok((len, client)) = listener.recv_from(&mut buf).await else {
            continue;
        };
        let flow = match flows.get(&client) {
            Some(flow) => flow,
            None => {
                let Ok(socket) = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await else {
                    continue;
                };
                let socket = Arc::new(socket);
                let reply_socket = socket.clone();
                let reply_listener = listener.clone();
                let reply_task = tokio::spawn(async move {
                    let mut buf = vec![0u8; 65_535];
                    loop {
                        if let Ok((len, _router)) = reply_socket.recv_from(&mut buf).await {
                            let _ = reply_listener.send_to(&buf[..len], client).await;
                        }
                    }
                });
                flows.entry(client).or_insert(LbFlow { socket, reply_task })
            }
        };
        let to = targets[target.load(Relaxed) % targets.len()];
        if flow.socket.send_to(&buf[..len], to).await.is_ok() {
            forwarded.fetch_add(1, Relaxed);
        }
    }
}
