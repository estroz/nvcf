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

//! The passthrough router's I/O: one listening UDP socket for clients, and per client flow
//! (client address and backend) one UDP socket connected to the backend whose replies go back
//! to the client. The backend sees the router's flow socket as the client's address.
//!
//! One task reads the listening socket and makes every routing decision ([`RouterCore`]); one
//! task per flow relays replies. Sends never wait: a datagram that finds a full send buffer is
//! dropped and counted, so one slow backend cannot stall the routing loop.
//!
//! Flows are state that any packet with a well-formed server ID creates, so the table is bounded
//! ([`FlowLimits`]): new flows are rate limited per source address and in total, and a full
//! table evicts the least recently active flow (CLOCK). A client whose flow was evicted gets a
//! new one with its next packet, which the backend sees as a path change (as after a rebinding).
//!
//! Flows opened by a routed ClientHello (new connections) and flows opened by a connection ID
//! (rebinding, failover, and spoofed short headers) have separate rate budgets with the same
//! limits, so a short-header flood cannot starve new connections.

use std::collections::hash_map::Entry;
use std::collections::{HashMap, VecDeque};
use std::io::ErrorKind;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::time::{Duration, Instant};

use anyhow::Context;
use tokio::net::UdpSocket;
use tokio::task::JoinHandle;

use crate::bounded::TokenBucket;
use crate::cid::CidLayout;
use crate::router::{
    BackendSpec, Counters, Decision, DropReason, Limits, Route, RouterCore, RoutingTable,
};

/// Largest client datagram the router reads.
const MAX_DATAGRAM: usize = 65_535;
/// Largest backend datagram a flow relays. QUIC datagrams on a path are at most its MTU
/// (quinn's default ceiling is 1452 bytes); larger ones are truncated and fail authentication.
const MAX_FLOW_DATAGRAM: usize = 2048;
/// How often expired handshake state and idle flows are swept, with or without traffic.
const SWEEP_EVERY: Duration = Duration::from_millis(500);

/// Bounds on client flows.
#[derive(Clone, Copy, Debug)]
pub struct FlowLimits {
    /// Flows at once; a full table evicts the least recently active one.
    pub max_flows: usize,
    /// New flows per second (and burst) in total.
    pub new_flows_per_s: f64,
    pub new_flows_burst: f64,
    /// New flows per second (and burst) per client IP address. A pool host's tunnels all move
    /// at once when a router fails, so the burst must cover them.
    pub new_flows_per_s_per_source: f64,
    pub new_flows_burst_per_source: f64,
    /// A flow idle this long is closed.
    pub idle_timeout: Duration,
}

impl Default for FlowLimits {
    fn default() -> Self {
        Self {
            max_flows: 16_384,
            new_flows_per_s: 5000.0,
            new_flows_burst: 10_000.0,
            new_flows_per_s_per_source: 200.0,
            new_flows_burst_per_source: 1000.0,
            idle_timeout: Duration::from_secs(60),
        }
    }
}

#[derive(Clone, Debug)]
pub struct RouterConfig {
    pub listen: SocketAddr,
    pub layout: CidLayout,
    pub backends: Vec<BackendSpec>,
    pub limits: Limits,
    pub flows: FlowLimits,
    /// Measurement floor only: forward every datagram to the first backend without parsing it,
    /// a plain UDP relay with the same sockets and tasks as the router.
    pub plain_relay: bool,
}

impl RouterConfig {
    pub fn new(listen: SocketAddr, backends: Vec<BackendSpec>) -> Self {
        Self {
            listen,
            layout: CidLayout::default(),
            backends,
            limits: Limits::default(),
            flows: FlowLimits::default(),
            plain_relay: false,
        }
    }
}

/// A running passthrough router. Dropping it or calling [`Self::stop`] stops it at once, as a
/// crashed pod would: no draining, every socket closes.
pub struct PassthroughRouter {
    local_addr: SocketAddr,
    counters: Arc<Counters>,
    task: JoinHandle<()>,
}

impl PassthroughRouter {
    /// Binds the listening socket and starts routing on the current tokio runtime.
    pub async fn start(config: RouterConfig) -> anyhow::Result<Self> {
        let table = Arc::new(RoutingTable::new(config.backends.clone(), &config.layout)?);
        let counters = Arc::new(Counters::new(table.backends().len()));
        let core = RouterCore::new(
            table.clone(),
            config.layout,
            config.limits,
            counters.clone(),
        )?;
        let std_listener = std::net::UdpSocket::bind(config.listen)
            .with_context(|| format!("bind router listener {}", config.listen))?;
        std_listener.set_nonblocking(true)?;
        let listener_send = Arc::new(std_listener.try_clone()?);
        let listener = UdpSocket::from_std(std_listener)?;
        let local_addr = listener.local_addr()?;
        let flows = FlowTable::new(config.flows, Instant::now());
        let task = tokio::spawn(run(
            listener,
            listener_send,
            core,
            table,
            flows,
            counters.clone(),
            config.plain_relay,
        ));
        Ok(Self {
            local_addr,
            counters,
            task,
        })
    }

    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    pub fn counters(&self) -> &Arc<Counters> {
        &self.counters
    }

    /// Stops the router: the main task and every flow task end and their sockets close.
    pub fn stop(&self) {
        self.task.abort();
    }
}

impl Drop for PassthroughRouter {
    fn drop(&mut self) {
        self.task.abort();
    }
}

type FlowKey = (SocketAddr, usize);

/// One client flow towards one backend.
struct Flow {
    /// Non-blocking send handle of the flow socket (the reply task reads its tokio twin).
    send: std::net::UdpSocket,
    /// Milliseconds since router start of the last datagram in either direction.
    last_active: Arc<AtomicU64>,
    reply_task: JoinHandle<()>,
}

impl Drop for Flow {
    fn drop(&mut self) {
        self.reply_task.abort();
    }
}

/// What opens a new flow: a routed ClientHello, or a packet routed by connection ID.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
enum NewFlow {
    Handshake = 0,
    ByConnectionId = 1,
}

/// Why no flow could be had for a datagram.
enum NoFlow {
    RateLimited,
    SocketError,
}

/// The bounded flow table: rate-limited creation, CLOCK eviction of the least recently active
/// flow when full, idle expiry.
struct FlowTable {
    flows: HashMap<FlowKey, Flow>,
    /// CLOCK queue: (flow, millisecond it was queued). A flow active since it was queued gets a
    /// second chance; stale keys are skipped.
    clock: VecDeque<(FlowKey, u64)>,
    limits: FlowLimits,
    /// New-flow budgets, one per [`NewFlow`] kind.
    global: [TokenBucket; 2],
    per_source: HashMap<(IpAddr, NewFlow), TokenBucket>,
}

impl FlowTable {
    fn new(limits: FlowLimits, now: Instant) -> Self {
        Self {
            flows: HashMap::new(),
            clock: VecDeque::new(),
            limits,
            global: [TokenBucket::new(limits.new_flows_per_s, limits.new_flows_burst, now); 2],
            per_source: HashMap::new(),
        }
    }

    fn get(&self, key: &FlowKey) -> Option<&Flow> {
        self.flows.get(key)
    }

    #[allow(clippy::too_many_arguments)]
    fn get_or_open(
        &mut self,
        key: FlowKey,
        kind: NewFlow,
        backend_addr: SocketAddr,
        listener_send: &Arc<std::net::UdpSocket>,
        counters: &Arc<Counters>,
        started: Instant,
        now: Instant,
    ) -> Result<&Flow, NoFlow> {
        if self.flows.contains_key(&key) {
            return self.flows.get(&key).ok_or(NoFlow::SocketError);
        }
        // Global first, so a flood from many sources does not also fill the per-source map.
        if !self.global[kind as usize].has_token(now) {
            return Err(NoFlow::RateLimited);
        }
        let limits = self.limits;
        let bucket = self
            .per_source
            .entry((key.0.ip(), kind))
            .or_insert_with(|| {
                TokenBucket::new(
                    limits.new_flows_per_s_per_source,
                    limits.new_flows_burst_per_source,
                    now,
                )
            });
        if !bucket.take(now) {
            return Err(NoFlow::RateLimited);
        }
        self.global[kind as usize].take(now);
        let now_ms = millis_since(started, now);
        while self.flows.len() >= self.limits.max_flows {
            if !self.evict_one(now_ms) {
                break;
            }
            counters.flows_evicted.fetch_add(1, Relaxed);
        }
        let flow = open_flow(
            listener_send.clone(),
            backend_addr,
            key.0,
            counters.clone(),
            started,
        )
        .map_err(|error| {
            tracing::warn!(%error, backend = %backend_addr, "router could not open a flow socket");
            NoFlow::SocketError
        })?;
        counters.flows_opened.fetch_add(1, Relaxed);
        self.clock.push_back((key, now_ms));
        match self.flows.entry(key) {
            Entry::Vacant(entry) => Ok(entry.insert(flow)),
            Entry::Occupied(entry) => Ok(entry.into_mut()),
        }
    }

    /// Evicts the least recently active flow (CLOCK approximation). False when empty.
    fn evict_one(&mut self, now_ms: u64) -> bool {
        let mut second_chances = self.clock.len();
        while let Some((key, queued_ms)) = self.clock.pop_front() {
            let Some(flow) = self.flows.get(&key) else {
                continue;
            };
            if second_chances > 0 && flow.last_active.load(Relaxed) > queued_ms {
                second_chances -= 1;
                self.clock.push_back((key, now_ms));
                continue;
            }
            self.flows.remove(&key);
            return true;
        }
        false
    }

    /// Closes idle flows, forgets full per-source buckets and compacts the CLOCK queue.
    fn sweep(&mut self, now_ms: u64, now: Instant) {
        let idle_ms = self.limits.idle_timeout.as_millis() as u64;
        self.flows
            .retain(|_, flow| now_ms.saturating_sub(flow.last_active.load(Relaxed)) < idle_ms);
        self.per_source.retain(|_, bucket| !bucket.is_full(now));
        if self.clock.len() > 2 * self.flows.len() + 64 {
            let flows = &self.flows;
            self.clock.retain(|(key, _)| flows.contains_key(key));
        }
    }

    fn len(&self) -> usize {
        self.flows.len()
    }
}

fn millis_since(start: Instant, now: Instant) -> u64 {
    now.duration_since(start).as_millis() as u64
}

async fn run(
    listener: UdpSocket,
    listener_send: Arc<std::net::UdpSocket>,
    mut core: RouterCore,
    table: Arc<RoutingTable>,
    mut flows: FlowTable,
    counters: Arc<Counters>,
    plain_relay: bool,
) {
    let started = Instant::now();
    let mut buf = vec![0u8; MAX_DATAGRAM];
    let mut sweep = tokio::time::interval(SWEEP_EVERY);
    sweep.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    loop {
        let (len, src) = tokio::select! {
            // First, so that a flood cannot starve the sweep.
            biased;
            _ = sweep.tick() => {
                let now = Instant::now();
                core.sweep(now);
                flows.sweep(millis_since(started, now), now);
                update_gauges(&counters, &core, &flows);
                continue;
            }
            received = listener.recv_from(&mut buf) => match received {
                Ok(received) => received,
                Err(error) => {
                    // ICMP errors surface here on some platforms; they concern one peer only.
                    tracing::debug!(%error, "router listener receive error");
                    continue;
                }
            },
        };
        let now = Instant::now();
        counters.datagrams_in.fetch_add(1, Relaxed);
        counters.bytes_in.fetch_add(len as u64, Relaxed);
        let datagram = &buf[..len];
        let decision = if plain_relay {
            Decision::Forward {
                backend: 0,
                route: Route::CidShort,
            }
        } else {
            core.route(src, datagram, now)
        };
        let stamp = millis_since(started, now);
        let (backend, held, kind) = match decision {
            Decision::Forward {
                backend,
                route: Route::ServerName,
            } => (backend, Vec::new(), NewFlow::Handshake),
            Decision::Forward { backend, .. } => (backend, Vec::new(), NewFlow::ByConnectionId),
            Decision::ForwardWithHeld { backend, held } => (backend, held, NewFlow::Handshake),
            Decision::ForwardIfFlow { backend } => {
                match flows.get(&(src, backend)) {
                    Some(flow) => {
                        counters.count_route(Route::CidLong, 1);
                        forward(flow, datagram, backend, &counters, stamp);
                    }
                    None => counters.count_drop(DropReason::UnverifiedInitial, 1),
                }
                update_gauges(&counters, &core, &flows);
                continue;
            }
            Decision::Held | Decision::Drop(_) => {
                update_gauges(&counters, &core, &flows);
                continue;
            }
        };
        let backend_addr = table.backends()[backend].addr;
        match flows.get_or_open(
            (src, backend),
            kind,
            backend_addr,
            &listener_send,
            &counters,
            started,
            now,
        ) {
            Ok(flow) => {
                for earlier in &held {
                    forward(flow, earlier, backend, &counters, stamp);
                }
                forward(flow, datagram, backend, &counters, stamp);
            }
            Err(NoFlow::RateLimited) => {
                counters.count_drop(DropReason::FlowRateLimited, held.len() as u64 + 1);
            }
            Err(NoFlow::SocketError) => {
                counters
                    .send_errors
                    .fetch_add(held.len() as u64 + 1, Relaxed);
            }
        }
        update_gauges(&counters, &core, &flows);
    }
}

fn update_gauges(counters: &Counters, core: &RouterCore, flows: &FlowTable) {
    counters
        .pending_entries
        .store(core.pending() as u64, Relaxed);
    counters
        .initial_flow_entries
        .store(core.initial_flows() as u64, Relaxed);
    counters.flow_entries.store(flows.len() as u64, Relaxed);
}

/// Sends without waiting; a full send buffer drops the datagram.
fn forward(flow: &Flow, datagram: &[u8], backend: usize, counters: &Counters, stamp: u64) {
    flow.last_active.store(stamp, Relaxed);
    match flow.send.send(datagram) {
        Ok(_) => {
            counters.datagrams_to_backends.fetch_add(1, Relaxed);
            counters
                .bytes_to_backends
                .fetch_add(datagram.len() as u64, Relaxed);
            counters.count_backend(backend, 1);
        }
        Err(error) if error.kind() == ErrorKind::WouldBlock => {
            counters.count_drop(DropReason::SendBufferFull, 1);
        }
        Err(_) => {
            counters.send_errors.fetch_add(1, Relaxed);
        }
    }
}

fn open_flow(
    listener_send: Arc<std::net::UdpSocket>,
    backend: SocketAddr,
    client: SocketAddr,
    counters: Arc<Counters>,
    started: Instant,
) -> std::io::Result<Flow> {
    let bind: SocketAddr = if backend.is_ipv4() {
        (Ipv4Addr::UNSPECIFIED, 0).into()
    } else {
        (Ipv6Addr::UNSPECIFIED, 0).into()
    };
    let socket = std::net::UdpSocket::bind(bind)?;
    socket.connect(backend)?;
    socket.set_nonblocking(true)?;
    let send = socket.try_clone()?;
    let recv = UdpSocket::from_std(socket)?;
    let last_active = Arc::new(AtomicU64::new(millis_since(started, Instant::now())));
    let reply_active = last_active.clone();
    let reply_task = tokio::spawn(async move {
        let mut buf = [0u8; MAX_FLOW_DATAGRAM];
        loop {
            let len = match recv.recv(&mut buf).await {
                Ok(len) => len,
                // ICMP port unreachable from a gone backend: keep the flow until it idles out.
                Err(_) => continue,
            };
            reply_active.store(millis_since(started, Instant::now()), Relaxed);
            let reply = &buf[..len];
            match listener_send.send_to(reply, client) {
                Ok(_) => {
                    counters.datagrams_to_clients.fetch_add(1, Relaxed);
                    counters.bytes_to_clients.fetch_add(len as u64, Relaxed);
                }
                Err(error) if error.kind() == ErrorKind::WouldBlock => {
                    counters.count_drop(DropReason::SendBufferFull, 1);
                }
                Err(_) => {
                    counters.send_errors.fetch_add(1, Relaxed);
                }
            }
        }
    });
    Ok(Flow {
        send,
        last_active,
        reply_task,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn table(limits: FlowLimits) -> (FlowTable, Arc<std::net::UdpSocket>, Arc<Counters>) {
        let listener = Arc::new(std::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap());
        (
            FlowTable::new(limits, Instant::now()),
            listener,
            Arc::new(Counters::new(1)),
        )
    }

    #[tokio::test]
    async fn new_flows_are_limited_per_source_and_kind() {
        let limits = FlowLimits {
            new_flows_per_s_per_source: 0.0,
            new_flows_burst_per_source: 10.0,
            ..FlowLimits::default()
        };
        let (mut flows, listener, counters) = table(limits);
        let backend: SocketAddr = (Ipv4Addr::LOCALHOST, 9).into();
        let started = Instant::now();
        let mut opened = 0;
        for port in 1000..1100u16 {
            let src: SocketAddr = (Ipv4Addr::LOCALHOST, port).into();
            let now = Instant::now();
            if flows
                .get_or_open(
                    (src, 0),
                    NewFlow::ByConnectionId,
                    backend,
                    &listener,
                    &counters,
                    started,
                    now,
                )
                .is_ok()
            {
                opened += 1;
            }
            if port % 10 == 0 {
                flows.sweep(millis_since(started, now), now);
            }
        }
        assert_eq!(opened, 10);
        // Handshakes have their own budget.
        let src: SocketAddr = (Ipv4Addr::LOCALHOST, 2000).into();
        assert!(
            flows
                .get_or_open(
                    (src, 0),
                    NewFlow::Handshake,
                    backend,
                    &listener,
                    &counters,
                    started,
                    Instant::now(),
                )
                .is_ok()
        );
    }
}
