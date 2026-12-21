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
//! ([`FlowLimits`]) and new flows are rate limited per source address and in total, with
//! separate budgets for flows opened by a routed ClientHello and by a connection ID, so a
//! short-header flood cannot starve new connections. The table holds two sets with reserved
//! capacities that never evict each other (SDD 1.3, D-DEP-18; SRD SEC-L2-11, RES-01):
//!
//! - Unverified flows, at most [`FlowLimits::max_unverified_flows`] (16,384): every new flow,
//!   whether a routed ClientHello or a packet routed by its connection ID (a NAT rebinding, a
//!   failover from another router pod, or a spoofed packet) opened it. A full set evicts its own
//!   least recently active member (CLOCK). A client whose flow was evicted gets a new one with its
//!   next packet, which the backend sees as a path change (as after a rebinding).
//! - Verified flows, at most `max_flows - max_unverified_flows` (49,152): they leave only by idle
//!   timeout, never by eviction, so no flood can push an established pool tunnel off the router.
//!
//! A flow becomes verified by return routability. The router records the source connection IDs
//! of the first long-header packets the backend sends on the flow (at most
//! [`MAX_RECORDED_CIDS`]); they are the backend's own random connection IDs, which only the
//! client at the flow's address and port receives. When a later client packet on the flow carries
//! one of them as its destination connection ID, the flow is verified: the client proved it
//! receives at its address. A forged ClientHello or a spoofed short header never sees those
//! connection IDs, so it only ever makes unverified, evictable state. When the verified set is
//! full the promotion is skipped and counted, and the flow stays unverified until there is room.
//! No packet of an existing flow is ever refused.
//!
//! Design note: the SDD calls flows opened by a routed ClientHello "verified", but a ClientHello
//! proves nothing about its source address (Initial keys are public, names are not secret). This
//! module uses return routability instead, and reserves the connection-ID set's 16,384 entries for
//! all unverified flows rather than sharing one 65,536 table. Flows moved here by a router pod
//! failover see only short headers from the backend, so they stay unverified for life on the new
//! pod; the unverified set must be sized for one pod's flows, or it thrashes.
//!
//! Sizing: every flow is one connected UDP socket on an ephemeral port and one file descriptor.
//! 65,536 flows need a wider ephemeral port range than Linux's default (32768 to 60999, about
//! 28k ports; for example `net.ipv4.ip_local_port_range = 1024 65535`) and `RLIMIT_NOFILE` above
//! the flow count, or a later design that shares sockets across flows. Past either limit a new
//! flow fails to open and its datagrams count as send errors.

use std::collections::hash_map::Entry;
use std::collections::{HashMap, VecDeque};
use std::io::ErrorKind;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering::Relaxed};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use anyhow::Context;
use tokio::net::UdpSocket;
use tokio::task::JoinHandle;

use crate::bounded::TokenBucket;
use crate::cid::CidLayout;
use crate::packet::{Header, parse_header};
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

/// Backend connection IDs recorded per flow for return routability.
pub const MAX_RECORDED_CIDS: usize = 2;

// D-DEP-18 (SRD SEC-L2-11, RES-01): flow table of 65,536, reserved 49,152 verified and 16,384
// unverified.
/// Bounds on client flows.
#[derive(Clone, Copy, Debug)]
pub struct FlowLimits {
    /// Flows at once, both sets together (65,536 per router pod). Verified flows get what the
    /// unverified set does not reserve.
    pub max_flows: usize,
    /// Capacity reserved for unverified flows (16,384, the SDD's Proposed size of the
    /// connection-ID set); a full set evicts its own least recently active member. At least 1,
    /// at most `max_flows`.
    pub max_unverified_flows: usize,
    /// New flows per second (and burst) in total, per kind (ClientHello or connection ID).
    pub new_flows_per_s: f64,
    pub new_flows_burst: f64,
    /// New flows per second (and burst) per client IP address and kind. A pool host's tunnels
    /// all move at once when a router fails, so the burst must cover them.
    pub new_flows_per_s_per_source: f64,
    pub new_flows_burst_per_source: f64,
    /// A flow idle this long is closed.
    pub idle_timeout: Duration,
}

impl FlowLimits {
    /// Capacity of the unverified set.
    pub fn unverified_capacity(&self) -> usize {
        self.max_unverified_flows.clamp(1, self.max_flows.max(1))
    }

    /// Capacity of the verified set: what the unverified set leaves of `max_flows`.
    pub fn verified_capacity(&self) -> usize {
        self.max_flows.saturating_sub(self.unverified_capacity())
    }
}

impl Default for FlowLimits {
    fn default() -> Self {
        Self {
            max_flows: 65_536,
            max_unverified_flows: 16_384,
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

// D-DEP-18 (SRD SEC-L2-11): return routability, the backend connection IDs a flow's client must
// echo to be verified.
/// The backend's connection IDs seen on a flow's return path, shared by the reply task (which
/// records them) and the routing task (which matches client packets against them).
#[derive(Default)]
struct ReturnPath {
    /// Connection IDs recorded so far, 0 to [`MAX_RECORDED_CIDS`]; read without the lock.
    recorded: AtomicUsize,
    cids: Mutex<Vec<Vec<u8>>>,
}

impl ReturnPath {
    /// Records the source connection ID of a backend long-header packet, the first
    /// [`MAX_RECORDED_CIDS`] distinct ones only. Short headers carry none and are skipped.
    fn record(&self, reply: &[u8]) {
        if self.recorded.load(Relaxed) >= MAX_RECORDED_CIDS
            || reply.first().is_none_or(|first| first & 0x80 == 0)
        {
            return;
        }
        let Ok(Header::Long(header)) = parse_header(reply) else {
            return;
        };
        if header.scid.is_empty() {
            return;
        }
        let Ok(mut cids) = self.cids.lock() else {
            return;
        };
        if cids.len() < MAX_RECORDED_CIDS && !cids.iter().any(|cid| cid == header.scid) {
            cids.push(header.scid.to_vec());
            self.recorded.store(cids.len(), Relaxed);
        }
    }

    /// Whether the client datagram's destination connection ID is one the backend issued on
    /// this flow.
    fn matches(&self, datagram: &[u8]) -> bool {
        if self.recorded.load(Relaxed) == 0 {
            return false;
        }
        let Ok(cids) = self.cids.lock() else {
            return false;
        };
        match parse_header(datagram) {
            Ok(Header::Long(header)) => cids.iter().any(|cid| cid == header.dcid),
            Ok(Header::Short { dcid_and_rest }) => {
                cids.iter().any(|cid| dcid_and_rest.starts_with(cid))
            }
            _ => false,
        }
    }
}

/// One client flow towards one backend.
struct Flow {
    /// Non-blocking send handle of the flow socket (the reply task reads its tokio twin).
    send: std::net::UdpSocket,
    /// Milliseconds since router start of the last datagram in either direction.
    last_active: Arc<AtomicU64>,
    /// In the verified set (module docs); else in the unverified set.
    verified: bool,
    /// A promotion was skipped because the verified set was full (counted once per flow).
    promotion_skipped: bool,
    return_path: Arc<ReturnPath>,
    reply_task: JoinHandle<()>,
}

impl Drop for Flow {
    fn drop(&mut self) {
        self.reply_task.abort();
    }
}

/// What opens a new flow: a routed ClientHello, or a packet routed by connection ID. Each has
/// its own new-flow budgets; both open unverified flows.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
enum NewFlow {
    Handshake = 0,
    ByConnectionId = 1,
}

/// Why no flow could be had for a datagram.
#[derive(Debug, PartialEq, Eq)]
enum NoFlow {
    RateLimited,
    SocketError,
}

/// The bounded flow table: rate-limited creation, two reserved sets (module docs), CLOCK
/// eviction within the unverified set, idle expiry for both.
struct FlowTable {
    flows: HashMap<FlowKey, Flow>,
    /// Verified flows in `flows`; the rest are unverified.
    verified: usize,
    /// CLOCK queue of unverified flows: (flow, millisecond it was queued). A flow active since it
    /// was queued gets a second chance; stale keys (gone, or verified since) are skipped. Every
    /// live unverified flow has at least one entry.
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
            verified: 0,
            clock: VecDeque::new(),
            limits,
            global: [TokenBucket::new(limits.new_flows_per_s, limits.new_flows_burst, now); 2],
            per_source: HashMap::new(),
        }
    }

    fn get(&self, key: &FlowKey) -> Option<&Flow> {
        self.flows.get(key)
    }

    /// The flow for `key`. An existing flow is returned as it is, whatever `kind`: no budget is
    /// charged and nothing is promoted, and its packets are never refused. A new flow is charged
    /// `kind`'s budgets and opens unverified.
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
        // D-DEP-18 (SRD SEC-L2-11): a new flow evicts only unverified flows, never verified ones.
        while self.unverified_len() >= self.limits.unverified_capacity() {
            if !self.evict_one_unverified(now_ms) {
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

    // D-DEP-18 (SRD SEC-L2-11, RES-01): promotion to the verified set by return routability.
    /// Checks a client datagram just forwarded on the flow `key`: when the flow is unverified and
    /// the datagram's destination connection ID is one the backend sent on this flow, the flow is
    /// verified, if the verified set has room; else the skip is counted once and the flow stays
    /// unverified (a later packet retries once there is room).
    fn observe(&mut self, key: &FlowKey, datagram: &[u8], counters: &Counters) {
        let room = self.verified < self.limits.verified_capacity();
        let Some(flow) = self.flows.get_mut(key) else {
            return;
        };
        if flow.verified || (!room && flow.promotion_skipped) {
            return;
        }
        if !flow.return_path.matches(datagram) {
            return;
        }
        if room {
            flow.verified = true;
            self.verified += 1;
            counters.flows_verified.fetch_add(1, Relaxed);
        } else {
            flow.promotion_skipped = true;
            counters.promotions_skipped.fetch_add(1, Relaxed);
        }
    }

    /// Evicts the least recently active unverified flow (CLOCK approximation). False when there
    /// is none. Verified flows are never evicted.
    fn evict_one_unverified(&mut self, now_ms: u64) -> bool {
        let mut second_chances = self.clock.len();
        while let Some((key, queued_ms)) = self.clock.pop_front() {
            let Some(flow) = self.flows.get(&key) else {
                continue;
            };
            if flow.verified {
                continue;
            }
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

    /// Closes idle flows of both sets, forgets full per-source buckets and compacts the CLOCK
    /// queue.
    fn sweep(&mut self, now_ms: u64, now: Instant) {
        let idle_ms = self.limits.idle_timeout.as_millis() as u64;
        let mut verified = self.verified;
        self.flows.retain(|_, flow| {
            let keep = now_ms.saturating_sub(flow.last_active.load(Relaxed)) < idle_ms;
            if !keep && flow.verified {
                verified -= 1;
            }
            keep
        });
        self.verified = verified;
        self.per_source.retain(|_, bucket| !bucket.is_full(now));
        if self.clock.len() > 2 * self.unverified_len() + 64 {
            let flows = &self.flows;
            self.clock
                .retain(|(key, _)| flows.get(key).is_some_and(|flow| !flow.verified));
        }
    }

    fn len(&self) -> usize {
        self.flows.len()
    }

    fn verified_len(&self) -> usize {
        self.verified
    }

    fn unverified_len(&self) -> usize {
        self.flows.len() - self.verified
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
                        flows.observe(&(src, backend), datagram, &counters);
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
                flows.observe(&(src, backend), datagram, &counters);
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
    counters
        .verified_flow_entries
        .store(flows.verified_len() as u64, Relaxed);
    counters
        .unverified_flow_entries
        .store(flows.unverified_len() as u64, Relaxed);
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
    let return_path = Arc::new(ReturnPath::default());
    let reply_path = return_path.clone();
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
            reply_path.record(reply);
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
        verified: false,
        promotion_skipped: false,
        return_path,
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

    /// Limits that never rate limit, so only the table bounds decide.
    fn unlimited(max_flows: usize, max_unverified_flows: usize) -> FlowLimits {
        FlowLimits {
            max_flows,
            max_unverified_flows,
            new_flows_per_s: 1e9,
            new_flows_burst: 1e9,
            new_flows_per_s_per_source: 1e9,
            new_flows_burst_per_source: 1e9,
            ..FlowLimits::default()
        }
    }

    fn client(port: u16) -> SocketAddr {
        (Ipv4Addr::LOCALHOST, port).into()
    }

    fn key(port: u16) -> FlowKey {
        (client(port), 0)
    }

    fn open(
        flows: &mut FlowTable,
        listener: &Arc<std::net::UdpSocket>,
        counters: &Arc<Counters>,
        port: u16,
        kind: NewFlow,
    ) {
        let backend: SocketAddr = (Ipv4Addr::LOCALHOST, 9).into();
        let now = Instant::now();
        assert!(
            flows
                .get_or_open(key(port), kind, backend, listener, counters, now, now)
                .is_ok()
        );
    }

    /// A connection ID of server ID 1 in the default layout, with a random nonce.
    fn backend_cid() -> Vec<u8> {
        let mut cid = [0u8; 8];
        CidLayout::default().encode(1, &mut rand::rng(), &mut cid);
        cid.to_vec()
    }

    /// A long header packet from `scid` to `dcid` (the header is all the router reads).
    fn long_packet(dcid: &[u8], scid: &[u8]) -> Vec<u8> {
        crate::crypto::InitialProtection::new()
            .unwrap()
            .seal_client_initial(crate::packet::QUIC_V1, dcid, scid, 0, &[0x01], 1200)
            .unwrap()
    }

    fn short_packet(dcid: &[u8]) -> Vec<u8> {
        let mut packet = vec![0x40];
        packet.extend_from_slice(dcid);
        packet.extend_from_slice(&[0u8; 40]);
        packet
    }

    /// The backend replies on the flow of `port` from connection ID `cid`, as its Initial does.
    fn backend_replies(flows: &FlowTable, port: u16, cid: &[u8]) {
        let flow = flows.get(&key(port)).unwrap();
        flow.return_path.record(&long_packet(&[9; 8], cid));
    }

    fn verify(
        flows: &mut FlowTable,
        listener: &Arc<std::net::UdpSocket>,
        counters: &Arc<Counters>,
        port: u16,
    ) {
        open(flows, listener, counters, port, NewFlow::Handshake);
        let cid = backend_cid();
        backend_replies(flows, port, &cid);
        flows.observe(&key(port), &long_packet(&cid, &[4; 8]), counters);
        assert!(flows.get(&key(port)).unwrap().verified);
    }

    #[test]
    fn default_flow_limits_match_the_design() {
        // D-DEP-18 (SRD SEC-L2-11): 65,536 flows per pod: 49,152 verified, 16,384 unverified.
        let limits = FlowLimits::default();
        assert_eq!(limits.max_flows, 65_536);
        assert_eq!(limits.max_unverified_flows, 16_384);
        assert_eq!(limits.verified_capacity(), 49_152);
        assert_eq!(limits.unverified_capacity(), 16_384);
    }

    // D-DEP-18 (SRD SEC-L2-11): a forged ClientHello opens only an unverified flow, and neither a
    // spoofed short header with a well-formed server ID nor another forged ClientHello verifies
    // it: neither carries a connection ID the backend sent to the flow's address. The forged
    // flow stays evictable.
    #[tokio::test]
    async fn forged_client_hello_and_spoofed_short_header_cannot_verify() {
        let (mut flows, listener, counters) = table(unlimited(8, 3));
        // The forged ClientHello from port 1 opens a flow; the backend answers the real port 1,
        // which the spoofer does not see.
        open(&mut flows, &listener, &counters, 1, NewFlow::Handshake);
        let issued = backend_cid();
        backend_replies(&flows, 1, &issued);
        assert!(!flows.get(&key(1)).unwrap().verified);
        // Spoofed packets from port 1 with guessed connection IDs of the same server ID.
        for _ in 0..100 {
            flows.observe(&key(1), &short_packet(&backend_cid()), &counters);
            flows.observe(&key(1), &long_packet(&backend_cid(), &[4; 8]), &counters);
        }
        // Another forged ClientHello over the flow: no promotion.
        flows.observe(&key(1), &long_packet(&[3; 20], &[4; 8]), &counters);
        // The issued connection ID from another address verifies nothing: that flow's backend
        // issued nothing to it.
        open(&mut flows, &listener, &counters, 2, NewFlow::ByConnectionId);
        flows.observe(&key(2), &short_packet(&issued), &counters);
        assert_eq!(flows.verified_len(), 0);
        assert_eq!(counters.flows_verified.load(Relaxed), 0);
        // Still unverified, so new flows evict it.
        for port in 100..103 {
            open(
                &mut flows,
                &listener,
                &counters,
                port,
                NewFlow::ByConnectionId,
            );
        }
        assert!(flows.get(&key(1)).is_none());
        assert_eq!(flows.unverified_len(), 3);
    }

    // D-DEP-18 (SRD SEC-L2-11): a real handshake verifies its flow: the backend's reply
    // connection ID is recorded and the client's next packet from the same address carries it.
    #[tokio::test]
    async fn real_handshake_becomes_verified() {
        let (mut flows, listener, counters) = table(unlimited(8, 4));
        open(&mut flows, &listener, &counters, 1, NewFlow::Handshake);
        let issued = backend_cid();
        backend_replies(&flows, 1, &issued);
        // Short headers from the backend carry no source connection ID and record nothing.
        flows
            .get(&key(1))
            .unwrap()
            .return_path
            .record(&short_packet(&[4; 8]));
        assert_eq!(
            flows
                .get(&key(1))
                .unwrap()
                .return_path
                .recorded
                .load(Relaxed),
            1
        );
        // The client's Handshake packet to the backend's connection ID.
        flows.observe(&key(1), &long_packet(&issued, &[4; 8]), &counters);
        assert!(flows.get(&key(1)).unwrap().verified);
        assert_eq!((flows.verified_len(), flows.unverified_len()), (1, 0));
        assert_eq!(counters.flows_verified.load(Relaxed), 1);
        // A short header to a recorded connection ID verifies as well.
        open(&mut flows, &listener, &counters, 2, NewFlow::Handshake);
        let second = backend_cid();
        backend_replies(&flows, 2, &second);
        flows.observe(&key(2), &short_packet(&second), &counters);
        assert!(flows.get(&key(2)).unwrap().verified);
    }

    // D-DEP-18 (SRD SEC-L2-11, RES-01): a full unverified set evicts only its own members; a
    // flood of new flows never evicts a verified flow.
    #[tokio::test]
    async fn full_unverified_set_cannot_evict_verified_flows() {
        let (mut flows, listener, counters) = table(unlimited(6, 3));
        verify(&mut flows, &listener, &counters, 1);
        verify(&mut flows, &listener, &counters, 2);
        for port in 100..200 {
            let kind = if port % 2 == 0 {
                NewFlow::Handshake
            } else {
                NewFlow::ByConnectionId
            };
            open(&mut flows, &listener, &counters, port, kind);
            assert!(flows.unverified_len() <= 3);
        }
        assert_eq!((flows.verified_len(), flows.unverified_len()), (2, 3));
        assert!(flows.get(&key(1)).is_some() && flows.get(&key(2)).is_some());
        // The newest unverified flows are the ones left.
        assert!(flows.get(&key(199)).is_some());
        assert!(flows.get(&key(100)).is_none());
        assert_eq!(counters.flows_evicted.load(Relaxed), 97);
    }

    // D-DEP-18 (SRD SEC-L2-11, RES-01): a full verified set evicts nothing: a promotion is skipped
    // and counted once, the flow stays unverified, and unverified flows stay in place.
    #[tokio::test]
    async fn full_verified_set_cannot_evict_unverified_flows() {
        let limits = unlimited(4, 2);
        let (mut flows, listener, counters) = table(limits);
        assert_eq!(limits.verified_capacity(), 2);
        verify(&mut flows, &listener, &counters, 1);
        verify(&mut flows, &listener, &counters, 2);
        open(&mut flows, &listener, &counters, 3, NewFlow::Handshake);
        open(&mut flows, &listener, &counters, 4, NewFlow::ByConnectionId);
        let issued = backend_cid();
        backend_replies(&flows, 3, &issued);
        for _ in 0..3 {
            flows.observe(&key(3), &short_packet(&issued), &counters);
        }
        assert!(!flows.get(&key(3)).unwrap().verified);
        assert_eq!(counters.promotions_skipped.load(Relaxed), 1);
        assert_eq!((flows.verified_len(), flows.unverified_len()), (2, 2));
        assert!(flows.get(&key(4)).is_some());
        // Once a verified flow idles out, the skipped flow is promoted by its next packet.
        flows.get(&key(1)).unwrap().last_active.store(0, Relaxed);
        let idle_ms = limits.idle_timeout.as_millis() as u64;
        for port in [2, 3, 4] {
            flows
                .get(&key(port))
                .unwrap()
                .last_active
                .store(idle_ms, Relaxed);
        }
        let now = Instant::now();
        flows.sweep(idle_ms, now);
        assert!(flows.get(&key(1)).is_none());
        flows.observe(&key(3), &short_packet(&issued), &counters);
        assert!(flows.get(&key(3)).unwrap().verified);
        assert_eq!((flows.verified_len(), flows.unverified_len()), (2, 1));
    }

    // D-DEP-18: a packet of an existing flow is never refused, even with every budget spent.
    #[tokio::test]
    async fn existing_flow_is_never_refused() {
        let limits = FlowLimits {
            new_flows_per_s: 0.0,
            new_flows_burst: 1.0,
            ..unlimited(4, 2)
        };
        let (mut flows, listener, counters) = table(limits);
        let backend: SocketAddr = (Ipv4Addr::LOCALHOST, 9).into();
        let now = Instant::now();
        assert!(
            flows
                .get_or_open(
                    key(1),
                    NewFlow::Handshake,
                    backend,
                    &listener,
                    &counters,
                    now,
                    now
                )
                .is_ok()
        );
        assert_eq!(
            flows
                .get_or_open(
                    key(2),
                    NewFlow::Handshake,
                    backend,
                    &listener,
                    &counters,
                    now,
                    now
                )
                .err(),
            Some(NoFlow::RateLimited)
        );
        for kind in [NewFlow::Handshake, NewFlow::ByConnectionId] {
            assert!(
                flows
                    .get_or_open(key(1), kind, backend, &listener, &counters, now, now)
                    .is_ok()
            );
        }
    }
}
