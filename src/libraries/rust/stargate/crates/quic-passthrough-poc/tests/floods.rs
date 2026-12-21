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

//! Flood shapes beyond T8 (review follow-up): the router must keep serving a real client during
//! each flood, and backends must receive nothing, or a bounded amount where forwarding is by
//! design. Every flood aims at a counting sink backend through well-formed connection IDs of the
//! sink's server ID. On loopback every sender, flood and real client alike, has the source
//! address 127.0.0.1, so the per-source bounds apply to the flood and the client together.

mod common;

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering::Relaxed};
use std::time::{Duration, Instant};

use common::{NAMES, Region, connect, echo, install_aws_lc_rs, loopback};
use quic_passthrough_poc::backend::UdpSink;
use quic_passthrough_poc::probe::PingPong;
use quic_passthrough_poc::router::{BackendSpec, DropReason, Limits};
use quic_passthrough_poc::server::{FlowLimits, PassthroughRouter, RouterConfig};
use quic_passthrough_poc::synth::{
    FloodShape, FloodTarget, flood_datagrams, spoofed_short_headers,
};
use tokio::task::JoinHandle;

const SINK: &str = "sink.l2.test";
const SINK_ID: u64 = 99;

struct Setup {
    region: Region,
    sink: UdpSink,
    router: PassthroughRouter,
}

impl Setup {
    /// One real backend (NAMES[0]) and the sink, behind a router built from `config`.
    async fn start(configure: impl FnOnce(&mut RouterConfig)) -> Self {
        install_aws_lc_rs();
        let region = Region::start(&NAMES[..1]).await;
        let sink = UdpSink::start().await.unwrap();
        let mut specs = vec![BackendSpec {
            name: SINK.to_owned(),
            server_id: SINK_ID,
            addr: sink.addr(),
        }];
        specs.extend(region.specs());
        let mut config = RouterConfig::new(loopback(), specs);
        configure(&mut config);
        let router = PassthroughRouter::start(config).await.unwrap();
        Self {
            region,
            sink,
            router,
        }
    }

    fn aim(&self) -> FloodTarget<'static> {
        FloodTarget {
            name: SINK,
            layout: self.region.layout,
            server_id: SINK_ID,
        }
    }

    /// New connections to the real backend during the flood: each must complete within 1 s
    /// and echo.
    async fn real_clients_connect(&self, count: usize) {
        for attempt in 0..count {
            let client = self.region.client();
            let started = Instant::now();
            let connection = tokio::time::timeout(
                Duration::from_secs(1),
                connect(&client, self.router.local_addr(), NAMES[0]),
            )
            .await
            .unwrap_or_else(|_| panic!("connection {attempt} took over 1 s during the flood"))
            .unwrap();
            eprintln!(
                "  real client {attempt} connected in {:?}",
                started.elapsed()
            );
            assert_eq!(echo(&connection, b"during flood").await, b"during flood");
            connection.close(0u32.into(), b"done");
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    }
}

/// Sends `datagrams` once, `per_ms` per millisecond, opening a new source socket every
/// `per_source` datagrams when given.
struct Flood {
    stop: Arc<AtomicBool>,
    sent: Arc<AtomicU64>,
    task: JoinHandle<()>,
}

impl Flood {
    fn start(
        datagrams: Vec<Vec<u8>>,
        target: SocketAddr,
        per_ms: usize,
        per_source: Option<usize>,
    ) -> Self {
        let stop = Arc::new(AtomicBool::new(false));
        let sent = Arc::new(AtomicU64::new(0));
        let task = {
            let stop = stop.clone();
            let sent = sent.clone();
            tokio::spawn(async move {
                let mut socket = std::net::UdpSocket::bind(loopback()).unwrap();
                let mut ticker = tokio::time::interval(Duration::from_millis(1));
                for (index, datagram) in datagrams.iter().enumerate() {
                    if stop.load(Relaxed) {
                        break;
                    }
                    if index % per_ms == 0 {
                        ticker.tick().await;
                    }
                    if let Some(every) = per_source
                        && index > 0
                        && index % every == 0
                    {
                        socket = std::net::UdpSocket::bind(loopback()).unwrap();
                    }
                    if socket.send_to(datagram, target).is_ok() {
                        sent.fetch_add(1, Relaxed);
                    }
                }
            })
        };
        Self { stop, sent, task }
    }

    async fn finish(self) -> u64 {
        self.stop.store(true, Relaxed);
        let _ = self.task.await;
        self.sent.load(Relaxed)
    }
}

// Half ClientHellos (the first of two Initials, never completed) used to fill the table of
// incomplete ClientHellos and then lock out every new handshake.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn half_hello_flood_does_not_lock_out_new_handshakes() {
    let setup = Setup::start(|_| {}).await;
    let datagrams = flood_datagrams(FloodShape::HalfHello, 20_000, &setup.aim()).unwrap();
    let flood = Flood::start(datagrams, setup.router.local_addr(), 10, None);
    tokio::time::sleep(Duration::from_millis(500)).await;
    setup.real_clients_connect(3).await;
    let sent = flood.finish().await;
    tokio::time::sleep(Duration::from_millis(200)).await;
    let counters = setup.router.counters().snapshot();
    eprintln!(
        "half-hello flood: sent {sent}, counters {}",
        serde_json::to_string(&counters).unwrap()
    );
    assert_eq!(setup.sink.received(), 0);
    assert!(counters.pending_entries <= Limits::default().max_pending_per_source as u64);
    assert!(counters.dropped(DropReason::PendingEvicted) > 1000);
}

// Valid-name Initials are forwarded by design (the router cannot tell them from real clients);
// the router must keep serving others, and its handshake state stays bounded.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn valid_name_flood_keeps_serving_and_stays_bounded() {
    let setup = Setup::start(|_| {}).await;
    let datagrams = flood_datagrams(FloodShape::ValidName, 20_000, &setup.aim()).unwrap();
    let flood = Flood::start(datagrams, setup.router.local_addr(), 10, None);
    tokio::time::sleep(Duration::from_millis(500)).await;
    setup.real_clients_connect(3).await;
    let sent = flood.finish().await;
    tokio::time::sleep(Duration::from_millis(200)).await;
    let counters = setup.router.counters().snapshot();
    eprintln!(
        "valid-name flood: sent {sent}, sink {}, counters {}",
        setup.sink.received(),
        serde_json::to_string(&counters).unwrap()
    );
    let limits = Limits::default();
    assert!(counters.initial_flow_entries <= limits.max_initial_flows_per_source as u64);
    assert!(counters.initial_flows_evicted > 0);
    // Forwarded by design, at most once each; one flow carries them all.
    assert!(setup.sink.received() <= sent);
    assert!(counters.per_backend[0] <= sent);
    assert!(counters.flows_opened <= 1 + 3 + 1);
    // D-DEP-18 (SRD SEC-L2-11): the forged ClientHellos' flow never echoed a backend connection
    // ID, so only the three real handshakes were verified.
    assert_eq!(counters.flows_verified, 3);
    assert_eq!(counters.verified_flow_entries, 3);
}

// Initials that do not open but carry a well-formed server ID: without a flow or a recent first
// flight from that client to that backend they are dropped, and the real client's own later
// Initials (which do not open either) still pass.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn undecryptable_initials_with_a_server_id_are_dropped() {
    let setup = Setup::start(|_| {}).await;
    let datagrams =
        flood_datagrams(FloodShape::UndecryptableWithServerId, 5000, &setup.aim()).unwrap();
    let flood = Flood::start(datagrams, setup.router.local_addr(), 10, None);
    tokio::time::sleep(Duration::from_millis(200)).await;
    setup.real_clients_connect(3).await;
    let sent = flood.finish().await;
    tokio::time::sleep(Duration::from_millis(200)).await;
    let counters = setup.router.counters().snapshot();
    eprintln!(
        "undecryptable flood: sent {sent}, counters {}",
        serde_json::to_string(&counters).unwrap()
    );
    assert_eq!(setup.sink.received(), 0);
    assert_eq!(counters.per_backend[0], 0);
    assert!(counters.dropped(DropReason::UnverifiedInitial) >= sent * 9 / 10);
}

// Short headers with a well-formed server ID from ever new source addresses: each would create a
// flow (socket, task, buffer). New flows are rate limited, the table is bounded, and new flows
// live in an unverified set that evicts only its own members, so an active client's flow,
// verified by return routability, survives.
// D-DEP-18 (SRD SEC-L2-11, RES-01): the unverified set stays within its bound, spoofed short
// headers verify nothing, and they cannot evict a verified flow.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn spoofed_short_headers_create_bounded_flow_state() {
    let flows = FlowLimits {
        max_flows: 64,
        max_unverified_flows: 32,
        new_flows_per_s_per_source: 500.0,
        new_flows_burst_per_source: 200.0,
        ..FlowLimits::default()
    };
    let setup = Setup::start(|config| config.flows = flows).await;
    let packets = spoofed_short_headers(4000, setup.region.layout, SINK_ID, 1200);
    let client = setup.region.client();
    let connection = connect(&client, setup.router.local_addr(), NAMES[0])
        .await
        .unwrap();
    let probe = PingPong::start(&connection, Duration::from_millis(2))
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(200)).await;

    let started = Instant::now();
    let event = Instant::now();
    let flood = Flood::start(packets, setup.router.local_addr(), 4, Some(2));
    // New connections have their own new-flow budget, so they get through while the spoofed
    // sources (same address on loopback) are being refused.
    tokio::time::sleep(Duration::from_millis(400)).await;
    setup.real_clients_connect(2).await;
    tokio::time::sleep(Duration::from_millis(500)).await;
    let sent = flood.finish().await;
    let elapsed = started.elapsed().as_secs_f64();
    let report = probe.finish(event, Duration::from_secs(2)).await.unwrap();
    assert_eq!(echo(&connection, b"after flood").await, b"after flood");
    let counters = setup.router.counters().snapshot();
    eprintln!(
        "spoofed short headers: sent {sent} from {} sources in {elapsed:.2} s, sink {}, probe {}, counters {}",
        sent / 2,
        setup.sink.received(),
        serde_json::to_string(&report).unwrap(),
        serde_json::to_string(&counters).unwrap()
    );
    // The active client's stream went on, on its own flow.
    assert!(report.continued, "{report:?}");
    assert!(report.max_gap_after_ms < 100.0, "{report:?}");
    // New flows by connection ID: the per-source burst plus its rate over the flood; plus the
    // real clients' own handshake flows.
    let allowed =
        flows.new_flows_burst_per_source + flows.new_flows_per_s_per_source * elapsed + 10.0;
    assert!(
        (counters.flows_opened as f64) <= allowed,
        "{} flows opened",
        counters.flows_opened
    );
    assert!(counters.flow_entries <= flows.max_flows as u64);
    assert!(counters.unverified_flow_entries <= flows.max_unverified_flows as u64);
    // Only the probe and the two real clients completed handshakes.
    assert!(counters.verified_flow_entries >= 1 && counters.flows_verified <= 3);
    assert!(counters.flows_evicted > 0);
    assert!(counters.dropped(DropReason::FlowRateLimited) > 0);
    // Every spoofed datagram was refused or carried by an admitted flow (each source sends two;
    // the OS reuses ports of closed sockets, so a flow can carry a few more), and the sink got
    // only what the router forwarded to it.
    let forwarded = counters.per_backend[0];
    let refused = counters.dropped(DropReason::FlowRateLimited);
    assert!(forwarded + refused <= sent && forwarded + refused >= sent * 95 / 100);
    assert!(setup.sink.received() <= forwarded);
    assert!(
        forwarded < sent / 2,
        "{forwarded} of {sent} spoofed datagrams forwarded"
    );
}
