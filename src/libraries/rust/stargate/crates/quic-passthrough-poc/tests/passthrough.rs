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

//! Pass/fail checks of the passthrough design (T3 to T9) with real quinn clients and backends,
//! the clients built as pool proxies build them (pool-link) with aws-lc-rs installed as Pylon
//! does. The terminating baseline is checked last.

mod common;

use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

use common::{NAMES, Region, backend_name, connect, echo, install_aws_lc_rs, loopback, request};
use quic_passthrough_poc::backend::{CLOSE_REASON, OP_CLOSE, UdpSink};
use quic_passthrough_poc::client::{
    client_endpoint, loopback_socket, pool_client_config_with_idle,
};
use quic_passthrough_poc::lb::MiniLb;
use quic_passthrough_poc::probe::PingPong;
use quic_passthrough_poc::router::{BackendSpec, DropReason, Route};
use quic_passthrough_poc::server::{PassthroughRouter, RouterConfig};
use quic_passthrough_poc::synth::{FloodShape, FloodTarget, flood_datagrams};
use quic_passthrough_poc::terminating::TerminatingRelay;
use rustls::pki_types::CertificateDer;

const PROBE_INTERVAL: Duration = Duration::from_millis(2);

fn peer_leaf(connection: &quinn::Connection) -> CertificateDer<'static> {
    let chain = connection
        .peer_identity()
        .unwrap()
        .downcast::<Vec<CertificateDer<'static>>>()
        .unwrap();
    chain[0].clone()
}

// T3: routing by name to two backends; the client verifies each backend's own certificate and
// the router holds no keys (its configuration is names, server IDs and addresses only).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn t3_routes_by_name_and_client_verifies_each_backend_certificate() {
    install_aws_lc_rs();
    let region = Region::start(&NAMES).await;
    let router = region.router().await;
    let client = region.client();
    for (index, name) in NAMES.iter().enumerate() {
        let connection = connect(&client, router.local_addr(), name).await.unwrap();
        assert_eq!(peer_leaf(&connection), region.backends[index].cert_der);
        assert_eq!(backend_name(&connection).await, *name);
        assert_eq!(echo(&connection, b"hello").await, b"hello");
    }
    let counters = router.counters().snapshot();
    assert_eq!(counters.client_hellos_routed, 2);
    assert!(counters.per_backend.iter().all(|forwarded| *forwarded > 0));
    assert_eq!(counters.total_drops(), 0);
}

// T3: a router that sends a name to the wrong replica cannot fake that replica: the client's
// certificate check fails.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn t3_misrouted_name_fails_the_client_certificate_check() {
    install_aws_lc_rs();
    let region = Region::start(&NAMES).await;
    let specs = region.specs();
    let wrong = vec![BackendSpec {
        name: NAMES[0].to_owned(),
        server_id: specs[1].server_id,
        addr: specs[1].addr,
    }];
    let router = PassthroughRouter::start(RouterConfig::new(loopback(), wrong))
        .await
        .unwrap();
    let client = region.client();
    let error = connect(&client, router.local_addr(), NAMES[0])
        .await
        .unwrap_err();
    // The client's TLS stack refuses replica-1's certificate for replica-0's name: a TLS
    // bad_certificate alert (42) as a QUIC CRYPTO_ERROR, naming both names.
    match error.downcast_ref::<quinn::ConnectionError>() {
        Some(quinn::ConnectionError::TransportError(transport)) => {
            assert_eq!(transport.code, quinn::TransportErrorCode::crypto(42));
            assert!(
                transport
                    .reason
                    .contains(&format!("certificate not valid for name \"{}\"", NAMES[0]))
                    && transport.reason.contains(NAMES[1]),
                "{}",
                transport.reason
            );
        }
        _ => panic!("expected a certificate error, got {error:?}"),
    }
}

// T4: after the handshake, every forwarded datagram was routed by the server ID in its DCID.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn t4_after_the_handshake_every_packet_is_routed_by_server_id() {
    install_aws_lc_rs();
    let region = Region::start(&NAMES).await;
    let router = region.router().await;
    let client = region.client();
    let connection = connect(&client, router.local_addr(), NAMES[1])
        .await
        .unwrap();
    // Let the last handshake packets (the client's Finished and acknowledgements) pass.
    tokio::time::sleep(Duration::from_millis(200)).await;
    let before = router.counters().snapshot();
    // D-DEP-18 (SRD SEC-L2-11): the real handshake verified its flow by return routability.
    assert_eq!(before.flows_verified, 1);
    assert_eq!(
        (before.verified_flow_entries, before.unverified_flow_entries),
        (1, 0)
    );
    for _ in 0..200 {
        assert_eq!(echo(&connection, &[7u8; 100]).await, vec![7u8; 100]);
    }
    let big = vec![1u8; 512 * 1024];
    assert_eq!(echo(&connection, &big).await, big);
    // Let the last acknowledgements pass, so routing and sending counters agree.
    tokio::time::sleep(Duration::from_millis(100)).await;
    let after = router.counters().snapshot();

    let forwarded = after.datagrams_to_backends - before.datagrams_to_backends;
    let by_short_cid = after.routed(Route::CidShort) - before.routed(Route::CidShort);
    let by_long_cid = after.routed(Route::CidLong) - before.routed(Route::CidLong);
    assert!(forwarded > 400, "only {forwarded} datagrams forwarded");
    assert_eq!(by_short_cid + by_long_cid, forwarded);
    assert_eq!(
        after.routed(Route::ServerName),
        before.routed(Route::ServerName)
    );
    assert_eq!(
        after.routed(Route::OriginalDcid),
        before.routed(Route::OriginalDcid)
    );
    assert_eq!(after.total_drops(), 0);
    // The handshake itself: the first flight by name, the rest by connection ID.
    assert!(after.routed(Route::ServerName) >= 1);
    assert!(after.routed(Route::CidLong) >= 1);
    eprintln!("T4 counters: {}", serde_json::to_string(&after).unwrap());
}

// T5: the client rebinds to a new socket mid-stream; the stream continues.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn t5_client_rebind_mid_stream_continues() {
    install_aws_lc_rs();
    let region = Region::start(&NAMES).await;
    let router = region.router().await;
    let client = region.client();
    let connection = connect(&client, router.local_addr(), NAMES[0])
        .await
        .unwrap();
    let probe = PingPong::start(&connection, PROBE_INTERVAL).await.unwrap();
    tokio::time::sleep(Duration::from_millis(300)).await;
    let backend_side = region.backends[0].connections()[0].clone();
    let path_before = backend_side.remote_address();
    let flows_before = router.counters().snapshot().flows_opened;

    let event = Instant::now();
    client.rebind(loopback_socket().unwrap()).unwrap();
    tokio::time::sleep(Duration::from_millis(500)).await;
    let report = probe.finish(event, Duration::from_secs(2)).await.unwrap();
    eprintln!("T5 rebind: {}", serde_json::to_string(&report).unwrap());

    assert!(report.continued, "{report:?}");
    assert_ne!(
        backend_side.remote_address(),
        path_before,
        "backend kept the old path"
    );
    let after = router.counters().snapshot();
    assert_eq!(after.flows_opened, flows_before + 1);
    assert_eq!(after.client_hellos_routed, 1);
    assert_eq!(echo(&connection, b"after").await, b"after");
}

async fn lb_move(stop_router_a: bool) {
    install_aws_lc_rs();
    let region = Region::start(&NAMES).await;
    let router_a = region.router().await;
    let router_b = region.router().await;
    let lb = MiniLb::start(vec![router_a.local_addr(), router_b.local_addr()])
        .await
        .unwrap();
    let client = region.client();
    let connection = connect(&client, lb.local_addr(), NAMES[1]).await.unwrap();
    let probe = PingPong::start(&connection, PROBE_INTERVAL).await.unwrap();
    tokio::time::sleep(Duration::from_millis(300)).await;
    let backend_side = region.backends[1].connections()[0].clone();
    let path_before = backend_side.remote_address();

    let event = Instant::now();
    if stop_router_a {
        router_a.stop();
    }
    lb.switch_to(1);
    tokio::time::sleep(Duration::from_millis(500)).await;
    let report = probe.finish(event, Duration::from_secs(2)).await.unwrap();
    eprintln!(
        "T6 move (router A stopped: {stop_router_a}): {}",
        serde_json::to_string(&report).unwrap()
    );

    assert!(report.continued, "{report:?}");
    assert_ne!(backend_side.remote_address(), path_before);
    assert_eq!(echo(&connection, b"after").await, b"after");
    // Let the last acknowledgements pass, so routing and sending counters agree.
    tokio::time::sleep(Duration::from_millis(100)).await;
    let b = router_b.counters().snapshot();
    assert!(b.datagrams_to_backends > 50);
    assert_eq!(b.client_hellos_routed, 0, "router B saw no handshake");
    assert_eq!(
        b.routed(Route::CidShort) + b.routed(Route::CidLong),
        b.datagrams_to_backends,
        "router B routed everything by connection ID"
    );
}

// T6: the mini load balancer moves the flow from router A to router B mid-stream (A stays up).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn t6_lb_moves_flow_to_another_router_mid_stream() {
    lb_move(false).await;
}

// T6: router A stops (as a crashed pod) and the load balancer moves the flow to router B.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn t6_router_stops_and_lb_moves_flow_mid_stream() {
    lb_move(true).await;
}

// T7: the backend closes with an application error code (pool-link's GoAway, 3); the client
// sees that exact code with no relay copying it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn t7_backend_close_code_reaches_the_client() {
    install_aws_lc_rs();
    let region = Region::start(&NAMES).await;
    let router = region.router().await;
    let client = region.client();
    let connection = connect(&client, router.local_addr(), NAMES[0])
        .await
        .unwrap();
    let _ = request(&connection, OP_CLOSE, &3u64.to_be_bytes()).await;
    let error = tokio::time::timeout(Duration::from_secs(5), connection.closed())
        .await
        .unwrap();
    match error {
        quinn::ConnectionError::ApplicationClosed(close) => {
            assert_eq!(close.error_code, quinn::VarInt::from_u32(3));
            assert_eq!(&close.reason[..], CLOSE_REASON);
        }
        other => panic!("expected an application close, got {other:?}"),
    }
}

// T8: a flood of properly protected Initials with unknown or missing names is dropped; none
// reaches a backend, and a real client still connects meanwhile. The flood's DCIDs are
// well-formed connection IDs of the sink's server ID and the sink is backend 0, so a router that
// routed these Initials by server ID (or to a default backend) would hit the sink. Other flood
// shapes are in tests/floods.rs.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn t8_initial_flood_never_reaches_a_backend() {
    install_aws_lc_rs();
    let region = Region::start(&NAMES[..1]).await;
    let sink = UdpSink::start().await.unwrap();
    let mut specs = vec![BackendSpec {
        name: "sink.l2.test".to_owned(),
        server_id: 99,
        addr: sink.addr(),
    }];
    specs.extend(region.specs());
    let router = PassthroughRouter::start(RouterConfig::new(loopback(), specs))
        .await
        .unwrap();
    let aim = FloodTarget {
        name: "sink.l2.test",
        layout: region.layout,
        server_id: 99,
    };
    let flood = Arc::new(flood_datagrams(FloodShape::UnknownName, 2000, &aim).unwrap());
    let target = router.local_addr();
    let flooder = {
        let flood = flood.clone();
        tokio::spawn(async move {
            let socket = tokio::net::UdpSocket::bind(loopback()).await.unwrap();
            // Paced in bursts so that loopback socket buffers drop little of it.
            for burst in flood.chunks(20) {
                for datagram in burst {
                    socket.send_to(datagram, target).await.unwrap();
                }
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        })
    };
    let client = region.client();
    let connection = connect(&client, router.local_addr(), NAMES[0])
        .await
        .unwrap();
    assert_eq!(echo(&connection, b"during flood").await, b"during flood");
    flooder.await.unwrap();
    tokio::time::sleep(Duration::from_millis(300)).await;

    let counters = router.counters().snapshot();
    let flood_drops = counters.dropped(DropReason::UnknownServerName)
        + counters.dropped(DropReason::MissingServerName);
    eprintln!("T8 counters: {}", serde_json::to_string(&counters).unwrap());
    assert_eq!(sink.received(), 0);
    assert_eq!(counters.per_backend[0], 0);
    // Every datagram the router received was either the real client's (forwarded) or dropped.
    // Loopback socket buffers may still lose some of the flood before the router reads it.
    assert_eq!(flood_drops, counters.total_drops());
    assert_eq!(
        flood_drops + counters.datagrams_to_backends,
        counters.datagrams_in
    );
    assert!(
        flood_drops >= 1000,
        "only {flood_drops} flood datagrams reached the router"
    );
    assert_eq!(counters.client_hellos_routed, 1);
}

// T9: a real client with an unknown name, or with no name (an IP address as server name sends
// no SNI), gets no answer: the router drops its Initials and the client times out.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn t9_unknown_or_missing_server_name_is_dropped_and_times_out() {
    install_aws_lc_rs();
    let region = Region::start(&NAMES).await;
    let router = region.router().await;
    let config =
        pool_client_config_with_idle(region.ca.cert_der(), Duration::from_secs(1)).unwrap();
    let client = client_endpoint(config).unwrap();
    for (name, reason) in [
        ("unknown.l2.test", DropReason::UnknownServerName),
        ("127.0.0.1", DropReason::MissingServerName),
    ] {
        let started = Instant::now();
        let error = client
            .connect(router.local_addr(), name)
            .unwrap()
            .await
            .unwrap_err();
        assert!(
            matches!(error, quinn::ConnectionError::TimedOut),
            "{error:?}"
        );
        assert!(started.elapsed() >= Duration::from_millis(900));
        assert!(router.counters().snapshot().dropped(reason) >= 1);
    }
    let counters = router.counters().snapshot();
    assert_eq!(counters.datagrams_to_backends, 0);
    assert!(
        region
            .backends
            .iter()
            .all(|backend| backend.connections().is_empty())
    );
}

// The T2 baseline: the terminating relay (stargate-forwarding) relays streams, and the client
// sees the relay's certificate, not the backend's.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn terminating_baseline_relays_with_its_own_certificate() {
    install_aws_lc_rs();
    let region = Region::start(&NAMES).await;
    let relay_identity = region.ca.issue(&NAMES).unwrap();
    let routes: HashMap<String, std::net::SocketAddr> = region
        .backends
        .iter()
        .map(|backend| (backend.name.clone(), backend.addr()))
        .collect();
    let relay = TerminatingRelay::start(
        loopback(),
        routes,
        &relay_identity.cert_pem,
        &relay_identity.key_pem,
        &region.ca.cert_pem(),
    )
    .await
    .unwrap();
    let client = region.client();
    let connection = connect(&client, relay.local_addr().unwrap(), NAMES[1])
        .await
        .unwrap();
    assert_eq!(backend_name(&connection).await, NAMES[1]);
    assert_eq!(echo(&connection, b"relayed").await, b"relayed");
    assert_eq!(peer_leaf(&connection), relay_identity.cert_der);
    assert_ne!(peer_leaf(&connection), region.backends[1].cert_der);
    assert_eq!(relay.relayed(), 1);
}
