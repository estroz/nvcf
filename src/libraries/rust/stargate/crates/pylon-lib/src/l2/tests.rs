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

//! Pylon's pool path end to end over real QUIC (SDD 3.5, D-PXY-01, D-PXY-05, D-PXY-06,
//! D-PXY-15; SRD PXY-01, PXY-07, PXY-08, PXY-09).
//!
//! An in-process Stargate replica ([`TestStargate`]) answers the tunnel handshake with
//! pool-link's protocol version (4) and nothing else: a version 4 pool proxy opens no control
//! stream. A relay-side reader (pool-link's `feed::FeedClient` with a recording sink) reads
//! Pylon's feed port with a token pool-link's `StaticTokenValidator` maps to the relay account,
//! in place of the TokenReview API. The full round trip through the Pylon relay to `poolState`
//! is `crates/pylon-relay/tests/relay.rs`.

use std::collections::BTreeSet;
use std::future::IntoFuture;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use dynamo_pool_link::auth::TokenProvider;
use dynamo_pool_link::client::{BackoffConfig, ReplicaTarget, TlsTrust, TunnelClientConfig};
use dynamo_pool_link::feed::{
    FeedClient, FeedClientConfig, FeedServerConfig, FeedServerTls, FeedSink, FeedState,
    ProxyEndpoint, ProxyReport, ServiceAccountName, StaticTokenValidator,
};
use dynamo_pool_link::state::ModelStatus;
use dynamo_pool_link::wire::{self, HandshakeAck, PROTOCOL_VERSION};
use parking_lot::Mutex;
use quinn::Endpoint;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use stargate_proto::pb::InferenceServerStatus;
use tokio::sync::watch;
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;

use super::{
    PYLON_BACKEND_KIND, PoolDeclaration, PoolFeed, PoolProxyConfig, PoolProxyHandle,
    StargateReplicas, start_pool_proxy,
};
use crate::quic_http_tunnel::TunnelForwardingConfig;
use crate::runtime_state::PylonRuntimeState;
use crate::stats::StartupReadiness;

const SERVER_NAME: &str = "stargate-0.us-east.l2.test";
const STARGATE_ID: &str = "us-east/stargate-0";
const REPLICA_ID: &str = "pylon-pod-uid-1";
const FEED_SERVER_NAME: &str = "pylon-pool-a.team-a.svc";
const FEED_TOKEN: &str = "relay-feed-token";
const WAIT: Duration = Duration::from_secs(10);

async fn within<T>(future: impl std::future::Future<Output = T>) -> T {
    tokio::time::timeout(WAIT, future)
        .await
        .expect("test step timed out")
}

async fn wait_until(what: &str, check: impl Fn() -> bool) {
    let waited = tokio::time::timeout(WAIT, async {
        while !check() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await;
    assert!(waited.is_ok(), "timed out waiting for {what}");
}

fn provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls::crypto::aws_lc_rs::default_provider())
}

/// A Stargate replica's QUIC listener that answers tunnel handshakes with protocol 4.
struct TestStargate {
    endpoint: Endpoint,
    cert: CertificateDer<'static>,
}

impl TestStargate {
    fn start() -> Self {
        let certified = rcgen::generate_simple_self_signed(vec![SERVER_NAME.to_owned()]).unwrap();
        let cert = certified.cert.der().clone();
        let key =
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(certified.key_pair.serialize_der()));
        let tls = rustls::ServerConfig::builder_with_provider(provider())
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![cert.clone()], key)
            .unwrap();
        let config = quinn::ServerConfig::with_crypto(Arc::new(
            quinn::crypto::rustls::QuicServerConfig::try_from(tls).unwrap(),
        ));
        let endpoint = Endpoint::server(config, "127.0.0.1:0".parse().unwrap()).unwrap();
        Self { endpoint, cert }
    }

    fn target(&self) -> ReplicaTarget {
        ReplicaTarget::new(self.endpoint.local_addr().unwrap().to_string(), SERVER_NAME)
    }

    /// A tunnel client configuration for Pylon that trusts this replica, with fast timings.
    fn client_config(&self) -> TunnelClientConfig {
        let mut config =
            TunnelClientConfig::new(REPLICA_ID, TlsTrust::Roots(vec![self.cert.clone()]));
        config.backoff = BackoffConfig {
            initial: Duration::from_millis(20),
            max: Duration::from_millis(80),
            reset_after: Duration::from_secs(60),
        };
        config.close_linger = Duration::from_millis(50);
        config
    }

    /// Accepts a tunnel and answers its handshake; returns the connection.
    async fn accept(&self) -> quinn::Connection {
        let incoming = within(self.endpoint.accept()).await.unwrap();
        let connection = within(incoming.into_future()).await.unwrap();
        let (mut send, mut recv) = within(connection.accept_bi()).await.unwrap();
        let handshake = wire::read_handshake(&mut recv).await.unwrap();
        assert_eq!(handshake.replica_id.as_deref(), Some(REPLICA_ID));
        let ack = HandshakeAck {
            accepted: true,
            reason: String::new(),
            protocol_version: PROTOCOL_VERSION,
            stargate_id: Some(STARGATE_ID.to_owned()),
            lease_ms: 30_000,
            heartbeat_ms: 1_000,
        };
        wire::write_handshake_ack(&mut send, &ack).await.unwrap();
        send.finish().unwrap();
        connection
    }
}

/// The relay side of the feed: every report and feed state, with when it arrived.
#[derive(Default)]
struct Recorder {
    reports: Mutex<Vec<(ProxyReport, Instant)>>,
    states: Mutex<Vec<FeedState>>,
}

impl FeedSink for Recorder {
    fn roster(&self, _replicas: Option<BTreeSet<String>>) {}

    fn report(&self, _replica_id: &str, report: ProxyReport) {
        self.reports.lock().push((report, Instant::now()));
    }

    fn feed_state(&self, _replica_id: &str, state: &FeedState) {
        self.states.lock().push(state.clone());
    }
}

impl Recorder {
    /// When the first report whose models all have `status` arrived.
    fn first_with(&self, status: ModelStatus) -> Option<(ProxyReport, Instant)> {
        self.reports
            .lock()
            .iter()
            .find(|(report, _)| {
                report.models.as_ref().is_some_and(|models| {
                    !models.is_empty() && models.iter().all(|model| model.status == Some(status))
                })
            })
            .cloned()
    }
}

/// A certificate for the Pylon Service's name, and the relay's trust in it.
fn feed_certificate() -> (FeedServerTls, TlsTrust) {
    let certified = rcgen::generate_simple_self_signed(vec![FEED_SERVER_NAME.to_owned()]).unwrap();
    let pem = certified.cert.pem();
    (
        FeedServerTls::from_pem(
            pem.as_bytes(),
            certified.key_pair.serialize_pem().as_bytes(),
        )
        .unwrap(),
        TlsTrust::from_pem(pem.as_bytes()).unwrap(),
    )
}

fn relay_account() -> ServiceAccountName {
    ServiceAccountName::new("team-a", "pylon-pool-a-relay")
}

/// A running Pylon pool path, with what the tests read of it.
struct Pylon {
    handle: PoolProxyHandle,
    /// The relay's trust in the feed's certificate.
    trust: TlsTrust,
    readiness: StartupReadiness,
    /// Holds the declaration file.
    _dir: tempfile::TempDir,
}

/// Pylon's pool path to `stargate`, declaring `declared`, with the engine serving `served`, and
/// a feed on a free port.
fn start_pylon(
    stargate: &TestStargate,
    declared: &[&str],
    served: &[&str],
    configure: impl FnOnce(&mut PoolProxyConfig),
) -> Pylon {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("pool.json");
    let declaration = PoolDeclaration::new(PYLON_BACKEND_KIND, declared.iter().copied());
    let names: Vec<_> = declared
        .iter()
        .map(|name| serde_json::json!({ "name": name }))
        .collect();
    std::fs::write(&path, serde_json::json!({ "models": names }).to_string()).unwrap();
    let models: Vec<String> = served.iter().map(|model| (*model).to_owned()).collect();
    let runtime_state = PylonRuntimeState::new(InferenceServerStatus::Active, &models);
    let (tls, trust) = feed_certificate();
    let mut config = PoolProxyConfig::new(
        stargate.client_config(),
        "http://127.0.0.1:9",
        path,
        declaration,
        StargateReplicas::Static(vec![stargate.target()]),
        Duration::from_secs(3),
    );
    config.declaration_poll_interval = Duration::from_millis(50);
    config.feed = Some(PoolFeed {
        config: FeedServerConfig::new(
            "127.0.0.1:0".parse::<SocketAddr>().unwrap(),
            tls,
            relay_account(),
            "replaced-by-the-tunnel",
            1,
        ),
        validator: Arc::new(StaticTokenValidator::new().with_token(FEED_TOKEN, relay_account())),
    });
    configure(&mut config);
    let readiness = StartupReadiness::default();
    let handle = start_pool_proxy(
        config,
        TunnelForwardingConfig {
            runtime_state,
            ..TunnelForwardingConfig::default()
        },
        readiness.clone(),
    )
    .unwrap();
    Pylon {
        handle,
        trust,
        readiness,
        _dir: dir,
    }
}

/// A relay-side feed reader of `handle`'s feed port with `token`.
fn read_feed(
    handle: &PoolProxyHandle,
    trust: TlsTrust,
    token: &str,
    shutdown: &CancellationToken,
) -> Arc<Recorder> {
    let mut config = FeedClientConfig::new(
        "relay-pod-uid-1",
        TokenProvider::Static(token.to_owned()),
        trust,
    );
    config.backoff = BackoffConfig {
        initial: Duration::from_millis(20),
        max: Duration::from_millis(80),
        reset_after: Duration::from_secs(60),
    };
    let client = FeedClient::new(config).unwrap();
    let recorder = Arc::new(Recorder::default());
    let (_roster_tx, roster) = watch::channel(Some(vec![ProxyEndpoint::new(
        REPLICA_ID,
        handle.feed_addr().unwrap().to_string(),
        FEED_SERVER_NAME,
    )]));
    let sink: Arc<dyn FeedSink> = recorder.clone();
    let shutdown = shutdown.clone();
    tokio::spawn(async move {
        let _roster_tx = _roster_tx;
        client.run(roster, sink, shutdown).await;
    });
    recorder
}

// D-PXY-05 (SRD PXY-08, MDL-02): not ready until a tunnel is first connected, then ready while
// the engine serves, also once the tunnel is lost (D-DSC-04). D-PXY-15 (SRD PXY-07, PRL-07): the
// feed reports the declared models this Pylon serves, under the tunnel's replica ID and
// incarnation, to the relay account only.
#[tokio::test]
async fn readiness_waits_for_a_tunnel_and_the_feed_reports_the_declared_models() {
    let stargate = TestStargate::start();
    let Pylon {
        handle,
        trust,
        readiness,
        _dir,
    } = start_pylon(
        &stargate,
        &["model-a", "model-b"],
        &["model-a", "model-c"],
        |_| {},
    );
    assert!(handle.is_declared(), "declared from the start");
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(!handle.is_ready(), "no tunnel connected yet");
    assert!(!readiness.is_ready());
    assert!(handle.is_declared());

    let connection = stargate.accept().await;
    wait_until("ready", || handle.is_ready()).await;
    assert!(handle.has_connected());
    assert!(readiness.is_ready());

    // The relay account reads the feed: the declared model this Pylon serves, active.
    let shutdown = CancellationToken::new();
    let recorder = read_feed(&handle, trust.clone(), FEED_TOKEN, &shutdown);
    wait_until("a whole report", || {
        recorder.first_with(ModelStatus::Active).is_some()
    })
    .await;
    let (report, _) = recorder.first_with(ModelStatus::Active).unwrap();
    let models: Vec<&str> = report
        .models
        .as_ref()
        .unwrap()
        .iter()
        .map(|model| model.model.as_str())
        .collect();
    assert_eq!(models, ["model-a"], "declared and served only");
    assert!(report.incarnation.is_some());
    assert!(handle.feed().unwrap().stats().accepted >= 1);

    // Any other token is refused.
    let stranger = read_feed(&handle, trust, "someone-else", &shutdown);
    wait_until("the refusal", || {
        stranger
            .states
            .lock()
            .iter()
            .any(|state| matches!(state, FeedState::Refused { .. }))
    })
    .await;
    assert!(stranger.reports.lock().is_empty());

    // D-DSC-04 (SRD DSC-09, RES-03): losing the tunnel changes nothing.
    connection.close(0u32.into(), b"test");
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(handle.is_ready());

    shutdown.cancel();
    within(handle.shutdown()).await;
    assert!(!readiness.is_ready());
}

/// An engine that answers every decision request (a non-streaming route) with one fixed body.
async fn decision_engine() -> crate::test_support::TestHttpServer {
    let router = axum::Router::new().route(
        "/v1/decisions",
        axum::routing::post(|| async {
            axum::Json(serde_json::json!({"answer": "served in the grace"}))
        }),
    );
    crate::test_support::TestHttpServer::spawn(router).await
}

/// Sends one decision request on `connection` as Stargate's raw QUIC path does; returns the
/// response status and body.
async fn decision_request(connection: &quinn::Connection) -> (u16, String) {
    let (send, recv) = within(connection.open_bi()).await.unwrap();
    let (mut send, mut recv) = (wire::SendStream::new(send), wire::RecvStream::new(recv));
    let head: reqwest::header::HeaderMap = [
        ("x-method", "POST"),
        ("x-path", "/v1/decisions"),
        ("x-request-id", "req-grace"),
        ("x-model", "model-a"),
        ("x-input-tokens", "12"),
        ("content-type", "application/json"),
    ]
    .into_iter()
    .map(|(name, value)| {
        (
            reqwest::header::HeaderName::from_static(name),
            reqwest::header::HeaderValue::from_static(value),
        )
    })
    .collect();
    send.send_header(head).await.unwrap();
    send.send_body(bytes::Bytes::from_static(br#"{"questions": []}"#))
        .await
        .unwrap();
    send.finish().unwrap();
    let mut headers = within(recv.recv_header()).await.unwrap();
    let status = headers
        .remove("x-status")
        .expect("x-status")
        .to_str()
        .unwrap()
        .parse()
        .unwrap();
    let mut body = Vec::new();
    loop {
        match within(recv.recv_body()).await.unwrap() {
            wire::RecvBodyFrame::Body(chunk) => body.extend_from_slice(&chunk),
            wire::RecvBodyFrame::End => break,
            wire::RecvBodyFrame::TrailersReady => {
                let _ = within(recv.recv_trailer()).await;
            }
        }
    }
    (status, String::from_utf8_lossy(&body).into_owned())
}

// D-PXY-06 (SRD PXY-09, MDL-09), D-PXY-15 (SRD PXY-07, PRL-10): on SIGTERM the feed reports
// every model draining first; a request Stargate sends after that, during the publish grace, is
// still served by the engine (not refused `draining`); and the tunnel drains and closes only
// after the grace, so the order is: draining reported, request served, tunnel closed.
#[tokio::test]
async fn sigterm_reports_draining_on_the_feed_before_the_tunnels_drain() {
    let stargate = TestStargate::start();
    let engine = decision_engine().await;
    let grace = Duration::from_millis(1_500);
    let engine_url = engine.as_str().to_owned();
    let Pylon {
        handle,
        trust,
        readiness,
        _dir,
    } = start_pylon(&stargate, &["model-a"], &["model-a"], move |config| {
        config.relay_publish_grace = grace;
        config.upstream_http_base_url = engine_url;
    });
    let connection = stargate.accept().await;
    wait_until("ready", || handle.is_ready()).await;
    let shutdown = CancellationToken::new();
    let recorder = read_feed(&handle, trust, FEED_TOKEN, &shutdown);
    wait_until("a report", || {
        recorder.first_with(ModelStatus::Active).is_some()
    })
    .await;

    let stopping = tokio::spawn(handle.shutdown());
    wait_until("the draining report", || {
        recorder.first_with(ModelStatus::Draining).is_some()
    })
    .await;
    let (_, draining_at) = recorder.first_with(ModelStatus::Draining).unwrap();
    assert!(!readiness.is_ready(), "readiness turns off first");
    assert!(
        connection.close_reason().is_none(),
        "the tunnel is open after the draining report"
    );

    // D-PXY-06 (SRD PXY-09): a request sent during the grace reaches the engine.
    let (status, body) = decision_request(&connection).await;
    let served_at = Instant::now();
    assert_eq!(status, 200, "{body}");
    assert!(body.contains("served in the grace"), "{body}");

    let closed = within(connection.closed()).await;
    let closed_at = Instant::now();
    assert!(draining_at < served_at && served_at < closed_at);
    assert!(
        closed_at >= draining_at + grace - Duration::from_millis(50),
        "the tunnel served through the publish grace: closed {:?} after the report ({closed:?})",
        closed_at - draining_at
    );
    let summary = within(stopping).await.unwrap();
    assert!(summary.is_some());
    shutdown.cancel();
    engine.shutdown().await;
}
