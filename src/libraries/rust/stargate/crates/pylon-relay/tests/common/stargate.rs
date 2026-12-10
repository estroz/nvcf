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

//! An in-process Stargate replica for the relay tests (SDD 3.6, D-PRL-09; D-API-05): a quinn
//! server with a test certificate that answers the tunnel handshake with pool-link's protocol
//! version (4) and, on a relay's control stream, follows the frame rules pool-link's own relay
//! tests use (nvcf `tunnel/reverse/control.rs`, extended for version 4), simplified:
//!
//! - every frame is acked in order with the highest revision applied;
//! - a `poolHello` makes the relay a member; its ack carries `joined` when it was not one (Q-12);
//! - a `poolState` from a non-member is refused with "not a member: send poolHello first";
//! - `withdraw` ends the membership;
//! - `tokenRefresh` is accepted.
//!
//! It checks no rights or tokens and keeps every frame for the test to read. A pool proxy's
//! tunnel (Pylon's, in the feed round trip) only gets its handshake answered.
//!
//! Compatibility kept: the Dynamo relay's test Stargate (ai-dynamo/dynamo
//! `lib/global/l2-relay/tests/common/stargate.rs`), with the workspace's TLS provider (aws-lc-rs).

use std::future::IntoFuture;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use dynamo_pool_link::client::{BackoffConfig, ReplicaTarget, TlsTrust, TunnelClientConfig};
use dynamo_pool_link::wire::control::{
    Ack, ControlFrame, PoolHello, PoolState, read_control_frame, write_control_frame,
};
use dynamo_pool_link::wire::{self, HandshakeAck, PROTOCOL_VERSION};
use quinn::Endpoint;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use tokio::sync::watch;

/// The Stargate replica's name: its certificate's and the client's SNI.
pub const SERVER_NAME: &str = "stargate-0.us-east.l2.test";
/// The Stargate ID the handshake ack names.
pub const STARGATE_ID: &str = "us-east/stargate-0";
/// How long a test step may take.
pub const WAIT: Duration = Duration::from_secs(10);

/// Bounds `future` by [`WAIT`].
pub async fn within<T>(future: impl std::future::Future<Output = T>) -> T {
    tokio::time::timeout(WAIT, future)
        .await
        .expect("test step timed out")
}

/// A Stargate replica's QUIC listener.
pub struct TestStargate {
    pub endpoint: Endpoint,
    cert: CertificateDer<'static>,
}

impl TestStargate {
    /// A replica with a self-signed certificate for [`SERVER_NAME`].
    pub fn start() -> Self {
        let certified = rcgen::generate_simple_self_signed(vec![SERVER_NAME.to_owned()]).unwrap();
        let cert = certified.cert.der().clone();
        let key =
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(certified.key_pair.serialize_der()));
        let tls = rustls::ServerConfig::builder_with_provider(Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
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

    pub fn addr(&self) -> SocketAddr {
        self.endpoint.local_addr().unwrap()
    }

    pub fn target(&self) -> ReplicaTarget {
        ReplicaTarget::new(self.addr().to_string(), SERVER_NAME)
    }

    /// A tunnel client configuration for `replica_id` that trusts this replica, with fast
    /// timings.
    pub fn client_config(&self, replica_id: &str) -> TunnelClientConfig {
        let mut config =
            TunnelClientConfig::new(replica_id, TlsTrust::Roots(vec![self.cert.clone()]));
        config.backoff = BackoffConfig {
            initial: Duration::from_millis(20),
            max: Duration::from_millis(80),
            reset_after: Duration::from_secs(60),
        };
        config.drain_timeout = Duration::from_secs(2);
        config.close_linger = Duration::from_millis(50);
        config
    }

    /// Accepts a tunnel and answers its handshake.
    pub async fn accept(&self) -> quinn::Connection {
        let incoming = within(self.endpoint.accept()).await.unwrap();
        let connection = within(incoming.into_future()).await.unwrap();
        let (mut send, mut recv) = within(connection.accept_bi()).await.unwrap();
        wire::read_handshake(&mut recv).await.unwrap();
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

/// Stargate's side of a relay's control stream; see the module docs.
pub struct ControlPeer {
    frames: Arc<Mutex<Vec<ControlFrame>>>,
    received: watch::Receiver<usize>,
}

impl ControlPeer {
    /// Accepts the control stream the relay opens on `connection` and answers it.
    pub async fn accept(connection: &quinn::Connection) -> Self {
        let (mut send, mut recv) = within(connection.accept_bi()).await.unwrap();
        let frames = Arc::new(Mutex::new(Vec::new()));
        let (received_tx, received) = watch::channel(0usize);
        let log = frames.clone();
        tokio::spawn(async move {
            let (mut member, mut revision) = (false, 0u64);
            while let Ok(Some(frame)) = read_control_frame(&mut recv).await {
                let mut joined = false;
                let rejected = match &frame {
                    ControlFrame::PoolHello(hello) => {
                        joined = !member;
                        member = true;
                        revision = revision.max(hello.revision);
                        None
                    }
                    ControlFrame::PoolState(state) if member => {
                        revision = revision.max(state.revision);
                        None
                    }
                    ControlFrame::PoolState(_) | ControlFrame::StateUpdate(_) => {
                        Some("not a member: send poolHello first".to_owned())
                    }
                    ControlFrame::Withdraw(_) => {
                        member = false;
                        None
                    }
                    ControlFrame::TokenRefresh(_) => None,
                    ControlFrame::Ack(_) | ControlFrame::GoAway(_) | ControlFrame::Drain(_) => {
                        Some("ack, goAway and drain are sent by Stargate only".to_owned())
                    }
                };
                log.lock().unwrap().push(frame);
                received_tx.send_modify(|count| *count += 1);
                let ack = ControlFrame::Ack(Ack {
                    accepted_revision: revision,
                    rejected_reason: rejected,
                    joined,
                });
                if write_control_frame(&mut send, &ack).await.is_err() {
                    return;
                }
            }
            let _ = send.finish();
        });
        Self { frames, received }
    }

    /// Every frame received so far.
    pub fn frames(&self) -> Vec<ControlFrame> {
        self.frames.lock().unwrap().clone()
    }

    /// Every `poolHello` so far.
    pub fn hellos(&self) -> Vec<PoolHello> {
        self.frames()
            .into_iter()
            .filter_map(|frame| match frame {
                ControlFrame::PoolHello(hello) => Some(hello),
                _ => None,
            })
            .collect()
    }

    /// Every `poolState` so far.
    pub fn states(&self) -> Vec<PoolState> {
        self.frames()
            .into_iter()
            .filter_map(|frame| match frame {
                ControlFrame::PoolState(state) => Some(state),
                _ => None,
            })
            .collect()
    }

    /// Waits until the received frames satisfy `check`.
    pub async fn wait_for(&self, what: &str, check: impl Fn(&Self) -> bool) {
        let mut received = self.received.clone();
        let waited = tokio::time::timeout(WAIT, async {
            loop {
                if check(self) {
                    return;
                }
                if received.changed().await.is_err() {
                    std::future::pending::<()>().await;
                }
            }
        })
        .await;
        assert!(
            waited.is_ok(),
            "timed out waiting for {what}: {:?}",
            self.frames()
        );
    }
}
