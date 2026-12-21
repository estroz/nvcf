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

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use anyhow::{Context, Result, anyhow};
use quinn::{Connection, Endpoint, EndpointConfig, VarInt};
use tokio_util::task::TaskTracker;
use tracing::{Instrument, info, info_span, warn};

use stargate_forwarding::{self as forwarding, ForwardingResolver, PeerResolution};
use stargate_protocol::TunnelTransportProtocol;

use crate::auth::{AuthRefusalReason, PoolPrincipal, WorkerAuthenticator};
use crate::routing_state::{RegistrationGeneration, StargateState};
use stargate_runtime::CriticalTaskGroup;

use super::QuicHttpProxy;
use super::connection::TunnelConnection;
use super::endpoint::{
    build_client_config, build_client_config_with_verifier, build_server_config_with_resolver,
};
use super::http3::build_h3_client_connection;
use super::raw_quic::RawQuicConnectionHandle;
use crate::metrics::StargateMetrics;

mod control;
mod handshake;
mod serve;
mod webtransport;

use self::control::ControlRuntime;
pub use self::control::PoolControlConfig;
use self::handshake::handle_reverse_handshake;
use self::webtransport::handle_reverse_webtransport_connect;

#[derive(Clone, Copy)]
pub(super) enum ReverseConnectionCleanupKind {
    Tunnel,
    WebTransport,
}

pub(super) fn spawn_reverse_connection_cleanup(
    task_tracker: &TaskTracker,
    registration: Arc<RegistrationGeneration>,
    connection: Connection,
    kind: ReverseConnectionCleanupKind,
) {
    let inference_server_id = registration.inference_server_id().to_string();
    let closed_id = connection.stable_id();
    let (cleanup_span, closed_message) = match kind {
        ReverseConnectionCleanupKind::Tunnel => (
            info_span!(
                "reverse_tunnel_connection_cleanup",
                inference_server_id = %inference_server_id,
                stable_id = closed_id,
            ),
            "reverse tunnel connection closed, removed from pool",
        ),
        ReverseConnectionCleanupKind::WebTransport => (
            info_span!(
                "reverse_webtransport_connection_cleanup",
                inference_server_id = %inference_server_id,
                stable_id = closed_id,
            ),
            "reverse WebTransport connection closed, removed from pool",
        ),
    };
    task_tracker.spawn(
        async move {
            connection.closed().await;
            if registration
                .tunnel_connections()
                .remove_connection(closed_id)
            {
                warn!(inference_server_id = %inference_server_id, "{closed_message}");
            }
        }
        .instrument(cleanup_span),
    );
}

/// How long a tunnel whose pool rights were narrowed (a right removed, or the
/// routing key changed) keeps serving requests already on it before Stargate
/// closes it. Matches the proposed drain period of SDD 3.3 D-SG-21. A tunnel
/// whose identity or issuer left trust closes at once instead
/// ([`CredentialEnd::TrustRevoked`]); routine token expiry uses the much
/// shorter [`WorkerAuthenticator::expiry_close_grace`].
pub(crate) const REVOKED_TUNNEL_DRAIN: Duration = Duration::from_secs(5 * 60);

/// How often a closing tunnel checks whether it is idle.
pub(super) const CLOSE_IDLE_POLL: Duration = Duration::from_millis(50);

// D-SEC-03 (SRD PSA-06), D-SEC-06 (SRD PSA-12): what a refused revalidation does to a tunnel.
/// How a pool tunnel whose credential no longer validates ends (SDD D-SEC-03, D-SEC-06).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum CredentialEnd {
    /// The token expired: no new requests; the tunnel closes once idle, within the expiry
    /// close grace, or (an older tunnel draining after a rotation) within the maximum drain
    /// time past the expiry.
    Expired,
    /// The identity or issuer left trust (or the token no longer verifies): the tunnel closes
    /// at once, so it is closed within the revalidation interval (at most 30 s,
    /// `auth::projected::MAX_REVALIDATION_INTERVAL`), and the requests on it end with an error.
    TrustRevoked,
    /// A right or the routing key was withdrawn (D-SEC-07): no new requests; the requests on it
    /// finish, within [`REVOKED_TUNNEL_DRAIN`].
    RightsRevoked,
}

impl CredentialEnd {
    pub(super) fn of(reason: AuthRefusalReason) -> Self {
        match reason {
            AuthRefusalReason::Expired => Self::Expired,
            AuthRefusalReason::MissingRight | AuthRefusalReason::RoutingKeyRevoked => {
                Self::RightsRevoked
            }
            _ => Self::TrustRevoked,
        }
    }

    /// The longest time requests already on the tunnel keep running before it closes, for a
    /// tunnel that is not draining after a rotation. `past_expiry` says the token has expired
    /// too: narrowed rights are reported over an expiry (trust is checked first), and such a
    /// tunnel closes within the expiry close grace, as an expired one would, so its proxy
    /// redials promptly.
    pub(super) fn close_grace(self, expiry_close_grace: Duration, past_expiry: bool) -> Duration {
        match self {
            Self::Expired => expiry_close_grace,
            Self::TrustRevoked => Duration::ZERO,
            Self::RightsRevoked if past_expiry => REVOKED_TUNNEL_DRAIN.min(expiry_close_grace),
            Self::RightsRevoked => REVOKED_TUNNEL_DRAIN,
        }
    }

    /// The connection close reason.
    pub(super) fn close_reason(self) -> &'static [u8] {
        match self {
            Self::Expired => b"pool credential expired",
            Self::TrustRevoked | Self::RightsRevoked => b"pool credential revoked",
        }
    }
}

/// Closes `connection` as soon as no request is in flight on it, or once `grace` has passed,
/// with application error `code` and `reason`. Returns early if the peer closes first.
///
/// Waits one poll before the first idle check: a request that chose the connection just before
/// it was removed from its registration takes its in-flight guard synchronously right after,
/// well within one poll.
pub(super) async fn close_connection_when_idle(
    connection: &Connection,
    in_flight: &AtomicUsize,
    grace: Duration,
    code: VarInt,
    reason: &[u8],
) {
    let deadline = tokio::time::Instant::now() + grace;
    loop {
        tokio::select! {
            _ = connection.closed() => return,
            _ = tokio::time::sleep(CLOSE_IDLE_POLL) => {}
        }
        if in_flight.load(Ordering::Acquire) == 0 || tokio::time::Instant::now() >= deadline {
            connection.close(code, reason);
            return;
        }
    }
}

/// Revalidates a projected pool's tunnel every revalidation interval.
///
/// When the principal stops validating, the connection is removed from the
/// registration at once, so no new request is sent on it. It is then closed
/// as soon as no request is in flight on it, or at the latest
/// ([`CredentialEnd`]):
/// - after [`WorkerAuthenticator::expiry_close_grace`] (default 30 s) when the
///   token merely expired, so the pool redials promptly with its refreshed
///   token;
/// - at once when the identity or issuer left trust;
/// - after [`REVOKED_TUNNEL_DRAIN`] when a right or the routing key was
///   withdrawn.
///
/// Legacy and open connections are not revalidated.
// D-SEC-03 (SRD PSA-06): expired tunnels close promptly; revoked ones close at once or drain
// within a bound.
pub(super) fn spawn_reverse_connection_revalidation(
    task_tracker: &TaskTracker,
    authenticator: Arc<dyn WorkerAuthenticator>,
    tracked: Option<(Arc<PoolPrincipal>, Arc<AtomicUsize>)>,
    registration: Arc<RegistrationGeneration>,
    connection: Connection,
) {
    let (Some((mut principal, in_flight)), Some(interval)) =
        (tracked, authenticator.revalidation_interval())
    else {
        return;
    };
    let stable_id = connection.stable_id();
    task_tracker.spawn(async move {
        let mut ticker = tokio::time::interval_at(tokio::time::Instant::now() + interval, interval);
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        let refusal = loop {
            tokio::select! {
                _ = connection.closed() => return,
                _ = ticker.tick() => {}
            }
            match authenticator.revalidate_pool(&principal) {
                Ok(current) => principal = current,
                Err(refusal) => break refusal,
            }
        };
        let end = CredentialEnd::of(refusal.reason);
        let grace = end.close_grace(
            authenticator.expiry_close_grace(),
            principal.expires_at <= std::time::SystemTime::now(),
        );
        warn!(
            inference_server_id = %registration.inference_server_id(),
            pool_id = %principal.pool_id,
            reason = refusal.reason.as_str(),
            in_flight = in_flight.load(Ordering::Acquire),
            grace_ms = grace.as_millis() as u64,
            "pool credential no longer valid; closing reverse tunnel once idle"
        );
        registration
            .tunnel_connections()
            .remove_connection(stable_id);
        close_connection_when_idle(
            &connection,
            &in_flight,
            grace,
            0u32.into(),
            end.close_reason(),
        )
        .await;
    });
}

impl QuicHttpProxy {
    pub async fn await_reverse_connection(
        &self,
        registration: Arc<RegistrationGeneration>,
        timeout: Duration,
    ) -> bool {
        registration
            .tunnel_connections()
            .wait_for_healthy(timeout)
            .await
    }

    pub async fn store_reverse_connection(
        &self,
        registration: Arc<RegistrationGeneration>,
        connection: Connection,
    ) -> bool {
        let Some(install) = registration.begin_reverse_connection_install() else {
            return false;
        };

        let initialized = match self.config.tunnel_protocol {
            TunnelTransportProtocol::RawQuic => Ok(TunnelConnection::RawQuic(
                RawQuicConnectionHandle::new(connection),
            )),
            TunnelTransportProtocol::Http3 => build_h3_client_connection(connection)
                .await
                .map(TunnelConnection::Http3),
            TunnelTransportProtocol::WebTransport => Err(anyhow!(
                "reverse WebTransport connections are established by CONNECT handshake"
            )),
        };
        initialized
            .inspect_err(|error| {
                warn!(
                    inference_server_id = %registration.inference_server_id(),
                    error = %error,
                    "failed to initialize tunnel connection"
                );
            })
            .is_ok_and(|connection| install.finish(connection))
    }

    pub async fn start_reverse_listener(
        self: &Arc<Self>,
        state: Arc<StargateState>,
        tasks: CriticalTaskGroup,
        forwarding: Option<Arc<dyn ForwardingResolver>>,
        socket: std::net::UdpSocket,
        metrics: Arc<StargateMetrics>,
    ) -> Result<SocketAddr> {
        // Serve the identity the reloader validated and owns. Reading the
        // mounted files a second time here could pick up a different generation,
        // which would leave the reloader treating the served identity as already
        // current and never installing the replacement.
        let initial_identity = self
            .config
            .server_identity_reloader
            .as_ref()
            .map_or(&self.config.server_tls_identity, |reloader| {
                reloader.current_identity()
            });
        // D-SEC-02 (SRD SEC-L2-02, PSA-01): one server config around a resolver; the reload task
        // below swaps the certificate inside it when the mounted files change.
        if matches!(
            initial_identity,
            stargate_tls::ServerTlsIdentity::SelfSigned
        ) {
            info!("no TLS cert/key provided, generating self-signed certificate");
        }
        let resolver = stargate_tls::ReloadingCertResolver::from_identity(initial_identity)
            .context("load reverse listener TLS identity")?;
        let server_config = build_server_config_with_resolver(
            resolver.clone(),
            self.config.tunnel_protocol,
            self.config.reverse_tunnel_liveness,
        )?;
        socket
            .set_nonblocking(true)
            .context("set reverse listener socket to non-blocking")?;
        let endpoint = Endpoint::new(
            EndpointConfig::default(),
            Some(server_config),
            socket,
            quinn::default_runtime().context("no async runtime for quinn endpoint")?,
        )
        .context("create reverse listener from pre-bound socket")?;
        let bound_addr = endpoint
            .local_addr()
            .context("reverse listener local addr")?;

        // D-SEC-02 (SRD SEC-L2-02, PSA-01): replicas forwarding to each other trust the served
        // chain (`tls_cert_pem` is the reloader's certificate here), so that trust follows the
        // mounted file too; otherwise a rotation would leave peers trusting a replaced chain
        // until a restart.
        let self_trust = match (
            &self.config.server_identity_reloader,
            self.config.quic_insecure,
            self.config.tls_cert_pem.as_deref(),
        ) {
            (Some(_), false, Some(cert_pem)) => Some(
                stargate_tls::ReloadingTrustVerifier::from_pem(cert_pem)
                    .context("load reverse listener relay trust")?,
            ),
            _ => None,
        };
        let relay_client_config = match &self_trust {
            Some(trust) => {
                build_client_config_with_verifier(trust.clone(), self.config.tunnel_protocol)?
            }
            None => build_client_config(
                self.config.tls_cert_pem.as_deref(),
                self.config.quic_insecure,
                self.config.tunnel_protocol,
            )?,
        };
        let relay_endpoints = Arc::new(
            forwarding::build_relay_endpoints(
                forwarding::RelayEndpointConfig::default(),
                relay_client_config,
            )
            .context("build relay endpoints")?,
        );

        let control_metrics = metrics.clone();
        if let Some(reloader) = self.config.server_identity_reloader.clone() {
            let status = metrics.tls_identity();
            status.set_validity(reloader.current_validity());
            metrics.refresh_tls_certificate_expiry();
            let reload = stargate_tls::ServerIdentityReloadTask {
                component: "stargate-reverse-listener",
                reloader,
                target: stargate_tls::ServerIdentityTarget::Resolver {
                    resolver,
                    self_trust,
                },
                poll_interval: self.config.tls_reload_interval,
                status,
            };
            tasks.spawn_critical("reverse tunnel TLS reload", move |stop| async move {
                reload
                    .run(stop, move |outcome| {
                        metrics.tls_reloads_total(outcome).inc();
                        metrics.refresh_tls_certificate_expiry();
                    })
                    .await
            });
        }

        let control_sessions = TaskTracker::new();
        let dispatch = ReverseDispatchContext {
            proxy: self.clone(),
            state: state.clone(),
            forwarding,
            relay_endpoints,
            listen_port: bound_addr.port(),
            task_tracker: tasks.task_tracker(),
            control: ControlRuntime {
                proxy: self.clone(),
                state,
                metrics: control_metrics,
                task_tracker: tasks.task_tracker(),
                shutdown: tasks.shutdown_signal(),
            },
            control_sessions: control_sessions.clone(),
        };
        let go_away_drain = self.pool_control.go_away_drain;
        let listener_tasks = dispatch.task_tracker.clone();
        let listener_span = info_span!("reverse_tunnel_listener", addr = %bound_addr);
        tasks.spawn_critical("reverse tunnel listener", move |stop| {
            async move {
                loop {
                    tokio::select! {
                        _ = stop.cancelled() => break,
                        incoming = endpoint.accept() => {
                            let Some(incoming) = incoming else { break };
                            let dispatch = dispatch.clone();
                            let connection_span = info_span!("reverse_tunnel_connection", port = dispatch.listen_port);
                            listener_tasks.spawn(async move {
                                if let Err(e) = dispatch_incoming(incoming, dispatch).await {
                                    warn!(error = %e, "reverse tunnel connection failed");
                                }
                            }.instrument(connection_span));
                        }
                    }
                }
                // D-SG-21 (SRD RES-08, SVC-03): relay control sessions send goAway, and serving
                // tunnels let their in-flight requests finish and close with the GoAway code,
                // before the remaining connections close.
                control_sessions.close();
                let _ = tokio::time::timeout(
                    go_away_drain + PoolControlConfig::LISTENER_SHUTDOWN_SLACK,
                    control_sessions.wait(),
                )
                .await;
                // D-SG-21 (SRD RES-08, DSC-03): whatever is still open closes with the GoAway
                // code too, so a protocol 4 proxy (no control stream) does not redial a replica
                // that is leaving (pool-link `client::is_go_away_close`). Released v1 Pylons
                // read no close code.
                endpoint.close(
                    stargate_protocol::StreamStopCode::GoAway.into(),
                    b"shutdown",
                );
                Ok(())
            }
            .instrument(listener_span)
        });

        info!(addr = %bound_addr, "reverse tunnel listener started");
        Ok(bound_addr)
    }
}

#[derive(Clone)]
struct ReverseDispatchContext {
    proxy: Arc<QuicHttpProxy>,
    state: Arc<StargateState>,
    forwarding: Option<Arc<dyn ForwardingResolver>>,
    relay_endpoints: Arc<forwarding::RelayEndpoints>,
    listen_port: u16,
    task_tracker: TaskTracker,
    /// What v2 relay control sessions and proxy serving tunnels need (D-API-05, D-PRL-09).
    control: ControlRuntime,
    /// Tracks running relay control sessions and serving tunnels, so shutdown waits for their
    /// drain (D-SG-21).
    control_sessions: TaskTracker,
}

async fn dispatch_incoming(
    incoming: quinn::Incoming,
    dispatch: ReverseDispatchContext,
) -> Result<()> {
    let connection = incoming.await.context("accept reverse connection")?;

    if let Some(fwd) = dispatch.forwarding.as_deref()
        && let Some(sni) = connection
            .handshake_data()
            .and_then(|data| data.downcast::<quinn::crypto::rustls::HandshakeData>().ok())
            .and_then(|hd| hd.server_name)
    {
        match fwd.resolve_peer(&sni, dispatch.listen_port) {
            PeerResolution::Peer(peer) => {
                info!(
                    peer = %peer.dial_addr,
                    server_name = %peer.server_name,
                    sni = %sni,
                    "relaying QUIC connection to peer"
                );
                return forwarding::forward_quic_connection(
                    connection,
                    &peer,
                    &dispatch.relay_endpoints,
                    dispatch.proxy.config.connect_timeout,
                )
                .await;
            }
            PeerResolution::Local | PeerResolution::NotPeer => {}
        }
    }

    match dispatch.proxy.config.tunnel_protocol {
        TunnelTransportProtocol::WebTransport => {
            handle_reverse_webtransport_connect(
                connection,
                &dispatch.proxy,
                &dispatch.state,
                &dispatch.task_tracker,
            )
            .await
        }
        TunnelTransportProtocol::RawQuic | TunnelTransportProtocol::Http3 => {
            handle_reverse_handshake(connection, &dispatch).await
        }
    }
}
