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

//! Forwarding primitives shared by Stargate's backend-facing relays: the QUIC connection relay
//! that `stargate-k8s-router` runs in Raw QUIC mode (and Stargate's development peer relay), its
//! client endpoints and transport settings, the SNI hostname templates, and stream message
//! forwarding.
//!
//! The QUIC relay is a TLS-terminating proxy, not a packet forwarder: it accepts the downstream
//! connection (the tunnel client: Pylon, a pool proxy or a pool relay) with its own certificate,
//! dials a separate upstream connection to the selected Stargate pod, and copies every stream
//! between the two legs, passing stream stops and resets on.
//!
//! Close codes (SDD 3.3, D-SG-21; SRD RES-08, DSC-03, SVC-03): the two legs are separate QUIC
//! connections, so neither side sees the other's CONNECTION_CLOSE unless the relay copies it.
//! When a leg's far end closes it with an application close, the relay closes the other leg with
//! the same error code and reason (the reason cut to [`MAX_RELAYED_CLOSE_REASON_BYTES`]), in both
//! directions. That is how a pool proxy of wire protocol 4, which has no control stream, sees
//! Stargate's `StreamStopCode::GoAway` close through the regional router (pool-link
//! `client::is_go_away_close`) and stops redialing a replica that is leaving. Every other end of
//! a leg (idle timeout, transport error, stateless reset, a local close) and the relay's own
//! shutdown close what is still open with [`RELAY_LEG_LOST_CLOSE_CODE`] (0), as a dropped relay
//! connection always did, so a lost leg never reads as a go-away.
//!
//! Design note (D-SG-21, D-SEC-02): in Raw QUIC mode `stargate-k8s-router` terminates TLS and
//! runs two QUIC connections per tunnel (SDD D-SEC-02 POC state: acceptable in the POC only; the
//! router is to be removed or made a QUIC passthrough before production), which is why D-SG-21's
//! close code must be copied here. pool-link's `StreamStopCode` has no "upstream lost" code, so a lost leg
//! keeps code 0, which a proxy reads as a plain close and redials with backoff, as it does
//! without a router.

use std::future::Future;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result, anyhow};
use futures::{Stream, StreamExt};
use quinn::{ClientConfig, Endpoint, TransportConfig, VarInt};
use tracing::{info, warn};

/// Silence after which a relayed tunnel leg closes. QUIC uses the lower idle
/// timeout of the two peers, so this bounds Pylons and Stargates that keep
/// the longer quinn default.
pub const DEFAULT_RELAY_MAX_IDLE_TIMEOUT: Duration = Duration::from_secs(15);
/// Keep-alive that holds a quiet but healthy relayed tunnel leg open.
pub const DEFAULT_RELAY_KEEP_ALIVE_INTERVAL: Duration = Duration::from_secs(5);

// D-SG-21 (SRD RES-08, DSC-03, SVC-03): a lost leg or the relay's own shutdown is not a go-away.
/// Close code the relay sends on a leg whose other leg ended without an application close (idle
/// timeout, transport error, stateless reset, a local close), and on both legs when the relay
/// shuts down. pool-link's `StreamStopCode` (`Ok` 0, `Cancelled` 1, `Unknown` 2, `GoAway` 3)
/// has no code for a lost leg, so this is 0, what a dropped relay connection always sent; it is
/// never `GoAway`, so a proxy redials as it would after any other lost tunnel.
pub const RELAY_LEG_LOST_CLOSE_CODE: VarInt = VarInt::from_u32(0);

/// Longest close reason, in bytes, that the relay copies from one leg to the other. A QUIC
/// CONNECTION_CLOSE frame must fit one packet, QUIC guarantees only 1200-byte datagrams
/// (RFC 9000, section 14), and quinn cuts a longer reason to what fits (it recommends staying
/// under 1 KiB). The relay cuts first, at a character boundary when the reason is UTF-8, so the
/// copied reason is the same on every path.
pub const MAX_RELAYED_CLOSE_REASON_BYTES: usize = 1000;

/// Reason sent with [`RELAY_LEG_LOST_CLOSE_CODE`] to the tunnel client when the upstream
/// (Stargate) leg ended without an application close.
const UPSTREAM_LOST_REASON: &[u8] = b"upstream connection lost";
/// Reason sent with [`RELAY_LEG_LOST_CLOSE_CODE`] to Stargate when the downstream (tunnel
/// client) leg ended without an application close.
const DOWNSTREAM_LOST_REASON: &[u8] = b"downstream connection lost";
/// Reason sent with [`RELAY_LEG_LOST_CLOSE_CODE`] on both legs when the router shuts down.
const RELAY_SHUTDOWN_REASON: &[u8] = b"router shutdown";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RelayEndpointConfig {
    pub max_idle_timeout: Duration,
    pub keep_alive_interval: Option<Duration>,
}

impl Default for RelayEndpointConfig {
    fn default() -> Self {
        Self {
            max_idle_timeout: DEFAULT_RELAY_MAX_IDLE_TIMEOUT,
            keep_alive_interval: Some(DEFAULT_RELAY_KEEP_ALIVE_INTERVAL),
        }
    }
}

#[derive(Debug)]
pub struct RelayEndpoints {
    endpoint_v4: Endpoint,
    endpoint_v6: std::result::Result<Endpoint, String>,
}

impl RelayEndpoints {
    fn endpoint_for_resolved_addrs(
        &self,
        addrs: impl IntoIterator<Item = SocketAddr>,
    ) -> Result<(SocketAddr, &Endpoint)> {
        let mut unavailable_reasons = Vec::new();
        for addr in addrs {
            match self.endpoint_for_addr(&addr) {
                Ok(endpoint) => return Ok((addr, endpoint)),
                Err(err) => unavailable_reasons.push(format!("{addr}: {err}")),
            }
        }

        if unavailable_reasons.is_empty() {
            Err(anyhow!("no addresses for peer"))
        } else {
            Err(anyhow!(
                "no usable relay endpoint for peer addresses: {}",
                unavailable_reasons.join(", ")
            ))
        }
    }

    fn endpoint_for_addr(&self, addr: &SocketAddr) -> Result<&Endpoint> {
        if addr.is_ipv4() {
            return Ok(&self.endpoint_v4);
        }
        self.endpoint_v6
            .as_ref()
            .map_err(|reason| anyhow!("IPv6 relay endpoint unavailable: {reason}"))
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PeerTarget {
    pub dial_addr: String,
    pub server_name: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PeerResolution {
    NotPeer,
    Local,
    Peer(PeerTarget),
}

pub trait ForwardingResolver: Send + Sync {
    fn resolve_peer(&self, host: &str, port: u16) -> PeerResolution;
}

/// Forwards successes while a bounded error side channel applies backpressure until consumption.
pub fn forward_stream_messages<S, T, E>(
    inbound: S,
    report_error: fn(&E),
) -> (impl Stream<Item = T> + Send, tokio::sync::mpsc::Receiver<E>)
where
    S: Stream<Item = std::result::Result<T, E>> + Send + 'static,
    T: Send + 'static,
    E: Send + 'static,
{
    let (error_tx, error_rx) = tokio::sync::mpsc::channel(1);
    let messages = inbound.filter_map(move |result| {
        let error_tx = error_tx.clone();
        async move {
            match result {
                Ok(message) => Some(message),
                Err(error) => {
                    report_error(&error);
                    let _ = error_tx.send(error).await;
                    None
                }
            }
        }
    });
    (messages, error_rx)
}

pub struct HeadlessDnsResolver {
    pub self_pod_name: String,
    pub advertised_hostname_template: String,
    pub namespace: String,
    pub headless_dns_suffix: String,
}

impl ForwardingResolver for HeadlessDnsResolver {
    fn resolve_peer(&self, host: &str, port: u16) -> PeerResolution {
        match extract_pod_from_hostname(host, &self.advertised_hostname_template, &self.namespace) {
            None => PeerResolution::NotPeer,
            Some(pod_name) if pod_name == self.self_pod_name => PeerResolution::Local,
            Some(pod_name) => PeerResolution::Peer(PeerTarget {
                // Headless Service DNS provides stable per-pod addresses. Keep the
                // original advertised hostname as the QUIC server name so verified
                // relays still validate the client-facing certificate identity.
                dial_addr: format!("{pod_name}.{}:{port}", self.headless_dns_suffix),
                server_name: host.to_string(),
            }),
        }
    }
}

pub async fn forward_quic_connection(
    client_connection: quinn::Connection,
    peer: &PeerTarget,
    endpoints: &RelayEndpoints,
    peer_connect_timeout: Duration,
) -> Result<()> {
    let peer_connection = connect_quic_peer(peer, endpoints, peer_connect_timeout).await?;

    info!(
        peer = %peer.dial_addr,
        server_name = %peer.server_name,
        "QUIC connection relay started"
    );

    let end = relay_connections(client_connection, peer_connection).await;
    end.log_finished(peer);
    Ok(())
}

pub async fn forward_quic_connection_until_shutdown<S>(
    client_connection: quinn::Connection,
    peer: &PeerTarget,
    endpoints: &RelayEndpoints,
    peer_connect_timeout: Duration,
    shutdown: S,
) -> Result<()>
where
    S: Future<Output = ()> + Send,
{
    tokio::pin!(shutdown);
    let peer_connection = tokio::select! {
        biased;
        _ = &mut shutdown => {
            client_connection.close(0u32.into(), b"router shutdown before relay connected");
            return Ok(());
        }
        result = connect_quic_peer(peer, endpoints, peer_connect_timeout) => result?,
    };

    info!(
        peer = %peer.dial_addr,
        server_name = %peer.server_name,
        "QUIC connection relay started"
    );

    let end = relay_connections_until_shutdown(client_connection, peer_connection, shutdown).await;
    end.log_finished(peer);
    Ok(())
}

async fn connect_quic_peer(
    peer: &PeerTarget,
    endpoints: &RelayEndpoints,
    peer_connect_timeout: Duration,
) -> Result<quinn::Connection> {
    let peer_connect_timeout_ms = peer_connect_timeout.as_millis();
    let mut resolved_addrs = tokio::time::timeout(
        peer_connect_timeout,
        tokio::net::lookup_host(&peer.dial_addr),
    )
    .await
    .with_context(|| format!("DNS resolve peer timed out after {peer_connect_timeout_ms}ms"))?
    .context("DNS resolve peer")?;
    let (resolved, endpoint) = endpoints.endpoint_for_resolved_addrs(&mut resolved_addrs)?;
    let connecting = endpoint
        .connect(resolved, &peer.server_name)
        .context("initiate peer QUIC connect")?;
    let peer_connection = await_peer_connect(connecting, peer_connect_timeout).await?;
    Ok(peer_connection)
}

async fn await_peer_connect<F, T, E>(connect: F, peer_connect_timeout: Duration) -> Result<T>
where
    F: Future<Output = std::result::Result<T, E>>,
    E: std::error::Error + Send + Sync + 'static,
{
    let peer_connect_timeout_ms = peer_connect_timeout.as_millis();
    tokio::time::timeout(peer_connect_timeout, connect)
        .await
        .with_context(|| format!("peer QUIC connect timed out after {peer_connect_timeout_ms}ms"))?
        .context("peer QUIC connect failed")
}

async fn relay_connections(client: quinn::Connection, peer: quinn::Connection) -> RelayEnd {
    let client_to_peer = relay_direction(client.clone(), peer.clone());
    let peer_to_client = relay_direction(peer.clone(), client.clone());

    tokio::select! {
        _ = client_to_peer => {}
        _ = peer_to_client => {}
        _ = client.closed() => {}
        _ = peer.closed() => {}
    }
    close_surviving_leg(&client, &peer)
}

async fn relay_connections_until_shutdown<S>(
    client: quinn::Connection,
    peer: quinn::Connection,
    shutdown: S,
) -> RelayEnd
where
    S: Future<Output = ()>,
{
    let (drain_tx, drain_rx) = tokio::sync::watch::channel(());
    let client_to_peer =
        relay_direction_until_shutdown(client.clone(), peer.clone(), drain_rx.clone());
    let peer_to_client = relay_direction_until_shutdown(peer.clone(), client.clone(), drain_rx);
    tokio::pin!(client_to_peer, peer_to_client, shutdown);

    tokio::select! {
        biased;
        _ = &mut shutdown => {
            let _ = drain_tx.send(());
            tokio::join!(&mut client_to_peer, &mut peer_to_client);
            // D-SG-21 (SRD RES-08, SVC-03): a leg that closed by itself during the drain is
            // still copied; the router's own shutdown closes what is open with code 0.
            return match close_surviving_leg(&client, &peer) {
                RelayEnd::BothOpen => {
                    client.close(RELAY_LEG_LOST_CLOSE_CODE, RELAY_SHUTDOWN_REASON);
                    peer.close(RELAY_LEG_LOST_CLOSE_CODE, RELAY_SHUTDOWN_REASON);
                    RelayEnd::Shutdown
                }
                end => end,
            };
        }
        _ = &mut client_to_peer => {}
        _ = &mut peer_to_client => {}
        _ = client.closed() => {}
        _ = peer.closed() => {}
    }
    close_surviving_leg(&client, &peer)
}

/// How a relayed connection ended: which leg ended first and what the relay sent on the other.
#[derive(Debug)]
enum RelayEnd {
    /// `leg` (`"downstream"`, the tunnel client, or `"upstream"`, Stargate) ended with `error`;
    /// the relay closed the other leg with `code` (copied from an application close, else
    /// [`RELAY_LEG_LOST_CLOSE_CODE`]).
    LegClosed {
        leg: &'static str,
        error: quinn::ConnectionError,
        code: VarInt,
    },
    /// Both legs had ended before the relay looked; there was nothing left to close.
    BothClosed,
    /// Both legs were still open. Only the shutdown path sees this (a relay direction ends only
    /// once its accepting leg closed); it then closes both legs, see [`RelayEnd::Shutdown`].
    BothOpen,
    /// The router shut down after draining; both legs were closed with
    /// [`RELAY_LEG_LOST_CLOSE_CODE`].
    Shutdown,
}

impl RelayEnd {
    fn log_finished(&self, peer: &PeerTarget) {
        match self {
            Self::LegClosed { leg, error, code } => info!(
                peer = %peer.dial_addr,
                server_name = %peer.server_name,
                ended_leg = *leg,
                // Debug, not Display: an application close carries the peer's unauthenticated
                // reason text, which Debug escapes (newlines, control bytes).
                error = ?error,
                relayed_close_code = code.into_inner(),
                "QUIC connection relay finished"
            ),
            Self::BothClosed | Self::BothOpen | Self::Shutdown => info!(
                peer = %peer.dial_addr,
                server_name = %peer.server_name,
                end = ?self,
                "QUIC connection relay finished"
            ),
        }
    }
}

// D-SG-21 (SRD RES-08, DSC-03, SVC-03): copies one leg's application close (Stargate's GoAway
// included) onto the other leg, in both directions, so a proxy behind the router reads it.
/// Closes the leg that is still open after the other one ended, with the close
/// [`relayed_close`] maps the ended leg's error to. Closing a leg that already ended would only
/// overwrite its local error with `LocallyClosed`, so a leg that ended is left alone.
fn close_surviving_leg(client: &quinn::Connection, peer: &quinn::Connection) -> RelayEnd {
    match (client.close_reason(), peer.close_reason()) {
        (Some(error), None) => {
            let (code, reason) = relayed_close(&error, DOWNSTREAM_LOST_REASON);
            peer.close(code, reason);
            RelayEnd::LegClosed {
                leg: "downstream",
                error,
                code,
            }
        }
        (None, Some(error)) => {
            let (code, reason) = relayed_close(&error, UPSTREAM_LOST_REASON);
            client.close(code, reason);
            RelayEnd::LegClosed {
                leg: "upstream",
                error,
                code,
            }
        }
        (Some(_), Some(_)) => RelayEnd::BothClosed,
        (None, None) => RelayEnd::BothOpen,
    }
}

// D-SG-21 (SRD RES-08, DSC-03, SVC-03): the close-code mapping of the relay.
/// The close code and reason for the surviving leg when the other leg ended with `ended`. An
/// application close from the far end (Stargate's `StreamStopCode::GoAway` on shutdown, a
/// proxy's own close) is copied: its code, and its reason cut to
/// [`MAX_RELAYED_CLOSE_REASON_BYTES`]. Everything else (`TimedOut`, `Reset`, a transport-level
/// `ConnectionClosed` or `TransportError`, `LocallyClosed`, ...) maps to
/// [`RELAY_LEG_LOST_CLOSE_CODE`] with `lost_reason`: the relay does not invent an application
/// code the far end never sent.
fn relayed_close<'a>(
    ended: &'a quinn::ConnectionError,
    lost_reason: &'a [u8],
) -> (VarInt, &'a [u8]) {
    match ended {
        quinn::ConnectionError::ApplicationClosed(close) => {
            (close.error_code, bounded_close_reason(&close.reason))
        }
        _ => (RELAY_LEG_LOST_CLOSE_CODE, lost_reason),
    }
}

/// `reason` cut to [`MAX_RELAYED_CLOSE_REASON_BYTES`]; a UTF-8 reason is cut at a character
/// boundary so it stays UTF-8 (RFC 9000 asks for a UTF-8 reason phrase), any other at the limit.
fn bounded_close_reason(reason: &[u8]) -> &[u8] {
    if reason.len() <= MAX_RELAYED_CLOSE_REASON_BYTES {
        return reason;
    }
    let mut end = MAX_RELAYED_CLOSE_REASON_BYTES;
    if let Ok(text) = std::str::from_utf8(reason) {
        while !text.is_char_boundary(end) {
            end -= 1;
        }
    }
    &reason[..end]
}

macro_rules! spawn_stream_relay {
    ($tasks:expr, $stream:expr, $initiator:expr, $relay:ident, $accept_error:literal, $relay_error:literal) => {{
        let stream = match $stream {
            Ok(stream) => stream,
            Err(error) => {
                warn!(%error, $accept_error);
                break;
            }
        };
        let initiator = $initiator.clone();
        $tasks.spawn(async move {
            if let Err(error) = $relay(stream, &initiator).await {
                warn!(%error, $relay_error);
            }
        });
    }};
}

async fn relay_direction(acceptor: quinn::Connection, initiator: quinn::Connection) {
    let mut tasks = tokio::task::JoinSet::new();
    loop {
        tokio::select! {
            result = tasks.join_next(), if !tasks.is_empty() => {
                if let Some(Err(error)) = result {
                    warn!(%error, "stream relay task failed");
                }
            }
            bi = acceptor.accept_bi() => {
                spawn_stream_relay!(tasks, bi, initiator, relay_bi_stream,
                    "accept_bi failed in relay", "bi-stream relay error");
            }
            uni = acceptor.accept_uni() => {
                spawn_stream_relay!(tasks, uni, initiator, relay_uni_stream,
                    "accept_uni failed in relay", "uni-stream relay error");
            }
        }
    }
    tasks.shutdown().await;
}

async fn relay_direction_until_shutdown(
    acceptor: quinn::Connection,
    initiator: quinn::Connection,
    mut drain: tokio::sync::watch::Receiver<()>,
) {
    let mut tasks = tokio::task::JoinSet::new();
    loop {
        tokio::select! {
            biased;
            _ = drain.changed() => break,
            result = tasks.join_next(), if !tasks.is_empty() => {
                if let Some(Err(error)) = result {
                    warn!(%error, "draining stream relay task failed");
                }
            }
            bi = acceptor.accept_bi() => {
                spawn_stream_relay!(tasks, bi, initiator, relay_bi_stream_until_delivered,
                    "accept_bi failed in draining relay", "draining bi-stream relay error");
            }
            uni = acceptor.accept_uni() => {
                spawn_stream_relay!(tasks, uni, initiator, relay_uni_stream_until_delivered,
                    "accept_uni failed in draining relay", "draining uni-stream relay error");
            }
        }
    }
    while let Some(result) = tasks.join_next().await {
        if let Err(error) = result {
            warn!(%error, "draining stream relay task failed");
        }
    }
}

async fn relay_bi_stream(
    (a_send, a_recv): (quinn::SendStream, quinn::RecvStream),
    initiator: &quinn::Connection,
) -> Result<()> {
    let (b_send, b_recv) = initiator
        .open_bi()
        .await
        .context("open bi-stream on peer")?;

    let (r1, r2) = tokio::join!(
        relay_stream::<false>(a_recv, b_send),
        relay_stream::<false>(b_recv, a_send)
    );
    r1.and(r2)
}

async fn relay_uni_stream(a_recv: quinn::RecvStream, initiator: &quinn::Connection) -> Result<()> {
    let b_send = initiator
        .open_uni()
        .await
        .context("open uni-stream on peer")?;

    relay_stream::<false>(a_recv, b_send).await
}

async fn relay_bi_stream_until_delivered(
    (a_send, a_recv): (quinn::SendStream, quinn::RecvStream),
    initiator: &quinn::Connection,
) -> Result<()> {
    let (b_send, b_recv) = initiator
        .open_bi()
        .await
        .context("open bi-stream on peer")?;

    let (r1, r2) = tokio::join!(
        relay_stream::<true>(a_recv, b_send),
        relay_stream::<true>(b_recv, a_send)
    );
    r1.and(r2)
}

async fn relay_uni_stream_until_delivered(
    a_recv: quinn::RecvStream,
    initiator: &quinn::Connection,
) -> Result<()> {
    let b_send = initiator
        .open_uni()
        .await
        .context("open uni-stream on peer")?;

    relay_stream::<true>(a_recv, b_send).await
}

async fn relay_stream<const CONFIRM_DELIVERY: bool>(
    mut recv: quinn::RecvStream,
    mut send: quinn::SendStream,
) -> Result<()> {
    // Pass a stop or reset on explicitly: the copy sees a stop only on its next
    // write, and quinn finishes a dropped SendStream, which turns a reset into a clean end.
    let stopped = send.stopped();
    let copied = tokio::select! {
        biased;
        copied = tokio::io::copy(&mut recv, &mut send) => copied,
        Ok(Some(code)) = stopped => {
            // Fails only if the sender already finished or reset; nothing is left to stop.
            let _ = recv.stop(code);
            return Err(anyhow!("receiver stopped the stream with code {code}"));
        }
    };
    if let Err(error) = copied {
        if let Some(quinn::ReadError::Reset(code)) = error
            .get_ref()
            .and_then(|inner| inner.downcast_ref::<quinn::ReadError>())
        {
            // Fails only if the stream already closed; the receiver then sees that instead.
            let _ = send.reset(*code);
        }
        return Err(error.into());
    }
    send.finish()?;
    if CONFIRM_DELIVERY {
        send.stopped().await?;
    }
    Ok(())
}

pub fn build_relay_transport_config(config: RelayEndpointConfig) -> Result<Arc<TransportConfig>> {
    Ok(Arc::new(relay_transport(config)?))
}

/// Transport for the relay's upstream connection, where Stargate opens one
/// stream per proxied request. Listeners keep quinn's default stream limit.
pub fn build_relay_client_transport_config(
    config: RelayEndpointConfig,
) -> Result<Arc<TransportConfig>> {
    let mut transport = relay_transport(config)?;
    transport.max_concurrent_bidi_streams(stargate_tls::MAX_CONCURRENT_TUNNEL_STREAMS.into());
    Ok(Arc::new(transport))
}

fn relay_transport(config: RelayEndpointConfig) -> Result<TransportConfig> {
    let mut transport = TransportConfig::default();
    let idle_timeout = config
        .max_idle_timeout
        .try_into()
        .context("relay max idle timeout must fit QUIC transport parameters")?;
    transport.max_idle_timeout(Some(idle_timeout));
    transport.keep_alive_interval(config.keep_alive_interval);
    Ok(transport)
}

pub fn build_relay_endpoints(
    config: RelayEndpointConfig,
    client_config: ClientConfig,
) -> Result<RelayEndpoints> {
    build_relay_endpoints_with_factory(config, client_config, Endpoint::client)
}

fn build_relay_endpoints_with_factory(
    config: RelayEndpointConfig,
    client_config: ClientConfig,
    mut build_client_endpoint: impl FnMut(SocketAddr) -> std::io::Result<Endpoint>,
) -> Result<RelayEndpoints> {
    let mut client_config = client_config;
    client_config.transport_config(build_relay_client_transport_config(config)?);

    let mut endpoint_v4 = build_client_endpoint((Ipv4Addr::UNSPECIFIED, 0).into())
        .context("bind IPv4 relay endpoint")?;
    let endpoint_v6 = build_client_endpoint((Ipv6Addr::UNSPECIFIED, 0).into())
        .map(|mut endpoint| {
            endpoint.set_default_client_config(client_config.clone());
            endpoint
        })
        .map_err(|error| {
            warn!(
                %error,
                "IPv6 relay endpoint unavailable; continuing with IPv4-only relay endpoint"
            );
            error.to_string()
        });
    endpoint_v4.set_default_client_config(client_config);
    Ok(RelayEndpoints {
        endpoint_v4,
        endpoint_v6,
    })
}

pub fn render_hostname(template: &str, pod_name: &str, namespace: &str) -> String {
    template
        .replace("{pod_name}", pod_name)
        .replace("{namespace}", namespace)
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HostnameMatcher {
    prefix: String,
    suffix: String,
}

impl HostnameMatcher {
    pub fn new(template: &str, namespace: &str) -> Option<Self> {
        let resolved = template.replace("{namespace}", namespace);
        let (prefix, suffix) = resolved.split_once("{pod_name}")?;
        Some(Self {
            prefix: prefix.to_string(),
            suffix: suffix.to_string(),
        })
    }

    pub fn extract_pod<'a>(&self, hostname: &'a str) -> Option<&'a str> {
        let pod = hostname
            .strip_prefix(&self.prefix)?
            .strip_suffix(&self.suffix)?;
        (!pod.is_empty()).then_some(pod)
    }
}

pub fn extract_pod_from_hostname(
    hostname: &str,
    template: &str,
    namespace: &str,
) -> Option<String> {
    HostnameMatcher::new(template, namespace)
        .and_then(|matcher| matcher.extract_pod(hostname).map(str::to_string))
}

#[cfg(test)]
mod tests {
    use super::*;
    use futures::{FutureExt, StreamExt};

    #[tokio::test]
    async fn forwarded_messages_keep_order_and_apply_error_backpressure() {
        let (messages, mut errors) = forward_stream_messages(
            futures::stream::iter([Ok(1), Err("first"), Err("second"), Ok(2)]),
            |_| {},
        );
        futures::pin_mut!(messages);

        assert_eq!(messages.next().await, Some(1));
        assert!(messages.next().now_or_never().is_none());
        assert_eq!(errors.recv().await, Some("first"));
        assert_eq!(messages.next().await, Some(2));
        assert_eq!(errors.recv().await, Some("second"));
        assert_eq!(messages.next().await, None);
    }

    #[test]
    fn render_hostname_substitutes_pod_name_and_namespace() {
        assert_eq!(
            render_hostname("{pod_name}.stargate.external", "stargate-1", "ns"),
            "stargate-1.stargate.external"
        );
    }

    #[test]
    fn render_hostname_with_namespace_placeholder() {
        assert_eq!(
            render_hostname(
                "{pod_name}.{namespace}.stargate.external",
                "stargate-1",
                "prod"
            ),
            "stargate-1.prod.stargate.external"
        );
    }

    macro_rules! extract_pod_tests {
        ($($name:ident: ($hostname:expr, $template:expr, $namespace:expr) => $expected:expr;)+) => {
            $(
                #[test]
                fn $name() {
                    assert_eq!(
                        extract_pod_from_hostname($hostname, $template, $namespace).as_deref(),
                        $expected
                    );
                }
            )+
        };
    }

    extract_pod_tests! {
        extract_pod_matches_template:
            ("stargate-1.stargate.external", "{pod_name}.stargate.external", "")
            => Some("stargate-1");
        extract_pod_returns_none_for_non_matching_host:
            ("stargate-1.other.domain", "{pod_name}.stargate.external", "") => None;
        extract_pod_returns_none_for_empty_pod:
            (".stargate.external", "{pod_name}.stargate.external", "") => None;
        extract_pod_with_namespace_in_template:
            ("stargate-1.prod.stargate.external",
             "{pod_name}.{namespace}.stargate.external", "prod") => Some("stargate-1");
        extract_pod_rejects_template_without_placeholder:
            ("stargate-1.stargate.external", "static.stargate.external", "") => None;
    }

    fn make_resolver() -> HeadlessDnsResolver {
        HeadlessDnsResolver {
            self_pod_name: "stargate-0".to_string(),
            advertised_hostname_template: "{pod_name}.stargate.external".to_string(),
            namespace: String::new(),
            headless_dns_suffix: "stargate-headless.prod.svc.cluster.local".to_string(),
        }
    }

    #[test]
    fn resolve_peer_returns_local_for_self() {
        assert_resolution("stargate-0.stargate.external", PeerResolution::Local);
    }

    #[test]
    fn resolve_peer_returns_not_peer_for_non_matching_host() {
        assert_resolution("something.other.domain", PeerResolution::NotPeer);
    }

    #[test]
    fn resolve_peer_returns_headless_dns_addr_and_original_hostname_for_peer() {
        assert_resolution(
            "stargate-1.stargate.external",
            PeerResolution::Peer(PeerTarget {
                dial_addr: "stargate-1.stargate-headless.prod.svc.cluster.local:50072".to_string(),
                server_name: "stargate-1.stargate.external".to_string(),
            }),
        );
    }

    #[test]
    fn resolve_peer_treats_matching_non_self_host_as_peer_dns_name() {
        assert_resolution(
            "stargate-2.stargate.external",
            PeerResolution::Peer(PeerTarget {
                dial_addr: "stargate-2.stargate-headless.prod.svc.cluster.local:50072".to_string(),
                server_name: "stargate-2.stargate.external".to_string(),
            }),
        );
    }

    fn assert_resolution(host: &str, expected: PeerResolution) {
        assert_eq!(make_resolver().resolve_peer(host, 50072), expected);
    }

    #[test]
    fn resolve_peer_returns_not_peer_for_wrong_namespace() {
        let resolver = HeadlessDnsResolver {
            self_pod_name: "stargate-0".to_string(),
            advertised_hostname_template: "{pod_name}.{namespace}.stargate.external".to_string(),
            namespace: "prod".to_string(),
            headless_dns_suffix: "stargate-headless.prod.svc.cluster.local".to_string(),
        };
        assert_eq!(
            resolver.resolve_peer("stargate-1.staging.stargate.external", 50072),
            PeerResolution::NotPeer
        );
    }

    macro_rules! host_tests {
        ($($name:ident: $addr:literal => $expected:literal;)+) => {
            $(
                #[test]
                fn $name() {
                    let authority: http::uri::Authority = $addr.parse().unwrap();
                    assert_eq!(authority.host(), $expected);
                }
            )+
        };
    }

    host_tests! {
        ipv6_bracketed_host_extraction: "[::1]:50072" => "[::1]";
        ipv4_host_extraction: "10.0.0.1:50072" => "10.0.0.1";
        hostname_host_extraction: "pod-a.stargate.external:50072" => "pod-a.stargate.external";
    }

    fn test_server_config() -> quinn::ServerConfig {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        let (cert_pem, key_pem) = stargate_tls::generate_self_signed_cert().unwrap();
        let cert_chain: Vec<rustls::pki_types::CertificateDer<'static>> =
            rustls_pemfile::certs(&mut &*cert_pem)
                .collect::<std::result::Result<_, _>>()
                .unwrap();
        let key = rustls_pemfile::private_key(&mut &*key_pem)
            .unwrap()
            .unwrap();
        let tls_config = rustls::ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(cert_chain, key)
            .unwrap();
        quinn::ServerConfig::with_crypto(Arc::new(
            quinn::crypto::rustls::QuicServerConfig::try_from(tls_config).unwrap(),
        ))
    }

    fn ipv4_only_relay_endpoints() -> RelayEndpoints {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        build_relay_endpoints_with_factory(
            RelayEndpointConfig::default(),
            stargate_tls::build_insecure_quic_client_config().unwrap(),
            |addr| {
                if addr.is_ipv6() {
                    Err(std::io::Error::new(
                        std::io::ErrorKind::Unsupported,
                        "IPv6 disabled for test",
                    ))
                } else {
                    Endpoint::client(addr)
                }
            },
        )
        .expect("relay endpoints should allow IPv4-only nodes")
    }

    fn assert_relay_endpoint_family(endpoints: &RelayEndpoints, target: &str, expect_ipv6: bool) {
        let target = target.parse().unwrap();
        let local = endpoints
            .endpoint_for_addr(&target)
            .expect("relay endpoint")
            .local_addr()
            .expect("relay endpoint address");
        assert_eq!(local.is_ipv6(), expect_ipv6);
    }

    #[test]
    fn default_relay_endpoint_config_bounds_silent_tunnels() {
        assert_eq!(
            RelayEndpointConfig::default(),
            RelayEndpointConfig {
                max_idle_timeout: Duration::from_secs(15),
                keep_alive_interval: Some(Duration::from_secs(5)),
            }
        );
    }

    #[test]
    fn default_relay_transports_apply_bounded_idle_to_both_legs() {
        let listener = build_relay_transport_config(RelayEndpointConfig::default())
            .expect("listener transport config should build");
        let upstream = build_relay_client_transport_config(RelayEndpointConfig::default())
            .expect("upstream transport config should build");

        for (leg, transport) in [("listener", listener), ("upstream", upstream)] {
            let debug = format!("{transport:?}");
            assert!(
                debug.contains("max_idle_timeout: Some(15000)"),
                "{leg} idle timeout: {debug}"
            );
            assert!(
                debug.contains("keep_alive_interval: Some(5s)"),
                "{leg} keep-alive: {debug}"
            );
        }
    }

    #[test]
    fn relay_transport_config_uses_idle_timeout_and_keep_alive() {
        let transport = build_relay_transport_config(RelayEndpointConfig {
            max_idle_timeout: Duration::from_secs(120),
            keep_alive_interval: Some(Duration::from_secs(7)),
        })
        .expect("relay transport config should build");
        let debug = format!("{transport:?}");

        assert!(debug.contains("max_idle_timeout: Some(120000)"));
        assert!(debug.contains("keep_alive_interval: Some(7s)"));
    }

    #[tokio::test]
    async fn relay_endpoints_select_ipv4_and_ipv6_local_endpoint() {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        let relay_client_config = stargate_tls::build_insecure_quic_client_config().unwrap();
        let endpoints = build_relay_endpoints(RelayEndpointConfig::default(), relay_client_config)
            .expect("relay endpoints");
        assert_relay_endpoint_family(&endpoints, "127.0.0.1:50072", false);
        if endpoints.endpoint_v6.is_ok() {
            assert_relay_endpoint_family(&endpoints, "[::1]:50072", true);
        }
    }

    #[tokio::test]
    async fn relay_endpoints_allow_ipv4_when_ipv6_bind_fails() {
        let endpoints = ipv4_only_relay_endpoints();

        let ipv6_target: SocketAddr = "[::1]:50072".parse().unwrap();

        assert_relay_endpoint_family(&endpoints, "127.0.0.1:50072", false);
        assert_eq!(
            endpoints
                .endpoint_for_addr(&ipv6_target)
                .expect_err("ipv6 target should fail when no ipv6 endpoint is available")
                .to_string(),
            "IPv6 relay endpoint unavailable: IPv6 disabled for test"
        );
    }

    #[tokio::test]
    async fn relay_endpoint_selection_skips_ipv6_when_ipv6_bind_fails() {
        let endpoints = ipv4_only_relay_endpoints();

        let selected = endpoints
            .endpoint_for_resolved_addrs([
                "[::1]:50072".parse().unwrap(),
                "127.0.0.1:50072".parse().unwrap(),
            ])
            .expect("ipv4 target should be selected");

        assert_eq!(selected.0, "127.0.0.1:50072".parse().unwrap());
        assert!(selected.1.local_addr().unwrap().is_ipv4());
    }

    #[tokio::test]
    async fn peer_quic_connect_is_bounded_by_connect_timeout() {
        let error = await_peer_connect(
            std::future::pending::<std::result::Result<(), std::io::Error>>(),
            Duration::from_millis(10),
        )
        .await
        .expect_err("pending peer connect should time out");

        assert_eq!(error.to_string(), "peer QUIC connect timed out after 10ms");
    }

    #[tokio::test]
    async fn quic_relay_forwards_unidirectional_streams() {
        let peer_server =
            Endpoint::server(test_server_config(), "127.0.0.1:0".parse().unwrap()).unwrap();
        let peer_addr = peer_server.local_addr().unwrap();
        let relay_server =
            Endpoint::server(test_server_config(), "127.0.0.1:0".parse().unwrap()).unwrap();
        let relay_addr = relay_server.local_addr().unwrap();
        let relay_client_config = stargate_tls::build_insecure_quic_client_config().unwrap();
        let relay_endpoints =
            build_relay_endpoints(RelayEndpointConfig::default(), relay_client_config)
                .expect("relay endpoints");

        let (received_tx, received_rx) = tokio::sync::oneshot::channel();
        let peer_task = tokio::spawn(async move {
            let incoming = peer_server.accept().await.expect("peer should accept");
            let connection = incoming.await.expect("peer connection should complete");
            let mut recv = connection
                .accept_uni()
                .await
                .expect("peer should accept relayed uni stream");
            let body = recv.read_to_end(1024).await.expect("read uni stream");
            received_tx.send(body).expect("send received bytes");
            connection.close(0u32.into(), b"test complete");
        });

        let peer = PeerTarget {
            dial_addr: peer_addr.to_string(),
            server_name: "stargate".to_string(),
        };
        let relay_task = tokio::spawn(async move {
            let incoming = relay_server.accept().await.expect("relay should accept");
            let connection = incoming.await.expect("relay connection should complete");
            forward_quic_connection(connection, &peer, &relay_endpoints, Duration::from_secs(5))
                .await
                .expect("relay should forward connection");
        });

        let mut client_endpoint = Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
        client_endpoint
            .set_default_client_config(stargate_tls::build_insecure_quic_client_config().unwrap());
        let client_connection = client_endpoint
            .connect(relay_addr, "stargate")
            .unwrap()
            .await
            .unwrap();
        let mut send = client_connection.open_uni().await.unwrap();
        send.write_all(b"hello over uni").await.unwrap();
        send.finish().unwrap();

        let received = tokio::time::timeout(Duration::from_secs(5), received_rx)
            .await
            .expect("relayed unidirectional stream should arrive")
            .expect("peer task should send received bytes");
        assert_eq!(received, b"hello over uni");

        client_connection.close(0u32.into(), b"test complete");
        peer_task.await.unwrap();
        relay_task.abort();
    }

    // Reverse tunnel shape: pylon (client) sends part of the response, then resets
    // the stream, as it does when its output timeout fires.
    #[tokio::test]
    async fn quic_relay_propagates_response_stream_reset() {
        let peer_server =
            Endpoint::server(test_server_config(), "127.0.0.1:0".parse().unwrap()).unwrap();
        let peer_addr = peer_server.local_addr().unwrap();
        let relay_server =
            Endpoint::server(test_server_config(), "127.0.0.1:0".parse().unwrap()).unwrap();
        let relay_addr = relay_server.local_addr().unwrap();
        let relay_endpoints = build_relay_endpoints(
            RelayEndpointConfig::default(),
            stargate_tls::build_insecure_quic_client_config().unwrap(),
        )
        .expect("relay endpoints");

        let (partial_seen_tx, partial_seen_rx) = tokio::sync::oneshot::channel::<()>();
        let peer_task = tokio::spawn(async move {
            let incoming = peer_server.accept().await.expect("peer should accept");
            let connection = incoming.await.expect("peer connection should complete");
            let (mut send, mut recv) = connection.open_bi().await.expect("open request stream");
            send.write_all(b"request").await.expect("write request");
            send.finish().expect("finish request");
            let mut partial = [0u8; 15];
            recv.read_exact(&mut partial)
                .await
                .expect("read partial body");
            assert_eq!(&partial, b"data: partial\n\n");
            partial_seen_tx.send(()).expect("report partial body");
            let rest = recv.read_to_end(1024).await;
            connection.close(0u32.into(), b"test complete");
            rest
        });

        let peer = PeerTarget {
            dial_addr: peer_addr.to_string(),
            server_name: "stargate".to_string(),
        };
        let relay_task = tokio::spawn(async move {
            let incoming = relay_server.accept().await.expect("relay should accept");
            let connection = incoming.await.expect("relay connection should complete");
            let _ = forward_quic_connection(
                connection,
                &peer,
                &relay_endpoints,
                Duration::from_secs(5),
            )
            .await;
        });

        let mut client_endpoint = Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
        client_endpoint
            .set_default_client_config(stargate_tls::build_insecure_quic_client_config().unwrap());
        let client_connection = client_endpoint
            .connect(relay_addr, "stargate")
            .unwrap()
            .await
            .unwrap();
        let (mut send, mut recv) = client_connection
            .accept_bi()
            .await
            .expect("pylon should accept the relayed request stream");
        assert_eq!(recv.read_to_end(1024).await.unwrap(), b"request");
        send.write_all(b"data: partial\n\n").await.unwrap();
        partial_seen_rx
            .await
            .expect("peer should see the partial body");
        send.reset(0u32.into()).unwrap();

        let rest = tokio::time::timeout(Duration::from_secs(5), peer_task)
            .await
            .expect("peer should observe the end of the response stream")
            .expect("peer task should not panic");
        assert!(
            matches!(
                rest,
                Err(quinn::ReadToEndError::Read(quinn::ReadError::Reset(_)))
            ),
            "a pylon reset must reach Stargate as a reset, not a clean end: {rest:?}"
        );
        client_connection.close(0u32.into(), b"test complete");
        relay_task.abort();
    }

    #[tokio::test]
    async fn quic_relay_shutdown_drains_admitted_stream_and_stops_accepting_new_streams() {
        let peer_server =
            Endpoint::server(test_server_config(), "127.0.0.1:0".parse().unwrap()).unwrap();
        let peer_addr = peer_server.local_addr().unwrap();
        let relay_server =
            Endpoint::server(test_server_config(), "127.0.0.1:0".parse().unwrap()).unwrap();
        let relay_addr = relay_server.local_addr().unwrap();
        let relay_endpoints = build_relay_endpoints(
            RelayEndpointConfig::default(),
            stargate_tls::build_insecure_quic_client_config().unwrap(),
        )
        .expect("relay endpoints");

        let (request_received_tx, request_received_rx) = tokio::sync::oneshot::channel();
        let (send_response_tx, send_response_rx) = tokio::sync::oneshot::channel();
        let peer_task = tokio::spawn(async move {
            let incoming = peer_server.accept().await.expect("peer should accept");
            let connection = incoming.await.expect("peer connection should complete");
            let (mut send, mut recv) = connection
                .accept_bi()
                .await
                .expect("peer should accept the admitted stream");
            let body = recv.read_to_end(1024).await.expect("read request");
            drop(recv);
            request_received_tx
                .send(body)
                .expect("report admitted request");
            send_response_rx.await.expect("release response");
            send.write_all(b"drained response")
                .await
                .expect("write response");
            send.finish().expect("finish response");

            let Err(error) = connection.accept_bi().await else {
                panic!("a stream opened after shutdown must not reach the peer");
            };
            // D-SG-21 (SRD RES-08, SVC-03): the router's own shutdown is not Stargate's
            // go-away; Stargate's leg closes with code 0.
            assert_application_close(&error, RELAY_LEG_LOST_CLOSE_CODE, b"router shutdown");
        });

        let peer = PeerTarget {
            dial_addr: peer_addr.to_string(),
            server_name: "stargate".to_string(),
        };
        let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel();
        let mut relay_task = tokio::spawn(async move {
            let incoming = relay_server.accept().await.expect("relay should accept");
            let connection = incoming.await.expect("relay connection should complete");
            forward_quic_connection_until_shutdown(
                connection,
                &peer,
                &relay_endpoints,
                Duration::from_secs(5),
                async move {
                    let _ = shutdown_rx.await;
                },
            )
            .await
            .expect("relay should drain cleanly");
        });

        let mut client_endpoint = Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
        client_endpoint
            .set_default_client_config(stargate_tls::build_insecure_quic_client_config().unwrap());
        let client_connection = client_endpoint
            .connect(relay_addr, "stargate")
            .unwrap()
            .await
            .unwrap();
        let (mut send, mut recv) = client_connection.open_bi().await.unwrap();
        send.write_all(b"admitted request").await.unwrap();
        send.finish().unwrap();
        drop(send);

        assert_eq!(
            request_received_rx
                .await
                .expect("peer should receive request"),
            b"admitted request"
        );
        shutdown_tx.send(()).expect("start relay shutdown");
        assert!(
            tokio::time::timeout(Duration::from_millis(20), &mut relay_task)
                .await
                .is_err(),
            "shutdown must wait for the admitted stream"
        );

        let (mut rejected_send, _rejected_recv) = client_connection.open_bi().await.unwrap();
        rejected_send.write_all(b"late request").await.unwrap();
        rejected_send.finish().unwrap();
        send_response_tx.send(()).expect("allow response");

        assert_eq!(
            recv.read_to_end(1024).await.expect("read drained response"),
            b"drained response"
        );
        drop(recv);
        tokio::time::timeout(Duration::from_secs(2), relay_task)
            .await
            .expect("relay should finish after its admitted stream")
            .expect("relay task should not panic");
        tokio::time::timeout(Duration::from_secs(2), peer_task)
            .await
            .expect("peer should observe the drained connection close")
            .expect("peer task should not panic");
    }

    // Reverse tunnel shape: Stargate (peer) drops a request that pylon (client) has
    // not answered yet; pylon must see STOP_SENDING while it is still silent.
    #[tokio::test]
    async fn quic_relay_propagates_stop_sending_to_silent_responder() {
        let peer_server =
            Endpoint::server(test_server_config(), "127.0.0.1:0".parse().unwrap()).unwrap();
        let peer_addr = peer_server.local_addr().unwrap();
        let relay_server =
            Endpoint::server(test_server_config(), "127.0.0.1:0".parse().unwrap()).unwrap();
        let relay_addr = relay_server.local_addr().unwrap();
        let relay_endpoints = build_relay_endpoints(
            RelayEndpointConfig::default(),
            stargate_tls::build_insecure_quic_client_config().unwrap(),
        )
        .expect("relay endpoints");

        let (request_read_tx, request_read_rx) = tokio::sync::oneshot::channel::<()>();
        let peer_task = tokio::spawn(async move {
            let incoming = peer_server.accept().await.expect("peer should accept");
            let connection = incoming.await.expect("peer connection should complete");
            let (mut send, mut recv) = connection.open_bi().await.expect("open request stream");
            send.write_all(b"request").await.expect("write request");
            send.finish().expect("finish request");
            request_read_rx
                .await
                .expect("pylon should read the request");
            // A non-zero code shows the relay forwards the code, not its own drop's 0.
            recv.stop(7u32.into()).expect("stop the response stream");
            // Keep the connection open: only the stream is abandoned.
            std::future::pending::<()>().await;
        });

        let peer = PeerTarget {
            dial_addr: peer_addr.to_string(),
            server_name: "stargate".to_string(),
        };
        let relay_task = tokio::spawn(async move {
            let incoming = relay_server.accept().await.expect("relay should accept");
            let connection = incoming.await.expect("relay connection should complete");
            let _ = forward_quic_connection(
                connection,
                &peer,
                &relay_endpoints,
                Duration::from_secs(5),
            )
            .await;
        });

        let mut client_endpoint = Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
        client_endpoint
            .set_default_client_config(stargate_tls::build_insecure_quic_client_config().unwrap());
        let client_connection = client_endpoint
            .connect(relay_addr, "stargate")
            .unwrap()
            .await
            .unwrap();
        let (send, mut recv) = client_connection
            .accept_bi()
            .await
            .expect("pylon should accept the relayed request stream");
        assert_eq!(recv.read_to_end(1024).await.unwrap(), b"request");
        request_read_tx.send(()).expect("report request read");

        let stopped = tokio::time::timeout(Duration::from_secs(5), send.stopped())
            .await
            .expect("a silent pylon stream must see STOP_SENDING through the relay");
        assert_eq!(
            stopped,
            Ok(Some(7u32.into())),
            "pylon must see the peer's STOP_SENDING code"
        );
        client_connection.close(0u32.into(), b"test complete");
        relay_task.abort();
        peer_task.abort();
    }

    /// pool-link's `StreamStopCode::GoAway`, the code Stargate closes a tunnel with when it
    /// leaves (D-SG-21).
    const GO_AWAY: VarInt = VarInt::from_u32(3);

    fn assert_application_close(error: &quinn::ConnectionError, code: VarInt, reason: &[u8]) {
        match error {
            quinn::ConnectionError::ApplicationClosed(close) => {
                assert_eq!(close.error_code, code, "close code: {error:?}");
                assert_eq!(&close.reason[..], reason, "close reason: {error:?}");
            }
            other => panic!("expected an application close, got {other:?}"),
        }
    }

    /// Forwards UDP datagrams between the first client and `server_addr` until `cut` is set,
    /// then drops everything, like a network path that went silent.
    async fn spawn_cuttable_udp_path(
        server_addr: SocketAddr,
        cut: Arc<std::sync::atomic::AtomicBool>,
    ) -> SocketAddr {
        let socket = Arc::new(
            tokio::net::UdpSocket::bind("127.0.0.1:0")
                .await
                .expect("UDP path should bind"),
        );
        let path_addr = socket.local_addr().expect("UDP path local addr");
        tokio::spawn(async move {
            let mut client_addr = None;
            let mut buf = vec![0_u8; 65_535];
            loop {
                let Ok((len, from)) = socket.recv_from(&mut buf).await else {
                    return;
                };
                if cut.load(std::sync::atomic::Ordering::SeqCst) {
                    continue;
                }
                let to = if from == server_addr {
                    let Some(client) = client_addr else { continue };
                    client
                } else {
                    client_addr = Some(from);
                    server_addr
                };
                let _ = socket.send_to(&buf[..len], to).await;
            }
        });
        path_addr
    }

    /// A tunnel client connected through the relay to an upstream standing in for Stargate,
    /// with a cuttable network path on each leg and short relay liveness settings.
    struct RelayedTunnel {
        client: quinn::Connection,
        upstream: quinn::Connection,
        cut_downstream: Arc<std::sync::atomic::AtomicBool>,
        cut_upstream: Arc<std::sync::atomic::AtomicBool>,
        relay_task: tokio::task::JoinHandle<Result<()>>,
        _endpoints: [Endpoint; 2],
    }

    impl RelayedTunnel {
        async fn start() -> Self {
            let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
            // Short liveness, so a cut leg times out within a test; quinn's defaults on the
            // client and the upstream, like a released Pylon and Stargate.
            let liveness = RelayEndpointConfig {
                max_idle_timeout: Duration::from_millis(600),
                keep_alive_interval: Some(Duration::from_millis(150)),
            };
            let upstream_server =
                Endpoint::server(test_server_config(), "127.0.0.1:0".parse().unwrap()).unwrap();
            let cut_upstream = Arc::new(std::sync::atomic::AtomicBool::new(false));
            let upstream_path = spawn_cuttable_udp_path(
                upstream_server.local_addr().unwrap(),
                cut_upstream.clone(),
            )
            .await;
            let mut relay_server_config = test_server_config();
            relay_server_config.transport_config(build_relay_transport_config(liveness).unwrap());
            let relay_server =
                Endpoint::server(relay_server_config, "127.0.0.1:0".parse().unwrap()).unwrap();
            let cut_downstream = Arc::new(std::sync::atomic::AtomicBool::new(false));
            let downstream_path =
                spawn_cuttable_udp_path(relay_server.local_addr().unwrap(), cut_downstream.clone())
                    .await;
            let relay_endpoints = build_relay_endpoints(
                liveness,
                stargate_tls::build_insecure_quic_client_config().unwrap(),
            )
            .expect("relay endpoints");
            let peer = PeerTarget {
                dial_addr: upstream_path.to_string(),
                server_name: "stargate".to_string(),
            };
            let relay_task = tokio::spawn(async move {
                let incoming = relay_server.accept().await.expect("relay should accept");
                let connection = incoming.await.expect("relay connection should complete");
                forward_quic_connection_until_shutdown(
                    connection,
                    &peer,
                    &relay_endpoints,
                    Duration::from_secs(5),
                    std::future::pending(),
                )
                .await
            });

            let mut client_endpoint = Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
            client_endpoint.set_default_client_config(
                stargate_tls::build_insecure_quic_client_config().unwrap(),
            );
            let client = client_endpoint
                .connect(downstream_path, "stargate")
                .unwrap()
                .await
                .expect("the client should reach the relay");
            let upstream = tokio::time::timeout(Duration::from_secs(5), async {
                upstream_server
                    .accept()
                    .await
                    .expect("the upstream should accept the relay")
                    .await
                    .expect("the relay's upstream connection should complete")
            })
            .await
            .expect("the relay should dial the upstream");
            Self {
                client,
                upstream,
                cut_downstream,
                cut_upstream,
                relay_task,
                _endpoints: [client_endpoint, upstream_server],
            }
        }

        async fn relay_finished(self) {
            tokio::time::timeout(Duration::from_secs(5), self.relay_task)
                .await
                .expect("the relay should finish once a leg ended")
                .expect("the relay task should not panic")
                .expect("the relay should end without error");
        }
    }

    async fn closed_within(connection: &quinn::Connection, what: &str) -> quinn::ConnectionError {
        tokio::time::timeout(Duration::from_secs(5), connection.closed())
            .await
            .unwrap_or_else(|_| panic!("{what}"))
    }

    // D-SG-21 (SRD RES-08, DSC-03, SVC-03): Stargate closes a serve-only tunnel with the GoAway
    // code after draining; through the relay the tunnel client sees that code and reason, which
    // is how a protocol 4 proxy (no control stream) learns the replica is leaving.
    #[tokio::test]
    async fn quic_relay_copies_an_upstream_go_away_close_to_the_client() {
        let tunnel = RelayedTunnel::start().await;
        tunnel.upstream.close(GO_AWAY, b"stargate shutting down");

        let error = closed_within(&tunnel.client, "the client leg should close").await;
        assert_application_close(&error, GO_AWAY, b"stargate shutting down");
        tunnel.relay_finished().await;
    }

    // D-SG-21 (SRD RES-08, DSC-03, SVC-03): the copy works in the other direction too: the
    // tunnel client's application close reaches Stargate with its code and reason.
    #[tokio::test]
    async fn quic_relay_copies_a_client_application_close_upstream() {
        let tunnel = RelayedTunnel::start().await;
        tunnel.client.close(GO_AWAY, b"proxy leaving");

        let error = closed_within(&tunnel.upstream, "the upstream leg should close").await;
        assert_application_close(&error, GO_AWAY, b"proxy leaving");
        tunnel.relay_finished().await;
    }

    // D-SG-21 (SRD RES-08, DSC-03): a lost upstream leg (idle timeout) is not a go-away; the
    // client gets code 0, so a proxy redials as after any other lost tunnel.
    #[tokio::test]
    async fn quic_relay_closes_the_client_with_code_zero_when_the_upstream_is_lost() {
        let tunnel = RelayedTunnel::start().await;
        tunnel
            .cut_upstream
            .store(true, std::sync::atomic::Ordering::SeqCst);

        let error = closed_within(&tunnel.client, "the client leg should close").await;
        assert_application_close(
            &error,
            RELAY_LEG_LOST_CLOSE_CODE,
            b"upstream connection lost",
        );
        tunnel.relay_finished().await;
    }

    // D-SG-21 (SRD RES-08, DSC-03): a lost client leg reaches Stargate as code 0, never GoAway.
    #[tokio::test]
    async fn quic_relay_closes_the_upstream_with_code_zero_when_the_client_is_lost() {
        let tunnel = RelayedTunnel::start().await;
        tunnel
            .cut_downstream
            .store(true, std::sync::atomic::Ordering::SeqCst);

        let error = closed_within(&tunnel.upstream, "the upstream leg should close").await;
        assert_application_close(
            &error,
            RELAY_LEG_LOST_CLOSE_CODE,
            b"downstream connection lost",
        );
        tunnel.relay_finished().await;
    }

    // D-SG-21 (SRD RES-08, DSC-03, SVC-03): the mapping: an application close is copied, every
    // other end of a leg maps to code 0 with the relay's own reason.
    #[test]
    fn relayed_close_copies_application_closes_and_maps_other_ends_to_code_zero() {
        let go_away = quinn::ConnectionError::ApplicationClosed(quinn::ApplicationClose {
            error_code: GO_AWAY,
            reason: (&b"stargate shutting down"[..]).into(),
        });
        assert_eq!(
            relayed_close(&go_away, b"lost"),
            (GO_AWAY, &b"stargate shutting down"[..])
        );
        let transport_close = quinn::ConnectionError::ConnectionClosed(quinn::ConnectionClose {
            error_code: quinn::TransportErrorCode::PROTOCOL_VIOLATION,
            frame_type: None,
            reason: (&b"bad frame"[..]).into(),
        });
        for ended in [
            quinn::ConnectionError::TimedOut,
            quinn::ConnectionError::Reset,
            quinn::ConnectionError::LocallyClosed,
            quinn::ConnectionError::VersionMismatch,
            transport_close,
        ] {
            assert_eq!(
                relayed_close(&ended, b"lost"),
                (RELAY_LEG_LOST_CLOSE_CODE, &b"lost"[..]),
                "{ended:?}"
            );
        }
    }

    // D-SG-21 (SRD RES-08): a copied reason fits one QUIC packet and stays UTF-8.
    #[test]
    fn relayed_close_reason_is_bounded_at_a_character_boundary() {
        let short = "stargate shutting down".as_bytes();
        assert_eq!(bounded_close_reason(short), short);

        // "x" then two-byte characters: the limit falls inside a character.
        let utf8 = format!("x{}", "\u{e9}".repeat(MAX_RELAYED_CLOSE_REASON_BYTES));
        let bounded = bounded_close_reason(utf8.as_bytes());
        assert_eq!(bounded.len(), MAX_RELAYED_CLOSE_REASON_BYTES - 1);
        assert!(std::str::from_utf8(bounded).is_ok());

        let binary = vec![0xff_u8; MAX_RELAYED_CLOSE_REASON_BYTES * 2];
        assert_eq!(
            bounded_close_reason(&binary).len(),
            MAX_RELAYED_CLOSE_REASON_BYTES
        );
    }
}
