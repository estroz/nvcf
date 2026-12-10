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

//! The reverse tunnel handshake: authenticate the pool proxy and bind the tunnel.
//!
//! - v1 handshakes (released Pylons, `protocolVersion` 0 or 1) attach the tunnel to a gRPC
//!   registration of the same principal and get the unchanged v1 ack (SDD 3.3, D-SG-30; SRD
//!   PSA-13, MDL-06). Compatibility: the ack a v1 client receives is the one released Stargates
//!   send (`accepted`, `reason`; every v2 field at its v1 default).
//! - v2 handshakes (SDD 3.8, D-API-04; SRD PXY-01, SVC-04) from a projected pool identity over
//!   raw QUIC negotiate wire protocol 4 (SDD 3.6, D-PRL-09); an offer of 2 or 3 (the relay role
//!   embedded in every pool proxy, removed) is refused. They get the v2 ack (selected version,
//!   Stargate ID, lease and heartbeat) and need no registration. What follows depends on the
//!   identity (D-SEC-05, the issuer registry's `publishes_for`):
//!   - a pool relay's identity (`publish` with a `publishes_for` mapping): the connection
//!     carries the pool's control stream (`control`, D-API-05), which announces, leases and
//!     publishes the pool;
//!   - a pool proxy's identity (`serve`): the connection is a serving tunnel (`serve`), routed
//!     once the pool's relay announced the pool; a control stream on it is refused.
//!
//!   A v2 handshake without a pool identity, or over HTTP/3, is served as v1.
//! - A proxy's serving tunnel counts as one of its pool's serving tunnels while it is open
//!   (`routing_state::PoolTunnels`; SDD 3.7, D-DSC-05; SRD DSC-05, OBS-11); a relay's connection
//!   does not.

use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result, bail};
use quinn::{Connection, SendStream};
use tracing::{debug, info, warn};

use stargate_protocol::{HandshakeRequest, TunnelTransportProtocol};

use crate::auth::{AuthRefusal, AuthRefusalReason, PoolPrincipal, PoolRight};
use crate::routing_state::ReplicaRole;

use super::control::{ControlHandshake, run_control_session};
use super::serve::{ServeHandshake, run_serve_session};
use super::{
    ReverseConnectionCleanupKind, ReverseDispatchContext, spawn_reverse_connection_cleanup,
    spawn_reverse_connection_revalidation,
};

pub(super) async fn handle_reverse_handshake(
    connection: Connection,
    dispatch: &ReverseDispatchContext,
) -> Result<()> {
    let proxy = dispatch.proxy.as_ref();
    let state = dispatch.state.as_ref();
    let task_tracker = &dispatch.task_tracker;
    let (mut quinn_send, mut quinn_recv) = connection
        .accept_bi()
        .await
        .context("accept handshake stream")?;

    // D-SG-17 (SRD SEC-L2-08): pool-link's `read_handshake` refuses a handshake over its 64 KiB
    // cap from the segment table, before reading the rest; the connection is then dropped.
    let handshake = stargate_protocol::read_handshake(&mut quinn_recv)
        .await
        .context("read handshake message")?;
    // D-API-04 (SRD PXY-01, SVC-04), D-SG-08 (SRD DSC-07): a v2 handshake names its replica and a
    // non-zero incarnation; v1 handshakes always pass.
    if let Err(error) = handshake.validate() {
        send_handshake_nack(
            &mut quinn_send,
            &error.to_string(),
            proxy.config.connect_timeout,
        )
        .await?;
        bail!("invalid v2 reverse handshake: {error}");
    }
    let inference_server_id = handshake.inference_server_id.clone();

    if inference_server_id.is_empty() {
        send_handshake_nack(
            &mut quinn_send,
            "empty inference_server_id",
            proxy.config.connect_timeout,
        )
        .await?;
        bail!("empty inference_server_id in reverse handshake");
    }

    let result = match proxy
        .authenticator
        // D-SEC-05 (SRD PSA-10), D-PRL-09 (SRD PSA-10): a tunnel needs the serve right, or a
        // relay identity (publish with publishes_for) for its control stream; the v1 path below
        // still needs serve.
        .authenticate_for(
            handshake.auth_token.as_deref(),
            crate::auth::AuthPurpose::Tunnel,
        )
        .await
    {
        Ok(result) => result,
        Err(e) => {
            warn!(
                inference_server_id = %inference_server_id,
                error = %e,
                "reverse handshake authentication failed"
            );
            send_handshake_nack(
                &mut quinn_send,
                "authentication failed",
                proxy.config.connect_timeout,
            )
            .await?;
            bail!("authentication failed for reverse handshake: {inference_server_id}");
        }
    };

    info!(
        inference_server_id = %inference_server_id,
        routing_key = ?result.routing_key,
        protocol_version = handshake.protocol_version,
        "reverse handshake authenticated"
    );

    // D-API-04 (SRD PXY-01, SVC-04), D-SEC-05 (SRD PSA-09): v2 needs a pool identity and raw QUIC.
    if !handshake.is_legacy() {
        match &result.pool {
            Some(pool) if proxy.config.tunnel_protocol == TunnelTransportProtocol::RawQuic => {
                return accept_v2_handshake(
                    connection,
                    quinn_send,
                    dispatch,
                    pool.clone(),
                    &handshake,
                )
                .await;
            }
            _ => debug!(
                inference_server_id = %inference_server_id,
                tunnel_protocol = %proxy.config.tunnel_protocol,
                has_pool_identity = result.pool.is_some(),
                "serving a v2 reverse handshake as v1"
            ),
        }
    }

    // D-SEC-05 (SRD PSA-10): a v1 tunnel serves requests, so a pool identity needs `serve` (a
    // relay identity authenticated for its control stream only). Counted like any refusal.
    if result
        .pool
        .as_ref()
        .is_some_and(|pool| !pool.has_right(PoolRight::Serve))
    {
        proxy
            .authenticator
            .record_refusal(&AuthRefusal::new(AuthRefusalReason::MissingRight), "serve");
        warn!(
            inference_server_id = %inference_server_id,
            "reverse handshake NACK: v1 tunnel from an identity without the serve right"
        );
        send_handshake_nack(
            &mut quinn_send,
            "authentication failed",
            proxy.config.connect_timeout,
        )
        .await?;
        bail!("v1 reverse handshake without the serve right: {inference_server_id}");
    }

    // D-SEC-05 (SRD PSA-09): the tunnel attaches only to a registration made
    // by the same principal (same pool ID, or legacy to legacy).
    let pool_id = result.pool.as_ref().map(|pool| pool.pool_id.as_str());
    let Some(registration) = state.reverse_tunnel_registration(pool_id, &inference_server_id)
    else {
        warn!(
            inference_server_id = %inference_server_id,
            pool_id = pool_id.unwrap_or(""),
            "reverse handshake NACK: unauthorized inference_server_id"
        );
        send_handshake_nack(
            &mut quinn_send,
            "unauthorized inference_server_id",
            proxy.config.connect_timeout,
        )
        .await?;
        bail!("unauthorized inference_server_id in reverse handshake: {inference_server_id}");
    };

    if result.routing_key.as_deref() != registration.routing_key().as_deref()
        || registration.pool_id() != pool_id
    {
        warn!(
            inference_server_id = %inference_server_id,
            quic_routing_key = ?result.routing_key,
            stored_routing_key = ?registration.routing_key(),
            "reverse handshake NACK: routing key mismatch"
        );
        send_handshake_nack(
            &mut quinn_send,
            "routing key mismatch",
            proxy.config.connect_timeout,
        )
        .await?;
        bail!("QUIC routing_key does not match gRPC registration: {inference_server_id}");
    }

    if !proxy
        .store_reverse_connection(registration.clone(), connection.clone())
        .await
    {
        warn!(
            inference_server_id = %inference_server_id,
            "reverse handshake NACK: duplicate connection"
        );
        send_handshake_nack(
            &mut quinn_send,
            "duplicate connection",
            proxy.config.connect_timeout,
        )
        .await?;
        bail!("duplicate reverse tunnel connection for: {inference_server_id}");
    }
    // D-API-04 (SRD PXY-01, SVC-04): the shared HandshakeAck gained the v2 fields; defaults keep
    // this a v1 ack (protocol_version 0) until Stargate adopts the v2 handshake.
    let ack = stargate_protocol::HandshakeAck {
        accepted: true,
        reason: String::new(),
        ..Default::default()
    };
    stargate_protocol::write_handshake_ack(&mut quinn_send, &ack)
        .await
        .context("send ACK")?;
    quinn_send.finish().context("finish ACK stream")?;

    info!(inference_server_id = %inference_server_id, "reverse tunnel connection established");
    // D-SEC-03 (SRD PSA-06): the installed connection's own in-flight
    // counter lets an expired tunnel close as soon as it is idle.
    let in_flight = result.pool.as_ref().and_then(|_| {
        registration
            .tunnel_connections()
            .in_flight_counter(connection.stable_id())
    });
    spawn_reverse_connection_revalidation(
        task_tracker,
        proxy.authenticator.clone(),
        result.pool.zip(in_flight),
        registration.clone(),
        connection.clone(),
    );
    spawn_reverse_connection_cleanup(
        task_tracker,
        registration,
        connection,
        ReverseConnectionCleanupKind::Tunnel,
    );

    Ok(())
}

// D-API-04 (SRD PXY-01, SVC-04): the v2 ack; D-SG-08 (SRD DSC-06, DSC-07): lease and heartbeat;
// D-SEC-05 (SRD PSA-09): the session that follows is bound to `pool`; D-PRL-09 (SRD PRL-01,
// PSA-10): a relay identity's connection carries the control stream, a proxy's serves.
/// Accepts a v2 handshake from `pool` and runs its relay control session or its serving-tunnel
/// session until it ends.
async fn accept_v2_handshake(
    connection: Connection,
    mut quinn_send: SendStream,
    dispatch: &ReverseDispatchContext,
    pool: Arc<PoolPrincipal>,
    handshake: &HandshakeRequest,
) -> Result<()> {
    let proxy = dispatch.proxy.as_ref();
    let replica_id = handshake
        .replica_id
        .clone()
        .context("validated v2 handshake has a replica_id")?;
    // D-API-04 (SRD SVC-04), D-PRL-09 (SRD PRL-01): versions 2 and 3 (the relay role embedded in
    // every pool proxy) are refused; MIN_SUPPORTED_PROTOCOL_VERSION is 4. Negotiated first, so an
    // old peer always learns why.
    let Some(protocol_version) =
        stargate_protocol::negotiate_protocol_version(handshake.protocol_version)
    else {
        let reason = format!(
            "unsupported protocol version {}: this Stargate accepts {} and {} to {}",
            handshake.protocol_version,
            stargate_protocol::LEGACY_PROTOCOL_VERSION,
            stargate_protocol::MIN_SUPPORTED_PROTOCOL_VERSION,
            stargate_protocol::PROTOCOL_VERSION,
        );
        warn!(
            pool_id = %pool.pool_id,
            replica_id = %replica_id,
            offered = handshake.protocol_version,
            "reverse handshake NACK: {reason}"
        );
        send_handshake_nack(&mut quinn_send, &reason, proxy.config.connect_timeout).await?;
        bail!("v2 handshake offers an unsupported version: {replica_id}");
    };
    // D-SG-08 (SRD DSC-07): refuse a stale incarnation before the tunnel opens a control stream.
    // Relay and proxy replicas keep separate incarnation memory, so a serve identity cannot
    // lock its pool's relay out with the relay's replica ID.
    let role = if pool.is_relay() {
        ReplicaRole::Relay
    } else {
        ReplicaRole::Proxy
    };
    if let Err(refusal) = dispatch.state.pools().check_incarnation(
        &pool.pool_id,
        role,
        &replica_id,
        handshake.incarnation,
    ) {
        warn!(
            pool_id = %pool.pool_id,
            replica_id = %replica_id,
            incarnation = handshake.incarnation,
            "reverse handshake NACK: {refusal}"
        );
        send_handshake_nack(
            &mut quinn_send,
            &refusal.to_string(),
            proxy.config.connect_timeout,
        )
        .await?;
        bail!("stale incarnation in v2 reverse handshake: {replica_id}");
    }
    // D-SG-30 (SRD PSA-13, MDL-06): a pool uses the registration stream or the control stream.
    if dispatch.state.pool_uses_registration_stream(&pool.pool_id) {
        warn!(
            pool_id = %pool.pool_id,
            replica_id = %replica_id,
            "reverse handshake NACK: pool registers over the registration stream"
        );
        send_handshake_nack(
            &mut quinn_send,
            "pool registers over the registration stream",
            proxy.config.connect_timeout,
        )
        .await?;
        bail!("v2 handshake from a pool on the registration path: {replica_id}");
    }
    // D-SG-08 (SRD DSC-07): the handshake's accept order, taken before the ack, so a proxy's
    // later tunnel always has a later one: of two tunnels of the same process, the later wins.
    let accepted = dispatch.state.pools().next_tunnel_sequence();
    let ack = stargate_protocol::HandshakeAck {
        accepted: true,
        reason: String::new(),
        protocol_version,
        stargate_id: Some(proxy.stargate_id.clone()),
        lease_ms: proxy.pool_control.lease_ms(),
        heartbeat_ms: proxy.pool_control.heartbeat_ms(),
    };
    stargate_protocol::write_handshake_ack(&mut quinn_send, &ack)
        .await
        .context("send v2 ACK")?;
    quinn_send.finish().context("finish v2 ACK stream")?;
    let relay = role == ReplicaRole::Relay;
    info!(
        pool_id = %pool.pool_id,
        replica_id = %replica_id,
        incarnation = handshake.incarnation,
        protocol_version,
        role = if relay { "relay" } else { "proxy" },
        "reverse tunnel v2 established"
    );
    // D-SG-21 (SRD RES-08, SVC-03): both sessions are tracked, so shutdown waits for their
    // goAway drain before the listener closes the remaining connections.
    if relay {
        dispatch
            .control_sessions
            .track_future(run_control_session(
                dispatch.control.clone(),
                ControlHandshake {
                    connection,
                    principal: pool,
                    replica_id,
                    incarnation: handshake.incarnation,
                    // D-API-05 (SRD DSC-11): frames newer than the peer's version are never sent.
                    protocol_version,
                },
            ))
            .await;
    } else {
        dispatch
            .control_sessions
            .track_future(run_serve_session(
                dispatch.control.clone(),
                ServeHandshake {
                    connection,
                    principal: pool,
                    replica_id,
                    incarnation: handshake.incarnation,
                    accepted,
                },
            ))
            .await;
    }
    Ok(())
}

async fn send_handshake_nack(
    send: &mut SendStream,
    reason: &str,
    delivery_timeout: Duration,
) -> Result<()> {
    // D-API-04 (SRD PXY-01, SVC-04): v1 NACK; v2 fields stay at their defaults (see above).
    let ack = stargate_protocol::HandshakeAck {
        accepted: false,
        reason: reason.to_string(),
        ..Default::default()
    };
    stargate_protocol::write_handshake_ack(send, &ack)
        .await
        .context("send handshake NACK")?;
    send.finish().context("finish NACK stream")?;
    // finish() marks the stream as done but does not wait for QUIC to
    // deliver the bytes. The caller bail!s after this function returns,
    // which drops the Connection and tears down the transport before the
    // NACK reaches the client. stopped() blocks until the peer has
    // consumed the stream, ensuring the rejection reason is delivered.
    match tokio::time::timeout(delivery_timeout, send.stopped()).await {
        Ok(result) => {
            result?;
        }
        Err(_) => {
            warn!(
                timeout_ms = delivery_timeout.as_millis(),
                "timed out waiting for reverse handshake NACK delivery"
            );
        }
    }
    Ok(())
}
