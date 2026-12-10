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
//!   raw QUIC get the v2 ack (selected version, Stargate ID, lease and heartbeat) and then run the
//!   pool control stream (`control`, D-API-05). They need no registration: membership comes from
//!   the control stream. A v2 handshake without a pool identity, or over HTTP/3, is served as v1.
//! - The v2 tunnel counts as one of its pool's serving tunnels while its session runs
//!   (`routing_state::PoolTunnels`; SDD 3.7, D-DSC-05; SRD DSC-05, OBS-11).

use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result, bail};
use quinn::{Connection, SendStream};
use tracing::{debug, info, warn};

use stargate_protocol::{HandshakeRequest, TunnelTransportProtocol};

use crate::auth::PoolPrincipal;

use super::control::{ControlHandshake, run_control_session};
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
        // D-SEC-05 (SRD PSA-10): accepting requests over a tunnel needs the serve right.
        .authenticate_for(
            handshake.auth_token.as_deref(),
            crate::auth::AuthPurpose::Serve,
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
// D-SEC-05 (SRD PSA-09): the control stream that follows is bound to `pool`.
/// Accepts a v2 handshake from `pool` and runs its control session until it ends.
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
    // D-SG-08 (SRD DSC-07): refuse a stale incarnation before the tunnel opens a control stream.
    if let Err(refusal) =
        dispatch
            .state
            .pools()
            .check_incarnation(&pool.pool_id, &replica_id, handshake.incarnation)
    {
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
    let protocol_version =
        stargate_protocol::negotiate_protocol_version(handshake.protocol_version)
            .context("v2 handshake offers a supported version")?;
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
    info!(
        pool_id = %pool.pool_id,
        replica_id = %replica_id,
        incarnation = handshake.incarnation,
        protocol_version,
        "reverse tunnel v2 established; awaiting its control stream"
    );
    // D-DSC-05 (SRD DSC-05, OBS-11): the serving tunnel counts for its pool while it is open,
    // announced or not, so coverage can report tunnels without an announcement.
    let _tunnel = dispatch.state.pools().tunnels().track(&pool.pool_id);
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
