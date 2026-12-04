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

//! Outbound WatchStargates v2 streams: how a replica reads the other regions' lists and its
//! local peers' own state.
//!
//! Implements:
//! - SDD 3.7, D-DSC-01 (SRD DSC-01, DSC-03, DSC-08): a replica builds its environment list
//!   from headless DNS in its region and from each other region's own list, read through
//!   that region's seed (`--remote-stargate-url`) with scope `REGION`. It also reads each
//!   local peer's own entry (scope `REPLICA`), so the state a peer reports about itself
//!   (D-SG-20, D-SG-21) reaches every list of the region.
//! - SDD 3.7, D-DSC-04 on the server side (SRD DSC-09, RES-03): a follower reports a source
//!   as unavailable on any error, end of stream or silence longer than the idle timeout;
//!   the list keeps the source's last set. Only a list the source returns replaces it.
//!
//! Each follower retries with jittered exponential backoff (1 s doubling to 30 s), reset by
//! every list received. It presents `--watch-client-token-path` as a bearer token when set,
//! re-read on every connection so a rotated projected token is picked up, and verifies
//! `https` seeds against the platform roots or `--watch-client-ca-cert-path`.
//!
//! Compatibility: a v1 source (a released Stargate, or the stargate-k8s-router's own
//! answer) ignores the request fields and answers version 0. Its `stargates` are its own
//! region (released servers list headless DNS only) and are taken as the region's set, with
//! no v2 fields; its `watch_stargate_urls` are ignored, since this replica has its own seeds.
//!
//! Design note (D-DSC-01): the SDD does not say how a replica authenticates to another
//! region's WatchStargates once it requires a pool token. A replica presents a projected
//! service-account token of its own, which the other regions' issuer registries list like a
//! pool identity with any right. A namespace that declares no routing keys and no models
//! makes such an identity discovery-only: serving and publishing need a routing key.

use std::sync::Arc;
use std::time::Duration;

use rand::Rng;
use stargate_auth::AuthTokenProvider;
use stargate_proto::pb::stargate_control_plane_client::StargateControlPlaneClient;
use stargate_proto::pb::{WatchStargatesRequest, WatchStargatesResponse};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;
use tonic::transport::{Certificate, ClientTlsConfig, Endpoint};
use tracing::{debug, info, warn};

/// First retry delay after a source becomes unavailable.
pub(crate) const FOLLOW_RETRY_INITIAL: Duration = Duration::from_secs(1);
/// Longest retry delay.
pub(crate) const FOLLOW_RETRY_MAX: Duration = Duration::from_secs(30);
/// TCP and TLS connect timeout of one attempt.
const FOLLOW_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
/// Largest list accepted from a source, before decoding (SRD SEC-L2-08).
const FOLLOW_MAX_MESSAGE_BYTES: usize = 4 * 1024 * 1024;

/// How this replica opens outbound WatchStargates streams.
#[derive(Clone, Debug)]
pub(crate) struct WatchClient {
    /// Bearer token for sources that require a pool token.
    pub(crate) token: Option<AuthTokenProvider>,
    /// Extra trust roots for `https` seeds; `None` uses the platform roots.
    pub(crate) tls_ca_pem: Option<Vec<u8>>,
    /// A source that sends nothing for this long is treated as unavailable. Servers send at
    /// least every `--watch-heartbeat-ms`; this is three of them.
    pub(crate) idle_timeout: Duration,
}

/// What a follower reports.
#[derive(Clone, Debug, PartialEq)]
pub(crate) enum FollowUpdate {
    /// A list the source returned. It replaces the source's previous set.
    List(WatchStargatesResponse),
    /// The source cannot be read; its last set stays (D-DSC-04).
    Unavailable,
}

impl WatchClient {
    async fn open(
        &self,
        url: &str,
        request: WatchStargatesRequest,
    ) -> anyhow::Result<tonic::Streaming<WatchStargatesResponse>> {
        let mut endpoint =
            Endpoint::from_shared(url.to_owned())?.connect_timeout(FOLLOW_CONNECT_TIMEOUT);
        if url.starts_with("https://") {
            let tls = match &self.tls_ca_pem {
                Some(pem) => ClientTlsConfig::new().ca_certificate(Certificate::from_pem(pem)),
                None => ClientTlsConfig::new().with_enabled_roots(),
            };
            endpoint = endpoint.tls_config(tls)?;
        }
        let channel = endpoint.connect().await?;
        let mut request = tonic::Request::new(request);
        if let Some(token) = &self.token {
            let token = token.resolve_token().await?;
            request
                .metadata_mut()
                .insert("authorization", format!("Bearer {token}").parse()?);
        }
        let response = StargateControlPlaneClient::new(channel)
            .max_decoding_message_size(FOLLOW_MAX_MESSAGE_BYTES)
            .watch_stargates(request)
            .await?;
        Ok(response.into_inner())
    }
}

/// Jittered exponential backoff.
struct Backoff {
    next: Duration,
}

impl Backoff {
    fn new() -> Self {
        Self {
            next: FOLLOW_RETRY_INITIAL,
        }
    }

    fn reset(&mut self) {
        self.next = FOLLOW_RETRY_INITIAL;
    }

    /// The next delay, between 80 and 120 percent of the nominal one.
    fn next_delay(&mut self) -> Duration {
        let nominal = self.next;
        self.next = (self.next * 2).min(FOLLOW_RETRY_MAX);
        nominal.mul_f64(rand::rng().random_range(0.8..1.2))
    }
}

/// Follows one source until `stop` is cancelled. Sends `(id, update)` on `updates`; returns
/// early when the receiver is gone.
// D-DSC-01 (SRD DSC-01, DSC-08), D-DSC-04 (SRD DSC-09): follow a source; an outage keeps its set.
pub(crate) async fn follow<Id: Clone + Send + 'static>(
    client: Arc<WatchClient>,
    url: String,
    request: WatchStargatesRequest,
    id: Id,
    updates: mpsc::Sender<(Id, FollowUpdate)>,
    stop: CancellationToken,
) {
    let mut backoff = Backoff::new();
    let mut reachable = None::<bool>;
    let send = |update| {
        let updates = updates.clone();
        let id = id.clone();
        async move { updates.send((id, update)).await.is_ok() }
    };
    loop {
        let failure = tokio::select! {
            _ = stop.cancelled() => return,
            failure = async {
                let mut stream = match client.open(&url, request).await {
                    Ok(stream) => stream,
                    Err(error) => return Some(format!("{error:#}")),
                };
                loop {
                    match tokio::time::timeout(client.idle_timeout, stream.message()).await {
                        Ok(Ok(Some(list))) => {
                            backoff.reset();
                            if reachable != Some(true) {
                                info!(source = %url, "WatchStargates source is reachable");
                                reachable = Some(true);
                            }
                            if !send(FollowUpdate::List(list)).await {
                                return None;
                            }
                        }
                        Ok(Ok(None)) => return Some("stream ended".to_owned()),
                        Ok(Err(status)) => return Some(format!("{status}")),
                        Err(_) => return Some("no list within the idle timeout".to_owned()),
                    }
                }
            } => failure,
        };
        let Some(reason) = failure else {
            return;
        };
        if reachable != Some(false) {
            warn!(
                source = %url,
                reason = %reason,
                "WatchStargates source is unavailable; keeping its last list"
            );
            reachable = Some(false);
            if !send(FollowUpdate::Unavailable).await {
                return;
            }
        } else {
            debug!(source = %url, reason = %reason, "WatchStargates source still unavailable");
        }
        tokio::select! {
            _ = stop.cancelled() => return,
            _ = tokio::time::sleep(backoff.next_delay()) => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn backoff_doubles_to_the_cap_with_jitter_and_resets() {
        let mut backoff = Backoff::new();
        let delays: Vec<Duration> = (0..8).map(|_| backoff.next_delay()).collect();
        assert!(
            delays[0] >= Duration::from_millis(800) && delays[0] <= Duration::from_millis(1200)
        );
        assert!(
            delays[1] >= Duration::from_millis(1600) && delays[1] <= Duration::from_millis(2400)
        );
        assert!(delays[7] <= FOLLOW_RETRY_MAX.mul_f64(1.2));
        assert!(delays[7] >= FOLLOW_RETRY_MAX.mul_f64(0.8));
        backoff.reset();
        assert!(backoff.next_delay() <= Duration::from_millis(1200));
    }
}
