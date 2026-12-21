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
//!   that region's seed (`--remote-region REGION=URL`, which requires this replica's
//!   `--region`) with scope `REGION`. It also reads each local peer's own entry (scope
//!   `REPLICA`), so the state a peer reports about itself (D-SG-20, D-SG-21) reaches every
//!   list of the region.
//! - SDD 3.7, D-DSC-04 on the server side (SRD DSC-09, RES-03): a follower reports a source
//!   as unavailable on any error, end of stream or silence longer than the idle timeout;
//!   the list keeps the source's last set. Only a list the source returns replaces it.
//!
//! Each follower retries with jittered exponential backoff (1 s doubling to 30 s), reset once
//! a stream has stayed up for a heartbeat, so a source that answers once and closes (a
//! draining pod) is not redialled every second. Opening a stream (connection, token,
//! response headers) has its own deadline (5 s), so a seed that accepts but never answers is
//! retried. A source that keeps flapping is logged at `debug` after its first flip. It presents `--watch-client-token-path` as a bearer token when set,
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
/// Deadline for opening a stream: connection, token and response headers.
pub(crate) const FOLLOW_OPEN_TIMEOUT: Duration = Duration::from_secs(5);
/// Largest list accepted from a source, before decoding (SRD SEC-L2-08).
const FOLLOW_MAX_MESSAGE_BYTES: usize = 4 * 1024 * 1024;

/// How this replica opens outbound WatchStargates streams.
#[derive(Clone, Debug)]
pub(crate) struct WatchClient {
    /// Bearer token for sources that require a pool token.
    pub(crate) token: Option<AuthTokenProvider>,
    /// Trust roots file for `https` seeds, read on every open with a last-known-good copy
    /// (D-SEC-02); `None` uses the platform roots.
    pub(crate) tls_ca: Option<Arc<CaBundleFile>>,
    /// Servers send at least every `--watch-heartbeat-ms`. A stream that stayed up this long
    /// resets the backoff.
    pub(crate) heartbeat: Duration,
    /// A source that sends nothing for this long is treated as unavailable: three heartbeats.
    pub(crate) idle_timeout: Duration,
    /// Deadline for opening a stream ([`FOLLOW_OPEN_TIMEOUT`]).
    pub(crate) open_timeout: Duration,
}

/// What a follower reports.
#[derive(Clone, Debug, PartialEq)]
pub(crate) enum FollowUpdate {
    /// A list the source returned. It replaces the source's previous set.
    List(WatchStargatesResponse),
    /// The source cannot be read; its last set stays (D-DSC-04).
    Unavailable,
}

// D-SEC-02 (SRD SEC-L2-02, PSA-01): the CA bundle is a file re-read without a restart, and a
// bad re-read keeps the last good bundle.
/// A PEM CA bundle file read on every use, keeping the last bundle that parsed.
///
/// A read that fails (missing file, unreadable, no certificate, a section that does not parse)
/// returns the last good bundle and logs a warning once per distinct failure; with no good
/// bundle yet, it fails. A Kubernetes projected volume swaps files atomically, but a hand-edited
/// or non-Kubernetes mount can be read half written, and a follower must not stop reconnecting
/// for that.
#[derive(Debug)]
pub(crate) struct CaBundleFile {
    path: std::path::PathBuf,
    state: parking_lot::Mutex<CaBundleState>,
}

#[derive(Debug, Default)]
struct CaBundleState {
    last_good: Option<Vec<u8>>,
    last_error: Option<String>,
}

impl CaBundleFile {
    pub(crate) fn new(path: std::path::PathBuf) -> Self {
        Self {
            path,
            state: parking_lot::Mutex::default(),
        }
    }

    /// The bundle now, or the last good one when this read fails.
    pub(crate) async fn read(&self) -> anyhow::Result<Vec<u8>> {
        let read = tokio::fs::read(&self.path)
            .await
            .map_err(anyhow::Error::from)
            .and_then(|pem| validate_ca_bundle(&pem).map(|()| pem));
        let mut state = self.state.lock();
        match read {
            Ok(pem) => {
                state.last_good = Some(pem.clone());
                state.last_error = None;
                Ok(pem)
            }
            Err(error) => {
                let error = format!("{error:#}");
                let Some(last_good) = state.last_good.clone() else {
                    anyhow::bail!(
                        "failed to read the watch client CA bundle {}: {error}",
                        self.path.display()
                    );
                };
                if state.last_error.as_deref() != Some(error.as_str()) {
                    warn!(
                        path = %self.path.display(),
                        error = %error,
                        "watch client CA bundle re-read failed; keeping the last good bundle"
                    );
                    state.last_error = Some(error);
                }
                Ok(last_good)
            }
        }
    }
}

/// Fails when `pem` holds no certificate or a certificate section that does not parse.
fn validate_ca_bundle(pem: &[u8]) -> anyhow::Result<()> {
    use rustls::pki_types::CertificateDer;
    use rustls::pki_types::pem::PemObject;

    let certificates = CertificateDer::pem_slice_iter(pem)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|error| anyhow::anyhow!("invalid PEM: {error}"))?;
    anyhow::ensure!(!certificates.is_empty(), "the bundle holds no certificate");
    Ok(())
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
            // D-SEC-02 (SRD SEC-L2-02, PSA-01): read the CA bundle at each open, so a rotated
            // bundle applies to the next stream without a restart.
            let tls = match &self.tls_ca {
                Some(bundle) => ClientTlsConfig::new()
                    .ca_certificate(Certificate::from_pem(bundle.read().await?)),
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
    // Set while streams end within a heartbeat of delivering a list; flips are then logged at
    // debug.
    let mut flapping = false;
    let send = |update| {
        let updates = updates.clone();
        let id = id.clone();
        async move { updates.send((id, update)).await.is_ok() }
    };
    loop {
        let opened_at = tokio::time::Instant::now();
        let mut delivered = false;
        let failure = tokio::select! {
            _ = stop.cancelled() => return,
            failure = async {
                let mut stream =
                    match tokio::time::timeout(client.open_timeout, client.open(&url, request))
                        .await
                    {
                        Ok(Ok(stream)) => stream,
                        Ok(Err(error)) => return Some(format!("{error:#}")),
                        Err(_) => return Some("no answer within the open timeout".to_owned()),
                    };
                loop {
                    match tokio::time::timeout(client.idle_timeout, stream.message()).await {
                        Ok(Ok(Some(list))) => {
                            delivered = true;
                            if opened_at.elapsed() >= client.heartbeat {
                                backoff.reset();
                                flapping = false;
                            }
                            if reachable != Some(true) {
                                if flapping {
                                    debug!(source = %url, "WatchStargates source is reachable");
                                } else {
                                    info!(source = %url, "WatchStargates source is reachable");
                                }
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
            if flapping {
                debug!(
                    source = %url,
                    reason = %reason,
                    "WatchStargates source is unavailable; keeping its last list"
                );
            } else {
                warn!(
                    source = %url,
                    reason = %reason,
                    "WatchStargates source is unavailable; keeping its last list"
                );
            }
            reachable = Some(false);
            if !send(FollowUpdate::Unavailable).await {
                return;
            }
        } else {
            debug!(source = %url, reason = %reason, "WatchStargates source still unavailable");
        }
        if delivered && opened_at.elapsed() < client.heartbeat {
            flapping = true;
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

    // D-SEC-02 (SRD SEC-L2-02, PSA-01): the CA bundle is re-read on every use; a bad re-read
    // keeps the last good bundle, and a new good bundle replaces it.
    #[tokio::test]
    async fn the_ca_bundle_is_re_read_and_keeps_the_last_good_one() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("ca.crt");
        let (first, _) = stargate_tls::generate_self_signed_cert().unwrap();
        let (second, _) = stargate_tls::generate_self_signed_cert().unwrap();

        let bundle = CaBundleFile::new(path.clone());
        assert!(
            bundle.read().await.is_err(),
            "no file and no good bundle yet"
        );

        std::fs::write(&path, &first).unwrap();
        assert_eq!(bundle.read().await.unwrap(), first);

        std::fs::write(&path, b"-----BEGIN CERTIFICATE-----\nnot base64").unwrap();
        assert_eq!(
            bundle.read().await.unwrap(),
            first,
            "a torn write keeps the last"
        );
        std::fs::write(&path, b"no certificate here").unwrap();
        assert_eq!(
            bundle.read().await.unwrap(),
            first,
            "an empty bundle keeps the last"
        );

        std::fs::write(&path, &second).unwrap();
        assert_eq!(
            bundle.read().await.unwrap(),
            second,
            "a rotated bundle applies"
        );

        std::fs::remove_file(&path).unwrap();
        assert_eq!(
            bundle.read().await.unwrap(),
            second,
            "a missing file keeps the last"
        );
    }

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

    use std::pin::Pin;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use futures::Stream;
    use stargate_proto::pb::stargate_control_plane_server::{
        StargateControlPlane, StargateControlPlaneServer,
    };
    use stargate_proto::pb::{InferenceServerAck, InferenceServerRegistration};
    use tonic::{Request, Response, Status};

    type Boxed<T> = Pin<Box<dyn Stream<Item = Result<T, Status>> + Send + 'static>>;

    /// A source that never answers, or answers one list and closes at once.
    #[derive(Clone)]
    struct Seed {
        never_answer: bool,
        opened: Arc<AtomicUsize>,
    }

    #[tonic::async_trait]
    impl StargateControlPlane for Seed {
        type WatchStargatesStream = Boxed<WatchStargatesResponse>;
        type RegisterInferenceServerStream = Boxed<InferenceServerAck>;

        async fn watch_stargates(
            &self,
            _request: Request<WatchStargatesRequest>,
        ) -> Result<Response<Self::WatchStargatesStream>, Status> {
            self.opened.fetch_add(1, Ordering::SeqCst);
            if self.never_answer {
                std::future::pending::<()>().await;
            }
            Ok(Response::new(Box::pin(futures::stream::iter([Ok(
                WatchStargatesResponse::default(),
            )]))))
        }

        async fn register_inference_server(
            &self,
            _request: Request<tonic::Streaming<InferenceServerRegistration>>,
        ) -> Result<Response<Self::RegisterInferenceServerStream>, Status> {
            Err(Status::unimplemented("seed"))
        }
    }

    async fn start_seed(never_answer: bool) -> (String, Arc<AtomicUsize>) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let opened = Arc::new(AtomicUsize::new(0));
        let seed = Seed {
            never_answer,
            opened: opened.clone(),
        };
        tokio::spawn(
            tonic::transport::Server::builder()
                .add_service(StargateControlPlaneServer::new(seed))
                .serve_with_incoming(tokio_stream::wrappers::TcpListenerStream::new(listener)),
        );
        (url, opened)
    }

    fn client(open_timeout: Duration, heartbeat: Duration) -> Arc<WatchClient> {
        Arc::new(WatchClient {
            token: None,
            tls_ca: None,
            heartbeat,
            idle_timeout: heartbeat * 3,
            open_timeout,
        })
    }

    // D-DSC-04 (SRD DSC-09): a seed that accepts but never answers is reported unavailable
    // after the open deadline, and retried.
    #[tokio::test]
    async fn a_seed_that_never_answers_is_unavailable_and_retried() {
        let (url, opened) = start_seed(true).await;
        let (updates, mut received) = mpsc::channel(8);
        let stop = CancellationToken::new();
        // The deadline is short of the real 5 s but long enough for the request to reach the
        // seed under a loaded test run.
        let task = tokio::spawn(follow(
            client(Duration::from_secs(1), Duration::from_secs(5)),
            url,
            WatchStargatesRequest::default(),
            (),
            updates,
            stop.clone(),
        ));
        let (_, update) = tokio::time::timeout(Duration::from_secs(5), received.recv())
            .await
            .expect("an update within the open deadline")
            .expect("the follower runs");
        assert_eq!(update, FollowUpdate::Unavailable);
        tokio::time::timeout(Duration::from_secs(10), async {
            while opened.load(Ordering::SeqCst) < 2 {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .expect("retried after the backoff");
        stop.cancel();
        task.await.unwrap();
    }

    // D-DSC-01 (SRD DSC-01): a seed that answers once and closes is not redialled every
    // second: a stream shorter than a heartbeat does not reset the backoff.
    #[tokio::test]
    async fn a_seed_that_closes_at_once_backs_off() {
        let (url, opened) = start_seed(false).await;
        let (updates, mut received) = mpsc::channel(64);
        let stop = CancellationToken::new();
        let task = tokio::spawn(follow(
            client(Duration::from_secs(5), Duration::from_secs(10)),
            url,
            WatchStargatesRequest::default(),
            (),
            updates,
            stop.clone(),
        ));
        let drain = tokio::spawn(async move { while received.recv().await.is_some() {} });
        // Attempts at 0 s, about 1 s and about 3 s (jitter 0.8 to 1.2): three by 4.5 s. A
        // backoff reset by every list would have dialled about five times.
        tokio::time::sleep(Duration::from_millis(4500)).await;
        stop.cancel();
        task.await.unwrap();
        drain.abort();
        let attempts = opened.load(Ordering::SeqCst);
        assert!(
            (2..=3).contains(&attempts),
            "the backoff grows: {attempts} attempts"
        );
    }
}
