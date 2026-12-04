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

//! The router's gRPC side: `RegisterInferenceServer` is forwarded to the Stargate pod its
//! authority names, and `WatchStargates` is answered here (v1) or forwarded (v2).
//!
//! SDD 3.7, D-DSC-01, D-DSC-02 (SRD DSC-01, DSC-02, DSC-10): a pool's one seed is the
//! regional ingress, which is this router. A WatchStargates v2 request (version 2 or more)
//! is forwarded, with its metadata (the pool token), to one ready Stargate pod (round robin),
//! so the pool gets Stargate's own authenticated, environment-wide list. A v1 request
//! (version 0, released Pylons) is still answered here from the EndpointSlices, unchanged.
//! When the forwarded stream ends (the pod shuts down), the reader reconnects through the
//! router and reaches another ready pod.
//!
//! Forwarding reuses one lazily connected channel per pod, bounds the wait for the pod's
//! response headers by the connect timeout, and caps concurrent forwarded streams
//! (`--max-forwarded-watches`, SDD 3.4, D-SG-17), refusing more with `RESOURCE_EXHAUSTED`.
//! A version 0 request with a scope is refused with `INVALID_ARGUMENT`, as Stargate does.
//! The server sends HTTP/2 keepalive pings, so a dead client's forwarded stream (and the
//! upstream stream it holds) is released within about 30 s.

use std::collections::{BTreeSet, HashMap};
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering as AtomicOrdering};
use std::time::Duration;

use futures::Stream;
use stargate_forwarding::{HostnameMatcher, forward_stream_messages, render_hostname};
use stargate_proto::pb::stargate_control_plane_client::StargateControlPlaneClient;
use stargate_proto::pb::stargate_control_plane_server::{
    StargateControlPlane, StargateControlPlaneServer,
};
use stargate_proto::pb::{
    InferenceServerAck, InferenceServerRegistration, StargateInfo, WatchStargatesRequest,
    WatchStargatesResponse,
};
use tokio::net::TcpListener;
use tokio::sync::watch;
use tokio_stream::wrappers::TcpListenerStream;
use tokio_util::sync::CancellationToken;
use tonic::transport::Server;
use tonic::{Request, Response, Status};
use tower::util::MapRequestLayer;
use tracing::{info, warn};

use crate::endpoints::{PodTarget, TargetSnapshot};

type WatchStargatesStream =
    Pin<Box<dyn Stream<Item = Result<WatchStargatesResponse, Status>> + Send + 'static>>;
type RegisterInferenceServerStream =
    Pin<Box<dyn Stream<Item = Result<InferenceServerAck, Status>> + Send + 'static>>;

struct GrpcTarget {
    pod_name: String,
    grpc_addr: String,
}

impl From<&PodTarget> for GrpcTarget {
    fn from(target: &PodTarget) -> Self {
        Self {
            pod_name: target.pod_name.clone(),
            grpc_addr: target.grpc_addr.clone(),
        }
    }
}

/// Default `--max-forwarded-watches`.
pub const DEFAULT_MAX_FORWARDED_WATCHES: usize = 1024;
/// HTTP/2 keepalive ping interval on the router's gRPC server.
pub const ROUTER_HTTP2_KEEPALIVE_INTERVAL: Duration = Duration::from_secs(20);
/// How long an unanswered keepalive ping waits before the connection is closed.
pub const ROUTER_HTTP2_KEEPALIVE_TIMEOUT: Duration = Duration::from_secs(10);

#[derive(Clone, Debug)]
pub struct GrpcRouterConfig {
    pub advertised_hostname_template: String,
    pub advertised_grpc_port: u16,
    pub grpc_pylon_dial_addr: String,
    pub remote_watch_urls: Vec<String>,
    pub target_namespace: String,
    pub connect_timeout: Duration,
    pub watch_heartbeat_interval: Duration,
    /// Most concurrent WatchStargates v2 streams forwarded to Stargate pods.
    pub max_forwarded_watches: usize,
}

#[derive(Clone)]
pub struct RouterControlPlane {
    connect_timeout: Duration,
    advertised_hostname_template: String,
    advertised_grpc_port: u16,
    grpc_pylon_dial_addr: String,
    remote_watch_urls: Vec<String>,
    target_namespace: String,
    watch_heartbeat_interval: Duration,
    hostname_matcher: Option<HostnameMatcher>,
    targets: watch::Receiver<TargetSnapshot>,
    shutdown: CancellationToken,
    /// Round-robin position for forwarded WatchStargates v2 streams.
    next_watch_target: Arc<AtomicUsize>,
    /// Forwarded WatchStargates streams now open.
    forwarded_watches: Arc<AtomicUsize>,
    max_forwarded_watches: usize,
    /// One lazily connected channel per Stargate pod gRPC address, reused by forwarded
    /// watches; addresses that left the target snapshot are dropped.
    watch_channels: Arc<std::sync::Mutex<HashMap<String, tonic::transport::Channel>>>,
}

/// Counts one forwarded WatchStargates stream; released on drop.
struct ForwardedWatch(Arc<AtomicUsize>);

impl Drop for ForwardedWatch {
    fn drop(&mut self) {
        self.0.fetch_sub(1, AtomicOrdering::Relaxed);
    }
}

impl RouterControlPlane {
    pub fn new(
        config: GrpcRouterConfig,
        targets: watch::Receiver<TargetSnapshot>,
        shutdown: CancellationToken,
    ) -> Self {
        let hostname_matcher = HostnameMatcher::new(
            &config.advertised_hostname_template,
            &config.target_namespace,
        );
        Self {
            connect_timeout: config.connect_timeout,
            advertised_hostname_template: config.advertised_hostname_template,
            advertised_grpc_port: config.advertised_grpc_port,
            grpc_pylon_dial_addr: config.grpc_pylon_dial_addr,
            remote_watch_urls: config
                .remote_watch_urls
                .into_iter()
                .collect::<BTreeSet<_>>()
                .into_iter()
                .collect(),
            target_namespace: config.target_namespace,
            watch_heartbeat_interval: config.watch_heartbeat_interval,
            hostname_matcher,
            targets,
            shutdown,
            next_watch_target: Arc::new(AtomicUsize::new(0)),
            forwarded_watches: Arc::new(AtomicUsize::new(0)),
            max_forwarded_watches: config.max_forwarded_watches,
            watch_channels: Arc::new(std::sync::Mutex::new(HashMap::new())),
        }
    }

    fn watch_stargates_stream(&self) -> WatchStargatesStream {
        let mut targets = self.targets.clone();
        let advertised_hostname_template = self.advertised_hostname_template.clone();
        let advertised_grpc_port = self.advertised_grpc_port;
        let grpc_pylon_dial_addr = self.grpc_pylon_dial_addr.clone();
        let remote_watch_urls = self.remote_watch_urls.clone();
        let target_namespace = self.target_namespace.clone();
        let watch_heartbeat_interval = self.watch_heartbeat_interval;
        let shutdown = self.shutdown.clone();
        Box::pin(async_stream::stream! {
            if shutdown.is_cancelled() {
                yield Err(router_shutdown_status());
                return;
            }
            let mut heartbeat = tokio::time::interval(watch_heartbeat_interval);
            heartbeat.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            let mut last_snapshot = None;
            loop {
                let snapshot = targets.borrow_and_update().clone();
                if snapshot.is_initialized() {
                    last_snapshot = Some(snapshot.clone());
                    heartbeat.reset();
                    yield Ok(watch_response_from_snapshot(
                        &snapshot,
                        &advertised_hostname_template,
                        advertised_grpc_port,
                        &grpc_pylon_dial_addr,
                        &target_namespace,
                        &remote_watch_urls,
                    ));
                }
                loop {
                    tokio::select! {
                        biased;
                        _ = shutdown.cancelled() => {
                            yield Err(router_shutdown_status());
                            return;
                        }
                        changed = targets.changed() => {
                            if changed.is_err() {
                                return;
                            }
                            break;
                        }
                        _ = heartbeat.tick(), if last_snapshot.is_some() => {
                            let snapshot = last_snapshot
                                .as_ref()
                                .expect("heartbeat branch requires an initialized snapshot");
                            heartbeat.reset();
                            yield Ok(watch_response_from_snapshot(
                                snapshot,
                                &advertised_hostname_template,
                                advertised_grpc_port,
                                &grpc_pylon_dial_addr,
                                &target_namespace,
                                &remote_watch_urls,
                            ));
                        }
                    }
                }
            }
        })
    }

    fn target_for_registration<'a, T>(
        &self,
        request: &Request<T>,
        snapshot: &'a TargetSnapshot,
    ) -> Result<&'a PodTarget, Status> {
        let authority = request
            .extensions()
            .get::<http::uri::Authority>()
            .map(|authority| authority.host())
            .ok_or_else(|| {
                Status::invalid_argument("registration requires a target stargate authority")
            })?;

        let pod_name = self
            .hostname_matcher
            .as_ref()
            .and_then(|matcher| matcher.extract_pod(authority))
            .ok_or_else(|| {
                Status::invalid_argument(format!(
                    "registration authority {authority} does not match advertised stargate hostname template"
                ))
            })?;

        snapshot
            .target_for_pod_ref(pod_name)
            .ok_or_else(|| Status::unavailable(format!("target stargate {pod_name} is not ready")))
    }

    // D-DSC-01, D-DSC-02 (SRD DSC-01, DSC-02, DSC-10): a v2 list comes from a Stargate pod.
    /// Forwards a WatchStargates v2 request, metadata included, to the next ready Stargate pod
    /// and relays its stream until it ends or the router shuts down.
    async fn forward_watch_stargates(
        &self,
        request: Request<WatchStargatesRequest>,
    ) -> Result<Response<WatchStargatesStream>, Status> {
        // D-SG-17 (SRD OVL-06): a cap on forwarded streams, so cheap client streams cannot
        // turn into unbounded upstream streams.
        let forwarded = ForwardedWatch(self.forwarded_watches.clone());
        if self.forwarded_watches.fetch_add(1, AtomicOrdering::Relaxed)
            >= self.max_forwarded_watches
        {
            warn!(
                max = self.max_forwarded_watches,
                "too many forwarded WatchStargates streams"
            );
            return Err(Status::resource_exhausted(
                "too many concurrent WatchStargates streams",
            ));
        }
        let (target, channel) = {
            let snapshot = self.targets.borrow();
            let offset = self.next_watch_target.fetch_add(1, AtomicOrdering::Relaxed);
            let target = snapshot
                .first_ready_ref(offset)
                .map(GrpcTarget::from)
                .ok_or_else(|| Status::unavailable("no ready stargate target"))?;
            let mut channels = self
                .watch_channels
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if let Some(ready) = snapshot.ready_targets() {
                channels.retain(|addr, _| ready.iter().any(|pod| pod.grpc_addr == *addr));
            }
            let channel = match channels.get(&target.grpc_addr) {
                Some(channel) => channel.clone(),
                None => {
                    let channel = tonic::transport::Channel::from_shared(format!(
                        "http://{}",
                        target.grpc_addr
                    ))
                    .map_err(|e| Status::internal(format!("invalid stargate target address: {e}")))?
                    .connect_timeout(self.connect_timeout)
                    .connect_lazy();
                    channels.insert(target.grpc_addr.clone(), channel.clone());
                    channel
                }
            };
            (target, channel)
        };
        info!(
            target_pod = %target.pod_name,
            target_addr = %target.grpc_addr,
            "forwarding WatchStargates v2 to stargate target"
        );
        let (metadata, extensions, message) = request.into_parts();
        let upstream_request = Request::from_parts(metadata, extensions, message);
        let connect_timeout = self.connect_timeout;
        let Some(resp) = self
            .shutdown
            .run_until_cancelled(async move {
                // The pod's response headers come within the connect timeout, or the reader
                // is told to retry.
                tokio::time::timeout(
                    connect_timeout,
                    StargateControlPlaneClient::new(channel).watch_stargates(upstream_request),
                )
                .await
                .map_err(|_| Status::unavailable("stargate target did not answer in time"))?
            })
            .await
        else {
            return Err(router_shutdown_status());
        };
        let (metadata, mut inner, extensions) = resp?.into_parts();
        let shutdown = self.shutdown.clone();
        let stream = async_stream::stream! {
            let _forwarded = forwarded;
            loop {
                tokio::select! {
                    biased;
                    _ = shutdown.cancelled() => {
                        yield Err(router_shutdown_status());
                        break;
                    }
                    message = inner.message() => match message {
                        Ok(Some(message)) => yield Ok(message),
                        Ok(None) => break,
                        Err(error) => {
                            yield Err(error);
                            break;
                        }
                    }
                }
            }
        };
        Ok(Response::from_parts(metadata, Box::pin(stream), extensions))
    }

    async fn connect_target_addr(
        &self,
        grpc_addr: &str,
    ) -> Result<StargateControlPlaneClient<tonic::transport::Channel>, Status> {
        let channel = tonic::transport::Channel::from_shared(format!("http://{grpc_addr}"))
            .map_err(|e| Status::internal(format!("invalid stargate target address: {e}")))?;
        let channel = tokio::time::timeout(self.connect_timeout, channel.connect())
            .await
            .map_err(|_| Status::unavailable("timed out connecting to stargate target"))?
            .map_err(|e| {
                Status::unavailable(format!("failed to connect to stargate target: {e}"))
            })?;
        Ok(StargateControlPlaneClient::new(channel))
    }
}

#[tonic::async_trait]
impl StargateControlPlane for RouterControlPlane {
    type WatchStargatesStream = WatchStargatesStream;
    type RegisterInferenceServerStream = RegisterInferenceServerStream;

    async fn watch_stargates(
        &self,
        request: Request<WatchStargatesRequest>,
    ) -> Result<Response<Self::WatchStargatesStream>, Status> {
        if self.shutdown.is_cancelled() {
            return Err(router_shutdown_status());
        }
        // D-DSC-06 (SRD DSC-13, SVC-04): version 0 keeps the router's own v1 answer; a scope
        // without version 2 is refused, as Stargate refuses it.
        if request.get_ref().version >= stargate_proto::WATCH_STARGATES_VERSION {
            return self.forward_watch_stargates(request).await;
        }
        if request.get_ref().scope != 0 {
            return Err(Status::invalid_argument(
                "a WatchStargates scope requires version 2",
            ));
        }
        Ok(Response::new(self.watch_stargates_stream()))
    }

    async fn register_inference_server(
        &self,
        request: Request<tonic::Streaming<InferenceServerRegistration>>,
    ) -> Result<Response<Self::RegisterInferenceServerStream>, Status> {
        if self.shutdown.is_cancelled() {
            return Err(router_shutdown_status());
        }
        let target = {
            let snapshot = self.targets.borrow();
            GrpcTarget::from(self.target_for_registration(&request, &snapshot)?)
        };
        info!(
            target_pod = %target.pod_name,
            target_addr = %target.grpc_addr,
            "forwarding RegisterInferenceServer to stargate target"
        );

        let (metadata, extensions, inbound) = request.into_parts();
        let (inbound, mut stream_error_rx) = forward_stream_messages(inbound, |error| {
            warn!(%error, "registration stream read error, forwarding stream error");
        });
        let forwarded = Request::from_parts(metadata, extensions, inbound);
        let Some(resp) = self
            .shutdown
            .run_until_cancelled(async {
                let mut peer_client = self.connect_target_addr(&target.grpc_addr).await?;
                peer_client.register_inference_server(forwarded).await
            })
            .await
        else {
            return Err(router_shutdown_status());
        };
        let resp = resp?;
        let (metadata, mut inner, extensions) = resp.into_parts();
        let shutdown = self.shutdown.clone();
        let stream = async_stream::stream! {
            loop {
                tokio::select! {
                    biased;
                    _ = shutdown.cancelled() => {
                        yield Err(router_shutdown_status());
                        break;
                    }
                    Some(error) = stream_error_rx.recv() => {
                        yield Err(error);
                        break;
                    }
                    message = inner.message() => {
                        match message {
                            Ok(Some(message)) => yield Ok(message),
                            Ok(None) => {
                                if let Some(error) = stream_error_rx.recv().await {
                                    yield Err(error);
                                }
                                break;
                            }
                            Err(error) => {
                                yield Err(error);
                                break;
                            }
                        }
                    }
                }
            }
        };
        Ok(Response::from_parts(metadata, Box::pin(stream), extensions))
    }
}

fn router_shutdown_status() -> Status {
    Status::unavailable("router is shutting down")
}

fn watch_response_from_snapshot(
    snapshot: &TargetSnapshot,
    advertised_hostname_template: &str,
    advertised_grpc_port: u16,
    grpc_pylon_dial_addr: &str,
    target_namespace: &str,
    remote_watch_urls: &[String],
) -> WatchStargatesResponse {
    let stargates = snapshot
        .ready_targets()
        .unwrap_or_default()
        .iter()
        .map(|target| {
            let hostname = render_hostname(
                advertised_hostname_template,
                &target.pod_name,
                target_namespace,
            );
            StargateInfo {
                stargate_id: target.pod_name.clone(),
                advertise_addr: format!("{hostname}:{advertised_grpc_port}"),
                http_advertise_addr: String::new(),
                grpc_pylon_dial_addr: grpc_pylon_dial_addr.to_string(),
                ..Default::default()
            }
        })
        .collect();
    WatchStargatesResponse {
        stargates,
        watch_stargate_urls: remote_watch_urls.to_vec(),
        ..Default::default()
    }
}

pub async fn serve_grpc_router(
    listener: TcpListener,
    config: GrpcRouterConfig,
    targets: watch::Receiver<TargetSnapshot>,
    shutdown: CancellationToken,
) -> anyhow::Result<()> {
    let incoming = TcpListenerStream::new(listener);
    let service = RouterControlPlane::new(config, targets, shutdown.clone());
    Server::builder()
        .http2_keepalive_interval(Some(ROUTER_HTTP2_KEEPALIVE_INTERVAL))
        .http2_keepalive_timeout(Some(ROUTER_HTTP2_KEEPALIVE_TIMEOUT))
        .layer(MapRequestLayer::new(|mut req: http::Request<_>| {
            if let Some(authority) = req.uri().authority().cloned() {
                req.extensions_mut().insert(authority);
            }
            req
        }))
        .add_service(StargateControlPlaneServer::new(service))
        .serve_with_incoming_shutdown(incoming, async move {
            shutdown.cancelled().await;
        })
        .await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::hint::black_box;
    use std::net::SocketAddr;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};
    use std::time::Instant;

    use crate::perf_tests::assert_twenty_percent_faster;
    use futures::StreamExt;
    use hyper_util::rt::TokioIo;
    use stargate_proto::REGISTRATION_HEARTBEAT_MS_METADATA;
    use stargate_proto::pb::stargate_control_plane_client::StargateControlPlaneClient;
    use stargate_proto::pb::stargate_control_plane_server::StargateControlPlaneServer;
    use stargate_proto::pb::{InferenceServerAck, StargateInfo};
    use tokio_stream::wrappers::{ReceiverStream, TcpListenerStream};

    use super::*;

    type MetadataRecords = Arc<Mutex<Vec<(Option<String>, Option<String>)>>>;
    type WatchRequestRecords = Arc<Mutex<Vec<(u32, Option<String>)>>>;

    #[derive(Clone, Default)]
    struct Recorder {
        watch_hits: Arc<AtomicUsize>,
        /// Each forwarded WatchStargates request's version and authorization.
        watch_requests: WatchRequestRecords,
        register_hits: Arc<AtomicUsize>,
        metadata: MetadataRecords,
        registrations: Arc<Mutex<Vec<InferenceServerRegistration>>>,
        registration_errors: Arc<Mutex<Vec<(tonic::Code, String)>>>,
        /// WatchStargates keeps its stream open after the first list.
        hold_watch_open: Arc<std::sync::atomic::AtomicBool>,
        /// WatchStargates never answers.
        never_answer_watch: Arc<std::sync::atomic::AtomicBool>,
    }

    #[derive(Clone)]
    struct FakeStargate {
        stargate_id: String,
        recorder: Recorder,
    }

    struct RunningServer {
        addr: SocketAddr,
        task: tokio::task::JoinHandle<()>,
        shutdown: CancellationToken,
    }

    impl Drop for RunningServer {
        fn drop(&mut self) {
            self.task.abort();
        }
    }

    impl RunningServer {
        fn client(
            &self,
            authority_host: &str,
        ) -> StargateControlPlaneClient<tonic::transport::Channel> {
            let actual_addr = self.addr;
            let connector = tower::service_fn(move |_uri: http::Uri| async move {
                let stream = tokio::net::TcpStream::connect(actual_addr).await?;
                Ok::<_, std::io::Error>(TokioIo::new(stream))
            });
            let channel =
                tonic::transport::Endpoint::from_shared(format!("http://{authority_host}:50071"))
                    .expect("authority endpoint")
                    .connect_with_connector_lazy(connector);
            StargateControlPlaneClient::new(channel)
        }
    }

    fn metadata_value<T>(request: &Request<T>, key: &'static str) -> Option<String> {
        request
            .metadata()
            .get(key)
            .and_then(|value| value.to_str().ok())
            .map(str::to_string)
    }

    async fn first_message<T>(response: Response<tonic::Streaming<T>>) -> T {
        response
            .into_inner()
            .message()
            .await
            .expect("stream read should succeed")
            .expect("stream should yield a message")
    }

    async fn watch_once(
        client: &mut StargateControlPlaneClient<tonic::transport::Channel>,
    ) -> Response<tonic::Streaming<WatchStargatesResponse>> {
        client
            .watch_stargates(WatchStargatesRequest::default())
            .await
            .expect("watch should route")
    }

    #[tonic::async_trait]
    impl StargateControlPlane for FakeStargate {
        type WatchStargatesStream = WatchStargatesStream;
        type RegisterInferenceServerStream = RegisterInferenceServerStream;

        async fn watch_stargates(
            &self,
            request: Request<WatchStargatesRequest>,
        ) -> Result<Response<Self::WatchStargatesStream>, Status> {
            self.recorder.watch_hits.fetch_add(1, Ordering::Relaxed);
            self.recorder
                .watch_requests
                .lock()
                .expect("watch request lock poisoned")
                .push((
                    request.get_ref().version,
                    metadata_value(&request, "authorization"),
                ));
            let response = WatchStargatesResponse {
                stargates: vec![StargateInfo {
                    stargate_id: self.stargate_id.clone(),
                    advertise_addr: format!("{}.stargate.external:50071", self.stargate_id),
                    http_advertise_addr: String::new(),
                    grpc_pylon_dial_addr: String::new(),
                    ..Default::default()
                }],
                watch_stargate_urls: vec![],
                ..Default::default()
            };
            if self.recorder.never_answer_watch.load(Ordering::Relaxed) {
                std::future::pending::<()>().await;
            }
            let stream: WatchStargatesStream =
                if self.recorder.hold_watch_open.load(Ordering::Relaxed) {
                    Box::pin(
                        futures::stream::iter([Ok(response)]).chain(futures::stream::pending()),
                    )
                } else {
                    Box::pin(futures::stream::iter([Ok(response)]))
                };
            let mut response = Response::new(stream);
            response
                .metadata_mut()
                .insert("x-upstream", "watch".parse().expect("valid metadata"));
            Ok(response)
        }

        async fn register_inference_server(
            &self,
            request: Request<tonic::Streaming<InferenceServerRegistration>>,
        ) -> Result<Response<Self::RegisterInferenceServerStream>, Status> {
            self.recorder.register_hits.fetch_add(1, Ordering::Relaxed);
            let auth = metadata_value(&request, "authorization");
            let heartbeat = metadata_value(&request, REGISTRATION_HEARTBEAT_MS_METADATA);
            self.recorder
                .metadata
                .lock()
                .expect("metadata lock poisoned")
                .push((auth, heartbeat));

            let stargate_id = self.stargate_id.clone();
            let recorder = self.recorder.clone();
            let mut inbound = request.into_inner();
            let stream = async_stream::stream! {
                while let Some(message) = inbound.next().await {
                    match message {
                        Ok(registration) => {
                            recorder.registrations.lock().expect("registration lock poisoned").push(registration);
                            yield Ok(InferenceServerAck {
                                reverse_tunnel_target: stargate_id.clone(),
                                reverse_tunnel_pylon_dial_addr: String::new(),
                            });
                        }
                        Err(error) => {
                            recorder
                                .registration_errors
                                .lock()
                                .expect("registration errors lock poisoned")
                                .push((error.code(), error.message().to_string()));
                            yield Err(error);
                        }
                    }
                }
            };
            let stream: RegisterInferenceServerStream = Box::pin(stream);
            let mut response = Response::new(stream);
            response.metadata_mut().insert(
                "x-upstream",
                "registration".parse().expect("valid metadata"),
            );
            Ok(response)
        }
    }

    async fn start_fake_stargate(stargate_id: &str, recorder: Recorder) -> RunningServer {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind fake stargate");
        let addr = listener.local_addr().expect("fake stargate local addr");
        let service = FakeStargate {
            stargate_id: stargate_id.to_string(),
            recorder,
        };
        let shutdown = CancellationToken::new();
        let handle = tokio::spawn(async move {
            Server::builder()
                .add_service(StargateControlPlaneServer::new(service))
                .serve_with_incoming(TcpListenerStream::new(listener))
                .await
                .expect("fake stargate failed");
        });
        RunningServer {
            addr,
            task: handle,
            shutdown,
        }
    }

    /// A fake Stargate whose accepted TCP connections the test can count and cut.
    struct KillableStargate {
        addr: SocketAddr,
        connections: Arc<Mutex<Vec<std::net::TcpStream>>>,
        task: tokio::task::JoinHandle<()>,
    }

    impl KillableStargate {
        fn accepted(&self) -> usize {
            self.connections.lock().expect("connections lock").len()
        }

        /// Cuts every accepted connection at the socket, as a dying pod would.
        fn kill(&self) {
            for connection in self.connections.lock().expect("connections lock").iter() {
                let _ = connection.shutdown(std::net::Shutdown::Both);
            }
        }
    }

    impl Drop for KillableStargate {
        fn drop(&mut self) {
            self.task.abort();
        }
    }

    async fn start_killable_fake_stargate(
        stargate_id: &str,
        recorder: Recorder,
    ) -> KillableStargate {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind fake stargate");
        let addr = listener.local_addr().expect("fake stargate local addr");
        let connections = Arc::new(Mutex::new(Vec::new()));
        let (accepted_tx, accepted_rx) = tokio::sync::mpsc::channel(16);
        let accepted = connections.clone();
        let accept = tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let std_stream = stream.into_std().expect("std stream");
                accepted
                    .lock()
                    .expect("connections lock")
                    .push(std_stream.try_clone().expect("clone stream"));
                let stream = tokio::net::TcpStream::from_std(std_stream).expect("tokio stream");
                if accepted_tx
                    .send(Ok::<_, std::io::Error>(stream))
                    .await
                    .is_err()
                {
                    break;
                }
            }
        });
        let service = FakeStargate {
            stargate_id: stargate_id.to_string(),
            recorder,
        };
        let task = tokio::spawn(async move {
            let _accept = accept;
            Server::builder()
                .add_service(StargateControlPlaneServer::new(service))
                .serve_with_incoming(tokio_stream::wrappers::ReceiverStream::new(accepted_rx))
                .await
                .expect("fake stargate failed");
        });
        KillableStargate {
            addr,
            connections,
            task,
        }
    }

    async fn start_router(snapshot: TargetSnapshot) -> RunningServer {
        start_router_with_config(snapshot, router_config()).await
    }

    async fn start_router_with_config(
        snapshot: TargetSnapshot,
        config: GrpcRouterConfig,
    ) -> RunningServer {
        let (_tx, rx) = watch::channel(snapshot);
        start_router_with_receiver(rx, config).await
    }

    async fn start_router_with_receiver(
        rx: watch::Receiver<TargetSnapshot>,
        config: GrpcRouterConfig,
    ) -> RunningServer {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind router");
        let addr = listener.local_addr().expect("router local addr");
        let shutdown = CancellationToken::new();
        let handle = tokio::spawn({
            let shutdown = shutdown.clone();
            async move {
                serve_grpc_router(listener, config, rx, shutdown)
                    .await
                    .expect("router failed");
            }
        });
        RunningServer {
            addr,
            task: handle,
            shutdown,
        }
    }

    fn snapshot(targets: &[(&str, SocketAddr)]) -> TargetSnapshot {
        TargetSnapshot::initialized(targets.iter().map(|(pod, addr)| PodTarget {
            pod_name: (*pod).to_string(),
            grpc_addr: addr.to_string(),
            quic_addr: "127.0.0.1:50072".to_string(),
        }))
    }

    fn router_config() -> GrpcRouterConfig {
        GrpcRouterConfig {
            advertised_hostname_template: "{pod_name}.stargate.external".to_string(),
            advertised_grpc_port: 50071,
            grpc_pylon_dial_addr: "https://stargate-router.external:443".to_string(),
            remote_watch_urls: Vec::new(),
            target_namespace: String::new(),
            connect_timeout: Duration::from_secs(2),
            watch_heartbeat_interval: Duration::from_secs(5),
            max_forwarded_watches: DEFAULT_MAX_FORWARDED_WATCHES,
        }
    }

    fn synthetic_snapshot(count: usize) -> TargetSnapshot {
        TargetSnapshot::initialized((0..count).map(|index| {
            let pod_name = format!("stargate-{index}");
            PodTarget {
                pod_name,
                grpc_addr: format!("10.0.0.{index}:50071"),
                quic_addr: format!("10.0.0.{index}:50072"),
            }
        }))
    }

    fn request_with_authority(host: &str) -> Request<()> {
        let authority: http::uri::Authority = format!("{host}:50071")
            .parse()
            .expect("test authority should parse");
        let mut request = Request::new(());
        request.extensions_mut().insert(authority);
        request
    }

    fn registration() -> InferenceServerRegistration {
        InferenceServerRegistration {
            inference_server_id: "backend-1".to_string(),
            inference_server_url: "http://127.0.0.1:8080".to_string(),
            models: Default::default(),
            reverse_tunnel: false,
            cluster_id: String::new(),
        }
    }

    #[test]
    #[ignore = "performance benchmark; run with --ignored --nocapture"]
    fn bench_grpc_registration_target_by_authority() {
        const BASELINE_NS_PER_OP: f64 = 276.71;

        let (_tx, rx) = watch::channel(synthetic_snapshot(128));
        let router = RouterControlPlane::new(router_config(), rx, CancellationToken::new());
        let request = request_with_authority("stargate-64.stargate.external");
        let iterations = 1_000_000usize;
        let started = Instant::now();
        let mut checksum = 0usize;

        for _ in 0..iterations {
            let snapshot = router.targets.borrow();
            match black_box(&router)
                .target_for_registration(black_box(&request), black_box(&snapshot))
            {
                Ok(target) => {
                    checksum = checksum.wrapping_add(target.grpc_addr.len());
                }
                Err(error) => {
                    panic!("unexpected target resolution failure: {error}");
                }
            }
        }

        let elapsed = started.elapsed();
        let ns_per_op = elapsed.as_nanos() as f64 / iterations as f64;
        eprintln!(
            "bench_grpc_registration_target_by_authority: iterations={iterations} elapsed={elapsed:?} ns_per_op={ns_per_op:.2} checksum={checksum}"
        );
        assert!(checksum > 0);
        assert_twenty_percent_faster(
            "bench_grpc_registration_target_by_authority",
            BASELINE_NS_PER_OP,
            ns_per_op,
        );
    }

    #[tokio::test]
    async fn watch_stargates_builds_one_canonical_identity_per_ready_target() {
        let recorder_a = Recorder::default();
        let recorder_b = Recorder::default();
        let fake_a = start_fake_stargate("stargate-0", recorder_a.clone()).await;
        let fake_b = start_fake_stargate("stargate-1", recorder_b.clone()).await;
        let mut config = router_config();
        config.remote_watch_urls = vec!["https://region-b.example.test:50071".to_string()];
        let router = start_router_with_config(
            snapshot(&[("stargate-0", fake_a.addr), ("stargate-1", fake_b.addr)]),
            config,
        )
        .await;

        let mut client = router.client("stargate.stargate-local.svc.cluster.local");
        let response = watch_once(&mut client).await;
        let first = first_message(response).await;

        assert_eq!(
            first
                .stargates
                .iter()
                .map(|stargate| (
                    stargate.stargate_id.as_str(),
                    stargate.advertise_addr.as_str()
                ))
                .collect::<Vec<_>>(),
            vec![
                ("stargate-0", "stargate-0.stargate.external:50071"),
                ("stargate-1", "stargate-1.stargate.external:50071"),
            ]
        );
        assert!(first.stargates.iter().all(|stargate| {
            stargate.grpc_pylon_dial_addr == "https://stargate-router.external:443"
        }));
        assert_eq!(
            first.watch_stargate_urls,
            ["https://region-b.example.test:50071"]
        );
        assert_eq!(recorder_a.watch_hits.load(Ordering::Relaxed), 0);
        assert_eq!(recorder_b.watch_hits.load(Ordering::Relaxed), 0);
    }

    #[tokio::test]
    async fn watch_stargates_stream_replaces_removed_targets() {
        let recorder_a = Recorder::default();
        let recorder_b = Recorder::default();
        let fake_a = start_fake_stargate("stargate-0", recorder_a.clone()).await;
        let fake_b = start_fake_stargate("stargate-1", recorder_b.clone()).await;
        let (targets_tx, targets_rx) = watch::channel(snapshot(&[
            ("stargate-0", fake_a.addr),
            ("stargate-1", fake_b.addr),
        ]));
        let router = start_router_with_receiver(targets_rx, router_config()).await;

        let mut client = router.client("stargate.stargate-local.svc.cluster.local");
        let response = watch_once(&mut client).await;
        let mut stream = response.into_inner();
        let first = stream
            .message()
            .await
            .expect("first snapshot read should succeed")
            .expect("first snapshot should be published");
        assert_eq!(first.stargates.len(), 2);

        targets_tx
            .send(snapshot(&[("stargate-1", fake_b.addr)]))
            .expect("updated snapshot should publish");
        let replacement = stream
            .message()
            .await
            .expect("replacement snapshot read should succeed")
            .expect("replacement snapshot should be published");

        assert_eq!(replacement.stargates.len(), 1);
        assert_eq!(replacement.stargates[0].stargate_id, "stargate-1");
        assert_eq!(recorder_a.watch_hits.load(Ordering::Relaxed), 0);
        assert_eq!(recorder_b.watch_hits.load(Ordering::Relaxed), 0);
    }

    #[tokio::test]
    async fn watch_stargates_heartbeats_an_unchanged_snapshot() {
        let (targets_tx, targets_rx) = watch::channel(synthetic_snapshot(1));
        let mut config = router_config();
        config.watch_heartbeat_interval = Duration::from_millis(25);
        let router = start_router_with_receiver(targets_rx, config).await;

        let mut client = router.client("stargate.stargate-local.svc.cluster.local");
        let mut stream = watch_once(&mut client).await.into_inner();
        let first = stream
            .message()
            .await
            .expect("initial snapshot read should succeed")
            .expect("initial snapshot should be published");
        let heartbeat = tokio::time::timeout(Duration::from_millis(250), stream.message())
            .await
            .expect("unchanged snapshot heartbeat should arrive")
            .expect("heartbeat read should succeed")
            .expect("heartbeat should contain a snapshot");

        assert_eq!(heartbeat, first);
        drop(targets_tx);
    }

    #[tokio::test]
    async fn registration_authority_matches_namespace_hostname_template() {
        let recorder = Recorder::default();
        let fake = start_fake_stargate("stargate-1", recorder.clone()).await;
        let router = start_router_with_config(
            snapshot(&[("stargate-1", fake.addr)]),
            GrpcRouterConfig {
                advertised_hostname_template: "{pod_name}.{namespace}.stargate.external"
                    .to_string(),
                advertised_grpc_port: 50071,
                grpc_pylon_dial_addr: "https://stargate-router.external:443".to_string(),
                remote_watch_urls: Vec::new(),
                target_namespace: "prod".to_string(),
                connect_timeout: Duration::from_secs(2),
                watch_heartbeat_interval: Duration::from_secs(5),
                max_forwarded_watches: DEFAULT_MAX_FORWARDED_WATCHES,
            },
        )
        .await;

        let mut client = router.client("stargate-1.prod.stargate.external");
        let response = client
            .register_inference_server(Request::new(tokio_stream::iter([registration()])))
            .await
            .expect("registration should route");
        let ack = first_message(response).await;

        assert_eq!(ack.reverse_tunnel_target, "stargate-1");
        assert_eq!(recorder.register_hits.load(Ordering::Relaxed), 1);
    }

    // D-DSC-01, D-DSC-02 (SRD DSC-02, DSC-10): a v2 request through the regional ingress is
    // answered by a Stargate pod, round robin, with the caller's token; a v1 request is still
    // answered by the router.
    #[tokio::test]
    async fn watch_stargates_v2_is_forwarded_to_a_ready_stargate() {
        let recorder_a = Recorder::default();
        let recorder_b = Recorder::default();
        let fake_a = start_fake_stargate("stargate-0", recorder_a.clone()).await;
        let fake_b = start_fake_stargate("stargate-1", recorder_b.clone()).await;
        let router = start_router(snapshot(&[
            ("stargate-0", fake_a.addr),
            ("stargate-1", fake_b.addr),
        ]))
        .await;
        let mut client = router.client("stargate.stargate-local.svc.cluster.local");

        let v2 = || {
            let mut request = Request::new(WatchStargatesRequest {
                version: stargate_proto::WATCH_STARGATES_VERSION,
                scope: 0,
            });
            request.metadata_mut().insert(
                "authorization",
                "Bearer pool-token".parse().expect("valid metadata"),
            );
            request
        };
        let first = client.watch_stargates(v2()).await.expect("forwarded");
        assert_eq!(first.metadata().get("x-upstream").unwrap(), "watch");
        assert_eq!(
            first_message(first).await.stargates[0].stargate_id,
            "stargate-0"
        );
        let second = client.watch_stargates(v2()).await.expect("forwarded");
        assert_eq!(
            first_message(second).await.stargates[0].stargate_id,
            "stargate-1",
            "round robin over ready targets"
        );
        assert_eq!(
            recorder_a
                .watch_requests
                .lock()
                .expect("watch request lock poisoned")
                .as_slice(),
            &[(2, Some("Bearer pool-token".to_string()))]
        );

        let v1 = first_message(watch_once(&mut client).await).await;
        assert_eq!(v1.stargates.len(), 2, "the router's own v1 list");
        assert_eq!(recorder_a.watch_hits.load(Ordering::Relaxed), 1);
        assert_eq!(recorder_b.watch_hits.load(Ordering::Relaxed), 1);

        let empty = start_router(TargetSnapshot::initialized(Vec::new())).await;
        let error = empty
            .client("stargate.stargate-local.svc.cluster.local")
            .watch_stargates(v2())
            .await
            .expect_err("no ready target");
        assert_eq!(error.code(), tonic::Code::Unavailable);
    }

    fn v2_request() -> Request<WatchStargatesRequest> {
        Request::new(WatchStargatesRequest {
            version: stargate_proto::WATCH_STARGATES_VERSION,
            scope: 0,
        })
    }

    // D-DSC-01 (SRD DSC-01): forwarded streams reuse one connection per pod, and a pod that
    // dies mid-stream ends the reader's stream (an error or its end), so it reconnects.
    #[tokio::test]
    async fn forwarded_watches_share_a_connection_and_end_when_the_pod_dies() {
        let recorder = Recorder::default();
        recorder.hold_watch_open.store(true, Ordering::Relaxed);
        let fake = start_killable_fake_stargate("stargate-0", recorder).await;
        let router = start_router(snapshot(&[("stargate-0", fake.addr)])).await;
        let mut client = router.client("stargate.stargate-local.svc.cluster.local");
        let mut first = client
            .watch_stargates(v2_request())
            .await
            .unwrap()
            .into_inner();
        first.message().await.unwrap().expect("first list");
        let mut second = client
            .watch_stargates(v2_request())
            .await
            .unwrap()
            .into_inner();
        second.message().await.unwrap().expect("first list");
        assert_eq!(
            fake.accepted(),
            1,
            "one upstream connection for both streams"
        );

        fake.kill();
        for stream in [&mut first, &mut second] {
            let next = tokio::time::timeout(Duration::from_secs(5), stream.message())
                .await
                .expect("the stream ends when the pod dies");
            assert!(
                !matches!(next, Ok(Some(_))),
                "no further list from a dead pod: {next:?}"
            );
        }
    }

    // D-SG-17 (SRD OVL-06): the router caps forwarded streams, and bounds the wait for the
    // pod's answer.
    #[tokio::test]
    async fn forwarded_watches_are_capped_and_time_out() {
        let recorder = Recorder::default();
        recorder.hold_watch_open.store(true, Ordering::Relaxed);
        let fake = start_killable_fake_stargate("stargate-0", recorder.clone()).await;
        let mut config = router_config();
        config.max_forwarded_watches = 1;
        config.connect_timeout = Duration::from_millis(300);
        let router = start_router_with_config(snapshot(&[("stargate-0", fake.addr)]), config).await;
        let mut client = router.client("stargate.stargate-local.svc.cluster.local");
        let mut open = client
            .watch_stargates(v2_request())
            .await
            .unwrap()
            .into_inner();
        open.message().await.unwrap().expect("first list");
        let error = client.watch_stargates(v2_request()).await.unwrap_err();
        assert_eq!(error.code(), tonic::Code::ResourceExhausted);
        drop(open);
        let mut reopened = None;
        for _ in 0..50 {
            match client.watch_stargates(v2_request()).await {
                Ok(stream) => {
                    reopened = Some(stream);
                    break;
                }
                Err(_) => tokio::time::sleep(Duration::from_millis(20)).await,
            }
        }
        assert!(reopened.is_some(), "a closed stream frees its slot");
        drop(reopened);

        recorder.never_answer_watch.store(true, Ordering::Relaxed);
        let started = Instant::now();
        let mut error = None;
        for _ in 0..50 {
            match client.watch_stargates(v2_request()).await {
                Err(status) if status.code() == tonic::Code::Unavailable => {
                    error = Some(status);
                    break;
                }
                Err(_) => tokio::time::sleep(Duration::from_millis(20)).await,
                Ok(_) => panic!("a pod that never answers cannot open a stream"),
            }
        }
        assert!(error.is_some(), "the router stops waiting for the pod");
        assert!(started.elapsed() < Duration::from_secs(3));
    }

    // D-DSC-06 (SRD DSC-13): a scope without version 2 is refused, as Stargate refuses it.
    #[tokio::test]
    async fn scope_without_version_two_is_refused() {
        let router = start_router(TargetSnapshot::initialized(Vec::new())).await;
        let error = router
            .client("stargate.stargate-local.svc.cluster.local")
            .watch_stargates(WatchStargatesRequest {
                version: 0,
                scope: 1,
            })
            .await
            .unwrap_err();
        assert_eq!(error.code(), tonic::Code::InvalidArgument);
    }

    #[tokio::test]
    async fn registration_with_target_authority_forwards_stream_and_metadata() {
        let recorder_b = Recorder::default();
        let fake_b = start_fake_stargate("stargate-1", recorder_b.clone()).await;
        let router = start_router(snapshot(&[("stargate-1", fake_b.addr)])).await;

        let mut client = router.client("stargate-1.stargate.external");
        let mut registration = registration();
        registration.models.insert(
            "model-a".into(),
            stargate_proto::pb::InferenceServerModelRegistration {
                stats: Some(stargate_proto::pb::ModelStats {
                    last_mean_input_tps: 50.0,
                    max_input_tps: Some(200.0),
                    ..Default::default()
                }),
                status: stargate_proto::pb::InferenceServerStatus::Active as i32,
            },
        );
        let mut request = Request::new(tokio_stream::iter([registration]));
        request.metadata_mut().insert(
            "authorization",
            "Bearer token".parse().expect("valid metadata"),
        );
        request.metadata_mut().insert(
            REGISTRATION_HEARTBEAT_MS_METADATA,
            "1000".parse().expect("valid metadata"),
        );

        let response = client
            .register_inference_server(request)
            .await
            .expect("registration should route");
        assert_eq!(
            response.metadata().get("x-upstream").unwrap(),
            "registration"
        );
        let ack = first_message(response).await;

        assert_eq!(ack.reverse_tunnel_target, "stargate-1");
        assert_eq!(recorder_b.register_hits.load(Ordering::Relaxed), 1);
        assert_eq!(
            recorder_b
                .registrations
                .lock()
                .expect("registration lock poisoned")[0]
                .models["model-a"]
                .stats
                .as_ref()
                .unwrap()
                .max_input_tps,
            Some(200.0)
        );
        assert_eq!(
            recorder_b
                .metadata
                .lock()
                .expect("metadata lock poisoned")
                .as_slice(),
            &[(Some("Bearer token".to_string()), Some("1000".to_string()))]
        );
    }

    #[tokio::test]
    async fn registration_rejects_service_authority_without_target_pod() {
        let recorder_a = Recorder::default();
        let fake_a = start_fake_stargate("stargate-0", recorder_a.clone()).await;
        let router = start_router(snapshot(&[("stargate-0", fake_a.addr)])).await;

        let mut client = router.client("stargate.stargate-local.svc.cluster.local");
        let error = client
            .register_inference_server(Request::new(tokio_stream::iter([registration()])))
            .await
            .expect_err("service authority should be rejected");

        assert_eq!(error.code(), tonic::Code::InvalidArgument);
        assert_eq!(recorder_a.register_hits.load(Ordering::Relaxed), 0);
    }

    #[tokio::test]
    async fn registration_returns_unavailable_for_unready_target_pod() {
        let router = start_router(TargetSnapshot::initialized([])).await;

        let mut client = router.client("stargate-9.stargate.external");
        let error = client
            .register_inference_server(Request::new(tokio_stream::iter([registration()])))
            .await
            .expect_err("missing target should be unavailable");

        assert_eq!(error.code(), tonic::Code::Unavailable);
    }

    #[tokio::test]
    async fn watch_stargates_publishes_initialized_empty_snapshot() {
        let router = start_router(TargetSnapshot::initialized([])).await;

        let mut client = router.client("stargate-9.stargate.external");
        let response = client
            .watch_stargates(WatchStargatesRequest::default())
            .await
            .expect("initialized empty snapshot should be routable");
        let snapshot = first_message(response).await;

        assert!(snapshot.stargates.is_empty());
    }

    #[tokio::test]
    async fn shutdown_ends_long_lived_rpc_streams_and_server_task() {
        let fake = start_fake_stargate("stargate-1", Recorder::default()).await;
        let (targets_tx, targets_rx) = watch::channel(snapshot(&[("stargate-1", fake.addr)]));
        let mut router = start_router_with_receiver(targets_rx, router_config()).await;
        let mut client = router.client("stargate-1.stargate.external");

        let mut watch_stream = watch_once(&mut client).await.into_inner();
        watch_stream
            .message()
            .await
            .expect("initial WatchStargates read should succeed")
            .expect("WatchStargates should publish an initial snapshot");

        let (registration_tx, registration_rx) = tokio::sync::mpsc::channel(1);
        registration_tx
            .send(registration())
            .await
            .expect("initial registration should enqueue");
        let mut registration_stream = client
            .register_inference_server(Request::new(ReceiverStream::new(registration_rx)))
            .await
            .expect("registration should route")
            .into_inner();
        registration_stream
            .message()
            .await
            .expect("initial registration acknowledgement should succeed")
            .expect("registration should remain open after its first acknowledgement");

        router.shutdown.cancel();

        let watch_error = watch_stream
            .message()
            .await
            .expect_err("shutdown should end WatchStargates with a status");
        let registration_error = registration_stream
            .message()
            .await
            .expect_err("shutdown should end RegisterInferenceServer with a status");
        assert_eq!(watch_error.code(), tonic::Code::Unavailable);
        assert_eq!(registration_error.code(), tonic::Code::Unavailable);
        assert_eq!(watch_error.message(), "router is shutting down");
        assert_eq!(registration_error.message(), "router is shutting down");

        drop(watch_stream);
        drop(registration_stream);
        drop(client);
        drop(registration_tx);
        tokio::time::timeout(Duration::from_secs(1), &mut router.task)
            .await
            .expect("gRPC server should stop after its long-lived streams end")
            .expect("gRPC server task should not panic");
        drop(targets_tx);
    }
}
