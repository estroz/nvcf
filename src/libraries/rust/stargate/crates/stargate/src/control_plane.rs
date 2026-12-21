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

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use futures::Stream;
use parking_lot::Mutex;
use serde::Serialize;
use stargate_auth::AuthTokenProvider;
use tonic::{Request, Response, Status};
use tracing::{debug, info, warn};

use stargate_forwarding::{
    ForwardingResolver, PeerResolution, PeerTarget, forward_stream_messages,
};

use crate::auth::{AuthPurpose, WorkerAuthenticator};
use crate::discovery::Discovery;
use crate::metrics::StargateMetrics;
use crate::routing_state::StargateState;
use stargate_runtime::CriticalTaskGroup;

use stargate_proto::pb::stargate_control_plane_client::StargateControlPlaneClient;
use stargate_proto::pb::stargate_control_plane_server::StargateControlPlane;
use stargate_proto::pb::stargate_model_discovery_server::StargateModelDiscovery;
use stargate_proto::pb::{
    InferenceServerAck, InferenceServerRegistration, ListModelsRequest, ListModelsResponse,
    WatchStargatesRequest, WatchStargatesResponse,
};

mod coverage;
mod registration;
mod replica_follower;
mod replica_list;
mod watch_access;
mod watch_stargates;

#[cfg(test)]
pub(crate) use self::coverage::{CoverageTracker, SplitKind};
pub use self::coverage::{DEFAULT_POOL_COVERAGE_GRACE, pool_split_grace};
pub(crate) use self::replica_list::ListView;
pub(crate) use self::replica_list::ReverseTunnelFacts;
pub(crate) use self::replica_list::qualify_id;
pub use self::replica_list::{PeerSniTemplate, ReplicaListConfig};
pub use self::watch_access::{
    DEFAULT_MAX_UNAUTHENTICATED_WATCHES, DEFAULT_MAX_WATCHES_PER_PRINCIPAL, WatchStargatesAuth,
};
pub(crate) use self::watch_access::{
    REFUSAL_REASONS as WATCH_REFUSAL_REASONS, STREAM_AUTH as WATCH_STREAM_AUTH,
};
pub use self::watch_stargates::DEFAULT_REMOTE_STARTUP_WAIT;
pub(crate) use self::watch_stargates::ReplicaListHandle;

use self::coverage::CoverageReport;
/// The gRPC registration path, for tests that run it next to a control stream (D-SG-30).
#[cfg(test)]
pub(crate) use self::registration::process_registration_stream as process_registration_stream_for_test;
pub use self::registration::{
    DEFAULT_REGISTRATION_UPDATE_IDLE_TIMEOUT, DEFAULT_REGISTRATION_UPDATE_MAX_IDLE_TIMEOUT,
};
pub(crate) use self::registration::{
    RegistrationConnectionConfig, ReverseTunnelRegistrationConfig,
};
use self::registration::{
    negotiated_registration_update_idle_timeout, process_registration_stream,
};
use self::replica_follower::WatchClient;
use self::replica_list::{ReplicaDescription, ReplicaListDebug};
use self::watch_access::{PrincipalLimiter, WatchAccess};
use self::watch_stargates::{
    WatchStargatesPublisherConfig, spawn_watch_stargates_publisher, watch_stargates_stream,
};

/// WatchStargates v2 settings (SDD 3.7, D-DSC-01, D-DSC-04, D-DSC-05; SDD 3.4, D-SG-17).
/// The defaults keep the v1 behaviour: no authentication, and v2 fields from the reverse
/// tunnel's settings.
#[derive(Clone, Debug)]
pub struct WatchStargatesConfig {
    /// How this replica describes itself and its local peers.
    pub list: ReplicaListConfig,
    /// Who may watch.
    pub auth: WatchStargatesAuth,
    /// Concurrent streams per authenticated principal (D-SG-17).
    pub max_watches_per_principal: usize,
    /// Bearer token this replica presents on its own outbound watches (other regions, local
    /// peers): `--watch-client-token-path`, re-read on every connection.
    pub client_token: Option<AuthTokenProvider>,
    // D-SEC-02 (SRD SEC-L2-02, PSA-01): the CA bundle is a file re-read on every connection.
    /// PEM trust roots file for `https` remote seeds (`--watch-client-ca-cert-path`), re-read on
    /// every connection so a rotated CA bundle needs no restart; `None` uses the platform roots.
    pub client_tls_ca_path: Option<std::path::PathBuf>,
    /// Read each local peer's own entry, so its state reaches this replica's list.
    pub follow_peer_replica_state: bool,
    /// Read the other regions' lists through their `--remote-region` seeds, so the v2
    /// environment list covers them. `--remote-stargate-url` without a region is never
    /// followed.
    pub follow_remote_regions: bool,
    /// How long a listed replica may stay unreached by a pool before it is reported
    /// (D-DSC-05, Proposed 30 s).
    pub pool_coverage_grace: Duration,
    /// How long a pool's announcement and serving tunnels may disagree before that is reported
    /// (D-DSC-05): [`pool_split_grace`] of the coverage grace and the pool lease.
    pub pool_split_grace: Duration,
    /// Region of each remote seed, by URL (`--remote-region REGION=URL`). It attributes a
    /// source to its region before the source was ever read (D-DSC-04).
    pub remote_regions: BTreeMap<String, String>,
    /// Longest wait, after startup, for every remote source to be read once before the
    /// environment list is served anyway (D-DSC-04, Proposed 10 s).
    pub remote_startup_wait: Duration,
    /// Most concurrent unauthenticated WatchStargates streams, all callers together
    /// (D-SG-17). `None`: uncapped in open mode (the released behaviour), 1024 in the v1
    /// migration mode.
    pub max_unauthenticated_watches: Option<usize>,
}

impl Default for WatchStargatesConfig {
    fn default() -> Self {
        Self {
            list: ReplicaListConfig::default(),
            auth: WatchStargatesAuth::default(),
            max_watches_per_principal: DEFAULT_MAX_WATCHES_PER_PRINCIPAL,
            client_token: None,
            client_tls_ca_path: None,
            follow_peer_replica_state: true,
            follow_remote_regions: true,
            pool_coverage_grace: DEFAULT_POOL_COVERAGE_GRACE,
            pool_split_grace: pool_split_grace(
                DEFAULT_POOL_COVERAGE_GRACE,
                crate::tunnel::PoolControlConfig::DEFAULT_LEASE,
            ),
            remote_regions: BTreeMap::new(),
            remote_startup_wait: DEFAULT_REMOTE_STARTUP_WAIT,
            max_unauthenticated_watches: None,
        }
    }
}

impl WatchStargatesConfig {
    // D-DSC-01 (SRD DSC-01), D-DSC-04 (SRD DSC-09): federation needs regions, and the startup
    // hold must end well before a reader gives up on a silent stream.
    /// Checks the settings:
    /// - following other regions (`--remote-region`) requires this replica's `--region`:
    ///   region-qualified IDs and the reader rule (sources attributed to regions) rest on it;
    /// - no `--remote-region` names this replica's own region.
    ///
    /// `--remote-stargate-url` without a region needs none of this: it is handed to v1
    /// readers only and never followed. The startup hold is clamped, not refused
    /// ([`Self::effective_remote_startup_wait`]).
    pub fn validate(&self) -> Result<(), String> {
        if !self.follow_remote_regions || self.remote_regions.is_empty() {
            return Ok(());
        }
        let region = self.list.region.trim();
        if region.is_empty() {
            return Err(
                "following other regions (--remote-region) requires this replica's \
                        --region: v2 replica IDs and the readers' per-region rule need a region \
                        on every side"
                    .to_string(),
            );
        }
        if let Some((url, _)) = self
            .remote_regions
            .iter()
            .find(|(_, remote)| remote.trim() == region)
        {
            return Err(format!(
                "--remote-region names this replica's own region {region} for {url}"
            ));
        }
        Ok(())
    }

    // D-DSC-04 (SRD DSC-09): the startup hold ends well before a reader gives up on a silent
    // stream.
    /// The startup hold (`--remote-regions-startup-wait-ms`) clamped to two heartbeats, so
    /// it ends at least one heartbeat before a reader's idle timeout (three heartbeats). A
    /// longer configured value is clamped with a warning rather than refused, so a lower
    /// `--watch-heartbeat-ms` never stops a replica from starting.
    pub fn effective_remote_startup_wait(&self, watch_heartbeat: Duration) -> Duration {
        let longest = watch_heartbeat.saturating_mul(2);
        if self.remote_startup_wait > longest {
            warn!(
                configured_ms = self.remote_startup_wait.as_millis(),
                clamped_ms = longest.as_millis(),
                "--remote-regions-startup-wait-ms is longer than two --watch-heartbeat-ms; \
                 clamping it so readers do not time out on the held environment list"
            );
            return longest;
        }
        self.remote_startup_wait
    }
}

/// What `/debug/state` shows of discovery (D-DSC-01, D-DSC-05).
#[derive(Clone)]
pub(crate) struct DiscoveryDebugSource {
    list: ReplicaListHandle,
    coverage: Arc<Mutex<CoverageReport>>,
}

/// `/debug/state` field `replica_discovery`.
#[derive(Serialize)]
pub(crate) struct DiscoveryDebug {
    list: ReplicaListDebug,
    coverage: CoverageReport,
}

impl DiscoveryDebugSource {
    pub(crate) fn snapshot(&self) -> DiscoveryDebug {
        DiscoveryDebug {
            list: self.list.current().debug(),
            coverage: self.coverage.lock().clone(),
        }
    }
}

#[derive(Clone)]
pub struct StargateService {
    stargate_id: String,
    advertise_addr: SocketAddr,
    discovery_dns_name: String,
    replica_list: ReplicaListHandle,
    watch_access: WatchAccess,
    watch_heartbeat_interval: Duration,
    coverage: Arc<Mutex<CoverageReport>>,
    state: Arc<StargateState>,
    registration_connection_config: RegistrationConnectionConfig,
    registration_update_idle_timeout: Duration,
    registration_update_max_idle_timeout: Duration,
    forwarding: Option<Arc<dyn ForwardingResolver>>,
    authenticator: Arc<dyn WorkerAuthenticator>,
    tasks: CriticalTaskGroup,
}

pub(crate) struct StargateServiceConfig {
    pub(crate) stargate_id: String,
    pub(crate) advertise_addr: SocketAddr,
    pub(crate) discovery_dns_name: String,
    pub(crate) discovery: Box<dyn Discovery>,
    pub(crate) remote_watch_stargate_urls: Vec<String>,
    pub(crate) grpc_pylon_dial_addr: Option<String>,
    pub(crate) discovery_poll_interval: Duration,
    pub(crate) watch_heartbeat_interval: Duration,
    pub(crate) tasks: CriticalTaskGroup,
    pub(crate) registration_update_idle_timeout: Duration,
    pub(crate) registration_update_max_idle_timeout: Duration,
    pub(crate) state: Arc<StargateState>,
    pub(crate) registration_connection_config: RegistrationConnectionConfig,
    pub(crate) forwarding: Option<Arc<dyn ForwardingResolver>>,
    pub(crate) authenticator: Arc<dyn WorkerAuthenticator>,
    pub(crate) watch: WatchStargatesConfig,
    /// The reverse tunnel's SNI host and Pylon dial address, the defaults of this replica's
    /// v2 fields; `None` in direct mode.
    pub(crate) reverse_tunnel: Option<ReverseTunnelFacts>,
    pub(crate) metrics: Option<Arc<StargateMetrics>>,
}

impl StargateService {
    pub(crate) fn new(config: StargateServiceConfig) -> Self {
        if !config.registration_update_idle_timeout.is_zero()
            && !config.registration_update_max_idle_timeout.is_zero()
            && config.registration_update_max_idle_timeout < config.registration_update_idle_timeout
        {
            warn!(
                registration_update_idle_timeout_ms =
                    config.registration_update_idle_timeout.as_millis(),
                registration_update_max_idle_timeout_ms =
                    config.registration_update_max_idle_timeout.as_millis(),
                "registration update max idle timeout is below the idle-timeout floor; max cap wins"
            );
        }

        let tasks = config.tasks.clone();
        let watch = config.watch;
        let replica_list = spawn_watch_stargates_publisher(WatchStargatesPublisherConfig {
            advertise_addr: config.advertise_addr,
            discovery_dns_name: config.discovery_dns_name.clone(),
            discovery: config.discovery,
            remote_watch_stargate_urls: config.remote_watch_stargate_urls,
            grpc_pylon_dial_addr: config.grpc_pylon_dial_addr,
            discovery_poll_interval: config.discovery_poll_interval,
            tasks: config.tasks,
            state: config.state.clone(),
            description: ReplicaDescription::resolve(&watch.list, config.reverse_tunnel.as_ref()),
            client: Arc::new(WatchClient {
                token: watch.client_token.clone(),
                tls_ca: watch
                    .client_tls_ca_path
                    .clone()
                    .map(|path| Arc::new(replica_follower::CaBundleFile::new(path))),
                heartbeat: config.watch_heartbeat_interval,
                idle_timeout: config.watch_heartbeat_interval.saturating_mul(3),
                open_timeout: replica_follower::FOLLOW_OPEN_TIMEOUT,
            }),
            follow_peers: watch.follow_peer_replica_state,
            follow_remotes: watch.follow_remote_regions,
            remote_regions: watch
                .remote_regions
                .iter()
                .filter_map(|(url, region)| {
                    stargate_protocol::parse_explicit_http_uri(url)
                        .ok()
                        .map(|url| (url, region.clone()))
                })
                .collect(),
            remote_startup_wait: watch
                .effective_remote_startup_wait(config.watch_heartbeat_interval),
            metrics: config.metrics.clone(),
        });
        if !matches!(watch.auth, WatchStargatesAuth::Open) {
            info!(
                auth = ?watch.auth,
                max_watches_per_principal = watch.max_watches_per_principal,
                "WatchStargates requires a pool token"
            );
        }
        let watch_access = WatchAccess {
            auth: watch.auth,
            authenticator: config.authenticator.clone(),
            limiter: PrincipalLimiter::new(watch.max_watches_per_principal),
            unauthenticated: watch_access::unauthenticated_cap(
                watch.auth,
                watch.max_unauthenticated_watches,
            )
            .map(PrincipalLimiter::new),
            metrics: config.metrics.clone(),
        };
        // D-DSC-05 (SRD DSC-05, OBS-11): coverage of each member pool against the list.
        let coverage = Arc::new(Mutex::new(CoverageReport::default()));
        tasks.task_tracker().spawn(coverage::run_coverage(
            config.state.clone(),
            replica_list.subscribe(),
            watch.pool_coverage_grace,
            watch.pool_split_grace,
            config.metrics,
            coverage.clone(),
            tasks.shutdown_signal(),
        ));

        Self {
            stargate_id: config.stargate_id,
            advertise_addr: config.advertise_addr,
            discovery_dns_name: config.discovery_dns_name,
            replica_list,
            watch_access,
            watch_heartbeat_interval: config.watch_heartbeat_interval,
            coverage,
            state: config.state,
            registration_connection_config: config.registration_connection_config,
            registration_update_idle_timeout: config.registration_update_idle_timeout,
            registration_update_max_idle_timeout: config.registration_update_max_idle_timeout,
            forwarding: config.forwarding,
            authenticator: config.authenticator,
            tasks,
        }
    }

    fn peer_grpc_target<T>(&self, request: &Request<T>) -> Option<PeerTarget> {
        let fwd = self.forwarding.as_ref()?;
        let authority = request.extensions().get::<http::uri::Authority>()?;
        let host = authority.host();
        match fwd.resolve_peer(host, self.advertise_addr.port()) {
            PeerResolution::Peer(target) => Some(target),
            PeerResolution::Local | PeerResolution::NotPeer => None,
        }
    }

    async fn connect_peer(
        addr: &str,
    ) -> Result<StargateControlPlaneClient<tonic::transport::Channel>, Status> {
        let endpoint = if addr.starts_with("http") {
            addr.to_string()
        } else {
            format!("http://{addr}")
        };
        let channel = tonic::transport::Channel::from_shared(endpoint)
            .map_err(|e| Status::internal(format!("invalid peer address: {e}")))?
            .connect()
            .await
            .map_err(|e| Status::unavailable(format!("failed to connect to peer: {e}")))?;
        Ok(StargateControlPlaneClient::new(channel))
    }

    pub fn state(&self) -> Arc<StargateState> {
        self.state.clone()
    }

    /// The published replica list (D-DSC-01); the runtime marks it draining on shutdown
    /// (D-SG-21).
    pub(crate) fn replica_list(&self) -> ReplicaListHandle {
        self.replica_list.clone()
    }

    /// Discovery's part of `/debug/state`.
    pub(crate) fn discovery_debug(&self) -> DiscoveryDebugSource {
        DiscoveryDebugSource {
            list: self.replica_list.clone(),
            coverage: self.coverage.clone(),
        }
    }
}

fn bearer_token(metadata: &tonic::metadata::MetadataMap) -> Option<&str> {
    metadata
        .get("authorization")
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.strip_prefix("Bearer "))
}

type ResponseStream<T> = Pin<Box<dyn Stream<Item = Result<T, Status>> + Send + 'static>>;

#[tonic::async_trait]
impl StargateControlPlane for StargateService {
    type WatchStargatesStream = ResponseStream<WatchStargatesResponse>;
    type RegisterInferenceServerStream = ResponseStream<InferenceServerAck>;

    async fn watch_stargates(
        &self,
        request: Request<WatchStargatesRequest>,
    ) -> Result<Response<Self::WatchStargatesStream>, Status> {
        if let Some(peer) = self.peer_grpc_target(&request) {
            info!(
                peer = %peer.dial_addr,
                server_name = %peer.server_name,
                "forwarding watch_stargates to peer"
            );
            let mut peer_client = Self::connect_peer(&peer.dial_addr).await?;
            // The peer authenticates and serves the view itself: forward the request's
            // version, scope and credentials as they came.
            let (metadata, _, message) = request.into_parts();
            let mut forwarded = Request::new(message);
            *forwarded.metadata_mut() = metadata;
            let resp = peer_client.watch_stargates(forwarded).await?;
            let mut inner = resp.into_inner();
            let stream = async_stream::stream! {
                let _client = peer_client;
                while let Some(msg) = inner.message().await.transpose() {
                    yield msg;
                }
            };
            return Ok(Response::new(Box::pin(stream)));
        }

        // D-DSC-01 (SRD DSC-10), D-SG-17 (SRD OVL-06): authenticate and cap before serving.
        let admitted = self
            .watch_access
            .admit(bearer_token(request.metadata()), request.get_ref())
            .await?;

        info!(
            stargate_id = %self.stargate_id,
            advertise_addr = %self.advertise_addr,
            dns_name = %self.discovery_dns_name,
            view = admitted.view.label(),
            pool_id = admitted.principal.as_ref().map(|pool| pool.pool_id.as_str()),
            "watch stargates stream opened"
        );

        let out = watch_stargates_stream(
            self.replica_list.subscribe(),
            admitted,
            self.watch_heartbeat_interval,
            self.watch_access.authenticator.clone(),
            self.tasks.shutdown_signal(),
        );

        Ok(Response::new(Box::pin(out)))
    }

    async fn register_inference_server(
        &self,
        request: Request<tonic::Streaming<InferenceServerRegistration>>,
    ) -> Result<Response<Self::RegisterInferenceServerStream>, Status> {
        if let Some(peer) = self.peer_grpc_target(&request) {
            info!(
                peer = %peer.dial_addr,
                server_name = %peer.server_name,
                "forwarding register_inference_server to peer"
            );
            let mut peer_client = Self::connect_peer(&peer.dial_addr).await?;
            let metadata = request.metadata().clone();
            let (inbound, mut stream_error_rx) =
                forward_stream_messages(request.into_inner(), |error| {
                    warn!(
                        error = %error,
                        "forwarded registration stream read error, forwarding stream error"
                    );
                });
            let mut forwarded = Request::new(inbound);
            *forwarded.metadata_mut() = metadata;
            let resp = peer_client.register_inference_server(forwarded).await?;
            let mut inner = resp.into_inner();
            let stream = async_stream::stream! {
                let _client = peer_client;
                let mut stream_error_rx_open = true;
                loop {
                    tokio::select! {
                        error = stream_error_rx.recv(), if stream_error_rx_open => {
                            match error {
                                Some(error) => {
                                    yield Err(error);
                                    break;
                                }
                                None => stream_error_rx_open = false,
                            }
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
            return Ok(Response::new(Box::pin(stream)));
        }

        let token = bearer_token(request.metadata());
        // D-SEC-05 (SRD PSA-10): a registration stream publishes state.
        // Projected-token pools must register for the reverse tunnel, whose
        // handshake separately requires the serve right; a direct
        // registration from them is refused at admission.
        let auth_result = self
            .authenticator
            .authenticate_for(token, AuthPurpose::Publish)
            .await
            .map_err(|e| {
                warn!(error = %e, "gRPC registration authentication failed");
                Status::unauthenticated("authentication failed")
            })?;

        info!(
            stargate_id = %self.stargate_id,
            "register inference servers stream opened"
        );

        let (tx, rx) = flume::bounded::<Result<InferenceServerAck, Status>>(16);
        let state = self.state.clone();
        let registration_connection_config = self.registration_connection_config.clone();
        let idle_timeout = negotiated_registration_update_idle_timeout(
            request.metadata(),
            self.registration_update_idle_timeout,
            self.registration_update_max_idle_timeout,
        );
        let stop = self.tasks.shutdown_signal();

        self.tasks.task_tracker().spawn(async move {
            process_registration_stream(
                request.into_inner(),
                state,
                registration_connection_config,
                tx,
                auth_result,
                idle_timeout,
                stop,
            )
            .await;
            info!("register inference servers stream closed");
        });

        Ok(Response::new(Box::pin(rx.into_stream())))
    }
}

#[tonic::async_trait]
impl StargateModelDiscovery for StargateService {
    async fn list_models(
        &self,
        request: Request<ListModelsRequest>,
    ) -> Result<Response<ListModelsResponse>, Status> {
        list_models_for_state(&self.state, request.into_inner())
            .await
            .map(Response::new)
            .map_err(Status::invalid_argument)
    }
}

pub(crate) async fn list_models_for_state(
    state: &StargateState,
    request: ListModelsRequest,
) -> Result<ListModelsResponse, &'static str> {
    let requested = normalize_list_models_request(request)?;
    let model_id_filter_count = requested.model_ids.len();
    let model_ids = state
        .list_active_models(requested.routing_key.as_deref(), &requested.model_ids)
        .await;

    debug!(
        routing_key = ?requested.routing_key,
        model_id_filter_count,
        return_all_models = model_id_filter_count == 0,
        returned_model_count = model_ids.len(),
        "list_models completed"
    );

    Ok(ListModelsResponse { model_ids })
}

fn normalize_list_models_request(
    mut request: ListModelsRequest,
) -> Result<ListModelsRequest, &'static str> {
    request.routing_key = request
        .routing_key
        .as_deref()
        .map(str::trim)
        .filter(|routing_key| !routing_key.is_empty())
        .map(ToOwned::to_owned);

    for model_id in &mut request.model_ids {
        *model_id = model_id.trim().to_owned();
        if model_id.is_empty() {
            return Err("model_ids must not contain empty values");
        }
    }

    Ok(request)
}

#[cfg(test)]
mod tests {
    use super::*;

    // D-DSC-01 (SRD DSC-01), D-DSC-04 (SRD DSC-09): federation needs this replica's region and
    // a region per followed seed; the startup hold ends before a reader's idle timeout.
    #[test]
    fn watch_config_validation() {
        let heartbeat = Duration::from_secs(5);
        let mut config = WatchStargatesConfig::default();
        assert_eq!(
            config.validate(),
            Ok(()),
            "no remote regions: no region needed"
        );

        config
            .remote_regions
            .insert("https://b.example:443".to_owned(), "region-b".to_owned());
        let error = config.validate().unwrap_err();
        assert!(
            error.contains("requires this replica's --region"),
            "{error}"
        );

        config.list.region = "region-a".to_owned();
        assert_eq!(config.validate(), Ok(()));

        assert_eq!(
            config.effective_remote_startup_wait(heartbeat),
            Duration::from_secs(10),
            "the default is exactly two heartbeats"
        );
        config.remote_startup_wait = Duration::from_millis(10_001);
        assert_eq!(
            config.validate(),
            Ok(()),
            "a longer hold is clamped, not refused"
        );
        assert_eq!(
            config.effective_remote_startup_wait(Duration::from_secs(2)),
            Duration::from_secs(4)
        );
        config.remote_startup_wait = Duration::from_secs(10);

        config
            .remote_regions
            .insert("https://a.example:443".to_owned(), "region-a".to_owned());
        let error = config.validate().unwrap_err();
        assert!(error.contains("own region"), "{error}");

        config.follow_remote_regions = false;
        config.list.region.clear();
        assert_eq!(config.validate(), Ok(()), "nothing is followed");
    }

    fn list_models_request(routing_key: Option<&str>, model_ids: &[&str]) -> ListModelsRequest {
        ListModelsRequest {
            routing_key: routing_key.map(str::to_owned),
            model_ids: model_ids.iter().map(|id| (*id).to_owned()).collect(),
        }
    }

    #[test]
    fn normalize_list_models_request_preserves_boundary_policies() {
        let cases = [
            (
                list_models_request(None, &[" model-a ", "model-b"]),
                list_models_request(None, &["model-a", "model-b"]),
            ),
            (
                list_models_request(Some(" rk-a "), &[]),
                list_models_request(Some("rk-a"), &[]),
            ),
            (
                list_models_request(Some(" "), &[]),
                list_models_request(None, &[]),
            ),
            (ListModelsRequest::default(), ListModelsRequest::default()),
        ];

        for (request, expected) in cases {
            assert_eq!(
                normalize_list_models_request(request).expect("case should normalize"),
                expected
            );
        }
    }

    #[test]
    fn normalize_list_models_request_rejects_blank_model_filter() {
        let error = normalize_list_models_request(list_models_request(None, &[" "]))
            .expect_err("blank model filter should be rejected");

        assert_eq!(error, "model_ids must not contain empty values");
    }
}
