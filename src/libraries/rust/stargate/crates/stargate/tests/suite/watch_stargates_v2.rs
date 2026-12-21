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

//! WatchStargates v2 end to end over gRPC (SDD 3.7, D-DSC-01, D-DSC-04, D-DSC-06; SDD 3.3,
//! D-SG-20, D-SG-21; SDD 3.4, D-SG-17).
//!
//! A real Stargate runtime serves the list. Other regions are either another real runtime or
//! a fake region whose list and outages the test controls. The authenticator is a test
//! double with the same refusal reasons as the projected-token path; the projected verifier
//! itself is covered by `auth::projected_tests` (`AuthPurpose::Discover`).

use std::collections::{BTreeMap, BTreeSet};
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime};

use futures::Stream;
use stargate::auth::issuer_registry::AllowList;
use stargate::auth::{
    AuthPurpose, AuthRefusal, AuthRefusalReason, AuthResult, PoolIdentity, PoolPrincipal,
    PoolRight, WorkerAuthenticator,
};
use stargate::replica_discovery::{ReplicaListConfig, WatchStargatesAuth};
use stargate::runtime::StargateHandle;
use stargate_proto::pb::stargate_control_plane_client::StargateControlPlaneClient;
use stargate_proto::pb::stargate_control_plane_server::{
    StargateControlPlane, StargateControlPlaneServer,
};
use stargate_proto::pb::{
    InferenceServerAck, InferenceServerRegistration, StargateInfo, StargateReplicaState,
    WatchStargatesRequest, WatchStargatesResponse, WatchStargatesScope, WatchStargatesSourceState,
};
use tokio::sync::watch;
use tokio_stream::wrappers::TcpListenerStream;
use tonic::transport::Channel;
use tonic::{Code, Request, Response, Status};

use crate::common::{
    init_crypto, make_stargate_runtime_configured,
    make_stargate_runtime_with_flaky_shared_discovery,
    make_stargate_runtime_with_shared_discovery_configured, start_and_register_backend, wait_until,
};

const TEST_TIMEOUT: Duration = Duration::from_secs(10);

fn v2(scope: WatchStargatesScope) -> WatchStargatesRequest {
    WatchStargatesRequest {
        version: stargate_proto::WATCH_STARGATES_VERSION,
        scope: scope as i32,
    }
}

async fn client(addr: SocketAddr) -> StargateControlPlaneClient<Channel> {
    let endpoint = Channel::from_shared(format!("http://{addr}")).expect("endpoint");
    let channel = wait_until(
        "connect to Stargate gRPC",
        TEST_TIMEOUT,
        Duration::from_millis(50),
        || {
            let endpoint = endpoint.clone();
            async move { endpoint.connect().await.map_err(|error| error.to_string()) }
        },
    )
    .await;
    StargateControlPlaneClient::new(channel)
}

async fn open(
    addr: SocketAddr,
    request: &WatchStargatesRequest,
    token: Option<&str>,
) -> Result<tonic::Streaming<WatchStargatesResponse>, Status> {
    let mut request = Request::new(*request);
    if let Some(token) = token {
        request.metadata_mut().insert(
            "authorization",
            format!("Bearer {token}").parse().expect("metadata"),
        );
    }
    client(addr)
        .await
        .watch_stargates(request)
        .await
        .map(Response::into_inner)
}

async fn next(stream: &mut tonic::Streaming<WatchStargatesResponse>) -> WatchStargatesResponse {
    tokio::time::timeout(TEST_TIMEOUT, stream.message())
        .await
        .expect("timed out waiting for a WatchStargates list")
        .expect("stream error")
        .expect("stream ended")
}

/// Reads lists until one satisfies `check`.
async fn next_matching(
    stream: &mut tonic::Streaming<WatchStargatesResponse>,
    what: &str,
    check: impl Fn(&WatchStargatesResponse) -> bool,
) -> WatchStargatesResponse {
    let deadline = tokio::time::Instant::now() + TEST_TIMEOUT;
    loop {
        let list = tokio::time::timeout_at(deadline, stream.message())
            .await
            .unwrap_or_else(|_| panic!("timed out waiting for {what}"))
            .expect("stream error")
            .expect("stream ended");
        if check(&list) {
            return list;
        }
    }
}

fn ids(list: &WatchStargatesResponse) -> Vec<&str> {
    list.stargates
        .iter()
        .map(|info| info.stargate_id.as_str())
        .collect()
}

fn entry<'a>(list: &'a WatchStargatesResponse, id: &str) -> Option<&'a StargateInfo> {
    list.stargates.iter().find(|info| info.stargate_id == id)
}

async fn shutdown(handles: impl IntoIterator<Item = StargateHandle>) {
    for handle in handles {
        handle.begin_shutdown();
        handle.wait_for_shutdown(TEST_TIMEOUT).await;
    }
}

fn metric(handle: &StargateHandle, name: &str, labels: &[(&str, &str)]) -> f64 {
    handle
        .metrics()
        .registry()
        .gather()
        .into_iter()
        .filter(|family| family.name() == name)
        .flat_map(|family| family.get_metric().to_vec())
        .filter(|metric| {
            labels.iter().all(|(name, value)| {
                metric
                    .get_label()
                    .iter()
                    .any(|label| label.name() == *name && label.value() == *value)
            })
        })
        .map(|metric| metric.get_counter().value() + metric.get_gauge().value())
        .sum()
}

// ---------------------------------------------------------------------------
// Test authenticator
// ---------------------------------------------------------------------------

/// Tokens: `pool:<pool id>` (a projected-token pool holding `serve`), `noright:<pool id>`
/// (refused as `missing_right`), `legacy:<routing key>` (a legacy worker token); anything
/// else is refused as `malformed`, and no token as `missing_token`. Revalidation fails once
/// [`Self::revoke`] was called.
struct WatchTokens {
    revoked: AtomicBool,
}

impl WatchTokens {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            revoked: AtomicBool::new(false),
        })
    }

    fn revoke(&self) {
        self.revoked.store(true, Ordering::SeqCst);
    }
}

fn refusal(reason: AuthRefusalReason) -> anyhow::Error {
    anyhow::Error::new(AuthRefusal::new(reason))
}

fn principal(pool_id: &str) -> PoolPrincipal {
    let mut parts = pool_id.splitn(3, '/');
    let mut next = || parts.next().unwrap_or("").to_owned();
    PoolPrincipal {
        pool_id: pool_id.to_owned(),
        identity: PoolIdentity {
            cluster_id: next(),
            namespace: next(),
            service_account: next(),
        },
        issuer: "https://issuer.test".to_owned(),
        region: "test".to_owned(),
        scopes: BTreeMap::new(),
        rights: BTreeSet::from([PoolRight::Serve]),
        allowed_models: Arc::new(AllowList::All),
        allowed_routing_keys: Arc::new(AllowList::All),
        routing_key: None,
        expires_at: SystemTime::now() + Duration::from_secs(3600),
        issued_at: None,
        pod_name: None,
        registry_revision: 1,
        publishes_for: None,
    }
}

#[async_trait::async_trait]
impl WorkerAuthenticator for WatchTokens {
    async fn authenticate(&self, token: Option<&str>) -> anyhow::Result<AuthResult> {
        self.authenticate_for(token, AuthPurpose::ServeAndPublish)
            .await
    }

    async fn authenticate_for(
        &self,
        token: Option<&str>,
        purpose: AuthPurpose,
    ) -> anyhow::Result<AuthResult> {
        assert_eq!(
            purpose,
            AuthPurpose::Discover,
            "WatchStargates uses Discover"
        );
        let Some(token) = token else {
            return Err(refusal(AuthRefusalReason::MissingToken));
        };
        if let Some(pool_id) = token.strip_prefix("pool:") {
            return Ok(AuthResult {
                routing_key: None,
                pool: Some(Arc::new(principal(pool_id))),
            });
        }
        if token.starts_with("noright:") {
            return Err(refusal(AuthRefusalReason::MissingRight));
        }
        if let Some(routing_key) = token.strip_prefix("legacy:") {
            return Ok(AuthResult::routing_key_only(Some(routing_key.to_owned())));
        }
        Err(refusal(AuthRefusalReason::Malformed))
    }

    fn revalidate_discovery(
        &self,
        principal: &Arc<PoolPrincipal>,
    ) -> Result<Arc<PoolPrincipal>, AuthRefusal> {
        if self.revoked.load(Ordering::SeqCst) {
            Err(AuthRefusal::new(AuthRefusalReason::Expired))
        } else {
            Ok(principal.clone())
        }
    }

    fn revalidation_interval(&self) -> Option<Duration> {
        Some(Duration::from_millis(50))
    }
}

// ---------------------------------------------------------------------------
// Fake region
// ---------------------------------------------------------------------------

#[derive(Clone, Debug)]
pub(super) enum RegionState {
    Serving(WatchStargatesResponse),
    Down,
}

/// Another region's WatchStargates: serves the list it is given, or is down (ends open
/// streams with an error and refuses new ones). Records each request and its credential.
/// Shared with the Pylon pool-path suite, whose pools follow a list that includes it.
#[derive(Clone)]
struct FakeRegion {
    state: watch::Receiver<RegionState>,
    requests: RequestLog,
}

/// Each request a fake region received, with its `authorization` metadata.
type RequestLog = Arc<Mutex<Vec<(WatchStargatesRequest, Option<String>)>>>;

type FakeStream<T> = Pin<Box<dyn Stream<Item = Result<T, Status>> + Send + 'static>>;

#[tonic::async_trait]
impl StargateControlPlane for FakeRegion {
    type WatchStargatesStream = FakeStream<WatchStargatesResponse>;
    type RegisterInferenceServerStream = FakeStream<InferenceServerAck>;

    async fn watch_stargates(
        &self,
        request: Request<WatchStargatesRequest>,
    ) -> Result<Response<Self::WatchStargatesStream>, Status> {
        let authorization = request
            .metadata()
            .get("authorization")
            .and_then(|value| value.to_str().ok())
            .map(str::to_owned);
        self.requests
            .lock()
            .unwrap()
            .push((request.into_inner(), authorization));
        let mut state = self.state.clone();
        if matches!(*state.borrow(), RegionState::Down) {
            return Err(Status::unavailable("region down"));
        }
        Ok(Response::new(Box::pin(async_stream::stream! {
            loop {
                let current = state.borrow_and_update().clone();
                match current {
                    RegionState::Serving(list) => yield Ok(list),
                    RegionState::Down => {
                        yield Err(Status::unavailable("region down"));
                        break;
                    }
                }
                if state.changed().await.is_err() {
                    break;
                }
            }
        })))
    }

    async fn register_inference_server(
        &self,
        _request: Request<tonic::Streaming<InferenceServerRegistration>>,
    ) -> Result<Response<Self::RegisterInferenceServerStream>, Status> {
        Err(Status::unimplemented("fake region"))
    }
}

pub(super) struct RunningRegion {
    pub(super) url: String,
    pub(super) state: watch::Sender<RegionState>,
    requests: RequestLog,
    task: tokio::task::JoinHandle<()>,
}

impl Drop for RunningRegion {
    fn drop(&mut self) {
        self.task.abort();
    }
}

pub(super) async fn start_fake_region(initial: RegionState) -> RunningRegion {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (state, receiver) = watch::channel(initial);
    let requests = Arc::new(Mutex::new(Vec::new()));
    let service = FakeRegion {
        state: receiver,
        requests: requests.clone(),
    };
    let task = tokio::spawn(async move {
        tonic::transport::Server::builder()
            .add_service(StargateControlPlaneServer::new(service))
            .serve_with_incoming(TcpListenerStream::new(listener))
            .await
            .unwrap();
    });
    RunningRegion {
        url: format!("http://{addr}"),
        state,
        requests,
        task,
    }
}

fn region_b(ids: &[&str]) -> WatchStargatesResponse {
    WatchStargatesResponse {
        stargates: ids
            .iter()
            .map(|id| StargateInfo {
                stargate_id: (*id).to_owned(),
                advertise_addr: format!("{id}.region-b.example:50071"),
                region: "region-b".to_owned(),
                sni_name: format!("{id}.region-b.example"),
                ingress_address: "quic.region-b.example:50072".to_owned(),
                state: StargateReplicaState::Ready as i32,
                ..StargateInfo::default()
            })
            .collect(),
        version: stargate_proto::WATCH_STARGATES_VERSION,
        region: "region-b".to_owned(),
        ..WatchStargatesResponse::default()
    }
}

fn region_a_list() -> ReplicaListConfig {
    ReplicaListConfig {
        region: "region-a".to_owned(),
        sni_name: Some("sg-a.region-a.example".to_owned()),
        ingress_address: Some("quic.region-a.example:50072".to_owned()),
        peer_sni_template: None,
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

// D-DSC-06 (SRD DSC-13, SVC-04): a released client's request (version 0) gets the v1 list it
// always got: this region and the remote Watch URLs, no v2 field, no remote replica.
#[tokio::test]
async fn v1_request_gets_the_unchanged_v1_list() {
    init_crypto();
    let region = start_fake_region(RegionState::Serving(region_b(&["sg-b-0"]))).await;
    let url = region.url.clone();
    let (grpc_addr, _http_addr, runtime) = make_stargate_runtime_configured("sg-a", |config| {
        config.dns_poll_interval = Duration::from_millis(100);
        config.remote_watch_stargate_urls = vec![url.clone()];
        config
            .watch_stargates
            .remote_regions
            .insert(url, "region-b".to_owned());
        config.watch_stargates.list = region_a_list();
    });
    let handle = runtime.start().await.expect("stargate failed to start");

    // Let the follower read region b first: a v1 list must still not show it.
    let mut environment = open(grpc_addr, &v2(WatchStargatesScope::Environment), None)
        .await
        .unwrap();
    next_matching(&mut environment, "region b in the v2 list", |list| {
        entry(list, "sg-b-0").is_some()
    })
    .await;

    let mut v1 = open(grpc_addr, &WatchStargatesRequest::default(), None)
        .await
        .unwrap();
    let list = next(&mut v1).await;
    assert_eq!(ids(&list), ["sg-a"]);
    assert_eq!(list.version, 0);
    assert!(list.region.is_empty() && list.remote_sources.is_empty());
    assert_eq!(list.watch_stargate_urls, [region.url.as_str()]);
    let me = &list.stargates[0];
    assert_eq!(me.advertise_addr, grpc_addr.to_string());
    assert!(me.region.is_empty() && me.sni_name.is_empty() && me.ingress_address.is_empty());
    assert_eq!(me.state(), StargateReplicaState::Unspecified);

    drop(v1);
    drop(environment);
    shutdown([handle]).await;
}

// D-DSC-01 (SRD DSC-01, DSC-03, DSC-08): the v2 environment list has this replica with its
// v2 fields and the other region's replicas as that region reported them. The replica reads
// the other region with version 2, scope REGION and its own token.
#[tokio::test]
async fn v2_environment_list_has_the_new_fields_and_other_regions() {
    init_crypto();
    let region = start_fake_region(RegionState::Serving(region_b(&["sg-b-0", "sg-b-1"]))).await;
    let url = region.url.clone();
    let (grpc_addr, _http_addr, runtime) = make_stargate_runtime_configured("sg-a", |config| {
        config.dns_poll_interval = Duration::from_millis(100);
        config.remote_watch_stargate_urls = vec![url.clone()];
        config
            .watch_stargates
            .remote_regions
            .insert(url, "region-b".to_owned());
        config.watch_stargates.list = region_a_list();
        config.watch_stargates.client_token = Some(stargate_auth::AuthTokenProvider::Static(
            "sg-a-token".to_owned(),
        ));
    });
    let handle = runtime.start().await.expect("stargate failed to start");

    let mut stream = open(grpc_addr, &v2(WatchStargatesScope::Environment), None)
        .await
        .unwrap();
    let list = next(&mut stream).await;
    assert!(
        entry(&list, "sg-b-1").is_some(),
        "the first environment list already has the other region"
    );
    assert_eq!(list.version, 2);
    assert_eq!(list.region, "region-a");
    assert_eq!(ids(&list), ["region-a/sg-a", "sg-b-0", "sg-b-1"]);
    assert!(list.watch_stargate_urls.is_empty(), "a v2 list is complete");
    let me = entry(&list, "region-a/sg-a").unwrap();
    assert_eq!(me.region, "region-a");
    assert_eq!(me.sni_name, "sg-a.region-a.example");
    assert_eq!(me.ingress_address, "quic.region-a.example:50072");
    assert_eq!(me.state(), StargateReplicaState::Warming);
    let remote = entry(&list, "sg-b-0").unwrap();
    assert_eq!(remote.region, "region-b");
    assert_eq!(remote.sni_name, "sg-b-0.region-b.example");
    assert_eq!(remote.state(), StargateReplicaState::Ready);
    assert_eq!(list.remote_sources.len(), 1);
    assert_eq!(list.remote_sources[0].region, "region-b");
    assert_eq!(
        list.remote_sources[0].state(),
        WatchStargatesSourceState::Live
    );
    assert!(list.remote_sources[0].since_unix_ms > 0);
    assert_eq!(
        list.local_source.as_ref().map(|local| local.state()),
        Some(WatchStargatesSourceState::Live)
    );

    let (request, authorization) = region.requests.lock().unwrap()[0].clone();
    assert_eq!(request, v2(WatchStargatesScope::Region));
    assert_eq!(authorization.as_deref(), Some("Bearer sg-a-token"));

    // The region view leaves the other region out.
    let mut region_view = open(grpc_addr, &v2(WatchStargatesScope::Region), None)
        .await
        .unwrap();
    assert_eq!(ids(&next(&mut region_view).await), ["region-a/sg-a"]);

    // D-DSC-01, D-DSC-05 (SRD OBS-11): the operator view shows the list and its sources.
    let debug_addr = handle.debug_addr().expect("operator listener");
    let debug: serde_json::Value = reqwest::get(format!("http://{debug_addr}/debug/state"))
        .await
        .expect("debug state")
        .json()
        .await
        .expect("debug state JSON");
    let discovery = &debug["replica_discovery"];
    assert_eq!(discovery["list"]["region"], "region-a");
    assert_eq!(
        discovery["list"]["replicas"][0]["stargate_id"],
        "region-a/sg-a"
    );
    assert_eq!(discovery["list"]["replicas"][0]["state"], "warming");
    assert_eq!(
        discovery["list"]["replicas"][1]["source"],
        region.url.as_str()
    );
    assert_eq!(discovery["list"]["remote_sources"][0]["region"], "region-b");
    assert_eq!(discovery["coverage"]["grace_ms"], 30_000);
    assert!(
        discovery["coverage"]["pools"]
            .as_array()
            .unwrap()
            .is_empty()
    );

    drop(stream);
    drop(region_view);
    shutdown([handle]).await;
}

// D-DSC-04 on the server side (SRD DSC-09, RES-03): while the other region cannot be read, its
// replicas stay listed as last returned and its source is marked stale; a replica leaves only
// when the region, readable again, stops returning it.
#[tokio::test]
async fn remote_outage_keeps_the_last_set() {
    init_crypto();
    let region = start_fake_region(RegionState::Serving(region_b(&["sg-b-0", "sg-b-1"]))).await;
    let url = region.url.clone();
    let (grpc_addr, _http_addr, runtime) = make_stargate_runtime_configured("sg-a", |config| {
        config.dns_poll_interval = Duration::from_millis(100);
        config.remote_watch_stargate_urls = vec![url.clone()];
        config
            .watch_stargates
            .remote_regions
            .insert(url, "region-b".to_owned());
        config.watch_stargates.list = region_a_list();
    });
    let handle = runtime.start().await.expect("stargate failed to start");
    let mut stream = open(grpc_addr, &v2(WatchStargatesScope::Environment), None)
        .await
        .unwrap();
    next_matching(&mut stream, "region b", |list| {
        entry(list, "sg-b-1").is_some()
    })
    .await;

    region.state.send(RegionState::Down).unwrap();
    let list = next_matching(&mut stream, "region b stale", |list| {
        list.remote_sources
            .first()
            .is_some_and(|source| source.state() == WatchStargatesSourceState::Stale)
    })
    .await;
    assert_eq!(
        ids(&list),
        ["region-a/sg-a", "sg-b-0", "sg-b-1"],
        "the last set stays"
    );
    assert_eq!(
        metric(
            &handle,
            "stargate_watch_stargates_stale_remote_sources",
            &[]
        ),
        1.0
    );

    region
        .state
        .send(RegionState::Serving(region_b(&["sg-b-0"])))
        .unwrap();
    let list = next_matching(&mut stream, "region b readable again", |list| {
        list.remote_sources
            .first()
            .is_some_and(|source| source.state() == WatchStargatesSourceState::Live)
    })
    .await;
    assert_eq!(
        ids(&list),
        ["region-a/sg-a", "sg-b-0"],
        "removed only by a readable list"
    );
    assert_eq!(
        metric(
            &handle,
            "stargate_watch_stargates_stale_remote_sources",
            &[]
        ),
        0.0
    );

    drop(stream);
    shutdown([handle]).await;
}

// D-DSC-01 (SRD DSC-10): with the issuer registry, a missing or invalid token is refused and a
// valid pool token with any right is accepted; an identity with no right is refused.
#[tokio::test]
async fn pool_token_is_required_with_the_issuer_registry() {
    init_crypto();
    let tokens = WatchTokens::new();
    let authenticator: Arc<dyn WorkerAuthenticator> = tokens.clone();
    let (grpc_addr, _http_addr, runtime) = make_stargate_runtime_configured("sg-a", |config| {
        config.dns_poll_interval = Duration::from_millis(100);
        config.authenticator = authenticator;
        config.watch_stargates.auth = WatchStargatesAuth::PoolToken {
            allow_unauthenticated_v1: false,
        };
    });
    let handle = runtime.start().await.expect("stargate failed to start");

    let environment = v2(WatchStargatesScope::Environment);
    let code = |result: Result<_, Status>| result.err().map(|status| status.code());
    assert_eq!(
        code(open(grpc_addr, &environment, None).await),
        Some(Code::Unauthenticated)
    );
    assert_eq!(
        code(open(grpc_addr, &environment, Some("garbage")).await),
        Some(Code::Unauthenticated)
    );
    assert_eq!(
        code(open(grpc_addr, &environment, Some("noright:c/ns/sa")).await),
        Some(Code::PermissionDenied)
    );
    assert_eq!(
        code(open(grpc_addr, &WatchStargatesRequest::default(), None).await),
        Some(Code::Unauthenticated),
        "a v1 request needs a token too unless the migration flag is set"
    );
    let mut pool = open(grpc_addr, &environment, Some("pool:c/ns/pool"))
        .await
        .expect("a pool token is accepted");
    assert_eq!(ids(&next(&mut pool).await), ["sg-a"]);
    let mut legacy = open(
        grpc_addr,
        &WatchStargatesRequest::default(),
        Some("legacy:rk"),
    )
    .await
    .expect("a legacy worker token is accepted");
    assert_eq!(next(&mut legacy).await.version, 0);
    assert_eq!(
        code(
            open(
                grpc_addr,
                &WatchStargatesRequest {
                    version: 2,
                    scope: 42
                },
                Some("pool:c/ns/pool")
            )
            .await
        ),
        Some(Code::InvalidArgument)
    );

    assert_eq!(
        metric(
            &handle,
            "stargate_watch_stargates_refusals_total",
            &[("reason", "unauthenticated")]
        ),
        3.0
    );
    assert_eq!(
        metric(
            &handle,
            "stargate_watch_stargates_streams_total",
            &[("view", "environment"), ("auth", "pool")]
        ),
        1.0
    );

    drop(pool);
    drop(legacy);
    shutdown([handle]).await;
}

// D-DSC-01 (SRD DSC-10): the migration flag lets a released Pylon (no token) read the v1 list
// only, the PSA-13 exception; a v2 list still needs a pool token.
#[tokio::test]
async fn unauthenticated_v1_watch_is_an_explicit_migration_mode() {
    init_crypto();
    let authenticator: Arc<dyn WorkerAuthenticator> = WatchTokens::new();
    let (grpc_addr, _http_addr, runtime) = make_stargate_runtime_configured("sg-a", |config| {
        config.dns_poll_interval = Duration::from_millis(100);
        config.authenticator = authenticator;
        config.watch_stargates.auth = WatchStargatesAuth::PoolToken {
            allow_unauthenticated_v1: true,
        };
    });
    let handle = runtime.start().await.expect("stargate failed to start");
    let mut v1 = open(grpc_addr, &WatchStargatesRequest::default(), None)
        .await
        .expect("v1 without a token in migration mode");
    let list = next(&mut v1).await;
    assert_eq!(list.version, 0);
    assert_eq!(ids(&list), ["sg-a"]);
    assert_eq!(
        open(grpc_addr, &v2(WatchStargatesScope::Environment), None)
            .await
            .err()
            .map(|status| status.code()),
        Some(Code::Unauthenticated)
    );
    drop(v1);
    shutdown([handle]).await;
}

// D-SG-17 (SRD OVL-06): at most `max_watches_per_principal` concurrent streams per principal;
// another principal is unaffected and a closed stream frees its slot.
#[tokio::test]
async fn concurrent_watches_are_capped_per_principal() {
    init_crypto();
    let authenticator: Arc<dyn WorkerAuthenticator> = WatchTokens::new();
    let (grpc_addr, _http_addr, runtime) = make_stargate_runtime_configured("sg-a", |config| {
        config.dns_poll_interval = Duration::from_millis(100);
        config.authenticator = authenticator;
        config.watch_stargates.auth = WatchStargatesAuth::PoolToken {
            allow_unauthenticated_v1: false,
        };
        config.watch_stargates.max_watches_per_principal = 2;
    });
    let handle = runtime.start().await.expect("stargate failed to start");
    let request = v2(WatchStargatesScope::Environment);
    let mut first = open(grpc_addr, &request, Some("pool:c/ns/a"))
        .await
        .unwrap();
    next(&mut first).await;
    let mut second = open(grpc_addr, &request, Some("pool:c/ns/a"))
        .await
        .unwrap();
    next(&mut second).await;
    assert_eq!(
        open(grpc_addr, &request, Some("pool:c/ns/a"))
            .await
            .err()
            .map(|status| status.code()),
        Some(Code::ResourceExhausted)
    );
    let mut other = open(grpc_addr, &request, Some("pool:c/ns/b"))
        .await
        .expect("another principal has its own cap");
    next(&mut other).await;
    assert_eq!(
        metric(
            &handle,
            "stargate_watch_stargates_refusals_total",
            &[("reason", "principal_limit")]
        ),
        1.0
    );

    drop(first);
    let mut third = wait_until(
        "a closed stream frees its slot",
        TEST_TIMEOUT,
        Duration::from_millis(50),
        || async {
            open(grpc_addr, &request, Some("pool:c/ns/a"))
                .await
                .map_err(|status| status.code())
        },
    )
    .await;
    next(&mut third).await;

    drop(second);
    drop(third);
    drop(other);
    shutdown([handle]).await;
}

// D-SEC-03 (SRD PSA-06) on WatchStargates: a projected-token stream ends with
// UNAUTHENTICATED once its credential no longer revalidates.
#[tokio::test]
async fn revoked_credential_ends_the_stream() {
    init_crypto();
    let tokens = WatchTokens::new();
    let authenticator: Arc<dyn WorkerAuthenticator> = tokens.clone();
    let (grpc_addr, _http_addr, runtime) = make_stargate_runtime_configured("sg-a", |config| {
        config.dns_poll_interval = Duration::from_millis(100);
        config.authenticator = authenticator;
        config.watch_stargates.auth = WatchStargatesAuth::PoolToken {
            allow_unauthenticated_v1: false,
        };
    });
    let handle = runtime.start().await.expect("stargate failed to start");
    let mut stream = open(
        grpc_addr,
        &v2(WatchStargatesScope::Environment),
        Some("pool:c/ns/a"),
    )
    .await
    .unwrap();
    next(&mut stream).await;
    tokens.revoke();
    let error = tokio::time::timeout(TEST_TIMEOUT, stream.message())
        .await
        .expect("the stream ends")
        .expect_err("with an error");
    assert_eq!(error.code(), Code::Unauthenticated);
    shutdown([handle]).await;
}

// D-SG-20 (SRD RES-06): a replica is listed as warming until a pool connected and sent fresh
// state, then as ready.
#[tokio::test]
async fn replica_is_ready_once_a_pool_sent_state() {
    init_crypto();
    let (grpc_addr, _http_addr, runtime) = make_stargate_runtime_configured("sg-a", |config| {
        config.dns_poll_interval = Duration::from_millis(100);
    });
    let handle = runtime.start().await.expect("stargate failed to start");
    let mut stream = open(grpc_addr, &v2(WatchStargatesScope::Replica), None)
        .await
        .unwrap();
    let first = next(&mut stream).await;
    assert_eq!(first.stargates[0].state(), StargateReplicaState::Warming);

    let mut backend =
        start_and_register_backend(&[format!("http://{grpc_addr}")], "pylon-1", "m", false).await;
    let list = next_matching(&mut stream, "ready", |list| {
        list.stargates[0].state() == StargateReplicaState::Ready
    })
    .await;
    assert_eq!(ids(&list), ["sg-a"]);

    backend.stop();
    drop(stream);
    shutdown([handle]).await;
}

// D-SG-21 (SRD RES-08, DSC-03): on graceful shutdown the replica first marks itself draining
// in WatchStargates; its watchers get that list before their streams end.
#[tokio::test]
async fn shutdown_marks_the_replica_draining() {
    init_crypto();
    let (grpc_addr, _http_addr, runtime) = make_stargate_runtime_configured("sg-a", |config| {
        config.dns_poll_interval = Duration::from_millis(100);
    });
    let handle = runtime.start().await.expect("stargate failed to start");
    let mut stream = open(grpc_addr, &v2(WatchStargatesScope::Environment), None)
        .await
        .unwrap();
    assert_eq!(
        next(&mut stream).await.stargates[0].state(),
        StargateReplicaState::Warming
    );
    let mut v1 = open(grpc_addr, &WatchStargatesRequest::default(), None)
        .await
        .unwrap();
    let v1_first = next(&mut v1).await;

    handle.begin_shutdown();
    let list = next(&mut stream).await;
    assert_eq!(list.stargates[0].state(), StargateReplicaState::Draining);
    // A v1 stream has no state to show: it sends nothing new and ends with the server.
    match tokio::time::timeout(TEST_TIMEOUT, v1.message()).await {
        Ok(Ok(Some(list))) => assert_eq!(list, v1_first, "only a heartbeat of the same list"),
        Ok(Ok(None) | Err(_)) => {}
        Err(_) => panic!("the v1 stream neither ended nor sent"),
    }
    handle.wait_for_shutdown(TEST_TIMEOUT).await;
}

// D-SG-20, D-SG-21 (SRD RES-06, RES-08) through peer following (D-DSC-01): a replica lists a
// local peer with the state the peer reports about itself, so a peer's shutdown reaches the
// lists of the region's other replicas.
#[tokio::test]
async fn a_peers_own_state_reaches_the_region() {
    init_crypto();
    let peers = Arc::new(Mutex::new(Vec::new()));
    let (grpc_a, _http_a, runtime_a) =
        make_stargate_runtime_with_shared_discovery_configured("sg-a", peers.clone(), |config| {
            config.watch_stargates.list.region = "region-a".to_owned();
        });
    let (_grpc_b, _http_b, runtime_b) =
        make_stargate_runtime_with_shared_discovery_configured("sg-b", peers, |config| {
            config.watch_stargates.list = ReplicaListConfig {
                region: "region-a".to_owned(),
                sni_name: Some("sg-b.own.example".to_owned()),
                ..ReplicaListConfig::default()
            };
        });
    let handle_a = runtime_a.start().await.expect("stargate a failed to start");
    let handle_b = runtime_b.start().await.expect("stargate b failed to start");

    let mut stream = open(grpc_a, &v2(WatchStargatesScope::Region), None)
        .await
        .unwrap();
    let list = next_matching(&mut stream, "b's own report", |list| {
        entry(list, "region-a/sg-b").is_some_and(|b| b.state() == StargateReplicaState::Warming)
    })
    .await;
    assert_eq!(
        entry(&list, "region-a/sg-b").unwrap().sni_name,
        "sg-b.own.example",
        "the peer's own fields"
    );

    handle_b.begin_shutdown();
    next_matching(&mut stream, "b draining", |list| {
        entry(list, "region-a/sg-b").is_some_and(|b| b.state() == StargateReplicaState::Draining)
    })
    .await;
    handle_b.wait_for_shutdown(TEST_TIMEOUT).await;

    drop(stream);
    shutdown([handle_a]).await;
}

// D-DSC-04 on the server side (SRD DSC-09, RES-03): a DNS lookup error never shrinks the
// list. The local peers stay listed (the source is marked stale), their followers keep
// running, so a peer's later shutdown still reaches the list, and a successful lookup
// applies again.
#[tokio::test]
async fn a_dns_error_keeps_the_region_and_its_followers() {
    init_crypto();
    let peers = Arc::new(Mutex::new(Vec::new()));
    let fail = Arc::new(AtomicBool::new(false));
    let region = |config: &mut stargate::runtime::StargateRuntimeConfig| {
        config.watch_stargates.list.region = "region-a".to_owned();
    };
    let (grpc_a, _http_a, runtime_a) = make_stargate_runtime_with_flaky_shared_discovery(
        "sg-a",
        peers.clone(),
        fail.clone(),
        region,
    );
    let (_grpc_b, _http_b, runtime_b) = make_stargate_runtime_with_flaky_shared_discovery(
        "sg-b",
        peers.clone(),
        Arc::new(AtomicBool::new(false)),
        region,
    );
    let handle_a = runtime_a.start().await.expect("stargate a failed to start");
    let handle_b = runtime_b.start().await.expect("stargate b failed to start");
    let mut stream = open(grpc_a, &v2(WatchStargatesScope::Region), None)
        .await
        .unwrap();
    next_matching(&mut stream, "b's own report", |list| {
        entry(list, "region-a/sg-b").is_some_and(|b| b.state() == StargateReplicaState::Warming)
    })
    .await;

    fail.store(true, Ordering::SeqCst);
    let list = next_matching(&mut stream, "the local source stale", |list| {
        list.local_source
            .as_ref()
            .is_some_and(|local| local.state() == WatchStargatesSourceState::Stale)
    })
    .await;
    assert_eq!(
        ids(&list),
        ["region-a/sg-a", "region-a/sg-b"],
        "a lookup error never shrinks the list"
    );

    handle_b.begin_shutdown();
    let list = next_matching(&mut stream, "b draining while DNS fails", |list| {
        entry(list, "region-a/sg-b").is_some_and(|b| b.state() == StargateReplicaState::Draining)
    })
    .await;
    assert_eq!(
        list.local_source.as_ref().unwrap().state(),
        WatchStargatesSourceState::Stale,
        "the follower kept running through the DNS error"
    );
    handle_b.wait_for_shutdown(TEST_TIMEOUT).await;

    peers
        .lock()
        .unwrap()
        .retain(|info| info.stargate_id != "sg-b");
    fail.store(false, Ordering::SeqCst);
    let list = next_matching(&mut stream, "a successful lookup", |list| {
        list.local_source
            .as_ref()
            .is_some_and(|local| local.state() == WatchStargatesSourceState::Live)
    })
    .await;
    assert_eq!(
        ids(&list),
        ["region-a/sg-a"],
        "an answer removes the departed peer"
    );

    drop(stream);
    shutdown([handle_a]).await;
}

/// Applies lists as `docs/replica-discovery.md` tells a reader to: for each region with a
/// live source, the listed entries replace the region's; every other region keeps its
/// previous entries, with the listed ones added.
#[derive(Default)]
struct ReferenceReader {
    entries: BTreeMap<(String, String), StargateInfo>,
}

impl ReferenceReader {
    fn apply(&mut self, list: &WatchStargatesResponse) {
        let mut live = BTreeSet::new();
        for source in list.local_source.iter().chain(&list.remote_sources) {
            if source.state() == WatchStargatesSourceState::Live {
                live.insert(source.region.clone());
            }
        }
        self.entries.retain(|(region, _), _| !live.contains(region));
        for info in &list.stargates {
            self.entries.insert(
                (info.region.clone(), info.stargate_id.clone()),
                info.clone(),
            );
        }
    }

    fn has(&self, region: &str, id: &str) -> bool {
        self.entries
            .contains_key(&(region.to_owned(), id.to_owned()))
    }
}

fn configured_region_a(
    url: &str,
) -> impl FnOnce(&mut stargate::runtime::StargateRuntimeConfig) + use<> {
    let url = url.to_owned();
    move |config| {
        config.dns_poll_interval = Duration::from_millis(100);
        config.remote_watch_stargate_urls = vec![url.clone()];
        config
            .watch_stargates
            .remote_regions
            .insert(url, "region-b".to_owned());
        config.watch_stargates.remote_startup_wait = Duration::from_millis(800);
        config.watch_stargates.list.region = "region-a".to_owned();
    }
}

// D-DSC-04 on the server side (SRD DSC-09): a fresh replica sends no environment list until
// every other region was read once, or the startup bound passed; then an unread region is
// listed as pending, with its configured region and no entry.
#[tokio::test]
async fn a_fresh_replica_waits_for_the_other_regions() {
    init_crypto();
    let region = start_fake_region(RegionState::Down).await;
    let (grpc_addr, _http_addr, runtime) =
        make_stargate_runtime_configured("sg-a", configured_region_a(&region.url));
    let started = tokio::time::Instant::now();
    let handle = runtime.start().await.expect("stargate failed to start");
    let mut stream = open(grpc_addr, &v2(WatchStargatesScope::Environment), None)
        .await
        .unwrap();
    let list = next(&mut stream).await;
    assert!(
        started.elapsed() >= Duration::from_millis(700),
        "held until the startup bound: {:?}",
        started.elapsed()
    );
    assert_eq!(ids(&list), ["region-a/sg-a"]);
    assert_eq!(list.remote_sources.len(), 1);
    assert_eq!(
        list.remote_sources[0].region, "region-b",
        "configured region"
    );
    assert_eq!(
        list.remote_sources[0].state(),
        WatchStargatesSourceState::Pending
    );

    region
        .state
        .send(RegionState::Serving(region_b(&["region-b/sg-0"])))
        .unwrap();
    let list = next_matching(&mut stream, "region b read", |list| {
        entry(list, "region-b/sg-0").is_some()
    })
    .await;
    assert_eq!(
        list.remote_sources[0].state(),
        WatchStargatesSourceState::Live
    );

    // A readable region at startup: the first environment list already has it.
    let (grpc_2, _http_2, runtime_2) =
        make_stargate_runtime_configured("sg-a2", configured_region_a(&region.url));
    let handle_2 = runtime_2.start().await.expect("stargate 2 failed to start");
    let mut stream_2 = open(grpc_2, &v2(WatchStargatesScope::Environment), None)
        .await
        .unwrap();
    let first = next(&mut stream_2).await;
    assert!(entry(&first, "region-b/sg-0").is_some());

    drop(stream);
    drop(stream_2);
    shutdown([handle, handle_2]).await;
}

// D-DSC-01, D-DSC-04 (SRD DSC-08, DSC-09): a rolling restart of the replica a v2 reader
// watches never makes another region's replicas disappear from the reader's view, even
// when the restarted replica cannot read that region yet.
#[tokio::test]
async fn a_rolling_restart_never_drops_another_region() {
    init_crypto();
    let region = start_fake_region(RegionState::Serving(region_b(&[
        "region-b/sg-0",
        "region-b/sg-1",
    ])))
    .await;
    // A legacy seed without a configured region: handed to v1 readers, never followed.
    let legacy = start_fake_region(RegionState::Serving(WatchStargatesResponse {
        stargates: vec![StargateInfo {
            stargate_id: "legacy-0".to_owned(),
            advertise_addr: "legacy-0.example:50071".to_owned(),
            ..StargateInfo::default()
        }],
        ..WatchStargatesResponse::default()
    }))
    .await;
    let with_legacy = |url: &str| {
        let configure = configured_region_a(url);
        let legacy_url = legacy.url.clone();
        move |config: &mut stargate::runtime::StargateRuntimeConfig| {
            configure(config);
            config.remote_watch_stargate_urls.push(legacy_url);
        }
    };
    let mut reader = ReferenceReader::default();
    let check = |reader: &ReferenceReader| {
        assert!(
            reader.has("region-b", "region-b/sg-0") && reader.has("region-b", "region-b/sg-1"),
            "region b disappeared: {:?}",
            reader.entries.keys().collect::<Vec<_>>()
        );
    };

    let (grpc_1, _http_1, runtime_1) =
        make_stargate_runtime_configured("sg-a-0", with_legacy(&region.url));
    let handle_1 = runtime_1.start().await.expect("replica 1 failed to start");
    let mut stream = open(grpc_1, &v2(WatchStargatesScope::Environment), None)
        .await
        .unwrap();
    reader.apply(&next(&mut stream).await);
    check(&reader);

    // The replica restarts while region b is unreachable from it.
    region.state.send(RegionState::Down).unwrap();
    handle_1.begin_shutdown();
    while let Ok(Ok(Some(list))) = tokio::time::timeout(TEST_TIMEOUT, stream.message()).await {
        reader.apply(&list);
        check(&reader);
    }
    handle_1.wait_for_shutdown(TEST_TIMEOUT).await;

    let (grpc_2, _http_2, runtime_2) =
        make_stargate_runtime_configured("sg-a-0", with_legacy(&region.url));
    let handle_2 = runtime_2.start().await.expect("replica 2 failed to start");
    let mut stream = open(grpc_2, &v2(WatchStargatesScope::Environment), None)
        .await
        .unwrap();
    let list = next(&mut stream).await;
    assert_eq!(
        list.remote_sources[0].state(),
        WatchStargatesSourceState::Pending
    );
    reader.apply(&list);
    check(&reader);

    region
        .state
        .send(RegionState::Serving(region_b(&[
            "region-b/sg-0",
            "region-b/sg-1",
        ])))
        .unwrap();
    let list = next_matching(&mut stream, "region b read again", |list| {
        list.remote_sources
            .first()
            .is_some_and(|source| source.state() == WatchStargatesSourceState::Live)
    })
    .await;
    reader.apply(&list);
    check(&reader);
    assert_eq!(
        list.remote_sources.len(),
        1,
        "only the regioned seed is followed"
    );
    assert!(
        !reader
            .entries
            .keys()
            .any(|(_, id)| id.as_str() == "legacy-0"),
        "the legacy seed is never followed"
    );
    assert!(legacy.requests.lock().unwrap().is_empty());
    let mut v1 = open(grpc_2, &WatchStargatesRequest::default(), None)
        .await
        .unwrap();
    assert!(
        next(&mut v1)
            .await
            .watch_stargate_urls
            .contains(&legacy.url),
        "the legacy seed is handed to v1 readers"
    );

    drop(v1);
    drop(stream);
    shutdown([handle_2]).await;
}

// D-DSC-01 (SRD DSC-01), D-DSC-04 (SRD DSC-09): following other regions without this
// replica's region is refused at startup; a legacy remote URL without a region is not.
#[tokio::test]
async fn following_other_regions_without_a_region_is_refused() {
    init_crypto();
    let (_grpc, _http, runtime) = make_stargate_runtime_configured("sg-a", |config| {
        config
            .watch_stargates
            .remote_regions
            .insert("http://127.0.0.1:9".to_owned(), "region-b".to_owned());
    });
    let error = runtime
        .start()
        .await
        .err()
        .expect("startup is refused without --region");
    assert!(
        format!("{error:#}").contains("requires this replica's --region"),
        "{error:#}"
    );

    let (_grpc, _http, runtime) = make_stargate_runtime_configured("sg-a", |config| {
        config.remote_watch_stargate_urls = vec!["http://127.0.0.1:9".to_owned()];
    });
    let handle = runtime
        .start()
        .await
        .expect("a v1-only remote URL needs no region");
    shutdown([handle]).await;
}

// D-SG-17 (SRD OVL-06): open mode is uncapped by default (the released behaviour); a cap an
// operator sets applies to all unauthenticated streams together.
#[tokio::test]
async fn a_configured_unauthenticated_cap_applies_in_open_mode() {
    init_crypto();
    let (grpc_addr, _http_addr, runtime) = make_stargate_runtime_configured("sg-a", |config| {
        config.dns_poll_interval = Duration::from_millis(100);
        config.watch_stargates.max_unauthenticated_watches = Some(2);
    });
    let handle = runtime.start().await.expect("stargate failed to start");
    let mut first = open(grpc_addr, &WatchStargatesRequest::default(), None)
        .await
        .unwrap();
    next(&mut first).await;
    let mut second = open(grpc_addr, &v2(WatchStargatesScope::Environment), None)
        .await
        .unwrap();
    next(&mut second).await;
    assert_eq!(
        open(grpc_addr, &WatchStargatesRequest::default(), None)
            .await
            .err()
            .map(|status| status.code()),
        Some(Code::ResourceExhausted)
    );
    assert_eq!(
        metric(
            &handle,
            "stargate_watch_stargates_refusals_total",
            &[("reason", "unauthenticated_limit")]
        ),
        1.0
    );
    drop(first);
    drop(second);
    shutdown([handle]).await;
}
