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

//! The Pylon relay end to end over real QUIC (SDD 3.6, D-PRL-09, D-PRL-01, D-PRL-02, D-PRL-03;
//! SDD 3.5, D-PXY-15, D-PXY-06; SDD 5, D-DEP-12; SDD 3.3, D-SG-07).
//!
//! An in-process Stargate replica (`common/stargate.rs`) accepts the relay's tunnel and answers
//! its control stream. The relay is the crate's assembly (`run::start`) with its real engine
//! checks (`engine::EngineChecks`) against an in-process engine, and pool-link's in-memory roster.
//! The tests check what the relay binary adds: the declaration's lifecycle (announce, withdraw on
//! deletion, rejoin on a higher generation, undeclared start), readiness, the engine checks'
//! readiness and how it ages out, the metrics and the HTTP port, and the feed round trip from a
//! real Pylon pool path (`pylon_lib::l2`, its feed port with pool-link's static token validator
//! in place of the TokenReview API) into the relay's `poolState`.
//!
//! ```text
//! cargo test -p pylon-relay --test relay
//! ```

#[allow(dead_code)]
#[path = "common/stargate.rs"]
mod stargate;

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use axum::Router;
use axum::body::Body;
use axum::http::{Request, StatusCode};
use axum::routing::get;
use dynamo_pool_link::auth::TokenProvider;
use dynamo_pool_link::client::TlsTrust;
use dynamo_pool_link::feed::{
    FeedClientConfig, FeedServerConfig, FeedServerTls, ProxyEndpoint, ServiceAccountName,
    StaticTokenValidator,
};
use dynamo_pool_link::relay::{InMemoryRoster, WithdrawalCause};
use dynamo_pool_link::state::ModelStatus;
use dynamo_pool_link::wire::control::{ControlFrame, PoolState};
use k8s_openapi::api::core::v1::ObjectReference;
use k8s_openapi::api::discovery::v1::{Endpoint, EndpointConditions, EndpointSlice};
use k8s_openapi::apimachinery::pkg::apis::meta::v1::ObjectMeta;
use pylon_lib::l2::{
    PYLON_BACKEND_KIND, PoolDeclaration, PoolFeed, PoolProxyConfig, PoolProxyHandle,
    StargateReplicas, start_pool_proxy,
};
use pylon_lib::{PylonRuntimeState, StartupReadiness, TunnelForwardingConfig};
use pylon_relay::config::StargateTarget;
use pylon_relay::engine::{
    DEFAULT_HEALTH_PATHS, DEFAULT_MODELS_PATH, EngineCheckConfig, EngineChecks,
};
use pylon_relay::http::{HttpState, router};
use pylon_relay::metrics::RelayMetrics;
use pylon_relay::roster::roster_from_slices;
use pylon_relay::run::{RelayHandle, RelayStartOptions, is_ready, start};
use stargate::{ControlPeer, TestStargate, WAIT, within};
use stargate_proto::pb::InferenceServerStatus;
use tokio::sync::watch;
use tokio_util::sync::CancellationToken;
use tower::ServiceExt as _;

const RELAY_ID: &str = "relay-pod-uid-1";
const GENERATION: u64 = 1_796_083_200_000;
const PYLON_ID: &str = "pylon-pod-uid-1";
const FEED_SERVER_NAME: &str = "pylon-pool-a.team-a.svc";
const FEED_TOKEN: &str = "relay-feed-token";
/// Pylon's tunnel incarnation, which its feed must report too (Stargate's join key).
const PYLON_INCARNATION: u64 = 1_796_083_200_000_123;

fn write_declaration(path: &Path, models: &[&str], generation: u64) {
    let models: Vec<_> = models
        .iter()
        .map(|name| serde_json::json!({ "name": name }))
        .collect();
    std::fs::write(
        path,
        serde_json::json!({ "models": models, "generation": generation }).to_string(),
    )
    .unwrap();
}

/// An engine serving `models`: `/health` 200 and the OpenAI model list.
struct Engine {
    url: String,
    task: tokio::task::JoinHandle<()>,
}

impl Engine {
    async fn start(models: &[&str]) -> Self {
        let list = serde_json::json!({
            "object": "list",
            "data": models.iter().map(|id| serde_json::json!({"id": id, "object": "model"})).collect::<Vec<_>>(),
        })
        .to_string();
        let router = Router::new()
            .route("/health", get(|| async { "ok" }))
            .route(DEFAULT_MODELS_PATH, get(move || async move { list }));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let task = tokio::spawn(async move {
            axum::serve(listener, router).await.unwrap();
        });
        Self { url, task }
    }

    /// The engine goes away: nothing answers at its address any more.
    async fn stop(self) {
        self.task.abort();
        let _ = self.task.await;
    }
}

fn engine_config(url: &str) -> EngineCheckConfig {
    EngineCheckConfig {
        base_url: url.to_owned(),
        health_paths: DEFAULT_HEALTH_PATHS
            .iter()
            .map(|path| (*path).to_owned())
            .collect(),
        models_path: DEFAULT_MODELS_PATH.to_owned(),
        interval: Duration::from_millis(100),
        timeout: Duration::from_millis(500),
    }
}

fn feed_config(trust: TlsTrust) -> FeedClientConfig {
    let insecure = matches!(trust, TlsTrust::InsecureSkipVerify);
    let mut config = FeedClientConfig::new(
        RELAY_ID,
        TokenProvider::Static(FEED_TOKEN.to_owned()),
        trust,
    );
    config.allow_insecure_trust = insecure;
    config
}

/// A running relay with its engine checks.
struct Relay {
    handle: RelayHandle,
    engine: Arc<EngineChecks>,
    declared: watch::Receiver<Vec<String>>,
}

/// Starts the relay against `stargate` with `declaration`, the engine at `engine` and `roster`.
fn relay(
    stargate: &stargate::TestStargate,
    declaration: &Path,
    engine: &str,
    roster: Arc<InMemoryRoster>,
    feed: FeedClientConfig,
    shutdown: &CancellationToken,
) -> Relay {
    let (declared_tx, declared) = watch::channel(Vec::new());
    let checks = EngineChecks::start(engine_config(engine), declared.clone()).unwrap();
    let options = RelayStartOptions {
        declaration_poll: Duration::from_millis(50),
        withdraw_timeout: Duration::from_millis(500),
        ..RelayStartOptions::new(
            declaration.to_owned(),
            stargate.client_config(RELAY_ID),
            StargateTarget::Replica(stargate.target()),
            feed,
        )
    };
    let handle = start(
        options,
        checks.clone(),
        roster,
        declared_tx,
        shutdown.clone(),
    )
    .unwrap();
    Relay {
        handle,
        engine: checks,
        declared,
    }
}

async fn wait_until(what: &str, check: impl Fn() -> bool) {
    let waited = tokio::time::timeout(WAIT, async {
        while !check() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await;
    assert!(waited.is_ok(), "timed out waiting for {what}");
}

/// The text of `GET path` on the relay's HTTP port.
async fn get_text(state: &HttpState, path: &str) -> (StatusCode, String) {
    let response = router(state.clone())
        .oneshot(Request::get(path).body(Body::empty()).unwrap())
        .await
        .unwrap();
    let status = response.status();
    let body = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap();
    (status, String::from_utf8(body.to_vec()).unwrap())
}

fn http_state(relay: &Relay) -> HttpState {
    let registry = prometheus::Registry::new();
    let core = relay.handle.relay().clone();
    let ready = core.clone();
    RelayMetrics::new(core, relay.handle.links().clone(), move || is_ready(&ready))
        .unwrap()
        .with_engine_checks(relay.engine.stats())
        .register(&registry)
        .unwrap();
    let core = relay.handle.relay().clone();
    HttpState {
        registry,
        ready: Arc::new(move || is_ready(&core)),
    }
}

/// The pool-level status of `model` in `state`, with its time.
fn model_status(state: &PoolState, model: &str) -> Option<(Option<ModelStatus>, Option<u64>)> {
    state
        .models
        .iter()
        .find(|entry| entry.model == model)
        .map(|entry| (entry.status, entry.status_observed_at_unix_ms))
}

// D-PRL-01 (SRD PRL-01, DSC-04), D-PRL-03 (SRD PRL-03), D-PRL-09 (SRD PRL-01), D-DEP-12 (SRD
// MDL-16, OBS-11): the relay announces the declaration (openai_http), becomes ready once a
// member, publishes the engine checks' readiness (listed active, declared but not listed
// inactive), and exports its membership; D-PRL-02 (SRD PRL-02, DSC-07): a deleted declaration is
// withdrawn and the tunnel closed, a higher generation rejoins, and the relay's own shutdown
// withdraws nothing.
#[tokio::test]
async fn the_relay_announces_publishes_withdraws_and_rejoins() {
    let stargate = TestStargate::start();
    let engine = Engine::start(&["model-a"]).await;
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("pool.json");
    write_declaration(&path, &["model-a", "model-b"], GENERATION);
    let roster = Arc::new(InMemoryRoster::new());
    roster.set(Vec::new());
    let shutdown = CancellationToken::new();
    let relay = relay(
        &stargate,
        &path,
        &engine.url,
        roster,
        feed_config(TlsTrust::InsecureSkipVerify),
        &shutdown,
    );
    let http = http_state(&relay);
    assert!(!relay.handle.is_ready());
    let (status, body) = get_text(&http, "/health").await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{body}");
    assert_eq!(*relay.declared.borrow(), ["model-a", "model-b"]);

    let connection = stargate.accept().await;
    let control = ControlPeer::accept(&connection).await;
    control
        .wait_for("the hello", |control| !control.hellos().is_empty())
        .await;
    let hello = control.hellos().remove(0);
    assert_eq!(hello.replica_id, RELAY_ID);
    assert_eq!(hello.backend_kind, "openai_http");
    assert_eq!(hello.declaration_generation, Some(GENERATION));
    let names: Vec<_> = hello.models.iter().map(|m| m.name.as_str()).collect();
    assert_eq!(names, ["model-a", "model-b"]);
    wait_until("ready", || relay.handle.is_ready()).await;
    assert_eq!(get_text(&http, "/health").await.0, StatusCode::OK);
    assert_eq!(get_text(&http, "/live").await.0, StatusCode::OK);

    // D-PRL-09 (SRD PRL-01, PRL-03): a model the engine lists is active pool-wide; one it does
    // not list is absent (each Pylon's feed decides), never inactive.
    control
        .wait_for("model-a active", |control| {
            control.states().iter().any(|state| {
                matches!(
                    model_status(state, "model-a"),
                    Some((Some(ModelStatus::Active), Some(_)))
                )
            })
        })
        .await;
    assert!(control.states().iter().all(|state| {
        model_status(state, "model-b")
            .is_none_or(|(status, time)| status.is_none() && time.is_none())
    }));

    // D-DEP-12 (SRD MDL-16, OBS-11): the shared relay series and the engine checks.
    let (_, metrics) = get_text(&http, "/metrics").await;
    for line in [
        "l2_relay_stargate_replicas{refusal=\"\",state=\"member\"} 1",
        "l2_relay_ready 1",
        "l2_relay_roster_known 1",
        "l2_relay_proxies{state=\"expected\"} 0",
        "l2_relay_proxies{state=\"ready\"} 0",
        "l2_relay_model_ready{model=\"model-a\"} 0",
        "l2_relay_tunnels{state=\"connected\"} 1",
        "l2_relay_withdrawn{cause=\"deleted\"} 0",
        "pylon_relay_engine_checks_total{result=\"unhealthy\"} 0",
    ] {
        assert!(
            metrics.lines().any(|candidate| candidate == line),
            "missing {line:?} in:\n{metrics}"
        );
    }
    assert!(
        metrics.lines().any(|line| line
            .starts_with("pylon_relay_engine_checks_total{result=\"serving\"}")
            && !line.ends_with(" 0")),
        "{metrics}"
    );

    // Deleted: withdrawn at the declaration's generation, the tunnel closed.
    std::fs::remove_file(&path).unwrap();
    control
        .wait_for("withdraw", |control| {
            control.frames().iter().any(|frame| {
                matches!(frame, ControlFrame::Withdraw(withdraw)
                    if withdraw.declaration_generation == Some(GENERATION))
            })
        })
        .await;
    within(connection.closed()).await;
    assert_eq!(
        relay
            .handle
            .relay()
            .withdrawal()
            .map(|withdrawal| withdrawal.cause),
        Some(WithdrawalCause::Deleted)
    );
    let (_, metrics) = get_text(&http, "/metrics").await;
    assert!(metrics.contains("l2_relay_withdrawn{cause=\"deleted\"} 1"));
    assert!(metrics.contains(&format!("l2_relay_withdrawn_generation {GENERATION}")));

    // Recreated with a higher generation: dialed again and announced.
    write_declaration(&path, &["model-a"], GENERATION + 1);
    let connection = stargate.accept().await;
    let control = ControlPeer::accept(&connection).await;
    control
        .wait_for("the new generation", |control| {
            control
                .hellos()
                .iter()
                .any(|hello| hello.declaration_generation == Some(GENERATION + 1))
        })
        .await;
    wait_until("the declared names follow", || {
        *relay.declared.borrow() == ["model-a"]
    })
    .await;

    // The relay replica's own shutdown: the stream finishes, nothing is withdrawn.
    shutdown.cancel();
    within(relay.handle.wait()).await;
    assert!(
        !control
            .frames()
            .iter()
            .any(|frame| matches!(frame, ControlFrame::Withdraw(_))),
        "a relay replica's shutdown must not withdraw the pool"
    );
    engine.stop().await;
}

// D-PRL-02 (SRD PRL-02, DSC-07), D-PRL-09 (SRD PRL-01): a declaration file missing at start
// dials nothing and leaves the relay not ready; the first valid file joins.
#[tokio::test]
async fn a_missing_declaration_dials_nothing_until_it_appears() {
    let stargate = TestStargate::start();
    let engine = Engine::start(&["model-a"]).await;
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("pool.json");
    let roster = Arc::new(InMemoryRoster::new());
    let shutdown = CancellationToken::new();
    let relay = relay(
        &stargate,
        &path,
        &engine.url,
        roster,
        feed_config(TlsTrust::InsecureSkipVerify),
        &shutdown,
    );
    let early = tokio::time::timeout(Duration::from_millis(300), stargate.endpoint.accept()).await;
    assert!(early.is_err(), "dialed without a declaration");
    assert!(!relay.handle.is_ready());
    assert_eq!(
        relay
            .handle
            .relay()
            .withdrawal()
            .map(|withdrawal| withdrawal.cause),
        Some(WithdrawalCause::Undeclared)
    );

    write_declaration(&path, &["model-a"], GENERATION);
    let connection = stargate.accept().await;
    let control = ControlPeer::accept(&connection).await;
    control
        .wait_for("the hello", |control| !control.hellos().is_empty())
        .await;
    wait_until("ready", || relay.handle.is_ready()).await;
    shutdown.cancel();
    within(relay.handle.wait()).await;
    engine.stop().await;
}

// D-PRL-09 (SRD PRL-03), D-SG-07 (SRD SEL-04): when the engine can no longer be checked, the
// relay publishes the pool-wide status absent (no time: nothing old is re-stamped, and nothing
// is inactive), while the relay stays a member (its readiness does not depend on the engine).
#[tokio::test]
async fn an_unreachable_engine_makes_the_pool_wide_status_absent() {
    let stargate = TestStargate::start();
    let engine = Engine::start(&["model-a"]).await;
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("pool.json");
    write_declaration(&path, &["model-a"], GENERATION);
    let roster = Arc::new(InMemoryRoster::new());
    roster.set(Vec::new());
    let shutdown = CancellationToken::new();
    let relay = relay(
        &stargate,
        &path,
        &engine.url,
        roster,
        feed_config(TlsTrust::InsecureSkipVerify),
        &shutdown,
    );
    let connection = stargate.accept().await;
    let control = ControlPeer::accept(&connection).await;
    let newest = |control: &ControlPeer| {
        control
            .states()
            .iter()
            .filter_map(|state| model_status(state, "model-a"))
            .filter_map(|(_, time)| time)
            .max()
    };
    control
        .wait_for("model-a active", |control| {
            control.states().iter().any(|state| {
                matches!(
                    model_status(state, "model-a"),
                    Some((Some(ModelStatus::Active), _))
                )
            })
        })
        .await;
    let first = newest(&control).unwrap();
    control
        .wait_for("a fresher status while the engine answers", |control| {
            newest(control) > Some(first)
        })
        .await;

    engine.stop().await;
    control
        .wait_for("model-a absent", |control| {
            control
                .states()
                .last()
                .and_then(|state| model_status(state, "model-a"))
                == Some((None, None))
        })
        .await;
    let last_active = newest(&control);
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert_eq!(newest(&control), last_active, "no status is re-stamped");
    assert!(
        control.states().iter().all(|state| {
            model_status(state, "model-a")
                .is_none_or(|(status, _)| status != Some(ModelStatus::Inactive))
        }),
        "never inactive pool-wide"
    );
    assert!(relay.handle.is_ready(), "the relay stays a member");
    shutdown.cancel();
    within(relay.handle.wait()).await;
}

/// A certificate for the Pylon Service's name, and the relay's trust in it.
fn feed_certificate() -> (FeedServerTls, TlsTrust) {
    let certified = rcgen::generate_simple_self_signed(vec![FEED_SERVER_NAME.to_owned()]).unwrap();
    let pem = certified.cert.pem();
    (
        FeedServerTls::from_pem(
            pem.as_bytes(),
            certified.key_pair.serialize_pem().as_bytes(),
        )
        .unwrap(),
        TlsTrust::from_pem(pem.as_bytes()).unwrap(),
    )
}

/// A real Pylon pool path ready to be read by the relay.
struct RunningPylon {
    handle: PoolProxyHandle,
    /// The relay's trust in its feed certificate.
    trust: TlsTrust,
    /// Pylon's own Stargate replica, which holds its tunnel.
    stargate: TestStargate,
    /// Pylon's tunnel, as its Stargate replica sees it.
    tunnel: quinn::Connection,
}

/// Starts a Pylon pool path (replica [`PYLON_ID`], incarnation [`PYLON_INCARNATION`]) forwarding
/// to `engine`, declared by the file at `path`, with its feed on a free port for the relay
/// account; waits until its tunnel is connected and it is ready.
async fn start_pylon(engine: &str, path: &Path) -> RunningPylon {
    let relay_account = ServiceAccountName::new("team-a", "pylon-pool-a-l2-relay");
    let (tls, trust) = feed_certificate();
    let pylon_stargate = TestStargate::start();
    let runtime_state =
        PylonRuntimeState::new(InferenceServerStatus::Active, &["model-a".to_owned()]);
    let mut pylon_client = pylon_stargate.client_config(PYLON_ID);
    pylon_client.incarnation = PYLON_INCARNATION;
    let mut pylon_config = PoolProxyConfig::new(
        pylon_client,
        engine.to_owned(),
        path.to_owned(),
        PoolDeclaration::new(PYLON_BACKEND_KIND, ["model-a"]),
        StargateReplicas::Static(vec![pylon_stargate.target()]),
        Duration::from_secs(3),
    );
    pylon_config.declaration_poll_interval = Duration::from_millis(50);
    pylon_config.feed = Some(PoolFeed {
        config: FeedServerConfig::new(
            "127.0.0.1:0".parse::<SocketAddr>().unwrap(),
            tls,
            relay_account.clone(),
            "replaced-by-the-tunnel",
            1,
        ),
        validator: Arc::new(StaticTokenValidator::new().with_token(FEED_TOKEN, relay_account)),
    });
    let pylon = start_pool_proxy(
        pylon_config,
        TunnelForwardingConfig {
            runtime_state,
            ..TunnelForwardingConfig::default()
        },
        StartupReadiness::default(),
    )
    .unwrap();
    let tunnel = pylon_stargate.accept().await;
    wait_until("Pylon ready", || pylon.is_ready()).await;
    RunningPylon {
        handle: pylon,
        trust,
        stargate: pylon_stargate,
        tunnel,
    }
}

/// Whether `state` has Pylon's entry with `model` in `status`.
fn pylon_entry(state: &PoolState, model: &str, status: ModelStatus) -> bool {
    state.proxies.iter().any(|proxy| {
        proxy.replica_id == PYLON_ID
            && proxy.models.as_ref().is_some_and(|models| {
                models
                    .iter()
                    .any(|entry| entry.model == model && entry.status == Some(status))
            })
    })
}

// D-PXY-15 (SRD PXY-07, PRL-07, PRL-10), D-PRL-04 (SRD PRL-04), D-PRL-09 (SRD PRL-07): the feed
// round trip. A real Pylon pool path (its tunnel to its own Stargate replica, its feed port)
// reports its accounting; the relay dials it from the roster with its token, and publishes
// Pylon's entry under its tunnel replica ID, a complete pool total, the engine checks'
// readiness, and Pylon's draining on its SIGTERM (D-PXY-06).
#[tokio::test]
async fn a_pylon_feed_reaches_stargate_through_the_relay() {
    let engine = Engine::start(&["model-a"]).await;
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("pool.json");
    write_declaration(&path, &["model-a"], GENERATION);

    // Pylon: the engine above, a tunnel to its own Stargate replica, the feed.
    let RunningPylon {
        handle: pylon,
        trust,
        stargate: _pylon_stargate,
        tunnel: pylon_tunnel,
    } = start_pylon(&engine.url, &path).await;

    // The relay: Pylon is its roster.
    let stargate = TestStargate::start();
    let roster = Arc::new(InMemoryRoster::new());
    roster.set(vec![ProxyEndpoint::new(
        PYLON_ID,
        pylon.feed_addr().unwrap().to_string(),
        FEED_SERVER_NAME,
    )]);
    let shutdown = CancellationToken::new();
    let relay = relay(
        &stargate,
        &path,
        &engine.url,
        roster,
        feed_config(trust),
        &shutdown,
    );
    let connection = stargate.accept().await;
    let control = ControlPeer::accept(&connection).await;

    // Pylon's entry, under its tunnel replica ID, a complete total and the engine's readiness.
    control
        .wait_for("Pylon's entry", |control| {
            control
                .states()
                .iter()
                .any(|state| pylon_entry(state, "model-a", ModelStatus::Active))
        })
        .await;
    control
        .wait_for("the complete total", |control| {
            control.states().iter().any(|state| {
                state.models.iter().any(|model| {
                    model.model == "model-a"
                        && model.status == Some(ModelStatus::Active)
                        && model.total.as_ref().is_some_and(|total| {
                            total.queue_size == Some(0) && total.num_running_queries == Some(0)
                        })
                })
            })
        })
        .await;
    assert!(
        control
            .states()
            .iter()
            .any(|state| state.roster.as_deref() == Some(&[PYLON_ID.to_owned()][..]))
    );
    let coverage = relay.handle.relay().proxy_coverage();
    assert_eq!(
        (coverage.expected, coverage.connected, coverage.fresh),
        (Some(1), 1, 1)
    );
    let view = relay.handle.relay().view();
    assert!(view.proxies[PYLON_ID].fresh);
    assert_eq!(view.proxies[PYLON_ID].incarnation, Some(PYLON_INCARNATION));
    // D-DEP-12 (SRD MDL-16, MDL-02): Pylon is connected and ready for the model.
    assert_eq!(relay.handle.relay().ready_proxies(), 1);
    assert_eq!(
        relay.handle.relay().model_readiness(),
        BTreeMap::from([("model-a".to_owned(), true)])
    );
    assert!(pylon.feed().unwrap().stats().accepted >= 1);

    // D-PXY-06 (SRD PXY-09, MDL-09): Pylon's SIGTERM reaches Stargate as draining, before its
    // tunnel closes.
    let stopping = tokio::spawn(pylon.shutdown());
    control
        .wait_for("Pylon draining", |control| {
            control
                .states()
                .iter()
                .any(|state| pylon_entry(state, "model-a", ModelStatus::Draining))
        })
        .await;
    assert!(
        pylon_tunnel.close_reason().is_none(),
        "the draining report reached Stargate before Pylon's tunnel closed"
    );
    // D-DEP-12 (SRD MDL-16, MDL-02): a draining Pylon is not ready for the model.
    assert_eq!(relay.handle.relay().ready_proxies(), 0);
    within(pylon_tunnel.closed()).await;
    within(stopping).await.unwrap();
    shutdown.cancel();
    within(relay.handle.wait()).await;
    engine.stop().await;
}

/// One EndpointSlice of the Pylon Service with Pylon's pod at `127.0.0.1`.
fn pylon_slice(serving: bool, terminating: bool) -> EndpointSlice {
    EndpointSlice {
        metadata: ObjectMeta {
            name: Some("pylon-pool-a-abcde".to_owned()),
            ..ObjectMeta::default()
        },
        address_type: "IPv4".to_owned(),
        endpoints: vec![Endpoint {
            addresses: vec!["127.0.0.1".to_owned()],
            conditions: Some(EndpointConditions {
                ready: Some(serving && !terminating),
                serving: Some(serving),
                terminating: Some(terminating),
            }),
            target_ref: Some(ObjectReference {
                kind: Some("Pod".to_owned()),
                uid: Some(PYLON_ID.to_owned()),
                ..ObjectReference::default()
            }),
            ..Endpoint::default()
        }],
        ports: None,
    }
}

// D-PXY-15 (SRD PXY-07, PRL-07), D-PRL-09 (SRD PRL-04, PRL-07): a Pylon whose endpoint turns
// unready (serving false, not terminating) leaves the roster the relay publishes, and its entry
// goes with it: Stargate then routes to it no more, since it routes to a proxy replica the relay
// once listed only while the newest roster still lists it (B1's rule). A terminating Pylon that
// still serves stays listed.
#[tokio::test]
async fn an_unready_pylon_leaves_the_published_roster() {
    let engine = Engine::start(&["model-a"]).await;
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("pool.json");
    write_declaration(&path, &["model-a"], GENERATION);
    let pylon = start_pylon(&engine.url, &path).await;
    let feed_port = pylon.handle.feed_addr().unwrap().port();
    let roster_of =
        |slice: EndpointSlice| roster_from_slices(&[slice], feed_port, FEED_SERVER_NAME);

    let stargate = TestStargate::start();
    let roster = Arc::new(InMemoryRoster::new());
    roster.set(roster_of(pylon_slice(true, false)));
    let shutdown = CancellationToken::new();
    let relay = relay(
        &stargate,
        &path,
        &engine.url,
        roster.clone(),
        feed_config(pylon.trust.clone()),
        &shutdown,
    );
    let connection = stargate.accept().await;
    let control = ControlPeer::accept(&connection).await;
    control
        .wait_for("Pylon listed and reporting", |control| {
            control
                .states()
                .iter()
                .any(|state| state.roster.as_deref() == Some(&[PYLON_ID.to_owned()][..]))
                && control
                    .states()
                    .iter()
                    .any(|state| pylon_entry(state, "model-a", ModelStatus::Active))
        })
        .await;

    // Terminating but still serving: still listed.
    roster.set(roster_of(pylon_slice(true, true)));
    assert_eq!(roster.get().map(|roster| roster.len()), Some(1));

    // Unready, not terminating: gone from the published roster, and its entry with it.
    roster.set(roster_of(pylon_slice(false, false)));
    control
        .wait_for("the empty roster", |control| {
            control
                .states()
                .iter()
                .any(|state| state.roster.as_deref() == Some(&[][..]))
        })
        .await;
    let coverage = relay.handle.relay().proxy_coverage();
    assert_eq!(coverage.expected, Some(0));
    assert!(relay.handle.relay().view().proxies.is_empty());

    shutdown.cancel();
    within(relay.handle.wait()).await;
    within(pylon.handle.shutdown()).await;
    engine.stop().await;
}
