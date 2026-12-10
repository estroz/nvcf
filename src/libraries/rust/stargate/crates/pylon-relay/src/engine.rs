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

//! The OpenAI HTTP pool's pool-wide state: the engine's own health and model list, as pool-link's
//! `relay::PoolStateSource` (SDD 3.6, D-PRL-09; SRD PRL-01, PRL-03, PRL-07, SEL-04).
//!
//! An OpenAI HTTP pool is one engine Service behind its Pylons (D-DEP-09: Pylon reaches the
//! engine through its ClusterIP Service and never picks a replica). The relay checks that engine
//! once for the whole pool, every [`EngineCheckConfig::interval`] (1 s), and maps each round to
//! one `relay::ModelSnapshot` per declared model.
//!
//! The pool-wide readiness is active or absent, never inactive. Each round goes through the
//! engine Service to one engine pod (kube-proxy picks it, or a pooled connection pins it), so
//! one round is one sample of one pod, not the pool's truth: a terminating pod answering 503
//! during an engine rollout, one of several pods failing its health check before its readiness
//! probe takes it out, or a model rolled out to some pods only would otherwise mark the model
//! inactive on every Pylon, since Stargate takes the most restrictive of the pool-wide status and
//! each Pylon's own (RELAY.md). Each Pylon already reports its engine's readiness for its own
//! entry on its feed (its health checks and canaries), and an absent pool-wide value never
//! blocks a Pylon that reports active. So:
//!
//! - Health: `GET` each health path in order ([`DEFAULT_HEALTH_PATHS`], Pylon's own defaults:
//!   `/health`, then `/v1/health/ready`); the first the engine serves decides (a 404 or 405 tries
//!   the next). 2xx is healthy.
//! - Model names: when healthy, `GET` the model list ([`DEFAULT_MODELS_PATH`], `/v1/models`,
//!   OpenAI's `{"data": [{"id": ...}]}`).
//! - A declared model is `Ready` (active) when the round was healthy and the engine lists it,
//!   stamped with the time the round started (Unix ms), so its age is never understated.
//! - Otherwise it is absent (no readiness, no time): an unhealthy round, a model the engine does
//!   not list, or a round that cannot decide (the engine unreachable or timing out, a health path
//!   it does not serve, a model list it does not answer or that does not parse). An absent value
//!   carries no time, so nothing stale is ever re-stamped as fresh; Stargate then reads each
//!   Pylon's own status from its feed.
//! - Every round sends a new snapshot when something changed, the time of an active value
//!   included: the relay's heartbeat refreshes nothing by itself, and Stargate ages an active
//!   value out after the freshness window (5 s, D-SG-07) once rounds stop confirming it.
//!
//! Engine state (KV capacity and use, max concurrency) is not gathered in this first slice:
//! `engine` stays `None` (absent), so the relay's pool total carries the Pylons' summed
//! accounting only, and each Pylon's entry carries the engine concurrency and KV values as that
//! Pylon sees them. Calibration stays in Pylon (RELAY.md, first slice).
//!
//! Design note (D-PRL-09): the SDD's "engine health checks and canaries" for OpenAI HTTP pools
//! become the health and model-list checks here; canaries (a generation request) stay in each
//! Pylon (bringup), which reports a model inactive on its feed when its canary fails. Moving the
//! canary to the relay, once per pool, is the next slice with calibration.
//!
//! Design note (D-PRL-09): the SDD lists "a declared model missing from discovery is announced
//! inactive" and "not ready is inactive" for the relay's readiness. For an engine reached
//! through one Service those rules would turn one pod's answer into the pool's (above), so the
//! Pylon relay reports active or absent only, and inactive comes from the Pylons' feeds, which
//! Stargate combines (most restrictive wins). A pool-wide inactive needs a pool-wide view of the
//! engine pods (every endpoint of the engine Service checked), a later slice.
//!
//! Design note (D-PRL-09): a model list the engine does not serve (404) leaves the round
//! undecided (absent); every OpenAI-compatible engine Pylon fronts serves `/v1/models` (Pylon's
//! own model discovery reads it).

use std::collections::BTreeSet;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use dynamo_pool_link::relay::{ModelReadiness, ModelSnapshot, PoolSnapshot, PoolStateSource};
use reqwest::StatusCode;
use serde::Deserialize;
use tokio::sync::watch;
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;

/// The health paths tried by default, in order: Pylon's own defaults (Dynamo-style engines serve
/// `/health`, NIM-style images `/v1/health/ready`).
pub const DEFAULT_HEALTH_PATHS: [&str; 2] = ["/health", "/v1/health/ready"];

/// The OpenAI model list path.
pub const DEFAULT_MODELS_PATH: &str = "/v1/models";

/// Largest model list read (4 MiB); a longer one leaves the round undecided.
const MAX_MODELS_BYTES: usize = 4 * 1024 * 1024;

/// How the engine is checked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EngineCheckConfig {
    /// The engine's base URL, without a trailing slash (the Pylons' `--upstream-http-base-url`).
    pub base_url: String,
    /// Health paths, tried in order.
    pub health_paths: Vec<String>,
    /// The model list path.
    pub models_path: String,
    /// Time between the starts of two rounds.
    pub interval: Duration,
    /// Bound on each request.
    pub timeout: Duration,
}

// D-PRL-09 (SRD PRL-01, PRL-03): what one round of checks found.
/// The outcome of one round of engine checks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CheckOutcome {
    /// The engine is healthy and lists these model IDs.
    Serving(BTreeSet<String>),
    /// The engine answered its health check with this non-2xx status.
    Unhealthy(u16),
    /// The round could not decide (see the module docs); the reason, for logs.
    Unknown(String),
}

impl CheckOutcome {
    /// A bounded label for metrics and logs: `serving`, `unhealthy` or `unknown`.
    pub fn label(&self) -> &'static str {
        match self {
            Self::Serving(_) => "serving",
            Self::Unhealthy(_) => "unhealthy",
            Self::Unknown(_) => "unknown",
        }
    }
}

// D-PRL-09 (SRD PRL-01, PRL-03): the readiness mapping of the separate relay, for an engine
// sampled through its Service: active or absent, never inactive.
/// The pool snapshot a round's `outcome` means for the `declared` models, observed at
/// `observed_at` (Unix ms): `Ready` with that time for a model a healthy engine lists, absent (no
/// readiness, no time) for every other model and for every model of an unhealthy or undecided
/// round. See the module docs for why one round never makes a model inactive.
pub fn snapshot(declared: &[String], outcome: &CheckOutcome, observed_at: u64) -> PoolSnapshot {
    let served = match outcome {
        CheckOutcome::Serving(served) => Some(served),
        CheckOutcome::Unhealthy(_) | CheckOutcome::Unknown(_) => None,
    };
    PoolSnapshot {
        models: declared
            .iter()
            .map(|model| {
                let ready = served.is_some_and(|served| served.contains(model));
                (
                    model.clone(),
                    ModelSnapshot {
                        readiness: ready.then_some(ModelReadiness::Ready),
                        readiness_observed_at_unix_ms: ready.then_some(observed_at),
                        engine: None,
                        roles: Default::default(),
                    },
                )
            })
            .collect(),
    }
}

/// OpenAI's model list, the part read here.
#[derive(Debug, Deserialize)]
struct ModelList {
    data: Vec<ModelEntry>,
}

#[derive(Debug, Deserialize)]
struct ModelEntry {
    id: String,
}

// D-PRL-09 (SRD PRL-01, PRL-03): one round against the engine.
/// Runs one round of checks against the engine with `client`.
pub async fn check_engine(client: &reqwest::Client, config: &EngineCheckConfig) -> CheckOutcome {
    let mut decided = None;
    for path in &config.health_paths {
        let url = format!("{}{}", config.base_url, path);
        match client.get(&url).timeout(config.timeout).send().await {
            Ok(response) => {
                let status = response.status();
                if status == StatusCode::NOT_FOUND || status == StatusCode::METHOD_NOT_ALLOWED {
                    continue;
                }
                decided = Some(status);
                break;
            }
            Err(error) => {
                return CheckOutcome::Unknown(format!(
                    "the engine health check {path} failed: {}",
                    error.without_url()
                ));
            }
        }
    }
    let Some(status) = decided else {
        return CheckOutcome::Unknown(format!(
            "the engine serves none of the health paths {:?}",
            config.health_paths
        ));
    };
    if !status.is_success() {
        return CheckOutcome::Unhealthy(status.as_u16());
    }
    let url = format!("{}{}", config.base_url, config.models_path);
    let mut response = match client.get(&url).timeout(config.timeout).send().await {
        Ok(response) => response,
        Err(error) => {
            return CheckOutcome::Unknown(format!(
                "the engine model list failed: {}",
                error.without_url()
            ));
        }
    };
    if !response.status().is_success() {
        return CheckOutcome::Unknown(format!(
            "the engine model list answered {}",
            response.status()
        ));
    }
    let mut body = Vec::new();
    loop {
        match response.chunk().await {
            Ok(Some(chunk)) => {
                if body.len() + chunk.len() > MAX_MODELS_BYTES {
                    return CheckOutcome::Unknown("the engine model list is too large".to_owned());
                }
                body.extend_from_slice(&chunk);
            }
            Ok(None) => break,
            Err(error) => {
                return CheckOutcome::Unknown(format!(
                    "the engine model list could not be read: {}",
                    error.without_url()
                ));
            }
        }
    }
    match serde_json::from_slice::<ModelList>(&body) {
        Ok(list) => CheckOutcome::Serving(
            list.data
                .into_iter()
                .map(|entry| entry.id.trim().to_owned())
                .filter(|id| !id.is_empty())
                .collect(),
        ),
        Err(error) => {
            CheckOutcome::Unknown(format!("the engine model list does not parse: {error}"))
        }
    }
}

/// Rounds by outcome, for `pylon_relay_engine_checks_total`.
#[derive(Debug, Default)]
pub struct EngineCheckStats {
    serving: AtomicU64,
    unhealthy: AtomicU64,
    unknown: AtomicU64,
}

impl EngineCheckStats {
    fn count(&self, outcome: &CheckOutcome) {
        let counter = match outcome {
            CheckOutcome::Serving(_) => &self.serving,
            CheckOutcome::Unhealthy(_) => &self.unhealthy,
            CheckOutcome::Unknown(_) => &self.unknown,
        };
        counter.fetch_add(1, Ordering::Relaxed);
    }

    /// `(label, rounds)` for each outcome, in `CheckOutcome::label` order.
    pub fn values(&self) -> [(&'static str, u64); 3] {
        [
            ("serving", self.serving.load(Ordering::Relaxed)),
            ("unhealthy", self.unhealthy.load(Ordering::Relaxed)),
            ("unknown", self.unknown.load(Ordering::Relaxed)),
        ]
    }
}

// D-PRL-09 (SRD PRL-01, PRL-03, PRL-07): the pool-wide state, gathered once per pool.
/// A [`PoolStateSource`] fed by rounds of engine checks; see the module docs. Dropping it stops
/// the checks.
pub struct EngineChecks {
    sender: watch::Sender<PoolSnapshot>,
    stats: Arc<EngineCheckStats>,
    cancel: CancellationToken,
    task: JoinHandle<()>,
}

impl Drop for EngineChecks {
    fn drop(&mut self) {
        self.cancel.cancel();
        self.task.abort();
    }
}

impl EngineChecks {
    /// Checks the engine `config` names every interval, for the model names `declared` holds
    /// now (the relay's declaration). Must be called inside a Tokio runtime.
    pub fn start(
        config: EngineCheckConfig,
        declared: watch::Receiver<Vec<String>>,
    ) -> Result<Arc<Self>, reqwest::Error> {
        let client = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .build()?;
        let (sender, _) = watch::channel(PoolSnapshot::default());
        let stats = Arc::new(EngineCheckStats::default());
        let cancel = CancellationToken::new();
        let task = tokio::spawn(run_checks(
            client,
            config,
            declared,
            sender.clone(),
            stats.clone(),
            cancel.clone(),
        ));
        Ok(Arc::new(Self {
            sender,
            stats,
            cancel,
            task,
        }))
    }

    /// The rounds so far, by outcome.
    pub fn stats(&self) -> Arc<EngineCheckStats> {
        self.stats.clone()
    }

    /// The snapshot now.
    pub fn get(&self) -> PoolSnapshot {
        self.sender.borrow().clone()
    }
}

impl PoolStateSource for EngineChecks {
    fn subscribe(&self) -> watch::Receiver<PoolSnapshot> {
        self.sender.subscribe()
    }
}

fn unix_ms(time: SystemTime) -> u64 {
    time.duration_since(UNIX_EPOCH)
        .map(|elapsed| u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX))
        .unwrap_or(0)
}

/// Runs a round every interval (and at once when the declared names change) until `cancel`;
/// publishes each deciding round's snapshot, logs each change of outcome kind once.
async fn run_checks(
    client: reqwest::Client,
    config: EngineCheckConfig,
    mut declared: watch::Receiver<Vec<String>>,
    sender: watch::Sender<PoolSnapshot>,
    stats: Arc<EngineCheckStats>,
    cancel: CancellationToken,
) {
    let mut interval = tokio::time::interval(config.interval);
    interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut last_label: Option<&'static str> = None;
    let mut declared_open = true;
    loop {
        tokio::select! {
            () = cancel.cancelled() => return,
            _ = interval.tick() => {}
            changed = declared.changed(), if declared_open => {
                if changed.is_err() {
                    declared_open = false;
                    continue;
                }
            }
        }
        let started = unix_ms(SystemTime::now());
        let outcome = tokio::select! {
            () = cancel.cancelled() => return,
            outcome = check_engine(&client, &config) => outcome,
        };
        stats.count(&outcome);
        if last_label != Some(outcome.label()) {
            match &outcome {
                CheckOutcome::Serving(served) => tracing::info!(
                    engine = %config.base_url,
                    served = ?served,
                    "engine check: serving"
                ),
                CheckOutcome::Unhealthy(status) => tracing::warn!(
                    engine = %config.base_url,
                    status,
                    "engine check: unhealthy; the pool-wide readiness is absent and each Pylon's \
                     own status decides"
                ),
                CheckOutcome::Unknown(reason) => tracing::warn!(
                    engine = %config.base_url,
                    %reason,
                    "engine check undecided; the pool-wide readiness is absent and each Pylon's \
                     own status decides"
                ),
            }
            last_label = Some(outcome.label());
        }
        let names = declared.borrow_and_update().clone();
        let snapshot = snapshot(&names, &outcome, started);
        sender.send_if_modified(|current| {
            let changed = *current != snapshot;
            *current = snapshot;
            changed
        });
    }
}

#[cfg(test)]
mod tests {
    use axum::Router;
    use axum::http::StatusCode as HttpStatus;
    use axum::routing::get;

    use super::*;

    fn names(models: &[&str]) -> Vec<String> {
        models.iter().map(|model| (*model).to_owned()).collect()
    }

    fn readiness(snapshot: &PoolSnapshot, model: &str) -> Option<ModelReadiness> {
        snapshot.models.get(model).and_then(|model| model.readiness)
    }

    // D-PRL-09 (SRD PRL-01, PRL-03): a model a healthy engine lists is active with the round's
    // time; a model it does not list, and every model of an unhealthy or undecided round, is
    // absent with no time: one sample of one engine pod never makes the pool inactive.
    #[test]
    fn rounds_map_to_active_or_absent() {
        let declared = names(&["model-a", "model-b"]);
        let serving = CheckOutcome::Serving(["model-a".to_owned()].into());
        let snapshot_now = snapshot(&declared, &serving, 1_000);
        assert_eq!(
            readiness(&snapshot_now, "model-a"),
            Some(ModelReadiness::Ready)
        );
        assert_eq!(
            snapshot_now.models["model-a"].readiness_observed_at_unix_ms,
            Some(1_000)
        );
        assert_eq!(
            readiness(&snapshot_now, "model-b"),
            None,
            "declared but missing from this engine pod's list: absent"
        );
        assert_eq!(
            snapshot_now.models["model-b"].readiness_observed_at_unix_ms,
            None
        );
        for model in snapshot_now.models.values() {
            assert_eq!(model.engine, None);
            assert!(model.roles.is_empty());
        }
        for outcome in [
            CheckOutcome::Unhealthy(503),
            CheckOutcome::Unknown("down".to_owned()),
        ] {
            let absent = snapshot(&declared, &outcome, 2_000);
            assert_eq!(absent.models.len(), 2);
            assert!(
                absent.models.values().all(|model| model.readiness.is_none()
                    && model.readiness_observed_at_unix_ms.is_none()),
                "{outcome:?}"
            );
        }
    }

    /// An engine that answers each path with the status and body `routes` give.
    async fn engine(
        routes: Vec<(&'static str, u16, &'static str)>,
    ) -> (String, tokio::task::JoinHandle<()>) {
        let mut router = Router::new();
        for (path, status, body) in routes {
            router = router.route(
                path,
                get(move || async move { (HttpStatus::from_u16(status).unwrap(), body) }),
            );
        }
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let task = tokio::spawn(async move {
            axum::serve(listener, router).await.unwrap();
        });
        (format!("http://{addr}"), task)
    }

    fn config(base_url: &str) -> EngineCheckConfig {
        EngineCheckConfig {
            base_url: base_url.to_owned(),
            health_paths: DEFAULT_HEALTH_PATHS
                .iter()
                .map(|path| (*path).to_owned())
                .collect(),
            models_path: DEFAULT_MODELS_PATH.to_owned(),
            interval: Duration::from_millis(30),
            timeout: Duration::from_millis(500),
        }
    }

    const MODELS: &str =
        r#"{"object": "list", "data": [{"id": "model-a", "object": "model"}, {"id": " "}]}"#;

    // D-PRL-09 (SRD PRL-01, PRL-03): the checks against an engine: a health path it does not serve
    // falls back to the next; a non-2xx health is unhealthy; a missing or broken model list, or
    // an unreachable engine, decides nothing.
    #[tokio::test]
    async fn the_engine_is_checked_by_health_then_model_list() {
        let client = reqwest::Client::new();
        let (url, _server) =
            engine(vec![("/health", 200, "ok"), ("/v1/models", 200, MODELS)]).await;
        assert_eq!(
            check_engine(&client, &config(&url)).await,
            CheckOutcome::Serving(["model-a".to_owned()].into())
        );
        let (url, _server) = engine(vec![
            ("/v1/health/ready", 200, "ok"),
            ("/v1/models", 200, MODELS),
        ])
        .await;
        assert!(matches!(
            check_engine(&client, &config(&url)).await,
            CheckOutcome::Serving(_)
        ));
        let (url, _server) = engine(vec![("/health", 503, "warming up")]).await;
        assert_eq!(
            check_engine(&client, &config(&url)).await,
            CheckOutcome::Unhealthy(503)
        );
        let (url, _server) = engine(vec![("/health", 200, "ok")]).await;
        assert!(matches!(
            check_engine(&client, &config(&url)).await,
            CheckOutcome::Unknown(reason) if reason.contains("model list answered")
        ));
        let (url, _server) = engine(vec![("/health", 200, "ok"), ("/v1/models", 200, "[]")]).await;
        assert!(matches!(
            check_engine(&client, &config(&url)).await,
            CheckOutcome::Unknown(reason) if reason.contains("does not parse")
        ));
        let (url, _server) = engine(vec![("/v1/models", 200, MODELS)]).await;
        assert!(matches!(
            check_engine(&client, &config(&url)).await,
            CheckOutcome::Unknown(reason) if reason.contains("none of the health paths")
        ));
        // Nothing listens.
        let silent = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}", silent.local_addr().unwrap());
        drop(silent);
        assert!(matches!(
            check_engine(&client, &config(&url)).await,
            CheckOutcome::Unknown(reason) if reason.contains("health check")
        ));
    }

    // D-PRL-09 (SRD PRL-03), D-SG-07 (SRD SEL-04): the source re-stamps an active value while
    // rounds confirm it, follows the declared names, and turns the value absent (no time, never
    // a re-stamped old one) once the engine cannot be checked.
    #[tokio::test]
    async fn checks_stamp_while_confirming_and_turn_absent_when_undecided() {
        let (url, server) = engine(vec![("/health", 200, "ok"), ("/v1/models", 200, MODELS)]).await;
        let (declared_tx, declared) = watch::channel(names(&["model-a"]));
        let checks = EngineChecks::start(config(&url), declared).unwrap();
        let mut snapshots = checks.subscribe();
        let time = |snapshot: &PoolSnapshot, model: &str| {
            snapshot
                .models
                .get(model)
                .and_then(|model| model.readiness_observed_at_unix_ms)
        };
        let first = tokio::time::timeout(
            Duration::from_secs(5),
            snapshots
                .wait_for(|snapshot| readiness(snapshot, "model-a") == Some(ModelReadiness::Ready)),
        )
        .await
        .unwrap()
        .unwrap()
        .clone();
        tokio::time::timeout(
            Duration::from_secs(5),
            snapshots.wait_for(|snapshot| time(snapshot, "model-a") > time(&first, "model-a")),
        )
        .await
        .expect("the time advances while rounds confirm the model")
        .unwrap();

        declared_tx.send_replace(names(&["model-a", "model-b"]));
        tokio::time::timeout(
            Duration::from_secs(5),
            snapshots.wait_for(|snapshot| snapshot.models.contains_key("model-b")),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(
            readiness(&checks.get(), "model-b"),
            None,
            "not listed: absent"
        );

        // The engine goes away: the value turns absent, with no time.
        server.abort();
        let _ = server.await;
        tokio::time::timeout(
            Duration::from_secs(5),
            snapshots.wait_for(|snapshot| readiness(snapshot, "model-a").is_none()),
        )
        .await
        .expect("absent once undecided")
        .unwrap();
        assert_eq!(time(&checks.get(), "model-a"), None);
        let stats = checks.stats().values();
        assert!(stats[0].1 >= 2, "{stats:?}");
        assert!(stats[2].1 >= 1, "{stats:?}");
    }

    // D-PRL-09 (SRD PRL-01, PRL-03): an engine Service over two pods, one of them unhealthy
    // (requests alternate between them): the pool-wide readiness is active or absent, never
    // inactive, so one pod's answer never takes the model away from every Pylon.
    #[tokio::test]
    async fn one_unhealthy_engine_pod_never_makes_the_pool_inactive() {
        use std::sync::atomic::AtomicUsize;

        let requests = Arc::new(AtomicUsize::new(0));
        let router = Router::new()
            .route(
                "/health",
                get({
                    let requests = requests.clone();
                    move || {
                        let request = requests.fetch_add(1, Ordering::Relaxed);
                        async move {
                            if request.is_multiple_of(2) {
                                (HttpStatus::OK, "ok")
                            } else {
                                (HttpStatus::SERVICE_UNAVAILABLE, "draining")
                            }
                        }
                    }
                }),
            )
            .route(DEFAULT_MODELS_PATH, get(|| async { MODELS }));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let server = tokio::spawn(async move {
            axum::serve(listener, router).await.unwrap();
        });
        let (_declared_tx, declared) = watch::channel(names(&["model-a"]));
        let checks = EngineChecks::start(config(&url), declared).unwrap();
        let mut snapshots = checks.subscribe();
        let mut seen = Vec::new();
        let observed = tokio::time::timeout(Duration::from_secs(5), async {
            while seen.len() < 6 {
                snapshots.changed().await.unwrap();
                seen.push(readiness(&snapshots.borrow_and_update(), "model-a"));
            }
        })
        .await;
        assert!(observed.is_ok(), "{seen:?}");
        assert!(seen.contains(&Some(ModelReadiness::Ready)), "{seen:?}");
        assert!(seen.contains(&None), "{seen:?}");
        assert!(
            !seen.contains(&Some(ModelReadiness::NotReady)),
            "never inactive: {seen:?}"
        );
        assert!(
            checks.stats().values()[1].1 >= 1,
            "unhealthy rounds were sampled"
        );
        server.abort();
    }
}
