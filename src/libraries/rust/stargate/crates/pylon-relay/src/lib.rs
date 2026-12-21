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

//! # The Pylon pool relay of L2
//!
//! One Deployment per InferenceEndpoint (at least two replicas, active-active, no leader
//! election), rendered by the pylon-operator (SDD 5, D-DEP-09, which applies D-DEP-10's relay
//! rendering to OpenAI HTTP pools). Each replica announces the pool to every Stargate replica,
//! holds its lease, reads every Pylon replica's accounting feed, checks the engine once for the
//! whole pool, and publishes the pool keyed by Pylon replica (SDD 3.6, D-PRL-09; Appendix G).
//! The Pylons (the pool proxies) keep admission, accounting, drain handling and the serving
//! tunnel; since tunnel protocol 4 they open no control stream (`pylon_lib::l2`).
//!
//! | Module | SDD items | Purpose |
//! |---|---|---|
//! | [`config`] | 3.6 D-PRL-09; 5 D-DEP-09; 3.7 D-DSC-02; 4.7 D-SEC-02, D-SEC-03 | Flags and environment, checked: one Stargate target, explicit trust, one proxy roster source, the engine; the production configuration check |
//! | [`run`] | 3.6 D-PRL-09, D-PRL-01, D-PRL-02, D-PRL-03; 3.5 D-PXY-15; 3.7 D-DSC-03, D-DSC-04 | pool-link's relay core assembled: control streams, the feed, the declaration's lifecycle (withdraw, rejoin), readiness |
//! | [`roster`] | 3.5 D-PXY-15 | The proxy roster from the Pylon Service's EndpointSlices (`targetRef.uid`, pod IP and feed port; serving falls back to ready) |
//! | [`engine`] | 3.6 D-PRL-09; 3.3 D-SG-07 | The pool-wide state: the engine's `/health` and `/v1/models` per declared model, active or absent only (listed by a healthy engine active; not listed, unhealthy or undecided absent): one sample through the engine Service never makes the pool inactive |
//! | [`metrics`] | 5 D-DEP-12; 3.7 D-DSC-05 | The shared `l2_relay_*` series and the engine checks' counter |
//! | [`http`] | 3.6 D-PRL-09; 5 D-DEP-09 | `/metrics`, `/health` (readiness), `/live` |
//!
//! SRD requirements: PRL-01, PRL-02, PRL-03, PRL-04, PRL-07, PRL-10, PSA-08, PSA-10, PXY-07,
//! DSC-02, DSC-05, DSC-07, MDL-01, MDL-02, MDL-16, OBS-11, SEC-L2-02, PSA-01.
//!
//! ## What it reuses
//!
//! pool-link (`dynamo-pool-link`, module `relay`): announcement, lease, control streams, the feed
//! client, combining (complete or absent) and delta publication. This crate supplies the proxy
//! roster ([`roster::EndpointSliceRoster`]) and the pool-wide state ([`engine::EngineChecks`]).
//! Calibration and canaries stay in Pylon for this first slice (RELAY.md).
//!
//! ## Deployment: what the pylon-operator renders (D-DEP-09)
//!
//! Deployment `pylon-<endpoint>-l2-relay`, 2 replicas, RollingUpdate (maxUnavailable 0,
//! maxSurge 1), command `pylon-relay`, with its own ServiceAccount `pylon-<endpoint>-l2-relay`
//! whose Stargate token has only the `publish` right: the issuer registry's entry for it names
//! the pool it publishes for, `publishes_for: pylon-<endpoint>` (the Pylons' service account, same
//! cluster and namespace; the pool ID stays `<cluster>/<namespace>/pylon-<endpoint>`).
//!
//! | Variable (flag) | Value | Notes |
//! |---|---|---|
//! | `L2_RELAY_DECLARATION` (`--declaration`) | `/etc/pylon/l2/pool.json` | The ConfigMap `pylon-<endpoint>-l2` the Pylons mount, mounted without `subPath` (D-DEP-11) |
//! | `L2_RELAY_SEED` (`--seed`) | the operator's L2 discovery seed URL (`https://...`) | As the Pylons' `--l2-discovery-seed`; read with the Stargate token |
//! | `L2_RELAY_STARGATE_CA` (`--stargate-ca`) | the L2 CA bundle file | As the Pylons' `--tls-cert-path`; re-read when it changes (D-SEC-02); also verifies an https seed (as read at startup) |
//! | `L2_RELAY_STARGATE_TOKEN` (`--stargate-token`) | projected token file, audience `stargate` | Re-read on every handshake and token refresh |
//! | `L2_RELAY_FEED_TOKEN` (`--feed-token`) | projected token file, audience `l2-feed` | Presented to the Pylons' feed ports |
//! | `L2_RELAY_FEED_CA` (`--feed-ca`) | the CA bundle that signs the Pylons' feed certificates | Re-read when it changes (D-SEC-02) |
//! | `L2_RELAY_PROXY_SERVICE` (`--proxy-service`) | the Pylon Service's name | Its EndpointSlices are the roster |
//! | `L2_RELAY_PROXY_NAMESPACE` (`--proxy-namespace`) | optional | Default `POD_NAMESPACE` |
//! | `L2_RELAY_PROXY_SERVER_NAME` (`--proxy-server-name`) | optional | Default `<service>.<namespace>.svc`: the name on the feed certificate |
//! | `L2_RELAY_FEED_PORT` (`--feed-port`) | the Pylons' feed port (4434 suggested) | Their `PYLON_L2_FEED_LISTEN` |
//! | `L2_RELAY_ENGINE_URL` (`--engine-url`) | the Pylons' `--upstream-http-base-url` (the engine's ClusterIP Service) | Checked for the pool-wide readiness |
//! | `L2_RELAY_ENGINE_HEALTH_PATHS` (`--engine-health-path`) | optional, comma-separated | Default `/health,/v1/health/ready`; the InferenceEndpoint's health path when it declares one |
//! | `L2_RELAY_ENGINE_MODELS_PATH`, `L2_RELAY_ENGINE_CHECK_INTERVAL_MS`, `L2_RELAY_ENGINE_CHECK_TIMEOUT_MS` | optional | `/v1/models`, 1000, 2000 |
//! | `L2_RELAY_REPLICA_ID` (`--replica-id`) | optional | Default `POD_UID` |
//! | `L2_RELAY_HTTP_PORT` (`--http-port`) | 8080 (default) | `/metrics`, `/health`, `/live` |
//! | `L2_RELAY_FULL_REFRESH_SECS`, `L2_RELAY_SOURCE_FRESHNESS_SECS`, `L2_RELAY_DECLARATION_POLL_MS` | optional | 30 s, 5 s, 5000 ms |
//! | `L2_RELAY_REMOTE_COALESCE_MS`, `L2_RELAY_REMOTE_RTT_MS` | optional: coalescing toward Stargate replicas whose RTT exceeds the threshold (D-PRL-03) | 250 ms, 20 ms |
//! | `L2_RELAY_PRODUCTION_CONFIG_CHECK` (`--production-config-check`) | `true` | Refuses the development settings below, a missing Stargate token, and a replica ID that is not the pod UID |
//! | `L2_RELAY_STARGATE_INSECURE`, `L2_RELAY_FEED_INSECURE`, `L2_RELAY_STARGATE` (with `L2_RELAY_STARGATE_SERVER_NAME`), `L2_RELAY_PROXIES` | development only | Skip verification; one Stargate replica without the list; fixed proxies (`ID=HOST:PORT[=NAME]`) without the EndpointSlice watch |
//! | `POD_UID`, `POD_NAMESPACE` | downward API (`metadata.uid`, `metadata.namespace`) | The replica ID and the roster's namespace |
//!
//! Ports and probes: TCP 8080 only (the relay listens on nothing else; its tunnels, feed
//! connections and engine checks are outbound). Readiness probe `GET /health` (200 once the relay
//! has a declaration and is a member of at least one Stargate replica; sticky), liveness
//! `GET /live`, metrics `GET /metrics` (`l2_relay_*`, which the operator reads for `L2Routable`
//! and `L2Coverage`, D-DEP-12, and `pylon_relay_engine_checks_total`).
//!
//! Mounts: the declaration ConfigMap (without `subPath`), the L2 CA bundle, the feed CA bundle,
//! and two projected service-account tokens (audiences `stargate` and `l2-feed`).
//!
//! RBAC: a Role in the endpoint's namespace, bound to `pylon-<endpoint>-l2-relay`: `get`,
//! `list`, `watch` on `endpointslices.discovery.k8s.io` (the roster). Nothing else: the relay
//! reads no other Kubernetes object.
//!
//! Egress the relay needs (if the namespace restricts egress): UDP to the Stargate ingress (the
//! tunnels), TCP to the seed, UDP to the Pylon pods' feed port, TCP to the engine Service, TCP to
//! the Kubernetes API server.
//!
//! ## The Pylons' side (the operator renders it too, D-DEP-09, D-PXY-15)
//!
//! `PYLON_L2_FEED_LISTEN=4434`, `PYLON_L2_FEED_CERT_PATH` and `PYLON_L2_FEED_KEY_PATH` (a
//! certificate for `<pylon service>.<namespace>.svc` from the feed CA, mounted from a Secret),
//! `PYLON_L2_FEED_RELAY_ACCOUNT=<namespace>/pylon-<endpoint>-l2-relay`, `POD_UID` from the
//! downward API and no `--l2-replica-id` other than it (the roster keys on the pod UID);
//! container port 4434/UDP; a ClusterRoleBinding of the Pylons' service account to
//! `system:auth-delegator` (TokenReview); a NetworkPolicy admitting UDP 4434 to the Pylon pods
//! from the relay pods only (`podSelector` on the relay's labels); the Pylon Service lists the feed
//! port so its EndpointSlices carry the pods. The Pylons' token keeps the `serve` right only.
//!
//! ## Design notes
//!
//! - Design note (D-PRL-09): the pool-wide engine state (KV capacity and use, max concurrency)
//!   is not gathered in this slice: the engine checks give readiness only, and each Pylon's
//!   entry carries the engine values as that Pylon sees them (see [`engine`]).
//! - Design note (D-PRL-09): the pool-wide readiness is active or absent, never inactive. The
//!   SDD's "not ready is inactive" and "a declared model missing from discovery is announced
//!   inactive" would turn one engine pod's answer, sampled through the engine Service, into the
//!   pool's; inactive comes from the Pylons' feeds, which Stargate combines (see [`engine`]).
//! - Design note (D-PXY-15, D-PRL-09): an unready Pylon leaves the roster (`serving` false) and
//!   its entry goes; Stargate routes to a proxy replica the relay once listed only while the
//!   newest roster lists it (a Stargate rule), so its live tunnel gets no traffic meanwhile.
//! - Design note (D-PRL-09, D-DEP-01): the assembly ([`run`]), the metrics collector
//!   ([`metrics`]) and the HTTP port ([`http`]) are the Dynamo relay's, copied: they need no
//!   Kubernetes client and no Dynamo runtime and could move into pool-link's `relay` module.

pub mod config;
pub mod engine;
pub mod http;
pub mod metrics;
pub mod roster;
pub mod run;

use std::sync::Arc;

use anyhow::Context;
use dynamo_pool_link::client::TunnelClientConfig;
use dynamo_pool_link::feed::FeedClientConfig;
use dynamo_pool_link::relay::{InMemoryRoster, ProxyRoster};
use tokio::sync::watch;
use tokio_util::sync::CancellationToken;

use crate::config::{ProxySource, RelayConfig};
use crate::engine::EngineChecks;
use crate::http::HttpState;
use crate::metrics::RelayMetrics;
use crate::roster::EndpointSliceRoster;
use crate::run::{RelayStartOptions, is_ready};

// D-PRL-09 (SRD PRL-01, PRL-03, PRL-07, PSA-10): the relay process, assembled.
/// Runs the relay process with `config` until SIGTERM (or SIGINT): the engine checks, the proxy
/// roster (an EndpointSlice watch, or fixed proxies), the relay core with its tunnels and feed,
/// and the HTTP port. On shutdown the relay's streams finish and nothing is withdrawn
/// (D-PRL-02). Fails when the Kubernetes client cannot be built or the HTTP port cannot be bound.
pub async fn run_process(config: RelayConfig) -> anyhow::Result<()> {
    let (declared_tx, declared_rx) = watch::channel(Vec::new());
    let engine = EngineChecks::start(config.engine.clone(), declared_rx)
        .context("the engine checks' HTTP client")?;
    let roster: Arc<dyn ProxyRoster> = match &config.proxies {
        ProxySource::Service {
            name,
            namespace,
            server_name,
            feed_port,
        } => {
            let kube = kube::Client::try_default()
                .await
                .context("the Kubernetes client for the Pylon Service's EndpointSlices")?;
            EndpointSliceRoster::start(kube, namespace, name, *feed_port, server_name.clone())
        }
        ProxySource::Fixed(proxies) => {
            tracing::warn!(
                proxies = proxies.len(),
                "fixed proxies (--proxy): the roster does not follow the Pylon Service; use it \
                 for local development only"
            );
            let roster = Arc::new(InMemoryRoster::new());
            roster.set(proxies.clone());
            roster
        }
    };

    let mut client = TunnelClientConfig::new(config.replica_id.clone(), config.stargate_trust);
    client.token = config.stargate_token;
    let mut feed = FeedClientConfig::new(
        config.replica_id.clone(),
        config.feed_token,
        config.feed_trust,
    );
    feed.allow_insecure_trust = config.feed_insecure;
    let options = RelayStartOptions {
        timing: config.timing,
        declaration_poll: config.declaration_poll,
        ..RelayStartOptions::new(config.declaration, client, config.target, feed)
    };
    let shutdown = CancellationToken::new();
    tracing::info!(
        replica_id = %config.replica_id,
        engine = %config.engine.base_url,
        proxies = ?config.proxies,
        "starting the Pylon L2 pool relay"
    );
    let handle = run::start(
        options,
        engine.clone(),
        roster,
        declared_tx,
        shutdown.clone(),
    )?;

    let registry = prometheus::Registry::new();
    let relay = handle.relay().clone();
    let ready: Arc<dyn Fn() -> bool + Send + Sync> = Arc::new(move || is_ready(&relay));
    let metrics_ready = ready.clone();
    RelayMetrics::new(handle.relay().clone(), handle.links().clone(), move || {
        metrics_ready()
    })?
    .with_engine_checks(engine.stats())
    .register(&registry)?;
    let http_shutdown = CancellationToken::new();
    let addr = config
        .http_addr
        .parse()
        .with_context(|| format!("the HTTP address {}", config.http_addr))?;
    let mut http = tokio::spawn(http::serve(
        addr,
        HttpState { registry, ready },
        http_shutdown.clone(),
    ));

    // D-PRL-02 (SRD PRL-02): one relay replica's shutdown withdraws nothing.
    let failure = tokio::select! {
        signal = stargate_runtime::wait_for_termination_signal() => {
            let signal = signal.context("waiting for the termination signal")?;
            tracing::info!(signal, "shutting down the relay replica; its streams finish");
            None
        }
        served = &mut http => Some(match served {
            Ok(Ok(())) => anyhow::anyhow!("the L2 relay HTTP port stopped"),
            Ok(Err(error)) => error.context("the L2 relay HTTP port failed"),
            Err(error) => anyhow::anyhow!("the L2 relay HTTP port task failed: {error}"),
        }),
    };
    shutdown.cancel();
    handle.wait().await;
    http_shutdown.cancel();
    if failure.is_none()
        && let Ok(Err(error)) = http.await
    {
        tracing::warn!(%error, "L2 relay HTTP port failed");
    }
    drop(engine);
    match failure {
        Some(error) => Err(error),
        None => Ok(()),
    }
}
