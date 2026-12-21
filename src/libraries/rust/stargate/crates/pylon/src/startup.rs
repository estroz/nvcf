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

use std::collections::BTreeSet;
use std::future::Future;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result, bail, ensure};
use pylon_lib::l2::{
    DiscoveryConfig, FeedServerConfig, FeedServerTls, FeedTokenValidator, IN_CLUSTER_CA_PATH,
    IN_CLUSTER_TOKEN_PATH, PoolDeclaration, PoolFeed, PoolProxyConfig, PoolProxyHandle,
    ReplicaTarget, SeedTrust, ServiceAccountName, SessionHeader, StargateReplicas,
    StaticTokenValidator, TlsTrust, TokenProvider, TokenReviewValidator, TunnelClientConfig,
    load_pool_declaration, start_pool_proxy,
};
use pylon_lib::{
    AuthTokenProvider, BringupConfig, CalibrationConfig, DrainSummary, EngineStatsStreamConfig,
    EngineStatsStreamHandle, EngineStatsStreamMode, InferenceServerRegistrationClient,
    InferenceServerRegistrationConfig, MetricsServerHandle, ModelDiscoveryConfig,
    ModelInitialization, ModelLifecycleConfig, ModelLifecycleHandle, ModelSource, PylonMetrics,
    PylonQueueMismatchRetryConfig, PylonRetryConfig, PylonRuntimeState, QuicHttpTunnelConfig,
    QuicHttpTunnelHandle, ReadinessGate, RequestQualityMonitorConfig, StartupReadiness,
    StatsCollectorConfig, StatsCollectorHandle, TunnelForwardingConfig, TunnelTransportProtocol,
    UpstreamBackend, UpstreamHealthPaths, start_engine_stats_stream, start_metrics_server,
    start_model_lifecycle, start_quic_http_tunnel, start_stats_collector_with_engine_stats,
    stats_aggregator_update_channel,
};
use stargate_proto::pb::InferenceServerStatus;
use stargate_protocol::BackendConnectivity;
use stargate_runtime::wait_for_termination_signal;
use tokio::task::JoinError;
use tracing::{error, info, warn};

use super::{Args, OutputTokenCalibrationMode};

type TaskExit = std::result::Result<(), JoinError>;

const DEFAULT_STARTUP_HEALTH_WAIT: Duration = Duration::from_secs(60);
const DEFAULT_CALIBRATION_TIMEOUT_MS: u64 = 30_000;
const DEFAULT_FALLBACK_CALIBRATION_TIMEOUT_MS: u64 = 5_000;
const INFERENCE_READY_TIMEOUT_ENV: &str = "INFERENCE_READY_TIMEOUT";
const DEFAULT_READINESS_HEALTH_STATUS: u16 = 200;

/// Options that released Pylons accepted and current Pylons ignore. They stay
/// accepted so existing launch specifications keep starting.
pub(crate) fn deprecated_options(args: &Args) -> Vec<&'static str> {
    let mut options = Vec::new();
    if args.pylon_require_upstream_retry_header.is_some() {
        options.push("--pylon-require-upstream-retry-header");
    }
    if args.pylon_upstream_retry_header.is_some() {
        options.push("--pylon-upstream-retry-header");
    }
    options
}

// D-SEC-02 (SRD SEC-L2-02, PSA-01): one TLS crypto provider for every connection Pylon makes.
/// Installs aws-lc-rs as the process's default rustls provider, before any TLS is set up.
///
/// Every TLS client in Pylon takes the process default when one is installed: the legacy QUIC
/// tunnels, the gRPC registration (tonic), pool-link's tunnel client and its discovery follower
/// (tonic). Without one, each falls back to a provider chosen by its crate features, and with
/// pool-link's `discovery` feature tonic gains `tls-ring` next to Pylon's `tls-aws-lc`, so its
/// fallback would become ring. Installing aws-lc-rs first keeps every path on it, as every
/// binary of the workspace does (`stargate_tls::install_default_crypto_provider`). Idempotent:
/// a provider already installed stays.
pub(crate) fn install_crypto_provider() {
    stargate_tls::install_default_crypto_provider();
}

pub(super) async fn run(args: Args) -> Result<()> {
    install_crypto_provider();
    let plan = PylonStartupPlan::from_args(&args)?;
    // D-SEC-02 (SRD SEC-L2-02, PSA-01): a misconfigured replica fails before anything connects.
    check_production_config(&args, &plan, &|name| std::env::var(name).ok())?;
    let _telemetry_guard = stargate_telemetry::init_telemetry(
        args.otel_endpoint.as_deref(),
        &args.otel_service_name,
        "pylon_upstream_http_request",
        None,
    )?;
    if let Some(value) = &plan.ignored_inference_ready_timeout {
        warn!(
            value = %value,
            default = ?DEFAULT_STARTUP_HEALTH_WAIT,
            "ignoring invalid {INFERENCE_READY_TIMEOUT_ENV}; using the default upstream health wait"
        );
    }
    for option in deprecated_options(&args) {
        warn!(
            option,
            "ignoring deprecated Pylon option kept for released launch specifications"
        );
    }
    if let Some(protocol) = &plan.unchecked_readiness_protocol {
        warn!(
            protocol = %protocol,
            "--readiness-gate checks only HTTP health checks; using the upstream health paths"
        );
    }
    // D-SEC-02 (SRD SEC-L2-02, PSA-01): say so before anything connects, not at the first call.
    if let Some(pool) = plan.backend_tunnel.pool()
        && pool.declaration.is_none()
    {
        let dir = declaration_dir(std::path::Path::new(&pool.declaration_path));
        warn!(
            declaration = %pool.declaration_path,
            dir = %dir.display(),
            "the L2 pool declaration {} does not exist yet, but its directory {} does; dialing \
             no Stargate replica and staying unready until a valid declaration appears (D-PRL-02)",
            pool.declaration_path,
            dir.display(),
        );
    }
    if let Some(seed) = plan
        .backend_tunnel
        .pool()
        .and_then(PoolPathStartup::plaintext_discovery_seed)
    {
        warn!(
            seed,
            "--l2-discovery-seed is plaintext http: the pool token is sent to it without TLS; use \
             https outside development (D-SEC-02)"
        );
    }
    let signal = wait_for_termination_signal();
    tokio::pin!(signal);
    let Some(runtime) =
        start_unless_signalled(start_pylon_runtime(&args, &plan), signal.as_mut()).await?
    else {
        return Ok(());
    };

    log_startup_complete(
        &args.stargate_address,
        &args.inference_server_id,
        &plan,
        &runtime.registration_inference_server_url,
        &runtime.initial_model_ids,
    );
    info!("pylon running");
    runtime.run_until_shutdown(signal).await
}

async fn start_unless_signalled<T, S>(
    startup: impl Future<Output = Result<T>>,
    signal: Pin<&mut S>,
) -> Result<Option<T>>
where
    S: Future<Output = std::io::Result<&'static str>>,
{
    tokio::select! {
        result = startup => result.map(Some),
        result = signal => {
            let signal = result.context("failed to receive pylon termination signal")?;
            info!(signal, "received shutdown signal during startup");
            Ok(None)
        }
    }
}

fn log_startup_complete(
    stargate_address: &str,
    inference_server_id: &str,
    plan: &PylonStartupPlan,
    registration_inference_server_url: &str,
    model_ids: &[String],
) {
    if let BackendTunnelStartup::Pool(pool) = &plan.backend_tunnel {
        info!(
            replica_id = %pool.replica_id,
            replicas = ?pool.replicas,
            declaration = %pool.declaration_path,
            cluster_id = %plan.cluster_id,
            upstream = %plan.upstream,
            upstream_backend = %plan.upstream_backend,
            priority_ceiling = plan.priority_ceiling,
            model_ids = ?model_ids,
            "pylon startup complete; L2 pool proxy started (projected-token path)"
        );
    } else if plan.backend_tunnel.is_reverse() {
        info!(
            stargate = stargate_address,
            inference_server_id,
            cluster_id = %plan.cluster_id,
            upstream = %plan.upstream,
            upstream_backend = %plan.upstream_backend,
            priority_ceiling = plan.priority_ceiling,
            model_ids = ?model_ids,
            "pylon startup complete; stargate registration started (reverse tunnel mode)"
        );
    } else {
        info!(
            stargate = stargate_address,
            inference_server_id,
            cluster_id = %plan.cluster_id,
            inference_server_url = registration_inference_server_url,
            upstream = %plan.upstream,
            upstream_backend = %plan.upstream_backend,
            priority_ceiling = plan.priority_ceiling,
            model_ids = ?model_ids,
            "pylon startup complete; stargate registration started (direct tunnel mode)"
        );
    }
}

pub(crate) struct PylonStartupPlan {
    upstream: String,
    cluster_id: String,
    model_source: ModelSource,
    pylon_retry: PylonRetryConfig,
    queue_mismatch_retry: PylonQueueMismatchRetryConfig,
    upstream_backend: UpstreamBackend,
    priority_ceiling: u32,
    first_output_timeout: Duration,
    output_chunk_timeout: Duration,
    model_initialization: ModelInitialization,
    bringup: BringupConfig,
    request_quality_monitor: RequestQualityMonitorConfig,
    force_chat_completions_include_usage: bool,
    output_token_calibration: OutputTokenCalibrationMode,
    health_paths: UpstreamHealthPaths,
    readiness_gate: Option<ReadinessGate>,
    unchecked_readiness_protocol: Option<String>,
    startup_health_wait: Duration,
    ignored_inference_ready_timeout: Option<String>,
    metrics_addr: SocketAddr,
    auth_token_provider: Option<Arc<AuthTokenProvider>>,
    backend_tunnel: BackendTunnelStartup,
    tls_reload_interval: Duration,
}

// D-SEC-08 (SRD PSA-13): the legacy paths (direct or reverse, under a gRPC registration) stay
// the default; the projected-token pool path replaces them only when configured. Never both.
enum BackendTunnelStartup {
    Direct {
        listen_addr: SocketAddr,
    },
    Reverse,
    /// The L2 projected-token pool path (`pylon_lib::l2`): no gRPC registration, no listener.
    Pool(Box<PoolPathStartup>),
}

/// The projected-token pool path's inputs, checked and with its files read at startup.
pub(crate) struct PoolPathStartup {
    pub(crate) declaration_path: String,
    /// `None` when the file did not exist at startup: Pylon starts withdrawn (D-PRL-02).
    pub(crate) declaration: Option<PoolDeclaration>,
    pub(crate) token_file: String,
    pub(crate) replicas: PoolReplicas,
    pub(crate) replica_id: String,
    pub(crate) tls: TlsTrust,
    // D-SEC-03 (SRD PSA-02, PSA-06): make-before-break rotation of the tunnels' token.
    /// How often each tunnel checks the token file for a rotated token
    /// (`--l2-token-rotation-check-ms`); `None` (0) turns make-before-break rotation off.
    pub(crate) token_rotation_check: Option<Duration>,
    /// The accounting feed (`--l2-feed-*`); `None` without one.
    pub(crate) feed: Option<FeedStartup>,
    /// The header the pool declares for its backend's session router (D-PXY-08).
    pub(crate) session_header: Option<SessionHeader>,
}

// D-PXY-15 (SRD PXY-07, PRL-07, PRL-10), D-SEC-02 (SRD SEC-L2-02): the feed port's settings,
// checked and with the certificate read.
/// The accounting feed's settings. The replica ID and incarnation it reports under are the
/// tunnel client's.
pub(crate) struct FeedStartup {
    pub(crate) listen_addr: SocketAddr,
    pub(crate) tls: FeedServerTls,
    pub(crate) relay_account: ServiceAccountName,
    /// The Kubernetes TokenReview API, or the development token of
    /// `--l2-feed-static-token-file`.
    pub(crate) validator: Arc<dyn FeedTokenValidator>,
    /// Whether `validator` is the development token (refused by `--production-config-check`).
    pub(crate) static_token: bool,
}

impl PoolPathStartup {
    /// The discovery seed when it is plaintext `http://`, which sends the pool token without TLS
    /// (development only).
    pub(crate) fn plaintext_discovery_seed(&self) -> Option<&str> {
        let PoolReplicas::Discovery(discovery) = &self.replicas else {
            return None;
        };
        let seed = discovery.seed.trim();
        seed.get(..7)
            .is_some_and(|scheme| scheme.eq_ignore_ascii_case("http://"))
            .then_some(seed)
    }
}

// D-DSC-02 (SRD DSC-02), D-DSC-03 (SRD PRL-05, RES-07): one environment seed, or fixed replicas.
/// Where the pool path finds the Stargate replicas to dial.
#[derive(Debug)]
pub(crate) enum PoolReplicas {
    /// `--l2-seed`: fixed replicas, for tests and local development.
    Seeds(Vec<ReplicaTarget>),
    /// `--l2-discovery-seed`: the environment's replica list, followed with WatchStargates v2.
    Discovery(Box<DiscoveryConfig>),
}

impl BackendTunnelStartup {
    fn from_args(args: &Args, lookup: &impl Fn(&str) -> Option<String>) -> Result<Self> {
        if let Some(pool) = pool_path_from_args(args, lookup)? {
            return Ok(Self::Pool(Box::new(pool)));
        }
        match args.backend_connectivity {
            BackendConnectivity::Direct => Ok(Self::Direct {
                listen_addr: args.quic_listen_addr.parse()?,
            }),
            BackendConnectivity::Reverse => Ok(Self::Reverse),
        }
    }

    fn direct_listen_addr(&self) -> Option<SocketAddr> {
        match self {
            Self::Direct { listen_addr } => Some(*listen_addr),
            Self::Reverse | Self::Pool(_) => None,
        }
    }

    pub(crate) fn pool(&self) -> Option<&PoolPathStartup> {
        match self {
            Self::Pool(pool) => Some(pool),
            Self::Direct { .. } | Self::Reverse => None,
        }
    }

    fn is_reverse(&self) -> bool {
        matches!(self, Self::Reverse)
    }
}

impl PylonStartupPlan {
    pub(crate) fn from_args(args: &Args) -> Result<Self> {
        Self::from_args_and_env(args, &|name| std::env::var(name).ok())
    }

    pub(crate) fn from_args_and_env(
        args: &Args,
        lookup: &impl Fn(&str) -> Option<String>,
    ) -> Result<Self> {
        let inference_ready_timeout = lookup(INFERENCE_READY_TIMEOUT_ENV);
        Self::build(args, inference_ready_timeout.as_deref(), lookup)
    }

    #[cfg(test)]
    fn from_args_and_inference_ready_timeout(
        args: &Args,
        inference_ready_timeout: Option<&str>,
    ) -> Result<Self> {
        Self::build(args, inference_ready_timeout, &|name| {
            std::env::var(name).ok()
        })
    }

    fn build(
        args: &Args,
        inference_ready_timeout: Option<&str>,
        lookup: &impl Fn(&str) -> Option<String>,
    ) -> Result<Self> {
        let model_initialization = model_initialization_from_args(args)?;
        let model_source = model_source_from_args(args)?;
        let (startup_health_wait, ignored_inference_ready_timeout) =
            resolve_startup_health_wait(args.upstream_health_wait_ms, inference_ready_timeout);
        let (readiness_gate, unchecked_readiness_protocol) = readiness_gate_from_args(args)?;
        Ok(Self {
            upstream: normalize_base_url(&args.upstream_http_base_url),
            cluster_id: effective_cluster_id(args),
            model_source,
            pylon_retry: pylon_retry_config_from_args(args)?,
            queue_mismatch_retry: pylon_queue_mismatch_retry_config_from_args(args)?,
            upstream_backend: args.pylon_upstream_backend,
            priority_ceiling: args.pylon_priority_ceiling,
            first_output_timeout: Duration::from_millis(args.pylon_first_output_timeout_ms),
            output_chunk_timeout: Duration::from_millis(args.pylon_output_chunk_timeout_ms),
            model_initialization,
            bringup: BringupConfig {
                enabled: !args.disable_bringup,
                active_canary_interval: Duration::from_millis(args.active_canary_interval_ms),
                canary_timeout: Duration::from_millis(args.bringup_canary_timeout_ms),
                canary_max_generation_threshold: args.canary_max_generation_threshold,
            },
            request_quality_monitor: request_quality_monitor_config_from_args(args),
            force_chat_completions_include_usage: args.force_chat_completions_include_usage,
            output_token_calibration: args.output_token_calibration,
            health_paths: UpstreamHealthPaths::new(args.upstream_health_paths.clone()),
            readiness_gate,
            unchecked_readiness_protocol,
            startup_health_wait,
            ignored_inference_ready_timeout,
            metrics_addr: format!("{}:{}", args.metrics_host, args.metrics_port).parse()?,
            auth_token_provider: auth_token_provider_from_args(args),
            backend_tunnel: BackendTunnelStartup::from_args(args, lookup)?,
            tls_reload_interval: stargate_tls::DEFAULT_TLS_RELOAD_INTERVAL,
        })
    }

    pub(crate) fn direct_tunnel_listen_addr(&self) -> Option<SocketAddr> {
        self.backend_tunnel.direct_listen_addr()
    }

    #[cfg(test)]
    pub(crate) fn static_model_ids(&self) -> Option<&BTreeSet<String>> {
        match &self.model_source {
            ModelSource::Static(model_ids) => Some(model_ids),
            ModelSource::Discovered(_) => None,
        }
    }
}

/// Returns the gate, or the declared protocol when it is not HTTP and the gate
/// stays off. Values are only parsed when the gate is on, so a malformed
/// health setting cannot stop a Pylon that does not use it.
fn readiness_gate_from_args(args: &Args) -> Result<(Option<ReadinessGate>, Option<String>)> {
    if !args.readiness_gate {
        return Ok((None, None));
    }
    let protocol = non_empty(&args.readiness_health_protocol).unwrap_or("http");
    if !protocol.eq_ignore_ascii_case("http") {
        return Ok((None, Some(protocol.to_string())));
    }
    let path = non_empty(&args.readiness_health_path).unwrap_or_default();
    let port = non_empty(&args.readiness_health_port)
        .map(|port| {
            port.parse::<u16>()
                .with_context(|| format!("invalid readiness health port {port:?}"))
        })
        .transpose()?
        .filter(|port| *port != 0);
    let expected_status = non_empty(&args.readiness_health_expected_status)
        .map(|status| {
            status
                .parse::<u16>()
                .with_context(|| format!("invalid readiness health status {status:?}"))
        })
        .transpose()?
        .filter(|status| *status != 0)
        .unwrap_or(DEFAULT_READINESS_HEALTH_STATUS);
    let timeout = non_empty(&args.readiness_health_timeout)
        .map(|timeout| {
            parse_iso8601_duration(timeout)
                .with_context(|| format!("invalid readiness health timeout {timeout:?}"))
        })
        .transpose()?
        .filter(|timeout| !timeout.is_zero());
    let mut gate = ReadinessGate::new(
        &normalize_base_url(&args.upstream_http_base_url),
        path,
        port,
        expected_status,
    )?;
    if let Some(timeout) = timeout {
        gate = gate.with_timeout(timeout);
    }
    Ok((Some(gate), None))
}

/// Parses the time-based ISO-8601 durations that the control plane sends, such
/// as `PT10S`, `PT1M30S`, or `PT0.5S`.
fn parse_iso8601_duration(value: &str) -> Option<Duration> {
    let mut rest = value.strip_prefix("PT").filter(|rest| !rest.is_empty())?;
    let mut seconds = 0.0;
    for (unit, unit_seconds) in [('H', 3600.0), ('M', 60.0), ('S', 1.0)] {
        if let Some((number, tail)) = rest.split_once(unit) {
            let is_number = !number.is_empty()
                && number
                    .chars()
                    .all(|c| c.is_ascii_digit() || (unit == 'S' && c == '.'));
            if !is_number {
                return None;
            }
            seconds += number.parse::<f64>().ok()? * unit_seconds;
            rest = tail;
        }
    }
    if !rest.is_empty() {
        return None;
    }
    Duration::try_from_secs_f64(seconds).ok()
}

fn non_empty(value: &Option<String>) -> Option<&str> {
    value
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())
}

fn resolve_startup_health_wait(
    flag_ms: Option<u64>,
    inference_ready_timeout: Option<&str>,
) -> (Duration, Option<String>) {
    if let Some(ms) = flag_ms {
        return (Duration::from_millis(ms), None);
    }
    match inference_ready_timeout.filter(|value| !value.is_empty()) {
        None => (DEFAULT_STARTUP_HEALTH_WAIT, None),
        Some(value) => match parse_go_duration(value) {
            Some(wait) if !wait.is_zero() => (wait, None),
            // NVCA renders an unset WorkerStartupTimeout as "0s".
            Some(_) => (DEFAULT_STARTUP_HEALTH_WAIT, None),
            None => (DEFAULT_STARTUP_HEALTH_WAIT, Some(value.to_string())),
        },
    }
}

fn parse_go_duration(value: &str) -> Option<Duration> {
    let value = value.strip_prefix('+').unwrap_or(value);
    if value.is_empty() {
        return None;
    }
    if value == "0" {
        return Some(Duration::ZERO);
    }
    let mut rest = value;
    let mut total_nanos: u128 = 0;
    while !rest.is_empty() {
        let number_len = rest
            .find(|c: char| !c.is_ascii_digit() && c != '.')
            .unwrap_or(rest.len());
        let (number, tail) = rest.split_at(number_len);
        let unit_len = tail
            .find(|c: char| c.is_ascii_digit() || c == '.')
            .unwrap_or(tail.len());
        let (unit, tail) = tail.split_at(unit_len);
        let unit_nanos: u128 = match unit {
            "ns" => 1,
            "us" | "\u{b5}s" | "\u{3bc}s" => 1_000,
            "ms" => 1_000_000,
            "s" => 1_000_000_000,
            "m" => 60_000_000_000,
            "h" => 3_600_000_000_000,
            _ => return None,
        };
        let (whole, fraction) = number.split_once('.').unwrap_or((number, ""));
        if whole.is_empty() && fraction.is_empty() {
            return None;
        }
        let whole: u128 = if whole.is_empty() {
            0
        } else {
            whole.parse().ok()?
        };
        let mut nanos = whole.checked_mul(unit_nanos)?;
        let mut scale = unit_nanos;
        for digit in fraction.chars() {
            scale /= 10;
            nanos = nanos.checked_add(u128::from(digit.to_digit(10)?) * scale)?;
        }
        total_nanos = total_nanos.checked_add(nanos)?;
        rest = tail;
    }
    u64::try_from(total_nanos).ok().map(Duration::from_nanos)
}

/// Kubernetes pod UID, when the pod spec exposes it through the downward API.
const POD_UID_ENV: &str = "POD_UID";
/// Hostname as Kubernetes sets it in every container (the pod name).
const HOSTNAME_ENV: &str = "HOSTNAME";

// D-SEC-08 (SRD PSA-13), D-SEC-03 (SRD PSA-02, PSA-06): the projected-token path is chosen by
// configuration, both files or neither, and never together with the legacy credentials or
// transports.
/// The projected-token pool path, when `--l2-pool-config` and `--l2-token-file` are both set;
/// `None` (the legacy path) when neither and no other `--l2-*` option is set. Reads the
/// declaration and the trust bundle, so a bad file fails startup.
fn pool_path_from_args(
    args: &Args,
    lookup: &impl Fn(&str) -> Option<String>,
) -> Result<Option<PoolPathStartup>> {
    let pool_config = non_empty(&args.l2_pool_config);
    let token_file = non_empty(&args.l2_token_file);
    let seeds: Vec<&str> = args
        .l2_seeds
        .iter()
        .map(|seed| seed.trim())
        .filter(|seed| !seed.is_empty())
        .collect();
    let discovery_seed = non_empty(&args.l2_discovery_seed);
    let (pool_config, token_file) = match (pool_config, token_file) {
        (None, None) => {
            ensure!(
                seeds.is_empty()
                    && discovery_seed.is_none()
                    && non_empty(&args.l2_replica_id).is_none()
                    && non_empty(&args.l2_feed_listen).is_none()
                    && non_empty(&args.l2_feed_cert_path).is_none()
                    && non_empty(&args.l2_feed_key_path).is_none()
                    && non_empty(&args.l2_feed_relay_account).is_none()
                    && non_empty(&args.l2_feed_static_token_file).is_none()
                    && non_empty(&args.l2_session_header).is_none(),
                "--l2-seed, --l2-discovery-seed, --l2-replica-id, --l2-feed-* and \
                 --l2-session-header need --l2-pool-config and --l2-token-file"
            );
            return Ok(None);
        }
        (Some(pool_config), Some(token_file)) => (pool_config, token_file),
        _ => bail!(
            "--l2-pool-config (PYLON_L2_POOL_CONFIG) and --l2-token-file (PYLON_L2_TOKEN_FILE) \
             must be set together"
        ),
    };
    ensure!(
        args.auth_token.is_none() && args.auth_token_file.is_none(),
        "the L2 pool path authenticates with --l2-token-file; --auth-token and \
         --auth-token-file (worker tokens) are for the legacy registration path"
    );
    ensure!(
        args.tunnel_protocol == TunnelTransportProtocol::RawQuic,
        "the L2 pool path uses raw QUIC; --tunnel-protocol {} is for the legacy registration path",
        args.tunnel_protocol
    );
    ensure!(
        seeds.is_empty() || discovery_seed.is_none(),
        "--l2-discovery-seed follows the environment's replica list; --l2-seed lists replicas \
         by hand: set one of them, not both"
    );
    ensure!(
        !seeds.is_empty() || discovery_seed.is_some(),
        "the L2 pool path needs --l2-discovery-seed (the environment's seed), or --l2-seed"
    );
    // D-SEC-02 (SRD SEC-L2-02, PSA-01): the trust is explicit, as on the Dynamo frontend. The CA
    // bundle is a file, read now and re-read when it changes, so a rotated L2 CA needs no restart.
    let tls = match (non_empty(&args.tls_cert_path), args.quic_insecure) {
        (Some(path), false) => TlsTrust::from_pem_file(path)
            .with_context(|| format!("load the L2 trust bundle from {path}"))?,
        (None, true) => TlsTrust::InsecureSkipVerify,
        (Some(_), true) => bail!(
            "the L2 pool path takes --tls-cert-path (the L2 CA bundle) or --quic-insecure, not both"
        ),
        (None, false) => bail!(
            "the L2 pool path needs --tls-cert-path (the L2 CA bundle), or --quic-insecure for \
             local development"
        ),
    };
    let replicas = match discovery_seed {
        Some(seed) => {
            PoolReplicas::Discovery(Box::new(discovery_from_args(args, seed, token_file)?))
        }
        None => PoolReplicas::Seeds(
            seeds
                .into_iter()
                .map(|seed| {
                    // D-PXY-01 (SRD PXY-01): the replica's name is its SNI; an IP or localhost
                    // dials with `stargate`, as Pylon's legacy `derive_sni`.
                    let target = match seed.split_once('=') {
                        Some((addr, name)) => ReplicaTarget::new(addr.trim(), name.trim()),
                        None => ReplicaTarget::from_dial_addr(seed),
                    };
                    target
                        .validate()
                        .with_context(|| format!("invalid --l2-seed {seed:?}"))?;
                    Ok(target)
                })
                .collect::<Result<Vec<_>>>()?,
        ),
    };
    let feed = feed_from_args(args, lookup)?;
    let replica_id = replica_id_from_args(args, lookup, feed.is_some())?;
    // D-PXY-08 (SRD PXY-14): the session header, checked.
    let session_header = non_empty(&args.l2_session_header)
        .map(|name| {
            SessionHeader::parse(name)
                .map_err(|reason| anyhow::anyhow!("invalid --l2-session-header: {reason}"))
        })
        .transpose()?;
    // D-PRL-02 (SRD PRL-02, DSC-07): a file that does not exist yet, in a directory that does (a
    // ConfigMap volume without the key: an operator withdrew the pool, or has not written the
    // declaration yet), starts the replica withdrawn. A missing directory (a mistyped path, a
    // volume that was never mounted) and an invalid file fail startup, as in the Dynamo frontend.
    let declaration_path = std::path::Path::new(pool_config);
    let declaration = match load_pool_declaration(declaration_path, &replica_id) {
        Ok(declaration) => Some(declaration),
        Err(error) if error.is_not_found() && is_directory(declaration_dir(declaration_path)) => {
            None
        }
        Err(error) if error.is_not_found() => {
            let dir = declaration_dir(declaration_path);
            return Err(anyhow::Error::from(error).context(format!(
                "the directory {} of --l2-pool-config {pool_config} does not exist: a mistyped \
                 path, or a volume that is not mounted",
                dir.display()
            )));
        }
        Err(error) => return Err(error.into()),
    };
    Ok(Some(PoolPathStartup {
        declaration_path: pool_config.to_owned(),
        declaration,
        token_file: token_file.to_owned(),
        replicas,
        replica_id,
        tls,
        // D-SEC-03 (SRD PSA-06): 0 turns rotation off.
        token_rotation_check: (args.l2_token_rotation_check_ms > 0)
            .then(|| Duration::from_millis(args.l2_token_rotation_check_ms)),
        feed,
        session_header,
    }))
}

/// The address the feed binds when `--l2-feed-listen` is a bare port.
const DEFAULT_FEED_HOST: [u8; 4] = [0, 0, 0, 0];

// D-PXY-15 (SRD PXY-07, PRL-07, PRL-10), D-SEC-02 (SRD SEC-L2-02), D-SEC-05 (SRD PSA-10): the feed
// port, all four settings or none, and who may read it.
/// The feed settings, checked and with the certificate read; `None` when none is set. Fails when
/// only some are set, when the address, the account, the certificate or the key does not parse,
/// a file cannot be read, or (without `--l2-feed-static-token-file`) Pylon is not in a
/// Kubernetes pod whose cluster CA it can read for the TokenReview API.
fn feed_from_args(
    args: &Args,
    lookup: &impl Fn(&str) -> Option<String>,
) -> Result<Option<FeedStartup>> {
    let static_token_file = non_empty(&args.l2_feed_static_token_file);
    let (listen, cert_path, key_path, account) = match (
        non_empty(&args.l2_feed_listen),
        non_empty(&args.l2_feed_cert_path),
        non_empty(&args.l2_feed_key_path),
        non_empty(&args.l2_feed_relay_account),
    ) {
        (None, None, None, None) => {
            ensure!(
                static_token_file.is_none(),
                "--l2-feed-static-token-file needs the accounting feed (--l2-feed-listen, \
                 --l2-feed-cert-path, --l2-feed-key-path, --l2-feed-relay-account)"
            );
            return Ok(None);
        }
        (Some(listen), Some(cert), Some(key), Some(account)) => (listen, cert, key, account),
        _ => bail!(
            "the L2 accounting feed needs all of --l2-feed-listen (PYLON_L2_FEED_LISTEN), \
             --l2-feed-cert-path (PYLON_L2_FEED_CERT_PATH), --l2-feed-key-path \
             (PYLON_L2_FEED_KEY_PATH) and --l2-feed-relay-account (PYLON_L2_FEED_RELAY_ACCOUNT), \
             or none"
        ),
    };
    let listen_addr = match listen.parse::<u16>() {
        Ok(port) => SocketAddr::from((DEFAULT_FEED_HOST, port)),
        Err(_) => listen.parse().with_context(|| {
            format!("--l2-feed-listen must be a port or a socket address, not {listen:?}")
        })?,
    };
    let relay_account = account
        .parse::<ServiceAccountName>()
        .map_err(|error| anyhow::anyhow!("invalid --l2-feed-relay-account {account:?}: {error}"))?;
    // D-SEC-02 (SRD SEC-L2-02), D-PXY-15 (SRD PXY-07): the feed certificate and key are files,
    // read now and re-read when they change, so a renewed certificate needs no restart.
    let tls = FeedServerTls::from_files(cert_path, key_path)
        .with_context(|| format!("the L2 feed certificate {cert_path} or key {key_path}"))?;
    let (validator, static_token): (Arc<dyn FeedTokenValidator>, bool) = match static_token_file {
        Some(path) => {
            let token = std::fs::read_to_string(path)
                .with_context(|| format!("load --l2-feed-static-token-file {path}"))?;
            let token = token.trim();
            ensure!(
                !token.is_empty(),
                "--l2-feed-static-token-file {path} is empty"
            );
            (
                Arc::new(StaticTokenValidator::new().with_token(token, relay_account.clone())),
                true,
            )
        }
        // D-PXY-15 (SRD PXY-07): production checks the relay's token with the API server.
        None => (
            Arc::new(
                TokenReviewValidator::from_env(
                    lookup,
                    std::path::Path::new(IN_CLUSTER_CA_PATH),
                    std::path::Path::new(IN_CLUSTER_TOKEN_PATH),
                )
                .context(
                    "the L2 accounting feed checks the relay's token with the Kubernetes \
                     TokenReview API (or --l2-feed-static-token-file for local development)",
                )?,
            ),
            false,
        ),
    };
    Ok(Some(FeedStartup {
        listen_addr,
        tls,
        relay_account,
        validator,
        static_token,
    }))
}

// D-PXY-15 (SRD PXY-07, PRL-07): the relay's roster keys on the pod UID, and its feed client
// refuses a proxy whose replica ID is another one.
/// The replica ID: `--l2-replica-id`, else `POD_UID`, else `HOSTNAME`, else
/// `--inference-server-id`. With the feed (`with_feed`) it must be `POD_UID`: `POD_UID` must be
/// set, and `--l2-replica-id`, when set, must equal it.
fn replica_id_from_args(
    args: &Args,
    lookup: &impl Fn(&str) -> Option<String>,
    with_feed: bool,
) -> Result<String> {
    let explicit = non_empty(&args.l2_replica_id).map(str::to_owned);
    let pod_uid = nonblank_env(lookup, POD_UID_ENV);
    if with_feed {
        let Some(pod_uid) = pod_uid else {
            bail!(
                "the L2 accounting feed needs the pod UID as this replica's ID: set {POD_UID_ENV} \
                 from the downward API (metadata.uid); the Pylon relay keys its roster on the \
                 EndpointSlice's targetRef.uid, so a Pylon known by another ID is never read"
            );
        };
        if let Some(explicit) = explicit
            && explicit != pod_uid
        {
            bail!(
                "--l2-replica-id {explicit:?} is not {POD_UID_ENV} {pod_uid:?}: with the L2 \
                 accounting feed the replica ID is the pod UID (the Pylon relay's roster key)"
            );
        }
        return Ok(pod_uid);
    }
    Ok(explicit
        .or(pod_uid)
        .or_else(|| nonblank_env(lookup, HOSTNAME_ENV))
        .unwrap_or_else(|| args.inference_server_id.clone()))
}

// D-SEC-02 (SRD SEC-L2-02, PSA-01): the pool side's production configuration check.
/// The development-only settings `--production-config-check` refuses, in words for the error:
/// `--quic-insecure` (either path); on the pool path a plaintext `http://` discovery seed, the
/// development feed token, and a replica ID that is not this pod's UID. `lookup` is the
/// environment (`POD_UID`).
///
/// The list is the Dynamo frontend's (`--l2-production-config-check`: an http seed, insecure
/// TLS, no pool token, a replica ID that is not the pod UID) plus the development feed token,
/// which only Pylon has. The pool token is required by the pool path itself. Like the Dynamo
/// frontend's, the check does not refuse:
/// - `--l2-seed`: a fixed Stargate replica is dialed with TLS verified against the L2 CA (it is
///   unverified only with `--quic-insecure`, which is refused); a fixed list is an operational
///   choice, not an insecure link;
/// - a pool path without the feed: Stargate then sees no load for the replica, a degraded pool,
///   not an insecure link (startup warns).
pub(crate) fn production_config_violations(
    args: &Args,
    plan: &PylonStartupPlan,
    lookup: &impl Fn(&str) -> Option<String>,
) -> Vec<String> {
    let mut violations = Vec::new();
    if args.quic_insecure {
        violations.push(
            "--quic-insecure (STARGATE_QUIC_INSECURE) skips the verification of Stargate's \
             certificate (TLS InsecureSkipVerify)"
                .to_owned(),
        );
    }
    if let Some(pool) = plan.backend_tunnel.pool() {
        if let Some(seed) = pool.plaintext_discovery_seed() {
            violations.push(format!(
                "--l2-discovery-seed (PYLON_L2_DISCOVERY_SEED) {seed} is plaintext http: the pool \
                 token would be sent without TLS"
            ));
        }
        if pool.feed.as_ref().is_some_and(|feed| feed.static_token) {
            violations.push(
                "--l2-feed-static-token-file (PYLON_L2_FEED_STATIC_TOKEN_FILE) accepts a fixed \
                 token on the accounting feed instead of the Kubernetes TokenReview API"
                    .to_owned(),
            );
        }
        if let Some(violation) = replica_id_violation(non_empty(&args.l2_replica_id), lookup) {
            violations.push(violation);
        }
    }
    violations
}

// D-SEC-02 (SRD SEC-L2-02, PSA-01), D-PXY-15 (SRD PXY-07, PRL-07): the relay's roster and
// Stargate's join key on the pod UID.
/// Why the replica ID is not this pod's UID, if it is not: neither `POD_UID` nor
/// `--l2-replica-id` set (the ID falls back to the hostname), an explicit ID other than
/// `POD_UID`, or an ID that is not a UUID (the Dynamo frontend's rule).
fn replica_id_violation(
    explicit: Option<&str>,
    lookup: &impl Fn(&str) -> Option<String>,
) -> Option<String> {
    let pod_uid = nonblank_env(lookup, POD_UID_ENV);
    match (explicit, pod_uid.as_deref()) {
        (None, None) => Some(format!(
            "no pod UID: neither {POD_UID_ENV} nor --l2-replica-id (PYLON_L2_REPLICA_ID) is set, so \
             the replica ID falls back to the hostname; set {POD_UID_ENV} from the downward API \
             (metadata.uid)"
        )),
        (Some(id), Some(pod_uid)) if id != pod_uid => Some(format!(
            "--l2-replica-id (PYLON_L2_REPLICA_ID) {id:?} is not this pod's UID ({POD_UID_ENV} \
             {pod_uid:?}): the Pylon relay keys its roster on the pod UID"
        )),
        (Some(id), _) | (None, Some(id)) => uuid::Uuid::try_parse(id).is_err().then(|| {
            format!(
                "the replica ID {id:?} is not a pod UID (a UUID): set {POD_UID_ENV} or \
                 --l2-replica-id (PYLON_L2_REPLICA_ID) from the downward API (metadata.uid)"
            )
        }),
    }
}

/// Fails startup when `--production-config-check` is set and a development-only setting is
/// present, naming every violation.
fn check_production_config(
    args: &Args,
    plan: &PylonStartupPlan,
    lookup: &impl Fn(&str) -> Option<String>,
) -> Result<()> {
    if !args.production_config_check {
        return Ok(());
    }
    let violations = production_config_violations(args, plan, lookup);
    if violations.is_empty() {
        return Ok(());
    }
    bail!(
        "production configuration check failed:\n- {}",
        violations.join("\n- ")
    )
}

/// The directory the declaration file is in (the current directory for a bare file name): a
/// ConfigMap volume's mount point exists even when the declaration's key is absent.
fn declaration_dir(path: &std::path::Path) -> &std::path::Path {
    match path.parent() {
        Some(dir) if !dir.as_os_str().is_empty() => dir,
        _ => std::path::Path::new("."),
    }
}

fn is_directory(path: &std::path::Path) -> bool {
    std::fs::metadata(path).is_ok_and(|metadata| metadata.is_dir())
}

// D-DSC-02 (SRD DSC-02), D-SEC-02 (SRD SEC-L2-02, PSA-01), D-SEC-03 (SRD PSA-02): the one
// environment seed, read with the pool token over TLS verified against the L2 CA.
/// The discovery follower for `--l2-discovery-seed`: the pool token from `token_file`, and the
/// seed's certificate verified against `--grpc-tls-ca-cert-path` (the legacy path's gRPC CA
/// option), else the L2 CA bundle of `--tls-cert-path` (which also signs the seed's
/// certificate, D-SEC-02), else the platform roots. An `http://` seed uses no TLS (development;
/// warned about at startup).
fn discovery_from_args(args: &Args, seed: &str, token_file: &str) -> Result<DiscoveryConfig> {
    let mut config = DiscoveryConfig::new(seed);
    config.token = Some(TokenProvider::File(token_file.into()));
    let ca_path = non_empty(&args.grpc_tls_ca_cert_path).or(non_empty(&args.tls_cert_path));
    if let Some(path) = ca_path {
        let pem = std::fs::read(path)
            .with_context(|| format!("load the L2 discovery trust bundle from {path}"))?;
        config.trust = SeedTrust::from_pem(&pem)
            .with_context(|| format!("parse the L2 discovery trust bundle from {path}"))?;
    }
    config
        .validate()
        .with_context(|| format!("invalid --l2-discovery-seed {seed:?}"))?;
    Ok(config)
}

fn nonblank_env(lookup: &impl Fn(&str) -> Option<String>, name: &str) -> Option<String> {
    lookup(name)
        .map(|value| value.trim().to_owned())
        .filter(|value| !value.is_empty())
}

fn auth_token_provider_from_args(args: &Args) -> Option<Arc<AuthTokenProvider>> {
    match (&args.auth_token, &args.auth_token_file) {
        (Some(token), _) => Some(Arc::new(AuthTokenProvider::Static(token.clone()))),
        (None, Some(path)) => Some(Arc::new(AuthTokenProvider::File(path.clone().into()))),
        (None, None) => None,
    }
}

fn model_source_from_args(args: &Args) -> Result<ModelSource> {
    ensure!(
        args.model_name
            .iter()
            .all(|model_id| !model_id.trim().is_empty()),
        "model names must be non-empty"
    );
    ensure!(
        args.model_discovery_poll_interval_ms > 0,
        "model discovery poll interval must be greater than zero"
    );
    ensure!(
        args.model_discovery_request_timeout_ms > 0,
        "model discovery request timeout must be greater than zero"
    );
    let model_ids = args.model_name.iter().cloned().collect::<BTreeSet<_>>();
    Ok(if model_ids.is_empty() {
        ModelSource::Discovered(ModelDiscoveryConfig {
            provider: args.model_discovery_provider,
            poll_interval: Duration::from_millis(args.model_discovery_poll_interval_ms),
            request_timeout: Duration::from_millis(args.model_discovery_request_timeout_ms),
        })
    } else {
        ModelSource::Static(model_ids)
    })
}

/// How this Pylon reaches Stargate: the legacy gRPC registration (with its direct or reverse
/// tunnels) or the L2 pool proxy. Exactly one runs (D-SEC-08).
enum StargateLink {
    Registration(InferenceServerRegistrationClient),
    Pool(Box<PoolProxyHandle>),
}

impl StargateLink {
    async fn wait_for_exit(&mut self) -> TaskExit {
        match self {
            Self::Registration(client) => client.wait_for_exit().await,
            Self::Pool(pool) => pool.wait_for_exit().await,
        }
    }

    fn task_name(&self) -> &'static str {
        match self {
            Self::Registration(_) => "registration session",
            Self::Pool(_) => "L2 pool proxy",
        }
    }

    /// Drains and stops the link, returning what the drain did. The pool path keeps Pylon's
    /// drain timing and `DrainCounters` (D-PXY-06).
    async fn shutdown(self) -> Option<DrainSummary> {
        match self {
            Self::Registration(mut client) => client.shutdown().await,
            Self::Pool(pool) => pool.shutdown().await,
        }
    }
}

struct RunningPylon {
    inference_server_id: String,
    stargate_link: StargateLink,
    engine_stats_stream: Option<RunningEngineStatsStream>,
    stats_collector: StatsCollectorHandle,
    model_lifecycle: ModelLifecycleHandle,
    metrics_server: MetricsServerHandle,
    tunnel: Option<QuicHttpTunnelHandle>,
    registration_inference_server_url: String,
    initial_model_ids: Vec<String>,
}

struct RunningEngineStatsStream {
    mode: EngineStatsStreamMode,
    handle: EngineStatsStreamHandle,
}

impl RunningPylon {
    async fn run_until_shutdown<S>(mut self, signal: S) -> Result<()>
    where
        S: Future<Output = std::io::Result<&'static str>>,
    {
        tokio::pin!(signal);
        loop {
            let mut collector_was_critical = false;
            let error = tokio::select! {
                result = signal.as_mut() => {
                    let result = result.context("failed to receive pylon termination signal");
                    if let Ok(signal) = &result {
                        info!(signal, "received shutdown signal");
                    }
                    if let Some(error) = self
                        .shutdown_reporting_collector_panic(ShutdownCause::Signal)
                        .await
                    {
                        error!(error = %error, "critical pylon task exited");
                        return Err(error);
                    }
                    return result.map(|_| ());
                }
                result = self.stargate_link.wait_for_exit() => critical_task_exit_error(self.stargate_link.task_name(), result),
                result = async {
                    match self.engine_stats_stream.as_mut() {
                        Some(stream) => stream.handle.wait_for_exit().await,
                        None => std::future::pending().await,
                    }
                } => {
                    if engine_stats_exit_is_expected(
                        self.engine_stats_stream.as_ref().map(|stream| stream.mode),
                        &result,
                    ) {
                        info!("auto engine stats stream completed after enabling fallback");
                        self.engine_stats_stream = None;
                        continue;
                    }
                    critical_task_exit_error("engine stats stream", result)
                }
                result = self.stats_collector.wait_for_exit() => {
                    collector_was_critical = true;
                    critical_task_exit_error("stats collector", result)
                }
                result = async {
                    self.model_lifecycle.wait_for_exit().await
                } => critical_task_exit_error("model lifecycle supervisor", result),
                result = self.metrics_server.wait_for_exit() => critical_task_exit_error("metrics server", result),
                result = async {
                    match self.tunnel.as_mut() {
                        Some(tunnel) => tunnel.wait_for_exit().await,
                        None => std::future::pending().await,
                    }
                } => {
                    critical_task_exit_error("direct tunnel accept loop", result)
                }
            };
            error!(error = %error, "critical pylon task exited");
            let collector_error = self
                .shutdown_reporting_collector_panic(ShutdownCause::CriticalTaskExit)
                .await;
            return Err(finish_critical_task_shutdown(
                error,
                collector_error,
                collector_was_critical,
            ));
        }
    }

    #[cfg(test)]
    async fn shutdown(self, cause: ShutdownCause) {
        let _ = self.shutdown_reporting_collector_panic(cause).await;
    }

    /// Stops every task and returns a collector panic that was not already reported.
    async fn shutdown_reporting_collector_panic(
        self,
        cause: ShutdownCause,
    ) -> Option<anyhow::Error> {
        let Self {
            inference_server_id,
            stargate_link,
            engine_stats_stream,
            stats_collector,
            model_lifecycle,
            metrics_server,
            tunnel,
            ..
        } = self;
        // Requests that arrive during the registration drain need admitted
        // model generations, so the model lifecycle stops only after it.
        if let Some(summary) = stargate_link.shutdown().await {
            log_drain_summary(&inference_server_id, cause, &summary);
        }
        let (_, stats_collector, ..) = tokio::join!(
            async move {
                if let Some(stream) = engine_stats_stream {
                    stream.handle.shutdown().await;
                }
            },
            stats_collector.shutdown_reporting_panic(),
            model_lifecycle.shutdown(),
            metrics_server.shutdown(),
            async move {
                if let Some(tunnel) = tunnel {
                    tunnel.shutdown().await;
                }
            },
        );
        stats_collector.err()
    }
}

fn finish_critical_task_shutdown(
    error: anyhow::Error,
    collector_error: Option<anyhow::Error>,
    collector_was_critical: bool,
) -> anyhow::Error {
    if !collector_was_critical && let Some(collector_error) = collector_error {
        error!(error = %collector_error, "critical pylon task exited during shutdown");
    }
    error
}

/// What started Pylon's shutdown, for the drain summary.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ShutdownCause {
    Signal,
    CriticalTaskExit,
}

impl ShutdownCause {
    fn as_str(self) -> &'static str {
        match self {
            Self::Signal => "signal",
            Self::CriticalTaskExit => "critical_task_exit",
        }
    }
}

/// Logs one line per drain: `info` when every request finished, `warn` when
/// the drain timeout cut some off.
fn log_drain_summary(inference_server_id: &str, cause: ShutdownCause, summary: &DrainSummary) {
    let duration_ms = u64::try_from(summary.duration.as_millis()).unwrap_or(u64::MAX);
    let drain_timeout_ms = u64::try_from(summary.drain_timeout.as_millis()).unwrap_or(u64::MAX);
    if summary.cut_off == 0 {
        info!(
            inference_server_id,
            cause = cause.as_str(),
            outcome = summary.outcome(),
            requests_in_flight_at_start = summary.in_flight_at_start,
            requests_accepted = summary.accepted,
            requests_completed = summary.completed,
            requests_cut_off = summary.cut_off,
            duration_ms,
            drain_timeout_ms,
            "pylon drain finished"
        );
    } else {
        warn!(
            inference_server_id,
            cause = cause.as_str(),
            outcome = summary.outcome(),
            requests_in_flight_at_start = summary.in_flight_at_start,
            requests_accepted = summary.accepted,
            requests_completed = summary.completed,
            requests_cut_off = summary.cut_off,
            duration_ms,
            drain_timeout_ms,
            "pylon drain finished"
        );
    }
}

fn critical_task_exit_error(name: &'static str, result: TaskExit) -> anyhow::Error {
    match result {
        Ok(()) => anyhow::anyhow!("{name} exited unexpectedly"),
        Err(error) => anyhow::anyhow!("{name} failed: {error}"),
    }
}

fn engine_stats_exit_is_expected(mode: Option<EngineStatsStreamMode>, result: &TaskExit) -> bool {
    mode == Some(EngineStatsStreamMode::Auto) && result.is_ok()
}

async fn start_pylon_runtime(args: &Args, plan: &PylonStartupPlan) -> Result<RunningPylon> {
    let grpc_tls_ca_cert_pem = load_grpc_tls_ca_cert(args)?;
    let metrics = PylonMetrics::new()?;
    metrics.observe_target_info(
        env!("CARGO_PKG_VERSION"),
        env!("CARGO_PKG_NAME"),
        option_env!("GIT_COMMIT_HASH")
            .or(option_env!("GIT_COMMIT_SHA"))
            .unwrap_or(""),
    );
    let readiness = StartupReadiness::default();
    let metrics_server =
        start_metrics_server(plan.metrics_addr, metrics.registry(), readiness.clone()).await?;
    let stats_config = stats_collector_config_from_args(args, &plan.upstream);
    let (runtime_state, request_observation_rx) = PylonRuntimeState::observed(
        InferenceServerStatus::Active,
        &[],
        stats_config.observation_channel_capacity,
        Some(metrics.clone()),
    );
    let runtime_state = if plan.output_token_calibration == OutputTokenCalibrationMode::SinglePylon
    {
        info!(
            cluster_id = %plan.cluster_id,
            "enabling output-token calibration under the single-Pylon deployment assertion"
        );
        runtime_state.with_single_pylon_output_token_calibration()
    } else {
        runtime_state
    };
    let (engine_stats_stream, stats_update_rx) = start_engine_stats_runtime(
        args,
        plan,
        metrics.clone(),
        &stats_config,
        runtime_state.clone(),
    )
    .unzip();
    let stats_collector = start_stats_collector_with_engine_stats(
        stats_config,
        request_observation_rx,
        stats_update_rx,
        runtime_state.clone(),
    );
    // The direct tunnel serves an identity, so it loads through a reloader. Other
    // modes only read the certificate as a trust bundle, which does not reload yet.
    let server_identity_reloader = if plan.direct_tunnel_listen_addr().is_some() {
        match (&args.tls_cert_path, &args.tls_key_path) {
            (Some(cert_path), Some(key_path)) => Some(
                stargate_tls::ServerIdentityReloader::load(cert_path.into(), key_path.into())
                    .context("load initial Pylon TLS server identity")?,
            ),
            (None, None) => None,
            (Some(_), None) => anyhow::bail!("--tls-key-path is required with --tls-cert-path"),
            (None, Some(_)) => anyhow::bail!("--tls-cert-path is required with --tls-key-path"),
        }
    } else {
        None
    };
    // Take the served pair from the reloader that validated and owns it. Two
    // independent reads could straddle a rotation, which would leave the
    // reloader treating the served identity as already current and never
    // installing the replacement.
    let (tls_cert_pem, tls_key_pem) = match server_identity_reloader
        .as_ref()
        .map(stargate_tls::ServerIdentityReloader::current_identity)
    {
        Some(stargate_tls::ServerTlsIdentity::Provided { cert_pem, key_pem }) => {
            (Some(cert_pem.clone()), Some(key_pem.clone()))
        }
        // Other modes read the certificate only as an outbound trust bundle.
        Some(stargate_tls::ServerTlsIdentity::SelfSigned) | None => (
            args.tls_cert_path.as_ref().map(std::fs::read).transpose()?,
            None,
        ),
    };
    let forwarding =
        tunnel_forwarding_config_from_plan(plan, runtime_state.clone(), metrics.clone());
    let tunnel = start_direct_tunnel_from_plan(
        args,
        plan,
        &forwarding,
        tls_cert_pem.as_deref(),
        tls_key_pem,
        server_identity_reloader,
    )
    .await?;
    // Without --cluster-id the cluster is this Pylon's own inference server ID,
    // so it is the cluster's only Pylon.
    if args.cluster_id.is_some()
        && matches!(
            &plan.model_initialization,
            ModelInitialization::Calibration(_)
        )
    {
        warn!(
            cluster_id = %plan.cluster_id,
            "running local calibration; --do-calibration is valid only for a cluster with one pylon"
        );
    }
    let model_lifecycle = start_model_lifecycle(
        ModelLifecycleConfig {
            upstream_http_base_url: plan.upstream.clone(),
            source: plan.model_source.clone(),
            initialization: plan.model_initialization.clone(),
            bringup: plan.bringup.clone(),
            health_paths: plan.health_paths.clone(),
            readiness_gate: plan.readiness_gate.clone(),
            startup_health_wait: plan.startup_health_wait,
        },
        runtime_state.clone(),
        &stats_collector,
        Some(metrics.clone()),
    )
    .await
    .context("pylon initial model initialization failed")?;
    let initial_model_ids = runtime_state.advertised_model_ids();
    if let Some(pool) = plan.backend_tunnel.pool() {
        warn_undeclared_or_unserved_models(pool, &initial_model_ids);
    }
    let registration_inference_server_url = registration_url(plan, tunnel.as_ref());
    let registration_config = registration_config_from_plan(
        args,
        plan,
        forwarding,
        registration_inference_server_url.clone(),
        tls_cert_pem,
        grpc_tls_ca_cert_pem,
    );
    let stargate_link = match plan.backend_tunnel.pool() {
        Some(pool) => StargateLink::Pool(Box::new(start_pool_proxy(
            pool_proxy_config(args, plan, pool),
            registration_config.forwarding,
            readiness,
        )?)),
        None => {
            let mut registration_client =
                InferenceServerRegistrationClient::with_readiness(readiness);
            registration_client.start(registration_config)?;
            StargateLink::Registration(registration_client)
        }
    };

    Ok(RunningPylon {
        // The drain log names the replica as Stargate knows it: the pool path's replica ID.
        inference_server_id: plan.backend_tunnel.pool().map_or_else(
            || args.inference_server_id.clone(),
            |pool| pool.replica_id.clone(),
        ),
        stargate_link,
        engine_stats_stream,
        stats_collector,
        model_lifecycle,
        metrics_server,
        tunnel,
        registration_inference_server_url,
        initial_model_ids,
    })
}

fn start_engine_stats_runtime(
    args: &Args,
    plan: &PylonStartupPlan,
    metrics: Arc<PylonMetrics>,
    stats_config: &StatsCollectorConfig,
    runtime_state: PylonRuntimeState,
) -> Option<(
    RunningEngineStatsStream,
    flume::Receiver<pylon_lib::StatsAggregatorUpdate>,
)> {
    let (stats_update_tx, stats_update_rx) = stats_aggregator_update_channel(stats_config);
    let mut config = EngineStatsStreamConfig::new(
        &plan.upstream,
        &args.engine_stats_stream_path,
        args.engine_stats_stream,
    );
    config.metrics = Some(metrics);
    config.runtime_state = Some(runtime_state);
    let mode = config.mode;
    start_engine_stats_stream(config, stats_update_tx)
        .map(|handle| (RunningEngineStatsStream { mode, handle }, stats_update_rx))
}

async fn start_direct_tunnel_from_plan(
    args: &Args,
    plan: &PylonStartupPlan,
    forwarding: &TunnelForwardingConfig,
    tls_cert_pem: Option<&[u8]>,
    tls_key_pem: Option<Vec<u8>>,
    server_identity_reloader: Option<stargate_tls::ServerIdentityReloader>,
) -> Result<Option<QuicHttpTunnelHandle>> {
    let Some(mut tunnel_config) =
        direct_tunnel_config(args, plan, forwarding, tls_cert_pem, tls_key_pem)
    else {
        return Ok(None);
    };
    tunnel_config.server_identity_reloader = server_identity_reloader;
    let tunnel = start_quic_http_tunnel(tunnel_config).await?;
    info!(addr = %tunnel.listen_addr(), url = %format!("quic://{}", tunnel.listen_addr()), "QUIC tunnel listening");
    Ok(Some(tunnel))
}

fn registration_url(plan: &PylonStartupPlan, tunnel: Option<&QuicHttpTunnelHandle>) -> String {
    tunnel
        .map(|tunnel| format!("quic://{}", tunnel.listen_addr()))
        .unwrap_or_else(|| plan.upstream.clone())
}

fn direct_tunnel_config(
    args: &Args,
    plan: &PylonStartupPlan,
    forwarding: &TunnelForwardingConfig,
    tls_cert_pem: Option<&[u8]>,
    tls_key_pem: Option<Vec<u8>>,
) -> Option<QuicHttpTunnelConfig> {
    let listen_addr = plan.direct_tunnel_listen_addr()?;
    Some(QuicHttpTunnelConfig {
        listen_addr,
        upstream_http_base_url: plan.upstream.clone(),
        inference_server_id: Some(args.inference_server_id.clone()),
        forwarding: forwarding.clone(),
        tls_cert_pem: tls_cert_pem.map(Vec::from),
        tls_key_pem,
        server_identity_reloader: None,
        tls_reload_interval: plan.tls_reload_interval,
        tunnel_protocol: args.tunnel_protocol,
    })
}

fn registration_config_from_plan(
    args: &Args,
    plan: &PylonStartupPlan,
    forwarding: TunnelForwardingConfig,
    inference_server_url: String,
    tls_cert_pem: Option<Vec<u8>>,
    grpc_tls_ca_cert_pem: Option<Vec<u8>>,
) -> InferenceServerRegistrationConfig {
    InferenceServerRegistrationConfig {
        seeds: vec![args.stargate_address.clone()],
        inference_server_id: args.inference_server_id.clone(),
        cluster_id: plan.cluster_id.clone(),
        inference_server_url,
        min_update_interval: Duration::from_millis(args.min_update_interval_ms),
        stats_update_coalesce: Duration::from_millis(args.stats_update_coalesce_ms),
        reverse_tunnel: plan.backend_tunnel.is_reverse(),
        tls_cert_pem,
        grpc_tls_ca_cert_pem,
        quic_insecure: args.quic_insecure,
        tunnel_protocol: args.tunnel_protocol,
        forwarding,
        auth_token_provider: plan.auth_token_provider.clone(),
        shutdown_drain_timeout: Duration::from_millis(args.pylon_shutdown_drain_timeout_ms),
    }
}

// D-PRL-05 (SRD PRL-07, PRL-09): a declared model this Pylon does not serve is announced with
// no state, so Stargate never offers it; say so at startup instead of leaving a quiet gap.
/// Warns for each declared model that Pylon's model source did not produce at startup.
fn warn_undeclared_or_unserved_models(pool: &PoolPathStartup, served: &[String]) {
    let Some(declaration) = &pool.declaration else {
        return;
    };
    for model in &declaration.models {
        if !served.contains(&model.name) {
            warn!(
                model = %model.name,
                served = ?served,
                declaration = %pool.declaration_path,
                "the L2 pool declaration names a model this Pylon does not serve yet; Stargate \
                 does not offer it from this replica until it does"
            );
        }
    }
}

// D-PXY-01 (SRD PXY-01, RES-07), D-SEC-03 (SRD PSA-02, PSA-06): pool-link's client with Pylon's
// identity, projected token and trust, and Pylon's shutdown budget.
fn pool_proxy_config(
    args: &Args,
    plan: &PylonStartupPlan,
    pool: &PoolPathStartup,
) -> PoolProxyConfig {
    let mut client = TunnelClientConfig::new(pool.replica_id.clone(), pool.tls.clone());
    client.token = Some(TokenProvider::File(pool.token_file.clone().into()));
    // D-SEC-03 (SRD PSA-02, PSA-06): make-before-break when the kubelet rotates the token.
    client.token_rotation_check = pool.token_rotation_check;
    // D-PXY-15 (SRD PXY-07, PRL-07): the feed reports under the tunnel client's identity.
    let feed = pool.feed.as_ref().map(|feed| PoolFeed {
        config: FeedServerConfig::new(
            feed.listen_addr,
            feed.tls.clone(),
            feed.relay_account.clone(),
            client.replica_id.clone(),
            client.incarnation,
        ),
        validator: feed.validator.clone(),
    });
    let mut config = PoolProxyConfig::new(
        client,
        plan.upstream.clone(),
        pool.declaration_path.clone(),
        pool.declaration.clone(),
        match &pool.replicas {
            PoolReplicas::Seeds(seeds) => StargateReplicas::Static(seeds.clone()),
            PoolReplicas::Discovery(discovery) => StargateReplicas::Discovery(discovery.clone()),
        },
        Duration::from_millis(args.pylon_shutdown_drain_timeout_ms),
    );
    config.feed = feed;
    config
}

fn load_grpc_tls_ca_cert(args: &Args) -> Result<Option<Vec<u8>>> {
    // Reverse QUIC always uses tls_cert_path as its trust anchor. Reuse that
    // bundle for gRPC only when the registration seed explicitly uses HTTPS;
    // treating it as a gRPC CA for an HTTP seed prevents Pylon from connecting.
    let reuse_reverse_quic_trust =
        matches!(args.backend_connectivity, BackendConnectivity::Reverse)
            && args.stargate_address.trim().starts_with("https://");
    args.grpc_tls_ca_cert_path
        .as_ref()
        .or_else(|| {
            reuse_reverse_quic_trust
                .then_some(args.tls_cert_path.as_ref())
                .flatten()
        })
        .map(|path| {
            let pem = std::fs::read(path)
                .with_context(|| format!("load gRPC TLS CA certificate from {path}"))?;
            let certificates = rustls_pemfile::certs(&mut pem.as_slice())
                .collect::<std::result::Result<Vec<_>, _>>()
                .with_context(|| format!("parse gRPC TLS CA certificate from {path}"))?;
            let mut root_store = rustls::RootCertStore::empty();
            let (valid, invalid) = root_store.add_parsable_certificates(certificates);
            ensure!(
                valid > 0,
                "gRPC TLS CA certificate file {path} contains no valid certificates"
            );
            ensure!(
                invalid == 0,
                "gRPC TLS CA certificate file {path} contains {invalid} invalid certificate(s)"
            );
            Ok(pem)
        })
        .transpose()
}

fn tunnel_forwarding_config_from_plan(
    plan: &PylonStartupPlan,
    runtime_state: PylonRuntimeState,
    metrics: Arc<PylonMetrics>,
) -> TunnelForwardingConfig {
    TunnelForwardingConfig {
        force_chat_completions_include_usage: plan.force_chat_completions_include_usage,
        runtime_state,
        request_quality_monitor: plan.request_quality_monitor.clone(),
        metrics: Some(metrics),
        retry: plan.pylon_retry.clone(),
        queue_mismatch_retry: plan.queue_mismatch_retry.clone(),
        upstream_backend: plan.upstream_backend,
        priority_ceiling: plan.priority_ceiling,
        first_output_timeout: plan.first_output_timeout,
        output_chunk_timeout: plan.output_chunk_timeout,
        upstream_health_paths: plan.health_paths.clone(),
        // D-PXY-08 (SRD PXY-14): the pool path's session header.
        session_header: plan
            .backend_tunnel
            .pool()
            .and_then(|pool| pool.session_header.clone()),
        ..Default::default()
    }
}

pub(crate) fn stats_collector_config_from_args(
    args: &Args,
    upstream: &str,
) -> StatsCollectorConfig {
    StatsCollectorConfig {
        openai_fallback_stats_enabled: args.engine_stats_stream == EngineStatsStreamMode::Off,
        fallback_max_engine_concurrency: args.max_engine_concurrency,
        // Mock benchmark backends can expose live KV-cache occupancy over HTTP;
        // real upstreams usually do not, so polling is explicit.
        kv_cache_stats_url: args.kv_cache_stats_path.as_deref().map(|path| {
            format!(
                "{}/{}",
                upstream.trim_end_matches('/'),
                path.trim_start_matches('/')
            )
        }),
        ..Default::default()
    }
}

pub(crate) fn normalize_base_url(url: &str) -> String {
    url.trim_end_matches('/').to_string()
}

pub(crate) fn effective_cluster_id(args: &Args) -> String {
    args.cluster_id
        .clone()
        .unwrap_or_else(|| args.inference_server_id.clone())
}

pub(crate) fn pylon_retry_config_from_args(args: &Args) -> Result<PylonRetryConfig> {
    Ok(PylonRetryConfig {
        retryable_upstream_status_codes: parse_retryable_status_codes(
            &args.pylon_retryable_upstream_status_codes,
        )?,
        propagate_retry_after: args.pylon_propagate_retry_after,
        local_connect_failures_retryable: args.pylon_local_connect_failures_retryable,
    })
}

pub(crate) fn pylon_queue_mismatch_retry_config_from_args(
    args: &Args,
) -> Result<PylonQueueMismatchRetryConfig> {
    ensure!(
        args.pylon_queue_mismatch_tolerance_factor.is_finite()
            && args.pylon_queue_mismatch_tolerance_factor > 0.0,
        "pylon queue mismatch tolerance factor must be finite and positive"
    );
    Ok(PylonQueueMismatchRetryConfig {
        enabled: args.pylon_queue_mismatch_retry_enabled,
        min_delta_ms: args.pylon_queue_mismatch_min_delta_ms,
        tolerance_factor: args.pylon_queue_mismatch_tolerance_factor,
        retry_after_ms: args.pylon_queue_mismatch_retry_after_ms,
    })
}

fn model_initialization_from_args(args: &Args) -> Result<ModelInitialization> {
    ensure!(
        args.initial_input_tps
            .is_none_or(|input_tps| input_tps.is_finite() && input_tps > 0.0),
        "initial input TPS must be finite and positive"
    );
    if args.do_calibration {
        ensure!(
            args.calibration_requests > 0,
            "--do-calibration requires --calibration-requests greater than zero"
        );
        // Without a seed, a ramp that measures nothing stops Pylon, so a slow
        // first step gets the longer limit.
        let calibration_timeout_ms =
            args.bringup_calibration_timeout_ms
                .unwrap_or(if args.initial_input_tps.is_some() {
                    DEFAULT_FALLBACK_CALIBRATION_TIMEOUT_MS
                } else {
                    DEFAULT_CALIBRATION_TIMEOUT_MS
                });
        return Ok(ModelInitialization::Calibration(CalibrationConfig {
            health_timeout: Duration::from_millis(args.bringup_canary_timeout_ms),
            calibration_requests: args.calibration_requests,
            calibration_prompt_units: args.calibration_prompt_units,
            calibration_max_concurrency: args.calibration_max_concurrency,
            calibration_timeout: Duration::from_millis(calibration_timeout_ms),
            warmup_timeout: Duration::from_millis(args.bringup_warmup_timeout_ms),
            fallback_input_tps: args.initial_input_tps,
        }));
    }

    Ok(match args.initial_input_tps {
        Some(input_tps) => ModelInitialization::ConfiguredInputTps { input_tps },
        None => ModelInitialization::Uncalibrated,
    })
}

pub(crate) fn parse_retryable_status_codes(value: &str) -> Result<Vec<reqwest::StatusCode>> {
    value
        .split(',')
        .map(str::trim)
        .filter(|part| !part.is_empty())
        .map(|part| {
            let code = part
                .parse::<u16>()
                .with_context(|| format!("invalid pylon retryable status code: {part}"))?;
            reqwest::StatusCode::from_u16(code)
                .with_context(|| format!("invalid pylon retryable status code: {part}"))
        })
        .collect()
}

pub(crate) fn request_quality_monitor_config_from_args(args: &Args) -> RequestQualityMonitorConfig {
    RequestQualityMonitorConfig {
        collect_quality_metrics: args.collect_quality_metrics,
        collect_quality_metrics_min_tokens: args.collect_quality_metrics_min_tokens,
        output_tokens_threshold_min: args.quality_output_tokens_threshold_min,
        output_compression_threshold_max: args.quality_output_compression_threshold_max,
        output_degeneracy_threshold_min: args.quality_output_degeneracy_threshold_min,
        output_repetition_1gram_threshold_min: args.quality_output_repetition_1gram_threshold_min,
        output_repetition_2gram_threshold_min: args.quality_output_repetition_2gram_threshold_min,
        output_repetition_3gram_threshold_min: args.quality_output_repetition_3gram_threshold_min,
        median_logprob_threshold_max: args.quality_median_logprob_threshold_max,
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;
    use std::pin::Pin;
    use std::sync::Arc;
    use std::sync::Mutex as StdMutex;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::Duration;

    use axum::extract::State;
    use axum::http::{HeaderMap, StatusCode};
    use axum::response::{IntoResponse, Response as AxumResponse};
    use axum::routing::{get, post};
    use axum::{Json, Router};
    use clap::Parser;
    use pylon_lib::{
        EngineStatsStreamMode, PylonMetrics, RequestObservation, RequestObservationEndpoint,
        RequestObservationState, TunnelTransportProtocol,
    };
    use stargate_proto::pb::stargate_control_plane_server::{
        StargateControlPlane, StargateControlPlaneServer,
    };
    use stargate_proto::pb::{
        InferenceServerAck, InferenceServerRegistration, InferenceServerStatus, StargateInfo,
        WatchStargatesRequest, WatchStargatesResponse,
    };
    use stargate_protocol::tunnel_contract::HEADER_REQUEST_ID;
    use tokio::net::TcpListener;
    use tokio::sync::{Semaphore, mpsc};
    use tokio_stream::wrappers::TcpListenerStream;
    use tokio_stream::{Stream, StreamExt};
    use tonic::{Request, Response, Status};

    use super::*;

    fn startup(extra: &[&str]) -> (Args, PylonStartupPlan) {
        let mut args = vec![
            "pylon",
            "--upstream-http-base-url",
            "http://127.0.0.1:8090/",
            "--model-name",
            "model-a",
            "--model-name",
            "model-b",
            "--initial-input-tps",
            "100",
        ];
        args.extend_from_slice(extra);
        let args = <Args as Parser>::try_parse_from(args).expect("args should parse");
        let plan = PylonStartupPlan::from_args_and_inference_ready_timeout(&args, None)
            .expect("startup plan should build");
        (args, plan)
    }

    /// A pool declaration and an L2 CA bundle in a temporary directory.
    struct PoolFiles {
        dir: tempfile::TempDir,
    }

    impl PoolFiles {
        fn new() -> Self {
            let dir = tempfile::tempdir().expect("temp dir");
            std::fs::write(
                dir.path().join("pool.json"),
                r#"{"models": [{"name": "model-a"}], "routing_key": "team-a"}"#,
            )
            .expect("declaration");
            std::fs::write(dir.path().join("token"), "header.payload.signature").expect("token");
            let certified = rcgen::generate_simple_self_signed(vec!["stargate".to_owned()])
                .expect("certificate");
            std::fs::write(dir.path().join("ca.pem"), certified.cert.pem()).expect("ca");
            Self { dir }
        }

        fn path(&self, name: &str) -> String {
            self.dir.path().join(name).display().to_string()
        }

        /// `--l2-pool-config`, `--l2-token-file` and `--tls-cert-path` (the trust anchor).
        fn args(&self) -> Vec<String> {
            vec![
                "--l2-pool-config".to_owned(),
                self.path("pool.json"),
                "--l2-token-file".to_owned(),
                self.path("token"),
                "--tls-cert-path".to_owned(),
                self.path("ca.pem"),
            ]
        }
    }

    fn try_plan(
        extra: &[String],
        env: &[(&str, &str)],
    ) -> std::result::Result<PylonStartupPlan, String> {
        let mut args = vec![
            "pylon".to_owned(),
            "--upstream-http-base-url".to_owned(),
            "http://127.0.0.1:8090/".to_owned(),
            "--initial-input-tps".to_owned(),
            "100".to_owned(),
        ];
        args.extend_from_slice(extra);
        let args = <Args as Parser>::try_parse_from(args).map_err(|error| error.to_string())?;
        let env: std::collections::HashMap<String, String> = env
            .iter()
            .map(|(name, value)| ((*name).to_owned(), (*value).to_owned()))
            .collect();
        PylonStartupPlan::from_args_and_env(&args, &|name| env.get(name).cloned())
            .map_err(|error| format!("{error:#}"))
    }

    fn strings(values: &[&str]) -> Vec<String> {
        values.iter().map(|value| (*value).to_owned()).collect()
    }

    // D-SEC-08 (SRD PSA-13): without L2 settings Pylon runs the legacy path, as released.
    #[test]
    fn legacy_path_is_the_default() {
        let direct = try_plan(&[], &[]).unwrap();
        assert!(direct.backend_tunnel.pool().is_none());
        assert!(direct.direct_tunnel_listen_addr().is_some());
        let reverse = try_plan(&strings(&["--backend-connectivity", "reverse"]), &[]).unwrap();
        assert!(reverse.backend_tunnel.pool().is_none());
        assert!(reverse.backend_tunnel.is_reverse());
    }

    // D-SEC-08 (SRD PSA-13), D-SEC-03 (SRD PSA-02): the pool path needs both files, and never runs
    // together with the legacy credentials or transports.
    #[test]
    fn pool_path_is_chosen_by_both_files_and_excludes_legacy_settings() {
        let files = PoolFiles::new();
        let seed = strings(&["--l2-seed", "127.0.0.1:50072"]);
        let with = |extra: &[&str]| {
            let mut args = files.args();
            args.extend(seed.clone());
            args.extend(strings(extra));
            args
        };
        assert!(
            try_plan(&with(&[]), &[])
                .unwrap()
                .backend_tunnel
                .pool()
                .is_some()
        );

        for (args, expected) in [
            (
                strings(&["--l2-pool-config", &files.path("pool.json")]),
                "must be set together",
            ),
            (
                strings(&["--l2-token-file", &files.path("token")]),
                "must be set together",
            ),
            (seed.clone(), "need --l2-pool-config"),
            (
                strings(&["--l2-replica-id", "pod-1"]),
                "need --l2-pool-config",
            ),
            (with(&["--auth-token", "worker"]), "--auth-token"),
            (with(&["--tunnel-protocol", "http3"]), "raw QUIC"),
            (with(&["--tunnel-protocol", "webtransport"]), "raw QUIC"),
            (with(&["--quic-insecure"]), "not both"),
            (files.args(), "--l2-seed"),
            (
                with(&["--l2-seed", "stargate-without-port"]),
                "invalid --l2-seed",
            ),
        ] {
            let error = try_plan(&args, &[]).map(|_| ()).unwrap_err();
            assert!(error.contains(expected), "{args:?}: {error}");
        }

        let mut no_trust = strings(&[
            "--l2-pool-config",
            &files.path("pool.json"),
            "--l2-token-file",
            &files.path("token"),
        ]);
        no_trust.extend(seed.clone());
        let error = try_plan(&no_trust, &[]).map(|_| ()).unwrap_err();
        assert!(
            error.contains("--quic-insecure for local development"),
            "{error}"
        );

        std::fs::write(files.path("pool.json"), r#"{"models": []}"#).unwrap();
        let error = try_plan(&with(&[]), &[]).map(|_| ()).unwrap_err();
        assert!(error.contains("at least one model"), "{error}");
    }

    // D-PXY-01 (SRD PXY-01): seeds become replica targets (SNI from the name or the host), the
    // D-PRL-02 (SRD PRL-02, DSC-07): a declaration file missing at startup, in a directory that
    // exists, starts the replica withdrawn; a missing directory, or a file that exists but is
    // invalid, fails startup.
    #[test]
    fn a_missing_declaration_starts_withdrawn_and_an_invalid_one_fails() {
        let files = PoolFiles::new();
        let mut args = files.args();
        args.extend(strings(&["--l2-seed", "127.0.0.1:50073"]));
        std::fs::remove_file(files.path("pool.json")).unwrap();
        let plan = try_plan(&args, &[]).unwrap();
        assert!(plan.backend_tunnel.pool().unwrap().declaration.is_none());

        // The directory must exist: a mistyped path or an unmounted volume fails startup and
        // names the path and the directory.
        let mut mistyped = args.clone();
        let index = mistyped
            .iter()
            .position(|arg| arg == "--l2-pool-config")
            .unwrap();
        let missing_dir = files.path("not-mounted");
        mistyped[index + 1] = format!("{missing_dir}/pool.json");
        let Err(error) = try_plan(&mistyped, &[]) else {
            panic!("a missing declaration directory should fail startup");
        };
        assert!(
            error.contains(&format!("the directory {missing_dir}")),
            "{error}"
        );
        assert!(
            error.contains(&format!("{missing_dir}/pool.json")),
            "{error}"
        );
        assert!(error.contains("does not exist"), "{error}");

        std::fs::write(files.path("pool.json"), r#"{"models": []}"#).unwrap();
        let Err(error) = try_plan(&args, &[]) else {
            panic!("an invalid declaration should fail startup");
        };
        assert!(error.contains("invalid L2 pool declaration"), "{error}");
        assert!(error.contains("at least one model"), "{error}");
    }

    // D-PRL-02 (SRD PRL-02, DSC-07): the directory checked is the file's parent, the current
    // directory for a bare file name.
    #[test]
    fn the_declaration_directory_is_the_files_parent() {
        use std::path::Path;
        assert_eq!(
            declaration_dir(Path::new("/etc/l2/pool.json")),
            Path::new("/etc/l2")
        );
        assert_eq!(declaration_dir(Path::new("pool.json")), Path::new("."));
        assert!(is_directory(Path::new(".")));
        let file = tempfile::NamedTempFile::new().unwrap();
        assert!(!is_directory(file.path()), "a file is not a directory");
    }

    // replica ID falls back to the pod's identity, and the declaration is read at startup.
    #[test]
    fn pool_path_resolves_seeds_replica_id_trust_and_declaration() {
        let files = PoolFiles::new();
        let mut args = files.args();
        args.extend(strings(&[
            "--l2-seed",
            "router.l2.test:50072=stargate-0.l2.test",
            "--l2-seed",
            "127.0.0.1:50073",
            "--inference-server-id",
            "pylon-a",
        ]));
        let plan = try_plan(&args, &[("POD_UID", "uid-1"), ("HOSTNAME", "pod-a")]).unwrap();
        let pool = plan.backend_tunnel.pool().unwrap();
        assert!(plan.direct_tunnel_listen_addr().is_none());
        assert_eq!(pool.plaintext_discovery_seed(), None);
        let PoolReplicas::Seeds(seeds) = &pool.replicas else {
            panic!("static seeds expected: {:?}", pool.replicas);
        };
        assert_eq!(
            seeds,
            &[
                ReplicaTarget::new("router.l2.test:50072", "stargate-0.l2.test"),
                ReplicaTarget::new("127.0.0.1:50073", "stargate"),
            ]
        );
        assert_eq!(pool.replica_id, "uid-1");
        // D-SEC-02 (SRD SEC-L2-02): the CA bundle is a hot-reloaded file.
        assert!(matches!(pool.tls, TlsTrust::RootsFile(ref bundle) if bundle.roots().len() == 1));
        // D-SEC-03 (SRD PSA-06): rotation is on by default, and 0 turns it off.
        assert_eq!(
            pool.token_rotation_check,
            Some(pylon_lib::l2::DEFAULT_TOKEN_ROTATION_CHECK)
        );
        let mut no_rotation = args.clone();
        no_rotation.extend(strings(&["--l2-token-rotation-check-ms", "0"]));
        assert_eq!(
            try_plan(&no_rotation, &[("POD_UID", "uid-1")])
                .unwrap()
                .backend_tunnel
                .pool()
                .unwrap()
                .token_rotation_check,
            None
        );
        let declaration = pool.declaration.as_ref().expect("the declaration was read");
        assert_eq!(declaration.models[0].name, "model-a");
        assert_eq!(declaration.routing_key.as_deref(), Some("team-a"));
        assert_eq!(pool.token_file, files.path("token"));

        let replica_id = |env: &[(&str, &str)], extra: &[&str]| {
            let mut args = args.clone();
            args.extend(strings(extra));
            try_plan(&args, env)
                .unwrap()
                .backend_tunnel
                .pool()
                .unwrap()
                .replica_id
                .clone()
        };
        assert_eq!(replica_id(&[("HOSTNAME", "pod-a")], &[]), "pod-a");
        assert_eq!(replica_id(&[("POD_UID", " ")], &[]), "pylon-a");
        assert_eq!(
            replica_id(&[("POD_UID", "uid-1")], &["--l2-replica-id", "explicit"]),
            "explicit"
        );

        let mut insecure = strings(&[
            "--l2-pool-config",
            &files.path("pool.json"),
            "--l2-token-file",
            &files.path("token"),
            "--quic-insecure",
            "--l2-seed",
            "localhost:50072",
        ]);
        insecure.extend(strings(&["--inference-server-id", "pylon-b"]));
        let plan = try_plan(&insecure, &[]).unwrap();
        assert!(matches!(
            plan.backend_tunnel.pool().unwrap().tls,
            TlsTrust::InsecureSkipVerify
        ));
    }

    // D-DSC-02 (SRD DSC-02), D-DSC-03 (SRD PRL-05): one environment seed replaces the replica
    // list; it is exclusive with --l2-seed, read with the pool token, and verified against the
    // gRPC CA, else the L2 CA, else the platform roots.
    #[test]
    fn pool_path_follows_one_discovery_seed() {
        let files = PoolFiles::new();
        let with = |extra: &[&str]| {
            let mut args = files.args();
            args.extend(strings(extra));
            args
        };
        let plan = try_plan(
            &with(&["--l2-discovery-seed", "https://stargate.l2.test:443"]),
            &[],
        )
        .unwrap();
        let pool = plan.backend_tunnel.pool().unwrap();
        let PoolReplicas::Discovery(discovery) = &pool.replicas else {
            panic!("discovery expected: {:?}", pool.replicas);
        };
        assert_eq!(discovery.seed, "https://stargate.l2.test:443");
        assert_eq!(
            pool.plaintext_discovery_seed(),
            None,
            "https sends the token over TLS"
        );
        assert!(matches!(&discovery.token, Some(TokenProvider::File(path))
            if path.display().to_string() == files.path("token")));
        assert!(
            matches!(&discovery.trust, SeedTrust::Roots(roots) if roots.len() == 1),
            "the L2 CA of --tls-cert-path: {:?}",
            discovery.trust
        );
        let args = <Args as Parser>::try_parse_from([
            "pylon",
            "--upstream-http-base-url",
            "http://127.0.0.1:8090",
        ])
        .unwrap();
        let config = pool_proxy_config(&args, &plan, pool);
        assert!(matches!(config.replicas, StargateReplicas::Discovery(_)));

        let insecure = strings(&[
            "--l2-pool-config",
            &files.path("pool.json"),
            "--l2-token-file",
            &files.path("token"),
            "--quic-insecure",
            "--l2-discovery-seed",
            "http://127.0.0.1:50071",
        ]);
        let plan = try_plan(&insecure, &[]).unwrap();
        let pool = plan.backend_tunnel.pool().unwrap();
        let PoolReplicas::Discovery(discovery) = &pool.replicas else {
            panic!("discovery expected");
        };
        assert!(matches!(discovery.trust, SeedTrust::Platform));
        // D-SEC-02 (SRD SEC-L2-02): an http seed is warned about at startup.
        assert_eq!(
            pool.plaintext_discovery_seed(),
            Some("http://127.0.0.1:50071")
        );
        let mut grpc_ca = insecure.clone();
        grpc_ca.extend(strings(&["--grpc-tls-ca-cert-path", &files.path("ca.pem")]));
        let plan = try_plan(&grpc_ca, &[]).unwrap();
        let PoolReplicas::Discovery(discovery) = &plan.backend_tunnel.pool().unwrap().replicas
        else {
            panic!("discovery expected");
        };
        assert!(matches!(&discovery.trust, SeedTrust::Roots(roots) if roots.len() == 1));

        for (args, expected) in [
            (
                with(&[
                    "--l2-discovery-seed",
                    "https://stargate.l2.test",
                    "--l2-seed",
                    "127.0.0.1:50072",
                ]),
                "not both",
            ),
            (
                with(&["--l2-discovery-seed", "stargate.l2.test:443"]),
                "invalid --l2-discovery-seed",
            ),
            (
                strings(&["--l2-discovery-seed", "https://stargate.l2.test"]),
                "need --l2-pool-config",
            ),
        ] {
            let error = try_plan(&args, &[]).map(|_| ()).unwrap_err();
            assert!(error.contains(expected), "{args:?}: {error}");
        }
    }

    /// A feed certificate and key and a development relay token in `files`, and the feed's
    /// flags (with `--l2-feed-static-token-file`).
    fn feed_args(files: &PoolFiles) -> Vec<String> {
        let certified =
            rcgen::generate_simple_self_signed(vec!["pylon-pool-a.team-a.svc".to_owned()])
                .expect("certificate");
        std::fs::write(files.path("feed.crt"), certified.cert.pem()).expect("feed certificate");
        std::fs::write(files.path("feed.key"), certified.key_pair.serialize_pem())
            .expect("feed key");
        std::fs::write(files.path("relay-token"), "relay-token\n").expect("relay token");
        strings(&[
            "--l2-feed-listen",
            "4434",
            "--l2-feed-cert-path",
            &files.path("feed.crt"),
            "--l2-feed-key-path",
            &files.path("feed.key"),
            "--l2-feed-relay-account",
            "team-a/pylon-pool-a-relay",
            "--l2-feed-static-token-file",
            &files.path("relay-token"),
        ])
    }

    // D-PXY-15 (SRD PXY-07, PRL-07): the feed takes all four settings or none, a port or an
    // address; the replica ID must then be the pod UID; the feed reports under the tunnel
    // client's identity; without the development token it checks relay tokens with the
    // TokenReview API, which needs the pod's API server.
    #[test]
    fn the_feed_needs_all_its_settings_and_the_pod_uid() {
        let files = PoolFiles::new();
        let base = || {
            let mut args = files.args();
            args.extend(strings(&["--l2-seed", "127.0.0.1:50072"]));
            args
        };
        let with = |extra: &[String]| {
            let mut args = base();
            args.extend_from_slice(extra);
            args
        };
        let feed = feed_args(&files);
        let plan = try_plan(&with(&feed), &[("POD_UID", "uid-1"), ("HOSTNAME", "pod-a")]).unwrap();
        let pool = plan.backend_tunnel.pool().unwrap();
        assert_eq!(pool.replica_id, "uid-1");
        let startup = pool.feed.as_ref().expect("the feed");
        assert_eq!(startup.listen_addr, "0.0.0.0:4434".parse().unwrap());
        assert_eq!(
            startup.relay_account,
            ServiceAccountName::new("team-a", "pylon-pool-a-relay")
        );
        assert!(startup.static_token);
        let parsed = <Args as Parser>::try_parse_from([
            "pylon",
            "--upstream-http-base-url",
            "http://127.0.0.1:8090",
        ])
        .unwrap();
        let config = pool_proxy_config(&parsed, &plan, pool);
        let feed_config = &config.feed.as_ref().expect("the feed").config;
        assert_eq!(feed_config.replica_id, "uid-1");
        assert_eq!(feed_config.incarnation, config.client.incarnation);

        let mut address = feed.clone();
        address[1] = "[::]:4435".to_owned();
        let plan = try_plan(&with(&address), &[("POD_UID", "uid-1")]).unwrap();
        assert_eq!(
            plan.backend_tunnel
                .pool()
                .unwrap()
                .feed
                .as_ref()
                .unwrap()
                .listen_addr,
            "[::]:4435".parse().unwrap()
        );
        let mut same_id = feed.clone();
        same_id.extend(strings(&["--l2-replica-id", "uid-1"]));
        assert!(try_plan(&with(&same_id), &[("POD_UID", "uid-1")]).is_ok());

        let mut other_id = feed.clone();
        other_id.extend(strings(&["--l2-replica-id", "pod-a"]));
        let mut bad_listen = feed.clone();
        bad_listen[1] = "pylon:4434".to_owned();
        let mut bad_account = feed.clone();
        bad_account[7] = "pylon-pool-a-relay".to_owned();
        let without_token = feed[..8].to_vec();
        let missing_key: Vec<String> = feed[..4].iter().chain(&feed[6..]).cloned().collect();
        let pod = [("POD_UID", "uid-1")];
        for (args, env, expected) in [
            (
                with(&feed),
                &[("HOSTNAME", "pod-a")][..],
                "needs the pod UID",
            ),
            (with(&other_id), &pod[..], "is not POD_UID"),
            (
                with(&bad_listen),
                &pod[..],
                "must be a port or a socket address",
            ),
            (
                with(&bad_account),
                &pod[..],
                "invalid --l2-feed-relay-account",
            ),
            (with(&missing_key), &pod[..], "needs all of"),
            (with(&without_token), &pod[..], "TokenReview API"),
            (
                with(&strings(&[
                    "--l2-feed-static-token-file",
                    &files.path("relay-token"),
                ])),
                &pod[..],
                "needs the accounting feed",
            ),
            (feed.clone(), &pod[..], "need --l2-pool-config"),
        ] {
            let error = try_plan(&args, env).map(|_| ()).unwrap_err();
            assert!(error.contains(expected), "{args:?}: {error}");
        }
        // In a pod whose cluster CA is not where Kubernetes mounts it, the review cannot start.
        let error = try_plan(
            &with(&without_token),
            &[
                ("POD_UID", "uid-1"),
                ("KUBERNETES_SERVICE_HOST", "10.96.0.1"),
            ],
        )
        .map(|_| ())
        .unwrap_err();
        assert!(error.contains("cluster CA"), "{error}");
    }

    // D-PXY-08 (SRD PXY-14): the session header is checked at startup and reaches the pool
    // path's forwarding; it needs the pool path.
    #[test]
    fn the_session_header_is_checked_and_reaches_the_forwarding() {
        let files = PoolFiles::new();
        let with = |extra: &[&str]| {
            let mut args = files.args();
            args.extend(strings(&["--l2-seed", "127.0.0.1:50072"]));
            args.extend(strings(extra));
            args
        };
        let plan = try_plan(&with(&[]), &[]).unwrap();
        assert!(plan.backend_tunnel.pool().unwrap().session_header.is_none());
        let forwarding = tunnel_forwarding_config_from_plan(
            &plan,
            PylonRuntimeState::default(),
            PylonMetrics::new().unwrap(),
        );
        assert!(forwarding.session_header.is_none(), "none by default");

        let plan = try_plan(&with(&["--l2-session-header", " X-User-Session "]), &[]).unwrap();
        let forwarding = tunnel_forwarding_config_from_plan(
            &plan,
            PylonRuntimeState::default(),
            PylonMetrics::new().unwrap(),
        );
        assert_eq!(
            forwarding.session_header.map(|header| header.to_string()),
            Some("x-user-session".to_owned())
        );
        for (args, expected) in [
            (
                with(&["--l2-session-header", "x-stargate-conversation-key"]),
                "invalid --l2-session-header",
            ),
            (
                with(&["--l2-session-header", "authorization"]),
                "invalid --l2-session-header",
            ),
            (
                strings(&["--l2-session-header", "x-user-session"]),
                "need --l2-pool-config",
            ),
        ] {
            let error = try_plan(&args, &[]).map(|_| ()).unwrap_err();
            assert!(error.contains(expected), "{args:?}: {error}");
        }
    }

    /// A Kubernetes pod UID, as the downward API gives it.
    const POD_UID_VALUE: &str = "6f1c0b4e-2d7a-4c1e-9b8f-3a5d2e7c9f01";

    // D-SEC-02 (SRD SEC-L2-02, PSA-01): --production-config-check refuses an insecure tunnel
    // trust, a plaintext discovery seed, the development feed token and a replica ID that is not
    // the pod's UID, all at once; a production configuration passes (fixed seeds and a pool path
    // without the feed included, as on the Dynamo frontend), and without the flag nothing is
    // checked.
    #[test]
    fn the_production_check_refuses_development_settings() {
        let files = PoolFiles::new();
        let parse = |extra: &[String]| {
            let mut argv = strings(&[
                "pylon",
                "--upstream-http-base-url",
                "http://127.0.0.1:8090/",
                "--initial-input-tps",
                "100",
            ]);
            argv.extend_from_slice(extra);
            <Args as Parser>::try_parse_from(argv).unwrap()
        };
        const POD: &[(&str, &str)] = &[("POD_UID", POD_UID_VALUE)];
        let pod = POD;
        let lookup = |env: &'static [(&'static str, &'static str)]| {
            move |name: &str| {
                env.iter()
                    .find(|(key, _)| *key == name)
                    .map(|(_, value)| (*value).to_owned())
            }
        };
        for extra in [
            &["--l2-discovery-seed", "https://stargate.l2.test"][..],
            &["--l2-seed", "127.0.0.1:50072"][..],
        ] {
            let mut secure = files.args();
            secure.extend(strings(extra));
            secure.push("--production-config-check".to_owned());
            let args = parse(&secure);
            let plan = try_plan(&secure, pod).unwrap();
            assert!(
                production_config_violations(&args, &plan, &lookup(pod)).is_empty(),
                "{extra:?}"
            );
            assert!(check_production_config(&args, &plan, &lookup(pod)).is_ok());
        }

        let mut insecure = strings(&[
            "--l2-pool-config",
            &files.path("pool.json"),
            "--l2-token-file",
            &files.path("token"),
            "--quic-insecure",
            "--l2-discovery-seed",
            "http://127.0.0.1:50071",
            "--production-config-check",
        ]);
        insecure.extend(feed_args(&files));
        const NOT_A_UUID: &[(&str, &str)] = &[("POD_UID", "uid-1")];
        let args = parse(&insecure);
        let plan = try_plan(&insecure, NOT_A_UUID).unwrap();
        let violations = production_config_violations(&args, &plan, &lookup(NOT_A_UUID));
        assert_eq!(violations.len(), 4, "{violations:?}");
        let error = check_production_config(&args, &plan, &lookup(NOT_A_UUID))
            .unwrap_err()
            .to_string();
        for expected in [
            "--quic-insecure",
            "--l2-discovery-seed (PYLON_L2_DISCOVERY_SEED) http://127.0.0.1:50071",
            "--l2-feed-static-token-file",
            "not a pod UID (a UUID)",
        ] {
            assert!(error.contains(expected), "{expected}: {error}");
        }
        insecure.retain(|arg| arg != "--production-config-check");
        let args = parse(&insecure);
        assert!(
            check_production_config(&args, &plan, &lookup(NOT_A_UUID)).is_ok(),
            "opt-in"
        );

        // The replica ID rule alone: the pod UID, set either way, passes.
        let rule = |explicit: Option<&str>, env: &'static [(&'static str, &'static str)]| {
            replica_id_violation(explicit, &lookup(env))
        };
        assert!(rule(None, pod).is_none());
        assert!(rule(Some(POD_UID_VALUE), pod).is_none());
        assert!(rule(Some(POD_UID_VALUE), &[]).is_none());
        assert!(
            rule(None, &[])
                .unwrap()
                .contains("falls back to the hostname")
        );
        assert!(
            rule(Some("pylon-a-0"), pod)
                .unwrap()
                .contains("is not this pod's UID")
        );

        // The legacy path: an insecure QUIC trust is refused there too.
        let legacy = strings(&["--quic-insecure", "--production-config-check"]);
        let args = parse(&legacy);
        let plan = try_plan(&legacy, &[]).unwrap();
        assert_eq!(
            production_config_violations(&args, &plan, &lookup(&[])).len(),
            1
        );
    }

    // D-SEC-02 (SRD SEC-L2-02): Pylon's TLS clients, tonic's included, use aws-lc-rs, not the
    // ring fallback that pool-link's discovery feature enables in tonic.
    #[test]
    fn the_process_crypto_provider_is_aws_lc_rs() {
        install_crypto_provider();
        let provider =
            rustls::crypto::CryptoProvider::get_default().expect("a default provider is installed");
        assert_eq!(
            format!("{:?}", provider.key_provider),
            format!(
                "{:?}",
                rustls::crypto::aws_lc_rs::default_provider().key_provider
            )
        );
        assert_ne!(
            format!("{:?}", provider.key_provider),
            format!(
                "{:?}",
                rustls::crypto::ring::default_provider().key_provider
            ),
        );
    }

    // D-SEC-08 (SRD PSA-13): the pool path starts no gRPC registration (and no listener), stays
    // unready before a tunnel is first connected (D-PXY-05), and shuts down within its budget.
    #[tokio::test]
    async fn pool_path_runtime_never_registers_over_grpc() {
        let upstream = TestUpstream::spawn(false).await;
        let mut control_plane = TestControlPlane::spawn().await;
        let files = PoolFiles::new();
        // A UDP socket that never answers: the tunnel keeps retrying.
        let silent = std::net::UdpSocket::bind("127.0.0.1:0").expect("udp");
        let mut args = runtime_args(&upstream.base_url, control_plane.addr, &["model-a"], &[]);
        let mut pool_args = files.args();
        pool_args.extend(strings(&[
            "--l2-seed",
            &silent.local_addr().unwrap().to_string(),
            "--pylon-shutdown-drain-timeout-ms",
            "2000",
        ]));
        for arg in pool_args.chunks(2) {
            args.update_from(["pylon", arg[0].as_str(), arg[1].as_str()]);
        }
        let plan = PylonStartupPlan::from_args_and_env(&args, &|_| None)
            .expect("pool startup plan should build");
        let runtime = start_pylon_runtime(&args, &plan)
            .await
            .expect("pylon startup should succeed");
        assert!(
            runtime.tunnel.is_none(),
            "no direct listener on the pool path"
        );
        let StargateLink::Pool(pool) = &runtime.stargate_link else {
            panic!("the pool path must run the pool proxy");
        };
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert!(!pool.is_ready());
        control_plane.assert_no_calls();

        let started = std::time::Instant::now();
        runtime.shutdown(ShutdownCause::Signal).await;
        assert!(started.elapsed() < Duration::from_secs(5));
        control_plane.assert_no_calls();
        assert!(control_plane.registrations.try_recv().is_err());
        upstream.shutdown().await;
        control_plane.shutdown().await;
    }

    #[test]
    fn readiness_gate_targets_the_declared_check_only_when_switched_on() {
        for (label, extra, expected_url, unchecked_protocol) in [
            (
                "off, malformed settings ignored",
                &[
                    "--readiness-health-port",
                    "x",
                    "--readiness-health-path",
                    "/ready",
                ][..],
                None,
                None,
            ),
            (
                "sidecar port",
                &[
                    "--readiness-gate",
                    "--readiness-health-path",
                    "/ready",
                    "--readiness-health-port",
                    "8001",
                    "--readiness-health-protocol",
                    "HTTP",
                ][..],
                Some("http://127.0.0.1:8001/ready"),
                None,
            ),
            (
                "port 0 uses the upstream port",
                &[
                    "--readiness-gate",
                    "--readiness-health-path",
                    "/v2/health/ready",
                    "--readiness-health-port",
                    "0",
                ][..],
                Some("http://127.0.0.1:8090/v2/health/ready"),
                None,
            ),
            (
                "no path and status 0 use the NVCF defaults",
                &[
                    "--readiness-gate",
                    "--readiness-health-expected-status",
                    "0",
                ][..],
                Some("http://127.0.0.1:8090/v2/health/ready"),
                None,
            ),
            (
                "gRPC keeps the upstream health paths",
                &[
                    "--readiness-gate",
                    "--readiness-health-path",
                    "/grpc.health.v1.Health/Check",
                    "--readiness-health-protocol",
                    "GRPC",
                ][..],
                None,
                Some("GRPC"),
            ),
        ] {
            let (_, plan) = startup(extra);

            assert_eq!(
                plan.readiness_gate.as_ref().map(ReadinessGate::url),
                expected_url,
                "{label}"
            );
            assert_eq!(
                plan.unchecked_readiness_protocol.as_deref(),
                unchecked_protocol,
                "{label}"
            );
        }
    }

    #[test]
    fn readiness_gate_rejects_malformed_settings_when_switched_on() {
        for (label, extra) in [
            (
                "bad port",
                &[
                    "--readiness-gate",
                    "--readiness-health-path",
                    "/ready",
                    "--readiness-health-port",
                    "x",
                ][..],
            ),
            (
                "bad status",
                &[
                    "--readiness-gate",
                    "--readiness-health-path",
                    "/ready",
                    "--readiness-health-expected-status",
                    "1000",
                ][..],
            ),
            (
                "bad timeout",
                &["--readiness-gate", "--readiness-health-timeout", "10s"][..],
            ),
        ] {
            let mut argv = vec![
                "pylon",
                "--upstream-http-base-url",
                "http://127.0.0.1:8090/",
            ];
            argv.extend_from_slice(extra);
            let args = <Args as Parser>::try_parse_from(argv).expect(label);

            assert!(
                PylonStartupPlan::from_args_and_inference_ready_timeout(&args, None).is_err(),
                "{label}"
            );
        }
    }

    #[test]
    fn iso8601_duration_parses_the_control_plane_timeout_format() {
        for (value, expected) in [
            ("PT10S", Some(Duration::from_secs(10))),
            ("PT1M30S", Some(Duration::from_secs(90))),
            ("PT2H", Some(Duration::from_secs(7200))),
            ("PT0.5S", Some(Duration::from_millis(500))),
            ("PT0S", Some(Duration::ZERO)),
            ("10s", None),
            ("PT", None),
            ("PT-1S", None),
            ("PT1.5M", None),
            ("PT30S1H", None),
            ("P1D", None),
        ] {
            assert_eq!(parse_iso8601_duration(value), expected, "{value}");
        }
    }

    #[test]
    fn calibration_step_limit_defaults_to_five_seconds_only_with_a_seed() {
        for (label, extra, expected) in [
            ("seed", &["--initial-input-tps", "100"][..], 5_000),
            ("no seed", &[][..], 30_000),
            (
                "seed, explicit",
                &[
                    "--initial-input-tps",
                    "100",
                    "--bringup-calibration-timeout-ms",
                    "1000",
                ][..],
                1_000,
            ),
            (
                "no seed, explicit",
                &["--bringup-calibration-timeout-ms", "1000"][..],
                1_000,
            ),
        ] {
            let mut argv = vec![
                "pylon",
                "--upstream-http-base-url",
                "http://127.0.0.1:8090/",
                "--do-calibration",
            ];
            argv.extend_from_slice(extra);
            let args = <Args as Parser>::try_parse_from(argv).expect(label);

            let Ok(ModelInitialization::Calibration(config)) =
                model_initialization_from_args(&args)
            else {
                panic!("{label}: expected a calibration plan");
            };
            assert_eq!(
                config.calibration_timeout,
                Duration::from_millis(expected),
                "{label}"
            );
        }
    }

    #[test]
    fn calibration_warmup_limit_comes_from_its_flag() {
        let args = <Args as Parser>::try_parse_from([
            "pylon",
            "--upstream-http-base-url",
            "http://127.0.0.1:8090/",
            "--do-calibration",
            "--bringup-warmup-timeout-ms",
            "2500",
        ])
        .expect("arguments should parse");

        let Ok(ModelInitialization::Calibration(config)) = model_initialization_from_args(&args)
        else {
            panic!("expected a calibration plan");
        };
        assert_eq!(config.warmup_timeout, Duration::from_millis(2_500));
    }

    fn runtime_args(
        upstream: &str,
        stargate: SocketAddr,
        model_ids: &[&str],
        bootstrap_args: &[&str],
    ) -> Args {
        let mut args = vec![
            "pylon".to_string(),
            "--upstream-http-base-url".to_string(),
            upstream.to_string(),
            "--stargate-address".to_string(),
            format!("http://{stargate}"),
            "--inference-server-id".to_string(),
            "pylon-a".to_string(),
            "--cluster-id".to_string(),
            "cluster-a".to_string(),
            "--quic-listen-addr".to_string(),
            "127.0.0.1:0".to_string(),
            "--metrics-host".to_string(),
            "127.0.0.1".to_string(),
            "--metrics-port".to_string(),
            "0".to_string(),
            "--engine-stats-stream".to_string(),
            "off".to_string(),
            "--disable-bringup".to_string(),
            "--min-update-interval-ms".to_string(),
            "10".to_string(),
        ];
        for model_id in model_ids {
            args.push("--model-name".to_string());
            args.push((*model_id).to_string());
        }
        args.extend(bootstrap_args.iter().map(|arg| (*arg).to_string()));
        Args::try_parse_from(args).expect("runtime args should parse")
    }

    #[derive(Clone)]
    struct TestUpstreamState {
        calibration_requests: Arc<AtomicUsize>,
        calibration_generations: Arc<StdMutex<HashSet<String>>>,
        calibration_plans: Arc<AtomicUsize>,
        calibration_started: mpsc::UnboundedSender<String>,
        calibration_release: Arc<Semaphore>,
        calibration_request_errors: bool,
    }

    struct TestUpstream {
        base_url: String,
        calibration_requests: Arc<AtomicUsize>,
        calibration_plans: Arc<AtomicUsize>,
        calibration_started: mpsc::UnboundedReceiver<String>,
        calibration_release: Arc<Semaphore>,
        task: tokio::task::JoinHandle<()>,
    }

    impl TestUpstream {
        async fn spawn(calibration_request_errors: bool) -> Self {
            let listener = TcpListener::bind("127.0.0.1:0")
                .await
                .expect("test upstream should bind");
            let addr = listener.local_addr().expect("test upstream address");
            let calibration_requests = Arc::new(AtomicUsize::new(0));
            let calibration_plans = Arc::new(AtomicUsize::new(0));
            let (calibration_started, calibration_started_rx) = mpsc::unbounded_channel();
            let calibration_release = Arc::new(Semaphore::new(0));
            let state = TestUpstreamState {
                calibration_requests: calibration_requests.clone(),
                calibration_generations: Arc::new(StdMutex::new(HashSet::new())),
                calibration_plans: calibration_plans.clone(),
                calibration_started,
                calibration_release: calibration_release.clone(),
                calibration_request_errors,
            };
            let app = Router::new()
                .route("/health", get(|| async { "ok" }))
                .route(
                    "/v1/models",
                    get(|| async { Json(serde_json::json!({"data": []})) }),
                )
                .route("/v1/chat/completions", post(test_calibration_completion))
                .with_state(state);
            let task = tokio::spawn(async move {
                axum::serve(listener, app)
                    .await
                    .expect("test upstream should serve");
            });
            Self {
                base_url: format!("http://{addr}"),
                calibration_requests,
                calibration_plans,
                calibration_started: calibration_started_rx,
                calibration_release,
                task,
            }
        }

        async fn shutdown(self) {
            self.task.abort();
            let _ = self.task.await;
        }
    }

    async fn test_calibration_completion(
        State(state): State<TestUpstreamState>,
        headers: HeaderMap,
        Json(request): Json<serde_json::Value>,
    ) -> AxumResponse {
        state.calibration_requests.fetch_add(1, Ordering::SeqCst);
        let model_id = request["model"].as_str().unwrap_or_default().to_string();
        let generation = headers
            .get(HEADER_REQUEST_ID)
            .and_then(|value| value.to_str().ok())
            .and_then(|request_id| request_id.rsplit_once('-').map(|(prefix, _)| prefix))
            .expect("calibration request should carry an exact-generation request ID");
        let first_request = state
            .calibration_generations
            .lock()
            .expect("calibration generation set should not be poisoned")
            .insert(generation.to_string());
        if first_request {
            state.calibration_plans.fetch_add(1, Ordering::SeqCst);
            state
                .calibration_started
                .send(model_id)
                .expect("test should still observe calibration");
        }
        let permit = state
            .calibration_release
            .acquire()
            .await
            .expect("test calibration gate should remain open");
        permit.forget();
        if state.calibration_request_errors {
            return StatusCode::INTERNAL_SERVER_ERROR.into_response();
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
        Json(serde_json::json!({"usage": {"completion_tokens": 1}})).into_response()
    }

    type TestWatchStream =
        Pin<Box<dyn Stream<Item = Result<WatchStargatesResponse, Status>> + Send + 'static>>;
    type TestRegistrationStream =
        Pin<Box<dyn Stream<Item = Result<InferenceServerAck, Status>> + Send + 'static>>;

    #[derive(Clone)]
    struct TestControlPlaneService {
        address: String,
        watch_calls: Arc<AtomicUsize>,
        register_calls: Arc<AtomicUsize>,
        registrations: mpsc::UnboundedSender<InferenceServerRegistration>,
    }

    #[tonic::async_trait]
    impl StargateControlPlane for TestControlPlaneService {
        type WatchStargatesStream = TestWatchStream;
        type RegisterInferenceServerStream = TestRegistrationStream;

        async fn watch_stargates(
            &self,
            _request: Request<WatchStargatesRequest>,
        ) -> Result<Response<Self::WatchStargatesStream>, Status> {
            self.watch_calls.fetch_add(1, Ordering::SeqCst);
            let snapshot = WatchStargatesResponse {
                stargates: vec![StargateInfo {
                    stargate_id: "stargate-a".to_string(),
                    advertise_addr: self.address.clone(),
                    http_advertise_addr: String::new(),
                    grpc_pylon_dial_addr: String::new(),
                    ..Default::default()
                }],
                watch_stargate_urls: Vec::new(),
                ..Default::default()
            };
            Ok(Response::new(Box::pin(
                tokio_stream::once(Ok(snapshot)).chain(tokio_stream::pending()),
            )))
        }

        async fn register_inference_server(
            &self,
            request: Request<tonic::Streaming<InferenceServerRegistration>>,
        ) -> Result<Response<Self::RegisterInferenceServerStream>, Status> {
            self.register_calls.fetch_add(1, Ordering::SeqCst);
            let mut registrations = request.into_inner();
            let observed_registrations = self.registrations.clone();
            tokio::spawn(async move {
                if let Ok(Some(registration)) = registrations.message().await {
                    let _ = observed_registrations.send(registration);
                }
            });
            Ok(Response::new(Box::pin(
                tokio_stream::once(Ok(InferenceServerAck::default()))
                    .chain(tokio_stream::pending()),
            )))
        }
    }

    struct TestControlPlane {
        addr: SocketAddr,
        watch_calls: Arc<AtomicUsize>,
        register_calls: Arc<AtomicUsize>,
        registrations: mpsc::UnboundedReceiver<InferenceServerRegistration>,
        task: tokio::task::JoinHandle<()>,
    }

    impl TestControlPlane {
        async fn spawn() -> Self {
            let listener = TcpListener::bind("127.0.0.1:0")
                .await
                .expect("test control plane should bind");
            let addr = listener.local_addr().expect("test control plane address");
            let watch_calls = Arc::new(AtomicUsize::new(0));
            let register_calls = Arc::new(AtomicUsize::new(0));
            let (registrations, registrations_rx) = mpsc::unbounded_channel();
            let service = TestControlPlaneService {
                address: format!("http://{addr}"),
                watch_calls: watch_calls.clone(),
                register_calls: register_calls.clone(),
                registrations,
            };
            let task = tokio::spawn(async move {
                tonic::transport::Server::builder()
                    .add_service(StargateControlPlaneServer::new(service))
                    .serve_with_incoming(TcpListenerStream::new(listener))
                    .await
                    .expect("test control plane should serve");
            });
            Self {
                addr,
                watch_calls,
                register_calls,
                registrations: registrations_rx,
                task,
            }
        }

        fn assert_no_calls(&self) {
            assert_eq!(self.watch_calls.load(Ordering::SeqCst), 0);
            assert_eq!(self.register_calls.load(Ordering::SeqCst), 0);
        }

        async fn first_registration(&mut self) -> InferenceServerRegistration {
            match tokio::time::timeout(Duration::from_secs(2), self.registrations.recv()).await {
                Ok(Some(registration)) => registration,
                result => panic!(
                    "registration should arrive: result={result:?}, watch_calls={}, register_calls={}",
                    self.watch_calls.load(Ordering::SeqCst),
                    self.register_calls.load(Ordering::SeqCst),
                ),
            }
        }

        async fn shutdown(self) {
            self.task.abort();
            let _ = self.task.await;
        }
    }

    fn test_forwarding(plan: &PylonStartupPlan) -> TunnelForwardingConfig {
        let metrics = PylonMetrics::new().expect("metrics should initialize");
        tunnel_forwarding_config_from_plan(plan, PylonRuntimeState::default(), metrics)
    }

    #[test]
    fn exact_chat_usage_cli_is_disabled_by_default_and_accepts_opt_in() {
        let (_, default_plan) = startup(&[]);
        assert!(!default_plan.force_chat_completions_include_usage);
        assert!(!test_forwarding(&default_plan).force_chat_completions_include_usage);

        let (_, enabled_plan) = startup(&["--force-chat-completions-include-usage"]);
        assert!(enabled_plan.force_chat_completions_include_usage);
        assert!(test_forwarding(&enabled_plan).force_chat_completions_include_usage);
    }

    #[test]
    fn output_token_calibration_defaults_off_and_accepts_single_pylon() {
        let (_, default_plan) = startup(&[]);
        assert_eq!(
            default_plan.output_token_calibration,
            OutputTokenCalibrationMode::Off
        );

        let (_, enabled_plan) = startup(&["--output-token-calibration", "single-pylon"]);
        assert_eq!(
            enabled_plan.output_token_calibration,
            OutputTokenCalibrationMode::SinglePylon
        );

        let (_, reverse_plan) = startup(&[
            "--backend-connectivity",
            "reverse",
            "--output-token-calibration",
            "single-pylon",
        ]);
        assert_eq!(
            reverse_plan.output_token_calibration,
            OutputTokenCalibrationMode::SinglePylon
        );
    }

    fn test_observation() -> RequestObservation {
        RequestObservation {
            endpoint: RequestObservationEndpoint::ChatCompletions,
            request_id: "request-a".to_string(),
            routing_key: None,
            model_id: "model-a".to_string(),
            priority: 0,
            input_tokens: 8,
            embedding_items: 0,
            embedding_items_observed: false,
            upstream_status: None,
            output_messages: 0,
            output_tokens: 0,
            output_tokens_explicit: false,
            output_tokens_from_chunk_usage: false,
            state: RequestObservationState::Queued,
            time_to_response_headers: None,
            time_to_first_output: None,
            time_to_first_token: None,
            total_duration: Duration::ZERO,
        }
    }

    async fn receive_queued_model_stats(
        runtime_state: &PylonRuntimeState,
        model_id: &str,
    ) -> pylon_lib::CurrentModelStats {
        tokio::time::timeout(Duration::from_secs(1), async {
            let mut poll = tokio::time::interval(Duration::from_millis(1));
            loop {
                poll.tick().await;
                if let Some(stats) = runtime_state.model_stats(model_id)
                    && stats.queue_size > 0
                {
                    break stats;
                }
            }
        })
        .await
        .expect("model stats should arrive")
    }

    async fn test_running_pylon(stats_collector: StatsCollectorHandle) -> RunningPylon {
        let metrics = PylonMetrics::new().expect("metrics should initialize");
        let model_lifecycle = start_model_lifecycle(
            ModelLifecycleConfig {
                upstream_http_base_url: "http://127.0.0.1:1".to_string(),
                source: ModelSource::Static(BTreeSet::new()),
                initialization: ModelInitialization::ConfiguredInputTps { input_tps: 1.0 },
                bringup: BringupConfig {
                    enabled: false,
                    ..BringupConfig::default()
                },
                health_paths: UpstreamHealthPaths::default(),
                readiness_gate: None,
                startup_health_wait: Duration::ZERO,
            },
            PylonRuntimeState::default(),
            &stats_collector,
            None,
        )
        .await
        .expect("test model lifecycle should start");
        RunningPylon {
            inference_server_id: "test-pylon".to_string(),
            stargate_link: StargateLink::Registration(InferenceServerRegistrationClient::default()),
            engine_stats_stream: None,
            stats_collector,
            model_lifecycle,
            metrics_server: start_metrics_server(
                "127.0.0.1:0".parse().expect("metrics address should parse"),
                metrics.registry(),
                StartupReadiness::default(),
            )
            .await
            .expect("metrics server should start"),
            tunnel: None,
            registration_inference_server_url: "quic://127.0.0.1:4567".to_string(),
            initial_model_ids: Vec::new(),
        }
    }

    fn active_test_stats_collector() -> StatsCollectorHandle {
        let config = StatsCollectorConfig::default();
        let (runtime_state, request_observation_rx) = PylonRuntimeState::observed(
            InferenceServerStatus::Unknown,
            &[],
            config.observation_channel_capacity,
            None,
        );
        start_stats_collector_with_engine_stats(config, request_observation_rx, None, runtime_state)
    }

    #[test]
    fn engine_stats_runtime_off_mode_leaves_stats_updates_unclaimed() {
        let (args, plan) = startup(&["--engine-stats-stream", "off"]);
        let metrics = PylonMetrics::new().expect("metrics should initialize");
        let config = StatsCollectorConfig::default();
        assert!(
            start_engine_stats_runtime(
                &args,
                &plan,
                metrics,
                &config,
                PylonRuntimeState::default(),
            )
            .is_none()
        );
    }

    #[tokio::test]
    async fn engine_stats_runtime_required_mode_claims_stats_updates() {
        let (args, plan) = startup(&["--engine-stats-stream", "required"]);
        let metrics = PylonMetrics::new().expect("metrics should initialize");
        let config = StatsCollectorConfig::default();
        let (engine_stats_stream, _stats_update_rx) = start_engine_stats_runtime(
            &args,
            &plan,
            metrics,
            &config,
            PylonRuntimeState::default(),
        )
        .expect("required engine stats should start a stream task");
        engine_stats_stream.handle.shutdown().await;
    }

    #[test]
    fn only_successful_auto_engine_stats_completion_is_nonfatal() {
        let completed = Ok(());

        assert!(engine_stats_exit_is_expected(
            Some(EngineStatsStreamMode::Auto),
            &completed,
        ));
        assert!(!engine_stats_exit_is_expected(
            Some(EngineStatsStreamMode::Required),
            &completed,
        ));
        assert!(!engine_stats_exit_is_expected(None, &completed));
    }

    #[tokio::test]
    async fn reverse_mode_direct_tunnel_startup_returns_no_tunnel_without_binding() {
        let (args, plan) = startup(&["--backend-connectivity", "reverse"]);
        let forwarding = test_forwarding(&plan);
        let tunnel = start_direct_tunnel_from_plan(&args, &plan, &forwarding, None, None, None)
            .await
            .expect("reverse mode should not start a direct tunnel");

        assert!(tunnel.is_none());
        assert_eq!(registration_url(&plan, tunnel.as_ref()), plan.upstream);
    }

    #[tokio::test]
    async fn direct_mode_direct_tunnel_startup_binds_and_reports_quic_url() {
        let (args, plan) = startup(&["--quic-listen-addr", "127.0.0.1:0"]);
        let forwarding = test_forwarding(&plan);
        let tunnel = start_direct_tunnel_from_plan(&args, &plan, &forwarding, None, None, None)
            .await
            .expect("direct mode should bind a direct tunnel")
            .expect("direct mode should return the tunnel handle");

        assert!(registration_url(&plan, Some(&tunnel)).starts_with("quic://127.0.0.1:"));
        tunnel.shutdown().await;
    }

    #[test]
    fn upstream_backend_flows_from_args_to_forwarding_config() {
        let (_, default_plan) = startup(&[]);
        let forwarding = test_forwarding(&default_plan);
        assert_eq!(forwarding.upstream_backend, UpstreamBackend::Dynamo);
        assert_eq!(
            forwarding.priority_ceiling,
            pylon_lib::DEFAULT_PRIORITY_CEILING
        );

        let (_, passthrough_plan) = startup(&[
            "--pylon-upstream-backend",
            "passthrough",
            "--pylon-priority-ceiling",
            "600",
        ]);
        let forwarding = test_forwarding(&passthrough_plan);
        assert_eq!(forwarding.upstream_backend, UpstreamBackend::Passthrough);
        assert_eq!(forwarding.priority_ceiling, 600);
    }

    #[test]
    fn stream_timeouts_flow_from_args_to_forwarding_config() {
        let (_, default_plan) = startup(&[]);
        let forwarding = test_forwarding(&default_plan);
        assert_eq!(
            forwarding.first_output_timeout,
            pylon_lib::DEFAULT_FIRST_OUTPUT_TIMEOUT
        );
        assert_eq!(
            forwarding.output_chunk_timeout,
            pylon_lib::DEFAULT_OUTPUT_CHUNK_TIMEOUT
        );

        let (_, custom_plan) = startup(&[
            "--pylon-first-output-timeout-ms",
            "45000",
            "--pylon-output-chunk-timeout-ms",
            "7000",
        ]);
        let forwarding = test_forwarding(&custom_plan);
        assert_eq!(forwarding.first_output_timeout, Duration::from_secs(45));
        assert_eq!(forwarding.output_chunk_timeout, Duration::from_secs(7));
    }

    #[test]
    fn upstream_health_paths_default_and_flow_to_the_forwarding_config() {
        let (_, default_plan) = startup(&[]);
        assert_eq!(
            test_forwarding(&default_plan)
                .upstream_health_paths
                .probe_path(),
            "/health"
        );
        assert_eq!(default_plan.startup_health_wait, Duration::from_secs(60));

        let (_, configured_plan) = startup(&[
            "--upstream-health-path",
            "/v1/health/ready",
            "--upstream-health-wait-ms",
            "5000",
        ]);
        assert_eq!(
            test_forwarding(&configured_plan)
                .upstream_health_paths
                .probe_path(),
            "/v1/health/ready"
        );
        assert_eq!(
            configured_plan.startup_health_wait,
            Duration::from_millis(5000)
        );
    }

    fn startup_with_inference_ready_timeout(
        extra: &[&str],
        inference_ready_timeout: Option<&str>,
    ) -> PylonStartupPlan {
        let (args, _) = startup(extra);
        PylonStartupPlan::from_args_and_inference_ready_timeout(&args, inference_ready_timeout)
            .expect("startup plan should build")
    }

    #[test]
    fn startup_health_wait_defaults_to_inference_ready_timeout() {
        let plan = startup_with_inference_ready_timeout(&[], Some("2h0m0s"));
        assert_eq!(plan.startup_health_wait, Duration::from_secs(7200));
        assert_eq!(plan.ignored_inference_ready_timeout, None);

        for value in [None, Some("0s")] {
            let plan = startup_with_inference_ready_timeout(&[], value);
            assert_eq!(plan.startup_health_wait, DEFAULT_STARTUP_HEALTH_WAIT);
            assert_eq!(plan.ignored_inference_ready_timeout, None);
        }
    }

    #[test]
    fn explicit_upstream_health_wait_overrides_inference_ready_timeout() {
        let plan = startup_with_inference_ready_timeout(
            &["--upstream-health-wait-ms", "5000"],
            Some("2h0m0s"),
        );
        assert_eq!(plan.startup_health_wait, Duration::from_millis(5000));

        let plan =
            startup_with_inference_ready_timeout(&["--upstream-health-wait-ms", "0"], Some("bad"));
        assert_eq!(plan.startup_health_wait, Duration::ZERO);
        assert_eq!(plan.ignored_inference_ready_timeout, None);
    }

    #[test]
    fn invalid_inference_ready_timeout_falls_back_to_the_default_wait() {
        for value in ["2 hours", "7200", "-5m"] {
            let plan = startup_with_inference_ready_timeout(&[], Some(value));
            assert_eq!(
                plan.startup_health_wait, DEFAULT_STARTUP_HEALTH_WAIT,
                "{value}"
            );
            assert_eq!(plan.ignored_inference_ready_timeout.as_deref(), Some(value));
        }

        let plan = startup_with_inference_ready_timeout(&[], Some(""));
        assert_eq!(plan.startup_health_wait, DEFAULT_STARTUP_HEALTH_WAIT);
        assert_eq!(plan.ignored_inference_ready_timeout, None);
    }

    #[test]
    fn parse_go_duration_accepts_go_duration_strings() {
        for (value, expected) in [
            ("2h0m0s", Duration::from_secs(7200)),
            ("30m0s", Duration::from_secs(1800)),
            ("90s", Duration::from_secs(90)),
            ("1h30m", Duration::from_secs(5400)),
            ("500ms", Duration::from_millis(500)),
            ("1.5h", Duration::from_secs(5400)),
            ("1m30.25s", Duration::from_millis(90_250)),
            (".5s", Duration::from_millis(500)),
            ("1.5\u{b5}s", Duration::from_nanos(1500)),
            ("2us3ns", Duration::from_nanos(2003)),
            ("0s", Duration::ZERO),
            ("0", Duration::ZERO),
            ("+10m", Duration::from_secs(600)),
            ("+0", Duration::ZERO),
        ] {
            assert_eq!(parse_go_duration(value), Some(expected), "{value}");
        }
    }

    #[test]
    fn parse_go_duration_rejects_malformed_strings() {
        for value in [
            "",
            "90",
            "h",
            ".s",
            "1..5s",
            "1x",
            "-1s",
            "+",
            "++1s",
            " 1s",
            "1s ",
            "1 s",
            "1d",
            "99999999999999999999h",
        ] {
            assert_eq!(parse_go_duration(value), None, "{value}");
        }
    }

    #[test]
    fn direct_tunnel_config_from_plan_preserves_runtime_inputs() {
        let (args, plan) = startup(&[
            "--inference-server-id",
            "pylon-a",
            "--quic-listen-addr",
            "127.0.0.1:4567",
            "--tunnel-protocol",
            "webtransport",
            "--pylon-local-connect-failures-retryable=true",
            "--pylon-queue-mismatch-retry-enabled=false",
            "--collect-quality-metrics",
        ]);
        let forwarding = test_forwarding(&plan);
        let metrics = forwarding.metrics.clone().unwrap();

        let config = direct_tunnel_config(
            &args,
            &plan,
            &forwarding,
            Some(b"cert"),
            Some(b"key".to_vec()),
        )
        .expect("direct mode should build tunnel config");

        assert_eq!(config.listen_addr, "127.0.0.1:4567".parse().unwrap());
        assert_eq!(config.upstream_http_base_url, "http://127.0.0.1:8090");
        assert_eq!(config.inference_server_id.as_deref(), Some("pylon-a"));
        assert_eq!(config.tls_cert_pem.as_deref(), Some(&b"cert"[..]));
        assert_eq!(config.tls_key_pem.as_deref(), Some(&b"key"[..]));
        assert_eq!(
            config.tunnel_protocol,
            TunnelTransportProtocol::WebTransport
        );
        assert!(config.forwarding.retry.local_connect_failures_retryable);
        assert!(!config.forwarding.queue_mismatch_retry.enabled);
        assert!(
            config
                .forwarding
                .request_quality_monitor
                .collect_quality_metrics
        );
        assert!(Arc::ptr_eq(
            config.forwarding.metrics.as_ref().unwrap(),
            &metrics
        ));
    }

    #[test]
    fn direct_tunnel_config_is_absent_for_reverse_mode() {
        let (args, plan) = startup(&["--backend-connectivity", "reverse"]);
        let forwarding = test_forwarding(&plan);

        assert!(direct_tunnel_config(&args, &plan, &forwarding, None, None).is_none());
    }

    #[test]
    fn registration_config_from_plan_preserves_direct_registration_contract() {
        let (args, plan) = startup(&[
            "--stargate-address",
            "http://stargate:50071",
            "--inference-server-id",
            "pylon-a",
            "--min-update-interval-ms",
            "250",
        ]);
        let forwarding = test_forwarding(&plan);

        let config = registration_config_from_plan(
            &args,
            &plan,
            forwarding,
            "quic://127.0.0.1:4567".to_string(),
            None,
            None,
        );

        assert_eq!(config.seeds, ["http://stargate:50071"]);
        assert_eq!(config.inference_server_id, "pylon-a");
        assert_eq!(config.inference_server_url, "quic://127.0.0.1:4567");
        assert_eq!(config.min_update_interval, Duration::from_millis(250));
        assert!(!config.reverse_tunnel);
        assert_eq!(
            config.shutdown_drain_timeout,
            pylon_lib::DEFAULT_SHUTDOWN_DRAIN_TIMEOUT
        );
    }

    #[test]
    fn registration_config_from_plan_preserves_reverse_registration_contract() {
        let (args, plan) = startup(&[
            "--backend-connectivity",
            "reverse",
            "--stargate-address",
            "http://stargate:50071",
            "--inference-server-id",
            "pylon-a",
            "--cluster-id",
            "shared-cluster",
            "--min-update-interval-ms",
            "250",
            "--quic-insecure",
            "--tunnel-protocol",
            "http3",
            "--disable-bringup",
            "--active-canary-interval-ms",
            "123",
            "--canary-max-generation-threshold",
            "77",
            "--calibration-requests",
            "3",
            "--calibration-prompt-units",
            "512",
            "--calibration-max-concurrency",
            "2",
            "--bringup-canary-timeout-ms",
            "456",
            "--bringup-calibration-timeout-ms",
            "789",
            "--auth-token",
            "token-from-cli",
            "--pylon-shutdown-drain-timeout-ms",
            "55000",
        ]);
        let forwarding = test_forwarding(&plan);
        let metrics = forwarding.metrics.clone().unwrap();

        let config = registration_config_from_plan(
            &args,
            &plan,
            forwarding,
            "http://127.0.0.1:8090".to_string(),
            Some(b"trusted reverse cert".to_vec()),
            Some(b"trusted grpc CA".to_vec()),
        );

        assert_eq!(config.seeds, ["http://stargate:50071"]);
        assert_eq!(config.inference_server_id, "pylon-a");
        assert_eq!(config.cluster_id, "shared-cluster");
        assert_eq!(config.inference_server_url, "http://127.0.0.1:8090");
        assert_eq!(config.min_update_interval, Duration::from_millis(250));
        assert!(config.reverse_tunnel);
        assert_eq!(
            config.tls_cert_pem.as_deref(),
            Some(&b"trusted reverse cert"[..])
        );
        assert_eq!(
            config.grpc_tls_ca_cert_pem.as_deref(),
            Some(&b"trusted grpc CA"[..])
        );
        assert!(config.quic_insecure);
        assert_eq!(config.tunnel_protocol, TunnelTransportProtocol::Http3);
        assert_eq!(config.shutdown_drain_timeout, Duration::from_secs(55));
        assert!(Arc::ptr_eq(
            config.forwarding.metrics.as_ref().unwrap(),
            &metrics
        ));
        assert!(matches!(
            config.auth_token_provider.as_deref(),
            Some(AuthTokenProvider::Static(token)) if token == "token-from-cli"
        ));
    }

    #[test]
    fn grpc_tls_ca_bundle_loads_once_from_the_configured_path() {
        let root = tempfile::tempdir().expect("test directory should create");
        let path = root.path().join("grpc-ca.pem");
        let mut params = rcgen::CertificateParams::default();
        params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        let key = rcgen::KeyPair::generate().expect("test CA key should generate");
        let pem = params
            .self_signed(&key)
            .expect("test CA certificate should generate")
            .pem()
            .into_bytes();
        std::fs::write(&path, &pem).expect("test CA should write");
        let path = path.to_string_lossy().into_owned();
        let (args, _) = startup(&["--grpc-tls-ca-cert-path", &path]);

        assert_eq!(
            load_grpc_tls_ca_cert(&args)
                .expect("configured gRPC CA should load")
                .as_deref(),
            Some(pem.as_slice())
        );
    }

    #[test]
    fn reverse_mode_reuses_quic_trust_for_https_when_grpc_override_is_unset() {
        let root = tempfile::tempdir().expect("test directory should create");
        let path = root.path().join("shared-ca.pem");
        let mut params = rcgen::CertificateParams::default();
        params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        let key = rcgen::KeyPair::generate().expect("test CA key should generate");
        let pem = params
            .self_signed(&key)
            .expect("test CA certificate should generate")
            .pem()
            .into_bytes();
        std::fs::write(&path, &pem).expect("test CA should write");
        let path = path.to_string_lossy().into_owned();
        let (args, _) = startup(&[
            "--backend-connectivity",
            "reverse",
            "--stargate-address",
            "https://stargate.example.test:50071",
            "--tls-cert-path",
            &path,
        ]);

        assert_eq!(
            load_grpc_tls_ca_cert(&args)
                .expect("reverse-mode shared CA should load")
                .as_deref(),
            Some(pem.as_slice())
        );
    }

    #[test]
    fn reverse_mode_does_not_reuse_quic_trust_for_plaintext_grpc() {
        let root = tempfile::tempdir().expect("test directory should create");
        let path = root.path().join("quic-ca.pem");
        std::fs::write(&path, b"not a gRPC CA bundle").expect("QUIC trust should write");
        let path = path.to_string_lossy().into_owned();
        let (args, _) = startup(&[
            "--backend-connectivity",
            "reverse",
            "--stargate-address",
            "http://stargate.example.test:50071",
            "--tls-cert-path",
            &path,
        ]);

        assert!(
            load_grpc_tls_ca_cert(&args)
                .expect("plaintext gRPC should not load the QUIC trust bundle")
                .is_none()
        );
    }

    #[test]
    fn grpc_ca_override_takes_precedence_over_reverse_quic_trust() {
        let root = tempfile::tempdir().expect("test directory should create");
        let shared_path = root.path().join("shared-ca.pem");
        let override_path = root.path().join("grpc-ca.pem");
        let ca_pem = |common_name: &str| {
            let mut params = rcgen::CertificateParams::default();
            params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
            params
                .distinguished_name
                .push(rcgen::DnType::CommonName, common_name);
            let key = rcgen::KeyPair::generate().expect("test CA key should generate");
            params
                .self_signed(&key)
                .expect("test CA certificate should generate")
                .pem()
                .into_bytes()
        };
        let shared_pem = ca_pem("shared-ca");
        let override_pem = ca_pem("grpc-ca");
        std::fs::write(&shared_path, shared_pem).expect("shared CA should write");
        std::fs::write(&override_path, &override_pem).expect("gRPC CA should write");
        let shared_path = shared_path.to_string_lossy().into_owned();
        let override_path = override_path.to_string_lossy().into_owned();
        let (args, _) = startup(&[
            "--backend-connectivity",
            "reverse",
            "--tls-cert-path",
            &shared_path,
            "--grpc-tls-ca-cert-path",
            &override_path,
        ]);

        assert_eq!(
            load_grpc_tls_ca_cert(&args)
                .expect("gRPC CA override should load")
                .as_deref(),
            Some(override_pem.as_slice())
        );
    }

    #[test]
    fn direct_mode_server_identity_is_not_loaded_as_grpc_trust() {
        let root = tempfile::tempdir().expect("test directory should create");
        let cert_path = root.path().join("server.pem");
        std::fs::write(&cert_path, b"not a CA bundle").expect("server identity should write");
        let cert_path = cert_path.to_string_lossy().into_owned();
        let (args, _) = startup(&["--tls-cert-path", &cert_path]);

        assert!(
            load_grpc_tls_ca_cert(&args)
                .expect("direct-mode server identity should be ignored for gRPC trust")
                .is_none()
        );
    }

    #[test]
    fn grpc_tls_ca_load_error_rejects_empty_and_malformed_bundles() {
        for (name, pem) in [
            ("empty", &b""[..]),
            (
                "malformed",
                &b"-----BEGIN CERTIFICATE-----\ndGVzdA==\n-----END CERTIFICATE-----\n"[..],
            ),
        ] {
            let root = tempfile::tempdir().expect("test directory should create");
            let path = root.path().join(format!("{name}-grpc-ca.pem"));
            std::fs::write(&path, pem).expect("test CA should write");
            let path = path.to_string_lossy().into_owned();
            let (args, _) = startup(&["--grpc-tls-ca-cert-path", &path]);

            let error = load_grpc_tls_ca_cert(&args).expect_err("invalid gRPC CA should fail");
            let message = format!("{error:#}");

            assert!(message.contains("contains no valid certificates"));
            assert!(message.contains(&path));
        }
    }

    #[test]
    fn grpc_tls_ca_load_error_rejects_partially_malformed_bundle() {
        let root = tempfile::tempdir().expect("test directory should create");
        let path = root.path().join("partially-malformed-grpc-ca.pem");
        let mut params = rcgen::CertificateParams::default();
        params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        let key = rcgen::KeyPair::generate().expect("test CA key should generate");
        let mut pem = params
            .self_signed(&key)
            .expect("test CA certificate should generate")
            .pem()
            .into_bytes();
        pem.extend_from_slice(
            b"-----BEGIN CERTIFICATE-----\ndGVzdA==\n-----END CERTIFICATE-----\n",
        );
        std::fs::write(&path, pem).expect("test CA should write");
        let path = path.to_string_lossy().into_owned();
        let (args, _) = startup(&["--grpc-tls-ca-cert-path", &path]);

        let error = load_grpc_tls_ca_cert(&args)
            .expect_err("a bundle with an ignored certificate should fail");
        assert!(
            error.to_string().contains("invalid certificate"),
            "unexpected error: {error:#}"
        );
    }

    #[test]
    fn grpc_tls_ca_load_error_identifies_the_configured_path() {
        let root = tempfile::tempdir().expect("test directory should create");
        let path = root.path().join("missing-grpc-ca.pem");
        let path = path.to_string_lossy().into_owned();
        let (args, _) = startup(&["--grpc-tls-ca-cert-path", &path]);

        let error = load_grpc_tls_ca_cert(&args).expect_err("missing gRPC CA should fail");
        let message = format!("{error:#}");

        assert!(message.contains("load gRPC TLS CA certificate"));
        assert!(message.contains(&path));
    }

    #[test]
    fn stats_config_uses_normalized_upstream() {
        let (args, plan) = startup(&[
            "--engine-stats-stream",
            "required",
            "--kv-cache-stats-path",
            "kv/live",
        ]);
        let stats = stats_collector_config_from_args(&args, &plan.upstream);

        assert_eq!(
            stats.kv_cache_stats_url.as_deref(),
            Some("http://127.0.0.1:8090/kv/live")
        );
        assert!(!stats.openai_fallback_stats_enabled);
    }

    #[tokio::test]
    async fn configured_input_tps_seeds_queue_estimates_before_engine_stats() {
        let (args, plan) = startup(&[]);
        let metrics = PylonMetrics::new().expect("metrics should initialize");
        let mut config = stats_collector_config_from_args(&args, &plan.upstream);
        config.openai_fallback_stats_enabled = true;
        let (runtime_state, request_observation_rx) = PylonRuntimeState::observed(
            InferenceServerStatus::Unknown,
            &[],
            config.observation_channel_capacity,
            Some(metrics),
        );
        let stats_collector = start_stats_collector_with_engine_stats(
            config,
            request_observation_rx,
            None,
            runtime_state.clone(),
        );
        let model_lifecycle = start_model_lifecycle(
            ModelLifecycleConfig {
                upstream_http_base_url: plan.upstream.clone(),
                source: ModelSource::Static(BTreeSet::from(["model-a".to_string()])),
                initialization: ModelInitialization::ConfiguredInputTps { input_tps: 1_000.0 },
                bringup: BringupConfig {
                    enabled: false,
                    ..BringupConfig::default()
                },
                health_paths: UpstreamHealthPaths::default(),
                readiness_gate: None,
                startup_health_wait: Duration::ZERO,
            },
            runtime_state.clone(),
            &stats_collector,
            None,
        )
        .await
        .expect("configured generation should initialize");
        let mut observation = test_observation();
        observation.input_tokens = 1000;

        runtime_state.observe_request_for_test(observation);
        let stats = receive_queued_model_stats(&runtime_state, "model-a").await;

        assert_eq!(stats.queue_size, 1);
        assert_eq!(
            stats
                .queue_time_estimate_ms_by_priority
                .as_ref()
                .and_then(|estimates| estimates.get(&0)),
            Some(&1000)
        );
        model_lifecycle.shutdown().await;
        stats_collector.shutdown().await;
    }

    #[tokio::test]
    async fn running_pylon_shutdown_stops_owned_metrics_server() {
        let runtime = test_running_pylon(active_test_stats_collector()).await;

        tokio::time::timeout(
            Duration::from_secs(1),
            runtime.shutdown(ShutdownCause::Signal),
        )
        .await
        .expect("owned metrics server should stop during shutdown");
    }

    #[tokio::test]
    async fn running_pylon_returns_error_when_stats_collector_exits() {
        let observation_rx = {
            let (_observation_tx, observation_rx) =
                flume::bounded::<pylon_lib::RequestObservationEvent>(1);
            observation_rx
        };
        let runtime = test_running_pylon(start_stats_collector_with_engine_stats(
            StatsCollectorConfig::default(),
            observation_rx,
            None,
            PylonRuntimeState::default(),
        ))
        .await;

        let error = tokio::time::timeout(
            Duration::from_secs(1),
            runtime.run_until_shutdown(std::future::pending::<std::io::Result<&'static str>>()),
        )
        .await
        .expect("critical stats exit should wake the runtime")
        .expect_err("critical stats exit should fail the runtime");

        assert!(error.to_string().contains("stats collector exited"));
    }

    #[tokio::test]
    async fn running_pylon_treats_sigterm_as_clean_shutdown() {
        let runtime = test_running_pylon(active_test_stats_collector()).await;

        tokio::time::timeout(
            Duration::from_secs(1),
            runtime.run_until_shutdown(async { Ok("SIGTERM") }),
        )
        .await
        .expect("SIGTERM shutdown should finish")
        .expect("SIGTERM should be a clean runtime exit");
    }

    #[tokio::test]
    async fn every_model_finishes_local_calibration_before_the_first_stargate_rpc() {
        let mut upstream = TestUpstream::spawn(false).await;
        let mut control_plane = TestControlPlane::spawn().await;
        let args = runtime_args(
            &upstream.base_url,
            control_plane.addr,
            &["model-a", "model-b"],
            &[
                "--do-calibration",
                "--calibration-requests",
                "1",
                "--calibration-prompt-units",
                "256",
                "--calibration-max-concurrency",
                "1",
                "--bringup-calibration-timeout-ms",
                "1000",
            ],
        );
        let plan = PylonStartupPlan::from_args_and_inference_ready_timeout(&args, None)
            .expect("startup plan should build");
        let startup = tokio::spawn(async move { start_pylon_runtime(&args, &plan).await });

        assert_eq!(
            upstream.calibration_started.recv().await.as_deref(),
            Some("model-a")
        );
        control_plane.assert_no_calls();
        upstream.calibration_release.add_permits(5);
        assert_eq!(
            upstream.calibration_started.recv().await.as_deref(),
            Some("model-b")
        );
        control_plane.assert_no_calls();
        upstream.calibration_release.add_permits(5);

        let registration = control_plane.first_registration().await;
        assert_eq!(upstream.calibration_plans.load(Ordering::SeqCst), 2);
        assert!(upstream.calibration_requests.load(Ordering::SeqCst) >= 4);
        assert_eq!(control_plane.watch_calls.load(Ordering::SeqCst), 1);
        assert_eq!(control_plane.register_calls.load(Ordering::SeqCst), 1);
        assert_eq!(registration.models.len(), 2);
        for model_id in ["model-a", "model-b"] {
            let input_tps = registration.models[model_id]
                .stats
                .as_ref()
                .expect("first heartbeat should contain stats")
                .last_mean_input_tps;
            assert!(input_tps.is_finite() && input_tps > 0.0);
        }

        startup
            .await
            .expect("pylon startup task should not panic")
            .expect("pylon startup should succeed")
            .shutdown(ShutdownCause::Signal)
            .await;
        upstream.shutdown().await;
        control_plane.shutdown().await;
    }

    #[tokio::test]
    async fn duplicate_model_flags_run_one_calibration_plan() {
        let mut upstream = TestUpstream::spawn(false).await;
        let mut control_plane = TestControlPlane::spawn().await;
        let args = runtime_args(
            &upstream.base_url,
            control_plane.addr,
            &["model-a", "model-a"],
            &[
                "--do-calibration",
                "--calibration-requests",
                "1",
                "--calibration-prompt-units",
                "256",
                "--bringup-calibration-timeout-ms",
                "1000",
            ],
        );
        let plan = PylonStartupPlan::from_args_and_inference_ready_timeout(&args, None)
            .expect("startup plan should build");
        let startup = tokio::spawn(async move { start_pylon_runtime(&args, &plan).await });

        assert_eq!(
            upstream.calibration_started.recv().await.as_deref(),
            Some("model-a")
        );
        upstream.calibration_release.add_permits(5);
        let runtime = startup
            .await
            .expect("pylon startup task should not panic")
            .expect("pylon startup should succeed");
        let registration = control_plane.first_registration().await;

        assert_eq!(upstream.calibration_plans.load(Ordering::SeqCst), 1);
        assert!(upstream.calibration_requests.load(Ordering::SeqCst) >= 2);
        assert_eq!(registration.models.len(), 1);
        assert!(registration.models.contains_key("model-a"));

        runtime.shutdown(ShutdownCause::Signal).await;
        upstream.shutdown().await;
        control_plane.shutdown().await;
    }

    #[tokio::test]
    async fn calibration_with_initial_input_tps_seeds_the_first_heartbeat_with_each_measured_rate()
    {
        let mut upstream = TestUpstream::spawn(false).await;
        let mut control_plane = TestControlPlane::spawn().await;
        let args = runtime_args(
            &upstream.base_url,
            control_plane.addr,
            &["model-a", "model-b"],
            &[
                "--do-calibration",
                "--initial-input-tps",
                "100",
                "--calibration-requests",
                "1",
                "--calibration-prompt-units",
                "256",
                "--calibration-max-concurrency",
                "1",
                "--bringup-calibration-timeout-ms",
                "1000",
            ],
        );
        let plan = PylonStartupPlan::from_args_and_inference_ready_timeout(&args, None)
            .expect("startup plan should build");
        let startup = tokio::spawn(async move { start_pylon_runtime(&args, &plan).await });

        assert_eq!(
            upstream.calibration_started.recv().await.as_deref(),
            Some("model-a")
        );
        control_plane.assert_no_calls();
        upstream.calibration_release.add_permits(5);
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(5), upstream.calibration_started.recv())
                .await
                .expect("model-b should calibrate before registration")
                .as_deref(),
            Some("model-b")
        );
        control_plane.assert_no_calls();
        upstream.calibration_release.add_permits(5);

        let registration = control_plane.first_registration().await;
        assert_eq!(upstream.calibration_plans.load(Ordering::SeqCst), 2);
        for model_id in ["model-a", "model-b"] {
            let input_tps = registration.models[model_id]
                .stats
                .as_ref()
                .expect("first heartbeat should contain stats")
                .last_mean_input_tps;
            assert!(
                input_tps.is_finite() && input_tps > 0.0 && input_tps != 100.0,
                "{model_id}: {input_tps}"
            );
        }

        startup
            .await
            .expect("pylon startup task should not panic")
            .expect("pylon startup should succeed")
            .shutdown(ShutdownCause::Signal)
            .await;
        upstream.shutdown().await;
        control_plane.shutdown().await;
    }

    #[tokio::test]
    async fn uncalibrated_models_are_advertised_without_positive_input_tps() {
        let upstream = TestUpstream::spawn(false).await;
        let mut control_plane = TestControlPlane::spawn().await;
        let args = runtime_args(
            &upstream.base_url,
            control_plane.addr,
            &["model-a", "model-b"],
            &[],
        );
        let plan = PylonStartupPlan::from_args_and_inference_ready_timeout(&args, None)
            .expect("startup plan should build");
        let runtime = start_pylon_runtime(&args, &plan)
            .await
            .expect("pylon startup should succeed");

        let registration = control_plane.first_registration().await;
        assert_eq!(upstream.calibration_requests.load(Ordering::SeqCst), 0);
        assert_eq!(registration.models.len(), 2);
        for model_id in ["model-a", "model-b"] {
            assert_eq!(
                registration.models[model_id]
                    .stats
                    .as_ref()
                    .expect("first heartbeat should contain stats")
                    .last_mean_input_tps,
                0.0
            );
        }

        runtime.shutdown(ShutdownCause::Signal).await;
        upstream.shutdown().await;
        control_plane.shutdown().await;
    }

    #[tokio::test]
    async fn initial_calibration_request_error_returns_before_any_stargate_rpc() {
        let mut upstream = TestUpstream::spawn(true).await;
        let control_plane = TestControlPlane::spawn().await;
        let args = runtime_args(
            &upstream.base_url,
            control_plane.addr,
            &["model-a"],
            &[
                "--do-calibration",
                "--calibration-requests",
                "1",
                "--calibration-prompt-units",
                "256",
                "--calibration-max-concurrency",
                "1",
            ],
        );
        let plan = PylonStartupPlan::from_args_and_inference_ready_timeout(&args, None)
            .expect("startup plan should build");
        let startup = tokio::spawn(async move { start_pylon_runtime(&args, &plan).await });

        assert_eq!(
            upstream.calibration_started.recv().await.as_deref(),
            Some("model-a")
        );
        control_plane.assert_no_calls();
        // The warm-up stops after its error reply; the measured ramp request
        // gets the second permit.
        upstream.calibration_release.add_permits(2);
        let error = match startup.await.expect("pylon startup task should not panic") {
            Ok(runtime) => {
                runtime.shutdown(ShutdownCause::Signal).await;
                panic!("calibration request error must fail startup");
            }
            Err(error) => error,
        };

        assert!(
            error
                .to_string()
                .contains("pylon initial model initialization failed")
        );
        assert!(format!("{error:#}").contains("500"), "{error:#}");
        control_plane.assert_no_calls();
        upstream.shutdown().await;
        control_plane.shutdown().await;
    }

    #[tokio::test]
    async fn termination_signal_interrupts_the_startup_health_wait() {
        let control_plane = TestControlPlane::spawn().await;
        let args = runtime_args(
            "http://127.0.0.1:1",
            control_plane.addr,
            &["model-a"],
            &["--do-calibration", "--upstream-health-wait-ms", "600000"],
        );
        let plan = PylonStartupPlan::from_args_and_inference_ready_timeout(&args, None)
            .expect("startup plan should build");
        let signal = async {
            tokio::time::sleep(Duration::from_millis(200)).await;
            Ok("SIGTERM")
        };
        tokio::pin!(signal);

        let runtime = tokio::time::timeout(
            Duration::from_secs(5),
            start_unless_signalled(start_pylon_runtime(&args, &plan), signal.as_mut()),
        )
        .await
        .expect("SIGTERM should interrupt the startup health wait")
        .expect("SIGTERM during startup should be a clean exit");

        assert!(runtime.is_none());
        control_plane.assert_no_calls();
        control_plane.shutdown().await;
    }

    #[tokio::test]
    async fn startup_failure_is_returned_before_a_termination_signal() {
        let signal = std::future::pending::<std::io::Result<&'static str>>();
        tokio::pin!(signal);

        let error = start_unless_signalled(
            async { Err::<(), _>(anyhow::anyhow!("startup failed")) },
            signal.as_mut(),
        )
        .await
        .expect_err("startup failure should be returned");

        assert_eq!(error.to_string(), "startup failed");
    }

    #[tokio::test]
    async fn initial_discovery_failure_returns_before_any_stargate_rpc() {
        let control_plane = TestControlPlane::spawn().await;
        let args = runtime_args(
            "http://127.0.0.1:1",
            control_plane.addr,
            &[],
            &["--initial-input-tps", "100"],
        );
        let plan = PylonStartupPlan::from_args_and_inference_ready_timeout(&args, None)
            .expect("startup plan should build");

        let error = match start_pylon_runtime(&args, &plan).await {
            Ok(runtime) => {
                runtime.shutdown(ShutdownCause::Signal).await;
                panic!("initial discovery failure must fail startup");
            }
            Err(error) => error,
        };

        assert!(
            error
                .to_string()
                .contains("initial model initialization failed")
        );
        control_plane.assert_no_calls();
        control_plane.shutdown().await;
    }

    #[tokio::test]
    async fn valid_empty_initial_discovery_registers_an_empty_snapshot() {
        let upstream = TestUpstream::spawn(false).await;
        let mut control_plane = TestControlPlane::spawn().await;
        let args = runtime_args(
            &upstream.base_url,
            control_plane.addr,
            &[],
            &["--initial-input-tps", "100"],
        );
        let plan = PylonStartupPlan::from_args_and_inference_ready_timeout(&args, None)
            .expect("startup plan should build");

        let runtime = start_pylon_runtime(&args, &plan)
            .await
            .expect("valid empty discovery should start pylon");
        let registration = control_plane.first_registration().await;

        assert!(registration.models.is_empty());
        runtime.shutdown(ShutdownCause::Signal).await;
        upstream.shutdown().await;
        control_plane.shutdown().await;
    }

    #[tokio::test]
    async fn initial_input_tps_seeds_the_first_heartbeat_without_calibration_requests() {
        let upstream = TestUpstream::spawn(false).await;
        let mut control_plane = TestControlPlane::spawn().await;
        let args = runtime_args(
            &upstream.base_url,
            control_plane.addr,
            &["model-a", "model-b"],
            &["--initial-input-tps", "123.5"],
        );
        let plan = PylonStartupPlan::from_args_and_inference_ready_timeout(&args, None)
            .expect("startup plan should build");
        let runtime = start_pylon_runtime(&args, &plan)
            .await
            .expect("pylon startup should succeed");

        let registration = control_plane.first_registration().await;
        assert_eq!(upstream.calibration_requests.load(Ordering::SeqCst), 0);
        assert_eq!(registration.models.len(), 2);
        for model_id in ["model-a", "model-b"] {
            assert_eq!(
                registration.models[model_id]
                    .stats
                    .as_ref()
                    .expect("first heartbeat should contain stats")
                    .last_mean_input_tps,
                123.5
            );
        }

        runtime.shutdown(ShutdownCause::Signal).await;
        upstream.shutdown().await;
        control_plane.shutdown().await;
    }

    #[tokio::test]
    async fn concurrency_fallback_is_in_the_first_registration_without_a_stats_endpoint() {
        let upstream = TestUpstream::spawn(false).await;
        for mode in [EngineStatsStreamMode::Off, EngineStatsStreamMode::Auto] {
            let mut control_plane = TestControlPlane::spawn().await;
            let mut args = runtime_args(
                &upstream.base_url,
                control_plane.addr,
                &["model-a", "model-b"],
                &["--max-engine-concurrency", "25"],
            );
            args.engine_stats_stream = mode;
            let plan = PylonStartupPlan::from_args_and_inference_ready_timeout(&args, None)
                .expect("startup plan should build");
            let runtime = start_pylon_runtime(&args, &plan)
                .await
                .expect("pylon startup should succeed without engine stats");

            let registration = control_plane.first_registration().await;
            for model_id in ["model-a", "model-b"] {
                assert_eq!(
                    registration.models[model_id]
                        .stats
                        .as_ref()
                        .expect("first registration should contain stats")
                        .max_engine_concurrency,
                    25,
                    "{model_id} should advertise the fallback in {mode} mode"
                );
            }
            runtime.shutdown(ShutdownCause::Signal).await;
            control_plane.shutdown().await;
        }
        assert_eq!(upstream.calibration_requests.load(Ordering::SeqCst), 0);
        upstream.shutdown().await;
    }

    #[test]
    fn auth_token_file_is_used_when_static_token_is_absent() {
        let (_, plan) = startup(&["--auth-token-file", "/tmp/pylon-token"]);

        assert!(matches!(
            plan.auth_token_provider.as_deref(),
            Some(AuthTokenProvider::File(path)) if path == std::path::Path::new("/tmp/pylon-token")
        ));
    }

    #[derive(Clone, Default)]
    struct CriticalErrorRecorder(Arc<StdMutex<Vec<String>>>);

    impl CriticalErrorRecorder {
        fn take(&self) -> Vec<String> {
            std::mem::take(
                &mut *self
                    .0
                    .lock()
                    .expect("recorded errors should not be poisoned"),
            )
        }
    }

    impl tracing::Subscriber for CriticalErrorRecorder {
        fn register_callsite(
            &self,
            _metadata: &'static tracing::Metadata<'static>,
        ) -> tracing::subscriber::Interest {
            tracing::subscriber::Interest::sometimes()
        }

        fn enabled(&self, metadata: &tracing::Metadata<'_>) -> bool {
            metadata.level() == &tracing::Level::ERROR
        }

        fn new_span(&self, _attrs: &tracing::span::Attributes<'_>) -> tracing::span::Id {
            tracing::span::Id::from_u64(1)
        }

        fn record(&self, _span: &tracing::span::Id, _values: &tracing::span::Record<'_>) {}

        fn record_follows_from(
            &self,
            _span: &tracing::span::Id,
            _follows_from: &tracing::span::Id,
        ) {
        }

        fn event(&self, event: &tracing::Event<'_>) {
            #[derive(Default)]
            struct ErrorField(Option<String>);

            impl tracing::field::Visit for ErrorField {
                fn record_debug(
                    &mut self,
                    field: &tracing::field::Field,
                    value: &dyn std::fmt::Debug,
                ) {
                    if field.name() == "error" {
                        self.0 = Some(format!("{value:?}"));
                    }
                }
            }

            let mut error = ErrorField::default();
            event.record(&mut error);
            self.0
                .lock()
                .expect("recorded errors should not be poisoned")
                .push(error.0.unwrap_or_default());
        }

        fn enter(&self, _span: &tracing::span::Id) {}

        fn exit(&self, _span: &tracing::span::Id) {}
    }

    #[test]
    fn critical_shutdown_logs_only_unreported_collector_error() {
        let recorder = CriticalErrorRecorder::default();
        let dispatch = tracing::Dispatch::new(recorder.clone());
        let _default_guard = tracing::dispatcher::set_default(&dispatch);

        let original = finish_critical_task_shutdown(
            anyhow::anyhow!("metrics server exited unexpectedly"),
            Some(anyhow::anyhow!("collector cleanup failed")),
            false,
        );
        assert_eq!(original.to_string(), "metrics server exited unexpectedly");
        assert_eq!(recorder.take(), ["collector cleanup failed"]);

        let original = finish_critical_task_shutdown(
            anyhow::anyhow!("stats collector failed"),
            Some(anyhow::anyhow!("stats collector failed")),
            true,
        );
        assert_eq!(original.to_string(), "stats collector failed");
        assert!(recorder.take().is_empty());
    }

    #[tokio::test]
    async fn stats_collector_stop_panic_is_the_critical_exit() {
        let (_observation_tx, observation_rx) = flume::bounded(1);
        let stats_collector = start_stats_collector_with_engine_stats(
            StatsCollectorConfig {
                kv_cache_poll_interval: Duration::ZERO,
                ..StatsCollectorConfig::default()
            },
            observation_rx,
            None,
            PylonRuntimeState::default(),
        );
        let runtime = test_running_pylon(stats_collector).await;

        let outcome = tokio::time::timeout(
            Duration::from_secs(1),
            tokio::spawn(
                runtime.run_until_shutdown(std::future::pending::<std::io::Result<&'static str>>()),
            ),
        )
        .await
        .expect("collector panic shutdown should finish")
        .expect("collector panic should not be re-raised during shutdown");
        let error = outcome.expect_err("collector panic should fail the runtime");
        let message = error.to_string();
        assert!(message.contains("stats collector failed"), "{message}");
        assert!(message.contains("panicked"), "{message}");
        assert!(message.contains("period"), "{message}");
    }

    #[tokio::test]
    async fn stats_collector_stop_shutdown_does_not_rethrow_panic() {
        let (_observation_tx, observation_rx) = flume::bounded(1);
        let stats_collector = start_stats_collector_with_engine_stats(
            StatsCollectorConfig {
                kv_cache_poll_interval: Duration::ZERO,
                ..StatsCollectorConfig::default()
            },
            observation_rx,
            None,
            PylonRuntimeState::default(),
        );
        let runtime = test_running_pylon(stats_collector).await;

        tokio::time::timeout(
            Duration::from_secs(1),
            tokio::spawn(runtime.shutdown(ShutdownCause::Signal)),
        )
        .await
        .expect("collector panic shutdown should finish")
        .expect("collector panic should not be re-raised during shutdown");
    }

    #[tokio::test]
    async fn stats_collector_stop_abnormal_clean_exit_is_an_error() {
        let observation_rx = {
            let (_observation_tx, observation_rx) =
                flume::bounded::<pylon_lib::RequestObservationEvent>(1);
            observation_rx
        };
        let mut stats_collector = start_stats_collector_with_engine_stats(
            StatsCollectorConfig::default(),
            observation_rx,
            None,
            PylonRuntimeState::default(),
        );
        tokio::time::timeout(Duration::from_secs(1), stats_collector.wait_for_exit())
            .await
            .expect("collector should finish after its observation input disconnects")
            .expect("disconnected observation input should end the collector cleanly");
        let runtime = test_running_pylon(stats_collector).await;

        let reported = runtime
            .shutdown_reporting_collector_panic(ShutdownCause::Signal)
            .await;
        let error = reported.expect("an abnormal clean collector exit should fail shutdown");
        assert_eq!(error.to_string(), "stats collector exited unexpectedly");
    }

    #[tokio::test]
    async fn stats_collector_stop_signal_shutdown_returns_panic_message() {
        let (_observation_tx, observation_rx) = flume::bounded(1);
        let stats_collector = start_stats_collector_with_engine_stats(
            StatsCollectorConfig {
                kv_cache_poll_interval: Duration::ZERO,
                ..StatsCollectorConfig::default()
            },
            observation_rx,
            None,
            PylonRuntimeState::default(),
        );
        let runtime = test_running_pylon(stats_collector).await;

        let reported = tokio::time::timeout(
            Duration::from_secs(1),
            tokio::spawn(runtime.shutdown_reporting_collector_panic(ShutdownCause::Signal)),
        )
        .await
        .expect("collector panic shutdown should finish")
        .expect("collector panic should not be re-raised during shutdown");
        let error = reported.expect("signal-started shutdown should report the collector panic");
        let message = error.to_string();
        assert!(message.contains("stats collector"), "{message}");
        assert!(message.contains("panicked"), "{message}");
        assert!(message.contains("period"), "{message}");
    }
}
