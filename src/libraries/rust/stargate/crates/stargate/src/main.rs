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

use std::future::Future;
use std::net::SocketAddr;

use anyhow::{Context, Result};
use stargate::auth::issuer_registry::DEFAULT_REGISTRY_RELOAD_INTERVAL;
use stargate::auth::projected::{
    DEFAULT_EXPIRY_CLOSE_GRACE, DEFAULT_REVALIDATION_INTERVAL, DEFAULT_TOKEN_LEEWAY,
    MAX_EXPIRY_CLOSE_GRACE, MAX_REVALIDATION_INTERVAL, MAX_TOKEN_LEEWAY,
};
use stargate::proxy::PoolControlConfig;
use stargate::registration::{
    DEFAULT_DEREGISTERED_MODEL_GRACE, DEFAULT_REGISTRATION_UPDATE_IDLE_TIMEOUT,
    DEFAULT_REGISTRATION_UPDATE_MAX_IDLE_TIMEOUT,
};
use stargate_protocol::parse_explicit_http_uri;
use stargate_protocol::{BackendConnectivity, TunnelTransportProtocol};
use stargate_runtime::wait_for_termination_signal;
use tracing::{error, info, warn};

#[path = "main/startup.rs"]
mod startup;

use startup::runtime_from_args;

const MAX_DEREGISTERED_MODEL_GRACE_MS: u64 = 7 * 24 * 60 * 60 * 1000;

mod built_info {
    include!(concat!(env!("OUT_DIR"), "/built.rs"));
}

const BUILD_VERSION: &str = match option_env!("STARGATE_BUILD_VERSION") {
    Some(version) => version,
    None => match built_info::GIT_COMMIT_HASH {
        Some(commit) => commit,
        None => "unknown",
    },
};
const DEFAULT_PROXY_MAX_REPLAY_BODY_BYTES: usize = 64 * 1024 * 1024;

fn parse_nonzero_millis(value: &str) -> std::result::Result<u64, String> {
    let millis = value
        .parse::<u64>()
        .map_err(|err| format!("invalid millisecond value: {err}"))?;
    (millis > 0)
        .then_some(millis)
        .ok_or_else(|| "value must be greater than 0".to_string())
}

fn parse_nonzero_usize(value: &str) -> std::result::Result<usize, String> {
    let count = value
        .parse::<usize>()
        .map_err(|err| format!("invalid count: {err}"))?;
    (count > 0)
        .then_some(count)
        .ok_or_else(|| "value must be greater than 0".to_string())
}

fn parse_nonzero_u32(value: &str) -> std::result::Result<u32, String> {
    let count = value
        .parse::<u32>()
        .map_err(|err| format!("invalid count: {err}"))?;
    (count > 0)
        .then_some(count)
        .ok_or_else(|| "value must be greater than 0".to_string())
}

fn parse_remote_watch_url(value: &str) -> std::result::Result<String, String> {
    parse_explicit_http_uri(value)
        .map_err(|_| "remote Watch URL must be an explicit http:// or https:// URI".to_string())
}

fn parse_remote_region(value: &str) -> std::result::Result<(String, String), String> {
    let (region, url) = value
        .trim()
        .split_once('=')
        .ok_or_else(|| "expected REGION=URL".to_string())?;
    let region = region.trim();
    if region.is_empty() || region.contains('/') {
        return Err("the region must be non-empty and contain no '/'".to_string());
    }
    Ok((region.to_string(), parse_remote_watch_url(url)?))
}

fn parse_host_port(value: &str) -> std::result::Result<String, String> {
    let value = value.trim();
    match value.rsplit_once(':') {
        Some((host, port)) if !host.is_empty() && port.parse::<u16>().is_ok() => {
            Ok(value.to_owned())
        }
        _ => Err("expected host:port".to_string()),
    }
}

fn parse_grpc_pylon_dial_uri(value: &str) -> std::result::Result<String, String> {
    parse_explicit_http_uri(value).map_err(|_| {
        "Pylon gRPC dial address must be an explicit http:// or https:// URI".to_string()
    })
}

#[derive(clap::Parser, Debug)]
#[command(name = "stargate", version = BUILD_VERSION)]
struct Args {
    /// Stable Stargate process or pod identity.
    #[arg(long, value_name = "ID")]
    stargate_id: String,
    /// Local TCP socket for backend-facing WatchStargates and registration.
    #[arg(long, default_value = "0.0.0.0:50071", value_name = "ADDR")]
    listen_addr: String,
    /// Local TCP socket for frontend-facing model discovery (`ListModels`).
    #[arg(long, default_value = "0.0.0.0:50073", value_name = "ADDR")]
    model_discovery_listen_addr: String,
    /// Local HTTP socket for proxy traffic, health probes, and metrics.
    #[arg(long, default_value = "0.0.0.0:8000", value_name = "ADDR")]
    http_listen_addr: String,
    /// Self gRPC address published by non-Kubernetes discovery and used as the port source for Kubernetes advertised hostnames.
    #[arg(long, value_name = "ADDR")]
    advertise_addr: SocketAddr,
    /// DNS name used for Stargate peer discovery. In Kubernetes this should be the headless Service so warming and ready peers remain discoverable.
    #[arg(long, value_name = "DNS_NAME")]
    stargate_discovery_dns_name: String,
    /// Additional recursive WatchStargates seeds for remote regions. Pylons register only to concrete `stargates` entries returned by watch snapshots. Repeatable.
    #[arg(
        long,
        env = "STARGATE_REMOTE_WATCH_URLS",
        value_delimiter = ',',
        value_parser = parse_remote_watch_url,
        value_name = "URL"
    )]
    remote_stargate_url: Vec<String>,
    /// Permit explicit plaintext HTTP remote Watch endpoints for development only.
    #[arg(
        long,
        default_value_t = false,
        env = "STARGATE_ALLOW_INSECURE_REMOTE_WATCH_HTTP"
    )]
    allow_insecure_remote_watch_http: bool,
    /// Optional TCP load-balancer dial address for pylons; per-pod addresses remain the advertised gRPC authority/SNI identity.
    #[arg(long, value_parser = parse_grpc_pylon_dial_uri, value_name = "URI")]
    grpc_pylon_dial_addr: Option<String>,
    /// Backend hostname template supporting `{pod_name}` and `{namespace}`; its rendered host is the pylon gRPC authority and reverse QUIC SNI.
    #[arg(long, value_name = "TEMPLATE")]
    advertised_hostname_template: Option<String>,
    /// Pod name used to render `--advertised-hostname-template`.
    #[arg(long, env = "POD_NAME", value_name = "NAME")]
    pod_name: Option<String>,
    /// Pod namespace used to render `--advertised-hostname-template`.
    #[arg(long, env = "POD_NAMESPACE", value_name = "NAMESPACE")]
    pod_namespace: Option<String>,
    /// Publish only this Stargate in WatchStargates instead of DNS-discovered peers.
    #[arg(long, default_value_t = false)]
    disable_dns_discovery: bool,
    /// Enable development-only peer relaying; requires Kubernetes identity and DNS discovery. Production must use `stargate-k8s-router` or a supported load balancer.
    #[arg(long, default_value_t = false)]
    enable_dev_peer_forwarding: bool,
    /// Interval for refreshing DNS-discovered Stargate peers.
    #[arg(long, default_value_t = 1000, value_parser = parse_nonzero_millis, value_name = "MS")]
    dns_poll_ms: u64,
    /// Maximum resolver cache TTL used by Stargate DNS discovery.
    #[arg(long, default_value_t = 1000, value_name = "MS")]
    dns_resolver_ttl_ms: u64,
    /// Maximum interval between unchanged WatchStargates snapshots.
    #[arg(long, default_value_t = 5000, value_name = "MS")]
    watch_heartbeat_ms: u64,
    /// Minimum idle timeout for heartbeat-aware registration streams; 0 disables all enforcement
    #[arg(
        long,
        default_value_t = DEFAULT_REGISTRATION_UPDATE_IDLE_TIMEOUT.as_millis() as u64,
        env = "STARGATE_REGISTRATION_UPDATE_IDLE_TIMEOUT_MS",
        value_name = "MS"
    )]
    registration_update_idle_timeout_ms: u64,
    /// Maximum idle timeout for heartbeat-aware registration streams; 0 disables all enforcement
    #[arg(
        long,
        default_value_t = DEFAULT_REGISTRATION_UPDATE_MAX_IDLE_TIMEOUT.as_millis() as u64,
        env = "STARGATE_REGISTRATION_UPDATE_MAX_IDLE_TIMEOUT_MS",
        value_name = "MS"
    )]
    registration_update_max_idle_timeout_ms: u64,
    /// Minimum soft TTL for a routing reservation. The soft TTL is the
    /// selected backend's RTT clamped to the min and max; after it, the
    /// backend's next registration update ends the reservation. Settlement
    /// already waits for that update, so a larger floor only adds time in
    /// which the request is counted twice.
    #[arg(long, default_value_t = 1, value_name = "MS")]
    routing_reservation_ttl_min_ms: u64,
    /// Maximum soft TTL for a routing reservation. It bounds the effect of a
    /// bad RTT sample and never ends a reservation on its own; a backend that
    /// stops reporting keeps its reservations until it reports or is removed.
    #[arg(long, default_value_t = 1000, value_name = "MS")]
    routing_reservation_ttl_max_ms: u64,
    /// How long a model stays known after its last backend deregisters.
    /// Requests in this window get a retryable `503` with `Retry-After`
    /// instead of `404`, covering backend replacement. 0 disables; at most
    /// 7 days.
    #[arg(
        long,
        default_value_t = DEFAULT_DEREGISTERED_MODEL_GRACE.as_millis() as u64,
        env = "STARGATE_DEREGISTERED_MODEL_GRACE_MS",
        value_name = "MS",
        value_parser = clap::value_parser!(u64).range(..=MAX_DEREGISTERED_MODEL_GRACE_MS)
    )]
    deregistered_model_grace_ms: u64,
    /// Grace period for shutdown tasks after Stargate starts draining.
    #[arg(long, default_value_t = 30000, value_name = "MS")]
    shutdown_drain_timeout_ms: u64,
    /// Timeout for establishing outbound direct QUIC connections and development-only peer relays.
    #[arg(long, default_value_t = 2000, value_name = "MS")]
    quic_connect_timeout_ms: u64,
    /// Timeout for response headers on each proxied request over an
    /// established QUIC tunnel. Engines may hold headers while a request is
    /// queued, so this must exceed the longest queue wait callers tolerate.
    #[arg(long, default_value_t = 300000, value_name = "MS")]
    quic_request_timeout_ms: u64,
    /// Number of direct QUIC connections opened per backend.
    #[arg(
        long,
        default_value_t = 1,
        env = "STARGATE_DIRECT_QUIC_CONNECTIONS",
        value_parser = parse_nonzero_usize,
        value_name = "N"
    )]
    direct_quic_connections: usize,
    /// Maximum direct QUIC reconnect attempts on the proxy hot path
    #[arg(
        long,
        default_value_t = 2,
        env = "STARGATE_PROXY_MAX_CONNECT_RETRIES",
        value_name = "N"
    )]
    proxy_max_connect_retries: u32,
    /// Maximum retries for explicit retryable upstream responses
    #[arg(
        long,
        default_value_t = 2,
        env = "STARGATE_PROXY_MAX_REQUEST_RETRIES",
        value_name = "N"
    )]
    proxy_max_request_retries: u32,
    /// D-SG-15 (SRD SEL-11): milliseconds a proxy replica that refused for a replica-level
    /// reason (draining, engine connect failure, model not served, engine unavailable) is not
    /// offered for new requests while another replica or pool can take them; 0 disables. Also
    /// applies to replicas that register over the legacy gRPC path (released Pylons)
    #[arg(
        long,
        default_value_t = 5000,
        env = "STARGATE_PROXY_REFUSAL_PENALTY_MS",
        value_name = "MS"
    )]
    proxy_refusal_penalty_ms: u64,
    /// Longest refusal penalty in milliseconds, whatever the refusal's retry-after says
    #[arg(
        long,
        default_value_t = 30_000,
        env = "STARGATE_PROXY_REFUSAL_PENALTY_MAX_MS",
        value_name = "MS"
    )]
    proxy_refusal_penalty_max_ms: u64,
    /// Maximum request body bytes buffered for proxy retry replay. Also the largest
    /// /v1/responses body: those are read whole before placement for the stateful check, and a
    /// longer one is refused with 413 request_too_large
    #[arg(
        long,
        default_value_t = DEFAULT_PROXY_MAX_REPLAY_BODY_BYTES,
        env = "STARGATE_PROXY_MAX_REPLAY_BODY_BYTES",
        value_name = "BYTES"
    )]
    proxy_max_replay_body_bytes: usize,
    /// Bytes all requests together may hold in /v1/responses bodies read whole before placement
    /// (until their first attempt); a request that does not fit gets 503 stargate_overloaded with
    /// Retry-After. Must be above 0 and at least --proxy-max-replay-body-bytes
    #[arg(
        long,
        default_value_t = stargate::proxy::DEFAULT_PREFETCH_BODY_BUDGET_BYTES,
        env = "STARGATE_PROXY_PREFETCH_BODY_BUDGET_BYTES",
        value_name = "BYTES"
    )]
    proxy_prefetch_body_budget_bytes: usize,
    /// Require pylon's explicit retry signal before retrying upstream status responses
    #[arg(
        long,
        action = clap::ArgAction::Set,
        default_value_t = true,
        env = "STARGATE_PROXY_REQUIRE_PYLON_RETRY_SIGNAL"
    )]
    proxy_require_pylon_retry_signal: bool,
    /// Request header carrying the retry budget in milliseconds; empty disables budget headers
    #[arg(
        long,
        default_value = "x-stargate-max-wait-ms",
        env = "STARGATE_PROXY_RETRY_BUDGET_HEADER",
        value_name = "HEADER"
    )]
    proxy_retry_budget_header: String,
    /// TLS certificate PEM for QUIC listeners. Generates self-signed if omitted.
    #[arg(long, env = "STARGATE_TLS_CERT_PATH", value_name = "PATH")]
    tls_cert_path: Option<String>,
    /// TLS private key PEM for QUIC listeners. Generates self-signed if omitted.
    #[arg(long, env = "STARGATE_TLS_KEY_PATH", value_name = "PATH")]
    tls_key_path: Option<String>,
    /// Skip QUIC TLS certificate verification for outbound connections and relays.
    #[arg(long, default_value_t = false, env = "STARGATE_QUIC_INSECURE")]
    quic_insecure: bool,
    /// Path to load balancer config JSON file. If omitted, uses power-of-n
    /// with every built-in algorithm selectable per request.
    #[arg(long, value_name = "PATH")]
    lb_config_path: Option<String>,
    /// OTLP/gRPC trace export endpoint. Tracing export is disabled if omitted.
    #[arg(long, env = "OTEL_EXPORTER_OTLP_ENDPOINT", value_name = "ENDPOINT")]
    otel_endpoint: Option<String>,
    /// OpenTelemetry service.name resource and tracer name.
    #[arg(long, default_value = stargate::telemetry::DEFAULT_SERVICE_NAME, value_name = "NAME")]
    otel_service_name: String,
    /// Port for Prometheus metrics HTTP server
    #[arg(long, default_value_t = 9090, value_name = "PORT")]
    metrics_port: u16,
    /// Prefix prepended to all Prometheus metric names.
    #[arg(long, default_value = stargate::metrics::DEFAULT_PREFIX, value_name = "PREFIX")]
    metrics_prefix: String,
    /// Local TCP socket of the operator read API (`GET /debug/state`), a restricted listener
    /// separate from proxy traffic (SDD D-API-06). Loopback by default, so it is reachable only
    /// from inside the Pod (`kubectl port-forward`); it has no authentication of its own, and
    /// `--production-config-check` rejects a non-loopback address. `off` disables it. Two
    /// Stargate processes on one host need different values (or `off`).
    #[arg(
        long,
        default_value = stargate::operator_api::DEFAULT_DEBUG_LISTEN_ADDR,
        env = "STARGATE_DEBUG_LISTEN_ADDR",
        value_name = "ADDR|off"
    )]
    debug_listen_addr: String,
    /// Where the pool and model series (`l2_pool_*`, `l2_model_*`, SDD D-API-06) are served:
    /// `metrics` (with every other series, on `--metrics-port`) or `operator` (only at
    /// `GET /metrics` on the restricted `--debug-listen-addr` listener, for a collector inside
    /// the Pod). They name pools, models and routing keys; with `metrics`, restrict the metrics
    /// port to the collector (SRD SEC-L2-09).
    #[arg(
        long,
        default_value = "metrics",
        env = "STARGATE_POOL_METRICS_LISTENER",
        value_name = "metrics|operator"
    )]
    pool_metrics_listener: String,
    /// Tunnel connection direction: direct makes Stargate dial pylon; reverse makes pylon dial Stargate.
    #[arg(long, default_value_t = BackendConnectivity::Direct, value_name = "MODE")]
    backend_connectivity: BackendConnectivity,
    /// Local UDP socket for reverse QUIC tunnel connections from pylons.
    #[arg(long, value_name = "ADDR")]
    reverse_tunnel_listen_addr: Option<String>,
    /// Optional UDP load-balancer dial address for pylons; the per-pod reverse target remains the QUIC SNI identity.
    #[arg(long, value_name = "ADDR")]
    reverse_tunnel_pylon_dial_addr: Option<String>,
    /// Timeout waiting for a reverse tunnel connection after registration.
    #[arg(long, default_value_t = 10000, value_name = "MS")]
    reverse_tunnel_connect_timeout_ms: u64,
    /// QUIC keep-alive interval Stargate sends on reverse tunnels; must be below the max idle timeout.
    #[arg(long, default_value_t = 5000, value_parser = parse_nonzero_millis, value_name = "MS")]
    reverse_tunnel_keep_alive_interval_ms: u64,
    /// QUIC max idle timeout for reverse tunnels; bounds how long a Pylon that vanished without closing its tunnel keeps receiving requests.
    #[arg(long, default_value_t = 15000, value_parser = parse_nonzero_millis, value_name = "MS")]
    reverse_tunnel_max_idle_timeout_ms: u64,
    /// Tunnel protocol used for proxied request streams; must match pylon.
    #[arg(long, default_value_t = TunnelTransportProtocol::RawQuic, value_name = "PROTOCOL")]
    tunnel_protocol: TunnelTransportProtocol,
    /// gRPC endpoint for worker authentication (e.g. http://llm-gateway:50051)
    #[arg(long, value_name = "URL")]
    worker_auth_endpoint: Option<String>,
    /// JSON secrets file path for worker-auth bearer tokens.
    #[arg(long, env = "SECRETS_PATH", value_name = "PATH")]
    secrets_path: Option<String>,
    /// Dot-separated JSON path to the auth token inside the secrets file.
    #[arg(long, env = "SECRETS_JSON_PATH", value_name = "PATH")]
    secrets_json_path: Option<String>,
    /// OAuth2 host for minting worker-auth tokens at `<host>/token` with the secrets-file id/secret instead of a static bearer token.
    #[arg(long, env = "OAUTH2_PROVIDER_HOST", value_name = "URL")]
    oauth2_provider_host: Option<String>,
    /// Issuer registry file (YAML or JSON) listing the clusters whose projected
    /// service-account tokens Stargate trusts. Setting it makes pool
    /// authentication fail closed; `--worker-auth-endpoint` stays available for
    /// legacy worker tokens.
    #[arg(long, env = "STARGATE_ISSUER_REGISTRY_PATH", value_name = "PATH")]
    issuer_registry_path: Option<String>,
    /// How often the issuer registry file is checked for changes. Invalid
    /// changes are rejected and the last valid registry stays in force.
    #[arg(
        long,
        default_value_t = DEFAULT_REGISTRY_RELOAD_INTERVAL.as_millis() as u64,
        value_parser = parse_nonzero_millis,
        env = "STARGATE_ISSUER_REGISTRY_RELOAD_INTERVAL_MS",
        value_name = "MS"
    )]
    issuer_registry_reload_interval_ms: u64,
    /// Clock-skew leeway applied to projected token `exp`, `nbf` and `iat`.
    #[arg(
        long,
        default_value_t = DEFAULT_TOKEN_LEEWAY.as_millis() as u64,
        value_parser = clap::value_parser!(u64).range(..=MAX_TOKEN_LEEWAY.as_millis() as u64),
        env = "STARGATE_TOKEN_LEEWAY_MS",
        value_name = "MS"
    )]
    token_leeway_ms: u64,
    /// How often live projected-token registration streams and tunnels are
    /// re-checked against token expiry and the issuer registry; at most
    /// 30000 (SRD PSA-06 bounds revocation at 30 s).
    #[arg(
        long,
        default_value_t = DEFAULT_REVALIDATION_INTERVAL.as_millis() as u64,
        value_parser = clap::value_parser!(u64).range(1..=MAX_REVALIDATION_INTERVAL.as_millis() as u64),
        env = "STARGATE_POOL_REVALIDATION_INTERVAL_MS",
        value_name = "MS"
    )]
    pool_revalidation_interval_ms: u64,
    /// Longest time a pool tunnel whose token expired keeps serving requests
    /// already on it; it closes as soon as it is idle, and the pool redials
    /// with its refreshed token. `1` to `300000`. Revoked trust drains for up
    /// to 5 minutes.
    #[arg(
        long,
        default_value_t = DEFAULT_EXPIRY_CLOSE_GRACE.as_millis() as u64,
        value_parser = clap::value_parser!(u64).range(1..=MAX_EXPIRY_CLOSE_GRACE.as_millis() as u64),
        env = "STARGATE_POOL_EXPIRY_CLOSE_GRACE_MS",
        value_name = "MS"
    )]
    pool_expiry_close_grace_ms: u64,
    /// How long a pool stays a member of this replica's pool view after its relays' last control
    /// stream and its proxies' last serving tunnel close (SDD D-SG-08, D-PRL-09). Announced in
    /// the v2 handshake ack. An explicit `withdraw` ends membership at once.
    #[arg(
        long,
        default_value_t = PoolControlConfig::DEFAULT_LEASE.as_millis() as u64,
        value_parser = clap::value_parser!(u64).range(1..=u64::from(u32::MAX)),
        env = "STARGATE_POOL_LEASE_MS",
        value_name = "MS"
    )]
    pool_lease_ms: u64,
    /// How long a value a pool's relay reports on its control stream counts as current after its
    /// observation time (SDD D-SG-07). Older values are missing, never zero: the proxy replica
    /// is then routed with unknown load. Must be greater than `--pool-heartbeat-ms`.
    #[arg(
        long,
        default_value_t = PoolControlConfig::DEFAULT_FRESHNESS.as_millis() as u64,
        value_parser = parse_nonzero_millis,
        env = "STARGATE_POOL_STATE_FRESHNESS_MS",
        value_name = "MS"
    )]
    pool_state_freshness_ms: u64,
    /// Interval of the state heartbeats pool relays are asked to send on their control streams
    /// (SDD D-PRL-03). Announced in the v2 handshake ack.
    #[arg(
        long,
        default_value_t = PoolControlConfig::DEFAULT_HEARTBEAT.as_millis() as u64,
        value_parser = clap::value_parser!(u64).range(1..=u64::from(u32::MAX)),
        env = "STARGATE_POOL_HEARTBEAT_MS",
        value_name = "MS"
    )]
    pool_heartbeat_ms: u64,
    /// Drain period announced to pool relays in `goAway` on graceful shutdown, and the longest
    /// time a proxy's serving tunnel keeps in-flight requests before it closes with GoAway (SDD
    /// D-SG-21).
    /// Must be at least 250 ms below `--shutdown-drain-timeout-ms`; defaults to five sixths of
    /// it.
    #[arg(
        long,
        value_parser = parse_nonzero_millis,
        env = "STARGATE_POOL_GO_AWAY_DRAIN_MS",
        value_name = "MS"
    )]
    pool_go_away_drain_ms: Option<u64>,
    /// How long a pool's `withdraw` tombstone is held (SDD D-PRL-02). While it is held,
    /// announcements of the withdrawn declaration (its generation or lower, or, without
    /// generations, from processes started before the withdrawal) are refused. Longer than the
    /// slowest delivery of a declaration's deletion to the pool's replicas.
    #[arg(
        long,
        default_value_t = PoolControlConfig::DEFAULT_WITHDRAW_TOMBSTONE.as_millis() as u64,
        value_parser = parse_nonzero_millis,
        env = "STARGATE_POOL_WITHDRAW_TOMBSTONE_MS",
        value_name = "MS"
    )]
    pool_withdraw_tombstone_ms: u64,
    /// Maximum drain time of a pool proxy's older serving tunnel after it rotated its token
    /// (SDD D-SEC-03): when the proxy's newer tunnel with the same replica ID and incarnation
    /// authenticates, the older one takes no new requests and closes when its last stream ends,
    /// or at its token's expiry plus this time at the latest. Used up to 0.6 of the token's
    /// lifetime (`exp` minus `iat`): a longer drain would hold the proxy's newer tunnel past its
    /// own rotation, since a proxy keeps at most two tunnels per replica.
    #[arg(
        long,
        default_value_t = PoolControlConfig::DEFAULT_ROTATION_MAX_DRAIN.as_millis() as u64,
        value_parser = parse_nonzero_millis,
        env = "STARGATE_POOL_ROTATION_MAX_DRAIN_MS",
        value_name = "MS"
    )]
    pool_rotation_max_drain_ms: u64,
    /// Development only: accept pool connections without a credential when no
    /// pool authenticator is configured. Without it such pools are refused.
    /// Rejected by `--production-config-check`.
    #[arg(
        long,
        default_value_t = false,
        env = "STARGATE_ALLOW_UNAUTHENTICATED_POOLS"
    )]
    allow_unauthenticated_pools: bool,
    /// Test environments only (SDD D-SEC-07): accept every model a known pool announces,
    /// without its namespace's `models` allowlist in the issuer registry. Identities, rights
    /// and routing keys are still checked. Logs a warning at startup; rejected by
    /// `--production-config-check`. Has no effect without `--issuer-registry-path`.
    #[arg(
        long,
        default_value_t = false,
        env = "STARGATE_ALLOW_UNDECLARED_MODELS"
    )]
    allow_undeclared_models: bool,
    /// Require the LLM Gateway's bearer token (audience `stargate-ingress`) on
    /// `/v1/` routes. Requires `--issuer-registry-path`.
    #[arg(long, default_value_t = false, env = "STARGATE_REQUIRE_UPSTREAM_AUTH")]
    require_upstream_auth: bool,
    /// Route every attempt only to pools in the request's routing scope (SDD D-SG-10): the
    /// gateway's `x-routing-scope`, else `ec`; a pool's scopes are its cluster's `scopes` in
    /// the issuer registry. Requires `--require-upstream-auth`. Required by
    /// `--production-config-check`.
    #[arg(long, default_value_t = false, env = "STARGATE_ENFORCE_ROUTING_SCOPE")]
    enforce_routing_scope: bool,
    /// Refuse to start with insecure or development-only settings: open or
    /// missing pool authentication, a plaintext worker-auth endpoint or JWKS
    /// URL, an unauthenticated ingress, no routing scope enforcement, `--quic-insecure`, a self-signed
    /// reverse listener certificate, plaintext remote Watch URLs,
    /// development peer forwarding, `--allow-undeclared-models` or a
    /// `--debug-listen-addr` that is not loopback.
    #[arg(
        long,
        default_value_t = false,
        env = "STARGATE_PRODUCTION_CONFIG_CHECK"
    )]
    production_config_check: bool,
    /// Region of this replica, listed in WatchStargates v2 for it and its local peers (SDD
    /// D-DSC-01); `first-turn-rendezvous` prefers pools of this region (D-SG-12). Empty: not
    /// known, and every pool counts as local.
    #[arg(
        long,
        env = "STARGATE_REGION",
        default_value = "",
        value_name = "REGION"
    )]
    region: String,
    /// TLS server name (SNI) pools present when dialing this replica's reverse tunnel, listed
    /// in WatchStargates v2. Default: the reverse tunnel's advertised host.
    #[arg(long, env = "STARGATE_REPLICA_SNI_NAME", value_name = "NAME")]
    replica_sni_name: Option<String>,
    /// Regional ingress `host:port` pools dial for QUIC through stargate-k8s-router, listed in
    /// WatchStargates v2 for this replica and its local peers. Default for this replica:
    /// `--reverse-tunnel-pylon-dial-addr`, else the reverse tunnel target.
    #[arg(
        long,
        env = "STARGATE_REPLICA_INGRESS_ADDRESS",
        value_parser = parse_host_port,
        value_name = "HOST:PORT"
    )]
    replica_ingress_address: Option<String>,
    /// With `--issuer-registry-path`, let a WatchStargates request without a token read the
    /// v1 list (released Pylons send none). v2 lists always need a pool token.
    #[arg(
        long,
        default_value_t = false,
        env = "STARGATE_ALLOW_UNAUTHENTICATED_V1_WATCH"
    )]
    allow_unauthenticated_v1_watch: bool,
    /// Most concurrent WatchStargates streams per authenticated principal (pool ID, or a
    /// legacy token's routing key); more are refused with RESOURCE_EXHAUSTED (SDD D-SG-17).
    #[arg(
        long,
        default_value_t = stargate::replica_discovery::DEFAULT_MAX_WATCHES_PER_PRINCIPAL,
        value_parser = parse_nonzero_usize,
        env = "STARGATE_MAX_WATCHES_PER_PRINCIPAL",
        value_name = "N"
    )]
    max_watches_per_principal: usize,
    /// Token file (a projected service-account token) presented on this replica's own
    /// WatchStargates streams to other regions and local peers; re-read on every connection.
    #[arg(long, env = "STARGATE_WATCH_CLIENT_TOKEN_PATH", value_name = "PATH")]
    watch_client_token_path: Option<String>,
    /// PEM trust roots for `https` remote Watch URLs, re-read on every connection; default: the
    /// platform roots.
    #[arg(long, env = "STARGATE_WATCH_CLIENT_CA_CERT_PATH", value_name = "PATH")]
    watch_client_ca_cert_path: Option<String>,
    /// Read each local peer's own WatchStargates entry so its state (warming, ready,
    /// draining) is listed by every replica of the region (SDD D-SG-20, D-SG-21).
    #[arg(
        long,
        action = clap::ArgAction::Set,
        default_value_t = true,
        env = "STARGATE_FOLLOW_PEER_REPLICA_STATE",
        value_name = "BOOL"
    )]
    follow_peer_replica_state: bool,
    /// Read the other regions' replica lists through `--remote-stargate-url`, so WatchStargates
    /// v2 lists every region (SDD D-DSC-01). v1 lists are unaffected.
    #[arg(
        long,
        action = clap::ArgAction::Set,
        default_value_t = true,
        env = "STARGATE_FOLLOW_REMOTE_REGIONS",
        value_name = "BOOL"
    )]
    follow_remote_regions: bool,
    /// Another region's WatchStargates seed, as `REGION=URL` (repeatable). Only these are
    /// followed for the v2 environment list, and they require `--region`; a
    /// `--remote-stargate-url` without a region is handed to v1 readers only (SDD D-DSC-01,
    /// D-DSC-04).
    #[arg(
        long,
        env = "STARGATE_REMOTE_REGIONS",
        value_delimiter = ',',
        value_parser = parse_remote_region,
        value_name = "REGION=URL"
    )]
    remote_region: Vec<(String, String)>,
    /// Longest wait after startup for every `--remote-region` seed to be read once before the
    /// WatchStargates v2 environment list is served anyway; unread regions are then listed as
    /// pending (SDD D-DSC-04, Proposed 10 s). Clamped, with a warning, to two
    /// `--watch-heartbeat-ms`. 0 serves it at once.
    #[arg(
        long,
        default_value_t = stargate::replica_discovery::DEFAULT_REMOTE_STARTUP_WAIT.as_millis() as u64,
        env = "STARGATE_REMOTE_REGIONS_STARTUP_WAIT_MS",
        value_name = "MS"
    )]
    remote_regions_startup_wait_ms: u64,
    /// Most concurrent unauthenticated WatchStargates streams, all callers together; more are
    /// refused with RESOURCE_EXHAUSTED (SDD D-SG-17). Unset: uncapped without the issuer
    /// registry (the released behaviour), 1024 with `--allow-unauthenticated-v1-watch`.
    #[arg(
        long,
        value_parser = parse_nonzero_usize,
        env = "STARGATE_MAX_UNAUTHENTICATED_WATCHES",
        value_name = "N"
    )]
    max_unauthenticated_watches: Option<usize>,
    /// How long a listed Stargate replica may stay unreached by a pool with a control-stream
    /// member here before it is reported as a coverage gap (SDD D-DSC-05, Proposed 30 s). A
    /// pool's announcement and its serving tunnels here may disagree for this plus
    /// `--pool-lease-ms` before that is reported.
    #[arg(
        long,
        default_value_t = stargate::replica_discovery::DEFAULT_POOL_COVERAGE_GRACE.as_millis() as u64,
        value_parser = parse_nonzero_millis,
        env = "STARGATE_POOL_COVERAGE_GRACE_MS",
        value_name = "MS"
    )]
    pool_coverage_grace_ms: u64,
    /// Startup warmup window: `/readyz` returns `503` for this many milliseconds after startup.
    /// Zero disables the warmup and the replica is ready immediately.
    /// During the warmup the stabilization sampler may promote the replica to ready earlier
    /// once backends are detected; the fixed window is the upper bound.
    #[arg(
        long,
        default_value_t = 0,
        env = "STARGATE_READINESS_WARMUP_MS",
        value_name = "MS"
    )]
    readiness_warmup_ms: u64,
    /// How often the warmup stabilization sampler reads the total active backend count.
    /// Only used when `--readiness-warmup-ms` is nonzero.
    #[arg(
        long,
        default_value_t = 1000,
        value_parser = parse_nonzero_millis,
        env = "STARGATE_READINESS_STABILIZATION_SAMPLE_INTERVAL_MS",
        value_name = "MS"
    )]
    readiness_stabilization_sample_interval_ms: u64,
    /// Number of consecutive stable non-zero backend samples required to promote the replica
    /// to ready before the fixed warmup window elapses.
    /// Only used when `--readiness-warmup-ms` is nonzero.
    #[arg(
        long,
        default_value_t = 5,
        value_parser = parse_nonzero_u32,
        env = "STARGATE_READINESS_STABILIZATION_WINDOW",
        value_name = "N"
    )]
    readiness_stabilization_window: u32,
    /// Top-down drains (SDD D-SG-23): the drain ConfigMaps, comma-separated: the managed set,
    /// then the break-glass set (usually `l2-drains,l2-drains-breakglass`), watched in
    /// `--drains-namespace`. Unset: drains are off (no Kubernetes client, readiness unchanged).
    /// Set: `/readyz` is 503 until both were read once. A pool's own announced desired state is
    /// ignored either way.
    #[arg(
        long,
        env = "STARGATE_DRAIN_CONFIGMAPS",
        value_delimiter = ',',
        value_name = "MANAGED,BREAKGLASS"
    )]
    drain_configmaps: Vec<String>,
    /// Namespace of the drain ConfigMaps; defaults to `--pod-namespace`.
    #[arg(long, env = "STARGATE_DRAINS_NAMESPACE", value_name = "NAMESPACE")]
    drains_namespace: Option<String>,
    /// Longest a break-glass drain entry may last: its `endsAt` must be at most this long after
    /// this replica first saw the entry, or the entry is invalid.
    #[arg(
        long,
        default_value_t = stargate::drains::DEFAULT_BREAKGLASS_MAX.as_millis() as u64,
        value_parser = parse_nonzero_millis,
        env = "STARGATE_DRAIN_BREAKGLASS_MAX_MS",
        value_name = "MS"
    )]
    drain_breakglass_max_ms: u64,
    /// When both drain ConfigMaps have not been read this long after startup, log at error and
    /// set `l2_drain_sync_overdue`. The replica stays not ready until they are read.
    #[arg(
        long,
        default_value_t = stargate::drains::DEFAULT_SYNC_ALERT.as_millis() as u64,
        value_parser = parse_nonzero_millis,
        env = "STARGATE_DRAIN_SYNC_ALERT_MS",
        value_name = "MS"
    )]
    drain_sync_alert_ms: u64,
    /// Where audit events (CloudEvents for applied drains and break-glass drain changes) go:
    /// `log` (a structured log line, target `stargate::audit`) or `http` (POST to
    /// `--audit-http-url`; Kratos Audit in NVIDIA deployments). SDD 4.7, D-SEC-06.
    #[arg(
        long,
        default_value = "log",
        value_parser = ["log", "http"],
        env = "STARGATE_AUDIT_SINK",
        value_name = "SINK"
    )]
    audit_sink: String,
    /// The collector URL of the `http` audit sink.
    #[arg(long, env = "STARGATE_AUDIT_HTTP_URL", value_name = "URL")]
    audit_http_url: Option<String>,
    /// Bearer token file for the `http` audit sink, re-read on every POST.
    #[arg(long, env = "STARGATE_AUDIT_HTTP_TOKEN_PATH", value_name = "PATH")]
    audit_http_token_path: Option<String>,
    /// Audit events the `http` sink holds while it posts; newer events are dropped and counted
    /// in `stargate_l2_audit_events_total` when it is full.
    #[arg(
        long,
        default_value_t = stargate::audit::DEFAULT_AUDIT_QUEUE_CAPACITY,
        env = "STARGATE_AUDIT_QUEUE_CAPACITY",
        value_name = "EVENTS"
    )]
    audit_queue_capacity: usize,
    /// Deadline of one audit POST; a POST past it drops its event.
    #[arg(
        long,
        default_value_t = stargate::audit::DEFAULT_AUDIT_HTTP_TIMEOUT.as_millis() as u64,
        value_parser = parse_nonzero_millis,
        env = "STARGATE_AUDIT_HTTP_TIMEOUT_MS",
        value_name = "MS"
    )]
    audit_http_timeout_ms: u64,
}

#[tokio::main]
async fn main() -> Result<()> {
    stargate_tls::install_default_crypto_provider();

    run(clap::Parser::parse()).await
}

/// Resolves the OTLP tracing access token, read only when tracing is enabled.
/// Missing/empty key yields `None` (caller warns after the subscriber exists);
/// an unreadable or malformed secrets file is a hard error.
async fn resolve_otel_access_token(
    tracing_enabled: bool,
    secrets_path: Option<&str>,
) -> Result<Option<String>> {
    if !tracing_enabled {
        return Ok(None);
    }
    let Some(path) = secrets_path else {
        return Ok(None);
    };
    let bytes = tokio::fs::read(path)
        .await
        .with_context(|| format!("failed to read secrets file '{path}' for tracingAccessToken"))?;
    let secrets: serde_json::Value = serde_json::from_slice(&bytes)
        .with_context(|| format!("secrets file '{path}' is not valid JSON"))?;
    match secrets.get("tracingAccessToken") {
        None => Ok(None),
        Some(value) => {
            let token = value
                .as_str()
                .context("tracingAccessToken in secrets file is not a string")?
                .trim();
            if token.is_empty() {
                Ok(None)
            } else {
                Ok(Some(token.to_owned()))
            }
        }
    }
}

async fn run(args: Args) -> Result<()> {
    let tracing_enabled = args.otel_endpoint.is_some();
    let otel_access_token =
        resolve_otel_access_token(tracing_enabled, args.secrets_path.as_deref()).await?;
    let _telemetry_guard = stargate::telemetry::init_telemetry(
        args.otel_endpoint.as_deref(),
        &args.otel_service_name,
        otel_access_token.as_deref(),
    )?;
    // Warn after init_telemetry so the subscriber captures it.
    if tracing_enabled && otel_access_token.is_none() {
        warn!("no tracingAccessToken; OTLP trace export is unauthenticated");
    }
    log_startup(&args);

    let startup = runtime_from_args(args).await?;
    let handle = startup.runtime.start().await?;

    let shutdown_error = match wait_for_runtime_shutdown_trigger(
        wait_for_termination_signal(),
        handle.wait_for_critical_failure(),
    )
    .await
    {
        RuntimeShutdownTrigger::Signal(Ok(first_signal)) => {
            info!(
                signal = first_signal,
                "received termination signal, beginning graceful shutdown"
            );
            None
        }
        RuntimeShutdownTrigger::Signal(Err(error)) => {
            let error =
                anyhow::Error::new(error).context("failed to receive stargate termination signal");
            error!(error = %error, "termination signal handler failed, beginning graceful shutdown");
            Some(error)
        }
        RuntimeShutdownTrigger::Critical(failure) => {
            error!(error = %failure, "critical stargate task failed, beginning graceful shutdown");
            Some(failure.into())
        }
    };
    handle.begin_shutdown();

    tokio::select! {
        completed = handle.wait_for_shutdown(startup.shutdown_drain_timeout) => {
            if completed {
                info!("graceful shutdown complete");
            } else {
                info!(timeout_ms = startup.shutdown_drain_timeout.as_millis(), "graceful shutdown timed out; forcing exit");
                std::process::exit(1);
            }
        }
        second_signal = wait_for_termination_signal() => {
            match second_signal {
                Ok(signal) => info!(signal, "received second termination signal; forcing immediate exit"),
                Err(error) => error!(error = %error, "termination signal handler failed during shutdown; forcing immediate exit"),
            }
            std::process::exit(1);
        }
    };

    if let Some(error) = shutdown_error {
        info!("stargate shutdown complete after process failure");
        Err(error)
    } else {
        info!("stargate stopped cleanly");
        Ok(())
    }
}

fn log_startup(args: &Args) {
    info!(
        version = BUILD_VERSION,
        commit_short_sha = built_info::GIT_COMMIT_HASH_SHORT.unwrap_or("unknown"),
        config = ?args,
        "starting stargate"
    );
}

enum RuntimeShutdownTrigger<Signal, Failure> {
    Signal(Signal),
    Critical(Failure),
}

async fn wait_for_runtime_shutdown_trigger<SignalOutput, FailureOutput>(
    signal: impl Future<Output = SignalOutput>,
    failure: impl Future<Output = FailureOutput>,
) -> RuntimeShutdownTrigger<SignalOutput, FailureOutput> {
    tokio::select! {
        signal = signal => RuntimeShutdownTrigger::Signal(signal),
        failure = failure => RuntimeShutdownTrigger::Critical(failure),
    }
}

#[cfg(test)]
mod tests {
    use std::io::{self, Write};
    use std::path::PathBuf;
    use std::process::Command;
    use std::sync::Arc;
    use std::time::Duration;

    use parking_lot::Mutex;
    use stargate::proxy::{ProxyRetryConfig, ProxyTransportConfig, ReverseTunnelLiveness};
    use stargate_tls::ServerTlsIdentity;

    use super::startup::{
        DiscoveryAndForwarding, WorkerAuthStartup, audit_config_from_args,
        bind_reverse_tunnel_from_args, drain_config_from_args,
        make_discovery_with_resolver_and_addresses, make_resolver, pool_control_config_from_args,
        proxy_retry_config_from_args, proxy_transport_config_from_args, runtime_config_from_args,
        watch_stargates_config_from_args, worker_auth_startup_from_args,
    };
    use super::*;

    // D-SEC-06 (SRD PSA-04, PSA-12): the audit sink defaults to the structured log; `http`
    // needs a URL; the event source names the region and the pod.
    #[test]
    fn audit_flags_build_the_audit_config() {
        use stargate::audit::AuditSinkConfig;

        let config = audit_config_from_args(&parse_args("")).expect("log by default");
        assert_eq!(config.sink, AuditSinkConfig::Log);
        assert_eq!(config.queue_capacity, 1024);
        assert_eq!(config.http_timeout, Duration::from_secs(5));

        let config = audit_config_from_args(&parse_args(
            "--region r1 --pod-name sg-0 --audit-sink http \
             --audit-http-url https://kratos.example/v1/events \
             --audit-http-token-path /var/run/audit/token --audit-queue-capacity 16 \
             --audit-http-timeout-ms 2000",
        ))
        .expect("http sink");
        assert_eq!(
            config.sink,
            AuditSinkConfig::Http {
                url: "https://kratos.example/v1/events".to_owned(),
                token_path: Some("/var/run/audit/token".into()),
            }
        );
        assert_eq!(config.source, "/l2/stargate/r1/sg-0");
        assert_eq!(config.queue_capacity, 16);
        assert_eq!(config.http_timeout, Duration::from_secs(2));

        for (args, expected) in [
            ("--audit-sink http", "--audit-http-url"),
            ("--audit-http-url http://a.example/x", "--audit-sink http"),
            ("--audit-queue-capacity 0", "capacity"),
            ("--audit-queue-capacity 65537", "from 1 to 65536"),
            (
                "--audit-sink http --audit-http-url ftp://a.example/x",
                "http or https",
            ),
        ] {
            let error = audit_config_from_args(&parse_args(args)).expect_err(args);
            assert_error_contains(&error, expected);
        }
        assert_parse_error("--audit-sink kafka", "--audit-sink");
    }

    // D-SG-23 (SRD MDL-07, RES-12): drains are off without `--drain-configmaps`; with it, both
    // names and a namespace are required; the break-glass maximum and sync alert default to
    // 4 h and 60 s.
    #[test]
    fn drain_flags_build_the_drain_config() {
        use stargate::drains::DrainSourceConfig;

        let config = drain_config_from_args(&parse_args("")).expect("off by default");
        assert!(config.source.is_none());
        assert_eq!(config.breakglass_max, Duration::from_secs(4 * 60 * 60));
        assert_eq!(config.sync_alert, Duration::from_secs(60));

        let config = drain_config_from_args(&parse_args(
            "--drain-configmaps l2-drains,l2-drains-breakglass --pod-namespace l2 \
             --drain-breakglass-max-ms 3600000 --drain-sync-alert-ms 5000",
        ))
        .expect("watching two ConfigMaps");
        match config.source {
            Some(DrainSourceConfig::ConfigMaps {
                namespace,
                managed,
                breakglass,
            }) => {
                assert_eq!(namespace, "l2", "the pod namespace by default");
                assert_eq!(managed, "l2-drains");
                assert_eq!(breakglass, "l2-drains-breakglass");
            }
            other => panic!("unexpected source {other:?}"),
        }
        assert_eq!(config.breakglass_max, Duration::from_secs(3600));
        assert_eq!(config.sync_alert, Duration::from_secs(5));
        let config = drain_config_from_args(&parse_args(
            "--drain-configmaps a,b --pod-namespace l2 --drains-namespace drains",
        ))
        .unwrap();
        assert!(matches!(
            config.source,
            Some(DrainSourceConfig::ConfigMaps { namespace, .. }) if namespace == "drains"
        ));

        for (args, expected) in [
            (
                "--drain-configmaps l2-drains --pod-namespace l2",
                "two names",
            ),
            ("--drain-configmaps a,b,c --pod-namespace l2", "two names"),
            ("--drain-configmaps a,a --pod-namespace l2", "must differ"),
            (
                "--drain-configmaps a,b",
                "--drains-namespace or --pod-namespace",
            ),
        ] {
            let error = drain_config_from_args(&parse_args(args)).expect_err(args);
            assert_error_contains(&error, expected);
        }
        assert_parse_error("--drain-sync-alert-ms 0", "--drain-sync-alert-ms");
    }

    // D-SG-08 (SRD DSC-06, DSC-07), D-SG-07 (SRD SEL-04), D-PRL-03 (SRD PRL-03), D-SG-21 (SRD
    // RES-08): the pool control flags default to the SDD values, the goAway drain follows the
    // shutdown timeout, and a heartbeat that is not shorter than the freshness window is refused.
    #[test]
    fn pool_control_flags_default_to_the_sdd_values() {
        let config = pool_control_config_from_args(&parse_args("")).expect("defaults are valid");
        assert_eq!(config.lease, Duration::from_secs(30));
        assert_eq!(config.freshness, Duration::from_secs(5));
        assert_eq!(config.heartbeat, Duration::from_secs(1));
        assert_eq!(
            config.go_away_drain,
            Duration::from_secs(25),
            "the goAway drain stays under the 30 s shutdown budget"
        );
        assert_eq!(config.withdraw_tombstone, Duration::from_secs(600));
        let config =
            pool_control_config_from_args(&parse_args("--pool-withdraw-tombstone-ms 1500"))
                .expect("custom tombstone hold");
        assert_eq!(config.withdraw_tombstone, Duration::from_millis(1500));
        assert_parse_error(
            "--pool-withdraw-tombstone-ms 0",
            "--pool-withdraw-tombstone-ms",
        );

        let config = pool_control_config_from_args(&parse_args(
            "--pool-lease-ms 1000 --pool-state-freshness-ms 800 --pool-heartbeat-ms 200 \
             --shutdown-drain-timeout-ms 1200",
        ))
        .expect("custom values are valid");
        assert_eq!(config.lease, Duration::from_millis(1000));
        assert_eq!(config.freshness, Duration::from_millis(800));
        assert_eq!(config.heartbeat, Duration::from_millis(200));
        assert_eq!(
            config.go_away_drain,
            Duration::from_millis(950),
            "five sixths, capped at the budget less the listener's slack"
        );
        let config = pool_control_config_from_args(&parse_args(
            "--shutdown-drain-timeout-ms 10000 --pool-go-away-drain-ms 4000",
        ))
        .expect("an explicit goAway drain under the budget");
        assert_eq!(config.go_away_drain, Duration::from_millis(4000));
        for too_long in ["10000", "9800"] {
            let error = pool_control_config_from_args(&parse_args(&format!(
                "--shutdown-drain-timeout-ms 10000 --pool-go-away-drain-ms {too_long}"
            )))
            .expect_err("the goAway drain must leave the listener's slack");
            assert_error_contains(&error, "at least 250 ms below --shutdown-drain-timeout-ms");
        }
        let config = pool_control_config_from_args(&parse_args(
            "--shutdown-drain-timeout-ms 10000 --pool-go-away-drain-ms 9750",
        ))
        .expect("exactly the slack below the budget");
        assert_eq!(config.go_away_drain, Duration::from_millis(9750));
        // A small budget still leaves the slack by default.
        let config = pool_control_config_from_args(&parse_args("--shutdown-drain-timeout-ms 1000"))
            .expect("defaults fit a small budget");
        assert_eq!(config.go_away_drain, Duration::from_millis(750));

        let error = pool_control_config_from_args(&parse_args(
            "--pool-state-freshness-ms 500 --pool-heartbeat-ms 500",
        ))
        .expect_err("heartbeat must be shorter than freshness");
        assert_error_contains(&error, "shorter than the pool state freshness");
        assert_parse_error("--pool-lease-ms 0", "--pool-lease-ms");
        assert_parse_error("--pool-lease-ms 4294967296", "--pool-lease-ms");
    }

    // D-DSC-01 (SRD DSC-01, DSC-10), D-DSC-05 (SRD OBS-11), D-SG-17 (SRD OVL-06): the
    // WatchStargates v2 flags default to today's behaviour (no authentication without the
    // registry, v2 fields from the reverse tunnel) and the SDD values.
    #[test]
    fn watch_stargates_flags_default_to_todays_behaviour_and_the_sdd_values() {
        use stargate::replica_discovery::{PeerSniTemplate, WatchStargatesAuth};

        let config = watch_stargates_config_from_args(&parse_args("")).expect("defaults");
        assert_eq!(config.list.region, "");
        assert_eq!(config.list.sni_name, None);
        assert_eq!(config.list.ingress_address, None);
        assert_eq!(config.auth, WatchStargatesAuth::Open);
        assert_eq!(config.max_watches_per_principal, 256);
        assert!(config.follow_peer_replica_state && config.follow_remote_regions);
        assert_eq!(config.pool_coverage_grace, Duration::from_secs(30));
        // D-DSC-05 (SRD OBS-11): splits wait the grace plus one lease (30 s).
        assert_eq!(config.pool_split_grace, Duration::from_secs(60));
        assert!(config.client_token.is_none() && config.client_tls_ca_path.is_none());
        assert!(config.remote_regions.is_empty());
        assert_eq!(config.remote_startup_wait, Duration::from_secs(10));
        assert_eq!(
            config.max_unauthenticated_watches, None,
            "uncapped in open mode, 1024 in the v1 migration mode"
        );

        let config = watch_stargates_config_from_args(&parse_args(
            "--region us-east-1 --replica-sni-name sg-0.a.example \
             --replica-ingress-address quic.a.example:50072 --max-watches-per-principal 8 \
             --follow-peer-replica-state false --follow-remote-regions false \
             --pool-coverage-grace-ms 5000 --pool-lease-ms 2000 \
             --watch-client-token-path /var/run/token \
             --pod-name sg-0 --pod-namespace ns --advertised-hostname-template {pod_name}.a.example",
        ))
        .expect("custom values");
        assert_eq!(config.list.region, "us-east-1");
        assert_eq!(config.list.sni_name.as_deref(), Some("sg-0.a.example"));
        assert_eq!(
            config.list.ingress_address.as_deref(),
            Some("quic.a.example:50072")
        );
        assert_eq!(
            config.list.peer_sni_template,
            Some(PeerSniTemplate {
                template: "{pod_name}.a.example".to_string(),
                namespace: "ns".to_string(),
            })
        );
        assert_eq!(config.max_watches_per_principal, 8);
        assert!(!config.follow_peer_replica_state && !config.follow_remote_regions);
        assert_eq!(config.pool_coverage_grace, Duration::from_secs(5));
        assert_eq!(config.pool_split_grace, Duration::from_secs(7));
        assert!(config.client_token.is_some());

        assert_parse_error(
            "--replica-ingress-address quic.a.example",
            "--replica-ingress-address",
        );
        assert_parse_error(
            "--max-watches-per-principal 0",
            "--max-watches-per-principal",
        );
        assert_parse_error("--pool-coverage-grace-ms 0", "--pool-coverage-grace-ms");
        assert_parse_error(
            "--max-unauthenticated-watches 0",
            "--max-unauthenticated-watches",
        );
        assert_parse_error("--remote-region https://b.example:443", "--remote-region");
        assert_parse_error(
            "--remote-region a/b=https://b.example:443",
            "--remote-region",
        );

        // D-DSC-04 (SRD DSC-09): a remote seed's region, and its URL as a remote Watch URL.
        let args = parse_args(
            "--remote-region region-b=https://b.example:443 --remote-regions-startup-wait-ms 0 \
             --max-unauthenticated-watches 7",
        );
        let config = watch_stargates_config_from_args(&args).expect("remote regions");
        assert_eq!(
            config
                .remote_regions
                .get("https://b.example:443")
                .map(String::as_str),
            Some("region-b")
        );
        assert_eq!(config.remote_startup_wait, Duration::ZERO);
        assert_eq!(config.max_unauthenticated_watches, Some(7));
        let runtime = runtime_config_from_args(&args, proxy_transport(&args)).expect("config");
        assert_eq!(
            runtime.remote_watch_stargate_urls,
            ["https://b.example:443"]
        );
        let error = watch_stargates_config_from_args(&parse_args(
            "--watch-client-ca-cert-path /nonexistent/ca.pem",
        ))
        .expect_err("an unreadable CA file fails startup");
        assert_error_contains(&error, "--watch-client-ca-cert-path");
    }

    // Long options and environment variables listed by `stargate --help` in
    // v0.19.2 (d12dd96dfbefb63c7c405baa0d1feba4e14f397b), the oldest supported
    // release. Released launch specifications may pass any of them. Do not
    // regenerate from the candidate; retire entries only after the release
    // leaves the support window and no retained release needs them.
    const V0_19_2_LONG_OPTIONS: &[&str] = &[
        "advertise-addr",
        "advertised-hostname-template",
        "allow-insecure-remote-watch-http",
        "backend-connectivity",
        "direct-quic-connections",
        "disable-dns-discovery",
        "dns-poll-ms",
        "dns-resolver-ttl-ms",
        "enable-dev-peer-forwarding",
        "grpc-pylon-dial-addr",
        "http-listen-addr",
        "lb-config-path",
        "listen-addr",
        "metrics-port",
        "metrics-prefix",
        "model-discovery-listen-addr",
        "oauth2-provider-host",
        "otel-endpoint",
        "otel-service-name",
        "pod-name",
        "pod-namespace",
        "proxy-max-connect-retries",
        "proxy-max-replay-body-bytes",
        "proxy-max-request-retries",
        "proxy-require-pylon-retry-signal",
        "proxy-retry-budget-header",
        "quic-connect-timeout-ms",
        "quic-insecure",
        "quic-request-timeout-ms",
        "readiness-stabilization-sample-interval-ms",
        "readiness-stabilization-window",
        "readiness-warmup-ms",
        "registration-update-idle-timeout-ms",
        "registration-update-max-idle-timeout-ms",
        "remote-stargate-url",
        "reverse-tunnel-connect-timeout-ms",
        "reverse-tunnel-listen-addr",
        "reverse-tunnel-pylon-dial-addr",
        "secrets-json-path",
        "secrets-path",
        "shutdown-drain-timeout-ms",
        "stargate-discovery-dns-name",
        "stargate-id",
        "tls-cert-path",
        "tls-key-path",
        "tunnel-protocol",
        "version",
        "watch-heartbeat-ms",
        "worker-auth-endpoint",
    ];
    const V0_19_2_ENV_VARS: &[&str] = &[
        "OAUTH2_PROVIDER_HOST",
        "OTEL_EXPORTER_OTLP_ENDPOINT",
        "POD_NAME",
        "POD_NAMESPACE",
        "SECRETS_JSON_PATH",
        "SECRETS_PATH",
        "STARGATE_ALLOW_INSECURE_REMOTE_WATCH_HTTP",
        "STARGATE_DIRECT_QUIC_CONNECTIONS",
        "STARGATE_PROXY_MAX_CONNECT_RETRIES",
        "STARGATE_PROXY_MAX_REPLAY_BODY_BYTES",
        "STARGATE_PROXY_MAX_REQUEST_RETRIES",
        "STARGATE_PROXY_REQUIRE_PYLON_RETRY_SIGNAL",
        "STARGATE_PROXY_RETRY_BUDGET_HEADER",
        "STARGATE_QUIC_INSECURE",
        "STARGATE_READINESS_STABILIZATION_SAMPLE_INTERVAL_MS",
        "STARGATE_READINESS_STABILIZATION_WINDOW",
        "STARGATE_READINESS_WARMUP_MS",
        "STARGATE_REGISTRATION_UPDATE_IDLE_TIMEOUT_MS",
        "STARGATE_REGISTRATION_UPDATE_MAX_IDLE_TIMEOUT_MS",
        "STARGATE_REMOTE_WATCH_URLS",
        "STARGATE_TLS_CERT_PATH",
        "STARGATE_TLS_KEY_PATH",
    ];

    #[test]
    fn released_cli_options_remain_accepted() {
        let mut command = <Args as clap::CommandFactory>::command();
        // Building adds the generated --help and --version options.
        command.build();
        let mut options = std::collections::BTreeSet::new();
        let mut env_vars = std::collections::BTreeSet::new();
        for arg in command.get_arguments() {
            options.extend(arg.get_long());
            options.extend(arg.get_all_aliases().into_iter().flatten());
            if let Some(name) = arg.get_env() {
                env_vars.insert(name.to_string_lossy().into_owned());
            }
        }
        let missing_options: Vec<_> = V0_19_2_LONG_OPTIONS
            .iter()
            .filter(|option| !options.contains(**option))
            .collect();
        assert!(
            missing_options.is_empty(),
            "released stargate options are no longer accepted: {missing_options:?}; \
             keep them as hidden deprecated options"
        );
        let missing_env_vars: Vec<_> = V0_19_2_ENV_VARS
            .iter()
            .filter(|name| !env_vars.contains(**name))
            .collect();
        assert!(
            missing_env_vars.is_empty(),
            "released stargate environment variables are no longer read: {missing_env_vars:?}"
        );
    }

    #[derive(Clone)]
    struct TestLogWriter(Arc<Mutex<Vec<u8>>>);

    impl Write for TestLogWriter {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            self.0.lock().extend_from_slice(bytes);
            Ok(bytes.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    fn capture_logs<T>(level: tracing::Level, operation: impl FnOnce() -> T) -> (T, String) {
        let output = Arc::new(Mutex::new(Vec::new()));
        let subscriber = tracing_subscriber::fmt()
            .with_ansi(false)
            .without_time()
            .with_target(false)
            .with_max_level(level)
            .with_writer({
                let output = Arc::clone(&output);
                move || TestLogWriter(Arc::clone(&output))
            })
            .finish();
        let result = tracing::subscriber::with_default(subscriber, operation);
        let logs = String::from_utf8(output.lock().clone()).expect("logs should be UTF-8");
        (result, logs)
    }

    fn try_parse_argv<'a>(
        extra: impl IntoIterator<Item = &'a str>,
    ) -> std::result::Result<Args, clap::Error> {
        const REQUIRED_ARGS: [&str; 7] = [
            "stargate",
            "--stargate-id",
            "sg-test",
            "--advertise-addr",
            "127.0.0.1:50071",
            "--stargate-discovery-dns-name",
            "stargate.local",
        ];
        <Args as clap::Parser>::try_parse_from(REQUIRED_ARGS.into_iter().chain(extra))
    }

    fn try_parse_args(extra: &str) -> std::result::Result<Args, clap::Error> {
        try_parse_argv(extra.split_ascii_whitespace())
    }

    fn parse_args(extra: &str) -> Args {
        try_parse_args(extra).expect("args should parse")
    }

    fn assert_parse_error(args: &str, expected: &str) {
        let error = try_parse_args(args).expect_err("args should be rejected");
        assert_error_contains(&error, expected);
    }

    fn assert_error_contains(error: &impl std::fmt::Display, expected: &str) {
        assert!(
            error.to_string().contains(expected),
            "unexpected error: {error}"
        );
    }

    fn proxy_transport(args: &Args) -> ProxyTransportConfig {
        proxy_transport_config_from_args(args).expect("proxy transport config should parse")
    }

    fn retry_values(retry: &ProxyRetryConfig) -> (u32, u32, usize, bool, Option<&str>) {
        (
            retry.max_connect_retries,
            retry.max_request_retries,
            retry.max_replay_body_bytes,
            retry.require_pylon_retry_signal,
            retry
                .request_retry_budget_ms_header
                .as_ref()
                .map(|name| name.as_str()),
        )
    }

    #[tokio::test]
    async fn runtime_config_owns_default_runtime_dependencies() {
        let args = parse_args("");
        let config = runtime_config_from_args(&args, proxy_transport(&args))
            .expect("runtime config should parse");
        assert_eq!(config.warmup.warmup_duration, Duration::ZERO);
        assert!(config.forwarding.is_none());
        // D-SEC-06 (SRD PSA-04): with no authenticator configured, pools are refused.
        let error = config
            .authenticator
            .authenticate(None)
            .await
            .expect_err("default authenticator refuses pools");
        assert_eq!(
            stargate::auth::AuthRefusal::from_error(&error).map(|refusal| refusal.reason),
            Some(stargate::auth::AuthRefusalReason::NotConfigured)
        );
        let args = parse_args("--allow-unauthenticated-pools");
        let config = runtime_config_from_args(&args, proxy_transport(&args))
            .expect("runtime config should parse");
        assert_eq!(
            config
                .authenticator
                .authenticate(None)
                .await
                .expect("the development flag accepts anonymous workers")
                .routing_key,
            None
        );
    }

    #[test]
    fn token_leeway_and_revalidation_interval_are_bounded() {
        assert_parse_error("--token-leeway-ms 300001", "300001");
        assert_eq!(
            parse_args("--token-leeway-ms 300000").token_leeway_ms,
            300000
        );
        assert_parse_error("--pool-revalidation-interval-ms 30001", "30001");
        assert_parse_error("--pool-revalidation-interval-ms 0", "0");
        assert_parse_error("--pool-expiry-close-grace-ms 300001", "300001");
        assert_parse_error("--pool-expiry-close-grace-ms 0", "0");
        assert_eq!(
            parse_args("--pool-expiry-close-grace-ms 300000").pool_expiry_close_grace_ms,
            300000
        );
        assert_eq!(
            parse_args("").pool_revalidation_interval_ms,
            DEFAULT_REVALIDATION_INTERVAL.as_millis() as u64
        );
    }

    // D-SEC-06 (SRD PSA-04): the production check rejects open auth and
    // insecure modes; D-SEC-01 (SRD SEC-L2-01): and an unauthenticated ingress;
    // D-SG-10 (SRD SEL-02, UC-5): and routing without scope enforcement.
    #[test]
    fn production_config_check_rejects_insecure_settings() {
        let open = parse_args("--production-config-check");
        let violations = super::startup::production_config_violations(&open);
        assert_eq!(violations.len(), 3, "{violations:?}");
        assert!(violations[0].contains("no pool authenticator is configured"));
        assert!(violations[1].contains("--require-upstream-auth"));
        assert!(violations[2].contains("--enforce-routing-scope"));
        assert_error_contains(
            &super::startup::check_production_config(&open).unwrap_err(),
            "production configuration check failed",
        );

        let insecure = parse_args(
            "--issuer-registry-path /etc/stargate/issuers.yaml --require-upstream-auth \
             --enforce-routing-scope \
             --quic-insecure --allow-insecure-remote-watch-http --enable-dev-peer-forwarding \
             --backend-connectivity reverse --reverse-tunnel-listen-addr 127.0.0.1:0 \
             --allow-unauthenticated-pools --worker-auth-endpoint http://gateway:50051 \
             --allow-undeclared-models",
        );
        let violations = super::startup::production_config_violations(&insecure);
        assert_eq!(violations.len(), 7, "{violations:?}");
        assert!(
            violations
                .iter()
                .any(|v| v.contains("--allow-unauthenticated-pools"))
        );
        // D-SEC-07 (SRD PSA-11): the model allowlist's escape hatch is rejected too.
        assert!(
            violations
                .iter()
                .any(|v| v.contains("--allow-undeclared-models"))
        );
        assert!(violations.iter().any(|v| v.contains("https://")));

        let secure = parse_args(
            "--issuer-registry-path /etc/stargate/issuers.yaml --require-upstream-auth \
             --enforce-routing-scope \
             --backend-connectivity reverse --reverse-tunnel-listen-addr 127.0.0.1:0 \
             --tls-cert-path /tls/tls.crt --tls-key-path /tls/tls.key",
        );
        super::startup::check_production_config(&secure).expect("secure config passes");
        let legacy_only = parse_args(
            "--worker-auth-endpoint https://gateway:50051 --issuer-registry-path /x \
             --require-upstream-auth --enforce-routing-scope",
        );
        assert!(super::startup::production_config_violations(&legacy_only).is_empty());

        // D-SEC-06 (SRD PSA-04, PSA-12): an audit token never crosses plaintext HTTP.
        let base = "--issuer-registry-path /x --require-upstream-auth --enforce-routing-scope \
                    --audit-sink http";
        let plaintext_token = parse_args(&format!(
            "{base} --audit-http-url http://kratos.example/v1/events \
             --audit-http-token-path /var/run/audit/token"
        ));
        let violations = super::startup::production_config_violations(&plaintext_token);
        assert_eq!(violations.len(), 1, "{violations:?}");
        assert!(violations[0].contains("--audit-http-url must use https://"));
        for allowed in [
            format!(
                "{base} --audit-http-url https://kratos.example/v1/events \
                 --audit-http-token-path /var/run/audit/token"
            ),
            format!("{base} --audit-http-url http://collector.local/events"),
        ] {
            assert!(
                super::startup::production_config_violations(&parse_args(&allowed)).is_empty(),
                "{allowed}"
            );
        }
    }

    // D-API-06, D-SEC-09 (SRD OBS-05, SEC-L2-09): `/debug/state` has its own listener,
    // loopback by default, `off` to disable; an invalid value fails startup, and the production
    // check rejects a listener that is not loopback.
    #[test]
    fn debug_listen_addr_is_loopback_by_default_and_restricted_in_production() {
        let addr = |extra: &str| {
            let args = parse_args(extra);
            runtime_config_from_args(&args, proxy_transport(&args)).map(|c| c.debug_listen_addr)
        };
        assert_eq!(
            addr("").unwrap(),
            Some("127.0.0.1:8001".parse().unwrap()),
            "on, loopback, by default"
        );
        assert_eq!(addr("--debug-listen-addr off").unwrap(), None);
        assert_eq!(addr("--debug-listen-addr=").unwrap(), None);
        assert_eq!(
            addr("--debug-listen-addr [::1]:9101").unwrap(),
            Some("[::1]:9101".parse().unwrap())
        );
        assert_error_contains(
            &addr("--debug-listen-addr localhost").unwrap_err(),
            "invalid --debug-listen-addr",
        );

        let secure = "--issuer-registry-path /etc/stargate/issuers.yaml --require-upstream-auth \
            --enforce-routing-scope";
        for restricted in [
            "",
            "--debug-listen-addr off",
            "--debug-listen-addr [::1]:8001",
        ] {
            super::startup::check_production_config(&parse_args(&format!("{secure} {restricted}")))
                .expect("a loopback or disabled operator listener passes");
        }
        let error = super::startup::check_production_config(&parse_args(&format!(
            "{secure} --debug-listen-addr 0.0.0.0:8001"
        )))
        .unwrap_err();
        assert_error_contains(&error, "--debug-listen-addr is not a loopback address");
    }

    // D-API-06 (SRD SEC-L2-09): the pool and model series are on the metrics port by default,
    // or only on the operator listener; another value fails startup.
    #[test]
    fn pool_metrics_listener_flag() {
        use stargate::operator_api::PoolMetricsListener;

        let listener = |extra: &str| {
            let args = parse_args(extra);
            runtime_config_from_args(&args, proxy_transport(&args)).map(|c| c.pool_metrics_listener)
        };
        assert_eq!(listener("").unwrap(), PoolMetricsListener::Metrics);
        assert_eq!(
            listener("--pool-metrics-listener operator").unwrap(),
            PoolMetricsListener::Operator
        );
        assert_error_contains(
            &listener("--pool-metrics-listener debug").unwrap_err(),
            "invalid --pool-metrics-listener",
        );
    }

    // D-SEC-07 (SRD PSA-11): the escape hatch is off by default, set by flag or environment,
    // and alone it fails the production check.
    #[test]
    fn allow_undeclared_models_flag_and_production_check() {
        assert!(!parse_args("").allow_undeclared_models);
        let args = parse_args("--allow-undeclared-models");
        assert!(args.allow_undeclared_models);
        let secure = "--issuer-registry-path /etc/stargate/issuers.yaml --require-upstream-auth \
            --enforce-routing-scope";
        super::startup::check_production_config(&parse_args(secure)).expect("secure config passes");
        let error = super::startup::check_production_config(&parse_args(&format!(
            "{secure} --allow-undeclared-models"
        )))
        .unwrap_err();
        assert_error_contains(&error, "--allow-undeclared-models");
        let help = <Args as clap::CommandFactory>::command()
            .get_arguments()
            .find(|arg| arg.get_id() == "allow_undeclared_models")
            .and_then(|arg| arg.get_env().map(|env| env.to_string_lossy().into_owned()));
        assert_eq!(help.as_deref(), Some("STARGATE_ALLOW_UNDECLARED_MODELS"));
    }

    // D-SEC-04 (SRD PSA-03): the registry flag builds the fail-closed pool
    // authenticator and, on request, the upstream verifier.
    #[tokio::test]
    async fn issuer_registry_flags_build_authenticators() {
        let error = super::startup::issuer_auth_from_args(&parse_args("--require-upstream-auth"))
            .await
            .err()
            .expect("upstream auth needs the registry");
        assert_error_contains(&error, "requires --issuer-registry-path");
        assert!(
            super::startup::issuer_auth_from_args(&parse_args(""))
                .await
                .unwrap()
                .is_none()
        );

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("issuers.yaml");
        std::fs::write(
            &path,
            r#"version: 1
clusters:
  - cluster_id: c1
    region: r1
    issuer: https://issuer.c1
    jwks:
      pinned: {"keys":[{"kty":"EC","crv":"P-256","kid":"k1",
        "x":"f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU",
        "y":"x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0"}]}
"#,
        )
        .unwrap();
        let args = parse_args(&format!(
            "--issuer-registry-path {} --require-upstream-auth --token-leeway-ms 5000",
            path.display()
        ));
        assert_eq!(args.token_leeway_ms, 5000);
        let auth = super::startup::issuer_auth_from_args(&args)
            .await
            .unwrap()
            .expect("registry configured");
        assert!(auth.upstream.is_some());
        let pool = stargate::auth::PoolAuthenticator::new(auth.projected, None, auth.metrics);
        let error = stargate::auth::WorkerAuthenticator::authenticate(&pool, None)
            .await
            .expect_err("fails closed without a token");
        assert_eq!(
            stargate::auth::AuthRefusal::from_error(&error).map(|refusal| refusal.reason),
            Some(stargate::auth::AuthRefusalReason::MissingToken)
        );

        std::fs::write(&path, "version: 9\n").unwrap();
        let error = super::startup::issuer_auth_from_args(&args)
            .await
            .err()
            .expect("invalid registry fails startup");
        assert_error_contains(&format!("{error:#}"), "unsupported issuer registry version");
    }

    // D-SG-10 (SRD SEL-02, UC-5): under the production check, enforcing routing scopes that no
    // registry cluster serves fails startup; without the check it is only reported.
    #[test]
    fn production_check_refuses_enforcement_without_scoped_clusters() {
        let registry = |scopes: &str| {
            let text = format!(
                r#"version: 1
clusters:
  - cluster_id: c1
    region: r1
    {scopes}
    issuer: https://issuer.c1
    jwks:
      pinned: {{"keys":[{{"kty":"EC","crv":"P-256","kid":"k1",
        "x":"f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU",
        "y":"x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0"}}]}}
"#
            );
            stargate::auth::issuer_registry::IssuerRegistry::from_config(
                &stargate::auth::issuer_registry::IssuerRegistryConfig::parse(&text).unwrap(),
            )
            .unwrap()
            .snapshot()
        };
        let unscoped = registry("");
        let not_serving = registry(r#"scopes: { ec: "false" }"#);
        let scoped = registry(r#"scopes: { ec: "true" }"#);
        for snapshot in [&unscoped, &not_serving] {
            assert_error_contains(
                &super::startup::check_routing_scope_registry(true, snapshot).unwrap_err(),
                "no issuer registry cluster serves a routing scope",
            );
            assert!(super::startup::check_routing_scope_registry(false, snapshot).is_ok());
        }
        assert!(super::startup::check_routing_scope_registry(true, &scoped).is_ok());
    }

    // D-SG-10 (SRD SEL-02): scope enforcement trusts the scope header only from a verified
    // gateway, so it cannot start without upstream authentication.
    #[tokio::test]
    async fn routing_scope_enforcement_requires_upstream_auth() {
        assert!(!parse_args("").enforce_routing_scope);
        assert!(parse_args("--enforce-routing-scope").enforce_routing_scope);
        let error = runtime_startup_error("--enforce-routing-scope").await;
        assert_error_contains(
            &error,
            "--enforce-routing-scope requires --require-upstream-auth",
        );
    }

    #[test]
    fn proxy_transport_config_groups_every_quic_setting() {
        let args = parse_args(
            "--quic-connect-timeout-ms 123 --quic-request-timeout-ms 456 \
             --direct-quic-connections 3 --tunnel-protocol http3 --quic-insecure",
        );
        let config = proxy_transport(&args);
        assert_eq!(config.quic.connect_timeout, Duration::from_millis(123));
        assert_eq!(config.quic.request_timeout, Duration::from_millis(456));
        assert_eq!(config.quic.direct_quic_connections, 3);
        assert_eq!(config.quic.tunnel_protocol, TunnelTransportProtocol::Http3);
        assert!(config.quic.quic_insecure);
    }

    #[test]
    fn reverse_tunnel_liveness_defaults_and_overrides_parse() {
        assert_eq!(
            proxy_transport(&parse_args(""))
                .quic
                .reverse_tunnel_liveness,
            ReverseTunnelLiveness {
                keep_alive_interval: Duration::from_secs(5),
                max_idle_timeout: Duration::from_secs(15),
            }
        );
        let args = parse_args(
            "--reverse-tunnel-keep-alive-interval-ms 250 \
             --reverse-tunnel-max-idle-timeout-ms 1000",
        );
        assert_eq!(
            proxy_transport(&args).quic.reverse_tunnel_liveness,
            ReverseTunnelLiveness {
                keep_alive_interval: Duration::from_millis(250),
                max_idle_timeout: Duration::from_millis(1000),
            }
        );
    }

    #[test]
    fn reverse_tunnel_liveness_rejects_zero_and_late_keep_alive() {
        assert_parse_error(
            "--reverse-tunnel-keep-alive-interval-ms 0",
            "greater than 0",
        );
        assert_parse_error("--reverse-tunnel-max-idle-timeout-ms 0", "greater than 0");
        let args = parse_args(
            "--reverse-tunnel-keep-alive-interval-ms 1000 \
             --reverse-tunnel-max-idle-timeout-ms 1000",
        );
        let err = proxy_transport_config_from_args(&args)
            .expect_err("keep-alive at the idle timeout cannot keep the tunnel open");
        assert_error_contains(&err, "must be less than");
    }

    fn make_discovery_with_resolver(
        args: &Args,
        make_resolver: impl FnOnce(Duration) -> Result<hickory_resolver::TokioAsyncResolver>,
    ) -> Result<DiscoveryAndForwarding> {
        let http_listen_addr = args.http_listen_addr.parse()?;
        make_discovery_with_resolver_and_addresses(
            args,
            args.advertise_addr,
            http_listen_addr,
            make_resolver,
        )
    }

    fn worker_auth_startup(
        secrets_json_path: Option<&str>,
        oauth2_provider_host: Option<&str>,
    ) -> WorkerAuthStartup {
        worker_auth_startup_from_args(
            Some("http://auth.example.test".to_owned()),
            Some("/var/run/secrets/auth.json".to_owned()),
            secrets_json_path.map(str::to_owned),
            oauth2_provider_host.map(str::to_owned),
        )
        .expect("worker auth args should be valid")
        .expect("auth startup should exist")
    }

    async fn runtime_startup_error(extra: &str) -> anyhow::Error {
        runtime_from_args(parse_args(extra))
            .await
            .err()
            .expect("runtime construction should fail")
    }

    #[test]
    fn startup_log_includes_build_identity_and_complete_args() {
        let args = parse_args(
            "--proxy-max-connect-retries 7 \
             --worker-auth-endpoint http://worker-auth.example.test:50051 \
             --secrets-path /var/run/secrets/worker-auth.json \
             --secrets-json-path auth.token",
        );
        let (_, output) = capture_logs(tracing::Level::INFO, || log_startup(&args));
        let expected_commit = built_info::GIT_COMMIT_HASH_SHORT.unwrap_or("unknown");
        for expected in [
            format!("version=\"{BUILD_VERSION}\""),
            format!("commit_short_sha=\"{expected_commit}\""),
            format!("config={args:?}"),
        ] {
            assert!(output.contains(&expected), "startup log: {output}");
        }
    }

    #[test]
    fn build_identity_matches_checked_out_commit() {
        let output = Command::new("git")
            .args(["rev-parse", "HEAD"])
            .output()
            .expect("git should be available when running repository tests");
        assert!(
            output.status.success(),
            "git rev-parse failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        let stdout = String::from_utf8(output.stdout).expect("git commit should be UTF-8");
        let expected_commit = stdout.trim();
        assert_eq!(
            built_info::GIT_COMMIT_HASH,
            Some(expected_commit),
            "generated build identity should match the checked-out commit"
        );
    }

    #[test]
    fn dns_poll_ms_zero_is_rejected() {
        assert_parse_error("--dns-poll-ms 0", "greater than 0");
    }

    #[test]
    fn readiness_warmup_override_reaches_runtime_config() {
        let args = parse_args("--readiness-warmup-ms 1234");
        let config = runtime_config_from_args(&args, proxy_transport(&args))
            .expect("runtime config should parse");

        assert_eq!(config.warmup.warmup_duration, Duration::from_millis(1234));

        let disabled = parse_args("--readiness-warmup-ms 0");
        assert_eq!(disabled.readiness_warmup_ms, 0);
    }

    #[test]
    fn registration_update_idle_timeout_default_matches_runtime_default() {
        let args = parse_args("");
        assert_eq!(
            Duration::from_millis(args.registration_update_idle_timeout_ms),
            DEFAULT_REGISTRATION_UPDATE_IDLE_TIMEOUT
        );
        assert_eq!(
            Duration::from_millis(args.registration_update_max_idle_timeout_ms),
            DEFAULT_REGISTRATION_UPDATE_MAX_IDLE_TIMEOUT
        );
    }

    #[test]
    fn routing_reservation_ttl_defaults_and_bounds_are_validated() {
        let args = parse_args("");
        assert_eq!(args.routing_reservation_ttl_min_ms, 1);
        assert_eq!(args.routing_reservation_ttl_max_ms, 1000);
        let args = parse_args("--routing-reservation-ttl-max-ms 5");
        let config = runtime_config_from_args(&args, proxy_transport(&args))
            .expect("a maximum above the default minimum should reach runtime config");
        assert_eq!(config.routing_reservation_ttl_min, Duration::from_millis(1));
        assert_eq!(config.routing_reservation_ttl_max, Duration::from_millis(5));
        let args =
            parse_args("--routing-reservation-ttl-min-ms 20 --routing-reservation-ttl-max-ms 200");
        let config = runtime_config_from_args(&args, proxy_transport(&args))
            .expect("valid TTL bounds should reach runtime config");
        assert_eq!(
            config.routing_reservation_ttl_min,
            Duration::from_millis(20)
        );
        assert_eq!(
            config.routing_reservation_ttl_max,
            Duration::from_millis(200)
        );

        let args =
            parse_args("--routing-reservation-ttl-min-ms 20 --routing-reservation-ttl-max-ms 10");
        let error = runtime_config_from_args(&args, proxy_transport(&args))
            .err()
            .expect("minimum TTL above maximum should fail startup config");
        assert!(
            error
                .to_string()
                .contains("minimum must not exceed maximum")
        );
    }

    #[test]
    fn deregistered_model_grace_default_and_override_reach_runtime_config() {
        let args = parse_args("");
        let config = runtime_config_from_args(&args, proxy_transport(&args))
            .expect("runtime config should parse");
        assert_eq!(
            config.deregistered_model_grace,
            DEFAULT_DEREGISTERED_MODEL_GRACE
        );

        let args = parse_args("--deregistered-model-grace-ms 0");
        let config = runtime_config_from_args(&args, proxy_transport(&args))
            .expect("runtime config should parse");
        assert_eq!(config.deregistered_model_grace, Duration::ZERO);

        let args = parse_args("--deregistered-model-grace-ms 604800000");
        assert_eq!(
            args.deregistered_model_grace_ms,
            MAX_DEREGISTERED_MODEL_GRACE_MS
        );
        assert_parse_error("--deregistered-model-grace-ms 604800001", "604800001");
        assert_parse_error(
            "--deregistered-model-grace-ms 18446744073709551615",
            "18446744073709551615",
        );
    }

    #[test]
    fn direct_quic_connections_default_and_override_parse() {
        assert_eq!(parse_args("").direct_quic_connections, 1);
        assert_eq!(
            parse_args("--direct-quic-connections 4").direct_quic_connections,
            4
        );
    }

    #[test]
    fn direct_quic_connections_zero_is_rejected() {
        assert_parse_error("--direct-quic-connections 0", "greater than 0");
    }

    #[test]
    fn dev_peer_forwarding_defaults_to_false_and_requires_explicit_opt_in() {
        assert!(!parse_args("").enable_dev_peer_forwarding);
        assert!(parse_args("--enable-dev-peer-forwarding").enable_dev_peer_forwarding);
    }

    #[test]
    fn model_discovery_listen_addr_default_and_override_parse() {
        assert_eq!(parse_args("").model_discovery_listen_addr, "0.0.0.0:50073");
        let overridden = parse_args("--model-discovery-listen-addr 127.0.0.1:50173");
        assert_eq!(overridden.model_discovery_listen_addr, "127.0.0.1:50173");
    }

    #[test]
    fn observability_names_default_and_override_parse() {
        let defaults = parse_args("");
        assert_eq!(
            defaults.otel_service_name,
            stargate::telemetry::DEFAULT_SERVICE_NAME
        );
        assert_eq!(defaults.metrics_prefix, stargate::metrics::DEFAULT_PREFIX);
        let overridden = parse_args(
            "--otel-service-name llm-request-router --metrics-prefix llm_request_router_",
        );
        assert_eq!(overridden.otel_service_name, "llm-request-router");
        assert_eq!(overridden.metrics_prefix, "llm_request_router_");
    }

    #[tokio::test]
    async fn runtime_shutdown_trigger_reports_signal() {
        let trigger = wait_for_runtime_shutdown_trigger(
            async { "SIGTERM" },
            std::future::pending::<&'static str>(),
        )
        .await;
        assert!(matches!(trigger, RuntimeShutdownTrigger::Signal("SIGTERM")));
    }

    #[tokio::test]
    async fn runtime_shutdown_trigger_reports_critical_failure() {
        let trigger =
            wait_for_runtime_shutdown_trigger(std::future::pending::<&'static str>(), async {
                "HTTP proxy server"
            })
            .await;
        assert!(matches!(
            trigger,
            RuntimeShutdownTrigger::Critical("HTTP proxy server")
        ));
    }

    #[test]
    fn registration_update_idle_timeout_cli_override_is_applied() {
        let args = parse_args(
            "--registration-update-idle-timeout-ms 120000 \
             --registration-update-max-idle-timeout-ms 600000",
        );
        assert_eq!(args.registration_update_idle_timeout_ms, 120_000);
        assert_eq!(args.registration_update_max_idle_timeout_ms, 600_000);
    }

    #[test]
    fn registration_update_idle_timeout_zero_disables_enforcement() {
        let args = parse_args(
            "--registration-update-idle-timeout-ms 0 \
             --registration-update-max-idle-timeout-ms 0",
        );
        assert_eq!(args.registration_update_idle_timeout_ms, 0);
        assert_eq!(args.registration_update_max_idle_timeout_ms, 0);
    }

    #[test]
    fn tunnel_protocol_cli_defaults_to_raw_quic() {
        assert_eq!(
            parse_args("").tunnel_protocol,
            TunnelTransportProtocol::RawQuic
        );
    }

    #[tokio::test]
    async fn direct_connectivity_rejects_reverse_listener_configuration() {
        let error = runtime_startup_error(
            "--backend-connectivity direct --reverse-tunnel-listen-addr 127.0.0.1:0",
        )
        .await;
        assert_error_contains(
            &error,
            "--reverse-tunnel-listen-addr requires --backend-connectivity=reverse",
        );
    }

    #[tokio::test]
    async fn reverse_connectivity_requires_a_reverse_listener() {
        let error = runtime_startup_error("--backend-connectivity reverse").await;
        assert_error_contains(
            &error,
            "--backend-connectivity=reverse requires --reverse-tunnel-listen-addr",
        );
    }

    #[test]
    fn reverse_tunnel_pylon_dial_addr_cli_is_optional_and_parseable() {
        let defaults = parse_args("");
        assert_eq!(defaults.reverse_tunnel_pylon_dial_addr, None);
        assert_eq!(defaults.grpc_pylon_dial_addr, None);
        let args = parse_args(
            "--grpc-pylon-dial-addr https://stargate-grpc-lb.stargate.svc.cluster.local:443 \
             --reverse-tunnel-listen-addr 0.0.0.0:50072 \
             --reverse-tunnel-pylon-dial-addr stargate-quic-lb.stargate.svc.cluster.local:50072",
        );
        assert_eq!(
            args.reverse_tunnel_pylon_dial_addr.as_deref(),
            Some("stargate-quic-lb.stargate.svc.cluster.local:50072")
        );
        assert_eq!(
            args.grpc_pylon_dial_addr.as_deref(),
            Some("https://stargate-grpc-lb.stargate.svc.cluster.local:443")
        );

        assert_parse_error(
            "--grpc-pylon-dial-addr stargate-grpc-lb.stargate.svc.cluster.local:443",
            "Pylon gRPC dial address must be an explicit http:// or https:// URI",
        );
    }

    #[tokio::test]
    async fn remote_watch_url_cli_requires_an_explicit_permitted_http_uri() {
        let args = parse_args("--remote-stargate-url https://region-b.example.test:50071");
        assert_eq!(
            args.remote_stargate_url,
            ["https://region-b.example.test:50071"]
        );

        let plaintext =
            parse_args("--remote-stargate-url http://127.0.0.1:50071 --disable-dns-discovery");
        let error = startup::validate_discovery_args(&plaintext)
            .expect_err("plaintext Watch URI should require a development opt-in");
        assert_error_contains(
            &error,
            "http:// remote Watch URLs require --allow-insecure-remote-watch-http",
        );

        let development = parse_args(
            "--allow-insecure-remote-watch-http \
             --remote-stargate-url http://127.0.0.1:50071",
        );
        startup::validate_discovery_args(&development)
            .expect("development HTTP opt-in should permit plaintext Watch URIs");

        for invalid in [
            "region-b.example.test:50071",
            "ftp://region-b.example.test:50071",
            "https://",
        ] {
            assert_parse_error(
                &format!("--remote-stargate-url {invalid}"),
                "remote Watch URL must be an explicit http:// or https:// URI",
            );
        }
    }
    fn test_resolver(_: Duration) -> Result<hickory_resolver::TokioAsyncResolver> {
        Ok(hickory_resolver::TokioAsyncResolver::tokio(
            Default::default(),
            Default::default(),
        ))
    }

    #[test]
    fn proxy_retry_cli_defaults_match_runtime_defaults() {
        let args = parse_args("");
        let retry = proxy_retry_config_from_args(&args).expect("retry config should parse");
        assert_eq!(
            retry_values(&retry),
            retry_values(&ProxyRetryConfig::default())
        );
    }

    // D-SG-15 (SRD SEL-11): the penalty flags default to the Proposed 5 s window and 30 s cap.
    #[test]
    fn refusal_penalty_cli_defaults_are_five_and_thirty_seconds() {
        let args = parse_args("");
        let retry = proxy_retry_config_from_args(&args).expect("retry config should parse");
        assert_eq!(retry.refusal_penalty, Duration::from_millis(5000));
        assert_eq!(retry.refusal_penalty_max, Duration::from_millis(30_000));
        let default = ProxyRetryConfig::default();
        assert_eq!(retry.refusal_penalty, default.refusal_penalty);
        assert_eq!(retry.refusal_penalty_max, default.refusal_penalty_max);
        let args = parse_args("--proxy-refusal-penalty-ms 0 --proxy-refusal-penalty-max-ms 9");
        let retry = proxy_retry_config_from_args(&args).expect("retry config should parse");
        assert_eq!(retry.refusal_penalty, Duration::ZERO);
        assert_eq!(retry.refusal_penalty_max, Duration::from_millis(9));
    }

    #[test]
    fn proxy_retry_cli_overrides_are_applied() {
        let args = parse_args(
            "--proxy-max-connect-retries 7 --proxy-max-request-retries 9 \
             --proxy-max-replay-body-bytes 12345 \
             --proxy-require-pylon-retry-signal=false \
             --proxy-retry-budget-header x-test-budget-ms",
        );
        let retry = proxy_retry_config_from_args(&args).expect("retry config should parse");
        assert_eq!(
            retry_values(&retry),
            (7, 9, 12345, false, Some("x-test-budget-ms"))
        );
    }

    // D-SG-06, D-SG-17 (SRD ING-12, OVL-06): the prefetch budget is set, and refused below the
    // replay limit or at 0.
    #[test]
    fn prefetch_body_budget_is_validated_against_the_replay_limit() {
        let args = parse_args("--proxy-prefetch-body-budget-bytes 134217728");
        let retry = proxy_retry_config_from_args(&args).expect("retry config should parse");
        assert_eq!(retry.prefetch_body_budget_bytes, 128 * 1024 * 1024);
        assert_eq!(
            proxy_retry_config_from_args(&parse_args(""))
                .unwrap()
                .prefetch_body_budget_bytes,
            stargate::proxy::DEFAULT_PREFETCH_BODY_BUDGET_BYTES
        );
        for extra in [
            "--proxy-prefetch-body-budget-bytes 0 --proxy-max-replay-body-bytes 0",
            "--proxy-prefetch-body-budget-bytes 1000 --proxy-max-replay-body-bytes 1001",
        ] {
            let error = proxy_retry_config_from_args(&parse_args(extra))
                .expect_err("the budget must hold the replay limit");
            assert!(
                error
                    .to_string()
                    .contains("--proxy-prefetch-body-budget-bytes"),
                "{error}"
            );
        }
    }

    #[test]
    fn empty_proxy_retry_budget_header_disables_budget_header() {
        let args = try_parse_argv(["--proxy-retry-budget-header", ""])
            .expect("empty retry budget header should parse");
        let retry = proxy_retry_config_from_args(&args).expect("retry config should parse");
        assert_eq!(retry.request_retry_budget_ms_header, None);
    }

    #[test]
    fn direct_quic_tls_trust_cert_does_not_require_server_key() {
        let cert = tempfile::NamedTempFile::new().expect("cert file should be creatable");
        let path = cert.path().to_str().expect("cert path should be UTF-8");
        let args = try_parse_argv(["--tls-cert-path", path]).expect("cert path should parse");
        assert_eq!(
            proxy_transport(&args).quic.server_tls_identity,
            ServerTlsIdentity::SelfSigned
        );
    }

    #[test]
    fn reverse_listener_tls_cert_still_requires_server_key() {
        let cert = tempfile::NamedTempFile::new().expect("cert file should be creatable");
        let path = cert.path().to_str().expect("cert path should be UTF-8");
        let args = try_parse_argv([
            "--reverse-tunnel-listen-addr",
            "127.0.0.1:0",
            "--tls-cert-path",
            path,
        ])
        .expect("reverse listener arguments should parse");
        let err = proxy_transport_config_from_args(&args)
            .expect_err("reverse listener server TLS still needs a complete PEM pair");
        assert_error_contains(&err, "--tls-key-path is required with --tls-cert-path");
    }

    #[test]
    fn main_binds_reverse_tunnel_config_before_runtime_start() {
        let args = parse_args(
            "--reverse-tunnel-listen-addr 127.0.0.1:0 \
             --advertised-hostname-template {pod_name}.stargate-headless.{namespace}.svc.cluster.local \
             --pod-name stargate-3 --pod-namespace inference \
             --reverse-tunnel-pylon-dial-addr stargate-quic-lb.inference.svc.cluster.local:443 \
             --reverse-tunnel-connect-timeout-ms 4321",
        );
        let config = bind_reverse_tunnel_from_args(&args)
            .expect("main should bind reverse tunnel config")
            .expect("listener should enable reverse tunnel config");
        let listen_addr = config.listen_addr();
        assert_ne!(listen_addr.port(), 0, "the OS must select a concrete port");
        assert!(
            std::net::UdpSocket::bind(listen_addr).is_err(),
            "the bound reverse tunnel config must retain its socket"
        );
        assert_eq!(
            config.advertised_host,
            "stargate-3.stargate-headless.inference.svc.cluster.local"
        );
        assert_eq!(
            config.pylon_dial_addr.as_deref(),
            Some("stargate-quic-lb.inference.svc.cluster.local:443")
        );
        assert_eq!(config.connect_timeout, Duration::from_millis(4321));
    }

    #[test]
    fn worker_auth_json_token_provider_uses_configured_key_path() {
        let (endpoint, token_provider) = worker_auth_startup(Some("nested.authToken"), None);
        assert_eq!(endpoint, "http://auth.example.test");
        let Some(stargate_auth::AuthTokenProvider::JsonFile { path, key }) = token_provider else {
            panic!("secrets path should create a JSON-file token provider");
        };
        assert_eq!(path, PathBuf::from("/var/run/secrets/auth.json"));
        assert_eq!(key, vec!["nested".to_string(), "authToken".to_string()]);
    }

    #[test]
    fn worker_auth_json_token_provider_uses_default_key_path() {
        let (_, token_provider) = worker_auth_startup(None, None);
        let Some(stargate_auth::AuthTokenProvider::JsonFile { key, .. }) = token_provider else {
            panic!("secrets path should create a JSON-file token provider");
        };
        assert_eq!(key, vec!["authToken".to_string()]);
    }

    #[test]
    fn worker_auth_uses_client_credentials_when_oauth_host_set() {
        let (_, token_provider) = worker_auth_startup(None, Some("https://oauth.example.test"));
        assert!(matches!(
            token_provider,
            Some(stargate_auth::AuthTokenProvider::ClientCredentials(_))
        ));
    }

    #[test]
    fn worker_auth_errors_when_oauth_host_set_without_secrets() {
        let result = worker_auth_startup_from_args(
            Some("http://auth.example.test".to_string()),
            None,
            None,
            Some("https://oauth.example.test".to_string()),
        );
        assert!(result.is_err());
    }

    #[test]
    fn worker_auth_absent_without_endpoint() {
        let startup = worker_auth_startup_from_args(None, None, None, None)
            .expect("worker auth args should be valid");
        assert!(startup.is_none());
    }

    #[test]
    fn self_only_discovery_uses_proxy_http_port() {
        let args = parse_args("--disable-dns-discovery --http-listen-addr 127.0.0.1:18000");
        let (discovery, forwarding) = make_discovery_with_resolver(&args, make_resolver)
            .expect("self-only discovery should build without DNS");
        assert!(forwarding.is_none());
        let initial = discovery.initial_stargates();
        assert_eq!(initial.len(), 1);
        assert_eq!(initial[0].stargate_id, "sg-test");
        assert_eq!(initial[0].advertise_addr, "127.0.0.1:50071");
        assert_eq!(initial[0].http_advertise_addr, "127.0.0.1:18000");
    }

    #[test]
    fn kubernetes_identity_without_dev_peer_forwarding_has_no_forwarding_resolver() {
        let args = parse_args("--pod-name stargate-0 --pod-namespace inference");
        let (_, forwarding) = make_discovery_with_resolver(&args, test_resolver)
            .expect("headless DNS discovery should build");
        assert!(forwarding.is_none());
    }

    #[test]
    fn explicit_dev_peer_forwarding_attaches_a_forwarding_resolver_and_logs_warning() {
        let args = parse_args(
            "--pod-name stargate-0 --pod-namespace inference --enable-dev-peer-forwarding",
        );
        let (startup, logs) = capture_logs(tracing::Level::WARN, || {
            make_discovery_with_resolver(&args, test_resolver)
        });
        let (_, forwarding) = startup.expect("development peer forwarding should build");
        assert!(forwarding.is_some());
        assert_eq!(
            logs.matches(
                "development-only peer forwarding is enabled; it must not run in production"
            )
            .count(),
            1,
            "expected exactly one development-only warning: {logs}"
        );
        for field in ["development_only=true", "stargate_id=\"sg-test\""] {
            assert!(
                logs.contains(field),
                "warning should include {field}: {logs}"
            );
        }
    }

    #[tokio::test]
    async fn dev_peer_forwarding_without_pod_identity_is_rejected_before_runtime_construction() {
        let error = runtime_startup_error("--enable-dev-peer-forwarding").await;
        assert_error_contains(&error, "requires both --pod-name and --pod-namespace");
    }

    #[tokio::test]
    async fn dev_peer_forwarding_with_disabled_dns_discovery_is_rejected() {
        let error = runtime_startup_error(
            "--enable-dev-peer-forwarding --pod-name stargate-0 \
             --pod-namespace inference --disable-dns-discovery",
        )
        .await;
        assert_error_contains(&error, "cannot be combined with --disable-dns-discovery");
    }

    #[tokio::test]
    async fn runtime_startup_returns_process_owned_shutdown_timeout() {
        let startup = runtime_from_args(parse_args(
            "--disable-dns-discovery --listen-addr 127.0.0.1:0 \
             --model-discovery-listen-addr 127.0.0.1:0 --http-listen-addr 127.0.0.1:0 \
             --metrics-port 0 --debug-listen-addr 127.0.0.1:0 --shutdown-drain-timeout-ms 1234",
        ))
        .await
        .expect("runtime startup should build without DNS when discovery is disabled");
        assert_eq!(startup.shutdown_drain_timeout, Duration::from_millis(1234));
    }

    #[tokio::test]
    async fn occupied_metrics_port_fails_before_runtime_construction() {
        let blocker =
            std::net::TcpListener::bind("127.0.0.1:0").expect("metrics blocker should bind");
        let metrics_port = blocker
            .local_addr()
            .expect("metrics blocker should have an address")
            .port();
        let error = runtime_startup_error(&format!(
            "--disable-dns-discovery --listen-addr 127.0.0.1:0 \
             --model-discovery-listen-addr 127.0.0.1:0 --http-listen-addr 127.0.0.1:0 \
             --metrics-port {metrics_port} --debug-listen-addr 127.0.0.1:0"
        ))
        .await;
        assert_error_contains(&error, "metrics");
    }

    fn write_secrets(contents: &str) -> tempfile::NamedTempFile {
        let mut file = tempfile::NamedTempFile::new().expect("create temp secrets file");
        file.write_all(contents.as_bytes()).expect("write secrets");
        file.flush().expect("flush secrets");
        file
    }

    #[tokio::test]
    async fn otel_access_token_none_when_tracing_disabled() {
        let file = write_secrets(r#"{"tracingAccessToken":"tok"}"#);
        let token = resolve_otel_access_token(false, file.path().to_str())
            .await
            .expect("resolve should succeed");
        assert_eq!(token, None);
    }

    #[tokio::test]
    async fn otel_access_token_none_when_no_secrets_path() {
        let token = resolve_otel_access_token(true, None)
            .await
            .expect("resolve should succeed");
        assert_eq!(token, None);
    }

    #[tokio::test]
    async fn otel_access_token_reads_and_trims_value() {
        let file = write_secrets(r#"{"nvcfApiToken":"x","tracingAccessToken":"  tok-123  "}"#);
        let token = resolve_otel_access_token(true, file.path().to_str())
            .await
            .expect("resolve should succeed");
        assert_eq!(token.as_deref(), Some("tok-123"));
    }

    #[tokio::test]
    async fn otel_access_token_absent_key_is_allowed() {
        let file = write_secrets(r#"{"nvcfApiToken":"x"}"#);
        let token = resolve_otel_access_token(true, file.path().to_str())
            .await
            .expect("missing tracingAccessToken must not error");
        assert_eq!(token, None);
    }

    #[tokio::test]
    async fn otel_access_token_empty_value_is_allowed() {
        let file = write_secrets(r#"{"tracingAccessToken":"   "}"#);
        let token = resolve_otel_access_token(true, file.path().to_str())
            .await
            .expect("empty tracingAccessToken must not error");
        assert_eq!(token, None);
    }

    #[tokio::test]
    async fn otel_access_token_non_string_value_fails() {
        let file = write_secrets(r#"{"tracingAccessToken":42}"#);
        let error = resolve_otel_access_token(true, file.path().to_str())
            .await
            .expect_err("non-string tracingAccessToken must fail");
        assert!(error.to_string().contains("not a string"), "{error:#}");
    }

    #[tokio::test]
    async fn otel_access_token_invalid_json_fails() {
        let file = write_secrets("not json");
        let error = resolve_otel_access_token(true, file.path().to_str())
            .await
            .expect_err("invalid JSON secrets file must fail");
        assert!(error.to_string().contains("not valid JSON"), "{error:#}");
    }

    #[tokio::test]
    async fn otel_access_token_unreadable_file_fails() {
        let error = resolve_otel_access_token(true, Some("/nonexistent/secrets.json"))
            .await
            .expect_err("unreadable secrets file must fail");
        assert!(error.to_string().contains("failed to read"), "{error:#}");
    }

    #[test]
    fn readiness_warmup_defaults_and_overrides_parse() {
        let defaults = parse_args("");
        assert_eq!(
            defaults.readiness_warmup_ms, 0,
            "warmup defaults to disabled"
        );
        assert_eq!(defaults.readiness_stabilization_sample_interval_ms, 1000);
        assert_eq!(defaults.readiness_stabilization_window, 5);

        let overridden = parse_args(
            "--readiness-warmup-ms 60000 \
             --readiness-stabilization-sample-interval-ms 500 \
             --readiness-stabilization-window 3",
        );
        assert_eq!(overridden.readiness_warmup_ms, 60000);
        assert_eq!(overridden.readiness_stabilization_sample_interval_ms, 500);
        assert_eq!(overridden.readiness_stabilization_window, 3);
    }

    #[test]
    fn readiness_stabilization_sample_interval_zero_is_rejected() {
        assert_parse_error(
            "--readiness-stabilization-sample-interval-ms 0",
            "greater than 0",
        );
    }

    #[test]
    fn readiness_stabilization_window_zero_is_rejected() {
        assert_parse_error("--readiness-stabilization-window 0", "greater than 0");
    }

    #[test]
    fn runtime_startup_wires_warmup_config_from_args() {
        let args = parse_args(
            "--readiness-warmup-ms 12345 \
             --readiness-stabilization-sample-interval-ms 250 \
             --readiness-stabilization-window 7",
        );
        let config = runtime_config_from_args(&args, proxy_transport(&args))
            .expect("runtime config should parse");
        assert_eq!(
            config.warmup.warmup_duration,
            std::time::Duration::from_millis(12345)
        );
        assert_eq!(
            config.warmup.sample_interval,
            std::time::Duration::from_millis(250)
        );
        assert_eq!(config.warmup.stabilization_window, 7);
    }
}
