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

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result, bail, ensure};
use stargate::audit::{AuditConfig, AuditSinkConfig};
use stargate::auth::issuer_registry::{IssuerRegistry, RegistryPolicy};
use stargate::auth::jwks::{HttpJwksFetcher, JwksCache, system_clock};
use stargate::auth::refusal::AuthRefusalMetrics;
use stargate::auth::upstream::UpstreamAuthenticator;
use stargate::auth::{
    OpenAuthenticator, PoolAuthenticator, ProjectedTokenAuthenticator, RefuseAllAuthenticator,
    TokenVerifier, WorkerAuthenticator,
};
use stargate::discovery::{
    Discovery, DnsDiscovery, HeadlessDnsDiscovery, HeadlessDnsDiscoveryConfig, SelfOnlyDiscovery,
};
use stargate::drains::{DrainConfig, DrainSourceConfig};
use stargate::operator_api::{
    PoolMetricsListener, is_restricted_debug_listen_addr, parse_debug_listen_addr,
};
use stargate::proxy::{
    PoolControlConfig, ProxyRetryConfig, ProxyTransportConfig, QuicTunnelConfig,
    ReverseTunnelLiveness,
};
use stargate::replica_discovery::{
    PeerSniTemplate, ReplicaListConfig, WatchStargatesAuth, WatchStargatesConfig, pool_split_grace,
};
use stargate::runtime::{
    BoundStargateListeners, ReverseTunnelConfig, StargateRuntime, StargateRuntimeConfig,
    WarmupConfig,
};
use stargate_forwarding::{ForwardingResolver, HeadlessDnsResolver, render_hostname};
use stargate_protocol::BackendConnectivity;
use stargate_tls::{ServerIdentityReloader, ServerTlsIdentity};
use tracing::warn;

use super::Args;

pub(super) struct RuntimeStartup {
    pub(super) runtime: StargateRuntime,
    pub(super) shutdown_drain_timeout: Duration,
}

pub(super) type DiscoveryAndForwarding = (Box<dyn Discovery>, Option<Arc<dyn ForwardingResolver>>);

pub(super) type WorkerAuthStartup = (String, Option<stargate_auth::AuthTokenProvider>);

/// How long startup waits for the first JWKS fetch of every URL-sourced
/// issuer before serving anyway (pools of an unreachable issuer are refused
/// as `keys_unavailable` until a fetch succeeds).
const INITIAL_JWKS_FETCH_WAIT: Duration = Duration::from_secs(5);

pub(super) async fn runtime_from_args(mut args: Args) -> Result<RuntimeStartup> {
    validate_backend_connectivity_args(&args)?;
    validate_discovery_args(&args)?;
    if args.production_config_check {
        check_production_config(&args)?;
    }
    if args.watch_client_token_path.is_none()
        && args.follow_remote_regions
        && (!args.remote_stargate_url.is_empty() || !args.remote_region.is_empty())
    {
        warn!(
            "--watch-client-token-path is not set: if the other regions require a pool token \
             on WatchStargates, their lists cannot be read and they stay pending or stale"
        );
    }
    // D-SG-10 (SRD SEL-02): the scope header is trusted only from the verified gateway.
    ensure!(
        !args.enforce_routing_scope || args.require_upstream_auth,
        "--enforce-routing-scope requires --require-upstream-auth"
    );
    let issuer_auth = issuer_auth_from_args(&args).await?;
    let proxy_transport = proxy_transport_config_from_args(&args)?;
    let reverse_tunnel = bind_reverse_tunnel_from_args(&args)?;
    let worker_auth = worker_auth_startup_from_args(
        args.worker_auth_endpoint.take(),
        args.secrets_path.take(),
        args.secrets_json_path.take(),
        args.oauth2_provider_host.take(),
    )?;

    let mut runtime_config = runtime_config_from_args(&args, proxy_transport)?;
    let listeners = BoundStargateListeners::bind(&mut runtime_config)?;
    let (discovery, forwarding) = make_discovery_with_resolver_and_addresses(
        &args,
        runtime_config.advertise_addr,
        runtime_config.http_listen_addr,
        make_resolver,
    )?;
    runtime_config.forwarding = forwarding;
    let legacy_authenticator: Option<Arc<dyn WorkerAuthenticator>> =
        if let Some((endpoint, token_provider)) = worker_auth {
            let authenticator =
                stargate::auth::GrpcWorkerAuthenticator::connect(&endpoint, token_provider)
                    .await
                    .context("failed to connect to worker auth endpoint")?;
            Some(Arc::new(authenticator))
        } else {
            None
        };
    match (issuer_auth, legacy_authenticator) {
        // D-SEC-06 (SRD PSA-04) and D-SEC-08 (SRD PSA-13): with the registry
        // configured, pool auth fails closed and legacy tokens still work.
        (Some(issuer_auth), legacy) => {
            // D-SEC-06 (SRD PSA-04, PSA-12): applied registry changes are audit events.
            runtime_config.audited_issuer_registry =
                Some(issuer_auth.projected.verifier().registry().clone());
            // D-SG-10 (SRD SEL-02, UC-5): pools' scopes come from the same live registry.
            if args.enforce_routing_scope {
                let registry = issuer_auth.projected.verifier().registry().clone();
                check_routing_scope_registry(args.production_config_check, &registry.snapshot())?;
                runtime_config.routing_scope_registry = Some(registry);
            }
            runtime_config.authenticator = Arc::new(PoolAuthenticator::new(
                issuer_auth.projected,
                legacy,
                issuer_auth.metrics,
            ));
            runtime_config.upstream_authenticator = issuer_auth.upstream;
            // D-DSC-01 (SRD DSC-10): with the registry, WatchStargates needs a pool token.
            runtime_config.watch_stargates.auth = WatchStargatesAuth::PoolToken {
                allow_unauthenticated_v1: args.allow_unauthenticated_v1_watch,
            };
            if args.watch_client_token_path.is_none() && args.follow_peer_replica_state {
                warn!(
                    "WatchStargates requires a pool token, but --watch-client-token-path is not \
                     set: local peers cannot be read, so their states stay unknown"
                );
            }
            if args.allow_unauthenticated_v1_watch {
                warn!(
                    "--allow-unauthenticated-v1-watch is set: WatchStargates serves the v1 list \
                     to callers without a token"
                );
            }
        }
        (None, Some(legacy)) => runtime_config.authenticator = legacy,
        (None, None) => {}
    }
    Ok(RuntimeStartup {
        runtime: StargateRuntime::new(runtime_config, discovery, listeners, reverse_tunnel),
        shutdown_drain_timeout: Duration::from_millis(args.shutdown_drain_timeout_ms),
    })
}

fn validate_backend_connectivity_args(args: &Args) -> Result<()> {
    match args.backend_connectivity {
        BackendConnectivity::Direct => {
            ensure!(
                args.reverse_tunnel_listen_addr.is_none(),
                "--reverse-tunnel-listen-addr requires --backend-connectivity=reverse"
            );
            ensure!(
                args.reverse_tunnel_pylon_dial_addr.is_none(),
                "--reverse-tunnel-pylon-dial-addr requires --backend-connectivity=reverse"
            );
        }
        BackendConnectivity::Reverse => ensure!(
            args.reverse_tunnel_listen_addr.is_some(),
            "--backend-connectivity=reverse requires --reverse-tunnel-listen-addr"
        ),
    }
    Ok(())
}

pub(super) fn proxy_transport_config_from_args(args: &Args) -> Result<ProxyTransportConfig> {
    let retry = proxy_retry_config_from_args(args)?;
    // Only the reverse listener serves an identity, so only that mode reloads
    // one. Direct mode reads the certificate as a trust bundle.
    let server_identity_reloader = if args.reverse_tunnel_listen_addr.is_some() {
        match (&args.tls_cert_path, &args.tls_key_path) {
            (Some(cert_path), Some(key_path)) => Some(
                ServerIdentityReloader::load(cert_path.into(), key_path.into())
                    .context("load initial reverse listener TLS server identity")?,
            ),
            (None, None) => None,
            (Some(_), None) => bail!("--tls-key-path is required with --tls-cert-path"),
            (None, Some(_)) => bail!("--tls-cert-path is required with --tls-key-path"),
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
        .map(ServerIdentityReloader::current_identity)
    {
        Some(ServerTlsIdentity::Provided { cert_pem, key_pem }) => {
            (Some(cert_pem.clone()), Some(key_pem.clone()))
        }
        // Direct mode serves a generated identity and reads the certificate
        // only as its outbound trust bundle.
        Some(ServerTlsIdentity::SelfSigned) | None => (
            args.tls_cert_path.as_ref().map(std::fs::read).transpose()?,
            None,
        ),
    };
    Ok(ProxyTransportConfig {
        quic: QuicTunnelConfig {
            connect_timeout: Duration::from_millis(args.quic_connect_timeout_ms),
            request_timeout: Duration::from_millis(args.quic_request_timeout_ms),
            server_tls_identity: if args.reverse_tunnel_listen_addr.is_some() {
                ServerTlsIdentity::from_optional_pem(tls_cert_pem.clone(), tls_key_pem)?
            } else {
                ServerTlsIdentity::SelfSigned
            },
            server_identity_reloader,
            tls_reload_interval: stargate_tls::DEFAULT_TLS_RELOAD_INTERVAL,
            tls_cert_pem,
            quic_insecure: args.quic_insecure,
            tunnel_protocol: args.tunnel_protocol,
            direct_quic_connections: args.direct_quic_connections,
            reverse_tunnel_liveness: reverse_tunnel_liveness_from_args(args)?,
        },
        retry,
    })
}

/// Reads the reverse tunnel QUIC keep-alive and idle timeout, rejecting a
/// keep-alive that would not fire before the idle timeout closes the tunnel.
fn reverse_tunnel_liveness_from_args(args: &Args) -> Result<ReverseTunnelLiveness> {
    let liveness = ReverseTunnelLiveness {
        keep_alive_interval: Duration::from_millis(args.reverse_tunnel_keep_alive_interval_ms),
        max_idle_timeout: Duration::from_millis(args.reverse_tunnel_max_idle_timeout_ms),
    };
    if liveness.keep_alive_interval >= liveness.max_idle_timeout {
        bail!(
            "--reverse-tunnel-keep-alive-interval-ms must be less than \
             --reverse-tunnel-max-idle-timeout-ms"
        );
    }
    Ok(liveness)
}

pub(super) fn bind_reverse_tunnel_from_args(args: &Args) -> Result<Option<ReverseTunnelConfig>> {
    let Some(listen_addr) = args.reverse_tunnel_listen_addr.as_deref() else {
        return Ok(None);
    };
    Ok(Some(ReverseTunnelConfig::bind(
        listen_addr.parse()?,
        render_hostname(
            args.advertised_hostname_template
                .as_deref()
                .unwrap_or("{pod_name}.stargate.external"),
            args.pod_name.as_deref().unwrap_or(&args.stargate_id),
            args.pod_namespace.as_deref().unwrap_or(""),
        ),
        args.reverse_tunnel_pylon_dial_addr.clone(),
        Duration::from_millis(args.reverse_tunnel_connect_timeout_ms),
    )?))
}

pub(super) fn runtime_config_from_args(
    args: &Args,
    proxy_transport: ProxyTransportConfig,
) -> Result<StargateRuntimeConfig> {
    ensure!(
        args.routing_reservation_ttl_min_ms <= args.routing_reservation_ttl_max_ms,
        "routing reservation TTL minimum must not exceed maximum"
    );
    let millis = Duration::from_millis;
    Ok(StargateRuntimeConfig {
        stargate_id: args.stargate_id.clone(),
        grpc_listen_addr: args.listen_addr.parse()?,
        model_discovery_listen_addr: args.model_discovery_listen_addr.parse()?,
        http_listen_addr: args.http_listen_addr.parse()?,
        metrics_listen_addr: Some(SocketAddr::from(([0, 0, 0, 0], args.metrics_port))),
        debug_listen_addr: debug_listen_addr_from_args(args)?,
        pool_metrics_listener: PoolMetricsListener::parse(&args.pool_metrics_listener)
            .map_err(|error| anyhow::anyhow!("invalid --pool-metrics-listener: {error}"))?,
        advertise_addr: args.advertise_addr,
        stargate_discovery_dns_name: args.stargate_discovery_dns_name.clone(),
        // `--remote-region` URLs are remote Watch URLs too.
        remote_watch_stargate_urls: args
            .remote_stargate_url
            .iter()
            .cloned()
            .chain(args.remote_region.iter().map(|(_, url)| url.clone()))
            .collect(),
        grpc_pylon_dial_addr: args.grpc_pylon_dial_addr.clone(),
        dns_poll_interval: millis(args.dns_poll_ms),
        watch_heartbeat_interval: millis(args.watch_heartbeat_ms),
        registration_update_idle_timeout: millis(args.registration_update_idle_timeout_ms),
        registration_update_max_idle_timeout: millis(args.registration_update_max_idle_timeout_ms),
        routing_reservation_ttl_min: millis(args.routing_reservation_ttl_min_ms),
        routing_reservation_ttl_max: millis(args.routing_reservation_ttl_max_ms),
        deregistered_model_grace: millis(args.deregistered_model_grace_ms),
        proxy_transport,
        lb_config_path: args.lb_config_path.clone(),
        metrics_prefix: args.metrics_prefix.clone(),
        forwarding: None,
        authenticator: default_pool_authenticator(args),
        upstream_authenticator: None,
        routing_scope_registry: None,
        warmup: WarmupConfig {
            warmup_duration: millis(args.readiness_warmup_ms),
            sample_interval: millis(args.readiness_stabilization_sample_interval_ms),
            stabilization_window: args.readiness_stabilization_window,
        },
        pool_control: pool_control_config_from_args(args)?,
        watch_stargates: watch_stargates_config_from_args(args)?,
        drains: drain_config_from_args(args)?,
        audit: audit_config_from_args(args)?,
        audited_issuer_registry: None,
    })
}

// D-SEC-06 (SRD PSA-04, PSA-12): the audit sink is a setting; `log` by default.
/// Reads the audit settings (SDD 4.7, D-SEC-06): the sink (`log`, or `http` with a URL and an
/// optional token file), the queue bound and POST timeout, and the event source
/// `/l2/stargate/<region>/<pod name>` (each part left out when unset).
pub(super) fn audit_config_from_args(args: &Args) -> Result<AuditConfig> {
    let url = args
        .audit_http_url
        .as_deref()
        .map(str::trim)
        .filter(|url| !url.is_empty());
    let sink = match args.audit_sink.as_str() {
        "log" => {
            ensure!(url.is_none(), "--audit-http-url needs --audit-sink http");
            AuditSinkConfig::Log
        }
        "http" => AuditSinkConfig::Http {
            url: url
                .context("--audit-sink http needs --audit-http-url")?
                .to_owned(),
            token_path: args.audit_http_token_path.as_ref().map(Into::into),
        },
        other => bail!("--audit-sink must be log or http, not {other:?}"),
    };
    let mut source = "/l2/stargate".to_owned();
    for part in [Some(args.region.as_str()), args.pod_name.as_deref()]
        .into_iter()
        .flatten()
        .map(str::trim)
        .filter(|part| !part.is_empty())
    {
        source.push('/');
        source.push_str(part);
    }
    let config = AuditConfig {
        sink,
        source,
        queue_capacity: args.audit_queue_capacity,
        http_timeout: Duration::from_millis(args.audit_http_timeout_ms),
    };
    config.validate().map_err(anyhow::Error::msg)?;
    Ok(config)
}

/// Reads `--debug-listen-addr`: the restricted operator listener for `/debug/state`, or `None`
/// when it is `off` (SDD 3.8, D-API-06).
pub(super) fn debug_listen_addr_from_args(args: &Args) -> Result<Option<SocketAddr>> {
    parse_debug_listen_addr(&args.debug_listen_addr)
        .map_err(|error| anyhow::anyhow!("invalid --debug-listen-addr: {error}"))
}

/// Reads the top-down drain settings (SDD 3.4, D-SG-23): off without `--drain-configmaps`;
/// otherwise the managed and break-glass ConfigMap names, in `--drains-namespace` or the pod's
/// namespace.
// D-SG-23 (SRD MDL-07, RES-12): the drain source flags.
pub(super) fn drain_config_from_args(args: &Args) -> Result<DrainConfig> {
    let names: Vec<&str> = args
        .drain_configmaps
        .iter()
        .map(|name| name.trim())
        .filter(|name| !name.is_empty())
        .collect();
    let source = match names.as_slice() {
        [] => None,
        [managed, breakglass] => {
            ensure!(
                managed != breakglass,
                "--drain-configmaps: the managed and break-glass ConfigMaps must differ"
            );
            let namespace = args
                .drains_namespace
                .as_deref()
                .or(args.pod_namespace.as_deref())
                .map(str::trim)
                .filter(|namespace| !namespace.is_empty())
                .context("--drain-configmaps needs --drains-namespace or --pod-namespace")?;
            Some(DrainSourceConfig::ConfigMaps {
                namespace: namespace.to_owned(),
                managed: (*managed).to_owned(),
                breakglass: (*breakglass).to_owned(),
            })
        }
        _ => bail!(
            "--drain-configmaps takes two names: the managed set, then the break-glass set \
             (for example l2-drains,l2-drains-breakglass)"
        ),
    };
    let config = DrainConfig {
        source,
        breakglass_max: Duration::from_millis(args.drain_breakglass_max_ms),
        sync_alert: Duration::from_millis(args.drain_sync_alert_ms),
    };
    config.validate().map_err(anyhow::Error::msg)?;
    Ok(config)
}

/// Reads the WatchStargates v2 settings (SDD 3.7, D-DSC-01, D-DSC-04, D-DSC-05; SDD 3.4,
/// D-SG-17). Authentication is set by the caller once it knows whether the issuer registry
/// is configured.
pub(super) fn watch_stargates_config_from_args(args: &Args) -> Result<WatchStargatesConfig> {
    let peer_sni_template = match (&args.pod_name, &args.pod_namespace) {
        (Some(_), Some(namespace)) if !args.disable_dns_discovery => Some(PeerSniTemplate {
            template: args
                .advertised_hostname_template
                .clone()
                .unwrap_or_else(|| "{pod_name}.stargate.external".to_string()),
            namespace: namespace.clone(),
        }),
        _ => None,
    };
    // D-SEC-02 (SRD SEC-L2-02, PSA-01): read once here so a missing file fails at startup; the
    // follower re-reads it on every connection.
    let client_tls_ca_path = args
        .watch_client_ca_cert_path
        .as_ref()
        .map(|path| {
            std::fs::read(path)
                .with_context(|| format!("failed to read --watch-client-ca-cert-path {path}"))
                .map(|_| std::path::PathBuf::from(path))
        })
        .transpose()?;
    Ok(WatchStargatesConfig {
        list: ReplicaListConfig {
            region: args.region.trim().to_string(),
            sni_name: args.replica_sni_name.clone(),
            ingress_address: args.replica_ingress_address.clone(),
            peer_sni_template,
        },
        auth: WatchStargatesAuth::Open,
        max_watches_per_principal: args.max_watches_per_principal,
        client_token: args
            .watch_client_token_path
            .as_ref()
            .map(|path| stargate_auth::AuthTokenProvider::File(path.into())),
        client_tls_ca_path,
        follow_peer_replica_state: args.follow_peer_replica_state,
        follow_remote_regions: args.follow_remote_regions,
        pool_coverage_grace: Duration::from_millis(args.pool_coverage_grace_ms),
        // D-DSC-05 (SRD DSC-05, OBS-11): a split may legitimately last one lease.
        pool_split_grace: pool_split_grace(
            Duration::from_millis(args.pool_coverage_grace_ms),
            Duration::from_millis(args.pool_lease_ms),
        ),
        remote_regions: args
            .remote_region
            .iter()
            .map(|(region, url)| (url.clone(), region.clone()))
            .collect(),
        remote_startup_wait: Duration::from_millis(args.remote_regions_startup_wait_ms),
        max_unauthenticated_watches: args.max_unauthenticated_watches,
    })
}

/// Reads the pool control-stream settings (SDD D-SG-07, D-SG-08, D-SG-21, D-PRL-03). The
/// `goAway` drain is `--pool-go-away-drain-ms`, else five sixths of the process shutdown
/// timeout, so tunnels close with GoAway before the process exits.
// D-SG-08 (SRD DSC-06, DSC-07), D-SG-07 (SRD SEL-04), D-PRL-03 (SRD PRL-03): lease, freshness
// and heartbeat flags with the SDD defaults.
pub(super) fn pool_control_config_from_args(args: &Args) -> Result<PoolControlConfig> {
    let shutdown_budget = Duration::from_millis(args.shutdown_drain_timeout_ms);
    // D-SG-21 (SRD RES-08, SVC-03): the goAway drain has its own budget, under the process
    // shutdown budget, so tunnels close with GoAway before the process exits.
    let go_away_drain = match args.pool_go_away_drain_ms {
        Some(millis) => {
            let drain = Duration::from_millis(millis);
            PoolControlConfig::check_go_away_drain(drain, shutdown_budget)
                .map_err(anyhow::Error::msg)?;
            drain
        }
        None => PoolControlConfig::go_away_drain_for(shutdown_budget),
    };
    let config = PoolControlConfig {
        lease: Duration::from_millis(args.pool_lease_ms),
        freshness: Duration::from_millis(args.pool_state_freshness_ms),
        heartbeat: Duration::from_millis(args.pool_heartbeat_ms),
        go_away_drain,
        withdraw_tombstone: Duration::from_millis(args.pool_withdraw_tombstone_ms),
        // D-SEC-03 (SRD PSA-06): the bound on a rotated tunnel's drain.
        rotation_max_drain: Duration::from_millis(args.pool_rotation_max_drain_ms),
        ..PoolControlConfig::default()
    };
    config.validate().map_err(|error| {
        anyhow::anyhow!("{error} (--pool-lease-ms, --pool-state-freshness-ms, --pool-heartbeat-ms)")
    })?;
    Ok(config)
}

pub(super) fn make_discovery_with_resolver_and_addresses(
    args: &Args,
    advertise_addr: SocketAddr,
    http_listen_addr: SocketAddr,
    make_resolver: impl FnOnce(Duration) -> Result<hickory_resolver::TokioAsyncResolver>,
) -> Result<DiscoveryAndForwarding> {
    validate_discovery_args(args)?;

    if args.disable_dns_discovery {
        return Ok((
            Box::new(SelfOnlyDiscovery::new(
                advertise_addr,
                args.stargate_id.clone(),
                http_listen_addr.port(),
            )),
            None,
        ));
    }

    let resolver = make_resolver(Duration::from_millis(args.dns_resolver_ttl_ms))?;
    if let (Some(pod_name), Some(pod_namespace)) = (&args.pod_name, &args.pod_namespace) {
        let template = args
            .advertised_hostname_template
            .clone()
            .unwrap_or_else(|| "{pod_name}.stargate.external".to_string());
        let forwarding = args.enable_dev_peer_forwarding.then(|| {
            tracing::warn!(
                development_only = true,
                stargate_id = args.stargate_id.as_str(),
                "development-only peer forwarding is enabled; it must not run in production"
            );
            Arc::new(HeadlessDnsResolver {
                self_pod_name: pod_name.clone(),
                advertised_hostname_template: template.clone(),
                namespace: pod_namespace.clone(),
                headless_dns_suffix: args.stargate_discovery_dns_name.clone(),
            }) as Arc<dyn ForwardingResolver>
        });
        return Ok((
            Box::new(HeadlessDnsDiscovery::new(HeadlessDnsDiscoveryConfig {
                self_pod_name: pod_name.clone(),
                pod_namespace: pod_namespace.clone(),
                advertised_hostname_template: template,
                discovery_dns_name: args.stargate_discovery_dns_name.clone(),
                resolver,
                grpc_port: advertise_addr.port(),
            })),
            forwarding,
        ));
    }

    Ok((
        Box::new(DnsDiscovery::new(
            advertise_addr,
            args.stargate_id.clone(),
            args.stargate_discovery_dns_name.clone(),
            resolver,
            http_listen_addr.port(),
        )),
        None,
    ))
}

pub(super) fn validate_discovery_args(args: &Args) -> Result<()> {
    ensure!(
        args.allow_insecure_remote_watch_http
            || !args
                .remote_stargate_url
                .iter()
                .chain(args.remote_region.iter().map(|(_, url)| url))
                .any(|url| url.starts_with("http://")),
        "http:// remote Watch URLs require --allow-insecure-remote-watch-http"
    );
    ensure!(
        !(args.disable_dns_discovery && args.enable_dev_peer_forwarding),
        "--enable-dev-peer-forwarding cannot be combined with --disable-dns-discovery"
    );
    ensure!(
        !args.enable_dev_peer_forwarding
            || (args.pod_name.is_some() && args.pod_namespace.is_some()),
        "--enable-dev-peer-forwarding requires both --pod-name and --pod-namespace"
    );
    Ok(())
}

pub(super) fn proxy_retry_config_from_args(args: &Args) -> Result<ProxyRetryConfig> {
    let header = args.proxy_retry_budget_header.trim();
    let request_retry_budget_ms_header = (!header.is_empty())
        .then(|| {
            http::HeaderName::from_bytes(header.as_bytes())
                .with_context(|| format!("invalid proxy retry budget header: {header}"))
        })
        .transpose()?;
    // D-SG-06, D-SG-17 (SRD ING-12, OVL-06): a budget below the replay limit would refuse a
    // Responses body that fits the limit with a retryable 503 forever.
    if args.proxy_prefetch_body_budget_bytes == 0
        || args.proxy_prefetch_body_budget_bytes < args.proxy_max_replay_body_bytes
    {
        bail!(
            "--proxy-prefetch-body-budget-bytes ({}) must be at least --proxy-max-replay-body-bytes ({}) and above 0",
            args.proxy_prefetch_body_budget_bytes,
            args.proxy_max_replay_body_bytes
        );
    }
    Ok(ProxyRetryConfig {
        max_connect_retries: args.proxy_max_connect_retries,
        max_request_retries: args.proxy_max_request_retries,
        max_replay_body_bytes: args.proxy_max_replay_body_bytes,
        prefetch_body_budget_bytes: args.proxy_prefetch_body_budget_bytes,
        require_pylon_retry_signal: args.proxy_require_pylon_retry_signal,
        request_retry_budget_ms_header,
        refusal_penalty: Duration::from_millis(args.proxy_refusal_penalty_ms),
        refusal_penalty_max: Duration::from_millis(args.proxy_refusal_penalty_max_ms),
        ..ProxyRetryConfig::default()
    })
}

pub(super) fn make_resolver(ttl: Duration) -> Result<hickory_resolver::TokioAsyncResolver> {
    let (config, mut options) = hickory_resolver::system_conf::read_system_conf()
        .context("failed to read system resolver config")?;
    options.timeout = Duration::from_secs(1);
    options.attempts = 1;
    options.negative_max_ttl = Some(Duration::from_secs(0));
    options.positive_max_ttl = Some(ttl);
    Ok(hickory_resolver::TokioAsyncResolver::tokio(config, options))
}

/// Router OAuth2 scope, distinct from the gateway invocation scope.
const WORKER_AUTH_SCOPE: &str = "llm:check_worker";

/// Projected-token authentication built from `--issuer-registry-path`.
pub(super) struct IssuerAuthStartup {
    pub(super) projected: Arc<ProjectedTokenAuthenticator>,
    pub(super) upstream: Option<Arc<UpstreamAuthenticator>>,
    pub(super) metrics: Arc<AuthRefusalMetrics>,
}

/// Loads the issuer registry, starts its reload task and the JWKS refresh
/// tasks, and builds the pool and (optional) upstream authenticators.
// D-SEC-04 (SRD PSA-03, PSA-05, PSA-07): registry and cached keys wired at startup.
pub(super) async fn issuer_auth_from_args(args: &Args) -> Result<Option<IssuerAuthStartup>> {
    let Some(path) = &args.issuer_registry_path else {
        ensure!(
            !args.require_upstream_auth,
            "--require-upstream-auth requires --issuer-registry-path"
        );
        if args.allow_undeclared_models {
            warn!(
                "--allow-undeclared-models has no effect without --issuer-registry-path: there \
                 is no model allowlist to bypass"
            );
        }
        return Ok(None);
    };
    let registry = IssuerRegistry::load_with(
        path,
        RegistryPolicy {
            require_https_jwks: args.production_config_check,
        },
    )?;
    let millis = Duration::from_millis;
    registry.spawn_reload_task(millis(args.issuer_registry_reload_interval_ms));
    let clock = system_clock();
    let keys = JwksCache::new(Arc::new(HttpJwksFetcher::default()), clock.clone());
    keys.follow_registry(&registry);
    keys.wait_for_initial_fetch(INITIAL_JWKS_FETCH_WAIT).await;
    let verifier = Arc::new(TokenVerifier::new(
        registry,
        keys,
        millis(args.token_leeway_ms),
        clock,
    ));
    let metrics = AuthRefusalMetrics::new();
    // D-SEC-07 (SRD PSA-11): the test escape hatch is loud.
    if args.allow_undeclared_models {
        warn!(
            "--allow-undeclared-models is set: pools may announce any model, without their \
             namespace's models allowlist (test environments only)"
        );
    }
    let upstream = args.require_upstream_auth.then(|| {
        Arc::new(UpstreamAuthenticator::new(
            verifier.clone(),
            metrics.clone(),
        ))
    });
    Ok(Some(IssuerAuthStartup {
        projected: Arc::new(
            ProjectedTokenAuthenticator::new(verifier, metrics.clone())
                .with_revalidation_interval(millis(args.pool_revalidation_interval_ms))
                .with_expiry_close_grace(millis(args.pool_expiry_close_grace_ms))
                .with_allow_undeclared_models(args.allow_undeclared_models),
        ),
        upstream,
        metrics,
    }))
}

// D-SG-10 (SRD SEL-02, UC-5): enforcing scopes that no cluster serves refuses every request.
/// With routing scope enforcement on, a registry in which no cluster serves any scope would
/// refuse every request as not routable. Under `--production-config-check` that fails startup;
/// otherwise `RoutingScopes` logs it as an error and exports `stargate_routing_scope_clusters`
/// as 0. A later reload into that state is reported the same way, not refused.
pub(super) fn check_routing_scope_registry(
    production_config_check: bool,
    registry: &stargate::auth::issuer_registry::RegistrySnapshot,
) -> Result<()> {
    if production_config_check && registry.routing_scoped_clusters() == 0 {
        bail!(
            "production configuration check failed:\n- --enforce-routing-scope is set but no \
             issuer registry cluster serves a routing scope (set scopes, for example \
             {{ ec: \"true\" }}): every request would be refused"
        );
    }
    Ok(())
}

/// Settings the production configuration check rejects, as messages.
// D-SEC-06 (SRD PSA-04): insecure modes are off by default and rejected by production checks.
// D-SEC-01 (SRD SEC-L2-01): production requires an authenticated ingress.
pub(super) fn production_config_violations(args: &Args) -> Vec<&'static str> {
    let mut violations = Vec::new();
    if args.allow_unauthenticated_pools {
        violations.push("--allow-unauthenticated-pools accepts pools without a credential");
    }
    if args.issuer_registry_path.is_none() && args.worker_auth_endpoint.is_none() {
        violations.push(
            "no pool authenticator is configured, so every pool is refused: set \
             --issuer-registry-path (or --worker-auth-endpoint during the worker-token \
             migration window)",
        );
    }
    // D-SEC-08 (SRD PSA-13): legacy worker tokens are verified only over verified TLS.
    if args
        .worker_auth_endpoint
        .as_deref()
        .is_some_and(|endpoint| !endpoint.starts_with("https://"))
    {
        violations.push("--worker-auth-endpoint must use https:// so worker tokens cross TLS");
    }
    if !args.require_upstream_auth {
        violations.push("the inference ingress is unauthenticated: set --require-upstream-auth");
    }
    // D-SG-10 (SRD SEL-02, UC-5): export-controlled traffic must not leave its scope.
    if !args.enforce_routing_scope {
        violations.push(
            "routing scope is not enforced, so export-controlled requests may reach any pool: \
             set --enforce-routing-scope",
        );
    }
    if args.quic_insecure {
        violations.push("--quic-insecure skips TLS certificate verification");
    }
    if args.reverse_tunnel_listen_addr.is_some() && args.tls_cert_path.is_none() {
        violations.push(
            "the reverse tunnel listener uses a self-signed certificate: set --tls-cert-path \
             and --tls-key-path",
        );
    }
    if args.allow_insecure_remote_watch_http {
        violations.push("--allow-insecure-remote-watch-http permits plaintext remote Watch URLs");
    }
    if args.enable_dev_peer_forwarding {
        violations.push("--enable-dev-peer-forwarding is development-only");
    }
    // D-API-06, D-SEC-09 (SRD SEC-L2-09): the operator read API has no authentication of its
    // own, so in production it stays on loopback (reachable through `kubectl port-forward`).
    if debug_listen_addr_from_args(args)
        .ok()
        .flatten()
        .is_some_and(|addr| !is_restricted_debug_listen_addr(&addr))
    {
        violations.push(
            "--debug-listen-addr is not a loopback address: /debug/state has no authentication \
             of its own and must stay inside the Pod",
        );
    }
    // D-SEC-06 (SRD PSA-04, PSA-12): the audit sink's bearer token crosses TLS only.
    if args.audit_sink == "http"
        && args.audit_http_token_path.is_some()
        && !args
            .audit_http_url
            .as_deref()
            .is_some_and(|url| url.trim().starts_with("https://"))
    {
        violations.push(
            "--audit-http-url must use https:// when --audit-http-token-path is set, so the \
             audit token crosses TLS",
        );
    }
    // D-SEC-07 (SRD PSA-11): the model allowlist's test escape hatch never runs in production.
    if args.allow_undeclared_models {
        violations.push(
            "--allow-undeclared-models accepts every model a known pool announces, without the \
             namespace's models allowlist",
        );
    }
    violations
}

/// Fails startup when `--production-config-check` is set and any insecure
/// setting is present. The check lives here, at startup, so a misconfigured
/// replica never becomes ready.
pub(super) fn check_production_config(args: &Args) -> Result<()> {
    let violations = production_config_violations(args);
    if violations.is_empty() {
        return Ok(());
    }
    bail!(
        "production configuration check failed:\n- {}",
        violations.join("\n- ")
    )
}

/// The pool authenticator used when neither an issuer registry nor a legacy
/// worker-auth endpoint is configured: refuse every pool, unless the
/// development flag `--allow-unauthenticated-pools` is set.
// D-SEC-06 (SRD PSA-04): fail closed by default; the open mode is an explicit development opt-in.
pub(super) fn default_pool_authenticator(args: &Args) -> Arc<dyn WorkerAuthenticator> {
    if args.allow_unauthenticated_pools {
        warn!("--allow-unauthenticated-pools is set: pools connect without a credential");
        Arc::new(OpenAuthenticator)
    } else {
        Arc::new(RefuseAllAuthenticator::new())
    }
}

pub(super) fn worker_auth_startup_from_args(
    endpoint: Option<String>,
    secrets_path: Option<String>,
    secrets_json_path: Option<String>,
    oauth2_provider_host: Option<String>,
) -> Result<Option<WorkerAuthStartup>> {
    let Some(endpoint) = endpoint else {
        return Ok(None);
    };
    let token_provider = if let Some(host) = oauth2_provider_host {
        let path = secrets_path.ok_or_else(|| {
            anyhow::anyhow!(
                "OAUTH2_PROVIDER_HOST is set but SECRETS_PATH is not; client-credentials worker auth needs the secrets file with the id/secret"
            )
        })?;
        Some(stargate_auth::AuthTokenProvider::client_credentials(
            &host,
            path.into(),
            WORKER_AUTH_SCOPE,
        ))
    } else {
        secrets_path.map(|path| stargate_auth::AuthTokenProvider::JsonFile {
            path: path.into(),
            key: secrets_json_path
                .as_deref()
                .unwrap_or("authToken")
                .split('.')
                .map(str::to_owned)
                .collect(),
        })
    };
    Ok(Some((endpoint, token_provider)))
}

#[cfg(test)]
mod tests {
    #[test]
    fn system_resolver_initializes_from_host_configuration() {
        super::make_resolver(std::time::Duration::from_secs(3))
            .expect("the host resolver configuration should initialize");
    }
}
