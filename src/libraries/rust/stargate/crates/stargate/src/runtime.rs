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

mod lingering_close;
mod server_tasks;

use std::net::{SocketAddr, TcpListener, UdpSocket};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result, ensure};
use prometheus::Registry;
use tracing::info;

use stargate_forwarding::ForwardingResolver;
use stargate_protocol::{BackendConnectivity, parse_explicit_http_uri};
pub use stargate_runtime::CriticalTaskFailure;
use stargate_runtime::CriticalTaskGroup;

use crate::auth::WorkerAuthenticator;
use crate::auth::upstream::{UpstreamAuthenticator, with_upstream_auth};
use crate::control_plane::{
    RegistrationConnectionConfig, ReplicaListHandle, ReverseTunnelFacts,
    ReverseTunnelRegistrationConfig, StargateService, StargateServiceConfig, WatchStargatesConfig,
    qualify_id,
};
use crate::discovery::Discovery;
use crate::drains::DrainConfig;
use crate::http_proxy::{
    DebugConfig, ProxyAppState, ProxyTrafficState, ProxyTransportConfig, make_router,
};
use crate::load_balancer::{LoadBalancerConfig, LoadBalancerContext, LoadBalancerRouter};
use crate::metrics::StargateMetrics;
use crate::routing_state::StargateState;
use crate::tunnel::{PoolControlConfig, QuicHttpProxy};
use server_tasks::{
    into_tokio_tcp_listener, spawn_control_plane_grpc_server, spawn_http_proxy_server,
    spawn_model_discovery_grpc_server,
};

pub use crate::http_proxy::ReadinessState;

pub struct StargateRuntimeConfig {
    /// Stable process/pod identity used in logs, metrics, and routing snapshots.
    pub stargate_id: String,
    /// Local TCP socket for backend-facing `WatchStargates` and `RegisterInferenceServer`.
    pub grpc_listen_addr: SocketAddr,
    /// Local TCP socket for frontend-facing `ListModels`, separate from the backend control plane.
    pub model_discovery_listen_addr: SocketAddr,
    /// Local HTTP socket for OpenAI-compatible proxy traffic and health probes.
    pub http_listen_addr: SocketAddr,
    /// Optional local TCP socket for Prometheus metrics.
    pub metrics_listen_addr: Option<SocketAddr>,
    /// Optional local TCP socket for the operator read API (`GET /debug/state`), a restricted
    /// listener separate from the proxy (SDD 3.8, D-API-06). The binary defaults it to
    /// loopback (`operator_api::DEFAULT_DEBUG_LISTEN_ADDR`); `None` serves no `/debug/state`.
    pub debug_listen_addr: Option<SocketAddr>,
    /// Where the pool and model series are served: the metrics port, or only the operator
    /// listener, which must then be on (D-API-06, SRD SEC-L2-09).
    pub pool_metrics_listener: crate::operator_api::PoolMetricsListener,
    /// Discovery address before hostname rendering; outside Kubernetes this is usually `WatchStargates.stargates[*].advertise_addr`.
    pub advertise_addr: SocketAddr,
    /// Peer-discovery DNS name; in Kubernetes this must be the headless Service publishing warming and ready peers.
    pub stargate_discovery_dns_name: String,
    /// Remote-region recursive watch seeds; pylons register to returned Stargates, not these URLs.
    pub remote_watch_stargate_urls: Vec<String>,
    /// Optional pylon TCP load-balancer address; per-pod `advertise_addr` remains the authority/SNI identity.
    pub grpc_pylon_dial_addr: Option<String>,
    /// Poll cadence for DNS-based peer discovery.
    pub dns_poll_interval: Duration,
    /// Maximum interval between unchanged `WatchStargates` snapshots.
    pub watch_heartbeat_interval: Duration,
    /// Minimum heartbeat-aware registration idle timeout; zero disables enforcement.
    pub registration_update_idle_timeout: Duration,
    /// Registration idle-time hard cap and fallback without heartbeat hints; zero disables enforcement.
    pub registration_update_max_idle_timeout: Duration,
    /// Lower and upper bounds for backend RTT-based routing reservation expiry.
    pub routing_reservation_ttl_min: Duration,
    pub routing_reservation_ttl_max: Duration,
    /// How long a model stays known (`503`, not `404`) after its last backend leaves; zero disables.
    pub deregistered_model_grace: Duration,
    /// QUIC, TLS, tunnel-protocol, and retry configuration for backend request forwarding.
    pub proxy_transport: ProxyTransportConfig,
    /// Optional JSON load-balancer config path.
    pub lb_config_path: Option<String>,
    /// Prefix prepended to Prometheus metric names.
    pub metrics_prefix: String,
    /// Optional resolver for the development-only peer relay.
    pub forwarding: Option<Arc<dyn ForwardingResolver>>,
    /// Authenticates worker registrations and tunneled requests.
    pub authenticator: Arc<dyn WorkerAuthenticator>,
    /// When set, inference routes require the LLM Gateway's bearer token
    /// (SDD 4.7, D-SEC-01). `None` keeps the ingress unauthenticated.
    pub upstream_authenticator: Option<Arc<UpstreamAuthenticator>>,
    /// When set, every routing attempt is limited to the pools in the request's routing scope,
    /// looked up in this issuer registry (SDD 3.4, D-SG-10; `--enforce-routing-scope`). `None`
    /// filters nothing.
    pub routing_scope_registry: Option<Arc<crate::auth::issuer_registry::IssuerRegistry>>,
    /// Startup readiness warmup configuration.
    pub warmup: WarmupConfig,
    /// Pool control stream and pool view: membership lease, value freshness, heartbeat and
    /// shutdown drain (SDD 3.3 D-SG-07, D-SG-08, D-SG-21; SDD 3.6 D-PRL-03).
    pub pool_control: PoolControlConfig,
    /// WatchStargates v2: v2 fields, authentication, per-principal cap, following other
    /// regions and local peers, and pool coverage (SDD 3.7, D-DSC-01, D-DSC-04, D-DSC-05;
    /// SDD 3.4, D-SG-17).
    pub watch_stargates: WatchStargatesConfig,
    /// Top-down drains: the drain ConfigMaps, or none (off), the break-glass maximum and the
    /// sync alert (SDD 3.4, D-SG-23).
    pub drains: DrainConfig,
    /// Audit event sink for applied drains, break-glass changes and issuer registry changes
    /// (SDD 4.7, D-SEC-06).
    pub audit: crate::audit::AuditConfig,
    /// The live issuer registry whose applied changes are audited, when one is configured.
    pub audited_issuer_registry: Option<Arc<crate::auth::issuer_registry::IssuerRegistry>>,
}

/// Startup readiness warmup and stabilization configuration.
#[derive(Clone, Debug)]
pub struct WarmupConfig {
    /// Maximum warmup duration. Zero disables warmup entirely.
    pub warmup_duration: Duration,
    /// How often the stabilization sampler polls the active backend count.
    pub sample_interval: Duration,
    /// Number of consecutive stable nonzero samples required to promote readiness.
    pub stabilization_window: u32,
}

pub struct ReverseTunnelConfig {
    socket: UdpSocket,
    /// Already-rendered hostname used as reverse QUIC SNI and routing identity.
    pub advertised_host: String,
    /// Optional externally reachable UDP load-balancer address for pylons.
    pub pylon_dial_addr: Option<String>,
    /// How long registration waits for a reverse connection after advertising.
    pub connect_timeout: Duration,
}

/// Process-lifetime TCP listeners, bound before [`StargateRuntime`] construction and consumed without rebinding during `start()`.
pub struct BoundStargateListeners {
    grpc_listener: TcpListener,
    model_discovery_listener: TcpListener,
    http_listener: TcpListener,
    metrics_listener: Option<TcpListener>,
    /// The restricted operator listener (D-API-06), when configured.
    debug_listener: Option<TcpListener>,
}

impl BoundStargateListeners {
    pub fn bind(config: &mut StargateRuntimeConfig) -> Result<Self> {
        let configured_grpc_port = config.grpc_listen_addr.port();
        let grpc_listener = bind_tcp_listener(&mut config.grpc_listen_addr, "gRPC")?;
        if config.advertise_addr.port() == configured_grpc_port {
            config
                .advertise_addr
                .set_port(config.grpc_listen_addr.port());
        }

        let model_discovery_listener =
            bind_tcp_listener(&mut config.model_discovery_listen_addr, "model-discovery")?;
        let http_listener = bind_tcp_listener(&mut config.http_listen_addr, "HTTP")?;
        let metrics_listener = config
            .metrics_listen_addr
            .as_mut()
            .map(|address| bind_tcp_listener(address, "metrics"))
            .transpose()?;
        let debug_listener = config
            .debug_listen_addr
            .as_mut()
            .map(|address| bind_tcp_listener(address, "operator"))
            .transpose()?;

        Ok(Self {
            grpc_listener,
            model_discovery_listener,
            http_listener,
            metrics_listener,
            debug_listener,
        })
    }

    /// Adopts external listeners after verifying every configured address matches its handle.
    /// The restricted operator listener (`debug_listen_addr`, D-API-06) is not passed in: it is
    /// bound here when configured (its actual address is [`Self::debug_addr`]).
    pub fn from_prebound(
        config: &StargateRuntimeConfig,
        grpc_listener: TcpListener,
        model_discovery_listener: TcpListener,
        http_listener: TcpListener,
        metrics_listener: Option<TcpListener>,
    ) -> Result<Self> {
        for (listener, configured_addr, name) in [
            (&grpc_listener, config.grpc_listen_addr, "gRPC"),
            (
                &model_discovery_listener,
                config.model_discovery_listen_addr,
                "model-discovery",
            ),
            (&http_listener, config.http_listen_addr, "HTTP"),
        ] {
            validate_bound_tcp_listener(listener, configured_addr, name)?;
        }

        ensure!(
            config.metrics_listen_addr.is_some() == metrics_listener.is_some(),
            "pre-bound metrics listener state must match metrics configuration"
        );
        if let Some((configured_addr, listener)) =
            config.metrics_listen_addr.zip(metrics_listener.as_ref())
        {
            validate_bound_tcp_listener(listener, configured_addr, "metrics")?;
        }
        let debug_listener = config
            .debug_listen_addr
            .map(|mut address| bind_tcp_listener(&mut address, "operator"))
            .transpose()?;

        Ok(Self {
            grpc_listener,
            model_discovery_listener,
            http_listener,
            metrics_listener,
            debug_listener,
        })
    }

    pub fn grpc_addr(&self) -> SocketAddr {
        bound_tcp_addr(&self.grpc_listener, "gRPC")
    }

    pub fn model_discovery_addr(&self) -> SocketAddr {
        bound_tcp_addr(&self.model_discovery_listener, "model-discovery")
    }

    pub fn http_addr(&self) -> SocketAddr {
        bound_tcp_addr(&self.http_listener, "HTTP")
    }

    pub fn metrics_addr(&self) -> Option<SocketAddr> {
        self.metrics_listener
            .as_ref()
            .map(|listener| bound_tcp_addr(listener, "metrics"))
    }

    /// Address of the restricted operator listener serving `/debug/state` (D-API-06).
    pub fn debug_addr(&self) -> Option<SocketAddr> {
        self.debug_listener
            .as_ref()
            .map(|listener| bound_tcp_addr(listener, "operator"))
    }
}

fn bind_tcp_listener(address: &mut SocketAddr, name: &'static str) -> Result<TcpListener> {
    let listener =
        TcpListener::bind(*address).with_context(|| format!("failed to bind {name} listener"))?;
    *address = listener_addr(&listener, name)?;
    Ok(listener)
}

fn bound_tcp_addr(listener: &TcpListener, name: &'static str) -> SocketAddr {
    listener_addr(listener, name).expect("bound listener must retain its local address")
}

fn listener_addr(listener: &TcpListener, name: &'static str) -> Result<SocketAddr> {
    listener
        .local_addr()
        .with_context(|| format!("failed to read {name} listener address"))
}

fn validate_bound_tcp_listener(
    listener: &TcpListener,
    configured_addr: SocketAddr,
    name: &'static str,
) -> Result<()> {
    let bound_addr = listener_addr(listener, name)?;
    ensure!(
        bound_addr == configured_addr,
        "supplied {name} listener address {bound_addr} does not match configured address {configured_addr}"
    );
    Ok(())
}

/// Owns process-lifetime services, bound listeners, and coordinated critical-task shutdown.
pub struct StargateRuntime {
    config: StargateRuntimeConfig,
    discovery: Box<dyn Discovery>,
    listeners: BoundStargateListeners,
    reverse_tunnel: Option<ReverseTunnelConfig>,
}

impl StargateRuntime {
    pub fn new(
        config: StargateRuntimeConfig,
        discovery: Box<dyn Discovery>,
        listeners: BoundStargateListeners,
        reverse_tunnel: Option<ReverseTunnelConfig>,
    ) -> Self {
        Self {
            config,
            discovery,
            listeners,
            reverse_tunnel,
        }
    }

    pub async fn start(self) -> Result<StargateHandle> {
        ensure!(
            self.config.routing_reservation_ttl_min <= self.config.routing_reservation_ttl_max,
            "routing reservation TTL minimum must not exceed maximum"
        );
        if let Some(grpc_pylon_dial_addr) = self
            .config
            .grpc_pylon_dial_addr
            .as_deref()
            .map(str::trim)
            .filter(|value| !value.is_empty())
        {
            ensure!(
                parse_explicit_http_uri(grpc_pylon_dial_addr).is_ok(),
                "Pylon gRPC dial address must be an explicit http:// or https:// URI"
            );
        }
        let grpc_listen_addr = self.listeners.grpc_addr();
        let model_discovery_listen_addr = self.listeners.model_discovery_addr();
        let http_listen_addr = self.listeners.http_addr();
        let metrics_listen_addr = self.listeners.metrics_addr();
        let debug_listen_addr = self.listeners.debug_addr();
        let pool_metrics_on_operator_listener =
            self.config.pool_metrics_listener == crate::operator_api::PoolMetricsListener::Operator;
        ensure!(
            !pool_metrics_on_operator_listener || debug_listen_addr.is_some(),
            "--pool-metrics-listener operator needs the operator listener (--debug-listen-addr)"
        );
        let BoundStargateListeners {
            grpc_listener,
            model_discovery_listener,
            http_listener,
            metrics_listener,
            debug_listener,
        } = self.listeners;

        let metrics = StargateMetrics::new_with_prefix(&self.config.metrics_prefix)
            .context("failed to create prometheus metrics registry")?;
        self.config
            .authenticator
            .register_metrics(&metrics.registry(), &self.config.metrics_prefix)
            .context("failed to register authentication metrics")?;
        let metrics_listener = metrics_listener
            .map(|listener| into_tokio_tcp_listener(listener, "metrics"))
            .transpose()?;
        let debug_listener = debug_listener
            .map(|listener| into_tokio_tcp_listener(listener, "operator"))
            .transpose()?;
        let grpc_listener = into_tokio_tcp_listener(grpc_listener, "gRPC")?;
        let model_discovery_listener =
            into_tokio_tcp_listener(model_discovery_listener, "model-discovery")?;
        let http_listener = into_tokio_tcp_listener(http_listener, "HTTP")?;

        self.config
            .pool_control
            .validate()
            .map_err(anyhow::Error::msg)
            .context("invalid pool control configuration")?;
        self.config
            .watch_stargates
            .validate()
            .map_err(anyhow::Error::msg)
            .context("invalid WatchStargates configuration")?;
        // D-DSC-01 (SRD DSC-01), D-DSC-05 (SRD OBS-11): the v2 handshake ack announces this
        // replica's v2 list ID, so pools report connections (`connectedStargates`) by the ID
        // the list carries: `<region>/<id>` when the region is set.
        let discovery_id = self
            .discovery
            .initial_stargates()
            .first()
            .map(|info| info.stargate_id.clone())
            .unwrap_or_else(|| self.config.stargate_id.clone());
        let list_self_id = qualify_id(
            self.config.watch_stargates.list.region.trim(),
            &discovery_id,
        );
        if list_self_id != discovery_id {
            // Logged once: readers see the replica under this ID, so `--region` belongs on
            // every replica in one rollout, before v2 readers depend on IDs.
            info!(
                discovery_id = %discovery_id,
                list_id = %list_self_id,
                "WatchStargates v2 lists this replica under its region-qualified ID"
            );
        }
        if list_self_id != self.config.stargate_id {
            info!(
                stargate_id = %self.config.stargate_id,
                list_id = %list_self_id,
                "v2 pool proxies see this replica by its WatchStargates v2 list ID"
            );
        }
        let quic_proxy = QuicHttpProxy::new(
            self.config.proxy_transport.quic.clone(),
            self.config.authenticator.clone(),
        )
        .context("failed to initialize quic proxy")?
        .with_pool_control(list_self_id.clone(), self.config.pool_control.clone());
        let quic_proxy = Arc::new(quic_proxy);
        let lb_config = match &self.config.lb_config_path {
            Some(path) => {
                let bytes = std::fs::read(path)
                    .with_context(|| format!("failed to read lb config file: {path}"))?;
                serde_json::from_slice::<LoadBalancerConfig>(&bytes)
                    .with_context(|| format!("failed to parse lb config file: {path}"))?
            }
            None => LoadBalancerConfig::permissive_default(),
        };
        // D-SG-12 (SRD SEL-07): first-turn placement prefers pools in this replica's region.
        let lb_context = LoadBalancerContext::in_region(&self.config.watch_stargates.list.region);
        let lb_router = Arc::new(
            LoadBalancerRouter::from_config_with_context(&lb_config, &lb_context)
                .context("failed to create load balancer router")?,
        );
        info!(
            default_lb = %lb_config.default,
            model_overrides = lb_config.models.len(),
            local_region = lb_context.local_region().map_or("", |region| region),
            "load balancer config loaded"
        );

        let (tasks, critical_failure_rx) = CriticalTaskGroup::new("stargate");
        // D-SG-23 (SRD MDL-07, RES-12): the drain set every control session enforces; no
        // Kubernetes client when `--drain-configmaps` is unset.
        // D-SEC-06 (SRD PSA-04, PSA-12): applied drains and break-glass changes are audited.
        let audit =
            crate::audit::AuditEmitter::start(&self.config.audit, Some(metrics.clone()), &tasks)
                .inspect_err(|_| tasks.begin_shutdown())
                .context("failed to start the audit sink")?;
        if let Some(registry) = &self.config.audited_issuer_registry {
            tasks
                .task_tracker()
                .spawn(crate::audit::run_issuer_registry_audit(
                    registry.subscribe(),
                    audit.clone(),
                    tasks.shutdown_signal(),
                ));
        }
        let drains = crate::drains::start(
            &self.config.drains,
            self.config.pool_control.default_drain_deadline,
            &metrics,
            audit,
            &tasks,
        )
        .await
        .inspect_err(|_| tasks.begin_shutdown())
        .context("failed to start the drain set")?;
        let shared_state = Arc::new(
            StargateState::new_with_metrics(metrics.clone())
                .with_deregistered_model_grace(self.config.deregistered_model_grace)
                .with_drains(drains.clone()),
        );
        // D-API-06 (SRD OBS-05, SEC-L2-09): the pool and model series, computed at scrape time,
        // on the metrics port or only on the restricted operator listener.
        let operator_metrics = pool_metrics_on_operator_listener.then(|| Arc::new(Registry::new()));
        let metrics_registry = metrics.registry();
        crate::operator_api::register_pool_metrics(
            operator_metrics.as_deref().unwrap_or(&metrics_registry),
            metrics.prefix(),
            &shared_state,
        )
        .inspect_err(|_| tasks.begin_shutdown())
        .context("failed to register the pool and model metrics")?;
        // D-SG-23 (SRD MDL-07, DSC-11), D-PERF-03 (SRD PER-07): every drain-set change reaches
        // every pool in one pass.
        tasks
            .task_tracker()
            .spawn(crate::drains::run_drain_evaluator(
                shared_state.clone(),
                tasks.shutdown_signal(),
            ));

        // D-DSC-01 (SRD DSC-03): the reverse tunnel's SNI host and dial address are this
        // replica's default v2 fields.
        let reverse_tunnel_facts =
            self.reverse_tunnel
                .as_ref()
                .map(|reverse_tunnel| ReverseTunnelFacts {
                    advertised_host: reverse_tunnel.advertised_host.clone(),
                    pylon_dial_addr: reverse_tunnel.registration_config().pylon_dial_addr,
                });
        let (backend_connectivity, reverse_tunnel) = match self.reverse_tunnel {
            Some(reverse_tunnel) => {
                let registration_config = reverse_tunnel.registration_config();
                quic_proxy
                    .start_reverse_listener(
                        shared_state.clone(),
                        tasks.clone(),
                        self.config.forwarding.clone(),
                        reverse_tunnel.socket,
                        metrics.clone(),
                    )
                    .await
                    .inspect_err(|_| tasks.begin_shutdown())
                    .context("failed to start reverse tunnel listener")?;
                (BackendConnectivity::Reverse, Some(registration_config))
            }
            None => (BackendConnectivity::Direct, None),
        };
        let registration_connection_config = RegistrationConnectionConfig {
            quic_proxy: quic_proxy.clone(),
            reverse_tunnel,
        };

        let service = StargateService::new(StargateServiceConfig {
            stargate_id: self.config.stargate_id.clone(),
            advertise_addr: self.config.advertise_addr,
            discovery_dns_name: self.config.stargate_discovery_dns_name.clone(),
            discovery: self.discovery,
            remote_watch_stargate_urls: self.config.remote_watch_stargate_urls.clone(),
            grpc_pylon_dial_addr: self.config.grpc_pylon_dial_addr.clone(),
            discovery_poll_interval: self.config.dns_poll_interval,
            watch_heartbeat_interval: self.config.watch_heartbeat_interval,
            tasks: tasks.clone(),
            registration_update_idle_timeout: self.config.registration_update_idle_timeout,
            registration_update_max_idle_timeout: self.config.registration_update_max_idle_timeout,
            state: shared_state.clone(),
            registration_connection_config,
            forwarding: self.config.forwarding,
            authenticator: self.config.authenticator,
            watch: self.config.watch_stargates.clone(),
            reverse_tunnel: reverse_tunnel_facts,
            metrics: Some(metrics.clone()),
        });
        let replica_list = service.replica_list();

        let (readiness, ready_token) = if self.config.warmup.warmup_duration.is_zero() {
            (ReadinessState::already_ready(), None)
        } else {
            let token = tokio_util::sync::CancellationToken::new();
            (ReadinessState::warming_up(token.clone()), Some(token))
        };
        // D-SG-23 (SRD RES-12): not ready until both drain ConfigMaps were read and applied to
        // every pool in the view.
        let readiness = readiness.with_drains_synced(drains.enforced());

        let dynamic_config = Arc::new(
            crate::load_balancer::dynamic_config::DynamicConfigCache::new(
                service.state(),
                crate::load_balancer::dynamic_config::DYNAMIC_CONFIG_IDLE_EXPIRY,
                crate::load_balancer::dynamic_config::DYNAMIC_CONFIG_MAX_ENTRIES,
            ),
        );
        dynamic_config
            .register_entry_gauge(&metrics)
            .context("failed to register routing expression cache metrics")?;
        tasks
            .task_tracker()
            .spawn(Arc::clone(&dynamic_config).run_maintenance(
                crate::load_balancer::dynamic_config::DYNAMIC_CONFIG_MAINTENANCE_INTERVAL,
                tasks.shutdown_signal(),
            ));

        let input_metrics = crate::http_proxy::RequestInputMetrics::register(&metrics)
            .context("failed to register request input metrics")?;
        // D-SG-10 (SRD SEL-02, UC-5): scope enforcement (`--enforce-routing-scope`); checks the
        // registry for scoped clusters at once.
        let routing_scopes = self.config.routing_scope_registry.clone().map(|registry| {
            Arc::new(crate::http_proxy::RoutingScopes::new(
                registry,
                input_metrics.clone(),
            ))
        });
        let app_state = ProxyAppState {
            input_metrics,
            routing_scopes,
            replica_penalties: Arc::new(crate::http_proxy::ReplicaPenalties::new(metrics.clone())),
            dynamic_config,
            state: service.state(),
            traffic: ProxyTrafficState {
                shutdown: tasks.shutdown_signal(),
            },
            readiness: readiness.clone(),
            quic_proxy,
            lb_router,
            metrics: metrics.clone(),
            prefetch_timeout: crate::http_proxy::DEFAULT_PREFETCH_TIMEOUT,
            prefetch_budget: Arc::new(crate::http_proxy::PrefetchBudget::new(
                self.config.proxy_transport.retry.prefetch_body_budget_bytes,
            )),
            routing_reservation_ttl_min: self.config.routing_reservation_ttl_min,
            routing_reservation_ttl_max: self.config.routing_reservation_ttl_max,
            retry: self.config.proxy_transport.retry.clone(),
            discovery_debug: Some(service.discovery_debug()),
            debug_config: DebugConfig {
                stargate_id: self.config.stargate_id.clone(),
                grpc_listen_addr: grpc_listen_addr.to_string(),
                model_discovery_listen_addr: model_discovery_listen_addr.to_string(),
                http_listen_addr: http_listen_addr.to_string(),
                metrics_listen_addr: metrics_listen_addr.map(|addr| addr.to_string()),
                debug_listen_addr: debug_listen_addr.map(|addr| addr.to_string()),
                advertise_addr: self.config.advertise_addr.to_string(),
                stargate_discovery_dns_name: self.config.stargate_discovery_dns_name.clone(),
                tunnel_protocol: self.config.proxy_transport.quic.tunnel_protocol.to_string(),
                backend_connectivity,
                direct_quic_connections: self.config.proxy_transport.quic.direct_quic_connections,
            },
        };
        // D-API-06 (SRD OBS-05, SEC-L2-09): `/debug/state` only on the restricted listener.
        let debug_router =
            crate::operator_api::make_debug_router(app_state.clone(), operator_metrics);
        let proxy_router = make_router(app_state);
        // D-SEC-01 (SRD SEC-L2-01): optional gateway authentication on inference routes.
        let proxy_router =
            with_upstream_auth(proxy_router, self.config.upstream_authenticator.clone());

        // Spawn the warmup stabilization sampler when a nonzero warmup window is configured.
        if let Some(ready_token) = ready_token {
            let warmup_state = shared_state.clone();
            let warmup_config = self.config.warmup.clone();
            let shutdown = tasks.shutdown_signal();
            tasks.task_tracker().spawn(async move {
                run_warmup_stabilization(warmup_state, warmup_config, ready_token, shutdown).await;
            });
        }

        if let Some(metrics_listener) = metrics_listener {
            let metrics_registry = metrics.registry();
            tasks.spawn_critical("metrics server", move |stop| {
                crate::metrics::start_metrics_server(metrics_listener, metrics_registry, stop)
            });
        }
        if let Some(debug_listener) = debug_listener {
            tasks.spawn_critical("operator read API server", move |stop| {
                crate::operator_api::start_debug_server(debug_listener, debug_router, stop)
            });
        }
        spawn_control_plane_grpc_server(&tasks, grpc_listener, service.clone());

        spawn_model_discovery_grpc_server(&tasks, model_discovery_listener, service);

        spawn_http_proxy_server(&tasks, http_listener, proxy_router);

        Ok(StargateHandle {
            tasks,
            critical_failure_rx,
            metrics,
            state: shared_state,
            replica_list: Some(replica_list),
            debug_addr: debug_listen_addr,
            #[cfg(test)]
            ack_stargate_id: list_self_id,
        })
    }
}

/// Warmup disabled by default; `warmup_duration` of zero means the replica is ready immediately.
impl Default for WarmupConfig {
    fn default() -> Self {
        Self {
            warmup_duration: Duration::ZERO,
            sample_interval: Duration::from_secs(1),
            stabilization_window: 5,
        }
    }
}

pub struct StargateHandle {
    tasks: CriticalTaskGroup,
    critical_failure_rx: flume::Receiver<CriticalTaskFailure>,
    metrics: Arc<StargateMetrics>,
    state: Arc<StargateState>,
    /// The WatchStargates list, marked draining before shutdown starts (D-SG-21).
    replica_list: Option<ReplicaListHandle>,
    /// The restricted operator listener's address (D-API-06), when it runs.
    debug_addr: Option<SocketAddr>,
    /// The `stargateId` the v2 handshake ack announces.
    #[cfg(test)]
    ack_stargate_id: String,
}

impl StargateHandle {
    pub fn metrics(&self) -> Arc<StargateMetrics> {
        self.metrics.clone()
    }

    pub fn state(&self) -> Arc<StargateState> {
        self.state.clone()
    }

    /// Address of the restricted operator listener serving `/debug/state` (SDD 3.8, D-API-06);
    /// `None` when it is off.
    pub fn debug_addr(&self) -> Option<SocketAddr> {
        self.debug_addr
    }

    /// Starts the graceful shutdown. D-SG-21: the replica first marks itself draining in
    /// WatchStargates, then the shutdown signal makes every control session send `goAway`.
    /// After a critical task failure the task group has already started the shutdown; the
    /// list is then marked draining here, late but still before the process exits.
    pub fn begin_shutdown(&self) {
        self.mark_draining();
        if !self.tasks.is_stopping() {
            info!("Entering draining mode");
            self.tasks.begin_shutdown();
        }
    }

    // D-SG-21 (SRD RES-08, DSC-03, SVC-03): not ready in WatchStargates before goAway.
    fn mark_draining(&self) {
        if let Some(replica_list) = &self.replica_list {
            replica_list.mark_draining();
        }
    }

    pub async fn wait_for_critical_failure(&self) -> CriticalTaskFailure {
        self.critical_failure_rx
            .recv_async()
            .await
            .expect("runtime task group outlives its critical-failure receiver")
    }

    pub async fn wait_for_shutdown(&self, timeout: Duration) -> bool {
        tokio::select! {
            _ = self.tasks.wait() => true,
            _ = tokio::time::sleep(timeout) => false,
        }
    }
}

impl Drop for StargateHandle {
    fn drop(&mut self) {
        self.mark_draining();
        self.tasks.begin_shutdown();
    }
}

impl ReverseTunnelConfig {
    pub fn bind(
        listen_addr: SocketAddr,
        advertised_host: String,
        pylon_dial_addr: Option<String>,
        connect_timeout: Duration,
    ) -> Result<Self> {
        let socket =
            UdpSocket::bind(listen_addr).context("failed to bind reverse tunnel listener")?;
        Ok(Self::from_bound_socket(
            socket,
            advertised_host,
            pylon_dial_addr,
            connect_timeout,
        ))
    }

    /// Adopts a UDP listener already bound by an external owner.
    pub fn from_bound_socket(
        socket: UdpSocket,
        advertised_host: String,
        pylon_dial_addr: Option<String>,
        connect_timeout: Duration,
    ) -> Self {
        Self {
            socket,
            advertised_host,
            pylon_dial_addr,
            connect_timeout,
        }
    }

    pub fn listen_addr(&self) -> SocketAddr {
        self.socket
            .local_addr()
            .expect("bound reverse tunnel listener must retain its local address")
    }

    fn registration_config(&self) -> ReverseTunnelRegistrationConfig {
        let bound_port = self.listen_addr().port();
        let target = format!("{}:{bound_port}", self.advertised_host);
        let pylon_dial_addr = self
            .pylon_dial_addr
            .as_deref()
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .unwrap_or(&target)
            .to_owned();
        ReverseTunnelRegistrationConfig {
            target,
            pylon_dial_addr,
            connect_timeout: self.connect_timeout,
        }
    }
}

/// Runs the warmup stabilization sampler; cancels `ready_token` on stabilization or timeout.
async fn run_warmup_stabilization(
    state: Arc<StargateState>,
    config: WarmupConfig,
    ready_token: tokio_util::sync::CancellationToken,
    shutdown: tokio_util::sync::CancellationToken,
) {
    let deadline = tokio::time::sleep(config.warmup_duration);
    tokio::pin!(deadline);

    let mut stable_count: u32 = 0;
    let mut last_backend_count: Option<usize> = None;
    let mut sample_interval = tokio::time::interval(config.sample_interval);
    sample_interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    // Skip the first tick which fires immediately.
    sample_interval.tick().await;

    loop {
        tokio::select! {
            biased;
            // Fixed-window upper bound: promote unconditionally when time runs out.
            () = &mut deadline => {
                tracing::info!(
                    warmup_ms = config.warmup_duration.as_millis(),
                    "readiness warmup window elapsed; promoting replica to ready"
                );
                ready_token.cancel();
                return;
            }
            // Shutdown: cancel the token so the pod does not get stuck not-ready during teardown.
            () = shutdown.cancelled() => {
                ready_token.cancel();
                return;
            }
            // Stabilization sample.
            _ = sample_interval.tick() => {
                let count = state.total_active_backend_count().await;
                let stable = last_backend_count == Some(count) && count > 0;
                if stable {
                    stable_count = stable_count.saturating_add(1);
                } else {
                    stable_count = 0;
                }
                last_backend_count = Some(count);

                if stable_count >= config.stabilization_window {
                    tracing::info!(
                        active_backends = count,
                        stable_samples = stable_count,
                        "backend count stabilized; promoting replica to ready before warmup window elapses"
                    );
                    ready_token.cancel();
                    return;
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::http_proxy::ProxyTransportConfig;
    use stargate_proto::pb::StargateInfo;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::sync::oneshot;
    use tokio::time::Instant as TokioInstant;

    fn test_runtime_config(stargate_id: &str) -> StargateRuntimeConfig {
        StargateRuntimeConfig {
            stargate_id: stargate_id.to_string(),
            grpc_listen_addr: "127.0.0.1:0".parse().unwrap(),
            model_discovery_listen_addr: "127.0.0.1:0".parse().unwrap(),
            http_listen_addr: "127.0.0.1:0".parse().unwrap(),
            metrics_listen_addr: None,
            debug_listen_addr: None,
            pool_metrics_listener: Default::default(),
            advertise_addr: "127.0.0.1:0".parse().unwrap(),
            stargate_discovery_dns_name: "localhost".to_string(),
            remote_watch_stargate_urls: Vec::new(),
            grpc_pylon_dial_addr: None,
            dns_poll_interval: Duration::from_secs(60),
            watch_heartbeat_interval: Duration::from_secs(60),
            registration_update_idle_timeout:
                crate::control_plane::DEFAULT_REGISTRATION_UPDATE_IDLE_TIMEOUT,
            registration_update_max_idle_timeout:
                crate::control_plane::DEFAULT_REGISTRATION_UPDATE_MAX_IDLE_TIMEOUT,
            routing_reservation_ttl_min: Duration::from_millis(1),
            routing_reservation_ttl_max: Duration::from_millis(1000),
            deregistered_model_grace: crate::routing_state::DEFAULT_DEREGISTERED_MODEL_GRACE,
            proxy_transport: ProxyTransportConfig {
                quic: crate::tunnel::QuicTunnelConfig {
                    connect_timeout: Duration::from_secs(5),
                    request_timeout: Duration::from_secs(10),
                    tls_cert_pem: None,
                    server_tls_identity: stargate_tls::ServerTlsIdentity::SelfSigned,
                    server_identity_reloader: None,
                    tls_reload_interval: stargate_tls::DEFAULT_TLS_RELOAD_INTERVAL,
                    quic_insecure: true,
                    tunnel_protocol: Default::default(),
                    reverse_tunnel_liveness: Default::default(),
                    direct_quic_connections: 1,
                },
                retry: Default::default(),
            },
            lb_config_path: None,
            metrics_prefix: crate::metrics::DEFAULT_PREFIX.to_string(),
            forwarding: None,
            authenticator: Arc::new(crate::auth::OpenAuthenticator),
            upstream_authenticator: None,
            routing_scope_registry: None,
            warmup: WarmupConfig::default(),
            pool_control: PoolControlConfig::default(),
            watch_stargates: WatchStargatesConfig::default(),
            drains: DrainConfig::default(),
            audit: crate::audit::AuditConfig::default(),
            audited_issuer_registry: None,
        }
    }

    fn test_handle(
        tasks: CriticalTaskGroup,
        critical_failure_rx: flume::Receiver<CriticalTaskFailure>,
    ) -> StargateHandle {
        StargateHandle {
            tasks,
            critical_failure_rx,
            metrics: StargateMetrics::new().expect("metrics should initialize"),
            state: Arc::new(StargateState::new()),
            replica_list: None,
            debug_addr: None,
            ack_stargate_id: String::new(),
        }
    }

    // D-SG-21 (SRD RES-08, DSC-03, SVC-03): the replica is already draining in WatchStargates
    // at the instant the shutdown signal fires, so no control session can send goAway before
    // the list says so. A waker registered on the shutdown signal reads the list
    // synchronously when the signal is cancelled.
    #[tokio::test]
    async fn shutdown_marks_the_list_draining_before_the_shutdown_signal() {
        struct Probe {
            list: ReplicaListHandle,
            observed: parking_lot::Mutex<Option<stargate_proto::pb::StargateReplicaState>>,
        }
        impl futures::task::ArcWake for Probe {
            fn wake_by_ref(probe: &Arc<Self>) {
                probe
                    .observed
                    .lock()
                    .get_or_insert(probe.list.current().self_entry().state());
            }
        }

        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        let mut config = test_runtime_config("test-drain-order");
        let listeners = BoundStargateListeners::bind(&mut config).unwrap();
        let discovery = Box::new(crate::discovery::SelfOnlyDiscovery::new(
            config.advertise_addr,
            config.stargate_id.clone(),
            config.http_listen_addr.port(),
        ));
        let handle = StargateRuntime::new(config, discovery, listeners, None)
            .start()
            .await
            .expect("runtime starts");
        let probe = Arc::new(Probe {
            list: handle
                .replica_list
                .clone()
                .expect("the runtime publishes a list"),
            observed: parking_lot::Mutex::new(None),
        });
        let signal = handle.tasks.shutdown_signal();
        let mut cancelled = std::pin::pin!(signal.cancelled());
        let waker = futures::task::waker(probe.clone());
        assert!(
            std::future::Future::poll(
                cancelled.as_mut(),
                &mut std::task::Context::from_waker(&waker)
            )
            .is_pending()
        );
        assert_eq!(
            probe.list.current().self_entry().state(),
            stargate_proto::pb::StargateReplicaState::Warming
        );

        handle.begin_shutdown();
        assert_eq!(
            *probe.observed.lock(),
            Some(stargate_proto::pb::StargateReplicaState::Draining)
        );
        assert!(handle.wait_for_shutdown(Duration::from_secs(10)).await);
    }

    // D-DSC-01 (SRD DSC-01), D-DSC-05 (SRD OBS-11): the v2 handshake ack announces the
    // replica's region-qualified list ID, the ID pools report in `connectedStargates`.
    #[tokio::test]
    async fn the_v2_ack_announces_the_list_id() {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        let mut config = test_runtime_config("sg-0");
        config.watch_stargates.list.region = "us-east".to_owned();
        let listeners = BoundStargateListeners::bind(&mut config).unwrap();
        let discovery = Box::new(crate::discovery::SelfOnlyDiscovery::new(
            config.advertise_addr,
            config.stargate_id.clone(),
            config.http_listen_addr.port(),
        ));
        let handle = StargateRuntime::new(config, discovery, listeners, None)
            .start()
            .await
            .expect("runtime starts");
        let list = handle.replica_list.clone().unwrap().current();
        assert_eq!(list.self_entry().stargate_id, "us-east/sg-0");
        assert_eq!(handle.ack_stargate_id, list.self_entry().stargate_id);
        handle.begin_shutdown();
        assert!(handle.wait_for_shutdown(Duration::from_secs(10)).await);
    }

    // D-API-06 (SRD OBS-05, SEC-L2-09): with `--pool-metrics-listener operator` the pool and
    // model series leave the metrics port's registry and are served at `/metrics` on the
    // restricted listener, which must then be on.
    #[tokio::test]
    async fn pool_metrics_can_be_served_only_on_the_operator_listener() {
        use crate::operator_api::PoolMetricsListener;
        use crate::routing_state::{MemberAdmission, MemberAnnouncement};

        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        let start = |debug: bool| {
            let mut config = test_runtime_config("sg-pool-metrics");
            config.debug_listen_addr = debug.then(|| "127.0.0.1:0".parse().unwrap());
            config.pool_metrics_listener = PoolMetricsListener::Operator;
            let listeners = BoundStargateListeners::bind(&mut config).unwrap();
            let discovery = Box::new(crate::discovery::SelfOnlyDiscovery::new(
                config.advertise_addr,
                config.stargate_id.clone(),
                config.http_listen_addr.port(),
            ));
            StargateRuntime::new(config, discovery, listeners, None).start()
        };
        let error = start(false)
            .await
            .err()
            .expect("needs the operator listener");
        assert!(
            error
                .to_string()
                .contains("--pool-metrics-listener operator"),
            "{error}"
        );

        let handle = start(true).await.expect("runtime starts");
        let admitted = handle
            .state
            .pools()
            .admit(
                MemberAdmission {
                    pool_id: "c1/ns/pool",
                    replica_id: "r1",
                    incarnation: 1,
                    routing_key: None,
                    declaration_generation: None,
                },
                |_| false,
            )
            .unwrap();
        handle.state.pools().announce(
            &admitted.member,
            MemberAnnouncement {
                models: ["m".to_owned()].into(),
                cluster_id: "c1".to_owned(),
                region: "r1".to_owned(),
                ..MemberAnnouncement::default()
            },
        );
        assert!(
            handle
                .metrics
                .registry()
                .gather()
                .iter()
                .all(|family| !family.name().starts_with("stargate_l2_pool_")
                    && !family.name().starts_with("stargate_l2_model_")),
            "not on the metrics port"
        );
        let body = reqwest::get(format!(
            "http://{}/metrics",
            handle.debug_addr().expect("operator listener")
        ))
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
        assert!(
            body.contains(
                r#"stargate_l2_pool_info{cluster="c1",model="m",pool_id="c1/ns/pool",region="r1",routing_key=""} 1"#
            ),
            "{body}"
        );
        assert!(
            body.contains("stargate_l2_model_pools{model=\"m\"} 1"),
            "{body}"
        );
        handle.begin_shutdown();
        assert!(handle.wait_for_shutdown(Duration::from_secs(10)).await);
    }

    #[test]
    fn reverse_tunnel_config_owns_its_bound_socket() {
        let config = ReverseTunnelConfig::bind(
            "127.0.0.1:0".parse().unwrap(),
            "localhost".to_string(),
            None,
            Duration::from_secs(10),
        )
        .expect("reverse tunnel listener should bind");

        let bound_addr = config.listen_addr();
        assert_ne!(bound_addr.port(), 0, "the OS must select a concrete port");
        assert!(
            std::net::UdpSocket::bind(bound_addr).is_err(),
            "the configuration must retain its reverse listener socket"
        );
    }

    #[test]
    fn bound_listeners_hold_the_effective_server_addresses() {
        let mut config = test_runtime_config("test-bound-listeners");
        config.metrics_listen_addr = Some("127.0.0.1:0".parse().unwrap());
        config.debug_listen_addr = Some("127.0.0.1:0".parse().unwrap());

        let listeners = BoundStargateListeners::bind(&mut config)
            .expect("binding the test listener set should succeed");

        assert_eq!(config.grpc_listen_addr, listeners.grpc_addr());
        assert_eq!(
            config.model_discovery_listen_addr,
            listeners.model_discovery_addr()
        );
        assert_eq!(config.http_listen_addr, listeners.http_addr());
        assert_eq!(config.metrics_listen_addr, listeners.metrics_addr());
        // D-API-06 (SRD SEC-L2-09): the operator listener is bound with the others.
        assert_eq!(config.debug_listen_addr, listeners.debug_addr());
        assert_eq!(config.advertise_addr.port(), config.grpc_listen_addr.port());

        for address in [
            listeners.grpc_addr(),
            listeners.model_discovery_addr(),
            listeners.http_addr(),
            listeners.metrics_addr().expect("metrics are enabled"),
            listeners
                .debug_addr()
                .expect("the operator listener is enabled"),
        ] {
            assert_ne!(address.port(), 0, "the OS must select a concrete port");
            assert!(
                std::net::TcpListener::bind(address).is_err(),
                "the bound listener must keep {address} reserved"
            );
        }
    }

    #[test]
    fn reverse_tunnel_registration_config_keeps_target_separate_from_pylon_dial_address() {
        let reverse_tunnel = ReverseTunnelConfig::bind(
            "127.0.0.1:0".parse().unwrap(),
            "stargate-0.stargate-headless.stargate.svc.cluster.local".to_string(),
            Some("stargate-quic-lb.stargate.svc.cluster.local:50072".to_string()),
            Duration::from_secs(10),
        )
        .expect("reverse tunnel listener should bind");
        let port = reverse_tunnel.listen_addr().port();
        let config = reverse_tunnel.registration_config();

        assert_eq!(
            config.target,
            format!("stargate-0.stargate-headless.stargate.svc.cluster.local:{port}")
        );
        assert_eq!(
            config.pylon_dial_addr,
            "stargate-quic-lb.stargate.svc.cluster.local:50072"
        );
        assert_eq!(config.connect_timeout, Duration::from_secs(10));
    }

    #[test]
    fn reverse_tunnel_registration_config_uses_target_as_default_pylon_dial_address() {
        let reverse_tunnel = ReverseTunnelConfig::bind(
            "127.0.0.1:0".parse().unwrap(),
            "stargate-0.stargate-headless.stargate.svc.cluster.local".to_string(),
            Some("   ".to_string()),
            Duration::from_secs(10),
        )
        .expect("reverse tunnel listener should bind");
        let port = reverse_tunnel.listen_addr().port();
        let config = reverse_tunnel.registration_config();

        assert_eq!(
            config.target,
            format!("stargate-0.stargate-headless.stargate.svc.cluster.local:{port}")
        );
        assert_eq!(config.pylon_dial_addr, config.target);
    }

    struct BlockingDiscovery {
        active_calls: Arc<AtomicUsize>,
        self_info: StargateInfo,
    }

    struct ActiveDiscoveryCall {
        active_calls: Arc<AtomicUsize>,
    }

    impl Drop for ActiveDiscoveryCall {
        fn drop(&mut self) {
            self.active_calls.fetch_sub(1, Ordering::SeqCst);
        }
    }

    #[async_trait::async_trait]
    impl Discovery for BlockingDiscovery {
        fn initial_stargates(&self) -> Vec<StargateInfo> {
            vec![self.self_info.clone()]
        }

        async fn discover_stargates(&self) -> Vec<StargateInfo> {
            let _active_call = ActiveDiscoveryCall {
                active_calls: self.active_calls.clone(),
            };
            self.active_calls.fetch_add(1, Ordering::SeqCst);
            std::future::pending().await
        }
    }

    #[test]
    fn listener_binding_failure_happens_before_runtime_construction() {
        let grpc_blocker = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let grpc_addr = grpc_blocker.local_addr().unwrap();
        let mut config = test_runtime_config("test-listener-binding");
        config.grpc_listen_addr = grpc_addr;
        config.advertise_addr = grpc_addr;

        let error = match BoundStargateListeners::bind(&mut config) {
            Ok(_) => panic!("occupied gRPC port must fail listener binding"),
            Err(error) => error,
        };

        assert!(error.to_string().contains("gRPC"));
    }

    #[tokio::test]
    async fn runtime_rejects_a_scheme_less_pylon_grpc_dial_override() {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();

        let active_calls = Arc::new(AtomicUsize::new(0));
        let mut config = test_runtime_config("test-invalid-pylon-grpc-dial");
        config.grpc_pylon_dial_addr = Some("stargate-router.example:443".to_string());
        let listeners =
            BoundStargateListeners::bind(&mut config).expect("test listeners should bind");
        let runtime = StargateRuntime::new(
            config,
            Box::new(BlockingDiscovery {
                active_calls,
                self_info: StargateInfo::default(),
            }),
            listeners,
            None,
        );

        let error = match runtime.start().await {
            Ok(handle) => {
                handle.begin_shutdown();
                let _ = handle.wait_for_shutdown(Duration::from_secs(2)).await;
                panic!("scheme-less Pylon gRPC dial override should fail startup")
            }
            Err(error) => error,
        };
        assert!(
            error
                .to_string()
                .contains("Pylon gRPC dial address must be an explicit http:// or https:// URI"),
            "unexpected error: {error}"
        );
    }

    #[tokio::test]
    async fn runtime_rejects_routing_reservation_ttl_minimum_above_maximum() {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();

        let mut config = test_runtime_config("test-invalid-reservation-ttl");
        config.routing_reservation_ttl_min = Duration::from_millis(20);
        config.routing_reservation_ttl_max = Duration::from_millis(10);
        let listeners =
            BoundStargateListeners::bind(&mut config).expect("test listeners should bind");
        let runtime = StargateRuntime::new(
            config,
            Box::new(BlockingDiscovery {
                active_calls: Arc::new(AtomicUsize::new(0)),
                self_info: StargateInfo::default(),
            }),
            listeners,
            None,
        );

        let error = match runtime.start().await {
            Ok(handle) => {
                handle.begin_shutdown();
                let _ = handle.wait_for_shutdown(Duration::from_secs(2)).await;
                panic!("reservation TTL minimum above maximum should fail startup")
            }
            Err(error) => error,
        };
        assert!(
            error
                .to_string()
                .contains("routing reservation TTL minimum must not exceed maximum"),
            "unexpected error: {error}"
        );
    }

    #[tokio::test]
    async fn shutdown_cancels_in_flight_discovery_poll() {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();

        let active_calls = Arc::new(AtomicUsize::new(0));
        let mut config = test_runtime_config("test-discovery-cancel");
        let listeners =
            BoundStargateListeners::bind(&mut config).expect("test listeners should bind");
        let grpc_addr = config.grpc_listen_addr;
        let http_addr = config.http_listen_addr;
        let runtime = StargateRuntime::new(
            config,
            Box::new(BlockingDiscovery {
                active_calls: active_calls.clone(),
                self_info: StargateInfo {
                    stargate_id: "test-discovery-cancel".to_string(),
                    advertise_addr: grpc_addr.to_string(),
                    http_advertise_addr: http_addr.to_string(),
                    grpc_pylon_dial_addr: String::new(),
                    ..Default::default()
                },
            }),
            listeners,
            None,
        );

        let handle = runtime.start().await.expect("stargate should start");
        wait_for_count(&active_calls, 1, Duration::from_secs(2)).await;

        handle.begin_shutdown();
        assert!(
            handle.wait_for_shutdown(Duration::from_secs(2)).await,
            "shutdown should not wait for a blocked discovery call"
        );
        wait_for_count(&active_calls, 0, Duration::from_secs(2)).await;
    }

    #[tokio::test]
    async fn handle_surfaces_critical_root_failure_and_stops_runtime() {
        let (tasks, critical_failure_rx) = CriticalTaskGroup::new("stargate");
        let handle = test_handle(tasks.clone(), critical_failure_rx);
        tasks.spawn_critical("test critical root", |_| async { Ok(()) });

        let failure =
            tokio::time::timeout(Duration::from_secs(1), handle.wait_for_critical_failure())
                .await
                .expect("critical root failure should reach the handle");

        assert_eq!(failure.task_name(), "test critical root");
        assert_eq!(failure.detail(), "exited unexpectedly");
        assert!(
            handle.wait_for_shutdown(Duration::from_secs(1)).await,
            "critical root failure should stop the runtime tree"
        );
    }

    #[tokio::test]
    async fn dropping_handle_cancels_owned_runtime_work() {
        let (tasks, critical_failure_rx) = CriticalTaskGroup::new("stargate");
        let stop = tasks.shutdown_signal();
        let (stopped_tx, stopped_rx) = oneshot::channel();
        tasks.task_tracker().spawn(async move {
            stop.cancelled().await;
            let _ = stopped_tx.send(());
        });
        let handle = test_handle(tasks, critical_failure_rx);

        // Dropping the runtime owner is the behavior under test.
        drop(handle);

        tokio::time::timeout(Duration::from_secs(1), stopped_rx)
            .await
            .expect("dropping the handle should cancel owned runtime work")
            .expect("owned runtime work should publish completion");
    }

    async fn wait_for_count(count: &AtomicUsize, expected: usize, timeout: Duration) {
        let deadline = TokioInstant::now() + timeout;
        let mut interval = tokio::time::interval(Duration::from_millis(10));
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            let actual = count.load(Ordering::SeqCst);
            if actual == expected {
                return;
            }
            assert!(
                TokioInstant::now() < deadline,
                "count stayed at {actual}, expected {expected}"
            );
            interval.tick().await;
        }
    }

    #[tokio::test]
    async fn warmup_stabilization_promotes_after_fixed_window_with_no_backends() {
        let state = Arc::new(StargateState::new());
        let ready_token = tokio_util::sync::CancellationToken::new();
        let shutdown = tokio_util::sync::CancellationToken::new();

        let config = WarmupConfig {
            warmup_duration: Duration::from_millis(50),
            sample_interval: Duration::from_millis(10),
            stabilization_window: 100, // very high: timeout fires first
        };

        assert!(
            !ready_token.is_cancelled(),
            "ready token should start uncancelled"
        );

        tokio::time::timeout(
            Duration::from_secs(2),
            run_warmup_stabilization(state, config, ready_token.clone(), shutdown),
        )
        .await
        .expect("warmup task should complete within timeout");

        assert!(
            ready_token.is_cancelled(),
            "ready token should be cancelled after warmup window"
        );
    }

    #[tokio::test]
    async fn warmup_stabilization_cancels_ready_token_on_shutdown() {
        let state = Arc::new(StargateState::new());
        let ready_token = tokio_util::sync::CancellationToken::new();
        let shutdown = tokio_util::sync::CancellationToken::new();

        // Trigger shutdown immediately; ready_token must still be cancelled.
        shutdown.cancel();

        let config = WarmupConfig {
            warmup_duration: Duration::from_secs(60), // long window: shutdown fires first
            sample_interval: Duration::from_millis(10),
            stabilization_window: 5,
        };

        tokio::time::timeout(
            Duration::from_secs(2),
            run_warmup_stabilization(state, config, ready_token.clone(), shutdown),
        )
        .await
        .expect("warmup task should complete on shutdown");

        assert!(
            ready_token.is_cancelled(),
            "ready token should be cancelled when shutdown fires during warmup"
        );
    }
}
