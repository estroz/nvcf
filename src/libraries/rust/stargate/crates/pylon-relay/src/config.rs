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

//! The relay binary's settings: flags with environment fallbacks, checked before anything starts
//! (SDD 3.6, D-PRL-09; SDD 5, D-DEP-09; SDD 3.7, D-DSC-02; SDD 4.7, D-SEC-02, D-SEC-03). SRD
//! PRL-01, PSA-08, PSA-10, DSC-02, SEC-L2-02, PSA-01.
//!
//! The pylon-operator renders every value (D-DEP-09); the crate docs list them with the ports,
//! mounts, RBAC and NetworkPolicy. [`RelayArgs::resolve`] checks the rules and reads the CA
//! bundles:
//!
//! - exactly one Stargate target: the environment's replica list (`--seed`, as Pylon's
//!   `--l2-discovery-seed`), or one replica (`--stargate`, tests and single-replica setups);
//! - explicit trust on both sides: the L2 CA (`--stargate-ca`) or, for local development,
//!   `--stargate-insecure`; the CA of Pylon's feed certificates (`--feed-ca`) or
//!   `--feed-insecure`;
//! - exactly one proxy roster: the Pylon Service's EndpointSlices (`--proxy-service` and
//!   `--feed-port`), or fixed proxies (`--proxy`, tests and local development);
//! - the engine the pool's Pylons forward to (`--engine-url`), checked for the pool-wide
//!   readiness (`crate::engine`).
//!
//! The production configuration check (D-SEC-02, `--production-config-check`) refuses
//! `--stargate-insecure`, `--feed-insecure`, a plaintext `http://` seed, a relay without a
//! Stargate token, fixed proxies (`--proxy`), and a replica ID that is not this pod's UID
//! ([`production_config_violations`]); the Dynamo relay's list plus `--proxy`.
//!
//! The variable names are the Dynamo relay's (`L2_RELAY_*`, ai-dynamo/dynamo
//! `lib/global/l2-relay`), so both operators render the shared settings alike; the engine and
//! fixed-proxy settings are this relay's own.

use std::path::{Path, PathBuf};
use std::time::Duration;

use clap::Parser;
use dynamo_pool_link::auth::TokenProvider;
use dynamo_pool_link::client::{ReplicaTarget, TlsTrust};
use dynamo_pool_link::discovery::{DiscoveryConfig, SeedTrust};
use dynamo_pool_link::feed::ProxyEndpoint;
use dynamo_pool_link::relay::{MAX_REMOTE_COALESCE, RelayTiming};

use crate::engine::{DEFAULT_HEALTH_PATHS, DEFAULT_MODELS_PATH, EngineCheckConfig};

/// Why the settings were refused. The relay does not start with them.
#[derive(Debug, thiserror::Error)]
pub enum RelayConfigError {
    /// A setting is missing, contradicts another, or is malformed.
    #[error("invalid L2 relay configuration: {0}")]
    Invalid(String),
    /// A file named by a setting could not be read.
    #[error("cannot read {what} {path}: {source}")]
    Read {
        /// Which file.
        what: &'static str,
        /// Its path.
        path: PathBuf,
        /// The I/O error.
        source: std::io::Error,
    },
    /// pool-link refused a value (a target, a trust bundle, the seed).
    #[error("invalid L2 relay setting: {0}")]
    PoolLink(String),
    /// `--production-config-check` found insecure settings.
    #[error("production configuration check failed:\n- {}", .0.join("\n- "))]
    Production(Vec<String>),
}

fn invalid<T>(message: impl Into<String>) -> Result<T, RelayConfigError> {
    Err(RelayConfigError::Invalid(message.into()))
}

// D-DEP-09 (SRD MDL-01, PSA-08): what the pylon-operator renders for each relay replica.
/// The relay's command line; every flag falls back to the variable named after it.
#[derive(Debug, Clone, Parser)]
#[command(
    name = "pylon-relay",
    about = "The Pylon pool relay of L2: announces an OpenAI HTTP pool to every Stargate replica \
             and publishes its state"
)]
pub struct RelayArgs {
    /// The pool declaration file (JSON; the Pylons mount the same one), watched for changes.
    #[arg(long, env = "L2_RELAY_DECLARATION")]
    pub declaration: PathBuf,
    /// `https://host[:port]` of the L2 environment's replica list (WatchStargates): every listed
    /// Stargate replica is dialed. Excludes --stargate.
    #[arg(long, env = "L2_RELAY_SEED")]
    pub seed: Option<String>,
    /// `host:port` of one Stargate replica to dial without the list (tests, single-replica
    /// setups). Excludes --seed.
    #[arg(long, env = "L2_RELAY_STARGATE")]
    pub stargate: Option<String>,
    /// With --stargate: the replica's TLS server name; default its host.
    #[arg(long, env = "L2_RELAY_STARGATE_SERVER_NAME")]
    pub stargate_server_name: Option<String>,
    /// PEM bundle of the L2 private CA that signs Stargate's (and the seed's) certificates.
    #[arg(long, env = "L2_RELAY_STARGATE_CA")]
    pub stargate_ca: Option<PathBuf>,
    /// Do not verify Stargate's certificates (local development only); excludes --stargate-ca.
    #[arg(long, env = "L2_RELAY_STARGATE_INSECURE", value_parser = clap::builder::BoolishValueParser::new())]
    pub stargate_insecure: bool,
    /// The relay's projected service-account token, audience `stargate` (the publish right),
    /// re-read on every handshake and token refresh.
    #[arg(long, env = "L2_RELAY_STARGATE_TOKEN")]
    pub stargate_token: Option<PathBuf>,
    /// The relay's projected service-account token, audience `l2-feed`, presented to the
    /// Pylons' feed ports; re-read on every connection.
    #[arg(long, env = "L2_RELAY_FEED_TOKEN")]
    pub feed_token: PathBuf,
    /// PEM bundle that signs the Pylons' feed certificates.
    #[arg(long, env = "L2_RELAY_FEED_CA")]
    pub feed_ca: Option<PathBuf>,
    /// Do not verify the Pylons' feed certificates (local development only: the feed token
    /// then goes to any peer at a roster address); excludes --feed-ca.
    #[arg(long, env = "L2_RELAY_FEED_INSECURE", value_parser = clap::builder::BoolishValueParser::new())]
    pub feed_insecure: bool,
    /// The Pylon Service whose EndpointSlices are the proxy roster. Excludes --proxy.
    #[arg(long, env = "L2_RELAY_PROXY_SERVICE")]
    pub proxy_service: Option<String>,
    /// The Pylon Service's Kubernetes namespace; default `POD_NAMESPACE`.
    #[arg(long, env = "L2_RELAY_PROXY_NAMESPACE")]
    pub proxy_namespace: Option<String>,
    /// The name the Pylons' feed certificates carry; default
    /// `<proxy service>.<proxy namespace>.svc`.
    #[arg(long, env = "L2_RELAY_PROXY_SERVER_NAME")]
    pub proxy_server_name: Option<String>,
    /// The Pylons' feed port (their `--l2-feed-listen` port). Required with --proxy-service.
    #[arg(long, env = "L2_RELAY_FEED_PORT")]
    pub feed_port: Option<u16>,
    /// A fixed Pylon replica to read instead of the EndpointSlice roster (tests and local
    /// development): `REPLICA_ID=HOST:PORT[=SERVER_NAME]`, where REPLICA_ID is the Pylon's
    /// replica ID and SERVER_NAME its feed certificate's name (default the host). Repeat, or
    /// comma-separate the variable. Excludes --proxy-service.
    #[arg(long = "proxy", env = "L2_RELAY_PROXIES", value_delimiter = ',')]
    pub proxies: Vec<String>,
    /// Base URL of the engine the pool's Pylons forward to (their `--upstream-http-base-url`,
    /// for example the engine's ClusterIP Service): its health and model list are the pool-wide
    /// readiness.
    #[arg(long, env = "L2_RELAY_ENGINE_URL")]
    pub engine_url: String,
    /// Engine health path, tried in order (the first that the engine serves decides); repeat,
    /// or comma-separate the variable. Default `/health`, then `/v1/health/ready`.
    #[arg(
        long = "engine-health-path",
        env = "L2_RELAY_ENGINE_HEALTH_PATHS",
        value_delimiter = ','
    )]
    pub engine_health_paths: Vec<String>,
    /// The engine's OpenAI model list path.
    #[arg(long, env = "L2_RELAY_ENGINE_MODELS_PATH", default_value = DEFAULT_MODELS_PATH)]
    pub engine_models_path: String,
    /// How often the engine is checked, milliseconds.
    #[arg(
        long,
        env = "L2_RELAY_ENGINE_CHECK_INTERVAL_MS",
        default_value_t = 1_000
    )]
    pub engine_check_interval_ms: u64,
    /// Bound on one engine request, milliseconds.
    #[arg(
        long,
        env = "L2_RELAY_ENGINE_CHECK_TIMEOUT_MS",
        default_value_t = 2_000
    )]
    pub engine_check_timeout_ms: u64,
    /// This relay replica's ID; default `POD_UID`.
    #[arg(long, env = "L2_RELAY_REPLICA_ID")]
    pub replica_id: Option<String>,
    /// Address of the HTTP port serving `/metrics`, `/health` (readiness) and `/live`.
    #[arg(long, env = "L2_RELAY_HTTP_HOST", default_value = "0.0.0.0")]
    pub http_host: String,
    /// The HTTP port.
    #[arg(long, env = "L2_RELAY_HTTP_PORT", default_value_t = 8080)]
    pub http_port: u16,
    /// Every control stream sends the full state at least this often, seconds (Q-12).
    #[arg(long, env = "L2_RELAY_FULL_REFRESH_SECS", default_value_t = 30)]
    pub full_refresh_secs: u64,
    /// A Pylon's feed report counts for the pool totals within this window, seconds.
    #[arg(long, env = "L2_RELAY_SOURCE_FRESHNESS_SECS", default_value_t = 5)]
    pub source_freshness_secs: u64,
    /// How often the declaration file is read, milliseconds.
    #[arg(long, env = "L2_RELAY_DECLARATION_POLL_MS", default_value_t = 5_000)]
    pub declaration_poll_ms: u64,
    /// Coalescing window toward a remote Stargate replica, milliseconds (D-PRL-03): one whose
    /// connection's smoothed RTT exceeds --remote-rtt-ms. Nearby replicas get 10 ms.
    #[arg(long, env = "L2_RELAY_REMOTE_COALESCE_MS", default_value_t = 250)]
    pub remote_coalesce_ms: u64,
    /// Smoothed RTT above which a Stargate replica counts as remote, milliseconds.
    #[arg(long, env = "L2_RELAY_REMOTE_RTT_MS", default_value_t = 20)]
    pub remote_rtt_ms: u64,
    /// Refuse development-only settings at startup (D-SEC-02): --stargate-insecure,
    /// --feed-insecure, a plaintext http --seed, no --stargate-token, --proxy, and a replica ID
    /// that is not this pod's UID.
    #[arg(long, env = "L2_RELAY_PRODUCTION_CONFIG_CHECK", value_parser = clap::builder::BoolishValueParser::new())]
    pub production_config_check: bool,
}

/// Where the relay's control streams go.
#[derive(Debug, Clone)]
pub enum StargateTarget {
    /// Every replica the environment's list names.
    Discovery(DiscoveryConfig),
    /// One replica.
    Replica(ReplicaTarget),
}

/// Where the proxy roster comes from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProxySource {
    /// The Pylon Service's EndpointSlices (`crate::roster::EndpointSliceRoster`).
    Service {
        /// The Service's name.
        name: String,
        /// Its namespace.
        namespace: String,
        /// The name the feed certificates carry.
        server_name: String,
        /// The Pylons' feed port.
        feed_port: u16,
    },
    /// Fixed proxies (`--proxy`).
    Fixed(Vec<ProxyEndpoint>),
}

/// The relay's settings, checked and with their files read. Building it starts nothing.
#[derive(Debug, Clone)]
pub struct RelayConfig {
    /// The pool declaration file.
    pub declaration: PathBuf,
    /// The Stargate replicas to hold control streams with.
    pub target: StargateTarget,
    /// How Stargate's certificates are verified.
    pub stargate_trust: TlsTrust,
    /// The Stargate token (audience `stargate`).
    pub stargate_token: Option<TokenProvider>,
    /// The feed token (audience `l2-feed`).
    pub feed_token: TokenProvider,
    /// How the Pylons' feed certificates are verified.
    pub feed_trust: TlsTrust,
    /// Whether `feed_trust` may skip verification (development only).
    pub feed_insecure: bool,
    /// The proxy roster's source.
    pub proxies: ProxySource,
    /// The engine checks.
    pub engine: EngineCheckConfig,
    /// This relay replica's ID.
    pub replica_id: String,
    /// The HTTP address.
    pub http_addr: String,
    /// The relay's timing.
    pub timing: RelayTiming,
    /// How often the declaration file is read.
    pub declaration_poll: Duration,
}

impl RelayArgs {
    // D-DEP-09 (SRD MDL-01, PSA-08), D-PRL-09 (SRD PRL-01): the settings, checked.
    /// Checks the settings and reads the CA bundles. `lookup` is the environment, read for the
    /// defaults (`POD_UID`, `POD_NAMESPACE`). With `--production-config-check`, insecure
    /// settings are refused ([`production_config_violations`]).
    pub fn resolve(
        &self,
        lookup: impl Fn(&str) -> Option<String>,
    ) -> Result<RelayConfig, RelayConfigError> {
        if self.production_config_check {
            let violations = production_config_violations(self, &lookup);
            if !violations.is_empty() {
                return Err(RelayConfigError::Production(violations));
            }
        }
        let nonblank = |value: Option<String>| {
            value
                .map(|value| value.trim().to_owned())
                .filter(|value| !value.is_empty())
        };
        let Some(replica_id) =
            nonblank(self.replica_id.clone()).or_else(|| nonblank(lookup("POD_UID")))
        else {
            return invalid("no replica ID: set --replica-id (L2_RELAY_REPLICA_ID) or POD_UID");
        };
        let proxies = self.proxy_source(&lookup)?;

        // D-SEC-02 (SRD SEC-L2-02, PSA-01): the trust is explicit on both sides.
        let stargate_pem = match (&self.stargate_ca, self.stargate_insecure) {
            (Some(path), false) => Some(read(path, "L2 CA bundle")?),
            (None, true) => {
                tracing::warn!(
                    "--stargate-insecure: Stargate's certificate is not verified; use it for \
                     local development only"
                );
                None
            }
            (Some(_), true) => {
                return invalid("--stargate-ca and --stargate-insecure are mutually exclusive");
            }
            (None, false) => {
                return invalid(
                    "the relay needs --stargate-ca (L2_RELAY_STARGATE_CA), or \
                     --stargate-insecure for local development",
                );
            }
        };
        // D-SEC-02 (SRD SEC-L2-02, PSA-01): the CA bundles are files, re-read when they change,
        // so a rotated CA needs no restart. The Stargate bundle read above also verifies the
        // discovery seed, which is dialed with the bundle read at startup.
        let stargate_trust = match (&self.stargate_ca, &stargate_pem) {
            (Some(path), Some(_)) => TlsTrust::from_pem_file(path).map_err(pool_link)?,
            _ => TlsTrust::InsecureSkipVerify,
        };
        let feed_trust = match (&self.feed_ca, self.feed_insecure) {
            (Some(path), false) => {
                // A missing file is reported as a read error, as before.
                read(path, "feed CA bundle")?;
                TlsTrust::from_pem_file(path).map_err(pool_link)?
            }
            (None, true) => {
                tracing::warn!(
                    "--feed-insecure: the Pylons' feed certificates are not verified and the feed \
                     token goes to any peer at a roster address; use it for local development \
                     only"
                );
                TlsTrust::InsecureSkipVerify
            }
            (Some(_), true) => {
                return invalid("--feed-ca and --feed-insecure are mutually exclusive");
            }
            (None, false) => {
                return invalid(
                    "the relay needs --feed-ca (L2_RELAY_FEED_CA), or --feed-insecure for local \
                     development",
                );
            }
        };

        // D-SEC-03 (SRD PSA-02, PSA-06): projected tokens, re-read on every use.
        let stargate_token = self.stargate_token.clone().map(TokenProvider::File);
        if stargate_token.is_none() {
            tracing::warn!(
                "no Stargate token (--stargate-token): only a Stargate that accepts \
                 unauthenticated relays will take this relay's announcement"
            );
        }

        // D-DSC-02 (SRD DSC-02), D-PXY-01 (SRD PXY-01): the environment's list, or one replica.
        let target = match (nonblank(self.seed.clone()), nonblank(self.stargate.clone())) {
            (Some(seed), None) => {
                if self.stargate_server_name.is_some() {
                    return invalid("--stargate-server-name applies to --stargate only");
                }
                let mut discovery = DiscoveryConfig::new(seed.clone());
                discovery.token = stargate_token.clone();
                discovery.trust = match &stargate_pem {
                    Some(pem) => SeedTrust::from_pem(pem).map_err(pool_link)?,
                    None => SeedTrust::Platform,
                };
                discovery.validate().map_err(pool_link)?;
                if is_plaintext(&seed) {
                    tracing::warn!(
                        %seed,
                        "the discovery seed is plaintext http: the Stargate token is sent \
                         without TLS; use it for local development only"
                    );
                }
                StargateTarget::Discovery(discovery)
            }
            (None, Some(stargate)) => {
                let target = match nonblank(self.stargate_server_name.clone()) {
                    Some(server_name) => ReplicaTarget::new(stargate, server_name),
                    None => ReplicaTarget::from_dial_addr(stargate),
                };
                target.validate().map_err(pool_link)?;
                StargateTarget::Replica(target)
            }
            (Some(_), Some(_)) => {
                return invalid("--seed and --stargate are mutually exclusive");
            }
            (None, None) => {
                return invalid("the relay needs --seed (L2_RELAY_SEED) or --stargate");
            }
        };

        let engine = self.engine_config()?;
        if self.full_refresh_secs == 0 || self.source_freshness_secs == 0 {
            return invalid("--full-refresh-secs and --source-freshness-secs must not be 0");
        }
        if self.declaration_poll_ms == 0 {
            return invalid("--declaration-poll-ms must not be 0");
        }
        let timing = RelayTiming {
            full_refresh: Duration::from_secs(self.full_refresh_secs),
            source_freshness: Duration::from_secs(self.source_freshness_secs),
            remote_coalesce: Duration::from_millis(self.remote_coalesce_ms),
            remote_rtt: Duration::from_millis(self.remote_rtt_ms),
            ..RelayTiming::default()
        };
        if self.remote_rtt_ms == 0
            || timing.remote_coalesce < timing.coalesce
            || timing.remote_coalesce > MAX_REMOTE_COALESCE
        {
            return invalid(format!(
                "--remote-rtt-ms must not be 0, and --remote-coalesce-ms must be between {} ms and {} ms",
                timing.coalesce.as_millis(),
                MAX_REMOTE_COALESCE.as_millis()
            ));
        }
        Ok(RelayConfig {
            declaration: self.declaration.clone(),
            target,
            stargate_trust,
            stargate_token,
            feed_token: TokenProvider::File(self.feed_token.clone()),
            feed_trust,
            feed_insecure: self.feed_insecure,
            proxies,
            engine,
            replica_id,
            http_addr: format!("{}:{}", self.http_host, self.http_port),
            timing,
            declaration_poll: Duration::from_millis(self.declaration_poll_ms),
        })
    }

    // D-PXY-15 (SRD PXY-07, PRL-07): the roster is the Pylon Service's endpoints.
    fn proxy_source(
        &self,
        lookup: &impl Fn(&str) -> Option<String>,
    ) -> Result<ProxySource, RelayConfigError> {
        let service = self
            .proxy_service
            .as_deref()
            .map(str::trim)
            .filter(|service| !service.is_empty());
        let fixed: Vec<&str> = self
            .proxies
            .iter()
            .map(|proxy| proxy.trim())
            .filter(|proxy| !proxy.is_empty())
            .collect();
        match (service, fixed.is_empty()) {
            (Some(service), true) => {
                let Some(feed_port) = self.feed_port.filter(|port| *port != 0) else {
                    return invalid(
                        "--proxy-service needs --feed-port (L2_RELAY_FEED_PORT), the Pylons' \
                         non-zero feed port",
                    );
                };
                let namespace = self
                    .proxy_namespace
                    .clone()
                    .or_else(|| lookup("POD_NAMESPACE"))
                    .map(|namespace| namespace.trim().to_owned())
                    .filter(|namespace| !namespace.is_empty());
                let Some(namespace) = namespace else {
                    return invalid(
                        "no proxy namespace: set --proxy-namespace (L2_RELAY_PROXY_NAMESPACE) or \
                         POD_NAMESPACE",
                    );
                };
                let server_name = self
                    .proxy_server_name
                    .as_deref()
                    .map(str::trim)
                    .filter(|name| !name.is_empty())
                    .map_or_else(|| format!("{service}.{namespace}.svc"), str::to_owned);
                Ok(ProxySource::Service {
                    name: service.to_owned(),
                    namespace,
                    server_name,
                    feed_port,
                })
            }
            (None, false) => fixed
                .into_iter()
                .map(parse_proxy)
                .collect::<Result<Vec<_>, _>>()
                .map(ProxySource::Fixed),
            (Some(_), false) => invalid("--proxy-service and --proxy are mutually exclusive"),
            (None, true) => invalid(
                "the relay needs --proxy-service (L2_RELAY_PROXY_SERVICE) with --feed-port, or \
                 --proxy for local development",
            ),
        }
    }

    // D-PRL-09 (SRD PRL-01, PRL-03): the engine checks, validated.
    fn engine_config(&self) -> Result<EngineCheckConfig, RelayConfigError> {
        let base_url = self.engine_url.trim();
        let parsed = reqwest::Url::parse(base_url)
            .map_err(|error| RelayConfigError::Invalid(format!("--engine-url: {error}")))?;
        if !matches!(parsed.scheme(), "http" | "https") || parsed.host_str().is_none() {
            return invalid(format!(
                "--engine-url must be an http(s) URL with a host, not {base_url:?}"
            ));
        }
        let mut health_paths: Vec<String> = self
            .engine_health_paths
            .iter()
            .map(|path| normalize_path(path))
            .filter(|path| !path.is_empty())
            .collect();
        if health_paths.is_empty() {
            health_paths = DEFAULT_HEALTH_PATHS
                .iter()
                .map(|path| (*path).to_owned())
                .collect();
        }
        let models_path = normalize_path(&self.engine_models_path);
        if models_path.is_empty() {
            return invalid("--engine-models-path must not be empty");
        }
        if self.engine_check_interval_ms == 0 || self.engine_check_timeout_ms == 0 {
            return invalid(
                "--engine-check-interval-ms and --engine-check-timeout-ms must not be 0",
            );
        }
        Ok(EngineCheckConfig {
            base_url: base_url.trim_end_matches('/').to_owned(),
            health_paths,
            models_path,
            interval: Duration::from_millis(self.engine_check_interval_ms),
            timeout: Duration::from_millis(self.engine_check_timeout_ms),
        })
    }
}

/// `path` with one leading slash, trimmed; empty for an empty path.
fn normalize_path(path: &str) -> String {
    let path = path.trim();
    if path.is_empty() {
        return String::new();
    }
    format!("/{}", path.trim_start_matches('/'))
}

/// `--proxy REPLICA_ID=HOST:PORT[=SERVER_NAME]`.
fn parse_proxy(value: &str) -> Result<ProxyEndpoint, RelayConfigError> {
    let mut parts = value.splitn(3, '=').map(str::trim);
    let (Some(replica_id), Some(dial_addr)) = (parts.next(), parts.next()) else {
        return invalid(format!(
            "--proxy {value:?} must be REPLICA_ID=HOST:PORT[=SERVER_NAME]"
        ));
    };
    if replica_id.is_empty() || dial_addr.is_empty() {
        return invalid(format!(
            "--proxy {value:?} must be REPLICA_ID=HOST:PORT[=SERVER_NAME]"
        ));
    }
    // The feed certificate's name; by default the dial address's host.
    let server_name = parts
        .next()
        .filter(|name| !name.is_empty())
        .map(str::to_owned)
        .unwrap_or_else(|| {
            dial_addr
                .rsplit_once(':')
                .map_or(dial_addr, |(host, _)| host)
                .trim_start_matches('[')
                .trim_end_matches(']')
                .to_owned()
        });
    let target = ReplicaTarget::new(dial_addr, server_name);
    target
        .validate()
        .map_err(|error| RelayConfigError::Invalid(format!("--proxy {value:?}: {error}")))?;
    Ok(ProxyEndpoint::new(
        replica_id,
        target.dial_addr,
        target.server_name,
    ))
}

fn is_plaintext(seed: &str) -> bool {
    seed.trim()
        .get(..7)
        .is_some_and(|scheme| scheme.eq_ignore_ascii_case("http://"))
}

// D-SEC-02 (SRD SEC-L2-02, PSA-01): the pool side's production configuration check.
/// The development-only settings `--production-config-check` refuses, one sentence each naming
/// the flag and its variable: an unverified Stargate or feed certificate, a plaintext seed (the
/// Stargate token without TLS), no Stargate token, fixed proxies (`--proxy`), and a replica ID
/// that is not this pod's UID. `lookup` is the environment (`POD_UID`). The same list as the
/// Dynamo relay's (ai-dynamo/dynamo `lib/global/l2-relay`), plus `--proxy`, which only this relay
/// has.
pub fn production_config_violations(
    args: &RelayArgs,
    lookup: &impl Fn(&str) -> Option<String>,
) -> Vec<String> {
    let mut violations = Vec::new();
    if args.stargate_insecure {
        violations.push(
            "--stargate-insecure (L2_RELAY_STARGATE_INSECURE) skips the verification of \
             Stargate's certificates"
                .to_owned(),
        );
    }
    if args.feed_insecure {
        violations.push(
            "--feed-insecure (L2_RELAY_FEED_INSECURE) skips the verification of the Pylons' feed \
             certificates, so the feed token goes to any peer at a roster address"
                .to_owned(),
        );
    }
    if let Some(seed) = args.seed.as_deref().filter(|seed| is_plaintext(seed)) {
        violations.push(format!(
            "--seed (L2_RELAY_SEED) {} is plaintext http: the Stargate token would be sent \
             without TLS",
            seed.trim()
        ));
    }
    if args.stargate_token.is_none() {
        violations.push(
            "no --stargate-token (L2_RELAY_STARGATE_TOKEN): the relay would present no publish \
             credential to Stargate"
                .to_owned(),
        );
    }
    // D-PXY-15 (SRD PXY-07, PRL-07): roster IDs are the Pylons' pod UIDs, which change on every
    // restart; only the EndpointSlice watch follows them.
    if args.proxies.iter().any(|proxy| !proxy.trim().is_empty()) {
        violations.push(
            "--proxy (L2_RELAY_PROXIES) fixes the proxy roster: Pylon pod UIDs change on every \
             restart, so a fixed list expects pods that are gone (the pool totals stay absent) or \
             misses new ones; use --proxy-service (L2_RELAY_PROXY_SERVICE)"
                .to_owned(),
        );
    }
    if let Some(violation) = replica_id_violation(args.replica_id.as_deref(), lookup) {
        violations.push(violation);
    }
    violations
}

// D-SEC-02 (SRD SEC-L2-02, PSA-01), D-PRL-09 (SRD PRL-01): Stargate tells relay replicas apart
// by their replica ID, the pod UID.
/// Why the replica ID is not this pod's UID, if it is not: neither `POD_UID` nor `--replica-id`
/// set, an explicit ID other than `POD_UID`, or an ID that is not a UUID (the Dynamo relay's
/// rule).
fn replica_id_violation(
    explicit: Option<&str>,
    lookup: &impl Fn(&str) -> Option<String>,
) -> Option<String> {
    let pod_uid = lookup("POD_UID")
        .map(|value| value.trim().to_owned())
        .filter(|value| !value.is_empty());
    let explicit = explicit.map(str::trim).filter(|value| !value.is_empty());
    match (explicit, pod_uid.as_deref()) {
        (None, None) => Some(
            "no pod UID: neither POD_UID nor --replica-id (L2_RELAY_REPLICA_ID) is set; set \
             POD_UID from the downward API (metadata.uid)"
                .to_owned(),
        ),
        (Some(id), Some(pod_uid)) if id != pod_uid => Some(format!(
            "--replica-id (L2_RELAY_REPLICA_ID) {id:?} is not this pod's UID (POD_UID \
             {pod_uid:?}): Stargate tells relay replicas apart by it"
        )),
        (Some(id), _) | (None, Some(id)) => uuid::Uuid::try_parse(id).is_err().then(|| {
            format!(
                "the replica ID {id:?} is not a pod UID (a UUID): set POD_UID or --replica-id \
                 (L2_RELAY_REPLICA_ID) from the downward API (metadata.uid)"
            )
        }),
    }
}

fn pool_link(error: impl std::fmt::Display) -> RelayConfigError {
    RelayConfigError::PoolLink(error.to_string())
}

fn read(path: &Path, what: &'static str) -> Result<Vec<u8>, RelayConfigError> {
    std::fs::read(path).map_err(|source| RelayConfigError::Read {
        what,
        path: path.to_owned(),
        source,
    })
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;

    use super::*;

    fn lookup(vars: &[(&str, &str)]) -> impl Fn(&str) -> Option<String> + use<> {
        let vars: HashMap<String, String> = vars
            .iter()
            .map(|(name, value)| ((*name).to_owned(), (*value).to_owned()))
            .collect();
        move |name| vars.get(name).cloned()
    }

    const POD: [(&str, &str); 2] = [("POD_UID", "relay-uid-1"), ("POD_NAMESPACE", "team-a")];

    fn parse(extra: &[&str]) -> Result<RelayArgs, clap::Error> {
        let mut argv = vec![
            "pylon-relay",
            "--declaration",
            "/etc/pylon/l2/pool.json",
            "--feed-token",
            "/var/run/secrets/l2-feed/token",
            "--engine-url",
            "http://engine.team-a.svc:8000",
        ];
        argv.extend_from_slice(extra);
        RelayArgs::try_parse_from(argv)
    }

    fn args(extra: &[&str]) -> RelayArgs {
        let mut base = vec![
            "--stargate",
            "127.0.0.1:4433",
            "--stargate-insecure",
            "--feed-insecure",
            "--proxy-service",
            "pylon-pool-a",
            "--feed-port",
            "4434",
        ];
        base.extend_from_slice(extra);
        parse(&base).unwrap()
    }

    fn error(args: &RelayArgs) -> String {
        args.resolve(lookup(&POD))
            .map(|_| ())
            .unwrap_err()
            .to_string()
    }

    // D-DEP-09 (SRD MDL-01, PSA-08): a complete configuration and its defaults.
    #[test]
    fn a_complete_configuration_resolves() {
        let config = args(&[]).resolve(lookup(&POD)).unwrap();
        assert_eq!(config.replica_id, "relay-uid-1");
        assert_eq!(
            config.proxies,
            ProxySource::Service {
                name: "pylon-pool-a".to_owned(),
                namespace: "team-a".to_owned(),
                server_name: "pylon-pool-a.team-a.svc".to_owned(),
                feed_port: 4434,
            }
        );
        assert!(matches!(config.target, StargateTarget::Replica(_)));
        assert!(matches!(
            config.stargate_trust,
            TlsTrust::InsecureSkipVerify
        ));
        assert_eq!(config.http_addr, "0.0.0.0:8080");
        assert_eq!(config.timing.full_refresh, Duration::from_secs(30));
        assert_eq!(config.timing.remote_coalesce, Duration::from_millis(250));
        assert_eq!(config.timing.remote_rtt, Duration::from_millis(20));
        assert_eq!(config.timing.source_freshness, Duration::from_secs(5));
        assert_eq!(config.engine.base_url, "http://engine.team-a.svc:8000");
        assert_eq!(config.engine.health_paths, ["/health", "/v1/health/ready"]);
        assert_eq!(config.engine.models_path, "/v1/models");
        assert_eq!(config.engine.interval, Duration::from_secs(1));
        assert_eq!(config.engine.timeout, Duration::from_secs(2));

        let config = args(&[
            "--engine-health-path",
            "v2/health/ready",
            "--proxy-server-name",
            "pylon.example",
            "--replica-id",
            "explicit",
        ])
        .resolve(lookup(&POD))
        .unwrap();
        assert_eq!(config.engine.health_paths, ["/v2/health/ready"]);
        assert_eq!(config.replica_id, "explicit");
        assert!(
            matches!(config.proxies, ProxySource::Service { ref server_name, .. }
            if server_name == "pylon.example")
        );
    }

    // D-PXY-15 (SRD PXY-07): one roster source; fixed proxies parse as ID, address and name.
    #[test]
    fn the_roster_comes_from_the_service_or_fixed_proxies() {
        let fixed = parse(&[
            "--stargate",
            "127.0.0.1:4433",
            "--stargate-insecure",
            "--feed-insecure",
            "--proxy",
            "pylon-a=127.0.0.1:4434=pylon-pool-a.team-a.svc",
            "--proxy",
            "pylon-b=localhost:4435",
        ])
        .unwrap()
        .resolve(lookup(&POD))
        .unwrap();
        assert_eq!(
            fixed.proxies,
            ProxySource::Fixed(vec![
                ProxyEndpoint::new("pylon-a", "127.0.0.1:4434", "pylon-pool-a.team-a.svc"),
                ProxyEndpoint::new("pylon-b", "localhost:4435", "localhost"),
            ])
        );
        let base = [
            "--stargate",
            "127.0.0.1:4433",
            "--stargate-insecure",
            "--feed-insecure",
        ];
        let with = |extra: &[&str]| {
            let mut argv = base.to_vec();
            argv.extend_from_slice(extra);
            error(&parse(&argv).unwrap())
        };
        assert!(with(&[]).contains("--proxy-service"));
        assert!(with(&["--proxy-service", "pylon-pool-a"]).contains("--feed-port"));
        assert!(
            with(&[
                "--proxy-service",
                "s",
                "--feed-port",
                "1",
                "--proxy",
                "a=h:1"
            ])
            .contains("mutually exclusive")
        );
        assert!(with(&["--proxy", "no-address"]).contains("REPLICA_ID=HOST:PORT"));
        assert!(with(&["--proxy", "a=no-port"]).contains("--proxy"));
        let error = args(&[])
            .resolve(lookup(&[("POD_UID", "relay-uid-1")]))
            .map(|_| ())
            .unwrap_err()
            .to_string();
        assert!(error.contains("POD_NAMESPACE"), "{error}");
    }

    // D-SEC-02 (SRD SEC-L2-02): explicit trust on both sides; one Stargate target.
    #[test]
    fn trust_and_target_rules() {
        let with = |extra: &[&str]| {
            let mut argv = vec!["--proxy", "p=127.0.0.1:4434"];
            argv.extend_from_slice(extra);
            error(&parse(&argv).unwrap())
        };
        assert!(with(&["--stargate", "h:1", "--feed-insecure"]).contains("--stargate-ca"));
        assert!(with(&["--stargate", "h:1", "--stargate-insecure"]).contains("--feed-ca"));
        assert!(
            with(&[
                "--stargate",
                "h:1",
                "--seed",
                "https://s",
                "--stargate-insecure",
                "--feed-insecure"
            ])
            .contains("mutually exclusive")
        );
        assert!(
            with(&["--stargate-insecure", "--feed-insecure"]).contains("--seed (L2_RELAY_SEED)")
        );
        let mut no_scheme = args(&[]);
        no_scheme.engine_url = "engine.team-a.svc:8000".to_owned();
        assert!(error(&no_scheme).contains("--engine-url"));
        assert!(error(&args(&["--engine-check-interval-ms", "0"])).contains("must not be 0"));
        // D-PRL-03: the remote window is at least the nearby one, and the RTT threshold is set.
        assert!(error(&args(&["--remote-coalesce-ms", "5"])).contains("--remote-coalesce-ms"));
        assert!(error(&args(&["--remote-rtt-ms", "0"])).contains("--remote-rtt-ms"));
        assert!(error(&args(&["--remote-coalesce-ms", "1001"])).contains("--remote-coalesce-ms"));
    }

    // D-DSC-02 (SRD DSC-02), D-SEC-03 (SRD PSA-02): the seed is read with the Stargate token.
    #[test]
    fn the_seed_carries_the_stargate_token() {
        let config = parse(&[
            "--seed",
            "https://stargate.l2.example",
            "--stargate-insecure",
            "--stargate-token",
            "/var/run/secrets/stargate/token",
            "--feed-insecure",
            "--proxy-service",
            "s",
            "--feed-port",
            "4434",
        ])
        .unwrap()
        .resolve(lookup(&POD))
        .unwrap();
        let StargateTarget::Discovery(discovery) = config.target else {
            panic!("expected the discovery target");
        };
        assert!(matches!(discovery.token, Some(TokenProvider::File(_))));
    }

    /// A Kubernetes pod UID, as the downward API gives it.
    const POD_UID_VALUE: &str = "6f1c0b4e-2d7a-4c1e-9b8f-3a5d2e7c9f01";

    // D-SEC-02 (SRD SEC-L2-02, PSA-01): --production-config-check refuses unverified
    // certificates on both sides, a plaintext seed, a missing Stargate token, fixed proxies and a
    // replica ID that is not the pod's UID, all at once; a production configuration passes.
    #[test]
    fn the_production_check_refuses_development_settings() {
        let dir = tempfile::tempdir().unwrap();
        let ca = dir.path().join("ca.pem");
        let certified = rcgen::generate_simple_self_signed(vec!["stargate".to_owned()]).unwrap();
        std::fs::write(&ca, certified.cert.pem()).unwrap();
        let ca = ca.display().to_string();
        let pod = [("POD_UID", POD_UID_VALUE), ("POD_NAMESPACE", "team-a")];
        let secure = parse(&[
            "--seed",
            "https://stargate.l2.example",
            "--stargate-ca",
            &ca,
            "--stargate-token",
            "/var/run/secrets/stargate/token",
            "--feed-ca",
            &ca,
            "--proxy-service",
            "pylon-pool-a",
            "--feed-port",
            "4434",
            "--production-config-check",
        ])
        .unwrap();
        assert!(production_config_violations(&secure, &lookup(&pod)).is_empty());
        assert!(secure.resolve(lookup(&pod)).is_ok());

        let insecure = parse(&[
            "--seed",
            "http://stargate.l2.example",
            "--stargate-insecure",
            "--feed-insecure",
            "--proxy",
            "pylon-a=127.0.0.1:4434",
            "--replica-id",
            "relay-a",
            "--production-config-check",
        ])
        .unwrap();
        let violations = production_config_violations(&insecure, &lookup(&pod));
        assert_eq!(violations.len(), 6, "{violations:?}");
        let refused = insecure
            .resolve(lookup(&pod))
            .map(|_| ())
            .unwrap_err()
            .to_string();
        for expected in [
            "production configuration check failed",
            "--stargate-insecure",
            "--feed-insecure",
            "--seed (L2_RELAY_SEED) http://stargate.l2.example",
            "--stargate-token",
            "--proxy (L2_RELAY_PROXIES)",
            "is not this pod's UID",
        ] {
            assert!(refused.contains(expected), "{expected}: {refused}");
        }
        let mut opt_in = insecure.clone();
        opt_in.production_config_check = false;
        opt_in.replica_id = None;
        assert!(opt_in.resolve(lookup(&pod)).is_ok(), "the check is opt-in");

        // The replica ID rule alone.
        let rule = |explicit: Option<&str>, env: &[(&str, &str)]| {
            replica_id_violation(explicit, &lookup(env))
        };
        assert!(rule(None, &[("POD_UID", POD_UID_VALUE)]).is_none());
        assert!(rule(Some(POD_UID_VALUE), &[("POD_UID", POD_UID_VALUE)]).is_none());
        assert!(rule(Some(POD_UID_VALUE), &[]).is_none());
        assert!(rule(None, &[]).unwrap().contains("no pod UID"));
        assert!(
            rule(Some("relay-a"), &[("POD_UID", POD_UID_VALUE)])
                .unwrap()
                .contains("is not this pod's UID")
        );
        assert!(
            rule(None, &[("POD_UID", "relay-uid-1")])
                .unwrap()
                .contains("not a pod UID (a UUID)")
        );
    }
}
