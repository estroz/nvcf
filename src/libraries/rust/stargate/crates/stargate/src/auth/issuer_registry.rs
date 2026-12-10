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

//! Issuer registry: the declared list of trusted clusters.
//!
//! SDD 4.7, D-SEC-04 (SRD PSA-03, PSA-05, PSA-07): L2 configuration lists
//! each trusted cluster with its issuer URL, JWKS source (fetched and cached,
//! or pinned inline), cluster ID, region and scope attributes. SDD 4.7,
//! D-SEC-05 (SRD PSA-08, PSA-10, DSC-10): each entry also declares which
//! service accounts are pools and which rights (`serve`, `publish`) each
//! holds. SDD 4.7, D-SEC-07 (SRD PSA-11), a P1 item: each namespace
//! declares the models and routing keys its pools may announce. SDD 4.7, D-SEC-01
//! (SRD SEC-L2-01): `ingress_callers` lists the identities allowed to send
//! inference requests (audience `stargate-ingress`).
//!
//! The file is versioned (`version: 1`) declared configuration (SRD SVC-09),
//! YAML or JSON (JSON is a YAML subset, so one parser reads both). SDD 3.3,
//! D-SG-19 (SRD SVC-02): [`IssuerRegistry`] polls the file and applies a
//! changed, valid file without restart; an invalid file is logged and counted
//! and the last valid configuration stays in force.
//!
//! Issuers are only ever learned from this file, never from discovery or
//! from a token (SRD OQ-15 resolution).
//!
//! Design note: the SDD does not fix the registry schema. The schema below is
//! the smallest that carries every attribute SDD 4.7 names; field names are
//! `snake_case` to match the rest of Stargate's file configuration.
//!
//! Pool relays (SDD 3.6, D-PRL-09; wire protocol 4): a pool's relay runs as its
//! own service account holding only `publish`, and its entry names the pool it
//! publishes for with `publishes_for: <proxy service account>` (same cluster and
//! namespace). The relay's pool ID is then the proxies' pool ID, so the pool ID
//! stays `<cluster>/<namespace>/<proxy service account>`; the proxies hold only
//! `serve`. An entry without `publishes_for` keeps its earlier meaning (the
//! account is its own pool), so registries written before protocol 4 still
//! parse; from protocol 4 such an identity can serve but cannot open a control
//! stream.
//!
//! Design note: identities are listed explicitly per namespace; there is no
//! wildcard service account. PSA-08 asks for one workload identity per pool,
//! so an undeclared service account in a declared namespace is refused
//! (`unknown_identity`) rather than inheriting namespace rights.
//!
//! Allowlists (D-SEC-07): `models` and `routing_keys` are allowlists that
//! fail closed. An absent key allows nothing, `["*"]` allows everything, and
//! any other list allows exactly its entries. In `routing_keys` the empty
//! string `""` stands for unscoped traffic (no routing key), so a namespace
//! of unscoped pools declares `routing_keys: [""]`.
//!
//! Design note: today's registration and handshake carry no announced routing
//! key, so a connection binds to the namespace's single declared routing key.
//! A namespace declaring several keys, or `"*"`, is refused for serving and
//! publishing (`ambiguous_routing_key`) until handshake v2 announces the key;
//! this is tracked with Q-05.
//!
//! Names: namespaces and service accounts must be DNS-1123 names (lowercase
//! alphanumerics, `-` and `.`), so the derived pool ID
//! `<cluster>/<namespace>/<service account>` is unambiguous.
//!
//! Example:
//!
//! ```yaml
//! version: 1
//! clusters:
//!   - cluster_id: us-east-a
//!     region: us-east-1
//!     scopes: { ec: "true" }
//!     issuer: https://oidc.example.com/clusters/us-east-a
//!     jwks:
//!       url: https://oidc.example.com/clusters/us-east-a/keys
//!       refresh_interval_secs: 300
//!       max_key_age_secs: 86400
//!     audiences:
//!       pool: [stargate]
//!       upstream: [stargate-ingress]
//!     max_token_lifetime_secs: 3600
//!     namespaces:
//!       - name: team-a
//!         models: [meta/llama-3.1-70b-instruct]
//!         routing_keys: [tenant-a]
//!         identities:
//!           - service_account: pool-proxy
//!             rights: [serve]
//!           - service_account: pool-relay
//!             rights: [publish]
//!             publishes_for: pool-proxy
//!     ingress_callers:
//!       - namespace: llm-gateway
//!         service_account: gateway
//! ```

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::hash::{Hash, Hasher};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use anyhow::{Context, Result, bail, ensure};
use serde::Deserialize;
use tokio::sync::watch;
use tracing::{info, warn};

/// The only schema version this build accepts.
pub const ISSUER_REGISTRY_SCHEMA_VERSION: u32 = 1;
/// Default audience a pool token must carry (D-SEC-03).
pub const DEFAULT_POOL_AUDIENCE: &str = "stargate";
/// Default audience the gateway's token must carry (D-SEC-01).
pub const DEFAULT_UPSTREAM_AUDIENCE: &str = "stargate-ingress";
/// Default background JWKS refresh period.
pub const DEFAULT_JWKS_REFRESH_INTERVAL: Duration = Duration::from_secs(300);
/// Default time fetched keys stay usable after the last successful fetch.
pub const DEFAULT_JWKS_MAX_KEY_AGE: Duration = Duration::from_secs(24 * 60 * 60);
/// Default longest accepted token lifetime (`exp - iat`): the 1 h projected
/// token lifetime SDD 4.7 D-SEC-03 proposes. Configurable per cluster.
pub const DEFAULT_MAX_TOKEN_LIFETIME: Duration = Duration::from_secs(60 * 60);
/// Default period between registry file checks.
pub const DEFAULT_REGISTRY_RELOAD_INTERVAL: Duration = Duration::from_secs(10);

/// Root of the registry file.
#[derive(Clone, Debug, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct IssuerRegistryConfig {
    /// Schema version; must equal [`ISSUER_REGISTRY_SCHEMA_VERSION`].
    pub version: u32,
    /// Trusted clusters. An empty list trusts nobody (every projected token
    /// is refused as `unknown_issuer`).
    #[serde(default)]
    pub clusters: Vec<TrustedClusterConfig>,
}

/// One trusted cluster and its identity issuer.
#[derive(Clone, Debug, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct TrustedClusterConfig {
    /// Cluster ID; the first segment of every pool ID from this issuer.
    /// Must not contain `/`.
    pub cluster_id: String,
    /// Region attribute used by placement.
    pub region: String,
    /// Free-form scope attributes (for example `ec`), passed through to the
    /// pool principal.
    #[serde(default)]
    pub scopes: BTreeMap<String, String>,
    /// Exact `iss` claim value of this cluster's tokens.
    pub issuer: String,
    /// Where verification keys come from.
    pub jwks: JwksSourceConfig,
    /// Accepted audiences per surface.
    #[serde(default)]
    pub audiences: AudienceConfig,
    /// Longest accepted `exp - iat` in seconds (PSA-02: short-lived only).
    #[serde(default = "default_max_token_lifetime_secs")]
    pub max_token_lifetime_secs: u64,
    /// Pool namespaces and their identities.
    #[serde(default)]
    pub namespaces: Vec<NamespaceConfig>,
    /// Identities allowed to send inference requests (D-SEC-01).
    #[serde(default)]
    pub ingress_callers: Vec<IngressCallerConfig>,
}

/// JWKS source: exactly one of `url` or `pinned`.
#[derive(Clone, Debug, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct JwksSourceConfig {
    /// HTTPS URL of the issuer's JWKS document, fetched in the background.
    /// `http` is accepted only for loopback hosts (tests, local stacks).
    #[serde(default)]
    pub url: Option<String>,
    /// Inline JWKS document (`{"keys": [...]}`), for issuers Stargate cannot
    /// reach. Pinned keys never expire; rotate them by editing the registry.
    #[serde(default)]
    pub pinned: Option<serde_json::Value>,
    /// Extra PEM CA bundle trusted when fetching `url`.
    #[serde(default)]
    pub ca_cert_path: Option<PathBuf>,
    /// Seconds between background refreshes of `url`.
    #[serde(default = "default_refresh_interval_secs")]
    pub refresh_interval_secs: u64,
    /// Seconds fetched keys remain usable after the last successful fetch;
    /// bounds how long verification continues through an issuer outage
    /// (PSA-07).
    #[serde(default = "default_max_key_age_secs")]
    pub max_key_age_secs: u64,
}

/// Accepted `aud` values per surface. The two lists must be disjoint, so a
/// token minted for only one surface is not accepted on the other (PSA-02).
/// A token whose `aud` names both surfaces is accepted on both; issuers mint
/// one audience per token.
#[derive(Clone, Debug, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct AudienceConfig {
    /// Audiences accepted on pool connections.
    #[serde(default = "default_pool_audiences")]
    pub pool: Vec<String>,
    /// Audiences accepted on the inference ingress.
    #[serde(default = "default_upstream_audiences")]
    pub upstream: Vec<String>,
}

impl Default for AudienceConfig {
    fn default() -> Self {
        Self {
            pool: default_pool_audiences(),
            upstream: default_upstream_audiences(),
        }
    }
}

/// One namespace of pools.
#[derive(Clone, Debug, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct NamespaceConfig {
    /// Kubernetes namespace.
    pub name: String,
    /// Models pools here may announce (D-SEC-07). Absent allows none;
    /// `["*"]` allows all.
    #[serde(default)]
    pub models: Option<Vec<String>>,
    /// Routing keys pools here may serve (D-SEC-07). Absent allows none;
    /// `["*"]` allows all; `""` is unscoped traffic, matching an
    /// `AuthLlmWorker` response with an empty routing key.
    #[serde(default)]
    pub routing_keys: Option<Vec<String>>,
    /// Service accounts that are pools, with their rights.
    #[serde(default)]
    pub identities: Vec<IdentityConfig>,
}

/// One pool service account.
#[derive(Clone, Debug, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct IdentityConfig {
    /// Service account name.
    pub service_account: String,
    /// Rights granted; at least one.
    pub rights: BTreeSet<PoolRight>,
    /// The pool this identity publishes for, when it is a pool relay's (SDD 3.6, D-PRL-09): the
    /// service account of the pool's proxies, in the same cluster and namespace. The identity's
    /// pool ID is then `<cluster>/<namespace>/<publishes_for>`, the proxies' pool, and only it
    /// may open the pool's control stream (wire protocol 4). It must hold `publish` and nothing
    /// else, and name a service account listed in the same namespace with `serve` that is not
    /// itself a relay. Absent: the identity is its own pool, as before (an entry without it
    /// keeps its meaning, so registries written before protocol 4 still parse).
    #[serde(default)]
    pub publishes_for: Option<String>,
}

/// A separately grantable pool right (D-SEC-05, PSA-10). Neither right
/// grants access to the operator API.
#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[serde(rename_all = "snake_case")]
pub enum PoolRight {
    /// Accept requests over a tunnel.
    Serve,
    /// Announce state (registration, models, load).
    Publish,
}

impl PoolRight {
    /// Stable label.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Serve => "serve",
            Self::Publish => "publish",
        }
    }
}

/// One identity allowed to call the inference ingress.
#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct IngressCallerConfig {
    /// Kubernetes namespace of the caller.
    pub namespace: String,
    /// Service account of the caller.
    pub service_account: String,
}

fn default_max_token_lifetime_secs() -> u64 {
    DEFAULT_MAX_TOKEN_LIFETIME.as_secs()
}
fn default_refresh_interval_secs() -> u64 {
    DEFAULT_JWKS_REFRESH_INTERVAL.as_secs()
}
fn default_max_key_age_secs() -> u64 {
    DEFAULT_JWKS_MAX_KEY_AGE.as_secs()
}
fn default_pool_audiences() -> Vec<String> {
    vec![DEFAULT_POOL_AUDIENCE.to_string()]
}
fn default_upstream_audiences() -> Vec<String> {
    vec![DEFAULT_UPSTREAM_AUDIENCE.to_string()]
}

/// Extra checks a registry must pass beyond its schema.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RegistryPolicy {
    /// Reject `http` JWKS URLs, even on loopback (the production
    /// configuration check, D-SEC-06). Applied on load and on every reload.
    pub require_https_jwks: bool,
}

impl IssuerRegistryConfig {
    /// Parses YAML or JSON text and validates it.
    pub fn parse(text: &str) -> Result<Self> {
        Self::parse_with(text, RegistryPolicy::default())
    }

    /// Parses YAML or JSON text and validates it under `policy`.
    pub fn parse_with(text: &str, policy: RegistryPolicy) -> Result<Self> {
        let config: Self =
            serde_yaml_ng::from_str(text).context("issuer registry is not valid YAML/JSON")?;
        config.validate()?;
        config.check_policy(policy)?;
        Ok(config)
    }

    /// Checks `policy`. The URL scheme is compared after parsing, so case
    /// does not matter.
    // D-SEC-06 (SRD PSA-04): production rejects plaintext JWKS URLs on load and reload.
    pub fn check_policy(&self, policy: RegistryPolicy) -> Result<()> {
        if !policy.require_https_jwks {
            return Ok(());
        }
        for cluster in &self.clusters {
            if let Some(url) = &cluster.jwks.url {
                let scheme = url::Url::parse(url)
                    .map(|url| url.scheme().to_string())
                    .unwrap_or_default();
                ensure!(
                    scheme == "https",
                    "cluster {:?}: production configuration requires an https jwks.url",
                    cluster.cluster_id
                );
            }
        }
        Ok(())
    }

    /// Checks every invariant the verifier relies on. A config that passes
    /// can be compiled without further errors.
    pub fn validate(&self) -> Result<()> {
        ensure!(
            self.version == ISSUER_REGISTRY_SCHEMA_VERSION,
            "unsupported issuer registry version {} (expected {ISSUER_REGISTRY_SCHEMA_VERSION})",
            self.version
        );
        let mut cluster_ids = BTreeSet::new();
        let mut issuers = BTreeSet::new();
        for cluster in &self.clusters {
            let id = &cluster.cluster_id;
            ensure!(!id.trim().is_empty(), "cluster_id must not be empty");
            ensure!(
                !id.contains('/'),
                "cluster_id {id:?} must not contain '/' (pool IDs are <cluster>/<namespace>/<sa>)"
            );
            ensure!(
                cluster_ids.insert(id.clone()),
                "duplicate cluster_id {id:?}"
            );
            ensure!(
                !cluster.issuer.trim().is_empty(),
                "cluster {id:?}: issuer must not be empty"
            );
            ensure!(
                issuers.insert(cluster.issuer.clone()),
                "cluster {id:?}: issuer {:?} is listed twice",
                cluster.issuer
            );
            ensure!(
                !cluster.region.trim().is_empty(),
                "cluster {id:?}: region must not be empty"
            );
            ensure!(
                cluster.max_token_lifetime_secs > 0,
                "cluster {id:?}: max_token_lifetime_secs must be > 0"
            );
            validate_jwks_source(id, &cluster.jwks)?;
            validate_audiences(id, &cluster.audiences)?;
            let mut namespaces = BTreeSet::new();
            for namespace in &cluster.namespaces {
                ensure!(
                    !namespace.name.is_empty(),
                    "cluster {id:?}: namespace name must not be empty"
                );
                ensure!(
                    namespaces.insert(namespace.name.as_str()),
                    "cluster {id:?}: duplicate namespace {:?}",
                    namespace.name
                );
                validate_namespace(id, namespace)?;
            }
            for caller in &cluster.ingress_callers {
                ensure!(
                    is_dns1123_name(&caller.namespace, 63)
                        && is_dns1123_name(&caller.service_account, 253),
                    "cluster {id:?}: ingress caller needs valid namespace and service_account names"
                );
            }
        }
        Ok(())
    }
}

fn validate_jwks_source(cluster_id: &str, jwks: &JwksSourceConfig) -> Result<()> {
    match (&jwks.url, &jwks.pinned) {
        (Some(_), Some(_)) => {
            bail!("cluster {cluster_id:?}: jwks must set exactly one of url or pinned, not both")
        }
        (None, None) => bail!("cluster {cluster_id:?}: jwks must set url or pinned"),
        (Some(url), None) => {
            let parsed = url::Url::parse(url)
                .with_context(|| format!("cluster {cluster_id:?}: jwks.url {url:?} is invalid"))?;
            let loopback = match parsed.host() {
                Some(url::Host::Domain(domain)) => domain == "localhost",
                Some(url::Host::Ipv4(ip)) => ip.is_loopback(),
                Some(url::Host::Ipv6(ip)) => ip.is_loopback(),
                None => false,
            };
            ensure!(
                parsed.scheme() == "https" || (parsed.scheme() == "http" && loopback),
                "cluster {cluster_id:?}: jwks.url must be https (http only for loopback)"
            );
            ensure!(
                jwks.refresh_interval_secs > 0,
                "cluster {cluster_id:?}: jwks.refresh_interval_secs must be > 0"
            );
            ensure!(
                jwks.max_key_age_secs >= jwks.refresh_interval_secs,
                "cluster {cluster_id:?}: jwks.max_key_age_secs must be >= refresh_interval_secs"
            );
        }
        (None, Some(document)) => {
            let keys =
                super::jwks::parse_jwks_document(&document.to_string()).with_context(|| {
                    format!("cluster {cluster_id:?}: jwks.pinned is not a usable JWKS")
                })?;
            ensure!(
                !keys.is_empty(),
                "cluster {cluster_id:?}: jwks.pinned has no usable RSA or EC signing key"
            );
        }
    }
    Ok(())
}

fn validate_audiences(cluster_id: &str, audiences: &AudienceConfig) -> Result<()> {
    ensure!(
        !audiences.pool.is_empty() && audiences.pool.iter().all(|aud| !aud.is_empty()),
        "cluster {cluster_id:?}: audiences.pool must list at least one non-empty audience"
    );
    ensure!(
        audiences.upstream.iter().all(|aud| !aud.is_empty()),
        "cluster {cluster_id:?}: audiences.upstream entries must be non-empty"
    );
    if let Some(shared) = audiences
        .pool
        .iter()
        .find(|aud| audiences.upstream.contains(aud))
    {
        bail!(
            "cluster {cluster_id:?}: audience {shared:?} is accepted for both pools and the \
             ingress; the lists must be disjoint"
        );
    }
    Ok(())
}

/// Whether `name` is a DNS-1123 subdomain of at most `max_len` bytes, the
/// form Kubernetes enforces for namespaces (63) and service accounts (253).
fn is_dns1123_name(name: &str, max_len: usize) -> bool {
    let bytes = name.as_bytes();
    !bytes.is_empty()
        && bytes.len() <= max_len
        && bytes
            .iter()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-' || *b == b'.')
        && bytes[0].is_ascii_alphanumeric()
        && bytes[bytes.len() - 1].is_ascii_alphanumeric()
}

fn validate_allowlist(
    cluster_id: &str,
    namespace: &str,
    field: &str,
    list: Option<&Vec<String>>,
    allow_empty_entry: bool,
) -> Result<()> {
    let Some(list) = list else {
        return Ok(());
    };
    for entry in list {
        ensure!(
            entry.trim() == entry,
            "cluster {cluster_id:?} namespace {namespace:?}: {field} entry {entry:?} has surrounding whitespace"
        );
        ensure!(
            allow_empty_entry || !entry.is_empty(),
            "cluster {cluster_id:?} namespace {namespace:?}: {field} entries must be non-empty"
        );
    }
    ensure!(
        !list.iter().any(|entry| entry == AllowList::WILDCARD) || list.len() == 1,
        "cluster {cluster_id:?} namespace {namespace:?}: {field} \"*\" must be the only entry"
    );
    Ok(())
}

fn validate_namespace(cluster_id: &str, namespace: &NamespaceConfig) -> Result<()> {
    let name = &namespace.name;
    ensure!(
        is_dns1123_name(name, 63),
        "cluster {cluster_id:?}: namespace {name:?} is not a valid Kubernetes namespace name"
    );
    validate_allowlist(cluster_id, name, "models", namespace.models.as_ref(), false)?;
    validate_allowlist(
        cluster_id,
        name,
        "routing_keys",
        namespace.routing_keys.as_ref(),
        true,
    )?;
    let mut accounts = BTreeSet::new();
    for identity in &namespace.identities {
        ensure!(
            is_dns1123_name(&identity.service_account, 253),
            "cluster {cluster_id:?} namespace {name:?}: service_account {:?} is not a valid Kubernetes name",
            identity.service_account
        );
        ensure!(
            accounts.insert(identity.service_account.as_str()),
            "cluster {cluster_id:?} namespace {name:?}: duplicate service_account {:?}",
            identity.service_account
        );
        ensure!(
            !identity.rights.is_empty(),
            "cluster {cluster_id:?} namespace {name:?} service_account {:?}: rights must not be empty",
            identity.service_account
        );
    }
    for identity in &namespace.identities {
        validate_publishes_for(cluster_id, namespace, identity)?;
    }
    Ok(())
}

// D-SEC-05 (SRD PSA-08, PSA-10), D-PRL-09 (SRD PSA-10): a relay identity publishes for one pool
// of its own namespace and holds nothing but `publish`; the pool's proxies hold `serve`.
fn validate_publishes_for(
    cluster_id: &str,
    namespace: &NamespaceConfig,
    identity: &IdentityConfig,
) -> Result<()> {
    let Some(pool) = &identity.publishes_for else {
        return Ok(());
    };
    let name = &namespace.name;
    let account = &identity.service_account;
    ensure!(
        is_dns1123_name(pool, 253),
        "cluster {cluster_id:?} namespace {name:?} service_account {account:?}: publishes_for {pool:?} is not a valid Kubernetes name"
    );
    ensure!(
        identity.rights == BTreeSet::from([PoolRight::Publish]),
        "cluster {cluster_id:?} namespace {name:?} service_account {account:?}: an identity with publishes_for (a pool relay) must hold exactly [publish]"
    );
    let target = namespace
        .identities
        .iter()
        .find(|candidate| candidate.service_account == *pool);
    ensure!(
        target.is_some_and(|target| {
            target.rights.contains(&PoolRight::Serve) && target.publishes_for.is_none()
        }),
        "cluster {cluster_id:?} namespace {name:?} service_account {account:?}: publishes_for {pool:?} must name a service account of the same namespace that holds serve and has no publishes_for"
    );
    Ok(())
}

/// A validated registry with lookup indexes, immutable once built.
#[derive(Debug)]
pub struct RegistrySnapshot {
    /// Monotonic counter of applied configurations in this process (1 for
    /// the first). Pool principals record it for audit.
    pub revision: u64,
    /// Hash of the file contents this snapshot was built from.
    pub content_hash: u64,
    clusters_by_issuer: HashMap<String, Arc<TrustedCluster>>,
    /// The same clusters by `cluster_id` (unique, checked by `validate`).
    clusters_by_id: HashMap<String, Arc<TrustedCluster>>,
}

impl RegistrySnapshot {
    /// Builds a snapshot from a validated config.
    pub fn build(config: &IssuerRegistryConfig, revision: u64, content_hash: u64) -> Self {
        let clusters: Vec<_> = config
            .clusters
            .iter()
            .map(|cluster| Arc::new(TrustedCluster::from_config(cluster)))
            .collect();
        let clusters_by_issuer = clusters
            .iter()
            .map(|cluster| (cluster.config.issuer.clone(), cluster.clone()))
            .collect();
        let clusters_by_id = clusters
            .into_iter()
            .map(|cluster| (cluster.config.cluster_id.clone(), cluster))
            .collect();
        Self {
            revision,
            content_hash,
            clusters_by_issuer,
            clusters_by_id,
        }
    }

    /// The trusted cluster whose issuer is exactly `issuer`.
    pub fn cluster_for_issuer(&self, issuer: &str) -> Option<&Arc<TrustedCluster>> {
        self.clusters_by_issuer.get(issuer)
    }

    /// The trusted cluster whose `cluster_id` is exactly `cluster_id`.
    // D-SG-10 (SRD SEL-02, UC-5): where a pool's scope attributes are looked up.
    pub fn cluster(&self, cluster_id: &str) -> Option<&Arc<TrustedCluster>> {
        self.clusters_by_id.get(cluster_id)
    }

    /// How many clusters serve at least one routing scope: some `scopes` attribute is `"true"`
    /// (without case). With routing scope enforcement on, zero means every request is refused.
    // D-SG-10 (SRD SEL-02, UC-5): the guard against enforcing scopes no cluster serves.
    pub fn routing_scoped_clusters(&self) -> usize {
        self.clusters_by_id
            .values()
            .filter(|cluster| {
                cluster
                    .config
                    .scopes
                    .values()
                    .any(|value| value.eq_ignore_ascii_case("true"))
            })
            .count()
    }

    /// Every trusted cluster.
    pub fn clusters(&self) -> impl Iterator<Item = &Arc<TrustedCluster>> {
        self.clusters_by_issuer.values()
    }
}

/// One trusted cluster with indexed namespaces.
#[derive(Debug)]
pub struct TrustedCluster {
    /// The entry as configured.
    pub config: TrustedClusterConfig,
    namespaces: HashMap<String, NamespacePolicy>,
    ingress_callers: BTreeSet<(String, String)>,
}

/// A compiled allowlist (D-SEC-07). Fails closed: an absent list compiles to
/// `Only` of nothing.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AllowList {
    /// `["*"]`: everything is allowed.
    All,
    /// Exactly these entries are allowed.
    Only(BTreeSet<String>),
}

impl AllowList {
    /// The entry that allows everything.
    pub const WILDCARD: &'static str = "*";

    /// Compiles a configured list (`None` allows nothing).
    pub fn from_config(list: Option<&Vec<String>>) -> Self {
        match list {
            Some(list) if list.iter().any(|entry| entry == Self::WILDCARD) => Self::All,
            Some(list) => Self::Only(list.iter().cloned().collect()),
            None => Self::Only(BTreeSet::new()),
        }
    }

    /// Whether `value` is allowed.
    pub fn allows(&self, value: &str) -> bool {
        match self {
            Self::All => true,
            Self::Only(entries) => entries.contains(value),
        }
    }

    /// The only allowed entry, when the list names exactly one.
    pub fn single(&self) -> Option<&str> {
        match self {
            Self::Only(entries) if entries.len() == 1 => entries.iter().next().map(String::as_str),
            _ => None,
        }
    }

    /// Whether nothing is allowed.
    pub fn is_empty(&self) -> bool {
        matches!(self, Self::Only(entries) if entries.is_empty())
    }
}

/// Compiled namespace policy.
#[derive(Clone, Debug)]
pub struct NamespacePolicy {
    /// Allowed models.
    pub models: Arc<AllowList>,
    /// Allowed routing keys; `""` is unscoped traffic.
    pub routing_keys: Arc<AllowList>,
    /// Rights and pool mapping per service account.
    pub identities: HashMap<String, IdentityPolicy>,
}

/// One compiled identity entry (D-SEC-05).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IdentityPolicy {
    /// Rights granted.
    pub rights: BTreeSet<PoolRight>,
    /// For a pool relay's identity, the service account of the pool it publishes for (same
    /// cluster and namespace); `None` when the identity is its own pool (D-PRL-09).
    pub publishes_for: Option<String>,
}

impl TrustedCluster {
    fn from_config(config: &TrustedClusterConfig) -> Self {
        let namespaces = config
            .namespaces
            .iter()
            .map(|namespace| {
                (
                    namespace.name.clone(),
                    NamespacePolicy {
                        models: Arc::new(AllowList::from_config(namespace.models.as_ref())),
                        routing_keys: Arc::new(AllowList::from_config(
                            namespace.routing_keys.as_ref(),
                        )),
                        identities: namespace
                            .identities
                            .iter()
                            .map(|identity| {
                                (
                                    identity.service_account.clone(),
                                    IdentityPolicy {
                                        rights: identity.rights.clone(),
                                        publishes_for: identity.publishes_for.clone(),
                                    },
                                )
                            })
                            .collect(),
                    },
                )
            })
            .collect();
        let ingress_callers = config
            .ingress_callers
            .iter()
            .map(|caller| (caller.namespace.clone(), caller.service_account.clone()))
            .collect();
        Self {
            config: config.clone(),
            namespaces,
            ingress_callers,
        }
    }

    /// Policy for a namespace, if declared.
    pub fn namespace(&self, name: &str) -> Option<&NamespacePolicy> {
        self.namespaces.get(name)
    }

    /// Whether `namespace/service_account` may call the inference ingress.
    pub fn is_ingress_caller(&self, namespace: &str, service_account: &str) -> bool {
        self.ingress_callers
            .contains(&(namespace.to_string(), service_account.to_string()))
    }
}

/// Outcome of one registry reload attempt.
#[derive(Debug, PartialEq, Eq)]
pub enum ReloadOutcome {
    /// File contents did not change.
    Unchanged,
    /// A new valid configuration is in force.
    Applied {
        /// Revision of the new snapshot.
        revision: u64,
    },
    /// The file was unreadable or invalid; the previous configuration stays.
    Rejected,
}

/// Live issuer registry backed by a file.
///
/// Readers take the current snapshot with [`IssuerRegistry::snapshot`], an
/// `Arc` clone with no I/O; subscribers (the JWKS cache) watch for changes
/// with [`IssuerRegistry::subscribe`].
// D-SEC-04 (SRD PSA-03): declared trusted issuers.
// D-SG-19 (SRD SVC-02): reloaded without restart.
#[derive(Debug)]
pub struct IssuerRegistry {
    path: Option<PathBuf>,
    policy: RegistryPolicy,
    tx: watch::Sender<Arc<RegistrySnapshot>>,
    next_revision: AtomicU64,
    rejected_reloads: AtomicU64,
}

impl IssuerRegistry {
    /// Loads and validates `path`. Fails if the initial file is invalid:
    /// there is no last valid configuration to fall back to at startup.
    pub fn load(path: impl Into<PathBuf>) -> Result<Arc<Self>> {
        Self::load_with(path, RegistryPolicy::default())
    }

    /// Like [`IssuerRegistry::load`], enforcing `policy` on load and on
    /// every reload.
    pub fn load_with(path: impl Into<PathBuf>, policy: RegistryPolicy) -> Result<Arc<Self>> {
        let path = path.into();
        let text = std::fs::read_to_string(&path)
            .with_context(|| format!("failed to read issuer registry {}", path.display()))?;
        let config = IssuerRegistryConfig::parse_with(&text, policy)
            .with_context(|| format!("invalid issuer registry {}", path.display()))?;
        let registry = Self::with_snapshot(
            Some(path),
            policy,
            RegistrySnapshot::build(&config, 1, content_hash(&text)),
        );
        info!(
            path = %registry.path.as_deref().map(Path::display).map(|p| p.to_string()).unwrap_or_default(),
            clusters = config.clusters.len(),
            "issuer registry loaded"
        );
        Ok(registry)
    }

    /// A fixed registry with no backing file, for tests and embedding.
    pub fn from_config(config: &IssuerRegistryConfig) -> Result<Arc<Self>> {
        config.validate()?;
        Ok(Self::with_snapshot(
            None,
            RegistryPolicy::default(),
            RegistrySnapshot::build(config, 1, 0),
        ))
    }

    fn with_snapshot(
        path: Option<PathBuf>,
        policy: RegistryPolicy,
        snapshot: RegistrySnapshot,
    ) -> Arc<Self> {
        let (tx, _rx) = watch::channel(Arc::new(snapshot));
        Arc::new(Self {
            path,
            policy,
            tx,
            next_revision: AtomicU64::new(2),
            rejected_reloads: AtomicU64::new(0),
        })
    }

    /// The configuration in force.
    pub fn snapshot(&self) -> Arc<RegistrySnapshot> {
        self.tx.borrow().clone()
    }

    /// A receiver that observes every applied configuration.
    pub fn subscribe(&self) -> watch::Receiver<Arc<RegistrySnapshot>> {
        self.tx.subscribe()
    }

    /// Number of reloads rejected since startup.
    pub fn rejected_reloads(&self) -> u64 {
        self.rejected_reloads.load(Ordering::Relaxed)
    }

    /// Re-reads the file and applies it if it changed and is valid.
    // D-SG-19 (SRD SVC-02): an invalid change keeps the last valid configuration.
    pub fn reload(&self) -> ReloadOutcome {
        let Some(path) = &self.path else {
            return ReloadOutcome::Unchanged;
        };
        let text = match std::fs::read_to_string(path) {
            Ok(text) => text,
            Err(error) => {
                return self.reject(path, &anyhow::Error::new(error).context("read failed"));
            }
        };
        self.apply_text(path, &text)
    }

    fn apply_text(&self, path: &Path, text: &str) -> ReloadOutcome {
        let hash = content_hash(text);
        if hash == self.tx.borrow().content_hash {
            return ReloadOutcome::Unchanged;
        }
        match IssuerRegistryConfig::parse_with(text, self.policy) {
            Ok(config) => {
                let revision = self.next_revision.fetch_add(1, Ordering::Relaxed);
                self.tx
                    .send_replace(Arc::new(RegistrySnapshot::build(&config, revision, hash)));
                info!(
                    path = %path.display(),
                    revision,
                    clusters = config.clusters.len(),
                    "issuer registry reloaded"
                );
                ReloadOutcome::Applied { revision }
            }
            Err(error) => self.reject(path, &error),
        }
    }

    fn reject(&self, path: &Path, error: &anyhow::Error) -> ReloadOutcome {
        self.rejected_reloads.fetch_add(1, Ordering::Relaxed);
        warn!(
            path = %path.display(),
            error = format!("{error:#}"),
            revision = self.tx.borrow().revision,
            "issuer registry reload rejected; keeping last valid configuration"
        );
        ReloadOutcome::Rejected
    }

    /// Polls the file every `interval` until the registry is dropped.
    pub fn spawn_reload_task(self: &Arc<Self>, interval: Duration) {
        if self.path.is_none() {
            return;
        }
        let registry = Arc::downgrade(self);
        tokio::spawn(async move {
            let mut ticker = tokio::time::interval(interval);
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            ticker.tick().await;
            loop {
                ticker.tick().await;
                let Some(registry) = registry.upgrade() else {
                    return;
                };
                // File reads are small and infrequent; run them off the
                // async workers anyway so a slow volume cannot stall them.
                let _ = tokio::task::spawn_blocking(move || registry.reload()).await;
            }
        });
    }
}

fn content_hash(text: &str) -> u64 {
    let mut hasher = std::collections::hash_map::DefaultHasher::new();
    text.hash(&mut hasher);
    hasher.finish()
}

#[cfg(test)]
mod tests {
    use super::*;

    const PINNED_EC: &str = r#"{"keys":[{"kty":"EC","crv":"P-256","kid":"k1","alg":"ES256",
        "x":"f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU",
        "y":"x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0"}]}"#;

    fn config_text(extra_namespace: &str) -> String {
        format!(
            r#"
version: 1
clusters:
  - cluster_id: c1
    region: us-east-1
    issuer: https://issuer.c1
    jwks:
      pinned: {PINNED_EC}
    namespaces:
      - name: team-a
        identities:
          - service_account: pool
            rights: [serve, publish]
{extra_namespace}
"#
        )
    }

    #[test]
    fn parses_yaml_and_json() {
        let yaml = IssuerRegistryConfig::parse(&config_text("")).unwrap();
        assert_eq!(yaml.clusters[0].audiences.pool, vec!["stargate"]);
        assert_eq!(
            yaml.clusters[0].audiences.upstream,
            vec!["stargate-ingress"]
        );
        let json = format!(
            r#"{{"version":1,"clusters":[{{"cluster_id":"c1","region":"r","issuer":"https://i",
            "jwks":{{"pinned":{PINNED_EC}}}}}]}}"#
        );
        IssuerRegistryConfig::parse(&json).unwrap();
    }

    #[test]
    fn rejects_invalid_configs() {
        for (text, expected) in [
            ("version: 2\n", "unsupported issuer registry version"),
            (
                "version: 1\nclusters:\n  - cluster_id: a/b\n    region: r\n    issuer: i\n    jwks: {url: 'https://x'}\n",
                "must not contain '/'",
            ),
            (
                "version: 1\nclusters:\n  - cluster_id: a\n    region: r\n    issuer: i\n    jwks: {url: 'http://example.com/k'}\n",
                "must be https",
            ),
            (
                "version: 1\nclusters:\n  - cluster_id: a\n    region: r\n    issuer: i\n    jwks: {}\n",
                "must set url or pinned",
            ),
            (
                "version: 1\nclusters:\n  - cluster_id: a\n    region: r\n    issuer: i\n    jwks: {url: 'https://x'}\n    audiences: {pool: [x], upstream: [x]}\n",
                "disjoint",
            ),
            (
                "version: 1\nclusters:\n  - cluster_id: a\n    region: r\n    issuer: i\n    jwks: {url: 'https://x'}\n    bogus: 1\n",
                "not valid YAML",
            ),
        ] {
            let error = IssuerRegistryConfig::parse(text).expect_err(text);
            assert!(
                format!("{error:#}").contains(expected),
                "{text}: unexpected error {error:#}"
            );
        }
    }

    // D-SEC-07 (SRD PSA-11): allowlists fail closed; "*" is explicit.
    #[test]
    fn allowlists_fail_closed_and_wildcard_is_explicit() {
        let absent = AllowList::from_config(None);
        assert!(absent.is_empty() && !absent.allows("m"));
        let all = AllowList::from_config(Some(&vec!["*".to_string()]));
        assert!(all.allows("anything") && all.single().is_none());
        let one = AllowList::from_config(Some(&vec!["".to_string()]));
        assert_eq!(one.single(), Some(""));
        assert!(one.allows("") && !one.allows("k"));
    }

    #[test]
    fn rejects_bad_names_and_mixed_wildcards() {
        let base = "version: 1\nclusters:\n  - cluster_id: a\n    region: r\n    issuer: i\n    jwks: {url: 'https://x'}\n    namespaces:\n";
        for (namespace, expected) in [
            (
                "      - name: Team_A\n",
                "not a valid Kubernetes namespace name",
            ),
            (
                "      - name: team-a\n        identities:\n          - service_account: a/b\n            rights: [serve]\n",
                "not a valid Kubernetes name",
            ),
            (
                "      - name: team-a\n        models: ['*', m]\n",
                "must be the only entry",
            ),
            (
                "      - name: team-a\n        models: ['']\n",
                "entries must be non-empty",
            ),
        ] {
            let text = format!("{base}{namespace}");
            let error = IssuerRegistryConfig::parse(&text).expect_err(&text);
            assert!(
                format!("{error:#}").contains(expected),
                "{text}: unexpected error {error:#}"
            );
        }
        IssuerRegistryConfig::parse(&format!(
            "{base}      - name: team-a\n        routing_keys: ['']\n"
        ))
        .expect("empty routing key means unscoped");
    }

    // D-SEC-05 (SRD PSA-08, PSA-10), D-PRL-09 (SRD PSA-10): a relay identity's `publishes_for`
    // names a serving account of its own namespace and the relay holds only `publish`; an entry
    // without it keeps its earlier meaning.
    #[test]
    fn publishes_for_maps_a_relay_to_a_pool_of_its_namespace() {
        let base = "version: 1\nclusters:\n  - cluster_id: a\n    region: r\n    issuer: i\n    jwks: {url: 'https://x'}\n    namespaces:\n      - name: team-a\n        identities:\n          - service_account: proxy\n            rights: [serve]\n          - service_account: both\n            rights: [serve, publish]\n";
        let relay = |rights: &str, target: &str| {
            format!(
                "{base}          - service_account: relay\n            rights: {rights}\n            publishes_for: {target}\n"
            )
        };
        let config = IssuerRegistryConfig::parse(&relay("[publish]", "proxy")).unwrap();
        let identities = &config.clusters[0].namespaces[0].identities;
        assert_eq!(identities[2].publishes_for.as_deref(), Some("proxy"));
        assert_eq!(identities[0].publishes_for, None, "absent: its own pool");
        let cluster = TrustedCluster::from_config(&config.clusters[0]);
        let policy = cluster.namespace("team-a").unwrap();
        assert_eq!(
            policy.identities["relay"],
            IdentityPolicy {
                rights: [PoolRight::Publish].into(),
                publishes_for: Some("proxy".to_owned()),
            }
        );
        IssuerRegistryConfig::parse(&relay("[publish]", "both"))
            .expect("the proxies' account may also hold publish (registries before protocol 4)");
        IssuerRegistryConfig::parse(base).expect("registries without publishes_for still parse");
        for (text, expected) in [
            (
                relay("[serve, publish]", "proxy"),
                "must hold exactly [publish]",
            ),
            (relay("[serve]", "proxy"), "must hold exactly [publish]"),
            (
                relay("[publish]", "missing"),
                "must name a service account of the same namespace",
            ),
            (
                relay("[publish]", "relay"),
                "must name a service account of the same namespace",
            ),
            (relay("[publish]", "Proxy_1"), "not a valid Kubernetes name"),
            (
                format!(
                    "{}          - service_account: relay2\n            rights: [publish]\n            publishes_for: relay\n",
                    relay("[publish]", "proxy")
                ),
                "must name a service account of the same namespace",
            ),
        ] {
            let error = IssuerRegistryConfig::parse(&text).expect_err(&text);
            assert!(
                format!("{error:#}").contains(expected),
                "{text}: unexpected error {error:#}"
            );
        }
    }

    #[test]
    fn loopback_http_jwks_is_allowed() {
        IssuerRegistryConfig::parse(
            "version: 1\nclusters:\n  - cluster_id: a\n    region: r\n    issuer: i\n    jwks: {url: 'http://127.0.0.1:9/k'}\n",
        )
        .unwrap();
    }

    // D-SG-19 (SRD SVC-02): reload applies valid changes and keeps the last
    // valid configuration when a change is invalid.
    #[test]
    fn reload_keeps_last_valid_configuration() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("registry.yaml");
        std::fs::write(&path, config_text("")).unwrap();
        let registry = IssuerRegistry::load(&path).unwrap();
        assert_eq!(registry.snapshot().revision, 1);
        assert_eq!(registry.reload(), ReloadOutcome::Unchanged);

        std::fs::write(&path, "version: 1\nclusters: [ this is not valid").unwrap();
        assert_eq!(registry.reload(), ReloadOutcome::Rejected);
        assert_eq!(registry.rejected_reloads(), 1);
        let snapshot = registry.snapshot();
        assert_eq!(snapshot.revision, 1);
        assert!(snapshot.cluster_for_issuer("https://issuer.c1").is_some());

        std::fs::remove_file(&path).unwrap();
        assert_eq!(registry.reload(), ReloadOutcome::Rejected);
        assert_eq!(registry.snapshot().revision, 1);

        let added = "      - name: team-b\n        identities:\n          - service_account: pool\n            rights: [serve]\n";
        std::fs::write(&path, config_text(added)).unwrap();
        let rx = registry.subscribe();
        assert_eq!(registry.reload(), ReloadOutcome::Applied { revision: 2 });
        assert!(rx.has_changed().unwrap());
        let cluster = registry
            .snapshot()
            .cluster_for_issuer("https://issuer.c1")
            .cloned()
            .unwrap();
        assert!(cluster.namespace("team-b").is_some());
    }

    // D-SEC-06 (SRD PSA-04): the production policy rejects plaintext JWKS URLs
    // on load and on reload, whatever the scheme's case.
    #[test]
    fn production_policy_rejects_plaintext_jwks_on_load_and_reload() {
        let policy = RegistryPolicy {
            require_https_jwks: true,
        };
        let text = |url: &str| {
            format!(
                "version: 1\nclusters:\n  - cluster_id: a\n    region: r\n    issuer: i\n    jwks: {{url: '{url}'}}\n"
            )
        };
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("registry.yaml");
        std::fs::write(&path, text("HTTP://127.0.0.1:9/k")).unwrap();
        let error = IssuerRegistry::load_with(&path, policy).unwrap_err();
        assert!(
            format!("{error:#}").contains("requires an https"),
            "{error:#}"
        );
        assert!(
            IssuerRegistry::load(&path).is_ok(),
            "loopback http is fine outside production"
        );

        std::fs::write(&path, text("https://issuer.example/k")).unwrap();
        let registry = IssuerRegistry::load_with(&path, policy).unwrap();
        std::fs::write(&path, text("http://127.0.0.1:9/k")).unwrap();
        assert_eq!(registry.reload(), ReloadOutcome::Rejected);
        assert_eq!(
            registry
                .snapshot()
                .clusters()
                .next()
                .unwrap()
                .config
                .jwks
                .url
                .as_deref(),
            Some("https://issuer.example/k")
        );
    }

    #[test]
    fn load_fails_on_invalid_initial_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("registry.yaml");
        std::fs::write(&path, "version: 7\n").unwrap();
        assert!(IssuerRegistry::load(&path).is_err());
    }
}
