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

//! Cached issuer verification keys (JWKS).
//!
//! SDD 4.7, D-SEC-04 (SRD PSA-05, PSA-07): token verification reads keys
//! from this in-memory cache only, never from the network. A background task
//! per URL-sourced issuer refreshes the key set on a fixed period and retries
//! failures with capped exponential backoff and jitter. A failed refresh keeps
//! the previous keys, so while an issuer is unreachable Stargate keeps
//! verifying new connections from cached keys until they are older than the
//! issuer's `max_key_age_secs`; after that the issuer's tokens are refused as
//! `keys_unavailable` until a fetch succeeds. Pinned key sets come from the
//! registry file and never age out.
//!
//! A token naming an unknown `kid` (issuer key rotation) is refused, and it
//! wakes the issuer's refresh task early, rate-limited to one request per
//! [`MIN_ON_DEMAND_REFRESH_GAP`]. The pool retries its connection and
//! verifies once the new key is cached. This keeps PSA-05 (no remote call on
//! the connection path) at the cost of one refused attempt per rotation;
//! issuers publish new keys before signing with them, so a normal rotation is
//! picked up by the periodic refresh first.
//!
//! Only asymmetric signing keys are accepted: RSA (`RS256/384/512`,
//! `PS256/384/512`) and EC (`ES256` on P-256, `ES384` on P-384). Symmetric
//! (`oct`) and encryption (`use: enc`) keys are ignored, so an attacker cannot
//! steer verification onto an HMAC key. Keys carried in a token header
//! (`jwk`, `jku`, `x5u`) are never used.

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime};

use anyhow::{Context, Result, bail};
use jsonwebtoken::{Algorithm, DecodingKey};
use parking_lot::{Mutex, RwLock};
use rand::Rng;
use tokio::sync::Notify;
use tokio_util::sync::CancellationToken;
use tracing::{debug, info, warn};

use super::issuer_registry::{IssuerRegistry, JwksSourceConfig, RegistrySnapshot};
use super::refusal::AuthRefusalReason;

/// Shortest gap between two refreshes requested by unknown `kid` values.
pub const MIN_ON_DEMAND_REFRESH_GAP: Duration = Duration::from_secs(10);
/// First retry delay after a failed fetch; doubles per consecutive failure.
pub const INITIAL_FETCH_BACKOFF: Duration = Duration::from_secs(1);
/// Longest retry delay after failed fetches (also capped by the refresh
/// interval).
pub const MAX_FETCH_BACKOFF: Duration = Duration::from_secs(60);
/// Timeout for one JWKS HTTP fetch.
pub const JWKS_FETCH_TIMEOUT: Duration = Duration::from_secs(10);

/// Wall-clock source. Injected so tests can move time.
pub type Clock = Arc<dyn Fn() -> SystemTime + Send + Sync>;

/// The real wall clock.
pub fn system_clock() -> Clock {
    Arc::new(SystemTime::now)
}

/// Algorithms Stargate accepts for projected tokens, by key family.
const RSA_ALGORITHMS: [Algorithm; 6] = [
    Algorithm::RS256,
    Algorithm::RS384,
    Algorithm::RS512,
    Algorithm::PS256,
    Algorithm::PS384,
    Algorithm::PS512,
];

/// Every accepted token algorithm. Never HMAC, never `none`.
pub const ACCEPTED_ALGORITHMS: [Algorithm; 8] = [
    Algorithm::RS256,
    Algorithm::RS384,
    Algorithm::RS512,
    Algorithm::PS256,
    Algorithm::PS384,
    Algorithm::PS512,
    Algorithm::ES256,
    Algorithm::ES384,
];

/// One usable verification key.
#[derive(Clone)]
pub struct VerificationKey {
    /// `kid`, when the JWKS entry has one.
    pub kid: Option<String>,
    /// Token algorithms this key may verify.
    pub algorithms: Vec<Algorithm>,
    /// The key material.
    pub key: DecodingKey,
}

impl std::fmt::Debug for VerificationKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VerificationKey")
            .field("kid", &self.kid)
            .field("algorithms", &self.algorithms)
            .finish_non_exhaustive()
    }
}

/// Parses a JWKS document, keeping only asymmetric signing keys. Entries that
/// are malformed or unsupported are skipped, not fatal, so one new key type
/// at an issuer does not disable its other keys.
pub fn parse_jwks_document(text: &str) -> Result<Vec<VerificationKey>> {
    let document: serde_json::Value =
        serde_json::from_str(text).context("JWKS is not valid JSON")?;
    let Some(entries) = document.get("keys").and_then(|keys| keys.as_array()) else {
        bail!("JWKS has no \"keys\" array");
    };
    Ok(entries.iter().filter_map(parse_jwk).collect())
}

fn parse_jwk(entry: &serde_json::Value) -> Option<VerificationKey> {
    let field = |name: &str| entry.get(name).and_then(|value| value.as_str());
    if field("use").is_some_and(|usage| usage != "sig") {
        return None;
    }
    let declared_alg = match field("alg") {
        Some(alg) => Some(alg.parse::<Algorithm>().ok()?),
        None => None,
    };
    let (key, family_algorithms) = match field("kty")? {
        "RSA" => (
            DecodingKey::from_rsa_components(field("n")?, field("e")?).ok()?,
            RSA_ALGORITHMS.to_vec(),
        ),
        "EC" => {
            let alg = match field("crv")? {
                "P-256" => Algorithm::ES256,
                "P-384" => Algorithm::ES384,
                _ => return None,
            };
            (
                DecodingKey::from_ec_components(field("x")?, field("y")?).ok()?,
                vec![alg],
            )
        }
        _ => return None,
    };
    let algorithms = match declared_alg {
        Some(alg) if family_algorithms.contains(&alg) => vec![alg],
        Some(_) => return None,
        None => family_algorithms,
    };
    Some(VerificationKey {
        kid: field("kid").map(str::to_owned),
        algorithms,
        key,
    })
}

/// Where a URL-sourced key set is fetched from.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct JwksUrlSource {
    /// JWKS URL.
    pub url: String,
    /// Extra trusted CA bundle (PEM).
    pub ca_cert_path: Option<PathBuf>,
}

/// Fetches JWKS documents. The trait exists so tests can simulate issuers and
/// outages without a network.
#[async_trait::async_trait]
pub trait JwksFetcher: Send + Sync + 'static {
    /// Returns the JWKS document body.
    async fn fetch(&self, source: &JwksUrlSource) -> Result<String>;
}

/// HTTPS fetcher using the platform trust store plus an optional extra CA.
#[derive(Default)]
pub struct HttpJwksFetcher {
    clients: Mutex<HashMap<Option<PathBuf>, reqwest::Client>>,
}

impl HttpJwksFetcher {
    fn client(&self, ca_cert_path: Option<&PathBuf>) -> Result<reqwest::Client> {
        let key = ca_cert_path.cloned();
        if let Some(client) = self.clients.lock().get(&key) {
            return Ok(client.clone());
        }
        let mut builder = reqwest::Client::builder()
            .timeout(JWKS_FETCH_TIMEOUT)
            .redirect(reqwest::redirect::Policy::none());
        if let Some(path) = ca_cert_path {
            let pem = std::fs::read(path)
                .with_context(|| format!("failed to read JWKS CA bundle {}", path.display()))?;
            for cert in reqwest::Certificate::from_pem_bundle(&pem)
                .with_context(|| format!("invalid JWKS CA bundle {}", path.display()))?
            {
                builder = builder.add_root_certificate(cert);
            }
        }
        let client = builder
            .build()
            .context("failed to build JWKS HTTP client")?;
        self.clients.lock().insert(key, client.clone());
        Ok(client)
    }
}

#[async_trait::async_trait]
impl JwksFetcher for HttpJwksFetcher {
    async fn fetch(&self, source: &JwksUrlSource) -> Result<String> {
        let response = self
            .client(source.ca_cert_path.as_ref())?
            .get(&source.url)
            .header("accept", "application/json, application/jwk-set+json")
            .send()
            .await
            .context("JWKS request failed")?
            .error_for_status()
            .context("JWKS request returned an error status")?;
        response.text().await.context("failed to read JWKS body")
    }
}

#[derive(Debug)]
enum KeySource {
    Pinned,
    Url {
        source: JwksUrlSource,
        refresh_interval: Duration,
        max_key_age: Duration,
    },
}

#[derive(Debug)]
struct KeyState {
    keys: Arc<[VerificationKey]>,
    /// Last successful fetch; `None` for pinned keys and for URL sources
    /// that have never been fetched.
    fetched_at: Option<SystemTime>,
    attempts: u64,
    consecutive_failures: u32,
}

/// Keys and refresh state for one issuer.
#[derive(Debug)]
pub struct IssuerKeys {
    issuer: String,
    config: JwksSourceConfig,
    source: KeySource,
    state: RwLock<KeyState>,
    refresh: Notify,
    last_on_demand: Mutex<Option<Instant>>,
    cancel: CancellationToken,
}

impl Drop for IssuerKeys {
    fn drop(&mut self) {
        self.cancel.cancel();
    }
}

impl IssuerKeys {
    fn new(issuer: &str, config: &JwksSourceConfig) -> Self {
        let (source, keys) = match (&config.url, &config.pinned) {
            (Some(url), _) => (
                KeySource::Url {
                    source: JwksUrlSource {
                        url: url.clone(),
                        ca_cert_path: config.ca_cert_path.clone(),
                    },
                    refresh_interval: Duration::from_secs(config.refresh_interval_secs),
                    max_key_age: Duration::from_secs(config.max_key_age_secs),
                },
                Vec::new(),
            ),
            (None, pinned) => (
                KeySource::Pinned,
                // The registry validated the pinned document already.
                pinned
                    .as_ref()
                    .and_then(|document| parse_jwks_document(&document.to_string()).ok())
                    .unwrap_or_default(),
            ),
        };
        Self {
            issuer: issuer.to_string(),
            config: config.clone(),
            source,
            state: RwLock::new(KeyState {
                keys: keys.into(),
                fetched_at: None,
                attempts: 0,
                consecutive_failures: 0,
            }),
            refresh: Notify::new(),
            last_on_demand: Mutex::new(None),
            cancel: CancellationToken::new(),
        }
    }
}

/// Per-issuer key cache shared by every verifier in the process.
// D-SEC-04 (SRD PSA-05, PSA-07): cached keys only on the verification path;
// background refresh with backoff; outage tolerated until key expiry.
pub struct JwksCache {
    fetcher: Arc<dyn JwksFetcher>,
    clock: Clock,
    entries: RwLock<HashMap<String, Arc<IssuerKeys>>>,
    spawn_refresh_tasks: bool,
}

impl JwksCache {
    /// A cache that runs one background refresh task per URL-sourced issuer.
    pub fn new(fetcher: Arc<dyn JwksFetcher>, clock: Clock) -> Arc<Self> {
        Arc::new(Self {
            fetcher,
            clock,
            entries: RwLock::new(HashMap::new()),
            spawn_refresh_tasks: true,
        })
    }

    /// A cache with no background tasks; refreshes happen only through
    /// [`JwksCache::refresh_now`]. For deterministic tests.
    pub fn new_manual(fetcher: Arc<dyn JwksFetcher>, clock: Clock) -> Arc<Self> {
        Arc::new(Self {
            fetcher,
            clock,
            entries: RwLock::new(HashMap::new()),
            spawn_refresh_tasks: false,
        })
    }

    /// Aligns cache entries with a registry snapshot: new or changed issuers
    /// get a fresh entry (and refresh task), removed issuers are dropped
    /// (their tasks stop), unchanged issuers keep their cached keys.
    pub fn sync(self: &Arc<Self>, snapshot: &RegistrySnapshot) {
        let mut created = Vec::new();
        {
            let mut entries = self.entries.write();
            entries.retain(|issuer, _| snapshot.cluster_for_issuer(issuer).is_some());
            for cluster in snapshot.clusters() {
                let issuer = &cluster.config.issuer;
                let unchanged = entries
                    .get(issuer)
                    .is_some_and(|entry| entry.config == cluster.config.jwks);
                if !unchanged {
                    let entry = Arc::new(IssuerKeys::new(issuer, &cluster.config.jwks));
                    entries.insert(issuer.clone(), entry.clone());
                    created.push(entry);
                }
            }
        }
        if self.spawn_refresh_tasks {
            for entry in created {
                if matches!(entry.source, KeySource::Url { .. }) {
                    self.spawn_refresh_task(&entry);
                }
            }
        }
    }

    /// Syncs with the registry now and on every applied registry change.
    pub fn follow_registry(self: &Arc<Self>, registry: &Arc<IssuerRegistry>) {
        let mut rx = registry.subscribe();
        self.sync(&rx.borrow_and_update());
        let cache = Arc::downgrade(self);
        tokio::spawn(async move {
            while rx.changed().await.is_ok() {
                let Some(cache) = cache.upgrade() else {
                    return;
                };
                let snapshot = rx.borrow_and_update().clone();
                cache.sync(&snapshot);
            }
        });
    }

    fn entry(&self, issuer: &str) -> Option<Arc<IssuerKeys>> {
        self.entries.read().get(issuer).cloned()
    }

    /// Usable keys for `issuer`, from memory only.
    pub fn keys(&self, issuer: &str) -> Result<Arc<[VerificationKey]>, AuthRefusalReason> {
        let entry = self
            .entry(issuer)
            .ok_or(AuthRefusalReason::KeysUnavailable)?;
        let state = entry.state.read();
        match &entry.source {
            KeySource::Pinned => Ok(state.keys.clone()),
            KeySource::Url { max_key_age, .. } => {
                let fetched_at = state.fetched_at.ok_or(AuthRefusalReason::KeysUnavailable)?;
                let age = (self.clock)()
                    .duration_since(fetched_at)
                    .unwrap_or(Duration::ZERO);
                if age > *max_key_age {
                    return Err(AuthRefusalReason::KeysUnavailable);
                }
                Ok(state.keys.clone())
            }
        }
    }

    /// Asks the issuer's refresh task to fetch soon (unknown `kid`).
    /// Non-blocking and rate-limited.
    pub fn request_refresh(&self, issuer: &str) {
        let Some(entry) = self.entry(issuer) else {
            return;
        };
        if !matches!(entry.source, KeySource::Url { .. }) {
            return;
        }
        let mut last = entry.last_on_demand.lock();
        if last.is_some_and(|at| at.elapsed() < MIN_ON_DEMAND_REFRESH_GAP) {
            return;
        }
        *last = Some(Instant::now());
        entry.refresh.notify_one();
    }

    /// Fetches `issuer`'s key set once. On failure the cached keys stay.
    pub async fn refresh_now(&self, issuer: &str) -> Result<usize> {
        let entry = self
            .entry(issuer)
            .with_context(|| format!("issuer {issuer:?} is not in the registry"))?;
        self.refresh_entry(&entry).await
    }

    async fn refresh_entry(&self, entry: &IssuerKeys) -> Result<usize> {
        let KeySource::Url { source, .. } = &entry.source else {
            return Ok(entry.state.read().keys.len());
        };
        let result = async {
            let body = self.fetcher.fetch(source).await?;
            let keys = parse_jwks_document(&body)?;
            if keys.is_empty() {
                bail!("JWKS has no usable RSA or EC signing key");
            }
            Ok(keys)
        }
        .await;
        let mut state = entry.state.write();
        state.attempts += 1;
        match result {
            Ok(keys) => {
                let count = keys.len();
                if state.consecutive_failures > 0 || state.fetched_at.is_none() {
                    info!(issuer = %entry.issuer, keys = count, "issuer keys fetched");
                } else {
                    debug!(issuer = %entry.issuer, keys = count, "issuer keys refreshed");
                }
                state.keys = keys.into();
                state.fetched_at = Some((self.clock)());
                state.consecutive_failures = 0;
                Ok(count)
            }
            Err(error) => {
                state.consecutive_failures = state.consecutive_failures.saturating_add(1);
                warn!(
                    issuer = %entry.issuer,
                    url = %source.url,
                    consecutive_failures = state.consecutive_failures,
                    cached_keys = state.keys.len(),
                    error = format!("{error:#}"),
                    "issuer key refresh failed; verifying from cached keys"
                );
                Err(error)
            }
        }
    }

    fn spawn_refresh_task(self: &Arc<Self>, entry: &Arc<IssuerKeys>) {
        let KeySource::Url {
            refresh_interval, ..
        } = entry.source
        else {
            return;
        };
        let cache = Arc::downgrade(self);
        let weak_entry = Arc::downgrade(entry);
        let cancel = entry.cancel.clone();
        tokio::spawn(async move {
            loop {
                let (Some(cache), Some(entry)) = (cache.upgrade(), weak_entry.upgrade()) else {
                    return;
                };
                let delay = match cache.refresh_entry(&entry).await {
                    Ok(_) => refresh_interval,
                    Err(_) => {
                        let failures = entry.state.read().consecutive_failures;
                        fetch_backoff(failures, refresh_interval)
                    }
                };
                drop(cache);
                tokio::select! {
                    _ = cancel.cancelled() => return,
                    _ = tokio::time::sleep(delay) => {}
                    _ = entry.refresh.notified() => {}
                }
            }
        });
    }

    /// Waits until every URL-sourced issuer has attempted at least one fetch,
    /// or `timeout` passes. Used at startup so the first pool connections do
    /// not race the first fetch; never fails.
    pub async fn wait_for_initial_fetch(&self, timeout: Duration) {
        let deadline = tokio::time::Instant::now() + timeout;
        loop {
            let pending = self.entries.read().values().any(|entry| {
                matches!(entry.source, KeySource::Url { .. }) && entry.state.read().attempts == 0
            });
            if !pending || tokio::time::Instant::now() >= deadline {
                return;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    }
}

/// Delay before the next attempt after `failures` consecutive failures:
/// exponential from [`INITIAL_FETCH_BACKOFF`], capped by
/// [`MAX_FETCH_BACKOFF`] and the refresh interval, with up to 20 percent
/// jitter so replicas do not retry in lockstep.
fn fetch_backoff(failures: u32, refresh_interval: Duration) -> Duration {
    let exponent = failures.saturating_sub(1).min(16);
    let base = INITIAL_FETCH_BACKOFF
        .saturating_mul(1 << exponent)
        .min(MAX_FETCH_BACKOFF)
        .min(refresh_interval);
    let jitter = rand::rng().random_range(0.0..=0.2);
    base.mul_f64(1.0 - jitter)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_skips_symmetric_encryption_and_mismatched_keys() {
        let document = r#"{"keys":[
            {"kty":"oct","k":"c2VjcmV0","kid":"hmac"},
            {"kty":"EC","crv":"P-256","use":"enc","kid":"enc",
             "x":"f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU","y":"x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0"},
            {"kty":"EC","crv":"P-256","alg":"RS256","kid":"mismatch",
             "x":"f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU","y":"x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0"},
            {"kty":"OKP","crv":"Ed25519","x":"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo","kid":"ed"},
            {"kty":"EC","crv":"P-256","kid":"good",
             "x":"f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU","y":"x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0"}
        ]}"#;
        let keys = parse_jwks_document(document).unwrap();
        assert_eq!(keys.len(), 1);
        assert_eq!(keys[0].kid.as_deref(), Some("good"));
        assert_eq!(keys[0].algorithms, vec![Algorithm::ES256]);
    }

    #[test]
    fn backoff_grows_and_is_capped() {
        let interval = Duration::from_secs(300);
        assert!(fetch_backoff(1, interval) <= Duration::from_secs(1));
        assert!(fetch_backoff(3, interval) > Duration::from_secs(3));
        assert!(fetch_backoff(30, interval) <= MAX_FETCH_BACKOFF);
        assert!(fetch_backoff(30, Duration::from_secs(5)) <= Duration::from_secs(5));
    }
}
