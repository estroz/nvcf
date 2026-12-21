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

//! Projected service-account token verification and pool identity.
//!
//! SDD 4.7:
//! - D-SEC-03 (SRD PSA-02, PSA-06), Stargate side: pool proxies present a
//!   projected Kubernetes service-account token with audience `stargate`.
//!   [`TokenVerifier`] checks signature, `iss`, `aud`, `exp`/`nbf`/`iat` with
//!   a small leeway, and a maximum lifetime so long-lived tokens are refused.
//!   [`ProjectedTokenAuthenticator::revalidate`] re-checks an established
//!   principal; the registration stream ([`bind_registration_stream`]) and
//!   the reverse tunnel owner call it every revalidation interval (at most
//!   30 s) and close the stream or connection when it fails.
//! - D-SEC-04 (SRD PSA-03, PSA-05, PSA-07): issuers come only from the
//!   [`IssuerRegistry`]; keys come only from the in-memory [`JwksCache`].
//! - D-SEC-05 (SRD PSA-08, PSA-09, PSA-10, DSC-10): the verified `sub`
//!   `system:serviceaccount:<namespace>:<sa>` plus the issuer's cluster form
//!   the [`PoolIdentity`]; the pool ID is `<cluster>/<namespace>/<sa>`.
//!   Serving and publishing are separate rights checked per
//!   [`AuthPurpose`].
//! - D-SEC-07 (SRD PSA-11): the namespace's declared models and routing keys
//!   travel in the [`PoolPrincipal`] and are refreshed on every
//!   revalidation; [`bind_registration_update`] drops undeclared models and
//!   overrides any cluster claim with the pool ID.
//! - D-SEC-07 (SRD PSA-11), test escape hatch: with
//!   [`ProjectedTokenAuthenticator::with_allow_undeclared_models`]
//!   (`--allow-undeclared-models`) every principal allows every model, so a
//!   known pool may announce any model without the namespace's `models` list.
//!   Identities, rights and routing keys are still checked. Startup logs a
//!   warning and `--production-config-check` rejects the flag.
//!
//! Pod name and UID never form part of the identity; the pod name is kept for
//! audit only (PSA-08).
//!
//! Design note: the legacy [`AuthResult::routing_key`] carries one routing
//! key per connection. A namespace declaring exactly one routing key binds its
//! pools to it (`""` binds them to unscoped traffic). A namespace declaring
//! several keys, or `"*"`, cannot be expressed on today's registration and
//! handshake, which carry no announced key, so pools there are refused
//! (`ambiguous_routing_key`) until handshake v2 announces the key and checks
//! it with [`PoolPrincipal::is_routing_key_allowed`].
//!
//! Design note: until the control stream carries `tokenRefresh` (handshake v2
//! slice), a revalidated connection closes once its token expires (plus the
//! leeway) and the pool reconnects with its refreshed token file. In-band
//! refresh removes that reconnect.

use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::fmt;
use std::pin::Pin;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use futures::{Stream, StreamExt};
use jsonwebtoken::dangerous::insecure_decode_claims;
use jsonwebtoken::errors::ErrorKind;
use jsonwebtoken::{Validation, decode, decode_header};
use serde::Deserialize;
use stargate_proto::pb::InferenceServerRegistration;
use tonic::Status;
use tracing::{debug, warn};

use super::issuer_registry::{
    AllowList, IssuerRegistry, NamespacePolicy, PoolRight, TrustedCluster,
};
use super::jwks::{ACCEPTED_ALGORITHMS, Clock, JwksCache};
use super::refusal::{
    AuthRefusal, AuthRefusalMetrics, AuthRefusalReason, AuthSurface, PresentedIdentity,
};
use super::{AuthPurpose, AuthResult, WorkerAuthenticator};

/// Default clock-skew leeway for `exp`, `nbf` and `iat`.
pub const DEFAULT_TOKEN_LEEWAY: Duration = Duration::from_secs(30);
/// Largest accepted leeway; a larger value would weaken expiry.
pub const MAX_TOKEN_LEEWAY: Duration = Duration::from_secs(5 * 60);
/// Largest token accepted for parsing, in bytes. Longer tokens are refused
/// as `malformed` before any decoding.
pub const MAX_TOKEN_BYTES: usize = 16 * 1024;
/// Default period between revalidations of live projected-token streams and
/// connections.
pub const DEFAULT_REVALIDATION_INTERVAL: Duration = Duration::from_secs(10);
/// Longest allowed revalidation period: PSA-06 bounds revocation at 30 s.
pub const MAX_REVALIDATION_INTERVAL: Duration = Duration::from_secs(30);
/// Default longest time an expired pool tunnel keeps serving the requests
/// already on it; it closes earlier as soon as it is idle.
pub const DEFAULT_EXPIRY_CLOSE_GRACE: Duration = Duration::from_secs(30);
/// Longest allowed expiry close grace; a longer one would leave a replica
/// unroutable for that long after its tunnel token expires.
pub const MAX_EXPIRY_CLOSE_GRACE: Duration = Duration::from_secs(5 * 60);
/// Most distinct ignored claims (cluster or model names) logged per stream.
pub const MAX_WARNED_CLAIMS: usize = 256;

const SERVICE_ACCOUNT_SUBJECT_PREFIX: &str = "system:serviceaccount:";

/// A pool's workload identity: stable across pod restarts (PSA-08).
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct PoolIdentity {
    /// Cluster ID of the issuer that signed the token.
    pub cluster_id: String,
    /// Kubernetes namespace.
    pub namespace: String,
    /// Kubernetes service account.
    pub service_account: String,
}

impl PoolIdentity {
    /// Derived pool ID, `<cluster>/<namespace>/<service account>`. The
    /// registry rejects `/` in cluster IDs and requires DNS-1123 namespace
    /// and service-account names, so the ID is unambiguous.
    // D-SEC-05 (SRD PSA-08): pool ID derived from cluster, namespace and service account.
    pub fn pool_id(&self) -> String {
        self.to_string()
    }

    /// The cluster of a pool ID made by [`Self::pool_id`]: the text before the first `/`.
    /// `None` for an ID without `/`, which no authenticated pool has (legacy registrations may
    /// not use `/` in their cluster IDs, and the registry refuses it in cluster IDs).
    // D-SG-10 (SRD SEL-02, UC-5): a pool's scope comes from the registry entry of this cluster.
    pub fn cluster_of(pool_id: &str) -> Option<&str> {
        pool_id
            .split_once('/')
            .map(|(cluster, _)| cluster)
            .filter(|cluster| !cluster.is_empty())
    }
}

impl fmt::Display for PoolIdentity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{}/{}/{}",
            self.cluster_id, self.namespace, self.service_account
        )
    }
}

/// An authenticated pool, as attached to [`AuthResult::pool`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PoolPrincipal {
    /// Who the pool is.
    pub identity: PoolIdentity,
    /// `identity.pool_id()`, precomputed.
    pub pool_id: String,
    /// Issuer that signed the token.
    pub issuer: String,
    /// Region of the pool's cluster.
    pub region: String,
    /// Scope attributes of the pool's cluster (for example `ec`).
    // D-SG-10 (SRD SEL-02, UC-5): the source of a pool's scope is the issuer registry entry of
    // its cluster, never the pool's own announcement. Placement reads the same registry entry
    // live, by the cluster of the pool ID (`http_proxy::scope::RoutingScopes`), so a registry
    // reload applies to the next attempt without waiting for revalidation.
    pub scopes: BTreeMap<String, String>,
    /// Rights granted to this identity.
    pub rights: BTreeSet<PoolRight>,
    /// Models the pool may announce (D-SEC-07).
    pub allowed_models: Arc<AllowList>,
    /// Routing keys the pool may serve; `""` is unscoped (D-SEC-07).
    pub allowed_routing_keys: Arc<AllowList>,
    /// Routing key the connection is bound to (`None` is unscoped). Equals
    /// [`AuthResult::routing_key`].
    pub routing_key: Option<String>,
    /// Token expiry; revalidation closes the connection after this plus the
    /// leeway (D-SEC-03, PSA-06).
    pub expires_at: SystemTime,
    /// The token's `iat`, when it has one: with [`Self::expires_at`] it gives
    /// the token's lifetime, which bounds a rotated tunnel's drain (D-SEC-03).
    pub issued_at: Option<SystemTime>,
    /// Pod name from the token, for audit only.
    pub pod_name: Option<String>,
    /// Registry revision the principal was last authorized against.
    pub registry_revision: u64,
    /// For a pool relay's identity, the service account of the pool it publishes for (the
    /// registry's `publishes_for`); [`Self::pool_id`] is then that pool's ID, not the
    /// identity's own. `None` for every other identity (D-PRL-09).
    pub publishes_for: Option<String>,
}

impl PoolPrincipal {
    /// Whether the identity holds `right`.
    pub fn has_right(&self, right: PoolRight) -> bool {
        self.rights.contains(&right)
    }

    // D-PRL-09 (SRD PRL-01, PSA-10), D-SEC-05 (SRD PSA-10): only a relay identity announces a
    // pool from protocol 4.
    /// Whether this is a pool relay's identity: `publish` and a `publishes_for` mapping. Only
    /// such an identity may open a pool's control stream (wire protocol 4).
    pub fn is_relay(&self) -> bool {
        self.publishes_for.is_some() && self.has_right(PoolRight::Publish)
    }

    /// Whether the pool may announce `model_id` (D-SEC-07).
    pub fn is_model_allowed(&self, model_id: &str) -> bool {
        self.allowed_models.allows(model_id)
    }

    /// Whether the pool may serve `routing_key` (`None` is unscoped traffic).
    pub fn is_routing_key_allowed(&self, routing_key: Option<&str>) -> bool {
        self.allowed_routing_keys.allows(routing_key.unwrap_or(""))
    }

    fn presented(&self) -> PresentedIdentity {
        PresentedIdentity::new(
            Some(&self.issuer),
            Some(&format!(
                "{SERVICE_ACCOUNT_SUBJECT_PREFIX}{}:{}",
                self.identity.namespace, self.identity.service_account
            )),
            self.pod_name.as_deref(),
        )
    }
}

/// The routing key a connection binds to under `policy`.
fn bind_routing_key(policy: &NamespacePolicy) -> Result<Option<String>, AuthRefusalReason> {
    match policy.routing_keys.single() {
        Some("") => Ok(None),
        Some(key) => Ok(Some(key.to_string())),
        None if policy.routing_keys.is_empty() => Err(AuthRefusalReason::NoRoutingKey),
        None => Err(AuthRefusalReason::AmbiguousRoutingKey),
    }
}

/// A token that passed every check, before rights are applied.
#[derive(Clone, Debug)]
pub struct VerifiedToken {
    /// The trusted cluster entry of the issuer.
    pub cluster: Arc<TrustedCluster>,
    /// Namespace from `sub`.
    pub namespace: String,
    /// Service account from `sub`.
    pub service_account: String,
    /// Pod name, audit only.
    pub pod_name: Option<String>,
    /// `exp` as a time.
    pub expires_at: SystemTime,
    /// `iat` as a time, when present.
    pub issued_at: Option<SystemTime>,
    /// Registry revision used.
    pub registry_revision: u64,
    /// What the peer presented, for audit logs on later refusals.
    pub presented: PresentedIdentity,
}

/// Strictly typed claims, read only after the signature verified.
#[derive(Debug, Default, Deserialize)]
struct Claims {
    #[serde(default)]
    sub: Option<String>,
    #[serde(default)]
    exp: Option<i64>,
    #[serde(default)]
    nbf: Option<i64>,
    #[serde(default)]
    iat: Option<i64>,
    #[serde(default, rename = "kubernetes.io")]
    kubernetes: Option<KubernetesClaim>,
}

#[derive(Debug, Default, Deserialize)]
struct KubernetesClaim {
    #[serde(default)]
    namespace: Option<String>,
    #[serde(default)]
    serviceaccount: Option<NamedObject>,
    #[serde(default)]
    pod: Option<NamedObject>,
}

#[derive(Debug, Default, Deserialize)]
struct NamedObject {
    #[serde(default)]
    name: Option<String>,
}

/// The only claims read before verification. Every other claim is ignored
/// here, so a mistyped claim cannot change where a token is routed.
#[derive(Debug, Default, Deserialize)]
struct RoutingClaims {
    #[serde(default)]
    iss: Option<serde_json::Value>,
    #[serde(default)]
    sub: Option<serde_json::Value>,
}

/// Where a pool token goes before verification.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TokenRoute {
    /// The token names a registry issuer: verify as a projected token only.
    Projected,
    /// A Kubernetes service-account token from an issuer outside the
    /// registry: refuse as `unknown_issuer`, never forward it to the legacy
    /// worker-token service.
    ForeignServiceAccount,
    /// Not a projected token: the legacy worker-token path may check it.
    Legacy,
    /// Larger than [`MAX_TOKEN_BYTES`]: refuse as `malformed`.
    Oversized,
}

/// Verifies projected service-account JWTs against the issuer registry and
/// cached keys. Shared by pool and upstream authentication; no I/O.
// D-SEC-04 (SRD PSA-05): verification from cached issuer keys only.
pub struct TokenVerifier {
    registry: Arc<IssuerRegistry>,
    keys: Arc<JwksCache>,
    leeway: Duration,
    clock: Clock,
}

impl TokenVerifier {
    /// Creates a verifier. `leeway` applies to `exp`, `nbf` and `iat` and is
    /// capped at [`MAX_TOKEN_LEEWAY`].
    pub fn new(
        registry: Arc<IssuerRegistry>,
        keys: Arc<JwksCache>,
        leeway: Duration,
        clock: Clock,
    ) -> Self {
        Self {
            registry,
            keys,
            leeway: leeway.min(MAX_TOKEN_LEEWAY),
            clock,
        }
    }

    /// The registry this verifier trusts.
    pub fn registry(&self) -> &Arc<IssuerRegistry> {
        &self.registry
    }

    /// Chooses the path for a pool token from its unverified `iss` (and, for
    /// untrusted issuers, `sub`) only.
    // D-SEC-08 (SRD PSA-13): projected and legacy tokens are told apart by issuer, never retried across paths.
    pub fn route(&self, token: &str) -> TokenRoute {
        if token.len() > MAX_TOKEN_BYTES {
            return TokenRoute::Oversized;
        }
        // Only the claims segment is read: a token naming a trusted issuer is
        // verified (and refused if its header is unusable), never forwarded.
        let Ok(claims) = insecure_decode_claims::<RoutingClaims>(token) else {
            return TokenRoute::Legacy;
        };
        let issuer = claims.iss.as_ref().and_then(serde_json::Value::as_str);
        if issuer.is_some_and(|issuer| {
            self.registry
                .snapshot()
                .cluster_for_issuer(issuer)
                .is_some()
        }) {
            return TokenRoute::Projected;
        }
        let subject = claims.sub.as_ref().and_then(serde_json::Value::as_str);
        if subject.is_some_and(|sub| sub.starts_with(SERVICE_ACCOUNT_SUBJECT_PREFIX)) {
            return TokenRoute::ForeignServiceAccount;
        }
        TokenRoute::Legacy
    }

    /// The presented identity, read leniently from unverified claims.
    pub fn presented_identity(token: &str) -> PresentedIdentity {
        if token.len() > MAX_TOKEN_BYTES {
            return PresentedIdentity::default();
        }
        let Ok(claims) = insecure_decode_claims::<serde_json::Value>(token) else {
            return PresentedIdentity::default();
        };
        fn text(value: Option<&serde_json::Value>) -> Option<&str> {
            value.and_then(serde_json::Value::as_str)
        }
        PresentedIdentity::new(
            text(claims.get("iss")),
            text(claims.get("sub")),
            text(
                claims
                    .get("kubernetes.io")
                    .and_then(|k8s| k8s.get("pod"))
                    .and_then(|pod| pod.get("name")),
            ),
        )
    }

    /// Verifies `token` for `surface` (which selects the accepted audiences).
    pub fn verify(&self, token: &str, surface: AuthSurface) -> Result<VerifiedToken, AuthRefusal> {
        if token.len() > MAX_TOKEN_BYTES {
            return Err(AuthRefusal::new(AuthRefusalReason::Malformed));
        }
        let unverified = insecure_decode_claims::<RoutingClaims>(token)
            .map_err(|_| AuthRefusal::new(AuthRefusalReason::Malformed))?;
        let presented = Self::presented_identity(token);
        let refuse = |reason| AuthRefusal::with_presented(reason, presented.clone());

        let issuer = unverified
            .iss
            .as_ref()
            .and_then(serde_json::Value::as_str)
            .ok_or_else(|| refuse(AuthRefusalReason::Malformed))?;
        let snapshot = self.registry.snapshot();
        let cluster = snapshot
            .cluster_for_issuer(issuer)
            .cloned()
            .ok_or_else(|| refuse(AuthRefusalReason::UnknownIssuer))?;

        // A header jsonwebtoken cannot parse (including `alg` values it does
        // not know, such as `none`) is malformed; a known but unaccepted
        // algorithm is `unsupported_algorithm` below.
        let header = decode_header(token).map_err(|_| refuse(AuthRefusalReason::Malformed))?;
        if !ACCEPTED_ALGORITHMS.contains(&header.alg) {
            return Err(refuse(AuthRefusalReason::UnsupportedAlgorithm));
        }

        let audiences = match surface {
            AuthSurface::Pool => &cluster.config.audiences.pool,
            AuthSurface::Upstream => &cluster.config.audiences.upstream,
        };
        if audiences.is_empty() {
            return Err(refuse(AuthRefusalReason::BadAudience));
        }

        let keys = self.keys.keys(issuer).map_err(refuse)?;
        let by_kid: Vec<_> = keys
            .iter()
            .filter(|key| header.kid.is_none() || key.kid == header.kid)
            .collect();
        if by_kid.is_empty() {
            // Rotation: the issuer may have published a key we have not
            // fetched yet. Refresh in the background; never wait here.
            self.keys.request_refresh(issuer);
            return Err(refuse(AuthRefusalReason::UnknownKey));
        }
        let candidates: Vec<_> = by_kid
            .into_iter()
            .filter(|key| key.algorithms.contains(&header.alg))
            .collect();
        if candidates.is_empty() {
            return Err(refuse(AuthRefusalReason::UnsupportedAlgorithm));
        }

        let mut validation = Validation::new(header.alg);
        validation.leeway = 0;
        validation.validate_exp = false;
        validation.validate_nbf = false;
        validation.set_required_spec_claims(&["exp", "iss", "sub", "aud"]);
        validation.set_issuer(&[issuer]);
        validation.set_audience(audiences);

        let mut outcome = Err(refuse(AuthRefusalReason::BadSignature));
        for key in candidates {
            match decode::<Claims>(token, &key.key, &validation) {
                Ok(data) => {
                    outcome = Ok(data.claims);
                    break;
                }
                Err(error) => {
                    let reason = match error.kind() {
                        ErrorKind::InvalidSignature
                        | ErrorKind::InvalidEcdsaKey
                        | ErrorKind::InvalidRsaKey(_) => continue,
                        ErrorKind::InvalidAudience => AuthRefusalReason::BadAudience,
                        ErrorKind::MissingRequiredClaim(claim) if claim == "aud" => {
                            AuthRefusalReason::BadAudience
                        }
                        ErrorKind::InvalidIssuer => AuthRefusalReason::UnknownIssuer,
                        ErrorKind::InvalidAlgorithm | ErrorKind::InvalidKeyFormat => {
                            AuthRefusalReason::UnsupportedAlgorithm
                        }
                        _ => AuthRefusalReason::Malformed,
                    };
                    outcome = Err(refuse(reason));
                    break;
                }
            }
        }
        let claims = outcome?;

        let max_lifetime = cluster.config.max_token_lifetime_secs;
        let expires_at =
            check_times(&claims, (self.clock)(), self.leeway, max_lifetime).map_err(refuse)?;
        let (namespace, service_account) = service_account_subject(&claims)
            .ok_or_else(|| refuse(AuthRefusalReason::BadSubject))?;

        Ok(VerifiedToken {
            cluster,
            namespace,
            service_account,
            pod_name: claims
                .kubernetes
                .as_ref()
                .and_then(|k8s| k8s.pod.as_ref())
                .and_then(|pod| pod.name.clone()),
            expires_at,
            issued_at: claims
                .iat
                .and_then(|iat| u64::try_from(iat).ok())
                .map(|iat| UNIX_EPOCH + Duration::from_secs(iat)),
            registry_revision: snapshot.revision,
            presented,
        })
    }
}

fn unix_secs(time: SystemTime) -> i64 {
    match time.duration_since(UNIX_EPOCH) {
        Ok(elapsed) => i64::try_from(elapsed.as_secs()).unwrap_or(i64::MAX),
        Err(before) => -i64::try_from(before.duration().as_secs()).unwrap_or(i64::MAX),
    }
}

/// Checks `exp`, `nbf`, `iat` and the lifetime bound; returns `exp`.
// D-SEC-03 (SRD PSA-02, PSA-06): short-lived tokens only, expiry enforced with small skew.
fn check_times(
    claims: &Claims,
    now: SystemTime,
    leeway: Duration,
    max_lifetime_secs: u64,
) -> Result<SystemTime, AuthRefusalReason> {
    let now = unix_secs(now);
    let leeway = i64::try_from(leeway.as_secs()).unwrap_or(i64::MAX);
    let max_lifetime = i64::try_from(max_lifetime_secs).unwrap_or(i64::MAX);
    let exp = claims.exp.ok_or(AuthRefusalReason::Malformed)?;
    if exp.saturating_add(leeway) < now {
        return Err(AuthRefusalReason::Expired);
    }
    if claims
        .nbf
        .is_some_and(|nbf| nbf.saturating_sub(leeway) > now)
        || claims
            .iat
            .is_some_and(|iat| iat.saturating_sub(leeway) > now)
    {
        return Err(AuthRefusalReason::NotYetValid);
    }
    let issued = claims.iat.unwrap_or(now);
    if exp.saturating_sub(issued) > max_lifetime {
        return Err(AuthRefusalReason::LifetimeTooLong);
    }
    let exp = u64::try_from(exp).map_err(|_| AuthRefusalReason::Expired)?;
    Ok(UNIX_EPOCH + Duration::from_secs(exp))
}

/// Parses `system:serviceaccount:<ns>:<sa>` and cross-checks the
/// `kubernetes.io` claim when present.
fn service_account_subject(claims: &Claims) -> Option<(String, String)> {
    let rest = claims
        .sub
        .as_deref()?
        .strip_prefix(SERVICE_ACCOUNT_SUBJECT_PREFIX)?;
    let (namespace, service_account) = rest.split_once(':')?;
    if namespace.is_empty() || service_account.is_empty() || service_account.contains(':') {
        return None;
    }
    if let Some(k8s) = &claims.kubernetes {
        if k8s.namespace.as_deref().is_some_and(|ns| ns != namespace) {
            return None;
        }
        let claimed_sa = k8s
            .serviceaccount
            .as_ref()
            .and_then(|sa| sa.name.as_deref());
        if claimed_sa.is_some_and(|sa| sa != service_account) {
            return None;
        }
    }
    Some((namespace.to_string(), service_account.to_string()))
}

/// Pool authenticator for projected service-account tokens.
// D-SEC-04 (SRD PSA-03, PSA-05): the new WorkerAuthenticator implementation verifying JWTs.
pub struct ProjectedTokenAuthenticator {
    verifier: Arc<TokenVerifier>,
    metrics: Arc<AuthRefusalMetrics>,
    revalidation_interval: Duration,
    expiry_close_grace: Duration,
    /// Test escape hatch (D-SEC-07): every principal allows every model.
    allow_undeclared_models: bool,
}

impl ProjectedTokenAuthenticator {
    /// Creates the authenticator. Refusals are counted in `metrics`; live
    /// streams and connections are revalidated every
    /// [`DEFAULT_REVALIDATION_INTERVAL`].
    pub fn new(verifier: Arc<TokenVerifier>, metrics: Arc<AuthRefusalMetrics>) -> Self {
        Self {
            verifier,
            metrics,
            revalidation_interval: DEFAULT_REVALIDATION_INTERVAL,
            expiry_close_grace: DEFAULT_EXPIRY_CLOSE_GRACE,
            allow_undeclared_models: false,
        }
    }

    /// Sets how long an expired tunnel may keep serving in-flight requests,
    /// capped at [`MAX_EXPIRY_CLOSE_GRACE`].
    pub fn with_expiry_close_grace(mut self, grace: Duration) -> Self {
        self.expiry_close_grace = grace.min(MAX_EXPIRY_CLOSE_GRACE);
        self
    }

    /// Sets the revalidation period, capped at [`MAX_REVALIDATION_INTERVAL`].
    pub fn with_revalidation_interval(mut self, interval: Duration) -> Self {
        self.revalidation_interval = interval.min(MAX_REVALIDATION_INTERVAL);
        self
    }

    // D-SEC-07 (SRD PSA-11): the test escape hatch `--allow-undeclared-models`.
    /// With `allow`, every principal this authenticator builds or revalidates
    /// allows every model ([`AllowList::All`]), whatever its namespace
    /// declares; identities, rights and routing keys are checked as usual.
    /// For test environments only: the production configuration check rejects
    /// the flag that sets it.
    pub fn with_allow_undeclared_models(mut self, allow: bool) -> Self {
        self.allow_undeclared_models = allow;
        self
    }

    /// The models a principal under `policy` may announce: the namespace's
    /// list, or every model with the escape hatch.
    fn allowed_models(&self, policy: &NamespacePolicy) -> Arc<AllowList> {
        if self.allow_undeclared_models {
            Arc::new(AllowList::All)
        } else {
            policy.models.clone()
        }
    }

    /// The shared verifier.
    pub fn verifier(&self) -> &Arc<TokenVerifier> {
        &self.verifier
    }

    /// Verifies a pool token and authorizes it for `purpose`. Does not count
    /// or log; [`WorkerAuthenticator`] callers get that from
    /// `authenticate_for`.
    // D-SEC-05 (SRD PSA-08, PSA-10): identity -> pool ID, separate serve and publish rights.
    pub fn authorize_pool(
        &self,
        token: &str,
        purpose: AuthPurpose,
    ) -> Result<AuthResult, AuthRefusal> {
        let verified = self.verifier.verify(token, AuthSurface::Pool)?;
        let refuse = |reason| AuthRefusal::with_presented(reason, verified.presented.clone());
        let policy = verified
            .cluster
            .namespace(&verified.namespace)
            .ok_or_else(|| refuse(AuthRefusalReason::UnknownIdentity))?;
        let entry = policy
            .identities
            .get(&verified.service_account)
            .ok_or_else(|| refuse(AuthRefusalReason::UnknownIdentity))?;
        let rights = &entry.rights;
        // D-PRL-09 (SRD PSA-10): a relay identity may open a tunnel (for its control stream) and
        // read the replica list, never serve or use the registration stream.
        if !purpose.allows(rights, entry.publishes_for.is_some()) {
            return Err(refuse(AuthRefusalReason::MissingRight));
        }
        let routing_key = match bind_routing_key(policy) {
            Ok(key) => key,
            Err(_) if !purpose.binds_routing_key() => None,
            Err(reason) => return Err(refuse(reason)),
        };
        let identity = PoolIdentity {
            cluster_id: verified.cluster.config.cluster_id.clone(),
            namespace: verified.namespace.clone(),
            service_account: verified.service_account.clone(),
        };
        // D-SEC-05 (SRD PSA-08), D-PRL-09 (SRD PSA-10): the pool ID stays the proxies' account's;
        // a relay identity takes the pool ID of the account it publishes for.
        let pool_id = match &entry.publishes_for {
            Some(pool_account) => PoolIdentity {
                service_account: pool_account.clone(),
                ..identity.clone()
            }
            .pool_id(),
            None => identity.pool_id(),
        };
        let principal = PoolPrincipal {
            pool_id,
            identity,
            issuer: verified.cluster.config.issuer.clone(),
            region: verified.cluster.config.region.clone(),
            scopes: verified.cluster.config.scopes.clone(),
            rights: rights.clone(),
            allowed_models: self.allowed_models(policy),
            allowed_routing_keys: policy.routing_keys.clone(),
            routing_key: routing_key.clone(),
            expires_at: verified.expires_at,
            issued_at: verified.issued_at,
            pod_name: verified.pod_name.clone(),
            registry_revision: verified.registry_revision,
            publishes_for: entry.publishes_for.clone(),
        };
        Ok(AuthResult {
            routing_key,
            pool: Some(Arc::new(principal)),
        })
    }

    /// Re-checks an established principal against the current clock and
    /// registry and returns it with the current declared models and routing
    /// keys. Fails when the issuer or identity left the registry, any right
    /// granted at authentication was withdrawn, the routing key the
    /// connection is bound to changed, or the token expired (plus leeway), in
    /// that order: a revocation is reported over an expiry. No I/O; does not
    /// count or log.
    // D-SEC-03 (SRD PSA-06): close connections whose credential expired or whose trust lapsed.
    // D-SEC-07 (SRD PSA-11): narrowed model lists apply to live streams.
    pub fn revalidate(&self, principal: &PoolPrincipal) -> Result<Arc<PoolPrincipal>, AuthRefusal> {
        self.revalidate_with(principal, true)
    }

    /// [`Self::revalidate`] for a principal authenticated for
    /// [`AuthPurpose::Discover`]: the same checks except the routing key
    /// binding, which a discovery stream never had, and with any right enough.
    // D-DSC-01 (SRD DSC-10), D-SEC-03 (SRD PSA-06): watch streams end when trust lapses.
    pub fn revalidate_discovery(
        &self,
        principal: &PoolPrincipal,
    ) -> Result<Arc<PoolPrincipal>, AuthRefusal> {
        self.revalidate_with(principal, false)
    }

    fn revalidate_with(
        &self,
        principal: &PoolPrincipal,
        check_binding: bool,
    ) -> Result<Arc<PoolPrincipal>, AuthRefusal> {
        let refuse = |reason| AuthRefusal::with_presented(reason, principal.presented());
        let snapshot = self.verifier.registry.snapshot();
        let cluster = snapshot
            .cluster_for_issuer(&principal.issuer)
            .filter(|cluster| cluster.config.cluster_id == principal.identity.cluster_id)
            .ok_or_else(|| refuse(AuthRefusalReason::UnknownIssuer))?;
        let policy = cluster
            .namespace(&principal.identity.namespace)
            .ok_or_else(|| refuse(AuthRefusalReason::UnknownIdentity))?;
        let entry = policy
            .identities
            .get(&principal.identity.service_account)
            .ok_or_else(|| refuse(AuthRefusalReason::UnknownIdentity))?;
        let rights = &entry.rights;
        // D-PRL-09 (SRD PSA-10): a relay identity whose `publishes_for` changed or went away no
        // longer publishes for the pool its streams are bound to.
        if entry.publishes_for != principal.publishes_for {
            return Err(refuse(AuthRefusalReason::MissingRight));
        }
        // A discovery stream needs any right (AuthPurpose::Discover), so withdrawing one of
        // several does not end it; other streams keep every right they were granted.
        let rights_held = if check_binding {
            principal.rights.iter().all(|right| rights.contains(right))
        } else {
            !rights.is_empty()
        };
        if !rights_held {
            return Err(refuse(AuthRefusalReason::MissingRight));
        }
        if check_binding && bind_routing_key(policy).ok() != Some(principal.routing_key.clone()) {
            return Err(refuse(AuthRefusalReason::RoutingKeyRevoked));
        }
        // D-SEC-03 (SRD PSA-06): expiry is checked last, so a connection that drains past its
        // token's expiry (the older tunnel of a rotation) still learns of a revocation, which
        // closes it at once.
        if (self.verifier.clock)() > principal.expires_at + self.verifier.leeway {
            return Err(refuse(AuthRefusalReason::Expired));
        }
        Ok(Arc::new(PoolPrincipal {
            allowed_models: self.allowed_models(policy),
            allowed_routing_keys: policy.routing_keys.clone(),
            registry_revision: snapshot.revision,
            ..principal.clone()
        }))
    }

    fn refuse(&self, refusal: AuthRefusal, context: &str) -> anyhow::Error {
        self.metrics.record(AuthSurface::Pool, &refusal, context);
        anyhow::Error::new(refusal)
    }
}

#[async_trait::async_trait]
impl WorkerAuthenticator for ProjectedTokenAuthenticator {
    /// Without a purpose, the strictest one applies: the identity must hold
    /// both rights and bind to one routing key.
    async fn authenticate(&self, token: Option<&str>) -> anyhow::Result<AuthResult> {
        self.authenticate_for(token, AuthPurpose::ServeAndPublish)
            .await
    }

    async fn authenticate_for(
        &self,
        token: Option<&str>,
        purpose: AuthPurpose,
    ) -> anyhow::Result<AuthResult> {
        let Some(token) = token.filter(|token| !token.is_empty()) else {
            return Err(self.refuse(
                AuthRefusal::new(AuthRefusalReason::MissingToken),
                purpose.as_str(),
            ));
        };
        match self.authorize_pool(token, purpose) {
            Ok(result) => {
                if let Some(pool) = &result.pool {
                    debug!(
                        pool_id = %pool.pool_id,
                        region = %pool.region,
                        purpose = purpose.as_str(),
                        pod = pool.pod_name.as_deref().unwrap_or(""),
                        "pool authenticated"
                    );
                }
                Ok(result)
            }
            Err(refusal) => Err(self.refuse(refusal, purpose.as_str())),
        }
    }

    fn register_metrics(
        &self,
        registry: &prometheus::Registry,
        prefix: &str,
    ) -> anyhow::Result<()> {
        self.metrics.register(registry, prefix)
    }

    fn revalidate_pool(
        &self,
        principal: &Arc<PoolPrincipal>,
    ) -> Result<Arc<PoolPrincipal>, AuthRefusal> {
        self.revalidate(principal).inspect_err(|refusal| {
            self.metrics
                .record(AuthSurface::Pool, refusal, "revalidate");
        })
    }

    fn revalidate_discovery(
        &self,
        principal: &Arc<PoolPrincipal>,
    ) -> Result<Arc<PoolPrincipal>, AuthRefusal> {
        ProjectedTokenAuthenticator::revalidate_discovery(self, principal).inspect_err(|refusal| {
            self.metrics
                .record(AuthSurface::Pool, refusal, "revalidate_discovery");
        })
    }

    fn revalidation_interval(&self) -> Option<Duration> {
        Some(self.revalidation_interval)
    }

    fn expiry_close_grace(&self) -> Duration {
        self.expiry_close_grace
    }

    fn record_refusal(&self, refusal: &AuthRefusal, context: &str) {
        self.metrics.record(AuthSurface::Pool, refusal, context);
    }
}

/// Bounded set of claims already logged as ignored on one stream.
#[derive(Debug, Default)]
pub struct WarnedClaims {
    seen: HashSet<String>,
}

impl WarnedClaims {
    /// Whether `key` should be logged now: true the first time, false after
    /// that and once [`MAX_WARNED_CLAIMS`] distinct keys were logged.
    pub fn first(&mut self, key: String) -> bool {
        if self.seen.len() >= MAX_WARNED_CLAIMS || self.seen.contains(&key) {
            return false;
        }
        self.seen.insert(key)
    }

    /// Number of distinct claims logged.
    pub fn len(&self) -> usize {
        self.seen.len()
    }

    /// Whether nothing was logged.
    pub fn is_empty(&self) -> bool {
        self.seen.is_empty()
    }
}

/// Binds one registration update to its authenticated pool: the cluster claim
/// is replaced by the pool ID and models the namespace does not declare are
/// removed. Ignored claims are logged once each, up to [`MAX_WARNED_CLAIMS`]
/// per stream.
// D-SEC-05 (SRD PSA-09, DSC-10): state accepted only for the authenticated pool; claims for another cluster ignored.
// D-SEC-07 (SRD PSA-11): undeclared announced models are ignored.
pub fn bind_registration_update(
    update: &mut InferenceServerRegistration,
    principal: &PoolPrincipal,
    warned: &mut WarnedClaims,
) {
    if update.cluster_id != principal.pool_id {
        if !update.cluster_id.is_empty() && warned.first(format!("cluster:{}", update.cluster_id)) {
            warn!(
                pool_id = %principal.pool_id,
                claimed_cluster_id = %update.cluster_id,
                inference_server_id = %update.inference_server_id,
                "registration claims another cluster; using the authenticated pool ID"
            );
        }
        update.cluster_id = principal.pool_id.clone();
    }
    update.models.retain(|model_id, _| {
        let allowed = principal.is_model_allowed(model_id);
        if !allowed && warned.first(format!("model:{model_id}")) {
            warn!(
                pool_id = %principal.pool_id,
                model_id = %model_id,
                inference_server_id = %update.inference_server_id,
                "ignoring model not declared for this pool's namespace"
            );
        }
        allowed
    });
}

/// A registration stream after pool binding.
pub type BoundRegistrationStream =
    Pin<Box<dyn Stream<Item = Result<InferenceServerRegistration, Status>> + Send>>;

/// Wraps a registration stream for an authenticated pool.
///
/// Legacy streams (`pool` is `None`) pass through unchanged. For a projected
/// pool, every update is bound with [`bind_registration_update`] against the
/// current principal, and every revalidation interval the principal is
/// re-checked with [`WorkerAuthenticator::revalidate_pool`]. On failure the
/// stream yields `unauthenticated` and ends, so the registration session
/// deregisters the pool: new requests stop at once and requests already on
/// the tunnel finish.
// D-SEC-03 (SRD PSA-06): revoked or expired pool credentials end the registration within the revalidation interval.
// D-SEC-05 (SRD PSA-09, DSC-10): state accepted only for the authenticated pool.
pub fn bind_registration_stream<S>(
    stream: S,
    pool: Option<Arc<PoolPrincipal>>,
    authenticator: Arc<dyn WorkerAuthenticator>,
) -> BoundRegistrationStream
where
    S: Stream<Item = Result<InferenceServerRegistration, Status>> + Send + Unpin + 'static,
{
    let Some(mut principal) = pool else {
        return Box::pin(stream);
    };
    let interval = authenticator.revalidation_interval();
    Box::pin(async_stream::stream! {
        let mut stream = stream;
        let mut warned = WarnedClaims::default();
        let mut ticker = interval.map(|period| {
            let mut ticker = tokio::time::interval_at(tokio::time::Instant::now() + period, period);
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            ticker
        });
        loop {
            let next = match ticker.as_mut() {
                Some(ticker) => tokio::select! {
                    biased;
                    _ = ticker.tick() => None,
                    next = stream.next() => Some(next),
                },
                None => Some(stream.next().await),
            };
            let Some(next) = next else {
                match authenticator.revalidate_pool(&principal) {
                    Ok(current) => principal = current,
                    Err(refusal) => {
                        warn!(
                            pool_id = %principal.pool_id,
                            reason = refusal.reason.as_str(),
                            "closing registration stream: pool credential no longer valid"
                        );
                        yield Err(Status::unauthenticated(format!(
                            "pool credential no longer valid: {}",
                            refusal.reason
                        )));
                        return;
                    }
                }
                continue;
            };
            match next {
                None => return,
                Some(Ok(mut update)) => {
                    bind_registration_update(&mut update, &principal, &mut warned);
                    yield Ok(update);
                }
                Some(Err(status)) => {
                    yield Err(status);
                    return;
                }
            }
        }
    })
}

/// A principal for tests that do not exercise token verification: rights
/// `serve` and `publish`, all models, unscoped, expiring in an hour.
#[cfg(test)]
pub(crate) fn test_principal(pool_id: &str) -> PoolPrincipal {
    let mut parts = pool_id.splitn(3, '/');
    let mut next = || parts.next().unwrap_or("").to_string();
    let identity = PoolIdentity {
        cluster_id: next(),
        namespace: next(),
        service_account: next(),
    };
    PoolPrincipal {
        pool_id: pool_id.to_string(),
        identity,
        issuer: "https://issuer.test".to_string(),
        region: "test".to_string(),
        scopes: BTreeMap::new(),
        rights: [PoolRight::Serve, PoolRight::Publish].into_iter().collect(),
        allowed_models: Arc::new(AllowList::All),
        allowed_routing_keys: Arc::new(AllowList::Only([String::new()].into_iter().collect())),
        routing_key: None,
        expires_at: SystemTime::now() + Duration::from_secs(3600),
        issued_at: Some(SystemTime::now()),
        pod_name: None,
        registry_revision: 1,
        publishes_for: None,
    }
}
