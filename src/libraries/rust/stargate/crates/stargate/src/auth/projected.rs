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
//!   [`ProjectedTokenAuthenticator::revalidate`] is the seam the connection
//!   owner (handshake v2 / `tokenRefresh`) uses to close connections whose
//!   credential expired or whose identity left trust.
//! - D-SEC-04 (SRD PSA-03, PSA-05, PSA-07): issuers come only from the
//!   [`IssuerRegistry`]; keys come only from the in-memory [`JwksCache`].
//! - D-SEC-05 (SRD PSA-08, PSA-09, PSA-10, DSC-10): the verified `sub`
//!   `system:serviceaccount:<namespace>:<sa>` plus the issuer's cluster form
//!   the [`PoolIdentity`]; the pool ID is `<cluster>/<namespace>/<sa>`.
//!   Serving and publishing are separate rights checked per
//!   [`AuthPurpose`].
//! - D-SEC-07 (SRD PSA-11): the namespace's declared models and routing keys
//!   travel in the [`PoolPrincipal`]; [`bind_registration_update`] drops
//!   undeclared models and overrides any cluster claim with the pool ID.
//!
//! Pod name and UID never form part of the identity; the pod name is kept for
//! audit only (PSA-08).
//!
//! Design note: the legacy [`AuthResult::routing_key`] carries one routing
//! key per connection. A namespace declaring exactly one routing key binds
//! its pools to it; none means unscoped. A namespace declaring several cannot
//! be expressed on today's registration and handshake, which carry no
//! announced key, so pools there are refused (`ambiguous_routing_key`) for
//! serve and publish until handshake v2 announces the key and checks it with
//! [`PoolPrincipal::is_routing_key_allowed`].

use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::fmt;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use jsonwebtoken::dangerous::insecure_decode_claims;
use jsonwebtoken::errors::ErrorKind;
use jsonwebtoken::{Validation, decode, decode_header};
use serde::Deserialize;
use stargate_proto::pb::InferenceServerRegistration;
use tracing::{debug, warn};

use super::issuer_registry::{IssuerRegistry, PoolRight, TrustedCluster};
use super::jwks::{ACCEPTED_ALGORITHMS, Clock, JwksCache};
use super::refusal::{
    AuthRefusal, AuthRefusalMetrics, AuthRefusalReason, AuthSurface, PresentedIdentity,
};
use super::{AuthPurpose, AuthResult, WorkerAuthenticator};

/// Default clock-skew leeway for `exp`, `nbf` and `iat`.
pub const DEFAULT_TOKEN_LEEWAY: Duration = Duration::from_secs(30);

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
    /// Derived pool ID, `<cluster>/<namespace>/<service account>`. Cluster IDs
    /// cannot contain `/` and Kubernetes names cannot either, so the ID is
    /// unambiguous.
    // D-SEC-05 (SRD PSA-08): pool ID derived from cluster, namespace and service account.
    pub fn pool_id(&self) -> String {
        format!(
            "{}/{}/{}",
            self.cluster_id, self.namespace, self.service_account
        )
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
    pub scopes: BTreeMap<String, String>,
    /// Rights granted to this identity.
    pub rights: BTreeSet<PoolRight>,
    /// Models the pool may announce; `None` is unrestricted (D-SEC-07).
    pub allowed_models: Option<Arc<BTreeSet<String>>>,
    /// Routing keys the pool may serve; empty means unscoped (D-SEC-07).
    pub allowed_routing_keys: Arc<BTreeSet<String>>,
    /// Token expiry; the connection must be re-verified before this
    /// (D-SEC-03, PSA-06).
    pub expires_at: SystemTime,
    /// Pod name from the token, for audit only.
    pub pod_name: Option<String>,
    /// Registry revision the principal was authorized against.
    pub registry_revision: u64,
}

impl PoolPrincipal {
    /// Whether the identity holds `right`.
    pub fn has_right(&self, right: PoolRight) -> bool {
        self.rights.contains(&right)
    }

    /// Whether the pool may announce `model_id` (D-SEC-07).
    pub fn is_model_allowed(&self, model_id: &str) -> bool {
        self.allowed_models
            .as_ref()
            .is_none_or(|models| models.contains(model_id))
    }

    /// Whether the pool may serve `routing_key` (`None` is unscoped traffic).
    pub fn is_routing_key_allowed(&self, routing_key: Option<&str>) -> bool {
        match routing_key {
            None => self.allowed_routing_keys.is_empty(),
            Some(key) => self.allowed_routing_keys.contains(key),
        }
    }

    /// The single routing key a legacy connection binds to, if the namespace
    /// declares exactly one.
    pub fn bound_routing_key(&self) -> Option<String> {
        (self.allowed_routing_keys.len() == 1)
            .then(|| self.allowed_routing_keys.iter().next().cloned())
            .flatten()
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
    /// Registry revision used.
    pub registry_revision: u64,
    /// What the peer presented, for audit logs on later refusals.
    pub presented: PresentedIdentity,
}

#[derive(Debug, Default, Deserialize)]
struct Claims {
    #[serde(default)]
    iss: Option<String>,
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
    /// Creates a verifier. `leeway` applies to `exp`, `nbf` and `iat`.
    pub fn new(
        registry: Arc<IssuerRegistry>,
        keys: Arc<JwksCache>,
        leeway: Duration,
        clock: Clock,
    ) -> Self {
        Self {
            registry,
            keys,
            leeway,
            clock,
        }
    }

    /// The registry this verifier trusts.
    pub fn registry(&self) -> &Arc<IssuerRegistry> {
        &self.registry
    }

    /// Whether `token` claims (unverified) an issuer in the registry. Used
    /// only to choose between the projected and legacy paths.
    pub fn claims_trusted_issuer(&self, token: &str) -> bool {
        insecure_decode_claims::<Claims>(token)
            .ok()
            .and_then(|claims| claims.iss)
            .is_some_and(|issuer| {
                self.registry
                    .snapshot()
                    .cluster_for_issuer(&issuer)
                    .is_some()
            })
    }

    /// Verifies `token` for `surface` (which selects the accepted audiences).
    pub fn verify(&self, token: &str, surface: AuthSurface) -> Result<VerifiedToken, AuthRefusal> {
        let unverified = insecure_decode_claims::<Claims>(token)
            .map_err(|_| AuthRefusal::new(AuthRefusalReason::Malformed))?;
        let presented = PresentedIdentity {
            issuer: unverified.iss.clone(),
            subject: unverified.sub.clone(),
            pod_name: pod_name(&unverified),
        };
        let refuse = |reason| AuthRefusal::with_presented(reason, presented.clone());

        let issuer = unverified
            .iss
            .as_deref()
            .ok_or_else(|| refuse(AuthRefusalReason::Malformed))?;
        let snapshot = self.registry.snapshot();
        let cluster = snapshot
            .cluster_for_issuer(issuer)
            .cloned()
            .ok_or_else(|| refuse(AuthRefusalReason::UnknownIssuer))?;

        let header = decode_header(token).map_err(|error| match error.kind() {
            ErrorKind::InvalidAlgorithmName | ErrorKind::Json(_) => {
                refuse(AuthRefusalReason::UnsupportedAlgorithm)
            }
            _ => refuse(AuthRefusalReason::Malformed),
        })?;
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
            pod_name: pod_name(&claims),
            expires_at,
            registry_revision: snapshot.revision,
            presented,
        })
    }
}

fn pod_name(claims: &Claims) -> Option<String> {
    claims
        .kubernetes
        .as_ref()
        .and_then(|k8s| k8s.pod.as_ref())
        .and_then(|pod| pod.name.clone())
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
}

impl ProjectedTokenAuthenticator {
    /// Creates the authenticator. Refusals are counted in `metrics`.
    pub fn new(verifier: Arc<TokenVerifier>, metrics: Arc<AuthRefusalMetrics>) -> Self {
        Self { verifier, metrics }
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
        let rights = policy
            .identities
            .get(&verified.service_account)
            .ok_or_else(|| refuse(AuthRefusalReason::UnknownIdentity))?;
        if !purpose
            .required_rights()
            .iter()
            .all(|right| rights.contains(right))
        {
            return Err(refuse(AuthRefusalReason::MissingRight));
        }
        if purpose != AuthPurpose::Any && policy.routing_keys.len() > 1 {
            return Err(refuse(AuthRefusalReason::AmbiguousRoutingKey));
        }
        let identity = PoolIdentity {
            cluster_id: verified.cluster.config.cluster_id.clone(),
            namespace: verified.namespace.clone(),
            service_account: verified.service_account.clone(),
        };
        let principal = PoolPrincipal {
            pool_id: identity.pool_id(),
            identity,
            issuer: verified.cluster.config.issuer.clone(),
            region: verified.cluster.config.region.clone(),
            scopes: verified.cluster.config.scopes.clone(),
            rights: rights.clone(),
            allowed_models: policy.models.clone(),
            allowed_routing_keys: policy.routing_keys.clone(),
            expires_at: verified.expires_at,
            pod_name: verified.pod_name.clone(),
            registry_revision: verified.registry_revision,
        };
        Ok(AuthResult {
            routing_key: principal.bound_routing_key(),
            pool: Some(Arc::new(principal)),
        })
    }

    /// Re-checks an established principal against the current clock and
    /// registry: expiry, issuer still trusted, identity still declared with
    /// the same rights. The connection owner calls this periodically (within
    /// the 30 s bound of PSA-06) and on `tokenRefresh`, and closes the
    /// connection on error. No I/O.
    // D-SEC-03 (SRD PSA-06): seam for closing connections whose credential or trust lapsed.
    pub fn revalidate(&self, principal: &PoolPrincipal) -> Result<(), AuthRefusal> {
        let presented = PresentedIdentity {
            issuer: Some(principal.issuer.clone()),
            subject: Some(format!(
                "{SERVICE_ACCOUNT_SUBJECT_PREFIX}{}:{}",
                principal.identity.namespace, principal.identity.service_account
            )),
            pod_name: principal.pod_name.clone(),
        };
        let refuse = |reason| AuthRefusal::with_presented(reason, presented.clone());
        if (self.verifier.clock)() > principal.expires_at + self.verifier.leeway {
            return Err(refuse(AuthRefusalReason::Expired));
        }
        let snapshot = self.verifier.registry.snapshot();
        let cluster = snapshot
            .cluster_for_issuer(&principal.issuer)
            .filter(|cluster| cluster.config.cluster_id == principal.identity.cluster_id)
            .ok_or_else(|| refuse(AuthRefusalReason::UnknownIssuer))?;
        let rights = cluster
            .namespace(&principal.identity.namespace)
            .and_then(|policy| policy.identities.get(&principal.identity.service_account))
            .ok_or_else(|| refuse(AuthRefusalReason::UnknownIdentity))?;
        if !principal.rights.iter().all(|right| rights.contains(right)) {
            return Err(refuse(AuthRefusalReason::MissingRight));
        }
        Ok(())
    }

    fn refuse(&self, refusal: AuthRefusal, context: &str) -> anyhow::Error {
        self.metrics.record(AuthSurface::Pool, &refusal, context);
        anyhow::Error::new(refusal)
    }
}

#[async_trait::async_trait]
impl WorkerAuthenticator for ProjectedTokenAuthenticator {
    async fn authenticate(&self, token: Option<&str>) -> anyhow::Result<AuthResult> {
        self.authenticate_for(token, AuthPurpose::Any).await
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
}

/// Binds one registration update to its authenticated pool: the cluster claim
/// is replaced by the pool ID and models the namespace does not declare are
/// removed. `warned` remembers models already logged so a heartbeat stream
/// does not repeat the warning every second.
// D-SEC-05 (SRD PSA-09, DSC-10): state accepted only for the authenticated pool; claims for another cluster ignored.
// D-SEC-07 (SRD PSA-11): undeclared announced models are ignored.
pub fn bind_registration_update(
    update: &mut InferenceServerRegistration,
    principal: &PoolPrincipal,
    warned: &mut HashSet<String>,
) {
    if update.cluster_id != principal.pool_id {
        if !update.cluster_id.is_empty() && warned.insert(format!("cluster:{}", update.cluster_id))
        {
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
        if !allowed && warned.insert(format!("model:{model_id}")) {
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
