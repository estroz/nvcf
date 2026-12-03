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

//! Authentication refusals: reason codes, the presented identity, and counters.
//!
//! SDD 4.7, D-SEC-06 (SRD PSA-04, PSA-12): every refused pool connection,
//! registration stream or upstream request is refused before any request or
//! state crosses it, counted by a bounded reason label and logged with the
//! identity the peer presented. The token itself is never stored in these
//! types, so it cannot reach a log line or a metric label by accident.
//!
//! The refusal travels through the existing `anyhow::Result` of
//! [`WorkerAuthenticator`](super::WorkerAuthenticator) as an [`AuthRefusal`]
//! error value; callers that need the reason use
//! [`AuthRefusal::from_error`].

use std::fmt;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use parking_lot::RwLock;
use prometheus::{IntCounterVec, Opts, Registry};
use tracing::warn;

/// Why an authentication or authorization attempt was refused.
///
/// The set is closed and small so that it can be used as a metric label. Add a
/// variant (and extend [`AuthRefusalReason::ALL`]) rather than encoding detail
/// into a label value.
// D-SEC-06 (SRD PSA-12): bounded refusal reasons, counted and audited.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum AuthRefusalReason {
    /// No pool authenticator is configured, so every pool is refused
    /// (D-SEC-06 default).
    NotConfigured,
    /// No credential was presented although authentication is configured.
    MissingToken,
    /// The credential is not a well-formed JWT, or a required claim is absent
    /// or has the wrong type.
    Malformed,
    /// The token's `iss` is not a trusted issuer in the issuer registry.
    UnknownIssuer,
    /// The token's `alg` is not an accepted asymmetric algorithm, or does not
    /// match the key it names.
    UnsupportedAlgorithm,
    /// The token's `kid` is not in the issuer's cached key set.
    UnknownKey,
    /// The issuer has no usable cached keys (never fetched, or the cache is
    /// older than its maximum key age).
    KeysUnavailable,
    /// The signature does not verify against the issuer's key.
    BadSignature,
    /// `exp` is in the past (after the configured leeway).
    Expired,
    /// `nbf` (or `iat`) is in the future (after the configured leeway).
    NotYetValid,
    /// The token lives longer than the issuer entry allows (PSA-02).
    LifetimeTooLong,
    /// `aud` does not name the audience this surface accepts.
    BadAudience,
    /// `sub` is not `system:serviceaccount:<namespace>:<name>`, or disagrees
    /// with the `kubernetes.io` claim.
    BadSubject,
    /// The service account is not declared for its namespace in the registry.
    UnknownIdentity,
    /// The identity lacks the right this surface needs (serve, publish or
    /// ingress; PSA-10).
    MissingRight,
    /// The pool's namespace declares several routing keys (or `"*"`) and the
    /// connection path cannot carry which one the pool serves.
    AmbiguousRoutingKey,
    /// The pool's namespace declares no routing key, so it may serve nothing.
    NoRoutingKey,
    /// Revalidation found the routing key the connection is bound to no
    /// longer declared for the pool (D-SEC-07).
    RoutingKeyRevoked,
    /// A legacy registration claimed a cluster ID containing `/`, which is
    /// reserved for authenticated pool IDs.
    ReservedClusterId,
    /// A projected-token pool registered for direct connectivity; projected
    /// pools must dial Stargate over the reverse tunnel (PSA-14 is P2).
    ReverseTunnelRequired,
    /// The legacy NVCF worker-token check refused the token (PSA-13).
    LegacyRejected,
    /// The legacy NVCF worker-token check could not be reached.
    LegacyUnavailable,
    /// The token is not a projected token from a trusted issuer and no legacy
    /// worker-token authenticator is configured.
    LegacyNotConfigured,
}

impl AuthRefusalReason {
    /// Every reason, in label order. Used to pre-create metric series.
    pub const ALL: [Self; 23] = [
        Self::NotConfigured,
        Self::MissingToken,
        Self::Malformed,
        Self::UnknownIssuer,
        Self::UnsupportedAlgorithm,
        Self::UnknownKey,
        Self::KeysUnavailable,
        Self::BadSignature,
        Self::Expired,
        Self::NotYetValid,
        Self::LifetimeTooLong,
        Self::BadAudience,
        Self::BadSubject,
        Self::UnknownIdentity,
        Self::MissingRight,
        Self::AmbiguousRoutingKey,
        Self::NoRoutingKey,
        Self::RoutingKeyRevoked,
        Self::ReservedClusterId,
        Self::ReverseTunnelRequired,
        Self::LegacyRejected,
        Self::LegacyUnavailable,
        Self::LegacyNotConfigured,
    ];

    /// Stable `snake_case` label for metrics and logs.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::NotConfigured => "not_configured",
            Self::MissingToken => "missing_token",
            Self::Malformed => "malformed",
            Self::UnknownIssuer => "unknown_issuer",
            Self::UnsupportedAlgorithm => "unsupported_algorithm",
            Self::UnknownKey => "unknown_key",
            Self::KeysUnavailable => "keys_unavailable",
            Self::BadSignature => "bad_signature",
            Self::Expired => "expired",
            Self::NotYetValid => "not_yet_valid",
            Self::LifetimeTooLong => "lifetime_too_long",
            Self::BadAudience => "bad_audience",
            Self::BadSubject => "bad_subject",
            Self::UnknownIdentity => "unknown_identity",
            Self::MissingRight => "missing_right",
            Self::AmbiguousRoutingKey => "ambiguous_routing_key",
            Self::NoRoutingKey => "no_routing_key",
            Self::RoutingKeyRevoked => "routing_key_revoked",
            Self::ReservedClusterId => "reserved_cluster_id",
            Self::ReverseTunnelRequired => "reverse_tunnel_required",
            Self::LegacyRejected => "legacy_rejected",
            Self::LegacyUnavailable => "legacy_unavailable",
            Self::LegacyNotConfigured => "legacy_not_configured",
        }
    }

    fn index(self) -> usize {
        Self::ALL
            .iter()
            .position(|reason| *reason == self)
            .expect("every reason is listed in ALL")
    }
}

impl fmt::Display for AuthRefusalReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Which Stargate surface refused the credential.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum AuthSurface {
    /// Pool connections: tunnel handshake and registration stream.
    Pool,
    /// Inference requests from the LLM Gateway (D-SEC-01).
    Upstream,
}

impl AuthSurface {
    /// Every surface, in label order.
    pub const ALL: [Self; 2] = [Self::Pool, Self::Upstream];

    /// Stable label for metrics and logs.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Pool => "pool",
            Self::Upstream => "upstream",
        }
    }

    fn index(self) -> usize {
        match self {
            Self::Pool => 0,
            Self::Upstream => 1,
        }
    }
}

/// The identity a peer presented, as read from the unverified token.
///
/// Fields are claim values, never the token or its signature. They are what
/// the peer *claimed*; on refusal they are not trusted, only recorded
/// (PSA-12, OBS-08).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PresentedIdentity {
    /// `iss` claim, when readable.
    pub issuer: Option<String>,
    /// `sub` claim, when readable.
    pub subject: Option<String>,
    /// Pod name from the `kubernetes.io` claim, for audit only (PSA-08).
    pub pod_name: Option<String>,
}

/// Longest presented claim value kept for logs, in bytes.
pub const MAX_PRESENTED_FIELD_BYTES: usize = 256;

impl PresentedIdentity {
    /// Builds a presented identity, truncating each attacker-controlled value
    /// to [`MAX_PRESENTED_FIELD_BYTES`] so refusal logs stay bounded.
    pub fn new(issuer: Option<&str>, subject: Option<&str>, pod_name: Option<&str>) -> Self {
        Self {
            issuer: issuer.map(truncate_field),
            subject: subject.map(truncate_field),
            pod_name: pod_name.map(truncate_field),
        }
    }
}

fn truncate_field(value: &str) -> String {
    if value.len() <= MAX_PRESENTED_FIELD_BYTES {
        return value.to_string();
    }
    let mut end = MAX_PRESENTED_FIELD_BYTES;
    while !value.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}...", &value[..end])
}

impl fmt::Display for PresentedIdentity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "iss={} sub={} pod={}",
            self.issuer.as_deref().unwrap_or("-"),
            self.subject.as_deref().unwrap_or("-"),
            self.pod_name.as_deref().unwrap_or("-"),
        )
    }
}

/// A refused authentication attempt.
///
/// Implements `std::error::Error` so it can be returned through the
/// `anyhow::Result` of the authenticator traits and recovered with
/// [`AuthRefusal::from_error`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuthRefusal {
    /// Bounded reason code.
    pub reason: AuthRefusalReason,
    /// What the peer claimed to be, if anything could be read.
    pub presented: PresentedIdentity,
}

impl AuthRefusal {
    /// A refusal with no readable identity.
    pub fn new(reason: AuthRefusalReason) -> Self {
        Self {
            reason,
            presented: PresentedIdentity::default(),
        }
    }

    /// A refusal carrying the identity the peer presented.
    pub fn with_presented(reason: AuthRefusalReason, presented: PresentedIdentity) -> Self {
        Self { reason, presented }
    }

    /// Recovers the refusal from an authenticator error, if it is one.
    pub fn from_error(error: &anyhow::Error) -> Option<&Self> {
        error.downcast_ref::<Self>()
    }
}

impl fmt::Display for AuthRefusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "authentication refused: {} ({})",
            self.reason, self.presented
        )
    }
}

impl std::error::Error for AuthRefusal {}

const SURFACES: usize = AuthSurface::ALL.len();
const REASONS: usize = AuthRefusalReason::ALL.len();

/// Refusal counters by surface and reason.
///
/// Counting starts at construction, before Prometheus registration, so that
/// refusals during startup are not lost; [`AuthRefusalMetrics::register`]
/// carries the counts into the Prometheus series. The Prometheus name is
/// `<prefix>auth_refusals_total{surface, reason}`.
// D-SEC-06 (SRD PSA-12): refusals counted by reason.
#[derive(Debug)]
pub struct AuthRefusalMetrics {
    counts: [[AtomicU64; REASONS]; SURFACES],
    prometheus: RwLock<Option<IntCounterVec>>,
}

impl Default for AuthRefusalMetrics {
    fn default() -> Self {
        Self {
            counts: std::array::from_fn(|_| std::array::from_fn(|_| AtomicU64::new(0))),
            prometheus: RwLock::new(None),
        }
    }
}

impl AuthRefusalMetrics {
    /// Creates unregistered counters.
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    /// Registers `<prefix>auth_refusals_total` in `registry`. Registering a
    /// second time is a no-op so shared metrics can be offered by more than
    /// one authenticator.
    pub fn register(&self, registry: &Registry, prefix: &str) -> anyhow::Result<()> {
        let mut slot = self.prometheus.write();
        if slot.is_some() {
            return Ok(());
        }
        let counter = IntCounterVec::new(
            Opts::new(
                format!("{prefix}auth_refusals_total"),
                "Refused pool and upstream authentication attempts by surface and reason",
            ),
            &["surface", "reason"],
        )?;
        for surface in AuthSurface::ALL {
            for reason in AuthRefusalReason::ALL {
                counter
                    .with_label_values(&[surface.as_str(), reason.as_str()])
                    .inc_by(self.count(surface, reason));
            }
        }
        registry.register(Box::new(counter.clone()))?;
        *slot = Some(counter);
        Ok(())
    }

    /// Current count for one series.
    pub fn count(&self, surface: AuthSurface, reason: AuthRefusalReason) -> u64 {
        self.counts[surface.index()][reason.index()].load(Ordering::Relaxed)
    }

    /// Counts and audits one refusal. Logs at `warn` with the presented
    /// identity; the token is not available here by construction.
    pub fn record(&self, surface: AuthSurface, refusal: &AuthRefusal, context: &str) {
        self.counts[surface.index()][refusal.reason.index()].fetch_add(1, Ordering::Relaxed);
        if let Some(counter) = self.prometheus.read().as_ref() {
            counter
                .with_label_values(&[surface.as_str(), refusal.reason.as_str()])
                .inc();
        }
        warn!(
            surface = surface.as_str(),
            reason = refusal.reason.as_str(),
            presented_issuer = refusal.presented.issuer.as_deref().unwrap_or(""),
            presented_subject = refusal.presented.subject.as_deref().unwrap_or(""),
            presented_pod = refusal.presented.pod_name.as_deref().unwrap_or(""),
            context,
            "authentication refused"
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn presented_fields_are_truncated() {
        let long = "x".repeat(10_000);
        let presented = PresentedIdentity::new(Some(&long), Some("sub"), None);
        assert_eq!(
            presented.issuer.as_deref().map(str::len),
            Some(MAX_PRESENTED_FIELD_BYTES + 3)
        );
        assert_eq!(presented.subject.as_deref(), Some("sub"));
    }

    #[test]
    fn reason_labels_are_unique_and_snake_case() {
        let mut labels = std::collections::BTreeSet::new();
        for reason in AuthRefusalReason::ALL {
            let label = reason.as_str();
            assert!(label.chars().all(|c| c.is_ascii_lowercase() || c == '_'));
            assert!(labels.insert(label), "duplicate label {label}");
        }
    }

    // D-SEC-06 (SRD PSA-12): counts made before registration reach Prometheus.
    #[test]
    fn counts_before_registration_carry_into_prometheus() {
        let metrics = AuthRefusalMetrics::new();
        let refusal = AuthRefusal::new(AuthRefusalReason::Expired);
        metrics.record(AuthSurface::Pool, &refusal, "test");
        let registry = Registry::new();
        metrics.register(&registry, "stargate_").unwrap();
        metrics.register(&registry, "stargate_").unwrap();
        metrics.record(AuthSurface::Pool, &refusal, "test");
        assert_eq!(
            metrics.count(AuthSurface::Pool, AuthRefusalReason::Expired),
            2
        );
        let families = registry.gather();
        let family = families
            .iter()
            .find(|family| family.name() == "stargate_auth_refusals_total")
            .expect("refusal counter registered");
        let expired = family
            .get_metric()
            .iter()
            .find(|metric| {
                metric
                    .get_label()
                    .iter()
                    .any(|label| label.value() == "expired")
                    && metric
                        .get_label()
                        .iter()
                        .any(|label| label.value() == "pool")
            })
            .expect("expired series exists");
        assert_eq!(expired.get_counter().value(), 2.0);
    }
}
