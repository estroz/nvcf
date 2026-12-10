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

//! Routing scope: which pools a request may reach (SDD 3.4, D-SG-10; SRD SEL-02, UC-5).
//!
//! Each pool's cluster has scope attributes in the issuer registry (D-SEC-04), for example
//! `scopes: { ec: "true" }`; the pool's own announcement never sets them. A request names its
//! scope in `x-routing-scope`, a trusted header read only from an authenticated upstream
//! (D-API-02, ING-11). A request with no scope is export-controlled (`ec`), the most
//! restrictive scope. On every routing attempt, retries included, every candidate outside the
//! request's scope is excluded (`run::ProxyRequestRun::refresh_routing_exclusions`), so a retry
//! can never widen the scope; when no candidate of the model is in scope, the request is refused
//! as not routable (404 `no_eligible_candidates`, the alias of `model_not_routable`), never
//! sent elsewhere.
//!
//! Rules:
//!
//! - Request scope ([`RequestScope::from_request`]): the `x-routing-scope` value, trimmed and
//!   lowercased, when the request came through upstream authentication (the request carries
//!   `auth::upstream::UpstreamCaller`); otherwise [`DEFAULT_ROUTING_SCOPE`]. A value that is
//!   blank or not visible ASCII, and a header sent more than once, also mean
//!   [`DEFAULT_ROUTING_SCOPE`]: Stargate never picks one of several values, because a gateway
//!   that appends its own value to a caller's instead of replacing it would otherwise let the
//!   caller choose. A default is counted by reason
//!   (`stargate_routing_scope_defaulted_total{reason}`: `absent`, `untrusted`, `unusable`,
//!   `repeated`).
//! - Pool scope ([`RoutingScopes::pool_in_scope`]): a pool is in scope `s` when the registry
//!   entry of its cluster sets the attribute `s` (names compared without case) to `"true"`
//!   (without case). Should the entry name `s` more than once in different cases, every one must
//!   be `"true"` (fail closed on an ambiguous entry). The cluster is the first segment of the pool ID
//!   `<cluster>/<namespace>/<service account>` (`PoolIdentity::cluster_of`), the ID under which
//!   both control-stream pools and projected-token registrations are placed. A pool without
//!   such an ID (legacy worker-token registrations) or whose cluster left the registry is in no
//!   scope. The registry is read live, so a reload applies from the next attempt.
//!
//! Design note (D-SG-10): the SDD names `ec` as an example and "a request with no scope is
//! treated as EC", but does not say how scopes nest. Here a scope is a name a cluster is
//! allowed to serve, and nothing is implied between names: a cluster that serves both EC and
//! other traffic lists both (`scopes: { ec: "true", global: "true" }`), and the gateway's non-EC
//! account sends `x-routing-scope: global` (or whatever name the operator chose).
//!
//! Compatibility (SRD ING-18; the nvcf compatibility contract: new requirements behind an
//! explicit opt-in): enforcement is off unless Stargate runs with `--enforce-routing-scope`,
//! which requires `--require-upstream-auth` (so the header can come only from the verified
//! gateway) and is required by `--production-config-check`. Without it nothing is filtered, as
//! before: existing registries without scope attributes and legacy pools keep serving.
//!
//! Misconfiguration guard: with enforcement on and no registry cluster serving any scope, every
//! request would be refused as not routable. `--production-config-check` therefore refuses to
//! start in that state (`main/startup.rs`); otherwise Stargate logs an error at startup, again
//! whenever a routing attempt first sees a registry revision in that state, and exports
//! `stargate_routing_scope_clusters` (0 in that state) ([`RoutingScopes::snapshot`]).

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use axum::http::HeaderMap;
use dynamo_pool_link::headers::HEADER_ROUTING_SCOPE;

use crate::auth::issuer_registry::{IssuerRegistry, RegistrySnapshot};
use crate::auth::projected::PoolIdentity;

use super::inputs::RequestInputMetrics;

/// The scope of a request without one: export-controlled, the most restrictive (SRD SEL-02).
pub(crate) const DEFAULT_ROUTING_SCOPE: &str = "ec";

/// The value of a scope attribute that puts a cluster's pools in that scope.
const IN_SCOPE_VALUE: &str = "true";

/// Why a request got [`DEFAULT_ROUTING_SCOPE`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ScopeDefault {
    /// No `x-routing-scope`.
    Absent,
    /// The request did not pass upstream authentication, so its header is not trusted.
    Untrusted,
    /// Blank, or not visible ASCII.
    Unusable,
    /// More than one `x-routing-scope` value.
    Repeated,
}

impl ScopeDefault {
    /// Every reason, a label value of `routing_scope_defaulted_total`.
    pub(crate) const ALL: [Self; 4] = [
        Self::Absent,
        Self::Untrusted,
        Self::Unusable,
        Self::Repeated,
    ];

    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::Absent => "absent",
            Self::Untrusted => "untrusted",
            Self::Unusable => "unusable",
            Self::Repeated => "repeated",
        }
    }
}

/// A request's routing scope.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct RequestScope {
    /// The scope name, lowercase.
    pub(crate) name: String,
    /// Why the request got [`DEFAULT_ROUTING_SCOPE`]; `None` when it gave its own scope.
    pub(crate) defaulted: Option<ScopeDefault>,
}

impl Default for RequestScope {
    /// [`DEFAULT_ROUTING_SCOPE`], defaulted.
    fn default() -> Self {
        Self::from_request(&HeaderMap::new(), false)
    }
}

impl RequestScope {
    // D-SG-10 (SRD SEL-02), D-API-02 (SRD ING-11): the trusted scope header, else EC.
    /// The scope of a request with `headers`; `authenticated` says whether the request passed
    /// upstream authentication. An unauthenticated request's header is ignored: anyone could
    /// set it.
    /// More than one value is never resolved to one of them: it means
    /// [`DEFAULT_ROUTING_SCOPE`], like an absent value.
    pub(crate) fn from_request(headers: &HeaderMap, authenticated: bool) -> Self {
        let defaulted = |reason| Self {
            name: DEFAULT_ROUTING_SCOPE.to_owned(),
            defaulted: Some(reason),
        };
        let mut values = headers.get_all(HEADER_ROUTING_SCOPE).iter();
        let Some(value) = values.next() else {
            return defaulted(ScopeDefault::Absent);
        };
        if !authenticated {
            return defaulted(ScopeDefault::Untrusted);
        }
        if values.next().is_some() {
            return defaulted(ScopeDefault::Repeated);
        }
        match value
            .to_str()
            .ok()
            .map(str::trim)
            .filter(|value| !value.is_empty())
        {
            Some(name) => Self {
                name: name.to_ascii_lowercase(),
                defaulted: None,
            },
            None => defaulted(ScopeDefault::Unusable),
        }
    }
}

/// The pools' scopes, from the issuer registry. Present on `ProxyAppState` only when scope
/// enforcement is on (`--enforce-routing-scope`).
#[derive(Debug)]
pub(crate) struct RoutingScopes {
    registry: Arc<IssuerRegistry>,
    metrics: Arc<RequestInputMetrics>,
    /// The registry revision last checked for clusters that serve a scope (0: none yet).
    checked_revision: AtomicU64,
}

impl RoutingScopes {
    /// Scope enforcement over `registry`. Checks the registry at once, so a registry in which
    /// no cluster serves any scope is reported at startup.
    pub(crate) fn new(registry: Arc<IssuerRegistry>, metrics: Arc<RequestInputMetrics>) -> Self {
        let scopes = Self {
            registry,
            metrics,
            checked_revision: AtomicU64::new(0),
        };
        scopes.snapshot();
        scopes
    }

    // D-SG-10 (SRD SEL-02, UC-5): enforcement with no scoped cluster refuses everything; say so.
    /// The registry in force, read once per routing attempt. The first time a revision is
    /// seen, sets `stargate_routing_scope_clusters` to the number of clusters that serve at
    /// least one scope, and logs an error when that is zero.
    pub(crate) fn snapshot(&self) -> Arc<RegistrySnapshot> {
        let snapshot = self.registry.snapshot();
        if self
            .checked_revision
            .swap(snapshot.revision, Ordering::Relaxed)
            != snapshot.revision
        {
            let scoped = snapshot.routing_scoped_clusters();
            self.metrics.set_routing_scope_clusters(scoped);
            if scoped == 0 {
                tracing::error!(
                    registry_revision = snapshot.revision,
                    "routing scope is enforced but no issuer registry cluster serves any scope \
                     (no scopes attribute set to \"true\"): every request is refused as not routable"
                );
            }
        }
        snapshot
    }

    // D-SG-10 (SRD SEL-02, UC-5): a pool's scope comes from its cluster's registry entry.
    /// Whether the pool placed under `cluster_id` (its pool ID) is in `scope`, per `registry`.
    pub(crate) fn pool_in_scope(
        registry: &RegistrySnapshot,
        cluster_id: &str,
        scope: &str,
    ) -> bool {
        PoolIdentity::cluster_of(cluster_id)
            .and_then(|cluster| registry.cluster(cluster))
            .is_some_and(|cluster| {
                let mut named = cluster
                    .config
                    .scopes
                    .iter()
                    .filter(|(name, _)| name.eq_ignore_ascii_case(scope))
                    .peekable();
                named.peek().is_some()
                    && named.all(|(_, value)| value.eq_ignore_ascii_case(IN_SCOPE_VALUE))
            })
    }
}

/// An issuer registry for tests: cluster `us-ec` serves scopes `ec` and `global`, cluster
/// `eu-open` serves `global` only (its `ec` is `"false"`). Pool IDs are
/// `us-ec/team-a/pool` and `eu-open/team-b/pool`.
#[cfg(test)]
pub(super) const TEST_REGISTRY: &str = r#"
version: 1
clusters:
  - cluster_id: us-ec
    region: us-east-1
    scopes: { ec: "true", global: "true" }
    issuer: https://issuer.test/us-ec
    jwks:
      url: http://127.0.0.1:1/us-ec/keys
      refresh_interval_secs: 60
      max_key_age_secs: 3600
    namespaces:
      - name: team-a
        routing_keys: [""]
        identities:
          - service_account: pool
            rights: [serve]
  - cluster_id: eu-open
    region: eu-west-1
    scopes: { Global: "TRUE", ec: "false" }
    issuer: https://issuer.test/eu-open
    jwks:
      url: http://127.0.0.1:1/eu-open/keys
      refresh_interval_secs: 60
      max_key_age_secs: 3600
    namespaces:
      - name: team-b
        routing_keys: [""]
        identities:
          - service_account: pool
            rights: [serve]
"#;

/// [`RoutingScopes`] over `registry_yaml` (for example [`TEST_REGISTRY`]), counting in
/// `metrics`.
#[cfg(test)]
pub(super) fn test_routing_scopes(
    registry_yaml: &str,
    metrics: Arc<RequestInputMetrics>,
) -> Arc<RoutingScopes> {
    let config = crate::auth::issuer_registry::IssuerRegistryConfig::parse(registry_yaml)
        .expect("the test registry parses");
    Arc::new(RoutingScopes::new(
        IssuerRegistry::from_config(&config).expect("the test registry is valid"),
        metrics,
    ))
}

#[cfg(test)]
mod tests {
    use axum::http::{HeaderName, HeaderValue};

    use super::*;
    use crate::metrics::StargateMetrics;

    fn scope_header(values: &[&'static str]) -> HeaderMap {
        let mut headers = HeaderMap::new();
        for value in values {
            headers.append(
                HeaderName::from_static(HEADER_ROUTING_SCOPE),
                HeaderValue::from_static(value),
            );
        }
        headers
    }

    fn defaulted(reason: ScopeDefault) -> RequestScope {
        RequestScope {
            name: DEFAULT_ROUTING_SCOPE.to_owned(),
            defaulted: Some(reason),
        }
    }

    fn metrics() -> (Arc<StargateMetrics>, Arc<RequestInputMetrics>) {
        let stargate = StargateMetrics::new().unwrap();
        let inputs = RequestInputMetrics::register(&stargate).unwrap();
        (stargate, inputs)
    }

    // D-SG-10 (SRD SEL-02), D-API-02 (SRD ING-11): only an authenticated upstream sets the
    // scope; absent, unauthenticated, blank or repeated means EC, the most restrictive, never one
    // of several values.
    #[test]
    fn the_request_scope_is_trusted_only_from_an_authenticated_upstream() {
        assert_eq!(
            RequestScope::from_request(&scope_header(&[" Global "]), true),
            RequestScope {
                name: "global".to_owned(),
                defaulted: None
            }
        );
        for (headers, authenticated, reason) in [
            (scope_header(&[]), true, ScopeDefault::Absent),
            (scope_header(&[]), false, ScopeDefault::Absent),
            (scope_header(&["global"]), false, ScopeDefault::Untrusted),
            (scope_header(&["   "]), true, ScopeDefault::Unusable),
            (
                scope_header(&["global", "ec"]),
                true,
                ScopeDefault::Repeated,
            ),
            (
                scope_header(&["ec", "global"]),
                true,
                ScopeDefault::Repeated,
            ),
        ] {
            assert_eq!(
                RequestScope::from_request(&headers, authenticated),
                defaulted(reason),
                "{headers:?} authenticated={authenticated}"
            );
        }
        let mut non_ascii = HeaderMap::new();
        non_ascii.insert(
            HeaderName::from_static(HEADER_ROUTING_SCOPE),
            HeaderValue::from_bytes(b"\xffec").unwrap(),
        );
        assert_eq!(
            RequestScope::from_request(&non_ascii, true),
            defaulted(ScopeDefault::Unusable)
        );
        assert_eq!(RequestScope::default(), defaulted(ScopeDefault::Absent));
    }

    // D-SG-10 (SRD SEL-02, UC-5): a pool is in a scope only when its cluster's registry entry
    // sets that attribute to "true"; legacy pools and unknown clusters are in no scope.
    #[test]
    fn a_pools_scope_comes_from_its_clusters_registry_entry() {
        let snapshot = test_routing_scopes(TEST_REGISTRY, metrics().1).snapshot();
        let in_scope =
            |pool: &str, scope: &str| RoutingScopes::pool_in_scope(&snapshot, pool, scope);
        assert!(in_scope("us-ec/team-a/pool", "ec"));
        assert!(in_scope("us-ec/team-a/pool", "global"));
        assert!(!in_scope("eu-open/team-b/pool", "ec"), "ec: \"false\"");
        assert!(
            in_scope("eu-open/team-b/pool", "global"),
            "attribute names and values compare without case"
        );
        for pool in ["legacy-cluster", "unknown/team-a/pool", "/team-a/pool", ""] {
            assert!(!in_scope(pool, "ec"), "{pool}");
            assert!(!in_scope(pool, "global"), "{pool}");
        }
        assert!(!in_scope("us-ec/team-a/pool", "other"));
    }

    /// `TEST_REGISTRY` with the `us-ec` cluster's scopes replaced by `scopes` and the `eu-open`
    /// cluster's removed.
    fn registry_with_scopes(scopes: &str) -> String {
        TEST_REGISTRY
            .replace(r#"{ ec: "true", global: "true" }"#, scopes)
            .replace(
                r#"    scopes: { Global: "TRUE", ec: "false" }
"#,
                "",
            )
    }

    // D-SG-10 (SRD SEL-02, UC-5): an entry that names a scope twice in different cases is in that
    // scope only if every spelling is "true" (fail closed).
    #[test]
    fn an_ambiguous_scope_entry_fails_closed() {
        for (scopes, in_ec) in [
            (r#"{ ec: "false", EC: "true" }"#, false),
            (r#"{ ec: "true", EC: "TRUE" }"#, true),
        ] {
            let registry = registry_with_scopes(scopes);
            let snapshot = test_routing_scopes(&registry, metrics().1).snapshot();
            assert_eq!(
                RoutingScopes::pool_in_scope(&snapshot, "us-ec/team-a/pool", "ec"),
                in_ec,
                "{scopes}"
            );
        }
    }

    // D-SG-10 (SRD SEL-02, UC-5): enforcement over a registry in which no cluster serves any
    // scope is visible: `stargate_routing_scope_clusters` is 0 (and an error is logged).
    #[test]
    fn the_number_of_scoped_clusters_is_exported() {
        let gauge = |stargate: &StargateMetrics| {
            stargate
                .registry()
                .gather()
                .iter()
                .find(|family| family.name() == "stargate_routing_scope_clusters")
                .map(|family| family.get_metric()[0].get_gauge().value() as i64)
                .expect("the gauge is exported")
        };
        let (stargate, inputs) = metrics();
        test_routing_scopes(TEST_REGISTRY, inputs);
        assert_eq!(gauge(&stargate), 2);

        let (stargate, inputs) = metrics();
        test_routing_scopes(&registry_with_scopes(r#"{ ec: "false" }"#), inputs);
        assert_eq!(gauge(&stargate), 0);
    }
}
