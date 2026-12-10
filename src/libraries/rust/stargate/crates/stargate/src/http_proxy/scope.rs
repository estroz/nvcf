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
//!   `auth::upstream::UpstreamCaller`); otherwise, or when the value is blank or not visible
//!   ASCII, [`DEFAULT_ROUTING_SCOPE`]. A default is counted
//!   (`stargate_routing_scope_defaulted_total`).
//! - Pool scope ([`RoutingScopes::pool_in_scope`]): a pool is in scope `s` when the registry
//!   entry of its cluster sets the attribute `s` (names compared without case) to `"true"`
//!   (without case). The cluster is the first segment of the pool ID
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

use std::sync::Arc;

use axum::http::HeaderMap;
use dynamo_pool_link::headers::HEADER_ROUTING_SCOPE;

use crate::auth::issuer_registry::{IssuerRegistry, RegistrySnapshot};
use crate::auth::projected::PoolIdentity;

/// The scope of a request without one: export-controlled, the most restrictive (SRD SEL-02).
pub(crate) const DEFAULT_ROUTING_SCOPE: &str = "ec";

/// The value of a scope attribute that puts a cluster's pools in that scope.
const IN_SCOPE_VALUE: &str = "true";

/// A request's routing scope.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct RequestScope {
    /// The scope name, lowercase.
    pub(crate) name: String,
    /// Whether the request gave no usable scope and got [`DEFAULT_ROUTING_SCOPE`].
    pub(crate) defaulted: bool,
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
    pub(crate) fn from_request(headers: &HeaderMap, authenticated: bool) -> Self {
        let given = authenticated
            .then(|| headers.get(HEADER_ROUTING_SCOPE))
            .flatten()
            .and_then(|value| value.to_str().ok())
            .map(str::trim)
            .filter(|value| !value.is_empty());
        match given {
            Some(name) => Self {
                name: name.to_ascii_lowercase(),
                defaulted: false,
            },
            None => Self {
                name: DEFAULT_ROUTING_SCOPE.to_owned(),
                defaulted: true,
            },
        }
    }
}

/// The pools' scopes, from the issuer registry. Present on `ProxyAppState` only when scope
/// enforcement is on (`--enforce-routing-scope`).
#[derive(Debug)]
pub(crate) struct RoutingScopes {
    registry: Arc<IssuerRegistry>,
}

impl RoutingScopes {
    pub(crate) fn new(registry: Arc<IssuerRegistry>) -> Self {
        Self { registry }
    }

    /// The registry in force, read once per routing attempt.
    pub(crate) fn snapshot(&self) -> Arc<RegistrySnapshot> {
        self.registry.snapshot()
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
                cluster.config.scopes.iter().any(|(name, value)| {
                    name.eq_ignore_ascii_case(scope) && value.eq_ignore_ascii_case(IN_SCOPE_VALUE)
                })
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

/// [`RoutingScopes`] over [`TEST_REGISTRY`].
#[cfg(test)]
pub(super) fn test_routing_scopes() -> Arc<RoutingScopes> {
    let config = crate::auth::issuer_registry::IssuerRegistryConfig::parse(TEST_REGISTRY)
        .expect("the test registry parses");
    Arc::new(RoutingScopes::new(
        IssuerRegistry::from_config(&config).expect("the test registry is valid"),
    ))
}

#[cfg(test)]
mod tests {
    use axum::http::{HeaderName, HeaderValue};

    use super::*;

    fn scope_header(value: &'static str) -> HeaderMap {
        let mut headers = HeaderMap::new();
        headers.insert(
            HeaderName::from_static(HEADER_ROUTING_SCOPE),
            HeaderValue::from_static(value),
        );
        headers
    }

    // D-SG-10 (SRD SEL-02), D-API-02 (SRD ING-11): only an authenticated upstream sets the
    // scope; absent, blank or unauthenticated means EC.
    #[test]
    fn the_request_scope_is_trusted_only_from_an_authenticated_upstream() {
        let given = RequestScope::from_request(&scope_header(" Global "), true);
        assert_eq!(
            given,
            RequestScope {
                name: "global".to_owned(),
                defaulted: false
            }
        );
        for (headers, authenticated) in [
            (scope_header("global"), false),
            (scope_header("   "), true),
            (HeaderMap::new(), true),
        ] {
            assert_eq!(
                RequestScope::from_request(&headers, authenticated),
                RequestScope {
                    name: DEFAULT_ROUTING_SCOPE.to_owned(),
                    defaulted: true
                },
                "{headers:?} authenticated={authenticated}"
            );
        }
    }

    // D-SG-10 (SRD SEL-02, UC-5): a pool is in a scope only when its cluster's registry entry
    // sets that attribute to "true"; legacy pools and unknown clusters are in no scope.
    #[test]
    fn a_pools_scope_comes_from_its_clusters_registry_entry() {
        let snapshot = test_routing_scopes().snapshot();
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
}
