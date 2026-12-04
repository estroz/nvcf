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

//! Who may open a WatchStargates stream, and how many at once.
//!
//! Implements:
//! - SDD 3.7, D-DSC-01 (SRD DSC-10): with the issuer registry configured, WatchStargates
//!   requires a pool token whose identity holds any right ([`AuthPurpose::Discover`]). A
//!   missing or invalid token is refused. Live projected-token streams are revalidated like
//!   tunnels (SDD 4.7, D-SEC-03, SRD PSA-06) and end when their credential lapses.
//! - SDD 3.4, D-SG-17 (SRD OVL-06, SEC-L2-08): at most `--max-watches-per-principal`
//!   concurrent streams per authenticated principal (a pool ID; a legacy token's routing
//!   key, or the token itself when it has none), and, for unauthenticated streams, a global
//!   cap ([`unauthenticated_cap`]: none by default in open mode, 1024 by default in the v1
//!   migration mode, `--max-unauthenticated-watches` in either); more are refused with
//!   `RESOURCE_EXHAUSTED`. Dead connections release their streams through HTTP/2 keepalive
//!   on the control-plane server (`runtime::server_tasks`).
//!
//! Compatibility: without the issuer registry (legacy worker tokens only, the development
//! open mode, or the fail-closed default with no authenticator) WatchStargates stays
//! unauthenticated and uncapped, as it always was, unless an operator sets a cap; only the registration stream and the
//! tunnel handshake are refused in the fail-closed default. With the registry, released
//! Pylons, which send no token on WatchStargates, are refused unless
//! `--allow-unauthenticated-v1-watch` is set: then a request without a token gets the v1
//! list only (no v2 field, no remote replica), as before this change. Pylons that send a
//! legacy worker token are authenticated through the legacy path and capped by routing key.
//!
//! Refusals map to gRPC codes a client can act on: `UNAUTHENTICATED` (missing or invalid
//! token: fix the credential), `PERMISSION_DENIED` (no right), `UNAVAILABLE` (issuer keys or
//! the legacy auth service unavailable: retry), `RESOURCE_EXHAUSTED` (too many streams:
//! back off), `INVALID_ARGUMENT` (unknown scope or version).

use std::collections::HashMap;
use std::sync::Arc;

use parking_lot::Mutex;
use stargate_proto::pb::WatchStargatesRequest;
use tonic::Status;
use tracing::{debug, warn};

use super::replica_list::ListView;
use crate::auth::{
    AuthPurpose, AuthRefusal, AuthRefusalReason, PoolPrincipal, WorkerAuthenticator,
};
use crate::metrics::StargateMetrics;

/// Default `--max-watches-per-principal`: a pool's proxy replicas share one principal, and
/// each holds one stream per seed; Stargate replicas of other regions and local peers share
/// the replica identity's principal.
pub const DEFAULT_MAX_WATCHES_PER_PRINCIPAL: usize = 256;

/// Default cap on unauthenticated streams, all callers together, in the v1 migration mode
/// (issuer registry with `--allow-unauthenticated-v1-watch`). Open mode (no registry, the
/// released behaviour) is uncapped unless `--max-unauthenticated-watches` is set.
pub const DEFAULT_MAX_UNAUTHENTICATED_WATCHES: usize = 1024;

/// The cap on unauthenticated streams for `auth`: `configured` (`--max-unauthenticated-watches`)
/// in either mode; otherwise none in open mode, which keeps the released behaviour of an
/// uncapped WatchStargates (released Pylons watch Stargate directly, and a cap would leave
/// them unregistered), and [`DEFAULT_MAX_UNAUTHENTICATED_WATCHES`] in the v1 migration mode.
// D-SG-17 (SRD OVL-06): a new limit on a released path is opt-in.
pub(crate) fn unauthenticated_cap(
    auth: WatchStargatesAuth,
    configured: Option<usize>,
) -> Option<usize> {
    match (configured, auth) {
        (Some(cap), _) => Some(cap),
        (None, WatchStargatesAuth::Open) => None,
        (None, WatchStargatesAuth::PoolToken { .. }) => Some(DEFAULT_MAX_UNAUTHENTICATED_WATCHES),
    }
}

/// The one principal unauthenticated streams share for the global cap.
const UNAUTHENTICATED_PRINCIPAL: &str = "unauthenticated";

/// How WatchStargates authenticates callers (D-DSC-01).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum WatchStargatesAuth {
    /// No authentication, as before WatchStargates v2: the mode without an issuer registry.
    #[default]
    Open,
    /// A pool token with any right is required (the mode with an issuer registry).
    PoolToken {
        /// Lets a request without a token read the v1 list (`--allow-unauthenticated-v1-watch`),
        /// for released Pylons during the migration window (SRD PSA-13).
        allow_unauthenticated_v1: bool,
    },
}

/// `reason` label values of `watch_stargates_refusals_total`.
pub(crate) const REFUSAL_REASONS: [&str; 6] = [
    "invalid_request",
    "unauthenticated",
    "permission_denied",
    "auth_unavailable",
    "principal_limit",
    "unauthenticated_limit",
];

/// `auth` label values of `watch_stargates_streams_total`.
pub(crate) const STREAM_AUTH: [&str; 4] = ["open", "pool", "legacy", "unauthenticated_v1"];

/// Concurrent streams per principal (D-SG-17).
#[derive(Debug)]
pub(crate) struct PrincipalLimiter {
    max: usize,
    active: Mutex<HashMap<String, usize>>,
}

impl PrincipalLimiter {
    pub(crate) fn new(max: usize) -> Arc<Self> {
        Arc::new(Self {
            max,
            active: Mutex::new(HashMap::new()),
        })
    }

    /// A permit for one more stream of `principal`, or `None` at the cap.
    pub(crate) fn try_acquire(self: &Arc<Self>, principal: String) -> Option<WatchPermit> {
        let mut active = self.active.lock();
        let count = active.entry(principal.clone()).or_insert(0);
        if *count >= self.max {
            if *count == 0 {
                active.remove(&principal);
            }
            return None;
        }
        *count += 1;
        Some(WatchPermit {
            limiter: self.clone(),
            principal,
        })
    }

    #[cfg(test)]
    pub(crate) fn active(&self, principal: &str) -> usize {
        self.active.lock().get(principal).copied().unwrap_or(0)
    }
}

/// One counted stream; released on drop.
#[derive(Debug)]
pub(crate) struct WatchPermit {
    limiter: Arc<PrincipalLimiter>,
    principal: String,
}

impl Drop for WatchPermit {
    fn drop(&mut self) {
        let mut active = self.limiter.active.lock();
        if let Some(count) = active.get_mut(&self.principal) {
            *count = count.saturating_sub(1);
            if *count == 0 {
                active.remove(&self.principal);
            }
        }
    }
}

/// Keeps the per-view stream gauge and the principal permit for one stream's life.
pub(crate) struct StreamGuard {
    _permit: Option<WatchPermit>,
    metrics: Option<Arc<StargateMetrics>>,
    view: ListView,
}

impl StreamGuard {
    pub(super) fn new(
        permit: Option<WatchPermit>,
        metrics: Option<Arc<StargateMetrics>>,
        view: ListView,
    ) -> Self {
        if let Some(metrics) = &metrics {
            metrics.watch_stargates_active_streams(view.label()).inc();
        }
        Self {
            _permit: permit,
            metrics,
            view,
        }
    }
}

impl Drop for StreamGuard {
    fn drop(&mut self) {
        if let Some(metrics) = &self.metrics {
            metrics
                .watch_stargates_active_streams(self.view.label())
                .dec();
        }
    }
}

/// An admitted stream.
pub(crate) struct AdmittedWatch {
    pub(crate) view: ListView,
    /// The projected-token principal to revalidate; `None` for open, legacy and
    /// unauthenticated v1 streams.
    pub(crate) principal: Option<Arc<PoolPrincipal>>,
    pub(crate) guard: StreamGuard,
}

/// Admission of WatchStargates streams.
#[derive(Clone)]
pub(crate) struct WatchAccess {
    pub(crate) auth: WatchStargatesAuth,
    pub(crate) authenticator: Arc<dyn WorkerAuthenticator>,
    /// Per authenticated principal.
    pub(crate) limiter: Arc<PrincipalLimiter>,
    /// All unauthenticated streams together; `None` is uncapped.
    pub(crate) unauthenticated: Option<Arc<PrincipalLimiter>>,
    pub(crate) metrics: Option<Arc<StargateMetrics>>,
}

impl WatchAccess {
    fn refuse(&self, reason: &'static str, status: Status) -> Status {
        if let Some(metrics) = &self.metrics {
            metrics.watch_stargates_refusals_total(reason).inc();
        }
        status
    }

    fn accept(
        &self,
        view: ListView,
        auth: &'static str,
        principal: Option<Arc<PoolPrincipal>>,
        permit: Option<WatchPermit>,
    ) -> AdmittedWatch {
        if let Some(metrics) = &self.metrics {
            metrics
                .watch_stargates_streams_total(view.label(), auth)
                .inc();
        }
        AdmittedWatch {
            view,
            principal,
            guard: StreamGuard::new(permit, self.metrics.clone(), view),
        }
    }

    /// A permit under the global unauthenticated cap (none when uncapped), or the refusal.
    fn unauthenticated_permit(&self) -> Result<Option<WatchPermit>, Status> {
        let Some(limiter) = &self.unauthenticated else {
            return Ok(None);
        };
        limiter
            .try_acquire(UNAUTHENTICATED_PRINCIPAL.to_owned())
            .map(Some)
            .ok_or_else(|| {
                warn!(
                    max = limiter.max,
                    "too many concurrent unauthenticated WatchStargates streams"
                );
                self.refuse(
                    "unauthenticated_limit",
                    Status::resource_exhausted("too many concurrent WatchStargates streams"),
                )
            })
    }

    // D-DSC-01 (SRD DSC-10): authenticate the caller; D-SG-17 (SRD OVL-06): cap its streams.
    /// Checks a WatchStargates request: its version and scope, the caller's token under the
    /// configured [`WatchStargatesAuth`], and the caller's stream count.
    pub(crate) async fn admit(
        &self,
        token: Option<&str>,
        request: &WatchStargatesRequest,
    ) -> Result<AdmittedWatch, Status> {
        let view = ListView::from_request(request)
            .map_err(|reason| self.refuse("invalid_request", Status::invalid_argument(reason)))?;
        let allow_unauthenticated_v1 = match self.auth {
            WatchStargatesAuth::Open => {
                let permit = self.unauthenticated_permit()?;
                return Ok(self.accept(view, "open", None, permit));
            }
            WatchStargatesAuth::PoolToken {
                allow_unauthenticated_v1,
            } => allow_unauthenticated_v1,
        };
        let token = token.filter(|token| !token.trim().is_empty());
        if token.is_none() && view == ListView::V1 && allow_unauthenticated_v1 {
            let permit = self.unauthenticated_permit()?;
            debug!("unauthenticated v1 WatchStargates stream accepted (migration mode)");
            return Ok(self.accept(view, "unauthenticated_v1", None, permit));
        }
        let result = self
            .authenticator
            .authenticate_for(token, AuthPurpose::Discover)
            .await
            .map_err(|error| {
                let reason = AuthRefusal::from_error(&error).map(|refusal| refusal.reason);
                warn!(
                    reason = reason.map_or("other", AuthRefusalReason::as_str),
                    view = view.label(),
                    "WatchStargates authentication failed"
                );
                match reason {
                    Some(AuthRefusalReason::MissingRight) => self.refuse(
                        "permission_denied",
                        Status::permission_denied("identity holds no right"),
                    ),
                    Some(
                        AuthRefusalReason::KeysUnavailable | AuthRefusalReason::LegacyUnavailable,
                    ) => self.refuse(
                        "auth_unavailable",
                        Status::unavailable("authentication is unavailable; retry"),
                    ),
                    _ => self.refuse(
                        "unauthenticated",
                        Status::unauthenticated("authentication failed"),
                    ),
                }
            })?;
        let (principal_key, auth, principal) = match result.pool {
            Some(pool) => (format!("pool:{}", pool.pool_id), "pool", Some(pool)),
            None => (legacy_principal(&result.routing_key, token), "legacy", None),
        };
        let Some(permit) = self.limiter.try_acquire(principal_key.clone()) else {
            // A token-derived key is never logged.
            let logged = if principal_key.starts_with("legacy-token:") {
                "legacy-token"
            } else {
                principal_key.as_str()
            };
            warn!(
                principal = %logged,
                max = self.limiter.max,
                "too many concurrent WatchStargates streams for one principal"
            );
            return Err(self.refuse(
                "principal_limit",
                Status::resource_exhausted(
                    "too many concurrent WatchStargates streams for this principal",
                ),
            ));
        };
        Ok(self.accept(view, auth, principal, Some(permit)))
    }
}

/// The cap principal of a legacy worker token: its routing key, or, for a token bound to no
/// routing key, a hash of the token, so unscoped legacy callers do not share one cap.
fn legacy_principal(routing_key: &Option<String>, token: Option<&str>) -> String {
    match routing_key {
        Some(routing_key) => format!("legacy:{routing_key}"),
        None => format!(
            "legacy-token:{:016x}",
            xxhash_rust::xxh3::xxh3_64(token.unwrap_or("").as_bytes())
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // D-SG-17 (SRD OVL-06): the cap is per principal, and a finished stream frees its slot.
    #[test]
    fn limiter_caps_each_principal_and_releases_on_drop() {
        let limiter = PrincipalLimiter::new(2);
        let first = limiter.try_acquire("pool:a".to_owned()).unwrap();
        let _second = limiter.try_acquire("pool:a".to_owned()).unwrap();
        assert!(limiter.try_acquire("pool:a".to_owned()).is_none());
        let _other = limiter.try_acquire("pool:b".to_owned()).unwrap();
        drop(first);
        assert_eq!(limiter.active("pool:a"), 1);
        let _third = limiter.try_acquire("pool:a".to_owned()).unwrap();
        assert_eq!(limiter.active("pool:a"), 2);
        let zero = PrincipalLimiter::new(0);
        assert!(zero.try_acquire("pool:a".to_owned()).is_none());
        assert!(
            zero.active.lock().is_empty(),
            "a refused principal leaves no entry"
        );
    }
    // D-SG-17 (SRD OVL-06): open mode keeps the released, uncapped behaviour by default; the v1
    // migration mode is capped at 1024 by default; a configured cap applies in either mode.
    #[test]
    fn unauthenticated_cap_defaults_per_mode() {
        let migration = WatchStargatesAuth::PoolToken {
            allow_unauthenticated_v1: true,
        };
        assert_eq!(unauthenticated_cap(WatchStargatesAuth::Open, None), None);
        assert_eq!(unauthenticated_cap(migration, None), Some(1024));
        assert_eq!(
            unauthenticated_cap(WatchStargatesAuth::Open, Some(5)),
            Some(5)
        );
        assert_eq!(unauthenticated_cap(migration, Some(5)), Some(5));
    }

    // D-SG-17 (SRD OVL-06): legacy tokens without a routing key do not share one cap.
    #[test]
    fn unscoped_legacy_tokens_have_their_own_principal() {
        let a = legacy_principal(&None, Some("token-a"));
        let b = legacy_principal(&None, Some("token-b"));
        assert_ne!(a, b);
        assert!(a.starts_with("legacy-token:") && !a.contains("token-a"));
        assert_eq!(
            legacy_principal(&Some("rk".to_owned()), Some("token-a")),
            "legacy:rk"
        );
    }
}
