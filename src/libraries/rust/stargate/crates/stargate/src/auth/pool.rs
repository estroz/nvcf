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

//! Fail-closed pool authentication with the legacy worker-token path.
//!
//! SDD 4.7, D-SEC-06 (SRD PSA-04, PSA-12): when the issuer registry is
//! configured, Stargate refuses every pool connection that does not present
//! a credential one of the configured authenticators accepts. There is no
//! anonymous fallback in this mode.
//!
//! SDD 4.7, D-SEC-08 (SRD PSA-13): legacy Pylons keep NVCF worker tokens
//! during the compatibility window. [`PoolAuthenticator`] routes each token
//! with [`TokenVerifier::route`], which reads only the unverified `iss` (and
//! `sub`):
//! - a token naming a registry issuer goes to the projected verifier only;
//!   if it then fails verification it is refused, never retried over the
//!   legacy path (PSA-12);
//! - a Kubernetes service-account token from any other issuer is refused as
//!   `unknown_issuer`, so cluster credentials are never forwarded to the NVCF
//!   API;
//! - tokens over 16 KiB are refused as `malformed` before decoding;
//! - anything else goes to the legacy `AuthLlmWorker` authenticator when one
//!   is configured, and is refused otherwise.
//!
//! Dispatch is by issuer, not by token syntax, because an NVCF worker token
//! may itself be a JWT.
//!
//! Remaining legacy weakness (PSA-13 window): a legacy worker token proves
//! only a routing key, not a pool. Legacy registrations are kept apart from
//! projected ones (registration IDs are scoped by principal, and a legacy
//! handshake can attach only to a legacy registration), but two legacy
//! holders of the same routing key can still claim each other's
//! `inference_server_id`, as today.

use std::sync::Arc;

use std::time::Duration;

use super::projected::{PoolPrincipal, ProjectedTokenAuthenticator, TokenRoute};
use super::refusal::{AuthRefusal, AuthRefusalMetrics, AuthRefusalReason, AuthSurface};
use super::{AuthPurpose, AuthResult, WorkerAuthenticator};

/// Pool authenticator combining projected tokens and legacy worker tokens.
// D-SEC-06 (SRD PSA-04): refuses unauthenticated pool connections once configured.
// D-SEC-08 (SRD PSA-13): legacy worker tokens coexist, selected per token by issuer.
pub struct PoolAuthenticator {
    projected: Arc<ProjectedTokenAuthenticator>,
    legacy: Option<Arc<dyn WorkerAuthenticator>>,
    metrics: Arc<AuthRefusalMetrics>,
}

impl PoolAuthenticator {
    /// Creates the authenticator. `legacy` is the `AuthLlmWorker`
    /// authenticator for worker tokens, if the compatibility window is open.
    pub fn new(
        projected: Arc<ProjectedTokenAuthenticator>,
        legacy: Option<Arc<dyn WorkerAuthenticator>>,
        metrics: Arc<AuthRefusalMetrics>,
    ) -> Self {
        Self {
            projected,
            legacy,
            metrics,
        }
    }

    fn refuse(&self, reason: AuthRefusalReason, purpose: AuthPurpose) -> anyhow::Error {
        let refusal = AuthRefusal::new(reason);
        self.metrics
            .record(AuthSurface::Pool, &refusal, purpose.as_str());
        anyhow::Error::new(refusal)
    }
}

#[async_trait::async_trait]
impl WorkerAuthenticator for PoolAuthenticator {
    /// Without a purpose, the strictest one applies (`ServeAndPublish`).
    async fn authenticate(&self, token: Option<&str>) -> anyhow::Result<AuthResult> {
        self.authenticate_for(token, AuthPurpose::ServeAndPublish)
            .await
    }

    async fn authenticate_for(
        &self,
        token: Option<&str>,
        purpose: AuthPurpose,
    ) -> anyhow::Result<AuthResult> {
        let Some(token) = token.filter(|token| !token.trim().is_empty()) else {
            return Err(self.refuse(AuthRefusalReason::MissingToken, purpose));
        };
        match self.projected.verifier().route(token) {
            TokenRoute::Projected => {
                return self.projected.authenticate_for(Some(token), purpose).await;
            }
            TokenRoute::Oversized => return Err(self.refuse(AuthRefusalReason::Malformed, purpose)),
            TokenRoute::ForeignServiceAccount => {
                let refusal = AuthRefusal::with_presented(
                    AuthRefusalReason::UnknownIssuer,
                    super::TokenVerifier::presented_identity(token),
                );
                self.metrics
                    .record(AuthSurface::Pool, &refusal, purpose.as_str());
                return Err(anyhow::Error::new(refusal));
            }
            TokenRoute::Legacy => {}
        }
        let Some(legacy) = &self.legacy else {
            return Err(self.refuse(AuthRefusalReason::LegacyNotConfigured, purpose));
        };
        // Legacy worker tokens carry both rights, as today (PSA-13).
        match legacy.authenticate_for(Some(token), purpose).await {
            Ok(result) => Ok(result),
            Err(error) => {
                let reason = if is_legacy_refusal(&error) {
                    AuthRefusalReason::LegacyRejected
                } else {
                    AuthRefusalReason::LegacyUnavailable
                };
                let refusal = AuthRefusal::new(reason);
                self.metrics
                    .record(AuthSurface::Pool, &refusal, purpose.as_str());
                Err(error.context(refusal))
            }
        }
    }

    fn revalidate_pool(
        &self,
        principal: &Arc<PoolPrincipal>,
    ) -> Result<Arc<PoolPrincipal>, AuthRefusal> {
        self.projected.revalidate_pool(principal)
    }

    fn revalidate_discovery(
        &self,
        principal: &Arc<PoolPrincipal>,
    ) -> Result<Arc<PoolPrincipal>, AuthRefusal> {
        WorkerAuthenticator::revalidate_discovery(self.projected.as_ref(), principal)
    }

    fn revalidation_interval(&self) -> Option<Duration> {
        self.projected.revalidation_interval()
    }

    fn expiry_close_grace(&self) -> Duration {
        self.projected.expiry_close_grace()
    }

    fn record_refusal(&self, refusal: &AuthRefusal, context: &str) {
        self.metrics.record(AuthSurface::Pool, refusal, context);
    }

    fn register_metrics(
        &self,
        registry: &prometheus::Registry,
        prefix: &str,
    ) -> anyhow::Result<()> {
        self.metrics.register(registry, prefix)
    }
}

/// Whether a legacy authenticator error is a credential refusal (as opposed
/// to the NVCF API being unreachable). Errors that are not gRPC statuses are
/// treated as refusals.
fn is_legacy_refusal(error: &anyhow::Error) -> bool {
    use tonic::Code;
    match error.downcast_ref::<tonic::Status>() {
        Some(status) => matches!(
            status.code(),
            Code::Unauthenticated
                | Code::PermissionDenied
                | Code::InvalidArgument
                | Code::NotFound
                | Code::FailedPrecondition
        ),
        None => true,
    }
}
