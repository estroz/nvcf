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
//! during the compatibility window. [`PoolAuthenticator`] routes each token:
//! a JWT whose unverified `iss` is a registry issuer goes to the projected
//! verifier, anything else goes to the legacy `AuthLlmWorker` authenticator
//! when one is configured, and is refused otherwise. Dispatch is by issuer,
//! not by token syntax, because an NVCF worker token may itself be a JWT;
//! a forged token that names a trusted issuer is still verified (and
//! refused) by the projected path, never retried over the weaker one
//! (PSA-12).
//!
//! Compatibility: without `--issuer-registry-path` Stargate keeps today's
//! wiring (the `GrpcWorkerAuthenticator` or the open default), so released
//! launch specifications behave unchanged. The production configuration check
//! in `main/startup.rs` rejects the open default.

use std::sync::Arc;

use super::projected::ProjectedTokenAuthenticator;
use super::refusal::{AuthRefusal, AuthRefusalMetrics, AuthRefusalReason, AuthSurface};
use super::{AuthPurpose, AuthResult, WorkerAuthenticator};

/// Pool authenticator combining projected tokens and legacy worker tokens.
// D-SEC-06 (SRD PSA-04): refuses unauthenticated pool connections once configured.
// D-SEC-08 (SRD PSA-13): legacy worker tokens coexist, selected per token.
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
    async fn authenticate(&self, token: Option<&str>) -> anyhow::Result<AuthResult> {
        self.authenticate_for(token, AuthPurpose::Any).await
    }

    async fn authenticate_for(
        &self,
        token: Option<&str>,
        purpose: AuthPurpose,
    ) -> anyhow::Result<AuthResult> {
        let Some(token) = token.filter(|token| !token.trim().is_empty()) else {
            return Err(self.refuse(AuthRefusalReason::MissingToken, purpose));
        };
        if self.projected.verifier().claims_trusted_issuer(token) {
            return self.projected.authenticate_for(Some(token), purpose).await;
        }
        let Some(legacy) = &self.legacy else {
            return Err(self.refuse(AuthRefusalReason::LegacyNotConfigured, purpose));
        };
        // Legacy worker tokens carry both rights, as today (PSA-13).
        match legacy.authenticate_for(Some(token), purpose).await {
            Ok(result) => Ok(result),
            Err(error) => {
                let refusal = AuthRefusal::new(AuthRefusalReason::LegacyRejected);
                self.metrics
                    .record(AuthSurface::Pool, &refusal, purpose.as_str());
                Err(error.context(refusal))
            }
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
