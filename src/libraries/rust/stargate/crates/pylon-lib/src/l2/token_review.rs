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

//! Who may read Pylon's accounting feed: the Kubernetes TokenReview check of the pool relay's
//! token (SDD 3.5, D-PXY-15; SDD 4.7, D-SEC-05, D-SEC-10; SRD PXY-07, PSA-10, SEC-L2-06).
//!
//! The pool relay dials Pylon's feed port and presents its projected service-account token
//! (audience `l2-feed`) in its first frame. pool-link's feed server asks a
//! `feed::FeedTokenValidator` who the token belongs to and accepts the connection only when the
//! answer is the configured relay account (`--l2-feed-relay-account`). pool-link has no
//! Kubernetes client (D-DEP-01), so the validator is Pylon's: [`TokenReviewValidator`] POSTs
//! pool-link's TokenReview body (`feed::token_review::request`) to the API server and reads the
//! answer with `feed::token_review::identity`.
//!
//! - Pylon authenticates to the API server with its own service-account token, re-read from the
//!   mounted file for every review (the kubelet rotates it), over TLS verified against the
//!   cluster CA the pod mounts ([`TokenReviewValidator::in_cluster`]).
//! - Pylon's service account needs `create` on `tokenreviews.authentication.k8s.io` (cluster
//!   scope; the `system:auth-delegator` ClusterRole grants it). Without it every relay connection
//!   is refused as "could not be checked" and the relay retries with backoff.
//! - D-SEC-10 (SRD SEC-L2-06): neither the relay's token, nor Pylon's own, nor the API server's
//!   answer (a TokenReview response echoes the token in `spec.token`) is logged. An error answer
//!   is reported by its status code only.
//!
//! Design note (D-PXY-15, D-PXY-10): Pylon links no Kubernetes client. The review is one POST
//! with Pylon's existing HTTP client (reqwest) and the in-cluster configuration every pod has
//! (`KUBERNETES_SERVICE_HOST`, `KUBERNETES_SERVICE_PORT`, the mounted service-account token and
//! CA), so the footprint stays Pylon's (SRD PXY-12).
//!
//! Design note (D-PXY-15): every relay connection costs one TokenReview, and a relay reconnects
//! only when its token expires or the connection breaks, so a pool of `N` Pylons with `R` relay
//! replicas makes about `N * R` reviews per token lifetime (one hour by default): no cache is
//! needed.

use std::fmt;
use std::future::Future;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::time::Duration;

use dynamo_pool_link::feed::{FeedAuthError, FeedTokenValidator, ServiceAccountName, token_review};
use reqwest::StatusCode;
use reqwest::header::{ACCEPT, AUTHORIZATION, CONTENT_TYPE};

/// Longest one TokenReview may take (5 s); past it the relay's connection is refused as "could
/// not be checked", and the relay retries.
pub const TOKEN_REVIEW_TIMEOUT: Duration = Duration::from_secs(5);

/// The service-account token every pod mounts (Pylon's own identity toward the API server).
pub const IN_CLUSTER_TOKEN_PATH: &str = "/var/run/secrets/kubernetes.io/serviceaccount/token";

/// The cluster CA every pod mounts, which signs the API server's certificate.
pub const IN_CLUSTER_CA_PATH: &str = "/var/run/secrets/kubernetes.io/serviceaccount/ca.crt";

/// The variables Kubernetes sets in every container with the API server's address.
const SERVICE_HOST_ENV: &str = "KUBERNETES_SERVICE_HOST";
const SERVICE_PORT_ENV: &str = "KUBERNETES_SERVICE_PORT";

/// Largest TokenReview answer read (64 KiB); a longer one is refused as unreadable.
const MAX_REVIEW_BYTES: usize = 64 * 1024;

/// Why the validator could not be built.
#[derive(Debug, thiserror::Error)]
pub enum TokenReviewError {
    /// Not in a Kubernetes pod: the API server's address is not set.
    #[error(
        "the L2 accounting feed checks relay tokens with the Kubernetes TokenReview API, but \
         {SERVICE_HOST_ENV} is not set (not in a Kubernetes pod)"
    )]
    NotInCluster,
    /// The cluster CA could not be read or parsed.
    #[error("cannot use the cluster CA {path}: {reason}")]
    Ca {
        /// The CA file.
        path: PathBuf,
        /// What failed.
        reason: String,
    },
    /// The HTTP client could not be built.
    #[error("cannot build the TokenReview HTTP client: {0}")]
    Client(String),
}

// D-PXY-15 (SRD PXY-07), D-SEC-05 (SRD PSA-10): the relay's identity, from the API server.
/// A [`FeedTokenValidator`] that asks the Kubernetes API server (TokenReview, audience
/// `l2-feed`) who a relay's token belongs to. Cheap to share; building it opens nothing.
#[derive(Clone)]
pub struct TokenReviewValidator {
    /// `<api server>/apis/authentication.k8s.io/v1/tokenreviews`.
    url: String,
    /// Pylon's own service-account token file, read for every review.
    credential: PathBuf,
    client: reqwest::Client,
    timeout: Duration,
}

impl fmt::Debug for TokenReviewValidator {
    // D-SEC-10 (SRD SEC-L2-06): no token, ever.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TokenReviewValidator")
            .field("url", &self.url)
            .field("credential", &self.credential)
            .field("timeout", &self.timeout)
            .finish_non_exhaustive()
    }
}

impl TokenReviewValidator {
    /// The validator of a pod: the API server from `KUBERNETES_SERVICE_HOST` and
    /// `KUBERNETES_SERVICE_PORT` (default 443), verified against [`IN_CLUSTER_CA_PATH`], with
    /// Pylon's own token from [`IN_CLUSTER_TOKEN_PATH`]. Fails outside a pod and when the CA
    /// cannot be read.
    pub fn in_cluster() -> Result<Self, TokenReviewError> {
        Self::from_env(
            |name| std::env::var(name).ok(),
            Path::new(IN_CLUSTER_CA_PATH),
            Path::new(IN_CLUSTER_TOKEN_PATH),
        )
    }

    /// [`Self::in_cluster`] with the environment `lookup` and the CA and token files given.
    pub fn from_env(
        lookup: impl Fn(&str) -> Option<String>,
        ca_path: &Path,
        credential: &Path,
    ) -> Result<Self, TokenReviewError> {
        let host = lookup(SERVICE_HOST_ENV)
            .map(|host| host.trim().to_owned())
            .filter(|host| !host.is_empty())
            .ok_or(TokenReviewError::NotInCluster)?;
        let port = lookup(SERVICE_PORT_ENV)
            .map(|port| port.trim().to_owned())
            .filter(|port| !port.is_empty())
            .unwrap_or_else(|| "443".to_owned());
        // An IPv6 address needs brackets in a URL.
        let host = if host.contains(':') && !host.starts_with('[') {
            format!("[{host}]")
        } else {
            host
        };
        let ca = std::fs::read(ca_path).map_err(|error| TokenReviewError::Ca {
            path: ca_path.to_owned(),
            reason: error.to_string(),
        })?;
        Self::new(
            format!("https://{host}:{port}"),
            Some((&ca, ca_path)),
            credential,
        )
    }

    /// A validator for the API server at `api_server` (`https://host:port`; `http://` only for
    /// tests), trusting only the CA bundle `ca` (with the path it came from, for errors) when
    /// given, else the platform roots, authenticating with the token in `credential`.
    pub fn new(
        api_server: impl Into<String>,
        ca: Option<(&[u8], &Path)>,
        credential: &Path,
    ) -> Result<Self, TokenReviewError> {
        // No client-level timeout: the review's own bound (`with_timeout`) covers the whole
        // exchange, reading Pylon's token and the answer included, whatever its length.
        let mut builder = reqwest::Client::builder().redirect(reqwest::redirect::Policy::none());
        if let Some((pem, path)) = ca {
            let certs = reqwest::Certificate::from_pem_bundle(pem).map_err(|error| {
                TokenReviewError::Ca {
                    path: path.to_owned(),
                    reason: error.to_string(),
                }
            })?;
            if certs.is_empty() {
                return Err(TokenReviewError::Ca {
                    path: path.to_owned(),
                    reason: "no certificate in the bundle".to_owned(),
                });
            }
            builder = builder.tls_certs_only(certs);
        }
        let client = builder
            .build()
            .map_err(|error| TokenReviewError::Client(error.to_string()))?;
        let api_server = api_server.into();
        Ok(Self {
            url: format!("{}{}", api_server.trim_end_matches('/'), token_review::PATH),
            credential: credential.to_owned(),
            client,
            timeout: TOKEN_REVIEW_TIMEOUT,
        })
    }

    /// The same validator with `timeout` as the bound on one whole review (reading Pylon's
    /// token, the request and the answer); longer or shorter than the default
    /// [`TOKEN_REVIEW_TIMEOUT`] alike. Past it the relay's connection is refused as "could not be
    /// checked" (the feed's open timeout, 5 s by default, also bounds an open).
    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    // D-SEC-10 (SRD SEC-L2-06): neither token nor answer is logged.
    async fn review(&self, token: &str) -> Result<ServiceAccountName, FeedAuthError> {
        tokio::time::timeout(self.timeout, self.review_unbounded(token))
            .await
            .unwrap_or_else(|_| {
                Err(FeedAuthError::Unavailable(format!(
                    "the TokenReview API did not answer within {:?}",
                    self.timeout
                )))
            })
    }

    async fn review_unbounded(&self, token: &str) -> Result<ServiceAccountName, FeedAuthError> {
        let credential = tokio::fs::read_to_string(&self.credential)
            .await
            .map_err(|error| {
                FeedAuthError::Unavailable(format!(
                    "cannot read Pylon's service-account token {}: {error}",
                    self.credential.display()
                ))
            })?;
        let credential = credential.trim();
        if credential.is_empty() {
            return Err(FeedAuthError::Unavailable(format!(
                "Pylon's service-account token {} is empty",
                self.credential.display()
            )));
        }
        let body = serde_json::to_vec(&token_review::request(token)).map_err(|error| {
            FeedAuthError::Unavailable(format!("TokenReview request not encoded: {error}"))
        })?;
        let mut response = self
            .client
            .post(&self.url)
            .header(AUTHORIZATION, format!("Bearer {credential}"))
            .header(CONTENT_TYPE, "application/json")
            .header(ACCEPT, "application/json")
            .body(body)
            .send()
            .await
            .map_err(|error| {
                // A transport error carries no body; reqwest does not include the request's
                // headers in its message.
                FeedAuthError::Unavailable(format!(
                    "the TokenReview API could not be reached: {}",
                    error.without_url()
                ))
            })?;
        let status = response.status();
        if !status.is_success() {
            // D-SEC-10 (SRD SEC-L2-06): an API error is reported by its code, never its body.
            if status == StatusCode::UNAUTHORIZED || status == StatusCode::FORBIDDEN {
                tracing::warn!(
                    %status,
                    "the L2 feed cannot check relay tokens: Pylon's service account needs create \
                     on tokenreviews (the system:auth-delegator ClusterRole)"
                );
            }
            return Err(FeedAuthError::Unavailable(format!(
                "the TokenReview API answered {status}"
            )));
        }
        let mut text = Vec::new();
        while let Some(chunk) = response.chunk().await.map_err(|error| {
            FeedAuthError::Unavailable(format!(
                "the TokenReview answer could not be read: {}",
                error.without_url()
            ))
        })? {
            if text.len() + chunk.len() > MAX_REVIEW_BYTES {
                return Err(FeedAuthError::Unavailable(
                    "the TokenReview answer is too large".to_owned(),
                ));
            }
            text.extend_from_slice(&chunk);
        }
        let answer: serde_json::Value = serde_json::from_slice(&text).map_err(|_| {
            FeedAuthError::Unavailable("the TokenReview answer is not JSON".to_owned())
        })?;
        token_review::identity(&answer)
    }
}

impl FeedTokenValidator for TokenReviewValidator {
    fn validate<'a>(
        &'a self,
        token: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<ServiceAccountName, FeedAuthError>> + Send + 'a>> {
        Box::pin(self.review(token))
    }
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};

    use axum::Router;
    use axum::http::HeaderMap;
    use axum::routing::post;

    use super::*;
    use crate::test_support::TestHttpServer;

    /// What the fake API server saw: the body and the authorization header of each review.
    type Seen = Arc<Mutex<Vec<(serde_json::Value, Option<String>)>>>;

    /// A stand-in API server that answers every TokenReview with `status` and `answer`.
    async fn fake_api_server(answer: serde_json::Value, status: u16) -> (TestHttpServer, Seen) {
        let seen: Seen = Arc::default();
        let recorded = seen.clone();
        let router = Router::new().route(
            token_review::PATH,
            post(move |headers: HeaderMap, body: axum::body::Bytes| {
                let recorded = recorded.clone();
                let answer = answer.clone();
                async move {
                    let authorization = headers
                        .get("authorization")
                        .and_then(|value| value.to_str().ok())
                        .map(str::to_owned);
                    recorded
                        .lock()
                        .unwrap()
                        .push((serde_json::from_slice(&body).unwrap(), authorization));
                    (
                        StatusCode::from_u16(status).unwrap(),
                        [("content-type", "application/json")],
                        answer.to_string(),
                    )
                }
            }),
        );
        (TestHttpServer::spawn(router).await, seen)
    }

    fn validator(server: &TestHttpServer, dir: &tempfile::TempDir) -> TokenReviewValidator {
        let credential = dir.path().join("token");
        std::fs::write(&credential, "pylon-own-token\n").unwrap();
        TokenReviewValidator::new(server.as_str(), None, &credential).unwrap()
    }

    // D-PXY-15 (SRD PXY-07), D-SEC-05 (SRD PSA-10): the review asks for the feed's audience with
    // Pylon's own token, and an authenticated relay service account is the answer.
    #[tokio::test]
    async fn an_authenticated_service_account_is_the_identity() {
        let (server, seen) = fake_api_server(
            serde_json::json!({
                "kind": "TokenReview",
                "spec": {"token": "relay-token"},
                "status": {
                    "authenticated": true,
                    "audiences": ["l2-feed"],
                    "user": {"username": "system:serviceaccount:team-a:pylon-pool-a-relay"},
                },
            }),
            201,
        )
        .await;
        let dir = tempfile::tempdir().unwrap();
        let validator = validator(&server, &dir);
        assert_eq!(
            validator.validate("relay-token").await,
            Ok(ServiceAccountName::new("team-a", "pylon-pool-a-relay"))
        );
        let seen = seen.lock().unwrap();
        assert_eq!(seen[0].0["spec"]["token"], "relay-token");
        assert_eq!(
            seen[0].0["spec"]["audiences"],
            serde_json::json!(["l2-feed"])
        );
        assert_eq!(seen[0].1.as_deref(), Some("Bearer pylon-own-token"));
    }

    // D-PXY-15 (SRD PXY-07), D-SEC-10 (SRD SEC-L2-06): an unauthenticated token is rejected; an
    // API server that refuses the review (missing RBAC) leaves the token unchecked, which the
    // relay retries, and no error names a token.
    #[tokio::test]
    async fn rejections_and_failures_are_told_apart() {
        let (server, _) = fake_api_server(
            serde_json::json!({"status": {"authenticated": false, "error": "token expired"}}),
            201,
        )
        .await;
        let dir = tempfile::tempdir().unwrap();
        assert_eq!(
            validator(&server, &dir).validate("old-token").await,
            Err(FeedAuthError::Rejected("token expired".to_owned()))
        );

        let (server, _) = fake_api_server(
            serde_json::json!({
                "kind": "Status",
                "status": "Failure",
                "message": "tokenreviews.authentication.k8s.io is forbidden, token relay-token",
                "reason": "Forbidden",
                "code": 403,
            }),
            403,
        )
        .await;
        let result = validator(&server, &dir).validate("relay-token").await;
        assert!(
            matches!(&result, Err(FeedAuthError::Unavailable(reason))
                if reason.contains("403") && !reason.contains("relay-token")
                    && !reason.contains("pylon-own-token")),
            "{result:?}"
        );

        // Pylon's own token missing: unchecked, naming the file only.
        let missing = TokenReviewValidator::new(server.as_str(), None, &dir.path().join("none"))
            .unwrap()
            .validate("relay-token")
            .await;
        assert!(
            matches!(&missing, Err(FeedAuthError::Unavailable(reason)) if reason.contains("none")),
            "{missing:?}"
        );
    }

    // D-PXY-15 (SRD PXY-07), D-SG-17 (SRD SEC-L2-08): an API server that does not answer within
    // the review's bound, or answers with more than 64 KiB, leaves the token unchecked (the
    // relay retries); the bound is the validator's, longer than the default when set so.
    #[tokio::test]
    async fn a_slow_or_oversize_answer_leaves_the_token_unchecked() {
        let dir = tempfile::tempdir().unwrap();
        let credential = dir.path().join("token");
        std::fs::write(&credential, "pylon-own-token").unwrap();
        let answer = |delay: Duration, body: String| {
            Router::new().route(
                token_review::PATH,
                post(move || {
                    let body = body.clone();
                    async move {
                        tokio::time::sleep(delay).await;
                        (
                            StatusCode::CREATED,
                            [("content-type", "application/json")],
                            body,
                        )
                    }
                }),
            )
        };
        let authenticated = serde_json::json!({
            "status": {
                "authenticated": true,
                "audiences": ["l2-feed"],
                "user": {"username": "system:serviceaccount:team-a:pylon-pool-a-relay"},
            },
        })
        .to_string();

        let slow =
            TestHttpServer::spawn(answer(Duration::from_millis(400), authenticated.clone())).await;
        let result = TokenReviewValidator::new(slow.as_str(), None, &credential)
            .unwrap()
            .with_timeout(Duration::from_millis(100))
            .validate("relay-token")
            .await;
        assert!(
            matches!(&result, Err(FeedAuthError::Unavailable(reason))
                if reason.contains("did not answer within")),
            "{result:?}"
        );
        // A bound longer than the answer's delay: answered.
        assert_eq!(
            TokenReviewValidator::new(slow.as_str(), None, &credential)
                .unwrap()
                .with_timeout(Duration::from_secs(10))
                .validate("relay-token")
                .await,
            Ok(ServiceAccountName::new("team-a", "pylon-pool-a-relay"))
        );

        let padding = "x".repeat(MAX_REVIEW_BYTES);
        let oversize = TestHttpServer::spawn(answer(
            Duration::ZERO,
            serde_json::json!({"padding": padding, "status": {"authenticated": true}}).to_string(),
        ))
        .await;
        let result = TokenReviewValidator::new(oversize.as_str(), None, &credential)
            .unwrap()
            .validate("relay-token")
            .await;
        assert!(
            matches!(&result, Err(FeedAuthError::Unavailable(reason)) if reason.contains("too large")),
            "{result:?}"
        );
    }

    // D-PXY-15 (SRD PXY-07): the in-cluster configuration: the API server from the environment
    // (IPv6 bracketed, port 443 by default), the cluster CA required.
    #[test]
    fn the_in_cluster_configuration_is_read_from_the_pod() {
        let dir = tempfile::tempdir().unwrap();
        let ca = dir.path().join("ca.crt");
        let token = dir.path().join("token");
        let certified = rcgen::generate_simple_self_signed(vec!["kubernetes".to_owned()]).unwrap();
        std::fs::write(&ca, certified.cert.pem()).unwrap();
        let env = |pairs: &'static [(&'static str, &'static str)]| {
            move |name: &str| {
                pairs
                    .iter()
                    .find(|(key, _)| *key == name)
                    .map(|(_, value)| (*value).to_owned())
            }
        };
        assert!(matches!(
            TokenReviewValidator::from_env(env(&[]), &ca, &token),
            Err(TokenReviewError::NotInCluster)
        ));
        let validator =
            TokenReviewValidator::from_env(env(&[(SERVICE_HOST_ENV, "10.96.0.1")]), &ca, &token)
                .unwrap();
        assert_eq!(
            validator.url,
            "https://10.96.0.1:443/apis/authentication.k8s.io/v1/tokenreviews"
        );
        let validator = TokenReviewValidator::from_env(
            env(&[(SERVICE_HOST_ENV, "fd00::1"), (SERVICE_PORT_ENV, "6443")]),
            &ca,
            &token,
        )
        .unwrap();
        assert_eq!(
            validator.url,
            "https://[fd00::1]:6443/apis/authentication.k8s.io/v1/tokenreviews"
        );
        assert!(matches!(
            TokenReviewValidator::from_env(
                env(&[(SERVICE_HOST_ENV, "10.96.0.1")]),
                &dir.path().join("missing.crt"),
                &token
            ),
            Err(TokenReviewError::Ca { .. })
        ));
        std::fs::write(&ca, "not a certificate").unwrap();
        assert!(matches!(
            TokenReviewValidator::from_env(env(&[(SERVICE_HOST_ENV, "10.96.0.1")]), &ca, &token),
            Err(TokenReviewError::Ca { .. })
        ));
    }
}
