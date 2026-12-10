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

//! Pool and upstream authentication.
//!
//! [`WorkerAuthenticator`] is the seam every pool-facing surface calls: the
//! gRPC registration stream (bearer metadata), the reverse tunnel handshake
//! and the reverse WebTransport CONNECT. Implementations:
//!
//! - [`GrpcWorkerAuthenticator`]: legacy NVCF worker tokens verified by one
//!   `AuthLlmWorker` call per connection (SDD 4.7, D-SEC-08, SRD PSA-13).
//! - [`ProjectedTokenAuthenticator`]: projected service-account JWTs verified
//!   from cached issuer keys (SDD 4.7, D-SEC-03, D-SEC-04, D-SEC-05,
//!   D-SEC-07; SRD PSA-02..PSA-11, DSC-10).
//! - [`PoolAuthenticator`]: fail-closed combination of the two, selected per
//!   token (SDD 4.7, D-SEC-06, D-SEC-08; SRD PSA-04, PSA-12, PSA-13).
//! - [`OpenAuthenticator`]: accepts everyone. Used only with the explicit
//!   development flag `--allow-unauthenticated-pools`, which the production
//!   configuration check rejects.
//! - [`RefuseAllAuthenticator`]: the default when no authenticator is
//!   configured; refuses every pool connection (SDD 4.7, D-SEC-06, SRD
//!   PSA-04).
//!
//! [`upstream::UpstreamAuthenticator`] verifies the LLM Gateway's token on the
//! HTTP ingress (SDD 4.7, D-SEC-01, SRD SEC-L2-01).
//!
//! Compatibility: [`AuthResult`] keeps its `routing_key` field and meaning;
//! the new `pool` field is `None` for every legacy authenticator, and
//! [`WorkerAuthenticator::authenticate_for`] defaults to `authenticate`, so
//! existing implementations and call sites keep their behavior.

pub mod issuer_registry;
pub mod jwks;
pub mod pool;
pub mod projected;
pub mod refusal;
pub mod upstream;

#[cfg(test)]
mod projected_tests;

use std::sync::Arc;

use anyhow::{Context, Result};
use stargate_auth::AuthTokenProvider;
use stargate_proto::gateway_pb::llm_gateway_client::LlmGatewayClient;
use stargate_proto::gateway_pb::{AuthLlmWorkerRequest, AuthLlmWorkerResponse};
use tonic::transport::{Channel, ClientTlsConfig, Endpoint};
use tracing::debug;

pub use issuer_registry::{IssuerRegistry, PoolRight};
pub use pool::PoolAuthenticator;
pub use projected::{
    PoolIdentity, PoolPrincipal, ProjectedTokenAuthenticator, TokenRoute, TokenVerifier,
};
pub use refusal::{AuthRefusal, AuthRefusalReason};

/// Outcome of a successful pool authentication.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AuthResult {
    /// Routing key the connection is bound to; `None` is unscoped.
    pub routing_key: Option<String>,
    /// The authenticated pool, when a projected token was used (D-SEC-05).
    /// `None` for legacy worker tokens and the open authenticator.
    pub pool: Option<Arc<PoolPrincipal>>,
}

impl AuthResult {
    /// A result carrying only a routing key, as legacy authenticators return.
    pub fn routing_key_only(routing_key: Option<String>) -> Self {
        Self {
            routing_key,
            pool: None,
        }
    }
}

/// What the authenticated connection will be used for (D-SEC-05, PSA-10).
// D-SEC-05 (SRD PSA-10): serving and state publication are authorized separately.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AuthPurpose {
    /// No right is checked (identity only). Never used on a pool surface;
    /// `authenticate` without a purpose applies `ServeAndPublish`.
    Any,
    /// Accept requests: tunnel handshake, reverse WebTransport CONNECT.
    Serve,
    /// Announce state: the registration stream. Projected-token pools must
    /// register for the reverse tunnel, whose handshake authorizes serving.
    Publish,
    /// Both rights; the strictest purpose, used when none is given.
    ServeAndPublish,
    /// Read the Stargate replica list (WatchStargates): any right, and no
    /// routing key binding, so a discovery-only identity (one whose
    /// namespace declares no routing key) can read it.
    // D-DSC-01 (SRD DSC-10): WatchStargates v2 authenticates callers with a pool
    // token holding any right.
    Discover,
    /// Open a protocol 4 pool tunnel (the v2 handshake): either a pool proxy's
    /// serving tunnel (`serve`) or a pool relay's control connection
    /// (`publish` with a `publishes_for` mapping, D-PRL-09). Binds the routing
    /// key. The handshake then decides which of the two the tunnel is.
    // D-SEC-05 (SRD PSA-10), D-PRL-09 (SRD PSA-10): a relay identity opens a
    // tunnel without the serve right; it carries the control stream only.
    Tunnel,
}

impl AuthPurpose {
    /// Stable label for logs.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Any => "any",
            Self::Serve => "serve",
            Self::Publish => "publish",
            Self::ServeAndPublish => "serve_and_publish",
            Self::Discover => "discover",
            Self::Tunnel => "tunnel",
        }
    }

    /// Rights an identity must hold for this purpose. [`Self::Discover`] needs
    /// none in particular but at least one ([`Self::needs_any_right`]).
    pub const fn required_rights(self) -> &'static [PoolRight] {
        match self {
            Self::Any | Self::Discover | Self::Tunnel => &[],
            Self::Serve => &[PoolRight::Serve],
            Self::Publish => &[PoolRight::Publish],
            Self::ServeAndPublish => &[PoolRight::Serve, PoolRight::Publish],
        }
    }

    /// Whether the identity must hold at least one right, whichever it is.
    pub const fn needs_any_right(self) -> bool {
        matches!(self, Self::Discover)
    }

    /// Whether the purpose works without binding the connection to one
    /// routing key (identity-only and discovery purposes).
    pub const fn binds_routing_key(self) -> bool {
        !matches!(self, Self::Any | Self::Discover)
    }

    // D-SEC-05 (SRD PSA-10), D-PRL-09 (SRD PSA-10): which identities may use which surface. A
    // relay identity (one with `publishes_for`) publishes only over a protocol 4 control stream,
    // never over the legacy registration stream.
    /// Whether an identity holding `rights` may use this purpose; `relay` is whether its
    /// registry entry names a pool it publishes for (`publishes_for`).
    ///
    /// - `Tunnel`: `serve`, or `publish` with a mapping.
    /// - `Discover`: any right.
    /// - `Serve`, `Publish`, `ServeAndPublish`: every right of [`Self::required_rights`], and
    ///   not a relay identity.
    /// - `Any`: anyone.
    pub fn allows(self, rights: &std::collections::BTreeSet<PoolRight>, relay: bool) -> bool {
        match self {
            Self::Any => true,
            Self::Discover => !rights.is_empty(),
            Self::Tunnel => {
                rights.contains(&PoolRight::Serve)
                    || (relay && rights.contains(&PoolRight::Publish))
            }
            Self::Serve | Self::Publish | Self::ServeAndPublish => {
                !relay
                    && self
                        .required_rights()
                        .iter()
                        .all(|right| rights.contains(right))
            }
        }
    }
}

#[async_trait::async_trait]
pub trait WorkerAuthenticator: Send + Sync {
    /// Authenticates a presented token (or its absence).
    async fn authenticate(&self, token: Option<&str>) -> Result<AuthResult>;

    /// Authenticates and authorizes the token for `purpose`. Implementations
    /// without separate rights (legacy worker tokens) keep the default,
    /// which ignores `purpose`. Errors from refusals carry an
    /// [`AuthRefusal`] (see [`AuthRefusal::from_error`]).
    async fn authenticate_for(
        &self,
        token: Option<&str>,
        purpose: AuthPurpose,
    ) -> Result<AuthResult> {
        let _ = purpose;
        self.authenticate(token).await
    }

    /// Registers this authenticator's metrics (refusal counters) in the
    /// runtime's Prometheus registry. Default: none.
    fn register_metrics(&self, registry: &prometheus::Registry, prefix: &str) -> Result<()> {
        let _ = (registry, prefix);
        Ok(())
    }

    /// Re-checks a live projected-token principal against current trust and
    /// returns it refreshed (current declared models and routing keys), or
    /// the refusal that should close its stream or connection. Counts
    /// refusals. Default: unchanged, for authenticators without principals.
    fn revalidate_pool(
        &self,
        principal: &Arc<PoolPrincipal>,
    ) -> std::result::Result<Arc<PoolPrincipal>, AuthRefusal> {
        Ok(principal.clone())
    }

    /// Re-checks a live principal that was authenticated for
    /// [`AuthPurpose::Discover`] (a WatchStargates stream): like
    /// [`Self::revalidate_pool`], but without the routing key binding, which
    /// discovery never had. Default: unchanged.
    // D-DSC-01 (SRD DSC-10), D-SEC-03 (SRD PSA-06): a watch stream ends when its
    // credential lapses.
    fn revalidate_discovery(
        &self,
        principal: &Arc<PoolPrincipal>,
    ) -> std::result::Result<Arc<PoolPrincipal>, AuthRefusal> {
        Ok(principal.clone())
    }

    /// How often live projected-token streams and connections are
    /// revalidated; `None` disables revalidation (no projected tokens).
    fn revalidation_interval(&self) -> Option<std::time::Duration> {
        None
    }

    /// Longest time an expired pool tunnel keeps serving requests already on
    /// it before Stargate closes it so the pool redials with a fresh token.
    fn expiry_close_grace(&self) -> std::time::Duration {
        projected::DEFAULT_EXPIRY_CLOSE_GRACE
    }

    /// Counts and audits a refusal decided outside the authenticator (for
    /// example a projected pool registering for direct connectivity).
    /// Default: logs only.
    fn record_refusal(&self, refusal: &AuthRefusal, context: &str) {
        tracing::warn!(
            reason = refusal.reason.as_str(),
            presented = %refusal.presented,
            context,
            "authentication refused"
        );
    }
}

pub struct GrpcWorkerAuthenticator {
    client: LlmGatewayClient<Channel>,
    token_provider: Option<Arc<AuthTokenProvider>>,
}

impl GrpcWorkerAuthenticator {
    pub async fn connect(
        endpoint: &str,
        token_provider: Option<AuthTokenProvider>,
    ) -> Result<Self> {
        let channel = worker_auth_endpoint(endpoint)?.connect().await?;
        Ok(Self {
            client: LlmGatewayClient::new(channel),
            token_provider: token_provider.map(Arc::new),
        })
    }
}

#[async_trait::async_trait]
impl WorkerAuthenticator for GrpcWorkerAuthenticator {
    async fn authenticate(&self, token: Option<&str>) -> Result<AuthResult> {
        let request = build_gateway_auth_request(token, self.token_provider.as_deref()).await?;
        let response = self.client.clone().auth_llm_worker(request).await?;
        let result = auth_result_from_gateway_response(response.into_inner());
        debug!(routing_key = ?result.routing_key, "worker authenticated");
        Ok(result)
    }
}

/// Builds the channel endpoint for the `AuthLlmWorker` service. `https://`
/// endpoints get TLS with the platform roots, so worker tokens cross
/// verified TLS as the production check requires.
// D-SEC-08 (SRD PSA-13): legacy worker tokens are verified over verified TLS.
fn worker_auth_endpoint(endpoint: &str) -> Result<Endpoint> {
    let channel = Channel::from_shared(endpoint.to_string())?;
    if channel.uri().scheme_str() == Some("https") {
        return channel
            .tls_config(ClientTlsConfig::new().with_enabled_roots())
            .context("failed to configure TLS for the worker auth endpoint");
    }
    Ok(channel)
}

async fn build_gateway_auth_request(
    token: Option<&str>,
    token_provider: Option<&AuthTokenProvider>,
) -> Result<tonic::Request<AuthLlmWorkerRequest>> {
    let mut request = tonic::Request::new(AuthLlmWorkerRequest {
        worker_token: token.unwrap_or("").to_string(),
    });
    if let Some(provider) = token_provider {
        let auth_token = provider.resolve_token().await?;
        let header_value: tonic::metadata::MetadataValue<tonic::metadata::Ascii> =
            format!("Bearer {auth_token}")
                .parse()
                .context("invalid auth token")?;
        request.metadata_mut().insert("authorization", header_value);
    }
    Ok(request)
}

fn auth_result_from_gateway_response(response: AuthLlmWorkerResponse) -> AuthResult {
    let routing_key = response.routing_key.trim();
    AuthResult::routing_key_only(if routing_key.is_empty() {
        None
    } else {
        Some(routing_key.to_string())
    })
}

/// Accepts every pool without a credential. Development only: selected by
/// `--allow-unauthenticated-pools`, rejected by the production check.
pub struct OpenAuthenticator;

#[async_trait::async_trait]
impl WorkerAuthenticator for OpenAuthenticator {
    async fn authenticate(&self, _token: Option<&str>) -> Result<AuthResult> {
        Ok(AuthResult::default())
    }
}

/// Refuses every pool connection. The default when neither an issuer
/// registry nor a legacy worker-auth endpoint is configured.
// D-SEC-06 (SRD PSA-04): with authentication not configured, pool connections are refused.
pub struct RefuseAllAuthenticator {
    metrics: Arc<refusal::AuthRefusalMetrics>,
}

impl RefuseAllAuthenticator {
    /// Creates the authenticator with its own refusal counters.
    pub fn new() -> Self {
        Self {
            metrics: refusal::AuthRefusalMetrics::new(),
        }
    }
}

impl Default for RefuseAllAuthenticator {
    fn default() -> Self {
        Self::new()
    }
}

#[async_trait::async_trait]
impl WorkerAuthenticator for RefuseAllAuthenticator {
    async fn authenticate(&self, _token: Option<&str>) -> Result<AuthResult> {
        let refusal = AuthRefusal::new(AuthRefusalReason::NotConfigured);
        self.metrics
            .record(refusal::AuthSurface::Pool, &refusal, "no_authenticator");
        Err(anyhow::Error::new(refusal))
    }

    fn register_metrics(&self, registry: &prometheus::Registry, prefix: &str) -> Result<()> {
        self.metrics.register(registry, prefix)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::Router;
    use axum::body::{Body, Bytes};
    use axum::extract::State;
    use axum::http::{HeaderMap, StatusCode};
    use axum::response::{IntoResponse, Response};
    use axum::routing::post;
    use prost::Message;
    use std::sync::Mutex;
    use tokio::net::TcpListener;

    #[tokio::test]
    async fn grpc_authenticator_sends_worker_token_and_gateway_authorization() {
        let gateway = FakeGatewayState::new("tenant-a");
        let (endpoint, handle) = start_fake_gateway(gateway.clone()).await;
        let authenticator = GrpcWorkerAuthenticator::connect(
            &endpoint,
            Some(AuthTokenProvider::Static("gateway-token".to_string())),
        )
        .await
        .expect("authenticator should connect to fake gateway");

        let result = authenticator
            .authenticate(Some("worker-token"))
            .await
            .expect("gateway auth should succeed");

        assert_eq!(result.routing_key.as_deref(), Some("tenant-a"));
        let requests = gateway.requests();
        assert_eq!(requests.len(), 1);
        assert_eq!(requests[0].worker_token, "worker-token");
        assert_eq!(
            requests[0].authorization.as_deref(),
            Some("Bearer gateway-token")
        );

        handle.abort();
    }

    // D-SEC-08 (SRD PSA-13): an https endpoint gets a TLS connector. Against a
    // listener that drops connections the call fails in the TLS handshake,
    // never with "HTTPS URI without TLS support".
    #[tokio::test]
    async fn https_worker_auth_endpoint_uses_tls() {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let accept = tokio::spawn(async move {
            while let Ok((socket, _)) = listener.accept().await {
                drop(socket);
            }
        });
        let call = |channel: Channel| async move {
            let error = LlmGatewayClient::new(channel)
                .auth_llm_worker(AuthLlmWorkerRequest {
                    worker_token: "t".to_string(),
                })
                .await
                .expect_err("nothing serves the endpoint");
            format!("{error:?}")
        };
        let url = format!("https://localhost:{}", addr.port());
        let with_tls = call(worker_auth_endpoint(&url).unwrap().connect_lazy()).await;
        assert!(
            !with_tls.contains("HttpsUriWithoutTlsSupport"),
            "https endpoint must have a TLS connector: {with_tls}"
        );
        let without_tls = call(Channel::from_shared(url.clone()).unwrap().connect_lazy()).await;
        assert!(
            without_tls.contains("HttpsUriWithoutTlsSupport"),
            "control: a plain channel lacks TLS: {without_tls}"
        );
        assert!(worker_auth_endpoint("http://127.0.0.1:1").is_ok());
        accept.abort();
    }

    #[tokio::test]
    async fn grpc_authenticator_normalizes_gateway_routing_key() {
        let gateway = FakeGatewayState::new(" tenant-a ");
        let (endpoint, handle) = start_fake_gateway(gateway).await;
        let authenticator = GrpcWorkerAuthenticator::connect(&endpoint, None)
            .await
            .expect("authenticator should connect to fake gateway");

        let result = authenticator
            .authenticate(Some("worker-token"))
            .await
            .expect("gateway auth should succeed");

        assert_eq!(result.routing_key.as_deref(), Some("tenant-a"));

        handle.abort();
    }

    #[tokio::test]
    async fn grpc_authenticator_treats_blank_gateway_routing_key_as_unscoped() {
        let gateway = FakeGatewayState::new("   ");
        let (endpoint, handle) = start_fake_gateway(gateway.clone()).await;
        let authenticator = GrpcWorkerAuthenticator::connect(&endpoint, None)
            .await
            .expect("authenticator should connect to fake gateway");

        let result = authenticator
            .authenticate(None)
            .await
            .expect("gateway auth should succeed");

        assert_eq!(result.routing_key, None);
        let requests = gateway.requests();
        assert_eq!(requests.len(), 1);
        assert_eq!(requests[0].worker_token, "");
        assert_eq!(requests[0].authorization, None);

        handle.abort();
    }

    #[derive(Clone)]
    struct FakeGatewayState {
        routing_key: String,
        requests: Arc<Mutex<Vec<CapturedGatewayAuthRequest>>>,
    }

    impl FakeGatewayState {
        fn new(routing_key: &str) -> Self {
            Self {
                routing_key: routing_key.to_string(),
                requests: Arc::new(Mutex::new(Vec::new())),
            }
        }

        fn requests(&self) -> Vec<CapturedGatewayAuthRequest> {
            self.requests
                .lock()
                .expect("fake gateway request mutex should not be poisoned")
                .clone()
        }
    }

    #[derive(Clone, Debug, PartialEq, Eq)]
    struct CapturedGatewayAuthRequest {
        worker_token: String,
        authorization: Option<String>,
    }

    async fn start_fake_gateway(
        gateway: FakeGatewayState,
    ) -> (String, tokio::task::JoinHandle<()>) {
        let app = Router::new()
            .route(
                "/llm_gateway.LlmGateway/AuthLlmWorker",
                post(fake_gateway_auth),
            )
            .with_state(gateway);
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("fake gateway should bind");
        let addr = listener
            .local_addr()
            .expect("fake gateway should expose local address");
        let handle = tokio::spawn(async move {
            axum::serve(listener, app)
                .await
                .expect("fake gateway should serve requests");
        });

        (format!("http://{addr}"), handle)
    }

    async fn fake_gateway_auth(
        State(gateway): State<FakeGatewayState>,
        headers: HeaderMap,
        body: Bytes,
    ) -> Response {
        let request = match decode_grpc_message::<AuthLlmWorkerRequest>(&body) {
            Ok(request) => request,
            Err(status) => return status.into_response(),
        };
        let authorization = headers
            .get("authorization")
            .and_then(|value| value.to_str().ok())
            .map(ToOwned::to_owned);
        gateway
            .requests
            .lock()
            .expect("fake gateway request mutex should not be poisoned")
            .push(CapturedGatewayAuthRequest {
                worker_token: request.worker_token,
                authorization,
            });

        encode_grpc_message(AuthLlmWorkerResponse {
            routing_key: gateway.routing_key.clone(),
        })
    }

    fn decode_grpc_message<M>(body: &[u8]) -> Result<M, StatusCode>
    where
        M: Message + Default,
    {
        if body.len() < 5 || body[0] != 0 {
            return Err(StatusCode::BAD_REQUEST);
        }
        let message_len = u32::from_be_bytes([body[1], body[2], body[3], body[4]]) as usize;
        if body.len() != 5 + message_len {
            return Err(StatusCode::BAD_REQUEST);
        }
        M::decode(&body[5..]).map_err(|_| StatusCode::BAD_REQUEST)
    }

    fn encode_grpc_message<M>(message: M) -> Response
    where
        M: Message,
    {
        let mut encoded = Vec::new();
        message
            .encode(&mut encoded)
            .expect("fake gateway response should encode");
        let mut body = Vec::with_capacity(5 + encoded.len());
        body.push(0);
        body.extend_from_slice(&(encoded.len() as u32).to_be_bytes());
        body.extend_from_slice(&encoded);

        Response::builder()
            .status(StatusCode::OK)
            .header("content-type", "application/grpc")
            .header("grpc-status", "0")
            .body(Body::from(body))
            .expect("fake gateway response should build")
    }
}
