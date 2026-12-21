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

//! Tests for projected-token pool and upstream authentication.
//!
//! Keys are generated locally with aws-lc-rs and served by an in-memory
//! JWKS fetcher; no test touches the network. Time is a controllable clock.

use std::io::{self, Write};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::{Result, anyhow};
use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{
    ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair, RSA_PKCS1_SHA256,
};
use axum::body::Body;
use axum::http::{Request, StatusCode};
use axum::routing::{get, post};
use parking_lot::Mutex;
use serde_json::{Value, json};
use stargate_proto::pb::{InferenceServerModelRegistration, InferenceServerRegistration};
use tower::ServiceExt;

use super::issuer_registry::{AllowList, IssuerRegistry, IssuerRegistryConfig};
use super::jwks::{Clock, JwksCache, JwksFetcher, JwksUrlSource};
use super::pool::PoolAuthenticator;
use super::projected::{
    DEFAULT_TOKEN_LEEWAY, MAX_TOKEN_BYTES, MAX_WARNED_CLAIMS, ProjectedTokenAuthenticator,
    TokenVerifier, WarnedClaims, bind_registration_stream, bind_registration_update,
};
use super::refusal::{AuthRefusal, AuthRefusalMetrics, AuthRefusalReason, AuthSurface};
use super::upstream::{UpstreamAuthenticator, with_upstream_auth};
use super::{AuthPurpose, AuthResult, PoolRight, WorkerAuthenticator};

const ISSUER_A: &str = "https://issuer.cluster-a.example";
const ISSUER_B: &str = "https://issuer.cluster-b.example";
const JWKS_URL_A: &str = "https://issuer.cluster-a.example/keys";
const T0: u64 = 1_800_000_000;

fn b64url(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let n = chunk
            .iter()
            .enumerate()
            .fold(0u32, |acc, (i, b)| acc | (u32::from(*b) << (16 - 8 * i)));
        for i in 0..=chunk.len() {
            out.push(ALPHABET[((n >> (18 - 6 * i)) & 0x3f) as usize] as char);
        }
    }
    out
}

enum Signer {
    Rsa(aws_lc_rs::rsa::KeyPair),
    Ec(EcdsaKeyPair),
}

struct TestKey {
    kid: String,
    signer: Signer,
}

impl TestKey {
    fn alg(&self) -> &'static str {
        match self.signer {
            Signer::Rsa(_) => "RS256",
            Signer::Ec(_) => "ES256",
        }
    }

    fn jwk(&self) -> Value {
        match &self.signer {
            Signer::Rsa(key) => {
                let public = key.public_key();
                json!({
                    "kty": "RSA", "kid": self.kid, "use": "sig", "alg": "RS256",
                    "n": b64url(public.modulus().big_endian_without_leading_zero()),
                    "e": b64url(public.exponent().big_endian_without_leading_zero()),
                })
            }
            Signer::Ec(key) => {
                let point = key.public_key().as_ref();
                json!({
                    "kty": "EC", "crv": "P-256", "kid": self.kid,
                    "x": b64url(&point[1..33]), "y": b64url(&point[33..65]),
                })
            }
        }
    }

    fn sign_raw(&self, header: &Value, claims: &Value) -> String {
        let message = format!(
            "{}.{}",
            b64url(header.to_string().as_bytes()),
            b64url(claims.to_string().as_bytes())
        );
        let rng = SystemRandom::new();
        let signature = match &self.signer {
            Signer::Rsa(key) => {
                let mut signature = vec![0; key.public_modulus_len()];
                key.sign(&RSA_PKCS1_SHA256, &rng, message.as_bytes(), &mut signature)
                    .unwrap();
                signature
            }
            Signer::Ec(key) => key
                .sign(&rng, message.as_bytes())
                .unwrap()
                .as_ref()
                .to_vec(),
        };
        format!("{message}.{}", b64url(&signature))
    }

    fn sign(&self, claims: &Value) -> String {
        self.sign_raw(
            &json!({"alg": self.alg(), "kid": self.kid, "typ": "JWT"}),
            claims,
        )
    }
}

fn rsa_key(kid: &str) -> TestKey {
    TestKey {
        kid: kid.to_string(),
        signer: Signer::Rsa(
            aws_lc_rs::rsa::KeyPair::generate(aws_lc_rs::rsa::KeySize::Rsa2048).unwrap(),
        ),
    }
}

fn ec_key(kid: &str) -> TestKey {
    TestKey {
        kid: kid.to_string(),
        signer: Signer::Ec(EcdsaKeyPair::generate(&ECDSA_P256_SHA256_FIXED_SIGNING).unwrap()),
    }
}

/// RSA keys are slow to generate; share three across tests.
fn rsa_keys() -> &'static [TestKey; 3] {
    static KEYS: OnceLock<[TestKey; 3]> = OnceLock::new();
    KEYS.get_or_init(|| [rsa_key("a-1"), rsa_key("a-2"), rsa_key("a-1")])
}

fn jwks(keys: &[&TestKey]) -> String {
    json!({"keys": keys.iter().map(|key| key.jwk()).collect::<Vec<_>>()}).to_string()
}

#[derive(Default)]
struct FakeFetcher {
    response: Mutex<Option<String>>,
    calls: Mutex<u32>,
}

impl FakeFetcher {
    fn serve(&self, body: String) {
        *self.response.lock() = Some(body);
    }
    fn fail(&self) {
        *self.response.lock() = None;
    }
}

#[async_trait::async_trait]
impl JwksFetcher for FakeFetcher {
    async fn fetch(&self, source: &JwksUrlSource) -> Result<String> {
        assert_eq!(source.url, JWKS_URL_A);
        *self.calls.lock() += 1;
        self.response
            .lock()
            .clone()
            .ok_or_else(|| anyhow!("issuer unreachable"))
    }
}

fn registry_yaml(ec: &TestKey, team_a_extra: &str) -> String {
    format!(
        r#"
version: 1
clusters:
  - cluster_id: cluster-a
    region: us-east-1
    scopes: {{ ec: "true" }}
    issuer: {ISSUER_A}
    jwks:
      url: {JWKS_URL_A}
      refresh_interval_secs: 60
      max_key_age_secs: 3600
    max_token_lifetime_secs: 7200
    namespaces:
      - name: team-a
        models: [model-x, model-y]
        routing_keys: [tenant-a]
        identities:
          - service_account: pool
            rights: [serve, publish]
          - service_account: announcer
            rights: [publish]
          - service_account: server
            rights: [serve]
{team_a_extra}
      - name: team-multi
        routing_keys: [k1, k2]
        identities:
          - service_account: pool
            rights: [serve, publish]
    ingress_callers:
      - namespace: llm-gateway
        service_account: gateway
  - cluster_id: cluster-b
    region: eu-west-1
    issuer: {ISSUER_B}
    jwks:
      pinned: {}
    namespaces:
      - name: team-b
        models: ["*"]
        routing_keys: [""]
        identities:
          - service_account: pool
            rights: [serve, publish]
"#,
        jwks(&[ec])
    )
}

fn ec_key_b() -> &'static TestKey {
    static KEY: OnceLock<TestKey> = OnceLock::new();
    KEY.get_or_init(|| ec_key("b-1"))
}

struct Harness {
    now: Arc<Mutex<SystemTime>>,
    fetcher: Arc<FakeFetcher>,
    registry: Arc<IssuerRegistry>,
    cache: Arc<JwksCache>,
    verifier: Arc<TokenVerifier>,
    metrics: Arc<AuthRefusalMetrics>,
    projected: Arc<ProjectedTokenAuthenticator>,
    _dir: tempfile::TempDir,
    path: std::path::PathBuf,
}

impl Harness {
    async fn new() -> Self {
        Self::with_registry(&registry_yaml(ec_key_b(), "")).await
    }

    async fn with_registry(yaml: &str) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("registry.yaml");
        std::fs::write(&path, yaml).unwrap();
        let registry = IssuerRegistry::load(&path).unwrap();
        let now = Arc::new(Mutex::new(UNIX_EPOCH + Duration::from_secs(T0)));
        let clock: Clock = {
            let now = now.clone();
            Arc::new(move || *now.lock())
        };
        let fetcher = Arc::new(FakeFetcher::default());
        fetcher.serve(jwks(&[&rsa_keys()[0]]));
        let cache = JwksCache::new_manual(fetcher.clone(), clock.clone());
        cache.sync(&registry.snapshot());
        cache.refresh_now(ISSUER_A).await.unwrap();
        let verifier = Arc::new(TokenVerifier::new(
            registry.clone(),
            cache.clone(),
            DEFAULT_TOKEN_LEEWAY,
            clock,
        ));
        let metrics = AuthRefusalMetrics::new();
        let projected = Arc::new(ProjectedTokenAuthenticator::new(
            verifier.clone(),
            metrics.clone(),
        ));
        Self {
            now,
            fetcher,
            registry,
            cache,
            verifier,
            metrics,
            projected,
            _dir: dir,
            path,
        }
    }

    fn now_secs(&self) -> u64 {
        self.now
            .lock()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs()
    }

    fn advance(&self, by: Duration) {
        *self.now.lock() += by;
    }

    fn claims(&self, issuer: &str, aud: &str, namespace: &str, sa: &str) -> Value {
        let now = self.now_secs();
        json!({
            "iss": issuer,
            "sub": format!("system:serviceaccount:{namespace}:{sa}"),
            "aud": [aud],
            "iat": now,
            "nbf": now,
            "exp": now + 3600,
            "kubernetes.io": {
                "namespace": namespace,
                "serviceaccount": {"name": sa, "uid": "u-1"},
                "pod": {"name": "pool-proxy-7d9f", "uid": "p-1"},
            },
        })
    }

    fn pool_token(&self, sa: &str) -> String {
        rsa_keys()[0].sign(&self.claims(ISSUER_A, "stargate", "team-a", sa))
    }

    async fn pool(&self, token: &str, purpose: AuthPurpose) -> Result<AuthResult, AuthRefusal> {
        self.projected
            .authenticate_for(Some(token), purpose)
            .await
            .map_err(|error| AuthRefusal::from_error(&error).cloned().expect("refusal"))
    }

    async fn refused(&self, token: &str, purpose: AuthPurpose) -> AuthRefusalReason {
        self.pool(token, purpose).await.expect_err("refused").reason
    }
}

// D-SEC-04 (SRD PSA-03, PSA-05) and D-SEC-05 (SRD PSA-08): a valid RS256
// token from a trusted issuer maps to the pool identity and declared policy.
#[tokio::test]
async fn valid_rs256_token_maps_to_pool_identity() {
    let h = Harness::new().await;
    let result = h
        .pool(&h.pool_token("pool"), AuthPurpose::ServeAndPublish)
        .await
        .unwrap();
    assert_eq!(result.routing_key.as_deref(), Some("tenant-a"));
    let pool = result.pool.expect("pool principal");
    assert_eq!(pool.pool_id, "cluster-a/team-a/pool");
    assert_eq!(pool.identity.cluster_id, "cluster-a");
    assert_eq!(pool.identity.namespace, "team-a");
    assert_eq!(pool.identity.service_account, "pool");
    assert_eq!(pool.region, "us-east-1");
    // D-SG-10 (SRD SEL-02, UC-5): the pool's scope attributes come from the registry entry.
    assert_eq!(pool.scopes.get("ec").map(String::as_str), Some("true"));
    assert!(pool.has_right(PoolRight::Serve) && pool.has_right(PoolRight::Publish));
    assert_eq!(pool.pod_name.as_deref(), Some("pool-proxy-7d9f"));
    assert_eq!(pool.expires_at, UNIX_EPOCH + Duration::from_secs(T0 + 3600));
    assert_eq!(pool.registry_revision, 1);
}

// D-SEC-04 (SRD PSA-03, PSA-05): ES256 against a pinned JWKS.
#[tokio::test]
async fn valid_es256_token_verifies_against_pinned_keys() {
    let h = Harness::new().await;
    let token = ec_key_b().sign(&h.claims(ISSUER_B, "stargate", "team-b", "pool"));
    let result = h.pool(&token, AuthPurpose::Serve).await.unwrap();
    let pool = result.pool.unwrap();
    assert_eq!(pool.pool_id, "cluster-b/team-b/pool");
    assert_eq!(pool.region, "eu-west-1");
    assert_eq!(
        result.routing_key, None,
        "no routing keys declared: unscoped"
    );
    assert_eq!(*pool.allowed_models, AllowList::All);
}

// D-SEC-03 (SRD PSA-02): the audience separates pool tokens from gateway tokens.
#[tokio::test]
async fn wrong_audience_is_refused() {
    let h = Harness::new().await;
    let other = rsa_keys()[0].sign(&h.claims(ISSUER_A, "kubernetes", "team-a", "pool"));
    assert_eq!(
        h.refused(&other, AuthPurpose::Any).await,
        AuthRefusalReason::BadAudience
    );
    let ingress = rsa_keys()[0].sign(&h.claims(ISSUER_A, "stargate-ingress", "team-a", "pool"));
    assert_eq!(
        h.refused(&ingress, AuthPurpose::Any).await,
        AuthRefusalReason::BadAudience
    );
    let pool_token = h.pool_token("pool");
    assert_eq!(
        h.verifier
            .verify(&pool_token, AuthSurface::Upstream)
            .unwrap_err()
            .reason,
        AuthRefusalReason::BadAudience
    );
    let mut no_aud = h.claims(ISSUER_A, "stargate", "team-a", "pool");
    no_aud.as_object_mut().unwrap().remove("aud");
    assert_eq!(
        h.refused(&rsa_keys()[0].sign(&no_aud), AuthPurpose::Any)
            .await,
        AuthRefusalReason::BadAudience
    );
}

// D-SEC-04 (SRD PSA-03): issuers come only from the registry.
#[tokio::test]
async fn unknown_issuer_is_refused_with_presented_identity() {
    let h = Harness::new().await;
    let token =
        rsa_keys()[0].sign(&h.claims("https://rogue.example", "stargate", "team-a", "pool"));
    let refusal = h.pool(&token, AuthPurpose::Any).await.unwrap_err();
    assert_eq!(refusal.reason, AuthRefusalReason::UnknownIssuer);
    assert_eq!(
        refusal.presented.issuer.as_deref(),
        Some("https://rogue.example")
    );
    assert_eq!(
        refusal.presented.subject.as_deref(),
        Some("system:serviceaccount:team-a:pool")
    );
    assert_eq!(
        h.metrics
            .count(AuthSurface::Pool, AuthRefusalReason::UnknownIssuer),
        1
    );
}

// D-SEC-03 (SRD PSA-02, PSA-06): expiry, not-before and lifetime bounds.
#[tokio::test]
async fn expired_and_not_yet_valid_tokens_are_refused() {
    let h = Harness::new().await;
    let token = h.pool_token("pool");
    h.advance(Duration::from_secs(3600) + DEFAULT_TOKEN_LEEWAY - Duration::from_secs(1));
    // Keep the cached keys fresh so only token time is under test.
    h.cache.refresh_now(ISSUER_A).await.unwrap();
    assert!(
        h.pool(&token, AuthPurpose::Any).await.is_ok(),
        "within leeway"
    );
    h.advance(Duration::from_secs(2));
    assert_eq!(
        h.refused(&token, AuthPurpose::Any).await,
        AuthRefusalReason::Expired
    );

    let mut future = h.claims(ISSUER_A, "stargate", "team-a", "pool");
    future["nbf"] = json!(h.now_secs() + 600);
    assert_eq!(
        h.refused(&rsa_keys()[0].sign(&future), AuthPurpose::Any)
            .await,
        AuthRefusalReason::NotYetValid
    );

    let mut long_lived = h.claims(ISSUER_A, "stargate", "team-a", "pool");
    long_lived["exp"] = json!(h.now_secs() + 365 * 24 * 3600);
    assert_eq!(
        h.refused(&rsa_keys()[0].sign(&long_lived), AuthPurpose::Any)
            .await,
        AuthRefusalReason::LifetimeTooLong
    );

    let mut no_exp = h.claims(ISSUER_A, "stargate", "team-a", "pool");
    no_exp.as_object_mut().unwrap().remove("exp");
    assert_eq!(
        h.refused(&rsa_keys()[0].sign(&no_exp), AuthPurpose::Any)
            .await,
        AuthRefusalReason::Malformed
    );
}

// D-SEC-04 (SRD PSA-05): signatures, algorithms and malformed input.
#[tokio::test]
async fn forged_and_malformed_tokens_are_refused() {
    let h = Harness::new().await;
    // Same kid as the published key, different private key.
    let forged = rsa_keys()[2].sign(&h.claims(ISSUER_A, "stargate", "team-a", "pool"));
    assert_eq!(
        h.refused(&forged, AuthPurpose::Any).await,
        AuthRefusalReason::BadSignature
    );
    let claims = h.claims(ISSUER_A, "stargate", "team-a", "pool");
    let hmac = rsa_keys()[0].sign_raw(&json!({"alg": "HS256", "kid": "a-1"}), &claims);
    assert_eq!(
        h.refused(&hmac, AuthPurpose::Any).await,
        AuthRefusalReason::UnsupportedAlgorithm
    );
    let none = format!(
        "{}.{}.",
        b64url(br#"{"alg":"none"}"#),
        b64url(claims.to_string().as_bytes())
    );
    assert_eq!(
        h.refused(&none, AuthPurpose::Any).await,
        AuthRefusalReason::Malformed
    );
    assert_eq!(
        h.refused("not-a-jwt", AuthPurpose::Any).await,
        AuthRefusalReason::Malformed
    );
    let mut bad_sub = h.claims(ISSUER_A, "stargate", "team-a", "pool");
    bad_sub["sub"] = json!("user:alice");
    assert_eq!(
        h.refused(&rsa_keys()[0].sign(&bad_sub), AuthPurpose::Any)
            .await,
        AuthRefusalReason::BadSubject
    );
    let mut mismatched = h.claims(ISSUER_A, "stargate", "team-a", "pool");
    mismatched["kubernetes.io"]["namespace"] = json!("team-b");
    assert_eq!(
        h.refused(&rsa_keys()[0].sign(&mismatched), AuthPurpose::Any)
            .await,
        AuthRefusalReason::BadSubject
    );
}

// D-SEC-04 (SRD PSA-05): issuer key rotation; an unknown kid is
// refused without a network call and picked up by the next refresh.
#[tokio::test]
async fn rotated_keys_are_picked_up_by_refresh() {
    let h = Harness::new().await;
    let calls_before = *h.fetcher.calls.lock();
    let rotated = rsa_keys()[1].sign(&h.claims(ISSUER_A, "stargate", "team-a", "pool"));
    assert_eq!(
        h.refused(&rotated, AuthPurpose::Any).await,
        AuthRefusalReason::UnknownKey
    );
    assert_eq!(
        *h.fetcher.calls.lock(),
        calls_before,
        "verification never fetches"
    );

    h.fetcher.serve(jwks(&[&rsa_keys()[0], &rsa_keys()[1]]));
    h.cache.refresh_now(ISSUER_A).await.unwrap();
    assert!(h.pool(&rotated, AuthPurpose::Any).await.is_ok());
    assert!(
        h.pool(&h.pool_token("pool"), AuthPurpose::Any)
            .await
            .is_ok()
    );

    // The old key is retired.
    h.fetcher.serve(jwks(&[&rsa_keys()[1]]));
    h.cache.refresh_now(ISSUER_A).await.unwrap();
    assert_eq!(
        h.refused(&h.pool_token("pool"), AuthPurpose::Any).await,
        AuthRefusalReason::UnknownKey
    );
}

// D-SEC-04 (SRD PSA-07): during an issuer outage, verification continues
// from cached keys until they exceed max_key_age.
#[tokio::test]
async fn issuer_outage_verifies_from_cache_until_key_expiry() {
    let h = Harness::new().await;
    h.fetcher.fail();
    assert!(h.cache.refresh_now(ISSUER_A).await.is_err());
    assert!(
        h.pool(&h.pool_token("pool"), AuthPurpose::Any)
            .await
            .is_ok()
    );

    h.advance(Duration::from_secs(3000));
    assert!(h.cache.refresh_now(ISSUER_A).await.is_err());
    assert!(
        h.pool(&h.pool_token("pool"), AuthPurpose::Any)
            .await
            .is_ok(),
        "cached keys younger than max_key_age"
    );

    h.advance(Duration::from_secs(601));
    assert_eq!(
        h.refused(&h.pool_token("pool"), AuthPurpose::Any).await,
        AuthRefusalReason::KeysUnavailable
    );
    // Pinned issuers are unaffected.
    let pinned = ec_key_b().sign(&h.claims(ISSUER_B, "stargate", "team-b", "pool"));
    assert!(h.pool(&pinned, AuthPurpose::Any).await.is_ok());

    h.fetcher.serve(jwks(&[&rsa_keys()[0]]));
    h.cache.refresh_now(ISSUER_A).await.unwrap();
    assert!(
        h.pool(&h.pool_token("pool"), AuthPurpose::Any)
            .await
            .is_ok()
    );
}

// D-SEC-05 (SRD PSA-10): serve and publish are separate rights.
#[tokio::test]
async fn rights_are_separate() {
    let h = Harness::new().await;
    let announcer = h.pool_token("announcer");
    assert!(h.pool(&announcer, AuthPurpose::Publish).await.is_ok());
    assert_eq!(
        h.refused(&announcer, AuthPurpose::Serve).await,
        AuthRefusalReason::MissingRight
    );
    assert_eq!(
        h.refused(&announcer, AuthPurpose::ServeAndPublish).await,
        AuthRefusalReason::MissingRight
    );
    let server = h.pool_token("server");
    assert!(h.pool(&server, AuthPurpose::Serve).await.is_ok());
    assert_eq!(
        h.refused(&server, AuthPurpose::Publish).await,
        AuthRefusalReason::MissingRight
    );
    assert_eq!(
        h.refused(&h.pool_token("undeclared"), AuthPurpose::Any)
            .await,
        AuthRefusalReason::UnknownIdentity
    );
    let other_ns = rsa_keys()[0].sign(&h.claims(ISSUER_A, "stargate", "team-z", "pool"));
    assert_eq!(
        h.refused(&other_ns, AuthPurpose::Any).await,
        AuthRefusalReason::UnknownIdentity
    );
}

// D-SEC-05 (SRD PSA-08, PSA-10), D-PRL-09 (SRD PSA-10): a relay identity (`publish` with
// `publishes_for`) takes the pool ID of the account it publishes for and may open a tunnel (for
// the pool's control stream) and read the replica list, nothing else; a serve identity opens a
// tunnel as a proxy; `publish` without a mapping opens none. An entry without `publishes_for`
// keeps its meaning: the account is its own pool.
#[tokio::test]
async fn publishes_for_maps_a_relay_identity_to_its_pool() {
    let extra = "          - service_account: pool-relay\n            rights: [publish]\n            publishes_for: server\n";
    let h = Harness::with_registry(&registry_yaml(ec_key_b(), extra)).await;
    let relay = h.pool_token("pool-relay");
    let principal = h
        .pool(&relay, AuthPurpose::Tunnel)
        .await
        .unwrap()
        .pool
        .unwrap();
    assert_eq!(principal.pool_id, "cluster-a/team-a/server");
    assert_eq!(principal.identity.service_account, "pool-relay");
    assert_eq!(principal.publishes_for.as_deref(), Some("server"));
    assert!(principal.is_relay());
    assert_eq!(principal.routing_key.as_deref(), Some("tenant-a"));
    assert!(h.pool(&relay, AuthPurpose::Discover).await.is_ok());
    for purpose in [
        AuthPurpose::Serve,
        AuthPurpose::Publish,
        AuthPurpose::ServeAndPublish,
    ] {
        assert_eq!(
            h.refused(&relay, purpose).await,
            AuthRefusalReason::MissingRight,
            "{purpose:?}: a relay identity publishes only on a control stream"
        );
    }
    let server = h
        .pool(&h.pool_token("server"), AuthPurpose::Tunnel)
        .await
        .unwrap()
        .pool
        .unwrap();
    assert_eq!(server.pool_id, principal.pool_id, "the proxies' pool");
    assert!(!server.is_relay());
    assert_eq!(
        h.refused(&h.pool_token("announcer"), AuthPurpose::Tunnel)
            .await,
        AuthRefusalReason::MissingRight,
        "publish without a mapping opens no tunnel"
    );
    let own = h
        .pool(&h.pool_token("pool"), AuthPurpose::Tunnel)
        .await
        .unwrap()
        .pool
        .unwrap();
    assert_eq!(own.pool_id, "cluster-a/team-a/pool");
    assert!(
        !own.is_relay(),
        "serve and publish without a mapping: a proxy"
    );
}

// D-SEC-03 (SRD PSA-06), D-SEC-05 (SRD PSA-10): a relay identity whose `publishes_for` changed or
// was removed no longer publishes for the pool its streams are bound to: revalidation refuses it.
#[tokio::test]
async fn revalidate_detects_a_changed_relay_mapping() {
    let mapped = |target: &str| {
        registry_yaml(
            ec_key_b(),
            &format!(
                "          - service_account: pool-relay\n            rights: [publish]\n            publishes_for: {target}\n"
            ),
        )
    };
    let h = Harness::with_registry(&mapped("server")).await;
    let principal = h
        .pool(&h.pool_token("pool-relay"), AuthPurpose::Tunnel)
        .await
        .unwrap()
        .pool
        .unwrap();
    assert!(h.projected.revalidate(&principal).is_ok());
    std::fs::write(&h.path, mapped("pool")).unwrap();
    h.registry.reload();
    assert_eq!(
        h.projected.revalidate(&principal).unwrap_err().reason,
        AuthRefusalReason::MissingRight
    );
    std::fs::write(
        &h.path,
        registry_yaml(
            ec_key_b(),
            "          - service_account: pool-relay\n            rights: [publish]\n",
        ),
    )
    .unwrap();
    h.registry.reload();
    assert_eq!(
        h.projected.revalidate(&principal).unwrap_err().reason,
        AuthRefusalReason::MissingRight
    );
}

// D-DSC-01 (SRD DSC-10): WatchStargates accepts a valid pool token whose identity
// holds any right, without binding a routing key, and refuses an invalid one. A
// discovery stream revalidates without the routing key binding, but still ends
// when the token expires.
#[tokio::test]
async fn discover_needs_any_right_and_no_routing_key() {
    // A discovery-only identity (for example another region's Stargate): no
    // routing key and no model, so it can neither serve nor publish.
    let extra = "      - name: l2-stargate\n        identities:\n          - service_account: stargate\n            rights: [publish]\n";
    let h = Harness::with_registry(&registry_yaml(ec_key_b(), extra)).await;
    for sa in ["pool", "announcer", "server"] {
        let result = h.pool(&h.pool_token(sa), AuthPurpose::Discover).await;
        assert!(result.is_ok(), "{sa}: any right reads the list");
    }
    let multi = rsa_keys()[0].sign(&h.claims(ISSUER_A, "stargate", "team-multi", "pool"));
    assert_eq!(
        h.pool(&multi, AuthPurpose::Discover)
            .await
            .unwrap()
            .routing_key,
        None,
        "several routing keys do not stop discovery"
    );
    assert_eq!(
        h.refused(&multi, AuthPurpose::Serve).await,
        AuthRefusalReason::AmbiguousRoutingKey
    );
    let stargate = rsa_keys()[0].sign(&h.claims(ISSUER_A, "stargate", "l2-stargate", "stargate"));
    let principal = h
        .pool(&stargate, AuthPurpose::Discover)
        .await
        .unwrap()
        .pool
        .unwrap();
    assert_eq!(principal.pool_id, "cluster-a/l2-stargate/stargate");
    assert_eq!(
        h.refused(&stargate, AuthPurpose::Publish).await,
        AuthRefusalReason::NoRoutingKey,
        "a discovery-only identity cannot publish"
    );
    assert_eq!(
        h.refused(&h.pool_token("undeclared"), AuthPurpose::Discover)
            .await,
        AuthRefusalReason::UnknownIdentity
    );
    assert_eq!(
        h.refused("not-a-jwt", AuthPurpose::Discover).await,
        AuthRefusalReason::Malformed
    );
    let ingress = rsa_keys()[0].sign(&h.claims(ISSUER_A, "stargate-ingress", "team-a", "pool"));
    assert_eq!(
        h.refused(&ingress, AuthPurpose::Discover).await,
        AuthRefusalReason::BadAudience
    );
    let pool_auth = PoolAuthenticator::new(h.projected.clone(), None, h.metrics.clone());
    let missing = pool_auth
        .authenticate_for(None, AuthPurpose::Discover)
        .await
        .unwrap_err();
    assert_eq!(
        AuthRefusal::from_error(&missing).unwrap().reason,
        AuthRefusalReason::MissingToken
    );

    assert!(h.projected.revalidate_discovery(&principal).is_ok());
    assert_eq!(
        h.projected.revalidate(&principal).unwrap_err().reason,
        AuthRefusalReason::RoutingKeyRevoked,
        "the binding check is what discovery revalidation leaves out"
    );
    // Withdrawing one of several rights keeps a discovery stream: any right is enough.
    let pool = h
        .pool(&h.pool_token("pool"), AuthPurpose::Discover)
        .await
        .unwrap()
        .pool
        .unwrap();
    let narrowed = registry_yaml(ec_key_b(), extra).replacen(
        "          - service_account: pool\n            rights: [serve, publish]",
        "          - service_account: pool\n            rights: [serve]",
        1,
    );
    std::fs::write(&h.path, narrowed).unwrap();
    h.registry.reload();
    assert!(h.projected.revalidate_discovery(&pool).is_ok());
    assert_eq!(
        h.projected.revalidate(&pool).unwrap_err().reason,
        AuthRefusalReason::MissingRight,
        "a serving principal keeps every right it was granted"
    );
    h.advance(Duration::from_secs(3600) + DEFAULT_TOKEN_LEEWAY + Duration::from_secs(1));
    assert_eq!(
        WorkerAuthenticator::revalidate_discovery(&pool_auth, &principal)
            .unwrap_err()
            .reason,
        AuthRefusalReason::Expired
    );
}

// D-SEC-07 (SRD PSA-11) and D-SEC-05 (SRD PSA-09, DSC-10): registration
// state is bound to the authenticated pool and its declared models.
#[tokio::test]
async fn allowlist_and_pool_binding_apply_to_registration() {
    let h = Harness::new().await;
    let pool = h
        .pool(&h.pool_token("pool"), AuthPurpose::Publish)
        .await
        .unwrap()
        .pool
        .unwrap();
    assert!(pool.is_model_allowed("model-x"));
    assert!(!pool.is_model_allowed("model-z"));
    assert!(pool.is_routing_key_allowed(Some("tenant-a")));
    assert!(!pool.is_routing_key_allowed(Some("tenant-b")));
    assert!(!pool.is_routing_key_allowed(None));

    let mut update = InferenceServerRegistration {
        inference_server_id: "replica-1".to_string(),
        cluster_id: "someone-elses-cluster".to_string(),
        ..Default::default()
    };
    for model in ["model-x", "model-z"] {
        update.models.insert(
            model.to_string(),
            InferenceServerModelRegistration::default(),
        );
    }
    let mut warned = WarnedClaims::default();
    bind_registration_update(&mut update, &pool, &mut warned);
    assert_eq!(update.cluster_id, "cluster-a/team-a/pool");
    assert_eq!(update.models.keys().collect::<Vec<_>>(), vec!["model-x"]);
    let warned_once = warned.len();
    update.cluster_id = "someone-elses-cluster".to_string();
    bind_registration_update(&mut update, &pool, &mut warned);
    assert_eq!(warned.len(), warned_once, "warnings are not repeated");

    // Several routing keys cannot be bound on today's wire protocol.
    let multi = rsa_keys()[0].sign(&h.claims(ISSUER_A, "stargate", "team-multi", "pool"));
    assert_eq!(
        h.refused(&multi, AuthPurpose::Serve).await,
        AuthRefusalReason::AmbiguousRoutingKey
    );
    let any = h.pool(&multi, AuthPurpose::Any).await.unwrap();
    assert_eq!(any.routing_key, None);
    assert!(any.pool.unwrap().is_routing_key_allowed(Some("k2")));
}

// D-SG-19 (SRD SVC-02) and D-SEC-03 (SRD PSA-06): a registry reload that
// removes an issuer stops new connections and fails revalidation; an
// invalid reload keeps the last valid configuration.
#[tokio::test]
async fn registry_reload_changes_trust_and_keeps_last_valid() {
    let h = Harness::new().await;
    let principal = h
        .pool(&h.pool_token("pool"), AuthPurpose::Serve)
        .await
        .unwrap()
        .pool
        .unwrap();
    assert!(h.projected.revalidate(&principal).is_ok());

    std::fs::write(&h.path, "version: 1\nclusters: [ broken").unwrap();
    assert_eq!(
        h.registry.reload(),
        super::issuer_registry::ReloadOutcome::Rejected
    );
    assert!(
        h.pool(&h.pool_token("pool"), AuthPurpose::Serve)
            .await
            .is_ok()
    );

    let without_a =
        registry_yaml(ec_key_b(), "").replace(ISSUER_A, "https://issuer.renamed.example");
    std::fs::write(&h.path, without_a).unwrap();
    assert!(matches!(
        h.registry.reload(),
        super::issuer_registry::ReloadOutcome::Applied { .. }
    ));
    h.cache.sync(&h.registry.snapshot());
    assert_eq!(
        h.refused(&h.pool_token("pool"), AuthPurpose::Serve).await,
        AuthRefusalReason::UnknownIssuer
    );
    assert_eq!(
        h.projected.revalidate(&principal).unwrap_err().reason,
        AuthRefusalReason::UnknownIssuer
    );
}

#[tokio::test]
async fn revalidate_detects_expiry_and_revoked_rights() {
    let extra = "          - service_account: temp\n            rights: [serve]\n";
    let h = Harness::with_registry(&registry_yaml(ec_key_b(), extra)).await;
    let principal = h
        .pool(&h.pool_token("temp"), AuthPurpose::Serve)
        .await
        .unwrap()
        .pool
        .unwrap();
    std::fs::write(&h.path, registry_yaml(ec_key_b(), "")).unwrap();
    h.registry.reload();
    assert_eq!(
        h.projected.revalidate(&principal).unwrap_err().reason,
        AuthRefusalReason::UnknownIdentity
    );

    let principal = h
        .pool(&h.pool_token("pool"), AuthPurpose::Serve)
        .await
        .unwrap()
        .pool
        .unwrap();
    h.advance(Duration::from_secs(3600) + DEFAULT_TOKEN_LEEWAY + Duration::from_secs(1));
    assert_eq!(
        h.projected.revalidate(&principal).unwrap_err().reason,
        AuthRefusalReason::Expired
    );
}

// D-SEC-03 (SRD PSA-06), D-SEC-06 (SRD PSA-12): trust is checked before expiry, so a principal
// that both expired and lost its identity reports the revocation (its tunnel, possibly draining
// past its expiry after a rotation, closes at once), and one that only expired reports `Expired`
// (it keeps its drain).
#[tokio::test]
async fn revalidate_reports_a_revocation_over_an_expiry() {
    let extra = "          - service_account: temp\n            rights: [serve]\n";
    let h = Harness::with_registry(&registry_yaml(ec_key_b(), extra)).await;
    let mut principals = Vec::new();
    for sa in ["temp", "pool"] {
        principals.push(
            h.pool(&h.pool_token(sa), AuthPurpose::Serve)
                .await
                .unwrap()
                .pool
                .unwrap(),
        );
    }
    let (revoked, expired_only) = (&principals[0], &principals[1]);
    h.advance(Duration::from_secs(3600) + DEFAULT_TOKEN_LEEWAY + Duration::from_secs(1));
    assert_eq!(
        h.projected.revalidate(revoked).unwrap_err().reason,
        AuthRefusalReason::Expired,
        "trusted, expired"
    );
    std::fs::write(&h.path, registry_yaml(ec_key_b(), "")).unwrap();
    h.registry.reload();
    assert_eq!(
        h.projected.revalidate(revoked).unwrap_err().reason,
        AuthRefusalReason::UnknownIdentity,
        "expired and revoked: the revocation wins"
    );
    assert_eq!(
        h.projected.revalidate(expired_only).unwrap_err().reason,
        AuthRefusalReason::Expired
    );
}

struct FakeLegacy;

#[async_trait::async_trait]
impl WorkerAuthenticator for FakeLegacy {
    async fn authenticate(&self, token: Option<&str>) -> Result<AuthResult> {
        match token {
            Some("worker-ok") => Ok(AuthResult::routing_key_only(Some("legacy".to_string()))),
            // Accepts anything that is not explicitly rejected, so a test can
            // prove trusted-issuer tokens never reach this path.
            Some("worker-bad") => Err(anyhow!("unknown worker token")),
            _ => Ok(AuthResult::routing_key_only(Some("legacy-any".to_string()))),
        }
    }
}

// D-SEC-06 (SRD PSA-04, PSA-12) and D-SEC-08 (SRD PSA-13): fail closed;
// legacy worker tokens coexist, dispatched per token.
#[tokio::test]
async fn pool_authenticator_fails_closed_and_dispatches_per_token() {
    let h = Harness::new().await;
    let without_legacy = PoolAuthenticator::new(h.projected.clone(), None, h.metrics.clone());
    let reason = |result: Result<AuthResult>| {
        AuthRefusal::from_error(&result.expect_err("refused"))
            .expect("refusal")
            .reason
    };
    assert_eq!(
        reason(without_legacy.authenticate(None).await),
        AuthRefusalReason::MissingToken
    );
    assert_eq!(
        reason(without_legacy.authenticate(Some("  ")).await),
        AuthRefusalReason::MissingToken
    );
    assert_eq!(
        reason(without_legacy.authenticate(Some("worker-ok")).await),
        AuthRefusalReason::LegacyNotConfigured
    );
    assert!(
        without_legacy
            .authenticate_for(Some(&h.pool_token("pool")), AuthPurpose::Serve)
            .await
            .unwrap()
            .pool
            .is_some()
    );

    let with_legacy = PoolAuthenticator::new(
        h.projected.clone(),
        Some(Arc::new(FakeLegacy)),
        h.metrics.clone(),
    );
    let legacy = with_legacy.authenticate(Some("worker-ok")).await.unwrap();
    assert_eq!(legacy.routing_key.as_deref(), Some("legacy"));
    assert!(legacy.pool.is_none());
    assert_eq!(
        reason(with_legacy.authenticate(Some("worker-bad")).await),
        AuthRefusalReason::LegacyRejected
    );
    // A forged token naming a trusted issuer is refused by the projected
    // path and never retried over the legacy path (PSA-12).
    let forged = rsa_keys()[2].sign(&h.claims(ISSUER_A, "stargate", "team-a", "pool"));
    assert_eq!(
        reason(with_legacy.authenticate(Some(&forged)).await),
        AuthRefusalReason::BadSignature
    );
    assert_eq!(
        h.metrics
            .count(AuthSurface::Pool, AuthRefusalReason::MissingToken),
        2
    );
    assert_eq!(
        h.metrics
            .count(AuthSurface::Pool, AuthRefusalReason::LegacyRejected),
        1
    );
}

#[derive(Clone)]
struct LogSink(Arc<Mutex<Vec<u8>>>);

impl Write for LogSink {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.0.lock().extend_from_slice(bytes);
        Ok(bytes.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

// D-SEC-06 (SRD PSA-12): refusals are logged with the presented identity and
// never the token.
#[tokio::test(flavor = "current_thread")]
async fn refusal_logs_identity_but_never_the_token() {
    let h = Harness::new().await;
    let output = Arc::new(Mutex::new(Vec::new()));
    let subscriber = tracing_subscriber::fmt()
        .with_ansi(false)
        .with_max_level(tracing::Level::DEBUG)
        .with_writer({
            let output = output.clone();
            move || LogSink(output.clone())
        })
        .finish();
    let _guard = tracing::subscriber::set_default(subscriber);
    // With a single registered dispatcher, tracing computes a callsite's
    // interest from whichever thread registers it first, so a concurrent test
    // thread without a subscriber can disable the refusal callsite. A second
    // live dispatcher makes tracing consult every registered dispatcher.
    let _second = tracing::Dispatch::new(tracing::subscriber::NoSubscriber::default());
    tracing::callsite::rebuild_interest_cache();
    let wrong_aud = rsa_keys()[0].sign(&h.claims(ISSUER_A, "kubernetes", "team-a", "pool"));
    let good = h.pool_token("pool");
    let _ = h.projected.authenticate(Some(&wrong_aud)).await;
    let _ = h.projected.authenticate(Some(&good)).await;
    let logs = String::from_utf8(output.lock().clone()).unwrap();
    assert!(logs.contains("bad_audience"), "{logs}");
    assert!(logs.contains("system:serviceaccount:team-a:pool"), "{logs}");
    for token in [&wrong_aud, &good] {
        let signature = token.rsplit('.').next().unwrap();
        assert!(!logs.contains(signature), "token leaked: {logs}");
        assert!(!logs.contains(token.as_str()));
    }
}

// D-API-02 (SRD ING-11), D-SEC-01 (SRD SEC-L2-01): with upstream authentication on, the real
// proxy router reads no routing input from an unauthenticated caller: a request with valid
// routing headers but no token is refused before routing, and the same request with the
// gateway's token reaches routing (here: model not routable, since no pool is registered).
#[tokio::test]
async fn routing_inputs_are_read_only_from_an_authenticated_upstream() {
    let h = Harness::new().await;
    let upstream = Arc::new(UpstreamAuthenticator::new(
        h.verifier.clone(),
        h.metrics.clone(),
    ));
    let gateway =
        rsa_keys()[0].sign(&h.claims(ISSUER_A, "stargate-ingress", "llm-gateway", "gateway"));
    let app = crate::http_proxy::test_support::test_proxy_app_state();
    let router = with_upstream_auth(crate::http_proxy::make_router(app.clone()), Some(upstream));
    let request = |token: Option<&str>| {
        let mut builder = Request::builder()
            .method("POST")
            .uri("/v1/chat/completions")
            .header("x-request-id", "req-ingress")
            .header("x-model", "no-such-model")
            .header("x-input-tokens", "1")
            .header("x-routing-key", "tenant-a")
            .header("x-priority", "1")
            .header("x-max-wait-ms", "100");
        if let Some(token) = token {
            builder = builder.header("authorization", format!("Bearer {token}"));
        }
        router.clone().oneshot(builder.body(Body::empty()).unwrap())
    };

    let refused = request(None).await.unwrap();
    assert_eq!(refused.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(
        refused.headers()["x-stargate-error-code"],
        "unauthenticated"
    );
    // D-SG-02 (SRD ING-04): the refusal and the routed answer both carry the request ID.
    assert_eq!(refused.headers()["x-request-id"], "req-ingress");
    let routed = request(Some(&gateway)).await.unwrap();
    assert_eq!(routed.status(), StatusCode::NOT_FOUND);
    assert_eq!(
        routed.headers()["x-stargate-error-code"],
        "no_eligible_candidates",
        "an authenticated request is routed"
    );
    assert_eq!(routed.headers()["x-request-id"], "req-ingress");
}

// D-SEC-01 (SRD SEC-L2-01), D-API-02 (SRD SEC-L2-07): the ingress accepts only the gateway's
// token with audience stargate-ingress, leaves probes open and strips the credential before
// the request is forwarded.
#[tokio::test]
async fn upstream_auth_guards_inference_routes() {
    let h = Harness::new().await;
    let upstream = Arc::new(UpstreamAuthenticator::new(
        h.verifier.clone(),
        h.metrics.clone(),
    ));
    let gateway =
        rsa_keys()[0].sign(&h.claims(ISSUER_A, "stargate-ingress", "llm-gateway", "gateway"));
    let pool_as_gateway =
        rsa_keys()[0].sign(&h.claims(ISSUER_A, "stargate-ingress", "team-a", "pool"));
    let pool_token = h.pool_token("pool");

    let router = with_upstream_auth(
        axum::Router::new()
            .route("/healthz", get(|| async { StatusCode::OK }))
            .route("/debug/state", get(|| async { StatusCode::OK }))
            .route(
                "/v1/chat/completions",
                post(|request: Request<Body>| async move {
                    if request.headers().contains_key("authorization") {
                        StatusCode::INTERNAL_SERVER_ERROR
                    } else {
                        StatusCode::OK
                    }
                }),
            ),
        Some(upstream),
    );
    let call = |path: &str, token: Option<&str>| {
        let mut builder =
            Request::builder().method(if matches!(path, "/healthz" | "/debug/state") {
                "GET"
            } else {
                "POST"
            });
        builder = builder.uri(path);
        if let Some(token) = token {
            builder = builder.header("authorization", format!("Bearer {token}"));
        }
        router.clone().oneshot(builder.body(Body::empty()).unwrap())
    };

    assert_eq!(
        call("/healthz", None).await.unwrap().status(),
        StatusCode::OK
    );
    assert_eq!(
        call("/debug/state", None).await.unwrap().status(),
        StatusCode::UNAUTHORIZED,
        "only the explicit probe paths are open"
    );
    let missing = call("/v1/chat/completions", None).await.unwrap();
    assert_eq!(missing.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(
        missing.headers()["x-stargate-error-code"],
        "unauthenticated"
    );
    // D-SG-02 (SRD ING-04): a refused request that sent no ID gets a UUIDv7 on the refusal.
    let created = missing.headers()["x-request-id"].to_str().unwrap();
    assert_eq!(
        uuid::Uuid::parse_str(created).unwrap().get_version_num(),
        7,
        "{created}"
    );
    assert_eq!(
        call("/v1/chat/completions", Some(&pool_token))
            .await
            .unwrap()
            .status(),
        StatusCode::UNAUTHORIZED,
        "pool audience is not accepted on the ingress"
    );
    let forbidden = call("/v1/chat/completions", Some(&pool_as_gateway))
        .await
        .unwrap();
    assert_eq!(forbidden.status(), StatusCode::FORBIDDEN);
    assert_eq!(
        call("/v1/chat/completions", Some(&gateway))
            .await
            .unwrap()
            .status(),
        StatusCode::OK,
        "accepted and Authorization stripped before forwarding"
    );
    assert_eq!(
        h.metrics
            .count(AuthSurface::Upstream, AuthRefusalReason::MissingToken),
        2
    );
    assert_eq!(
        h.metrics
            .count(AuthSurface::Upstream, AuthRefusalReason::MissingRight),
        1
    );

    // An issuer outage past key expiry is a 503, not a credential error.
    h.fetcher.fail();
    h.advance(Duration::from_secs(3601));
    let fresh =
        rsa_keys()[0].sign(&h.claims(ISSUER_A, "stargate-ingress", "llm-gateway", "gateway"));
    let outage = call("/v1/chat/completions", Some(&fresh)).await.unwrap();
    assert_eq!(outage.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(
        outage.headers()["x-stargate-error-code"],
        "auth_keys_unavailable"
    );
}

#[test]
fn registry_example_in_module_docs_parses() {
    let docs = include_str!("issuer_registry.rs");
    let yaml: String = docs
        .lines()
        .skip_while(|line| !line.starts_with("//! ```yaml"))
        .skip(1)
        .take_while(|line| !line.starts_with("//! ```"))
        .map(|line| {
            format!(
                "{}\n",
                line.trim_start_matches("//!")
                    .strip_prefix(' ')
                    .unwrap_or("")
            )
        })
        .collect();
    IssuerRegistryConfig::parse(&yaml).expect("documented example is valid");
}

// D-SEC-08 (SRD PSA-13) and D-SEC-06 (SRD PSA-12): routing reads only `iss`
// (and `sub`); a trusted-issuer token with mistyped claims is refused by the
// projected path and never forwarded to the legacy service, and Kubernetes
// tokens from unknown issuers are not forwarded either.
#[tokio::test]
async fn dispatch_is_by_issuer_only_and_never_falls_back() {
    let h = Harness::new().await;
    let pool = PoolAuthenticator::new(
        h.projected.clone(),
        Some(Arc::new(FakeLegacy)),
        h.metrics.clone(),
    );
    let reason = |result: Result<AuthResult>| {
        AuthRefusal::from_error(&result.expect_err("refused"))
            .expect("refusal")
            .reason
    };
    let mut mistyped = h.claims(ISSUER_A, "stargate", "team-a", "pool");
    mistyped["exp"] = json!("tomorrow");
    mistyped["kubernetes.io"] = json!(7);
    assert_eq!(
        reason(
            pool.authenticate_for(Some(&rsa_keys()[0].sign(&mistyped)), AuthPurpose::Serve)
                .await
        ),
        AuthRefusalReason::Malformed
    );
    let foreign =
        rsa_keys()[0].sign(&h.claims("https://other.example", "stargate", "team-a", "pool"));
    assert_eq!(
        reason(
            pool.authenticate_for(Some(&foreign), AuthPurpose::Serve)
                .await
        ),
        AuthRefusalReason::UnknownIssuer
    );
    let oversized = "a".repeat(MAX_TOKEN_BYTES + 1);
    assert_eq!(
        reason(
            pool.authenticate_for(Some(&oversized), AuthPurpose::Serve)
                .await
        ),
        AuthRefusalReason::Malformed
    );
    assert_eq!(
        h.verifier
            .verify(&oversized, AuthSurface::Upstream)
            .unwrap_err()
            .reason,
        AuthRefusalReason::Malformed
    );
}

// D-SEC-05 (SRD PSA-10): authenticate() without a purpose grants nothing
// less than both rights.
#[tokio::test]
async fn authenticate_without_purpose_is_strictest() {
    let h = Harness::new().await;
    let error = h
        .projected
        .authenticate(Some(&h.pool_token("announcer")))
        .await
        .expect_err("publish-only identity lacks serve");
    assert_eq!(
        AuthRefusal::from_error(&error).map(|refusal| refusal.reason),
        Some(AuthRefusalReason::MissingRight)
    );
    let multi = rsa_keys()[0].sign(&h.claims(ISSUER_A, "stargate", "team-multi", "pool"));
    let error = h.projected.authenticate(Some(&multi)).await.unwrap_err();
    assert_eq!(
        AuthRefusal::from_error(&error).map(|refusal| refusal.reason),
        Some(AuthRefusalReason::AmbiguousRoutingKey)
    );
}

// D-SEC-07 (SRD PSA-11): an absent models list denies every model.
#[tokio::test]
async fn absent_model_list_denies_all() {
    let extra = "      - name: team-none\n        routing_keys: [\"\"]\n        identities:\n          - service_account: pool\n            rights: [serve, publish]\n";
    let h = Harness::with_registry(&registry_yaml(ec_key_b(), extra)).await;
    let token = rsa_keys()[0].sign(&h.claims(ISSUER_A, "stargate", "team-none", "pool"));
    let pool = h
        .pool(&token, AuthPurpose::Serve)
        .await
        .unwrap()
        .pool
        .unwrap();
    assert!(!pool.is_model_allowed("model-x"));
    assert!(pool.is_routing_key_allowed(None));
    assert_eq!(pool.routing_key, None);
}

// D-SEC-07 (SRD PSA-11): the test escape hatch `--allow-undeclared-models` lifts only the
// model allowlist: any model is allowed, also in a namespace without a `models` list and after
// revalidation, while unknown identities, missing rights and unbindable routing keys are still
// refused. Without it the namespace list applies.
#[tokio::test]
async fn allow_undeclared_models_lifts_only_the_model_allowlist() {
    let extra = "      - name: team-none\n        routing_keys: [\"\"]\n        identities:\n          - service_account: pool\n            rights: [serve, publish]\n";
    let h = Harness::with_registry(&registry_yaml(ec_key_b(), extra)).await;
    let hatch = ProjectedTokenAuthenticator::new(h.verifier.clone(), h.metrics.clone())
        .with_allow_undeclared_models(true);
    let pool = |token: String, purpose| {
        let hatch = &hatch;
        async move {
            hatch
                .authenticate_for(Some(&token), purpose)
                .await
                .map(|result| result.pool.expect("a pool principal"))
                .map_err(|error| AuthRefusal::from_error(&error).cloned().expect("refusal"))
        }
    };

    let principal = pool(h.pool_token("pool"), AuthPurpose::ServeAndPublish)
        .await
        .unwrap();
    assert!(principal.is_model_allowed("model-x"));
    assert!(principal.is_model_allowed("model-z"), "undeclared, allowed");
    assert_eq!(principal.routing_key.as_deref(), Some("tenant-a"));
    let revalidated = hatch.revalidate(&principal).unwrap();
    assert!(
        revalidated.is_model_allowed("model-z"),
        "kept on revalidation"
    );
    let declared = h.projected.revalidate(&principal).unwrap();
    assert!(
        !declared.is_model_allowed("model-z"),
        "without the hatch, revalidation narrows to the namespace list"
    );

    let none = rsa_keys()[0].sign(&h.claims(ISSUER_A, "stargate", "team-none", "pool"));
    assert!(
        pool(none, AuthPurpose::Serve)
            .await
            .unwrap()
            .is_model_allowed("model-x"),
        "a namespace without a models list allows every model too"
    );

    // Identities, rights and routing keys are still checked.
    assert_eq!(
        pool(h.pool_token("undeclared"), AuthPurpose::Any)
            .await
            .unwrap_err()
            .reason,
        AuthRefusalReason::UnknownIdentity
    );
    assert_eq!(
        pool(h.pool_token("announcer"), AuthPurpose::Serve)
            .await
            .unwrap_err()
            .reason,
        AuthRefusalReason::MissingRight
    );
    let multi = rsa_keys()[0].sign(&h.claims(ISSUER_A, "stargate", "team-multi", "pool"));
    assert_eq!(
        pool(multi, AuthPurpose::Serve).await.unwrap_err().reason,
        AuthRefusalReason::AmbiguousRoutingKey
    );
}

#[test]
fn warned_claims_are_bounded() {
    let mut warned = WarnedClaims::default();
    for i in 0..(MAX_WARNED_CLAIMS * 2) {
        warned.first(format!("model:{i}"));
    }
    assert_eq!(warned.len(), MAX_WARNED_CLAIMS);
    assert!(!warned.first("model:0".to_string()));
}

fn registration(models: &[&str]) -> InferenceServerRegistration {
    let mut update = InferenceServerRegistration {
        inference_server_id: "replica-1".to_string(),
        reverse_tunnel: true,
        ..Default::default()
    };
    for model in models {
        update.models.insert(
            (*model).to_string(),
            InferenceServerModelRegistration::default(),
        );
    }
    update
}

type UpdateSender = tokio::sync::mpsc::Sender<Result<InferenceServerRegistration, tonic::Status>>;

fn bound_stream(
    h: &Harness,
    principal: Arc<super::PoolPrincipal>,
    interval: Duration,
) -> (UpdateSender, super::projected::BoundRegistrationStream) {
    let (tx, rx) = tokio::sync::mpsc::channel(4);
    let authenticator: Arc<dyn WorkerAuthenticator> = Arc::new(
        ProjectedTokenAuthenticator::new(h.verifier.clone(), h.metrics.clone())
            .with_revalidation_interval(interval),
    );
    let stream = bind_registration_stream(
        tokio_stream::wrappers::ReceiverStream::new(rx),
        Some(principal),
        authenticator,
    );
    (tx, stream)
}

async fn next_update(
    stream: &mut super::projected::BoundRegistrationStream,
) -> Option<Result<InferenceServerRegistration, tonic::Status>> {
    use futures::StreamExt;
    tokio::time::timeout(Duration::from_secs(5), stream.next())
        .await
        .expect("stream should yield")
}

// D-SEC-03 (SRD PSA-06) and D-SEC-07 (SRD PSA-11): live registration streams
// are revalidated: narrowed models are filtered, a removed identity or an
// expired token ends the stream.
#[tokio::test]
async fn registration_stream_revalidation_filters_and_closes() {
    let h = Harness::new().await;
    let principal = h
        .pool(&h.pool_token("pool"), AuthPurpose::Publish)
        .await
        .unwrap()
        .pool
        .unwrap();
    let interval = Duration::from_millis(20);
    let (tx, mut stream) = bound_stream(&h, principal.clone(), interval);
    tx.send(Ok(registration(&["model-x", "model-y"])))
        .await
        .unwrap();
    let update = next_update(&mut stream).await.unwrap().unwrap();
    assert_eq!(update.models.len(), 2);
    assert_eq!(update.cluster_id, "cluster-a/team-a/pool");

    // Narrow the namespace to model-x; the next tick refreshes the principal.
    let narrowed =
        registry_yaml(ec_key_b(), "").replace("models: [model-x, model-y]", "models: [model-x]");
    std::fs::write(&h.path, narrowed).unwrap();
    h.registry.reload();
    tokio::time::sleep(interval * 4).await;
    tx.send(Ok(registration(&["model-x", "model-y"])))
        .await
        .unwrap();
    let update = next_update(&mut stream).await.unwrap().unwrap();
    assert_eq!(update.models.keys().collect::<Vec<_>>(), vec!["model-x"]);

    // Token expiry (plus leeway) ends the stream with unauthenticated.
    h.advance(Duration::from_secs(3600) + DEFAULT_TOKEN_LEEWAY + Duration::from_secs(1));
    let status = next_update(&mut stream).await.unwrap().unwrap_err();
    assert_eq!(status.code(), tonic::Code::Unauthenticated);
    assert!(status.message().contains("expired"), "{status:?}");
    assert!(next_update(&mut stream).await.is_none());

    // Identity removed from the registry.
    h.cache.refresh_now(ISSUER_A).await.unwrap();
    let principal = h
        .pool(&h.pool_token("server"), AuthPurpose::Serve)
        .await
        .unwrap()
        .pool
        .unwrap();
    let (_tx, mut stream) = bound_stream(&h, principal, interval);
    let without_server = registry_yaml(ec_key_b(), "")
        .replace("models: [model-x, model-y]", "models: [model-x]")
        .replace(
            "          - service_account: server\n            rights: [serve]\n",
            "",
        );
    std::fs::write(&h.path, without_server).unwrap();
    h.registry.reload();
    let status = next_update(&mut stream).await.unwrap().unwrap_err();
    assert!(status.message().contains("unknown_identity"), "{status:?}");
}

// D-SEC-03 (SRD PSA-06): narrowed rights or a changed routing key also fail
// revalidation.
#[tokio::test]
async fn revalidate_detects_narrowed_rights_and_routing_key() {
    let h = Harness::new().await;
    let principal = h
        .pool(&h.pool_token("pool"), AuthPurpose::Serve)
        .await
        .unwrap()
        .pool
        .unwrap();
    std::fs::write(
        &h.path,
        registry_yaml(ec_key_b(), "").replacen(
            "          - service_account: pool\n            rights: [serve, publish]\n",
            "          - service_account: pool\n            rights: [serve]\n",
            1,
        ),
    )
    .unwrap();
    h.registry.reload();
    assert_eq!(
        h.projected.revalidate(&principal).unwrap_err().reason,
        AuthRefusalReason::MissingRight
    );
    std::fs::write(
        &h.path,
        registry_yaml(ec_key_b(), "")
            .replace("routing_keys: [tenant-a]", "routing_keys: [tenant-b]"),
    )
    .unwrap();
    h.registry.reload();
    assert_eq!(
        h.projected.revalidate(&principal).unwrap_err().reason,
        AuthRefusalReason::RoutingKeyRevoked
    );
}

// D-SEC-08 (SRD PSA-13): routing ignores the header. A token naming a
// trusted issuer with an unusable header is refused by the projected path,
// never forwarded to the legacy service.
#[tokio::test]
async fn trusted_issuer_with_bad_header_is_never_forwarded() {
    let h = Harness::new().await;
    let pool = PoolAuthenticator::new(
        h.projected.clone(),
        Some(Arc::new(FakeLegacy)),
        h.metrics.clone(),
    );
    let claims = h.claims(ISSUER_A, "stargate", "team-a", "pool");
    let payload = b64url(claims.to_string().as_bytes());
    let reason = |token: String| {
        let pool = &pool;
        async move {
            AuthRefusal::from_error(
                &pool
                    .authenticate_for(Some(&token), AuthPurpose::Serve)
                    .await
                    .expect_err("refused"),
            )
            .expect("refusal")
            .reason
        }
    };
    assert_eq!(
        reason(format!("{}.{payload}.", b64url(br#"{"alg":"none"}"#))).await,
        AuthRefusalReason::Malformed
    );
    assert_eq!(
        reason(format!("{}.{payload}.c2ln", b64url(b"[1,2]"))).await,
        AuthRefusalReason::Malformed
    );
    assert_eq!(
        reason(format!("not-base64!.{payload}.c2ln")).await,
        AuthRefusalReason::Malformed
    );
}
