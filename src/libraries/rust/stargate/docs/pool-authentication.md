# Pool and Upstream Authentication

This page describes how Stargate authenticates pools (pool proxies and legacy
Pylons) and the LLM Gateway with projected Kubernetes service-account tokens.
It covers the issuer registry, the command-line options, the fail-closed and
migration behavior, and the production configuration check.

Design items: SDD 4.7 D-SEC-01, D-SEC-03 (Stargate side), D-SEC-04, D-SEC-05,
D-SEC-06, D-SEC-07, D-SEC-08; SDD 3.3 D-SG-19. Requirements: SRD PSA-02 to
PSA-13, SEC-L2-01, DSC-10, SVC-02, SVC-09.

## Source Checked

- `crates/stargate/src/auth.rs`: `WorkerAuthenticator`, `AuthResult`,
  `AuthPurpose`
- `crates/stargate/src/auth/issuer_registry.rs`: registry schema, validation,
  reload
- `crates/stargate/src/auth/jwks.rs`: key cache and background refresh
- `crates/stargate/src/auth/projected.rs`: token verification, pool identity,
  registration binding
- `crates/stargate/src/auth/pool.rs`: fail-closed dispatcher with the legacy
  worker-token path
- `crates/stargate/src/auth/upstream.rs`: gateway token check on `/v1/` routes
- `crates/stargate/src/auth/refusal.rs`: refusal reasons and counters
- `crates/stargate/src/main/startup.rs`: wiring and the production check

## Command-Line Options

| Option | Environment variable | Default | Effect |
| --- | --- | --- | --- |
| `--issuer-registry-path` | `STARGATE_ISSUER_REGISTRY_PATH` | unset | Enables projected-token pool auth and makes it fail closed |
| `--issuer-registry-reload-interval-ms` | `STARGATE_ISSUER_REGISTRY_RELOAD_INTERVAL_MS` | `10000` | How often the registry file is re-read |
| `--token-leeway-ms` | `STARGATE_TOKEN_LEEWAY_MS` | `30000` | Clock-skew leeway for `exp`, `nbf` and `iat` |
| `--require-upstream-auth` | `STARGATE_REQUIRE_UPSTREAM_AUTH` | `false` | Requires the gateway token on `/v1/` routes; needs the registry |
| `--production-config-check` | `STARGATE_PRODUCTION_CONFIG_CHECK` | `false` | Refuses to start with insecure settings |

`--worker-auth-endpoint` and its secrets options keep their meaning. Without
`--issuer-registry-path`, Stargate behaves as before: the `AuthLlmWorker`
authenticator when `--worker-auth-endpoint` is set, otherwise the open
development authenticator.

## Issuer Registry

The registry is versioned declared configuration (SVC-09). It is YAML or JSON
and lists every trusted cluster. Issuers are learned only from this file,
never from discovery or from a token.

```yaml
version: 1
clusters:
  - cluster_id: us-east-a          # first segment of pool IDs; no "/"
    region: us-east-1
    scopes: { ec: "true" }         # passed to placement as pool attributes
    issuer: https://oidc.example.com/clusters/us-east-a   # exact iss claim
    jwks:
      url: https://oidc.example.com/clusters/us-east-a/keys
      # pinned: {"keys": [...]}    # instead of url, for unreachable issuers
      # ca_cert_path: /etc/stargate/issuer-ca.pem
      refresh_interval_secs: 300
      max_key_age_secs: 86400      # how long cached keys outlive an outage
    audiences:
      pool: [stargate]             # default
      upstream: [stargate-ingress] # default; must not overlap pool
    max_token_lifetime_secs: 86400 # longest accepted exp - iat
    namespaces:
      - name: team-a
        models: [meta/llama-3.1-70b-instruct]   # omit for unrestricted
        routing_keys: [tenant-a]                # omit or empty for unscoped
        identities:
          - service_account: pool-proxy
            rights: [serve, publish]
    ingress_callers:
      - namespace: llm-gateway
        service_account: gateway
```

Validation rejects: an unknown `version`, duplicate cluster IDs or issuers, a
cluster ID with `/`, a JWKS source with both or neither of `url` and `pinned`,
a non-HTTPS JWKS URL (HTTP is allowed for loopback only), a pinned key set
with no usable key, overlapping pool and upstream audiences, duplicate
namespaces or service accounts, empty rights, and unknown fields.

Reload: Stargate re-reads the file every reload interval. A changed, valid
file takes effect without restart. An unreadable or invalid file is logged at
`warn` and the last valid registry stays in force (SVC-02). The initial file
must be valid or Stargate does not start.

## Token Verification

Pool tokens are verified when a connection or stream is established: the
reverse tunnel handshake, the reverse WebTransport CONNECT and the gRPC
registration stream. Verification reads keys from memory only (PSA-05).

1. The unverified `iss` selects the trusted cluster. Unknown issuers are
   refused.
2. `alg` must be `RS256`, `RS384`, `RS512`, `PS256`, `PS384`, `PS512`,
   `ES256` or `ES384`. HMAC and `none` are refused. Keys from the token
   header (`jwk`, `jku`, `x5u`) are never used.
3. The `kid` selects a cached key. An unknown `kid` is refused and wakes the
   issuer's refresh task early (at most once per 10 seconds). The pool retries
   and succeeds once the rotated key is cached.
4. Signature, `iss` and `aud` are checked. Pool connections accept the
   `audiences.pool` list, the ingress accepts `audiences.upstream`.
5. `exp` is required; `exp`, `nbf` and `iat` are checked with the leeway, and
   `exp - iat` must not exceed `max_token_lifetime_secs`.
6. `sub` must be `system:serviceaccount:<namespace>:<name>` and agree with the
   `kubernetes.io` claim when present.

Keys: a background task per URL-sourced issuer refreshes the JWKS every
`refresh_interval_secs`. Failures retry with exponential backoff from 1 second,
capped at 60 seconds and the refresh interval, with jitter. A failed refresh
keeps the cached keys, so new connections keep verifying through an issuer
outage until the keys are older than `max_key_age_secs` (PSA-07). After that
the issuer's pools are refused as `keys_unavailable` until a fetch succeeds.
Pinned keys never age out. At startup Stargate waits up to 5 seconds for the
first fetch of every URL-sourced issuer, then serves anyway.

## Identity, Rights and Declared Models

A verified token maps to the pool identity `(cluster_id, namespace,
service_account)` and the pool ID `<cluster_id>/<namespace>/<service_account>`
(PSA-08). Pod names are kept for audit only.

The service account must be listed under its namespace. Rights are checked per
surface (PSA-10):

| Surface | Required rights |
| --- | --- |
| Reverse tunnel handshake, reverse WebTransport CONNECT | `serve` |
| gRPC registration, reverse connectivity | `publish` |
| gRPC registration, direct connectivity | `serve` and `publish` |

Neither right grants access to any operator API.

For a pool authenticated by a projected token, every registration update is
bound to the pool: the `cluster_id` field is replaced by the pool ID (a claim
for another cluster is logged once and ignored), and models not listed in the
namespace's `models` are dropped and logged once (D-SEC-07).

Routing keys: the legacy connection carries one routing key. A namespace with
one routing key binds its pools to it; none means unscoped. A namespace with
several routing keys is refused for serving and publishing
(`ambiguous_routing_key`) until the handshake can announce which key a pool
serves.

## Fail Closed and Migration

With `--issuer-registry-path` set, pool authentication fails closed (PSA-04):

- no token, or an empty token: refused (`missing_token`);
- a JWT whose `iss` is a registry issuer: verified as a projected token only;
  a failure is never retried over the legacy path (PSA-12);
- any other token: sent to the `AuthLlmWorker` authenticator when
  `--worker-auth-endpoint` is set (`legacy_rejected` on failure), refused as
  `legacy_not_configured` otherwise.

Legacy Pylons therefore keep working with worker tokens during the
compatibility window (PSA-13) while new pools use projected tokens.

## Upstream Authentication

With `--require-upstream-auth`, every `/v1/` route requires
`Authorization: Bearer <token>`. The token is verified like a pool token
against `audiences.upstream`, and its `<namespace>/<service account>` must be
listed in the cluster's `ingress_callers`. `/healthz`, `/readyz` and
`/debug/state` stay open for probes.

| Case | Status | `x-stargate-error-code` |
| --- | --- | --- |
| Missing or invalid token, wrong audience | `401` | `unauthenticated` |
| Valid token, identity not an ingress caller | `403` | `forbidden` |

The verified `Authorization` header is removed before the request is
forwarded, so the gateway credential never reaches a pool. TLS on this hop is
not provided by Stargate yet.

## Refusals, Metrics and Logs

Every refusal is counted in `<prefix>auth_refusals_total{surface, reason}`,
where `surface` is `pool` or `upstream`. Reasons: `missing_token`,
`malformed`, `unknown_issuer`, `unsupported_algorithm`, `unknown_key`,
`keys_unavailable`, `bad_signature`, `expired`, `not_yet_valid`,
`lifetime_too_long`, `bad_audience`, `bad_subject`, `unknown_identity`,
`missing_right`, `ambiguous_routing_key`, `legacy_rejected`,
`legacy_not_configured`.

Each refusal is logged at `warn` with the presented `iss`, `sub` and pod name.
The token is never logged or used as a label.

## Production Configuration Check

`--production-config-check` makes startup fail, in `main/startup.rs`
(`check_production_config`), when any of these is true:

- neither `--issuer-registry-path` nor `--worker-auth-endpoint` is set (open
  pool authentication);
- `--require-upstream-auth` is not set;
- `--quic-insecure` is set;
- the reverse tunnel listener has no `--tls-cert-path` (self-signed
  certificate);
- `--allow-insecure-remote-watch-http` is set;
- `--enable-dev-peer-forwarding` is set.

The defaults stay permissive so released launch specifications keep working;
production deployments opt in to the check.

## JWT Library

Verification uses `jsonwebtoken` 11.1.0 (MIT) with `default-features = false`
and the `aws_lc_rs` feature. The workspace already uses aws-lc-rs as the
rustls crypto provider, so no second crypto backend (ring or RustCrypto RSA)
is linked into Stargate for JWT verification. PEM parsing is not needed:
keys come from JWKS components.

## Not Covered Yet

- In-band `tokenRefresh` and closing connections within 30 seconds of expiry
  or loss of trust (D-SEC-03, PSA-06). `ProjectedTokenAuthenticator::revalidate`
  is the check the connection owner calls; the scheduling belongs to the
  handshake v2 work.
- TLS on the gateway hop (D-SEC-01, D-SEC-02).
- Pool-side token file reading lives in the pool proxy; Pylon's existing
  `AuthTokenProvider::File` re-reads a projected token file on every use.
