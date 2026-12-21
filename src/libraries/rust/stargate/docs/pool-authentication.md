# Pool and Upstream Authentication

This page describes how Stargate authenticates pools (pool proxies, pool
relays and legacy Pylons) and the LLM Gateway with projected Kubernetes
service-account tokens.
It covers the issuer registry, the command-line options, binding and
revalidation, the fail-closed default, migration, and the production
configuration check.

Design items: SDD 4.7 D-SEC-01, D-SEC-03 (Stargate side), D-SEC-04, D-SEC-05,
D-SEC-06, D-SEC-07, D-SEC-08; SDD 3.3 D-SG-19; SDD 3.6 D-PRL-09 (the relay's
identity). Requirements: SRD PSA-02 to
PSA-13, SEC-L2-01, DSC-10, SVC-02, SVC-09.

## Source Checked

- `crates/stargate/src/auth.rs`: `WorkerAuthenticator`, `AuthResult`,
  `AuthPurpose`, `RefuseAllAuthenticator`
- `crates/stargate/src/auth/issuer_registry.rs`: registry schema, validation,
  allowlists, reload
- `crates/stargate/src/auth/jwks.rs`: key cache, bounded fetch, background
  refresh
- `crates/stargate/src/auth/projected.rs`: token verification, routing,
  pool identity, revalidation, registration binding
- `crates/stargate/src/auth/pool.rs`: fail-closed dispatcher with the legacy
  worker-token path
- `crates/stargate/src/auth/upstream.rs`: gateway token check on the ingress
- `crates/stargate/src/auth/refusal.rs`: refusal reasons and counters
- `crates/stargate/src/routing_state/registration.rs`: registrations keyed by
  `(pool ID, inference_server_id)`
- `crates/stargate/src/tunnel/reverse.rs`, `tunnel/reverse/handshake.rs`,
  `tunnel/reverse/webtransport.rs`: tunnel binding and revalidation
- `crates/stargate/src/control_plane/registration.rs`: registration binding
- `crates/stargate/src/main/startup.rs`: wiring and the production check

## Command-Line Options

| Option | Environment variable | Default | Effect |
| --- | --- | --- | --- |
| `--issuer-registry-path` | `STARGATE_ISSUER_REGISTRY_PATH` | unset | Enables projected-token pool auth |
| `--issuer-registry-reload-interval-ms` | `STARGATE_ISSUER_REGISTRY_RELOAD_INTERVAL_MS` | `10000` | How often the registry file is re-read |
| `--token-leeway-ms` | `STARGATE_TOKEN_LEEWAY_MS` | `30000` | Clock-skew leeway for `exp`, `nbf` and `iat`; at most `300000` |
| `--pool-revalidation-interval-ms` | `STARGATE_POOL_REVALIDATION_INTERVAL_MS` | `10000` | Revalidation period for live projected-token streams and tunnels; `1` to `30000` |
| `--pool-expiry-close-grace-ms` | `STARGATE_POOL_EXPIRY_CLOSE_GRACE_MS` | `30000` | Longest time an expired pool tunnel keeps serving requests already on it; `1` to `300000` |
| `--require-upstream-auth` | `STARGATE_REQUIRE_UPSTREAM_AUTH` | `false` | Requires the gateway token on every route except the probes; needs the registry |
| `--enforce-routing-scope` | `STARGATE_ENFORCE_ROUTING_SCOPE` | `false` | Routes every attempt only to pools in the request's routing scope; needs `--require-upstream-auth` |
| `--allow-unauthenticated-pools` | `STARGATE_ALLOW_UNAUTHENTICATED_POOLS` | `false` | Development only: accept pools without a credential when no authenticator is configured |
| `--allow-undeclared-models` | `STARGATE_ALLOW_UNDECLARED_MODELS` | `false` | Test environments only: accept every model a known pool announces, without its namespace's `models` allowlist ([Model Allowlist Escape Hatch](#model-allowlist-escape-hatch)) |
| `--production-config-check` | `STARGATE_PRODUCTION_CONFIG_CHECK` | `false` | Refuses to start with insecure settings |

`--worker-auth-endpoint` and its secrets options keep their meaning. An
`https://` worker-auth endpoint is called over TLS verified against the
platform roots.

## Fail Closed by Default

Stargate refuses every pool connection unless one of these is configured
(PSA-04):

- `--issuer-registry-path` (projected tokens, optionally with legacy tokens);
- `--worker-auth-endpoint` (legacy worker tokens only);
- `--allow-unauthenticated-pools` (development only; rejected by the
  production check).

With none of them, the reverse handshake, the WebTransport CONNECT and the
registration stream are refused with reason `not_configured`. WatchStargates
stays unauthenticated in that case, as before; it requires a pool token only
with the issuer registry ([replica discovery](replica-discovery.md)).

Compatibility: development launchers that never configured authentication
now set `STARGATE_ALLOW_UNAUTHENTICATED_POOLS=true`. An environment variable
is used rather than the flag so released Stargate binaries, which do not know
the flag, keep starting in mixed-version runs. Updated launchers:

- `scripts/e2e-reverse-tunnel-liveness.sh`
- `scripts/release_matrix_e2e.sh`
- `crates/stargate-bench/src/orchestrator.rs` (compose benchmark)
- `crates/stargate-bench/src/k8s/render.rs` (Kubernetes benchmark)
- the `llm-request-router` chart: `llmRequestRouter.auth.allowUnauthenticatedPools`
  (default `false`), set by `deploy/helm/llm-request-router/scripts/test-readiness-warmup-k8s.py`

The chart default configures `workerAuthEndpoint`, and `deploy/stacks/stargate-dev`
configures the development auth service, so neither changes. `scripts/e2e-last-cluster.sh`
already uses a worker-auth fixture.

## Issuer Registry

The registry is versioned declared configuration (SVC-09). It is YAML or JSON
and lists every trusted cluster. Issuers are learned only from this file,
never from discovery or from a token.

```yaml
version: 1
clusters:
  - cluster_id: us-east-a          # first segment of pool IDs; no "/"
    region: us-east-1
    scopes: { ec: "true" }         # routing scopes this cluster's pools serve (see Routing Scope)
    issuer: https://oidc.example.com/clusters/us-east-a   # exact iss claim
    jwks:
      url: https://oidc.example.com/clusters/us-east-a/keys
      # pinned: {"keys": [...]}    # instead of url, for unreachable issuers
      # ca_cert_path: /etc/stargate/issuer-ca.pem   # replaces platform roots
      refresh_interval_secs: 300
      max_key_age_secs: 86400      # how long cached keys outlive an outage
    audiences:
      pool: [stargate]             # default
      upstream: [stargate-ingress] # default; must not overlap pool
    max_token_lifetime_secs: 3600  # longest accepted exp - iat (default)
    namespaces:
      - name: team-a
        models: [meta/llama-3.1-70b-instruct]   # absent denies all; ["*"] allows all
        routing_keys: [tenant-a]                # absent denies all; [""] is unscoped
        identities:
          - service_account: pool-proxy   # the pool's proxies: pool ID us-east-a/team-a/pool-proxy
            rights: [serve]
          - service_account: pool-relay   # the pool's relay (wire protocol 4)
            rights: [publish]
            publishes_for: pool-proxy     # same cluster and namespace
    ingress_callers:
      - namespace: llm-gateway
        service_account: gateway
```

### Pool Relays: `publishes_for`

From wire protocol 4 (SDD 3.6, D-PRL-09) a pool is announced, leased and
published by its relay, which runs as its own service account with only
`publish`; the pool's proxies run with only `serve`. The relay's identity entry
names the pool it publishes for with `publishes_for: <proxy service account>`
(same cluster and namespace). Its principal then takes that pool's ID, so the
pool ID stays `<cluster>/<namespace>/<proxy service account>`.

- A relay identity holds exactly `[publish]`, and `publishes_for` names a
  service account listed in the same namespace with `serve` and no
  `publishes_for` of its own (the proxies' account may also hold `publish`,
  as registries written before protocol 4 granted).
- A relay identity may open a tunnel (for the pool's control stream) and read
  the replica list. It never serves requests and cannot use the registration
  stream.
- Only a relay identity may open a control stream; one on a serve identity's
  tunnel is refused (`identity lacks the publish right for this pool`, the
  `not_authorized` refusal code relays report).
- An entry without `publishes_for` keeps its earlier meaning (the account is
  its own pool), so registries written before protocol 4 still parse. With
  protocol 4 such an identity can serve, but its control stream is refused:
  add a relay entry for each pool.
- Revalidation refuses a relay principal whose `publishes_for` changed or was
  removed (`missing_right`), so its control stream ends.

The entries an operator writes for one pool:

```yaml
identities:
  - service_account: <proxy service account>   # the proxies' tunnels
    rights: [serve]
  - service_account: <relay service account>   # the relay's control streams
    rights: [publish]
    publishes_for: <proxy service account>
```

Allowlists fail closed (D-SEC-07). For `models` and `routing_keys`, an absent
key allows nothing, `["*"]` allows everything, and any other list allows
exactly its entries. In `routing_keys`, `""` stands for unscoped traffic.

### Model Allowlist Escape Hatch

`--allow-undeclared-models` (env `STARGATE_ALLOW_UNDECLARED_MODELS`, SDD 4.7
D-SEC-07, Q-05) is for test environments that do not want to list every model
in the registry. With it, every pool principal allows every model, as if each
namespace declared `models: ["*"]`: a known pool may announce any model and
nothing is counted as `undeclared`. Everything else is still checked: the
issuer, the identity (an unknown namespace or service account is refused as
`unknown_identity`), its rights and its routing key. Startup logs a warning,
and `--production-config-check` rejects the flag. It has no effect without
`--issuer-registry-path` (legacy worker tokens carry no model allowlist).
To allow any model in one namespace only, declare `models: ["*"]` there
instead; that is allowed in production.

The registration and handshake carry no announced routing key, so a
connection binds to the namespace's single declared routing key. A namespace
with several routing keys, or `"*"`, is refused for serving and publishing
(`ambiguous_routing_key`), and one with none is refused (`no_routing_key`)
(tracked with Q-05). The relay's `poolHello` must announce that bound key
([pool control stream](pool-control-stream.md)).

Validation rejects: an unknown `version`, duplicate cluster IDs or issuers, a
cluster ID with `/`, namespace or service-account names that are not
DNS-1123 names, a JWKS source with both or neither of `url` and `pinned`, a
non-HTTPS JWKS URL (HTTP is allowed for loopback only; with
`--production-config-check` any `http` URL is rejected on load and on every
reload, and a rejected reload keeps the previous registry), a pinned key set with no usable key, overlapping pool and
upstream audiences, `"*"` mixed with other entries, empty model entries,
duplicate namespaces or service accounts, empty rights, a `publishes_for`
on an identity that holds anything but `[publish]`, a `publishes_for` that does
not name a serving, unmapped service account of the same namespace, and unknown
fields.

Reload: Stargate re-reads the file every reload interval. A changed, valid
file takes effect without restart, including for live connections at their
next revalidation. An unreadable or invalid file is logged at `warn` and the
last valid registry stays in force (SVC-02). The initial file must be valid or
Stargate does not start.

## Token Routing and Verification

Pool tokens are checked when a connection or stream is established: the
reverse tunnel handshake, the reverse WebTransport CONNECT and the gRPC
registration stream.

Routing reads only the unverified `iss` and `sub` from the claims segment,
never the header (D-SEC-08):

- tokens larger than 16 KiB are refused as `malformed` before decoding;
- a token whose `iss` is a registry issuer is verified as a projected token
  only. If verification fails, for any reason including mistyped claims or an
  unusable header (for example `alg: none`, refused as `malformed`), it is
  refused and never sent to the legacy path (PSA-12);
- a Kubernetes service-account token (`sub` starting with
  `system:serviceaccount:`) from any other issuer is refused as
  `unknown_issuer`, so cluster credentials are never forwarded to the NVCF API;
- anything else goes to the legacy `AuthLlmWorker` authenticator when
  `--worker-auth-endpoint` is set, and is refused as `legacy_not_configured`
  otherwise.

Verification reads keys from memory only (PSA-05):

1. `alg` must be `RS256`, `RS384`, `RS512`, `PS256`, `PS384`, `PS512`,
   `ES256` or `ES384`. HMAC is refused as `unsupported_algorithm`; a header
   that does not parse, including `alg: none`, is refused as `malformed`. Keys from the token header
   (`jwk`, `jku`, `x5u`) are never used.
2. The `kid` selects a cached key. An unknown `kid` is refused and wakes the
   issuer's refresh task early (at most once per 10 seconds). The pool retries
   and succeeds once the rotated key is cached.
3. Signature, `iss` and `aud` are checked. Pool connections accept the
   `audiences.pool` list, the ingress accepts `audiences.upstream`. A token
   minted with both audiences would be accepted on both surfaces; issuers mint
   one audience per token.
4. `exp` is required; `exp`, `nbf` and `iat` are checked with the leeway, and
   `exp - iat` must not exceed `max_token_lifetime_secs` (default 3600).
5. `sub` must be `system:serviceaccount:<namespace>:<name>` and agree with the
   `kubernetes.io` claim when present.

Presented `iss`, `sub` and pod name values are truncated to 256 bytes before
they are logged.

Keys: a background task per URL-sourced issuer refreshes the JWKS every
`refresh_interval_secs`. Each fetch has a 10 second timeout covering the
body, refuses bodies over 256 KiB and documents with more than 64 keys, and
does not follow redirects. With `ca_cert_path`, that bundle replaces the
platform roots for the issuer and is re-read on every fetch, so a rotated CA
needs no restart. Failures retry with exponential backoff from 1 second,
capped at 60 seconds and the refresh interval, with jitter. A failed refresh
keeps the cached keys, so new connections keep verifying through an issuer
outage until the keys are older than `max_key_age_secs` (PSA-07). After that
the issuer's pools are refused as `keys_unavailable` until a fetch succeeds.
Pinned keys never age out. At startup Stargate waits up to 5 seconds for the
first fetch of every URL-sourced issuer, then serves anyway.

## Identity, Binding and Rights

A verified token maps to the pool identity `(cluster_id, namespace,
service_account)` and the pool ID `<cluster_id>/<namespace>/<service_account>`
(PSA-08). Pod names are kept for audit only.

Binding (PSA-09):

- Registrations are keyed by `(pool ID, inference_server_id)`, so IDs are
  scoped per pool. One pool can neither occupy nor block another pool's ID,
  and legacy registrations (no pool ID) never collide with projected ones.
- Capacity domains (the cluster a registration's load is summed into) are
  keyed by routing key, cluster ID and principal. Projected registrations
  always use their pool ID, which contains `/`, as cluster ID: the
  registration stream replaces any other claim with it, the protocol 4 path
  never takes one, and the registry refuses a projected registration with any
  other cluster ID (`invalid_argument`). A legacy registration whose cluster ID
  contains `/` is refused (`invalid_argument`, counted as
  `reserved_cluster_id`). So no principal can occupy or block another pool's
  cluster, and a legacy worker can never join a pool's cluster or receive its
  traffic.
- Retry exclusion within a request is keyed the same way, so a failed
  replica in one pool does not exclude another pool's replica that uses the
  same `inference_server_id`.
- A tunnel handshake (raw QUIC, HTTP/3 or WebTransport) attaches only to a
  registration made by the same principal: the same pool ID (and routing key)
  for projected tokens, a legacy registration for legacy tokens. It never
  attaches to a protocol 4 proxy backend's registration, which owns its own
  tunnel ([pool control stream](pool-control-stream.md)).
- For a projected pool, every registration update is bound to the pool: the
  `cluster_id` field is replaced by the pool ID (a claim for another cluster is
  logged once and ignored), and models outside the namespace's `models`
  allowlist are dropped. Ignored claims are logged once each, up to 256 per
  stream.

Rights (PSA-10):

| Surface | Required rights |
| --- | --- |
| Reverse tunnel handshake v2 (protocol 4, `AuthPurpose::Tunnel`) | `serve` (a proxy's serving tunnel), or `publish` with `publishes_for` (a relay's control connection) |
| Reverse tunnel handshake v1, reverse WebTransport CONNECT | `serve` |
| Control stream (`poolHello`, `poolState`, `withdraw`, `tokenRefresh`) | `publish` with `publishes_for` |
| gRPC registration stream | `publish`, not a relay identity |
| WatchStargates, with the registry ([replica discovery](replica-discovery.md)) | any right; no routing key binding |
| `authenticate` without a purpose | `serve` and `publish`, not a relay identity |

Projected-token pools must register for the reverse tunnel. A direct
registration (`reverse_tunnel = false`) from a projected pool is refused with
`permission_denied` (`reverse_tunnel_required`): it would make Stargate dial
the pool and send it requests without the serve right being checked, and
Stargate-initiated pool connections are P2 (PSA-14). A publish-only identity
therefore never receives requests. Neither right grants access to any
operator API.

## Revalidation and Revocation

Every `--pool-revalidation-interval-ms` (at most 30 s, PSA-06), Stargate
re-checks each live projected-token registration stream and reverse tunnel
against the current clock and registry. It fails when:

- the token expired (plus the leeway);
- the issuer or its cluster left the registry;
- the identity left its namespace, or the namespace was removed;
- any right granted at authentication was withdrawn, or a relay identity's
  `publishes_for` changed or was removed;
- the routing key the connection is bound to is no longer the namespace's
  single declared key (`routing_key_revoked`).

Narrowed `models` lists do not close anything: the refreshed allowlist
filters the next registration update.

On failure, the registration stream ends with `unauthenticated` and the pool
is deregistered. The tunnel is removed from its registration at once, so no
new request is sent on it, and Stargate counts the requests still in flight
on it. It closes the QUIC connection as soon as none is in flight, or at the
latest:

- for routine token expiry, after `--pool-expiry-close-grace-ms` (default
  30 s). Pylon redials as soon as its tunnel closes, with its refreshed token
  file, so the replica is unroutable only briefly;
- for an issuer or identity that left the registry, at once: the connection
  closes within the revalidation interval (at most 30 s) of the revocation,
  and the requests on it end with an error (SDD D-SEC-03, D-SEC-06);
- for narrowed rights (a right removed, routing key changed), after 5 minutes
  (the proposed D-SG-21 drain period).

Revalidation checks the issuer, the identity, the rights and the routing key
before the expiry, so a revocation is reported, and acted on, also for a
connection whose token already expired.

A pool proxy's serving tunnel (protocol 4) rotates make-before-break instead
(SDD D-SEC-03): when the kubelet rotates its token file, the proxy dials a
second tunnel with the new token, and Stargate drains the older one; see
[pool control stream](pool-control-stream.md#serving-tunnels).

Requests are counted per connection, without a shared lock. After removal,
Stargate waits one 50 ms poll before the first idle check, so a request that
chose the connection just before removal is counted.

Token rotation without a cut: over its control stream
([pool control stream](pool-control-stream.md)) a pool relay sends
`tokenRefresh` with its rotated token before the current one expires. That is
what keeps its connection alive across token rotation. Stargate verifies the
new token for a tunnel. When it authenticates the same pool ID and routing key,
as a relay identity with the same mapping and at least the same rights, the
connection's expiry moves to the new token's, so the expiry close does not
fire. A refresh that authenticates another pool, another routing key, fewer
rights or no relay mapping revokes the connection's credential (the relay
leaves and its connection closes). A refresh that does not verify is refused,
and the current token is revalidated at once.

Known limitation: pools that cannot send `tokenRefresh` (v1 tunnels, and the
proxies' serving tunnels of protocol 4, which carry no control stream) still
get the expiry close: the tunnel takes no new requests and closes once idle,
and the proxy redials with its current token file. A request still
streaming when the expiry grace ends is cut at token expiry (plus leeway and
grace), and the pool reconnects with its refreshed token. Opening a second
tunnel for the same replica before expiry is not an alternative: a v1
handshake for a replica that already has a healthy tunnel is refused as a
duplicate.

## Legacy Worker Tokens

Legacy Pylons keep worker tokens during the compatibility window (PSA-13).
The `AuthLlmWorker` call is made once per connection or stream. Errors that
are gRPC credential refusals count as `legacy_rejected`; other failures (for
example the NVCF API being unreachable) count as `legacy_unavailable`.

Remaining legacy weakness: a worker token proves only a routing key, not a
pool. Legacy registrations are kept apart from projected ones, but two legacy
holders of the same routing key can still claim each other's
`inference_server_id`, as before this change. This ends with the window.

## Upstream Authentication

With `--require-upstream-auth`, every route of the proxy HTTP listener except
`/healthz` and `/readyz` requires `Authorization: Bearer <token>`, including
`/v1/*`; routes added later are protected by default. `/debug/state` is not on
that listener: it is on the restricted operator listener (`--debug-listen-addr`,
loopback by default, SDD D-API-06), which accepts no token, so an ingress
caller cannot read it (PSA-10). The token is
verified like a pool token against `audiences.upstream`, and its
`<namespace>/<service account>` must be listed in the cluster's
`ingress_callers`.

| Case | Status | `x-stargate-error-code` |
| --- | --- | --- |
| Missing or invalid token, wrong audience | `401` | `unauthenticated` |
| Valid token, identity not an ingress caller | `403` | `forbidden` |
| Issuer keys unavailable | `503` | `auth_keys_unavailable` |

The verified `Authorization` header is removed before the request is
forwarded, so the gateway credential never reaches a pool. Other caller
credentials (`x-api-key`, `cookie`, `proxy-authorization`, and `authorization`
when upstream authentication is off) are removed too. Every refusal carries
`x-request-id`. TLS on this hop is not provided by Stargate yet.

## Routing Scope

With `--enforce-routing-scope` (SDD D-SG-10), every routing attempt, retries
included, is limited to the pools in the request's routing scope:

- The request's scope is the gateway's `x-routing-scope` (trimmed,
  lowercased), read only from a request that passed upstream authentication.
  Without it the scope is `ec`, the most restrictive. A header sent more than
  once, or a blank or non-ASCII value, also means `ec`: Stargate never picks
  one of several values. Defaults are counted in
  `<prefix>routing_scope_defaulted_total{reason}` (`absent`, `untrusted`,
  `unusable`, `repeated`).
- A pool is in scope `s` when its cluster's registry entry sets the attribute
  `s` to `"true"` (names and value compared without case; an entry that names
  `s` in several cases must set every one to `"true"`). The cluster is the
  first segment of the pool ID. A pool without a pool ID (legacy worker-token
  registration) is in no scope. The registry is read on every attempt, so a
  reload applies at once.
- With no registry cluster serving any scope, every request would be refused.
  `--production-config-check` then refuses to start; without it Stargate logs
  an error at startup (and when a routing attempt first sees such a registry
  revision) and exports `<prefix>routing_scope_clusters` as 0.
- When the model has pools but none is in scope, the request is refused with
  `404 no_eligible_candidates`, as for an unknown model, and counted in
  `<prefix>routing_scope_refusals_total`. A retry or a last-pool hint never
  reaches a pool outside the scope.

Scopes do not nest: a cluster that serves EC and other traffic lists both, for
example `scopes: { ec: "true", global: "true" }`, and the gateway's non-EC
account sends `x-routing-scope: global`.

## Refusals, Metrics and Logs

Every refusal is counted in `<prefix>auth_refusals_total{surface, reason}`,
where `surface` is `pool` or `upstream`. Reasons: `not_configured`,
`missing_token`, `malformed`, `unknown_issuer`, `unsupported_algorithm`,
`unknown_key`, `keys_unavailable`, `bad_signature`, `expired`,
`not_yet_valid`, `lifetime_too_long`, `bad_audience`, `bad_subject`,
`unknown_identity`, `missing_right`, `ambiguous_routing_key`,
`no_routing_key`, `routing_key_revoked`, `reverse_tunnel_required`,
`reserved_cluster_id`, `legacy_rejected`, `legacy_unavailable`,
`legacy_not_configured`.
Revalidation failures are counted with the same reasons.

Each refusal is logged at `warn` with the presented `iss`, `sub` and pod
name (truncated). The token and the request path are never logged or used as
labels.

## Production Configuration Check

`--production-config-check` makes startup fail, in `main/startup.rs`
(`check_production_config`, and `RegistryPolicy` passed to
`IssuerRegistry::load_with` for JWKS URLs), when any of these is true:

- `--allow-unauthenticated-pools` is set;
- neither `--issuer-registry-path` nor `--worker-auth-endpoint` is set;
- `--worker-auth-endpoint` is not `https://` (D-SEC-08 requires verified TLS);
- any registry JWKS URL is not `https` (also enforced on every reload);
- `--require-upstream-auth` is not set;
- `--enforce-routing-scope` is not set, or it is set and no registry cluster
  serves a routing scope (checked after the registry loads);
- `--quic-insecure` is set;
- the reverse tunnel listener has no `--tls-cert-path` (self-signed
  certificate);
- `--allow-insecure-remote-watch-http` is set;
- `--enable-dev-peer-forwarding` is set;
- `--allow-undeclared-models` is set (D-SEC-07).

## JWT Library

Verification uses `jsonwebtoken` 11.1.0 (MIT) with `default-features = false`
and the `aws_lc_rs` feature. The workspace already uses aws-lc-rs as the
rustls crypto provider, so no second crypto backend (ring or RustCrypto RSA)
is linked into Stargate for JWT verification. PEM parsing is not needed:
keys come from JWKS components.

## Not Covered Yet

- TLS on the gateway hop (D-SEC-01, D-SEC-02).
- Pool-side token file reading lives in the pool proxies and relays: they read
  the projected token with pool-link's provider for every handshake, and the
  relay sends `tokenRefresh` before it expires. Pylon's legacy path keeps
  `AuthTokenProvider` for worker tokens.
