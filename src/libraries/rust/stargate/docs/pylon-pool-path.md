# Pylon as an L2 Pool Proxy

This page describes Pylon's projected-token path: Pylon joins L2 as a pool
proxy replica with pool-link's discovery follower and tunnel client, instead of
registering over gRPC, and publishes its accounting on a feed port that the
pool's relay reads. It covers how the path is chosen, its options, the replica
list, the pool declaration file, the accounting feed, the session header,
readiness, drain, a deleted declaration, the production check, and what
differs from the legacy path.

Since tunnel protocol 4 (the separate pool relay, SDD 0.68) Pylon runs no
relay role: its tunnels carry requests only (no control stream), and it
announces nothing, publishes nothing to Stargate and never withdraws the pool.
The Pylon relay, one Deployment per pool, does all of that and reads every
Pylon replica's feed: see [Pylon pool relay](pylon-relay.md). The Stargate
side is in [pool control stream](pool-control-stream.md) and
[pool authentication](pool-authentication.md).

Design items (L2 SDD): D-PXY-01 to D-PXY-08, D-PXY-12 and D-PXY-15 (SDD 3.5);
D-PRL-02, D-PRL-05, D-PRL-09 (SDD 3.6); D-DSC-02 to D-DSC-04 (SDD 3.7);
D-SEC-02, D-SEC-03, D-SEC-05, D-SEC-08, D-SEC-10 (SDD 4.7); D-SG-04 (SDD 3.2);
D-DEP-01, D-DEP-09, D-DEP-12 (SDD 2.1, 5). Requirements: SRD PXY-01 to PXY-09,
PXY-14, PRL-07, PRL-10, DSC-02, DSC-09, RES-03, RES-07, SEC-L2-02, SEC-L2-06,
PSA-01, PSA-02, PSA-06, PSA-10, PSA-13.

## Source Checked

- `crates/pylon-lib/src/l2.rs` and `l2/`: `start_pool_proxy`,
  `PoolProxyHandle`, readiness (`PoolReadiness`), the declaration watcher
  (`read_pool_declaration`, over pool-link's shared reader), the feed's load
  source (`load.rs`), the TokenReview validator (`token_review.rs`), the
  session header (`session.rs`), the metrics (`metrics.rs`), end-to-end tests
  (`tests.rs`)
- `crates/pylon-lib/src/quic_http_tunnel/pool_link.rs`: `PylonTunnelHandler`,
  pool-link's handler over `forward_tunnel_request`
- `crates/pylon-lib/src/quic_http_tunnel/core.rs`: `TunnelPath`, the header
  policy, refusal format and session header of each path
- `crates/pylon/src/startup.rs`: path selection (`pool_path_from_args`,
  `feed_from_args`, `replica_id_from_args`, `discovery_from_args`), the
  production check (`production_config_violations`), `StargateLink`, the
  process TLS provider (`install_crypto_provider`)
- `crates/pylon-relay`: the Pylon relay, and the feed round trip from a real
  Pylon to `poolState` (`tests/relay.rs`)
- pool-link (ai-dynamo/dynamo `lib/global/pool-link`, `docs/relay.md`):
  `client`, `control` (the declaration reader), `feed` (`FeedServer`,
  `token_review`), `auth`, `headers`, `refusal`, `state`, and `discovery`
  (feature `discovery`: `Discovery`, `DiscoveryConfig`, `SeedTrust`,
  `TunnelSet`)

## Choosing the Path

The legacy path (worker tokens, gRPC registration, raw QUIC, HTTP/3 or
WebTransport tunnels) stays the default and is unchanged. The pool path runs
when both `--l2-pool-config` and `--l2-token-file` are set. Pylon never runs
both. Startup fails when:

- only one of the two files is set, or `--l2-discovery-seed`, `--l2-seed`,
  `--l2-replica-id`, an `--l2-feed-*` option or `--l2-session-header` is set
  without them;
- the pool path is chosen together with `--auth-token` or `--auth-token-file`
  (worker tokens), or with `--tunnel-protocol http3` or `webtransport`;
- neither or both of `--l2-discovery-seed` and `--l2-seed` are set;
- the seed URL is invalid, or its trust bundle cannot be read;
- neither or both of `--tls-cert-path` and `--quic-insecure` are set;
- only some of the four feed options are set, the feed address, relay account,
  certificate or key is invalid, or (without the development token) Pylon is
  not in a Kubernetes pod whose cluster CA it can read;
- the feed is set and `POD_UID` is not, or `--l2-replica-id` differs from it;
- `--l2-session-header` is not a usable header name;
- `--production-config-check` finds an insecure setting
  ([Production Configuration Check](#production-configuration-check));
- the declaration file is invalid, or it and its directory are both missing (a
  missing file in a directory that exists starts the replica undeclared
  instead, see [Deleted Declaration](#deleted-declaration)).

On the pool path Pylon opens no TCP listener and makes no registration call.
Its only gRPC call is WatchStargates v2 to the discovery seed; its only
listener is the feed port (QUIC over UDP). `--backend-connectivity`,
`--stargate-address` and `--quic-listen-addr` have no effect; of the gRPC TLS
options only `--grpc-tls-ca-cert-path` is used (the seed's trust).

## Options

| Option | Environment variable | Effect |
| --- | --- | --- |
| `--l2-pool-config` | `PYLON_L2_POOL_CONFIG` | Pool declaration file, watched for changes |
| `--l2-token-file` | `PYLON_L2_TOKEN_FILE` | Projected service-account token (audience `stargate`, the `serve` right), read for every handshake and every WatchStargates v2 call |
| `--l2-discovery-seed` | `PYLON_L2_DISCOVERY_SEED` | The environment's one seed, `https://HOST[:PORT]` (or `http://` for development): the regional Stargate gRPC ingress. Pylon follows its replica list and dials every listed replica ([Replica List](#replica-list)) |
| `--l2-seed` | `PYLON_L2_SEEDS` (comma-separated) | Instead of `--l2-discovery-seed`, for tests and local development: a fixed Stargate replica to dial, `HOST:PORT` or `HOST:PORT=SERVER_NAME`; repeat for several. The server name is the TLS SNI and certificate name; by default the host, or `stargate` for an IP address or `localhost` |
| `--l2-replica-id` | `PYLON_L2_REPLICA_ID` | Replica ID, unique within the pool; default `POD_UID`, else `HOSTNAME`, else `--inference-server-id`. With the feed it must be `POD_UID` |
| `--l2-feed-listen` | `PYLON_L2_FEED_LISTEN` | The accounting feed's address (QUIC, UDP): a port (bound on `0.0.0.0`) or a socket address ([Accounting Feed](#accounting-feed)) |
| `--l2-feed-cert-path` | `PYLON_L2_FEED_CERT_PATH` | PEM certificate chain of the feed port, leaf first, for the Pylon Service's DNS name (`<service>.<namespace>.svc`) |
| `--l2-feed-key-path` | `PYLON_L2_FEED_KEY_PATH` | PEM private key of that certificate |
| `--l2-feed-relay-account` | `PYLON_L2_FEED_RELAY_ACCOUNT` | The only identity that may read the feed: the Pylon relay's service account, `<namespace>/<name>` |
| `--l2-feed-static-token-file` | `PYLON_L2_FEED_STATIC_TOKEN_FILE` | Local development only: the one token that authenticates the relay account, instead of the TokenReview API. Refused by `--production-config-check` |
| `--l2-session-header` | `PYLON_L2_SESSION_HEADER` | The header the pool declares for its backend's session router; none by default ([Session Header](#session-header)) |
| `--production-config-check` | `PYLON_PRODUCTION_CONFIG_CHECK` | Refuse insecure settings at startup |
| `--tls-cert-path` | `STARGATE_TLS_CERT_PATH` | PEM bundle of the L2 CA that signs Stargate's certificate; also the seed's trust when `--grpc-tls-ca-cert-path` is not set |
| `--grpc-tls-ca-cert-path` | `STARGATE_GRPC_TLS_CA_CERT_PATH` | PEM bundle that verifies an `https` seed; without it and without `--tls-cert-path`, the platform roots |
| `--quic-insecure` | `STARGATE_QUIC_INSECURE` | Skip certificate verification; local development only |
| `--pylon-shutdown-drain-timeout-ms` | `PYLON_SHUTDOWN_DRAIN_TIMEOUT_MS` | SIGTERM budget, as on the legacy path |

Every other option (engine, model source, bringup, calibration, stats, retry
statuses, queue mismatch, priority, timeouts, metrics) keeps its meaning.

Mapping from the legacy configuration: `--inference-server-id` becomes the
replica ID fallback, `--tls-cert-path` becomes pool-link's trust anchors,
`--quic-insecure` becomes `InsecureSkipVerify`, `--stargate-address` with
Pylon's WatchStargates v1 follower becomes `--l2-discovery-seed`, the reverse
tunnel target with its SNI override (from the registration ack) becomes each
listed replica's ingress address and SNI name, and the registration stream's
stats become the accounting feed.

## Replica List

With `--l2-discovery-seed`, pool-link's follower watches the environment's
Stargate replica list (WatchStargates v2, scope environment) at the seed,
presenting the pool token from `--l2-token-file` (Stargate with an issuer
registry refuses a v2 watch without one). pool-link's `TunnelSet` owns the
tunnels:

- every listed replica that is not `DRAINING` (`WARMING` included) is dialed
  at its listed `ingress_address`, with its listed `sni_name` as TLS server
  name; a replica added to the list is dialed at once;
- a replica that leaves the list or turns `DRAINING` has its tunnel drained:
  in-flight requests finish;
- when Stargate closes a tunnel with the GoAway close code after draining it
  (D-SG-21), the replica is not redialed until the list says so;
- a list outage (the seed unreachable, a region stale or pending) changes
  nothing: the tunnels stay, and a region the list stops mentioning keeps its
  replicas until Pylon restarts (D-DSC-04);
- the follower and each tunnel reconnect with jittered backoff from 1 s to
  30 s.

The seed is verified against `--grpc-tls-ca-cert-path`, else the
`--tls-cert-path` bundle (the L2 CA also signs the seed's certificate, that of
the regional ingress in front of Stargate's gRPC listener, D-SEC-02), else the
platform roots. `--quic-insecure` does not apply to the seed: use an `http://`
seed for a plaintext development listener. Pylon warns at startup that an
`http://` seed receives the pool token without TLS, and
`--production-config-check` refuses it.

A tunnel task that panics, or ends while its replica is still listed, is
restarted by `TunnelSet` after a per-replica jittered backoff from 1 s to
30 s, reset once a tunnel ran for 60 s; it is never redialed in a tight loop.
Pylon does not wrap `TunnelSet` with its own supervisor: Pylon's request
handler runs in its own task inside pool-link, so a panic there never ends a
tunnel, and only a pool-link fault can. With `--l2-seed`, Pylon's supervisor
restarts a panicked tunnel task after a backoff that doubles from 1 s to
30 s.

Every TLS client in Pylon uses aws-lc-rs: the `pylon` binary installs it as
the process's rustls provider before anything connects. Without that,
pool-link's `discovery` feature (tonic with `tls-ring`) would make ring the
fallback for every tonic channel in the process. Feature unification carries
that fallback into every binary built together with Pylon (the container
image, `cargo build --workspace`), so every binary of the workspace that can
open TLS installs aws-lc-rs first (`stargate_tls::install_default_crypto_provider`).

## Pool Declaration File

JSON, the Dynamo frontend's format, with `backend_kind` `openai_http`. Pylon
reads it with pool-link's shared reader (`control::read_declaration`), the one
the Dynamo frontend and both relays use, so every reader parses it
identically (D-PRL-01, D-DEP-01):

```json
{
  "backend_kind": "openai_http",
  "features": [],
  "routing_key": "team-a",
  "models": [{"name": "meta/llama-3.1-8b-instruct", "metadata": {"tier": "standard"}}],
  "weight": 100,
  "generation": 1796083200000
}
```

- Unknown fields are refused; unknown feature names are dropped with a warning.
- `models` lists at least one model; names are unique.
- `routing_key` must be the namespace's single declared routing key in
  Stargate's issuer registry; omit it for an unscoped namespace (`""`).
- `desired_state`, `drain_started_unix_ms` and `drain_deadline_unix_ms` are
  deprecated: accepted, so files rendered by older operators still read, and
  ignored.
- `weight` is 0 to 100; `generation` is optional, set by the automation that
  renders the file. The relay announces both; Pylon ignores them.
- The file is at most 256 KiB (the control-frame cap) and UTF-8, and the
  declaration must fit one `poolHello` frame.

Every Pylon replica of the pool and every relay replica mount the same file.
The relay announces it to Stargate. Pylon reads it at startup and then every
second, with the same reader, for two things: whether to dial Stargate (only
while there is a declaration), and which models its feed reports (only the
declared ones). A change of the declared models is reported at once on the
feed. A file that is too large, not UTF-8 or invalid is logged once and the
current declaration kept. A file missing on two reads in a row is a deleted
declaration ([Deleted Declaration](#deleted-declaration)). Pylon warns about
declared models its own model source does not serve; they have no state in
its feed, and Stargate does not offer them from this replica.

## Tunnels and Requests

For each replica, pool-link's client dials over raw QUIC (no ALPN), sends
handshake v2 (protocol version 4, pool token, replica ID, incarnation), and
serves one request stream per request with Pylon's `forward_tunnel_request`.
It opens no control stream. Reconnects back off with jitter from 1 s to 30 s.
The client sets QUIC keep-alive 5 s and idle timeout 15 s.

Stargate accepts a serving tunnel of a pool it has no announcement for, but
routes nothing to it until the pool's relay is a member; once the pool is a
member, live tunnels renew its lease, so a relay outage alone does not remove
the pool (D-SG-08).

The handler is Pylon's forwarding: validation, generation gating, queue
admission, stream timeouts and accounting are unchanged. What differs from the
legacy path:

| Behavior | Legacy path | Pool path |
| --- | --- | --- |
| Responses Pylon generates (invalid request, model generation unavailable, queue mismatch, rewrite capacity, local connect failure) | `application/problem+json` | pool-link's OpenAI error object (`origin: l2`), `x-request-id`, and for refusals `x-stargate-refusal-scope` |
| A model Pylon reports inactive; an engine 404 for a model the engine's `/v1/models` does not list (the list is kept 5 s and the lookup ends with the request or Stargate's deadline); a local connect failure | forwarded to the engine; the engine's 404 relayed; retryable only with `--pylon-local-connect-failures-retryable` | retryable 503 `model_generation_unavailable` before the engine (inactive), retryable 503 `model_generation_unavailable` (unlisted model; a 404 for a listed model is relayed), always-retryable `local_connect_failure` |
| Relayed engine refusal (`529`, `503`, Dynamo's empty `404`) | `x-stargate-retryable`, `x-stargate-retry-reason`, `x-stargate-retry-after-ms` | the same, plus `x-stargate-refusal-scope` (`evict` for `upstream_model_unregistered`, else `transient`) and `x-request-id` |
| `x-dynamo-session-id` to a Dynamo-dialect engine | forwarded as sent | the caller's session key wins; without one, the conversation key from `x-stargate-conversation-key` |
| The declared session header (`--l2-session-header`) | not added | the session key ([Session Header](#session-header)) |

Both paths use pool-link's header policy (internal-header stripping, route
rules, priority mapping, required headers), which reproduces Pylon's rules
exactly.

## Session Header

Pylon never picks an engine replica (SDD D-PXY-08, Q-10): it forwards every
request unchanged to the engine's Service, and replica choice belongs to the
backend's own router. Body-based prefix routing needs no header; a
header-based session router (vLLM production-stack's session router, Dynamo's
`x-dynamo-session-id`) reads the header the pool declares. With
`--l2-session-header NAME` (none by default), Pylon writes the session key into
`NAME` on every inference request on the pool path, never on a health probe:

1. the caller's own non-blank value in `NAME`, also on routes whose allowlist
   would otherwise drop it (`/v1/messages`);
2. else the caller's session key: `x-dynamo-session-id`, then the agent
   session headers Dynamo recognises (`x-claude-code-session-id`, refined by
   `x-claude-code-agent-id`; `thread-id`; `x-session-id`);
3. else the conversation key Stargate derived (`x-stargate-conversation-key`,
   `ck2:<hex>`, sent only under the cache-affine policy);
4. else nothing.

Startup refuses a name that is hop-by-hop, internal (`x-stargate-*`), a
credential (`authorization`, `cookie`, `x-api-key`, `proxy-authorization`), or
a header the tunnel contract or the engine request already use (`host`,
`content-*`, `accept*`, `x-request-id`, `x-model`, `x-input-tokens`,
`x-priority`, `x-routing-key`, the Dynamo priority headers, `traceparent`,
`tracestate`). The pylon-operator renders it from the InferenceEndpoint's
`spec.l2.session_header`. It is a Pylon setting rather than a declaration
field: the declaration is the format the relay announces and the Dynamo
operator writes too, and nobody but Pylon reads the session header, so a
change rolls the Pylon pods.

## Accounting Feed

Pylon publishes its accounting on a feed port that the Pylon relay's replicas
dial (D-PXY-15; pool-link `feed::FeedServer`). Each relay replica watches the
Pylon Service's EndpointSlices and dials every Pylon pod's feed port, so Pylon
needs no discovery of the relay.

- Transport: QUIC with TLS 1.3 (ALPN `l2-feed/1`), with the certificate and key
  the pod mounts (`--l2-feed-cert-path`, `--l2-feed-key-path`) for the Pylon
  Service's DNS name, which the relay verifies against the feed CA.
- Who may read: the relay's first frame carries its projected service-account
  token (audience `l2-feed`). Pylon checks it with the Kubernetes TokenReview
  API (a `POST` to `/apis/authentication.k8s.io/v1/tokenreviews` with Pylon's
  own service-account token, verified against the cluster CA the pod mounts)
  and accepts only `--l2-feed-relay-account`. Pylon's service account needs
  `create` on `tokenreviews` (the `system:auth-delegator` ClusterRole);
  without it every relay is refused as "could not be checked" and retries.
  Neither token nor the API server's answer is logged (D-SEC-10). A
  NetworkPolicy limits the port to the relay pods.
- What: per declared model, Pylon's accounting as its legacy registration
  publishes it: queue size, queued input, requests running, in prefill and in
  generation, token rates, queue-time estimates by priority, the admission
  state (`open` while active, else `hard_full`), the status, and the engine
  concurrency and KV values as this replica sees them. Unknown values stay
  unknown.
- When: on every change of Pylon's accounting (the runtime state's change
  signal calls `FeedServer::load_changed`), coalesced to 50 ms, and a
  heartbeat at least every second. Reports carry the tunnel client's replica
  ID and incarnation, so the relay's per-replica entry joins with this
  replica's tunnels at Stargate.
- Identity: the relay keys its roster on the EndpointSlice's `targetRef.uid`,
  so with the feed Pylon's replica ID must be the pod UID: set `POD_UID` from
  the downward API (`metadata.uid`), and do not set `--l2-replica-id` to
  anything else.

Without the four `--l2-feed-*` options Pylon runs no feed (logged at `warn`):
the relay cannot read the replica, Stargate sees no load for it and the pool
totals stay absent. For local development without a Kubernetes API,
`--l2-feed-static-token-file` accepts one fixed token for the relay account.

## Readiness

`GET /ready` on the metrics port (D-PXY-05):

- Until one of this replica's tunnels is first connected (Stargate accepted
  its handshake), it answers 503, so a rollout waits for each new replica to
  reach Stargate. A handshake that Stargate refuses (for example a token
  without the `serve` right) keeps a new replica unready.
- From then on, readiness follows Pylon's own state only: 200 while the
  engine serves a model (an admitted model advertised active: the engine's
  health check and canaries pass), the replica has a declaration and it is not
  shutting down; else 503.
- Losing every tunnel, or the replica list, after that changes nothing: a
  Stargate or discovery outage never makes the pool's replicas unready
  (D-DSC-04). The tunnels and the list keep reconnecting in the background.

An unready Pylon (after its readiness probe's failure threshold) turns
`serving: false` on its endpoint and leaves the relay's roster; Stargate routes
to a Pylon the relay once listed only while the relay's newest roster still
lists it, so the unready Pylon gets no traffic although its tunnel may be up
([Pylon pool relay](pylon-relay.md#proxy-roster)). Its feed reports its models
inactive or draining before that.

Without a control stream a proxy no longer sees membership; the relay's own
readiness waits for it. A new pool's first Pylon replicas can therefore turn
ready before the relay's announcement is accepted; Stargate routes to them
once it is.

## Metrics

The pool path's series are read at scrape time. Membership, the refusals of
the pool's announcement and the withdrawal are the relay's (`l2_relay_*`, on
the relay's pods, [Pylon pool relay](pylon-relay.md)); Pylon's
`pylon_l2_stargate_member` and `pylon_l2_stargate_replicas` keep their names
and labels and report serving connectivity only (D-DEP-12), in the shape the
Dynamo frontend exports. `pylon_l2_withdrawn` and
`pylon_l2_withdrawn_generation` are gone.

| Metric | Labels | Meaning |
| --- | --- | --- |
| `pylon_l2_stargate_member` | `stargate`, `refusal` | One series per Stargate replica a tunnel runs to (its listed ID with discovery, its TLS server name with `--l2-seed`): 1 while the tunnel is connected, else 0; `refusal` is the bounded code of a refused handshake, empty otherwise |
| `pylon_l2_stargate_replicas` | `state`, `refusal` | Ten series, present at 0: Stargate replicas by this replica's tunnel to them: `member` (connected), `joining` (dialing), `not_member` with the refusal code of a refused handshake, `unresponsive` (always 0, kept for the label set); a transient failure counts nowhere |
| `pylon_l2_joined` | none | 1 once a tunnel was first connected (since start, or since the declaration came back) |
| `pylon_l2_declared` | none | 1 while Pylon has a pool declaration and dials Stargate |
| `pylon_l2_feed_connections` | none | With a feed: relay connections open now |
| `pylon_l2_feed_events_total` | `event` | With a feed: `accepted`, `refused`, `report`, `heartbeat`, `token_expiry` |

The refusal codes are pool-link's (`control::REFUSAL_CODES`): `pool_withdrawn`,
`not_authorized`, `routing_key_conflict`, `stale_incarnation`,
`registration_conflict`, `invalid_announcement` and `other`.

## Pool Drain

A pool drain is decided by Stargate, from its drain ConfigMaps
([L2 top-down drains](l2-drains.md)), and sent to the pool's relay on its
control streams; the relay reports the pool's active models as draining.
Pylon takes no part: it neither starts nor refuses a pool drain, keeps no
drain state, and its admission does not change. Stargate enforces.

## Shutdown

On SIGTERM, within `--pylon-shutdown-drain-timeout-ms` counted from the
signal (pool-link's proxy sequence, D-PXY-06):

1. readiness turns to 503;
2. the feed reports every model `draining` (`FeedServer::set_draining`); Pylon
   waits until every relay connection wrote that report (at most 2 s,
   `FeedServer::await_reported`), then, when a relay is connected, 1 s
   (`feed::RELAY_PUBLISH_GRACE`) for the relays to publish it to Stargate. The
   tunnels serve normally meanwhile: Stargate sends new requests here until it
   reads the report;
3. the tunnels drain: new streams get a retryable `draining` refusal (`503`),
   in-flight requests finish, the connections close after 1 s;
4. requests still running at the deadline are cut off; then the feed port
   closes.

Without a feed there is nobody to tell, and step 2 is skipped. The
`pylon drain finished` line reports the drain as on the legacy path. A
replica's shutdown never withdraws the pool. Stargate retries a `draining`
refusal on another replica of the same pool first, and on another pool only
when none is left (D-SG-04,
[API gateway contract](api-gateway-contract.md#retry-rules)). The waits only
spare retries: admission at the proxy stays final.

## Deleted Declaration

When the declaration file is deleted (missing on two reads in a row), the
relay withdraws the pool on every Stargate replica (D-PRL-02). Pylon closes
its tunnels (they drain), stops following the replica list (it presents its
token to the seed no more), turns unready, reports no model on its feed, and
keeps reading the file every second. When a valid declaration appears again,
Pylon dials again once the previous tunnels have all closed, and readiness
waits for a new first connection. Pylon compares no generations: a proxy
tunnel carries no announcement, and fencing a withdrawn generation is the
relay's and Stargate's.

A replica whose `--l2-pool-config` file does not exist at startup, in a
directory that does (the file's parent: a ConfigMap volume's mount point
exists without the key), starts undeclared: it dials nothing and is unready
(`pylon_l2_declared` is 0). A missing directory (a mistyped path, or a volume
that was never mounted) fails startup, naming the path and the directory, as
does a file that exists but is invalid.

## Production Configuration Check

`--production-config-check` (`PYLON_PRODUCTION_CONFIG_CHECK`, D-SEC-02) fails
startup, listing every finding, when any of these is set:

- `--quic-insecure` (Stargate's certificate not verified; on either path);
- a plaintext `http://` `--l2-discovery-seed` (the pool token without TLS);
- `--l2-feed-static-token-file` (a fixed feed token instead of the TokenReview
  API);
- on the pool path, a replica ID that is not this pod's UID: neither
  `POD_UID` nor `--l2-replica-id` set (the ID falls back to the hostname), an
  explicit ID other than `POD_UID`, or an ID that is not a UUID.

The list is the Dynamo frontend's (an http seed, insecure TLS, no pool token,
a replica ID that is not the pod UID; the pool token is required by the pool
path itself) plus the development feed token. As on the Dynamo frontend, the
check does not refuse `--l2-seed` (a fixed Stargate replica is dialed with TLS
verified against the L2 CA unless `--quic-insecure`, which is refused) or a
pool path without the feed (Stargate then sees no load for the replica: a
degraded pool, not an insecure link; startup warns).

The pylon-operator should set it on every production Pylon. The Pylon relay
has the same flag ([Pylon pool relay](pylon-relay.md)).

## What the pylon-operator Renders for Pylon

D-DEP-09: per InferenceEndpoint, on the Pylon transport Deployment
`pylon-<endpoint>` (ServiceAccount `pylon-<endpoint>`, the `serve` right only):

- `--l2-pool-config=/etc/pylon/l2/pool.json` (ConfigMap `pylon-<endpoint>-l2`,
  mounted without `subPath`), `--l2-token-file` (projected token, audience
  `stargate`), `--l2-discovery-seed`, `--tls-cert-path` (the L2 CA);
- `POD_UID` from the downward API (`metadata.uid`), and no `--l2-replica-id`
  (or `--l2-replica-id=$(POD_UID)`);
- the feed: `PYLON_L2_FEED_LISTEN=4434`, `PYLON_L2_FEED_CERT_PATH` and
  `PYLON_L2_FEED_KEY_PATH` (a certificate for `pylon-<endpoint>.<namespace>.svc`
  from the feed CA, mounted from a Secret),
  `PYLON_L2_FEED_RELAY_ACCOUNT=<namespace>/pylon-<endpoint>-l2-relay`;
  container port 4434/UDP, listed on the Pylon Service so its EndpointSlices
  carry the pods;
- `PYLON_L2_SESSION_HEADER` from `spec.l2.session_header`, when set;
- `PYLON_PRODUCTION_CONFIG_CHECK=true`;
- a ClusterRoleBinding of `pylon-<endpoint>` to `system:auth-delegator`
  (TokenReview), and a NetworkPolicy admitting UDP 4434 to the Pylon pods from
  the relay pods only.

The relay's Deployment, ServiceAccount, Role and settings are on
[Pylon pool relay](pylon-relay.md).

## Not Covered Yet

- A v1-only seed: pool-link reads a v1 answer and can dial its replicas at a
  configured regional ingress (`DiscoveryConfig::v1_ingress_address`), which
  Pylon does not expose as an option. Pylon's own WatchStargates v1 follower
  is not used on this path.
- Several engine endpoints per Pylon (Pylon never picks a replica, D-PXY-08).
- HTTP/3 and WebTransport, which stay on the legacy path.
- Bazel: pool-link is a Cargo path dependency in this POC.
- Bazel: `crates/stargate/tests/suite/pylon_pool_path.rs` (real Stargate, real
  Pylon and the Pylon relay, end to end on protocol 4) runs under Cargo only;
  `pylon-relay` is a Cargo dev-dependency of the stargate crate.
