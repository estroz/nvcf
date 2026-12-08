# Pylon as an L2 Pool Proxy

This page describes Pylon's projected-token path: Pylon joins L2 as a pool
proxy replica with pool-link's discovery follower, tunnel client and relay
role, instead of registering over gRPC. It covers how the path is chosen, its
options, the replica list, the pool declaration file, readiness, drain,
withdraw, and what differs from the legacy path. The Stargate side is in [pool control stream](pool-control-stream.md)
and [pool authentication](pool-authentication.md).

Design items (L2 SDD): D-PXY-01 to D-PXY-08 and D-PXY-12 (SDD 3.5); D-PRL-01
to D-PRL-05 (SDD 3.6); D-DSC-02 to D-DSC-04 (SDD 3.7); D-SEC-02, D-SEC-03,
D-SEC-08 (SDD 4.7); D-SG-04, D-SG-23 (SDD 3.2, 3.4); D-DEP-01 (SDD 2.1). Requirements: SRD
PXY-01 to PXY-09, PXY-14, PRL-01 to PRL-07, DSC-02, DSC-07, DSC-09, RES-03, RES-07,
SEC-L2-02, PSA-01, PSA-02, PSA-06, PSA-13, ING-08, SEL-08.

## Source Checked

- `crates/pylon-lib/src/l2.rs` and `l2/`: `start_pool_proxy`,
  `PoolProxyHandle`, readiness (`PoolReadiness`), the declaration file
  (`read_pool_declaration`, over pool-link's shared reader), the load source
  (`load.rs`)
- `crates/pylon-lib/src/quic_http_tunnel/pool_link.rs`: `PylonTunnelHandler`,
  pool-link's handler over `forward_tunnel_request`
- `crates/pylon-lib/src/quic_http_tunnel/core.rs`: `TunnelPath`, the header
  policy and refusal format of each path
- `crates/pylon/src/startup.rs`: path selection (`pool_path_from_args`,
  `discovery_from_args`), `StargateLink`, the process TLS provider
  (`install_crypto_provider`)
- `crates/stargate/tests/suite/pylon_pool_path.rs`: real Stargate against real
  Pylon on this path
- pool-link (ai-dynamo/dynamo `lib/global/pool-link`): `client`, `control`
  (with `control::declaration`, the declaration reader both pool proxies use),
  `auth`, `headers`, `refusal`, `state`, and `discovery` (feature
  `discovery`: `Discovery`, `DiscoveryConfig`, `SeedTrust`, `TunnelSet`)

## Choosing the Path

The legacy path (worker tokens, gRPC registration, raw QUIC, HTTP/3 or
WebTransport tunnels) stays the default and is unchanged. The pool path runs
when both `--l2-pool-config` and `--l2-token-file` are set. Pylon never runs
both. Startup fails when:

- only one of the two files is set, or `--l2-discovery-seed`, `--l2-seed` or
  `--l2-replica-id` is set without them;
- the pool path is chosen together with `--auth-token` or `--auth-token-file`
  (worker tokens), or with `--tunnel-protocol http3` or `webtransport`;
- neither or both of `--l2-discovery-seed` and `--l2-seed` are set;
- the seed URL is invalid, or its trust bundle cannot be read;
- neither or both of `--tls-cert-path` and `--quic-insecure` are set;
- the declaration file is invalid, or it and its directory are both missing (a
  missing file in a directory that exists starts the replica withdrawn
  instead, see [Withdraw](#withdraw)).

On the pool path Pylon opens no listener and makes no registration call. Its
only gRPC call is WatchStargates v2 to the discovery seed.
`--backend-connectivity`, `--stargate-address` and `--quic-listen-addr` have
no effect; of the gRPC TLS options only `--grpc-tls-ca-cert-path` is used
(the seed's trust).

## Options

| Option | Environment variable | Effect |
| --- | --- | --- |
| `--l2-pool-config` | `PYLON_L2_POOL_CONFIG` | Pool declaration file, watched for changes |
| `--l2-token-file` | `PYLON_L2_TOKEN_FILE` | Projected service-account token (audience `stargate`), read for every handshake and `tokenRefresh` |
| `--l2-discovery-seed` | `PYLON_L2_DISCOVERY_SEED` | The environment's one seed, `https://HOST[:PORT]` (or `http://` for development): the regional Stargate gRPC ingress. Pylon follows its replica list and dials every listed replica ([Replica List](#replica-list)) |
| `--l2-seed` | `PYLON_L2_SEEDS` (comma-separated) | Instead of `--l2-discovery-seed`, for tests and local development: a fixed Stargate replica to dial, `HOST:PORT` or `HOST:PORT=SERVER_NAME`; repeat for several. The server name is the TLS SNI and certificate name; by default the host, or `stargate` for an IP address or `localhost` |
| `--l2-replica-id` | `PYLON_L2_REPLICA_ID` | Replica ID, unique within the pool; default `POD_UID`, else `HOSTNAME`, else `--inference-server-id` |
| `--tls-cert-path` | `STARGATE_TLS_CERT_PATH` | PEM bundle of the L2 CA that signs Stargate's certificate; also the seed's trust when `--grpc-tls-ca-cert-path` is not set |
| `--grpc-tls-ca-cert-path` | `STARGATE_GRPC_TLS_CA_CERT_PATH` | PEM bundle that verifies an `https` seed; without it and without `--tls-cert-path`, the platform roots |
| `--quic-insecure` | `STARGATE_QUIC_INSECURE` | Skip certificate verification; local development only |
| `--pylon-shutdown-drain-timeout-ms` | `PYLON_SHUTDOWN_DRAIN_TIMEOUT_MS` | SIGTERM budget, as on the legacy path |

Every other option (engine, model source, bringup, calibration, stats, retry
statuses, queue mismatch, priority, timeouts, metrics) keeps its meaning.

Mapping from the legacy configuration: `--inference-server-id` becomes the
replica ID fallback, `--tls-cert-path` becomes pool-link's trust anchors,
`--quic-insecure` becomes `InsecureSkipVerify`, `--stargate-address` with
Pylon's WatchStargates v1 follower becomes `--l2-discovery-seed`, and the
reverse tunnel target with its SNI override (from the registration ack)
becomes each listed replica's ingress address and SNI name.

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
  in-flight requests finish, the control stream ends;
- after a `goAway` the replica is not redialed until the list says so;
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
`http://` seed receives the pool token without TLS.

A tunnel task that panics, or ends while its replica is still listed, is
restarted by `TunnelSet` after a per-replica jittered backoff from 1 s to
30 s, reset once a tunnel ran for 60 s; it is never redialed in a tight loop.
Pylon does not wrap `TunnelSet` with its own supervisor: Pylon's request
handler and the relay role run in their own tasks inside pool-link, so a panic
there never ends a tunnel, and only a pool-link fault can. With `--l2-seed`,
Pylon's supervisor restarts a panicked tunnel task after a backoff that
doubles from 1 s to 30 s.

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
the Dynamo frontend uses, so both pool proxies parse it identically (D-PRL-01,
D-DEP-01):

```json
{
  "backend_kind": "openai_http",
  "features": [],
  "routing_key": "team-a",
  "models": [{"name": "meta/llama-3.1-8b-instruct", "metadata": {"tier": "standard"}}],
  "weight": 100
}
```

- Unknown fields are refused; unknown feature names are dropped with a warning.
- `models` lists at least one model; names are unique.
- `routing_key` must be the namespace's single declared routing key in
  Stargate's issuer registry; omit it for an unscoped namespace (`""`).
- `desired_state`, `drain_started_unix_ms` and `drain_deadline_unix_ms` are
  deprecated. Stargate ignores what a pool announces (`desiredState`,
  `drainDeadlineUnixMs`), so they drain nothing; a pool drains because
  Stargate's drain set says so (D-SG-23, [L2 top-down drains](l2-drains.md),
  [Pool control stream](pool-control-stream.md)). With the pool-link version
  Pylon pins today, the reader still parses them (`desired_state: draining`
  needs `drain_deadline_unix_ms`, or `drain_started_unix_ms`, deadline = start
  plus 5 minutes). In pool-link protocol 3 (not merged yet) the declaration no
  longer carries them: the reader accepts the three keys as ignored input, so
  files rendered by an older operator (`"desired_state":"active"`) stay valid,
  and the operators no longer write them.
- `weight` is 0 to 100.
- `generation`: optional, at least 1, set by the automation that renders the
  file (the owning resource's creation time in Unix milliseconds), never by
  hand. Sent in every `poolHello` and in `withdraw`; it fences a withdrawal
  ([Withdraw](#withdraw)).
- The file is at most 256 KiB (the control-frame cap) and UTF-8, and the
  declaration must fit one `poolHello` frame, with room for 256 connected
  Stargate IDs (the Dynamo frontend's check).

Every replica of the pool mounts the same file. Pylon reads it at startup and
then every second, with the same reader. A declaration that differs from the
one announced is announced at once on every control stream, also when the file
changed while Pylon was starting. A file that is too large, not UTF-8, invalid
or too large for one `poolHello` is logged once and the current declaration
kept. A file missing on two reads in a row withdraws the pool
([Withdraw](#withdraw)). Pylon warns at startup about declared models its own
model source does not serve.

The declaration controls what is announced. Pylon's own model source
(`--model-name` or discovery) controls which models have state; a declared
model without state is published with every value unknown, and Stargate does
not offer it.

## Tunnels and Requests

For each replica, pool-link's client dials over raw QUIC (no ALPN), sends
handshake v2 (protocol version, pool token, replica ID, incarnation), runs the
relay role on the control stream, and serves one request stream per request
with Pylon's `forward_tunnel_request`. Reconnects back off with jitter from
1 s to 30 s. The client sets QUIC keep-alive 5 s and idle timeout 15 s.

The handler is Pylon's forwarding: validation, generation gating, queue
admission, stream timeouts and accounting are unchanged. What differs from the
legacy path:

| Behavior | Legacy path | Pool path |
| --- | --- | --- |
| Responses Pylon generates (invalid request, model generation unavailable, queue mismatch, rewrite capacity, local connect failure) | `application/problem+json` | pool-link's OpenAI error object (`origin: l2`), `x-request-id`, and for refusals `x-stargate-refusal-scope` |
| Relayed engine refusal (`529`, `503`, Dynamo's empty `404`) | `x-stargate-retryable`, `x-stargate-retry-reason`, `x-stargate-retry-after-ms` | the same, plus `x-stargate-refusal-scope` (`evict` for `upstream_model_unregistered`, else `transient`) and `x-request-id` |
| `x-dynamo-session-id` to a Dynamo-dialect engine | forwarded as sent | the caller's session key wins; without one, the conversation key from `x-stargate-conversation-key` |

Both paths use pool-link's header policy (internal-header stripping, route
rules, priority mapping, required headers), which reproduces Pylon's rules
exactly.

## Load and State

The relay role reads this replica's share of each model from Pylon's runtime
state, the same values the legacy registration publishes: queue size, queued
input, requests running, in prefill and in generation, token rates, queue-time
estimates, and engine concurrency and KV values when known. Unknown values
stay unknown. The admission state is `open` while the model is active, else
`hard_full`. A change in Pylon's accounting is published within the 10 ms
coalescing window; a heartbeat follows the ack's `heartbeatMs`.

## Readiness

`GET /ready` on the metrics port (D-PXY-05):

- Until a Stargate replica first counts this replica a member, it answers 503,
  so a rollout waits for each new replica to join. A `poolHello` that Stargate
  refuses permanently (routing key, identity, declaration, stale incarnation)
  therefore keeps a new replica unready until the declaration changes.
- From the first join on, readiness follows Pylon's own state only: 200 while
  the engine serves a model (an admitted model advertised active: the engine's
  health check and canaries pass) and the replica is neither shutting down nor
  withdrawn, else 503.
- Losing every Stargate replica, or the replica list, after the first join
  changes nothing: a Stargate or discovery outage never makes the pool's
  replicas unready at once (D-DSC-04). The tunnels and the list keep
  reconnecting in the background.

Membership and the withdrawal stay visible to operators, in the shape the
Dynamo frontend exports (`dynamo_frontend_l2_*`), so an operator reads both
pool proxies alike (D-PXY-05, D-PRL-02, D-DEP-12):

| Metric | Labels | Series | Meaning |
| --- | --- | --- | --- |
| `pylon_l2_stargate_member` | `stargate` (the Stargate replica ID), `refusal` | one per Stargate replica the relay role has a status for | 1 while that Stargate replica counts this replica a member, else 0; `refusal` is the bounded code of a not-member reason, empty otherwise; the series goes when the relay role forgets the replica, or is replaced when its refusal changes |
| `pylon_l2_stargate_replicas` | `state`, `refusal` | ten, present at 0 from the pool path's start | Stargate replicas by what they make of this replica: `joining`, `member` and `unresponsive` with an empty refusal; `not_member` with each refusal code |
| `pylon_l2_joined` | none | one | 1 once this replica was first a member; from then readiness follows Pylon's own state |
| `pylon_l2_withdrawn` | `cause` | three, present at 0 from the pool path's start | 1 for why the pool is withdrawn on this replica, 0 for the other causes; all 0 while it is announced. `deleted`: this replica read the declaration's deletion and sent `withdraw`; `refused`: a Stargate replica refused the announcement with `pool withdrawn`; `undeclared`: no declaration file yet |
| `pylon_l2_withdrawn_generation` | none | one | The generation the pool is withdrawn at (Unix milliseconds); 0 while it is announced, or withdrawn without a generation |

The refusal codes are pool-link's (`control::REFUSAL_CODES`): `pool_withdrawn`,
`not_authorized`, `routing_key_conflict`, `stale_incarnation`,
`registration_conflict`, `invalid_announcement` and `other`. Withdrawn without
a generation is `pylon_l2_withdrawn{cause=...} == 1` with
`pylon_l2_withdrawn_generation == 0`. `sum(pylon_l2_stargate_member)` counts
the Stargate replicas that count this replica a member, and
`sum by (state) (pylon_l2_stargate_replicas)` counts them by state whatever
the refusal. The `stargate` label is bounded by the environment's Stargate
replicas; every other label takes a fixed set of values.

A withdrawn Pylon closes its tunnels and has no other ingress on this path,
so it turns unready until it rejoins ([Withdraw](#withdraw)); the SDD keeps a
withdrawn Dynamo frontend ready only because it still serves direct clients.

## Pool Drain

A pool drain is decided by Stargate, from its drain ConfigMaps
([L2 top-down drains](l2-drains.md)); Pylon neither starts nor refuses one. On
protocol 3 (pool-link's `drain` control frame, not merged when this page was
written, so not in Pylon yet), each control stream stores the latest `drain`
frame of its Stargate. While that frame says `draining`, Pylon reports every
announced model's status `draining` on that stream, only for models that are
`active`, and only on the stream to that Stargate: a break-glass drain written
in one region does not take the pool out of rotation in the others. Pylon's
admission does not change: it still serves the conversations Stargate sends,
and refuses nothing for the pool drain, because it cannot tell a new
conversation from a continuing turn. Stargate keeps new conversations away
until the deadline and moves continuing turns after it. The stored drain goes
with its stream. A Pylon on protocol 2 gets no `drain` frame; the pool drains
in Stargate all the same.

## Shutdown

On SIGTERM, within `--pylon-shutdown-drain-timeout-ms` counted from the
signal:

1. readiness turns to 503;
2. every control stream reports every model `draining`; Pylon waits up to
   2 s for Stargate's acks, serving requests that Stargate sent before it saw
   the report (the legacy accept window);
3. the tunnels drain: new streams get a retryable `draining` refusal (`503`),
   in-flight requests finish, the control streams finish, the connections
   close after 1 s;
4. requests still running at the deadline are cut off.

The `pylon drain finished` line reports the drain as on the legacy path. A
replica's shutdown never sends `withdraw`: the pool's other replicas keep
serving. Stargate retries a `draining`
refusal on another replica of the same pool first, and on another pool only
when none is left (D-SG-04, [API gateway contract](api-gateway-contract.md#retry-rules)).
Refusals are rare while the pool is active, because Stargate stops offering
the replica once it acknowledged the report. While the pool itself drains
(a drain entry in Stargate's drain set selects it), Stargate keeps offering a replica that
drains on its own, so its new streams reach the drain window and are retried
on a sibling (`pylon_refuses_new_streams_in_its_drain_window_and_the_sibling_serves_them`).

## Withdraw

When the declaration file is deleted, every replica sends `withdraw` with the
declaration's `generation`, which removes the whole pool from each Stargate
replica at once (D-PRL-02). Pylon then closes its tunnels, stops following the
replica list (it presents its token to the seed no more), and stays up,
unready, announcing nothing. It keeps reading the declaration file every
second:

| The file comes back with | Pylon |
| --- | --- |
| a `generation` above the withdrawn one, or any `generation` after a withdrawal without one (the pool was recreated) | rejoins without a restart, once the withdrawn tunnels have drained: announces the new declaration, dials its tunnels again (and follows the replica list again), and is unready until a Stargate replica counts it a member again (the first-join rule, [Readiness](#readiness)) |
| the same or a lower `generation`, or none | stays withdrawn, and logs it once: Stargate would refuse the announcement (it fences the withdrawn generation) |
| no `generation`, after a withdrawal without one | stays withdrawn until a restart |

A recreation that arrives while the withdrawn tunnels still finish in-flight
requests waits for them to close; announcing on them again would let Stargate
route new requests to tunnels that refuse them with `draining`. A later
deletion withdraws again, at the new generation. A replica that restarts reads
the file at startup and announces whatever it finds.

The same applies whatever withdrew the replica. A sibling that read the
deletion first withdrew the pool, and Stargate holds a tombstone for the
withdrawn generation: it refuses this replica's next announcement with
`pool withdrawn at generation N`. pool-link then withdraws the role itself
(the relay role's phase becomes `Withdrawn` with Stargate's reason) and sends
`withdraw` at that generation on its other control streams, so Stargate
replicas without the tombstone (restarted or new) drop the pool too. Pylon
waits until those were answered (pool-link's `await_withdrawn`, at most the
withdraw timeout, 5 s), then closes its tunnels; it does not redial, and it
rejoins as above when its file comes back with a higher generation. If the
file comes back with a higher generation during that wait, Pylon applies it
at once and keeps the tunnels: they announce the recreated declaration, and
nothing is closed or redialed. Every Stargate replica that took a
`withdraw` reports this replica `NotMember` with the reason `pool withdrawn`;
readiness ignores it (the replica is withdrawn), and
`pylon_l2_stargate_member{refusal="pool_withdrawn"}` shows 0 until the series
goes with the tunnel; `pylon_l2_withdrawn{cause="refused"}` is 1 while the
withdrawal lasts.

A replica whose `--l2-pool-config` file does not exist at startup, in a
directory that does (the file's parent: a ConfigMap volume's mount point
exists without the key), starts withdrawn (pool-link's undeclared relay role):
it dials nothing, announces nothing and is unready
(`pylon_l2_withdrawn{cause="undeclared"}` is 1). When a valid declaration
appears, it joins, with or without a `generation`, Pylon warns about declared
models it does not serve, and readiness follows the first-join rule. A missing
directory (a mistyped path, or a volume that was never mounted) fails startup,
naming the path and the directory, as does a file that exists but is invalid.
This is the Dynamo frontend's rule. This lets a pod restart while its pool is
withdrawn (its declaration removed) without failing.

## Not Covered Yet

- A v1-only seed: pool-link reads a v1 answer and can dial its replicas at a
  configured regional ingress (`DiscoveryConfig::v1_ingress_address`), which
  Pylon does not expose as an option. Released Stargates accept no handshake
  v2 anyway. Pylon's own WatchStargates v1 follower is not used on this path.
- Several engine endpoints per Pylon and replica selection by conversation key
  (D-PXY-08, P1).
- HTTP/3 and WebTransport, which stay on the legacy path.
- Bazel: pool-link is a Cargo path dependency in this POC.
