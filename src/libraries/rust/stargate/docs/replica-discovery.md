# Stargate Replica Discovery (WatchStargates v2)

This page describes the Stargate replica list that `WatchStargates` serves: the
v1 and v2 views, the per-replica fields and states, how a replica builds the
list from its region and from other regions, authentication and stream limits,
graceful shutdown, pool connection coverage, and what a reader must do.

Design items: SDD 3.7 D-DSC-01, D-DSC-02, D-DSC-04 (server side), D-DSC-05
(Stargate side), D-DSC-06; SDD 3.3 D-SG-20, D-SG-21; SDD 3.4 D-SG-17.
Requirements: SRD DSC-01, DSC-02, DSC-03, DSC-05, DSC-08, DSC-09, DSC-10,
DSC-13, OBS-11, OVL-06, RES-03, RES-06, RES-08, SVC-04.

## Source Checked

- `crates/proto/proto/stargate.proto`: `WatchStargatesRequest`,
  `WatchStargatesScope`, `StargateInfo`, `StargateReplicaState`,
  `WatchStargatesSourceStatus`, `WatchStargatesResponse`
- `crates/proto/src/lib.rs`: `WATCH_STARGATES_VERSION`
- `crates/proto/src/watch_stargates_contract.rs`: v1 and v2 contract tests
- `crates/stargate/src/control_plane/replica_list.rs`: the list, its views and
  fields
- `crates/stargate/src/control_plane/watch_stargates.rs`: publisher, streams,
  `ReplicaListHandle::mark_draining`
- `crates/stargate/src/control_plane/replica_follower.rs`: outbound watches of
  other regions and local peers
- `crates/stargate/src/control_plane/watch_access.rs`: authentication and the
  per-principal cap
- `crates/stargate/src/control_plane/coverage.rs`: pool coverage
- `crates/stargate/src/discovery.rs`: `Discovery::peer_watch_url`
- `crates/stargate/src/runtime.rs`: `StargateHandle::begin_shutdown`
- `crates/stargate-k8s-router/src/grpc.rs`: v2 forwarding through the router
- `crates/stargate/tests/suite/watch_stargates_v2.rs`: end-to-end tests

## Versions and Views

The request's `version` selects the contract (D-DSC-06). A released client
sends an empty request, which is version 0.

| Request | List |
| --- | --- |
| `version` 0 (v1) | This region from headless DNS, plus `watch_stargate_urls` to follow. Unchanged. |
| `version` 2, scope `ENVIRONMENT` (default) | This replica, its local peers, and every other region's replicas. What pool proxies read. |
| `version` 2, scope `REGION` | This replica and its local peers. What another region's Stargate reads. |
| `version` 2, scope `REPLICA` | This replica only. What a local peer reads. |

A v2 response has `version` 2, the answering replica's `region`, the status of
this region's source (`local_source`, in `REGION` and `ENVIRONMENT` lists) and,
for `ENVIRONMENT`, one `remote_sources` entry per other region's seed. A v2
list is complete for its scope: `watch_stargate_urls` is empty and must not be
followed. A request with a scope but version 0, or with an unknown scope, is
refused with `INVALID_ARGUMENT`, by Stargate and by stargate-k8s-router alike.
Versions above 2 are answered with version 2.

### Sources and the Reader Rule

Each region's entries come from one or more sources: this region's headless
DNS (`local_source`), and each other region's seed (`remote_sources`). A source
is in one of three states (`WatchStargatesSourceState`), with `since_unix_ms`,
when it entered the state (it does not move with heartbeats):

| State | Meaning |
| --- | --- |
| `LIVE` | Readable: its entries are current |
| `STALE` | Read before, unreadable now (or its region's own DNS is stale): its entries are the last set it returned |
| `PENDING` | Never read yet: it has no entries |

A reader keeps its previous entries of any region whose sources are all
pending or stale, adding the entries listed for it, and drops a replica only
when a live source of its region no longer lists it. Entries are keyed by
(region, ID).

Compatibility:

- Every new field is additive (`buf breaking` against the base passes). A v1
  reader decodes a v2 response with every v1 field intact; a v2 reader decodes
  a v1 response as version 0 with every state `UNSPECIFIED`.
- A version 0 stream sees exactly the list it saw before, built by the same
  code, and nothing is sent on it when only v2 data changes.
- A v2 reader that gets version 0 (a released Stargate, or the router answering
  a v1 request) falls back to v1 behaviour: it follows `watch_stargate_urls`
  and treats every replica as serving.
- The v2 frame is frozen in `watch_stargates_contract.rs`; the released v1
  fixtures in `released_wire_fixtures.rs` are unchanged.

## Replica Fields

| Field | Meaning | This replica | A local peer |
| --- | --- | --- | --- |
| `stargate_id`, `advertise_addr`, `http_advertise_addr`, `grpc_pylon_dial_addr` | v1 fields | as today | as today |
| `region` | Region of the replica | `--region` | this replica's region |
| `sni_name` | TLS server name (SNI) for the reverse tunnel; stargate-k8s-router routes QUIC by it | `--replica-sni-name`, else the reverse tunnel's advertised host (the host of the registration ack's `reverse_tunnel_target`) | `--advertised-hostname-template` with the peer's ID as pod name |
| `ingress_address` | `host:port` to dial for QUIC, usually the regional router | `--replica-ingress-address`, else `--reverse-tunnel-pylon-dial-addr`, else the reverse tunnel target | `--replica-ingress-address` only |
| `state` | The replica's own state | live, see below | `UNSPECIFIED` |

A local peer that this replica follows (see below) is listed as the peer
reports itself: its own ID, fields and state replace the DNS-derived entry.
Another region's replicas are listed as that region reported them. In direct
mode (no reverse tunnel) SNI and ingress are empty unless configured.

### Replica IDs

v2 replica IDs are unique across the environment (D-DSC-01). A replica that
knows its region lists itself and its DNS peers as `<region>/<id>` (`<id>` is
the pod name under headless discovery), and its v2 handshake ack announces the
same value as `stargateId`, so pools report connections (`connectedStargates`)
by the ID the list carries and coverage matches by it (D-DSC-05). The chart
sets `--region` and `--stargate-id=<region>/<pod name>` from
`llmRequestRouter.discovery.region`. Without a region, IDs stay bare, as
before; v1 lists always keep the bare discovery IDs.

Rollout order: setting the region changes every replica's v2 ID from `<id>`
to `<region>/<id>`. While old and new pods coexist, answers alternate between
the two forms and readers drop and re-add the same replicas under both IDs,
churning tunnels. Set the region on every replica of every region in one
rollout, before v2 readers depend on IDs (today, before any release); pools
reconnect to the new IDs once. Each replica logs the change once at startup
("WatchStargates v2 lists this replica under its region-qualified ID").

Entries are merged by (region, ID). An ID listed for more than one region (two
regions without `--region`, or a misconfiguration) is kept in every region,
logged at `warn`, and counted in `watch_stargates_duplicate_replica_ids`; it
is never dropped. Coverage, which compares IDs, cannot tell such replicas
apart.

## Replica States (D-SG-20, D-SG-21)

| State | Meaning | Reader |
| --- | --- | --- |
| `UNSPECIFIED` (0) | Not reported: a v1 server, or a peer known only from DNS | Treat as serving: connect |
| `WARMING` | Accepting pools, but no fresh pool state for any model yet | Connect; that is how it warms (DSC-08, RES-06) |
| `READY` | Fresh state from at least one pool for at least one model | Connect |
| `DRAINING` | Graceful shutdown started | Open no new connection; existing tunnels get `goAway` |

`READY` is computed every discovery poll (`--dns-poll-ms`) from the routing
state: some routing target has an active backend, which for a protocol 4 pool
means an attached proxy replica of an announced pool that is offered for a model
(D-SG-07, D-PRL-09). It is live, so a replica whose
last pool left goes back to `WARMING`. `DRAINING` is never undone.

## How the List Is Built (D-DSC-01)

- This region: headless DNS (`--stargate-discovery-dns-name`), polled every
  `--dns-poll-ms`, as today. A failed lookup (resolver timeout, SERVFAIL, no
  records) keeps the last answer and marks `local_source` stale; only a
  successful lookup removes a peer. The peer followers keep running through
  the error.
- Local peers' states (`--follow-peer-replica-state`, default on): this replica
  reads each DNS peer's own entry with a `REPLICA`-scope watch. Under headless
  discovery the peer is dialed at its headless Service name
  (`<peer>.<discovery DNS name>:<port>`), never at its advertised name, which
  may resolve to the router. At most 64 peers are followed.
- Other regions (`--follow-remote-regions`, default on): this replica reads
  each `--remote-region REGION=URL` seed with a `REGION`-scope watch. Following
  requires this replica's `--region`: Stargate refuses to start (and the chart
  refuses to render) with `--remote-region` but no `--region`, because
  region-qualified IDs and the reader rule rest on regions on every side. A
  `--remote-stargate-url` without a region is handed to v1 readers (released
  Pylons) only and never followed. The configured region attributes the source
  before it was ever read and wins over the region the source reports. A region
  that answers version 0 (a released Stargate, an older router) contributes its
  `stargates` with no v2 fields, taking the configured region; its
  `watch_stargate_urls` are ignored. A seed configured for this replica's own
  region is refused at startup; one that reports it is ignored with a warning.
  At most 1024 replicas are taken from one source; frames over 4 MiB are
  refused before decoding.
- Merging: entries are keyed by (region, ID). A local entry always wins over a
  remote echo of it. For each other region: with a live v2 source, only its
  live v2 sources count, so a stale seed cannot keep a replica a readable seed
  dropped; otherwise, with any v2 source, every source counts, so a v1 answer
  can add entries but never remove those the region's v2 sources listed; with
  only v1 sources, its live sources count when it has one, else its stale
  sets. The list is sorted by region, then ID.
- Startup (`--remote-regions-startup-wait-ms`, default 10000): a fresh replica
  sends no `ENVIRONMENT` list until every other region was read once, or the
  bound passed; then a region still unread is listed as `PENDING` with its
  configured region and no entry. A reader following the rule above therefore
  never drops another region's replicas because a replica restarted. The bound
  is clamped, with a warning, to two `--watch-heartbeat-ms`, so the held stream
  sends its first list at least one heartbeat before a reader's idle timeout
  (three heartbeats) would give up on it. The chart renders it as
  `min(10000, 2 x watchHeartbeatMs)` when `remoteRegions` is set.

Outbound watches retry with jittered exponential backoff from 1 s to 30 s,
reset only once a stream stayed up for a heartbeat (so a source that answers
once and closes is not redialled every second). Opening a stream (connection,
token, response headers) must finish within 5 s. A source that sends nothing
for three `--watch-heartbeat-ms` periods is treated as unavailable. A source
that keeps flapping is logged at `debug` after its first flip.

Removal and outages (D-DSC-04, server side; SRD DSC-09):

- A replica leaves the list only when a successful DNS lookup stops returning
  it (this region) or when a live remote source of its region returns a list
  without it.
- A remote source that cannot be read keeps its last set and is listed as
  `STALE`. A region whose own DNS is stale is stale here too, and its frames
  only add to the region's set (a fresh remote pod whose first lookup failed
  answers with itself alone), as a reader applies them. The
  `watch_stargates_stale_remote_sources` gauge counts stale sources.
- Mixed versions: `v2` is sticky per seed. Once a seed has answered v2, a later
  v1 answer from it (an old pod reached through the router while its region
  upgrades) is reachable but not authoritative: the source stays `STALE` with
  its last v2 set until a v2 answer comes again, so IDs never flip between the
  bare and the region-qualified form. A v1 source is `LIVE` only while its
  stream is up. A region
  served only by v1 sources is best effort: a released Stargate whose lookup
  fails answers with itself alone, and an older router with no ready pod
  answers an empty list, which removes the region's replicas until it answers
  fully again. Upgrade every region's Stargates and routers before readers rely
  on the reader rule for it.
- A peer that cannot be read keeps its last reported state while DNS lists it.

### Streams

A stream sends nothing until the first discovery poll, then the current view,
then the view again whenever it changes, and the same view again when nothing
was sent for `--watch-heartbeat-ms` (each stream has its own heartbeat). A
reader may therefore treat a silent stream as unavailable.

### Through stargate-k8s-router

The router answers version 0 requests itself from its EndpointSlices, as today.
A version 2 request is forwarded, metadata included, to one ready Stargate pod
(round robin), so a pool whose seed is the regional router gets Stargate's own
authenticated list. Forwarding reuses one connection per pod, waits at most
`--connect-timeout-ms` for the pod's response headers (then `UNAVAILABLE`), and
caps concurrent forwarded streams at `--max-forwarded-watches` (default 1024,
then `RESOURCE_EXHAUSTED`). The cap is per router replica: size it above
(pool proxy replicas x seeds per proxy) / router replicas, with headroom for
reconnects; refused readers back off and retry. When that pod shuts down or dies the stream ends
and the reader reconnects through the router to another ready pod.

## One Seed per Environment (D-DSC-02)

Discovery needs one setting per L2 environment, never per pool:

- Pools: one seed, a DNS name for the regional Stargate ingresses (the
  stargate-k8s-router gRPC endpoints, or each region's Stargate Service), set
  in the pool's environment configuration by GitOps. Any replica reached
  through it returns the whole environment.
- Stargate: each region's replicas name their region (`--region`,
  `llmRequestRouter.discovery.region`) and list the other regions' seeds with
  their regions (`--remote-region REGION=URL`,
  `llmRequestRouter.discovery.remoteRegions`). A `--remote-stargate-url`
  without a region is only handed to v1 readers.

Adding a Stargate replica changes nothing anywhere; DNS finds it. Adding a
region adds its seed to the other regions' `--remote-region` lists (and to
`--remote-stargate-url` for released Pylons) and changes no pool.

## Authentication and Limits (D-DSC-01, D-SG-17)

| Configuration | WatchStargates |
| --- | --- |
| No issuer registry (legacy worker tokens, `--allow-unauthenticated-pools`, or the fail-closed default) | Unauthenticated and uncapped, as before, unless `--max-unauthenticated-watches` is set. The fail-closed default still refuses registrations and tunnels, not watches. |
| `--issuer-registry-path` | A pool token (`authorization: Bearer`) whose identity holds any right (`AuthPurpose::Discover`). Legacy worker tokens are accepted through the legacy path. |
| `--issuer-registry-path` with `--allow-unauthenticated-v1-watch` | As above, but a version 0 request without a token gets the v1 list, under the global cap (default 1024). For released Pylons seeded directly at Stargate during the PSA-13 window (Pylons seeded at stargate-k8s-router get its own v1 answer and are unaffected). v2 always needs a token. |

Discovery does not bind a routing key, so a discovery-only identity, one whose
namespace declares no routing key and no model, can read the list but can
neither serve nor publish. Projected-token streams are revalidated every
`--pool-revalidation-interval-ms` and end with `UNAUTHENTICATED` when the token
expires or trust is withdrawn (any one remaining right is enough); the reader
reconnects with its refreshed token.

Refusals:

| Case | gRPC code | `watch_stargates_refusals_total` reason |
| --- | --- | --- |
| Missing or invalid token | `UNAUTHENTICATED` | `unauthenticated` |
| Identity with no right | `PERMISSION_DENIED` | `permission_denied` |
| Issuer keys or the legacy auth service unavailable | `UNAVAILABLE` | `auth_unavailable` |
| More than `--max-watches-per-principal` streams | `RESOURCE_EXHAUSTED` | `principal_limit` |
| More unauthenticated streams than the global cap | `RESOURCE_EXHAUSTED` | `unauthenticated_limit` |
| Unknown scope, or a scope with version 0 | `INVALID_ARGUMENT` | `invalid_request` |

The per-principal cap counts open streams per authenticated principal: a pool
ID for projected tokens, a routing key for legacy tokens (or the token itself,
hashed and never logged, when it has no routing key). A pool's proxy replicas
share the principal, so the cap must exceed the largest pool's replica count
times its seeds. Unauthenticated streams share one global cap: none by
default without the registry (the released behaviour: released Pylons that
watch Stargate directly and are refused would never register), 1024 by default
in the v1 migration mode, and `--max-unauthenticated-watches` in either mode.

The control-plane gRPC server (and stargate-k8s-router) send HTTP/2 keepalive
pings every 20 s and close a connection that does not answer within 10 s, so a
silently dropped client releases its streams, and their cap permits, within
about 30 s.

### This Replica's Own Watches

With the registry on in other regions, this replica presents
`--watch-client-token-path` (a projected service-account token for the pool
audience, re-read on every connection) on its outbound watches. Each region's
registry lists the Stargate identity like a pool, discovery-only:

```yaml
    namespaces:
      - name: llm-request-router        # the Stargate namespace
        identities:
          - service_account: llm-request-router
            rights: [publish]           # any right; no routing_keys, no models
```

`https` seeds are verified against the platform roots or
`--watch-client-ca-cert-path`.

Threat note: the token travels in plaintext to local peers
(`http://<peer>.<headless name>`, inside the cluster network) and to remote
seeds only when `--allow-insecure-remote-watch-http` allows `http://` (rejected
by `--production-config-check`). It is never logged. A discovery-only identity
grants nothing but the list.

## Graceful Shutdown (D-SG-21)

`StargateHandle::begin_shutdown` first publishes this replica as `DRAINING`,
synchronously, and only then starts the shutdown that makes every relay control
stream send `goAway` and every proxy serving tunnel close with the GoAway code
after draining ([pool control stream](pool-control-stream.md#graceful-shutdown-d-sg-21)). Every open stream sends the `DRAINING` list before it
ends with the shutdown. Local peers that follow this replica list it as
`DRAINING` until DNS drops it. Pools that reach the replica through
stargate-k8s-router see the same close code: the router terminates their QUIC
connections and copies Stargate's application close onto them.

## Coverage (D-DSC-05)

For every pool with a control-stream member on this replica (from wire protocol
4, a relay replica), the replicas the pool reaches are the union of its members'
`connectedStargates`, plus this replica. A listed replica that is not draining and that the pool has not
reached for longer than `--pool-coverage-grace-ms` (default 30 s) is reported:

- `stargate_pool_coverage_missing_stargates{pool_id}`: number of such replicas;
- `/debug/state` field `replica_discovery.coverage`: per pool, `listed`,
  `reached`, `pending` (missing within the grace) and `missing` with each
  replica's ID and `missing_for_ms`;
- a `warn` log line when a pool's missing set changes, `info` when it clears.

A gap clears when a member reports the replica, when the replica leaves the
list or drains, or when the pool has no member left (its series is removed).
The grace counts from when this replica first saw the gap. Coverage runs every
second.

A member's report holds at most 256 IDs (pool-link `MAX_CONNECTED_STARGATES`).
A report at that limit may have been cut short, so its pool is listed as
`truncated: true` with no gap and a gauge of 0, instead of every unreported
replica being reported missing.

### Announcement and Tunnels

The same evaluation compares, per pool, its announcement on this replica
(members: relay replicas whose `poolHello` was accepted) with its proxies' open
serving tunnels on this replica (counted from the v2 handshake until the tunnel
closes, announced or not; a relay's connection does not count;
`routing_state/pool_tunnels.rs`). When one has been
present without the other for longer than the split grace, the pool is reported
with a kind:

- `announcement_without_tunnels`: members but no serving tunnel, so no request
  reaches the pool from this replica (for example the relay reaches the replica
  and the proxies do not);
- `tunnels_without_announcement`: serving tunnels but no member. Either the
  pool was never announced here (the proxies reach the replica and the relay
  does not, or the relay's hello is refused), so its tunnels are accepted and
  never routed; or its relays are away while the proxies' tunnels hold the pool,
  which then keeps serving with aging values (D-PRL-09).

Each reported pool and kind is the gauge
`stargate_pool_coverage_split{pool_id, kind}` (1 while reported, removed when it
clears), a `warn` log line when it is first reported (with the member and
tunnel counts) and an `info` line when it clears. `/debug/state`
`replica_discovery.coverage.splits` lists every disagreement with `members`,
`tunnels`, `for_ms` and `reported`, also while it is still within the grace.

The split grace is `--pool-coverage-grace-ms` plus `--pool-lease-ms` (60 s by
default; `split_grace_ms` in `/debug/state`). A split may legitimately last up to
one lease: after a withdrawal, a relay session that is no longer a member keeps
its connection open for up to a lease before it closes, and a relay replica that
restarts is away for a moment. With the coverage grace alone, which equals the
default lease, every withdrawal would be reported.

With the separate relay (protocol 4) the relay's control connections and the
proxies' tunnels are separate, so these reports are the main split signal: a
withdrawn pool's proxies keep their tunnels open (unrouted), and a relay outage
leaves tunnels without a member; either lasting past the split grace is
reported. Tunnels of registration-stream pools (v1 handshakes) are not counted.

`/debug/state` also shows the list (`replica_discovery.list`: every replica
with its source, this region's and each remote source's state, whether the
environment view is served yet, and duplicate IDs).

`/debug/state` lists pool IDs (in `replica_discovery.coverage`). It is served
only on the restricted operator listener (`--debug-listen-addr`, loopback by
default, SDD D-API-06), so only someone who may port-forward to the Pod reads
it; the production check rejects a non-loopback address.

## Command-Line Options

| Option | Environment variable | Default | Effect |
| --- | --- | --- | --- |
| `--region` | `STARGATE_REGION` | empty | Region listed for this replica and its local peers; `first-turn-rendezvous` prefers pools of this region |
| `--replica-sni-name` | `STARGATE_REPLICA_SNI_NAME` | reverse tunnel advertised host | This replica's `sni_name` |
| `--replica-ingress-address` | `STARGATE_REPLICA_INGRESS_ADDRESS` | Pylon dial address, else target (this replica); empty (peers) | Regional QUIC ingress `host:port` |
| `--allow-unauthenticated-v1-watch` | `STARGATE_ALLOW_UNAUTHENTICATED_V1_WATCH` | `false` | With the registry, serve the v1 list without a token |
| `--max-watches-per-principal` | `STARGATE_MAX_WATCHES_PER_PRINCIPAL` | `256` | Concurrent streams per authenticated principal |
| `--watch-client-token-path` | `STARGATE_WATCH_CLIENT_TOKEN_PATH` | unset | Token for this replica's outbound watches |
| `--watch-client-ca-cert-path` | `STARGATE_WATCH_CLIENT_CA_CERT_PATH` | platform roots | Trust roots for `https` seeds, re-read on every connection; a failed re-read keeps the last good bundle |
| `--follow-peer-replica-state` | `STARGATE_FOLLOW_PEER_REPLICA_STATE` | `true` | Read local peers' own entries |
| `--follow-remote-regions` | `STARGATE_FOLLOW_REMOTE_REGIONS` | `true` | Read the other regions' lists |
| `--pool-coverage-grace-ms` | `STARGATE_POOL_COVERAGE_GRACE_MS` | `30000` | Coverage grace for unreached replicas; announcement and tunnel splits wait this plus `--pool-lease-ms` |
| `--remote-region` | `STARGATE_REMOTE_REGIONS` | none | `REGION=URL`: another region's seed, followed for the v2 environment list; requires `--region` (repeatable) |
| `--remote-regions-startup-wait-ms` | `STARGATE_REMOTE_REGIONS_STARTUP_WAIT_MS` | `10000` | Longest hold of the environment list for unread regions after startup; clamped to two `--watch-heartbeat-ms` |
| `--max-unauthenticated-watches` | `STARGATE_MAX_UNAUTHENTICATED_WATCHES` | unset: uncapped without the registry, 1024 in the v1 migration mode | Concurrent unauthenticated streams, all callers |

stargate-k8s-router: `--max-forwarded-watches` (`STARGATE_ROUTER_MAX_FORWARDED_WATCHES`,
default `1024`) caps forwarded v2 streams.

`--dns-poll-ms` and `--watch-heartbeat-ms` keep their meaning.
`--remote-stargate-url` keeps its meaning for v1 readers; it is no longer
followed for v2 without a `--remote-region` for it.

## Metrics

| Metric | Type | Labels | Meaning |
| --- | --- | --- | --- |
| `stargate_watch_stargates_streams_total` | Counter | `view` (`v1`, `environment`, `region`, `replica`), `auth` (`open`, `pool`, `legacy`, `unauthenticated_v1`) | Streams accepted |
| `stargate_watch_stargates_active_streams` | Gauge | `view` | Open streams |
| `stargate_watch_stargates_refusals_total` | Counter | `reason` | Requests refused, see above |
| `stargate_watch_stargates_stale_remote_sources` | Gauge | none | Remote sources that cannot be read |
| `stargate_watch_stargates_duplicate_replica_ids` | Gauge | none | Replica IDs listed for more than one region |
| `stargate_pool_coverage_missing_stargates` | Gauge | `pool_id` | Listed replicas a pool has not reached within the grace |
| `stargate_pool_coverage_split` | Gauge | `pool_id`, `kind` (`announcement_without_tunnels`, `tunnels_without_announcement`) | 1 while a pool's announcement and its serving tunnels here have disagreed for longer than the split grace; absent otherwise |

All label values are bounded; pool IDs are bounded by the issuer registry.
Counters start at zero for every label value.

## What a Reader Must Do

For a pool proxy or relay (the pool-side follower, D-DSC-03 and D-DSC-04):

1. Watch the environment seed with `version` 2 and scope `ENVIRONMENT`,
   presenting the pool's projected token as `authorization: Bearer`.
2. Connect to every listed replica that is not `DRAINING`, at
   `ingress_address` with SNI `sni_name`. Never skip a `WARMING` replica.
3. Apply the reader rule (Sources and the Reader Rule): key entries by
   (region, ID); for a region with a `LIVE` source (`local_source` for the
   answering region, `remote_sources` for the others), the listed entries
   replace the region's; for a region whose sources are all `PENDING` or
   `STALE`, keep the previous entries and add the listed ones.
4. A stream error, end of stream, or silence longer than about three heartbeats
   means the list is unavailable: keep the last list and every tunnel,
   reconnect with jittered backoff, and expire nothing (D-DSC-04).
5. On `UNAUTHENTICATED` reconnect with a fresh token; on `PERMISSION_DENIED`
   report the misconfiguration; on `RESOURCE_EXHAUSTED` or `UNAVAILABLE` back
   off.
6. A response with `version` 0 comes from a v1 server: follow
   `watch_stargate_urls` and treat every replica as serving.
7. When the set of Stargate replicas it is connected to changes, send a new
   `poolHello` with `connectedStargates` (coverage reads it).

## Design Notes and Deviations

- D-SG-20 says a replica reports ready per model. The list carries a
  replica-level state: readers must connect to warming replicas anyway, a
  per-model list derived from pool membership would show every pool the models
  other pools serve (SRD DSC-10 reserves pool lists for Stargate replicas and
  operators), and a per-caller filtered list would not survive the federation
  between regions.
- The SDD says each replica builds its list "from the other regions' seeds, as
  today". Before this change Stargate did not read other regions; it handed
  their URLs to Pylons, which followed them. v2 does the federation in
  Stargate; v1 keeps handing out the URLs.
- The SDD does not say how a Stargate replica authenticates to another region
  once that region requires a pool token. It presents its own projected token,
  listed as a discovery-only identity.
- Peer states need each replica to read its local peers (n x (n - 1) streams
  per region). Without that (`--follow-peer-replica-state false`) a peer's
  state is `UNSPECIFIED` and only the replica itself reports `DRAINING`.
- Coverage is per pool, as the SDD words it: a proxy replica that cannot reach
  a Stargate replica is not reported while another replica of the pool reaches
  it. Until the pool-side follower exists, a pool proxy connected to one
  replica reports every other listed replica as missing after the grace:
  correct, but noisy.
- A pool reports at most 256 Stargate replica IDs (`MAX_CONNECTED_STARGATES` in
  pool-link); a report at that limit makes its pool's coverage unknown
  (`truncated`), not missing.
- The `remote_sources[].stale` flag of the first review round became `state`
  (field 4, field 2 reserved) before any release.

## Not Covered Yet

- The pool-side follower (D-DSC-03, D-DSC-04 client side) in pool-link.
- Chart values for `--replica-ingress-address` and the outbound watch token,
  and the issuer registry entry for the Stargate identity.
- A pool a replica never hears from is not reported by that replica (SDD
  Appendix B, Q-03).
