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

A v2 response has `version` 2, the answering replica's `region`, and, for
`ENVIRONMENT`, one `remote_sources` entry per other region. A v2 list is
complete for its scope: `watch_stargate_urls` is empty and must not be
followed. A request with a scope but version 0, or with an unknown scope, is
refused with `INVALID_ARGUMENT`. Versions above 2 are answered with version 2.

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

The list's replica ID must equal each replica's `--stargate-id`, the
`stargateId` the v2 handshake ack carries, because pools report connections by
that ID (D-DSC-05). The chart sets both to the pod name.

## Replica States (D-SG-20, D-SG-21)

| State | Meaning | Reader |
| --- | --- | --- |
| `UNSPECIFIED` (0) | Not reported: a v1 server, or a peer known only from DNS | Treat as serving: connect |
| `WARMING` | Accepting pools, but no fresh pool state for any model yet | Connect; that is how it warms (DSC-08, RES-06) |
| `READY` | Fresh state from at least one pool for at least one model | Connect |
| `DRAINING` | Graceful shutdown started | Open no new connection; existing tunnels get `goAway` |

`READY` is computed every discovery poll (`--dns-poll-ms`) from the routing
state: some routing target has an active backend, which for a pool means a
connected member with a fresh share (D-SG-07). It is live, so a replica whose
last pool left goes back to `WARMING`. `DRAINING` is never undone.

## How the List Is Built (D-DSC-01)

- This region: headless DNS (`--stargate-discovery-dns-name`), polled every
  `--dns-poll-ms`, as today.
- Local peers' states (`--follow-peer-replica-state`, default on): this replica
  reads each DNS peer's own entry with a `REPLICA`-scope watch. Under headless
  discovery the peer is dialed at its headless Service name
  (`<peer>.<discovery DNS name>:<port>`), never at its advertised name, which
  may resolve to the router. At most 64 peers are followed.
- Other regions (`--follow-remote-regions`, default on): this replica reads
  each `--remote-stargate-url` with a `REGION`-scope watch. A region that
  answers version 0 (a released Stargate) contributes its `stargates` with no
  v2 fields; its `watch_stargate_urls` are ignored. At most 1024 replicas are
  taken from one source; frames over 4 MiB are refused before decoding.
- Merging: entries are keyed by ID (else advertised address). A local entry
  always wins over a remote echo of it; among remote sources the first seed URL
  wins. The list is sorted by ID.

Outbound watches retry with jittered exponential backoff from 1 s to 30 s,
reset by every list received. A source that sends nothing for three
`--watch-heartbeat-ms` periods is treated as unavailable.

Removal and outages (D-DSC-04, server side; SRD DSC-09):

- A replica leaves the list only when DNS stops returning it (this region) or
  when a readable remote source returns a list without it.
- A remote source that cannot be read keeps its last set; its
  `remote_sources` entry has `stale: true` and `since_unix_ms`, when it became
  unavailable (for a readable source, when it became readable; the time does
  not move with the source's heartbeats, so an unchanged list is not resent).
  The `watch_stargates_stale_remote_sources` gauge counts such sources.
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
authenticated list. When that pod shuts down the stream ends and the reader
reconnects through the router to another ready pod.

## One Seed per Environment (D-DSC-02)

Discovery needs one setting per L2 environment, never per pool:

- Pools: one seed, a DNS name for the regional Stargate ingresses (the
  stargate-k8s-router gRPC endpoints, or each region's Stargate Service), set
  in the pool's environment configuration by GitOps. Any replica reached
  through it returns the whole environment.
- Stargate: each region's replicas list the other regions' seeds in
  `--remote-stargate-url` (`llmRequestRouter.discovery.remoteWatchUrls` in the
  chart), and `--region` names their region.

Adding a Stargate replica changes nothing anywhere; DNS finds it. Adding a
region adds its seed to the other regions' `--remote-stargate-url` lists and
changes no pool.

## Authentication and Limits (D-DSC-01, D-SG-17)

| Configuration | WatchStargates |
| --- | --- |
| No issuer registry (legacy worker tokens, `--allow-unauthenticated-pools`, or the fail-closed default) | Unauthenticated and uncapped, as before. The fail-closed default still refuses registrations and tunnels, not watches. |
| `--issuer-registry-path` | A pool token (`authorization: Bearer`) whose identity holds any right (`AuthPurpose::Discover`). Legacy worker tokens are accepted through the legacy path. |
| `--issuer-registry-path` with `--allow-unauthenticated-v1-watch` | As above, but a version 0 request without a token gets the v1 list. For released Pylons during the PSA-13 window. v2 always needs a token. |

Discovery does not bind a routing key, so a discovery-only identity, one whose
namespace declares no routing key and no model, can read the list but can
neither serve nor publish. Projected-token streams are revalidated every
`--pool-revalidation-interval-ms` and end with `UNAUTHENTICATED` when the token
expires or trust is withdrawn; the reader reconnects with its refreshed token.

Refusals:

| Case | gRPC code | `watch_stargates_refusals_total` reason |
| --- | --- | --- |
| Missing or invalid token | `UNAUTHENTICATED` | `unauthenticated` |
| Identity with no right | `PERMISSION_DENIED` | `permission_denied` |
| Issuer keys or the legacy auth service unavailable | `UNAVAILABLE` | `auth_unavailable` |
| More than `--max-watches-per-principal` streams | `RESOURCE_EXHAUSTED` | `principal_limit` |
| Unknown scope, or a scope with version 0 | `INVALID_ARGUMENT` | `invalid_request` |

The cap counts open streams per authenticated principal: a pool ID for
projected tokens, a routing key for legacy tokens. A pool's proxy replicas
share the principal, so the cap must exceed the largest pool's replica count
times its seeds. Unauthenticated streams (no registry, or the v1 migration
mode) are not capped.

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

## Graceful Shutdown (D-SG-21)

`StargateHandle::begin_shutdown` first publishes this replica as `DRAINING`,
synchronously, and only then starts the shutdown that makes every control
stream send `goAway`. Every open stream sends the `DRAINING` list before it
ends with the shutdown. Local peers that follow this replica list it as
`DRAINING` until DNS drops it.

## Coverage (D-DSC-05)

For every pool with a control-stream member on this replica, the replicas the
pool reaches are the union of its members' `connectedStargates`, plus this
replica. A listed replica that is not draining and that the pool has not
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

`/debug/state` also shows the list (`replica_discovery.list`: every replica
with its source, and each remote source's region, staleness and last update).
With `--require-upstream-auth` it needs the gateway token like every route
except the probes; without it, it shows pool IDs to anyone who can reach the
HTTP listener, as it already shows active models. SDD D-API-06 moves it to a
restricted listener.

## Command-Line Options

| Option | Environment variable | Default | Effect |
| --- | --- | --- | --- |
| `--region` | `STARGATE_REGION` | empty | Region listed for this replica and its local peers |
| `--replica-sni-name` | `STARGATE_REPLICA_SNI_NAME` | reverse tunnel advertised host | This replica's `sni_name` |
| `--replica-ingress-address` | `STARGATE_REPLICA_INGRESS_ADDRESS` | Pylon dial address, else target (this replica); empty (peers) | Regional QUIC ingress `host:port` |
| `--allow-unauthenticated-v1-watch` | `STARGATE_ALLOW_UNAUTHENTICATED_V1_WATCH` | `false` | With the registry, serve the v1 list without a token |
| `--max-watches-per-principal` | `STARGATE_MAX_WATCHES_PER_PRINCIPAL` | `256` | Concurrent streams per authenticated principal |
| `--watch-client-token-path` | `STARGATE_WATCH_CLIENT_TOKEN_PATH` | unset | Token for this replica's outbound watches |
| `--watch-client-ca-cert-path` | `STARGATE_WATCH_CLIENT_CA_CERT_PATH` | platform roots | Trust roots for `https` seeds |
| `--follow-peer-replica-state` | `STARGATE_FOLLOW_PEER_REPLICA_STATE` | `true` | Read local peers' own entries |
| `--follow-remote-regions` | `STARGATE_FOLLOW_REMOTE_REGIONS` | `true` | Read the other regions' lists |
| `--pool-coverage-grace-ms` | `STARGATE_POOL_COVERAGE_GRACE_MS` | `30000` | Coverage grace |

`--remote-stargate-url`, `--dns-poll-ms` and `--watch-heartbeat-ms` keep their
meaning.

## Metrics

| Metric | Type | Labels | Meaning |
| --- | --- | --- | --- |
| `stargate_watch_stargates_streams_total` | Counter | `view` (`v1`, `environment`, `region`, `replica`), `auth` (`open`, `pool`, `legacy`, `unauthenticated_v1`) | Streams accepted |
| `stargate_watch_stargates_active_streams` | Gauge | `view` | Open streams |
| `stargate_watch_stargates_refusals_total` | Counter | `reason` | Requests refused, see above |
| `stargate_watch_stargates_stale_remote_sources` | Gauge | none | Remote sources that cannot be read |
| `stargate_pool_coverage_missing_stargates` | Gauge | `pool_id` | Listed replicas a pool has not reached within the grace |

All label values are bounded; pool IDs are bounded by the issuer registry.
Counters start at zero for every label value.

## What a Reader Must Do

For a pool proxy or relay (the pool-side follower, D-DSC-03 and D-DSC-04):

1. Watch the environment seed with `version` 2 and scope `ENVIRONMENT`,
   presenting the pool's projected token as `authorization: Bearer`.
2. Connect to every listed replica that is not `DRAINING`, at
   `ingress_address` with SNI `sni_name`. Never skip a `WARMING` replica.
3. A replica is removed only when a list received on the stream omits it.
   `remote_sources[].stale` marks a region whose entries are the last known
   ones; they stay until the region is readable again.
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
  it.

## Not Covered Yet

- The pool-side follower (D-DSC-03, D-DSC-04 client side) in pool-link.
- Chart values for `--region`, `--replica-ingress-address` and the outbound
  watch token, and the issuer registry entry for the Stargate identity.
- A pool a replica never hears from is not reported by that replica (SDD
  Appendix B, Q-03).
