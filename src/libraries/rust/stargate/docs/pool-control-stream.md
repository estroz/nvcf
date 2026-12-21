# Pool Control Stream and Pool View

This page describes how Stargate accepts the L2 tunnel handshake v2 on wire
protocol 4, the pool relay's control stream, and the pool proxies' serving
tunnels, and how the relay's publication feeds the pool view that routing
reads. It is the Stargate side only. The pool side is pool-link's separate pool
relay (`relay::Relay`: announcement, lease, the proxies' accounting feed,
`poolState`) and the pool proxies (Pylon and the Dynamo frontend, with
pool-link's tunnel client and feed server); see
[What a pool relay must send](#what-a-pool-relay-must-send) and
[What a pool proxy must do](#what-a-pool-proxy-must-do), and pool-link's
`docs/relay.md`.

Design items (L2 SDD): D-API-04 and D-API-05 (SDD 3.8); D-SG-07, D-SG-08,
D-SG-19, D-SG-21, D-SG-22 (SDD 3.3); D-SG-09, D-SG-23, D-SG-30 (SDD 3.4);
D-PXY-06, D-PXY-15 (SDD 3.5); D-DEP-17 (SDD 5); D-PRL-01, D-PRL-02, D-PRL-03,
D-PRL-04, D-PRL-08, D-PRL-09 (SDD 3.6); D-DSC-05 (SDD 3.7); D-SEC-03 (server
side), D-SEC-05, D-SEC-07 (SDD 4.7). Requirements: SRD PXY-01, SVC-04, PRL-01,
PRL-02, PRL-03, PRL-04, PRL-06, PRL-07, PRL-10, DSC-04, DSC-05, DSC-06, DSC-07,
DSC-11, DSC-12, DSC-14, SEL-01, SEL-04, SEL-13, RES-03, RES-08, RES-09, RES-12,
MDL-07, MDL-20, SLO-07, PSA-02, PSA-06, PSA-08 to PSA-11, OBS-11.

## What Changed in Protocol 4

| Protocols 2 and 3 | Protocol 4 |
| --- | --- |
| Every pool proxy replica ran the relay role on a control stream of its serving tunnel | Only pool relay replicas (their own Deployment, at least 2) open control streams; their connections carry no requests. Proxies' tunnels carry requests only |
| A proxy identity held `serve` and `publish` | The relay's identity holds only `publish` and names its pool with `publishes_for`; the proxies' identity holds `serve` |
| Each proxy published its own share (`stateUpdate`); Stargate summed the members' shares | Each relay replica publishes the whole pool keyed by proxy replica (`poolState`); Stargate keeps, per proxy replica, the newest fresh entry and joins it with the proxy's live tunnel |
| A pool was a member while a proxy held a control stream | A pool joins when a relay announces it; the lease is held by the relays' control streams and the proxies' serving tunnels |
| `drain` went to every proxy's control stream | `drain` goes to the relays' control streams |
| `goAway` on every control stream, then a GoAway close | `goAway` on the relays' control streams; every serving tunnel closes with the GoAway code after draining |
| Versions 2 and 3 accepted | Versions 2 and 3 refused; 1 (legacy, PSA-13) and 4 accepted |

## Source Checked

- `crates/stargate/src/tunnel/reverse/handshake.rs`: v1 and v2 handshake,
  `accept_v2_handshake` (relay or proxy)
- `crates/stargate/src/tunnel/reverse/control.rs`: `run_control_session` (the
  relay's control stream), `PoolControlConfig`, frame handling, token refresh,
  `goAway`
- `crates/stargate/src/tunnel/reverse/serve.rs`: `run_serve_session` (a
  proxy's serving tunnel: attach, route, refuse a control stream, GoAway close)
- `crates/stargate-forwarding/src/lib.rs`: the router's Raw QUIC relay copies
  the GoAway close onto the proxy's connection (`close_surviving_leg`,
  `relayed_close`)
- `crates/stargate/src/routing_state/relay_state.rs`: `RelayReport` (one relay
  replica's `poolState`), `ProxyBackend` (the merged routing state of one proxy
  replica, mapping to `ModelStats`)
- `crates/stargate/src/routing_state/pool_view.rs`: `PoolView` (relay members,
  attached proxies, incarnations, leases, withdraw and its tombstones, drains,
  coverage)
- `crates/stargate/src/auth/issuer_registry.rs`, `auth/projected.rs`:
  `publishes_for`, `PoolPrincipal::is_relay`, `AuthPurpose::Tunnel`
- `crates/stargate/src/drains.rs` and `drains/`: the drain set; the contract is
  [L2 top-down drains](l2-drains.md)
- `crates/stargate/src/routing_state/registration.rs`: `RegistrationSource`
  (one membership path per pool), `PoolDrainDeadline`
- Wire types: pool-link `wire::control` and `wire::protocol` (re-exported by
  `stargate-protocol`), `state::PoolShare`, `names`
- Tests: `tunnel/control_tests.rs` (in-test relay and proxies on the wire
  types), `tests/suite/pool_relay.rs` (pool-link's relay, feed and tunnel
  client), `tests/suite/pylon_pool_path.rs` (real Pylon and the Pylon relay,
  [Pylon pool path](pylon-pool-path.md), [Pylon relay](pylon-relay.md))

## Identities

The issuer registry ([pool authentication](pool-authentication.md)) lists, per
pool, two service accounts of the same namespace:

```yaml
identities:
  - service_account: pool-a          # the proxies: pool ID <cluster>/<namespace>/pool-a
    rights: [serve]
  - service_account: pool-a-relay    # the relay
    rights: [publish]
    publishes_for: pool-a
```

The relay's principal takes the pool ID of the account it publishes for, so the
pool ID stays `<cluster>/<namespace>/<proxy service account>`. A relay identity
holds exactly `publish`; it may open a tunnel (for its control stream) and read
the replica list, never serve or use the registration stream. An entry without
`publishes_for` keeps its earlier meaning (the account is its own pool): from
protocol 4 such an identity can serve, but its control stream is refused.

## Handshake

The reverse listener reads the capnp handshake on the first bidirectional
stream, as before. What happens next depends on the client:

| Client | Condition | Result |
| --- | --- | --- |
| v1 (`protocolVersion` 0 or 1) | any | Unchanged v1 path: attaches to the gRPC registration of the same principal (a pool identity needs `serve`); v1 ack (`accepted`, `reason`, every v2 field at its default) |
| v2 | `replicaId` missing or empty, or `incarnation` 0 | NACK with the validation message |
| v2 | projected pool identity, raw QUIC | v2 path below |
| v2 | legacy worker token, development open authenticator, or HTTP/3 tunnel | Served as v1 (needs a gRPC registration); the ack's `protocolVersion` is 0 |

v2 path:

1. Authenticate for a tunnel (`AuthPurpose::Tunnel`): the identity holds `serve`
   (a proxy), or `publish` with a `publishes_for` mapping (a relay). Anything
   else is refused (`authentication failed`).
2. Refuse `unsupported protocol version N: ...` for an offer of 2 or 3 (the
   relay role embedded in every proxy, removed). Checked first, so an old peer
   always gets this reason.
3. Refuse `stale incarnation: ...` when the pool view has seen a higher
   incarnation for this replica ID among the pool's relay replicas (for a
   relay identity) or its proxy replicas (for a proxy identity) (D-SG-08). The
   two sets are kept apart: replica IDs are self-declared, so a proxy that
   sends its relay's replica ID cannot lock the relay out.
4. Refuse `pool registers over the registration stream` when the pool has live
   gRPC registrations (D-SG-30).
5. Ack with `accepted`, `protocolVersion` (the lower of the offer and 4),
   `stargateId` (`--stargate-id`), `leaseMs` (`--pool-lease-ms`) and
   `heartbeatMs` (`--pool-heartbeat-ms`).
6. A relay identity: run the control session (below). Wait up to
   `--quic-connect-timeout-ms` for the control stream (the next bidirectional
   stream the relay opens); without it the connection is closed. Close it when
   no `poolHello` is accepted within `--quic-connect-timeout-ms` of opening it.
   A session that stops being a member because its pool was withdrawn gets one
   lease to send a new `poolHello`. A `withdraw` from a session that is not a
   member does not extend its deadline.
7. A proxy identity: run the serving-tunnel session
   ([Serving tunnels](#serving-tunnels)).

Neither needs a gRPC registration.

## Control Stream Frames (the Relay's)

Every relay frame gets an `ack` with `acceptedRevision` (the highest revision
applied on this stream) and, when the frame was refused, `rejectedReason`. The
stream stays open after a refused frame. A frame that does not decode (size
cap, per-list limits, the model-entry budget of a `poolState`, unknown union
member) ends the stream.

| Frame | Not a member | Member |
| --- | --- | --- |
| `poolHello` | validated, fenced by a withdrawal tombstone, then admitted: the ack carries `joined` | newer revision: replaces the announcement; otherwise acked without being applied |
| `poolState` | refused (`not a member: send poolHello first`) | newer revision: applied (see below); the same revision listing nothing (a heartbeat): acked, changes nothing; otherwise acked without being applied |
| `stateUpdate` | refused (protocols 2 and 3 only) | refused |
| `withdraw` | applied as for a member: records the tombstone, ends the members it covers, and removes a leased pool | every member announcing the withdrawn generation or lower, or none, leaves at once (this one included); members announcing a higher generation stay; the pool leaves the view when none remain, and its proxies are detached; a tombstone fences the withdrawn declaration |
| `tokenRefresh` | verified | verified |
| `ack`, `goAway`, `drain` | refused (Stargate sends them; counted as `frame="unexpected"`, or `frame="drain"` for `drain`) | refused |

Stargate sends three frames of its own on a relay's stream: the `ack` of each
relay frame, `goAway` on shutdown, and `drain` (not acked): the pool's drain
right after the ack of the hello that makes the session a member, then on
every change of its state, deadline or entry names (see Drains below).

`poolHello` validation (D-PRL-01, D-SEC-05, D-SEC-07, D-PRL-07):

- `replicaId` and `incarnation` equal the handshake's;
- the identity is a relay's: `publish` with a `publishes_for` mapping (else
  `identity lacks the publish right for this pool: ...`, counted in
  `auth_refusals_total{reason="missing_right"}`);
- `routingKey` equals the routing key the handshake bound (the namespace's single
  declared key);
- `backendKind` is a pool-link backend kind;
- unknown feature names are logged once and ignored;
- models the namespace does not declare are dropped and counted
  (`reason="undeclared"`); the rest are the relay's announced models, and the
  pool's models are the union over its relay members.

`joined` (D-PRL-03, Q-12) is set on the ack of the hello that admitted the
member: a new relay replica, one admitted again after a withdrawal, and a
reconnect that supersedes the replica's previous stream. A member always
starts without state here, so the relay then sends its full state at once. A
re-announcement on a member's stream does not set it.

A later `poolHello` that no longer lists a model removes that relay's state
for it at once.

### `poolState` (D-PRL-09, D-PRL-04, D-PRL-03)

Each relay member keeps its own report:

- `roster`, when present, replaces the relay's set of proxy replicas: its
  entries for every other replica are dropped, and later entries for replicas
  outside it are ignored. Without a roster a relay holds at most
  `MAX_POOL_PROXIES` entries.
- A proxy entry with `models` replaces the relay's entry for that proxy
  replica, whole: a model it does not list is unknown for that replica. Entries
  for models the relay did not announce are ignored and counted
  (`reason="unannounced"`).
- A proxy entry without `models` only advances the entry's time (every value
  of its last whole entry is current as of it); one for a replica (or process)
  the relay has no whole entry for is ignored.
- A pool-level model entry replaces the relay's status, total and roles for
  that model. A status without a time is observed at receipt; a total or a
  role's stats without a time are absent.

There is no implicit refresh: a heartbeat, or the frame's own
`observedAtUnixMs`, refreshes nothing; every entry carries its own times.

## Serving Tunnels

A proxy's serving tunnel (D-PRL-09, decided 2026-12-10):

- is accepted and counted for its pool at once (`l2_pool_tunnels`, coverage),
  announced or not;
- attaches to its pool (one backend of the pool's cluster) only once the pool is
  in the view, that is once a relay's `poolHello` was accepted; a tunnel of a
  pool that is not announced, or no longer (withdrawn, lease expired), is never
  routed and is reported as a tunnel without an announcement
  ([coverage](replica-discovery.md#announcement-and-tunnels)); it attaches as
  soon as a relay announces the pool;
- renews the pool's lease while attached;
- is routed by the relays' reports for its replica ID (see Pool View);
- supersedes an older tunnel of the same replica ID with a higher incarnation
  (the older one closes once idle, within one lease); a lower incarnation is
  refused. Of two tunnels of the same process that both waited for the
  announcement, the later handshake wins whichever attaches first;
- rotates make-before-break (SDD D-SEC-03): a tunnel of the same replica ID
  and incarnation from a later handshake (the proxy dialed again with a
  rotated token) is accepted, never refused as a duplicate. When it attaches,
  the older tunnel drains: the replica's backend moves to the new tunnel at
  once (no gap in routing, the in-flight accounting kept), the older tunnel
  takes no new request, and its streams finish. Stargate closes it with code 0
  (not GoAway, so the proxy's newer tunnel serves on) when its last stream
  ends, or at the expiry of the token it presented plus
  `--pool-rotation-max-drain-ms` (default 30 minutes) at the latest, and never
  more than 0.6 of that token's lifetime (`exp` minus `iat`) past its expiry:
  the kubelet rotates at 0.8 of the lifetime, so the newer tunnel's token
  rotates about 0.6 of a lifetime after the older one expired, and the proxy
  dials that rotation only once the older tunnel closed. At most
  two serving tunnels per replica ID and incarnation: a third ends the drain of
  the oldest, which closes once idle or within one lease; a higher incarnation
  ends it too;
- refuses any control stream: the first frame on it is answered with an `ack`
  whose `rejectedReason` is `identity lacks the publish right for this pool:
  ...` (pool-link's permanent `not_authorized` refusal), and the stream ends
  (`pool_control_frames_total{frame="control_stream",result="rejected"}`); the
  tunnel keeps serving;
- is revalidated every `--pool-revalidation-interval-ms`, also while it
  drains: an expired credential takes no new requests and closes once idle
  within `--pool-expiry-close-grace-ms` (a draining tunnel: within
  `--pool-rotation-max-drain-ms` past the expiry); an identity or issuer that
  left trust closes the tunnel at once (its streams end with an error);
  narrowed rights close it once idle within 5 minutes; always with code 0 so
  the proxy redials with its current token.

## Pool View

Pool identity is the authenticated pool ID `<cluster>/<namespace>/<proxy
service account>` (D-SEC-05); it never comes from a frame.

- **Members.** Relay replicas with an accepted `poolHello`. They hold the
  pool's membership and lease and their reports; they serve nothing, so they
  have no registration.
- **Proxies.** Attached serving tunnels. Each proxy replica is one
  registration: `inference_server_id` = replica ID, `cluster_id` = pool ID,
  keyed by `(pool ID, replica ID)`, with its tunnel installed. The existing
  `cluster_snapshots` aggregation sums the proxy replicas into one cluster per
  pool (D-SG-07): one replica is never counted twice, and a proxy replica
  without a tunnel to this Stargate replica is never chosen, whatever the
  relays report.
- **Cluster IDs (D-SEC-05).** An authenticated pool's cluster ID is always its
  own pool ID, on every path. The registry refuses a registration whose
  principal is a pool and whose `cluster_id` is anything else, and the gRPC
  registration path replaces whatever `cluster_id` a projected Pylon sends with
  its pool ID. Legacy registrations cannot use `/` in a cluster ID.
- **Newest entry (D-PRL-04).** Per proxy replica, Stargate uses the entry with
  the newest `observedAtUnixMs` within freshness across the pool's relay
  replicas, whole; fields of two reports are never mixed. On equal times (the
  same proxy sample) a current member's entry wins over a departed relay's.
- **Incarnations (D-SG-08).** The entry's incarnation against the live
  tunnel's: equal, or none, uses the entry; lower (an earlier process) is
  ignored; higher (the tunnel belongs to a process that is going away) keeps
  that tunnel out of routing until the new process's tunnel arrives.
- **Freshness (D-SG-07, D-PRL-03).** A value's age runs from the later of its
  own group time (status and admission; stats) and the entry's newest time; an
  entry without a time is stale. A value older than
  `--pool-state-freshness-ms` is missing, never zero. A relay replica whose
  control stream ended leaves its last report behind until it is stale, so its
  values age out rather than drop.
- **Readiness (D-SG-09, D-PRL-09, D-SG-23).** From the relay's fresh
  pool-wide status and the proxy's own fresh status for a model: inactive on
  either side blocks the proxy replica; the proxy's own draining (SIGTERM)
  always blocks it, and the pool's other replicas take its continuing turns;
  a fresh pool-wide draining, which the relay reports in answer to this
  Stargate replica's `drain` (at the pool level only: every proxy entry keeps
  the proxy's own status), admits continuing turns, and only while this
  replica drains the pool; an absent pool-wide value does not block a proxy
  that reports active, so under a pool drain such a model follows the
  proxies' own status.
- **Reported proxies.** With a fresh entry of the tunnel's process, a model is
  offered when the entry lists it with a fresh status and fresh stats that
  carry `queue_size`, `queued_input_size` and `num_running_queries`; a model
  the entry does not list is not offered on that replica.
- **Unknown load (decided 2026-12-10).** A proxy replica without a usable entry
  (a new replica the relays have not reported yet, an entry that aged out
  during a relay outage, an entry of an earlier process) is routable with
  unknown load, unless a fresh pool-wide status blocks the model: zero
  counters, no capacity (`last_mean_input_tps` 0, no `max_input_tps`, so
  placement weighs the pool by the median, D-SG-12), no concurrency limit.
  Admission at the proxy stays final (RES-09).
- **Roster removal (decided 2026-12-10).** Unknown load applies only to a proxy
  replica no relay's roster has listed yet. The pool keeps the newest roster
  any relay replica sent (the last one received wins) and which replicas a
  roster ever listed (at most 1024 remembered). A listed replica that the
  newest roster no longer lists is not routed, even with a live tunnel: it
  left the proxy Service's serving endpoints (unready or terminating). During
  a relay outage the last roster stands; the pool's roster is forgotten when
  the pool leaves the view.
- **Stats (D-PRL-08, D-PRL-09).** Wire `ModelState` converts to pool-link
  `PoolShare` and through `PoolShare::to_legacy` into `ModelStats`. The engine
  values (KV capacity, use and free, max concurrency) come from the relay's
  fresh pool total, else from the decode role of a disaggregated pool, else
  from the proxy's own entry. Totals are complete or absent: a total without a
  time, or an aged-out one, is absent. The total's summed proxy accounting is
  not read: Stargate sums the proxies it routes to.
- **Lease (D-SG-08, D-PRL-09).** Held by the relay members and the attached
  proxies together. A relay outage alone does not remove a pool with live
  tunnels. When the last of both goes, the pool stays in the view for
  `--pool-lease-ms`, keeping its incarnation memory; a relay or proxy within
  the lease resumes it. Then it expires (`pool_lease_expiries_total`).
- **Withdraw.** Ends at once, with no lease, every member announcing the
  withdrawn declaration (its generation or lower, or none), and leaves a
  tombstone (see [Withdrawal fence](#withdrawal-fence-d-prl-02)). When no
  member remains, the pool leaves the view and its proxies are detached
  (tunnels stay open, unrouted).
- **Drains (D-SG-23).** Drains are managed top-down: with
  `--drain-configmaps` set, Stargate list-watches two ConfigMaps (the managed
  and the break-glass set), where each data key `<name>.yaml` is one drain entry
  with a selector, an optional deadline and an optional end time; the pool view
  evaluates each pool's drain from its last known attributes (the principal's
  cluster and region, the routing key, the pool's models), also while it has no
  member, and publishes it to every attached proxy's registration
  (`RoutedClusterSnapshot::drain_deadline`). Every placement path applies it: a
  draining pool takes no new conversation, and only a continuing turn reaches it
  until the deadline; at the deadline every proxy stops being offered. Each
  relay control session sends the pool's drain in a `drain` frame; the relay
  reports the pool's active models draining at the pool level (to this
  Stargate replica only), and proxies need no drain frame. Drain completion reads the attached proxies'
  running requests from the relays' entries. The entry schema, flags, metrics
  and readiness gate are in [L2 top-down drains](l2-drains.md).
- **One path per pool (D-SG-30).** A pool with live gRPC registrations cannot
  join through the control stream, and a pool in the view (members, attached
  proxies or lease) cannot register over gRPC. A v1 handshake never attaches a
  tunnel to a proxy backend's registration. Legacy Pylons are unaffected.
- **Coverage (D-DSC-05).** Each relay member's `connectedStargates` is recorded;
  the union size per pool is the `pool_coverage_stargates` gauge. Listed
  replicas a pool has not reached within `--pool-coverage-grace-ms` are reported
  as `pool_coverage_missing_stargates` and in `/debug/state`
  ([replica discovery](replica-discovery.md#coverage-d-dsc-05)). A pool whose
  relay members and proxies' serving tunnels on the replica disagree for longer
  than the grace plus one lease is reported as
  `pool_coverage_split{pool_id, kind}`
  ([announcement and tunnels](replica-discovery.md#announcement-and-tunnels)).

## Withdrawal Fence (D-PRL-02)

A pool declaration is deleted once, but its relay replicas see the deletion at
different times (a mounted file updates per pod). Without a fence, the first
replica's `withdraw` removes the pool and a sibling that still sees the old
declaration announces it again within a heartbeat, so the pool serves until
the slowest replica sees the deletion. The fence (SDD D-PRL-02, D-SG-08) keys
on the declaration generation, which the deployment mechanism stamps on every
declaration and raises whenever it is created or replaced (the owning
resource's creation time in milliseconds: opaque and rising).

When a relay session of pool P sends `withdraw`, Stargate keeps a tombstone
(P, N, withdrawn at), where N is the highest of the generation in the
`withdraw`, the one the sending replica announced (if it is a member), and the
generation of a tombstone P already holds. The pool is always the session's
authenticated pool; the frame names none.

Stargate records each member's announced generation on every `poolHello`. The
withdrawal ends every member announcing N or lower, or no generation (a
withdrawal without a generation ends only the members announcing none). A
member that already announces a higher generation stays: it read a recreated
declaration before a slower sibling read the deletion of the old one. When no
member remains, P leaves the view (incarnations remembered for one lease).

While the tombstone is held:

| `poolHello` for P announces | Tombstone generation N | Result |
| --- | --- | --- |
| generation N or lower | N | refused: `pool withdrawn at generation N` |
| no generation | N | refused: `pool withdrawn at generation N` |
| generation higher than N | N | admitted; the tombstone stays |
| a generation | none | admitted; the tombstone stays |
| no generation, process started before the withdrawal | none | refused: `pool withdrawn without a generation after this replica started` |
| no generation, process started at or after the withdrawal | none | admitted; the tombstone stays |

The tombstone is a floor. Admitting a recreated declaration (a higher
generation) does not drop it, so a sibling still at the withdrawn generation
stays refused for the rest of the hold, also after the recreated pool rejoined.
Admission only reads the tombstone: an admission that passes the fence but
fails a later check (a stale incarnation, a routing key conflict) leaves the
fence as it was.

The process start time comes from the replica's incarnation (start time in
Unix milliseconds, shifted left 16 bits) and is compared with Stargate's clock
at the withdrawal, so clock skew between a pod and Stargate shifts the line by
the skew.

Every fence refusal starts with `pool withdrawn`. A pool relay treats it as
permanent for the declaration it announced: it stops announcing that
declaration and announces again when it reads a declaration with a higher
generation (or, without generations, after a restart).

Other rules:

- A later `withdraw` of the same pool replaces its tombstone, keeping the
  higher generation, so the table holds at most one tombstone per pool and its
  size is bounded by the pools the issuer registry admits.
- A tombstone is held for `--pool-withdraw-tombstone-ms` (default 10 minutes,
  longer than the slowest delivery of a deletion), then dropped. Each held
  tombstone has one expiry task; a later `withdraw` of the pool aborts the
  replaced tombstone's task, so a pool that cycles between a recreated
  declaration and a `withdraw` never accumulates timers.
- `withdraw` is applied whether or not the sending session is a member (only
  a relay identity holds a control stream at all). A relay replica whose
  stream to a Stargate replica is not a member at that moment (it just
  redialed and its declaration is already gone, or the pool is in its lease
  there) still fences that replica.
- Tombstones are in memory, per Stargate replica, and not shared. Every pool
  relay replica sends `withdraw` on every control stream it holds, so the
  withdrawal reaches every Stargate replica the pool connects to, and each
  fences itself. A restarted or newly scaled-out Stargate replica holds no
  tombstone. What covers it is the relay-side rule that a `pool withdrawn`
  refusal from any Stargate replica becomes a local withdraw, which the relay
  sends on every control stream: a stale sibling admitted by the new replica
  is refused by a replica that still holds the tombstone, and then withdraws
  from the new one too. If every Stargate replica restarted within the hold,
  nothing fences the pool until each sibling reads the deletion itself.
- Generation-less declarations need a pod restart to come back within the
  hold. Without a generation nothing orders a recreated declaration after the
  deleted one, so processes that started before the withdrawal stay refused
  for the whole hold (10 minutes by default); only a restarted process (a
  newer incarnation) is admitted. Stamp declarations with a generation to
  rejoin without a restart.
- The registration stream cannot show a newer declaration: a projected pool
  (its pool ID comes from its token) is refused there while its tombstone is
  held (`pool withdrawn at generation N`, or `pool withdrawn without a
  generation`), also after a recreated declaration rejoined over the control
  stream. Legacy registrations (worker tokens) carry no pool ID and are never
  fenced.
- After a withdraw, the replica's incarnation memory is also kept for one lease
  (`stale incarnation`), independently of the tombstone.
- A relay session whose pool was withdrawn stays open for one lease; if no
  `poolHello` is accepted by then, Stargate closes the connection.
- A withdrawn pool's proxies keep their serving tunnels; they are not routed
  until a relay announces the pool again (a recreated declaration), when they
  attach again without redialing.

## Token Refresh and Revalidation (D-SEC-03)

Both sessions revalidate their principal every
`--pool-revalidation-interval-ms`, like v1 tunnels.

A relay's `tokenRefresh` keeps its connection alive across token rotation.
Stargate verifies the new token for a tunnel (`AuthPurpose::Tunnel`):

- It authenticates the same pool ID and routing key, as a relay identity (the
  same `publishes_for` mapping), with at least the current rights: it becomes
  the session's credential, so the expiry the revalidation checks moves
  forward and the expiry close does not fire. Its declared models filter the
  member's models at once (D-SEC-07).
- It authenticates another pool, another routing key, no pool, fewer rights or
  no relay mapping: the session's credential is revoked. The frame is refused,
  the member leaves, and the connection closes. The old rights are never kept.
- It does not verify (for example a malformed token): the frame is refused
  (`token refresh refused: <reason>`), the current credential stays and is
  revalidated at once, so a trust change on the identity (a withdrawn
  `publish` right or mapping) still ends the member.

A proxy has no control stream, so it sends no `tokenRefresh`. It rotates its
tunnels make-before-break instead (SDD D-SEC-03, see Serving Tunnels): pool-link
reads the token file every 10 s (Pylon `--l2-token-rotation-check-ms`) and, on
a new token, dials a second tunnel; Stargate drains the older one. A tunnel
whose token expires without a newer one (rotation off, or an older proxy)
takes no new requests and closes once idle within
`--pool-expiry-close-grace-ms`, and the proxy redials with its current token
file. When revalidation finds the identity or issuer left trust, the tunnel
closes at once; narrowed rights close it once idle within 5 minutes. Token
contents are never logged.

## Graceful Shutdown (D-SG-21)

When Stargate starts draining, it first marks itself `DRAINING` in
WatchStargates ([replica discovery](replica-discovery.md#graceful-shutdown-d-sg-21)).
Then:

- every relay control session sends `goAway` with `drainDeadlineUnixMs` = now +
  the goAway drain (`--pool-go-away-drain-ms`, default five sixths of
  `--shutdown-drain-timeout-ms`, so 25 s, and always at least 250 ms below it),
  leaves the pool, and closes the relay's connection with
  `StreamStopCode::GoAway` (3) once the relay closed it or at the deadline; a
  relay connection whose control stream was not accepted yet closes at once
  with the same code;
- every proxy's serving tunnel removes its routes (no new requests), lets its
  in-flight requests finish, and closes with `StreamStopCode::GoAway` once no
  request is in flight, or at the deadline. A protocol 4 proxy reads that code
  as Stargate's go-away (pool-link `client::is_go_away_close`) and does not
  redial the replica unless the replica list shows it back.

The goAway drain is shorter than the process shutdown budget, so a tunnel with
a request still in flight closes with GoAway before the process exits. The
listener waits for the sessions (the goAway drain plus 250 ms) before it closes
the remaining connections (v1 tunnels), also with the GoAway code; released v1
Pylons read no close code.

Through `stargate-k8s-router` the close code still reaches the proxy. The
router terminates each tunnel's QUIC connection (TLS included) and dials the
Stargate pod over a separate one, so it copies an application close from
either connection to the other: the proxy's connection closes with
`StreamStopCode::GoAway` and Stargate's reason. When the router loses a leg
for any other reason (idle timeout, transport error) or shuts down itself, it
closes the other leg with code 0, which a proxy reads as a lost tunnel and
redials ([tunnel transports](tunnel-transports.md#kubernetes);
`crates/stargate-forwarding`, `RELAY_LEG_LOST_CLOSE_CODE`).

## Command-Line Options

| Option | Environment variable | Default | Effect |
| --- | --- | --- | --- |
| `--pool-lease-ms` | `STARGATE_POOL_LEASE_MS` | `30000` | Lease after a pool's last relay control stream and last proxy tunnel close; announced as `leaseMs`; `1` to `4294967295` |
| `--pool-state-freshness-ms` | `STARGATE_POOL_STATE_FRESHNESS_MS` | `5000` | Freshness window per reported value; must exceed the heartbeat |
| `--pool-heartbeat-ms` | `STARGATE_POOL_HEARTBEAT_MS` | `1000` | Relay state heartbeat interval announced as `heartbeatMs`; `1` to `4294967295` |
| `--pool-go-away-drain-ms` | `STARGATE_POOL_GO_AWAY_DRAIN_MS` | five sixths of `--shutdown-drain-timeout-ms`, capped at that budget less 250 ms | Drain announced in `goAway` and the longest time a serving tunnel keeps in-flight requests on shutdown; must be at least 250 ms (the listener's slack) below `--shutdown-drain-timeout-ms` |
| `--pool-withdraw-tombstone-ms` | `STARGATE_POOL_WITHDRAW_TOMBSTONE_MS` | `600000` | How long a withdrawal tombstone fences the withdrawn declaration |
| `--pool-rotation-max-drain-ms` | `STARGATE_POOL_ROTATION_MAX_DRAIN_MS` | `1800000` | Maximum drain time of a proxy's older serving tunnel after a token rotation, past the expiry of the token it presented (SDD D-SEC-03); used up to 0.6 of that token's lifetime (a warning is logged once when it is cut) |
| `--drain-configmaps` | `STARGATE_DRAIN_CONFIGMAPS` | unset (drains off) | The managed and break-glass drain ConfigMaps, comma-separated |
| `--drains-namespace` | `STARGATE_DRAINS_NAMESPACE` | `--pod-namespace` | Namespace of the drain ConfigMaps |
| `--drain-breakglass-max-ms` | `STARGATE_DRAIN_BREAKGLASS_MAX_MS` | `14400000` | Longest a break-glass entry may last after this replica first saw it |
| `--drain-sync-alert-ms` | `STARGATE_DRAIN_SYNC_ALERT_MS` | `60000` | After this long without a first read of both ConfigMaps, log at error and set `l2_drain_sync_overdue` |

The default drain grace (5 minutes from this replica's first match of a pool by
an entry without a deadline) is a constant
(`PoolControlConfig::DEFAULT_DRAIN_DEADLINE`).

## Metrics

| Metric | Type | Labels | Meaning |
| --- | --- | --- | --- |
| `stargate_pool_control_frames_total` | Counter | `frame`, `result` | Relay frames by type (`pool_hello`, `pool_state`, `state_update` (always refused), `withdraw`, `token_refresh`, `unexpected`, `undecodable`) and result (`applied`, `stale`, `rejected`, `error`); `frame="control_stream"` with `rejected`: a control stream a proxy's serve-only tunnel opened; also `frame="go_away"` with `sent` or `error`, and `frame="drain"` with `sent`, `error`, or `rejected` (a relay sent one) |
| `stargate_pool_control_ignored_models_total` | Counter | `pool_id`, `reason` | `undeclared`: announced models outside the namespace's declaration; `unannounced`: `poolState` entries (proxy models or pool-level models) for models the relay did not announce |
| `stargate_pool_members` | Gauge | `pool_id` | Relay replicas holding an accepted control stream; `0` during a relay outage or the lease; removed when the pool leaves the view |
| `stargate_pool_lease_expiries_total` | Counter | `pool_id` | Pools removed because their lease expired |
| `stargate_pool_coverage_stargates` | Gauge | `pool_id` | Distinct Stargate replicas the pool's relay members report reaching |
| `stargate_pool_coverage_missing_stargates` | Gauge | `pool_id` | Listed Stargate replicas the pool has not reached within the coverage grace |
| `stargate_pool_coverage_split` | Gauge | `pool_id`, `kind` | Relay members and proxies' serving tunnels disagree for longer than the split grace ([coverage](replica-discovery.md#announcement-and-tunnels)) |
| `stargate_pool_withdraw_tombstones` | Gauge | none | Withdrawal tombstones held by this replica (one per pool withdrawn within the hold, also when a recreated declaration rejoined) |
| `stargate_l2_drain_entries` | Gauge | `source`, `state` | Drain entries by source (`managed`, `breakglass`) and state (`in_force`, `expired`, `invalid`) |
| `stargate_l2_pools_draining` | Gauge | none | Pools in the view that a drain entry in force selects |
| `stargate_l2_models_without_capacity` | Gauge | none | Models whose every pool held by a relay member or an attached proxy drains |
| `stargate_l2_drain_watch_errors_total` | Counter | `source` | Watch errors on a drain ConfigMap; the last set stays |
| `stargate_l2_drain_last_sync_timestamp_seconds` | Gauge | `source` | Last successful list, watch event or bookmark of a drain ConfigMap (see [L2 top-down drains](l2-drains.md)) |
| `stargate_l2_drain_gate_refusals_total` | Counter | none | Inference requests answered `503 drains_not_synced` before the drain set was read and applied to every pool |
| `stargate_l2_drain_synced`, `stargate_l2_drain_sync_overdue` | Gauge | none | Both ConfigMaps read (the readiness gate); first read later than `--drain-sync-alert-ms` |
| `stargate_pool_withdraw_refusals_total` | Counter | `reason` | Announcements and registrations a tombstone refused: `generation`, `incarnation`, `registration_stream` |

Pool IDs are bounded by the issuer registry. The per-pool gauges are removed
when a pool leaves the view; the per-pool counters keep their totals for the
life of the process. The operator read API's pool series (`l2_pool_*`) are in
[operator read API](operator-read-api.md).

## What a Pool Relay Must Send

For a pool to become routable on a Stargate replica, a relay replica of it
(pool-link `relay::Relay` over a `client::TunnelClient` with the relay as its
control hook and `relay::NoRequests` as its handler; Dynamo relay and Pylon
relay binaries) must:

1. Dial the reverse listener over raw QUIC (no ALPN), with a projected
   service-account token (audience `stargate`) of the relay's account, whose
   registry entry holds `publish` and `publishes_for: <proxy service
   account>`; the namespace declares exactly one routing key and the models
   the pool serves.
2. Send the handshake with `protocolVersion` 4, `authToken`, `replicaId` (the
   relay pod's UID; also in `inferenceServerId`) and `incarnation` from
   `new_incarnation_for_process_start` (never 0). Use `leaseMs` and
   `heartbeatMs` from the ack.
3. Open the control stream and send `poolHello` within the connect timeout:
   the handshake's `replicaId` and `incarnation`, a revision, `backendKind`
   (`dynamo` or `openai_http`), declared `features`, the bound `routingKey`
   (none for unscoped), `models`, optional `weight`, `connectedStargates`, and
   `declarationGeneration` (D-PRL-02). `desiredState` and
   `drainDeadlineUnixMs` are deprecated and ignored.
4. On an ack with `joined`, send the full state at once: the roster and every
   proxy replica's whole entry and every model's pool-level state. Send the
   full state again at least every 30 s, and changes as they happen (whole
   proxy entries; time-only entries to advance an idle proxy's time), with at
   least one frame per `heartbeatMs`. Stamp every entry with its own times; a
   total or role without a time is absent.
5. Read every `ack`; a `rejectedReason` means the frame was not applied. After
   `not a member`, send `poolHello` (and, on `joined`, the full state).
6. Send `poolHello` again whenever an announced field changes (models, routing
   key, connected Stargates, declaration generation).
7. Send `tokenRefresh` with the rotated token before the current one expires.
8. On `drain` (not acked; never send one), report the pool's active models as
   draining on that stream only. Stargate enforces the drain.
9. Send `withdraw` only when the pool declaration is deleted, with its
   generation, on every control stream, member or not. Treat a `poolHello`
   refusal that starts with `pool withdrawn` as permanent for that
   declaration. A relay replica's own shutdown finishes its streams and sends
   neither `withdraw` nor a draining report: the other relay replicas and the
   proxies' tunnels keep the pool.
10. On `goAway`, stop and let the replica list decide whether to dial that
    replica again.

## What a Pool Proxy Must Do

A pool proxy replica (Pylon, the Dynamo frontend; pool-link `client` and
`feed`) opens no control stream:

1. Dial the reverse listener with `protocolVersion` 4 and a projected token
   whose identity holds `serve` (no `publishes_for`); `replicaId` is the pod
   UID, exactly what its feed server reports.
2. Serve the request streams Stargate opens. The tunnel is routed only once
   the pool's relay announced the pool, and only while the relay's newest
   roster lists the proxy (once listed).
3. Publish its accounting on its feed port (`feed::FeedServer`) for the relay;
   on SIGTERM report draining there first, then drain the tunnels.
4. Treat a close with `StreamStopCode::GoAway` as Stargate's go-away (do not
   redial until the replica list shows the replica again).
5. After a restart, use the new incarnation; a lower one is refused.
6. When the token file rotates, dial a second tunnel with the new token and
   the same replica ID and incarnation, and keep serving the older one until
   Stargate closes it (with code 0); never hold more than two per Stargate
   replica (pool-link `client::ReplicaTunnel::run`, SDD D-SEC-03).

## Design Notes and Deviations

- Withdrawal fence (D-PRL-02): the tombstone is a floor for its whole hold. A
  recreated declaration (a higher generation) rejoins at once, but a sibling
  relay still at the withdrawn generation stays refused, so it cannot rejoin
  and then knock the recreated pool out when it later reads the deletion.
  Without generations, processes that started before the withdrawal stay
  refused for the whole hold, also after a declaration with a generation
  rejoined.
- Withdrawal by generation (D-SG-08, D-PRL-02): a `withdraw` ends the members
  announcing the withdrawn generation or lower (or none); members that already
  announce a newer declaration stay. When every member announces the same
  declaration, as in a plain deletion, this is the whole pool.
- Revisions are compared per control stream; across streams of one relay
  replica the newest accepted `poolHello` supersedes (same or higher
  incarnation).
- `joined` is set on every hello that admits a member, because a member always
  starts without state here (the superseded stream's report is not carried
  over); the relay's full state follows at once.
- Unknown load (D-SG-07, D-PRL-09): a proxy without a usable relay entry is
  offered with zero counters and no capacity, not withheld. This replaces the
  protocol 2 and 3 rule that withheld a replica whose share went stale: with
  the separate relay, values age out during a relay outage while the tunnels
  keep the pool, and the SDD asks for the policies' fallback then. Admission
  at the proxy stays final. A fresh entry still decides: a model it does not
  list, or lists without fresh load counters or a fresh active status, is not
  offered on that replica.
- Readiness combining (D-PRL-09, D-SG-23): pool-link's relay answers a
  `drain` at the pool level only, so a proxy entry's `draining` is always the
  proxy's own shutdown and never the answer to this replica's drain. A relay
  built before that change also marked every proxy entry `draining`; with it,
  a pool drain blocks every proxy (no continuing turns) until the relay is
  updated.
- Newest roster (D-PRL-09): "newest" across relay replicas is by receipt at
  this Stargate replica (rosters carry no time of their own); a relay that
  lags behind the EndpointSlices can relist a dropped replica until the next
  roster from a relay that sees the change.
- The pool total's summed proxy accounting is not read: Stargate sums the
  proxy replicas it routes to (D-SG-07). A proxy without a tunnel here still
  loads the pool's engines; that reaches placement only through the total's
  engine values (KV use).
- Drain completion and capacity read the proxies attached here, as before
  (each Stargate replica shows its own view).
- The handshake still binds one routing key per namespace, so a `poolHello`
  cannot pick among several declared keys yet.
- Freshness compares the proxy's sample times with Stargate's wall clock;
  clock skew counts against freshness, and future times count as the receipt
  time.
- A pool's incarnation memory (relay and proxy replicas) outlives the pool by
  one lease, so a zombie process of a restarted pod cannot rejoin right after a
  withdraw or a lease expiry.
- Proxies cannot refresh their token in band (no control stream): they rotate
  make-before-break, and Stargate drains the older tunnel (D-SEC-03). The SDD's
  maximum drain time past the old token's expiry applies to that older tunnel
  (here at most 0.6 of the token's lifetime); a tunnel that expires without a
  newer one keeps the POC-state expiry close grace, so a proxy that does not
  rotate redials promptly.
- When the newer tunnel of a rotation ends first (for example a network
  loss), the replica's registration ends with it and the older tunnel drains
  unrouted; the replica is routable on this Stargate replica again when the
  proxy dials its next tunnel, which attaches anew without ending the drain.
- Compatibility: protocols 2 and 3 are refused (no mixed-version support is
  needed for L2 tunnels; RELAY.md, SDD 0.69). The legacy v1 registration path
  (PSA-13) is unchanged.

## Not Covered Yet

- D-SG-23: drain completion (zero in-flight requests on every attached proxy,
  or the deadline) is reported per pool in `/debug/state` only, not as a
  metric. A pool past its deadline stays draining, with no routes, until its
  entry is removed or ends.
- Admission state and ramp weight in placement (the snapshot carries only the
  drain; `provisional_admission` and `pool_ramp_weight` are unchanged).
- Feature gating per model (D-SG-24) in the D-SG-09 eligibility filter.
- WebTransport and HTTP/3 tunnels on the protocol 4 path.
