# Pool Control Stream and Pool View

This page describes how Stargate accepts the L2 tunnel handshake v2 and the pool
control stream, and how the control stream feeds the pool view that routing
reads. It is the Stargate side only; the pool side (Pylon and the Dynamo
frontend, through pool-link's tunnel client and relay role) is listed under
[What a pool proxy must send](#what-a-pool-proxy-must-send).

Design items (L2 SDD): D-API-04 and D-API-05 (SDD 3.8); D-SG-07, D-SG-08,
D-SG-19, D-SG-21 (SDD 3.3); D-SG-23, D-SG-30 (SDD 3.4); D-PXY-06 (SDD 3.5);
D-DEP-17 (SDD 5); D-PRL-01, D-PRL-02, D-PRL-03, D-PRL-04, D-PRL-08 (SDD 3.6); D-DSC-05 (SDD 3.7); D-SEC-03 (server
side), D-SEC-05, D-SEC-07 (SDD 4.7). Requirements: SRD PXY-01, SVC-04, PRL-01,
PRL-02, PRL-03, PRL-04, PRL-06, DSC-04, DSC-05, DSC-06, DSC-07, DSC-11,
DSC-12, DSC-14, SEL-04, SEL-13, RES-08, RES-09, RES-12, MDL-07, MDL-20, SLO-07,
PSA-02, PSA-06, PSA-08 to PSA-11, OBS-11.

## Source Checked

- `crates/stargate/src/tunnel/reverse/handshake.rs`: v1 and v2 handshake,
  `accept_v2_handshake`
- `crates/stargate/src/tunnel/reverse/control.rs`: `run_control_session`,
  `PoolControlConfig`, frame handling, token refresh, `goAway`
- `crates/stargate/src/tunnel/reverse/control/share.rs`: `ReplicaShares`
  (replace-per-model state, freshness, mapping to `ModelStats`)
- `crates/stargate/src/drains.rs` and `drains/`: the drain set (entries,
  watchers, effective set, `/debug/state` `drains`); the contract is
  [L2 top-down drains](l2-drains.md)
- `crates/stargate/src/routing_state/pool_view.rs`: `PoolView` (members,
  incarnations, leases, withdraw and its tombstones, drains, coverage)
- `crates/stargate/src/routing_state/registration.rs`: `RegistrationSource`
  (one membership path per pool), `PoolDrainDeadline`
- `crates/stargate/src/load_balancer/first_turn_rendezvous.rs`:
  `pool_drain_state` reads `RoutedClusterSnapshot::drain_deadline`
- Wire types: pool-link `wire::control` and `wire::protocol` (re-exported by
  `stargate-protocol`), `state::PoolShare`, `names`

## Handshake

The reverse listener reads the capnp handshake on the first bidirectional
stream, as before. What happens next depends on the client:

| Client | Condition | Result |
| --- | --- | --- |
| v1 (`protocolVersion` 0 or 1) | any | Unchanged v1 path: attaches to the gRPC registration of the same principal; v1 ack (`accepted`, `reason`, every v2 field at its default) |
| v2 | `replicaId` missing or empty, or `incarnation` 0 | NACK with the validation message |
| v2 | projected pool identity, raw QUIC | v2 path below |
| v2 | legacy worker token, development open authenticator, or HTTP/3 tunnel | Served as v1 (needs a gRPC registration); the ack's `protocolVersion` is 0 |

v2 path:

1. Authenticate with the `serve` right (as v1).
2. Refuse `stale incarnation: ...` when the pool view has seen a higher
   incarnation for this replica ID of this pool (D-SG-08).
3. Refuse `pool registers over the registration stream` when the pool has live
   gRPC registrations (D-SG-30).
4. Ack with `accepted`, `protocolVersion` (the lower of the offer and 3),
   `stargateId` (`--stargate-id`), `leaseMs` (`--pool-lease-ms`) and
   `heartbeatMs` (`--pool-heartbeat-ms`).
5. Wait up to `--quic-connect-timeout-ms` for the control stream (the next
   bidirectional stream the client opens). Without it the tunnel is closed.
6. Close the tunnel when no `poolHello` is accepted within
   `--quic-connect-timeout-ms` of opening it. A session that stops being a
   member because its pool was withdrawn gets one lease to send a new
   `poolHello`. A `withdraw` from a session that is not a member does not
   extend its deadline.

A v2 tunnel needs no gRPC registration. It receives requests only while its
replica is a member, that is after an accepted `poolHello`.

## Control Stream Frames

Every proxy frame gets an `ack` with `acceptedRevision` (the highest revision
applied on this stream) and, when the frame was refused, `rejectedReason`. The
stream stays open after a refused frame. A frame that does not decode (size
cap, per-list limits, unknown union member) ends the stream.

| Frame | Not a member | Member |
| --- | --- | --- |
| `poolHello` | validated, fenced by a withdrawal tombstone, then admitted | newer revision: replaces the announcement; otherwise acked without being applied |
| `stateUpdate` | refused (`not a member: send poolHello first`) | needs the `publish` right; newer revision, or the same revision with no entries (a heartbeat): applied; otherwise acked without being applied |
| `withdraw` | needs the `publish` right; applied as for a member: records the tombstone, ends the members it covers, and removes a leased pool | needs the `publish` right; every member announcing the withdrawn generation or lower, or none, leaves at once (this one included); members announcing a higher generation stay; the pool leaves the view when none remain; a tombstone fences the withdrawn declaration |
| `tokenRefresh` | verified | verified |
| `ack`, `goAway`, `drain` | refused (Stargate sends them; counted as `frame="unexpected"`, or `frame="drain"` for `drain`) | refused |

Stargate sends three frames of its own: the `ack` of each proxy frame, `goAway`
on shutdown, and `drain` (protocol version 3 and later only, not acked): the
pool's drain right after the ack of the hello that makes the session a member,
then on every change of its state, deadline or entry names (see Drains below).
A peer that negotiated version 2 gets no `drain` frame; its pool still drains in
placement.

`poolHello` validation (D-PRL-01, D-SEC-05, D-SEC-07, D-PRL-07):

- `replicaId` and `incarnation` equal the handshake's;
- the identity holds the `publish` right (refusals count in
  `auth_refusals_total{reason="missing_right"}`);
- `routingKey` equals the routing key the handshake bound (the namespace's single
  declared key);
- `backendKind` is a pool-link backend kind;
- unknown feature names are logged once and ignored;
- models the namespace does not declare are dropped and counted
  (`reason="undeclared"`); the rest are the replica's announced models.

A later `poolHello` that no longer lists a model removes that replica's state for
it at once.

`stateUpdate` (D-PRL-03): each entry replaces that model's state for this
replica; models not listed keep their state; entries for models the replica has
not announced (or that were dropped as undeclared) are ignored and counted
(`reason="unannounced"`).

## Pool View

Pool identity is the authenticated pool ID `<cluster>/<namespace>/<service
account>` (D-SEC-05); it never comes from a frame.

- **Member.** A replica with an accepted `poolHello`. Each member is one
  registration: `inference_server_id` = replica ID, `cluster_id` = pool ID,
  keyed by `(pool ID, replica ID)`. Its tunnel is installed into that
  registration. The existing `cluster_snapshots` aggregation sums the members'
  shares into one cluster per pool (D-SG-07, D-PRL-04): one replica is never
  counted twice.
- **Cluster IDs (D-SEC-05).** An authenticated pool's cluster ID is always its
  own pool ID, on every path. The registry refuses a registration whose
  principal is a pool and whose `cluster_id` is anything else, and the gRPC
  registration path replaces whatever `cluster_id` a projected Pylon sends with
  its pool ID (logged once and ignored, as before). Legacy registrations cannot
  use `/` in a cluster ID. So no principal can occupy, or block, another pool's
  cluster.
- **Stats.** Wire `ModelState` converts to pool-link `PoolShare` and through
  `PoolShare::to_legacy` into the `ModelStats` the load balancers read
  (D-PRL-08). Unknown optional fields take their existing "not reported" value.
- **Freshness (D-SG-07).** Status and admission, and stats, each have an
  observation time: the entry's own, else the update's `observedAtUnixMs`, else
  the receipt time. A group older than `--pool-state-freshness-ms` is missing.
  Every update refreshes the models it does not list (heartbeat). A model whose
  status is stale or not `active`, whose stats are stale, or whose
  `queue_size`, `queued_input_size` or `num_running_queries` are unknown, is not
  offered by that replica: stale is missing, never zero. The model stays
  registered (`503`, not `404`).
- **Incarnations (D-SG-08).** A `poolHello` from a replica ID that is already a
  member, with the same or a higher incarnation, supersedes the old member: its
  routes go first, then the new member's registration starts, and the old
  tunnel closes once idle. Admissions of one replica run one at a time, so with
  two connections of the same incarnation the later hello wins and neither is
  refused. A lower incarnation is refused, at the handshake and at admission,
  and still for one lease after the pool left the view (withdraw or lease
  expiry).
- **Lease (D-SG-08).** When a member's control stream or tunnel closes, its
  share goes at once. When the last member of a pool goes, the pool stays in the
  view for `--pool-lease-ms`, keeping its incarnation memory; a reconnect within
  the lease resumes it. Then it expires (`pool_lease_expiries_total`).
- **Withdraw.** Ends at once, with no lease, every member announcing the
  withdrawn declaration (its generation or lower, or none), and leaves a
  tombstone (see [Withdrawal fence](#withdrawal-fence-d-prl-02)). When no
  member remains, the pool leaves the view. Replicas that are still connected
  rejoin only with a new `poolHello` the tombstone admits.
- **Drains (D-SG-23).** Drains are managed top-down: with
  `--drain-configmaps` set, Stargate list-watches two ConfigMaps in its
  namespace (the managed set, then the break-glass set; the list is a quorum
  read, the watch asks for bookmarks), where each data key `<name>.yaml` is one
  drain entry with a selector (pool IDs, clusters, regions, models, routing
  keys), an optional deadline and an optional end time. A pool drains while any
  entry in force selects it, with the earliest deadline. An entry without a
  deadline gives each pool 5 minutes from when this replica first saw the entry
  select that pool, so a pool selected later (a selector edit, a model it adds)
  gets its own grace. `poolHello`'s `desiredState` and `drainDeadlineUnixMs`
  are ignored. The pool view evaluates each pool's drain from its last known
  attributes (the principal's cluster and region, the routing key, the union of
  the members' models): for one pool when its members announce, join or leave,
  and for every pool in one pass when the drain set changes or an end time
  passes (O(pools x entries) per change). A pool keeps its attributes and drain
  while it has no member, and they are remembered after it leaves the view, so
  a pool that comes back is drained before its first route. The drain is
  published to the pool's routing snapshots as
  `RoutedClusterSnapshot::drain_deadline`. Every placement path applies it: a
  draining pool takes no new conversation, from any algorithm or the fallback,
  and only a continuing turn (known to `first-turn-rendezvous` only; with another
  algorithm every request counts as new) reaches it until the deadline. At the
  deadline every member stops being offered. A replica that reports model status
  `draining` is offered only while its pool drains; on its own (for example on
  SIGTERM) it leaves the work to the pool's other replicas. Each control session
  sends the pool's drain to its proxy in a `drain` frame. With drains on,
  `/readyz` is `503` until both ConfigMaps were read once and the set was
  applied to every pool in the view, and inference requests sent to the
  replica directly meanwhile get `503` `drains_not_synced` before any routing
  (counted in `l2_drain_gate_refusals_total`); `/debug/state` lists
  the entries, every known pool with its attributes, drain, completion and
  capacity, and per model the share drained, under `drains`. With drains off,
  the pool view does no drain work. The entry schema, selector and deadline
  rules, flags, metrics and upgrade notes are in
  [L2 top-down drains](l2-drains.md); how the ConfigMaps are filled from git is
  in [L2 drains with GitLab and Argo CD](l2-drains-gitops.md).
- **One path per pool (D-SG-30).** A pool with live gRPC registrations cannot
  join through the control stream, and a pool in the view (members or lease)
  cannot register over gRPC. A v1 handshake never attaches a tunnel to a
  control-stream member's registration. Legacy Pylons are unaffected.
- **Coverage (D-DSC-05).** Each member's `connectedStargates` is recorded; the
  union size per pool is the `pool_coverage_stargates` gauge. Listed replicas
  (WatchStargates v2) a pool has not reached within `--pool-coverage-grace-ms`
  are reported as `pool_coverage_missing_stargates` and in `/debug/state`
  ([replica discovery](replica-discovery.md#coverage-d-dsc-05)). A pool whose
  members and open serving tunnels on the replica disagree for longer than the
  grace plus one lease is reported as `pool_coverage_split{pool_id, kind}`
  ([announcement and tunnels](replica-discovery.md#announcement-and-tunnels)).

## Withdrawal Fence (D-PRL-02)

A pool declaration is deleted once, but its replicas see the deletion at
different times (a mounted file updates per pod). Without a fence, the first
replica's `withdraw` removes the pool and a sibling that still sees the old
declaration announces it again within a heartbeat, so the pool serves until
the slowest replica sees the deletion. The fence (SDD D-PRL-02, D-SG-08) keys
on the declaration generation, which the deployment mechanism stamps on every
declaration and raises whenever it is created or replaced (the owning
resource's creation time in milliseconds: opaque and rising).

When a session of pool P sends `withdraw`, Stargate keeps a tombstone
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

Every fence refusal starts with `pool withdrawn`. A pool proxy treats it as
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
- `withdraw` is applied whether or not the sending session is a member, as
  long as its identity holds the `publish` right (otherwise it is refused with
  `identity lacks the publish right`). A proxy replica whose stream to a
  Stargate replica is not a member at that moment (it just redialed and its
  declaration is already gone, or the pool is in its lease there) still fences
  that replica.
- Tombstones are in memory, per Stargate replica, and not shared. Every pool
  proxy replica sends `withdraw` on every control stream it holds, so the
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
- A session whose pool was withdrawn stays open for one lease; if no
  `poolHello` is accepted by then, Stargate closes the tunnel.

## Token Refresh and Revalidation (D-SEC-03)

The control session revalidates its principal every
`--pool-revalidation-interval-ms`, like v1 tunnels. `tokenRefresh` is what
keeps a v2 connection alive across token rotation. Stargate verifies the new
token for the rights the session uses: `serve`, plus `publish` once the replica
is a member.

- It authenticates the same pool ID and routing key with at least the current
  rights: it becomes the session's credential, so the expiry the revalidation
  checks moves forward and the expiry close does not fire. Its declared models
  filter the member's models at once (D-SEC-07).
- It authenticates another pool, another routing key, no pool, or fewer rights:
  the session's credential is revoked. The frame is refused, the member's routes
  go at once, and the tunnel closes once idle, within 5 minutes. The old rights
  are never kept.
- It does not verify (for example a malformed token, or an identity that lost
  `publish`): the frame is refused (`token refresh refused: <reason>`), the
  current credential stays and is revalidated at once, so a trust change on the
  identity still ends the member.

When revalidation fails, the member's routes go at once and the tunnel closes
once idle, within `--pool-expiry-close-grace-ms` for expiry and 5 minutes for
revoked trust, as for v1 tunnels. Token contents are never logged.

## Graceful Shutdown (D-SG-21)

When Stargate starts draining, it first marks itself `DRAINING` in
WatchStargates ([replica discovery](replica-discovery.md#graceful-shutdown-d-sg-21)).
Then every control session sends `goAway` with
`drainDeadlineUnixMs` = now + the goAway drain (`--pool-go-away-drain-ms`,
default five sixths of `--shutdown-drain-timeout-ms`, so 25 s, and always at
least 250 ms below it), removes its
replica's routes (no new requests on the tunnel), and closes the tunnel with
`StreamStopCode::GoAway` (3) once no request is in flight, or at the deadline.
The goAway drain is shorter than the process shutdown budget, so a tunnel with
a request still in flight closes with GoAway before the process exits. The
listener waits for the control sessions (the goAway drain plus 250 ms) before
it closes the remaining (v1) tunnels.

## Command-Line Options

| Option | Environment variable | Default | Effect |
| --- | --- | --- | --- |
| `--pool-lease-ms` | `STARGATE_POOL_LEASE_MS` | `30000` | Lease after a pool's last control stream closes; announced as `leaseMs`; `1` to `4294967295` |
| `--pool-state-freshness-ms` | `STARGATE_POOL_STATE_FRESHNESS_MS` | `5000` | Freshness window per reported value; must exceed the heartbeat |
| `--pool-heartbeat-ms` | `STARGATE_POOL_HEARTBEAT_MS` | `1000` | `stateUpdate` heartbeat interval announced as `heartbeatMs`; `1` to `4294967295` |
| `--pool-go-away-drain-ms` | `STARGATE_POOL_GO_AWAY_DRAIN_MS` | five sixths of `--shutdown-drain-timeout-ms`, capped at that budget less 250 ms | Drain announced in `goAway` and the longest time a v2 tunnel keeps in-flight requests on shutdown; must be at least 250 ms (the listener's slack) below `--shutdown-drain-timeout-ms` |
| `--pool-withdraw-tombstone-ms` | `STARGATE_POOL_WITHDRAW_TOMBSTONE_MS` | `600000` | How long a withdrawal tombstone fences the withdrawn declaration |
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
| `stargate_pool_control_frames_total` | Counter | `frame`, `result` | Proxy frames by type (`pool_hello`, `state_update`, `withdraw`, `token_refresh`, `unexpected`, `undecodable`) and result (`applied`, `stale`, `rejected`, `error`); also `frame="go_away"` with `sent` or `error`, and `frame="drain"` with `sent`, `error`, or `rejected` (a proxy sent one) |
| `stargate_pool_control_ignored_models_total` | Counter | `pool_id`, `reason` | `undeclared`: announced models outside the namespace's declaration; `unannounced`: state entries for models the replica did not announce |
| `stargate_pool_members` | Gauge | `pool_id` | Replicas holding an accepted control stream; `0` during the lease; removed when the pool leaves the view |
| `stargate_pool_lease_expiries_total` | Counter | `pool_id` | Pools removed because their lease expired |
| `stargate_pool_coverage_stargates` | Gauge | `pool_id` | Distinct Stargate replicas the pool's members report reaching |
| `stargate_pool_coverage_missing_stargates` | Gauge | `pool_id` | Listed Stargate replicas the pool has not reached within the coverage grace |
| `stargate_pool_withdraw_tombstones` | Gauge | none | Withdrawal tombstones held by this replica (one per pool withdrawn within the hold, also when a recreated declaration rejoined) |
| `stargate_l2_drain_entries` | Gauge | `source`, `state` | Drain entries by source (`managed`, `breakglass`) and state (`in_force`, `expired`, `invalid`) |
| `stargate_l2_pools_draining` | Gauge | none | Pools in the view that a drain entry in force selects |
| `stargate_l2_models_without_capacity` | Gauge | none | Models whose every pool in the view drains |
| `stargate_l2_drain_watch_errors_total` | Counter | `source` | Watch errors on a drain ConfigMap; the last set stays |
| `stargate_l2_drain_last_sync_timestamp_seconds` | Gauge | `source` | Last successful list, watch event or bookmark of a drain ConfigMap, or a watch call that ended cleanly after delivering something or running at least 145 s (a call that ends sooner with nothing is an error and backs off); moves while the ConfigMap does not change, so it can back a staleness alert, with a threshold above the 290 s watch call (10 minutes is safe) |
| `stargate_l2_drain_gate_refusals_total` | Counter | none | Inference requests answered `503 drains_not_synced` before the drain set was read and applied to every pool |
| `stargate_l2_drain_synced`, `stargate_l2_drain_sync_overdue` | Gauge | none | Both ConfigMaps read (the readiness gate); first read later than `--drain-sync-alert-ms` |
| `stargate_pool_withdraw_refusals_total` | Counter | `reason` | Announcements and registrations a tombstone refused: `generation` (at or below the withdrawn generation, or without one after a withdrawal with one), `incarnation` (no generation, process started before the withdrawal), `registration_stream` (gRPC registration of a withdrawn pool) |

Pool IDs are bounded by the issuer registry. The per-pool gauges are removed
when a pool leaves the view; the per-pool counters keep their totals for the
life of the process.

## What a Pool Proxy Must Send

For a pool proxy replica (Pylon or the Dynamo frontend, with pool-link's tunnel
client and relay role) to become routable on a Stargate replica (Pylon's
implementation: [Pylon pool path](pylon-pool-path.md)):

1. Dial the reverse listener over raw QUIC (no ALPN), with a projected
   service-account token whose identity holds `serve` and `publish` and whose
   namespace declares exactly one routing key and the models it serves.
2. Send the handshake with `protocolVersion` 3 (2 still works, without `drain`
   frames), `authToken`, `replicaId` (pod
   UID; also in `inferenceServerId`) and `incarnation` from
   `new_incarnation_for_process_start` (never 0). Treat an ack whose
   `protocolVersion` is below 2 as v1 (no control stream; use the gRPC
   registration). Use `leaseMs` and `heartbeatMs` from the ack.
3. Open the control stream and send `poolHello` within the connect timeout
   (default 2 s): the handshake's `replicaId` and `incarnation`, a revision,
   `backendKind` (`dynamo` or `openai_http`), declared `features`, the bound
   `routingKey` (none for unscoped), `models`, optional `weight`,
   `connectedStargates`, and `declarationGeneration`, the generation stamped on
   the pool declaration (D-PRL-02; leave it unset only when the declaration has
   none). `desiredState` and `drainDeadlineUnixMs` are deprecated: send
   `unknown` and 0 (protocol 3 proxies do). Stargate ignores them whatever they
   hold; pool drains come from its drain set (D-SG-23,
   [L2 top-down drains](l2-drains.md)).
4. Send `stateUpdate` with every announced model's status, admission and stats
   right after `poolHello` (Stargate keeps no state across streams), then on
   change and at least every `heartbeatMs`. Fill `queue_size`,
   `queued_input_size` and `num_running_queries`; without them the model is not
   offered. Set `observedAtUnixMs` (and per-group times when they differ).
   Revisions increase within the incarnation; an empty update may repeat the
   current revision.
5. Read every `ack`; a `rejectedReason` means the frame was not applied. After a
   `not a member` rejection, send `poolHello` and then the full state again
   (every announced model): Stargate cleared the replica's shares.
6. Send `poolHello` again whenever any announced field changes (models,
   routing key, connected Stargates).
7. Send `tokenRefresh` with the rotated projected token before the current one
   expires (the kubelet rotates at 80 percent). This keeps the connection and
   its streams alive across rotation; the token must be for the same pool and
   routing key with the same rights.
8. Replica shutdown (SIGTERM, scale-in, rolling restart): send a `stateUpdate`
   with every model's status `draining` (Stargate stops sending new requests to
   this replica; the pool's other replicas take them), keep serving in-flight
   request streams until they finish, then finish the control stream and close
   the tunnel. Stargate drops only this replica's share, and starts the lease
   only if it was the pool's last member. Streams Stargate opens before it
   processed the report get a retryable `draining` refusal, which Stargate
   retries on another replica of the same pool first (D-SG-04). Never send `withdraw` for a
   replica's own shutdown: it ends the whole pool's membership on that Stargate
   replica, every replica included.
9. Send `withdraw` only when the pool declaration is deleted (every replica
   reads the same declaration and withdraws), with the deleted declaration's
   `declarationGeneration`, on every control stream, member or not. Treat a
   `poolHello` refusal that starts with
   `pool withdrawn` as permanent for that declaration: announce again only
   when a declaration with a higher generation arrives (without generations,
   only a restarted process is admitted while the tombstone is held).
10. On `goAway`, keep serving in-flight request streams until the deadline,
    open no new work on that tunnel, and dial the other discovered replicas.
    On `drain` (not acked; never send one), keep the latest one per Stargate
    stream and, while it says `draining`, report every `Active` model
    `draining` on that stream only, never on a stream to a Stargate that did not
    say so (a break-glass drain is per region, and a Stargate offers a replica
    that reports `draining` only while its own drain set drains the pool). Keep
    admitting: Stargate decides which requests reach a draining pool. Drop the
    stored drain when the stream ends.
11. After a restart, use the new incarnation; a lower one is refused.

## Design Notes and Deviations

- Withdrawal fence (D-PRL-02): the tombstone is a floor for its whole hold. A
  recreated declaration (a higher generation) rejoins at once, but a sibling
  still at the withdrawn generation stays refused, so it cannot rejoin and then
  knock the recreated pool out when it later reads the deletion. This extends
  the SDD's "however late its copy of the declaration changes" across a
  recreate. Without generations, processes that started before the withdrawal
  stay refused for the whole hold, also after a declaration with a generation
  rejoined.
- Withdrawal by generation (D-SG-08, D-PRL-02): the SDD says a `withdraw` ends
  the whole pool. Here it ends the members announcing the withdrawn generation
  or lower (or none), and members that already announce a newer declaration
  stay, because replicas see declaration changes at different times. When
  every member announces the same declaration, as in a plain deletion, this is
  the whole pool.

- Revisions are compared per control stream; across streams of one replica the
  newest accepted `poolHello` supersedes (same or higher incarnation). The
  `ack`'s `acceptedRevision` is therefore the highest revision applied on this
  stream; pool-link's `Ack` docs say "from the replica's current incarnation".
- An empty `stateUpdate` with the current revision is a heartbeat (pool-link
  allows heartbeats to repeat the revision); any other not-newer frame is acked
  without being applied.
- Stale or unknown load counters make the replica not offered for the model
  rather than offered with zeros, because `ModelStats` has no "unknown" for
  counters and no policy has a fallback for an unknown in-flight count.
- `withdraw` ends the pool's membership, as SDD D-SG-08 and pool-link's
  `Withdraw` say, not only the sending replica's (every member announcing the
  withdrawn declaration).
- A leased pool has no backend (its tunnels are gone), so the lease keeps its
  place in the view and its incarnation memory, not its routes.
- The handshake still binds one routing key per namespace, so a `poolHello`
  cannot pick among several declared keys yet.
- Freshness compares the proxy's observation times with Stargate's wall clock;
  clock skew counts against freshness, and future times count as the receipt
  time.
- A drain entry's default deadline is counted per pool from when each Stargate
  replica first saw the entry select it, and a break-glass entry's maximum age
  from when the replica first saw the entry; a Stargate restart restarts both,
  so replicas can disagree for a while. Entries that need one deadline on every
  replica set `deadline`.
- A pool's incarnation memory outlives the pool by one lease, so a zombie
  process of a restarted pod cannot rejoin right after a withdraw or a lease
  expiry.

## Not Covered Yet

- D-SG-23: drain completion (zero in-flight requests on every member, or the
  deadline) is reported per pool in `/debug/state` only, not as a metric. A
  pool past its deadline stays draining, with no routes, until its entry is
  removed or ends. `/debug/state` knows only the pools connected to this
  replica (or remembered after they left it).
- Admission state and ramp weight in placement (the snapshot carries only the
  drain; `provisional_admission` and `pool_ramp_weight` are unchanged).
- Feature gating per model (D-SG-24) in the D-SG-09 eligibility filter.
- Region and scope attributes on snapshots.
- WebTransport and HTTP/3 tunnels with a control stream.
