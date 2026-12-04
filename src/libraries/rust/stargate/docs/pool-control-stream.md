# Pool Control Stream and Pool View

This page describes how Stargate accepts the L2 tunnel handshake v2 and the pool
control stream, and how the control stream feeds the pool view that routing
reads. It is the Stargate side only; the pool side (Pylon and the Dynamo
frontend, through pool-link's tunnel client and relay role) is listed under
[What a pool proxy must send](#what-a-pool-proxy-must-send).

Design items (L2 SDD): D-API-04 and D-API-05 (SDD 3.8); D-SG-07, D-SG-08,
D-SG-19, D-SG-21 (SDD 3.3); D-SG-23, D-SG-30 (SDD 3.4); D-PRL-01, D-PRL-02,
D-PRL-03, D-PRL-04, D-PRL-08 (SDD 3.6); D-DSC-05 (SDD 3.7); D-SEC-03 (server
side), D-SEC-05, D-SEC-07 (SDD 4.7). Requirements: SRD PXY-01, SVC-04, PRL-01,
PRL-02, PRL-03, PRL-04, PRL-06, DSC-04, DSC-05, DSC-06, DSC-07, DSC-11,
DSC-12, DSC-14, SEL-04, SEL-13, RES-08, RES-09, MDL-07, PSA-02, PSA-06,
PSA-08 to PSA-11, OBS-11.

## Source Checked

- `crates/stargate/src/tunnel/reverse/handshake.rs`: v1 and v2 handshake,
  `accept_v2_handshake`
- `crates/stargate/src/tunnel/reverse/control.rs`: `run_control_session`,
  `PoolControlConfig`, frame handling, token refresh, `goAway`
- `crates/stargate/src/tunnel/reverse/control/share.rs`: `ReplicaShares`
  (replace-per-model state, freshness, mapping to `ModelStats`)
- `crates/stargate/src/routing_state/pool_view.rs`: `PoolView` (members,
  incarnations, leases, withdraw, drains, coverage)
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
4. Ack with `accepted`, `protocolVersion` (the lower of the offer and 2),
   `stargateId` (`--stargate-id`), `leaseMs` (`--pool-lease-ms`) and
   `heartbeatMs` (`--pool-heartbeat-ms`).
5. Wait up to `--quic-connect-timeout-ms` for the control stream (the next
   bidirectional stream the client opens). Without it the tunnel is closed.

A v2 tunnel needs no gRPC registration. It receives requests only while its
replica is a member, that is after an accepted `poolHello`.

## Control Stream Frames

Every proxy frame gets an `ack` with `acceptedRevision` (the highest revision
applied on this stream) and, when the frame was refused, `rejectedReason`. The
stream stays open after a refused frame. A frame that does not decode (size
cap, per-list limits, unknown union member) ends the stream.

| Frame | Not a member | Member |
| --- | --- | --- |
| `poolHello` | validated, then admitted | newer revision: replaces the announcement; otherwise acked without being applied |
| `stateUpdate` | refused (`not a member: send poolHello first`) | newer revision, or the same revision with no entries (a heartbeat): applied; otherwise acked without being applied |
| `withdraw` | acked | the pool leaves the view at once, every replica included |
| `tokenRefresh` | verified | verified |
| `ack`, `goAway` | refused | refused |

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
it at once. `desiredState` `unknown` keeps the previous desired state.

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
  tunnel closes once idle. A lower incarnation is refused, at the handshake and
  at admission.
- **Lease (D-SG-08).** When a member's control stream or tunnel closes, its
  share goes at once. When the last member of a pool goes, the pool stays in the
  view for `--pool-lease-ms`, keeping its incarnation memory; a reconnect within
  the lease resumes it. Then it expires (`pool_lease_expiries_total`).
- **Withdraw.** Removes the pool from the view at once with no lease, ending
  every member's registration. Replicas that are still connected rejoin only
  with a new `poolHello`.
- **Drains (D-SG-23).** A member announcing `desiredState: draining` sets its
  drain deadline (`drainDeadlineUnixMs`, else 5 minutes after it first
  announced the drain). The pool drains while any member announces a drain;
  the earliest deadline wins. The deadline is published to the pool's routing
  snapshots as `RoutedClusterSnapshot::drain_deadline`, which
  `first-turn-rendezvous` reads (new conversations skip the pool, continuing
  turns keep it until the deadline). At the deadline every member stops being
  offered, so no algorithm uses the pool. A replica that reports model status
  `draining` is offered only while its pool drains; on its own (for example on
  SIGTERM) it leaves the work to the pool's other replicas.
- **One path per pool (D-SG-30).** A pool with live gRPC registrations cannot
  join through the control stream, and a pool in the view (members or lease)
  cannot register over gRPC. Legacy Pylons are unaffected.
- **Coverage (D-DSC-05).** Each member's `connectedStargates` is recorded; the
  union size per pool is the `pool_coverage_stargates` gauge.

## Token Refresh and Revalidation (D-SEC-03)

The control session revalidates its principal every
`--pool-revalidation-interval-ms`, like v1 tunnels. A `tokenRefresh` is verified
by the pool authenticator for the `serve` right. If it authenticates the same
pool ID with the same routing key, it replaces the session's principal, so the
expiry the revalidation checks moves forward and the expiry close does not
fire. Otherwise the frame is refused (`token refresh must authenticate the same
pool`, or `token refresh refused: <reason>`), the current principal stays, and
it is revalidated at once. When revalidation fails, the member's routes go at
once and the tunnel closes once idle, within `--pool-expiry-close-grace-ms` for
expiry and 5 minutes for revoked trust, as for v1 tunnels. Token contents are
never logged.

## Graceful Shutdown (D-SG-21)

When Stargate starts draining, every control session sends `goAway` with
`drainDeadlineUnixMs` = now + `--shutdown-drain-timeout-ms`, removes its
replica's routes (no new requests on the tunnel), and closes the tunnel with
`StreamStopCode::GoAway` (3) once no request is in flight, or at the deadline.
The listener waits for the control sessions before it closes the remaining
(v1) tunnels.

## Command-Line Options

| Option | Environment variable | Default | Effect |
| --- | --- | --- | --- |
| `--pool-lease-ms` | `STARGATE_POOL_LEASE_MS` | `30000` | Lease after a pool's last control stream closes; announced as `leaseMs`; `1` to `4294967295` |
| `--pool-state-freshness-ms` | `STARGATE_POOL_STATE_FRESHNESS_MS` | `5000` | Freshness window per reported value; must exceed the heartbeat |
| `--pool-heartbeat-ms` | `STARGATE_POOL_HEARTBEAT_MS` | `1000` | `stateUpdate` heartbeat interval announced as `heartbeatMs`; `1` to `4294967295` |

The `goAway` drain period is `--shutdown-drain-timeout-ms`. The default drain
deadline (5 minutes) is a constant
(`PoolControlConfig::DEFAULT_DRAIN_DEADLINE`).

## Metrics

| Metric | Type | Labels | Meaning |
| --- | --- | --- | --- |
| `stargate_pool_control_frames_total` | Counter | `frame`, `result` | Proxy frames by type (`pool_hello`, `state_update`, `withdraw`, `token_refresh`, `unexpected`, `undecodable`) and result (`applied`, `stale`, `rejected`, `error`); also `frame="go_away"` with `sent` or `error` |
| `stargate_pool_control_ignored_models_total` | Counter | `pool_id`, `reason` | `undeclared`: announced models outside the namespace's declaration; `unannounced`: state entries for models the replica did not announce |
| `stargate_pool_members` | Gauge | `pool_id` | Replicas holding an accepted control stream; `0` during the lease; removed when the pool leaves the view |
| `stargate_pool_lease_expiries_total` | Counter | `pool_id` | Pools removed because their lease expired |
| `stargate_pool_coverage_stargates` | Gauge | `pool_id` | Distinct Stargate replicas the pool's members report reaching |

Pool IDs are bounded by the issuer registry.

## What a Pool Proxy Must Send

For a pool proxy replica (Pylon or the Dynamo frontend, with pool-link's tunnel
client and relay role) to become routable on a Stargate replica:

1. Dial the reverse listener over raw QUIC (no ALPN), with a projected
   service-account token whose identity holds `serve` and `publish` and whose
   namespace declares exactly one routing key and the models it serves.
2. Send the handshake with `protocolVersion` 2, `authToken`, `replicaId` (pod
   UID; also in `inferenceServerId`) and `incarnation` from
   `new_incarnation_for_process_start` (never 0). Treat an ack whose
   `protocolVersion` is below 2 as v1 (no control stream; use the gRPC
   registration). Use `leaseMs` and `heartbeatMs` from the ack.
3. Open the control stream within the connect timeout (default 2 s) and send
   `poolHello` first: the handshake's `replicaId` and `incarnation`, a revision,
   `backendKind` (`dynamo` or `openai_http`), declared `features`, the bound
   `routingKey` (none for unscoped), `models`, `desiredState` (and
   `drainDeadlineUnixMs` when draining), optional `weight`, and
   `connectedStargates`.
4. Send `stateUpdate` with every announced model's status, admission and stats
   right after `poolHello` (Stargate keeps no state across streams), then on
   change and at least every `heartbeatMs`. Fill `queue_size`,
   `queued_input_size` and `num_running_queries`; without them the model is not
   offered. Set `observedAtUnixMs` (and per-group times when they differ).
   Revisions increase within the incarnation; an empty update may repeat the
   current revision.
5. Read every `ack`; a `rejectedReason` means the frame was not applied (fix and
   resend `poolHello`, or `poolHello` again after a `not a member`).
6. Send `poolHello` again whenever any announced field changes (models,
   desired state, routing key, connected Stargates).
7. Send `tokenRefresh` with the new projected token before the current one
   expires (the kubelet rotates at 80 percent); the same pool and routing key.
8. Send `withdraw` when the pool declaration is deleted (ends the pool's
   membership on that Stargate replica at once).
9. On `goAway`, keep serving in-flight request streams until the deadline, open
   no new work on that tunnel, and dial the other discovered replicas.
10. After a restart, use the new incarnation; a lower one is refused.

## Design Notes and Deviations

- Revisions are compared per control stream; across streams of one replica the
  newest accepted `poolHello` supersedes (same or higher incarnation).
- An empty `stateUpdate` with the current revision is a heartbeat (pool-link
  allows heartbeats to repeat the revision); any other not-newer frame is acked
  without being applied.
- Stale or unknown load counters make the replica not offered for the model
  rather than offered with zeros, because `ModelStats` has no "unknown" for
  counters and no policy has a fallback for an unknown in-flight count.
- `withdraw` ends the whole pool's membership, as SDD D-SG-08 and pool-link's
  `Withdraw` say, not only the sending replica's.
- A leased pool has no backend (its tunnels are gone), so the lease keeps its
  place in the view and its incarnation memory, not its routes.
- The handshake still binds one routing key per namespace, so a `poolHello`
  cannot pick among several declared keys yet.
- Freshness compares the proxy's observation times with Stargate's wall clock;
  clock skew counts against freshness, and future times count as the receipt
  time.

## Not Covered Yet

- Admission state and ramp weight in placement (the snapshot carries only the
  drain; `provisional_admission` and `pool_ramp_weight` are unchanged).
- Feature gating per model (D-SG-24) and the D-SG-09 eligibility filter for
  draining pools before the fallback algorithms.
- Region and scope attributes on snapshots; comparing coverage with the
  discovered Stargate set (D-DSC-05 report).
- WebTransport and HTTP/3 tunnels with a control stream.
