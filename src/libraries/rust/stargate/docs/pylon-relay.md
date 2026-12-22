# Pylon Pool Relay

This page describes `pylon-relay`, the pool relay of OpenAI HTTP pools (L2
SDD 3.6, D-PRL-09): what it does, its settings, and everything the
pylon-operator renders for it (D-DEP-09). The Pylon side is in
[Pylon pool path](pylon-pool-path.md); the Stargate side in
[pool control stream](pool-control-stream.md).

Design items (L2 SDD): D-PRL-01 to D-PRL-04 and D-PRL-09 (SDD 3.6), D-PXY-15
(SDD 3.5), D-SG-07 (SDD 3.3), D-DSC-02 to D-DSC-05 (SDD 3.7), D-SEC-02,
D-SEC-03 (SDD 4.7), D-DEP-09, D-DEP-12 (SDD 5). Requirements: SRD PRL-01 to
PRL-04, PRL-07, PRL-10, PSA-08, PSA-10, PXY-07, DSC-02, DSC-05, DSC-07,
MDL-01, MDL-02, MDL-16, OBS-11, SEC-L2-02, PSA-01.

## Source Checked

- `crates/pylon-relay/src/lib.rs`: the deployment contract and `run_process`
- `crates/pylon-relay/src/config.rs`: flags, environment, the production check
- `crates/pylon-relay/src/run.rs`: the relay core's assembly, the declaration
  lifecycle, readiness
- `crates/pylon-relay/src/roster.rs`: the EndpointSlice roster
- `crates/pylon-relay/src/engine.rs`: the engine checks
- `crates/pylon-relay/src/metrics.rs`, `http.rs`: metrics and the HTTP port
- `crates/pylon-relay/tests/relay.rs`: end to end over QUIC, including the
  feed round trip from a real Pylon
- pool-link (ai-dynamo/dynamo `lib/global/pool-link`): `relay`, `feed`,
  `client`, `discovery`, and `docs/relay.md`

## What It Does

One Deployment per InferenceEndpoint, at least two replicas, active-active
with no leader election. Each replica:

- reads the pool declaration (the file the Pylons mount) and announces it to
  every Stargate replica on a control stream (`poolHello`), from its own
  identity with the `publish` right; holds the lease; withdraws the pool when
  the declaration is deleted and rejoins on a higher generation (D-PRL-01,
  D-PRL-02);
- watches the Pylon Service's EndpointSlices (the expected roster) and dials
  every Pylon pod's feed port with its `l2-feed` token (D-PXY-15);
- checks the engine once for the whole pool (`/health`, `/v1/models`) for a
  pool-wide readiness that is active or absent;
- combines both and publishes the pool keyed by Pylon replica (`poolState`),
  with complete-or-absent totals, change-driven, with a full refresh every
  30 s and at once on a `joined` ack (D-PRL-03, D-PRL-04, D-PRL-09).

The Pylons keep admission, accounting, drain handling and the serving tunnel.
A relay replica's own shutdown finishes its streams and withdraws nothing.

## Proxy Roster

The relay lists the EndpointSlices labelled
`kubernetes.io/service-name=<Pylon Service>` in its namespace. One Pylon
replica per pod: the replica ID is the endpoint's `targetRef.uid` (the pod UID,
which Pylon must use as its replica ID), the dial address is the pod IP with
the feed port, and the server name is the Pylon Service's DNS name
(`<service>.<namespace>.svc`, the name on the Pylons' feed certificate).

- An endpoint whose `conditions.serving` is false is not expected; an unset
  `serving` falls back to `ready`. Pylon is unready until a tunnel first
  connects, so a new Pylon is expected once it can serve.
- A terminating endpoint that still serves stays, so its draining report
  reaches Stargate.
- The roster is unknown until the first complete listing; a failed watch keeps
  the last roster.
- A Pylon in the roster without a fresh feed (5 s) makes the pool totals
  absent; a Pylon that leaves the roster is dropped.

An unready Pylon (its engine does not serve a model, or it is shutting down)
turns `serving: false` on its endpoint after its readiness probe's failure
threshold, and leaves the roster the relay publishes (`poolState.roster`), its
entry with it. Its tunnel may still be up. Stargate routes to a Pylon replica
that the relay once listed only while the relay's newest roster still lists it
(a Stargate rule), so such a Pylon receives no traffic until it is ready and
listed again. Before that, its own feed already reports its models inactive or
draining. A Pylon that was never listed (a new pod whose first report has not
arrived) is routable with unknown load once its tunnel is up and its pool is a
member.

## Engine Checks

The relay checks the engine the Pylons forward to (`--engine-url`, the Pylons'
`--upstream-http-base-url`) every second. The pool-wide readiness it publishes
is active or absent, never inactive:

| The round | Each declared model |
| --- | --- |
| a health path answers 2xx and `/v1/models` lists the model | `active`, stamped with the time the round started |
| a health path answers 2xx and the model is not listed | absent |
| the health path answers another status | absent |
| the engine cannot be reached, times out, serves none of the health paths, or does not answer or parse `/v1/models` | absent |

Health paths are tried in order (default `/health`, then `/v1/health/ready`);
a 404 or 405 tries the next.

Why never inactive: the engine is a Service over several engine pods, and each
round goes through it to one pod (kube-proxy picks it, or a pooled connection
pins it). One round is one sample of one pod. A terminating pod answering 503
during an engine rollout, one of several pods failing its health check before
its readiness probe takes it out, or a model rolled out to some pods only would
otherwise mark the model inactive on every Pylon, because Stargate takes the
most restrictive of the pool-wide status and each Pylon's own. Each Pylon
already reports its engine's readiness for its own entry on its feed (its
health checks and canaries), and an absent pool-wide value never blocks a
Pylon that reports `active`; inactive therefore comes from the Pylons' feeds.

An absent value carries no time, so nothing stale is re-stamped as fresh. An
active value that rounds stop confirming ages out at Stargate after its
freshness window (D-SG-07). The relay's own readiness does not depend on the
engine.

The engine's KV and concurrency values are not gathered in this slice (the
pool total carries the Pylons' summed accounting; each Pylon's entry carries
the engine values as that Pylon sees them). Calibration and canaries stay in
Pylon.

## Readiness, Probes and Metrics

HTTP port 8080 (the only listener):

- `GET /health`: readiness. 200 once the relay has a declaration and is a
  member of at least one Stargate replica (sticky, so a Stargate or discovery
  outage never makes every relay replica unready); else 503.
- `GET /live`: 200 while the process runs.
- `GET /metrics`: the series below.

| Metric | Labels | Meaning |
| --- | --- | --- |
| `l2_relay_stargate_replicas` | `state`, `refusal` | Stargate replicas by what they make of this relay replica |
| `l2_relay_events_total` | `event` | Relay events since start |
| `l2_relay_dropped_entries_total` | none | Pool state entries over the frame cap, dropped (should stay 0) |
| `l2_relay_withdrawn` | `cause` | 1 for the current withdrawal cause (`deleted`, `refused`, `undeclared`) |
| `l2_relay_withdrawn_generation` | none | The withdrawn generation, 0 while not withdrawn |
| `l2_relay_ready` | none | 1 once ready |
| `l2_relay_proxies` | `state` | The feed's coverage: `expected`, `connected`, `fresh`; and `ready`, the Pylons whose feed is connected and whose fresh report gives a declared model active while the pool-wide status of that model is not inactive (pool-link's `Relay::ready_proxies`), at most the connected count (the pylon-operator's `L2Routable` needs one, D-DEP-12) |
| `l2_relay_model_ready` | `model` | Per declared model, 1 when a connected Pylon is ready for it; the pylon-operator names the declared models at 0 |
| `l2_relay_roster_known` | none | 1 once the roster is known |
| `l2_relay_tunnels` | `state` | Tunnels to Stargate replicas by state |
| `l2_relay_discovery_status`, `l2_relay_discovery_listed_replicas` | `status` / none | The replica-list follower |
| `pylon_relay_engine_checks_total` | `result` | Rounds of engine checks: `serving`, `unhealthy`, `unknown` |

The `l2_relay_*` series are the Dynamo relay's, name for name; the operator
reads membership from them for `L2Routable` and `L2Coverage` (D-DEP-12).

## Settings

Every flag falls back to the variable named after it (`pylon-relay --help`).

| Variable (flag) | Value | Notes |
| --- | --- | --- |
| `L2_RELAY_DECLARATION` (`--declaration`) | `/etc/pylon/l2/pool.json` | The ConfigMap `pylon-<endpoint>-l2` the Pylons mount, without `subPath` |
| `L2_RELAY_SEED` (`--seed`) | the L2 discovery seed (`https://...`) | As the Pylons' `--l2-discovery-seed` |
| `L2_RELAY_STARGATE_CA` (`--stargate-ca`) | the L2 CA bundle file | Also verifies an https seed |
| `L2_RELAY_STARGATE_TOKEN` (`--stargate-token`) | projected token file, audience `stargate` | The `publish` right |
| `L2_RELAY_FEED_TOKEN` (`--feed-token`) | projected token file, audience `l2-feed` | Presented to the Pylons' feed ports |
| `L2_RELAY_FEED_CA` (`--feed-ca`) | the feed CA bundle | Verifies the Pylons' feed certificates |
| `L2_RELAY_PROXY_SERVICE` (`--proxy-service`) | `pylon-<endpoint>` | Its EndpointSlices are the roster |
| `L2_RELAY_FEED_PORT` (`--feed-port`) | `4434` | The Pylons' `PYLON_L2_FEED_LISTEN` |
| `L2_RELAY_PROXY_NAMESPACE`, `L2_RELAY_PROXY_SERVER_NAME` | optional | `POD_NAMESPACE`; `<service>.<namespace>.svc` |
| `L2_RELAY_ENGINE_URL` (`--engine-url`) | the Pylons' `--upstream-http-base-url` | The engine's ClusterIP Service |
| `L2_RELAY_ENGINE_HEALTH_PATHS` (`--engine-health-path`) | optional, comma-separated | Default `/health,/v1/health/ready` |
| `L2_RELAY_ENGINE_MODELS_PATH`, `L2_RELAY_ENGINE_CHECK_INTERVAL_MS`, `L2_RELAY_ENGINE_CHECK_TIMEOUT_MS` | optional | `/v1/models`, 1000, 2000 |
| `L2_RELAY_REPLICA_ID` (`--replica-id`) | optional | Default `POD_UID` |
| `L2_RELAY_HTTP_HOST`, `L2_RELAY_HTTP_PORT` | optional | `0.0.0.0`, 8080 |
| `L2_RELAY_FULL_REFRESH_SECS`, `L2_RELAY_SOURCE_FRESHNESS_SECS`, `L2_RELAY_DECLARATION_POLL_MS` | optional | 30, 5, 5000 |
| `L2_RELAY_REMOTE_COALESCE_MS`, `L2_RELAY_REMOTE_RTT_MS` | optional: state changes toward a Stargate replica whose connection RTT exceeds the threshold are coalesced over the wider window (10 ms otherwise) | 250, 20 |
| `L2_RELAY_PRODUCTION_CONFIG_CHECK` (`--production-config-check`) | `true` in production | See below |
| `POD_UID`, `POD_NAMESPACE` | downward API (`metadata.uid`, `metadata.namespace`) | |

Development only, refused or warned about in production:
`L2_RELAY_STARGATE_INSECURE` and `L2_RELAY_FEED_INSECURE` (skip certificate
verification), `L2_RELAY_STARGATE` with `L2_RELAY_STARGATE_SERVER_NAME` (one
Stargate replica without the list), and `L2_RELAY_PROXIES`
(`ID=HOST:PORT[=SERVER_NAME]`, comma-separated: fixed Pylons without the
EndpointSlice watch).

## Production Configuration Check

`--production-config-check` (D-SEC-02) fails startup, listing every finding,
when any of these holds (the Dynamo relay's list, plus `--proxy`):

- `--stargate-insecure` or `--feed-insecure` is set;
- the seed is plaintext `http://`;
- no `--stargate-token` is given;
- `--proxy` (`L2_RELAY_PROXIES`) is set: roster IDs are the Pylons' pod UIDs,
  which change on every restart, so a fixed list expects pods that are gone
  (the pool totals stay absent) or misses new ones;
- the replica ID is not this pod's UID: neither `POD_UID` nor `--replica-id`
  set, an explicit ID other than `POD_UID`, or an ID that is not a UUID.

## What the pylon-operator Renders

Per InferenceEndpoint (D-DEP-09, applying D-DEP-10's relay rendering):

- Deployment `pylon-<endpoint>-l2-relay`: 2 replicas, RollingUpdate
  (maxUnavailable 0, maxSurge 1), the Pylon image with
  `command: ["pylon-relay"]`, the settings above, readiness probe
  `GET /health` and liveness probe `GET /live` on port 8080, container port
  8080/TCP for metrics.
- ServiceAccount `pylon-<endpoint>-l2-relay`, registered in Stargate's issuer
  registry with the `publish` right only and `publishes_for:
  pylon-<endpoint>` (same cluster and namespace). The pool ID stays
  `<cluster>/<namespace>/pylon-<endpoint>`. The Pylons' account keeps `serve`
  only.
- Mounts: the declaration ConfigMap (without `subPath`), the L2 CA bundle, the
  feed CA bundle, and two projected service-account tokens (audiences
  `stargate` and `l2-feed`).
- RBAC: a Role in the endpoint's namespace with `get`, `list`, `watch` on
  `endpointslices.discovery.k8s.io`, bound to `pylon-<endpoint>-l2-relay`.
- NetworkPolicy on the Pylon pods: UDP on the feed port (4434) only from the
  relay pods. If egress is restricted, the relay needs UDP to the Stargate
  ingress, TCP to the seed and the engine Service, UDP to the Pylon pods' feed
  port and TCP to the Kubernetes API server.

The Pylons' side (the feed settings, `POD_UID`, the TokenReview binding) is in
[Pylon pool path](pylon-pool-path.md#what-the-pylon-operator-renders-for-pylon).

## Tests

```bash
cargo test -p pylon-relay
```

Unit tests cover the settings and the production check, the roster mapping
and watch loop (an unready pod leaves, a terminating pod that serves stays),
the engine checks (health fallback, active or absent, one unhealthy engine pod
of two never making the pool inactive, absent once undecided), metrics labels
and the declaration watcher. The end-to-end tests run the relay against an
in-process Stargate replica over QUIC: announcement, readiness, the engine
checks' readiness, metrics and HTTP, withdraw and rejoin, an undeclared start,
an unreachable engine making the pool-wide status absent, an unready Pylon
leaving the published roster, and the feed round trip from a real Pylon pool
path (its feed port, the relay's feed client, Pylon's entry, a complete total,
and Pylon's draining on SIGTERM, reported before its tunnel closes) to
`poolState`.
