# L2 Top-Down Drains

This page is the contract for L2 pool drains. A drain takes a pool out of
rotation for new conversations, on purpose, whatever the pool or its cluster is
doing. The L2 control plane owns the drain state: operators write drain
entries into two ConfigMaps in the Stargate namespace, each Stargate replica
watches them and enforces the effective set, and the pool's relay only learns
about it (wire protocol 4: the `drain` frame goes to the relay's control
streams; the proxies need none). A pool's own declaration no longer drains it.

For the GitLab and Argo CD setup that fills the ConfigMaps, and the runbooks,
see [L2 drains with GitLab and Argo CD](l2-drains-gitops.md). The Stargate side
of the control stream is in [pool control stream](pool-control-stream.md); the
relay side is pool-link's `relay` module (`docs/relay.md` in the dynamo repo). The Helm chart values
are in the chart README (`deploy/helm/llm-request-router/README.md`, "Top-Down
Drains").

Design items (L2 SDD 0.69): D-SG-23 (SDD 3.4), D-API-05 (SDD 3.8), D-PXY-06
(SDD 3.5), D-PRL-09 (SDD 3.6), D-DEP-17 (SDD 5, documented here and in the GitOps page, not built
as Stargate code), D-SG-08 (membership, SDD 3.3), D-API-06 (read API, SDD 3.8),
D-PERF-03 (SDD 4.3). Requirements: SRD MDL-07, MDL-09, MDL-20, DSC-11, RES-12,
SLO-07, PER-07, PXY-09, OBS-05, OBS-08, SRE-L2-01, UC-3.

## Source Checked

- `crates/stargate/src/drains.rs`: `Drains`, `DrainConfig`, `DrainSourceConfig`,
  `DrainSourceKind`, `start`, `run_expiry_timer`, `run_sync_alert`, the
  default constants
- `crates/stargate/src/drains/entry.rs`: `parse_entry`, `DrainSelector`, the
  caps, the entry format
- `crates/stargate/src/drains/set.rs`: `DrainTable` (keep-last-valid per key,
  first-seen times), `DrainSnapshot::evaluate`, `EntryState`
- `crates/stargate/src/drains/watch.rs`: the list-watch loop
  (`ConfigMapWatch`, `WATCH_TIMEOUT_SECS`, `WATCH_MIN_HEALTHY_RUN`), `DrainFeed`
- `crates/stargate/src/drains/debug.rs`: the `/debug/state` `drains` section
- `crates/stargate/src/routing_state/pool_drains.rs`: `KnownPool` (attributes and
  first-match times), `PoolDrain`, `DrainCounts`
- `crates/stargate/src/main.rs` and `main/startup.rs`: the flags and
  `drain_config_from_args`
- `crates/stargate/src/metrics.rs`: the `l2_drain_*` metrics
- `crates/stargate/src/http_proxy.rs`: `ReadinessState` (`drains_synced`),
  `readyz`, and the request gate (`drains_pending`,
  `routing::drains_not_synced_response`); `http_proxy/diagnostics.rs`:
  `/debug/state`, served by `operator_api.rs` on the restricted listener
- `crates/stargate/src/tunnel/reverse/control.rs`: `sync_drain_frame` (the
  relay's control stream); `tunnel/reverse/serve.rs`: the drain deadline on each
  proxy's backend; `routing_state/pool_view.rs`: per-pool evaluation,
  remembered pools, `pool_reports`
- `crates/stargate/src/http_proxy/run.rs`: `refresh_routing_exclusions`;
  `crates/stargate/src/load_balancer/first_turn_rendezvous.rs`: `drain_admits`,
  `pool_drain_state`
- `deploy/helm/llm-request-router/llm-request-router`: `values.yaml`
  (`llmRequestRouter.drains`), `templates/rbac.yaml`, `templates/deployment.yaml`,
  `templates/_helpers.tpl` (`llm-request-router.drainConfigMaps`)
- Pool-link (dynamo repo, `lib/global/pool-link`): `schema/pool_link.capnp`
  and the `relay` module (`session.rs`, `role.rs` `Relay::pool_drain`),
  protocol 4.

## How It Fits Together

```text
 git (drains/*.yaml) --Argo CD--> ConfigMap l2-drains            \
                                                                  >-- every Stargate replica
 kubectl (one region) ---------> ConfigMap l2-drains-breakglass  /    in that L2 cluster
                                                                         |
          effective set = union of the entries in force                  |
                                                                         v
   pool view: each pool's drain = f(pool ID, cluster, region, routing key, models)
                                                                         |
                  +------------------------------------------------------+
                  v                                                      v
   routing snapshot drain deadline                       `drain` frame to the pool's relays
   (placement: no new conversations on any path;         (the relay reports the models
    continuing turns until the deadline)                  Draining; nothing refuses itself)
```

Each Stargate replica reads the ConfigMaps of its own L2 cluster through the
Kubernetes API (not a mounted volume), so a change reaches a replica within a
watch event (PER-07). Replicas do not coordinate: every replica of every region
computes the effective set from the same ConfigMaps. What differs per replica
is its own view: the pools connected to it, and the times it first saw an entry
select each pool ([Deadlines](#deadlines-and-endsat)). `/debug/state` shows one
replica's view, so anything that needs the whole picture queries every replica.

## The Two ConfigMaps

| ConfigMap | Written by | Where | Rule |
| --- | --- | --- | --- |
| `l2-drains` (managed) | GitOps: one git repository, synced to every L2 cluster by Argo CD | Every L2 cluster | Reviewed, validated, impact-checked ([GitOps page](l2-drains-gitops.md)) |
| `l2-drains-breakglass` | A person with `kubectl`, in one cluster (region) | That cluster only | Every entry needs `endsAt` at most 4 h after first sight |

Both live in Stargate's own namespace in the L2 (control plane) cluster, by
default the namespace of the Pod (`--pod-namespace`), or
`--drains-namespace`. The names are the chart's `llmRequestRouter.drains.configMaps`
(managed first, break-glass second) and the first and second value of
`--drain-configmaps`.

- Each data key is one drain. The key is `<name>.yaml`; the drain's name is
  the key without `.yaml`. The value is YAML ([Entry schema](#entry-schema)). A
  key without the `.yaml` suffix is an invalid entry.
- Only `data` is read; `binaryData` is ignored.
- A missing ConfigMap is an empty set. Stargate does not create either one.
- At most 1000 keys per ConfigMap (the keys after the first 1000, in key
  order, are invalid). Kubernetes also limits a ConfigMap to 1 MiB in total,
  which is reached before 1000 large entries.
- A deleted key ends its drain. A deleted ConfigMap ends every drain in it (an
  empty set), so deleting `l2-drains` undrains every pool. The GitOps page
  protects the managed ConfigMap against deletion for this reason.

## Entry Schema

```yaml
# key: <name>.yaml
reason: "driver upgrade on cluster-a, INC-1234"   # required, non-empty
select:                                           # required, at least one field non-empty
  pools: ["<cluster>/<namespace>/<service-account>"]   # pool IDs
  clusters: ["<cluster id>"]                      # PoolIdentity.cluster_id
  regions: ["us-west-2"]                          # PoolPrincipal.region
  models: ["meta/llama-3.1-8b-instruct"]          # pool serves any of these (the whole pool drains)
  routingKeys: ["<routing key>"]                  # "" selects unscoped pools
deadline: "2026-12-09T10:00:00Z"   # optional, RFC 3339; at or before now means immediate (eject)
endsAt: "2026-12-09T18:00:00Z"     # optional, RFC 3339; required for break-glass entries
```

| Field | Type | Rules |
| --- | --- | --- |
| `reason` | string | Required, not blank. Logged when the entry applies and ends; put the ticket in it. |
| `select` | mapping | Required. At least one field below must hold at least one value. |
| `select.pools` | list of strings | Pool IDs, `<cluster>/<namespace>/<service account>`: exactly three non-empty parts split on `/`. |
| `select.clusters` | list of strings | Cluster IDs (the issuer registry's cluster ID of the pool's identity): non-empty, no `/`. |
| `select.regions` | list of strings | Regions from the issuer registry (the pool principal's region): non-empty. |
| `select.models` | list of strings | Model IDs: non-empty. Matches a pool that serves any listed model; the whole pool drains, not only that model. |
| `select.routingKeys` | list of strings | The pool's routing key. The empty string `""` selects unscoped pools (no routing key). Every other field rejects empty values; this one does not. |
| `deadline` | string | Optional RFC 3339 time with an offset (`Z` or `+hh:mm`). |
| `endsAt` | string | Optional RFC 3339 time with an offset. Required for break-glass entries. |

Caps: 16 KiB (16384 bytes) per value, 256 values per selector field, 1000
entries per ConfigMap. Anything over a cap makes the entry invalid.

Unknown fields, in the entry or in `select`, make the entry invalid
([Invalid entries](#invalid-entries-and-keep-last-valid)). Quote the times; an
unquoted RFC 3339 time also parses, but some YAML tools turn it into a native
timestamp and write it back differently.

### Examples

Drain one cluster's pools for a driver upgrade, with the default deadline (each
pool gets 5 minutes from when a replica first sees the entry select it), until
it is removed:

```yaml
# key: 2026-12-09-cluster-a-driver-upgrade.yaml
reason: "driver upgrade on cluster-a, INC-1234"
select:
  clusters: ["cluster-a"]
```

Eject at once (the deadline is in the past), for a bad pool, for four hours:

```yaml
# key: 2026-12-09-eject-pool-b.yaml
reason: "INC-1240: pool returns corrupt output"
select:
  pools: ["cluster-b/team-a/pool"]
deadline: "2026-12-09T00:00:00Z"
endsAt: "2026-12-09T14:00:00Z"
```

Drain every pool in a region that serves a model, with a fixed deadline for
all replicas:

```yaml
# key: 2026-12-09-llama-region-us-west-2.yaml
reason: "INC-1250: model weights recall"
select:
  regions: ["us-west-2"]
  models: ["meta/llama-3.1-8b-instruct"]
deadline: "2026-12-09T10:00:00Z"
endsAt: "2026-12-10T10:00:00Z"
```

Drain only the unscoped pools of a cluster (`routingKeys: [""]`):

```yaml
# key: 2026-12-09-cluster-a-unscoped.yaml
reason: "INC-1251"
select:
  clusters: ["cluster-a"]
  routingKeys: [""]
```

A break-glass entry (in `l2-drains-breakglass`; see the runbook in the
[GitOps page](l2-drains-gitops.md#break-glass-runbook)):

```yaml
# key: inc-1234-cluster-a.yaml
reason: "INC-1234: cluster-a GPU faults, break-glass in us-west-2"
select:
  clusters: ["cluster-a"]
endsAt: "2026-12-09T13:00:00Z"   # at most 4 h after this replica first sees it
```

## Selector Semantics

- Within one field the values are ORed: `clusters: [a, b]` selects pools of
  cluster `a` or `b`.
- Across fields every field that is set must match (AND):
  `regions: [us-west-2]` with `models: [m]` selects pools in that region that
  serve `m`.
- `models` matches a pool that serves any listed model, where the pool's models
  are the ones its relay members announced and the namespace declares (D-SEC-07). The
  whole pool drains, including its other models.
- `routingKeys` matches the routing key the pool's connection is bound to;
  `""` matches a pool with none.
- The attributes come from the authenticated pool, never from what the pool
  reports: pool ID and cluster ID from its identity, region and routing key from
  the issuer registry (`PoolPrincipal`).

Effective drain of a pool: it drains while any in-force entry from either
ConfigMap selects it. The deadline is the earliest deadline among the entries
that select it. A pool that joins while an entry is in force is drained from
its first `poolHello`. The pool view evaluates the union per pool, from the
pool's last known attributes (the union of its relay members' models).

## Deadlines and endsAt

- In force. An entry is in force while `endsAt` is absent or in the future.
  At `endsAt` it stops applying without any ConfigMap change (a timer
  re-evaluates the set at the next `endsAt`); its state becomes `expired`.
- Deadline. The time until which continuing turns still reach the pool.
  Before it, the pool takes no new conversations; at it, every proxy replica
  stops being offered, so no load balancer algorithm uses the pool. A `deadline` at or
  before now is immediate (the eject case).
- Default grace, per pool. Without `deadline`, each pool the entry selects gets
  5 minutes (`PoolControlConfig::DEFAULT_DRAIN_DEADLINE`) from when this replica
  first saw the entry select that pool. A pool the entry starts to select later
  (a selector edit, a model the pool adds, a pool that joins) gets its own full
  grace; a pool the entry stops selecting loses its time and gets a new grace if
  it is selected again. The times are kept with the pool's remembered
  attributes ([Enforcement](#enforcement-in-stargate)). `/debug/state` shows an
  entry without `deadline` with `deadline: null` and `default_deadline_ms`; the
  pool's own `deadline` is the one that counts.
- Past the deadline the pool stays out, with no routes, until the entry is
  removed or its `endsAt` passes. A drain with no `endsAt` and an old deadline
  is a standing ejection; remove it from git when the work is done.
- Break-glass window, per entry. The key's first-seen time is when this replica
  first saw a valid value of the key. It is kept while the key stays in the
  ConfigMap, so editing an entry does not restart it; deleting the key and
  adding it again does.
- Both times are per replica. A replica restart restarts both, so replicas can
  disagree for a while: an entry without `deadline` can have different deadlines
  on different replicas (a few seconds apart on a normal change, later on a
  replica that restarted). Set `deadline` when every replica must agree.
- Break-glass rule. An entry in `l2-drains-breakglass` must have `endsAt`,
  and it must be at most `--drain-breakglass-max-ms` (default 4 h) after the
  time this replica first saw a valid value of the key; otherwise the entry is
  invalid. The rule does not apply to managed entries. Because a replica first
  sees a key no earlier than it was applied, an `endsAt` at most 4 h after the
  apply time always passes (use less, for clock skew).
- Times are wall-clock times in the replica's clock; a time before the epoch
  counts as 0.

## Invalid Entries and Keep-Last-Valid

An entry is invalid when any of these holds:

- the key has no `.yaml` suffix, or its name is empty;
- the value is over 16 KiB;
- the value is not a YAML mapping, or has a field the format does not define
  (at the top level or in `select`), or a field has the wrong shape (a list or
  mapping where a string is expected, a string where a list is expected).
  Stargate reads a scalar of another type as a string (`reason: 123`,
  `clusters: [1]`), so those are valid to it; the CI validator in the GitOps page
  refuses them on purpose;
- `reason` is missing or blank;
- `select` has no non-empty field, or a value breaks its field's rule (a pool
  ID without three parts, an empty cluster, region or model, a cluster with `/`),
  or a field has more than 256 values;
- `deadline` or `endsAt` is not an RFC 3339 time with an offset;
- the entry is in `l2-drains-breakglass` and has no `endsAt`, or an `endsAt`
  more than the maximum after first sight;
- the key is beyond the first 1000 of its ConfigMap.

Handling:

- An invalid entry is ignored. Stargate logs it at warn, with its source, name
  and error, counts it (`l2_drain_entries{state="invalid"}`) and shows it in
  `/debug/state` with its error. Every other entry still applies; a bad entry
  never stops the rest.
- Keep last valid, per key. When a key's new value is invalid and the key
  had a valid value, the last valid value stays in force and the entry reports
  `invalid` with the error (`applies` is still `true` in `/debug/state` while it
  is in force). A key that never had a valid value applies nothing. Removing the
  key ends the drain. A key over the entry cap keeps no value.
- Unknown fields are invalid on purpose: a misspelt `endsAt` or `deadline` must
  raise the alert instead of draining with the default deadline or without an
  end. A newer entry format needs every Stargate replica upgraded before entries
  use it.
- The state label counts the latest value: an entry whose latest edit is
  invalid is `invalid` in `l2_drain_entries` even while its previous value still
  drains, so `l2_drain_entries{state="in_force"}` can be lower than the number
  of entries that apply.

## Flags, Chart Values and RBAC

| Flag | Environment variable | Default | Meaning |
| --- | --- | --- | --- |
| `--drain-configmaps` | `STARGATE_DRAIN_CONFIGMAPS` | unset (feature off) | A comma list of exactly two names: the managed set, then the break-glass set (usually `l2-drains,l2-drains-breakglass`). Different names, both non-empty. Anything else fails startup. |
| `--drains-namespace` | `STARGATE_DRAINS_NAMESPACE` | `--pod-namespace` (`POD_NAMESPACE`) | Namespace of the two ConfigMaps. Startup fails when the feature is on and neither is set. |
| `--drain-breakglass-max-ms` | `STARGATE_DRAIN_BREAKGLASS_MAX_MS` | `14400000` (4 h) | Longest a break-glass entry may last after the replica first sees it. Non-zero. |
| `--drain-sync-alert-ms` | `STARGATE_DRAIN_SYNC_ALERT_MS` | `60000` | When both ConfigMaps have not been read this long after startup, log at error and set `l2_drain_sync_overdue`. The replica stays not ready either way. Non-zero. |

With `--drain-configmaps` unset, the feature is off: no Kubernetes client starts,
readiness is unchanged, and no pool drains. The pool's own announced desired
state is ignored in both cases. With it set, startup fails when the Kubernetes
client cannot be built, because such a replica could never become ready.

Chart (`deploy/helm/llm-request-router/llm-request-router`):

| Value | Default | Effect |
| --- | --- | --- |
| `llmRequestRouter.drains.enabled` | `false` | Passes `--drain-configmaps` and adds the Role rule below |
| `llmRequestRouter.drains.configMaps` | `[l2-drains, l2-drains-breakglass]` | The managed name, then the break-glass name. The chart fails to render unless there are exactly two distinct, non-empty names. |

The chart passes `--drain-configmaps` only; the namespace is the Pod's
(`--pod-namespace=$(POD_NAMESPACE)`), which is the release namespace
(`llmRequestRouter.namespace` when set). The Role of the router's ServiceAccount
(`<fullname>-pod-reader`) gets one more rule when enabled and when
`rbac.create` and `serviceAccount.create` are on:

```yaml
- apiGroups: [""]
  resources: ["configmaps"]
  resourceNames: ["l2-drains", "l2-drains-breakglass"]
  verbs: ["get", "list", "watch"]
```

Stargate lists and watches each ConfigMap with the field selector
`metadata.name=<name>`, which `resourceNames` allows. Stargate never writes
either ConfigMap. With `rbac.create=false` or `serviceAccount.create=false`,
grant the same rule to the router's ServiceAccount outside the chart. Without
it, the list fails (403), the watch errors count, no ConfigMap is ever read and
the replica stays not ready.

## Readiness

With the feature on, `/readyz` returns 503 until the drain set is enforced: both
ConfigMaps have been read once (the first successful list of each; a ConfigMap
that does not exist counts, as an empty set), and then a drain evaluation that
started after that read has applied the set to every pool in the view. A pool
that connected while the replica was unsynced is therefore already drained when
the replica becomes ready; pools that join later are evaluated as they join. It
combines with the warmup rule: the replica is ready only when both hold. Once
enforced it never drops back: later watch errors do not make the replica unready
(`ReadinessState::drains_synced` holds `Drains::enforced`, a token that is only
cancelled once).

Readiness keeps the Service's traffic away, but a client can still reach a pod
directly (a pod IP, the headless Service, a misrouted probe). So, while the
drains are on and the set is not enforced, every inference route
(`/v1/chat/completions`, `/v1/responses`, `/v1/completions`, `/v1/embeddings`,
`/v1/messages` and the others) answers before any routing with `503`, header
`x-stargate-error-code: drains_not_synced`, `Retry-After: 5`, and an OpenAI
error object with the same code, and counts it in
`l2_drain_gate_refusals_total`. Pools may connect and announce meanwhile, so
membership builds up and routing is ready the moment the drains are enforced.
`/healthz`, `/readyz`, `/v1/models` and `/debug/state` answer as usual. With the
feature off there is no gate.

This is what stops a restart from undraining a pool: a replica that has not read
the drains routes nothing. If the first read is not complete after
`--drain-sync-alert-ms`, the replica logs at error, sets
`l2_drain_sync_overdue` to 1 and stays not ready until it syncs; it does not give
up and serve. With the feature off, the replica is synced from the start.

## Without the Control Plane

Stargate reads each ConfigMap with a small list-watch loop of its own:

- The list is a most-recent (quorum) read with no `resourceVersion`, so a
  restarted replica never becomes ready on a lagging apiserver cache. A missing
  ConfigMap is an empty set.
- The watch asks for bookmarks and lasts at most 290 s per call
  (`WATCH_TIMEOUT_SECS`); the apiserver ends it and the loop watches again from
  the last resource version. A `410 Gone` (the version is too old), at the start
  of a watch or within it, starts over with a new list.
- A list or watch error keeps the last set. It is counted
  (`l2_drain_watch_errors_total{source}`), logged at warn and retried with an
  exponential backoff (800 ms doubling to 30 s, reset by a success). Every entry
  stays as it was, including entries that reach their `endsAt` in the meantime
  (the timer needs no API access).
- Freshness: every successful list, watch event and bookmark stamps
  `l2_drain_last_sync_timestamp_seconds` and the source's `last_sync`. A watch
  call that ends cleanly stamps it too, and is watched again at once, only when
  it delivered an event or a bookmark or ran at least 145 s
  (`WATCH_MIN_HEALTHY_RUN`, half the watch timeout). A call that ends sooner
  with nothing (for example a proxy that closes every watch) is counted as an
  error, retried after the backoff, and does not stamp: the gauge ages, so a
  staleness alert fires instead of the loop spinning against the apiserver.
  A healthy source stamps at least every 290 s, so a staleness alert needs a
  threshold above that; 10 minutes (`time() - stargate_l2_drain_last_sync_timestamp_seconds > 600`)
  is safe.

A replica that restarts during an API outage cannot become ready, so it never
routes without the drains. Argo CD or GitLab being down does not change the
ConfigMaps; use break-glass to change drains meanwhile.

## Metrics

Prefix `stargate_`. The `source` label is `managed` or `breakglass`.

| Metric | Type | Labels | Meaning |
| --- | --- | --- | --- |
| `l2_drain_entries` | Gauge | `source`, `state` | Entries by state: `in_force`, `expired`, `invalid` (the latest value is invalid) |
| `l2_pools_draining` | Gauge | none | Pools in this replica's view that an entry in force selects; exists, at 0, also with the feature off |
| `l2_drain_watch_errors_total` | Counter | `source` | List and watch errors on a drain ConfigMap (including a watch call that ended too soon); the last set stays in force |
| `l2_drain_last_sync_timestamp_seconds` | Gauge | `source` | Unix time the source's view was last known current: a successful list, watch event or bookmark, or a watch call that ended cleanly. It ages when the source is unreachable, so it backs a staleness alert (above 290 s; 10 minutes is safe) |
| `l2_drain_synced` | Gauge | none | 0 until both ConfigMaps were read, then 1 (readiness and the request gate also wait for the set to be applied to every pool, `enforced` in `/debug/state`) |
| `l2_drain_gate_refusals_total` | Counter | none | Inference requests answered `503 drains_not_synced` because the set was not yet enforced (direct traffic to an unsynced replica); exists, at 0, also with the feature off |
| `l2_drain_sync_overdue` | Gauge | none | 1 while the first read is later than `--drain-sync-alert-ms` |
| `l2_models_without_capacity` | Gauge | none | Models whose every pool in this replica's view that a relay member or an attached proxy holds drains (the MDL-20 alert input) |
| `l2_audit_events_total` | Counter | `sink`, `result` | Audit events by sink (`log`, `http`) and result: `emitted` (logged or queued), `delivered` (the `http` sink answered 2xx), `dropped_queue_full`, `dropped_sink_error` |
| `pool_control_frames_total` | Counter | `frame`, `result` | Control frames by type. For `frame="drain"`: `result` is `sent`, `error` (the write failed and the session ended) or `rejected` (a relay sent a `drain` frame, which is a protocol violation) |

Per pool and per model, the drain state, the drained shares and the capacity
are also series (`l2_pool_draining`, `l2_model_drained_capacity_share` and the
others in the [operator read API](operator-read-api.md#pool-and-model-metrics));
the impact check reads them from the global metrics view.

`l2_pools_draining` and `l2_models_without_capacity` exist, at 0, also with the
feature off; the `l2_drain_*` series are created when the feature is on. The
`pool_control_frames_total{frame="drain"}` series for `sent`, `error` and
`rejected` start at 0. All are per replica;
aggregate with `max by (...)` or alert per pod. Example alerts are in the
[GitOps page](l2-drains-gitops.md#verification-and-alerts).

## `/debug/state`

`GET /debug/state` on the restricted operator listener (`--debug-listen-addr`,
env `STARGATE_DEBUG_LISTEN_ADDR`, default `127.0.0.1:8001`: loopback inside the
Pod, read with `kubectl port-forward pod/<pod> 8001`; `off` disables it) has a
`drains` object next to `config`, `active_model_ids` and `replica_discovery`.
It is the per-replica inspection part of the operator read API (SDD 3.8,
D-API-06); it is no longer served on the proxy HTTP listener (port 8000), and
it needs no token (neither the gateway's nor a pool's grants access to it).
The metrics part of the API, with the same pools, per-model shares and
capacity, is in the [operator read API](operator-read-api.md#pool-and-model-metrics).
Times are RFC 3339 in UTC. Each replica
shows its own view: only the pools connected to it (or remembered by it), and
its own first-seen and first-match times.

```json
{
  "drains": {
    "enabled": true,
    "synced": true,
    "enforced": true,
    "sources": [
      {"source": "managed", "configmap": "l2-drains", "synced": true,
       "last_sync": "2026-12-09T09:41:07.512Z", "watch_errors": 0},
      {"source": "breakglass", "configmap": "l2-drains-breakglass", "synced": true,
       "last_sync": "2026-12-09T09:41:07.498Z", "watch_errors": 0}
    ],
    "entries": [
      {"name": "2026-12-09-cluster-a-driver-upgrade", "source": "managed",
       "reason": "driver upgrade on cluster-a, INC-1234",
       "deadline": null, "default_deadline_ms": 300000, "endsAt": null,
       "first_seen": "2026-12-09T09:45:02.100Z", "state": "in_force", "applies": true},
      {"name": "bad-entry", "source": "managed", "reason": null, "deadline": null,
       "default_deadline_ms": null, "endsAt": null, "first_seen": null,
       "state": "invalid", "applies": false,
       "error": "not a drain entry: unknown field `endsat`, expected one of `reason`, `select`, `deadline`, `endsAt`"}
    ],
    "pools": [
      {"pool_id": "cluster-a/team-a/pool", "cluster": "cluster-a", "region": "us-west-2",
       "routing_key": null, "models": ["meta/llama-3.1-8b-instruct"],
       "members": 2, "proxies": 3, "in_view": true, "draining": true,
       "deadline": "2026-12-09T09:50:02.100Z",
       "names": ["2026-12-09-cluster-a-driver-upgrade"],
       "in_flight": 3, "complete": false,
       "capacity_input_tps": {"meta/llama-3.1-8b-instruct": 1500.0}},
      {"pool_id": "cluster-b/team-a/pool", "cluster": "cluster-b", "region": "us-west-2",
       "routing_key": null, "models": ["meta/llama-3.1-8b-instruct"],
       "members": 2, "proxies": 4, "in_view": true, "draining": false, "deadline": null,
       "names": [], "in_flight": 11, "complete": false,
       "capacity_input_tps": {"meta/llama-3.1-8b-instruct": 3000.0}}
    ],
    "models": [
      {"model": "meta/llama-3.1-8b-instruct", "pools": 2, "pools_draining": 1,
       "drained_pool_share": 0.5, "capacity_input_tps": 4500.0,
       "capacity_input_tps_draining": 1500.0, "drained_capacity_share": 0.3333}
    ],
    "models_without_capacity": []
  }
}
```

(The values, including the exact `error` text, are illustrative; the fields are
the contract. Fields are only added, never renamed; lists are sorted, pools by
ID and models by name.)

- `enabled`: a drain source is configured. `synced`: both ConfigMaps were read
  at least once. `enforced`: the synced set has been applied to every pool in
  the view; readiness and the request gate wait for it.
- `sources`: per ConfigMap, its name, whether it was read, when its view was last
  known current (`last_sync`, null before the first; see
  [Without the Control Plane](#without-the-control-plane)) and its watch errors.
  Empty when the feature is off.
- `entries`: every key of both ConfigMaps, managed first, each in key order.
  `state` is `in_force`, `expired` or `invalid`. For an `invalid` entry,
  `reason`, `deadline` and `endsAt` are those of the last valid value still in
  force for the key (null if there is none) and `error` says what is wrong (the
  field is absent for a valid entry). `deadline` is the entry's own deadline;
  it is null when the entry has none, and then `default_deadline_ms` is the
  grace each pool gets from this replica's first match of it (null otherwise).
  `applies` is whether the entry drains the pools it selects now.
- `pools`: every pool in this replica's view (with relay members, attached
  proxies, or in its lease) and the pools remembered after they left it
  (`in_view: false`, at most 4096), with their last known attributes: `cluster`,
  `region`, `routing_key` (null for unscoped), `models` (the relays' announced
  models, the last known ones while it has no member), `members` (relay
  replicas holding a control stream here), `proxies` (proxy replicas whose
  serving tunnel is attached here), `draining`, `deadline` and the `names` of
  the entries that select the pool, `in_flight` (the attached proxies' running
  queries from the relays' newest fresh entries, summed; null when a proxy's
  count is not known), `complete`, and `capacity_input_tps`.
- `complete`: the pool is draining and either every attached proxy reports zero
  in flight or its deadline has passed. A pool with no attached proxy has
  nothing in flight here. Completion is shown here and not as a metric.
- `capacity_input_tps`: per model, the attached proxies' reported input capacity
  in input tokens per second (fresh `max_input_tps`, else `last_mean_input_tps`,
  the weight placement ranks pools by), summed. A model without a fresh value is
  absent.
- `models`: per model served by a pool held by a relay member or an attached
  proxy: the number of those pools and of the draining ones, their capacity and
  the drained capacity, and `drained_pool_share` and `drained_capacity_share`,
  the drained fractions from 0 to 1 (`drained_capacity_share` is null when no
  capacity is reported).
- `models_without_capacity`: models every such pool of which drains.

This is what an impact check needs: every selector field of a pool, its
capacity, and what already drains. Because each replica shows its own view, a
check queries every replica of every region and merges by pool ID
([GitOps page, impact job](l2-drains-gitops.md#the-impact-job)).

Logs (the audit trail, OBS-08): `drain entry in force`, `drain entry changed`,
`drain entry ended at its endsAt`, `drain entry removed`, each with source,
name, reason, deadline and `endsAt`; `drain entry is invalid; ignoring it` at
warn; `drain ConfigMap watch error; keeping the last drain set` at warn;
`every pool serving this model drains: no capacity for new conversations` at warn
per model; `drain frame sent` at debug; `failed to write a drain frame` at warn;
`drain set synced: both drain ConfigMaps read`;
`drain set enforced: the synced set applies to every pool in the view`; and
`drain ConfigMaps not read in time` at error. The author of a managed entry is in
git history; of a break-glass entry, in the Kubernetes audit log.

Audit events (SEC-8, SDD D-SEC-06): each replica also emits these changes as
CloudEvents 1.0 (structured JSON) to its audit sink. Types, all prefixed
`com.nvidia.l2.stargate.drain.`: `applied`, `changed`, `ended` and `removed`
for entries of either source, and `breakglass_edited` for every added or
modified break-glass entry, valid or not (`data.action`, `data.valid`,
`data.error`). The subject is `<source>/<name>`, the source
`/l2/stargate/<region>/<pod>`. A replica's first read of a ConfigMap is its
baseline: entries in force then are emitted as `applied`, but not as
break-glass edits, so a restart does not replay edits. Every replica emits its
own events; deduplicate on `type` and `subject`.

| Flag (env) | Default | Meaning |
| --- | --- | --- |
| `--audit-sink` (`STARGATE_AUDIT_SINK`) | `log` | `log`: a structured line per event, target `stargate::audit`, field `event`. `http`: POST each event |
| `--audit-http-url` (`STARGATE_AUDIT_HTTP_URL`) | none | Collector URL of the `http` sink (Kratos Audit in NVIDIA deployments) |
| `--audit-http-token-path` (`STARGATE_AUDIT_HTTP_TOKEN_PATH`) | none | Bearer token file, re-read on every POST |
| `--audit-queue-capacity` (`STARGATE_AUDIT_QUEUE_CAPACITY`) | 1024 | Events the `http` sink holds (at most 65,536); when full, new events are dropped |
| `--audit-http-timeout-ms` (`STARGATE_AUDIT_HTTP_TIMEOUT_MS`) | 5000 | Deadline of one POST |

The `http` sink is bounded: one queue and one sender, one attempt per event. A
full queue or a failed POST drops the event, counts it in
`l2_audit_events_total` and logs a warning; the drain path never waits for the
sink. Logs show the URL without userinfo or query. With
`--production-config-check`, a token file requires an `https://` URL.

The same sink also receives `com.nvidia.l2.stargate.issuer_registry.applied`
when a changed issuer registry is applied at run time: the revisions, the
clusters added and removed (ID and issuer URL), the clusters whose entry
changed, and the namespaces added and removed (`<cluster>/<namespace>`). The
file loaded at startup is the baseline, not an event.

## Enforcement in Stargate

The pool view evaluates each pool's drain from the drain set and the pool's
last known attributes: the principal's cluster ID and region (the pool ID is its
identity), the routing key, and the union of the relay members' models. It
evaluates:

- one pool, when its relay members announce, join or leave, or a proxy attaches
  or detaches (so a pool that joins while an entry is in force is drained before
  its first route);
- every pool, in one pass, when the drain set changes or an `endsAt` passes
  (O(pools x entries) per change), with no frame from the pool. Changes
  published in quick succession coalesce into one pass.

The set carries a version that rises with each published change, and the pool
view never applies a set older than one it applied, so a late evaluation cannot
undo a newer one.

A pool keeps its attributes and its drain while it has no relay member (its
proxies' tunnels holding it, or its lease), and they are remembered after it
leaves the view (up to 4096 pools; the one that left first is forgotten first),
so a pool that comes back is drained before its first route. Before a pool's
first relay member has announced, selectors match nothing.

The pool's drain is published to its routing snapshots (`drain_deadline`), and
every placement path applies it (`refresh_routing_exclusions`, `drain_admits`):

- a draining pool takes no new conversation, from any algorithm, the keyless
  path or the fallback;
- continuing turns still reach it until the deadline, but only
  `first-turn-rendezvous` knows which requests continue a conversation; with any
  other algorithm every request counts as new;
- past the deadline the pool has no routes and takes nothing;
- when every pool of a model drains, a new conversation for it has no eligible
  pool and is refused with `503`, header `x-stargate-error-code: no_ready_backends`
  and `Retry-After: 5` (the same refusal as a model with no ready backend; there
  is no separate code for a drain, and no routing retry wait because no pool is
  eligible). This is the `l2_models_without_capacity` condition. A continuing
  turn on a pool before its deadline is still served;
- the exclusions also apply to retries, and the pool is skipped before any load
  balancer sees the candidates.

Each relay control session sends the pool's drain to its relay in a `drain`
frame ([below](#the-drain-frame)). Selection does not wait for any relay to
acknowledge.

`poolHello`'s `desiredState` and `drainDeadlineUnixMs` are ignored entirely. A
relay that still announces `draining` has no effect on the pool. A proxy replica
that reports its own status `draining` (SIGTERM, through its feed and the relay's
entry for it) always leaves the work to the pool's other replicas. While this
replica drains the pool, the relay reports the pool's active models `draining`
at the pool level only (every proxy entry keeps the proxy's own status); that
pool-wide `draining` admits the continuing turns until the deadline, a model
without a fresh pool-wide status follows the proxies' own status, and inactive
on either side still blocks ([pool control stream](pool-control-stream.md)).

## The `drain` Frame

The pool-link side (dynamo repo, `lib/global/pool-link`) is protocol 4: the
frame was added in protocol 3, and from protocol 4 only the pool's relay
replicas hold control streams.

Wire (`schema/pool_link.capnp`): a member of the `ControlFrame` union, Stargate
to relay:

```capnp
drain @6 :Drain;   # in ControlFrame

struct Drain {
  draining @0 :Bool;           # false: the pool is not draining (a drain ended)
  deadlineUnixMs @1 :UInt64;   # 0 when not draining
  names @2 :List(Text);        # names of the matching drain entries, for logs
}
```

Limits on the wire: at most 64 names (`MAX_DRAIN_NAMES`), each at most 253 bytes
(`MAX_DRAIN_NAME_BYTES`); a writer is refused a frame over them, and Stargate's
`Drain::in_force` cuts each name to 253 bytes on a character boundary, sorts and
deduplicates, and keeps the first 64. A `deadlineUnixMs` of 0 means none, so an
eject (a deadline in the past, even 0) is sent as 1, and a `draining: false`
frame must carry 0.

`PROTOCOL_VERSION` is 4, `DRAIN_PROTOCOL_VERSION` 3 and
`MIN_SUPPORTED_PROTOCOL_VERSION` 4: every L2 control stream reads `drain`
(versions 2 and 3 are refused at the handshake).

Stargate (`sync_drain_frame`):

- sends `drain` on each relay's control stream: right after the ack of the
  `poolHello` that makes the session a member, then whenever the pool's drain
  differs from the last one sent during this membership (it started, its
  deadline or its entry names changed, or it ended: `draining: false`, no
  deadline); a `drain` frame is never acked;
- counts it as `pool_control_frames_total{frame="drain",result="sent"}`, or
  `result="error"` when the write fails, which ends the session;
- treats an inbound `drain` frame from a relay as a protocol violation, like
  `ack` and `goAway`, and counts it with `result="rejected"`;
- applies the drain to every attached proxy's backend (the routing snapshot's
  deadline); proxies' tunnels carry no control stream and get no frame.

Relay (pool-link `relay`, so the Dynamo relay and the Pylon relay alike):

- stores the latest `drain` per Stargate stream; the entry goes when the stream
  ends, so a relay keeps no drain state beyond what live Stargate streams sent;
- each stream reports the pool's `Active` models as `Draining`, at the pool level
  only (every proxy replica's entry keeps the proxy's own status), only to its own
  Stargate replica while that replica says the pool drains. This keeps a one-region break-glass drain, which
  only that region's Stargate replicas know, from ejecting the pool in other
  regions: Stargate offers a model reported `draining` only while its own drain
  set drains the pool;
- `Relay::pool_drain()` and its watch merge the live streams' drains (draining if
  any stream says so, earliest deadline), for observers, logs and metrics;
- `RelayStats.drains_received` counts the frames.

Proxies need no drain frame: admission is unchanged, because a proxy cannot tell
a new conversation from a continuing turn. Stargate enforces (a design note of
D-PXY-06). Whatever reaches the proxy is served, direct clients included.

Deprecated, and ignored by both sides:

- `poolHello.desiredState` (`@7`), `drainDeadlineUnixMs` (`@8`) and `enum
  DesiredState` stay in the schema, marked deprecated. Proxies send `unknown` and
  0; Stargate ignores them whatever they hold.
- The pool declaration's `desired_state`, `drain_started_unix_ms` and
  `drain_deadline_unix_ms` keys are accepted and ignored by the declaration
  reader, so rendered files that still carry `"desired_state":"active"` stay
  valid. The operators (the Pylon operator and the Dynamo operator) no longer
  write them.

Everything else on this page holds without the frame: the frame lets the relay
report the pool's drain state (operators, `kubectl`, dashboards on the pool
side); it is not what drains the pool.

## Compatibility and Upgrade

- Order for Stargate. Roll out the Stargate image that has
  `--drain-configmaps` first, then set `llmRequestRouter.drains.enabled=true`.
  An older image refuses the unknown flag and does not start, so enabling the
  chart value first leaves new Pods in `CrashLoopBackOff`.
- Behaviour that changes with the image, even with the feature off. Stargate
  ignores `poolHello`'s `desiredState` and `drainDeadlineUnixMs`. A drain that
  relied on a pool declaration (`desired_state: draining`) stops working at the
  upgrade. Move such drains to entries before upgrading (an entry in a ConfigMap
  that an older Stargate does not read is harmless).
- Mixed replicas. A replica without the feature (old image, or the value off)
  does not enforce entries. During a rollout, do not rely on a drain until every
  replica of every region has the new image, is ready (`l2_drain_synced` is 1)
  and the Pods that predate it are gone.
- RBAC. Enabling needs the Role rule above. A rollout with missing RBAC stalls
  safely: the new Pods stay unready, the old ones keep serving.
- Entry format. Unknown fields are invalid, so an entry that uses a field a
  future format adds is ignored by replicas that predate the format. Upgrade every
  replica before using a new field.
- Protocols 2 and 3 (the relay role embedded in every proxy). This build
  refuses them at the handshake: a pool moves to protocol 4 (a separate relay,
  proxies without a control stream) with this Stargate. No mixed-version
  operation is supported for L2 tunnels; the legacy v1 registration path is
  unchanged and outside drains.
- Declaration keys. `desired_state`, `drain_started_unix_ms` and
  `drain_deadline_unix_ms` stay accepted, as ignored input, in the declaration
  file; the operators no longer write them. Files rendered by an older operator
  (with `"desired_state":"active"`) stay valid.
- Rollback. Turning the value off (or an older image) ends enforcement at the
  next restart: no drain applies and the replica is ready without the
  ConfigMaps. Pools drained only by entries rejoin routing.

## Operating Notes

- Set `deadline` for planned drains that several regions or replicas must
  agree on. Leave it out for "stop new conversations now, ease off over 5
  minutes". Set it in the past to eject.
- Widening an entry's selector gives the newly selected pools their own grace
  (5 minutes from this replica's first match), so an edit does not eject them at
  once; set `deadline` if they need a fixed time.
- Always set `endsAt` unless the drain should last until someone removes
  it. An expired entry stays in the ConfigMap, shown as `expired`, until the
  key is removed; the GitOps page has a scheduled check for these.
- A model selector drains the whole pool. Check
  `l2_models_without_capacity` and the `models` section before and after a change:
  a drain that leaves a model with no capacity is the alert case (MDL-20), new
  conversations for it get `503` with `no_ready_backends`, and the impact job in
  CI is there to stop it before merge.
- A drained pool is not unhealthy. It keeps serving its continuing turns
  until the deadline and its proxies stay attached. `complete` tells when
  nothing is in flight.
- Check every replica. Each replica shows its own view and has its own
  first-match times. After a change, check a few replicas of each region
  (`/debug/state` per Pod, or `l2_drain_entries` aggregated with `count by`), and
  check `l2_drain_synced` is 1 everywhere.
- Break-glass is per region. Entries in `l2-drains-breakglass` exist only in
  the cluster where they were applied. They affect only that cluster's Stargate
  replicas (and only the relay streams to them).
- Clocks. `deadline` and `endsAt` are compared with each replica's
  wall clock. Keep node clocks synchronized; skew moves deadlines by the skew.
- Restarting a replica keeps the drains (it reads the ConfigMaps before it is
  ready) but restarts the first-match and break-glass times, on that replica.
- Removing a drain (deleting the key, or `endsAt` passing) returns the pool to
  rotation as soon as the replica's watch sees it. A pool that was past its
  deadline rejoins the routes of the next routing snapshot.

## Design Notes and Deviations

- Completion (SDD D-SG-23) is reported per pool in `/debug/state`; it is not a
  metric today.
- Region in placement. Selectors match the pool principal's region from the
  issuer registry; `first-turn-rendezvous` prefers pools of the same region as
  the receiving replica (`--region`), from the same value.
- Break-glass window. The SDD says a break-glass entry's end time is "no more
  than 4 h away"; Stargate counts the limit from this replica's first sight of a
  valid value of the key (kept across edits), per replica. An `endsAt` at most
  4 h after the apply time always passes.
- A replica's own list-watch loop replaces `kube::runtime::watcher`: that
  watcher consumes bookmarks and re-watches silently, so it cannot stamp a sync
  time without a change.
- Entries cap and ConfigMap size. The 1000-entry cap is Stargate's; the
  1 MiB ConfigMap limit is Kubernetes'.
- A remembered pool's evaluation runs on `/debug/state` reads, outside the pool
  view's lock, for up to 4096 pools.

## Not Covered Yet

- Completion as a metric: it is in `/debug/state` only, per replica.
- Drain entries in Stargate regions other than the one whose cluster holds the
  ConfigMap: there is no cross-region propagation; each cluster has its own
  ConfigMaps.
- A drain frame ack: the frame is never acked, and Stargate does not wait for a
  relay to report Draining before it enforces.
- The GitOps pipeline (D-DEP-17) as shipped code: the
  [GitOps page](l2-drains-gitops.md) is a setup guide with recommended
  configuration, not something this repository builds or tests.
