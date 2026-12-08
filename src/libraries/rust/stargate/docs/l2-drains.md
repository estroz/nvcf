# L2 Top-Down Drains

This page is the contract for L2 pool drains. A drain takes a pool out of
rotation for new conversations, on purpose, whatever the pool or its cluster is
doing. The L2 control plane owns the drain state: operators write drain
entries into two ConfigMaps in the Stargate namespace, each Stargate replica
watches them and enforces the effective set, and pool proxies only learn about
it (protocol 3). A pool's own declaration no longer drains it.

For the GitLab and Argo CD setup that fills the ConfigMaps, and the runbooks,
see [L2 drains with GitLab and Argo CD](l2-drains-gitops.md). The Stargate side
of the control stream is in [pool control stream](pool-control-stream.md); the
Pylon side is in [Pylon pool path](pylon-pool-path.md). The Helm chart values
are in the chart README (`deploy/helm/llm-request-router/README.md`, "Top-Down
Drains").

Design items (L2 SDD 0.62): D-SG-23 (SDD 3.4), D-API-05 (SDD 3.8), D-PXY-06
(SDD 3.5), D-DEP-17 (SDD 5, documented here and in the GitOps page, not built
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
  first-seen times), `DrainSnapshot::drain_for`, `EntryState`
- `crates/stargate/src/drains/watch.rs`: `run_configmap_watcher`,
  `ConfigMapWatch` (`Init`, `InitApply`, `InitDone`), `DrainFeed`
- `crates/stargate/src/drains/debug.rs`: the `/debug/state` `drains` section
- `crates/stargate/src/main.rs` and `main/startup.rs`: the flags and
  `drain_config_from_args`
- `crates/stargate/src/metrics.rs`: the `l2_drain_*` metrics
- `crates/stargate/src/http_proxy.rs`: `ReadinessState` (`drains_synced`),
  `readyz`; `http_proxy/diagnostics.rs`: `/debug/state`
- `crates/stargate/src/tunnel/reverse/control.rs`: the session's member drain
  and the drain-set arm; `routing_state/pool_view.rs`: `publish_drains`,
  `drain_report`
- `crates/stargate/src/load_balancer/first_turn_rendezvous.rs`:
  `pool_drain_state`
- `deploy/helm/llm-request-router/llm-request-router`: `values.yaml`
  (`llmRequestRouter.drains`), `templates/rbac.yaml`, `templates/deployment.yaml`,
  `templates/_helpers.tpl` (`llm-request-router.drainConfigMaps`)
- Pool-link (dynamo repo, `lib/global/pool-link`): `schema/pool_link.capnp`
  and the `control` module, protocol 3. Not merged when this page was written;
  the Stargate side of the `drain` frame lands after it (see
  [Implementation status](#implementation-status)).

## How It Fits Together

```text
 git (drains/*.yaml) --Argo CD--> ConfigMap l2-drains            \
                                                                  >-- every Stargate replica
 kubectl (one region) ---------> ConfigMap l2-drains-breakglass  /    in that L2 cluster
                                                                         |
          effective set = union of the entries in force                  |
                                                                         v
   control session per pool member: drain = f(pool ID, cluster, region, routing key, models)
                                                                         |
                  +------------------------------------------------------+
                  v                                                      v
   pool view -> routing snapshot drain deadline          `drain` frame to protocol 3 proxies
   (placement: no new conversations; continuing          (the proxy reports Draining; it
    turns until the deadline)                             does not refuse anything itself)
```

Each Stargate replica reads the ConfigMaps of its own L2 cluster through the
Kubernetes API (not a mounted volume), so a change reaches a replica within a
watch event (PER-07). Replicas do not coordinate: every replica of every region
computes the effective set from the same ConfigMaps, and the one thing that
differs per replica is the time it first saw an entry
([Deadlines](#deadlines-and-endsat)).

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

Drain one cluster's pools for a driver upgrade, with the default deadline
(5 minutes after each replica first sees the entry), until it is removed:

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
  are the ones its members announced and the namespace declares (D-SEC-07). The
  whole pool drains, including its other models.
- `routingKeys` matches the routing key the pool's connection is bound to;
  `""` matches a pool with none.
- The attributes come from the authenticated pool, never from what the pool
  reports: pool ID and cluster ID from its identity, region and routing key from
  the issuer registry (`PoolPrincipal`).

Effective drain of a pool: it drains while any in-force entry from either
ConfigMap selects it. The deadline is the earliest deadline among the entries
that select it. A pool that joins while an entry is in force is drained from
its first `poolHello`. The union is evaluated per control-session member, and
the pool view combines the members' drains into the pool's.

## Deadlines and endsAt

- In force. An entry is in force while `endsAt` is absent or in the future.
  At `endsAt` it stops applying without any ConfigMap change (a timer
  re-evaluates the set at the next `endsAt`); its state becomes `expired`.
- Deadline. The time until which continuing turns still reach the pool.
  Before it, the pool takes no new conversations; at it, every member stops
  being offered, so no load balancer algorithm uses the pool. A `deadline` at or
  before now is immediate (the eject case). Without `deadline`, the deadline is
  5 minutes after this replica first saw the entry
  (`PoolControlConfig::DEFAULT_DRAIN_DEADLINE`).
- Past the deadline the pool stays out, with no routes, until the entry is
  removed or its `endsAt` passes. A drain with no `endsAt` and an old deadline
  is a standing ejection; remove it from git when the work is done.
- First-seen time belongs to the key on each replica. It is set when the key
  first has a valid value and kept while the key stays in the ConfigMap. Editing
  an entry restarts neither its default deadline nor its break-glass window;
  deleting the key and adding it again does. A replica restart restarts both
  (the time is per replica). Consequences:
  - an entry without `deadline` can have different deadlines on different
    replicas (a few seconds apart on a normal change, and later on a replica that restarted);
    set `deadline` when every replica must agree;
  - widening the selector of an entry whose default deadline has passed ejects
    the newly selected pools at once; add a new entry, or set `deadline`, to
    give them a window.
- Break-glass rule. An entry in `l2-drains-breakglass` must have `endsAt`,
  and it must be at most `--drain-breakglass-max-ms` (default 4 h) after the
  time this replica first saw the entry; otherwise the entry is invalid. The
  rule does not apply to managed entries. Because a replica first sees a key
  no earlier than it was applied, an `endsAt` at most 4 h after the apply time
  always passes (use less, for clock skew).
- Times are wall-clock times in the replica's clock; a time before the epoch
  counts as 0.

## Invalid Entries and Keep-Last-Valid

An entry is invalid when any of these holds:

- the key has no `.yaml` suffix, or its name is empty;
- the value is over 16 KiB;
- the value is not a YAML mapping, or has a field the format does not define
  (at the top level or in `select`), or a field has the wrong type (for example
  a number where a string is expected);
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

With the feature on, `/readyz` returns 503 until both ConfigMaps have been read
once (each watcher's first `InitDone`; a ConfigMap that does not exist counts,
as an empty set). It combines with the warmup rule: the replica is ready only
when both hold. After the first read it never drops back: later watch errors
do not make the replica unready (`ReadinessState::drains_synced` is a token that
is only cancelled once).

This is what stops a restart from undraining a pool: a replica that has not read
the drains routes nothing. If the first read is not complete after
`--drain-sync-alert-ms`, the replica logs at error, sets
`l2_drain_sync_overdue` to 1 and stays not ready until it syncs; it does not give
up and serve. With the feature off, the replica is synced from the start.

## Without the Control Plane

A watch error keeps the last set: the watcher retries with the default backoff,
`l2_drain_watch_errors_total{source}` counts the error, and every entry stays as
it was, including entries that reach their `endsAt` in the meantime (the timer
needs no API access). A replica that restarts during an API outage cannot become
ready, so it never routes without the drains. Argo CD or GitLab being down does
not change the ConfigMaps; use break-glass to change drains meanwhile.

## Metrics

Prefix `stargate_`. The `source` label is `managed` or `breakglass`.

| Metric | Type | Labels | Meaning |
| --- | --- | --- | --- |
| `l2_drain_entries` | Gauge | `source`, `state` | Entries by state: `in_force`, `expired`, `invalid` (the latest value is invalid) |
| `l2_pools_draining` | Gauge | none | Pools in this replica's view that an entry in force selects; exists, at 0, also with the feature off |
| `l2_drain_watch_errors_total` | Counter | `source` | Watch errors on a drain ConfigMap; the last set stays in force |
| `l2_drain_last_sync_timestamp_seconds` | Gauge | `source` | Unix time of the last complete read of a ConfigMap |
| `l2_drain_synced` | Gauge | none | 0 until both ConfigMaps were read, then 1 (the readiness gate) |
| `l2_drain_sync_overdue` | Gauge | none | 1 while the first read is later than `--drain-sync-alert-ms` |
| `l2_models_without_capacity` | Gauge | none | Models whose every pool in this replica's view drains (the MDL-20 alert input); counts pools that have a member |
| `pool_control_frames_total` | Counter | `frame`, `result` | Control frames by type; the `drain` frame is counted as `frame="drain"` when sent ([Implementation status](#implementation-status)) |

The `l2_drain_*` series are created when the feature is on. All are per replica;
aggregate with `max by (...)` or alert per pod. Example alerts are in the
[GitOps page](l2-drains-gitops.md#verification-and-alerts).

## `/debug/state`

`GET /debug/state` on the proxy HTTP listener (default port 8000) has a `drains`
object next to `config`, `active_model_ids` and `replica_discovery`. It stands in
for the operator read API (D-API-06) in this POC and is behind
`--require-upstream-auth` when that is set: a Bearer token of an identity listed
in the cluster's `ingress_callers`. Times are RFC 3339 in UTC.

```json
{
  "drains": {
    "enabled": true,
    "synced": true,
    "sources": [
      {"source": "managed", "configmap": "l2-drains", "synced": true,
       "last_sync": "2026-12-09T09:41:07.512Z", "watch_errors": 0},
      {"source": "breakglass", "configmap": "l2-drains-breakglass", "synced": true,
       "last_sync": "2026-12-09T09:41:07.498Z", "watch_errors": 0}
    ],
    "entries": [
      {"name": "2026-12-09-cluster-a-driver-upgrade", "source": "managed",
       "reason": "driver upgrade on cluster-a, INC-1234",
       "deadline": "2026-12-09T09:50:02.100Z", "endsAt": null,
       "first_seen": "2026-12-09T09:45:02.100Z", "state": "in_force", "applies": true},
      {"name": "bad-entry", "source": "managed", "reason": null, "deadline": null,
       "endsAt": null, "first_seen": null, "state": "invalid", "applies": false,
       "error": "not a drain entry: unknown field `endsat`, expected one of `reason`, `select`, `deadline`, `endsAt`"}
    ],
    "pools": [
      {"pool_id": "cluster-a/team-a/pool", "draining": true,
       "deadline": "2026-12-09T09:50:02.100Z",
       "names": ["2026-12-09-cluster-a-driver-upgrade"],
       "members": 2, "in_flight": 3, "complete": false},
      {"pool_id": "cluster-b/team-a/pool", "draining": false, "deadline": null,
       "names": [], "members": 2, "in_flight": 11, "complete": false}
    ],
    "models_without_capacity": []
  }
}
```

(The values, including the exact `error` text, are illustrative; the fields are
the contract.)

- `enabled`: a drain source is configured. `synced`: both ConfigMaps were read
  at least once.
- `sources`: per ConfigMap, its name, whether it was read, when it was last read
  completely (`last_sync`, null before the first) and its watch errors. Empty
  when the feature is off.
- `entries`: every key of both ConfigMaps, managed first, each in key order.
  `state` is `in_force`, `expired` or `invalid`. For an `invalid` entry,
  `reason`, `deadline` and `endsAt` are those of the last valid value still in
  force for the key (null if there is none) and `error` says what is wrong
  (the field is absent for a valid entry). `deadline` is the deadline in force:
  the entry's own, or the default after `first_seen`. `applies` is whether the
  entry drains the pools it selects now.
- `pools`: every pool in the view (with members or in its lease): `draining`,
  `deadline`, the `names` of the entries that select it, `members`, `in_flight`
  (the members' reported running queries, summed; null when a member's count is
  not known) and `complete`.
- `complete`: the pool is draining and either every member reports zero in
  flight or its deadline has passed. A pool in its lease has no member and has
  nothing in flight. Completion is shown here and not as a metric.
- `models_without_capacity`: models every pool of which drains.

What `/debug/state` does not show: a pool's region, routing key or models, or
its capacity. Tooling that must evaluate a selector for those fields needs
another source ([GitOps page, impact job](l2-drains-gitops.md#the-impact-job)).

Logs (the audit trail, OBS-08): `drain entry in force`, `drain entry changed`,
`drain entry ended at its endsAt`, `drain entry removed`, each with source,
name, reason, deadline and `endsAt`; `drain entry is invalid; ignoring it` at
warn; `drain ConfigMap watch error; keeping the last drain set` at warn;
`every pool serving this model drains: no capacity for new conversations` at warn
per model; `drain set synced: both drain ConfigMaps read`; and
`drain ConfigMaps not read in time` at error. The author of a managed entry is in
git history; of a break-glass entry, in the Kubernetes audit log.

## Enforcement in Stargate

Each control session computes its member's drain from the effective set, using
the principal's pool ID, cluster ID, region and routing key and the hello's
models, whatever the pool reports. The result feeds the pool view's per-pool
drain path, so placement (`first-turn-rendezvous`) enforces it:

- a draining pool takes no new conversations;
- continuing turns still reach it until the deadline, then move to the next pool
  in their order and pay one cache miss;
- past the deadline the pool has no routes.

A session re-evaluates when the drain set changes (an entry added, changed or
removed, or an `endsAt` passing), with a watch arm in its `select!`, so no frame
from the proxy is needed. Selection does not wait for any proxy to acknowledge.

`poolHello`'s `desiredState` and `drainDeadlineUnixMs` are ignored entirely. A
proxy that still announces `draining` has no effect on the pool; a replica that
reports its own status `draining` (SIGTERM) is offered only while its pool
drains, and otherwise leaves the work to the pool's other replicas
([pool control stream](pool-control-stream.md)).

## The `drain` Frame and Protocol 3

This is the pool-link side (dynamo repo, `lib/global/pool-link`) and is
described here as protocol 3. Stargate and the pool proxies must both carry it.

Wire (`schema/pool_link.capnp`): a new member of the `ControlFrame` union,
Stargate to proxy:

```capnp
drain @6 :Drain;   # in ControlFrame

struct Drain {
  draining @0 :Bool;           # false: the pool is not draining (a drain ended)
  deadlineUnixMs @1 :UInt64;   # 0 when not draining
  names @2 :List(Text);        # names of the matching drain entries, for logs
}
```

`PROTOCOL_VERSION` and `DRAIN_PROTOCOL_VERSION` are 3 (`MIN_SUPPORTED_PROTOCOL_VERSION`
is unchanged).

Stargate:

- sends `drain` to a proxy whose negotiated protocol version is at least 3, on
  join (right after the member is admitted) and whenever that member's
  effective drain changes (its state or its deadline), including the
  not-draining frame when a drain ends;
- never sends it to a v2 proxy, and a proxy never sends it: an inbound `drain`
  frame is a protocol violation, like `ack` and `goAway`;
- counts it as `pool_control_frames_total{frame="drain"}`.

Proxy (the relay role in pool-link `control`, so Pylon and the Dynamo frontend
alike):

- stores the latest `drain` per Stargate session; it does not touch the ack
  queue; the entry goes when the session ends, so a proxy keeps no drain state
  beyond what live Stargate streams sent;
- each proxy stream reports every announced model's status as `Draining` only
  while its own Stargate says the pool drains. This keeps a one-region
  break-glass drain, which only that region's Stargate replicas know, from
  ejecting the pool in other regions;
- only `Active` models become `Draining`; a model in another state keeps it;
- admission is unchanged: there is no proxy-side refusal of new conversations,
  because a proxy cannot tell a new conversation from a continuing turn.
  Stargate enforces. This is a design note of D-PXY-06; the proxy only reports;
- `RelayStats.drains_received` counts the frames;
- logs at info when a pool drain starts or ends, with the names and deadline.

Deprecated, and ignored by both sides:

- `poolHello.desiredState` (`@7`), `drainDeadlineUnixMs` (`@8`) and `enum
  DesiredState` stay in the schema, marked deprecated. Proxies send `unknown` and
  0; Stargate ignores them whatever they hold.
- The pool declaration's `desired_state`, `drain_started_unix_ms` and
  `drain_deadline_unix_ms` keys are accepted and ignored by the declaration
  reader, so rendered files that still carry `"desired_state":"active"` stay
  valid. The operators (the Pylon operator and the Dynamo operator) no longer
  write them.

### Implementation status

In this tree (Stargate), the drain set, enforcement, readiness, metrics,
`/debug/state` and the chart are merged. The `drain` frame is not sent yet: it
needs pool-link protocol 3 to merge and Stargate's pin to move to it (the next
slice). Until then the handshake ack's `protocolVersion` is the lower of the
offer and 2, so no proxy is at version 3, and
`pool_control_frames_total{frame="drain"}` has no series. Everything on this
page except this section already holds without the frame: the frame lets the
proxy report the pool's drain state (operators, `kubectl`, dashboards on the
proxy side); it is not what drains the pool.

## Compatibility and Upgrade

- Order for Stargate. Roll out the Stargate image that has
  `--drain-configmaps` first, then set `llmRequestRouter.drains.enabled=true`.
  An older image refuses the unknown flag and does not start, so enabling the
  chart value first leaves new Pods in `CrashLoopBackOff`.
- Behaviour that changes with the image, even with the feature off.
  Stargate ignores `poolHello`'s `desiredState` and `drainDeadlineUnixMs`. A
  drain that relied on a pool declaration (`desired_state: draining`) stops
  working at the upgrade. Move such drains to entries before upgrading (an
  entry in a ConfigMap that an older Stargate does not read is harmless).
- Mixed replicas. A replica without the feature (old image, or the value off)
  does not enforce entries. During a rollout, do not rely on a drain until every
  replica of every region has the new image, is ready (`l2_drain_synced` is 1)
  and the Pods that predate it are gone.
- RBAC. Enabling needs the Role rule above. A rollout with missing RBAC stalls
  safely: the new Pods stay unready, the old ones keep serving.
- Entry format. Unknown fields are invalid, so an entry that uses a field a
  future format adds is ignored by replicas that predate the format. Upgrade every
  replica before using a new field.
- Old proxies (protocol 2). They never receive `drain`. Drains still take
  effect, because Stargate enforces them in placement; what the proxy reports
  is unchanged. Their `desiredState` and deadline are ignored, and they stop
  carrying them when they move to protocol 3. A protocol 3 proxy against a
  Stargate that is not (yet) protocol 3 negotiates 2, and gets no `drain`.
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
- Always set `endsAt` unless the drain should last until someone removes
  it. An expired entry stays in the ConfigMap, shown as `expired`, until the
  key is removed; the GitOps page has a scheduled check for these.
- A model selector drains the whole pool. Check
  `l2_models_without_capacity` and the `pools` section before and after a change:
  a drain that leaves a model with no capacity is the alert case (MDL-20), and
  the impact job in CI is there to stop it before merge.
- A drained pool is not unhealthy. It keeps serving its continuing turns
  until the deadline and its replicas stay members. `complete` tells when
  nothing is in flight.
- Check every replica. The set is per replica. After a change, check a few
  replicas of each region (`/debug/state` per Pod, or `l2_drain_entries`
  aggregated with `count by`), and check `l2_drain_synced` is 1 everywhere.
- Break-glass is per region. Entries in `l2-drains-breakglass` exist only in
  the cluster where they were applied. They affect only that cluster's Stargate
  replicas (and, with protocol 3, only the proxy streams to them).
- Clocks. `deadline` and `endsAt` are compared with each replica's
  wall clock. Keep node clocks synchronized; skew moves deadlines by the skew.
- Restarting a replica keeps the drains (it reads the ConfigMaps before it is
  ready) but restarts the default deadline and break-glass window of entries
  without a `deadline`, on that replica.
- Removing a drain (deleting the key, or `endsAt` passing) returns the pool to
  rotation as soon as the replica's watch sees it. A pool that was past its
  deadline rejoins the routes of the next routing snapshot.

## Design Notes and Deviations

- Completion (SDD D-SG-23) is reported per pool in `/debug/state` and, with
  the operator read API, later in metrics; it is not a metric today.
- Eligibility filter (D-SG-09). Placement enforces a drain in the
  first-turn-rendezvous step: new conversations skip a draining pool and
  continuing turns keep it until the deadline. Keyless requests and the requests
  that step hands to the fallback algorithms can still reach a draining pool
  until its deadline, because the D-SG-09 eligibility filter that would remove
  draining pools before those algorithms is not built yet (see the module
  documentation of `first_turn_rendezvous`). Past the deadline the pool has no
  routes, so no algorithm uses it.
- Region in placement. Selectors match the pool principal's region from the
  issuer registry. Placement itself does not use region yet.
- First-seen time per key (above) is a deviation in detail only: the SDD
  says the default deadline counts from first sight; the key, not the value,
  carries it.
- Entries cap and ConfigMap size. The 1000-entry cap is Stargate's; the
  1 MiB ConfigMap limit is Kubernetes'.

## Not Covered Yet

- Sending the `drain` control frame (slice after pool-link protocol 3 merges),
  its counter, and the proxy-side handling in both pool proxies.
- Completion as a metric, and the operator read API (D-API-06) with per-pool
  region, routing key, models and capacity, which the impact job needs.
- The D-SG-09 eligibility filter for draining pools before the fallback
  algorithms.
- The GitOps pipeline (D-DEP-17) as shipped code: the
  [GitOps page](l2-drains-gitops.md) is a setup guide with recommended
  configuration, not something this repository builds or tests.
- Drain entries in Stargate regions other than the one whose cluster holds the
  ConfigMap: there is no cross-region propagation; each cluster has its own
  ConfigMaps.
