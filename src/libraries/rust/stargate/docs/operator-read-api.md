# Operator Read API

This page describes how operators, CI and SREs read what a Stargate replica
knows about pools: metrics, read across regions through the global metrics
view, and a per-replica inspection endpoint, `/debug/state`, on a restricted
listener. There is no aggregate API.

Design items: SDD 3.8 D-API-06; SDD 4.7 D-SEC-09 (restricted surfaces); SDD
4.6 D-OBS-04 (view age); SDD 3.4 D-SG-23 (drain impact); SDD 3.7 D-DSC-05
(coverage). Requirements: SRD OBS-05, SEC-L2-09, OBS-04, SLO-05, MDL-20,
OBS-11.

## Source Checked

- `crates/stargate/src/operator_api.rs`: the restricted listener
  (`make_debug_router`, `start_debug_server`, `parse_debug_listen_addr`,
  `DEFAULT_DEBUG_LISTEN_ADDR`)
- `crates/stargate/src/operator_api/pool_metrics.rs`: the pool and model series
  (`PoolMetricsCollector`, `register_pool_metrics`)
- `crates/stargate/src/routing_state/view_age.rs`: view age per signal;
  `routing_state/relay_state.rs`: `ProxyBackend::observations`
- `crates/stargate/src/routing_state/pool_tunnels.rs`: serving tunnels per pool
- `crates/stargate/src/drains/debug.rs`: `model_impact`, shared by
  `/debug/state` and the metrics
- `crates/stargate/src/http_proxy/diagnostics.rs`: the `/debug/state` content
- `crates/stargate/src/runtime.rs`, `main.rs`, `main/startup.rs`: the listener
  flag, its binding and the production check

## Pool and Model Metrics

Scraped from the metrics port (`--metrics-port`, 9090 in the chart), or pushed
over OTLP by a collector that scrapes it; with `--pool-metrics-listener operator`
they are served on the restricted listener instead
([Restricting the series](#restricting-the-series)). Prefix `stargate_`
(`--metrics-prefix`).
Every series is per replica: each replica reports its own view. Series are
computed when scraped, from one copy of the pool view, so a pool that leaves
the view leaves every series at the next scrape.

| Metric | Type | Labels | Meaning |
| --- | --- | --- | --- |
| `l2_pool_info` | Gauge | `pool_id`, `cluster`, `region`, `routing_key`, `model` | 1 for every pool in the view (relay members, attached proxies, or its lease running) and each of its models |
| `l2_pool_capacity_input_tps` | Gauge | `pool_id`, `model` | Input capacity, input tokens per second, summed over the pool's proxy replicas attached here (fresh `max_input_tps`, else `last_mean_input_tps`, from the relays' newest fresh entries); absent while none has a fresh value |
| `l2_pool_draining` | Gauge | `pool_id`, `model` | 1 while a drain entry in force selects the pool (a drain covers the whole pool), else 0 |
| `l2_pool_members` | Gauge | `pool_id`, `model` | Members (relay replicas' accepted control streams, wire protocol 4) announcing the model |
| `l2_pool_tunnels` | Gauge | `pool_id`, `model` | The pool's proxies' open serving tunnels on this replica (a relay's connection is not one), the same for each of its models |
| `l2_pool_view_age_seconds` | Gauge | `pool_id`, `signal` | Age of the oldest value held for the pool over its attached proxies and models: `readiness` (status and admission) or `load` (stats); absent while no value is held |
| `l2_pool_view_missing` | Gauge | `pool_id`, `signal` | Attached proxy and announced-model pairs of the pool that hold no value for the signal (a proxy without a relay entry holds none); 0 when every one does |
| `l2_model_pools` | Gauge | `model` | Pools held by a relay member or an attached proxy that serve the model |
| `l2_model_pools_draining` | Gauge | `model` | Of those, the draining ones |
| `l2_model_drained_pool_share` | Gauge | `model` | Draining over serving pools, 0 to 1 |
| `l2_model_capacity_input_tps` | Gauge | `model` | Input capacity of the serving pools (a pool without a fresh value counts 0) |
| `l2_model_capacity_input_tps_draining` | Gauge | `model` | Of which in draining pools |
| `l2_model_drained_capacity_share` | Gauge | `model` | Draining over serving capacity, 0 to 1; absent when no capacity is reported |
| `l2_model_without_capacity` | Gauge | `model` | 1 while every serving pool drains (MDL-20), else 0 |

The per-model numbers are exactly those of `/debug/state` `drains.models`
([L2 top-down drains](l2-drains.md#debugstate)): both come from
`drains::debug::model_impact`. Related series kept elsewhere:

- coverage (D-DSC-05): `pool_coverage_missing_stargates{pool_id}`,
  `pool_coverage_split{pool_id, kind}`, `pool_coverage_stargates{pool_id}`
  ([replica discovery](replica-discovery.md#coverage-d-dsc-05));
- membership: `pool_members{pool_id}` (relay control streams per pool, all
  models),
  `pool_lease_expiries_total{pool_id}`
  ([pool control stream](pool-control-stream.md));
- drains (D-SG-23): `l2_drain_*`, `l2_pools_draining`,
  `l2_models_without_capacity` ([L2 top-down drains](l2-drains.md#metrics)).

### Labels

- `pool_id` is the authenticated principal's pool ID,
  `<cluster>/<namespace>/<service account>`.
- `cluster` and `region` come from the pool's issuer registry entry, never from
  the pool's announcement.
- `routing_key` is the key the registry binds the pool to; `""` is unscoped.
- `model` is an announced model the namespace's `models` allowlist admits
  (D-SEC-07). With `models: ["*"]`, or the test escape hatch
  `--allow-undeclared-models`, it is bounded only by what the pool announces.
- `signal` is `readiness` or `load`.

### View Age

An attached proxy replica holds a `readiness` value for a model once a relay's
entry for it (the newest entry of the tunnel's process across the pool's relay
replicas) gave the model a status, and a `load` value once its stats carried the
load counters routing needs (`queue_size`, `queued_input_size`,
`num_running_queries`). A value's age is its age when Stargate received it (the
proxy's sample time, the later of the value's group time and its entry's newest
time, against Stargate's clock, never negative) plus the time since, the rule
freshness uses (D-SG-07). A stale value is still held and its age keeps growing.

`l2_pool_view_age_seconds` is the oldest held value per pool and signal. A value
that was never received has no age, so the age alone would make a pool where one
proxy or one model never reported look fresh; `l2_pool_view_missing` counts
those. A sample of the view freshness SLI (SLO-05, D-OBS-04) is fresh when, for
the pool and signal, `l2_pool_view_missing` is 0 and `l2_pool_view_age_seconds`
is below the freshness window (`--pool-state-freshness-ms`, 5 s by default).

Nothing is taken from a request, a conversation or a frame field the registry
does not bound, so clients cannot add series (SEC-L2-09). The metrics backend
holds pool, model and routing-key names, so restrict access to it.

The pool's attributes are named `cluster` and `region`, as in the SDD and in
drain selectors. Those are also common names for the scraping side's own
labels, and a collision changes the series:

- a target label of the same name (from the scrape configuration or
  relabelling, with `honor_labels: false`, the default) makes Prometheus rename
  the series' own label to `exported_cluster` or `exported_region`, and
  `cluster` or `region` then holds the target's value;
- an external label of the same name (Prometheus `external_labels`, a Thanos
  sidecar, Mimir) does not replace the series' value in Prometheus, but Thanos
  and Mimir have their own rules for conflicts with their external labels.

So give the scraping side's cluster and region other names (for example
`stargate_cluster` and `stargate_region`), or scrape Stargate with
`honor_labels: true`. Readers that select by these labels must check them: the
drain impact job fails closed on a pool series whose `cluster` or `region` is
empty or that carries an `exported_*` label. The queries below assume
`stargate_region` for the replica's region.

### Examples

Each Stargate region enforces drains on its own view, so merge the replicas of a
region by pool (the most any replica reports) and keep regions apart:

```promql
# Pools and their attributes, per Stargate region.
max by (stargate_region, pool_id, cluster, region, routing_key, model) (stargate_l2_pool_info)

# A model's capacity per Stargate region, merged over replicas.
sum by (stargate_region, model) (
  max by (stargate_region, pool_id, model) (stargate_l2_pool_capacity_input_tps)
)

# View freshness SLI (SLO-05, 5 s window), signal load: per pool, 1 when every replica of
# the region holds a value for every member and model (missing 0) and the oldest is younger
# than 5 s, else 0 (no value at all counts as not fresh); averaged over the region's pools.
avg by (stargate_region) (
  min by (stargate_region, pool_id) (
    (stargate_l2_pool_view_missing{signal="load"} == bool 0)
    * on (instance, pool_id)
    (
      (stargate_l2_pool_view_age_seconds{signal="load"} < bool 5)
      or on (instance, pool_id) (0 * stargate_l2_pool_view_missing{signal="load"})
    )
  )
)

# Alert input (MDL-20): a model with no capacity on some replica.
max by (stargate_region, model) (stargate_l2_model_without_capacity) == 1
```

At the SRD OQ-6 scale this is a few thousand series per replica: five per pool
and model, four per pool and seven per model.

## Restricting the Series

The metrics port binds `0.0.0.0` with no authentication. These series name
pools, models and routing keys (as some request series already do, for example
`requests_total{routing_key, model}`), so the port must be reachable only by
the metrics collector (SEC-L2-09). Either:

- keep `--pool-metrics-listener metrics` (the default) and allow the metrics
  port only from the collector with a NetworkPolicy; or
- set `--pool-metrics-listener operator` (env `STARGATE_POOL_METRICS_LISTENER`):
  the `l2_pool_*` and `l2_model_*` series leave the metrics port and are served
  only at `GET /metrics` on the restricted operator listener (loopback by
  default), for a collector inside the Pod (for example an OpenTelemetry
  collector sidecar that pushes over OTLP). Stargate refuses to start with
  `operator` when the operator listener is `off`.

| Option | Environment variable | Default | Effect |
| --- | --- | --- | --- |
| `--pool-metrics-listener` | `STARGATE_POOL_METRICS_LISTENER` | `metrics` | `metrics`: the pool and model series are on `--metrics-port`; `operator`: only on the operator listener at `/metrics` |

Either way the metrics backend holds these names, so restrict access to it
too.

## `/debug/state` on the Restricted Listener

`GET /debug/state` is served only on the operator listener:

| Option | Environment variable | Default | Effect |
| --- | --- | --- | --- |
| `--debug-listen-addr` | `STARGATE_DEBUG_LISTEN_ADDR` | `127.0.0.1:8001` | `IP:PORT` of the operator listener; `off` (or empty) disables it. Two processes on one host need different values |

The default is loopback, so in Kubernetes the endpoint is reachable only from
inside the Pod. Read it with:

```bash
kubectl --context <region> -n <namespace> port-forward pod/<stargate pod> 8001 &
curl -s localhost:8001/debug/state | jq .drains.models
```

The listener has no authentication of its own; the restriction is the loopback
bind plus the Kubernetes API's authentication and RBAC on `pods/portforward`.
Neither the LLM Gateway's ingress token nor a pool token grants access to it
(PSA-10), and the proxy HTTP listener (port 8000) answers `404` for
`/debug/state`. `--production-config-check` rejects a non-loopback
`--debug-listen-addr`.

The content is unchanged: `config` (now with `debug_listen_addr`),
`active_model_ids`, `replica_discovery` (the WatchStargates list and coverage,
including `coverage.splits`) and `drains` (entries, every known pool with its
attributes, drain, completion and capacity, and the per-model impact). Its
contract is in [L2 top-down drains](l2-drains.md#debugstate) and
[replica discovery](replica-discovery.md#coverage-d-dsc-05).

Compatibility: callers that read `/debug/state` on port 8000 move to the
operator listener. The loopback end-to-end scripts give it a per-run port
through `STARGATE_DEBUG_LISTEN_ADDR`, which released binaries ignore; the
l2-e2e harness port-forwards 8001 next to 8000.

## Design Notes and Deviations

- SDD D-API-06 asks for `/debug/state` to be authenticated per the SRD 3.2 AA
  rows (human OIDC login). In the POC the restriction is the loopback bind and
  Kubernetes RBAC on port-forward; an OIDC-authenticated endpoint reachable over
  the network is not built.
- Series are computed at scrape time from the pool view, not kept
  incrementally: no stale series, at a cost of O(pools x models) per scrape.
- A pool remembered after it left the view (for drains) is not exported: it
  has no members, tunnels or capacity on the replica.
- `l2_pool_view_age_seconds` is the oldest value per pool and signal, so one
  stale proxy makes the pool's sample stale; values never received are counted
  in `l2_pool_view_missing` instead, since they have no age.
- Drain completion stays in `/debug/state` only.

## Not Covered Yet

- OIDC authentication on the operator listener (SRD AA-1 to AA-3).
- `GET /l2/v1/capacity` (D-API-08) on a restricted listener.
- An OTLP push of these series from Stargate itself: they are scraped.
