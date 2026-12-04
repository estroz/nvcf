# L2 end-to-end topology (local, k3d)

Local multi-cluster topology for end-to-end tests of the L2 routing layer
(SDD D-TST-01, SRD PRC-01) and a runner for the failure scenarios
(D-TST-03, SRD RES-05). It works with the current Stargate and Pylon code (the
legacy Pylon registration path) and is laid out so later slices can swap in the
new pool proxies without changing the topology.

It extends `deploy/stacks/stargate-dev` (`scripts/local.py`): same charts, same
reverse-tunnel TLS design, same ServiceLB addressing. It differs in using four
clusters, Docker (not Bazel) image builds, and Python standard library only.

## Topology

```text
                        Docker network "l2-e2e" (one bridge, k3d registry on it)

  +-------------------------------+      +-------------------------------+
  | l2-a   region a               |<---->| l2-b   region b               |
  |  2 x Stargate (Deployment)    | gRPC |  1 x Stargate                 |
  |  stargate-k8s-router (1)      | 50071|  stargate-k8s-router (1)      |
  |  stargate-dev-auth            |      |  stargate-dev-auth            |
  |  router: <node-ip> tcp 50071  |      |  router: <node-ip> tcp 50071  |
  |                  udp 50072    |      |                  udp 50072    |
  +-------------------------------+      +-------------------------------+
        ^  seed (gRPC) + QUIC                      ^  seed (gRPC) + QUIC
        |  (all replicas, both regions)            |
  +-------------------------------+      +-------------------------------+
  | pool-dyn                      |      | pool-pylon                    |
  |  1 x [mock-dynamo + Pylon]    |      |  2 x [mock-dynamo + Pylon]    |
  |  cluster id "pool-dyn"        |      |  cluster id "pool-pylon"      |
  |  (placeholder for the Dynamo  |      |  (shared cluster id, per      |
  |   frontend pool proxy)        |      |   multi-backend-clusters.md)  |
  +-------------------------------+      +-------------------------------+
```

| Cluster | Context | API port | Role |
|---|---|---|---|
| `l2-a` | `k3d-l2-a` | `127.0.0.1:6441` | region a, 2 Stargate replicas + router |
| `l2-b` | `k3d-l2-b` | `127.0.0.1:6442` | region b, 1 Stargate replica + router |
| `pool-dyn` | `k3d-pool-dyn` | `127.0.0.1:6443` | pool, 1 Pylon + mock-dynamo (Dynamo placeholder) |
| `pool-pylon` | `k3d-pool-pylon` | `127.0.0.1:6444` | pool, 2 Pylon + mock-dynamo, one cluster id |

Everything shares the Docker network `l2-e2e` and the registry
`k3d-l2-e2e-registry` (host `127.0.0.1:5055`, in-network `:5000`). Ports are
overridable with `L2_API_PORT_BASE` and `L2_REGISTRY_PORT`; the network name
with `L2_NETWORK`. Namespace in every cluster: `l2-e2e`. Model: `l2-model`,
routing key: `l2-e2e`.

### Cross-cluster addressing

Each cluster is one k3s node. k3s ServiceLB exposes the router's
`LoadBalancer` Service on the node's address on the Docker network, so the
address of region `a` is the InternalIP of `k3d-l2-a-server-0` (for example
`172.21.0.4`; `l2.py status` prints them):

- registration and WatchStargates: TCP `<node-ip>:50071` (plain h2c; no TLS
  terminator locally)
- reverse tunnels: UDP `<node-ip>:50072` (QUIC, TLS from the local CA)

Stargate advertises each replica as `<pod>.router.<region>.l2-e2e.test`. That
name is only the TLS and routing identity (SNI / gRPC authority); nothing
resolves it. The router certificate covers `router.<region>.l2-e2e.test` and
`*.router.<region>.l2-e2e.test`, signed by one local CA that every pool trusts.

### How pools register with every Stargate replica (today)

Pylon takes one seed (`--stargate-address`) and follows the WatchStargates
response, which lists every replica of that region plus the remote watch URLs.
Each region's router and Stargates are configured with the other region's router
as `remoteWatchUrls`, so one seed yields every replica in both regions. The
seeds differ per pool on purpose, so the two entry points are both exercised:

- `pool-dyn` seeds from `l2-a`
- `pool-pylon` seeds from `l2-b`

The target design (D-DSC-02) is one seed name resolving to both regional
routers. That needs the new discovery work; until then the two-seed arrangement
above is the stand-in. The seed address lives in the pool Helm value
`stargate.seedAddress`.

### Service-account issuers and pool authentication (D-SEC-04)

Each cluster is created with a distinct service-account issuer
(`https://<cluster>.l2-e2e.test`, with a matching `jwks-uri`), because k3s would
otherwise give every cluster the same `https://kubernetes.default.svc...`
issuer and a registry could not tell pools apart. `l2.py issuers` (also run by
`up`/`deploy`) reads `/.well-known/openid-configuration` and `/openid/v1/jwks`
from each pool cluster and writes `.state/issuer-registry.json` in the format
the l2/auth Stargate reads (`docs/pool-authentication.md`, version 1, every
struct `deny_unknown_fields`):

```json
{"version": 1, "clusters": [
  {"cluster_id": "pool-dyn", "region": "a", "issuer": "https://pool-dyn.l2-e2e.test",
   "jwks": {"pinned": {"keys": ["..."]}},
   "namespaces": [{"name": "l2-e2e", "models": ["l2-model"], "routing_keys": ["l2-e2e"],
                   "identities": [{"service_account": "pool-proxy", "rights": ["serve", "publish"]}]}]}]}
```

The issuer host names do not resolve, so keys are pinned inline. A namespace
has exactly one routing key (several are refused as `ambiguous_routing_key`).
The pool "region" is a nominal placement label (a, b); pools have no region of
their own in the current code. The generated document is checked with
Stargate's own parser (see `--check` below); an offline Python mirror of that
schema in the unit tests is an approximation that guards the harness's output.

`up --auth legacy|projected` selects how pools authenticate (the choice is
remembered in `.state/auth-mode` until `down`):

- `legacy` (default, until l2/auth merges): Pylon presents a static worker
  token from a Secret and Stargate checks it with `stargate-dev-auth`. This is
  what the current code on this branch supports.
- `projected`: the registry is mounted into every Stargate replica from a
  ConfigMap (`STARGATE_ISSUER_REGISTRY_PATH`, set by patching the Deployment
  right after `helm upgrade`, because the shared chart has no registry option;
  helm does not wait in this mode, so only the final spec is rolled out and
  awaited, with a short window at first install where a replica may start
  without the registry); the pool Pods get a projected service-account token
  with audience `stargate` (600 s) as the file Pylon already reads with
  `--auth-token-file` (Pylon re-reads it on every use; l2/auth adds no Pylon
  flag, so nothing new is needed). Stargate keeps the worker-auth endpoint, so
  legacy tokens still work next to projected ones. In this mode the pool shows
  up as `<cluster>/l2-e2e/pool-proxy` in `x-stargate-cluster-id`, and both
  pool-pylon backends are one pool because they share a service account. The
  Stargate container is found by the chart's name, not by position. It needs a
  Stargate image with D-SEC-04 (the default build from `nvcf-l2` has it).
  Before deploying, `up` runs the built Stargate image offline against the
  generated file (`l2.py issuers --check` does the same on demand): Stargate's own
  parser either logs `issuer registry loaded` or prints its error, so the check
  is the real `IssuerRegistryConfig::validate`, not an approximation. An image
  without D-SEC-04 is reported as such instead of timing out later.

### The L2 pool path (`--auth projected`, `--pool-path l2`)

`up --auth projected` runs pools on the L2 pool path by default, which is Pylon as
an L2 pool proxy (`docs/pylon-pool-path.md`, `docs/pool-control-stream.md`,
`docs/replica-discovery.md` in the Stargate workspace). `--pool-path grpc` keeps the
older projected-token gRPC registration; legacy auth always uses grpc. The choice is
recorded in `.state/pool-path` and forgotten by `down`.

What the L2 path changes:

- Pools (`charts/l2-pool`, `path: l2`): Pylon gets `--l2-pool-config`
  (`/etc/l2/pool/pool.json`, a ConfigMap shared by the pool's replicas, rendered
  from `declaration`: `backend_kind openai_http`, the model, `routing_key l2-e2e`,
  `desired_state active`), `--l2-token-file` (the projected token), `--l2-replica-id`
  (`pool-pylon-0`, ...) and one `--l2-seed=<regional router UDP host:port>=<replica
  SNI>` per Stargate replica in both regions (the router's node address on udp/50072
  and `<pod>.router.<region>.l2-e2e.test`). It drops `--stargate-address`,
  `--cluster-id`, `--backend-connectivity`, `--tunnel-protocol` and
  `--auth-token-file`, keeps `--tls-cert-path` and never passes `--quic-insecure`.
  Readiness is `GET /ready` on the metrics port (200 only while a Stargate replica
  counts the replica a member). The seeds are static until pool-side discovery
  (D-DSC-03) lands: they come from the Stargate Pods that exist at `deploy` time, so
  run `l2.py deploy` after a Stargate Pod is replaced.
- Stargate: `llmRequestRouter.discovery.region` is the region name (`a`, `b`), so
  replicas are `--stargate-id <region>/<pod>`; `discovery.remoteRegions` makes
  `l2-a` and `l2-b` follow each other's router (the v2 environment list). The
  load-balancer config is `{"models": {"l2-model": {"algorithm":
  "first-turn-rendezvous", "stateful_requests": "refuse"}}}`.
- Federation under the issuer registry: WatchStargates v2 needs a pool token, so each
  Stargate presents its own projected service-account token (audience `stargate`)
  on its outbound watches (patched in with the registry:
  `STARGATE_WATCH_CLIENT_TOKEN_PATH`), and both regions' registries trust both L2
  clusters, listing the Stargate service account as a discovery-only identity
  (right `publish`, no routing keys, no models). The registry now has four issuers.
- Assertions use the pool ID (`<cluster>/l2-e2e/pool-proxy`) as Stargate's cluster for
  a pool (`x-stargate-cluster-id`) and the replica IDs (`pool-pylon-0`) as backend
  IDs (`x-inference-server-id`); `stargate_pool_members{pool_id}` counts a pool's
  replicas that hold a control stream.

The mode is recorded in `.state/auth-mode`. `down` forgets it, so a plain `up`
is always legacy. `up --auth legacy` over a projected deployment removes the
registry volume, mount and env var from the Stargate Deployment and the
ConfigMap, then converges.

## Prerequisites

- Docker (tested with Colima on macOS arm64, 8 CPUs, 12 GiB), `k3d` 5.x,
  `kubectl`, `helm` 3.x, `python3` 3.9+, and OpenSSL 3. On macOS install
  Homebrew `openssl@3`; the script prefers it over the system LibreSSL (see
  Troubleshooting).
- Roughly 5 GiB of memory for the four idle clusters plus the Rust build, and
  enough free disk for the build cache (the Stargate image build is about
  10 GiB of cache the first time).
- Network access for the first build (Rust toolchain image, crates, the
  distroless runtime image from `nvcr.io`).
- Disk: a Docker VM disk that is nearly full leaves the node with a
  `disk-pressure` taint. Clusters here only evict below 50 MiB free, but they
  still need about 2 GiB for node and image data plus the build cache.
- Images are built by `docker/Dockerfile` (harness-owned; one cargo build, four
  targets: Stargate with the backend router, Pylon, mock-dynamo and the dev
  worker-auth fixture) from the Stargate workspace in `L2_STARGATE_SRC`. The
  default is the merged POC checkout, the sibling worktree `nvcf-l2` (branch
  `l2-sdd-poc`), else this checkout's own `src/libraries/rust/stargate`. The POC
  workspace depends on `dynamo-pool-link` by a relative path that leaves the
  Stargate directory, which `src/libraries/rust/stargate/Dockerfile` cannot build.
  The harness stages the minimum cargo needs (the dynamo workspace root
  `Cargo.toml` and `lib/global/pool-link`) from `L2_POOL_LINK_SRC` (default:
  the `ai-dynamo/dynamo-l2` checkout next to the nvcf worktrees), passes it as the
  named build context `dynamo`, and places the workspace in the container where
  the relative path resolves. A branch without that dependency builds as is. Both
  trees are only read. `up --skip-images` builds anyway when the registry lacks
  the recorded images (after a `down`), and `deploy` fails fast in that case.

## Commands

Run from the repository root or this directory.

```sh
python3 deploy/stacks/l2-e2e/scripts/l2.py up        # network, registry, clusters, images, deploy, issuers, wait for registration (--auth projected, --skip-images)
python3 deploy/stacks/l2-e2e/scripts/l2.py smoke     # chat completion through each Stargate replica + registration checks
python3 deploy/stacks/l2-e2e/scripts/l2.py status    # clusters, pods, node addresses, registration counts, image digests
python3 deploy/stacks/l2-e2e/scripts/l2.py scenario list
python3 deploy/stacks/l2-e2e/scripts/l2.py scenario pool-join
python3 deploy/stacks/l2-e2e/scripts/l2.py scenario drain
python3 deploy/stacks/l2-e2e/scripts/l2.py down      # delete clusters, registry, network (--purge also deletes .state)
```

Other subcommands: `images` (build and push only), `deploy` (helm only, uses
the recorded digests), `issuers` (`--check` validates the file with Stargate's
own parser). `up` accepts `--skip-images`, `--no-deploy`, `--auth` and
`--prune-build-cache` (deletes the harness's own 1.2 GB cargo target cache after
building, for a nearly full Docker VM disk; `up` builds images before it creates
the clusters so the cache and the clusters need not coexist). Every command is idempotent: `up` reuses what exists and
`helm upgrade --install` converges the releases.

Ownership (nothing foreign is ever touched): the harness labels what it creates
with `l2-e2e.harness=1` (Docker network, k3d node containers; the registry is
owned by being on that network). A cluster with a harness name (`l2-a`, `l2-b`,
`pool-dyn`, `pool-pylon`), a network named `l2-e2e` (`L2_NETWORK`) or a registry
container that lacks the label stops `up` with an error and is left alone by
`down`. The "API not healthy" retry deletes and recreates only a labelled cluster
created earlier in the same `up`; a reused cluster that is unhealthy is reported
and you run `down` then `up`. `down --purge` deletes only the harness's own state
dir (`.state/`, or a custom `L2_STATE_DIR` that holds the marker file
`.l2-e2e-state`).

All state is in `.state/` (Git ignores it; mode 0700, tokens in 0600 files): a
dedicated `kubeconfig` (your default kubeconfig is not touched by creation or
use; `k3d cluster delete` is run against this one too), the CA and router certificates, the token
bundle, image digests, rendered Helm values, and the issuer registry. Use the
clusters directly with:

```sh
export KUBECONFIG=deploy/stacks/l2-e2e/.state/kubeconfig
kubectl --context k3d-l2-a -n l2-e2e get pods
```

### What `smoke` checks

1. Every Stargate replica (3 across both regions) reports
   `active_inference_servers` equal to 3 on its metrics port (pool-dyn x1 plus
   pool-pylon x2). That is the registration check: every pool backend is
   registered with every replica in both regions.
2. One OpenAI streaming chat completion per replica, with `x-request-id`,
   `x-model`, `x-input-tokens` (and `x-routing-key`, the dev-auth routing key),
   returns 200 with a complete SSE stream from a pool backend.
3. With `x-routing-method: round-robin`, each replica serves from both
   `pool-dyn` and `pool-pylon`. The default power-of-n policy keeps choosing the
   larger `pool-pylon` while the mocks are idle, so round-robin is used to
   exercise both pools.

On the L2 path check 3 uses distinct first messages instead (first-turn placement
spreads them over both pools) and a fourth check asserts that every replica lists all
three replicas of both regions in its WatchStargates v2 list (`/debug/state`
`replica_discovery.list`), i.e. the two regions federate.

The script reaches pods with `kubectl port-forward` (no host ports are
published for Stargate). Stargate and router logs also show registration:
`reverse tunnel connection established inference_server_id=pool-dyn-0`.

### Scenarios (D-TST-03)

`scenario list` shows the runner. A background watcher keeps one port-forward per
Stargate replica and samples its `active_inference_servers` about every 0.5 s,
so times are measured from the event, not upper bounds.

- `pool-join`: adds a third pool-pylon backend with `helm upgrade`. Reports when
  helm returned (Pod Ready) and when every replica counted the new backend, both
  from the start of the upgrade, then removes it (in a `finally`, so a failure
  does not leave it behind) and reports when every replica dropped it.
- `drain` (graceful, no deadline): victim `pool-pylon-0`, chosen because it served
  traffic in this run (Stargate's `x-inference-server-id` and Pylon's own request
  counter and registration-stream gauge are both checked). Load runs through a
  Stargate replica in each region (at least 50 requests, round-robin), long
  streams (`max_tokens` 600, about 12 s) are pinned until one is on the victim, then
  the victim Pod is deleted. It asserts: 0 failed load requests, every long
  stream (including the one on the victim) completes with `[DONE]`, every
  replica's count dropped by one (old registration gone) and recovered when the
  replacement registered, the counts settle at exactly 3, and the old Pod UID is
  gone. Pool Pods are StatefulSets so the replacement starts only after the old
  Pod is fully gone and the dip is observable.

L2-path scenarios (need `up --auth projected`; they refuse legacy mode):

- `conversation`: N (default 16, `--conversations`) conversations, each sends turn 1
  through one Stargate replica and turn 2 (same first message, an assistant message,
  a follow-up) through a different replica, crossing regions. Asserts every request
  succeeds, both turns of a conversation land on the same pool (`x-stargate-cluster-id`)
  and on a replica of it, some conversation crosses regions, and more than one pool is
  used. Pylon's own `pylon_request_duration_seconds_count` per pool must have grown by
  at least the number of requests Stargate's headers attributed to that pool.
- `replica-shutdown`: deletes `pool-pylon-0` (one of two replicas) under load with
  long streams pinned on it. Asserts at least 50 load requests and 0 failed, every
  long stream completes including the one on the victim, every Stargate replica's
  `stargate_pool_members` for the pool dips 2 to 1 and recovers to 2, no request
  started 3 s or more after the delete is served by the victim until a replica counts
  the replacement again (less 1.5 s of sampling slack), and the sibling serves at least
  10 requests in that window.
- `pool-withdraw`: removes `pool.json` from the pool-dyn declaration ConfigMap. Pylon
  withdraws once the file is missing on two reads (the kubelet takes up to about a
  minute to drop it from the volume); asserts `/ready` turns 503, every Stargate
  replica drops the pool's `stargate_pool_members` series within 10 s of that (a
  withdraw is immediate, so a 30 s lease expiry fails the scenario), at least 50
  requests with 0 failed, and every request after the drop goes to
  the other pool. Restores the pool (declaration back, replica restarted, since Pylon
  rejoins only on restart) in a `finally`.
- `stateful`: on every replica a `/v1/responses` request with `previous_response_id`
  (and one with `conversation`) gets 400 `stateful_request_unsupported` with an OpenAI
  error object, and none of them reaches a pool: the sum of Pylon's request counters
  does not move across the refused requests (the pool must be quiet while idle first).
  `previous_response_id: null` gets 200 with a completed stream and moves the counters.
- `coverage`: redeploys pool-dyn with its region-b seed pointed at 192.0.2.1; asserts
  `stargate_pool_coverage_missing_stargates` stays 0 inside the grace (10 s after the
  join), becomes 1 on every region-a replica within 75 s (about 30 s), `/debug/state`
  names the missing replica, and clears after the seeds are restored: the gauge is
  present at exactly 0 on every region-a replica, the pool is a member on the
  region-b replica again, and `/debug/state` shows every listed replica reached (a
  missing series does not count as cleared).

`drain` and `pool-join` run in both modes (on the L2 path the drain precondition is that
every Stargate replica counts all of the pool's replicas in `stargate_pool_members`) (the load and the long streams use
distinct first messages on the L2 path, since placement is by conversation key).

Skeletons that print the intended assertion and exit 1: `drain-deadline`,
`proxy-kill`, `stargate-restart`, `region-down`. Not listed: seed unreachable,
issuer JWKS unreachable, capacity refusal, EC scope with no EC pool, hot key,
last-pool hint lost (they need the new code or auth slices).

Not built yet from D-TST-01: the small upstream client that stands in for the
LLM Gateway and presents a token. The smoke and scenario clients send the
trusted headers (`x-request-id`, `x-model`, `x-input-tokens`, `x-routing-key`)
but no gateway token.

## Swapping in the new pool proxies later

- `charts/l2-pool` has `proxy.kind` (only `pylon` today). A Dynamo-frontend
  pool proxy adds a second kind in `templates/` and is selected for `pool-dyn`
  in `CLUSTERS` / `pool_values()` in `scripts/l2.py`.
- A Pylon pool proxy keeps its role in `pool-pylon`; only the container args
  change.
- The seed (`stargate.seedAddress`) becomes the single seed name once D-DSC-02
  lands; the router `remoteWatchUrls` wiring in `deploy_l2()` goes away.
- `.state/issuer-registry.json` feeds the auth slice.

## Measured on the L2 pool path (2026-12-04, MacBook, Colima 8 CPU / 12 GiB, arm64)

Images built from `nvcf-l2` (l2-sdd-poc `8e91b6b1d`) and `dynamo-l2` (`5ce6c652c7`);
`up --auth projected --prune-build-cache`; `up` took about 4 min (build about 95 s,
clusters about 102 s, deploy and convergence about 45 s). Times are from the watcher
samples (resolution about 0.5 s).

| Check or scenario | Result |
|---|---|
| `smoke` | PASSED in 7 s. Every replica counts 3 servers; the pools served as `pool-dyn/l2-e2e/pool-proxy` and `pool-pylon/l2-e2e/pool-proxy`; every replica lists all three replicas of both regions (`a/<pod>` twice, `b/<pod>`): the regions federate |
| `conversation` | PASSED. 16 conversations, 32 requests in 11.0 s; 8 per pool; 10 conversations had turn 2 in another region than turn 1; both turns always on the same pool |
| `stateful` | PASSED on all 3 replicas: 400 `stateful_request_unsupported` in 4 to 11 ms for `previous_response_id` and for `conversation`, error object with `origin` l2, `request_id`, `model`; `previous_response_id: null` gives 200 |
| `replica-shutdown` | PASSED. About 200 load requests, 0 failed; all long streams completed (one on the victim); the victim's `/ready` turned 503 at once; `stargate_pool_members` 2 to 1 on every replica at 13.0 s (when the victim's in-flight stream ended), back to 2 at 31.1 s; no request served by the victim between 3 s after the delete and the replacement rejoining, 77 served by the sibling |
| `pool-withdraw` | PASSED. Pylon's `/ready` turned 503 about 57 to 60 s after the ConfigMap key was removed (kubelet volume sync), and every replica dropped the pool in the same sampling interval; 0 of 540 requests failed; every request after the drop went to the other pool; the pool rejoined after the restore |
| `coverage` | PASSED. Gauge 0 at 10 s, 1 on every region-a replica at 30.8 s after the pool joined; `/debug/state` names `b/<pod>` as missing (reached 2 of 3); cleared when the seeds were restored |
| `drain` | PASSED. 213 requests, 0 failed, long stream on the victim completed; `active_inference_servers` 2 at 0.3 s, 3 again at 31.9 s |
| `pool-join` | PASSED. Pod Ready 2.4 s, counted by all replicas 1.1 s (from the start of the upgrade), baseline restored 2.0 s after removal started |
| legacy `up`, `smoke`, `drain` | PASSED unchanged: `smoke` 7 s; `drain` 205 requests, 0 failed, 2 backends at 0.2 s, 3 again at 31.3 s |

Harness assumptions checked against the live system: `/debug/state` has
`replica_discovery.list.replicas[].stargate_id` and `replica_discovery.coverage.pools[]`;
`active_inference_servers` still counts replicas on the L2 path; the kubelet needs about a
minute to remove a deleted key from a mounted ConfigMap; Pylon's `/ready` turns 503 on
SIGTERM.

Observations about the product code (not fixed here):

- A deleted pool Pod takes the whole 30 s grace period to go away on both paths, although
  Stargate stops offering it within 0.3 s (`active_inference_servers`) and the control stream
  ends when its in-flight stream finishes (`stargate_pool_members` drops at about 13 s with a
  12 s stream). So the replacement joins about 31 s after the delete.
- Pool seeds are static in this harness: pool-side discovery landed in pool-link, but
  Pylon's flags still take `--l2-seed` per replica; refresh them with `l2.py deploy` after a
  Stargate Pod is replaced.

## Measured on the gRPC path (2026-12-03/04)

Images built from the merged POC checkout `nvcf-l2` (l2-sdd-poc, `ea2688ab0`, with
projected-token auth, placement and the pool-link shim) and `dynamo-l2`
(`7d27e4914e`) through `docker/Dockerfile`. Scenario times come from the watcher
samples (resolution about 0.5 s).

| Step | Time |
|---|---|
| `up --auth projected`, images (layer cache warm) | 2 s |
| `up`, image build with an empty cache mount (4 targets) | about 2 min (one cargo build; earlier cold builds from other trees took several minutes) |
| `up`, 4 x k3d create plus health checks | about 103 s |
| `up`, deploy until every replica sees all backends | about 40 s |
| `up` total, warm layer cache | 2 min 26 s |
| `up --skip-images` after `down` | builds the missing images itself, then as above |
| `up --auth legacy` over projected | 2 min 30 s; registry volume, mount, env and ConfigMap removed |
| Registry check with Stargate's parser | `ok`: `issuer registry loaded ... clusters=2` (under 1 s) |

Projected mode (`up --auth projected`): `smoke` PASSED in 6 s with pools
`pool-dyn/l2-e2e/pool-proxy` and `pool-pylon/l2-e2e/pool-proxy` served from every
replica. `scenario drain` PASSED: 208 load requests, 0 failed, 3 long streams
(one on the victim) all completed, every replica counted 2 backends 0.3 s after the
delete, 3 again 31.4 s after it, Pod replaced at 31.4 s.

Legacy mode (same images): `smoke` PASSED in 7 s; `scenario pool-join` PASSED
(helm returned at 2.3 s, all 3 replicas counted the new backend at 1.1 s, baseline
restored 1.2 s after removal started); `scenario drain` PASSED (208 load requests,
0 failed, 3/3 long streams completed, 2 backends at 0.3 s, 3 again at 31.6 s, Pod
replaced at 31.3 s).

Smoke output (abridged):

```text
l2-a/<pod>: active_inference_servers=3      (x2 replicas)
l2-b/<pod>: active_inference_servers=3
l2-a/<pod>: status=200 events=19 done=True served_by=pool-pylon-0 cluster=pool-pylon
l2-a/<pod>: clusters served = ['pool-dyn', 'pool-pylon']   (each of the 3 replicas)
smoke PASSED in 6s
```

## Findings about the current code

- Stargate exits at startup when the worker-auth Service is not yet reachable
  and restarts once (`failed to connect to worker auth endpoint`). A first
  deploy therefore shows `RESTARTS 1` on every Stargate Pod. It recovers
  without help.
- Graceful drain (measured, `scenario drain`): on SIGTERM the pool deregisters
  from every Stargate within about 0.3 s, a stream already in flight on the
  victim keeps running and completes (about 12 s), and no request fails. The Pod
  nevertheless stays until the full 30 s grace period ends (SIGKILL), so a
  container in the Pod does not exit after draining; cause not investigated.
  With a Deployment, the replacement starts while the old Pod is still
  terminating and registers the same `inference_server_id`, hiding the dip,
  so the pool Pods are StatefulSets.
- Pylon accepts one `--stargate-address`, so "one seed" is true today; the
  two-seed arrangement above is a stand-in for D-DSC-02.
- The Stargate Dockerfile builds `stargate-dev-auth` but does not package it,
  hence the `dev-auth-runtime` target in `docker/Dockerfile` (Bazel packages it in the AWS stack).

## Troubleshooting

- Pods stay Pending, node has taint `disk-pressure`: the Docker VM disk is
  nearly full (Docker build caches). Clusters here disable disk eviction, so
  this only appears if you reuse older clusters; run `l2.py down` then `up`, or
  free disk with `docker builder prune` (check what else uses that cache first).
- `KeyMismatch` in Stargate or router logs: the certificate was made by macOS
  LibreSSL. Install `openssl@3` (Homebrew) and delete `.state/router-*` and
  `.state/ca.*`, then run `up`. The script prefers
  `/opt/homebrew/opt/openssl@3/bin/openssl`.
- A cluster API never answers (`docker logs k3d-<name>-server-0` shows
  `cloud-controller-manager exited ... forbidden`): a k3s first-start race.
  `up` health-checks each cluster twice. A cluster it created moments earlier is
  recreated once; a reused cluster is never deleted automatically, so run `down`
  and `up`.
- Pods Evicted or Pending right after `up` with the Docker VM disk at 100%: the
  VM disk is full. The topology needs about 2 GiB plus the build cache; free
  space (`docker system df`) or use `up --prune-build-cache`.
- Port `6441-6444` or `5055` busy: set `L2_API_PORT_BASE` / `L2_REGISTRY_PORT`.
- Build fails pulling `nvcr.io/nvidia/distroless/cc`: log in or mirror the image
  and edit the `FROM` in your local copy; this topology does not change it.
- `smoke` check 1 times out: `l2.py status`, then `kubectl --context k3d-pool-dyn
  -n l2-e2e logs pod/pool-dyn-0-0 -c pylon` and the Stargate logs.
- Cleanup of everything this stack created: `l2.py down --purge`.
