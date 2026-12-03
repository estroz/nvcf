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

### Service-account issuers (input for the auth workstream)

Each cluster is created with a distinct service-account issuer
(`https://<cluster>.l2-e2e.test`, with a matching `jwks-uri`), because k3s would
otherwise give every cluster the same `https://kubernetes.default.svc...`
issuer and a registry could not tell pools apart. `l2.py issuers` (also run by
`up`/`deploy`) reads `/.well-known/openid-configuration` and `/openid/v1/jwks`
from each pool cluster and writes `.state/issuer-registry.json`:

```json
{"version": 0, "clusters": [
  {"cluster_id": "pool-dyn", "region": "a", "issuer": "https://pool-dyn.l2-e2e.test",
   "jwks_uri": "https://pool-dyn.l2-e2e.test/openid/v1/jwks", "jwks": {"keys": ["..."]}}]}
```

TODO: align this format with the auth workstream's issuer-registry format. The
pool "region" is a nominal placement label (a, b); pools have no region of their
own in the current code. The issuer host names do not resolve; the registry
carries the JWKS inline so nothing needs to fetch them.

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
- Images are built from this worktree with
  `src/libraries/rust/stargate/Dockerfile` (targets `stargate-runtime`,
  `pylon-runtime`, `mock-dynamo-runtime`, one cargo build of the whole
  workspace) and `docker/Dockerfile.dev-auth` (the dev worker-auth fixture,
  which the Stargate Dockerfile builds but does not package). Whatever code the
  worktree holds is what runs, so this topology tests the branch you are on.

## Commands

Run from the repository root or this directory.

```sh
python3 deploy/stacks/l2-e2e/scripts/l2.py up        # network, registry, clusters, images, deploy, issuers, wait for registration
python3 deploy/stacks/l2-e2e/scripts/l2.py smoke     # chat completion through each Stargate replica + registration checks
python3 deploy/stacks/l2-e2e/scripts/l2.py status    # clusters, pods, node addresses, registration counts, image digests
python3 deploy/stacks/l2-e2e/scripts/l2.py scenario list
python3 deploy/stacks/l2-e2e/scripts/l2.py scenario pool-join
python3 deploy/stacks/l2-e2e/scripts/l2.py scenario drain
python3 deploy/stacks/l2-e2e/scripts/l2.py down      # delete clusters, registry, network (--purge also deletes .state)
```

Other subcommands: `images` (build and push only), `deploy` (helm only, uses
the recorded digests), `issuers`. `up` accepts `--skip-images` and
`--no-deploy`. Every command is idempotent: `up` reuses what exists and
`helm upgrade --install` converges the releases.

All state is in `.state/` (Git ignores it): a dedicated `kubeconfig` (your
default kubeconfig is not touched), the CA and router certificates, the token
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

The script reaches pods with `kubectl port-forward` (no host ports are
published for Stargate). Stargate and router logs also show registration:
`reverse tunnel connection established inference_server_id=pool-dyn-0`.

### Scenarios (D-TST-03)

`scenario list` shows the runner. Implemented: `pool-join` (adds a third
pool-pylon backend, reports Pod-Ready and routable-everywhere times, then
removes it) and `drain` (graceful SIGTERM of one pool-pylon Pod under request
load through a Stargate in each region; fails on any request error).
Skeletons that print the intended assertion: `drain-deadline`, `proxy-kill`,
`stargate-restart`, `region-down`. Not yet listed: seed unreachable, issuer
JWKS unreachable, capacity refusal, EC scope with no EC pool, hot key,
last-pool hint lost (they need the new code or auth slices).

## Swapping in the new pool proxies later

- `charts/l2-pool` has `proxy.kind` (only `pylon` today). A Dynamo-frontend
  pool proxy adds a second kind in `templates/` and is selected for `pool-dyn`
  in `CLUSTERS` / `pool_values()` in `scripts/l2.py`.
- A Pylon pool proxy keeps its role in `pool-pylon`; only the container args
  change.
- The seed (`stargate.seedAddress`) becomes the single seed name once D-DSC-02
  lands; the router `remoteWatchUrls` wiring in `deploy_l2()` goes away.
- `.state/issuer-registry.json` feeds the auth slice.

## Measured on this branch (2026-12-03, MacBook, Colima 8 CPU / 12 GiB, arm64)

Run against the unmodified Stargate/Pylon code in this worktree.

| Step | Time |
|---|---|
| `up`, clusters + secrets (4 x k3d create, health checks) | about 110 s |
| `up`, image build and push, cache warm | about 5 s |
| `up`, image build, cache cold | several minutes (one workspace cargo build, plus about 1 min for dev-auth) |
| `up`, deploy (auth, Stargate, routers, pools) until every replica sees all backends | about 35 s |
| `up` total, warm Docker cache | 2 min 31 s |
| `up` again with everything present | about 1 min (mostly cluster health checks) |
| `smoke` | 6 s, PASSED |
| `scenario pool-join` | Pod Ready 4.4 s, routable on all 3 replicas 4.7 s, PASSED |
| `scenario drain` | 146 requests during the drain, 0 failed, PASSED |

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
- Graceful drain: deleting a pool Pylon Pod took about 31 s to terminate, the
  full default grace period, so one container in the Pod ignores SIGTERM until
  SIGKILL. No request failed meanwhile, because Stargate stopped routing to the
  backend. The replacement Pod registers while the old one is still
  terminating (a Deployment starts the replacement on delete; `Recreate` only
  applies to rollouts).
- Pylon accepts one `--stargate-address`, so "one seed" is true today; the
  two-seed arrangement above is a stand-in for D-DSC-02.
- The Stargate Dockerfile builds `stargate-dev-auth` but does not package it,
  hence `docker/Dockerfile.dev-auth` (Bazel packages it in the AWS stack).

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
  `up` health-checks each cluster twice and recreates it up to twice. If that
  fails, run `down` and `up`.
- Port `6441-6444` or `5055` busy: set `L2_API_PORT_BASE` / `L2_REGISTRY_PORT`.
- Build fails pulling `nvcr.io/nvidia/distroless/cc`: log in or mirror the image
  and edit the `FROM` in your local copy; this topology does not change it.
- `smoke` check 1 times out: `l2.py status`, then `kubectl --context k3d-pool-dyn
  -n l2-e2e logs deploy/pool-dyn-0 -c pylon` and the Stargate logs.
- Cleanup of everything this stack created: `l2.py down --purge`.
