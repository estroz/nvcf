# L2 end-to-end topology (local, k3d)

Local multi-cluster topology for end-to-end tests of the L2 routing layer
(SDD D-TST-01, SRD PRC-01) and a runner for the failure scenarios
(D-TST-03, SRD RES-05). It runs the current Stargate and Pylon code on the legacy
registration path, and on the L2 pool path with the separate pool relay (wire protocol 4):
the pool proxies (Pylon, the Dynamo frontend) carry requests, and one relay Deployment
per pool announces the pool, holds its lease, reads every proxy's accounting feed and
publishes the pool's state (SDD 3.6, D-PRL-09; "The separate relay" below).

It extends `deploy/stacks/stargate-dev` (`scripts/local.py`): same charts, same
reverse-tunnel TLS design, same ServiceLB addressing. It differs in using five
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
  | pool-dyn       (region a)     |      | pool-pylon     (region b)     |
  |  1 x [mock-dynamo + Pylon]    |      |  2 x [mock-dynamo + Pylon]    |
  |  cluster id "pool-dyn"        |      |  cluster id "pool-pylon"      |
  |  (placeholder for the Dynamo  |      |  (shared cluster id, per      |
  |   frontend pool proxy)        |      |   multi-backend-clusters.md)  |
  +-------------------------------+      +-------------------------------+
  | pool-alt       (region a)     |
  |  1 x [mock-dynamo + Pylon]    |
  |  a second region-a pool, so   |
  |  keys choose between two      |
  +-------------------------------+
```

| Cluster | Context | API port | Role |
|---|---|---|---|
| `l2-a` | `k3d-l2-a` | `127.0.0.1:6441` | region a, 2 Stargate replicas + router |
| `l2-b` | `k3d-l2-b` | `127.0.0.1:6442` | region b, 1 Stargate replica + router |
| `pool-dyn` | `k3d-pool-dyn` | `127.0.0.1:6443` | pool, 1 Pylon + mock-dynamo (Dynamo placeholder) |
| `pool-pylon` | `k3d-pool-pylon` | `127.0.0.1:6444` | pool, 2 Pylon + mock-dynamo, one cluster id |
| `pool-alt` | `k3d-pool-alt` | `127.0.0.1:6445` | pool in region a, 1 Pylon + mock-dynamo |

Why `pool-alt`: Stargate's first-turn placement prefers the pools of the receiving replica's
region (D-SG-12). With one pool per region every keyed placement would have a single local
candidate, and a balancer that ignored the conversation key would pass every scenario. Region a
has two pools and two Stargate replicas, so `conversation` and smoke check 3 show that a key lands
on the same pool through either l2-a replica and that keys spread over both (SRD SEL-06). The
fifth cluster costs one more k3s node (traefik and metrics-server off) and four small Pods (the
Pylon and mock-dynamo Pod and two relays), roughly 0.6 GiB of memory (estimated, not measured) and
under a minute of `up`. A second pool inside an existing pool cluster would save the node but needs
a second registry namespace or identity and a pool abstraction apart from the cluster throughout
`l2.py`.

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
The router terminates each reverse tunnel's QUIC connection (TLS included)
with that certificate and dials the named Stargate pod over a second QUIC
connection. It copies application close codes between the two, so a pool proxy
sees Stargate's GoAway close when a replica shuts down (D-SG-21) and does not
redial it; a lost leg closes the other with code 0.

### How pools register with every Stargate replica (today)

On the legacy path Pylon takes one seed (`--stargate-address`) and follows the WatchStargates
response, which lists every replica of that region plus the remote watch URLs.
Each region's router and Stargates are configured with the other region's router
as `remoteWatchUrls`, so one seed yields every replica in both regions. The
seeds differ per pool on purpose, so the two entry points are both exercised:

- `pool-dyn` seeds from `l2-a`
- `pool-pylon` seeds from `l2-b`
- `pool-alt` seeds from `l2-a`

The target design (D-DSC-02) is one seed name for the environment. On the L2 pool path
each pool passes its regional router as `--l2-discovery-seed` and the list it serves spans
both regions; the per-pool regional seeds are kept so both entry routers are exercised.
The seed address lives in the pool Helm value `stargate.seedAddress`.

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
The pool "region" is the region of the pool's cluster (pool-dyn a, pool-pylon b).
On the L2 path Stargate's first-turn placement prefers the pools of the receiving
replica's own region (`--region`, D-SG-12): l2-a places new conversations on
pool-dyn and l2-b on pool-pylon while they have headroom. The generated document is checked with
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
  (`/etc/l2/pool/pool.json`, a ConfigMap shared by the pool's proxy replicas, rendered
  from `declaration`: `backend_kind openai_http`, the model, `routing_key l2-e2e`;
  the pool's drain state is not part of it, Stargate holds that, see "Drains"), `--l2-token-file` (the projected token),
  the pod UID as its replica ID (`POD_UID`; there is no `--l2-replica-id`, with the feed the ID must be the UID,
  because the relay's roster keys on the EndpointSlice's `targetRef.uid`) and one `--l2-discovery-seed=http://<seed region router IP>:50071`
  (the same value as `stargate.seedAddress`; plaintext http in the harness, so Pylon
  warns that the token travels over http). Pylon follows Stargate's replica list from it
  (WatchStargates v2 spans both regions) and dials every listed replica, so nothing needs
  refreshing when a Stargate Pod is replaced. It drops `--stargate-address`,
  `--cluster-id`, `--backend-connectivity`, `--tunnel-protocol` and
  `--auth-token-file`, keeps `--tls-cert-path` and never passes `--quic-insecure`.
  Readiness is `GET /ready` on the metrics port: 503 only until the replica's first
  tunnel connects, then Pylon's own state (a Stargate or list outage does not make it unready;
  SIGTERM and a withdrawn declaration do). Since protocol 4 Pylon announces nothing: the metric
  `pylon_l2_stargate_member{stargate="<region>/<pod>"}` (and `pylon_l2_joined`) means tunnel connectivity only (1 while
  the tunnel to that Stargate replica is connected); membership is the relay's.
- Stargate: `llmRequestRouter.discovery.region` is the region name (`a`, `b`), so
  replicas are `--stargate-id <region>/<pod>`; `discovery.remoteRegions` makes
  `l2-a` and `l2-b` follow each other's router (the v2 environment list). The
  load-balancer config is `{"models": {"l2-model": {"algorithm":
  "first-turn-rendezvous"}}}`; Stargate refuses stateful Responses requests
  for every model.
- Federation under the issuer registry: WatchStargates v2 needs a pool token, so each
  Stargate presents its own projected service-account token (audience `stargate`)
  on its outbound watches (patched in with the registry:
  `STARGATE_WATCH_CLIENT_TOKEN_PATH`), and both regions' registries trust both L2
  clusters, listing the Stargate service account as a discovery-only identity
  (right `publish`, no routing keys, no models). The registry now has five issuers.
- Assertions use the pool ID (`<cluster>/l2-e2e/pool-proxy`) as Stargate's cluster for
  a pool (`x-stargate-cluster-id`) and the proxy Pods' UIDs as backend IDs
  (`x-inference-server-id`; `server_id`, `server_ids` map Pods to them, also for a replaced Pod).
  Two Stargate series are read apart: `stargate_pool_members{pool_id}` counts the pool's RELAY replicas that hold an accepted
  control stream (2), `stargate_l2_pool_tunnels{pool_id,model}` the pool's PROXY replicas with an open serving tunnel
  (`relay_members` and `proxy_tunnels` are the watcher extractors); `stargate_active_inference_servers` counts the
  proxy replicas Stargate can route to. A pool that is not in a replica's view has no series at all.

### The separate relay (chart mode, D-PRL-09, D-PXY-15)

Every pool of the L2 path (`charts/l2-pool`, `path: l2`) renders, next to its proxies:

- a relay Deployment `<pool>-relay` (2 replicas, RollingUpdate maxUnavailable 0 / maxSurge 1; the Pylon image with
  `command: [pylon-relay]`, the Dynamo image with `command: [dynamo-l2-relay]`), its own ServiceAccount `pool-relay`
  (only the `publish` right, registered as `publishes_for: pool-proxy`; the proxies' account keeps `serve` only), and two
  projected tokens: audience `stargate` for the control streams and `l2-feed` for the proxies' feed. It reads the
  declaration ConfigMap (no `subPath`), the L2 CA and the feed CA, its Role allows `get`/`list`/`watch` on
  EndpointSlices (and for Dynamo the DynamoWorkerMetadata verbs the operator's relay Role has). `POD_UID` is its replica ID;
  `L2_RELAY_SEED` is the pool's regional router (plaintext http: the production configuration checks stay off in k3d, the
  one thing that is not production-clean; the feed itself is verified);
- the proxies' Service `<pool>-proxy` (listing UDP 4434): its EndpointSlices are the relay's expected roster, its DNS name
  `<pool>-proxy.l2-e2e.svc` is the name on the feed certificate. The harness generates a feed CA (`.state/feed-ca.*`, apart
  from the L2 CA) and one certificate per pool (`.state/feed-<pool>.*`, Secret `<pool>-feed-tls`, and the CA as Secret
  `l2-feed-ca`), before any pool is deployed;
- the proxies' side: `PYLON_L2_FEED_LISTEN`/`DYN_L2_FEED_LISTEN` 4434, the certificate and key, the relay account
  (`l2-e2e/pool-relay`), the pod token mounted (TokenReview, a ClusterRoleBinding of `pool-proxy` to
  `system:auth-delegator`), `POD_UID` as the replica ID, and a NetworkPolicy that admits UDP 4434 only from the relay Pods
  (k3s enforces it for new flows) and keeps the proxies' TCP ports open;
- Pylon pools: a Service `<pool>-engine` over the sidecars' mock-dynamo for the relay's engine checks;
- Dynamo pools: the relay requires the runtime's Kubernetes discovery in pod mode (D-PRL-09), so the pool's Pod no longer
  uses file discovery: the chart applies the `DynamoWorkerMetadata` CRD from the dynamo checkout (read only), the
  frontend and the mocker run `--discovery-backend=kubernetes` with `DYN_NAMESPACE=<ns>-<pool>`, a headless Service
  `<pool>-workers` carries the two discovery labels with `publishNotReadyAddresses` (a frontend is ready only after the
  worker beside it registered, which needs that listing), and a Role lets the proxies' account create, update, patch and
  delete the CRs.

`l2.py` writes the issuer registry with `serve` for `pool-proxy` and `publish` plus `publishes_for: pool-proxy` for
`pool-relay`. Replica IDs are Pod UIDs, so a replaced Pod is a new replica. `declaration.perReplica` (the
pool-withdraw scenario's test device) renders one relay Deployment per relay replica with its own declaration
ConfigMap `<pool>-declaration-relay-<i>`; `relay.replicas` and `relay.stargate` (one fixed Stargate replica
instead of the list; the coverage scenario) are the other chart knobs. Relay Pods are read through the API server's pod
proxy (`relay_metrics`, port 8080): `l2_relay_stargate_replicas`, `l2_relay_proxies{expected,connected,fresh}`,
`l2_relay_withdrawn{cause}`, `l2_relay_ready`, `l2_relay_events_total`.

### Drains (D-SG-23)

On the L2 path `up` turns top-down drains on in both L2 clusters:
`deploy_l2` adds `llmRequestRouter.drains.enabled: true` to the router values (the chart passes
`--drain-configmaps=l2-drains,l2-drains-breakglass` and gives Stargate a read-only Role for the two
ConfigMaps, `llmRequestRouter.drains.configMaps` defaults to those names). Stargate watches both in
its own namespace (`l2-e2e`) of its own L2 cluster, so a drain is written to each L2 cluster
separately: `l2-drains` is the managed set (Argo CD in production, D-DEP-17, not built here),
`l2-drains-breakglass` is the hand-written set of one region. The chart does not create them; a
missing ConfigMap is an empty set, and `/readyz` is 503 until both were read once. The grpc path
(`--pool-path grpc`) and legacy mode leave drains off. A pool no longer announces its own drain: the
chart's declaration has no `desired_state` (Pylon still accepts and ignores the key).

Each data key `<name>.yaml` is one entry:

```yaml
reason: "driver upgrade on pool-pylon"          # required
select:                                         # required, at least one field
  pools: ["pool-pylon/l2-e2e/pool-proxy"]       # also clusters, regions (a, b), models, routingKeys
deadline: "2026-12-09T10:00:00Z"                # optional; at or before now means eject
endsAt: "2026-12-09T18:00:00Z"                  # optional; required (at most 4 h) for break-glass
```

By hand, in one region (`patch` needs the ConfigMap to exist: `kubectl create configmap
l2-drains-breakglass` first, or let a scenario create it):

```sh
kubectl --kubeconfig deploy/stacks/l2-e2e/.state/kubeconfig --context k3d-l2-a -n l2-e2e \
  patch configmap l2-drains-breakglass --type merge \
  -p '{"data":{"ops-1.yaml":"reason: \"INC-1\"\nselect: {pools: [\"pool-pylon/l2-e2e/pool-proxy\"]}\nendsAt: \"2026-12-09T18:00:00Z\"\n"}}'
```

The scenarios do the same through `drain_set`, `drain_remove` and `drain_clear` (they write the
ConfigMaps with `kubectl patch`, creating them when missing, and only ever touch keys that start with
`e2e-`; every drain scenario removes its entries in a `finally`, and the scenario runner clears leftovers before every scenario). `wait_drain` polls each Stargate
replica's `/debug/state` (`drains.pools`, `drains.entries`, `drains.synced`; served only on the
replica's loopback operator port 8001, `--debug-listen-addr`, which the harness port-forwards next to
the HTTP port 8000, SDD D-API-06) and the metrics
`stargate_l2_drain_entries{source,state}`, `stargate_l2_pools_draining`,
`stargate_l2_models_without_capacity` give the same view. A scenario fails with a clear message when
a replica reports `drains.enabled` false or not synced (an image or deploy without the feature).

The mode is recorded in `.state/auth-mode`. `down` forgets it, so a plain `up`
is always legacy. `up --auth legacy` over a projected deployment removes the
registry volume, mount and env var from the Stargate Deployment and the
ConfigMap, then converges.

### Operator mode (`up --operators`)

`up --operators` deploys the pools through the new operators instead of the `l2-pool` test chart (pool-dyn through
the Dynamo operator, pool-pylon and pool-alt through the Pylon Operator; it implies
`--auth projected`, `--pool-path l2` and `--dyn-pool dynamo`; switching a running chart deployment is not supported:
`down` first). The chart mode keeps working. Stargate, the routers, the issuer registry (modulo the identities) and the
span collector are the same in both modes.

| Pool | Operator | Owner resource | What the harness gives it |
|---|---|---|---|
| `pool-pylon` | Pylon Operator (this tree: chart `deploy/helm/pylon-operator`, namespace `pylon-operator`) | `InferenceEndpoint` `pool-pylon` | a `mock-dynamo` Deployment and Service as the backend (the endpoint is a Service, not a sidecar), `transport.replicas: 2`, CA ConfigMap `l2-ca`, `clusterId: pool-pylon`, `l2.discoverySeed` of the pool's regional router, `inputTPSCapacity: 1000`, `watchNamespaces: [l2-e2e]` |
| `pool-dyn` | Dynamo operator (dynamo checkout: operator subchart `deploy/helm/charts/platform/components/operator`, namespace `dynamo-system`) | `DynamoGraphDeployment` `pool-dyn` (v1beta1) with `spec.l2: {}` | a frontend and a CPU mocker component of the harness's Dynamo image, the tokenizer ConfigMap on both, the OperatorConfiguration `l2` section (`discoverySeed`, `tls.caBundle` from the local CA, `clusterID: pool-dyn`, `defaultInputTPSCapacity: 1000`, `statusInterval: 5s`) |

- The platform labels the pool namespace `l2.nvidia.com/routing-key=l2-e2e` in both pool clusters, and Stargate's
  issuer registry binds the operator-chosen identities: `pylon-pool-pylon` and `pool-dyn-l2` (`<dgd>-l2`), so the pool
  IDs are `pool-pylon/l2-e2e/pylon-pool-pylon` and `pool-dyn/l2-e2e/pool-dyn-l2`. Replica IDs (Stargate's
  `x-inference-server-id`) are the Pod UIDs of the Pylons and of the frontend (the relay's roster key); pool Pods are a
  Deployment's, with generated names.
- The separate relay (SDD D-DEP-09, D-DEP-10): each operator renders a relay Deployment (`pylon-<endpoint>-l2-relay`,
  `<dgd>-l2-relay`, 2 replicas) with its own ServiceAccount, and Stargate's registry lists it with `publish` and
  `publishes_for` the pool's account (`l2.py issuers` writes both identities). The harness gives the operators what the
  feed needs: the feed CA (generated by the harness, apart from the L2 CA) as `l2.feedCAConfigMap: l2-feed-ca` in the
  Pylon Operator's namespace and `--set-file l2.feed.caBundle=` for the Dynamo operator, the Secret
  `pylon-<endpoint>-l2-feed-tls` / `<dgd>-l2-feed-tls` (a certificate for the proxies' Service DNS name) in the pool namespace
  BEFORE the owner is created (without it the pool is refused with `FeedCertificateMissing` and no Deployment appears),
  `l2.productionConfigCheck: false` on both (the harness's seed is plaintext http; the feed is verified, not insecure),
  exactly one `l2.seeds` entry or the discovery seed, and the images that carry the relay binaries (the Pylon image has
  `pylon-relay`; the harness's Dynamo image has `dynamo-l2-relay`, so `l2.relayImage` stays empty). Both operators also render a
  NetworkPolicy for the feed (`l2.feedNetworkPolicy`, `l2.feed.networkPolicy`: on); a policy isolates every Pod it selects for
  ingress, so the harness (the "platform") adds `l2-e2e-platform-allow-tcp` (all TCP ingress; UDP 4434 stays restricted to the
  relays) or the frontend's HTTP, kubelet probes and the workers' response streams are cut. Conditions are read by the
  operators from the relay Pods' `l2_relay_*` series; the reasons were renamed (`NoReplicas`, `ProxyNotRunning`; the earlier
  `TransportPodsNotRunning` and `WaitingForUpstream` are gone, see `FLICKER_REASONS`).
- Images (`l2.py images`, also run by `up`): the Pylon Operator is built with the tree's own
  `bazel run //src/compute-plane-services/pylon-operator:image_load` (10 s warm, about 80 s cold), and only if Bazel is
  missing or fails with `docker/Dockerfile.pylon-operator` (the harness says why; `L2_PYLON_OPERATOR_BUILD=docker`
  forces it; stage 5 needed it because the Bazel target did not analyse then). The Dynamo operator is built with
  `docker build --build-context compliance=<dynamo>/container/compliance` in `deploy/operator`, because
  `make docker-build` passes no such context and stops at `COPY --from=compliance` (an upstream issue that stays).
  Both are pushed under a tag derived from the registry digest (the charts take `repository:tag`).
- The Dynamo operator is installed from its operator subchart, not the platform chart: the platform chart's
  dependencies (NATS, etcd, KAI, Grove, snapshot) are fetched from the network and none is needed here. The graph
  runs on Kubernetes discovery, the TCP request plane and the ZMQ event plane, so there is no etcd or NATS; the
  webhooks use the operator's built-in certificate controller; the subchart standalone needs
  `discoveryBackend=kubernetes` (the platform chart supplies it). The graph names `runtimeVersionOverride: 1.8.0`
  because the image reference is not a version.

How the scenarios differ in operator mode (the others run as in chart mode):

| Scenario | In operator mode |
|---|---|
| `pool-join` | the replica count is the Pylon Operator's `transport.replicas`: `helm upgrade` of the operator to 3, then back to 2 |
| `coverage` | `helm upgrade` of the Pylon Operator with ONE fixed region-a `l2.seeds` entry instead of `l2.discoverySeed`, then back; the relay and transport Deployments roll, so the gauge is printed at 10 s but not asserted inside the grace (the pool never left); the operator fixes the Pylons' seed too, so the `tunnels_without_announcement` split is not asserted |
| `relay-failover`, `drain-proxy-shutdown` | as in chart mode (`relay-failover --pool pool-dyn` also runs) |
| `relay-outage`, `proxy-leaves-roster` | the operator is stopped (its Deployment scaled to 0) while the relays are scaled to 0 or the Service selector is changed, because it puts both back within a second; resumed afterwards |
| `join-rule`, `silent-proxy` | chart mode only |
| `replica-shutdown` | the Deployment's replacement starts at once under a new name and joins every replica within a second or two while the victim drains, so the Stargate replicas count 1, 2 or 3 members meanwhile (they drop a draining victim at different times) and settle at 2; asserted: no request to the victim from 3 s on, the replacement counted by every Stargate replica (Pylon's view), 0 failed, long streams complete |
| `drain` | dip to 2 at 0.2 s, back to 3 when the replacement joins (1.2 s), the old Pod gone at 13 to 15 s |
| `pool-withdraw --via delete\|label\|label-late\|spec` | edits the owner or the namespace label instead of `pool.json`; see below |

`scenario pool-withdraw` in operator mode (`--pool pool-dyn|pool-pylon`, `--via`):

- `delete`: `kubectl delete` of the owner. The operator's finalizer `l2.nvidia.com/pool` must hold it, the pool must
  leave every Stargate replica before the owner and its Pods go, `PoolWithdrawn` must be on the owner (the Pylon
  Operator also emits `PoolWithdrawing`), the owner is created again and its generation must be strictly above the
  withdrawn one.
- `label`: the platform removes the namespace label and puts it back the moment every Stargate replica dropped the pool
  (before the operator scales the transport down, which it does within seconds); `status.l2.generation` must rise
  strictly, the Pods must be the same (no restart), the pool rejoins. Losing the race is retried up to three times.
- `label-late`: the same, but the label returns after the pool was gone for a while; the operator then brings the
  Pods back by itself (the Pylon Operator scaled the transport to zero first).
- `spec` (DynamoGraphDeployment only): `spec.l2` is removed and set again.
- Always: the routing state is sampled every 0.1 s from the drop (never re-admitted, no gap above 0.5 s), Stargate logs no
  proxy connection of the pool after the drop, 0 failed requests under load, every request after the drop goes to the
  other pool, the conditions return to True, and Stargate logs each relay replica's announcement at the new generation (the relays withdraw and announce; the proxies only close and reopen their tunnels).
  A kubelet needs up to about 90 s to show a Pod a changed ConfigMap, so a run takes one to four minutes.

Operator checks (`scenario op-...`, each on every pool unless `--pools` names one):

- `op-status`: `L2Accepted`, `L2Routable` and `L2Coverage` reach True; `status.l2` and `pool.json` agree on the
  generation; `Unknown`/`MetricsUnavailable` is waited out, never counted as False.
- `op-tuning`: `spec.l2.weight` 50 reaches `pool.json` at once and Stargate (`pool announcement applied ... weight=Some(50)`
  for every proxy replica) within the kubelet sync; Pod UIDs, restart counts and the generation are unchanged, members never dip,
  `L2Routable` never turns False; the weight is then removed again.
- `op-delete`, `op-label`, `op-label-late`, `op-spec`: `pool-withdraw` with that `--via` on every pool.
- `op-no-label`: an owner in a second, unlabelled namespace the operators watch gets `L2Accepted=False` with reason
  `NoRoutingKey` and no pool in Stargate; the namespace is then labelled with a key the issuer registry does not bind to
  it, and `L2Routable` must not be True and must name Stargate's refusal code `not_authorized`.
- `op-status` also asserts the shared vocabulary (`Accepted`, `Member`, `AllStargates`) and that the Pylon transport
  Pods have `terminationGracePeriodSeconds` of at least 100. `pool-withdraw --via label|label-late|spec` also asserts that
  the pool's ServiceAccount UID is unchanged and that no Warning for `NotMember`, `Pending`, `ProxyNotRunning`,
  `NoReplicas` or `NotRoutable` is raised between the re-declaration and the pool being a member again; with
  `--via label` the frontend Pod stays Ready throughout.
- `op-partial`: the issuer registry of the Stargate region that is not the pool's seed loses the pool; with the Pods
  restarted both owners must read `L2Routable` True and `L2Coverage` `Partial` (the same reason on both), the refusing
  region must count no member, and after the registry is restored `AllStargates`.
- `op-frontend-start`: the routing-key label is removed, the frontend Pod deleted 3 s later (its replacement starts
  while `pool.json` is absent) and the label returns; the pool must rejoin by itself, the pool's ServiceAccount must be the
  same object (same UID), the end state must be the expected frontend Pod(s), all Ready, and the Pod stays Ready and
  unrestarted for 20 s.

## Prerequisites

- Docker (tested with Colima on macOS arm64, 8 CPUs, 12 GiB), `k3d` 5.x,
  `kubectl`, `helm` 3.x, `python3` 3.9+, and OpenSSL 3. On macOS install
  Homebrew `openssl@3`; the script prefers it over the system LibreSSL (see
  Troubleshooting).
- Roughly 6 GiB of memory for the five idle clusters plus the Rust build, and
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
python3 deploy/stacks/l2-e2e/scripts/l2.py up --operators   # the pools through the operators (see "Operator mode")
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
   `active_inference_servers` equal to 4 on its metrics port (pool-dyn x1,
   pool-pylon x2, pool-alt x1). That is the registration check: every pool backend is
   registered with every replica in both regions.
2. One OpenAI streaming chat completion per replica, with `x-request-id`,
   `x-model`, `x-input-tokens` (and `x-routing-key`, the dev-auth routing key),
   returns 200 with a complete SSE stream from a pool backend.
3. With `x-routing-method: round-robin`, each replica serves from every pool.
   The default power-of-n policy keeps choosing the larger `pool-pylon` while the
   mocks are idle, so round-robin is used to exercise every pool.

On the L2 path check 3 uses distinct first messages instead (at least 8 per replica, at most
24). First-turn placement prefers the replica's own region (D-SG-12), and an idle fleet has
headroom everywhere, so every replica must place them on the pools of its region and on no other
(l2-a on pool-dyn and pool-alt, both, by key; l2-b on pool-pylon), and each pool is placed by its
region's replicas. With
`--dyn-pool dynamo` the Dynamo pool is placed by l2-a, and reached from every replica through the
gateway's pool hint, which is a separate sub-check (3 hinted requests per replica; from l2-b the
hint crosses regions). The check ends
by printing each pool's weight and weight source from Stargate's request spans (below) and fails
when a pool's weight was not its published `max-input-tps`. A fourth check asserts that every replica lists all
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
  streams (`max_tokens` 600, about 12 s) are pinned until one is on the victim (on the
  L2 path through the l2-b replica: only the pool's own region places on it), then
  the victim Pod is deleted. It asserts: 0 failed load requests, every long
  stream (including the one on the victim) completes with `[DONE]`, every
  replica's count dropped by one (old registration gone) and recovered when the
  replacement registered, the counts settle at exactly 3, and the old Pod UID is
  gone. Pool Pods are StatefulSets so the replacement starts only after the old
  Pod is fully gone and the dip is observable.

L2-path scenarios (need `up --auth projected`; they refuse legacy mode):

- `conversation`: N (default 24, `--conversations`) conversations, each sends turn 1
  through one Stargate replica and turn 2 (same first message, an assistant message,
  a follow-up) through a different replica, crossing regions. Placement is local first
  (D-SG-12). Asserts every request succeeds, turn 1 lands on a pool of its replica's region
  (`x-stargate-cluster-id`), turn 2 lands on turn 1's pool when it goes through the same region
  and on a pool of its own region when it crosses regions without a hint, each turn is served by
  a replica of its pool, some conversation crosses regions, some unhinted conversation has both
  turns through the two l2-a replicas (region a's two pools make the conversation key choose, so
  landing on one pool there shows SRD SEL-06 end to end; about a third of the conversations do),
  and every pool gets at least one conversation by placement alone (no hint; region a's are spread
  over pool-dyn and pool-alt by key and capacity). It prints the placement share and each
  pool's weight and weight source, and fails when a source is not `max-input-tps`. A Dynamo
  pool also gets 6 hinted conversations (the hint path, kept separate: both turns on it, in any
  region). Pylon's own `pylon_request_duration_seconds_count` per pool must have grown by
  at least the number of requests Stargate's headers attributed to that pool.
- `region-placement` (D-SG-12, SRD SEL-05, SEL-07; about 1 minute): through one replica of each
  region. (1) 6 conversations start through l2-a (turn 1 on a region-a pool) and send their next
  turn through l2-b with the gateway's hint (`x-stargate-last-cluster-id`) naming that pool: it
  serves the turn, on one of its proxy replicas. (2) The same turn through l2-b without the hint
  lands on a region-b pool (an unhinted continuing turn follows the local-first order). (3) New
  conversations through l2-b: 8 idle ones all land on region b; then long streams (about 12 s
  each) go through l2-b one at a time until one lands outside region b, which must happen only once
  at least the pool's engine concurrency (`pylon.maxEngineConcurrency`, 25) is in flight there;
  8 new conversations sent while as many are still in flight land on a region-a pool; once the
  streams end, new conversations return to region b within 15 s and the next 8 all land there.
  Stargate's request spans (the collector) must
  show `routing.placement` and `selected_cluster.region` for each: `hint` and `a` for the hinted
  turns, `home` or `walk` and `b` for the unhinted turns and the idle conversations, `home` or
  `walk` and `a` while region b is full (the widened rendezvous, not a spill or the fallback).
- `replica-shutdown`: deletes `pool-pylon-0` (one of two replicas) under load with
  long streams pinned on it (started through l2-b, the pool's region). Asserts at least 50 load requests and 0 failed, every
  long stream completes including the one on the victim, every Stargate replica's
  `stargate_l2_pool_tunnels` for the pool (the proxies with a serving tunnel) dips 2 to 1 and
  recovers to 2 (a replacement is a new Pod with a new UID, so it is a new replica; the pool's
  relays do not move), no request started 3 s or more after the delete is served by the victim
  until a replica counts the replacement again (less 1.5 s of sampling slack), and the sibling
  serves at least 10 requests in that window.
- `pool-withdraw` (`--pool pool-dyn`, the default, or `--pool pool-pylon`, `--replicas N` proxies): the RELAY withdraws a
  pool (D-PRL-02), so the scenario deploys the pool with one relay Deployment per relay replica, each with its own
  declaration ConfigMap (`declaration.perReplica`; the proxies keep the shared one) and deletes `pool.json` from them. Every
  declaration carries a `generation`, the declaration's creation time in Unix milliseconds (stamped at the first deploy, kept
  across redeploys, strictly raised for every recreation; passed to the chart as a string, since Helm prints a large number
  from a values file in exponent form, which the proxies refuse). A relay reads the file every 5 s (withdraw after two misses)
  and the kubelet shows each Pod a changed ConfigMap on its own schedule, 5 to 90 s.
  - (a) The deletion is shown to the proxies and relay 0, and to relay 1 15 s after relay 0 withdrew (read from its
    `l2_relay_withdrawn`). Every Stargate replica drops the pool's relay members within 10 s of relay 0 withdrawing (a withdraw is
    immediate; the 30 s lease must not be what drops it; the `withdraw` ends every member announcing that generation or lower,
    relay 1's included, and relay 1 is then refused by the tombstone and withdraws locally, cause `refused`), and the pool stays
    gone: membership is sampled every 0.1 s (no gap above 0.5 s) from the drop until every relay and proxy has seen the deletion
    plus 5 s, and no sample shows a member. A Pylon replica turns `/ready` 503 when its own copy is gone; the Dynamo frontend
    stays 200 and logs that it closed its tunnels. At least 50 requests, 0 failed, every request after the drop goes to the other
    pool, and Stargate logs no announcement and no connection of the pool in the settled window.
  - (b) The declaration is recreated within the tombstone hold with a new generation, strictly above the deleted one and equal to the
    wall clock at the recreation; both relays rejoin without a restart (a member on every Stargate replica), the proxies dial
    again without a restart (`/ready` 200, a tunnel on every replica), every proxy serves at least 2 requests, and Stargate's log
    (`pool announcement applied`) shows each relay's announcement at the new generation.
  - (c) A recreation that reaches relay 0 before relay 1 sees the deletion (relay 0 is given generation N+1, and once Stargate
    logged its announcement relay 1 is shown the deletion of N and, after it withdrew, N+1): the withdrawal of N ends only members
    that announced N or lower, so the pool is never unroutable on any Stargate replica for longer than one heartbeat (1 s plus the
    0.5 s sampling resolution), ends with both relays at N+1 and every proxy serving, and no request fails.
  Also asserted: relay and proxy Pods keep their UIDs and restart counts through the whole scenario; the scenario then deploys the
  pool in its usual shape (one relay Deployment, shared declaration) with a generation above everything it wrote. The evidence
  printed: the relays' withdrawal causes, each Stargate replica's withdraw frames and fence counters. A run takes 6 to 7 minutes
  (three kubelet syncs per relay).

- `stateful`: on every replica a `/v1/responses` request with `previous_response_id`
  (and one with `conversation`) gets 400 `stateful_request_unsupported` with an OpenAI
  error object, and none of them reaches a pool: the sum of Pylon's request counters
  does not move across the refused requests (the pool must be quiet while idle first).
  `previous_response_id: null` gets 200 with a completed stream and moves the counters.
- `coverage`: since the separate relay a pool's coverage is its RELAY's (a pool is covered where a relay member reports the
  replicas it reaches, `connectedStargates`) and the proxies' serving tunnels are a second signal. Redeploys pool-pylon with
  its two relays pointed at ONE region-a replica (`L2_RELAY_STARGATE`; a relay dials one replica or the list, never several
  fixed ones) while the proxies still follow the list and dial all three. Asserts on the replica the relays reach:
  `stargate_pool_coverage_missing_stargates` stays 0 inside the grace (10 s after the join), becomes 2 within 75 s (about 30 s)
  and `/debug/state` names exactly the other two replicas; on those two, which hold the proxies' tunnels and no announcement,
  the pool is a `tunnels_without_announcement` split after the split grace (coverage grace plus a lease, 60 s; chart mode) while
  it stays routable there on its lease, which the proxies' live tunnels renew (pool-hint requests through those replicas are served by
  it: the relay-outage rule; only a pool that was never announced is not routed, see `join-rule`).
  Then the discovery seed is restored and coverage clears: the gauge present at 0, a relay member on every replica, `/debug/state`
  shows every listed replica reached, no split.

`drain` and `pool-join` run in both modes (on the L2 path the drain precondition is that
every Stargate replica holds both of the pool's relays (`stargate_pool_members` equal to 2) and every proxy's tunnel
(`stargate_l2_pool_tunnels` equal to the pool's proxy count), asserted apart) (the load and the long streams use
distinct first messages on the L2 path, since placement is by conversation key).

- `stargate-restart`: deletes one of the two region-a Stargate Pods under load through
  the other replicas. Nothing is redeployed: pools follow the replica list. Asserts at
  least 50 requests with 0 failed, the pools' relay members (`stargate_pool_members`) and proxy tunnels
  (`stargate_l2_pool_tunnels`) on the surviving replicas never below target, the replacement Pod holds
  every pool's two relay control streams and every proxy's tunnel (pool-dyn 1, pool-pylon 2), every Pylon replica reads
  `pylon_l2_stargate_member` 1 for the replacement (its tunnel) and no longer 1 for the old replica (the Dynamo frontend, with no such
  metric, is checked on the Stargate side only), the survivors list the replacement
  and no longer the old replica, and no pool Pod was restarted or replaced (same UIDs).
  Reports the time to Ready and to full membership. The list carries what pools dial without any harness patch: the
  chart passes `--replica-ingress-address` (the regional router's udp/50072, from
  `backendRouter.pylonReverseTunnelDialAddress`) when `discovery.region` is set, and
  Stargate defaults each replica's SNI to the advertised-hostname template.

Relay scenarios (the separate relay, D-PRL-09, D-PXY-15, D-SG-08; L2 path; `--pool` picks the pool, default pool-pylon). Each runs
under load through a Stargate replica of each region plus a pool-hint load (`x-stargate-last-cluster-id` names the pool), reads
Stargate's per-pool series (`stargate_pool_members` for relays, `stargate_l2_pool_tunnels` for proxies,
`stargate_l2_pool_view_age_seconds` and `..._view_missing` for the state it holds) and the relays' own `l2_relay_*` series:

- `relay-failover`: deletes one of the two relay replicas. 0 failed requests and the pool keeps serving; on every Stargate replica the
  pool's relay members dip 2 to 1 and the pool is never unroutable (never below 1 for longer than one heartbeat); the state
  continues from the other relay: the age of the oldest value Stargate holds never passes the 5 s freshness window (plus 2.5 s of slack),
  the surviving relay's `pool_state` events keep rising and it is the same Pod; the replacement relay joins and every replica counts 2
  again.
- `relay-outage`: scales both relays to zero (operator mode: the operator is stopped meanwhile). The relay members leave every replica, but
  the pool, a member with live tunnels, keeps its tunnels and serves pool-hint requests (at least 20 in 25 s, 0 failed); its values age
  out (the oldest passes the window); a proxy replica that starts meanwhile (one proxy Pod is deleted: its replacement has a new UID and no
  roster entry) is routable with unknown load and serves; then the relays come back: 2 members on every replica, values fresh, none missing.
- `proxy-leaves-roster`: takes one proxy Pod out of its Service (chart mode: removes the label the Service selects; operator mode: the other
  Pods get a label and the Service requires it, with the operator stopped) while it keeps running with its tunnel open. Both relays drop
  it from the roster (`l2_relay_proxies{expected}` 2 to 1) and, from 6 s after that, no request is served by it (Stargate routes to a
  proxy a relay once listed only while the newest roster lists it), its tunnel stays up on every replica, the sibling serves, nothing
  fails, the Pod is the same Pod; put back, it is listed and serves again.
- `join-rule` (chart mode): uninstalls pool-pylon, waits until no Stargate replica holds it (its lease, 30 s), installs it with its relays
  at zero. Every proxy's tunnel reaches every Stargate replica (6 "accepted but not routed" log lines), the pool has no relay member and
  not one request reaches it in 20 s (0 failed: the other pool serves); the relays are then started and the pool takes traffic within
  30 s. (Reinstalling within the lease is not this case: the tunnels attach to the pool the lease still holds.)
- `silent-proxy` (chart mode): freezes one Pylon (SIGSTOP from the node; the Pod stays Running and Ready). A proxy in the relay's roster
  without a fresh feed makes the pool totals absent: both relays read fewer `fresh` than `expected` proxies within 12 s (5 s by the freshness
  window), the oldest value Stargate holds for the pool ages past the window, requests started more than 20 s after the freeze all succeed;
  after SIGCONT both relays read it fresh again and the values are fresh. (Stargate has no series for the totals themselves; the relay's
  `l2_relay_proxies` and the view age are the observables.)
- `drain-proxy-shutdown`: a managed drain entry (deadline 90 s) selects the pool while 6 conversations run on it, then one of its proxy Pods is
  deleted. Every relay logs the drain, continuing turns keep reaching the pool until the deadline (through the sibling after the delete),
  no new conversation lands on it, nothing is served by the shutting-down proxy from 3 s after its delete (its own draining blocks it),
  no turn fails, and after the entry is deleted new conversations land on the pool again.

Top-down drain scenarios (D-SG-23; need the L2 path, see "Drains"). Before each scenario the runner puts
back a Role rule a killed run left revoked and deletes leftover `e2e-` entries (`clear_stale_drain_state`),
and every drain scenario removes its own entries on exit. "New conversations" are first turns (the load of
every Stargate replica, a fresh first message each); "continuing turns" are the next turns of running
conversations (same first message); the pool a request reached is read from `x-stargate-cluster-id`.
Placement prefers the receiving replica's region (D-SG-12): a replica places new conversations on its own
region's pool while that pool has headroom and does not drain, and a continuing turn without the gateway's
hint follows the same local-first order. So the scenarios start a pool's conversations, send their
continuing turns and pin long streams through the replicas of the pool's region (pool-dyn and pool-alt:
l2-a, pool-pylon: l2-b), and "new conversations land on the pool again" is read on those replicas; the other
region's replicas move to the drained pool's region only through the hint (`drain-eject`'s hinted load,
`drain-breakglass`'s l2-b load).
Times are measured on the harness's monotonic clock from just before the `kubectl` call that wrote the
entry. Deadlines and endsAt are written on the cluster's clock: `require_drains` measures the Docker VM's
clock against the host's once per run (it writes an entry that selects nothing and compares the time Stargate
stamps as `last_sync` with the host's, accurate to a fraction of a second) and prints the skew; the checks
use the same clock.

- `drain-topdown` (`--deadline SECONDS`, default 60; `--drain-pool pool-dyn` drains the Dynamo frontend's
  pool instead, also for `drain-deadline` and `drain-eject`): under load and 10 running conversations, a
  managed entry selecting pool-pylon's pool ID is written to `l2-drains` in BOTH L2 clusters with a
  deadline 60 s ahead, while two long streams are in flight on the pool. Asserts: every replica shows the
  pool draining within 10 s (entry in force, deadline and name as written), with the pool's cluster, region,
  routing key and model and `drains.models` showing 3 pools, 1 draining; no new conversation lands on the
  pool later than 10 s after the apply (a bound, not a measurement: the scenario prints the last landing
  after the apply per replica, or "none" when there was none, and the maximum with the number of replicas)
  and none later than 1 s after a replica showed the drain; continuing turns of the conversations on the
  pool keep reaching it until the deadline (3 s margin) and are all on the other pool 5 s after it,
  conversations on the other pool never move, no turn fails; the long streams complete; the pool's
  `complete` flag follows its rule (in flight 0, or the deadline passed) and is true after the deadline; the
  metrics show the entry in force and one pool draining; every replica sent at least as many `drain` frames
  as the pool has relay members (2) after the apply and again after the delete (polled until the counter gets there; since
  wire protocol 4 the frames go to the relays' control streams); every RELAY logged the drain start and end (the
  proxies take no part: the relay reports the pool draining, which admits continuing turns, while a proxy's own draining
  always blocks it); deleting the entry ends the drain on every replica and new conversations land on the pool again
  within 15 s.
- `drain-deadline`: `drain-topdown` with a deadline of 5 s, shorter than the long streams (about 12 s). It also
  requires, from the streams' own timestamps, that a long stream on the pool was still running more than
  1.5 s after the deadline, and that a replica showed the pool `complete` with `in_flight` above 0 then, so
  `complete` follows the deadline and not only an empty pool; every stream still completes.
- `drain-eject`: a deadline 60 s in the past. Under new conversations, a pool-hint load
  (`x-stargate-last-cluster-id` names the pool) through a replica of each region and continuing turns:
  every replica shows the pool draining, `complete` and past its deadline; from 1 s after a replica showed it
  no request of any kind reaches the pool; Pylon's own request counters on the pool stand still over a 20 s
  window; continuing turns move at once (the last turn on the pool is at most 10 s after the apply). It also
  fails on a broken fleet: the other pool's own counters must move over the window, every replica's load must
  have reached it at least 10 times, no load or hinted request may fail from 1 s after the apply, and every
  hinted request must get 200 (placed elsewhere, not refused). Deleting the entry returns the pool within 15 s.
- `drain-breakglass`: an entry in `l2-drains-breakglass` in l2-a only, selecting one of l2-a's own pools (pool-dyn),
  endsAt 90 s ahead, no deadline (the entry shows `deadline` null and `default_deadline_ms` 300000). The pool
  drains on both l2-a replicas (source `breakglass`, in force) and on no l2-b replica; from 1 s after a
  replica showed the drain until 1 s before endsAt no new conversation through l2-a lands on it; l2-b (the
  other region's entry point, whose new conversations carry the gateway's hint naming the pool, since l2-b
  places its own on pool-pylon; a hint naming a draining pool is not followed) keeps routing at least 10 to
  it over the window, the l2-b replicas are re-read 2 s before endsAt and still show no drain, and each takes
  at least one in the last 10 s; after endsAt the entry is `expired`,
  `l2_drain_entries{source="breakglass"}` is `expired` 1 and `in_force` 0, and each l2-a replica takes new
  conversations on the pool again within 10 s (the delay is printed). Then two invalid break-glass entries are
  written to l2-a, endsAt 5 h ahead (over the 4 h limit) and no endsAt: both are reported `invalid` with an
  error that names endsAt, the metric shows `invalid` 2, the pool does not drain and keeps taking new
  conversations.
- `drain-selector`: on l2-a only, one managed entry is rewritten through ten selector cases (pool ID; clusters
  ORed with an unknown one; region b; region a, which drains pool-dyn and pool-alt; region a AND cluster
  pool-pylon, which selects nothing; models AND cluster pool-dyn, which drains the whole pool; a model nobody
  serves; routing key AND cluster; a routing key nobody has; the model alone, which drains every pool). For each: both l2-a replicas show exactly the
  expected pools draining, `l2_pools_draining` and `drains.models` agree, new conversations land only on pools
  that do not drain (all get 503 when both drain), and `models_without_capacity` and
  `l2_models_without_capacity` name the model exactly when both drain. Then a valid entry next to an entry with
  an unknown field, one with an empty selector and one whose key lacks `.yaml`: the valid one applies, the
  others are reported `invalid` with an error (`l2_drain_entries{source="managed",state="invalid"}` 3) and
  have no effect. The topology has one routing key and one model, so the routing-key and model selectors are
  tested with ANDed `clusters` and with values nobody has.
- `drain-restart`, in two phases on l2-a. Phase 1: with a managed drain of one of l2-a's own pools (pool-dyn, which
  l2-a would place new conversations on if it missed the drain) in force (deadline 15 min ahead), one
  l2-a Stargate Pod is deleted and the replacement is probed (about every 0.3 s) from the moment its container
  runs: a new conversation straight to the Pod (a port-forward reaches a Pod that is not Ready; no client
  does), its `/readyz`, `/debug/state` and metrics. Asserts: no new conversation reaches the pool through the
  replacement or through the surviving replica (whose load must have reached the other pool at least 10 times
  with no failure); the pool is never in the replacement's view without draining; the replacement becomes
  Ready; once the pool is in its view, continuing turns still reach it and 8 new conversations all succeed on
  the other pool. This phase shows that a pool joining a replica after it read the drains is drained; it cannot
  show that Ready waits for the read, because the 5 s warmup also holds Ready back and the read ends sooner.
  Phase 2 holds the read back: Stargate's Role loses its rule for the drain ConfigMaps in l2-a (restored in a
  finally, and by the next scenario if the run is killed) and another Pod is deleted. The replacement must stay
  not Ready for 25 s, well past the warmup, with `drains.synced` false, `l2_drain_synced` 0 and
  `l2_drain_watch_errors_total` above 0, and the router Service must not list it as a ready endpoint in any of
  the samples taken every 0.3 s (so it gets no client traffic). Every probe of it while `drains.synced` is
  false (read before and after the chat, so a sync in between decides nothing) must be refused as an unsynced
  Stargate refuses inference: 503 with `x-stargate-error-code: drains_not_synced` (or that code in the OpenAI
  error body), `Retry-After: 5`, and no `x-stargate-cluster-id` or `x-inference-server-id`, while `/readyz` is
  503 and `/healthz`, `/debug/state` and `/metrics` answer; at least 20 such probes, so the check cannot pass
  without exercising the gate (`sync_gate_problems`, a pure function with unit tests). A probe of a synced
  replica, in phase 1 and after the restore, is never refused with that code and never reaches the drained
  pool; phase 1's "pool in view and not draining" counts only probes of a synced replica. After the rule is back
  the replacement must read the ConfigMaps, turn Ready within 120 s, and show the entry in force and the pool
  draining.
- `drain-watch-outage` (about 5 minutes): on l2-a, with an entry selecting one of l2-a's own pools (pool-dyn), (1) an
  entry edited to an invalid one is reported `invalid`
  with an error, still applies with its last valid reason, the pool stays drained on both replicas and takes no
  new conversations, `l2_drain_entries{state="invalid"}` is 1; editing it back makes it `in_force` with the new
  reason. (2) Deleting the whole `l2-drains` ConfigMap is an empty set: the entry and the drain are gone within
  10 s, the source stays synced and the pool takes new conversations. (3) With the entry written again and the
  Role rule revoked, the scenario waits until `l2_drain_watch_errors_total` rises on both replicas (a watch that
  is already open survives the revoke until the apiserver ends it, at most 290 s), checking every 5 s that the
  pool keeps draining, `drains.synced` and `l2_drain_synced` hold and `/readyz` stays 200. Then the entry is
  edited to select pool-pylon instead; 10 s later the edit must not be applied (pool-dyn still drains, the
  entry still shows the old reason). The rule is restored and the edit must land on both replicas within 120 s
  (the watch backs off at most 30 s); the time is printed.

Not covered by any scenario: the caps (1000 entries per ConfigMap, 16 KiB per value, 256 values per selector
field), an endsAt just under the 4 h limit, a pool joining while an entry is in force other than through a
Stargate restart, and `models` or `routingKeys` selectors on a topology with more than one model or key.
`drain-deadline` in operator mode, `drain-topdown --drain-pool pool-dyn` in chart mode, and
`drain-breakglass`, `drain-selector` and `drain-watch-outage` in operator mode are not run.

Skeletons that print the intended assertion and exit 1: `proxy-kill`, `region-down`. Not listed: seed unreachable,
issuer JWKS unreachable, capacity refusal, EC scope with no EC pool, hot key,
last-pool hint lost (they need the new code or auth slices).

Not built yet from D-TST-01: the small upstream client that stands in for the
LLM Gateway and presents a token. The smoke and scenario clients send the
trusted headers (`x-request-id`, `x-model`, `x-input-tokens`, `x-routing-key`)
but no gateway token.

## Placement weights from Stargate's request spans

Stargate shows a pool's placement weight and where it came from only in the request span
(`selected_inst.max_input_tps`, `selected_inst.pulsar_weight_source`: `max-input-tps`,
`last-mean-input-tps-fallback`, or `default`; `routing.placement`: hint, home, walk, spill),
not in `/debug/state` or a metric. On the L2 path `up` therefore deploys an OpenTelemetry
collector (`otel/opentelemetry-collector` 0.116.1, pinned by digest, mirrored into the harness
registry, non-root with a read-only root file system) in each L2 cluster and points Stargate's
`observability.tracing.endpoint` at it; its debug exporter prints every span to the Pod log. `smoke`
and `conversation` read those logs and print, per pool, the weight(s), the weight source(s) and
the placement steps, and fail when a pool was never placed by weight or its weight source is not
`max-input-tps` (a pool placed with `default` published no input rate).

## Dynamo-frontend pool (off by default)

`up --auth projected --dyn-pool dynamo` makes pool-dyn a real Dynamo frontend (`python -m
dynamo.frontend` with the L2 pool proxy, backend kind `dynamo`) with a CPU mock engine
(`python -m dynamo.mocker`) behind it, so the topology covers both backend kinds. pool-pylon
stays Pylon in front of mock-dynamo. Legacy auth always uses Pylon. Run it with `L2_DYNAMO_SRC` at a
dynamo checkout that has the L2 frontend (now `dynamo-l2`); results are below.

- Image: `l2.py dynamo-image [--no-push] [--prune-build-cache]` builds `docker/Dockerfile.dynamo`
  from `L2_DYNAMO_SRC` (default: the `ai-dynamo/dynamo-l2` checkout; point it at the frontend
  branch's worktree for the L2 flags). A staging directory with the checkout's tracked files only
  (`git ls-files` under `lib/`, `components/src/dynamo` and the root build files; untracked files
  such as `.env`, `.cargo/config.toml` or a `.venv` never enter the build context, and a symlink
  is recreated only when its target stays inside the checkout, never followed out) is the named
  context `dynamo-src`: new untracked source files are not built, `git add` them. The base images are
  pinned by digest and the Python packages by version (`maturin 1.16.0`, `hatchling 1.33.0` and the
  runtime set). `images` builds this image too when pool-dyn is a Dynamo pool, and
  `dynamo-image` records its digest in `.state/images.json` (other entries are kept), so
  `deploy` works after either. The wheel is built
  with `maturin build --release` in a `python:3.11-bookworm` stage with Rust 1.96.1 and the release
  profile overridden (no LTO, 16 codegen units, no debug info, stripped; `nixl-sys` falls back to its
  stub, so no NIXL). The runtime stage is `python:3.11-slim-bookworm` with both wheels installed
  `--no-deps` plus `uvloop pydantic msgspec PyYAML jinja2 packaging typing_extensions aiohttp`
  (found by running the frontend: `aiohttp` is imported by `dynamo.common.http`; `numpy`,
  `transformers` and the Kubernetes client are not needed).
- Pod (chart `proxy.kind: dynamo`, needs `path: l2`): a `frontend` and a `mocker` container of one
  image on Kubernetes discovery in pod mode (since the separate relay; before it, file-based discovery
  `DYN_FILE_KV`; see "The separate relay"; no etcd or NATS) and the
  tokenizer files from a ConfigMap (`l2-model-files`, made by `l2.py` from the checkout's
  `mock-llama-3.1-8b-instruct` sample model). The frontend gets `--l2-discovery-seed`,
  `--l2-pool-config` (the same declaration ConfigMap as Pylon with `backend_kind: dynamo`),
  `--l2-token-file` and `--l2-tls-ca-path`, never `--l2-tls-insecure` (the replica ID is `POD_UID`);
  readiness is `GET /health` (503 only until the worker registered and a Stargate replica first
  counted the replica a member; then open for good, like Pylon's: a Stargate outage and a withdraw
  leave it 200, only a SIGTERM drain turns it 503), liveness and startup `GET /live`.
  `--l2-input-tps-capacity` is `dynamo.inputTpsCapacity`, default `pylon.initialInputTps` (1000):
  the frontend publishes it as `max_input_tps`, Stargate's placement weight, so the two kinds of
  pool weigh the same (the chart refuses a non-positive value). Both containers run with a
  read-only root file system and `emptyDir`s for `/tmp` and the home directory. The chart refuses a dynamo pool without the
  image or model ConfigMap, a declared model that is not the served one, a `backend_kind`
  mismatch, `l2.seeds` (the frontend's `--l2-seed` names one replica), and the grpc path.

Measured on the Colima VM (8 CPU, 12 GiB, arm64) in two stages.

Stage 1, against `dynamo-l2` `l2-sdd-poc` `3fcc66264b`, which had no L2 frontend flags (this
validated the build and the mock engine, not L2):

| Item | Result |
|---|---|
| Cold build | about 9 min wall in two runs (a missing `libprotobuf-dev` stopped the first run in a build script after 3.5 min of compiling; the second finished in 3 min 30 s from the cached target), including pulling the Rust and Python base images |
| Rebuild, nothing changed | 4 to 30 s (layer cache) |
| Image size | 634 MB (the stripped `dynamo._core` extension is 195 MB, Python base 130 MB, dependencies about 150 MB); 875 MB with numpy and a wheel layer |
| Disk | 4.9 GB used before, 16.8 GB peak (+11.8 GB: base images, cargo registry, 3.9 GB target cache), 13.0 GB after pruning the target cache mount (the 1.7 GB cargo registry cache is shared with the Stargate build and kept) |
| `--help` of frontend and mocker | run with the short dependency list |
| Frontend plus mocker, file discovery, one container | `/health` 200 about 4 s after start; `/v1/models` lists `l2-model`; 90 MiB memory idle |
| Streaming chat completion | 200; usage `completion_tokens` equals `max_tokens` (16 and 600); a request without `max_tokens` gets an error event (the mocker requires it) |
| Per-token pace, `--speedup-ratio 1.0` | 16 tokens in 0.13 s, 600 in 3.5 s (5.8 ms per token) |
| Per-token pace, `--speedup-ratio 0.3` (chart default) | 16 tokens in 0.36 s, 600 in 11.6 s (19 ms per token), like mock-dynamo's 12 s long stream |
| `/v1/responses` | works for the mocker model with `max_output_tokens` (terminal event `response.incomplete`); without it `response.failed` |
| Frontend counter | `dynamo_frontend_requests_total{endpoint,status,...}`; validation errors are counted too, so cross-checks sum `status="success"` |

The mocker emits no content deltas: a stream is a role chunk, then a finish chunk when the
tokens are done (3 SSE events), so the connection is in flight for the whole generation but a
stream shows no token-by-token progress.

Stage 2, live against the `l2/frontend` head `45e5129b36` (now merged in `dynamo-l2`):
`up --auth projected --dyn-pool dynamo --prune-build-cache`, then every scenario, then `down`.
Image `638 MB`. Cold build 6 min 15 s (375 s in the build step, base images cached); a rebuild after
a one-line Rust change in `dynamo-llm` (`l2/start.rs`) took 153 s; an unchanged rebuild 4 s.

| Check or scenario | Result |
|---|---|
| `up` | 2 min 53 s with the image cached; pool-dyn Pod 2/2 Ready 10 s after the pool helm release; all 3 replicas count 3 backends at once |
| `smoke` | PASSED in 9 s. Every replica lists all three replicas; the Dynamo pool served 3 of 3 hinted requests on every replica with `completion_tokens` 16 and replica ID `pool-dyn-0` |
| `conversation` | PASSED. 16 placed conversations (all on pool-pylon, see the finding below) plus 6 hinted ones on pool-dyn, 0 failures, 14 crossing regions; the frontend's own counters (12) match Stargate's attribution (12) |
| `stateful` | PASSED: 400 on all replicas, counters unchanged across the refused requests (sum of Pylon and frontend counters), control completed |
| `replica-shutdown` (pool-pylon) | PASSED: 110 requests, 0 failed; members 2 to 1 at 12.9 s and back to 2 at 14.5 s |
| `drain` (pool-pylon) | PASSED: 120 requests, 0 failed; Pod gone 14.6 s |
| `pool-join` (pool-pylon) | PASSED: counted at 1.0 s |
| `stargate-restart` | PASSED: 78 requests, 0 failed; the frontend's follower dialed the replacement at once (member of every pool 2.8 s after the delete); pool Pods untouched |
| `pool-withdraw` (pool-dyn) | PASSED: the frontend's `/health` turned 503 (`waiting_for: l2_membership`) and every replica dropped the pool at 14.5 to 15.2 s after the ConfigMap key was removed (about 5 s declaration poll, two polls, plus the kubelet sync); 281 requests, 0 failed (a hinted load kept pool-dyn busy until the drop, 93 requests after it all on pool-pylon); rejoined after the restore with a Pod restart |
| `coverage` (moved to pool-pylon) | PASSED: gauge 1 at 30.9 s, missing replica named, cleared after the discovery seed was restored |

Extra checks on the frontend (not scenarios):

- SIGTERM drain of pool-dyn with a 600-token stream in flight: `/health` 503 `stage: draining` at
  0.1 s, new requests went to pool-pylon from 0.4 s, the in-flight stream finished (11.6 s), the
  replacement was a member again at 11.8 s and the Pod was gone at 13.6 s.
- A declaration restored after a withdraw does not rejoin without a restart (150 s observed);
  the frontend logs `L2 pool declaration deleted; withdrawing the pool and closing the L2 tunnel`.
- Metrics: `dynamo_frontend_l2_stargate_replicas{state="member"} 3`, `..._tunnels{state="connected"} 3`,
  `..._discovery_status{status="live"} 1`, `..._discovery_listed_replicas 3`.
- Only the expected warnings: plaintext discovery seed, and `self_host_metadata is ON but
  DYN_SYSTEM_PORT is unset`.

Finding of stage 2, since fixed elsewhere: the Dynamo pool was never chosen by first-turn placement,
because the frontend published no input rate (0 of 36 first-turn requests per replica went to
pool-dyn) and the harness reached it with the gateway's `x-stargate-last-cluster-id` hint. Stargate
now gives a pool without a rate the median weight and the frontend publishes a Pylon-equivalent
`last_mean_input_tps` and, from `--l2-input-tps-capacity`, `max_input_tps`; stage 3 below runs
with the capacity set by the chart, so placement does not depend on either default.

Stage 3, the final live run: Stargate from this worktree merged with `nvcf-l2` `l2-sdd-poc` `ad103f3f6` (placement default
weight, shared declaration reader, sticky Pylon readiness) and the Dynamo frontend from `dynamo-l2`
`l2-sdd-poc` `6355c7a29a` (configured capacity, Pylon-equivalent input rate, sticky readiness), both
image sets rebuilt. `up --auth projected --dyn-pool dynamo --prune-build-cache`, then `smoke` and the
scenarios, then `down`; then legacy `up --auth legacy`, `smoke`, `drain`, `down`. Cold build: Stargate
images 79 s (the Docker cache kept the layers), Dynamo image 349 s; every image digest is the one the
registry serves.

| Check or scenario | Result |
|---|---|
| `smoke` (projected, pool-dyn a Dynamo pool) | PASSED in 18 s. Every replica placed conversations on both pools without a hint (clusters served: both), 3 of 3 hinted requests per replica served by the Dynamo pool; weights from Stargate's spans: pool-dyn 1000 and pool-pylon 1000, both source `max-input-tps` (13 and 4 weighted placements, all `home`, plus 9 `hint`) |
| `conversation` | PASSED. 24 conversations in 22.7 s: placement share 9 on pool-dyn (38%) and 15 on pool-pylon (62%); 6 more hinted conversations on pool-dyn; 20 had turn 2 in another region; both turns always on the same pool; Pylon-side and Stargate-attributed counters equal (30 and 30); weights 1000 and 1000, source `max-input-tps` (spans: pool-dyn 21 home, pool-pylon 31 home) |
| `stateful` | PASSED: 400 on all replicas, counters unchanged across the refused requests |
| `replica-shutdown` (pool-pylon) | PASSED: 105 requests, 0 failed; members 2 to 1 at 12.8 s, back to 2 at 14.7 s; victim `/ready` 503 at 0.0 s |
| `pool-withdraw` (pool-dyn, the Dynamo frontend) | PASSED: file gone from the Pod 3.3 s after the ConfigMap edit (48.7 s on another run), every replica dropped the pool 6.9 s (6.5 s) after that, bound 15 s; `/health` never 503 and 200 10 s after the drop; 333 requests, 0 failed, 193 after the drop all on pool-pylon; rejoined after the restore |
| `pool-withdraw --pool pool-pylon` (two Pylon replicas) | PASSED: the two replicas turned unready 19.2 s apart (kubelet sync, 25.4 s and 44.6 s); the pool was first dropped at 24.8 s, came back (the second Pod still had its declaration) and dropped for good at 44.2 s, 0.4 s before the last 503 was seen; 322 requests, 0 failed, 42 after the final drop all on pool-dyn |
| `coverage` (pool-pylon) | PASSED: gauge 1 at 26.8 s, missing replica named, cleared after the seed was restored |
| `drain` (pool-pylon) | PASSED: 120 requests, 0 failed; `pylon_l2_joined` 1 and counted a member by all 3 Stargate replicas; Pod gone 14.6 s |
| `pool-join` (pool-pylon) | PASSED: counted by all replicas at 1.8 s |
| `stargate-restart` | PASSED: 77 requests, 0 failed; the replacement counted a member of every pool (Stargate side and `pylon_l2_stargate_member` on both Pylon replicas) at 1.4 s, Ready at 8.2 s; survivors never dipped; pool Pods untouched |
| legacy `smoke` and `drain` | PASSED: both pools served from every replica; drain 121 requests, 0 failed, Pod gone 14.6 s |

Stage 4, the withdrawal fence (2026-12-06): Stargate from this worktree merged with `nvcf-l2`
`l2-sdd-poc` `6eb60f458` (tombstone with floor, Pylon rejoin after drain and refusal-triggered withdraw)
and the Dynamo frontend from `dynamo-l2` `l2-sdd-poc` `3a11f5ce13` (pool-link fence, frontend
follows the refusal). Both image sets rebuilt (Stargate images 36 s, Dynamo image 100 s from a warm
cache); `up --auth projected --dyn-pool dynamo` took 6 min 25 s. Everything passed except one
false pass of the first two-replica frontend run, which skipped (b) and (c) because the harness did
not recognise a replica that was withdrawn by Stargate's refusal instead of by its own deletion;
fixed and rerun.

| Scenario | Result |
|---|---|
| `smoke` | PASSED in 20 s; weights pool-dyn 1000 and pool-pylon 1000, both `max-input-tps` |
| `conversation` | PASSED in 30 s; placement 10 on pool-dyn (42%) and 14 on pool-pylon (58%), both weight sources `max-input-tps` |
| `stateful` | PASSED in 7 s |
| `replica-shutdown` | PASSED in 23 s; 102 requests, 0 failed; members 2 to 1 at 12.7 s, back at 14.6 s |
| `pool-withdraw --pool pool-pylon` (two Pylon replicas) | PASSED. (a) replica 1 shown the deletion 15 s after replica 0 withdrew (unready at 80.9 s and 95.9 s); every replica dropped the pool at 80.8 s and it stayed gone: 242 samples over 29 s (longest gap 0.13 s), no re-admission, no proxy connection logged by any Stargate replica. (b) recreated at a new generation (equal to the wall clock), rejoined without a restart after 45.5 s, 10 requests on each replica, announcements logged for both. (c) replica 0 given N+1 (announced after 63.3 s), replica 1 shown the deletion of N (withdrew after 14.2 s), then N+1, both routable again 9.2 s later, 10 requests on each. 503 windows in (c): client 503s 0 (0 failed in 1848 requests); readiness not 200 on replica 1 only, 13.9 to 22.6 s (8.8 s, its own withdrawal: a Pylon replica that is withdrawn is unready); unroutable on any Stargate replica: none |
| `pool-withdraw --pool pool-dyn --replicas 2` (two Dynamo frontend replicas) | PASSED. (a) file gone from replica 0 at 74.0 s, pool dropped at 82.6 s (+8.6 s, bound 15 s), stayed gone for 69 s (578 samples, longest gap 0.13 s), no connection logged for 47 s after both withdrew; `/health` 200 on both throughout. (b) rejoined without a restart after 78.1 s, 8 and 9 requests. (c) replica 0 announced N+1 after 35.6 s, replica 1 withdrew 43.2 s after being shown the deletion, both routable 69.0 s after N+1 was written. 503 windows in (c): client 0 (0 failed in 3011 requests), readiness 0 (the frontend stays ready), unroutable none |
| `pool-withdraw` (one frontend replica) | PASSED in 168 s: file gone 64.1 s, dropped +5.8 s, no connection after; (b) rejoined without a restart after 58.5 s |
| `coverage` | PASSED in 49 s (gauge 1 at 31.0 s) |
| `drain` | PASSED in 23 s, 109 requests, 0 failed |
| `pool-join` | PASSED, counted by all replicas at 2.4 s |
| `stargate-restart` | PASSED, 72 requests, 0 failed, counted by both sides at 2.6 s |
| legacy `up`, `smoke`, `drain` | PASSED (drain 121 requests, 0 failed) |

The kubelet needs 5 to 90 s to show a Pod a ConfigMap change, three times per two-replica run, so
those scenarios take 4.5 to 6 minutes. A Pylon replica that a sibling's withdrawal ended
did not redial: it stayed ready until its own deletion arrived (its connection was closed by
Stargate and the pool left the view); the frontend, ready for its direct clients, never turned
unready.

Stage 5, both pools through the operators (2026-12-07): `up --operators`, Stargate, Pylon and the Pylon Operator
from this tree (`l2/e2e-6`, from `nvcf` `l2-sdd-poc` `132fc11af`, the same sources as `nvcf-l2`), the Dynamo operator and
the frontend image from `dynamo-l2` `l2-sdd-poc` `bd9fba459c`. A fresh `down` then `up --operators` took 9 min 5 s (Stargate
images 51 s from a warm cache, Dynamo image 4 min, both operator images 1 min, clusters 105 s, deploy 83 s, all three Stargate
replicas counted all three backends 3 s later); with every image cached it took 3 min 21 s (images 9 s, clusters 106 s,
deploy and convergence 85 s). Operator checks ran on the first stack, the chart-mode scenarios on a second fresh one.
Both operators reached `L2Accepted`, `L2Routable` and `L2Coverage` True on the first deploy; no harness patch was needed.

| Scenario | Result |
|---|---|
| `smoke` | PASSED in 21 s; both pools placed by weight (1000 and 1000, source `max-input-tps`), 3 of 3 hinted requests per replica served by the frontend (replica ID = Pod UID) |
| `conversation` | PASSED in 35 s; placement 9 on pool-dyn (38%) and 15 on pool-pylon (62%), 6 hinted on pool-dyn, 20 conversations crossed regions, the proxies' own counters (30 and 30) equal Stargate's attribution |
| `stateful` | PASSED in 9 s |
| `replica-shutdown` | PASSED in 26 s; 109 requests, 0 failed, victim `/ready` 503 at 0.0 s, no request to the victim from 3 s on (24 to the sibling), the replacement counted by every Stargate replica, members back to 2 everywhere at 12.8 s |
| `drain` | PASSED in 23 s; 106 requests, 0 failed, long stream on the victim completed, dip at 0.2 s, replacement counted at 1.2 s, old Pod gone at 13.5 s |
| `pool-join` | PASSED in 38 s; 3rd transport replica Ready and counted by all replicas at 19 s (operator upgrade plus Pod start), baseline restored 15 s after the scale-down |
| `coverage` | PASSED in 74 s; gauge 1 on both region-a replicas at 39.4 s, `/debug/state` names the region-b replica, cleared 0.4 s after the discovery seed came back |
| `stargate-restart` | PASSED in 19 s; 77 requests, 0 failed, replacement Ready at 8.1 s and counted by both sides at 3.6 s, survivors never dipped, pool Pods untouched |
| `op-status` | PASSED: both owners `L2Accepted=True/Accepted`, `L2Routable=True/Member`, `L2Coverage=True` (`AllStargates` for the endpoint, `FullCoverage` for the graph) on the first read; never Unknown |
| `op-tuning` (both pools) | PASSED in 269 s; weight 50 in `pool.json` after 0.1 s, logged by Stargate for every proxy replica after 57.0 s (pool-dyn) and 48.0 s (pool-pylon), removed again after 66.8 s and 92.0 s; Pod UIDs, restarts and generation unchanged, members never dipped |
| `pool-withdraw --via delete`, pool-pylon | PASSED; finalizer `l2.nvidia.com/pool` seen 0.04 s after the delete, pool left every Stargate replica at 49.8 s, owner released at 55.8 s, first Pod terminating at 56.0 s, `PoolWithdrawing` then `PoolWithdrawn`; recreated at generation 1796672935431 -> 1796673624936, rejoined 1.4 s later, 522 requests 0 failed, 58 after the drop all on pool-dyn |
| `pool-withdraw --via delete`, pool-dyn | PASSED; finalizers `nvidia.com/finalizer` and `l2.nvidia.com/pool`, pool left at 68.3 s, owner released at 72.6 s, first Pod terminating at 72.5 s, `PoolWithdrawn` (no `PoolWithdrawing`); generation 1796672916408 -> 1796673537355, rejoined 2.9 s after, the frontend served 13 hinted requests 13 s after (mocker restart); 733 requests 0 failed |
| `pool-withdraw --via spec`, pool-dyn | PASSED in 54 s; pool left at 5.5 s, wiring removed and the frontend rolled at 17.9 s, `withdrawnSince` set; `spec.l2` set again: generation 1796673537355 -> 1796673671928, rejoined 1.6 s after; 388 requests 0 failed |
| `pool-withdraw --via label`, pool-pylon | PASSED; label back 0.1 s after the drop (19.9 s), generation 1796673624936 -> 1796673881416, same Pods (no restart), rejoined 7.8 s after; conditions `L2Routable=False/Pending` for a few seconds while the pool already served, True again 4.1 s later; 305 requests 0 failed |
| `pool-withdraw --via label`, pool-dyn | PASSED; drop at 72.0 s, label back 0.2 s after, generation 1796673671928 -> 1796673768616, same Pod, rejoined 79.9 s after (the frontend reads the declaration after the kubelet shows it); 1210 requests 0 failed |
| `pool-withdraw --via label-late` | PASSED on both. pool-pylon: dropped at 7.6 s, transport scaled to zero at 11 to 12.6 s, label back at 40.8 s, new Pods rejoined 1.7 s after (generation 1796673881416 -> 1796674142075). pool-dyn: dropped at 8.6 s, the operator replaced the frontend Pod at 24.2 s, label back at 161.2 s, rejoined 1.7 s after (generation 1796673768616 -> 1796674074669); 1264 requests after the drop all on pool-pylon, 0 failed |
| `op-no-label` (both pools) | PASSED in 110 s and 171 s; unlabelled namespace: `L2Accepted=False/NoRoutingKey` and no pool in Stargate; labelled with a key the registry does not bind: `L2Routable=False` (`NotMember` for the graph, `Pending` for the endpoint), see the known gaps |
| `op-frontend-start` | observation: first run reproduced the crash-loop and then a stuck pool (finding 3); second run no crash-loop (a race with the operator's `pool.json` removal) |
| chart mode (`up --auth projected --dyn-pool dynamo`, `up` 3 min 3 s) | PASSED unchanged: `smoke` 20 s, `conversation` 30 s, `stateful` 6 s, `replica-shutdown` 24 s, `drain` 24 s, `pool-join` 10 s, `coverage` 49 s, `stargate-restart` 18 s, `pool-withdraw` (pool-dyn, one frontend replica) 129 s |

Operator findings of stage 5 (the harness does not work around any of them; repro steps for each):

1. Pylon Operator, Bazel image: `bazel run //src/compute-plane-services/pylon-operator:image_load` stops in analysis with
   `no such package '@@[unknown repo 'io_k8s_utils' requested from @@ ...]//ptr'` from
   `internal/transport/BUILD.bazel`: `MODULE.bazel`'s `use_repo(go_deps, ...)` lists no `io_k8s_utils`. The harness builds
   the image from `docker/Dockerfile.pylon-operator` instead.
2. Dynamo operator, `make docker-build IMG=x:y` in `deploy/operator` fails at `COPY --from=compliance . /opt/compliance`
   (`pull access denied` for `docker.io/library/compliance`): the Dockerfile needs the named build context
   `compliance=../../container/compliance`, which the Makefile target does not pass. The harness runs `docker build` with it.
3. Dynamo operator, a frontend Pod started while a pool is withdrawn: after the routing-key label is removed, the
   operator removes `pool.json` and keeps the frontend wiring until the pool left L2 (the known gap: a frontend started
   then exits with `cannot read the L2 pool declaration /etc/dynamo/l2/pool/pool.json: No such file or directory`). What
   follows is not in the known gaps: the operator releases the finalizer and deletes the ServiceAccount `<dgd>-l2`
   (`deleteLeftovers`), and when the label returns it creates it again with a new UID; a wired Pod created before that
   (the crash-looping one) holds a token of the deleted account, so its Kubernetes discovery logs `Unauthorized` on
   every EndpointSlice and DynamoWorkerMetadata list, its startup probe never passes and the rollout stalls behind the
   plain Pod. The pool did not rejoin in 150 s and the Pod was still stuck 10 minutes later (restarts 6, back-off
   up to 5 minutes); deleting the Pod fixed it. Repro: `up --operators`, then `scenario op-frontend-start` (or:
   `kubectl label ns l2-e2e l2.nvidia.com/routing-key-`, 3 s later delete the frontend Pod, watch it crash-loop,
   `kubectl label ns l2-e2e l2.nvidia.com/routing-key=l2-e2e`, watch the wired Pod). It is a race: the second run did
   not crash-loop, because the new Pod started before `pool.json` was removed from its volume.
4. Status details (minor): a `DynamoGraphDeployment`'s `status.l2` has no pool ID or routing key (the endpoint's has
   both); the Dynamo operator emits no `PoolWithdrawing` event (the Pylon Operator does) and names the full coverage
   reason `FullCoverage` where the Pylon Operator says `AllStargates`; after a re-declaration the endpoint passes through
   `L2Routable=False` (`Pending`, `NotMember` or `TransportPodsNotRunning`, with Warning events and `L2Coverage=False`)
   for up to 8 s while Stargate already serves the pool, until the next membership read; and a subchart-only install of
   the Dynamo operator needs `discoveryBackend=kubernetes` that its own `values.yaml` does not default.
5. Stargate and Pylon, not an operator finding: while a Pylon replica drains, the Stargate replicas disagree about it
   (`stargate_pool_members` read 2, 1, 1 and then 3, 2, 2 on the three replicas in `replica-shutdown`: some drop the
   draining victim at SIGTERM, others when its connection closes).

Known gaps, as seen:

- The refusal reason is not in the owner's status. Labelling a namespace that the issuer registry does not bind gives the
  graph `L2Routable=False/NotMember` ("no frontend replica is a member of a Stargate replica (joining: 0, unresponsive: 0);
  Stargate's refusal reason is in the frontend log"; the frontend log carried `WatchStargates source is unavailable ... the
  pool token was not accepted (Unauthenticated: authentication failed)` in the first run and no such line within 60 s in
  the second) and the endpoint `L2Routable=False/Pending` ("No transport pod reports a Stargate replica yet"), although
  Pylon's log says `the pool token was not accepted` at once.
- A frontend that starts while its `pool.json` is absent crash-loops until the withdrawal finishes (finding 3).

Stage 6, the operators after their stage-5 fixes (2026-12-07): `up --operators`, Stargate, Pylon and the Pylon Operator
from this tree (`l2/e2e-7`, from `nvcf` `l2-sdd-poc` `dc81f09d1`), the Dynamo operator and the frontend image from
`dynamo-l2` `l2-sdd-poc` `8801e2dae4`. The Pylon Operator image came from `bazel run ...:image_load` (10 s with a warm
cache, no fallback). A fresh `up --operators` took about 14 min wall (a cold Dynamo image build, one run lost to my
585 s alarm and repeated with `--skip-images`; then clusters 94 s, deploy and convergence 84 s). Both owners read
`L2Accepted=True/Accepted`, `L2Routable=True/Member` and `L2Coverage=True/AllStargates` on the first deploy, the status
reasons are one vocabulary on both operators, and the Pylon transport Pods and Deployment have
`terminationGracePeriodSeconds: 100`. The machine slept once during `op-label-late`; later runs used `caffeinate`.

| Scenario | Result |
|---|---|
| `smoke` | PASSED in 19 s |
| `conversation` | PASSED in 32 s; placement 16 on pool-dyn (67%) and 8 on pool-pylon (33%), the proxies' counters (44 and 16) equal Stargate's attribution |
| `stateful` | PASSED in 9 s |
| `replica-shutdown` | PASSED in 23 s; 109 requests, 0 failed, handover over at 12.9 s, replacement counted by every Stargate replica |
| `drain` | PASSED in 23 s; 105 requests, 0 failed, dip at 0.1 s, replacement counted at 0.7 s, old Pod gone at 13.6 s (the 100 s grace period does not lengthen it) |
| `pool-join` | PASSED in 37 s |
| `coverage` | PASSED in 71 s; gauge 1 at 35.0 s, cleared 0.3 s after the seed returned |
| `stargate-restart` | PASSED in 17 s; 78 requests, 0 failed, replacement counted at 4.1 s |
| `op-status` | PASSED: Accepted, Member, AllStargates on both owners, Pylon Pods and Deployment grace 100 s, `status.l2` and `pool.json` agree |
| `op-tuning` (both) | PASSED in 295 s; weight in `pool.json` at 0.1 to 0.3 s, in Stargate after 67.3 s (graph) and 61.5 s (endpoint); Pods and generation unchanged, members never dipped |
| `op-delete` (both) | PASSED in 166 s; graph: finalizers `nvidia.com/finalizer` and `l2.nvidia.com/pool`, pool left at 77.1 s, owner released 82.7 s, `PoolWithdrawing` then `PoolWithdrawn`; endpoint: left at 23.5 s, released 29.9 s; both generations rose, 814 and 335 requests, 0 failed |
| `op-spec` (pool-dyn) | PASSED in 69 s; left at 22.1 s, frontend rolled at 34.0 s, ServiceAccount UID unchanged, no Warning on the way back |
| `op-label` (both) | PASSED in 226 s; label back 0.1 to 0.2 s after the drop, same Pods, ServiceAccount UID unchanged, no Warning between the re-declaration and the pool being a member (rejoined 74.7 s after for the frontend, 7.9 s for the endpoint), frontend Ready throughout |
| `op-label-late` (both) | PASSED (922 s of wall time, of which about 10 minutes the machine slept); ServiceAccount UID unchanged and no Warning between the re-declaration and the member on both; the endpoint's log shows `PoolWithdrawalTimedOut` (the operator's 2 minutes ran while the machine slept, an artefact I did not repeat) |
| `op-no-label` (both) | PASSED in 108 s; unlabelled: `NoRoutingKey`; labelled with a namespace the registry does not bind: `L2Routable=False/NotMember` and the message names `not_authorized` after 6.2 s (graph: "Stargate replicas refused 1 announcements: not_authorized (1)") and 9.2 s (endpoint: "the replica-list seed refused the pool's credential ...: not_authorized (2)") |
| `op-partial` (both) | PASSED in 72 s; one Stargate region refusing: both owners `L2Routable=True/Member` and `L2Coverage=False/Partial` (graph "best: 2 of 3", endpoint "Members of 1 of 3 Stargate replicas; no transport pod is a member of 2 ... (a/..., a/...)"), the refusing region counted no member, endpoint message "refused 4 announcements: not_authorized (4)"; restored: `AllStargates` on both |
| `op-frontend-start` | PASSED in 73 s; the replacement started while `pool.json` was absent and did not crash-loop (restarts 0), the pool rejoined 2.5 s after the label returned, ServiceAccount UID unchanged, end state one Ready frontend, Ready and unrestarted for the next 20 s |
| chart mode (`up --auth projected --dyn-pool dynamo`, 2 min 54 s) | PASSED unchanged: `smoke` 19 s, `conversation` 29 s, `stateful` 7 s, `replica-shutdown` 23 s, `drain` 24 s, `pool-join` 9 s, `coverage` 45 s, `stargate-restart` 17 s, `pool-withdraw` (pool-dyn) 130 s |

Not run: `DeclarationNotApplied` (a Pylon replica that holds an old declaration). The kubelet refreshes every Pod's volume,
the operator reverts any change to its Deployment (a `subPath` mount), and freezing the proxy turns the scrape into
`MetricsUnavailable`, so holding one replica stale needs a hack that tests the hack; the reason was not exercised live.

Findings of stage 6: no operator or proxy bug. Stage 5's findings 1 and 3 are closed here (Bazel builds; the
ServiceAccount UID is unchanged across every in-place withdrawal and the frontend that starts withdrawn does not
crash-loop), finding 2 stays upstream, and the known gaps are closed (the refusal code is in the status, the frontend
starts withdrawn). Observations: a deleted and recreated owner (not a re-declaration) still raises Warnings while it
is being created (`NoReplicas`/`NotRoutable` for the graph, `TransportPodsNotRunning`/`NotRoutable` for the endpoint,
before the first member), which the no-flicker rule (a re-declaration) does not cover; `L2Coverage` `Partial` is
`False`, not Unknown, and its message names the missing Stargate replicas for the endpoint but only counts ("best: 2 of
3") for the graph; I saw no mismatch with the condition-reason branches in progress.

Findings of stage 3 (closed by the fence in stage 4; kept for the record):

- `pool-withdraw` on a multi-replica pool is not "at once" for the pool as a whole. A replica
  withdraws when its own mounted copy of the declaration disappears, and the kubelet updates each
  Pod's volume on its own schedule (19 s apart on the run above, up to about a minute). The first
  withdraw removes the pool from every Stargate replica (the series disappears) and Pylon closes its
  tunnels, but a sibling that has not yet seen the deletion sends a new `poolHello` within about
  0.4 s and the pool returns, serving traffic, until the last replica withdraws. Evidence from the
  failed first attempt (before the harness took this into account): withdraw frames applied on
  every Stargate replica, `pool-pylon-0-0` logged `L2 pool declaration deleted; withdrawing the pool`
  at 02:23:20.4 and `pool-pylon-1-0` at 02:23:29.6, and `stargate_pool_members` went 2, absent
  (29.3 s), 1 (29.7 s), absent (38.7 s). This matches docs/pool-control-stream.md (a connected
  replica rejoins with a new `poolHello` after a withdraw), but not the "removes the whole pool at
  once" wording of the SDD summary; an operator deleting the declaration sees the pool linger as long
  as the slowest Pod takes to see it.

## Measured with the separate relay (2026-12-10, MacBook, Colima 8 CPU, arm64)

Sources: this tree (`l2/e2e-relay`, `nvcf` `l2-sdd-poc` `6ad9e3b65` merged: Stargate and Pylon on wire protocol 4, `pylon-relay`, the
pylon-operator rendering the relay, the relay answering Stargate's drain at the pool level) with Stargate, Pylon and `pylon-relay`
built from it (`L2_STARGATE_SRC` at this worktree's `src/libraries/rust/stargate`), and `dynamo-l2` `l2-sdd-poc` `8ca2a1e669` (pool-link
relay core, the frontend's feed, `dynamo-l2-relay`, the Dynamo operator rendering the relay) for the Dynamo image and operator. The images
carry the relays: `docker/Dockerfile` builds `pylon-relay` into the Pylon image; `docker/Dockerfile.dynamo` builds `dynamo-l2-relay` in the
root cargo workspace with its lockfile (and `--cfg tokio_unstable`, which the checkout's `.cargo/config.toml` sets and the staging does not
copy) and smoke-checks it in the runtime stage; the staging now also copies `Cargo.lock`, `examples/` and `deploy/inference-gateway/` (the
other workspace members cargo loads, 3 MB). First build of the relay layer 201 s from a warm cache. Every run below used `caffeinate`; a
host that goes to sleep expires the projected tokens (see the notes).

Chart mode: `down`, `up --auth projected --dyn-pool dynamo` (2 min 57 s with the images cached: images 18 s, infra 106 s, deploy and
convergence 53 s; all 3 Stargate replicas saw all 3 proxies 0 s after the deploy), then `smoke` and every scenario, run one after the other
(each `scenario <name>` on its own):

| Check or scenario | Result |
|---|---|
| `smoke` | PASSED in 20 s. Both pools placed by weight (1000 and 1000, source `max-input-tps`), the Dynamo pool served 3 of 3 hinted requests per replica, replica IDs are Pod UIDs |
| `conversation` | PASSED in 32 s (placement 12 and 12 of 24; Pylon-side counters equal Stargate's attribution). The first run, right after the fresh `up`, failed on the span check ("no request span placed by weight": the collector log held 5 spans); the rerun passed, not reproduced |
| `stateful` | PASSED in 6 s |
| `replica-shutdown` | PASSED; 106 requests, 0 failed; proxy tunnels 2 to 1 at 13.9 s, back to 2 at 15.5 s; nothing served by the victim from 3 s on, 26 by the sibling |
| `drain` | PASSED in 26 s; 123 requests, 0 failed; the long stream on the victim completed; relay members 2 and proxy tunnels 2 on every replica |
| `pool-join` | PASSED in 10 s |
| `stargate-restart` | PASSED in 17 s; 75 requests, 0 failed; the replacement held both relays and every tunnel of both pools at 2.8 s, Ready at 7.5 s; relay members and tunnels on the survivors never dipped; pool Pods unchanged |
| `coverage` | PASSED in 76 s; relays pointed at one region-a replica: gauge 0 at 10 s, 2 at 28.9 s, `/debug/state` names the other two; `tunnels_without_announcement` reported at 60.3 s on both; cleared 0.5 s after the discovery seed returned |
| `pool-withdraw` (pool-dyn, one frontend) | PASSED in 430 s. Relay 0 withdrew 83.8 s after the edit (kubelet sync), every Stargate replica dropped the pool at 83.4 s (-0.4 s from it); relay 1 withdrew by the tombstone's refusal at 99 s; the frontend stayed `/health` 200; sampled 244 times over 29.6 s after the drop (longest gap 0.13 s), never re-admitted; no announcement or connection of the pool in the settled window; 3031 requests, 0 failed, 225 after the drop all on pool-pylon; (b) recreated at generation 1796959848894 (the wall clock), rejoined without a restart after 60.1 s, announcements by both relays; (c) relay 0 at N+1 announced after 63.9 s, relay 1 shown the deletion of N withdrew after 69.9 s, no unroutable window on any replica; Pods unchanged |
| `pool-withdraw --pool pool-pylon` (two Pylons) | PASSED in 396 s. Relay 0 withdrew after 88.2 s, the pool dropped at 88.1 s; the two Pylons turned unready together at 103.3 s; 2754 requests, 0 failed, 180 after the drop on pool-dyn; (b) rejoined without a restart after 41.0 s, both Pylons served 10 requests; (c) both routable again 85.5 s after relay 0's N+1; no unroutable window; Pods unchanged |
| `relay-failover` | PASSED in 22 s; the relay members dipped to 1 on every replica at 0.0 to 0.2 s and were back at 2 at 0.5 s (the Deployment starts the replacement at once); 147 requests, 0 failed, 41 pool-hint requests served by the pool after the delete; never unroutable; the oldest value stayed under 0.5 s old; the survivor published on (673 to 2086 `pool_state` events) and was the same Pod |
| `relay-outage` | PASSED in 49 s; relays scaled to 0: members gone on every replica at 0.7 s, the pool kept serving (59 pool-hint requests in 25 s, 340 requests, 0 failed) on its tunnels (never below 2), its values aged to 25.3 s; the replacement proxy (new UID, no roster entry) served 3 pool-hint requests; relays back: 2 members and fresh values on every replica within 0.3 s, none missing. (First run failed on a race of the harness's own sampler, fixed: it must wait for it.) |
| `proxy-leaves-roster` | PASSED in 33 s; the relays dropped the Pod from the roster 0.7 s after it left its Service; 0 requests served by it from 6 s on, 72 by the sibling; its tunnel never dropped on any replica; listed again 0.9 s and served again 1.9 s after it returned; same Pod; 232 requests, 0 failed |
| `join-rule` | PASSED in 63 s; pool-pylon uninstalled, gone from every Stargate view after 30.2 s (its lease), reinstalled with relays at 0: 6 of 6 tunnels logged "accepted but not routed", no relay member, 0 of 142 requests reached it, 0 failed; relays started: member everywhere after 0.2 s, took traffic after 2.7 s. (A reinstall inside the lease is not this case: the tunnels attach to the pool the lease still holds; the first version of the scenario did that and rightly saw traffic.) |
| `silent-proxy` | PASSED in 33 s; one Pylon frozen with SIGSTOP: both relays read 1 fresh of 2 expected after 5.2 s, the oldest value at Stargate aged to 9.0 s, 14 requests started after 20 s all succeeded; resumed: all fresh again after 0.2 s, values fresh after 0.3 s |
| `drain-proxy-shutdown` | PASSED in 52 s; pool drain in force with 6 conversations, one proxy deleted 8 s after: 272 continuing turns reached the pool (192 through the sibling after the delete, 0 by the shutting-down proxy from 3 s after its delete), 0 failed, 0 new conversations landed, both relays logged the drain, 8 new conversations back after the entry was deleted |
| `drain-topdown` | PASSED in 85 s (the relays logged start and end; 2 drain frames per Stargate replica, one per relay) |
| `drain-topdown --drain-pool pool-dyn` | PASSED in 85 s (the Dynamo frontend's pool) |
| `drain-deadline`, `drain-eject`, `drain-breakglass`, `drain-selector` | PASSED in 33 s, 35 s, 107 s, 45 s |
| `drain-restart`, `drain-watch-outage` | PASSED in 92 s and 321 s |

Operator mode: `down`, `up --operators` (6 min 19 s the first time, including the first build of the relay layers: images 187 s, infra 105 s, deploy and
convergence 87 s; 3 min 36 s from a fresh `down` with the images cached: images 30 s, infra 102 s, deploy and convergence 83 s). Both owners read
`L2Accepted`, `L2Routable` (`Member`, "2 of 2 relay pods are members of at least one Stargate replica", the endpoint adds "the relay's feed
reads 2 of 2 expected Pylon pods fresh") and `L2Coverage` (`AllStargates`) True on the first deploy, with these harness inputs: the feed CA
and the feed Secrets before the owners, `productionConfigCheck: false`, one seed, the relay binaries in the images. The first run showed
the Dynamo operator problem below (the frontend never became Ready); the runs after it use the harness's workaround, and a fresh
`up --operators` with the workaround in the code followed by `smoke` and `op-status` PASSED (19 s, 1 s).

| Scenario | Result |
|---|---|
| `smoke` | PASSED in 17 s |
| `conversation`, `stateful` | PASSED in 33 s and 9 s |
| `replica-shutdown` | PASSED in 23 s; the Deployment's replacement joins at once under a new name, the replicas count 1, 2 or 3 meanwhile and settle at 2 at 14.0 s; nothing served by the victim from 3 s on; the replacement held every tunnel (Pylon's view) |
| `drain`, `pool-join`, `stargate-restart` | PASSED in 25 s, 34 s, 18 s |
| `coverage` | PASSED in 71 s (one fixed region-a `l2.seeds` entry for the relays AND the Pylons: gauge 2 at 33.0 s, cleared 4.7 s after the operator's discovery seed returned; the split is not asserted) |
| `relay-failover` (pool-pylon, and `--pool pool-dyn`) | PASSED in 22 s and 23 s |
| `relay-outage` | PASSED in 59 s, with the Pylon Operator stopped meanwhile (it puts the relay replicas back within a second); the values aged to 25.4 s, 58 pool-hint requests served, 313 requests, 0 failed, the replacement proxy served 4 |
| `proxy-leaves-roster` | PASSED in 49 s (the Pylon Operator reverts a Service selector edit within a second, so it is stopped meanwhile; the other Pods get a label the Service requires); left the roster 0.3 s after, 0 requests by it from 6 s on, 65 by the sibling, tunnel never dropped |
| `drain-proxy-shutdown` | PASSED in 50 s |
| `drain-topdown` (both pools), `drain-deadline`, `drain-eject`, `drain-breakglass`, `drain-selector`, `drain-watch-outage` | PASSED (88 s, 85 s, 32 s, 37 s, 107 s, 46 s, 87 s) |
| `drain-restart` | PASSED in 93 s on the second run; the first run failed: the replacement Stargate Pod appeared 2.5 minutes after the delete (the scenario waits 150 s), not seen again |
| `op-status` | PASSED: both owners `L2Accepted=True/Accepted`, `L2Routable=True/Member`, `L2Coverage=True/AllStargates` |
| `op-tuning` | PASSED: weight 50 in `pool.json` after 0.1 s, announced by both relays (the relays announce, so the check reads their Pod UIDs) after 73.6 s (graph) and 57.4 s (endpoint), removed again after 65.3 s and 74.7 s; Pods, generation and the 2 relay members unchanged. One run saw the endpoint's relays announce the change only after more than 240 s (the scenario's bound; the kubelet's ConfigMap refresh), the rerun took 57 s |
| `op-delete` (both) | PASSED in 186 s; graph: pool left every replica at 52.7 s, re-declared at a higher generation, rejoined 4.3 s later, 12 hinted requests served; endpoint: left at 71.1 s |
| `op-label` (both) | PASSED in 256 s; graph: dropped at 37.0 s, same ServiceAccount UID, no Warning between the re-declaration and the member, rejoined 84.8 s after; the Pods were the same |
| `op-label-late` (both) | PASSED in 325 s; graph dropped at 67.6 s, re-declared 402 s later, rejoined 1.1 s after, ServiceAccount UID unchanged, no Warning |
| `op-spec` (pool-dyn) | PASSED; dropped at 75.0 s, rejoined 0.7 s after `spec.l2` returned, same ServiceAccount, no Warning |
| `op-no-label` (both) | PASSED in 119 s (after two harness fixes: the namespace needs the feed Secret before the owner, and the graph needs a worker, `NoWorkers`); unlabelled `NoRoutingKey`, labelled with a key the registry does not bind `NotMember` with the refusal code named |
| `op-partial` (both) | PASSED; one Stargate region refusing: both owners `L2Routable=True/Member` with `not_authorized (2)` / `(4)` in the message, the refusing region counts no relay member |
| `op-frontend-start` | PASSED in 61 s |

Legacy (`down`, `up --auth legacy`, the host busy at the time so cluster creation alone took 18 minutes): `smoke` PASSED in 7 s and `drain` PASSED (126 requests, 0 failed, 3 registration streams, Pod gone at 15.7 s): the gRPC path and the chart without the relay are unchanged.

Findings of this run (nothing was changed in dynamo or in nvcf product code):

1. Dynamo operator: the L2 wiring drops the frontend's default `http` port. `components/l2/frontend.go` appends the feed port to the authored
   podTemplate's `main.Ports`; a DGD that authors no ports then has a non-nil list, and `dynamo/graph.go` ("an explicitly empty port list
   clears generated ports", `if main.Ports != nil { container.Ports = main.Ports }`) replaces the generated `http` port with just
   `l2-feed`. The probes still name `http`, so the kubelet reports `Startup probe errored and resulted in unknown state: strconv.Atoi:
   parsing "http": invalid syntax` and the frontend Pod stays 0/1 for ever (its `/health` answers `healthy, ready`); requests reach it but the
   workers' responses do not (see 2). Seen with `up --operators` on `dynamo-l2` `8ca2a1e669`: Pod `containers[0].ports` is
   `[{name: l2-feed, containerPort: 4434, protocol: UDP}]`. The harness authors `ports: [{name: http, containerPort: 8000}]` in the graph's
   frontend (`dynamo_graph`) as a workaround; the operator should add the feed port after the default list is built.
2. Dynamo operator NetworkPolicy (`l2.feed.networkPolicy`, off by default): as its values say, a policy isolates the frontends for ingress, so
   with it on the harness (the "platform") must allow the rest: without it the workers' response streams to the frontend were refused
   (`Failed to create response stream: Connection refused`, the smoke's hinted requests hung for 30 s). The harness adds
   `l2-e2e-platform-allow-tcp` (all TCP ingress; UDP 4434 stays restricted to the relays).
3. Both operators own their relay Deployment's replicas and the Pylon Operator also the proxy Service's selector: a `kubectl scale` or a selector
   edit is put back within a second. The relay-outage and proxy-leaves-roster scenarios stop the operator while they act.
4. Dynamo operator: a graph with spec.l2 and no worker is now `L2Accepted=False/NoWorkers` (earlier a bare frontend was accepted); the
   op-no-label scenario's graph has a worker now.
5. Stargate has no per-pool series for the pool totals (complete or absent): `silent-proxy` observes them through the relay's
   `l2_relay_proxies{expected,fresh}` and the age of the oldest value (`stargate_l2_pool_view_age_seconds`). A pool that is in no replica's
   view has no `stargate_pool_members`, `stargate_l2_pool_tunnels` or `stargate_l2_pool_info` series at all, so the join rule is read from
   Stargate's log (`serving tunnel accepted but not routed until its pool's relay announces the pool`).
6. The mock engine's `/test-control/discovery-models` does not make Pylon unready (its model source is the flag), so "scale a proxy's engine
   unhealthy" was not available; `proxy-leaves-roster` takes the Pod out of its Service instead (the relay's roster is the Service's
   EndpointSlices), and `silent-proxy` freezes the process.
7. A Dynamo relay's Role (as the operator renders it: get, list, watch, create, patch, delete on DynamoWorkerMetadata) worked without `update`;
   the proxies' account needs `update` for the worker's registration, which the chart's Role grants.
8. Environment, not product: while the host was asleep or heavily loaded (load average above 50 from other work) projected tokens expired
   (`reason="expired"` refusals at Stargate), two scenarios ran 15 minutes, and a killed `pool-join` left a third StatefulSet behind that a
   later `helm upgrade` did not remove (it was created by a failed revision). Those runs were discarded and repeated on an idle host.

What could not be run: `pool-withdraw --pool pool-dyn --replicas 2` (two Dynamo frontend replicas) and `relay-outage`/`proxy-leaves-roster` on the
single-frontend pool-dyn (they need a sibling proxy); `join-rule` and `silent-proxy` in operator mode (chart mode only by design); the
`DeclarationNotApplied` reason (unchanged from stage 6); a production-clean TLS seed (the harness keeps a plaintext http seed, so both
production configuration checks stay off; the feed is TLS-verified with the harness's feed CA); the `up --operators` first-run problem in 1
was worked around, not fixed in the operator.

## Re-run after the review and the refusal fixes (2026-12-11)

`nvcf` `l2-sdd-poc` had gained the refusal fixes (Pylon pool-path connect failures retryable, one sibling hop per pool for replica-level
refusals; `1da48133a`), merged into this branch (`8b395e519`); Stargate, Pylon and `pylon-relay` rebuilt from it, the Dynamo image rebuilt
from `dynamo-l2` `l2-sdd-poc` (which had moved). The review's changes: `drain` compares the relays' control streams to 2 and the proxy
tunnels to the pool's proxy count, apart; `relay-failover` needs the age series to exist, the dip on every replica and a replacement relay
that is a member; `silent-proxy` needs at least 5 late requests (17 s after the freeze: the tunnel client's idle timeout is 15 s);
`join-rule` and `pool-withdraw` fail cleanly (a stuck wait, a failed restore); `relay-outage` and `scale_relays` restore what they scaled; the
scenarios that need a sibling refuse a one-proxy pool.

Chart mode (fresh `down`, `up --auth projected --dyn-pool dynamo`, 2 min 53 s): `smoke` PASSED in 19 s, `drain` PASSED in 28 s (relay members 2
and proxy tunnels 2 asserted apart), `relay-failover` PASSED in 23 s (also `--pool pool-dyn`, 23 s, a one-frontend pool: the dip
on every replica, the replacement relay a member), `relay-outage` PASSED in 50 s, `proxy-leaves-roster` PASSED in 33 s, `join-rule` PASSED in
62 s, `silent-proxy` PASSED in 33 s (37 late requests, 0 failed; both relays read fewer fresh proxies after 5.8 s), `drain-proxy-shutdown`
PASSED in 51 s, `coverage` PASSED in 80 s, `pool-withdraw` PASSED in 391 s. Operator mode (fresh `down`, `up --operators`, 3 min 38 s):
`smoke` PASSED in 18 s, `drain` PASSED in 28 s, `op-status` PASSED.

The reviewer's coverage point turned out wrong in the other direction. Pool-hint requests through the two replicas the relays do NOT reach
are served by the pool: it was a member of them before the relays moved, and its live tunnels renew its lease there (the relay-outage
rule), so it stays routable although no relay announces it and `tunnels_without_announcement` is reported (60.2 s). Only a pool that was
never announced is not routed (`join-rule`). The scenario now asserts that, instead of "not routed there". Debug runs showed the requests
proxied to the pool's Pods on those replicas (Stargate log `proxying request ... inference_server_id=<Pylon pod UID>`).

Host trouble during this re-run, not the harness: the machine's `cfprefsd` processes ran at about 90 % CPU each (load average 30 to 65), the
clock jumped by half an hour inside single commands, the projected tokens expired and the first stack went to 0 active servers; two scenarios
stalled for over 30 minutes and `perl alarm` under `caffeinate` did not kill them. The stack was recreated and the batch repeated; the runs
above are from the recreated stack.

## Measured with top-down drains (2026-12-09, MacBook, Colima 8 CPU, arm64)

Images built from the merged `l2-sdd-poc` (Stargate and Pylon with B2: pool-level drain evaluation, the `drain`
frame and the full operator view) and `dynamo-l2` `3c6107005e` (pool-link protocol 3; the Dynamo frontend and
operator in operator mode), with a warm Docker cache. Three runs: the first before and the second after the
harness review (held-back sync, watch outage, clock skew, stricter checks). Chart mode: `up --auth projected`
(images 90 s, deploy 46 s). Operator mode: `down`, `up --operators --skip-images` (deploy 84 s). Cluster clock
minus host clock, measured by the second run: +0.06 to +0.11 s. A replica's time is that of the poll that saw it
(resolution 0.25 s); every figure below is a ceiling on propagation, because the scenarios' own `kubectl`
calls and polls take longer than Stargate does.

| Scenario | Chart mode | Operator mode |
|---|---|---|
| `smoke` | PASSED in 14 s | PASSED in 18 s |
| `drain-topdown` (pool-pylon, deadline 60 s) | PASSED twice. Drain shown in `/debug/state` 0.05 to 0.22 s after the apply on all 3 replicas; no new conversation landed on the pool after the apply on any replica (bound 10 s; 615 load requests, 0 failed); 258 continuing turns reached it before the deadline, the last 0.7 s before it and the first on the other pool 0.1 s after it; 2 long streams on the pool, completed; `in_flight` up to 5, `complete` from 47 s before the deadline (when the streams ended); 2 drain frames per replica (the pool has 2 members) after the apply and 2 after the delete; both proxies logged drain started and ended; drain gone 0.05 to 0.09 s after the delete, new conversations back on the pool after 0.76 to 1.12 s; `drains.models` for `l2-model`: 2 pools, 1 draining, drained capacity share 0.67 | first run: PASSED, same shape (visible 0.12 to 0.22 s, none after the apply, back after 0.4 to 0.5 s) |
| `drain-topdown --drain-pool pool-dyn` (the Dynamo frontend) | not run | first run: PASSED. visible 0.05 to 0.08 s, none after the apply, 1 drain frame per replica on the apply and on the delete, the frontend logged `L2 pool drain started` and `ended`, drained capacity share 0.33, back after 0.06 to 0.15 s |
| `drain-deadline` (5 s, streams about 12 s) | PASSED twice. Second run: 2 long streams on the pool still running 7.6 s after the deadline, every replica showed `complete` with `in_flight` above 0 for 22 samples after it, the last turn on the pool 0.4 s before the deadline and the first off it 0.5 s after; all long streams completed | not run |
| `drain-eject` | PASSED twice. Second run: visible 0.12 to 0.16 s; 0 new conversations, 0 hinted requests and 0 continuing turns reached the pool after 1 s; the pool's own counters over 20 s: pool-pylon 0, pool-dyn 399; the other pool took 56 to 57 new conversations per replica, 0 failed, hinted requests all 200 (re-placed) | PASSED twice; `--drain-pool pool-dyn`: pool-dyn counters 0, pool-pylon 411, 59 per replica, 0 failed, hinted all 200 |
| `drain-breakglass` | PASSED twice. Second run: 0 landings through l2-a until endsAt, 139 on l2-b in the window, the l2-b replica still showed no drain 2 s before endsAt and took 13 in the last 10 s; after endsAt the first landing on each l2-a replica came 0.05 and 0.44 s later; entry `expired`, metric `expired` 1; invalid entries: `invalid` 2 (`break-glass endsAt is more than 14400000 ms after this replica first saw the entry`, `break-glass entries need endsAt`), no effect | first run: PASSED (199 on l2-b; back after 0.2 and 2.0 s) |
| `drain-selector` | PASSED twice. 10 cases, each shown within 0.07 s by both l2-a replicas; metrics and `drains.models` agree; the model alone drains both pools and new conversations get 503; the valid entry applies next to 3 invalid (`unknown field`, `select needs at least one non-empty field`, `key ... is not <name>.yaml`) | first run: PASSED |
| `drain-restart` | PASSED. Phase 1: replacement answered 0.8 to 2.3 s after the delete, drains synced 1.1 to 2.8 s, pool in its view 2.3 to 3.9 s, `/readyz` 200 at 6.7 s (the 5 s warmup); 23 probes: 0 on the drained pool, 0 with the pool in view and not draining; survivor 57 requests on the other pool, 0 failed; continuing turns reached the pool, 8 of 8 new conversations succeeded on the other pool; the replacement sent 3 drain frames. Phase 2 (Role rule revoked): replacement answered 1.1 s after the delete and was probed 46 times over 25 s: `/readyz` 200 on 0, drains synced on 0, `l2_drain_watch_errors_total` 12, not a ready Service endpoint; after the rule came back it synced and turned Ready 25.0 s later (the watch's backoff), showing the entry in force and the pool draining; 0 new conversations reached the pool after it had synced | PASSED, same shape (phase 1: pool in view at 2.6 s, `/readyz` 5.9 s; phase 2: 52 probes, errors 12, not an endpoint, Ready 24.8 s after the rule came back) |
| `drain-watch-outage` | PASSED (312 s). (1) Invalid edit: state `invalid`, `applies` true with the last valid reason on both replicas, pool still drained, no new conversation on it, gauge `invalid` 1; fixed again: `in_force`. (2) ConfigMap deleted: entry and drain gone after 0.04 to 0.05 s, source still synced, the pool took new conversations. (3) Role rule revoked: `l2_drain_watch_errors_total` rose on both replicas 262 s later (the open watch outlived the revoke until the apiserver ended it); 102 checks during the wait of draining, synced and `/readyz` 200, none bad; the edit made during the outage was not applied 10 s later (pool-pylon still drained, old reason, `l2_drain_synced` 1, `/readyz` 200); after the rule came back the edit landed after 10.4 and 27.9 s | not run |

Third run, against Stargate with the unsynced gate (`l2-sdd-poc` `f6ee33805`: inference 503 `drains_not_synced`
until the drain set is read and applied, `drains.enforced`, `stargate_l2_drain_gate_refusals_total`), images
rebuilt, `smoke` PASSED in 15 s (chart) and 20 s (operators):

| Scenario | Chart mode | Operator mode |
|---|---|---|
| `drain-restart` | PASSED. Phase 1: 26 probes, 3 before the replica opened its gate, all 3 refused; 0 on the drained pool; 58 survivor requests on the other pool, 0 failed. Phase 2 (Role rule revoked): replacement probed 111 times over 25 s, `/readyz` 200 on 0, `l2_drain_watch_errors_total` 12, listed as a ready endpoint in 0 of 177 samples; 219 probes of an unsynced replica (over the hold and until it synced), all 219 refused with 503 `drains_not_synced` and no served-by header; `l2_drain_gate_refusals_total` 110 at the end of the hold against 111 refusals the probes saw during it (the counter is read before each chat); the pool was in the replica's view during the hold (since 20 s before the rule came back) and took nothing; after the rule came back it synced and turned Ready 25 s later with the entry in force and the pool draining; the pool took no new conversation through it afterwards | PASSED. Phase 2: 109 probes, 0 ready, 0 of 181 endpoint samples, 215 unsynced probes all refused, counter 108 against 109; Ready 24.7 s after the rule came back |
| `drain-topdown` | PASSED (sanity): visible 0.11 to 0.14 s, none landed on the pool after the apply, 617 load requests 0 failed, last turn on the pool 0.1 s before the deadline, 2 drain frames per replica on the apply and on the delete | not run |

Existing scenarios as regression (first run, chart mode, all PASSED): `conversation` (24 conversations, 13 and 11
per pool, 16 crossing regions), `stateful`, `replica-shutdown` (2 to 1 at 12.8 s, back to 2 at 15.4 s, 121
requests, 0 failed), `pool-join`, `drain` (Pod gone at 14.6 s, 137 requests, 0 failed), `coverage` (gauge 1 at
28.9 s), `stargate-restart` (Ready at 8.9 s, members back at 3.2 s, 87 requests, 0 failed), `pool-withdraw` for
pool-dyn and `--pool pool-pylon` (2304 requests, 0 failed). Operator mode, all PASSED: `op-status`, `op-tuning`
(weight 50 logged by Stargate after 47.7 s), `op-delete`, `op-label`, `op-label-late`, `op-spec`,
`op-frontend-start`, `op-partial`, `op-no-label`. The second run did not repeat them. The operators' declaration
(`pool.json` shown by `op-status`) has no `desired_state` key; no scenario asserts that.

Findings and notes from the runs:

- Closed by the Stargate fix (B3, `1fdc13ac3` and `81357539d` on `l2-sdd-poc`): with drains on and the drain set
  not yet read and applied to every pool (`drains.synced` and `drains.enforced`), a replica used to accept the
  pool and place new conversations on it (21 to 29 of 46 to 52 direct probes in `drain-restart` phase 2, before
  the fix). Not Ready and not a Service endpoint, so no client reached it through the Service, but a request
  that bypassed the Service (the harness's port-forward does) was not drained. It now answers every inference
  route with 503 `drains_not_synced`, and the scenario asserts it (see the third run below).
- `drained capacity share` adds up the members' reported capacity: pool-pylon has two replicas of 1000 input
  tokens per second each and pool-dyn one, so draining pool-pylon is 2/3 of the model's capacity.
- A drain reaches every Stargate replica within a fraction of a second of the `kubectl` call, so the 10 s bound
  is met with a margin of about 50 and the scenarios print "none landed after the apply", not a lag. They load
  every replica with about 2 to 4 new conversations a second, so the bound is a ceiling on what a run can show,
  not a rate.
- The Dynamo operator's frontend Pod calls its container `main` (the chart's is `frontend`); `proxy_container`
  picks by mode, and `proxy_withdrew` uses it too.
- `op-label-late` failed once in the first run with `the routing state was sampled with a 0.57s gap` (the
  sampling check allows 0.5 s) on a busy host and passed on the rerun; it is the withdrawal check's own bound,
  not a drain result.

## Measured on the L2 pool path (2026-12-04, MacBook, Colima 8 CPU, arm64, cold build)

Images built from `nvcf-l2` (l2-sdd-poc `d4a776f28`, Pylon follows the replica list, mock-dynamo
exits on SIGTERM) and `dynamo-l2`, with a cold Docker cache; `up --auth projected
--prune-build-cache` took 4 min 20 s the first time (build and pull about 3 min). Times are
from the watcher samples (resolution about 0.5 s).

| Check or scenario | Result |
|---|---|
| `smoke` | PASSED in 7 s. Every replica counts 3 servers; both pools serve; every replica lists all three replicas of both regions |
| `conversation` | PASSED. 16 conversations in 12.1 s; 10 on pool-pylon and 6 on pool-dyn; 10 had turn 2 in another region; both turns always on the same pool; Pylon's own counters match Stargate's attribution (20 and 12 requests on each side for the pools) |
| `stateful` | PASSED on all 3 replicas: 400 `stateful_request_unsupported`, no request reached a pool (Pylon counters 51 before and after the 6 refused requests), the null control completed its `response.completed` stream and moved the counters (54) |
| `replica-shutdown` | PASSED. 100 load requests, 0 failed; the long stream on the victim completed; the victim's `/ready` 503 at 0.3 s; `stargate_pool_members` 2 to 1 at 13.1 s (when its 12 s stream ended) and back to 2 at 14.1 s; no request served by the victim in the window, 17 by the sibling |
| `pool-withdraw` | PASSED. `/ready` 503 67.5 s after the ConfigMap key was removed (kubelet sync); every replica dropped the pool in the same sampling interval (bound 10 s); 474 requests, 0 failed; 58 after the drop all on the other pool; rejoined after the restore |
| `coverage` | PASSED. Gauge 0 at 10 s, 1 on every region-a replica 31.3 s after the pool joined; `/debug/state` missing `b/<pod>`, reached 2 of 3; cleared (gauge 0, member on region b, reached 3 of 3) after the discovery seed was restored |
| `drain` | PASSED. 128 requests, 0 failed, long stream completed; 2 backends at 0.3 s, 3 again at 15.1 s; Pod gone at 13.6 s |
| `pool-join` | PASSED. Pod Ready 2.2 s, counted by all replicas 0.8 s, baseline restored 1.6 s after removal started |
| `stargate-restart` | PASSED. 79 to 80 requests through the survivors, 0 failed; the replacement counted as a member of every pool 2.8 s after the delete (5.5 s on a later run with the chart's `--replica-ingress-address` and no harness patch), Ready at 7.6 to 7.7 s; survivors' members never dipped; survivors list the replacement and not the old replica; pool Pods untouched |
| legacy `up`, `smoke`, `drain`, `down` | PASSED unchanged: `up` 3 min 49 s; `smoke` 7 s; `drain` 121 requests, 0 failed, 2 backends at 0.3 s, 3 again at 15.1 s |

Notes from the run:

- Pods now terminate in about 3 s plus the longest in-flight stream (the 12 s stream gives
  13 to 15 s), no longer the 30 s grace. StatefulSets are still worth keeping: the
  replacement starts only after the old Pod is gone, so the dip (`stargate_pool_members`,
  `active_inference_servers`) is observable and the drain overlap with the same replica ID
  cannot hide it.
- A listed replica needs an ingress address and an SNI the router can route by. The SNI
  defaults to the advertised-hostname template. The ingress address of a local peer comes
  only from `--replica-ingress-address`, which the chart did not set: it now does (with the
  backend router and a region), and `discovery.replicaIngressAddress` overrides it. The
  harness used to patch both in; an earlier `$(POD_NAME)` in the patch was not expanded
  because a strategic merge puts new env entries before the chart's own.
- A Responses stream ends with a `response.completed` event, not `[DONE]`.
- After a withdraw Pylon stays unready; `helm upgrade --wait` would wait for it, so the
  restore applies without `--wait` and then restarts the Pod.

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
- Port `6441-6445` or `5055` busy: set `L2_API_PORT_BASE` / `L2_REGISTRY_PORT`.
- Build fails pulling `nvcr.io/nvidia/distroless/cc`: log in or mirror the image
  and edit the `FROM` in your local copy; this topology does not change it.
- `smoke` check 1 times out: `l2.py status`, then `kubectl --context k3d-pool-dyn
  -n l2-e2e logs pod/pool-dyn-0-0 -c pylon` and the Stargate logs.
- Cleanup of everything this stack created: `l2.py down --purge`.
