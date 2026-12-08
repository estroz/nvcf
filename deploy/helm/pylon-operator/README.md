# Pylon Operator Helm Chart

This directory contains the Helm chart for Pylon Operator, the Kubernetes
operator that deploys L2 pools for models served in the cluster. The operator
source is `src/compute-plane-services/pylon-operator`.

## Overview

The operator reconciles `InferenceEndpoint` objects
(`pylon.nvidia.com/v1alpha1`). Every endpoint is an L2 pool of backend kind
`openai_http` with Pylon as its pool proxy (L2 SDD 5, D-DEP-03 and D-DEP-09).
For each one the operator probes the backend Service, resolves the GPU type
from node labels, and renders the pool in the endpoint's namespace:

- ServiceAccount `pylon-<name>`, the pool's identity: Stargate derives the
  pool ID `<clusterId>/<namespace>/pylon-<name>` from its projected token
  (audience `stargate`);
- ConfigMap `pylon-<name>-l2`, whose only key `pool.json` is the pool
  declaration (backend kind, features, routing key, model, desired state,
  weight and generation);
- a copy of the L2 CA ConfigMap, when one is configured;
- Deployment `pylon-<name>`, Pylon on the L2 pool path in front of the
  endpoint's Service: it follows the Stargate replica list from the discovery
  seed and dials every Stargate replica.

It reports `Ready`, `L2Accepted`, `L2Routable` and `L2Coverage` on the
endpoint, reading membership from each Pylon's `pylon_l2_stargate_member`
metric. Deleting an endpoint withdraws its pool before the
`l2.nvidia.com/pool` finalizer lets garbage collection remove the pool.

The chart installs:

- the `InferenceEndpoint` CRD, when `installCRDs` is true
- the operator Deployment, one replica with leader election
- a ServiceAccount, a ClusterRole and ClusterRoleBinding for the reconciler,
  and a Role and RoleBinding for leader election Leases and Events in the
  release namespace
- a Service for the metrics endpoint

To run the operator on a local k3d cluster, see the
[Inference Endpoints quickstart](../../../docs/dev/inference-endpoints-quickstart.md).

## Prerequisites

- Kubernetes cluster and Helm 3.x.
- Stargate (the `llm-request-router` chart) with an issuer registry that
  trusts this cluster's service account issuer. See
  [Platform setup](#platform-setup).
- The L2 CA bundle that signs Stargate's certificates, in key `ca.crt` of a
  ConfigMap in the release namespace, unless `l2.tlsInsecure` is set for a
  local cluster.
- The operator and Pylon images in a registry the cluster can pull from. The
  chart sets no image repository. Pylon must have the L2 pool path
  (`--l2-pool-config`, `--l2-token-file`, see
  `src/libraries/rust/stargate/docs/pylon-pool-path.md`).

## Install

Create a values file with the required values:

```yaml
image:
  repository: <your-registry>/<your-org>/pylon-operator
clusterId: spark-berlin
pylon:
  image:
    repository: <your-registry>/<your-org>/pylon
    tag: <pylon version>
l2:
  discoverySeed: https://stargate.l2.example.com:443
  caConfigMap: l2-ca
  allowedFeatures: [kv_aware_selection]
```

Install the release:

```bash
kubectl create namespace pylon-operator
kubectl -n pylon-operator create configmap l2-ca --from-file=ca.crt=path/to/l2-ca.crt
helm install pylon-operator pylon-operator \
  --namespace pylon-operator \
  --values path/to/values.yaml \
  --wait
```

Upgrade and uninstall:

```bash
helm upgrade pylon-operator pylon-operator --namespace pylon-operator --values path/to/values.yaml --wait
kubectl delete inferenceendpoints --all-namespaces --all   # first: see Uninstall
helm uninstall pylon-operator --namespace pylon-operator
```

## Values

Rendering fails when a required value is empty or the L2 settings break
Pylon's pool-path rules (exactly one of `l2.discoverySeed` and `l2.seeds`,
exactly one of `l2.caConfigMap` and `l2.tlsInsecure`). `values.schema.json`
checks types, names, the seed formats and the durations.

| Key | Default | Description |
| --- | --- | --- |
| `image.repository` | `""` | Operator image repository. Required. |
| `image.tag` | `""` | Operator image tag. Defaults to the chart `appVersion`. A `sha256:` value is used as a digest. |
| `image.pullPolicy` | `IfNotPresent` | Operator image pull policy. |
| `imagePullSecrets` | `[]` | Pull Secrets for the operator pod. |
| `clusterId` | `""` | Cluster name, a DNS label: the `cluster_id` Stargate's issuer registry gives this cluster, and the first segment of every pool ID. Required. `--cluster-id`. |
| `pylon.image.repository` | `""` | Pylon transport image repository. Required. |
| `pylon.image.tag` | `""` | Pylon transport image tag or `sha256:` digest. Required. With the repository, `--pylon-image`. |
| `pylon.image.pullPolicy` | `IfNotPresent` | Transport container pull policy. `--pylon-image-pull-policy`. |
| `watchNamespaces` | `[]` | Namespaces to watch. Empty watches all. `--watch-namespaces`, comma-separated. |
| `transport.replicas` | `1` | Replicas of each transport Deployment, the pool's proxy replicas. `--transport-replicas`. |
| `transport.terminationGracePeriodSeconds` | `110` | `terminationGracePeriodSeconds` of the transport pods, at least 1. Keep it above Pylon's shutdown, about 100 s at worst with Pylon's defaults (requests end within its 90 s drain, then up to 10 s to stop its tasks), so in-flight requests finish on a rollout or scale-down. `--transport-termination-grace-period-seconds`. |
| `l2.discoverySeed` | `""` | The environment's seed, `http(s)://HOST[:PORT]` of the regional Stargate gRPC ingress. Pylon follows the replica list from it. `--l2-discovery-seed`. |
| `l2.seeds` | `[]` | Instead of `l2.discoverySeed`, fixed Stargate replicas, `HOST:PORT` or `HOST:PORT=SERVER_NAME`. Local clusters and tests. `--l2-seeds`, comma-separated. |
| `l2.tlsServerName` | `""` | TLS server name of every `l2.seeds` entry that names none. `--l2-tls-server-name`. |
| `l2.tlsInsecure` | `false` | Skip Stargate certificate verification (Pylon's `--quic-insecure`). Local k3d clusters only. `--l2-tls-insecure`. |
| `l2.caConfigMap` | `""` | Existing ConfigMap in the release namespace whose `ca.crt` key holds the L2 CA bundle. `--l2-ca-configmap`. |
| `l2.inputTPSCapacity` | `100` | Default input tokens per second of a pool replica, passed to Pylon as `--initial-input-tps`. `--l2-input-tps-capacity`. |
| `l2.allowedFeatures` | `[]` | L2 features owners may turn on in `spec.l2.features`. Empty allows none. `--l2-allowed-features`. |
| `l2.removalTimeout` | `2m` | Longest wait for a pool to leave L2: before a deleted endpoint's finalizer is released, and before the transport of a pool withdrawn in place is scaled to zero. `--l2-removal-timeout`. |
| `probeInterval` | `10s` | Backend health probe period. `--probe-interval`. |
| `scrapeInterval` | `5s` | Transport metrics scrape period, which refreshes `L2Routable` and `L2Coverage`. `--scrape-interval`. |
| `maxConcurrentReconciles` | `8` | InferenceEndpoints reconciled at once. Scrapes never hold a worker; the backend health probe does. `--max-concurrent-reconciles`. |
| `leaderElection.enabled` | `true` | Adds `--leader-elect`. When false, the Deployment uses the `Recreate` strategy. |
| `installCRDs` | `true` | Render the `InferenceEndpoint` CRD. |
| `logLevel` | `info` | `--zap-log-level`. |
| `extraArgs` | `[]` | Extra operator arguments, appended last. |
| `serviceAccount.create` | `true` | Create the operator ServiceAccount. Its token is mounted. |
| `serviceAccount.name` | `""` | ServiceAccount name. Defaults to the release full name. |
| `serviceAccount.annotations` | `{}` | ServiceAccount annotations. |
| `metrics.port` | `8080` | Metrics port and Service port. `--metrics-bind-address`. |
| `healthProbe.port` | `8081` | `/healthz` and `/readyz` port. `--health-probe-bind-address`. |
| `resources` | 50m CPU, 64Mi request; 256Mi limit | Operator container resources. |
| `podAnnotations` | `{}` | Pod annotations. |
| `podSecurityContext` | non-root, `RuntimeDefault` seccomp | Pod security context. |
| `securityContext` | non-root uid 1000, read-only root, drop `ALL` | Container security context. |
| `nodeSelector`, `tolerations`, `affinity` | empty | Pod scheduling. |

`POD_NAMESPACE`, set from the downward API, gives the operator its own
namespace (`--operator-namespace`), where it reads the L2 CA ConfigMap.

## Platform setup

Owners write only the `InferenceEndpoint`, with an optional `spec.l2`
(`features` and `weight`). The platform supplies the rest:

1. **Routing key.** Label each namespace whose models join L2 with its
   routing key. Owners cannot change namespace labels. Without the label an
   endpoint reports `L2Accepted=False` with reason `NoRoutingKey`, and no pool
   runs. Removing the label from a namespace withdraws its pools in place:
   `pool.json` goes, and each transport is scaled to zero once no pod is a
   member (at most `l2.removalTimeout`). Restoring it declares the pools again
   with a raised generation, so they rejoin at once:

   ```bash
   kubectl label namespace models l2.nvidia.com/routing-key=tenant-a
   ```

2. **Issuer registry.** Stargate verifies each pool's projected token against
   its issuer registry (`src/libraries/rust/stargate/docs/pool-authentication.md`).
   The entry for this cluster has `cluster_id` equal to `clusterId`, the
   cluster's service account issuer and JWKS, and for each namespace the
   routing key above, the models its pools may serve, and one identity per
   endpoint:

   ```yaml
   namespaces:
     - name: models
       models: [test-model]
       routing_keys: [tenant-a]
       identities:
         - service_account: pylon-test-model   # pylon-<InferenceEndpoint name>
           rights: [serve, publish]
   ```

3. **L2 CA.** Put the CA bundle that signs Stargate's certificates in key
   `ca.crt` of the ConfigMap named by `l2.caConfigMap`, in the release
   namespace. The operator copies it next to every pool. While it or its key
   is missing, endpoints report `L2Accepted=False` with reason
   `CABundleMissing` and no transport Deployment is created or updated.
   `l2.tlsInsecure` skips verification instead, for local k3d clusters only.

4. **Features.** `l2.allowedFeatures` is the platform's allow-list. A pool
   announces a feature only when backend kind `openai_http` supports it, the
   platform allows it and the owner requested it. `L2Accepted` names every
   requested feature that is dropped, with the reason. `openai_http` pools
   support `kv_aware_selection`, which works at pool level. They do not
   support `stateful_responses`: Pylon reaches its engine through a ClusterIP
   Service and cannot keep a conversation on the engine replica that holds
   its Responses state.

## CRD and RBAC

`templates/crds/pylon.nvidia.com_inferenceendpoints.yaml` and
`templates/clusterrole.yaml` are copies of the operator's generated
`config/crd/bases/pylon.nvidia.com_inferenceendpoints.yaml` and
`config/rbac/role.yaml`. `scripts/sync-crd.sh` writes them and adds only the
chart wrapping: the `installCRDs` gate, chart labels, the keep policy on the
CRD and the release-scoped ClusterRole name. Do not edit them by hand.

After `make codegen-update` in the operator module:

```bash
make -C deploy/helm/pylon-operator sync-crd   # copy the CRD and ClusterRole
make -C deploy/helm/pylon-operator check-crd  # fail when the chart has drifted
```

The ClusterRole is bound cluster-wide even when `watchNamespaces` is set,
because Nodes and Namespaces are cluster-scoped and the generated role has no
namespace split. It covers exactly what the operator renders: ServiceAccounts
(create, patch), ConfigMaps (create, update), Deployments (create, patch,
delete) and the `patch` of InferenceEndpoints that adds and removes the
finalizer. It reads ReplicaSets to count only the pods of its own transport
Deployment. It reads no Secret, and needs no `serviceaccounts/token` because
the pool token is a projected volume. The operator caches only the
Deployments, ReplicaSets, Pods, ServiceAccounts and ConfigMaps it labels,
plus the ConfigMaps of its own namespace.

## Status

The operator scrapes Pylon's metrics (port 9089) on every pod of the
transport Deployment it rendered; pods of other owners are ignored. A failed
scrape does not make a pool look withdrawn: a pod's last reading stands in
for three scrape intervals, after which `L2Routable` and `L2Coverage` turn
`Unknown` with reason `MetricsUnavailable` unless another pod settles them.
If they stay `Unknown`, check that the operator can reach the transport pods,
for example through a NetworkPolicy.

A refused announcement shows Stargate's refusal code (`not_authorized`,
`routing_key_conflict`, `stale_incarnation`, `registration_conflict`,
`invalid_announcement`, `pool_withdrawn` or `other`) in the `L2Routable` and
`L2Accepted` messages, from a Pylon that exports it. When a transport pod
withdrew the pool because Stargate refused the declared generation as
withdrawn, `L2Routable` is False with reason `PoolWithdrawnByStargate` and a
Warning Event is emitted once; the operator does not raise the generation on
its own. Removing the namespace's routing key label and restoring it once
the withdrawal finished, or recreating the endpoint, declares a higher one.
A transport pod that has not applied the declared generation (withdrawn at
an earlier one, or started without a declaration) reads `Pending` for three
minutes after that generation was declared (`status.l2.declaredAt`; changing
`spec.l2.features` or `spec.l2.weight` does not restart them), then
`DeclarationNotApplied` with a Warning; a configuration refusal ranks above
`Pending`. A pod being deleted is not counted. While another pod is a
member, `L2Routable` stays True and its message names the pods that have
not applied the declaration. When the discovery seed refuses the pool's
credential, no Stargate replica is listed and `L2Routable` is `NotMember`
with `not_authorized`; the seed is not counted as a Stargate replica.
`Pending` is always `Unknown`, never `False`, and emits no Warning. A new
endpoint reads `Pending` until its first transport pod is a member, for at
most a minute, as after the routing key label comes back. Pylon starts its
pool proxy, and exports its L2 metrics, only once the backend answers its
health check: until then `L2Routable` is `WaitingForUpstream` while `Ready` is
`False`, however long the backend takes to start. While `Ready` is `True` but
no proxy has started, while the proxies report no Stargate replica, and while
every replica they report is still joining, both conditions read `Pending`
for three minutes from the latest of the generation's declaration and the
earliest start of the transport pods concerned (of their pool proxy, once
seen starting), and, before any proxy runs, `Ready` becoming `True`. A
backend that flaps once the proxies run does not restart them.
After that `L2Routable` is `False` with a Warning: `ProxyNotStarted` when no
proxy started (check the transport pods' logs, and that a NetworkPolicy lets
them reach the backend), else `NotMember`, whose message names the seed the
pods dial (`l2.discoverySeed` or `l2.seeds`) and Stargate's QUIC ingress to
check when no replica is listed. While the declaration is
refused (`L2Accepted` `False`, for example without the routing key label),
during the withdrawal and after it, `L2Routable` reads `False`
(`NotAccepted`) and `L2Coverage` `False` (`NotRoutable`), whatever the pods
still report; the conditions are never removed.

A deletion or an in-place withdrawal waits until every transport pod has
left the pool: withdrawn at the generation being withdrawn, or never
declared, from a Pylon with the withdrawal gauges
(`pylon_l2_withdrawn{cause}`, `pylon_l2_withdrawn_generation`); a member of
no Stargate replica from an older Pylon. At most `l2.removalTimeout`.

Scrapes run in the background, never in a reconcile: at most 16 transports
are read at once, at most 8 pods of one transport at once, 2 seconds per
scrape and 4 seconds per read. Redirects are not followed, and a response
over 4 MiB is a failed scrape. Pods whose metrics cannot be reached therefore
delay no other endpoint.

The transport pods' readiness probe (`/ready`) passes once a pod has joined a
Stargate replica, so a rollout keeps the old pods until the new ones join. A
permanent refusal, such as a pool identity missing from Stargate's issuer
registry, stalls the rollout and leaves the old pods serving.

## Uninstall

Every `InferenceEndpoint` carries the `l2.nvidia.com/pool` finalizer, which
the operator releases after the pool has left L2 (at most
`l2.removalTimeout`). Delete the endpoints while the operator runs, then
uninstall. Endpoints deleted without the operator stay in `Terminating` until
it runs again or someone removes the finalizer by hand. Deleting a namespace
deletes its endpoints; the removal creates no object, so the terminating
namespace cannot hold it, and each finalizer goes at most
`l2.removalTimeout` after the endpoint's deletion.

Deletion propagation:

- Background (the kubectl and client-go default): the D-DEP-13 path. The
  finalizer keeps the endpoint, so garbage collection leaves the transport up
  while the operator removes `pool.json` and each pod withdraws the pool.
  The finalizer goes when every running pod is known to be a member of no
  Stargate replica, or at `l2.removalTimeout`. A pod whose metrics cannot be
  read holds it until the timeout.
- Foreground (`--cascade=foreground`): garbage collection deletes the
  ConfigMap and the Deployment while the finalizer waits. The pods usually
  stop before the kubelet removes the file, so the pool leaves through the
  pods' drain and Stargate's lease, without a withdraw. That is safe: no pod
  remains to bring the pool back.
- Orphan (`--cascade=orphan`): the Deployment, ServiceAccount and ConfigMap
  lose their owner. When garbage collection orphans the ConfigMap before the
  operator removes `pool.json`, the transport keeps serving the pool. Delete
  the orphaned objects by hand either way. A recreated endpoint of the same
  name reports `L2Accepted=False` with reason `ObjectConflict` until they are
  gone.

## Upgrade notes

The CRD is a regular template, not a file in the chart's `crds/` directory, so
`helm upgrade` applies CRD changes.

The CRD carries `helm.sh/resource-policy: keep`. Deleting the CRD deletes every
`InferenceEndpoint` and, through owner references, every pool, which
unpublishes every model. The keep policy prevents that on:

- `helm uninstall`
- an upgrade that sets `installCRDs=false`

In both cases the CRD stays in the cluster and Helm stops managing it. Setting
`installCRDs=true` again adopts it back into the release. To remove the CRD,
delete it with `kubectl delete crd inferenceendpoints.pylon.nvidia.com`.

Set `installCRDs=false` on first install only when another tool manages the
CRD.

### Transport grace period

An operator that sets `transport.terminationGracePeriodSeconds` (default 110)
for the first time, or with a new value, changes every transport pod
template, so each transport Deployment rolls once. The old pods still stop
with the 30 s Kubernetes default during that rollout.

### From the pre-L2 operator

An upgrade from the pre-L2 operator replaces every transport: the new pod
template runs Pylon on the L2 pool path, so each transport Deployment rolls
once. Before you upgrade:

1. Label every namespace that has InferenceEndpoints with its routing key
   (`l2.nvidia.com/routing-key`). The operator scales the existing transport
   of an endpoint in an unlabelled namespace to zero at once
   (`L2Accepted=False/NoRoutingKey`), which unpublishes its model.
2. Register the cluster's issuer, each namespace's routing key and models,
   and each `pylon-<InferenceEndpoint name>` service account in Stargate's
   issuer registry, and create the L2 CA ConfigMap.

With both in place the rollout is hitless: the readiness probe keeps the old
transport pod until the new one has joined Stargate.

The operator no longer writes or reads the replicated cluster credential
Secrets, and has no RBAC for Secrets. Each copy is owned by the endpoints of
its namespace and is garbage-collected with the last of them. To remove them
at once, run this one-off command, with the credential Secret name the old
release used (`<release>-cluster-credential` by default):

```bash
kubectl delete secret -A -l app.kubernetes.io/managed-by=pylon-operator \
  --field-selector metadata.name=pylon-operator-cluster-credential
```

## Development

From the repository root:

```bash
make -C deploy/helm/pylon-operator lint       # helm lint with the CI values
make -C deploy/helm/pylon-operator template   # render to bin/manifest.yaml
make -C deploy/helm/pylon-operator validate   # kubeconform, when installed
make -C deploy/helm/pylon-operator test       # scripts/check-render.sh
make -C deploy/helm/pylon-operator check-crd  # CRD and ClusterRole drift
tools/ci/check-helm-charts                    # every chart with CI values
```

The CI values are in `tools/ci/helm-validate-values/pylon-operator.yaml`.
