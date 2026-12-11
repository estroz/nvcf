# Pylon Operator end-to-end test on k3d

This directory contains an end-to-end test of Pylon Operator with the LLM
gateway stack on a local k3d cluster. `run.sh` installs the
`llm-gateway-stack` and `pylon-operator` charts from this checkout, publishes
an OpenAI-compatible sample backend through an `InferenceEndpoint`, which the
operator renders as an L2 pool (L2 SDD D-DEP-09), and checks the L2 status,
the pool objects, the separate pool relay and the accounting feed (D-PRL-09,
D-PXY-15), the data path through the router, the gateway API, tuning without a
restart, three failure paths and the withdrawal on deletion.

The `llm-gateway-stack` chart is not part of every checkout of this tree. With
another Stargate deployment, set `E2E_CONFIGURE_ISSUER_REGISTRY=0` and point
`E2E_L2_DISCOVERY_SEED` or `E2E_L2_SEEDS` at it, and make its issuer registry
trust the cluster as described below. The
[Inference Endpoints quickstart](../../../docs/dev/inference-endpoints-quickstart.md)
walks through the same setup step by step.

## Prerequisites

- A running k3d cluster. `run.sh` does not create or delete clusters. The
  default kube context is `k3d-pylon-op-e2e`, for example from
  `k3d cluster create pylon-op-e2e --agents 1` or `make cluster`.
- `kubectl`, `helm` 3.x, `curl`, and `openssl` or `/dev/urandom`.
- `bash` 3.2 or later. `run.sh` runs with the macOS default bash.
- These images imported into the cluster with `k3d image import -c <cluster>`.
  The test runs every pod with `imagePullPolicy: IfNotPresent`.

  | Image | Built from |
  | --- | --- |
  | `docker.io/src/libraries/rust/stargate/crates/stargate:latest` | `make rust-images` (`images.sh`, Docker; see below) |
  | `docker.io/src/invocation-plane-services/llm-api-gateway:latest` | `bazel run //src/invocation-plane-services/llm-api-gateway:image_load` |
  | `docker.io/src/compute-plane-services/pylon-operator:latest` | `bazel run //src/compute-plane-services/pylon-operator:image_load` |
  | `docker.io/src/libraries/rust/stargate/crates/pylon:latest` | `make rust-images`; must contain `pylon-relay` |
  | `docker.io/library/openai-compatible-sample:e2e` | the OpenAI-compatible sample server from `examples/function-samples/openai-compatible-sample`; it serves `GET /health`, `GET /v1/models` with model `test-model`, and `POST /v1/chat/completions` on port 8000. Build and import it with `make sample-image` |

  For example:

  ```bash
  bazel run //src/compute-plane-services/pylon-operator:image_load
  k3d image import -c pylon-op-e2e src/compute-plane-services/pylon-operator:latest
  ```

  `make images import` builds and imports all five.

  The Pylon image must carry the pool relay binary `pylon-relay`: the operator
  runs the relay Deployment from the Pylon image with command `pylon-relay`
  (D-PRL-09). The Bazel `image_load` targets for Stargate and Pylon do not build
  it, so `make rust-images` runs `images.sh`, which builds `stargate`, `pylon`
  and `pylon-relay` in one cargo build with `docker/Dockerfile` and tags the two
  runtime images like the Bazel targets. Stargate depends on the `pool-link`
  crate of the `ai-dynamo` checkout (`dynamo-pool-link` in its `Cargo.toml`);
  `images.sh` stages it as a Docker build context, from the path the manifest
  names or from `E2E_POOL_LINK_SRC`. The first build takes several minutes and
  several GB of build cache (cache id `pylon-op-e2e-target`).

  Also needed: `openssl` (the test creates the feed CA and certificate) and,
  for the gateway checks, a gateway chart and image that serve static API keys
  (see "Gateway checks and the stack chart").

## Run

From the repository root:

```bash
make -C tests/e2e/pylon-operator-k3d test
```

Or directly:

```bash
tests/e2e/pylon-operator-k3d/run.sh
```

To create the cluster, build and import the images and deploy in one go:

```bash
make -C tests/e2e/pylon-operator-k3d cluster images import deploy
```

| Target | What it does |
| --- | --- |
| `cluster` | Creates k3d cluster `pylon-op-e2e` with one agent when it does not exist, which also switches the current context to it, then checks that the current context is `E2E_KUBE_CONTEXT`. For an existing cluster it only checks the context. |
| `rust-images` | Builds the Stargate and Pylon images with Docker (`images.sh`); the Pylon image carries `pylon-relay`. |
| `images` | Runs the Bazel `image_load` targets of the operator and the gateway, then `rust-images` and the sample image. `BAZEL_FLAGS` adds Bazel flags. `DOCKER_CONFIG_DIR=<absolute path of an empty directory>` adds `--repo_env=DOCKER_CONFIG=...`, so the base images are pulled anonymously when the local `nvcr.io` credential is stale. |
| `import` | Imports the five images with `k3d image import`. |
| `deploy` | Runs `run.sh` with `E2E_DEPLOY_ONLY=1`: setup and the steady-state checks, then prints the port-forward and `curl` commands and leaves everything installed. |
| `test` | Runs `run.sh`. |
| `test-cleanup` | Runs `run.sh` with `E2E_CLEANUP=1`. |
| `test-unit` | `bazel test` of the operator, gateway and Stargate subtrees, with `BAZEL_FLAGS` and `DOCKER_CONFIG_DIR`. |
| `test-charts` | `make test` of the `llm-gateway-stack`, `pylon-operator`, `llm-request-router` and `llm-api-gateway` charts, then `tools/ci/check-helm-charts`. |
| `all` | `images`, `import`, `deploy` and `test`. |
| `destroy` | Prints `k3d cluster delete pylon-op-e2e` and runs it only with `CONFIRM=1`. |
| `sample-image` | Builds the sample image and imports it. |
| `check` | `bash -n`, and `shellcheck` when installed. |

`K3D_CLUSTER` defaults to `E2E_KUBE_CONTEXT` without the `k3d-` prefix.

`run.sh` refuses to run when `kubectl config current-context` differs from
`E2E_KUBE_CONTEXT`, and it passes that context explicitly to every `kubectl`
and `helm` call.

The script prints one `PASS`, `FAIL` or `SKIP` line per assertion and a final
`RESULT: PASS` or `RESULT: FAIL` line. It exits 0 only when every assertion
passed. On a failure it prints the `InferenceEndpoint` YAML, pods, recent
Events and the last 100 log lines of the operator, the Pylon transport pods,
the router and the gateway. A failed setup step or a steady-state condition
that never converges stops the run, and the remaining groups are reported as
`SKIP`.

## What it does

Setup:

1. Generates a worker token for the stack chart and a caller API key, and
   computes their SHA-256 digests. A re-run reuses both from the work
   directory; set `E2E_ROTATE_CREDENTIALS=1` for new ones. No L2 pool uses the
   worker token: pools authenticate with projected service account tokens.
2. Creates namespaces `llm-stack`, `pylon-operator` and `models`, and labels
   `models` with `l2.nvidia.com/routing-key=<E2E_ROUTING_KEY>`, the platform's
   routing key (D-DEP-08).
3. Installs `llm-gateway-stack` in `llm-stack` with `clusterId: spark-e2e`, the
   token digest, one API key digest (id `e2e`), one router and one gateway
   replica.
4. Writes Stargate's issuer registry (D-SEC-04, D-SEC-05): the cluster's
   service account issuer with its JWKS pinned, cluster ID `spark-e2e`, and for
   namespace `models` the model `test-model`, the routing key and two
   identities: `pylon-test-model` (the Pylons) with the right `serve`, and
   `pylon-test-model-l2-relay` (the pool relay) with the right `publish` and
   `publishes_for: pylon-test-model`. It stores the registry in ConfigMap
   `l2-issuer-registry` and patches the router Deployment to mount it and set
   `STARGATE_ISSUER_REGISTRY_PATH`.
5. Copies the stack CA into ConfigMap `l2-ca` in `pylon-operator`, the
   operator's `l2.caConfigMap`.
6. Creates the feed certificate (D-PXY-15), which the platform provides and
   which must exist before the endpoint: a CA in ConfigMap `l2-feed-ca` in
   `pylon-operator` (the operator's `l2.feedCAConfigMap`, replicated next to
   every pool for the relay's verification), and Secret
   `pylon-test-model-l2-feed-tls` in `models` with a certificate for
   `pylon-test-model.models.svc` signed by it. With
   `E2E_FEED_TLS_INSECURE=1` the CA is not given to the operator
   (`l2.feedTLSInsecure`); the Secret is still needed.
7. Installs `pylon-operator` in `pylon-operator`, watching `models`, with
   `l2.seeds` set to one entry, the router's QUIC port
   (`llm-request-router.llm-stack.svc.cluster.local:50072`), and
   `l2.allowedFeatures: [kv_aware_selection]`. The production configuration
   check stays on (`l2.productionConfigCheck: true`), and is switched off only
   when an insecure setting (`E2E_L2_TLS_INSECURE`, `E2E_FEED_TLS_INSECURE`) or
   an `http://` discovery seed is used.
8. Applies `manifests/sample-backend.yaml` and
   `manifests/inference-endpoint.yaml` (with `spec.l2`) in `models`.

Assertions, each polled for up to `E2E_TIMEOUT` seconds:

- Conditions `Ready=True/HealthProbeSucceeded`, `L2Accepted=True/Accepted`,
  `L2Routable=True/Member` and `L2Coverage=True/AllStargates`.
- The pool objects: ServiceAccount `pylon-test-model`, the transport pod
  template with that ServiceAccount, the projected token (audience
  `stargate`) and the declaration ConfigMap mounted without `subPath`, Pylon
  on the pool path with its pod UID as replica ID (no `--l2-replica-id`), the
  `l2.nvidia.com/pool` finalizer, and `status.l2.generation` a time in Unix
  milliseconds not below the creation time, the same as in `pool.json`.
- The feed on the Pylon side: the feed listener on 4434/UDP with the feed
  certificate Secret mounted, and Service `pylon-test-model` (UDP 4434).
- The relay (D-DEP-09, D-PRL-09, D-PXY-15): Deployment
  `pylon-test-model-l2-relay` with 2 replicas, command `pylon-relay`, its own
  ServiceAccount, the Role for EndpointSlices, and the feed's
  ClusterRoleBinding to `system:auth-delegator`
  (`pylon-l2-feed-<hash>`, named by the endpoint's namespace and name). The
  relay pods' `l2_relay_*` metrics show a Stargate replica as a member of the
  pool and the Pylon's feed being read.
- `pool.json` in ConfigMap `pylon-test-model-l2` declares `openai_http`, the
  routing key, the model, `kv_aware_selection` and weight 100 (no
  `desired_state`, which is deprecated).
- `status.l2.stargates` is at least 1, `status.l2.replicas` has one entry per
  relay pod (membership is the relay's, D-DEP-12), and
  `status.observedGeneration` matches the generation.
- `kubectl get inferenceendpoints` shows the columns `MODEL`, `GPU`, `READY`,
  `ROUTABLE`, `STARGATES` and `AGE`.
- Through `kubectl port-forward` to the router's HTTP listener, with the
  headers the gateway sets (`X-Routing-Key`, `X-Model`): a streaming
  `POST /v1/chat/completions` returns 200 and Server-Sent Events ending in
  `data: [DONE]`, from the backend over the pool's tunnel.
- Through `kubectl port-forward` to the gateway, with TLS verified against the
  stack CA (skipped with `E2E_GATEWAY_CHECKS=0`):
  - `GET /v1/models` lists `test-model`.
  - `GET /v1/registry` lists `test-model` with `inferenceServers` 1.
  - A streaming `POST /v1/chat/completions` with the API key returns 200 and
    Server-Sent Events `data:` lines ending in `data: [DONE]`.
  - The same request without a key returns 401.
  - `POST /v1/embeddings` with the key returns 403.
- Tuning (D-DEP-11): `spec.l2.weight` patched to 50 reaches `pool.json`
  while the transport pod keeps its name, restart count and template hash,
  and `L2Routable` stays `True`.
- Tuning (D-DEP-11) also holds the relay pods: neither restarted nor replaced.
- Backend scaled to zero: `Ready=False/NoReadyEndpoints` while `L2Routable`
  stays `True`. Scaled back: every condition returns to `True`.
- `spec.modelName` patched to `wrong-model`: `Ready=False/ModelNameMismatch`,
  the transport Deployment and the relay Deployment at 0 replicas, and
  `L2Routable=False/ScaledToZero`. Patched back: one transport replica, two
  relay replicas, `L2Routable=True` again, and the router serves the model.
- Routing key label removed (D-DEP-13): `L2Accepted=False/NoRoutingKey` and
  `pool.json` removed from the ConfigMap; the transport is scaled to 0
  replicas within 100 seconds, after its pods withdrew the pool (Event
  `PoolWithdrawn` that scaled the transport, no `PoolWithdrawalTimedOut`),
  then the relay Deployment is scaled to 0 as well, and
  `L2Routable=False/NotAccepted`. Restored (D-DEP-03): accepted again,
  with `pool.json` and `status.l2.generation` carrying a generation above the
  withdrawn one, one transport replica, two relay replicas and routable again.
- `InferenceEndpoint` deleted (D-DEP-13): `pool.json` is removed from the
  ConfigMap first; the endpoint is gone within 100 seconds, well before the
  operator's 120 second removal bound, and carries the Event `PoolWithdrawn`
  that released the finalizer and no such `PoolWithdrawalTimedOut`, so its
  pods withdrew the pool; the feed's ClusterRoleBinding is deleted by the
  finalizer flow, the transport and relay Deployments are garbage-collected,
  and the router refuses `test-model` (and, with gateway checks,
  `GET /v1/models` no longer lists it).

At the end the script applies the `InferenceEndpoint` again, so the stack is
left in its steady state for inspection. The recreated endpoint's first
declaration takes the current time, so its generation is higher and Stargate
admits it despite the withdrawn one. With `E2E_CLEANUP=1` it instead uninstalls both
releases, deletes the three namespaces and deletes the `InferenceEndpoint`
CRD, which the chart keeps on uninstall.

## Settings

| Variable | Default | Description |
| --- | --- | --- |
| `E2E_KUBE_CONTEXT` | `k3d-pylon-op-e2e` | Kube context to use. The current context must match. |
| `E2E_CLEANUP` | `0` | `1` removes the releases, namespaces and CRD at the end. |
| `E2E_DEPLOY_ONLY` | `0` | `1` stops after setup and the steady-state checks, prints the port-forward and `curl` commands, and leaves everything installed. It skips the gateway checks and the failure paths, and cannot be combined with `E2E_CLEANUP=1`. |
| `E2E_TIMEOUT` | `180` | Seconds to poll each assertion. |
| `E2E_HELM_TIMEOUT` | `5m` | `helm --timeout` for each install. |
| `E2E_ROTATE_CREDENTIALS` | `0` | `1` generates a new cluster token and API key even when earlier ones exist. |
| `E2E_WORK_DIR` | `${TMPDIR:-/tmp}/pylon-operator-k3d-e2e` | Generated values files, the issuer registry, the CA, the API key and worker token (mode 600) and response bodies. |
| `E2E_GATEWAY_LOCAL_PORT` | `18443` | Local port of the gateway port-forward. |
| `E2E_ROUTER_LOCAL_PORT` | `18000` | Local port of the router port-forward. |
| `E2E_GATEWAY_CHECKS` | `1` | `0` skips the checks through the gateway (`GET /v1/models`, `/v1/registry`, chat with and without key, embeddings). The router checks still run. See "Gateway checks and the stack chart". |
| `E2E_STACK_CHART` | `deploy/helm/llm-gateway-stack/llm-gateway-stack` | Path of the `llm-gateway-stack` chart, for a checkout that does not carry it; its `file://` subcharts must resolve. |
| `E2E_FEED_TLS_INSECURE` | `0` | `1` sets `l2.feedTLSInsecure` instead of `l2.feedCAConfigMap`: the relay does not verify the Pylons' feed certificates. Switches the operator's production configuration check off. |
| `E2E_CLUSTER_ID` | `spark-e2e` | `clusterId` of both charts. |
| `E2E_IMAGE_REGISTRY` | `docker.io` | Registry of the four built images. |
| `E2E_IMAGE_TAG` | `latest` | Tag of the four built images. |
| `E2E_ROUTER_REPOSITORY`, `E2E_GATEWAY_REPOSITORY`, `E2E_OPERATOR_REPOSITORY`, `E2E_PYLON_REPOSITORY` | the Bazel image names | Image repositories. |
| `E2E_ROUTING_KEY` | `e2e` | Routing key label of the models namespace and in the issuer registry. |
| `E2E_REGION` | `local` | Region of the cluster's issuer registry entry. |
| `E2E_L2_SEEDS` | `llm-request-router.llm-stack.svc.cluster.local:50072` | The operator's `l2.seeds`, comma-separated, when `E2E_L2_DISCOVERY_SEED` is empty. |
| `E2E_L2_TLS_SERVER_NAME` | `llm-request-router.llm-stack.svc.cluster.local` | The operator's `l2.tlsServerName` for `E2E_L2_SEEDS`. |
| `E2E_L2_DISCOVERY_SEED` | empty | The operator's `l2.discoverySeed`, `http(s)://HOST[:PORT]`, instead of fixed seeds. |
| `E2E_L2_TLS_INSECURE` | `0` | `1` sets `l2.tlsInsecure` instead of `l2.caConfigMap`, which skips Stargate certificate verification. |
| `E2E_CONFIGURE_ISSUER_REGISTRY` | `1` | `0` leaves Stargate's issuer registry alone. |
| `E2E_STACK_NAMESPACE`, `E2E_OPERATOR_NAMESPACE`, `E2E_MODELS_NAMESPACE` | `llm-stack`, `pylon-operator`, `models` | Namespaces. |

## Gateway checks and the stack chart

The `llm-gateway-stack` chart and a gateway that serves static API keys are
not in every checkout of this tree. On `l2-sdd-poc` the chart is absent, the
gateway chart and image there authenticate against NVCF, and Stargate lists
and routes a model only under the routing key of its pool, which a gateway
with bare model names does not send: `GET /v1/models` through such a gateway
is empty for an L2 pool. Run with `E2E_GATEWAY_CHECKS=0` there. The run is then
loud about it: it logs a `SKIP` line when it skips, the RESULT line ends with
`GATEWAY CHECKS SKIPPED`, and a `NOTE:` line says what was not tested. Any
value other than 0 or 1 stops the run. The relay,
feed, status and data-path checks do not depend on the gateway.

## Results

2026-12-11, k3d `pylon-op-e2e` (k3d v5 on colima, arm64), images built from
this checkout (`make images`), operator and Stargate at `l2-sdd-poc`, with a
stack chart and gateway from the `e2e-responses-tool-calls` line
(`E2E_STACK_CHART`, `E2E_GATEWAY_CHECKS=0`):

- default (feed CA, production configuration check on):
  `RESULT: PASS (60 passed, 0 failed, 1 skipped)`; the skip is the gateway
  checks.
- `E2E_FEED_TLS_INSECURE=1 E2E_CLEANUP=1`: `RESULT: PASS (60 passed, 0 failed,
  1 skipped)`, and the cleanup path ran.

These runs are of the first version of the test. The review follow-up
(production-check, relay Role, RoleBinding, port, rolling-update and remaining
relay environment assertions, the 404 or 503 refusal check, `object_gone`, the
loud gateway skip, `cargo build --locked` and the pinned builder image) was
checked with `make check`, the `jsonpath` expressions against a throwaway k3d
cluster, `cargo metadata --locked` against the Stargate workspace and
`docker build --check`, not with a full live run.

## Inspect the cluster afterwards

```bash
kubectl --context k3d-pylon-op-e2e -n models get inferenceendpoints
kubectl --context k3d-pylon-op-e2e -n models describe inferenceendpoint test-model
kubectl --context k3d-pylon-op-e2e -n models logs deployment/pylon-test-model
kubectl --context k3d-pylon-op-e2e -n models logs deployment/pylon-test-model-l2-relay
kubectl --context k3d-pylon-op-e2e -n models get configmap pylon-test-model-l2 -o jsonpath='{.data.pool\.json}'
kubectl --context k3d-pylon-op-e2e -n pylon-operator logs deployment/pylon-operator
kubectl --context k3d-pylon-op-e2e -n llm-stack logs deployment/llm-request-router
kubectl --context k3d-pylon-op-e2e -n llm-stack port-forward svc/llm-api-gateway 18443:8080
```

With the port-forward running, call the gateway with the key and CA from the
work directory:

```bash
WORK="${TMPDIR:-/tmp}/pylon-operator-k3d-e2e"
curl --cacert "${WORK}/ca.crt" https://127.0.0.1:18443/v1/registry
curl --cacert "${WORK}/ca.crt" https://127.0.0.1:18443/v1/chat/completions \
  -H "Authorization: Bearer $(cat "${WORK}/api-key")" \
  -H 'Content-Type: application/json' \
  -d '{"model": "test-model", "messages": [{"role": "user", "content": "hi"}]}'
```
