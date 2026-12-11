# Inference Endpoints Quickstart (k3d)

This page runs the Inference Endpoints stack on a local
[k3d](https://k3d.io/) cluster: the LLM API gateway, the LLM request router,
Pylon Operator and one OpenAI-compatible model, published to L2 as a pool
(L2 SDD D-DEP-09). Use it to develop and test the operator, the charts, the
gateway, the router or Pylon. The steps match the end-to-end test in
`tests/e2e/pylon-operator-k3d`.

<Info>
This setup is only for local development. It uses a sample backend that
returns fixed text, no GPUs and a self-signed CA.
</Info>

## What you get

One k3d cluster, `pylon-op-e2e`, with three namespaces:

- `llm-stack`: the `llm-gateway-stack` umbrella chart. It runs the LLM API
  gateway (`llm-api-gateway`, HTTPS on port 8080, static API keys) and the LLM
  request router (`llm-request-router`, Stargate). The chart generates a CA
  and the router and gateway certificates. Stargate's issuer registry trusts
  the cluster's service account issuer.
- `pylon-operator`: Pylon Operator, watching namespace `models`.
- `models`: the sample backend (Deployment and Service
  `openai-compatible-sample`, model `test-model`, port 8000) and the
  `InferenceEndpoint` `test-model`. The namespace carries the platform's
  routing key label, `l2.nvidia.com/routing-key`.

Every `InferenceEndpoint` is an L2 pool of backend kind `openai_http` (L2 SDD
D-DEP-09). For `test-model` the operator renders ServiceAccount
`pylon-test-model`, the pool declaration in ConfigMap `pylon-test-model-l2`
(`pool.json`), the transport Deployment `pylon-test-model` and the pool relay
Deployment `pylon-test-model-l2-relay` (L2 SDD D-PRL-09). Pylon, in the
transport pod, runs the L2 pool path: it authenticates to Stargate with a
projected token of that ServiceAccount (audience `stargate`, the `serve` right
only) and opens a QUIC serving tunnel verified against the stack CA. The relay,
with its own ServiceAccount `pylon-test-model-l2-relay` (the `publish` right
only), announces the declaration to Stargate, holds the pool's lease and
publishes the pool's state; it reads each Pylon's accounting feed (4434/UDP,
listed on Service `pylon-test-model`) and checks the engine. There is no gRPC
registration and no static cluster token. A caller sends an OpenAI-compatible
request with an API key to the gateway. The gateway forwards it to the router,
the router sends it through a Pylon's tunnel, and Pylon calls the backend
Service.

```mermaid
flowchart LR
    C["curl"] -->|"HTTPS and API key"| GW["llm-api-gateway"]
    GW -->|"HTTP"| RT["llm-request-router (Stargate)"]
    OP["Pylon Operator"] -.->|"renders and observes"| P["Pylon: pylon-test-model"]
    OP -.->|"pool.json"| CM["ConfigMap pylon-test-model-l2"]
    CM -.->|"mounted"| P
    P -->|"QUIC serving tunnel, projected token"| RT
    R["Relay: pylon-test-model-l2-relay"] -->|"poolHello, lease, pool state"| RT
    R -->|"accounting feed, 4434/UDP"| P
    CM -.->|"mounted"| R
    OP -.->|"reads l2_relay_* metrics"| R
    P -->|"HTTP"| B["Service openai-compatible-sample"]
```

The Makefile in `tests/e2e/pylon-operator-k3d` automates every step on this
page:

```bash
make -C tests/e2e/pylon-operator-k3d cluster images import deploy
```

The sections below show what each target does, so you can run or change one
step at a time. Run every command from the repository root.

## Prerequisites

- [Docker](https://www.docker.com/get-started), running
- [k3d](https://k3d.io/#installation) v5 or later
- `kubectl`
- `helm` 3.x
- Bazel through [Bazelisk](https://github.com/bazelbuild/bazelisk).
  `.bazelversion` pins the version.
- `curl`, `openssl`, and `shasum` (macOS) or `sha256sum` (Linux)
- `make` and `bash`
- `yq` v4, for the chart tests
- `capnp`, the Cap'n Proto compiler, in `/usr/local/bin` or `/usr/bin`. See
  [Cap'n Proto compiler](#capn-proto-compiler).
- Optional: Go, for the operator's own `make` targets, and `cargo`, for the
  Stargate tests that Bazel does not run

### Cap'n Proto compiler

Stargate and Pylon depend on the `stargate-protocol` crate, whose Cargo build
script calls `capnp`. For the Rust images, rules_rust runs that script in the
cross-compiled image configuration with a fixed `PATH` of
`/bin:/usr/bin:/usr/local/bin`.
`--action_env` does not reach it, so `capnp` must be in one of those
directories. This applies to these targets:

- `bazel run //src/libraries/rust/stargate/crates/pylon:image_load` (a Pylon
  image without the relay, see "Build the images")
- `bazel run //src/libraries/rust/stargate/crates/stargate:image_load`
- `bazel test //src/libraries/rust/stargate/...`, which builds the Stargate
  and Pylon images for its image tests

Install it:

- Linux: `sudo apt install capnproto`, or the package of your distribution.
- macOS: `brew install capnp`, then link it into `/usr/local/bin`:

  ```bash
  sudo mkdir -p /usr/local/bin
  sudo ln -s "$(brew --prefix)/bin/capnp" /usr/local/bin/capnp
  ```

  A source build with the default `/usr/local` prefix works too.

The operator and gateway targets, including their Go images, do not need
`capnp`.

### Stale nvcr.io credential

The images build on public base images from `nvcr.io`. When your local Docker
credential for `nvcr.io` has expired, Bazel fails with `401 Unauthorized`
while it fetches them, before anything builds. `bazel test` and `bazel query`
on packages with image targets fail the same way. Point Bazel at an empty
Docker config directory, and it pulls the base images anonymously:

```bash
mkdir -p /tmp/empty-docker-config
bazel run --repo_env=DOCKER_CONFIG=/tmp/empty-docker-config \
  //src/compute-plane-services/pylon-operator:image_load
make -C tests/e2e/pylon-operator-k3d images DOCKER_CONFIG_DIR=/tmp/empty-docker-config
```

Use the same value for builds and tests. A different value makes Bazel fetch
the base images again. Logging in to `nvcr.io` again also fixes the error.

## Build the images

```bash
bazel run //src/compute-plane-services/pylon-operator:image_load
bazel run //src/invocation-plane-services/llm-api-gateway:image_load
make -C tests/e2e/pylon-operator-k3d rust-images
docker build -t openai-compatible-sample:e2e examples/function-samples/openai-compatible-sample
```

The Pylon image must contain the relay binary `pylon-relay`, which the
operator runs as the pool relay (command `pylon-relay`). The Bazel Pylon image
does not build it, so it is not in the block above: a relay pod from it fails
to start. `make ... rust-images` (`images.sh`, one cargo build of `stargate`,
`pylon` and `pylon-relay` with Docker) builds both Rust images and tags them
like the Bazel targets. It pulls `rust` and the distroless base with Docker, so
`DOCKER_CONFIG_DIR` (Bazel only) does not apply to it: with a stale `nvcr.io`
credential, run `docker logout nvcr.io` or log in again.

With make, `make -C tests/e2e/pylon-operator-k3d images` builds the operator and
gateway with Bazel, the Stargate and Pylon images with Docker, and the sample.
Set `BAZEL_FLAGS` for extra Bazel flags. `make ... sample-image`
builds the sample and imports it into the cluster in one step.

| Image | Component |
| --- | --- |
| `src/compute-plane-services/pylon-operator:latest` | Pylon Operator |
| `src/invocation-plane-services/llm-api-gateway:latest` | LLM API gateway |
| `src/libraries/rust/stargate/crates/pylon:latest` | Pylon, the transport; the image must also contain the relay binary `pylon-relay` (build it with `make rust-images`) |
| `src/libraries/rust/stargate/crates/stargate:latest` | Stargate, the LLM request router |
| `openai-compatible-sample:e2e` | Sample backend from `examples/function-samples/openai-compatible-sample`: model `test-model`, port 8000, `GET /health` |

Docker records these names under `docker.io`, so the chart values below use
registry `docker.io` and the names as repositories. The images exist only in
the cluster, so every pod must use `imagePullPolicy: IfNotPresent`. With tag
`latest`, Kubernetes otherwise defaults to `Always`, and the pull fails. The
values below set `pullPolicy: IfNotPresent`.

## Create a local cluster and import images

```bash
k3d cluster create pylon-op-e2e --agents 1
kubectl config current-context    # prints k3d-pylon-op-e2e
k3d image import -c pylon-op-e2e \
  src/compute-plane-services/pylon-operator:latest \
  src/invocation-plane-services/llm-api-gateway:latest \
  src/libraries/rust/stargate/crates/pylon:latest \
  src/libraries/rust/stargate/crates/stargate:latest \
  openai-compatible-sample:e2e
```

With make, run `make -C tests/e2e/pylon-operator-k3d cluster import`.
`cluster` creates the cluster only when it does not exist; like the command
above, k3d then switches the current context to it. For an existing cluster,
`cluster` does not switch the context and fails when the current context is
not `k3d-pylon-op-e2e`. `make ... destroy` prints the delete command and runs
it only with `CONFIRM=1`.

After a rebuild, import the image again and restart the pods that use it. A
running pod keeps the old image when the tag does not change:

```bash
kubectl -n pylon-operator rollout restart deployment/pylon-operator
kubectl -n llm-stack rollout restart deployment/llm-request-router deployment/llm-api-gateway
kubectl -n models delete pod -l app.kubernetes.io/name=pylon
kubectl -n models delete pod -l app.kubernetes.io/name=pylon-relay
kubectl -n models rollout restart deployment/openai-compatible-sample
```

The operator owns the transport and relay Deployments, so delete their pods
instead of restarting the Deployments.

## Deploy

`make -C tests/e2e/pylon-operator-k3d deploy` runs the steps in this section
through `run.sh` with `E2E_DEPLOY_ONLY=1`. It stops once the `InferenceEndpoint`
reports `Ready`, `L2Accepted`, `L2Routable` and `L2Coverage`, prints the
port-forward and `curl` commands, and leaves everything installed. It keeps
the generated files in `${TMPDIR:-/tmp}/pylon-operator-k3d-e2e` and reuses
the credentials on the next run.

The manual steps follow. Check the context first:

```bash
kubectl config current-context    # must print k3d-pylon-op-e2e
```

### Namespaces, routing key and credentials

The platform labels each pool namespace with its routing key. Owners cannot
change namespace labels, and Stargate's issuer registry binds the same
namespace to the same key:

```bash
WORK="${TMPDIR:-/tmp}/pylon-operator-k3d-e2e"
mkdir -p "${WORK}" && chmod 700 "${WORK}"
for ns in llm-stack pylon-operator models; do kubectl create namespace "${ns}"; done
kubectl label namespace models l2.nvidia.com/routing-key=e2e
```

Callers present an API key to the gateway, which stores only its SHA-256. The
stack chart also takes the hash of a worker token for its legacy registration
path. No L2 pool uses it: pools authenticate with projected service account
tokens, which the kubelet issues and rotates.

```bash
CLUSTER_TOKEN="$(openssl rand -hex 24)"
API_KEY="$(openssl rand -hex 32)"
(umask 077 && printf '%s' "${API_KEY}" > "${WORK}/api-key")
TOKEN_SHA256="$(printf '%s' "${CLUSTER_TOKEN}" | shasum -a 256 | cut -d' ' -f1)"
API_KEY_SHA256="$(printf '%s' "${API_KEY}" | shasum -a 256 | cut -d' ' -f1)"
```

On Linux, use `sha256sum` in place of `shasum -a 256`. Hash with
`printf '%s'`, not `echo`, because a trailing newline changes the digest.

### LLM gateway stack

These are the values the end-to-end test uses:

```bash
cat > "${WORK}/llm-gateway-stack-values.yaml" <<EOF
clusterId: spark-e2e
clusterCredential:
  sha256Hashes:
    - sha256:${TOKEN_SHA256}
apiKeys:
  - id: e2e
    sha256: ${API_KEY_SHA256}
llm-request-router:
  llmRequestRouter:
    replicaCount: 1
    image:
      registry: docker.io
      repository: src/libraries/rust/stargate/crates/stargate
      tag: latest
      pullPolicy: IfNotPresent
llm-api-gateway:
  llmApiGateway:
    replicaCount: 1
    image:
      registry: docker.io
      repository: src/invocation-plane-services/llm-api-gateway
      tag: latest
      pullPolicy: IfNotPresent
    olric:
      env: local
EOF

helm dependency build --skip-refresh deploy/helm/llm-gateway-stack/llm-gateway-stack
helm upgrade --install llm-gateway-stack deploy/helm/llm-gateway-stack/llm-gateway-stack \
  --namespace llm-stack --values "${WORK}/llm-gateway-stack-values.yaml" \
  --wait --timeout 5m
```

- `clusterId` must match the operator's `clusterId` and the `cluster_id` of
  the issuer registry entry below.
- The chart renders the router's worker auth file from `clusterId` and
  `clusterCredential.sha256Hashes`, and the gateway's key file from `apiKeys`.
- `olric.env: local` tunes the gateway's embedded Olric cache for a single pod.

### Stargate issuer registry

Stargate verifies each pool's projected token against its issuer registry
(`src/libraries/rust/stargate/docs/pool-authentication.md`). The entry for
this cluster pins the cluster's JWKS, since the issuer URL does not resolve
from Stargate, and lists for namespace `models` the model, the routing key and
the Pylons' identity, `pylon-<InferenceEndpoint name>`, with the `serve` right
only, and the relay's, `pylon-<InferenceEndpoint name>-l2-relay`, with the
`publish` right only and `publishes_for` naming the pool's account:

```bash
ISSUER="$(kubectl get --raw /.well-known/openid-configuration | sed -n 's/.*"issuer":"\([^"]*\)".*/\1/p')"
JWKS="$(kubectl get --raw /openid/v1/jwks)"
cat > "${WORK}/issuer-registry.json" <<EOF
{"version": 1, "clusters": [{
  "cluster_id": "spark-e2e", "region": "local", "issuer": "${ISSUER}",
  "jwks": {"pinned": ${JWKS}},
  "namespaces": [{"name": "models", "models": ["test-model"], "routing_keys": ["e2e"],
    "identities": [
      {"service_account": "pylon-test-model", "rights": ["serve"]},
      {"service_account": "pylon-test-model-l2-relay", "rights": ["publish"], "publishes_for": "pylon-test-model"}]}]
}]}
EOF
kubectl -n llm-stack create configmap l2-issuer-registry --from-file=registry.json="${WORK}/issuer-registry.json"
```

The router chart has no value for the registry yet, so mount it into the
router and point Stargate at it:

```bash
CONTAINER="$(kubectl -n llm-stack get deployment llm-request-router -o jsonpath='{.spec.template.spec.containers[0].name}')"
kubectl -n llm-stack patch deployment llm-request-router --type=strategic -p "{
  \"spec\": {\"template\": {\"spec\": {
    \"volumes\": [{\"name\": \"l2-issuer-registry\", \"configMap\": {\"name\": \"l2-issuer-registry\"}}],
    \"containers\": [{\"name\": \"${CONTAINER}\",
      \"env\": [{\"name\": \"STARGATE_ISSUER_REGISTRY_PATH\", \"value\": \"/etc/stargate/issuer-registry/registry.json\"}],
      \"volumeMounts\": [{\"name\": \"l2-issuer-registry\", \"mountPath\": \"/etc/stargate/issuer-registry\", \"readOnly\": true}]}]
  }}}}"
kubectl -n llm-stack rollout status deployment/llm-request-router
```

Stargate re-reads the registry file, so a later change to the ConfigMap needs
no restart.

### L2 CA for the operator

```bash
kubectl -n llm-stack get configmap llm-gateway-stack-ca -o jsonpath='{.data.ca\.crt}' > "${WORK}/ca.crt"
kubectl -n pylon-operator create configmap l2-ca --from-file=ca.crt="${WORK}/ca.crt"
```

The operator reads the L2 CA from its own namespace and copies it next to
each pool. Pylon and the relay verify Stargate's QUIC certificate against it.
The same CA verifies the gateway certificate in the `curl` commands below.

### Feed certificate

Every Pylon serves its accounting feed with a certificate from the Secret
`pylon-<InferenceEndpoint name>-l2-feed-tls` in the pool's namespace, a
prerequisite the platform or cert-manager provides; the operator never creates
it (`L2Accepted` is `False/FeedCertificateMissing` until it exists). On a local
cluster, a self-signed certificate for the Pylon Service's DNS name will do,
since the chart below sets `l2.feedTLSInsecure`:

```bash
kubectl create namespace models --dry-run=client -o yaml | kubectl apply -f -
openssl req -x509 -newkey rsa:2048 -nodes -days 30 -keyout "${WORK}/feed.key" -out "${WORK}/feed.crt" \
  -subj "/CN=pylon-test-model.models.svc" -addext "subjectAltName=DNS:pylon-test-model.models.svc"
kubectl -n models create secret tls pylon-test-model-l2-feed-tls --cert="${WORK}/feed.crt" --key="${WORK}/feed.key"
```

Pylon loads the certificate once, at startup, so a cert-manager renewal needs the
Pylons restarted. On an IPv6-only cluster set `l2.feedListen: "[::]:4434"`.
A deployment sets `l2.feedCAConfigMap` instead (the CA that signs those
certificates, in key `ca.crt` of a ConfigMap in the operator namespace), and the
relay verifies each Pylon's feed certificate with it.

### Pylon Operator

```bash
cat > "${WORK}/pylon-operator-values.yaml" <<EOF
image:
  repository: docker.io/src/compute-plane-services/pylon-operator
  tag: latest
  pullPolicy: IfNotPresent
clusterId: spark-e2e
pylon:
  image:
    repository: docker.io/src/libraries/rust/stargate/crates/pylon
    tag: latest
    pullPolicy: IfNotPresent
watchNamespaces:
  - models
transport:
  replicas: 1
l2:
  seeds: [llm-request-router.llm-stack.svc.cluster.local:50072]
  tlsServerName: llm-request-router.llm-stack.svc.cluster.local
  caConfigMap: l2-ca
  feedTLSInsecure: true
  productionConfigCheck: false
  allowedFeatures: [kv_aware_selection]
EOF

helm upgrade --install pylon-operator deploy/helm/pylon-operator/pylon-operator \
  --namespace pylon-operator --values "${WORK}/pylon-operator-values.yaml" \
  --wait --timeout 5m
```

- `l2.seeds` names Stargate's QUIC port directly (one replica: the relay dials
  one fixed replica or follows a list), which suits a single local router. A
  deployment sets `l2.discoverySeed` instead, the regional Stargate gRPC
  ingress, and Pylon and the relay follow the Stargate replica list from it.
- `l2.feedTLSInsecure` skips the relay's verification of the Pylons' feed
  certificates, and `l2.productionConfigCheck: false` lets the pods start with
  it (the production check refuses development settings); both are for local
  clusters only. `l2.feedNetworkPolicy` is off: turning it on renders a
  NetworkPolicy that admits UDP 4434 to the Pylons only from the relay pods, and
  the platform must then already allow the Pylons' other ingress.
- `l2.tlsServerName` is the name Pylon expects on Stargate's certificate.
  `l2.tlsInsecure: true` (without `caConfigMap`) skips the check on a local
  cluster.
- `l2.allowedFeatures` is the platform's allow-list of L2 features owners may
  turn on.
- `watchNamespaces` limits the operator to `models`.

### Backend and InferenceEndpoint

```bash
kubectl -n models apply -f - <<'EOF'
apiVersion: apps/v1
kind: Deployment
metadata:
  name: openai-compatible-sample
spec:
  replicas: 1
  selector:
    matchLabels:
      app.kubernetes.io/name: openai-compatible-sample
  template:
    metadata:
      labels:
        app.kubernetes.io/name: openai-compatible-sample
    spec:
      containers:
        - name: backend
          image: docker.io/library/openai-compatible-sample:e2e
          imagePullPolicy: IfNotPresent
          ports:
            - name: http
              containerPort: 8000
          readinessProbe:
            httpGet:
              path: /health
              port: http
---
apiVersion: v1
kind: Service
metadata:
  name: openai-compatible-sample
spec:
  selector:
    app.kubernetes.io/name: openai-compatible-sample
  ports:
    - name: http
      port: 8000
      targetPort: http
---
apiVersion: pylon.nvidia.com/v1alpha1
kind: InferenceEndpoint
metadata:
  name: test-model
spec:
  modelName: test-model
  inferenceAPIFormat:
    type: chat
  service:
    name: openai-compatible-sample
    port: 8000
  health:
    path: /health
  l2:
    features: [kv_aware_selection]
    weight: 100
EOF

kubectl -n models wait inferenceendpoint/test-model --for=condition=L2Routable --timeout=3m
```

`tests/e2e/pylon-operator-k3d/manifests/` has the same objects with resource
limits and a restricted security context.

The `InferenceEndpoint` fields:

- `modelName`: the exact `model` string callers send. The operator checks it
  against the backend's `GET /v1/models`.
- `inferenceAPIFormat.type`: `chat`, the only value in `v1alpha1`.
- `service.name` and `service.port`: a Service in the same namespace and the
  port that serves the OpenAI-compatible API.
- `health.path`: a path served on `service.port`. The operator and Pylon
  probe it.
- Optional `maxEngineConcurrency`: a concurrency hint for Pylon.
- Optional `gpu.product`: the GPU type to report. By default the operator
  reads the `nvidia.com/gpu.product` label of the backend's nodes. k3d nodes
  have no such label, so the `GPU` column stays empty.
- Optional `l2.features`: L2 features to turn on, by pool-link name. The pool
  announces a feature only when backend kind `openai_http` supports it and
  the platform allows it (`l2.allowedFeatures` of the chart). `L2Accepted`
  names every requested feature that is dropped. `openai_http` pools support
  `kv_aware_selection`; not `stateful_responses`, because Pylon reaches its
  engine through a ClusterIP Service and cannot keep a conversation on one
  engine replica.
- Optional `l2.weight`: the pool's traffic weight, 0 to 100, for a gradual
  ramp. Unset means 100.

The owner sets nothing else about L2. The operator supplies the identity, the
token, the seed, the CA, the routing key (from the namespace label), the
declaration's generation (the time of the first declaration in Unix
milliseconds, never below the endpoint's creation time, raised when the pool
is declared again after a withdrawal) and the desired state. A field for any of them in the manifest is refused by
`kubectl apply` (strict field validation) or dropped by the API server.

To publish your own model, replace the Deployment and Service with your
server and set these fields to match it.

## Verify

```bash
kubectl -n models get inferenceendpoints
```

```text
NAME         MODEL        GPU   READY   ROUTABLE   STARGATES   AGE
test-model   test-model         True    True       1           20s
```

`ROUTABLE` is the `L2Routable` condition and `STARGATES` the number of
Stargate replicas that count a relay pod a member (membership is the relay's,
read from its `l2_relay_*` metrics).
`kubectl -n models describe inferenceendpoint test-model` shows the four
conditions, `status.l2` (pool ID, routing key, generation, announced features
and membership per relay pod) and the Events.

The declaration the Pylons and the relay read:

```bash
kubectl -n models get configmap pylon-test-model-l2 -o jsonpath='{.data.pool\.json}'
```

```json
{"backend_kind":"openai_http","features":["kv_aware_selection"],"routing_key":"e2e","models":[{"name":"test-model"}],"weight":100,"generation":1796342400000}
```

Forward the gateway port in one terminal:

```bash
kubectl -n llm-stack port-forward svc/llm-api-gateway 18443:8080
```

In a second terminal, list the models. The gateway certificate covers
`127.0.0.1`, so `curl` verifies it with the stack CA:

```bash
WORK="${TMPDIR:-/tmp}/pylon-operator-k3d-e2e"
GW=https://127.0.0.1:18443
curl --cacert "${WORK}/ca.crt" "${GW}/v1/models"
```

```json
{"object":"list","data":[{"id":"test-model","object":"model","created":0,"owned_by":"nvidia"}]}
```

Show the registry, one entry per model with its cluster and the number of
routable inference servers. An L2 pool's cluster is its pool ID,
`<clusterId>/<namespace>/<service account>`:

```bash
curl --cacert "${WORK}/ca.crt" "${GW}/v1/registry"
```

```json
{"object":"list","data":[{"model":"test-model","clusterId":"spark-e2e/models/pylon-test-model","inferenceServers":1}]}
```

Stream a chat completion with the API key:

```bash
curl -N --cacert "${WORK}/ca.crt" "${GW}/v1/chat/completions" \
  -H "Authorization: Bearer $(cat "${WORK}/api-key")" \
  -H 'Content-Type: application/json' \
  -d '{"model": "test-model", "messages": [{"role": "user", "content": "hi"}], "stream": true}'
```

```text
data: {"choices":[{"index":0,"delta":{"role":"assistant"},"finish_reason":null}],"created":1790783551,"id":"chatcmpl_253","model":"test-model","object":"chat.completion.chunk"}

data: {"choices":[{"index":0,"delta":{"content":"xxxx"},"finish_reason":null}],"created":1790783551,"id":"chatcmpl_253","model":"test-model","object":"chat.completion.chunk"}

data: {"choices":[{"index":0,"delta":{},"finish_reason":"stop"}],"created":1790783551,"id":"chatcmpl_253","model":"test-model","object":"chat.completion.chunk"}

data: [DONE]
```

The same request without the key returns 401:

```bash
curl -s -w '\n%{http_code}\n' --cacert "${WORK}/ca.crt" "${GW}/v1/chat/completions" \
  -H 'Content-Type: application/json' \
  -d '{"model": "test-model", "messages": [{"role": "user", "content": "hi"}]}'
```

```text
{"message":"bearer authorization is required"}
401
```

In static API key mode:

- `GET /v1/models` and `GET /v1/registry` need no key, because
  `PUBLIC_READ_ENDPOINTS` defaults to `true`.
- `POST /v1/chat/completions` needs a key.
- `POST /v1/embeddings` returns 403. The gateway serves only the paths in
  `STATIC_ALLOWED_PATHS`, which defaults to `/v1/chat/completions`.

## Run the tests

Per component, from the repository root:

```bash
# Pylon Operator
bazel test //src/compute-plane-services/pylon-operator/...
make -C src/compute-plane-services/pylon-operator test           # go test with -race and coverage
make -C src/compute-plane-services/pylon-operator test-envtest   # against a real API server

# LLM API gateway
bazel test //src/invocation-plane-services/llm-api-gateway/...

# Stargate and Pylon
bazel test //src/libraries/rust/stargate/...

# Charts
make -C deploy/helm/llm-gateway-stack test
make -C deploy/helm/pylon-operator test
make -C deploy/helm/llm-request-router test
make -C deploy/helm/llm-api-gateway test
make -C deploy/helm/pylon-operator check-crd
tools/ci/check-helm-charts

# End to end, against the k3d cluster
make -C tests/e2e/pylon-operator-k3d test
```

The Bazel Stargate suite does not run `crates/stargate/tests/` or the tests
in `crates/stargate/src/main.rs`. They need `cargo` and are optional for this
quickstart:

```bash
(cd src/libraries/rust/stargate && cargo test -p stargate -p pylon -p pylon-lib)
```

The end-to-end test deploys like `make deploy`, then checks the pool objects,
the gateway API, a weight change that leaves the transport and relay pods alone, and four
failure paths: the backend scaled to zero, a wrong `modelName`, the routing
key label removed, and the endpoint deleted. It leaves the stack installed. `make ... test-cleanup`
also removes the releases, the namespaces and the `InferenceEndpoint` CRD. The
[end-to-end test README](https://github.com/NVIDIA/nvcf/blob/main/tests/e2e/pylon-operator-k3d/README.md)
lists its settings and assertions.

The Makefile groups these:

```bash
make -C tests/e2e/pylon-operator-k3d test-unit     # the three Bazel suites
make -C tests/e2e/pylon-operator-k3d test-charts   # the four chart tests and check-helm-charts
make -C tests/e2e/pylon-operator-k3d all           # images, import, deploy and test
```

`test-unit` and `images` accept `BAZEL_FLAGS` and `DOCKER_CONFIG_DIR`.

## Tune and remove a pool

Tuning changes only the declaration (L2 SDD D-DEP-11). The operator rewrites
`pool.json` in ConfigMap `pylon-test-model-l2`, which the pod mounts as a
directory and which is not part of the pod template, so the kubelet updates
the file in place (within about a minute) and Pylon announces the change. The
transport and relay pods are not restarted:

```bash
kubectl -n models patch inferenceendpoint test-model --type=merge -p '{"spec":{"l2":{"weight":50}}}'
kubectl -n models get configmap pylon-test-model-l2 -o jsonpath='{.data.pool\.json}'
kubectl -n models get pods -l app.kubernetes.io/name=pylon,pylon.nvidia.com/endpoint=test-model
```

A change to `modelName`, `service`, `health` or `maxEngineConcurrency` does
roll the transport (and the relay, which reads the engine's address and health
path), since those are Pylon's arguments. `spec.l2.sessionHeader` (the header in
which Pylon hands the session key to the backend's router) also rolls the
transport.

Deleting the endpoint withdraws the pool first (D-DEP-13). The operator's
`l2.nvidia.com/pool` finalizer holds the deletion while it removes `pool.json`
from the ConfigMap (and keeps the ConfigMap, because a deleted ConfigMap
leaves the mounted file in place). Each relay pod sees the file go and
sends `withdraw` at the declaration's generation. Once every relay pod
has left the pool, or after the chart's `l2.removalTimeout` (2 minutes), the
operator deletes the feed's ClusterRoleBinding (it has no owner reference),
the finalizer is released, and garbage collection removes both Deployments, the
ServiceAccounts, the Service, the relay's Role and RoleBinding and the
ConfigMap. The relay stops after its pool left L2, never before: it carries
the withdrawal. A relay pod has left when its metrics show it withdrew at that
generation (`l2_relay_withdrawn{cause="deleted"}` or `{cause="refused"}` with
`l2_relay_withdrawn_generation`), or that it never had a declaration
(`{cause="undeclared"}`); a relay without these gauges has left when it is a
member of no Stargate replica and none is joining:

```bash
kubectl -n models delete inferenceendpoint test-model --wait=false
kubectl -n models get inferenceendpoint test-model -o jsonpath='{.status.conditions[?(@.type=="L2Accepted")].message}'
kubectl -n models get events --field-selector involvedObject.name=test-model | grep PoolWithdr
```

A recreated endpoint's first declaration takes the current time, so it
carries a higher generation than the withdrawn pool, and Stargate's tombstone
for that pool does not refuse it.

Removing the namespace's routing key label withdraws the pool the same way
while the endpoint stays: the operator removes `pool.json`, records the start
in `status.l2.withdrawnAt`, keeps the relay and the transport running until
every relay pod has left the pool (at most `l2.removalTimeout`), then scales
both to zero. `L2Accepted` is False
with reason `NoRoutingKey`, and its message tells how far the withdrawal got.
When the label comes back, the operator declares the pool again with the
generation raised to the current time in milliseconds, so the pool rejoins at
once, whether the withdrawal had finished or not (Event `PoolRedeclared`):

```bash
kubectl label namespace models l2.nvidia.com/routing-key-
kubectl -n models get inferenceendpoint test-model -o jsonpath='{.status.l2}'
kubectl label namespace models l2.nvidia.com/routing-key=e2e
kubectl -n models get configmap pylon-test-model-l2 -o jsonpath='{.data.pool\.json}'
```

The generation never goes down. The operator keeps it in
`status.l2.generation` and reads it back from `pool.json`, but ignores a
value in either more than an hour ahead of its clock (Warning Event
`ImplausibleGeneration`, once when the value is replaced). When both are lost, the next declaration is a first
declaration again and takes the current time, above the old generation.

Deleting the namespace deletes its endpoints. Their removal creates nothing,
so the terminating namespace cannot hold it: each finalizer goes when the
pool has left L2, or `l2.removalTimeout` after the endpoint's deletion.

The pool token needs no rotation: it is a projected service account token
with a one hour lifetime, which the kubelet refreshes and Pylon re-reads.
API keys rotate through the stack chart's `apiKeys`; the gateway re-reads its
key file at most every 60 seconds.

## Troubleshooting

Start with the endpoint's conditions and Events:

```bash
kubectl -n models describe inferenceendpoint test-model
```

### Condition reasons

| Condition | Reason | Meaning | Look at |
| --- | --- | --- | --- |
| `Ready` | `HealthProbeSucceeded` | True. The Service has ready endpoints, `health.path` returns 2xx, and the backend lists `modelName`. | |
| `Ready` | `ServiceNotFound` | `spec.service.name` does not exist in the namespace. | The `InferenceEndpoint` spec |
| `Ready` | `NoReadyEndpoints` | The Service has no ready pod. | Backend pods and their readiness probe |
| `Ready` | `HealthProbeFailed` | The health probe failed, timed out or returned a non-2xx status. | Backend logs, `health.path`, `service.port` |
| `Ready` | `ModelNameMismatch` | The backend's `GET /v1/models` does not list `spec.modelName`. The operator scales the transport to zero. | The backend's model list |
| `L2Accepted` | `Accepted` | True. The declaration is valid and rendered: the ServiceAccounts, ConfigMap `pylon-<name>-l2`, the Pylon Service, the relay's Role and RoleBinding, the feed's ClusterRoleBinding, and the transport and relay Deployments. The message shows the pool ID, generation, routing key, features and weight. | |
| `L2Accepted` | `FeaturesDropped` | True, but a requested feature is not announced. The message names each one: not supported by `openai_http`, not allowed by the platform, or not a known feature. | `spec.l2.features`, the chart's `l2.allowedFeatures` |
| `L2Accepted` | `NoRoutingKey` | The namespace has no `l2.nvidia.com/routing-key` label. No pool runs. A declared pool is withdrawn in place: `pool.json` goes, and the relay and the transport are scaled to zero once no relay pod is a member or `l2.removalTimeout` has passed. | The namespace labels |
| `L2Accepted` | `InvalidDeclaration` | The declaration would break a pool-link rule, for example a blank `modelName`, or `spec.l2.sessionHeader` names a header Pylon refuses (an internal `x-stargate-*` header, a hop-by-hop header, a credential or a header the tunnel contract uses). | The message |
| `L2Accepted` | `CABundleMissing` | The L2 CA or feed CA ConfigMap, or its `ca.crt` key, is missing in `pylon-operator`. Neither Deployment is created or updated. | The chart's `l2.caConfigMap` and `l2.feedCAConfigMap` |
| `L2Accepted` | `FeedCertificateMissing` | The Secret `pylon-<name>-l2-feed-tls` (`tls.crt`, `tls.key`, a certificate for `pylon-<name>.<namespace>.svc`) does not exist in the endpoint's namespace, and the pool was never wired: neither Deployment is created. For a pool already wired `L2Accepted` stays True and its message names the Secret: the Pylons keep their feed for two minutes, then are rendered without it (`status.l2.feedCertificate` false), so a replaced pod starts and keeps serving, degraded: the relay publishes no pool totals; they roll again when the Secret exists. | The platform or cert-manager; see Feed certificate |
| `L2Accepted` | `ObjectConflict` | A ServiceAccount, ConfigMap, Deployment, Service, Role, RoleBinding, NetworkPolicy or ClusterRoleBinding with the pool's name exists and is not the operator's. | Remove the object the message names |
| `L2Accepted` | `Withdrawing` | The endpoint is being deleted; `pool.json` is removed and the operator waits for the pool to leave L2. | Wait; transport logs |
| `L2Routable` | `Member` | True. At least one relay pod is a member of a Stargate replica. Stays True while `Ready` is False: the relay announces the pool whatever the engine does, and Stargate never routes to a Pylon without a tunnel. The message reports how many Pylons the relay reads fresh, the refusal codes, and relay pods that have not applied the declared generation. | Named pods: as `DeclarationNotApplied`; the relay's `l2_relay_proxies` |
| `L2Routable` | `NoReplicas` | No relay pod runs, for example after an image pull failure or a crash loop, so nothing announces the pool. (The Dynamo operator's name; this replaces `TransportPodsNotRunning`.) | Pods and Events of `pylon-<name>-l2-relay` in `models`; the imported Pylon image |
| `L2Routable` | `Pending` | Always Unknown, never False, and emits no Warning: the relay pods run but report no Stargate replica yet, or every one they report is still joining, or none exports the `l2_relay_*` series yet; each for at most three minutes from the later of the generation's declaration and the earliest start of a relay pod; the pool was declared for the first time (a new endpoint) or again a moment ago (the routing key label came back) and no read shows a member yet, for at most a minute; or a relay pod has not applied the declared generation yet (withdrawn at an earlier one, or started without a declaration), for at most three minutes after that generation was declared (`status.l2.declaredAt`; a change to `spec.l2.features` or `spec.l2.weight` does not restart them; pods being deleted are not counted). A configuration refusal (`not_authorized`, `routing_key_conflict`, `invalid_announcement`, `registration_conflict`) is reported at once as `NotMember`. | No Stargate replica for long: the chart's `l2.seeds` or `l2.discoverySeed`; the relay pods' logs (QUIC connect, certificate, server name). Otherwise wait |
| `L2Routable` | `NotMember` | The relay pods track Stargate replicas, but none counts them a member: the announcement is pending or Stargate refused it. The message counts the refusal codes (`not_authorized`, `routing_key_conflict`, `stale_incarnation`, `registration_conflict`, `invalid_announcement`, `pool_withdrawn`, `other`), and the relay's log has Stargate's reason. `L2Accepted` and the `Member` message name the codes too. When the discovery seed refuses the pool's credential, no Stargate replica is listed and the message says `the replica-list seed refused the pool's credential`. When the relay pods report no Stargate replica three minutes after the pool could start, the message names the seed the relay dials and Stargate's QUIC ingress to check; when every replica they report is still joining by then, it says Stargate has not answered the announcement. | The issuer registry entries: cluster ID, namespace, routing key, model, and the relay's service account `pylon-<name>-l2-relay` (`publish`, `publishes_for` the Pylons' account); with no Stargate replica, the chart's `l2.discoverySeed` or `l2.seeds` and the route to Stargate's QUIC ingress; the relay pods' logs |
| `L2Routable` | `DeclarationNotApplied` | A relay pod has not applied the declared generation three minutes after it was declared: it is withdrawn at an earlier generation or started without a declaration, so the kubelet has not delivered `pool.json` to it. | The pod's volumes and Events; restarting the pod reads the declaration again |
| `L2Routable` | `PoolWithdrawnByStargate` | A relay pod withdrew the pool because Stargate refused the declared generation as withdrawn: some replica withdrew it (for example one that briefly lost its declaration file). No pod rejoins at that generation. The operator reports it with one Warning Event and does not raise the generation on its own. | Remove the namespace's routing key label and restore it once the withdrawal finished, or recreate the endpoint; both declare a higher generation |
| `L2Routable` | `ScaledToZero` | The transport and the relay run zero replicas because of `ModelNameMismatch`. `NotAccepted` ranks above it. | Fix `modelName` |
| `L2Routable` | `ProxyNotRunning` | No relay pod exports the `l2_relay_*` series three minutes after the pool could start: the relay container runs `pylon-relay` but serves no relay metrics, so the Pylon image lacks it. Never blamed on Stargate. The Dynamo operator's name; this replaces `ProxyNotStarted`, and this operator reads `Pending` for the three minutes first. | The relay pods' logs; that the Pylon image contains `pylon-relay` |
| `L2Routable` | `NotAccepted` | `L2Accepted` is False: the declaration is refused, so no pool runs. It holds from the refusal on, while the pool is withdrawn in place (whatever the pods still report) and after it; `L2Coverage` is `NotRoutable`. The conditions are never removed. | Fix `L2Accepted` first |
| `L2Routable` | `MetricsUnavailable` | Unknown. No pod is known to be a member, and the metrics of a running relay pod could not be read for three scrape intervals. A single failed scrape changes nothing: the pod's last reading stands in. The operator reads metrics in the background, so unreachable pods slow down no other endpoint. | Network access from `pylon-operator` to the relay pods' port 8080 (for example a NetworkPolicy); the relay pods' logs |
| `L2Coverage` | `AllStargates` | True. One relay pod is a member of every Stargate replica it tracks, and of as many as its replica list names. | |
| `L2Coverage` | `Partial` | No relay pod is a member of every Stargate replica. The message gives the best count; the relay's metrics do not name the missing replicas. | The relay pods' logs, which name each replica's state |
| `L2Coverage` | `NotRoutable` | `L2Routable` is False. | Fix `L2Routable` first |
| `L2Coverage` | `MetricsUnavailable` | Unknown. `L2Routable` is Unknown, or no known relay pod covers while a pod's metrics cannot be read. | As for `L2Routable` |
| `L2Coverage` | `Pending` | Unknown. `L2Routable` is Unknown with reason `Pending`. | Wait |

`L2Coverage` counts only the Stargate replicas the relay pods track, by
number: a replica the relay never reached is not tracked.

The operator counts only the pods of the relay Deployment it rendered, through
their ReplicaSet; a pod that merely carries the relay's labels is ignored, and
so are the Pylons, whose own metrics report tunnel connectivity only.

The operator also emits Events on the endpoint: one per condition
transition to True or False (not to Unknown), `PoolWithdrawing` and
`PoolWithdrawn` during a deletion or an in-place withdrawal, the Warning
`PoolWithdrawalTimedOut` when a relay pod had not left the pool, or could not be
read, at the removal timeout, the Warning `PoolDeclarationNotRemoved` when
`pool.json` could not be removed before it, the Warning `FeedBindingNotDeleted`
when the feed's ClusterRoleBinding could not be deleted before it, `PoolRedeclared` when a
withdrawn pool is declared again with a raised generation, and the Warning
`ImplausibleGeneration` when a generation the operator did not write is
replaced.

### Logs

```bash
kubectl -n pylon-operator logs deployment/pylon-operator    # reconciles, probes, membership observer, removal
kubectl -n models logs deployment/pylon-test-model          # Pylon: upstream health, tunnels, the accounting feed
kubectl -n models logs deployment/pylon-test-model-l2-relay # relay: announcements, refusals, the feed, engine checks
kubectl -n llm-stack logs deployment/llm-request-router     # Stargate: issuer registry, pool tokens, members, routing
kubectl -n llm-stack logs deployment/llm-api-gateway        # authentication, one line per upstream request
```

The transport Deployment and its ServiceAccount are named `pylon-` followed by
the `InferenceEndpoint` name; the relay's, `pylon-<name>-l2-relay`. Each relay
pod's metrics, on port 8080, include `l2_relay_stargate_replicas{state,refusal}`
(Stargate replicas by what they make of the relay), `l2_relay_withdrawn{cause}`,
`l2_relay_withdrawn_generation` and `l2_relay_proxies{state}` (the feed's
coverage). A transport pod's metrics, on port 9089, report tunnel connectivity:
`pylon_l2_stargate_member{stargate}` is 1 while its tunnel to that replica is
connected, and `pylon_l2_feed_connections` counts the relay connections.

### Gateway errors and model errors

The gateway returns every error body as `{"message": "..."}`, whether the
gateway, the router or the model server produced it. To find the source, look
up the `x-request-id` response header in the gateway log:

```bash
kubectl -n llm-stack logs deployment/llm-api-gateway | grep <x-request-id>
```

- No `completed upstream request` line: the gateway answered itself.
  - 401 `bearer authorization is required`: no key.
  - 401 `authentication failed`: an unknown key.
  - 403 `endpoint "/v1/embeddings" is not enabled on this gateway`: a path
    outside `STATIC_ALLOWED_PATHS`.
  - 400: the request set `X-Priority`, which only the gateway may set.
  - 502 or 504 from `/v1/models` or `/v1/registry`: the router failed or timed
    out.
- A `completed upstream request` line with `upstream_status`: the router or
  the model server answered.
  - 404 with `no_eligible_candidates`: the router has no routable server for
    that `model`. Check the model name, the endpoint's `L2Routable`
    condition and `GET /v1/registry`.
  - 503, or 529 for `overloaded_error`: the router has no capacity.
  - Any other status: the model server's own error, relayed through Pylon.
    Check the backend logs.

### Registry states

`GET /v1/registry` shows what the router can route to now:

- The model is listed with `inferenceServers` N: N inference servers are
  routable. With `transport.replicas: 1`, N is 1.
- The model is missing: no server is routable. The endpoint is not
  `L2Routable`, the backend fails Pylon's health check, or the endpoint was
  deleted or scaled to zero. `L2Routable` stays True while an unhealthy
  backend's pool is a member.
- `clusterId` lists several ids joined with `,`: the servers of that model
  report different cluster ids. The gateway logs a warning.
- 502 or 504: the gateway cannot reach the router.

`GET /v1/models` lists the same models, without the counts.

## Further reading

- [LLM gateway stack chart](https://github.com/NVIDIA/nvcf/blob/main/deploy/helm/llm-gateway-stack/README.md):
  values, certificates, router TLS trust and rotation
- [Pylon Operator chart](https://github.com/NVIDIA/nvcf/blob/main/deploy/helm/pylon-operator/README.md):
  values, platform setup for L2 pools, RBAC and CRD upgrades
- [Pylon as an L2 pool proxy](https://github.com/NVIDIA/nvcf/blob/main/src/libraries/rust/stargate/docs/pylon-pool-path.md):
  Pylon's pool-path flags, the declaration file, readiness and the feed
- [Pylon pool relay](https://github.com/NVIDIA/nvcf/blob/main/src/libraries/rust/stargate/docs/pylon-relay.md):
  the relay's settings, metrics and what the operator renders for it
- [Pool authentication](https://github.com/NVIDIA/nvcf/blob/main/src/libraries/rust/stargate/docs/pool-authentication.md):
  the issuer registry and pool identities
- [LLM request router chart](https://github.com/NVIDIA/nvcf/blob/main/deploy/helm/llm-request-router/README.md):
  backend worker routing and worker authentication
- [LLM API gateway](https://github.com/NVIDIA/nvcf/blob/main/src/invocation-plane-services/llm-api-gateway/README.md):
  authentication modes, environment variables and model discovery
- [Stargate](https://github.com/NVIDIA/nvcf/blob/main/src/libraries/rust/stargate/README.md):
  pool authentication, the pool control stream and checks
- [Pylon Operator AGENTS.md](https://github.com/NVIDIA/nvcf/blob/main/src/compute-plane-services/pylon-operator/AGENTS.md):
  build, test and conventions of the operator
