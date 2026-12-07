# AGENTS.md - pylon-operator

Kubernetes operator that deploys L2 pools for models served in the cluster
(L2 SDD 5, D-DEP-03, D-DEP-08 to D-DEP-14, D-DEP-16). It reconciles
`InferenceEndpoint` (`pylon.nvidia.com/v1alpha1`): every endpoint is an L2
pool of backend kind `openai_http`. It probes the backend Service, resolves
the GPU type from node labels, renders the pool (ServiceAccount, declaration
ConfigMap and a Pylon transport Deployment on the L2 pool path), reports
`L2Accepted`, `L2Routable` and `L2Coverage`, and withdraws the pool on
deletion through a finalizer. It is a new service and shares no code with
NVCA.

## Layout

- `cmd/pylon-operator/`: entrypoint, flags and manager setup
- `api/v1alpha1/`: CRD types, condition types and typed reasons
- `config/crd/bases/`, `config/rbac/`: generated CRD and ClusterRole
- `internal/controller/`: reconciler, steps, watches and field indexes
- `internal/prober/`: the `Ready` condition (Service, endpoints, health, model listing)
- `internal/gpu/`: `status.gpu` from `spec.gpu.product` or `nvidia.com/gpu.product` node labels
- `internal/l2/`: the pool declaration (`pool.json`): routing key from the
  namespace label, generation from the creation time, feature intersection,
  and a Go copy of pool-link's declaration rules in its tests
- `internal/transport/`: the pool objects, owned by the endpoint: ServiceAccount
  and Deployment `pylon-<name>`, ConfigMap `pylon-<name>-l2`, and the copy of
  the L2 CA ConfigMap from the operator namespace
- `internal/membership/`: the membership observer (`L2Routable`, `L2Coverage`,
  `status.l2` counts) from the transport pods' `pylon_l2_stargate_member`
- `internal/metrics/`: Prometheus collectors
- `internal/config/`: flags, validation and manager options
- `internal/version/`: build metadata set by Bazel `x_defs`
- `internal/integration/`: envtest suite against a real API server
- `hack/`: codegen script and Go license header

## Build and test

From this directory:

```bash
make build            # _output/bin/pylon-operator
make test             # unit tests with -race and coverage
make test-envtest     # envtest suite; downloads kube-apiserver and etcd once
make lint             # golangci-lint with .golangci.yml
make vet              # go vet and gofmt
make codegen-update   # regenerate deepcopy, CRD and RBAC
make codegen-check    # fail when generated files are stale
```

The Makefile sets `GOWORK=off` so `go` resolves against this module's `go.mod`.

From the repository root:

```bash
bazel test //src/compute-plane-services/pylon-operator/... --test_output=errors
bazel build //src/compute-plane-services/pylon-operator:image_index
bazel run //:gazelle -- src/compute-plane-services/pylon-operator
bazel mod tidy        # after adding an external import
```

The envtest target `//src/compute-plane-services/pylon-operator/internal/integration:integration_test`
is tagged `external` and `requires-kubebuilder`, inherits `KUBEBUILDER_ASSETS`,
and skips when it is unset. To run it under Bazel:

```bash
KUBEBUILDER_ASSETS="$(make -s -C src/compute-plane-services/pylon-operator envtest-assets)" \
  bazel test //src/compute-plane-services/pylon-operator/internal/integration:integration_test
```

Unit test coverage of `internal/` is expected to stay at or above 85 percent.

To build every image and run the operator with the LLM gateway stack on k3d,
follow `docs/dev/inference-endpoints-quickstart.md`.

## Code generation

Edit the types or kubebuilder markers in `api/v1alpha1/` or the RBAC markers in
`internal/controller/reconciler.go`, then run `make codegen-update` and commit
the generated files. Never edit `zz_generated.deepcopy.go`, `config/crd/bases/`
or `config/rbac/role.yaml` by hand. `hack/codegen.sh` pins controller-tools
v0.19.0, which matches the Kubernetes 1.34 libraries in `go.mod`.

## Library policy

By user decision this service uses controller-runtime's own libraries and does
not depend on `src/libraries/go/lib`. This overrides the root rule to log with
`logrus` for this service.

- Logging: `ctrl.SetLogger(zap.New(zap.UseFlagOptions(&opts)))` in `main`, and
  `log.FromContext(ctx)` everywhere else. Zap flags come from
  `zap.Options.BindFlags`.
- Metrics: register on `sigs.k8s.io/controller-runtime/pkg/metrics.Registry`;
  the manager's metrics server serves them on `--metrics-bind-address`.
- Health: `mgr.AddHealthzCheck` and `mgr.AddReadyzCheck` on
  `--health-probe-bind-address`.
- Leader election and namespace-scoped caches: `manager.Options`, built in
  `internal/config`.
- Events: `mgr.GetEventRecorderFor("pylon-operator")`.
- Flags: the standard `flag` package.

## Dependency versions

Bazel resolves one version of each Go module across `go.work.bazel`. Keep
`sigs.k8s.io/controller-runtime` at the version Bazel resolves and `k8s.io/*`
at the matching minor. Check with:

```bash
bazel mod show_repo @io_k8s_sigs_controller_runtime @io_k8s_api
```

`src/libraries/go/lib` pins `k8s.io/api`, `k8s.io/apimachinery` and
`k8s.io/client-go` with replace directives, and the first replace in
`go.work.bazel` wins. Bazel therefore builds those three at the lib's version
while plain `go` uses the patch level in this `go.mod`. Do not add replace
directives here.

## Conventions

- Metric names follow `nvcf_pylon_operator_<name>_<unit>` and every label
  combination is pre-initialised in `internal/metrics.New`.
- Conditions use the typed reasons in `api/v1alpha1/conditions.go` through
  `ReconcileContext.SetReady`, `SetL2Accepted`, `SetL2Routable` and
  `SetL2Coverage`.
- A reconcile runs the ordered steps of `controller.DefaultSteps` on one
  `ReconcileContext` and patches status once, with an optimistic lock. Each
  step writes only the status fields it owns and queues Events with
  `rc.Event`; Events are emitted after the patch succeeds.
- New behaviour is a new step. A step that needs watches or indexes implements
  `controller.ManagerSetup`.
- `status.gpu` never affects conditions or the transport Deployment: Pylon is
  not given the GPU type, so a GPU type change does not roll the transport.
- The transport step renders the declaration, sets `L2Accepted`, records
  `ReconcileContext.Transport` and sets the fast negatives of `L2Routable`
  and `L2Coverage` (`ScaledToZero`, then `NotAccepted`). When
  `rc.TransportFastNegative()` reports one, later steps leave both alone;
  otherwise the membership step owns them.
- The transport template is compared by the `pylon.nvidia.com/transport-spec-hash`
  pod-template annotation only. Any change to rendering rolls every transport
  Deployment once. The declaration (`spec.l2`, routing key, generation) is
  not in the template: it reaches the pods through the mounted ConfigMap.
- Never log, wrap into an error or put into an Event the content of the L2 CA
  ConfigMap.
- The operator's own caches: Deployments, Pods and ServiceAccounts labelled
  `app.kubernetes.io/managed-by=pylon-operator`, ConfigMaps with that label
  plus every ConfigMap of the operator namespace, and Namespaces and Nodes as
  metadata only (`config.ManagerOptions`). It reads no Secret.
- Tag code that implements an SDD item with
  `// D-DEP-xx (SRD ...): ...`, citing only IDs in the SDD's
  `traceability.json`.
- The leader election Role (Leases in the operator namespace) is not generated;
  the chart provides it.

## L2 pool path

- Pylon runs with `--l2-pool-config`, `--l2-token-file` and
  `--l2-replica-id=$(POD_NAME)`, plus `--l2-discovery-seed` or one
  `--l2-seed` per fixed replica, and `--tls-cert-path` or `--quic-insecure`.
  No legacy registration flag is passed. Pylon's flags and the declaration
  format are in `src/libraries/rust/stargate/docs/pylon-pool-path.md`.
- `pool.json` must parse with pool-link's declaration reader
  (ai-dynamo/dynamo `lib/global/pool-link/src/control/declaration.rs`).
  `internal/l2/poollink_conformance_test.go` holds a Go copy of its rules and
  fixtures; update both when pool-link changes the format.
- The declaration's `generation` is the endpoint's creation time in Unix
  milliseconds, never `metadata.generation`. `desired_state` is always
  `active` (see `l2.desiredState`); the platform drain (L2Drain) is not
  implemented.
- `openai_http` pools support only `kv_aware_selection`. `stateful_responses`
  is not supported while Pylon reaches its engine through a ClusterIP Service
  (SDD Q-10); see `l2.supportedFeatures`.
- Removal: the reconciler adds `l2.nvidia.com/pool` before any pool object
  exists. On deletion it removes `pool.json` from the ConfigMap (and keeps the
  ConfigMap), waits until every running transport pod was scraped in the same
  pass and is a member of nothing, or until `--l2-removal-timeout` passes,
  then releases the finalizer. Past the bound nothing holds it: not a member
  pod, not unreadable metrics, not a failing ConfigMap update.

## Membership observer

The last step of `DefaultSteps`. On a transport fast negative it does not
scrape. Otherwise it reads the transport Deployment (which the endpoint must
control), its ReplicaSets and their pods (selected by
`transport.State.PodLabels`, kept only when their controller is one of those
ReplicaSets), GETs `http://<podIP>:9089/metrics` on every running pod with an
IP, concurrently with a 2 second timeout, and requeues after
`--scrape-interval` plus or minus 10 percent. A failed scrape is logged at
V(1) and counted in `nvcf_pylon_operator_scrape_failures_total`; the pod's
last good reading stands in for three scrape intervals (`Observer.MaxReuse`),
after which its membership is unknown.

It reads `pylon_l2_stargate_member{stargate}` (1 while that Stargate replica
counts the pod a member) and `pylon_l2_joined`, pinned by Pylon's tests.

Reasons, in order:

- `L2Routable`: True `Member` when any pod is known to be a member of any
  Stargate replica, also while `Ready` is False; else
  `TransportPodsNotRunning` when no pod runs; else Unknown
  `MetricsUnavailable` while a running pod's membership is unknown; else
  `WaitingForUpstream` while `Ready` is not True; else `Pending` while no pod
  reports a Stargate replica; else `NotMember`. Pylon exports no refusal
  reason, so `NotMember` points at the pods' logs.
- `L2Coverage`: True `AllStargates` when every Stargate replica some pod
  reports counts some pod a member; Unknown `MetricsUnavailable` when a
  replica lacks a known member while a pod's membership is unknown, or
  `L2Routable` is Unknown; else `Partial`; `NotRoutable` while `L2Routable`
  is False.

`status.l2.stargates` counts the Stargate replicas with a member pod, and
`status.l2.replicas` lists each pod. `nvcf_pylon_operator_l2_routable{endpoint}`
mirrors `L2Routable`.

CI subproject id: `pylon-operator`.
