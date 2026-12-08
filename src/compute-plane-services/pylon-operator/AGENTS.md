# AGENTS.md - pylon-operator

Kubernetes operator that deploys L2 pools for models served in the cluster
(L2 SDD 5, D-DEP-03, D-DEP-08 to D-DEP-14, D-DEP-16). It reconciles
`InferenceEndpoint` (`pylon.nvidia.com/v1alpha1`): every endpoint is an L2
pool of backend kind `openai_http`. It probes the backend Service, resolves
the GPU type from node labels, renders the pool (ServiceAccount, declaration
ConfigMap and a Pylon transport Deployment on the L2 pool path), reports
`L2Accepted`, `L2Routable` and `L2Coverage`, and withdraws the pool on
deletion through a finalizer, and in place when its declaration is refused. It is a new service and shares no code with
NVCA.

## Layout

- `cmd/pylon-operator/`: entrypoint, flags and manager setup
- `api/v1alpha1/`: CRD types, condition types and typed reasons
- `config/crd/bases/`, `config/rbac/`: generated CRD and ClusterRole
- `internal/controller/`: reconciler, steps, watches and field indexes
- `internal/prober/`: the `Ready` condition (Service, endpoints, health, model listing)
- `internal/gpu/`: `status.gpu` from `spec.gpu.product` or `nvidia.com/gpu.product` node labels
- `internal/l2/`: the pool declaration (`pool.json`): routing key from the
  namespace label, the generation (first declaration time, raised on
  re-declaration),
  feature intersection, and a Go copy of pool-link's declaration rules in its
  tests
- `internal/transport/`: the pool objects, owned by the endpoint: ServiceAccount
  and Deployment `pylon-<name>`, ConfigMap `pylon-<name>-l2`, and the copy of
  the L2 CA ConfigMap from the operator namespace
- `internal/membership/`: the membership observer (`L2Routable`, `L2Coverage`,
  `status.l2` counts) from the transport pods' `pylon_l2_stargate_member`,
  and the `Poller` that runs its reads in the background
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
  and `L2Coverage` (`NotAccepted`, also while a refused pool is withdrawn in
  place: status.l2 then shows what the latest read after the removal found;
  then `ScaledToZero`). When `rc.TransportFastNegative()` reports one,
  later steps leave both alone; otherwise the membership step owns them. In
  a namespace being deleted the transport step writes nothing.
- No reconcile waits on a transport pod's network: membership reads run in
  the `membership.Poller` (see below). The backend health probe does run in
  the reconcile, so `--max-concurrent-reconciles` (default 8) workers
  reconcile endpoints at once.
- The transport template is compared by the `pylon.nvidia.com/transport-spec-hash`
  pod-template annotation only. Any change to rendering rolls every transport
  Deployment once. The declaration (`spec.l2`, routing key, generation) is
  not in the template: it reaches the pods through the mounted ConfigMap.
- A create that finds its object already there although the cache had none
  reads it past the cache (`transport.Reconciler.APIReader`,
  `createdMeanwhile`). The endpoint's own ServiceAccount, declaration
  ConfigMap or Deployment, created by its previous reconcile and not yet in
  the cache, and a copy of the L2 CA with the managed-by label (shared by
  the endpoints of a namespace, which reconcile at once) are retried after
  a second (`State.RetryAfter`), not reported; the transport is rendered
  anyway. An update conflict on the CA copy is retried the same way. Only
  an object of another owner is an `ObjectConflict`.
- Stargate replica IDs come from the transport pods' `/metrics`, which the
  tenant's image serves: condition messages quote at most three, each cut
  to 64 characters and escaped to ASCII.
- Never log, wrap into an error or put into an Event the content of the L2 CA
  ConfigMap.
- The operator's own caches: Deployments, ReplicaSets, Pods and
  ServiceAccounts labelled `app.kubernetes.io/managed-by=pylon-operator`, ConfigMaps with that label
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
- The declaration's `generation` is in Unix milliseconds, never
  `metadata.generation` (`l2.NextGeneration`). A pool's first declaration
  takes the current time, never below the endpoint's creation time. When the
  operator declares the pool again after an in-place withdrawal
  (`status.l2.withdrawnAt` set, or the ConfigMap present without
  `pool.json`), it raises the generation to the current time, and at least
  one above the last one, so Stargate's tombstone and Pylon's rejoin rule
  let the pool back at once. It never goes down: the floor is the larger of
  `status.l2.generation` and the generation in the ConfigMap
  (`l2.GenerationFloor`). The ConfigMap is writable in the tenant's
  namespace, so a value there more than an hour ahead of the operator's
  clock, or above the int64 range, is ignored; so is such a value in
  status. Warning `ImplausibleGeneration` is emitted when the declaration or
  the status replaces it, once per bad write. The arithmetic saturates at
  `math.MaxInt64`. With both lost, the next declaration is a
  first declaration again and takes the current time, above any tombstone
  of the old pool. The declaration carries no
  `desired_state`: drains are managed top-down by Stargate (SDD D-SG-23).
  pool-link still accepts `desired_state`, `drain_started_unix_ms` and
  `drain_deadline_unix_ms` as deprecated, ignored input.
- `status.l2.declaredAt` is when the current generation was declared: it
  moves when the generation changes (a first declaration, or one after a
  withdrawal), and when it is missing or `withdrawnAt` is set (a lost status
  write), never on a tuning write (features, weight). The
  `DeclarationNotApplied` clock and the stale-`withdrawnAt` rule both read
  it.
- The transport pods' `terminationGracePeriodSeconds` is
  `--transport-termination-grace-period-seconds` (default 110, at least 1),
  above Pylon's shutdown, about 100 s at worst with its defaults: pylon-lib's
  `DEFAULT_SHUTDOWN_DRAIN_TIMEOUT` (90 s, which includes the 2 s draining
  report; in-flight requests end by then), then up to stargate-runtime's
  `TASK_SHUTDOWN_TIMEOUT` (5 s) for the pool link's tasks, then up to 5 s
  more for Pylon's other tasks, stopped in parallel. Keep it above them
  when Pylon changes them.
- `openai_http` pools support only `kv_aware_selection`. `stateful_responses`
  is not supported while Pylon reaches its engine through a ClusterIP Service
  (SDD Q-10); see `l2.supportedFeatures`.
- Withdrawal evidence, per pod (`membership.Sample.Left`): with Pylon's
  withdrawal gauges, a pod has left when it has no pool proxy, withdrew at
  exactly the generation being withdrawn (`cause` `deleted` or `refused`),
  or is `undeclared`; from an older Pylon, when it is a member of no
  Stargate replica. The generation being withdrawn is the floor of
  `status.l2.generation` and `pool.json`, carried into status before the key
  goes. A withdrawal settles when a read scraped every running pod and found
  each has left. Just before the update that removes `pool.json`, the
  endpoint's membership snapshot is invalidated (`MembershipReader.Invalidate`,
  passed to `RemoveDeclaration` as `beforeUpdate`), so no read begun before
  the removal counts, also when the API server applied the update and the
  client saw it fail; reads also count only from the second after the start
  (whole seconds, rounded up).
- Removal: the reconciler adds `l2.nvidia.com/pool` before any pool object
  exists. On deletion it removes `pool.json` from the ConfigMap (and keeps the
  ConfigMap), waits until the withdrawal settles or `--l2-removal-timeout`
  passes, then releases the finalizer. The bound runs from
  `deletionTimestamp` and is checked first; past it nothing holds the
  finalizer: not a pod that has not left, not unreadable metrics, not a
  failing ConfigMap update. The flow creates nothing, so a namespace being
  deleted (which refuses new objects) cannot wedge it; the envtest
  `TestNamespaceDeletionReleasesTheFinalizer` covers that.
- In-place withdrawal: a refused declaration (for example the namespace lost
  its routing key label) withdraws a declared pool the same way while the
  endpoint lives. `status.l2.withdrawnAt` records the first attempt to remove
  `pool.json` and starts the bound; it stands while the removal keeps
  failing, and one from before `status.l2.declaredAt` (when the current
  generation was declared) belongs to an earlier withdrawal and restarts:
  the Dynamo operator's rule. The transport keeps running
  (`transport.Reconcile` with `withdrawing`) until the withdrawal settles,
  or `--l2-removal-timeout` after `withdrawnAt`, and is then scaled to zero,
  also when `pool.json` could not be removed (Warning
  `PoolDeclarationNotRemoved`). It never scales a transport up while
  withdrawn. Events: `PoolWithdrawing`, then `PoolWithdrawn` or the Warning
  `PoolWithdrawalTimedOut`, and `PoolRedeclared` when the pool is declared
  again with a raised generation.

## Membership observer

The last step of `DefaultSteps`. On a transport fast negative it does not
read. Otherwise it takes the latest completed snapshot from the
`membership.Poller` and requeues after `--scrape-interval` plus or minus 10
percent; before the first read completes it leaves the conditions alone and
requeues after a second.

The Poller is a manager Runnable. When an endpoint's snapshot is a scrape
interval old, `Latest` starts a read in the background and returns at once;
at most 16 reads run at once across endpoints, one per endpoint, and a
completed read enqueues its endpoint through a channel source. A read
(`Observer.Read`) takes the transport Deployment (which the endpoint must
control), its ReplicaSets and their pods (selected by
`transport.State.PodLabels`, kept only when their controller is one of those
ReplicaSets), and GETs `http://<podIP>:9089/metrics` on every running pod
with an IP: at most 8 pods at once, 2 seconds per scrape, 4 seconds per
read, no redirects, and a body over 4 MiB is a failed scrape. So a
namespace whose transport metrics cannot be reached delays no other
endpoint, and not its own reconciles either. A failed scrape is logged at
V(1) and counted in `nvcf_pylon_operator_scrape_failures_total`; the pod's
last good reading stands in for three scrape intervals (`Observer.MaxReuse`),
after which its membership is unknown.

It reads `pylon_l2_stargate_member{stargate,refusal}` (1 while that Stargate
replica counts the pod a member; `refusal` is pool-link's code of a
not-member answer), `pylon_l2_joined`, `pylon_l2_stargate_replicas{state,refusal}`,
`pylon_l2_withdrawn{cause}` and `pylon_l2_withdrawn_generation`, pinned by
Pylon's tests, in both shapes: a Pylon from before the refusal codes exports
the member series without `refusal` and no withdrawal gauges. A refusal code
outside pool-link's seven counts as `other`. pool-link reports the
replica-list seed refusing the pool's credential, while no replica is
listed, under the key `replica-list seed` (`membership.SeedStatusKey`,
pool-link's `discovery::SEED_STATUS_KEY`), which Pylon exports as a
`stargate` label value. It is not a Stargate replica: `Sample.SeedRefusal`
keeps its code, and `Listed`, `Members`, coverage and `status.l2` never
count it; its `not_authorized` is a configuration refusal and is named in
the `L2Routable` message.

Reasons, in order:

- `L2Routable`: first, False `NotAccepted` while the declaration is refused
  (`L2Accepted` False), during its in-place withdrawal and after it,
  whatever the pods still report: a fast negative of the transport step,
  with `L2Coverage` False `NotRoutable`. Neither condition is ever removed,
  so a refusal emits one Warning each, not one each time they would
  reappear. Its message is neutral: the pool is not declared, and the
  transport keeps running while its pods leave the pool (L2Accepted tells
  how far that is) or is scaled to zero. Otherwise, from the pods' metrics: False
  `PoolWithdrawnByStargate` when a running pod shows
  `pylon_l2_withdrawn{cause="refused"}` at the declared generation:
  Stargate holds a withdrawal of that generation.
  The transition emits one Warning event. The operator does not raise the
  generation on its own (SDD D-DEP-12); the platform restores the pool by
  removing and restoring the routing key label once the withdrawal
  finished, or the owner by recreating the endpoint. Else True `Member` when
  any pod is known to be a member of any Stargate replica, also while
  `Ready` is False; else `TransportPodsNotRunning` when no pod runs; else Unknown `MetricsUnavailable` while a running pod's
  membership is unknown; else `NotMember` when a pod reports a
  configuration refusal (`not_authorized`, `routing_key_conflict`,
  `invalid_announcement`, `registration_conflict`), which ranks above every
  Pending; else Unknown `Pending` while a pod's withdrawal gauges show it
  has not applied the declared generation (withdrawn at a lower one, or
  undeclared), for `membership.NotAppliedGrace` (3 minutes) after
  `status.l2.declaredAt`, then False `DeclarationNotApplied` with a
  Warning (a pod being deleted is not counted: it has a deletionTimestamp
  and drains). The remaining Pendings share one grace, 3 minutes from
  `membership.graceStart`: the latest of `status.l2.declaredAt` (passed in
  `transport.State.DeclaredAt` whenever the generation on record is the one
  rendered, also with a Problem) and the earliest start among the pods
  concerned, so a routine restart is a fresh start while an old pod still
  counts. A pod's start is its Pylon container's (`Pod.Started`), or its
  pool proxy's when the Observer saw it start later (`Pod.ProxySince`: the
  first reading that shows the proxy running after one that did not, for
  the same container; in memory, so after an operator restart the
  container's start counts). Pylon starts its pool proxy only once the
  backend answers, so a slow backend is a fresh start. Before any proxy
  runs (the `ProxyNotStarted` bound), when `Ready` last became True counts
  too (`State.ReadySince`); once a proxy runs it does not, so a flapping
  backend neither restarts the grace nor repeats its Warning. Unknown values
  are left out, and with none known no bound applies (a namespace being
  deleted, or a Problem before the first declaration, without pod starts).
  While no pod reports a Stargate replica (`membership.unlisted`): when no
  pod exports Pylon's L2 series, its pool proxy has not started (Pylon
  starts it only once the backend answers its own health check, waiting up
  to `--upstream-health-wait-ms`), so `WaitingForUpstream` while `Ready` is
  not True, without a bound and never a connectivity failure; with `Ready`
  True, Unknown `Pending` for the grace of the running pods, then False
  `ProxyNotStarted` with a Warning, pointing at the pods' logs and at a
  NetworkPolicy toward the backend, never at Stargate; otherwise Unknown
  `Pending` for the grace of the running pods whose proxy runs, then False
  `NotMember` with a Warning, naming the seed the pods dial
  (`transport.State.Seed`) and Stargate's QUIC ingress to check. Else
  Unknown `Pending` while every Stargate replica the proxies track is still
  joining (`Snapshot.AllJoining`: none a member or refused, none
  unresponsive in `pylon_l2_stargate_replicas`; the joining count is not
  matched against the listed replicas, since a scrape may catch the two
  series between Pylon's updates), for the same grace; else `WaitingForUpstream` while `Ready` is not True; else
  `NotMember`. `Pending` is always Unknown, never False, for both
  conditions, so a starting pool emits no Warning, and every Pending is
  bounded once a start is known, so a pool that never reaches Stargate is
  not silent. The pods' own L2 state
  ranks above `WaitingForUpstream`, which is inferred from `Ready`; an older
  Pylon without the gauges never reads as not applied. `Member` and `NotMember` messages name the refusal codes the pods
  report, and so does an accepted `L2Accepted`; from an older Pylon
  `NotMember` points at the pods' logs. The `Member` message also names the
  pods that have not applied the declared generation, while a sibling is a
  member.
- `L2Coverage`: True `AllStargates` when every Stargate replica some pod
  reports counts some pod a member; Unknown `Pending` while `L2Routable` is
  Unknown `Pending`; Unknown `MetricsUnavailable` when a replica lacks a
  known member while a pod's membership is unknown, or `L2Routable` is
  otherwise Unknown; else `Partial`; `NotRoutable` while `L2Routable` is
  False.
- Status vocabulary, shared with the Dynamo operator (SDD D-DEP-12): the
  L2Coverage reasons `AllStargates`, `Partial` and `Pending` (plus
  `NotRoutable` and `MetricsUnavailable` here); the events `PoolWithdrawing`,
  `PoolWithdrawn`, `PoolWithdrawalTimedOut`, `PoolRedeclared` and
  `ImplausibleGeneration` (plus `PoolDeclarationNotRemoved` and
  `GPUProductChanged` here); a Normal event when a condition becomes True, a
  Warning when it becomes False or changes reason while False, none for
  Unknown (`emitConditionEvents`).
- Right after a first declaration (no generation on record, so a new
  endpoint's first pods are starting; `redeclarations.openFirst`) or a
  re-declaration (the transport step declared a raised generation after an
  in-place withdrawal, and readings from before are invalidated), until a
  read shows a transport pod a member, at most
  `RedeclarationGrace` (1 minute), both conditions are Unknown with reason
  `Pending` instead of False, which emits no Warning event; a True
  `L2Routable` is left as it is until the first read. `Member`, a
  configuration refusal (`not_authorized`, `routing_key_conflict`,
  `invalid_announcement` or `registration_conflict`, with its Warning) and
  `PoolWithdrawnByStargate` are reported at once; the first two end the
  window. Rendering no declaration (the label removed again) ends it too.
  Condition transition times come from the reconcile's clock, in whole
  seconds.
  The window is in memory (`redeclarations`, shared by the two steps, keyed
  by the endpoint's UID, so a same-named endpoint recreated within the
  minute starts without one), and an operator restart inside it reports
  what the pods show.

`status.l2.stargates` counts the Stargate replicas with a member pod, and
`status.l2.replicas` lists each pod. `nvcf_pylon_operator_l2_routable{endpoint}`
mirrors `L2Routable`.

CI subproject id: `pylon-operator`.
