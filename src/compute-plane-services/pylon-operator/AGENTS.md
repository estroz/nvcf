# AGENTS.md - pylon-operator

Kubernetes operator that deploys L2 pools for models served in the cluster
(L2 SDD 5, D-DEP-03, D-DEP-08 to D-DEP-14, D-DEP-16). It reconciles
`InferenceEndpoint` (`pylon.nvidia.com/v1alpha1`): every endpoint is an L2
pool of backend kind `openai_http`. It probes the backend Service, resolves
the GPU type from node labels, renders the pool (the Pylons' and the relay's
ServiceAccounts, the declaration ConfigMap, a Pylon transport Deployment on
the L2 pool path, the separate pool relay Deployment, the Pylon Service and
the accounting feed's access control), reports `L2Accepted`, `L2Routable` and
`L2Coverage` from the relay's metrics, and withdraws the pool on deletion
through a finalizer, and in place when its declaration is refused. It is a new
service and shares no code with NVCA.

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
- `internal/transport/`: the pool objects, owned by the endpoint: ServiceAccount,
  Deployment and Service `pylon-<name>`, ConfigMap `pylon-<name>-l2`, the relay
  (`relay_render.go`: Deployment, ServiceAccount, Role and RoleBinding
  `pylon-<name>-l2-relay`), the feed's NetworkPolicy and ClusterRoleBinding
  (`relay.go` writes them), and the copies of the L2 CA and feed CA ConfigMaps
  from the operator namespace
- `internal/membership/`: the membership observer (`L2Routable`, `L2Coverage`,
  `status.l2` counts) from the relay pods' `l2_relay_*` metrics, and the
  `Poller` that runs its reads in the background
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
  The relay is not given it either.
- The transport step renders the declaration and the pool (Pylon, relay and
  the feed's objects, see "Relay and feed"), sets `L2Accepted`, records
  `ReconcileContext.Transport` and sets the fast negatives of `L2Routable`
  and `L2Coverage` (`NotAccepted`, also while a refused pool is withdrawn in
  place: status.l2 then shows what the latest read after the removal found;
  then `ScaledToZero`). When `rc.TransportFastNegative()` reports one,
  later steps leave both alone; otherwise the membership step owns them. In
  a namespace being deleted the transport step writes nothing.
- No reconcile waits on a relay pod's network: membership reads run in
  the `membership.Poller` (see below). The backend health probe does run in
  the reconcile, so `--max-concurrent-reconciles` (default 8) workers
  reconcile endpoints at once.
- The transport and relay templates are compared by the
  `pylon.nvidia.com/transport-spec-hash` pod-template annotation only. Any
  change to rendering rolls every transport Deployment once. The relay's
  template carries the engine, the seed, the trust and the image; the Pylons'
  carries those plus the feed, the session header and the capacity. The declaration (`spec.l2`, routing key, generation) is
  not in the template: it reaches the pods through the mounted ConfigMap.
- A create that finds its object already there although the cache had none
  reads it past the cache (`transport.Reconciler.APIReader`,
  `createdMeanwhile`). The endpoint's own ServiceAccounts, declaration
  ConfigMap, Deployments, Service, Role, RoleBinding or NetworkPolicy, created
  by its previous reconcile and not yet in the cache, and a copy of a CA bundle
  with the managed-by label (shared by the endpoints of a namespace, which
  reconcile at once) are retried after a second (`State.RetryAfter`), not reported; the transport is rendered
  anyway. An update conflict on the CA copy is retried the same way. Only
  an object of another owner is an `ObjectConflict`.
- The relay's metrics count Stargate replicas without naming them, so
  condition messages quote counts and at most three pod names; the relay
  pods' `/metrics` are served by the tenant's image (the Pylon image), so
  counts are capped and refusal codes are a bounded set.
- Never log, wrap into an error or put into an Event the content of the L2 CA
  ConfigMap.
- The operator's own caches: Deployments, ReplicaSets, Pods, ServiceAccounts,
  Roles, RoleBindings, ClusterRoleBindings and NetworkPolicies labelled
  `app.kubernetes.io/managed-by=pylon-operator`, ConfigMaps with that label
  plus every ConfigMap of the operator namespace, and Namespaces, Nodes and
  Secrets as metadata only (`config.ManagerOptions`). It reads a Secret's
  metadata only, to see that the feed certificate exists, never its content.
- Tag code that implements an SDD item with
  `// D-DEP-xx (SRD ...): ...`, citing only IDs in the SDD's
  `traceability.json`.
- The leader election Role (Leases in the operator namespace) is not generated;
  the chart provides it.

## L2 pool path

- Pylon runs with `--l2-pool-config` and `--l2-token-file`, plus
  `--l2-discovery-seed` or one `--l2-seed` per fixed replica, and
  `--tls-cert-path` or `--quic-insecure`. No legacy registration flag is
  passed, and no `--l2-replica-id`: the replica ID is the pod UID (`POD_UID`
  from the downward API). Pylon's flags and the declaration format are in
  `src/libraries/rust/stargate/docs/pylon-pool-path.md`.
- `pool.json` must parse with pool-link's declaration reader
  (ai-dynamo/dynamo `lib/global/pool-link/src/control/declaration.rs`).
  `internal/l2/poollink_conformance_test.go` holds a Go copy of its rules and
  fixtures; update both when pool-link changes the format.
- The declaration carries no session header: `spec.l2.sessionHeader` (the SDD's
  `session_header`, D-PXY-08) is Pylon's setting `PYLON_L2_SESSION_HEADER`,
  rendered lower case and only when set; changing it rolls the transport.
  `l2.SessionHeader` mirrors Pylon's validation (internal `x-stargate-*`,
  hop-by-hop, credential and tunnel-contract headers are refused), and a
  refused name refuses the declaration (`InvalidDeclaration`) so no transport
  crash-loops. Update it with pylon-lib `l2/session.rs`.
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
- `openai_http` pools support only `kv_aware_selection`; see
  `l2.supportedFeatures`. `stateful_responses` is not an L2 feature (SDD
  D-SG-06: Stargate refuses stateful requests); the operator drops it as
  unknown, and pool-link still parses it in old declarations.
- Withdrawal evidence, per relay pod (`membership.Sample.Left`): with the
  relay's withdrawal gauges (`l2_relay_withdrawn*`), a pod has left when it
  exports no relay series, withdrew at exactly the generation being withdrawn
  (`cause` `deleted` or `refused`), or is `undeclared`; from a relay without
  them, when it is a member of no Stargate replica and none is joining or
  unresponsive. The generation being withdrawn is the floor of
  `status.l2.generation` and `pool.json`, carried into status before the key
  goes. A withdrawal settles when a read scraped every running relay pod and
  found each has left. The Pylons carry no withdrawal state any more
  (`pylon_l2_withdrawn*` are gone from Pylon). Just before the update that
  removes `pool.json`, the endpoint's membership snapshot is invalidated (`MembershipReader.Invalidate`,
  passed to `RemoveDeclaration` as `beforeUpdate`), so no read begun before
  the removal counts, also when the API server applied the update and the
  client saw it fail; reads also count only from the second after the start
  (whole seconds, rounded up).
- Removal: the reconciler adds `l2.nvidia.com/pool` before any pool object
  exists. On deletion it removes `pool.json` from the ConfigMap (and keeps the
  ConfigMap), waits until the withdrawal settles or `--l2-removal-timeout`
  passes, then deletes the feed's ClusterRoleBinding (it has no owner
  reference; `transport.Reconciler.DeleteFeedBinding`, read past the cache),
  then releases the finalizer. A binding that cannot be deleted holds the
  finalizer until the bound, then the Warning `FeedBindingNotDeleted`; the
  binding is inert without the ServiceAccount and the next endpoint of that
  name and namespace takes it over (owner annotations). The
  relay stops after its pool left L2, never before: it carries the
  withdrawal, so the finalizer waits for its pods, and owner references remove
  both Deployments afterwards. The bound runs from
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
  the Dynamo operator's rule. The relay and the transport keep running
  (`transport.Reconcile` with `withdrawing`) until the withdrawal settles,
  or `--l2-removal-timeout` after `withdrawnAt`, and are then scaled to zero
  together, also when `pool.json` could not be removed (Warning
  `PoolDeclarationNotRemoved`). It never scales either up while withdrawn. A
  model name mismatch scales both to zero too. Events: `PoolWithdrawing`, then `PoolWithdrawn` or the Warning
  `PoolWithdrawalTimedOut`, and `PoolRedeclared` when the pool is declared
  again with a raised generation.

## Relay and feed

Per InferenceEndpoint the transport step writes, in this order, with the
endpoint as controller unless noted: ServiceAccount `pylon-<name>` (token
mounted: Pylon calls TokenReview as it), ServiceAccount
`pylon-<name>-l2-relay`, the declaration ConfigMap, the CA copies (the L2 CA
and the feed CA, one copy when they are one ConfigMap), Service `pylon-<name>`
(UDP 4434 only, numeric target port so a pod without the feed stays in the
roster; selects the Pylons: the relay's roster and the feed certificate's DNS
name), Role and RoleBinding `pylon-<name>-l2-relay` (EndpointSlices
get/list/watch; the operator may not delete a RoleBinding, so one with another
roleRef is an `ObjectConflict`), the feed's ClusterRoleBinding
`pylon-l2-feed-<hash of namespace/name>` to `system:auth-delegator` (no owner
reference: annotations `l2.nvidia.com/owner-name`, `-namespace` and `-uid`, never
labels, since an endpoint name may be 253 characters and a label value 63; one a
different endpoint of the same name left is taken over, one the operator did not
write is an `ObjectConflict`), the feed
NetworkPolicy when `--l2-feed-network-policy` is on (UDP 4434 from the relay
pods only and no catch-all rule: a policy that selects the Pylons isolates all
their ingress, so the platform must already allow the rest; with it off an
earlier policy of the endpoint is deleted), then the feed certificate check,
then the Deployments (transport, then relay). The finalizer is added before any
of them, so the cluster-scoped binding always has the finalizer flow to delete
it. Writes go through `ensureOwned` (labels merged, owned fields restored,
never an object another owner controls).

- The feed certificate Secret `pylon-<name>-l2-feed-tls` (`tls.crt`,
  `tls.key`) is a prerequisite the platform or cert-manager provides (the
  operator has no cert-manager dependency). A metadata-only read
  (`checkFeedCertificate`); a pod never waits for it. An endpoint never wired
  (no Deployment of it exists) is refused while it is missing: `L2Accepted`
  False `FeedCertificateMissing`, nothing created. A wired pool stays accepted
  (the Dynamo operator's rule; `feedNote` names the Secret in the L2Accepted
  message): `status.l2.feedCertificate` says the pods are rendered with their
  feed, `feedCertificateMissingSince` starts `transport.FeedCertificateGrace`
  (2 minutes, so a brief loss rolls nothing); after it the Pylons are rendered
  without the feed (`DeploymentWithFeed(..., false)`: no feed env, port, Secret
  volume or mount), so a replaced pod starts and serves, degraded (the relay
  publishes no pool totals; the Service targets the numeric port, so the pod
  stays in the roster), and they roll again when the Secret returns (a metadata
  watch on Secrets wakes the endpoint). A pool wired by an operator before the
  feed has no feed in its pods and no status, so it is rendered without at
  once. Within the grace a replacement pod of the unchanged template still
  waits for the Secret. Pylon loads the certificate once at startup: a renewal
  needs a restart of the Pylons (not done by the operator).
- The Pylons' environment (`transport.Env`): `POD_UID`, `PYLON_L2_FEED_LISTEN`,
  the certificate and key paths, `PYLON_L2_FEED_RELAY_ACCOUNT`
  (`<namespace>/pylon-<name>-l2-relay`; the bind is `--l2-feed-listen`, for
  example `[::]:4434` on IPv6-only clusters), `PYLON_L2_SESSION_HEADER` when set and
  valid, and `PYLON_PRODUCTION_CONFIG_CHECK=true` unless
  `--l2-production-config-check=false`. Port 4434/UDP (`l2-feed`), the Secret
  mounted read-only with mode 0440 and the pod's fsGroup.
- The relay (`transport.RelayDeployment`): the Pylon image with command
  `pylon-relay`, 2 replicas, RollingUpdate 0/1, port 8080 only, readiness
  `/health`, liveness `/live`, the declaration ConfigMap (no subPath), the CA
  copies, two projected tokens (audiences `stargate` and `l2-feed`), and
  `L2_RELAY_*` env from the platform settings: the discovery seed or the one
  fixed `--l2-seeds` replica (`--l2-seeds` takes at most one), the trust
  (`L2_RELAY_STARGATE_CA`/`_INSECURE`, `L2_RELAY_FEED_CA`/`_INSECURE`), the
  Pylon Service, port 4434, the engine URL and the endpoint's health path, and
  `L2_RELAY_PRODUCTION_CONFIG_CHECK`. Relay pods carry `app.kubernetes.io/name:
  pylon-relay`, so no Pylon selector (Deployment, Service, NetworkPolicy) takes
  one. Settings are read at startup (the Pod template follows them; a seed or CA
  change rolls the relay and the transport).
- `--l2-production-config-check` (default true) fails the operator at startup
  when a development setting (`--l2-tls-insecure`, `--l2-feed-tls-insecure`, a
  plaintext seed) is set with it on: false is for k3d.
- RBAC (`config/rbac/role.yaml`, regenerated; the chart's copy via
  `make sync-crd`): Services, Roles and RoleBindings (no delete),
  ClusterRoleBindings, NetworkPolicies, Secrets (get/list/watch, metadata only)
  and `bind` on the ClusterRole `system:auth-delegator` only. Known broad grants
  for a POC, to narrow in productization (names are per endpoint, so no
  resourceNames): Secrets get/list/watch in every namespace (RBAC cannot limit
  a verb to metadata, so the operator could read any Secret's data; the Dynamo
  operator's role has the same grant; namespace-scoped Roles would narrow it),
  delete and patch on all ClusterRoleBindings and delete on all NetworkPolicies
  (the operator touches only its own; a ValidatingAdmissionPolicy could enforce
  it), and `system:auth-delegator` also holds `subjectaccessreviews`.

## Membership observer

Membership is the relay's (D-PRL-09, D-DEP-12): the Pylons export tunnel
connectivity only (`pylon_l2_stargate_member` and friends now mean a connected
tunnel), and the operator no longer reads them.

The last step of `DefaultSteps`. On a transport fast negative it does not
read. Otherwise it takes the latest completed snapshot from the
`membership.Poller` and requeues after `--scrape-interval` plus or minus 10
percent; before the first read completes it leaves the conditions alone and
requeues after a second.

The Poller is a manager Runnable. When an endpoint's snapshot is a scrape
interval old, `Latest` starts a read in the background and returns at once;
at most 16 reads run at once across endpoints, one per endpoint, and a
completed read enqueues its endpoint through a channel source. A read
(`Observer.Read`) takes the relay Deployment (which the endpoint must
control), its ReplicaSets and their pods (selected by
`transport.RelayPodLabels`, kept only when their controller is one of those
ReplicaSets), and GETs `http://<podIP>:8080/metrics` on every running pod
with an IP: at most 8 pods at once, 2 seconds per scrape, 4 seconds per
read, no redirects, and a body over 4 MiB is a failed scrape. So a
namespace whose relay metrics cannot be reached delays no other
endpoint, and not its own reconciles either. A failed scrape is logged at
V(1) and counted in `nvcf_pylon_operator_scrape_failures_total`; the pod's
last good reading stands in for three scrape intervals (`Observer.MaxReuse`),
after which its membership is unknown.

It reads, with pool-link's shared `l2_relay_*` series (the Dynamo operator
reads the same ones): `l2_relay_stargate_replicas{state,refusal}` (Stargate
replicas by joining, member, not_member with Stargate's refusal code, and
unresponsive; both shapes read alike: samples of a state are summed),
`l2_relay_withdrawn{cause}`, `l2_relay_withdrawn_generation`,
`l2_relay_discovery_listed_replicas` (the replica list's size, present only with
a discovery seed) and `l2_relay_proxies{state}` (the feed's coverage: expected,
connected, fresh Pylons). The relay does not name Stargate replicas, so
membership is counts (`membership.Sample`). A refusal code outside pool-link's
seven counts as `other`. With a discovery seed and an empty replica list
(`Sample.listsReplicas`), the not-member answer is the list seed refusing the
relay's credential: it is no Stargate replica, never counts toward coverage, and
its `not_authorized` is a configuration refusal named in the messages.

Reasons, in order (the order both operators share, SDD D-DEP-12):

- `L2Routable`: first, False `NotAccepted` while the declaration is refused
  (`L2Accepted` False), during its in-place withdrawal and after it,
  whatever the pods still report: a fast negative of the transport step,
  with `L2Coverage` False `NotRoutable`. Neither condition is ever removed,
  so a refusal emits one Warning each, not one each time they would
  reappear. Its message is neutral: the pool is not declared, and the relay
  and transport keep running while the relay pods leave the pool (L2Accepted
  tells how far that is) or are scaled to zero. Otherwise, from the relay pods'
  metrics: False `PoolWithdrawnByStargate` when a running relay pod shows
  `l2_relay_withdrawn{cause="refused"}` at the declared generation: Stargate
  holds a withdrawal of that generation. The transition emits one Warning
  event. The operator does not raise the generation on its own (SDD D-DEP-12);
  the platform restores the pool by removing and restoring the routing key label
  once the withdrawal finished, or the owner by recreating the endpoint. Else,
  when any relay pod is known to be a member of any Stargate replica, the
  Pylon part (`membership.proxyVerdict`, from the member pods'
  `l2_relay_proxies`, `Snapshot.MemberFeed`: per pod `ready`, or `connected`
  from a relay without the `ready` state, then the largest): True `Member`
  when a Pylon is connected to the relay's feed and ready for a declared
  model (pool-link `Relay::ready_proxies`), naming the declared models no
  Pylon is ready for (`l2_relay_model_ready`, at most five); else
  `ProxyNotConnected` (no connected Pylon; the message tells a roster the
  relay has not listed yet, `l2_relay_roster_known` 0, from an empty one) or
  `ModelNotReady` (connected, none ready: a backend outage reads False here),
  Unknown `Pending` for `membership.NotAppliedGrace` after `graceStart`, then
  False with a Warning. Outside that grace a gap must hold for
  `membership.ProxyHoldDown` (1 minute, dated by the Poller from its first
  read, `Snapshot.ProxyMissingSince`) before it replaces a True or Unknown
  L2Routable (`membership.HoldProxyPart`; the persisted condition stands, no
  event); recovery is at once. Without `l2_relay_proxies` (an older relay) or while
  the Pylons are rendered without their feed (`transport.State.FeedChecked`
  and not `FeedCertificate`) it stays True `Member` and the message says the
  Pylon part is not known; else `NoReplicas` when no relay
  pod runs; else Unknown `MetricsUnavailable` while a running pod's membership
  is unknown; else `NotMember` when a pod reports a configuration refusal
  (`not_authorized`, `routing_key_conflict`, `invalid_announcement`,
  `registration_conflict`), which ranks above every Pending; else Unknown
  `Pending` while a pod's withdrawal gauges show it has not applied the declared
  generation (withdrawn at a lower one, or undeclared), for
  `membership.NotAppliedGrace` (3 minutes) after `status.l2.declaredAt`, then
  False `DeclarationNotApplied` with a Warning (a pod being deleted is not
  counted: it has a deletionTimestamp and drains). While no running relay pod
  exports the series (it does not run `pylon-relay`, as the relay registers them
  as it starts), Unknown `Pending` for the same grace, then False
  `ProxyNotRunning`. While the relay pods track no Stargate replica, or every
  one is still joining (`Snapshot.Dialing`): Unknown `Pending` for the grace,
  then False `NotMember` with a Warning, naming the seed the relay dials
  (`transport.State.Seed`) and Stargate's QUIC ingress to check. The grace
  counts from `membership.graceStart`: the later of `status.l2.declaredAt`
  (passed in `transport.State.DeclaredAt` whenever the generation on record is
  the one rendered, also with a Problem) and the earliest start among the
  running relay pods (a pod's relay container start, `Pod.Started`), so a
  routine restart is a fresh start while an old pod still counts. Unknown values
  are left out, and with none known no bound applies. Else `NotMember`.
  `Pending` is always Unknown, never False, for both conditions, so a starting
  pool emits no Warning, and every Pending is bounded once a start is known.
  `WaitingForUpstream` and `TransportPodsNotRunning` are gone: a backend outage
  no longer keeps the relay from joining (`Ready` reports it), and the reason for
  no pod is `NoReplicas`, the Dynamo operator's name, as is `ProxyNotRunning`
  (this operator reads `Pending` for the grace first; the Dynamo operator says it
  at once).
- `L2Coverage`: True `AllStargates` when one known relay pod is a member of
  every Stargate replica it tracks and of at least as many as its replica list
  names; Unknown `Pending` while `L2Routable` is Unknown `Pending`, or no
  relay pod lists a Stargate replica (an empty list); Unknown
  `MetricsUnavailable` when no known pod covers while a pod's membership is
  unknown, or `L2Routable` is otherwise Unknown; else `Partial`, whose message
  gives the best count and says the missing replicas cannot be named;
  `NotRoutable` while `L2Routable` is False.
- Status vocabulary, shared with the Dynamo operator (SDD D-DEP-12): the
  L2Coverage reasons `AllStargates`, `Partial` and `Pending` (plus
  `NotRoutable` and `MetricsUnavailable` here); the events `PoolWithdrawing`,
  `PoolWithdrawn`, `PoolWithdrawalTimedOut`, `PoolRedeclared` and
  `ImplausibleGeneration` (plus `PoolDeclarationNotRemoved`,
  `FeedBindingNotDeleted` and `GPUProductChanged` here); a Normal event when a
  condition becomes True, a Warning when it becomes False or changes reason
  while False, none for Unknown (`emitConditionEvents`).
- Right after a first declaration (no generation on record, so a new
  endpoint's first pods are starting; `redeclarations.openFirst`) or a
  re-declaration (the transport step declared a raised generation after an
  in-place withdrawal, and readings from before are invalidated), until a
  read shows a relay pod a member, at most `RedeclarationGrace` (1 minute),
  both conditions are Unknown with reason `Pending` instead of False, which
  emits no Warning event; a True `L2Routable` is left as it is until the first
  read. `Member`, a configuration refusal (with its Warning) and
  `PoolWithdrawnByStargate` are reported at once; the first two end the window.
  Rendering no declaration (the label removed again) ends it too. Condition
  transition times come from the reconcile's clock, in whole seconds. The
  window is in memory (`redeclarations`, shared by the two steps, keyed by the
  endpoint's UID, so a same-named endpoint recreated within the minute starts
  without one), and an operator restart inside it reports what the pods show.

`status.l2.stargates` is the largest number of Stargate replicas that count
one relay pod a member, and `status.l2.replicas` lists each relay pod.
`nvcf_pylon_operator_l2_routable{endpoint}` mirrors `L2Routable`.

CI subproject id: `pylon-operator`.
