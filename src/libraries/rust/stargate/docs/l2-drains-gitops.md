# L2 Drains with GitLab and Argo CD

This page is a setup guide for NVCF SRE: how to run the drain source of the L2
control plane (D-DEP-17) with GitLab (self-managed, enterprise edition) and
Argo CD, across every L2 control plane cluster in every region. It is internal
operations guidance, not part of the published `docs/self-managed` tree.

What exists and what does not:

| Part | Status |
| --- | --- |
| Stargate watching the two ConfigMaps, enforcing them (placement and the `drain` frame), readiness, metrics, `/debug/state` with pool attributes and capacity | Built and tested ([L2 top-down drains](l2-drains.md)) |
| The pool and model metrics the impact job reads (`stargate_l2_pool_*`, `stargate_l2_model_*`), and `/debug/state` on a loopback-only listener | Built and tested ([operator read API](operator-read-api.md)) |
| Helm chart values and RBAC for Stargate | Built (`llmRequestRouter.drains`) |
| Everything on this page: the repository, Argo CD objects, webhook, GitLab settings, CI scripts, runbook, RBAC for people and Argo, alerts | A recommendation. Nothing here is shipped or tested as product code; the scripts were exercised only against sample data. Adapt names, hosts and policies, and review the GitLab and Argo CD options against your versions before relying on them. |

Where this page states what Stargate does, it follows the contract page and the
code it cites.

Design items (L2 SDD 0.68): D-DEP-17 (SDD 5), D-SG-23 (SDD 3.4), D-API-06 (SDD
3.8). Requirements: SRD MDL-07, MDL-20, RES-12, SRE-L2-01, PER-07, UC-3, OBS-05,
SEC-L2-09.

## Source Checked

- [L2 top-down drains](l2-drains.md) and the code it cites:
  `crates/stargate/src/drains.rs` and `drains/{entry,set,watch,debug}.rs`
  (entry rules, keep-last-valid, first-seen and first-match times, the list-watch
  loop and its freshness stamp, readiness, `/debug/state`),
  `metrics.rs` (the `l2_drain_*` series), `http_proxy/diagnostics.rs`
- `crates/stargate/src/operator_api.rs` and `operator_api/pool_metrics.rs`: the
  pool and model series the impact job queries, and `/debug/state` on the
  loopback operator listener (`--debug-listen-addr`, port 8001 in the Pod), which
  needs no token and is not on the HTTP Service
- `deploy/helm/llm-request-router/llm-request-router`: the Role rule for the two
  ConfigMaps, the service ports (HTTP 8000, metrics 9090)
- Argo CD behaviour used here (cluster Secrets, ApplicationSet cluster
  generator, AppProject, sync options, `/api/webhook`) and GitLab behaviour
  (protected branches, Code Owners, approval rules, webhooks, CI) is taken from
  their documentation, not from this repository.

## What You Are Building

```text
 MR in GitLab project nvcf/l2-drains
   |  CI: validate (schema), impact (per region, global metrics view), kustomize build
   |  review: CODEOWNERS on drains/ = on-call SRE group
   v  merge to main
 GitLab push webhook --> Argo CD /api/webhook --> refresh at once
   |
 ApplicationSet "l2-drains" (cluster generator: label l2-control-plane=true)
   |--> Application l2-drains-<cluster>  --> ConfigMap l2-drains in <Stargate namespace>
   |--> ...one per L2 control plane cluster, every region...
                                              |
 Stargate replicas watch it  <----------------+
 Stargate replicas also watch l2-drains-breakglass: written by hand with kubectl, in one
 cluster, never by Argo CD.
```

A merged drain reaches every Stargate replica in every region within seconds
of the webhook (the Argo CD poll, 3 minutes by default, is the fallback). The
same git change applies in every cluster; use `select` (`regions`, `clusters`,
`pools`) to scope it.

## Repository Layout

A dedicated GitLab project (for example `nvcf/l2-drains`), separate from the
repository that holds the L2 environment's configuration, so the environment's
Argo CD application never sees it:

```text
l2-drains/
  .gitlab-ci.yml
  CODEOWNERS
  scripts/validate_drains.py
  scripts/impact.py
  scripts/expired_drains.py
  argocd/appproject.yaml          applied once by the platform team, not synced from here
  argocd/applicationset.yaml
  drains/
    kustomization.yaml
    2026-12-09-cluster-a-driver-upgrade.yaml
    2026-12-09-eject-pool-b.yaml
```

One file per drain, named `drains/<date>-<slug>.yaml` (the date is when it was
added; the slug names the work or ticket). The file name is the ConfigMap key,
so it is also the drain's name in Stargate's logs, metrics and `/debug/state`.
The file content is the entry
([Entry schema](l2-drains.md#entry-schema)).

`drains/kustomization.yaml` turns the files into the keys of one ConfigMap:

```yaml
# drains/kustomization.yaml
configMapGenerator:
  - name: l2-drains
    files:
      - 2026-12-09-cluster-a-driver-upgrade.yaml
      - 2026-12-09-eject-pool-b.yaml
generatorOptions:
  disableNameSuffixHash: true
  labels:
    app.kubernetes.io/part-of: l2-drains
  annotations:
    # Never prune or delete this ConfigMap (see "Keeping the other Argo CD application away").
    argocd.argoproj.io/sync-options: Prune=false,Delete=false
```

Rules this file must keep (the validate job checks them):

- `name: l2-drains`, the same name as the first value of
  `llmRequestRouter.drains.configMaps`. `disableNameSuffixHash: true` is
  required: Stargate watches the ConfigMap by its exact name, so a hashed name
  would never be read.
- Use `files:` with plain file names, so each key is the file name
  (`<name>.yaml`). A literal or a key without `.yaml` is an invalid entry in
  Stargate.
- List every `drains/*.yaml` file. Kustomize has no glob here, so adding a file
  means adding a line; the validate job fails on a file the list misses and on a
  listed file that does not exist. An empty list renders an empty ConfigMap,
  which is the empty drain set.
- Do not set `namespace:`. Argo CD applies each cluster's destination
  namespace. The namespace is the namespace of the Stargate release (the Pod's
  `POD_NAMESPACE`, or `--drains-namespace` if you set it), which is where
  Stargate reads. The chart's default release namespace is whatever you
  installed it into; record it per cluster (next section).
- Add nothing else: no `resources`, `patches`, `namePrefix`, `namespace`, or
  `commonLabels`, and no `app.kubernetes.io/instance` label or tracking
  annotation, which would make another Argo CD application claim the ConfigMap.
  The validate job rejects any top-level key except `apiVersion`, `kind`,
  `configMapGenerator` and `generatorOptions`, and the keys it cannot allow
  inside them.

Sample files to start from are in [Entry schema](l2-drains.md#examples).

## Argo CD

Assumptions: one Argo CD instance (namespace `argocd`) can reach the API server
of every L2 control plane cluster; if the environment already uses Argo CD for
its own application, use the same instance and the same cluster registrations.
Names such as `gitlab.example.com` and `argocd.example.com` stand for your hosts.

### Register each cluster with labels

A cluster Secret per L2 control plane cluster. The labels select the cluster
for the ApplicationSet and record its region and the Stargate namespace:

```yaml
apiVersion: v1
kind: Secret
metadata:
  name: cluster-l2-us-west-2
  namespace: argocd
  labels:
    argocd.argoproj.io/secret-type: cluster
    nvcf.nvidia.com/l2-control-plane: "true"
    nvcf.nvidia.com/region: us-west-2
    nvcf.nvidia.com/l2-stargate-namespace: llm-request-router   # the Stargate release namespace
type: Opaque
stringData:
  name: l2-us-west-2
  server: https://l2-us-west-2.k8s.example.com
  config: |
    {"bearerToken": "<token of the Argo CD service account in that cluster>",
     "tlsClientConfig": {"caData": "<base64 CA>"}}
```

Create the Secret from your secret store, not from git. If the cluster is
already registered (the environment's own application uses it), add the three
labels to that existing Secret instead of creating a second one: Argo CD
identifies a cluster by its server URL, and two registrations of one URL are
ambiguous. In that case the AppProject below, not the credential, limits what
the drains application can touch; give Argo CD's service account in that cluster
only what the environment needs ([RBAC](#rbac)).

A cluster that is not registered with the label is not covered: its Stargate
replicas read an empty `l2-drains` and no drain from git ever reaches them. See
[Failure modes](#failure-modes).

### AppProject: ConfigMaps in the Stargate namespace only

```yaml
# argocd/appproject.yaml (applied by the platform team)
apiVersion: argoproj.io/v1alpha1
kind: AppProject
metadata:
  name: l2-drains
  namespace: argocd
spec:
  description: The L2 drain ConfigMap, nothing else
  sourceRepos:
    - https://gitlab.example.com/nvcf/l2-drains.git
  destinations:
    - server: "*"
      namespace: llm-request-router     # the Stargate release namespace; list each if they differ
  clusterResourceWhitelist: []          # no cluster-scoped resource
  namespaceResourceWhitelist:
    - group: ""
      kind: ConfigMap                   # no other kind
  roles:
    - name: l2-sre-oncall
      description: Read and sync the drain applications
      policies:
        - p, proj:l2-drains:l2-sre-oncall, applications, get, l2-drains/*, allow
        - p, proj:l2-drains:l2-sre-oncall, applications, sync, l2-drains/*, allow
      groups:
        - l2-sre-oncall
```

The project limits kind and namespace; it cannot limit a ConfigMap name. What
makes the application manage only `l2-drains` is the kustomization, which
renders exactly that one ConfigMap. The validate job rejects a kustomization
with any other top-level key, and the `kustomize_build` job asserts that the
rendered output is a single ConfigMap named `l2-drains`.

### ApplicationSet: one Application per cluster

```yaml
# argocd/applicationset.yaml
apiVersion: argoproj.io/v1alpha1
kind: ApplicationSet
metadata:
  name: l2-drains
  namespace: argocd
spec:
  goTemplate: true
  goTemplateOptions: ["missingkey=error"]
  syncPolicy:
    preserveResourcesOnDeletion: true   # deleting the ApplicationSet never deletes a ConfigMap
  generators:
    - clusters:
        selector:
          matchLabels:
            nvcf.nvidia.com/l2-control-plane: "true"
  template:
    metadata:
      name: 'l2-drains-{{ .name }}'
      annotations:
        argocd.argoproj.io/manifest-generate-paths: .   # refresh only when drains/ changes
      labels:
        nvcf.nvidia.com/l2-drains: "true"
        nvcf.nvidia.com/region: '{{ index .metadata.labels "nvcf.nvidia.com/region" }}'
      # No finalizer: deleting an Application leaves the ConfigMap, because a deleted
      # l2-drains ConfigMap undrains every pool.
    spec:
      project: l2-drains
      source:
        repoURL: https://gitlab.example.com/nvcf/l2-drains.git
        targetRevision: main
        path: drains
      destination:
        server: '{{ .server }}'
        namespace: '{{ index .metadata.labels "nvcf.nvidia.com/l2-stargate-namespace" | default "llm-request-router" }}'
      syncPolicy:
        automated:
          prune: true
          selfHeal: true
          allowEmpty: false
        syncOptions:
          - CreateNamespace=false       # the Stargate namespace exists; never create it here
          - ServerSideApply=true        # no last-applied annotation (256 KiB limit) on a large ConfigMap
          - FailOnSharedResource=true   # fail if another application already owns the ConfigMap
          - ApplyOutOfSyncOnly=true
        retry:
          limit: 5
          backoff:
            duration: 10s
            factor: 2
            maxDuration: 3m
```

Why these choices:

- Cluster generator on a label, so a new region is covered by labelling its
  cluster; no edit to the ApplicationSet.
- `automated` with `prune` and `selfHeal`: git is the only source of truth for
  `l2-drains`. A key added by hand in the managed ConfigMap is removed within
  seconds; use break-glass for hand-made drains. `allowEmpty: false` refuses a sync
  that would render no resources.
- Deleting a file ends a drain: the next sync applies the ConfigMap without that
  key (an update of the ConfigMap, not a prune). The ConfigMap is never itself
  pruned (it keeps its name), and `Prune=false,Delete=false` on it
  (from the kustomization) stops Argo CD from pruning or deleting it, for
  instance when the application is deleted or the kustomization is broken. A
  missing ConfigMap is an empty set in Stargate, so losing it undrains.
- All regions sync at once on purpose; there is no progressive rollout of a drain.
  Scope with `select` instead.

### The break-glass ConfigMap is never in any application

`l2-drains-breakglass` is created once per cluster by cluster bootstrap (see
[RBAC](#rbac)) and written by SREs with `kubectl`. It is in no kustomization, no
Application and no Helm chart. Argo CD only prunes and self-heals resources it
tracks as belonging to an application, so it does not touch it.

### Keeping the other Argo CD application away

The L2 environment has its own Argo CD application, which installs the Stargate
chart in the same namespace. It must neither prune nor flag the two ConfigMaps.
Layers, from the strongest:

1. The environment's application never renders either ConfigMap. The Stargate
   chart does not create them, so keep them out of its values and overlays.
   Argo CD prunes only resources it tracks for that application, so a
   ConfigMap it does not render is not pruned.
2. Do not let the drain ConfigMaps look tracked by it. With label tracking
   (the default in Argo CD 2.x; 3.x defaults to annotation tracking, so check
   `application.resourceTrackingMethod` in `argocd-cm`), Argo CD recognizes an
   application's resources by the `app.kubernetes.io/instance` label. Do not
   set that label (or any label copied from the chart) in `generatorOptions`, and do not put the chart's
   common labels on `l2-drains-breakglass`. For a stricter separation set
   `application.resourceTrackingMethod: annotation` (or `annotation+label`)
   in `argocd-cm`; tracking then uses the `argocd.argoproj.io/tracking-id`
   annotation, which names the owning application.
3. On `l2-drains`, the annotations in the kustomization: `Prune=false,Delete=false`
   protect it even if another application did track it. (Argo CD's
   `compare-options: IgnoreExtraneous` is not used: it only affects live
   resources that are not in git, so it does nothing for the drains
   application that owns `l2-drains`.)
4. In the environment's AppProject, if it monitors orphaned resources, list both
   ConfigMaps as ignored, so they do not show as warnings:

```yaml
# the L2 environment's AppProject (edit, do not replace)
spec:
  orphanedResources:
    warn: true
    ignore:
      - group: ""
        kind: ConfigMap
        name: l2-drains
      - group: ""
        kind: ConfigMap
        name: l2-drains-breakglass
```

Why not `resource.exclusions` in `argocd-cm`: it excludes by group and kind
only, not by name. Excluding ConfigMaps would blind Argo CD to every ConfigMap,
including `l2-drains`. Why not `Prune=false` on `l2-drains-breakglass`: the
annotation is read from the live object, and Argo CD already leaves an untracked
object alone; the annotation would only add a second, redundant guard, and it is
easy to lose when an SRE re-creates the object. Use layers 1 and 2 for both
ConfigMaps, and layers 3 and 4 as defense in depth.

## GitLab to Argo CD Webhook

Without a webhook Argo CD notices a merge at its next poll, up to 3 minutes
later. With a push webhook it refreshes the affected Applications at once, so a
merged drain syncs in seconds.

1. In `argocd-secret` (namespace `argocd`) set `webhook.gitlab.secret` to a
   random token. Use your secret tooling; this shows the shape:

```sh
kubectl -n argocd patch secret argocd-secret --type merge \
  -p "{\"stringData\":{\"webhook.gitlab.secret\":\"$(openssl rand -hex 32)\"}}"
```

   (Keep the value; GitLab needs the same one.)
2. In the GitLab project: Settings, Webhooks, add a webhook:
   - URL: `https://argocd.example.com/api/webhook` (Argo CD's webhook endpoint
     on its public or internal ingress; GitLab must be able to reach it);
   - Secret token: the value of `webhook.gitlab.secret` (GitLab sends it as
     `X-Gitlab-Token`);
   - Trigger: Push events, with the branch filter set to the default branch
     (`main`);
   - Enable SSL verification.
3. On a self-managed GitLab, if Argo CD resolves to a private address, allow
   webhooks to the local network (Admin area, Settings, Network, Outbound
   requests), or GitLab refuses to call it.
4. Test from the webhook's Test menu (Push events): Argo CD answers 200. After a
   real merge, Argo CD refreshes the Applications whose source is this
   repository and revision `main` (with the `manifest-generate-paths` annotation
   of the ApplicationSet template, only when files under the Application's path
   changed); the Argo CD server log shows the received push event.

The Application `source.repoURL` must match the repository URL GitLab reports
(scheme and host included). Give Argo CD read access to the repository with a
read-only deploy token (scope `read_repository`) in a repository Secret:

```yaml
apiVersion: v1
kind: Secret
metadata:
  name: repo-l2-drains
  namespace: argocd
  labels:
    argocd.argoproj.io/secret-type: repository
stringData:
  type: git
  url: https://gitlab.example.com/nvcf/l2-drains.git
  username: <deploy token user name>
  password: <deploy token>
```

## GitLab Project Settings

- Default branch `main`, protected: no direct pushes, no force pushes. Allowed
  to merge: the on-call SRE group (`nvcf/l2-sre-oncall`).
- Protect `drain/*` too (allowed to push: the SRE group and the platform
  group; allowed to merge: no one). Drain merge requests must come from
  `drain/<slug>` branches. Reason: protected CI/CD variables (the token the
  impact job uses to query the global metrics view) are exposed only to pipelines on
  protected refs, and a merge request pipeline gets them when its source branch
  is protected. Verify this on your GitLab version. Do not use merged results
  pipelines for this project: they need the target and source branch protected.
- CODEOWNERS (`CODEOWNERS` at the root, or `.gitlab/CODEOWNERS`), with the
  protected branch setting "Require approval from code owners" on:

```text
# Drains: on-call SREs. The section is optional (^), so a drain MR needs no
# approval and an on-call SRE may merge their own (incidents cannot wait for a review).
^[L2 drains]
/drains/ @nvcf/l2-sre-oncall

# Everything else: two approvals from the platform group.
[L2 tooling][2]
/.gitlab-ci.yml @nvcf/l2-platform
/scripts/ @nvcf/l2-platform
/argocd/ @nvcf/l2-platform
/CODEOWNERS @nvcf/l2-platform
```

  If you want one approval instead of none for drains, use `[L2 drains][1]`:
  another on-call member approves (the author cannot approve their own merge
  request under the settings below).
  A merge request that touches both `drains/` and tooling needs the tooling
  approvals; keep them separate.
- Merge request approval settings: prevent approval by the author, prevent
  editing approval rules in merge requests, and remove approvals when new commits
  are added. Merge requests need a successful pipeline; skipped pipelines do not
  count as successful.
- Groups: `@nvcf/l2-sre-oncall` and `@nvcf/l2-platform` must be members of the
  project (invite the groups with Developer or Maintainer access); otherwise
  their code-owner approvals do not count.
- Branch hygiene: protected `drain/*` branches are not removed when a merge
  request merges, so they accumulate. Remove merged ones periodically (a
  scheduled job could; none is provided).
- Labels: create the project label `drain-force` (description: "Override the
  impact check; on-call only"). The impact job reads it
  ([The impact job](#the-impact-job)). Only people who may merge matter: the
  label overrides a CI check, and merging is limited to the SRE group. (MDL-20)
- CI/CD variables (Settings, CI/CD, Variables), listed under
  [CI](#ci-gitlab-ciyml).

## CI: `.gitlab-ci.yml`

```yaml
# .gitlab-ci.yml
workflow:
  rules:
    - if: $CI_PIPELINE_SOURCE == "merge_request_event"
    - if: $CI_PIPELINE_SOURCE == "schedule"
    - if: $CI_COMMIT_BRANCH == $CI_DEFAULT_BRANCH && $CI_PIPELINE_SOURCE == "push"

stages: [validate, impact, report]

default:
  image: $PYTHON_IMAGE             # a mirror of python:3.12-bookworm (it has git)
  before_script:
    - pip install --quiet --disable-pip-version-check pyyaml==6.0.2
  tags: [l2-drains]                # runners that can reach the global metrics view

variables:
  GIT_DEPTH: "0"
  PYTHON_IMAGE: python:3.12-bookworm
  KUSTOMIZE_IMAGE: registry.example.com/tools/kustomize-sh:v5.4.3   # needs kustomize and a POSIX shell
  DRAIN_MAX_SHARE: "0.5"           # fail above this share of a model's capacity
  PYTHONPATH: scripts

validate:
  stage: validate
  rules:
    - if: $CI_PIPELINE_SOURCE == "merge_request_event"
    - if: $CI_COMMIT_BRANCH == $CI_DEFAULT_BRANCH && $CI_PIPELINE_SOURCE == "push"
  script:
    - python3 scripts/validate_drains.py

kustomize_build:
  stage: validate
  image:
    name: $KUSTOMIZE_IMAGE
    entrypoint: [""]
  before_script: []
  rules:
    - if: $CI_PIPELINE_SOURCE == "merge_request_event"
    - if: $CI_COMMIT_BRANCH == $CI_DEFAULT_BRANCH && $CI_PIPELINE_SOURCE == "push"
  script:
    - kustomize build drains > rendered.yaml
    - test "$(grep -c '^kind:' rendered.yaml)" = 1
    - "grep -q '^kind: ConfigMap$' rendered.yaml"
    - "grep -q '^  name: l2-drains$' rendered.yaml"
    - '! grep -q "app.kubernetes.io/instance" rendered.yaml'
  artifacts:
    paths: [rendered.yaml]
    expire_in: 1 week

impact:
  stage: impact
  needs: [validate]
  rules:
    - if: $CI_PIPELINE_SOURCE == "merge_request_event"
      changes: ["drains/**/*"]
  environment:
    name: drains-impact              # scopes GITLAB_READ_TOKEN, L2_METRICS_*
    action: access
  script:
    - |
      case "$CI_MERGE_REQUEST_SOURCE_BRANCH_NAME" in
        drain/*) ;;
        *) echo "drain changes must come from a drain/<slug> branch"; exit 1 ;;
      esac
    - git fetch --quiet origin "$CI_MERGE_REQUEST_TARGET_BRANCH_NAME:refs/remotes/origin/$CI_MERGE_REQUEST_TARGET_BRANCH_NAME"
    - python3 scripts/impact.py
  allow_failure: false

expired_drains:
  stage: report
  rules:
    - if: $CI_PIPELINE_SOURCE == "schedule" && $SCHEDULE == "expired-drains"
  environment:
    name: drains-expired             # scopes GITLAB_ISSUE_TOKEN
    action: access
  script:
    - python3 scripts/expired_drains.py
```

CI/CD variables (Settings, CI/CD, Variables). Mark secrets masked and
protected. Protected variables reach only protected refs (`main`, `drain/*`, and
the schedule, which runs on `main`). Give each token its own name and its own
environment scope, and do not define a project variable with a name that a job
also sets in `variables:`: GitLab gives a project variable precedence over a
variable of the same name in `.gitlab-ci.yml`, so such an alias would silently
hand the broader token to the job. The scripts read the token variables by their
own names, with no aliasing. The `environment:` keyword on the `impact` and
`expired_drains` jobs (with `action: access`, so no deployment is recorded) is
what makes an environment-scoped variable available to them and to no other job.
Verify the scoping on your GitLab version.

| Variable | Masked | Protected | Environment scope | Meaning |
| --- | --- | --- | --- | --- |
| `L2_METRICS_URL` | no | yes | `drains-impact` | Base URL of the global metrics view's Prometheus-compatible query API (the job calls `<url>/api/v1/query`), holding every Stargate replica of every region |
| `L2_METRICS_TOKEN` | yes | yes | `drains-impact` | Bearer token for that API, if it needs one: read-only, and limited to the Stargate series where the backend allows (its series name pools, models and routing keys) |
| `L2_REGION_LABEL` | no | no | all | The label the metrics pipeline puts on each replica's series for its region (default `stargate_region`; not `region` or `cluster`, which are the pool's own labels) |
| `L2_STARGATE_SELECTOR` | no | no | all | Label matchers for the Stargate replicas' series, inside `{}` (default `job="llm-request-router"`) |
| `L2_EXPECTED_REGIONS` | no | no | all | Comma-separated Stargate regions (values of `L2_REGION_LABEL`); the job fails when one has no replica in the metrics view. Unset: only the regions the view has are checked |
| `L2_METRICS_PREFIX` | no | no | all | Stargate's `--metrics-prefix` (default `stargate_`) |
| `GITLAB_READ_TOKEN` | yes | yes | `drains-impact` | Project access token, role Reporter, scope `read_api` (the least that reads a merge request): the impact job reads the merge request's current labels |
| `GITLAB_ISSUE_TOKEN` | yes | yes | `drains-expired` | Project access token, role Reporter, scope `api`: GitLab has no narrower scope that can create or edit an issue, so confine it by role, by protected refs and by environment scope, and keep it out of every other job |
| `PYTHON_IMAGE`, `KUSTOMIZE_IMAGE` | no | no | all | Image mirrors your runners can pull |
| `DRAIN_MAX_SHARE` | no | no | all | Share of a model's capacity above which the impact job fails (default 0.5) |

Create a pipeline schedule (CI/CD, Schedules) on `main`, for example daily, with
the variable `SCHEDULE=expired-drains`.

### The validate job

`scripts/validate_drains.py` lints every `drains/*.yaml` with the rules of
Stargate's parser (`drains/entry.rs`), so a file that CI passes is a valid
entry, and a file Stargate would refuse fails the merge request. It is stricter
than Stargate in a few places, on purpose (so a passing file is unambiguous):
Stargate reads a scalar of the wrong type as a string (`reason: 123`,
`clusters: [1]`), the script refuses it; it also requires the RFC 3339 form
below and the file-name convention. It checks:

- the key and name: `<name>.yaml`, a valid ConfigMap key; plus the repository's
  naming convention `<YYYY-MM-DD>-<slug>.yaml`;
- at most 1000 files, 16 KiB per file, 256 values per selector field;
- a YAML mapping with only `reason`, `select`, `deadline`, `endsAt`; only the five
  selector fields; duplicate keys refused;
- `reason` non-blank; `select` with at least one non-empty field; pool IDs of
  three non-empty parts; cluster IDs without `/`; non-empty regions and models;
  `routingKeys` may hold `""`;
- `deadline` and `endsAt` as RFC 3339 times with an offset. This script is
  stricter than Stargate on the form: a capital `T` and a numeric or `Z` offset;
- the kustomization: only the keys `apiVersion`, `kind`, `configMapGenerator`
  and `generatorOptions` (with only `disableNameSuffixHash`, `labels`,
  `annotations`); one generator named `l2-drains` with only `name` and `files:`;
  `disableNameSuffixHash: true`; no `app.kubernetes.io/instance` label or Argo CD
  tracking annotation; and a `files:` list equal to the `drains/` directory;
- warnings for an `endsAt` in the past or before the `deadline`.

The break-glass rule (the `endsAt` limit after first sight) does not apply to
managed entries and is not checked on files in `drains/`. With
`--breakglass <ConfigMap manifest>` the script applies it to a break-glass
manifest, counting from now (the runbook uses this).

```python
#!/usr/bin/env python3
"""Lint L2 drain files the way Stargate parses them (drains/entry.rs, drains/set.rs).

Usage:
  validate_drains.py [--drains-dir drains]        every drains/*.yaml and the kustomization
  validate_drains.py --breakglass cm.yaml         a l2-drains-breakglass ConfigMap manifest

Exit status 1 when anything is invalid. Needs PyYAML.
"""
import argparse
import datetime as dt
import pathlib
import re
import sys

import yaml

MAX_VALUE_BYTES = 16 * 1024      # MAX_ENTRY_VALUE_BYTES
MAX_SELECTOR_VALUES = 256        # MAX_SELECTOR_VALUES
MAX_ENTRIES = 1000               # MAX_ENTRIES_PER_CONFIGMAP
BREAKGLASS_MAX_MS = 14_400_000   # --drain-breakglass-max-ms default
ENTRY_FIELDS = {"reason", "select", "deadline", "endsAt"}
SELECT_FIELDS = {"pools", "clusters", "regions", "models", "routingKeys"}
RFC3339 = re.compile(
    r"^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})(\.\d{1,9})?(Z|[+-]\d{2}:\d{2})$")
FILE_NAME = re.compile(r"^\d{4}-\d{2}-\d{2}-[a-z0-9][a-z0-9-]*\.yaml$")  # repo convention
KEY_NAME = re.compile(r"^[-._a-zA-Z0-9]+$")                              # ConfigMap key


class Loader(yaml.SafeLoader):
    """SafeLoader that keeps timestamps as strings (as Stargate reads them) and refuses
    duplicate keys. Stricter than Stargate on scalar types, on purpose: Stargate reads
    `reason: 123` or `clusters: [1]` as strings, this script refuses them, so a file that
    passes here is unambiguous for any YAML reader."""

    def construct_mapping(self, node, deep=False):
        seen = set()
        for key_node, _ in node.value:
            key = self.construct_object(key_node, deep=True)
            if key in seen:
                raise yaml.YAMLError(f"duplicate key {key!r}")
            seen.add(key)
        return super().construct_mapping(node, deep)


Loader.yaml_implicit_resolvers = {
    first: [(tag, rx) for tag, rx in resolvers if tag != "tag:yaml.org,2002:timestamp"]
    for first, resolvers in yaml.SafeLoader.yaml_implicit_resolvers.items()
}


def unix_ms(field, text):
    match = RFC3339.match(text.strip()) if isinstance(text, str) else None
    if not match:
        raise ValueError(f"{field} is not an RFC 3339 time with an offset: {text!r}")
    year, month, day, hour, minute, second = (int(g) for g in match.groups()[:6])
    fraction = float(match.group(7) or 0)
    zone = match.group(8)
    offset = dt.timedelta()
    if zone != "Z":
        sign = -1 if zone[0] == "-" else 1
        offset = sign * dt.timedelta(hours=int(zone[1:3]), minutes=int(zone[4:6]))
    try:
        moment = dt.datetime(year, month, day, hour, minute, second,
                             tzinfo=dt.timezone(offset))
    except ValueError as error:
        raise ValueError(f"{field} is not an RFC 3339 time: {error}") from None
    return int((moment.timestamp() + fraction) * 1000)


def string_list(name, values, valid):
    if values is None:
        return set()
    if not isinstance(values, list) or not all(isinstance(v, str) for v in values):
        raise ValueError(f"select.{name} must be a list of strings")
    if len(values) > MAX_SELECTOR_VALUES:
        raise ValueError(f"select.{name} has {len(values)} values, over the cap of "
                         f"{MAX_SELECTOR_VALUES}")
    for value in values:
        if not valid(value):
            raise ValueError(f"select.{name} has an invalid value {value!r}")
    return set(values)


def parse_entry(text, breakglass=False, first_seen_ms=None, breakglass_max_ms=BREAKGLASS_MAX_MS):
    """Returns {"reason", "select", "deadline", "endsAt"} (times in Unix ms or None), or
    raises ValueError with Stargate's rule that failed. `first_seen_ms` is only used for a
    break-glass entry (default: now)."""
    if len(text.encode()) > MAX_VALUE_BYTES:
        raise ValueError(f"value is over the {MAX_VALUE_BYTES} byte cap")
    try:
        doc = yaml.load(text, Loader=Loader)
    except yaml.YAMLError as error:
        raise ValueError(f"not a drain entry: {error}") from None
    if not isinstance(doc, dict):
        raise ValueError("not a drain entry: the value must be a YAML mapping")
    unknown = set(doc) - ENTRY_FIELDS
    if unknown:
        raise ValueError(f"not a drain entry: unknown field {sorted(unknown)[0]!r}, "
                         f"expected one of {sorted(ENTRY_FIELDS)}")
    reason = doc.get("reason")
    if not isinstance(reason, str) or not reason.strip():
        raise ValueError("reason is required")
    select = doc.get("select") or {}
    if not isinstance(select, dict):
        raise ValueError("not a drain entry: select must be a mapping")
    unknown = set(select) - SELECT_FIELDS
    if unknown:
        raise ValueError(f"not a drain entry: unknown select field {sorted(unknown)[0]!r}, "
                         f"expected one of {sorted(SELECT_FIELDS)}")
    parsed = {
        "pools": string_list("pools", select.get("pools"),
                             lambda v: len(v.split("/")) == 3 and all(v.split("/"))),
        "clusters": string_list("clusters", select.get("clusters"),
                                lambda v: v != "" and "/" not in v),
        "regions": string_list("regions", select.get("regions"), lambda v: v != ""),
        "models": string_list("models", select.get("models"), lambda v: v != ""),
        "routingKeys": string_list("routingKeys", select.get("routingKeys"), lambda v: True),
    }
    if not any(parsed.values()):
        raise ValueError("select needs at least one non-empty field")
    deadline = None if doc.get("deadline") is None else unix_ms("deadline", doc["deadline"])
    ends_at = None if doc.get("endsAt") is None else unix_ms("endsAt", doc["endsAt"])
    if breakglass:
        if ends_at is None:
            raise ValueError("break-glass entries need endsAt")
        if first_seen_ms is None:
            first_seen_ms = int(dt.datetime.now(dt.timezone.utc).timestamp() * 1000)
        if ends_at > first_seen_ms + breakglass_max_ms:
            raise ValueError(f"break-glass endsAt is more than {breakglass_max_ms} ms after "
                             "this replica first saw the entry (counted from now)")
    return {"reason": reason, "select": parsed, "deadline": deadline, "endsAt": ends_at}


def check_key(key):
    if not key.endswith(".yaml") or key == ".yaml":
        raise ValueError(f"key {key!r} is not <name>.yaml")
    if not KEY_NAME.match(key) or len(key) > 253:
        raise ValueError(f"key {key!r} is not a valid ConfigMap key")


def check_kustomization(drains_dir, files):
    """The kustomization may render exactly one ConfigMap, l2-drains, from `files:` only."""
    path = drains_dir / "kustomization.yaml"
    doc = yaml.safe_load(path.read_text()) or {}
    errors = []
    allowed = {"apiVersion", "kind", "configMapGenerator", "generatorOptions"}
    for key in sorted(set(doc) - allowed):
        errors.append(f"top-level key {key!r} is not allowed (only {sorted(allowed)}): "
                      "the application must render the l2-drains ConfigMap and nothing else")
    generators = doc.get("configMapGenerator") or []
    if len(generators) != 1 or generators[0].get("name") != "l2-drains":
        errors.append("configMapGenerator must have exactly one generator, named l2-drains")
        return errors
    generator = generators[0]
    for key in sorted(set(generator) - {"name", "files"}):
        errors.append(f"generator key {key!r} is not allowed (only name and files)")
    options = doc.get("generatorOptions") or {}
    for key in sorted(set(options) - {"disableNameSuffixHash", "labels", "annotations"}):
        errors.append(f"generatorOptions key {key!r} is not allowed")
    if options.get("disableNameSuffixHash") is not True:
        errors.append("generatorOptions.disableNameSuffixHash must be true "
                      "(Stargate reads the ConfigMap by name)")
    for kind in ("labels", "annotations"):
        for key in options.get(kind) or {}:
            if key == "app.kubernetes.io/instance" or key.startswith("argocd.argoproj.io/tracking"):
                errors.append(f"generatorOptions.{kind} must not set {key!r}: it would make "
                              "another Argo CD application track the ConfigMap")
    listed = []
    for item in generator.get("files") or []:
        if "=" in item:
            errors.append(f"files entry {item!r}: use the plain file name, the key is the file name")
        listed.append(item)
    if sorted(listed) != sorted(files):
        errors.append("kustomization files differ from drains/*.yaml: "
                      f"missing {sorted(set(files) - set(listed))}, "
                      f"extra {sorted(set(listed) - set(files))}")
    return errors


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--drains-dir", default="drains")
    parser.add_argument("--breakglass", metavar="CONFIGMAP_YAML")
    args = parser.parse_args()
    failures = 0
    if args.breakglass:
        cm = yaml.safe_load(pathlib.Path(args.breakglass).read_text())
        if (cm.get("metadata") or {}).get("name") != "l2-drains-breakglass":
            print(f"{args.breakglass}: metadata.name must be l2-drains-breakglass")
            failures += 1
        for key, value in (cm.get("data") or {}).items():
            try:
                check_key(key)
                parse_entry(value, breakglass=True)
            except ValueError as error:
                print(f"{args.breakglass}: {key}: {error}")
                failures += 1
        return 1 if failures else 0
    drains_dir = pathlib.Path(args.drains_dir)
    files = sorted(p.name for p in drains_dir.glob("*.yaml") if p.name != "kustomization.yaml")
    if len(files) > MAX_ENTRIES:
        print(f"{len(files)} drain files: over the {MAX_ENTRIES} entry cap")
        failures += 1
    for name in files:
        path = drains_dir / name
        try:
            check_key(name)
            if not FILE_NAME.match(name):
                raise ValueError("file name must be <YYYY-MM-DD>-<slug>.yaml (repo convention)")
            entry = parse_entry(path.read_text())
        except ValueError as error:
            print(f"{path}: {error}")
            failures += 1
            continue
        now_ms = int(dt.datetime.now(dt.timezone.utc).timestamp() * 1000)
        if entry["endsAt"] is not None and entry["endsAt"] <= now_ms:
            print(f"{path}: warning: endsAt is in the past; the entry has no effect")
        elif entry["endsAt"] is not None and entry["deadline"] and entry["endsAt"] < entry["deadline"]:
            print(f"{path}: warning: endsAt is before deadline")
    for error in check_kustomization(drains_dir, files):
        print(f"{drains_dir}/kustomization.yaml: {error}")
        failures += 1
    print(f"{len(files)} drain file(s) checked, {failures} error(s)")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
```

### The impact job

Before a drain merges, the job answers: which pools does it select, in each
region, and what share of each model's capacity does that remove (MDL-20)? It
runs on merge requests that change `drains/`, and reads the global metrics view
(Thanos Query, Mimir or any Prometheus-compatible query API over every
region's Prometheus), not the replicas themselves (SDD D-API-06, D-DEP-17):

1. Finds the entries the merge request adds, changes or removes
   (`git diff origin/<target>...HEAD -- drains/`), and reads the target branch's
   other entries in force (`git show origin/<target>:drains/<file>`).
2. Queries the pool series every Stargate replica exports
   ([operator read API](operator-read-api.md#pool-and-model-metrics)):
   `stargate_l2_pool_info` (each pool's `cluster`, `region`, `routing_key` and
   models), `stargate_l2_pool_members`, `stargate_l2_pool_draining` and
   `stargate_l2_pool_capacity_input_tps`. It reads every replica's series and
   merges the replicas of a Stargate region by pool ID: the most any replica
   reports for members and capacity, draining if any replica says so. Only pools
   with a member count.
3. Selects the pools the changed entries drain, with Stargate's selector rules
   (values ORed within a field, fields ANDed, any listed model, `""` for
   unscoped). It adds the pools that stay drained: the pools the target
   branch's other entries select, and the pools draining now, except those
   drained only by the old versions of the entries this merge request touches.
   When a break-glass entry is in force in the region
   (`stargate_l2_drain_entries{source="breakglass", state="in_force"}`), it
   keeps every pool draining now, since it cannot see break-glass selectors.
4. Per model, computes the share that would drain, by input-token capacity
   (by pool count when a serving pool reports no capacity), and fails when it is
   100 percent (no capacity: the `l2_model_without_capacity` condition) or above
   `DRAIN_MAX_SHARE`. It also fails when every pool in a region's view would drain.
5. Fails closed. These are problems:
   - a query that fails, or a view with no Stargate replica or no pool;
   - a replica that is down (`up` is 0) or that has drains off or not synced
     (`stargate_l2_drain_synced` absent or 0);
   - any series without the region label (`L2_REGION_LABEL`): the regions would
     merge into one view;
   - a pool series whose own `pool_id`, `cluster`, `region` or `model` is empty,
     or that carries an `exported_*` label (a scrape label of the same name
     renamed it; see [labels](operator-read-api.md#labels)): its pool would match
     no selector;
   - a region in `L2_EXPECTED_REGIONS` with no replica in the view;
   - an invalid changed file.
6. With the `drain-force` label on the merge request (read live from the API, so
   adding the label and re-running only this job is enough), it prints the problems
   and passes.

Evaluation is per Stargate region, because each Stargate enforces drains on its
own view; a pool can appear in several regions' views. The job tells regions
apart by the label the metrics pipeline puts on each replica's series for its
region, `L2_REGION_LABEL` (default `stargate_region`). It must not be `region`
or `cluster`: those are the pool's own labels on `stargate_l2_pool_info`
([labels](operator-read-api.md#labels)). Every replica the metrics view scrapes
is checked, so no list of replicas is kept in the CI project. A region whose
replicas are not in the metrics view at all is not seen: set
`L2_EXPECTED_REGIONS` to the Stargate regions so that the job fails when one is
missing (a region the view has and the list does not is checked and noted).

Metrics lag one scrape interval (30 s in the chart's ServiceMonitor). A drain
merged seconds earlier may not show as draining yet; the job still counts it,
because it reads the target branch's entries from git. A pool that joined in
the last interval is not seen yet.

```python
#!/usr/bin/env python3
"""Impact of the drain files an MR adds, changes or removes, per Stargate region.

L2_METRICS_URL is the Prometheus-compatible query API of the global metrics view, which holds
every Stargate replica of every region. Each replica exports its own view of the pools
(stargate_l2_pool_*); the script reads every replica's series and merges the replicas of a
region (L2_REGION_LABEL) by pool_id. It selects the pools the changed entries drain (Stargate's
selector rules), adds the pools that stay drained (the target branch's other entries, and the
pools draining now except those drained only by the entries this MR touches), and fails when a
model would be left with no capacity, or more than DRAIN_MAX_SHARE of its capacity would drain,
unless the MR has the `drain-force` label. It fails closed: a query that fails, a replica that
is down or does not have drains synced, a series without the region label, a pool series with an
empty or renamed (`exported_*`) label, and a region of L2_EXPECTED_REGIONS with no replica.
"""
import json
import os
import subprocess
import sys
import time
import urllib.parse
import urllib.request

from validate_drains import parse_entry

MAX_SHARE = float(os.environ.get("DRAIN_MAX_SHARE", "0.5"))
FORCE_LABEL = "drain-force"
REGION = os.environ.get("L2_REGION_LABEL", "stargate_region")
SELECTOR = os.environ.get("L2_STARGATE_SELECTOR", 'job="llm-request-router"')
PREFIX = os.environ.get("L2_METRICS_PREFIX", "stargate_")
EXPECTED = {r.strip() for r in os.environ.get("L2_EXPECTED_REGIONS", "").split(",") if r.strip()}


def query(promql):
    """Instant query against the global metrics view: [(labels, value)]."""
    url = (os.environ["L2_METRICS_URL"].rstrip("/") + "/api/v1/query?"
           + urllib.parse.urlencode({"query": promql}))
    request = urllib.request.Request(url, headers={"Accept": "application/json"})
    token = os.environ.get("L2_METRICS_TOKEN")
    if token:
        request.add_header("Authorization", f"Bearer {token}")
    with urllib.request.urlopen(request, timeout=30) as response:
        body = json.load(response)
    if body.get("status") != "success":
        raise RuntimeError(f"query {promql!r} failed: {body.get('error')}")
    return [(s["metric"], float(s["value"][1])) for s in body["data"]["result"]]


def raw(name, matchers=""):
    """Every replica's series of a Stargate metric."""
    return query(f"{PREFIX}{name}{{{SELECTOR}{matchers}}}")


def checked(name, series, problems, required=(), stargate=True):
    """The series of `name` with a region label and every `required` label set. Any other series
    is a problem (fail closed): without the region label the regions would merge into one view,
    and a pool series whose own label is empty or renamed `exported_<label>` (a scrape label of
    the same name) would match no selector."""
    kept, unlabelled, empty, renamed = [], 0, 0, set()
    for labels, value in series:
        exported = {label for label in labels if label.startswith("exported_")}
        if stargate and exported:
            renamed |= exported
        elif not labels.get(REGION):
            unlabelled += 1
        elif any(not labels.get(label) for label in required):
            empty += 1
        else:
            kept.append((labels, value))
    if unlabelled:
        problems.append(f"{name}: {unlabelled} series without the {REGION} label; "
                        "regions cannot be told apart")
    if empty:
        problems.append(f"{name}: {empty} series with an empty {'/'.join(required)} label")
    if renamed:
        problems.append(f"{name}: series carry {sorted(renamed)}: a scrape label collided with "
                        "the series' own label (use other names, or honor_labels: true)")
    return kept


def has_force_label():
    api, project, iid = (os.environ.get(v) for v in
                         ("CI_API_V4_URL", "CI_PROJECT_ID", "CI_MERGE_REQUEST_IID"))
    token = os.environ.get("GITLAB_READ_TOKEN")
    if api and project and iid and token:
        request = urllib.request.Request(
            f"{api}/projects/{project}/merge_requests/{iid}", headers={"PRIVATE-TOKEN": token})
        with urllib.request.urlopen(request, timeout=10) as response:  # live labels
            return FORCE_LABEL in json.load(response).get("labels", [])
    return FORCE_LABEL in os.environ.get("CI_MERGE_REQUEST_LABELS", "").split(",")


def git(*args):
    return subprocess.run(["git", *args], check=True, capture_output=True, text=True).stdout


def changed_entries(target):
    diff = git("diff", "--name-status", f"origin/{target}...HEAD", "--", "drains/")
    changed, removed = {}, set()
    for line in diff.splitlines():
        status, *paths = line.split("\t")
        name = os.path.basename(paths[-1])
        if not name.endswith(".yaml") or name == "kustomization.yaml":
            continue
        if status.startswith(("D", "R")):
            removed.add(os.path.basename(paths[0])[:-5])
        if not status.startswith("D"):
            changed[name[:-5]] = open(paths[-1]).read()
    return changed, removed


def target_entries(target, now_ms):
    """The entries in force on the target branch, by name (invalid ones are skipped)."""
    entries = {}
    for path in git("ls-tree", "--name-only", f"origin/{target}", "drains/").split():
        name = os.path.basename(path)
        if not name.endswith(".yaml") or name == "kustomization.yaml":
            continue
        try:
            entry = parse_entry(git("show", f"origin/{target}:{path}"))
        except ValueError:
            continue
        if entry["endsAt"] is None or entry["endsAt"] > now_ms:
            entries[name[:-5]] = entry
    return entries


def selects(select, pool):
    """Stargate's DrainSelector::matches on a pool from the metrics view."""
    def field(values, value):
        return not values or value in values

    return (field(select["pools"], pool["pool_id"])
            and field(select["clusters"], pool["cluster"])
            and field(select["regions"], pool["region"])
            and field(select["routingKeys"], pool["routing_key"])
            and (not select["models"] or bool(select["models"] & pool["models"])))


def selected(entries, pools):
    return {pid for pid, pool in pools.items()
            if any(selects(entry["select"], pool) for entry in entries.values())}


def region_views(problems):
    """{Stargate region: {pool_id: pool}} for pools with a member, merged over the region's
    replicas: the most any replica reports for members and capacity, draining if any says so.
    A registry pool always has a cluster and a region; routing_key is absent when unscoped."""
    regions = {}
    info = checked("l2_pool_info", raw("l2_pool_info"), problems,
                   ("pool_id", "cluster", "region", "model"))
    for labels, _ in info:
        pools = regions.setdefault(labels[REGION], {})
        pool = pools.setdefault(labels["pool_id"], {
            "pool_id": labels["pool_id"], "cluster": labels["cluster"],
            "region": labels["region"], "routing_key": labels.get("routing_key", ""),
            "models": set(), "members": 0, "draining": False, "capacity_input_tps": {}})
        pool["models"].add(labels["model"])

    def pool_series(name):
        for labels, value in checked(name, raw(name), problems, ("pool_id", "model")):
            pool = regions.get(labels[REGION], {}).get(labels["pool_id"])
            if pool is not None:
                yield pool, labels["model"], value

    for pool, _, value in pool_series("l2_pool_members"):
        pool["members"] = max(pool["members"], int(value))
    for pool, _, value in pool_series("l2_pool_draining"):
        pool["draining"] = pool["draining"] or value > 0
    for pool, model, value in pool_series("l2_pool_capacity_input_tps"):
        pool["capacity_input_tps"][model] = max(pool["capacity_input_tps"].get(model, 0.0), value)
    return {region: {pid: p for pid, p in pools.items() if p["members"] > 0}
            for region, pools in regions.items()}


def replica_problems(problems):
    """Replicas that are down, or up without drains synced, and expected regions without a
    replica (fail closed)."""
    scraped = query(f"up{{{SELECTOR}}}")
    if not scraped:
        problems.append(f"no Stargate replica matches {SELECTOR} in the metrics view")
    up = checked("up", scraped, problems, ("instance",), stargate=False)
    synced = {(l[REGION], l["instance"]): v
              for l, v in checked("l2_drain_synced", raw("l2_drain_synced"), problems,
                                  ("instance",))}
    for labels, value in up:
        key = (labels[REGION], labels["instance"])
        if value == 0:
            problems.append(f"{key[0]}: replica {key[1]} is down; its view is unchecked")
        elif key not in synced:
            problems.append(f"{key[0]}: replica {key[1]} has drains off (no l2_drain_synced)")
        elif synced[key] == 0:
            problems.append(f"{key[0]}: replica {key[1]} has not synced the drain set")
    seen = {labels[REGION] for labels, _ in up}
    for region in sorted(EXPECTED - seen):
        problems.append(f"{region}: no Stargate replica in the metrics view; its view is unchecked")
    for region in sorted(seen - EXPECTED) if EXPECTED else ():
        print(f"{region}: not in L2_EXPECTED_REGIONS; checked anyway")


def main():
    target = os.environ.get("CI_MERGE_REQUEST_TARGET_BRANCH_NAME", "main")
    changed, removed = changed_entries(target)
    if not changed and not removed:
        print("no drain files changed")
        return 0
    now_ms = int(time.time() * 1000)
    entries, problems = {}, []
    for name, text in changed.items():
        try:
            entry = parse_entry(text)
        except ValueError as error:
            problems.append(f"{name}: invalid ({error}); fix it first (validate job)")
            continue
        if entry["endsAt"] is not None and entry["endsAt"] <= now_ms:
            print(f"{name}: endsAt is in the past, no impact")
            continue
        entries[name] = entry
    touched = set(changed) | removed
    on_target = target_entries(target, now_ms)
    untouched = {n: e for n, e in on_target.items() if n not in touched}
    old = {n: e for n, e in on_target.items() if n in touched}
    if REGION in ("cluster", "region"):
        problems.append(f"L2_REGION_LABEL is {REGION!r}, a label of the pool series")
        regions, breakglass = {}, set()
    else:
        try:
            replica_problems(problems)
            regions = region_views(problems)
            breakglass = {labels[REGION] for labels, value in checked(
                "l2_drain_entries", raw("l2_drain_entries",
                                        ', source="breakglass", state="in_force"'), problems)
                if value > 0}
        except Exception as error:  # fail closed: an unreadable view is unchecked
            problems.append(f"cannot query the metrics view: {error}")
            regions, breakglass = {}, set()
    if not regions and not problems:
        problems.append("no pool in the metrics view")
    for region, pools in sorted(regions.items()):
        print(f"{region}: {len(pools)} pool(s) with members")
        draining = {pid for pid, p in pools.items() if p["draining"]}
        removable = set() if region in breakglass else selected(old, pools) - selected(untouched, pools)
        baseline = (draining - removable) | selected(untouched, pools)
        new = {}
        for name, entry in entries.items():
            for pid, pool in pools.items():
                if selects(entry["select"], pool):
                    new.setdefault(pid, []).append(name)
        for pid, names in sorted(new.items()):
            print(f"{region}: {pid} <- {', '.join(sorted(names))}")
        after = baseline | set(new)
        if pools and len(after) == len(pools):
            problems.append(f"{region}: every pool in the view would drain")
        for model in sorted({m for pid in new for m in pools[pid]["models"]}):
            serving = [p for p in pools.values() if model in p["models"]]
            caps = [p["capacity_input_tps"].get(model, 0.0) for p in serving]
            by_capacity = all(c > 0 for c in caps)
            weight = (lambda p: p["capacity_input_tps"][model]) if by_capacity else (lambda p: 1)
            total = sum(weight(p) for p in serving)
            gone = sum(weight(p) for p in serving if p["pool_id"] in after)
            share = gone / total
            basis = "capacity" if by_capacity else "pool count (a pool reports no capacity)"
            print(f"{region}: {model}: {share:.0%} drained by {basis}")
            if gone >= total:
                problems.append(f"{region}: {model} would have no capacity")
            elif share > MAX_SHARE:
                problems.append(f"{region}: {model}: {share:.0%} drained, over {MAX_SHARE:.0%}")
    if not problems:
        print("impact within limits")
        return 0
    for problem in problems:
        print(f"IMPACT: {problem}")
    if has_force_label():
        print(f"MR has the {FORCE_LABEL} label: allowed")
        return 0
    print(f"add the {FORCE_LABEL} label to the MR to override, then re-run this job")
    return 1


if __name__ == "__main__":
    sys.exit(main())
```

### The scheduled check for expired entries

An entry whose `endsAt` has passed no longer applies, but its file stays in git
and its key in the ConfigMap, shown as `expired`. A scheduled pipeline lists
those files, and files without `endsAt` that are older than `STALE_DAYS`
(default 14, from the date in the file name), and opens one issue labelled
`drain-expired`. A later run replaces the open issue's description (no new note
each day) and closes the issue when nothing is left. Delete the files in a merge
request. (Opening a merge
request that deletes them is a variant; it needs a token that can push branches.)

```python
#!/usr/bin/env python3
"""Scheduled check: open one GitLab issue listing drain files whose endsAt has passed, or that
have no endsAt and a file-name date older than STALE_DAYS (default 14). An issue that is
already open gets its description replaced, so a daily run adds no noise; when nothing is
found, the open issue is closed. Needs GITLAB_ISSUE_TOKEN (api scope), CI_API_V4_URL,
CI_PROJECT_ID. DRY_RUN=1 prints only."""
import datetime as dt
import json
import os
import pathlib
import sys
import urllib.parse
import urllib.request

from validate_drains import parse_entry

LABEL = "drain-expired"
STALE_DAYS = int(os.environ.get("STALE_DAYS", "14"))


def api(method, path, **form):
    url = f"{os.environ['CI_API_V4_URL']}/projects/{os.environ['CI_PROJECT_ID']}{path}"
    data = urllib.parse.urlencode(form).encode() if form else None
    request = urllib.request.Request(
        url, data=data, method=method, headers={"PRIVATE-TOKEN": os.environ["GITLAB_ISSUE_TOKEN"]})
    with urllib.request.urlopen(request, timeout=20) as response:
        return json.load(response)


def main():
    now = dt.datetime.now(dt.timezone.utc)
    now_ms = int(now.timestamp() * 1000)
    findings = []
    for path in sorted(pathlib.Path("drains").glob("*.yaml")):
        if path.name == "kustomization.yaml":
            continue
        try:
            entry = parse_entry(path.read_text())
        except ValueError:
            continue  # the validate job reports it
        if entry["endsAt"] is not None:
            if entry["endsAt"] <= now_ms:
                findings.append(f"- `{path}`: endsAt passed, the entry has no effect; delete it")
        else:
            try:
                day = dt.datetime.strptime(path.name[:10], "%Y-%m-%d").replace(
                    tzinfo=dt.timezone.utc)
            except ValueError:
                continue
            if (now - day).days > STALE_DAYS:
                findings.append(f"- `{path}`: no endsAt, dated {path.name[:10]}; "
                                f"is the drain still needed? (over {STALE_DAYS} days)")
    body = "\n".join(findings)
    print(body or "no expired or stale drains")
    if os.environ.get("DRY_RUN"):
        return 0
    open_issues = api("GET", f"/issues?state=opened&labels={LABEL}")
    if findings and open_issues:
        api("PUT", f"/issues/{open_issues[0]['iid']}", description=body)
    elif findings:
        api("POST", "/issues", title="Expired or stale L2 drains", description=body,
            labels=LABEL)
    elif open_issues:
        api("PUT", f"/issues/{open_issues[0]['iid']}", state_event="close")
    return 0


if __name__ == "__main__":
    sys.exit(main())
```

## Break-Glass Runbook

When to use it:

- GitLab, the CI runners or Argo CD are down, and a drain cannot wait for them;
- a drain is needed in one region only, at once, and a merge request (CI, review,
  sync) is too slow;
- an eject (a `deadline` in the past) is needed now.

When there is time, prefer a merge request: it is reviewed, impact-checked and
reaches every region.

Steps, in each affected region's cluster:

1. Write the manifest, one key per drain, in the Stargate namespace. Keep every
   key that should stay: `kubectl apply` removes keys that its last applied
   manifest had and the new one lacks. Read the live one first:
   `kubectl --context <region> -n <ns> get cm l2-drains-breakglass -o yaml`.

```yaml
# breakglass.yaml
apiVersion: v1
kind: ConfigMap
metadata:
  name: l2-drains-breakglass
  namespace: <stargate-namespace>
data:
  inc-1234-cluster-a.yaml: |
    reason: "INC-1234: cluster-a GPU faults, break-glass, <your name>"
    select:
      clusters: ["cluster-a"]
    deadline: "2026-12-09T10:00:00Z"   # optional: omit for 5 minutes from the first match of each pool; past means eject
    endsAt: "2026-12-09T13:00:00Z"     # required: at most 4 h after it is applied, 3 h is better
```

2. Lint it: `python3 scripts/validate_drains.py --breakglass breakglass.yaml`.
   (The same rules as Stargate, counting `endsAt` from now.)
3. Apply it:
   `kubectl --context <region> -n <namespace> apply -f breakglass.yaml`.
   For an additive change that cannot drop another SRE's key, patch instead:

   ```sh
   kubectl --context <region> -n <namespace> patch cm l2-drains-breakglass \
     --type merge -p '{"data":{"inc-1234-cluster-a.yaml":"<the YAML as one JSON string>"}}'
   ```
4. Verify on a replica of that cluster: the entry is `in_force` and the pools
   you expect are `draining` (commands under [Verification](#verification-and-alerts)).
   An `invalid` entry is ignored: the error text says why (usually `endsAt`).
   Check more than one replica.
5. Before `endsAt`, merge the follow-up merge request: add
   `drains/<date>-inc-1234-cluster-a.yaml` with the same selector, the same
   explicit `deadline` (so ending the break-glass entry does not give the pools a
   new, shorter default deadline) and a real `endsAt`, or none if it should stand.
   A different name from the break-glass key keeps the logs unambiguous. The
   effective set is the union, so both may apply at once.
6. When the managed entry is `in_force` on the same pools (`/debug/state`,
   `source: managed`), remove the break-glass key:

   ```sh
   kubectl --context <region> -n <namespace> patch cm l2-drains-breakglass \
     --type json -p '[{"op":"remove","path":"/data/inc-1234-cluster-a.yaml"}]'
   ```

   Left in place it only expires, and stays visible as `expired`.

Things that bite:

- A break-glass entry that reaches its `endsAt` ends, and the pools return to
  rotation, whether or not the follow-up merged. The 4 h limit is the point of
  the control.
- Editing a key does not restart its 4 h window (the window belongs to the key,
  counted from first sight). To lengthen a break-glass drain, add a new key with
  a new `endsAt` before the old one ends, or merge the git entry. An edit that
  pushes `endsAt` past 4 h after first sight makes the new value invalid, and the
  old value keeps applying until its own `endsAt`.
- An entry applies only to the cluster it was applied in. For several regions,
  repeat step 3 per context. Protocol 3 proxies report `Draining` only on their
  own Stargate's stream, so one region's break-glass drain does not eject the
  pool in other regions.
- Git entries apply in all regions. A break-glass entry in one region does not
  override a git entry; the union applies.

## RBAC

Three sets of permissions in every L2 cluster, in the Stargate namespace:

- Stargate: read-only, from the chart when `llmRequestRouter.drains.enabled=true`
  (a rule in the router's Role: `get`, `list`, `watch` on `configmaps` with
  `resourceNames` `l2-drains` and `l2-drains-breakglass`). Stargate never writes
  them.
- Argo CD: the credential in the cluster Secret. Argo CD's application
  controller builds a cluster cache by listing and watching every resource kind
  it is allowed to see in the namespace, and it does so without a name field
  selector, so a `list` or `watch` limited by `resourceNames` is refused and the
  cache for that kind fails (the application then shows Unknown or a comparison
  error). It therefore needs namespace-wide `get`, `list` and `watch` on
  ConfigMaps, not name-limited ones. If the credential is a dedicated service
  account (the cluster is not already registered for the environment), give it
  this Role, and set `namespaces: <stargate namespace>` and
  `clusterResources: "false"` in the cluster Secret:

```yaml
apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata:
  name: argocd-l2-drains
  namespace: <stargate-namespace>
rules:
  - apiGroups: [""]
    resources: ["configmaps"]
    verbs: ["get", "list", "watch", "create"]   # the cache needs unnamed list and watch;
                                                # create cannot be limited by name
  - apiGroups: [""]
    resources: ["configmaps"]
    resourceNames: ["l2-drains"]
    verbs: ["update", "patch"]                  # writes only to l2-drains
```

  Trade-offs. The credential can read every ConfigMap in the Stargate namespace
  (not Secrets) and create any ConfigMap there; Kubernetes cannot limit `create`
  or a list by name. What it can change is limited to `l2-drains` by name, and
  what Argo CD will deploy is limited by the AppProject (ConfigMaps only, listed
  namespaces) and by the kustomization. There is no `delete`: Argo CD cannot
  remove `l2-drains` (a key is removed by an update, and the `Prune=false,Delete=false`
  annotations agree). Because the Role covers only ConfigMaps, the cache must not
  try to list other kinds. Either narrow the cache for that cluster with
  `resource.inclusions` in `argocd-cm` (ConfigMap only; this applies to every
  application on that cluster, so use it only when the cluster is registered for
  the drains application alone), or set `resource.respectRBAC: normal` so Argo CD
  skips kinds it cannot list. Check both settings against your Argo CD version.
  When the cluster is shared with the environment's application, that
  application's own credential is what Argo CD uses, and the AppProject is the
  only limit on the drains application.
- SREs: who may write `l2-drains-breakglass`. Create the empty ConfigMap once
  per cluster in cluster bootstrap (not through Argo CD), then grant the on-call
  group update on it only:

```yaml
apiVersion: v1
kind: ConfigMap
metadata:
  name: l2-drains-breakglass
  namespace: <stargate-namespace>
---
apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata:
  name: l2-drains-breakglass-writer
  namespace: <stargate-namespace>
rules:
  - apiGroups: [""]
    resources: ["configmaps"]
    resourceNames: ["l2-drains-breakglass"]
    verbs: ["get", "update", "patch"]
  - apiGroups: [""]
    resources: ["configmaps"]
    resourceNames: ["l2-drains"]
    verbs: ["get"]                    # read the managed set during an incident
---
apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding
metadata:
  name: l2-drains-breakglass-writer
  namespace: <stargate-namespace>
subjects:
  - kind: Group
    name: oidc:l2-sre-oncall          # your API server's group name for the on-call group
    apiGroup: rbac.authorization.k8s.io
roleRef:
  kind: Role
  name: l2-drains-breakglass-writer
  apiGroup: rbac.authorization.k8s.io
```

Pre-creating the ConfigMap is what lets the Role omit `create` (which cannot be
limited by name) and `delete` (so a break-glass ConfigMap that is deleted never
turns up as a silent undrain). The Kubernetes audit log records who wrote
what; that is the audit trail for break-glass entries (SDD OBS-08). Keep
cluster-admin out of the on-call path.

## Verification and Alerts

After a merge, per cluster:

```sh
# Argo CD: every cluster's application is Synced and Healthy
argocd app list -l nvcf.nvidia.com/l2-drains=true
argocd app get l2-drains-<cluster> --refresh

# The ConfigMap: one key per drain file, in the Stargate namespace
kubectl --context <region> -n <ns> get cm l2-drains -o yaml
kubectl --context <region> -n <ns> get cm l2-drains-breakglass -o yaml

# What Stargate made of it (one replica: /debug/state is on its loopback operator port 8001,
# not on the Service; see operator-read-api.md)
kubectl --context <region> -n <ns> port-forward pod/<stargate pod> 8001 &
curl -s localhost:8001/debug/state \
  | jq '.drains | {synced, sources, entries, pools: [.pools[] | select(.draining)], models, models_without_capacity}'
```

In `entries`, each drain file should be `in_force` with the expected
`deadline`; `invalid` carries the error. `sources[].last_sync` shows the last
read. Each Pod shows its own view; repeat per Pod. Across every replica and
region at once, query the global metrics view instead, for example
`max by (stargate_region, pool_id) (stargate_l2_pool_draining) == 1` for the
draining pools and `max by (stargate_region, model) (stargate_l2_model_drained_capacity_share)`
for the share of each model's capacity they hold.

Metrics (Prometheus, per replica, prefix `stargate_`) and example alerts. The
rules are a recommendation; adapt labels and routing to your Prometheus setup:

```yaml
groups:
  - name: l2-drains
    rules:
      - alert: L2DrainSetNotSynced
        expr: stargate_l2_drain_synced == 0
        for: 5m
        annotations:
          summary: "A Stargate replica has not read the drain ConfigMaps; it stays not ready"
      - alert: L2DrainSyncOverdue
        expr: stargate_l2_drain_sync_overdue == 1
        annotations:
          summary: "First read of the drain ConfigMaps later than --drain-sync-alert-ms"
      - alert: L2DrainSetStale
        expr: time() - stargate_l2_drain_last_sync_timestamp_seconds > 600
        annotations:
          summary: "A replica has not heard from a drain ConfigMap for over 10 minutes; it keeps its last set (RES-12)"
      - alert: L2DrainWatchErrors
        expr: increase(stargate_l2_drain_watch_errors_total[10m]) > 0
        annotations:
          summary: "Drain ConfigMap watch errors; replicas keep their last drain set (RES-12)"
      - alert: L2ModelsWithoutCapacity
        expr: max by (stargate_region, model) (stargate_l2_model_without_capacity) == 1
        for: 1m
        annotations:
          summary: "Every pool of {{ $labels.model }} drains: no capacity for new conversations (MDL-20)"
      - alert: L2DrainInvalidEntry
        expr: stargate_l2_drain_entries{state="invalid"} > 0
        for: 2m
        annotations:
          summary: "A drain entry is invalid and ignored (or its last valid value still applies)"
      - alert: L2DrainReplicasDisagree
        expr: |
          max by (cluster) (stargate_l2_drain_entries{source="managed", state="in_force"})
            != min by (cluster) (stargate_l2_drain_entries{source="managed", state="in_force"})
        for: 10m
        annotations:
          summary: "Replicas of one cluster hold different managed drain sets (assumes a cluster label)"
      - alert: L2DrainApplicationNotSynced
        expr: argocd_app_info{name=~"l2-drains-.*", sync_status!="Synced"} == 1
        for: 10m
        annotations:
          summary: "A drain application is out of sync; Argo CD metrics, not Stargate's"
```

`l2_drain_last_sync_timestamp_seconds` is stamped by every successful list,
watch event and bookmark, and by a watch call that ended cleanly, so it is a
freshness signal even while the ConfigMaps do not change. A healthy source stamps
at least every 290 s (the watch call length), so the staleness threshold must be
above that; 10 minutes is the suggested value.

## Failure Modes

| Failure | What happens | What to do |
| --- | --- | --- |
| GitLab down, or CI runners down | No merge, no new managed drain. Argo CD keeps syncing the last commit. Stargate keeps the set it has. | Use break-glass for urgent drains; merge the follow-up when GitLab is back. |
| Argo CD down | The ConfigMap is not updated. Stargate keeps its last set; nothing is lost. | Break-glass for urgent changes. When Argo CD returns it syncs git, and a hand-made edit of `l2-drains` is reverted. |
| Webhook not delivered | Argo CD picks the merge up at its next poll (3 minutes by default). | Check the GitLab webhook log and Argo CD's `webhook.gitlab.secret`; sync by hand with `argocd app sync`. |
| Invalid file lands in `drains/` (CI bypassed, a newer Stargate format) | Stargate ignores that entry, logs it at warn, counts it (`l2_drain_entries{state="invalid"}`), and every other entry still applies. If the key had a valid value before, that value stays in force. | Fix or revert the file. The invalid-entry alert fires. |
| A file is missing from `kustomization.yaml` | It is not in the ConfigMap, so the drain does not exist. The validate job catches this. | Add the line, merge. |
| A cluster is missing from the ApplicationSet (not labelled, not registered, wrong region label) | That cluster's `l2-drains` is never created; its replicas read an empty set; drains from git never apply there. Nothing fails loudly. | Compare `argocd app list` with your cluster inventory after adding a region. A cluster with an application but a missing or hand-edited ConfigMap shows as `OutOfSync` or the replicas disagree alert fires. |
| The Argo CD application for a cluster fails to sync (RBAC, namespace missing, shared resource) | The ConfigMap there is stale. | Fix the cause; the `L2DrainApplicationNotSynced` alert shows it. |
| `l2-drains` deleted | Stargate treats it as an empty set: every managed drain ends. The annotations and RBAC above make this hard to do by accident. | Restore it by syncing the application. |
| Stargate cannot read the ConfigMaps (RBAC, API outage) at start | The replica stays not ready, `l2_drain_sync_overdue` is 1, and the alert fires. It never routes without the drains. | Fix the Role or the API server. |
| Clock skew on the cluster nodes | `deadline` and `endsAt` move by the skew on the affected replicas. | Fix time sync. |

## Not Covered Yet

- Any of this as shipped code: the repository, the Argo CD objects, the CI
  scripts and the alerts are a recommended setup, not tested here beyond the
  scripts' sample runs.
- The impact job's view of break-glass entries: their selectors are not in the
  metrics, so with one in force in a region the job keeps every pool draining
  there in its baseline (conservative), and it cannot tell a pool drained only by
  a touched git entry from one also drained by break-glass.
- A merge request variant of the expired-drain check, and automatic removal.
- Progressive or region-by-region rollout of managed drains: they apply
  everywhere at once.
- Access control of the global metrics view for CI (a read-only token limited to
  the Stargate series is assumed).
