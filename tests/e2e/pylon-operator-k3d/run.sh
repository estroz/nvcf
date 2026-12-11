#!/usr/bin/env bash
# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0
#
# End-to-end test of Pylon Operator with the LLM gateway stack on a local k3d
# cluster: an InferenceEndpoint becomes an L2 pool (SDD D-DEP-09): Pylon's
# serving tunnel, the separate pool relay (D-PRL-09) that announces the pool,
# and the accounting feed between them (D-PXY-15). The pool reaches Stargate,
# is tuned without a restart (D-DEP-11), reports L2 status read from the relay
# (D-DEP-12) and is withdrawn on deletion (D-DEP-13). See README.md for
# prerequisites and settings.
#
# The script is compatible with bash 3.2 (the macOS default). It touches only
# the kube context in E2E_KUBE_CONTEXT and refuses to run when the current
# context differs.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../../.." && pwd)"
MANIFESTS="${SCRIPT_DIR}/manifests"

E2E_KUBE_CONTEXT="${E2E_KUBE_CONTEXT:-k3d-pylon-op-e2e}"
E2E_CLEANUP="${E2E_CLEANUP:-0}"
E2E_DEPLOY_ONLY="${E2E_DEPLOY_ONLY:-0}"
E2E_TIMEOUT="${E2E_TIMEOUT:-180}"
E2E_HELM_TIMEOUT="${E2E_HELM_TIMEOUT:-5m}"
E2E_STACK_NAMESPACE="${E2E_STACK_NAMESPACE:-llm-stack}"
E2E_OPERATOR_NAMESPACE="${E2E_OPERATOR_NAMESPACE:-pylon-operator}"
E2E_MODELS_NAMESPACE="${E2E_MODELS_NAMESPACE:-models}"
E2E_CLUSTER_ID="${E2E_CLUSTER_ID:-spark-e2e}"
E2E_IMAGE_REGISTRY="${E2E_IMAGE_REGISTRY:-docker.io}"
E2E_IMAGE_TAG="${E2E_IMAGE_TAG:-latest}"
E2E_ROUTER_REPOSITORY="${E2E_ROUTER_REPOSITORY:-src/libraries/rust/stargate/crates/stargate}"
E2E_GATEWAY_REPOSITORY="${E2E_GATEWAY_REPOSITORY:-src/invocation-plane-services/llm-api-gateway}"
E2E_OPERATOR_REPOSITORY="${E2E_OPERATOR_REPOSITORY:-src/compute-plane-services/pylon-operator}"
E2E_PYLON_REPOSITORY="${E2E_PYLON_REPOSITORY:-src/libraries/rust/stargate/crates/pylon}"
E2E_ROUTING_KEY="${E2E_ROUTING_KEY:-e2e}"
E2E_REGION="${E2E_REGION:-local}"
E2E_L2_DISCOVERY_SEED="${E2E_L2_DISCOVERY_SEED:-}"
E2E_L2_SEEDS="${E2E_L2_SEEDS:-llm-request-router.${E2E_STACK_NAMESPACE}.svc.cluster.local:50072}"
E2E_L2_TLS_SERVER_NAME="${E2E_L2_TLS_SERVER_NAME:-llm-request-router.${E2E_STACK_NAMESPACE}.svc.cluster.local}"
E2E_L2_TLS_INSECURE="${E2E_L2_TLS_INSECURE:-0}"
# 1: the relay does not verify the Pylons' feed certificates (no feed CA); the
# operator's production configuration check is then switched off too.
E2E_FEED_TLS_INSECURE="${E2E_FEED_TLS_INSECURE:-0}"
E2E_CONFIGURE_ISSUER_REGISTRY="${E2E_CONFIGURE_ISSUER_REGISTRY:-1}"
E2E_ROTATE_CREDENTIALS="${E2E_ROTATE_CREDENTIALS:-0}"
E2E_GATEWAY_LOCAL_PORT="${E2E_GATEWAY_LOCAL_PORT:-18443}"
# 0 skips the checks through the gateway. The router checks below always run:
# they reach Stargate's HTTP listener directly with the routing key, which is
# how the L2 data path (router, pool, Pylon, backend) is tested without a
# gateway that serves static API keys and forwards the routing key.
E2E_GATEWAY_CHECKS="${E2E_GATEWAY_CHECKS:-1}"
E2E_ROUTER_LOCAL_PORT="${E2E_ROUTER_LOCAL_PORT:-18000}"
# Set when the gateway checks are skipped; named in the RESULT line.
GATEWAY_SKIP_REASON=""
E2E_WORK_DIR="${E2E_WORK_DIR:-${TMPDIR:-/tmp}/pylon-operator-k3d-e2e}"

readonly STACK_RELEASE="llm-gateway-stack"
readonly OPERATOR_RELEASE="pylon-operator"
# The llm-gateway-stack chart is not in every checkout of this tree;
# E2E_STACK_CHART points at a copy (its file:// subcharts must resolve).
readonly STACK_CHART="${E2E_STACK_CHART:-${REPO_ROOT}/deploy/helm/llm-gateway-stack/llm-gateway-stack}"
readonly OPERATOR_CHART="${REPO_ROOT}/deploy/helm/pylon-operator/pylon-operator"
readonly CA_CONFIGMAP="llm-gateway-stack-ca"
readonly L2_CA_CONFIGMAP="l2-ca"
readonly FEED_CA_CONFIGMAP="l2-feed-ca"
readonly ISSUER_REGISTRY_CONFIGMAP="l2-issuer-registry"
readonly ISSUER_REGISTRY_MOUNT="/etc/stargate/issuer-registry"
readonly ROUTER_DEPLOYMENT="llm-request-router"
readonly GATEWAY_DEPLOYMENT="llm-api-gateway"
readonly ROUTER_SERVICE="llm-request-router"
readonly GATEWAY_SERVICE="llm-api-gateway"
readonly GATEWAY_SERVICE_PORT="8080"
readonly SAMPLE_DEPLOYMENT="openai-compatible-sample"
readonly ENDPOINT="test-model"
readonly MODEL="test-model"
readonly WRONG_MODEL="wrong-model"
readonly TRANSPORT_DEPLOYMENT="pylon-${ENDPOINT}"
readonly POOL_SERVICE_ACCOUNT="pylon-${ENDPOINT}"
readonly RELAY_DEPLOYMENT="pylon-${ENDPOINT}-l2-relay"
readonly RELAY_SERVICE_ACCOUNT="pylon-${ENDPOINT}-l2-relay"
readonly FEED_SECRET="pylon-${ENDPOINT}-l2-feed-tls"
readonly POOL_SERVICE="pylon-${ENDPOINT}"
readonly DECLARATION_CONFIGMAP="pylon-${ENDPOINT}-l2"
readonly ROUTING_KEY_LABEL="l2.nvidia.com/routing-key"
readonly POOL_FINALIZER="l2.nvidia.com/pool"
# The operator's l2.removalTimeout, and the time within which a deleted
# endpoint must be gone for its pool to count as withdrawn rather than
# released at the bound: the kubelet's ConfigMap refresh (about a minute),
# Pylon's two file reads and the operator's next scrape fit well within it.
readonly REMOVAL_TIMEOUT_SECONDS=120
readonly WITHDRAW_DEADLINE_SECONDS=100
readonly TRANSPORT_SELECTOR="app.kubernetes.io/name=pylon,pylon.nvidia.com/endpoint=${ENDPOINT}"
readonly RELAY_SELECTOR="app.kubernetes.io/name=pylon-relay,pylon.nvidia.com/endpoint=${ENDPOINT}"
readonly OPERATOR_SELECTOR="app.kubernetes.io/instance=${OPERATOR_RELEASE}"

CA_FILE="${E2E_WORK_DIR}/ca.crt"
AUTH_HEADER_FILE="${E2E_WORK_DIR}/auth-header"
API_KEY_FILE="${E2E_WORK_DIR}/api-key"
CLUSTER_TOKEN_FILE="${E2E_WORK_DIR}/cluster-token"
PF_LOG="${E2E_WORK_DIR}/port-forward.log"
PF_PID=""
RPF_PID=""

RESULTS=()
PASS_COUNT=0
FAIL_COUNT=0
SKIP_COUNT=0
LAST_OBSERVED=""
ABORTED=0

# ---------------------------------------------------------------------------
# Output helpers

log() {
  printf '[%s] %s\n' "$(date +%H:%M:%S)" "$*"
}

section() {
  printf '\n===== %s =====\n' "$*"
}

pass() {
  PASS_COUNT=$((PASS_COUNT + 1))
  RESULTS+=("PASS  $1${2:+ ($2)}")
  log "PASS  $1${2:+ ($2)}"
}

fail() {
  FAIL_COUNT=$((FAIL_COUNT + 1))
  RESULTS+=("FAIL  $1${2:+ ($2)}")
  log "FAIL  $1${2:+ ($2)}"
}

skip() {
  SKIP_COUNT=$((SKIP_COUNT + 1))
  RESULTS+=("SKIP  $1")
}

die() {
  printf 'run.sh: %s\n' "$*" >&2
  exit 2
}

# ---------------------------------------------------------------------------
# Cluster access. Every kubectl and helm call names the context explicitly,
# and every phase re-checks that the current context has not changed.

kc() {
  kubectl --context "${E2E_KUBE_CONTEXT}" "$@"
}

hm() {
  helm --kube-context "${E2E_KUBE_CONTEXT}" "$@"
}

ensure_context() {
  local current
  current="$(kubectl config current-context 2>/dev/null || true)"
  if [ "${current}" != "${E2E_KUBE_CONTEXT}" ]; then
    die "current kube context is '${current:-<none>}', expected '${E2E_KUBE_CONTEXT}'. Refusing to run."
  fi
}

# ---------------------------------------------------------------------------
# Secrets

random_hex() {
  if command -v openssl >/dev/null 2>&1; then
    openssl rand -hex "$1"
  else
    od -An -N"$1" -tx1 /dev/urandom | tr -d ' \n'
  fi
}

sha256_hex() {
  if command -v sha256sum >/dev/null 2>&1; then
    printf '%s' "$1" | sha256sum | cut -d' ' -f1
  elif command -v shasum >/dev/null 2>&1; then
    printf '%s' "$1" | shasum -a 256 | cut -d' ' -f1
  else
    printf '%s' "$1" | openssl dgst -sha256 -r | cut -d' ' -f1
  fi
}

# ---------------------------------------------------------------------------
# Polling. A check function returns 0 when satisfied and may set
# LAST_OBSERVED to describe what it saw.

poll() {
  local timeout="$1"
  shift
  local deadline=$((SECONDS + timeout))
  while :; do
    if "$@"; then
      return 0
    fi
    if [ "${SECONDS}" -ge "${deadline}" ]; then
      return 1
    fi
    sleep 3
  done
}

# expect NAME TIMEOUT CHECK [ARGS...]: poll CHECK and record the outcome.
expect() {
  local name="$1" timeout="$2"
  shift 2
  local start="${SECONDS}"
  LAST_OBSERVED=""
  if poll "${timeout}" "$@"; then
    pass "${name}" "$((SECONDS - start))s"
    return 0
  fi
  fail "${name}" "timed out after ${timeout}s; last observed: ${LAST_OBSERVED:-nothing}"
  return 1
}

# hold NAME SECONDS CHECK [ARGS...]: CHECK must hold on every poll for SECONDS.
hold() {
  local name="$1" window="$2"
  shift 2
  local end=$((SECONDS + window))
  LAST_OBSERVED=""
  while [ "${SECONDS}" -lt "${end}" ]; do
    if ! "$@"; then
      fail "${name}" "broke within ${window}s; observed: ${LAST_OBSERVED:-nothing}"
      return 1
    fi
    sleep 3
  done
  if "$@"; then
    pass "${name}" "held ${window}s"
    return 0
  fi
  fail "${name}" "broke at the end of ${window}s; observed: ${LAST_OBSERVED:-nothing}"
  return 1
}

# ---------------------------------------------------------------------------
# InferenceEndpoint checks

condition() {
  kc -n "${E2E_MODELS_NAMESPACE}" get inferenceendpoint "${ENDPOINT}" \
    -o "jsonpath={.status.conditions[?(@.type==\"$1\")].status}/{.status.conditions[?(@.type==\"$1\")].reason}" 2>/dev/null || true
}

# conditions_are Type=Status/Reason ...
conditions_are() {
  local rc=0 observed="" pair type want got
  for pair in "$@"; do
    type="${pair%%=*}"
    want="${pair#*=}"
    got="$(condition "${type}")"
    observed="${observed}${type}=${got:-<unset>} "
    [ "${got}" = "${want}" ] || rc=1
  done
  LAST_OBSERVED="${observed% }"
  return "${rc}"
}

spec_observed() {
  local generation observed
  generation="$(kc -n "${E2E_MODELS_NAMESPACE}" get inferenceendpoint "${ENDPOINT}" -o jsonpath='{.metadata.generation}' 2>/dev/null || true)"
  observed="$(kc -n "${E2E_MODELS_NAMESPACE}" get inferenceendpoint "${ENDPOINT}" -o jsonpath='{.status.observedGeneration}' 2>/dev/null || true)"
  LAST_OBSERVED="generation=${generation:-?} observedGeneration=${observed:-?}"
  [ -n "${generation}" ] && [ "${generation}" = "${observed}" ]
}

stargates_at_least() {
  local n
  n="$(kc -n "${E2E_MODELS_NAMESPACE}" get inferenceendpoint "${ENDPOINT}" -o jsonpath='{.status.l2.stargates}' 2>/dev/null || true)"
  LAST_OBSERVED="status.l2.stargates=${n:-<unset>}"
  [ -n "${n}" ] && [ "${n}" -ge "$1" ]
}

replicas_count_is() {
  local pods n
  pods="$(kc -n "${E2E_MODELS_NAMESPACE}" get inferenceendpoint "${ENDPOINT}" \
    -o jsonpath='{range .status.l2.replicas[*]}{.pod}{" memberOf="}{.memberOf}{" stargates="}{.stargates}{"\n"}{end}' 2>/dev/null || true)"
  n="$(printf '%s' "${pods}" | grep -c . || true)"
  LAST_OBSERVED="replicas=${n}: $(printf '%s' "${pods}" | tr '\n' ';')"
  [ "${n}" -eq "$1" ]
}

printer_columns_ok() {
  local out header row
  out="$(kc -n "${E2E_MODELS_NAMESPACE}" get inferenceendpoints 2>/dev/null || true)"
  header="$(printf '%s\n' "${out}" | head -n 1 | tr -s ' ')"
  row="$(printf '%s\n' "${out}" | grep "^${ENDPOINT} " | tr -s ' ' || true)"
  LAST_OBSERVED="header='${header}' row='${row}'"
  [ "${header}" = "NAME MODEL GPU READY ROUTABLE STARGATES AGE" ] || return 1
  case "${row}" in
    "${ENDPOINT} ${MODEL} "*"True True "[1-9]*) return 0 ;;
  esac
  return 1
}

declaration() {
  kc -n "${E2E_MODELS_NAMESPACE}" get configmap "${DECLARATION_CONFIGMAP}" -o 'jsonpath={.data.pool\.json}' 2>/dev/null || true
}

# declaration_has TEXT...: pool.json contains every TEXT.
declaration_has() {
  local d want
  d="$(declaration)"
  LAST_OBSERVED="pool.json=${d:-<none>}"
  for want in "$@"; do
    printf '%s' "${d}" | grep -qF -- "${want}" || return 1
  done
}

# D-DEP-13: the ConfigMap stays, its pool.json key goes.
declaration_key_removed() {
  local keys
  keys="$(kc -n "${E2E_MODELS_NAMESPACE}" get configmap "${DECLARATION_CONFIGMAP}" -o 'jsonpath={.data}' 2>/dev/null || true)"
  LAST_OBSERVED="ConfigMap data: ${keys:-<none or gone>}"
  ! printf '%s' "${keys}" | grep -q 'pool.json'
}

# epoch_seconds TIME: the Unix seconds of a UTC RFC 3339 TIME, with GNU or
# BSD date.
epoch_seconds() {
  date -u -d "$1" +%s 2>/dev/null || date -u -j -f '%Y-%m-%dT%H:%M:%SZ' "$1" +%s 2>/dev/null
}

# D-DEP-09: the identity, declaration and transport the operator rendered.
pool_objects_ok() {
  local sa pod_sa volumes subpaths args finalizers generation created
  sa="$(kc -n "${E2E_MODELS_NAMESPACE}" get serviceaccount "${POOL_SERVICE_ACCOUNT}" -o name 2>/dev/null || true)"
  pod_sa="$(kc -n "${E2E_MODELS_NAMESPACE}" get deployment "${TRANSPORT_DEPLOYMENT}" -o jsonpath='{.spec.template.spec.serviceAccountName}' 2>/dev/null || true)"
  volumes="$(kc -n "${E2E_MODELS_NAMESPACE}" get deployment "${TRANSPORT_DEPLOYMENT}" -o jsonpath='{range .spec.template.spec.volumes[*]}{.name}={.configMap.name}{.projected.sources[0].serviceAccountToken.audience}{" "}{end}' 2>/dev/null || true)"
  subpaths="$(kc -n "${E2E_MODELS_NAMESPACE}" get deployment "${TRANSPORT_DEPLOYMENT}" -o jsonpath='{.spec.template.spec.containers[0].volumeMounts[*].subPath}' 2>/dev/null || true)"
  args="$(kc -n "${E2E_MODELS_NAMESPACE}" get deployment "${TRANSPORT_DEPLOYMENT}" -o jsonpath='{.spec.template.spec.containers[0].args}' 2>/dev/null || true)"
  finalizers="$(kc -n "${E2E_MODELS_NAMESPACE}" get inferenceendpoint "${ENDPOINT}" -o jsonpath='{.metadata.finalizers}' 2>/dev/null || true)"
  generation="$(kc -n "${E2E_MODELS_NAMESPACE}" get inferenceendpoint "${ENDPOINT}" -o jsonpath='{.status.l2.generation}' 2>/dev/null || true)"
  created="$(kc -n "${E2E_MODELS_NAMESPACE}" get inferenceendpoint "${ENDPOINT}" -o jsonpath='{.metadata.creationTimestamp}' 2>/dev/null || true)"
  LAST_OBSERVED="sa=${sa:-<none>} podSA=${pod_sa:-<none>} volumes=${volumes} subPaths='${subpaths}' finalizers=${finalizers} generation=${generation} created=${created}"
  [ "${sa}" = "serviceaccount/${POOL_SERVICE_ACCOUNT}" ] || return 1
  [ "${pod_sa}" = "${POOL_SERVICE_ACCOUNT}" ] || return 1
  printf '%s' "${volumes}" | grep -qF "l2-token=stargate" || return 1
  printf '%s' "${volumes}" | grep -qF "l2-declaration=${DECLARATION_CONFIGMAP}" || return 1
  [ -z "${subpaths}" ] || return 1
  printf '%s' "${args}" | grep -qF -- "--l2-pool-config=" || return 1
  # D-PXY-15: the replica ID is the pod UID, not an argument.
  ! printf '%s' "${args}" | grep -qF -- "--l2-replica-id" || return 1
  ! printf '%s' "${args}" | grep -qF -- "--stargate-address" || return 1
  printf '%s' "${finalizers}" | grep -qF "${POOL_FINALIZER}" || return 1
  # D-DEP-03, D-PRL-02: the first declaration's time in Unix milliseconds,
  # never below the creation time and well above any metadata.generation;
  # pool.json carries the same.
  local created_s
  created_s="$(epoch_seconds "${created}")"
  [ -n "${generation}" ] && [ -n "${created_s}" ] && [ "${generation}" -ge $((created_s * 1000)) ] || return 1
  declaration | grep -qF "\"generation\":${generation}"
}

# D-PXY-15: the Pylons' side of the feed: the pod UID as replica ID, the feed
# settings from the certificate Secret, port 4434/UDP, no request path.
# production_config_check: true or false, the operator's l2.productionConfigCheck
# for this run. D-SEC-02: the pods' production configuration check stays on
# unless a development setting needs it off: insecure TLS to Stargate or on the
# feed, or a plaintext http seed (the chart's rule).
production_config_check() {
  if [ "${E2E_L2_TLS_INSECURE}" = "1" ] || [ "${E2E_FEED_TLS_INSECURE}" = "1" ]; then
    printf 'false'
    return
  fi
  case "$(printf '%s' "${E2E_L2_DISCOVERY_SEED}" | tr '[:upper:]' '[:lower:]')" in
    http://*) printf 'false' ;;
    *) printf 'true' ;;
  esac
}

# production_env_ok ENV NAME: with the production check on, NAME=true is in the
# rendered environment ENV; with it off, NAME is absent.
production_env_ok() {
  if [ "$(production_config_check)" = "true" ]; then
    printf '%s' "$1" | grep -qF " $2=true "
  else
    if printf '%s' "$1" | grep -qF " $2="; then
      return 1
    fi
  fi
}

pylon_feed_ok() {
  local env ports volumes
  env="$(kc -n "${E2E_MODELS_NAMESPACE}" get deployment "${TRANSPORT_DEPLOYMENT}" \
    -o jsonpath='{range .spec.template.spec.containers[0].env[*]}{.name}={.value}{.valueFrom.fieldRef.fieldPath}{" "}{end}' 2>/dev/null || true)"
  ports="$(kc -n "${E2E_MODELS_NAMESPACE}" get deployment "${TRANSPORT_DEPLOYMENT}" \
    -o jsonpath='{range .spec.template.spec.containers[0].ports[*]}{.name}={.containerPort}/{.protocol}{" "}{end}' 2>/dev/null || true)"
  volumes="$(kc -n "${E2E_MODELS_NAMESPACE}" get deployment "${TRANSPORT_DEPLOYMENT}" \
    -o jsonpath='{range .spec.template.spec.volumes[*]}{.name}={.secret.secretName}{" "}{end}' 2>/dev/null || true)"
  LAST_OBSERVED="env: ${env}; ports: ${ports}; volumes: ${volumes}"
  env=" ${env}"
  printf '%s' "${env}" | grep -qF "POD_UID=metadata.uid" || return 1
  printf '%s' "${env}" | grep -qF " PYLON_L2_FEED_CERT_PATH=/etc/pylon/l2-feed/tls.crt " || return 1
  printf '%s' "${env}" | grep -qF " PYLON_L2_FEED_KEY_PATH=/etc/pylon/l2-feed/tls.key " || return 1
  production_env_ok "${env}" PYLON_PRODUCTION_CONFIG_CHECK || return 1
  printf '%s' "${env}" | grep -qF "PYLON_L2_FEED_LISTEN=4434" || return 1
  printf '%s' "${env}" | grep -qF "PYLON_L2_FEED_RELAY_ACCOUNT=${E2E_MODELS_NAMESPACE}/${RELAY_SERVICE_ACCOUNT}" || return 1
  printf '%s' "${ports}" | grep -qF "l2-feed=4434/UDP" || return 1
  printf '%s' "${volumes}" | grep -qF "l2-feed-tls=${FEED_SECRET}"
}

# D-PRL-09, D-DEP-09: the relay the operator rendered: two replicas of the
# Pylon image running pylon-relay, its own identity and its read of the Pylon
# Service's EndpointSlices, the Service listing 4434/UDP, and the feed's grant
# to TokenReview (a ClusterRoleBinding with no owner, found by its annotations).
relay_objects_ok() {
  local replicas command sa port role binding crb env rports strategy
  replicas="$(kc -n "${E2E_MODELS_NAMESPACE}" get deployment "${RELAY_DEPLOYMENT}" -o jsonpath='{.spec.replicas}' 2>/dev/null || true)"
  command="$(kc -n "${E2E_MODELS_NAMESPACE}" get deployment "${RELAY_DEPLOYMENT}" -o jsonpath='{.spec.template.spec.containers[0].command}' 2>/dev/null || true)"
  sa="$(kc -n "${E2E_MODELS_NAMESPACE}" get deployment "${RELAY_DEPLOYMENT}" -o jsonpath='{.spec.template.spec.serviceAccountName}' 2>/dev/null || true)"
  port="$(kc -n "${E2E_MODELS_NAMESPACE}" get service "${POOL_SERVICE}" -o jsonpath='{.spec.ports[0].port}/{.spec.ports[0].protocol}' 2>/dev/null || true)"
  # The relay's Role: get, list and watch on EndpointSlices, nothing else.
  role="$(kc -n "${E2E_MODELS_NAMESPACE}" get role "${RELAY_DEPLOYMENT}" \
    -o jsonpath='{range .rules[*]}{.apiGroups}:{.resources}:{.verbs};{end}' 2>/dev/null || true)"
  binding="$(kc -n "${E2E_MODELS_NAMESPACE}" get rolebinding "${RELAY_DEPLOYMENT}" \
    -o jsonpath='{range .subjects[*]}{.kind}/{.namespace}/{.name};{end}{.roleRef.kind}/{.roleRef.name}' 2>/dev/null || true)"
  env="$(kc -n "${E2E_MODELS_NAMESPACE}" get deployment "${RELAY_DEPLOYMENT}" \
    -o jsonpath='{range .spec.template.spec.containers[0].env[*]}{.name}={.value}{.valueFrom.fieldRef.fieldPath}{" "}{end}' 2>/dev/null || true)"
  rports="$(kc -n "${E2E_MODELS_NAMESPACE}" get deployment "${RELAY_DEPLOYMENT}" \
    -o jsonpath='{range .spec.template.spec.containers[0].ports[*]}{.containerPort}/{.protocol};{end}' 2>/dev/null || true)"
  strategy="$(kc -n "${E2E_MODELS_NAMESPACE}" get deployment "${RELAY_DEPLOYMENT}" \
    -o jsonpath='{.spec.strategy.rollingUpdate.maxUnavailable}/{.spec.strategy.rollingUpdate.maxSurge}' 2>/dev/null || true)"
  crb="$(kc get clusterrolebinding "$(feed_binding_name)" \
    -o jsonpath='{.roleRef.name}{" "}{.subjects[0].name}{" "}{.subjects[0].namespace}{" "}{.metadata.ownerReferences}' 2>/dev/null || true)"
  LAST_OBSERVED="relay replicas=${replicas:-?} command=${command:-?} sa=${sa:-?} service=${port:-?} role=${role:-?} rolebinding=${binding:-?} ports=${rports:-?} rolling=${strategy:-?} crb='${crb}' env: ${env}"
  [ "${replicas}" = "2" ] || return 1
  printf '%s' "${command}" | grep -qF "pylon-relay" || return 1
  [ "${sa}" = "${RELAY_SERVICE_ACCOUNT}" ] || return 1
  [ "${port}" = "4434/UDP" ] || return 1
  [ "${role}" = '["discovery.k8s.io"]:["endpointslices"]:["get","list","watch"];' ] || return 1
  [ "${binding}" = "ServiceAccount/${E2E_MODELS_NAMESPACE}/${RELAY_SERVICE_ACCOUNT};Role/${RELAY_DEPLOYMENT}" ] || return 1
  [ "${rports}" = "8080/TCP;" ] || return 1
  [ "${strategy}" = "0/1" ] || return 1
  env=" ${env}"
  printf '%s' "${env}" | grep -qF " L2_RELAY_PROXY_SERVICE=${POOL_SERVICE} " || return 1
  printf '%s' "${env}" | grep -qF " L2_RELAY_FEED_PORT=4434 " || return 1
  printf '%s' "${env}" | grep -qF " L2_RELAY_ENGINE_URL=http://${SAMPLE_DEPLOYMENT}.${E2E_MODELS_NAMESPACE}.svc.cluster.local:8000 " || return 1
  printf '%s' "${env}" | grep -qF " L2_RELAY_ENGINE_HEALTH_PATHS=/health " || return 1
  printf '%s' "${env}" | grep -qF " L2_RELAY_FEED_TOKEN=" || return 1
  printf '%s' "${env}" | grep -qF " L2_RELAY_STARGATE_TOKEN=" || return 1
  if [ "${E2E_FEED_TLS_INSECURE}" = "1" ]; then
    printf '%s' "${env}" | grep -qF " L2_RELAY_FEED_INSECURE=true " || return 1
    ! printf '%s' "${env}" | grep -qF " L2_RELAY_FEED_CA=" || return 1
  else
    printf '%s' "${env}" | grep -qF " L2_RELAY_FEED_CA=/etc/pylon/l2-feed-ca/ca.crt " || return 1
    ! printf '%s' "${env}" | grep -qF " L2_RELAY_FEED_INSECURE=" || return 1
  fi
  production_env_ok "${env}" L2_RELAY_PRODUCTION_CONFIG_CHECK || return 1
  [ "${crb}" = "system:auth-delegator ${POOL_SERVICE_ACCOUNT} ${E2E_MODELS_NAMESPACE} " ]
}

relay_pods() {
  kc -n "${E2E_MODELS_NAMESPACE}" get pods -l "${RELAY_SELECTOR}" \
    -o jsonpath='{range .items[*]}{.metadata.name}{" restarts="}{.status.containerStatuses[0].restartCount}{" hash="}{.metadata.annotations.pylon\.nvidia\.com/transport-spec-hash}{"\n"}{end}' 2>/dev/null || true
}

# same_relay_pods WANT: the relay pod list is still WANT (D-DEP-11: tuning
# never restarts or replaces the relay either).
same_relay_pods() {
  local got
  got="$(relay_pods)"
  LAST_OBSERVED="relay pods: $(printf '%s' "${got}" | tr '\n' ';')"
  [ -n "${got}" ] && [ "${got}" = "$1" ]
}

relay_replicas_are() {
  local spec status
  spec="$(kc -n "${E2E_MODELS_NAMESPACE}" get deployment "${RELAY_DEPLOYMENT}" -o jsonpath='{.spec.replicas}' 2>/dev/null || true)"
  status="$(kc -n "${E2E_MODELS_NAMESPACE}" get deployment "${RELAY_DEPLOYMENT}" -o jsonpath='{.status.replicas}' 2>/dev/null || true)"
  LAST_OBSERVED="relay spec.replicas=${spec:-<unset>} status.replicas=${status:-0}"
  [ "${spec}" = "$1" ] && [ "${status:-0}" = "$1" ]
}

# relay_metric POD: the relay pod's /metrics, through the API server's pod
# proxy (the image is distroless: no shell, no curl).
relay_metric() {
  kc get --raw "/api/v1/namespaces/${E2E_MODELS_NAMESPACE}/pods/$1:8080/proxy/metrics" 2>/dev/null || true
}

# D-DEP-12: every relay pod is a member of a Stargate replica and reads the
# Pylon's accounting feed: l2_relay_stargate_replicas{state="member"} >= 1 and
# l2_relay_proxies{state="fresh"} >= 1, the series the operator reads.
relay_metrics_ok() {
  local pods pod body members fresh n=0 observed=""
  pods="$(kc -n "${E2E_MODELS_NAMESPACE}" get pods -l "${RELAY_SELECTOR}" -o jsonpath='{.items[*].metadata.name}' 2>/dev/null || true)"
  for pod in ${pods}; do
    body="$(relay_metric "${pod}")"
    members="$(printf '%s\n' "${body}" | sed -n 's/^l2_relay_stargate_replicas{[^}]*state="member"[^}]*} *\([0-9][0-9]*\).*/\1/p' | head -n 1)"
    fresh="$(printf '%s\n' "${body}" | sed -n 's/^l2_relay_proxies{[^}]*state="fresh"[^}]*} *\([0-9][0-9]*\).*/\1/p' | head -n 1)"
    observed="${observed}${pod}: member=${members:-?} fresh=${fresh:-?}; "
    n=$((n + 1))
    [ "${members:-0}" -ge 1 ] && [ "${fresh:-0}" -ge 1 ] || { LAST_OBSERVED="${observed}"; return 1; }
  done
  LAST_OBSERVED="${observed}"
  [ "${n}" -ge 2 ]
}

# The feed's ClusterRoleBinding has no owner reference, so its name is a hash
# of <namespace>/<endpoint name> (the operator's FeedClusterRoleBindingName).
feed_binding_name() {
  printf 'pylon-l2-feed-%s' "$(sha256_hex "${E2E_MODELS_NAMESPACE}/${ENDPOINT}" | cut -c1-20)"
}

# D-DEP-13: the finalizer flow deletes it before it releases the finalizer.
# object_gone DESCRIPTION KUBECTL-GET-ARGS...: succeeds only when kubectl itself
# succeeds and returns nothing (--ignore-not-found), so an unreachable API server
# or a forbidden request is not read as "gone".
object_gone() {
  local what="$1" out
  shift
  if ! out="$(kc get "$@" --ignore-not-found -o name 2>&1)"; then
    LAST_OBSERVED="kubectl get failed for ${what}: ${out:0:200}"
    return 1
  fi
  if [ -n "${out}" ]; then
    LAST_OBSERVED="${what} still exists"
    return 1
  fi
  LAST_OBSERVED="${what} not found"
  return 0
}

feed_binding_gone() {
  object_gone "ClusterRoleBinding $(feed_binding_name)" clusterrolebinding "$(feed_binding_name)"
}

relay_deployment_gone() {
  object_gone "deployment ${RELAY_DEPLOYMENT}" -n "${E2E_MODELS_NAMESPACE}" deployment "${RELAY_DEPLOYMENT}"
}

transport_pod() {
  kc -n "${E2E_MODELS_NAMESPACE}" get pods -l "${TRANSPORT_SELECTOR}" \
    -o jsonpath='{range .items[*]}{.metadata.name}{" restarts="}{.status.containerStatuses[0].restartCount}{" hash="}{.metadata.annotations.pylon\.nvidia\.com/transport-spec-hash}{"\n"}{end}' 2>/dev/null || true
}

# same_transport_pod WANT: the transport pod list is still WANT (D-DEP-11:
# tuning never restarts or replaces the pods).
same_transport_pod() {
  local got
  got="$(transport_pod)"
  LAST_OBSERVED="pods: $(printf '%s' "${got}" | tr '\n' ';')"
  [ -n "${got}" ] && [ "${got}" = "$1" ]
}

transport_replicas_are() {
  local spec status
  spec="$(kc -n "${E2E_MODELS_NAMESPACE}" get deployment "${TRANSPORT_DEPLOYMENT}" -o jsonpath='{.spec.replicas}' 2>/dev/null || true)"
  status="$(kc -n "${E2E_MODELS_NAMESPACE}" get deployment "${TRANSPORT_DEPLOYMENT}" -o jsonpath='{.status.replicas}' 2>/dev/null || true)"
  LAST_OBSERVED="spec.replicas=${spec:-<unset>} status.replicas=${status:-0}"
  [ "${spec}" = "$1" ] && [ "${status:-0}" = "$1" ]
}

transport_deployment_gone() {
  if kc -n "${E2E_MODELS_NAMESPACE}" get deployment "${TRANSPORT_DEPLOYMENT}" >/dev/null 2>&1; then
    LAST_OBSERVED="deployment ${TRANSPORT_DEPLOYMENT} still exists"
    return 1
  fi
  LAST_OBSERVED="deployment ${TRANSPORT_DEPLOYMENT} not found"
  return 0
}

# events_with UID REASON TEXT: the number of Events of REASON on the object
# with UID whose message contains TEXT.
events_with() {
  kc -n "${E2E_MODELS_NAMESPACE}" get events --field-selector "involvedObject.uid=$1,reason=$2" \
    -o jsonpath='{range .items[*]}{.message}{"\n"}{end}' 2>/dev/null | grep -cF -- "$3" || true
}

# pool_withdrawn UID TEXT: the operator ended the withdrawal of the endpoint
# with UID because no transport pod was a member any more (Event
# PoolWithdrawn, D-DEP-13), not because the removal bound expired (Event
# PoolWithdrawalTimedOut). TEXT tells the two ends apart: "released the
# finalizer" for a deletion, "scaled the transport" for an in-place
# withdrawal.
pool_withdrawn() {
  local withdrawn timed_out
  withdrawn="$(events_with "$1" PoolWithdrawn "$2")"
  timed_out="$(events_with "$1" PoolWithdrawalTimedOut "$2")"
  LAST_OBSERVED="Events for ${1} with '${2}': PoolWithdrawn=${withdrawn:-0} PoolWithdrawalTimedOut=${timed_out:-0}"
  [ "${withdrawn:-0}" -ge 1 ] && [ "${timed_out:-0}" -eq 0 ]
}

status_generation() {
  kc -n "${E2E_MODELS_NAMESPACE}" get inferenceendpoint "${ENDPOINT}" -o jsonpath='{.status.l2.generation}' 2>/dev/null || true
}

# generation_raised_above GEN: pool.json and status.l2.generation carry the
# same generation, above GEN (D-DEP-03: a pool declared again after an
# in-place withdrawal).
generation_raised_above() {
  local declared status
  declared="$(declaration | sed -n 's/.*"generation":\([0-9][0-9]*\).*/\1/p')"
  status="$(status_generation)"
  LAST_OBSERVED="pool.json generation=${declared:-<none>} status.l2.generation=${status:-<none>} before=$1"
  [ -n "${declared}" ] && [ "${declared}" -gt "$1" ] && [ "${status}" = "${declared}" ]
}

endpoint_gone() {
  ! kc -n "${E2E_MODELS_NAMESPACE}" get inferenceendpoint "${ENDPOINT}" >/dev/null 2>&1
}

# ---------------------------------------------------------------------------
# Gateway checks, through kubectl port-forward and TLS verified against the
# stack CA. The gateway certificate covers 127.0.0.1.

start_port_forward() {
  if [ -n "${PF_PID}" ] && kill -0 "${PF_PID}" 2>/dev/null; then
    return 0
  fi
  kc -n "${E2E_STACK_NAMESPACE}" port-forward --address 127.0.0.1 \
    "svc/${GATEWAY_SERVICE}" "${E2E_GATEWAY_LOCAL_PORT}:${GATEWAY_SERVICE_PORT}" >>"${PF_LOG}" 2>&1 &
  PF_PID=$!
  local i=0
  while [ "${i}" -lt 30 ]; do
    if curl -s -o /dev/null --max-time 2 --cacert "${CA_FILE}" "https://127.0.0.1:${E2E_GATEWAY_LOCAL_PORT}/v1/models"; then
      return 0
    fi
    kill -0 "${PF_PID}" 2>/dev/null || break
    sleep 1
    i=$((i + 1))
  done
  return 1
}

stop_port_forward() {
  if [ -n "${PF_PID}" ]; then
    kill "${PF_PID}" 2>/dev/null || true
    wait "${PF_PID}" 2>/dev/null || true
    PF_PID=""
  fi
  if [ -n "${RPF_PID}" ]; then
    kill "${RPF_PID}" 2>/dev/null || true
    wait "${RPF_PID}" 2>/dev/null || true
    RPF_PID=""
  fi
}

# The router's HTTP listener (8000, plain HTTP, no caller authentication in
# this stack) through its own port-forward.
start_router_port_forward() {
  if [ -n "${RPF_PID}" ] && kill -0 "${RPF_PID}" 2>/dev/null; then
    return 0
  fi
  kc -n "${E2E_STACK_NAMESPACE}" port-forward --address 127.0.0.1 \
    "svc/${ROUTER_SERVICE}" "${E2E_ROUTER_LOCAL_PORT}:8000" >>"${PF_LOG}" 2>&1 &
  RPF_PID=$!
  local i=0
  while [ "${i}" -lt 30 ]; do
    if curl -s -o /dev/null --max-time 2 "http://127.0.0.1:${E2E_ROUTER_LOCAL_PORT}/v1/models"; then
      return 0
    fi
    kill -0 "${RPF_PID}" 2>/dev/null || break
    sleep 1
    i=$((i + 1))
  done
  return 1
}

# router_chat MODEL OUTFILE: a streaming chat completion straight to Stargate,
# scoped with the routing key (X-Routing-Key) and naming the model in X-Model,
# the headers the gateway sets. Prints the HTTP status, 000 on failure.
router_chat() {
  local model="$1" out="$2" code
  start_router_port_forward >/dev/null 2>&1 || true
  code="$(curl -sS -N --max-time 30 -X POST -D "${out}.headers" -o "${out}" -w '%{http_code}' \
    -H 'Content-Type: application/json' -H "X-Routing-Key: ${E2E_ROUTING_KEY}" -H "X-Model: ${model}" \
    -H 'X-Load-Tester-Output-Chunks: 3' \
    --data "$(chat_body "${model}")" \
    "http://127.0.0.1:${E2E_ROUTER_LOCAL_PORT}/v1/chat/completions" 2>>"${E2E_WORK_DIR}/curl.err" || true)"
  printf '%s' "${code:-000}"
}

# The pool serves through Stargate: 200 and a Server-Sent Events stream ending
# in [DONE], from the backend, over the pool's tunnel.
router_chat_stream_ok() {
  local out="${E2E_WORK_DIR}/router-chat.sse" code data done_line
  code="$(router_chat "${MODEL}" "${out}")"
  data="$(grep -c '^data: ' "${out}" 2>/dev/null || true)"
  done_line="$(grep -c '^data: \[DONE\]' "${out}" 2>/dev/null || true)"
  LAST_OBSERVED="HTTP ${code}, ${data:-0} data lines, [DONE]=${done_line:-0}; body: $(head -c 200 "${out}" 2>/dev/null | tr '\n' ' ')"
  [ "${code}" = "200" ] && [ "${data:-0}" -ge 2 ] && [ "${done_line:-0}" -ge 1 ]
}

# Nothing serves the model any more: Stargate refuses with 404 (no pool of the
# model in scope, no_eligible_candidates) or 503 (the pool is there with no
# capacity); any other status (401, 500, 502, no answer) is the router being
# broken, not a refusal.
router_refuses_model() {
  local out="${E2E_WORK_DIR}/router-chat-refused.json" code errcode
  code="$(router_chat "${MODEL}" "${out}")"
  errcode="$(grep -i '^x-stargate-error-code:' "${out}.headers" 2>/dev/null | tr -d '\r' | head -n 1 || true)"
  LAST_OBSERVED="HTTP ${code} ${errcode} $(head -c 200 "${out}" 2>/dev/null | tr '\n' ' ')"
  [ "${code}" = "404" ] || [ "${code}" = "503" ]
}


# gw METHOD PATH OUTFILE [CURL ARGS...]: prints the HTTP status, 000 on
# connection failure. Response headers go to OUTFILE.headers.
gw() {
  local method="$1" path="$2" out="$3"
  shift 3
  start_port_forward >/dev/null 2>&1 || true
  local code
  code="$(curl -sS -N --max-time 30 --cacert "${CA_FILE}" -X "${method}" \
    -D "${out}.headers" -o "${out}" -w '%{http_code}' "$@" \
    "https://127.0.0.1:${E2E_GATEWAY_LOCAL_PORT}${path}" 2>>"${E2E_WORK_DIR}/curl.err" || true)"
  printf '%s' "${code:-000}"
}

compact() {
  tr -d ' \t\r\n' <"$1"
}

models_lists_test_model() {
  local out="${E2E_WORK_DIR}/models.json" code body
  code="$(gw GET /v1/models "${out}")"
  body="$(compact "${out}" 2>/dev/null || true)"
  LAST_OBSERVED="HTTP ${code} ${body:0:300}"
  [ "${code}" = "200" ] && printf '%s' "${body}" | grep -q "\"id\":\"${MODEL}\""
}

models_omit_test_model() {
  local out="${E2E_WORK_DIR}/models.json" code body
  code="$(gw GET /v1/models "${out}")"
  body="$(compact "${out}" 2>/dev/null || true)"
  LAST_OBSERVED="HTTP ${code} ${body:0:300}"
  [ "${code}" = "200" ] && ! printf '%s' "${body}" | grep -q "\"id\":\"${MODEL}\""
}

registry_lists_test_model() {
  local out="${E2E_WORK_DIR}/registry.json" code body
  code="$(gw GET /v1/registry "${out}")"
  body="$(compact "${out}" 2>/dev/null || true)"
  LAST_OBSERVED="HTTP ${code} ${body:0:300}"
  [ "${code}" = "200" ] || return 1
  printf '%s' "${body}" | grep -q "\"model\":\"${MODEL}\"" || return 1
  # Projected pools register under their pool ID, <cluster>/<namespace>/<service account>.
  printf '%s' "${body}" | grep -Eq "\"clusterId\":\"${E2E_CLUSTER_ID}(/${E2E_MODELS_NAMESPACE}/${POOL_SERVICE_ACCOUNT})?\"" || return 1
  printf '%s' "${body}" | grep -Eq '"inferenceServers":1[,}]'
}

chat_body() {
  printf '{"model":"%s","messages":[{"role":"user","content":"hi"}],"stream":true}' "$1"
}

chat_stream_ok() {
  local out="${E2E_WORK_DIR}/chat.sse" code data done_line ctype
  code="$(gw POST /v1/chat/completions "${out}" \
    -H @"${AUTH_HEADER_FILE}" \
    -H 'Content-Type: application/json' \
    -H 'X-Load-Tester-Output-Chunks: 3' \
    --data "$(chat_body "${MODEL}")")"
  data="$(grep -c '^data: ' "${out}" 2>/dev/null || true)"
  done_line="$(grep -c '^data: \[DONE\]' "${out}" 2>/dev/null || true)"
  ctype="$(grep -i '^content-type:' "${out}.headers" 2>/dev/null | tr -d '\r' | head -n 1 || true)"
  LAST_OBSERVED="HTTP ${code}, ${data:-0} data lines, [DONE]=${done_line:-0}, ${ctype:-no content-type}; body: $(head -c 200 "${out}" 2>/dev/null | tr '\n' ' ')"
  [ "${code}" = "200" ] && [ "${data:-0}" -ge 2 ] && [ "${done_line:-0}" -ge 1 ] \
    && printf '%s' "${ctype}" | grep -qi 'text/event-stream'
}

chat_without_key_is_401() {
  local out="${E2E_WORK_DIR}/chat-nokey.json" code
  code="$(gw POST /v1/chat/completions "${out}" \
    -H 'Content-Type: application/json' \
    --data "$(chat_body "${MODEL}")")"
  LAST_OBSERVED="HTTP ${code} $(head -c 200 "${out}" 2>/dev/null | tr '\n' ' ')"
  [ "${code}" = "401" ]
}

embeddings_is_403() {
  local out="${E2E_WORK_DIR}/embeddings.json" code
  code="$(gw POST /v1/embeddings "${out}" \
    -H @"${AUTH_HEADER_FILE}" \
    -H 'Content-Type: application/json' \
    --data "{\"model\":\"${MODEL}\",\"input\":\"hi\"}")"
  LAST_OBSERVED="HTTP ${code} $(head -c 200 "${out}" 2>/dev/null | tr '\n' ' ')"
  [ "${code}" = "403" ]
}

# ---------------------------------------------------------------------------
# Diagnostics and summary

# Strips ANSI color codes from the router and Pylon logs.
decolor() {
  sed $'s/\033\\[[0-9;]*m//g'
}

dump_diagnostics() {
  ensure_context
  section "InferenceEndpoint ${E2E_MODELS_NAMESPACE}/${ENDPOINT}"
  kc -n "${E2E_MODELS_NAMESPACE}" get inferenceendpoint "${ENDPOINT}" -o yaml 2>&1 || true
  section "Pool declaration ${E2E_MODELS_NAMESPACE}/${DECLARATION_CONFIGMAP}"
  declaration
  printf '\n'
  section "Pods"
  kc get pods -n "${E2E_STACK_NAMESPACE}" -o wide 2>&1 || true
  kc get pods -n "${E2E_OPERATOR_NAMESPACE}" -o wide 2>&1 || true
  kc get pods -n "${E2E_MODELS_NAMESPACE}" -o wide 2>&1 || true
  section "Events in ${E2E_MODELS_NAMESPACE} (last 30)"
  kc -n "${E2E_MODELS_NAMESPACE}" get events --sort-by=.lastTimestamp 2>&1 | tail -n 30 || true
  section "Operator logs (tail 100)"
  kc -n "${E2E_OPERATOR_NAMESPACE}" logs -l "${OPERATOR_SELECTOR}" --tail=100 --all-containers 2>&1 | decolor || true
  section "Pylon logs (tail 100)"
  kc -n "${E2E_MODELS_NAMESPACE}" logs -l "${TRANSPORT_SELECTOR}" --tail=100 --all-containers --prefix 2>&1 | decolor || true
  section "Relay logs (tail 100)"
  kc -n "${E2E_MODELS_NAMESPACE}" logs -l "${RELAY_SELECTOR}" --tail=100 --all-containers --prefix 2>&1 | decolor || true
  section "Router logs (tail 100)"
  kc -n "${E2E_STACK_NAMESPACE}" logs "deployment/${ROUTER_DEPLOYMENT}" --tail=100 --all-containers 2>&1 | decolor || true
  section "Gateway logs (tail 100)"
  kc -n "${E2E_STACK_NAMESPACE}" logs "deployment/${GATEWAY_DEPLOYMENT}" --tail=100 --all-containers 2>&1 | decolor || true
}

print_summary() {
  local r GATEWAY_SKIP_NOTE=""
  if [ -n "${GATEWAY_SKIP_REASON}" ]; then
    GATEWAY_SKIP_NOTE="; GATEWAY CHECKS SKIPPED"
  fi
  section "SUMMARY"
  for r in ${RESULTS[@]+"${RESULTS[@]}"}; do
    printf '%s\n' "${r}"
  done
  printf -- '---------------------------------------------\n'
  if [ "${FAIL_COUNT}" -eq 0 ] && [ "${ABORTED}" -eq 0 ]; then
    printf 'RESULT: PASS (%d passed, %d failed, %d skipped%s)\n' "${PASS_COUNT}" "${FAIL_COUNT}" "${SKIP_COUNT}" "${GATEWAY_SKIP_NOTE}"
  else
    printf 'RESULT: FAIL (%d passed, %d failed, %d skipped%s)\n' "${PASS_COUNT}" "${FAIL_COUNT}" "${SKIP_COUNT}" "${GATEWAY_SKIP_NOTE}"
  fi
  if [ -n "${GATEWAY_SKIP_REASON}" ]; then
    printf 'NOTE: the gateway checks did NOT run (%s): API-key authentication, /v1/models, /v1/registry, 401 and 403 are untested. Only the router data path was.\n' "${GATEWAY_SKIP_REASON}"
  fi
}

# Remaining step names, recorded as skipped when a required step fails.
REMAINING_STEPS=""

abort() {
  ABORTED=1
  local s
  local IFS='|'
  for s in ${REMAINING_STEPS}; do
    [ -n "${s}" ] && skip "${s}"
  done
  dump_diagnostics
  print_summary
  exit 1
}

# step NAME: marks NAME as done in REMAINING_STEPS.
step_done() {
  REMAINING_STEPS="${REMAINING_STEPS#*|}"
}

on_exit() {
  stop_port_forward
}
trap on_exit EXIT

# ---------------------------------------------------------------------------
# Phases

preflight() {
  local tool
  for tool in kubectl helm curl; do
    command -v "${tool}" >/dev/null 2>&1 || die "${tool} is required"
  done
  if ! command -v openssl >/dev/null 2>&1 && [ ! -r /dev/urandom ]; then
    die "openssl or /dev/urandom is required"
  fi
  [ -f "${STACK_CHART}/Chart.yaml" ] \
    || die "no llm-gateway-stack chart at ${STACK_CHART}: this checkout does not carry it; set E2E_STACK_CHART to a copy"
  ensure_context
  mkdir -p "${E2E_WORK_DIR}"
  chmod 700 "${E2E_WORK_DIR}"
  : >"${PF_LOG}"
  : >"${E2E_WORK_DIR}/curl.err"
  log "context ${E2E_KUBE_CONTEXT}, work dir ${E2E_WORK_DIR}"
  kc get nodes >/dev/null || die "cannot reach the cluster of context ${E2E_KUBE_CONTEXT}"
  pass "kube context is ${E2E_KUBE_CONTEXT}"
}

# A re-run reuses the stack's worker token and the API key of the work
# directory: a new token or key reaches the router and gateway only after the
# kubelet refreshes their Secret volumes, which can take a minute or more.
# E2E_ROTATE_CREDENTIALS=1 generates new ones anyway. The worker token is only
# the stack chart's legacy registration credential: L2 pools authenticate
# with projected service account tokens and never see it.
generate_credentials() {
  ensure_context
  CLUSTER_TOKEN=""
  API_KEY=""
  if [ "${E2E_ROTATE_CREDENTIALS}" != "1" ]; then
    if [ -s "${CLUSTER_TOKEN_FILE}" ]; then
      CLUSTER_TOKEN="$(cat "${CLUSTER_TOKEN_FILE}")"
    fi
    if [ -s "${API_KEY_FILE}" ]; then
      API_KEY="$(cat "${API_KEY_FILE}")"
    fi
  fi
  if [ -n "${CLUSTER_TOKEN}" ]; then
    log "reusing the worker token in ${CLUSTER_TOKEN_FILE}"
  else
    CLUSTER_TOKEN="$(random_hex 24)"
    log "generated a cluster token"
  fi
  if [ -n "${API_KEY}" ]; then
    log "reusing the API key in ${API_KEY_FILE}"
  else
    API_KEY="$(random_hex 32)"
    log "generated an API key; it is in ${API_KEY_FILE}"
  fi
  CLUSTER_TOKEN_SHA256="$(sha256_hex "${CLUSTER_TOKEN}")"
  API_KEY_SHA256="$(sha256_hex "${API_KEY}")"
  (
    umask 077
    printf '%s' "${API_KEY}" >"${API_KEY_FILE}"
    printf '%s' "${CLUSTER_TOKEN}" >"${CLUSTER_TOKEN_FILE}"
    printf 'Authorization: Bearer %s\n' "${API_KEY}" >"${AUTH_HEADER_FILE}"
  )
}

create_namespaces() {
  ensure_context
  local ns
  for ns in "${E2E_STACK_NAMESPACE}" "${E2E_OPERATOR_NAMESPACE}" "${E2E_MODELS_NAMESPACE}"; do
    kc create namespace "${ns}" --dry-run=client -o yaml | kc apply -f - >/dev/null
  done
  set_routing_key "${E2E_ROUTING_KEY}"
  pass "namespaces ${E2E_STACK_NAMESPACE}, ${E2E_OPERATOR_NAMESPACE}, ${E2E_MODELS_NAMESPACE} (routing key ${E2E_ROUTING_KEY})"
}

# set_routing_key KEY: the platform's routing key label on the models
# namespace (D-DEP-08); an empty KEY removes it.
set_routing_key() {
  ensure_context
  if [ -n "$1" ]; then
    kc label namespace "${E2E_MODELS_NAMESPACE}" "${ROUTING_KEY_LABEL}=$1" --overwrite >/dev/null
  else
    kc label namespace "${E2E_MODELS_NAMESPACE}" "${ROUTING_KEY_LABEL}-" >/dev/null
  fi
}

reset_endpoint() {
  ensure_context
  if kc get crd inferenceendpoints.pylon.nvidia.com >/dev/null 2>&1 \
    && kc -n "${E2E_MODELS_NAMESPACE}" get inferenceendpoint "${ENDPOINT}" >/dev/null 2>&1; then
    log "deleting the InferenceEndpoint left by a previous run"
    # The pool finalizer holds the deletion until the pool left L2 (at most
    # the operator's removal timeout, 2 minutes by default).
    kc -n "${E2E_MODELS_NAMESPACE}" delete inferenceendpoint "${ENDPOINT}" --wait=true --timeout=180s >/dev/null
    poll 60 transport_deployment_gone || true
  fi
}

install_stack() {
  ensure_context
  local values="${E2E_WORK_DIR}/llm-gateway-stack-values.yaml"
  cat >"${values}" <<EOF
clusterId: ${E2E_CLUSTER_ID}
clusterCredential:
  sha256Hashes:
    - sha256:${CLUSTER_TOKEN_SHA256}
apiKeys:
  - id: e2e
    sha256: ${API_KEY_SHA256}
llm-request-router:
  llmRequestRouter:
    replicaCount: 1
    image:
      registry: ${E2E_IMAGE_REGISTRY}
      repository: ${E2E_ROUTER_REPOSITORY}
      tag: ${E2E_IMAGE_TAG}
      pullPolicy: IfNotPresent
llm-api-gateway:
  llmApiGateway:
    replicaCount: 1
    image:
      registry: ${E2E_IMAGE_REGISTRY}
      repository: ${E2E_GATEWAY_REPOSITORY}
      tag: ${E2E_IMAGE_TAG}
      pullPolicy: IfNotPresent
    olric:
      env: local
EOF
  log "helm dependency build ${STACK_CHART}"
  helm dependency build --skip-refresh "${STACK_CHART}" >/dev/null
  log "helm upgrade --install ${STACK_RELEASE} (namespace ${E2E_STACK_NAMESPACE})"
  if ! hm upgrade --install "${STACK_RELEASE}" "${STACK_CHART}" \
    --namespace "${E2E_STACK_NAMESPACE}" --values "${values}" \
    --wait --timeout "${E2E_HELM_TIMEOUT}" >"${E2E_WORK_DIR}/helm-stack.log" 2>&1; then
    cat "${E2E_WORK_DIR}/helm-stack.log"
    fail "helm install ${STACK_RELEASE}"
    return 1
  fi
  pass "helm install ${STACK_RELEASE}"
}

# D-SEC-04, D-SEC-05: Stargate trusts this cluster's service account issuer
# and the pool's identity. The registry pins the cluster's JWKS (the issuer
# URL does not resolve from Stargate) and lists, for the models namespace, the
# model, the routing key and two identities: the Pylons' service account with
# the serve right only, and the relay's with the publish right only, which
# names the pool it publishes for (publishes_for; docs/pool-authentication.md
# in the Stargate tree). The router chart
# has no value for the registry, so its Deployment is patched to mount it and
# set STARGATE_ISSUER_REGISTRY_PATH. E2E_CONFIGURE_ISSUER_REGISTRY=0 leaves
# Stargate alone, for a stack that already trusts the cluster.
configure_issuer_registry() {
  ensure_context
  if [ "${E2E_CONFIGURE_ISSUER_REGISTRY}" != "1" ]; then
    log "E2E_CONFIGURE_ISSUER_REGISTRY=0: Stargate's issuer registry is left as is"
    return 0
  fi
  local registry="${E2E_WORK_DIR}/issuer-registry.json" oidc issuer jwks container
  oidc="$(kc get --raw /.well-known/openid-configuration 2>/dev/null || true)"
  issuer="$(printf '%s' "${oidc}" | sed -n 's/.*"issuer":"\([^"]*\)".*/\1/p')"
  jwks="$(kc get --raw /openid/v1/jwks 2>/dev/null || true)"
  if [ -z "${issuer}" ] || ! printf '%s' "${jwks}" | grep -q '"keys"'; then
    fail "read the cluster's service account issuer and JWKS" "issuer='${issuer}'"
    return 1
  fi
  cat >"${registry}" <<EOF
{"version": 1, "clusters": [{
  "cluster_id": "${E2E_CLUSTER_ID}",
  "region": "${E2E_REGION}",
  "issuer": "${issuer}",
  "jwks": {"pinned": ${jwks}},
  "namespaces": [{
    "name": "${E2E_MODELS_NAMESPACE}",
    "models": ["${MODEL}"],
    "routing_keys": ["${E2E_ROUTING_KEY}"],
    "identities": [
      {"service_account": "${POOL_SERVICE_ACCOUNT}", "rights": ["serve"]},
      {"service_account": "${RELAY_SERVICE_ACCOUNT}", "rights": ["publish"], "publishes_for": "${POOL_SERVICE_ACCOUNT}"}
    ]
  }]
}]}
EOF
  kc -n "${E2E_STACK_NAMESPACE}" create configmap "${ISSUER_REGISTRY_CONFIGMAP}" --from-file=registry.json="${registry}" \
    --dry-run=client -o yaml | kc apply -f - >/dev/null
  container="$(kc -n "${E2E_STACK_NAMESPACE}" get deployment "${ROUTER_DEPLOYMENT}" -o jsonpath='{.spec.template.spec.containers[0].name}')"
  # A strategic merge patch merges volumes and env by name and mounts by
  # path, so a re-run changes nothing.
  kc -n "${E2E_STACK_NAMESPACE}" patch deployment "${ROUTER_DEPLOYMENT}" --type=strategic -p "{
    \"spec\": {\"template\": {\"spec\": {
      \"volumes\": [{\"name\": \"${ISSUER_REGISTRY_CONFIGMAP}\", \"configMap\": {\"name\": \"${ISSUER_REGISTRY_CONFIGMAP}\"}}],
      \"containers\": [{\"name\": \"${container}\",
        \"env\": [{\"name\": \"STARGATE_ISSUER_REGISTRY_PATH\", \"value\": \"${ISSUER_REGISTRY_MOUNT}/registry.json\"}],
        \"volumeMounts\": [{\"name\": \"${ISSUER_REGISTRY_CONFIGMAP}\", \"mountPath\": \"${ISSUER_REGISTRY_MOUNT}\", \"readOnly\": true}]}]
    }}}}" >/dev/null
  if ! kc -n "${E2E_STACK_NAMESPACE}" rollout status "deployment/${ROUTER_DEPLOYMENT}" --timeout="${E2E_TIMEOUT}s" >/dev/null; then
    fail "Stargate rolled out with the issuer registry"
    return 1
  fi
  pass "Stargate trusts issuer ${issuer} as cluster ${E2E_CLUSTER_ID}, pool ${E2E_CLUSTER_ID}/${E2E_MODELS_NAMESPACE}/${POOL_SERVICE_ACCOUNT} (serve), published by ${RELAY_SERVICE_ACCOUNT}"
}

copy_trust_bundle() {
  ensure_context
  kc -n "${E2E_STACK_NAMESPACE}" get configmap "${CA_CONFIGMAP}" -o 'jsonpath={.data.ca\.crt}' >"${CA_FILE}"
  if ! grep -q 'BEGIN CERTIFICATE' "${CA_FILE}"; then
    fail "CA ConfigMap ${E2E_STACK_NAMESPACE}/${CA_CONFIGMAP} has a certificate in ca.crt"
    return 1
  fi
  kc -n "${E2E_OPERATOR_NAMESPACE}" create configmap "${L2_CA_CONFIGMAP}" --from-file=ca.crt="${CA_FILE}" \
    --dry-run=client -o yaml | kc apply -f - >/dev/null
  pass "stack CA copied to ${E2E_OPERATOR_NAMESPACE}/${L2_CA_CONFIGMAP}, the operator's L2 CA"
}

# D-PXY-15: the feed certificate is a prerequisite the platform provides. This
# creates a CA, the ConfigMap the operator replicates next to every pool (the
# relay verifies the Pylons' feed certificates with it), and the Secret
# pylon-<endpoint>-l2-feed-tls in the models namespace: a certificate for the
# Pylon Service's DNS name, signed by that CA. It must exist before the
# endpoint, or the operator refuses the new pool (FeedCertificateMissing).
# E2E_FEED_TLS_INSECURE=1 skips the CA (the relay does not verify), but the
# Secret is still needed: Pylon serves the feed with it.
create_feed_certificate() {
  ensure_context
  command -v openssl >/dev/null 2>&1 || { fail "openssl is needed to create the feed certificate"; return 1; }
  local dir="${E2E_WORK_DIR}/feed" name="${POOL_SERVICE}.${E2E_MODELS_NAMESPACE}.svc"
  rm -rf "${dir}"
  mkdir -p "${dir}"
  (
    umask 077
    openssl req -x509 -newkey rsa:2048 -nodes -days 7 -subj "/CN=pylon-operator-e2e-feed-ca" \
      -keyout "${dir}/ca.key" -out "${dir}/ca.crt" >/dev/null 2>&1
    openssl req -newkey rsa:2048 -nodes -subj "/CN=${name}" -keyout "${dir}/tls.key" -out "${dir}/tls.csr" >/dev/null 2>&1
    printf 'subjectAltName=DNS:%s\nextendedKeyUsage=serverAuth\n' "${name}" >"${dir}/ext.cnf"
    openssl x509 -req -in "${dir}/tls.csr" -CA "${dir}/ca.crt" -CAkey "${dir}/ca.key" -CAcreateserial \
      -days 7 -extfile "${dir}/ext.cnf" -out "${dir}/tls.crt" >/dev/null 2>&1
  ) || { fail "create the feed CA and certificate"; return 1; }
  kc -n "${E2E_OPERATOR_NAMESPACE}" create configmap "${FEED_CA_CONFIGMAP}" --from-file=ca.crt="${dir}/ca.crt" \
    --dry-run=client -o yaml | kc apply -f - >/dev/null
  kc -n "${E2E_MODELS_NAMESPACE}" create secret tls "${FEED_SECRET}" --cert="${dir}/tls.crt" --key="${dir}/tls.key" \
    --dry-run=client -o yaml | kc apply -f - >/dev/null
  pass "feed CA in ${E2E_OPERATOR_NAMESPACE}/${FEED_CA_CONFIGMAP}, certificate for ${name} in Secret ${E2E_MODELS_NAMESPACE}/${FEED_SECRET}"
}

# yaml_list A,B,...: a YAML flow list of the comma-separated values.
yaml_list() {
  local out="" item
  local IFS=','
  for item in $1; do
    [ -n "${item}" ] && out="${out}${out:+, }\"${item}\""
  done
  printf '[%s]' "${out}"
}

install_operator() {
  ensure_context
  local values="${E2E_WORK_DIR}/pylon-operator-values.yaml"
  local insecure=false ca="${L2_CA_CONFIGMAP}" seeds="" seed="${E2E_L2_DISCOVERY_SEED}" server_name="${E2E_L2_TLS_SERVER_NAME}"
  local feed_insecure=false feed_ca="${FEED_CA_CONFIGMAP}" production
  production="$(production_config_check)"
  if [ "${E2E_L2_TLS_INSECURE}" = "1" ]; then
    insecure=true
    ca=""
  fi
  if [ "${E2E_FEED_TLS_INSECURE}" = "1" ]; then
    feed_insecure=true
    feed_ca=""
  fi
  if [ -z "${seed}" ]; then
    seeds="${E2E_L2_SEEDS}"
  else
    server_name=""
  fi
  cat >"${values}" <<EOF
image:
  repository: ${E2E_IMAGE_REGISTRY}/${E2E_OPERATOR_REPOSITORY}
  tag: ${E2E_IMAGE_TAG}
  pullPolicy: IfNotPresent
clusterId: ${E2E_CLUSTER_ID}
pylon:
  image:
    repository: ${E2E_IMAGE_REGISTRY}/${E2E_PYLON_REPOSITORY}
    tag: ${E2E_IMAGE_TAG}
    pullPolicy: IfNotPresent
watchNamespaces:
  - ${E2E_MODELS_NAMESPACE}
transport:
  replicas: 1
l2:
  discoverySeed: "${seed}"
  seeds: $(yaml_list "${seeds}")
  tlsServerName: "${server_name}"
  tlsInsecure: ${insecure}
  caConfigMap: "${ca}"
  feedTLSInsecure: ${feed_insecure}
  feedCAConfigMap: "${feed_ca}"
  productionConfigCheck: ${production}
  allowedFeatures: [kv_aware_selection]
  removalTimeout: ${REMOVAL_TIMEOUT_SECONDS}s
scrapeInterval: 3s
EOF
  log "helm upgrade --install ${OPERATOR_RELEASE} (namespace ${E2E_OPERATOR_NAMESPACE}), L2 seed ${seed:-${seeds}}, tlsInsecure=${insecure}, feedTLSInsecure=${feed_insecure}, productionConfigCheck=${production}"
  if ! hm upgrade --install "${OPERATOR_RELEASE}" "${OPERATOR_CHART}" \
    --namespace "${E2E_OPERATOR_NAMESPACE}" --values "${values}" \
    --wait --timeout "${E2E_HELM_TIMEOUT}" >"${E2E_WORK_DIR}/helm-operator.log" 2>&1; then
    cat "${E2E_WORK_DIR}/helm-operator.log"
    fail "helm install ${OPERATOR_RELEASE}"
    return 1
  fi
  pass "helm install ${OPERATOR_RELEASE}"
}

deploy_backend() {
  ensure_context
  kc -n "${E2E_MODELS_NAMESPACE}" apply -f "${MANIFESTS}/sample-backend.yaml" >/dev/null
  if ! kc -n "${E2E_MODELS_NAMESPACE}" rollout status "deployment/${SAMPLE_DEPLOYMENT}" --timeout="${E2E_TIMEOUT}s" >/dev/null; then
    fail "sample backend ready"
    return 1
  fi
  pass "sample backend ready"
}

apply_endpoint() {
  ensure_context
  kc -n "${E2E_MODELS_NAMESPACE}" apply -f "${MANIFESTS}/inference-endpoint.yaml" >/dev/null
  pass "InferenceEndpoint ${E2E_MODELS_NAMESPACE}/${ENDPOINT} applied"
}

scale_backend() {
  ensure_context
  kc -n "${E2E_MODELS_NAMESPACE}" scale "deployment/${SAMPLE_DEPLOYMENT}" --replicas="$1" >/dev/null
}

patch_weight() {
  ensure_context
  kc -n "${E2E_MODELS_NAMESPACE}" patch inferenceendpoint "${ENDPOINT}" --type=merge \
    -p "{\"spec\":{\"l2\":{\"weight\":$1}}}" >/dev/null
}

patch_model_name() {
  ensure_context
  kc -n "${E2E_MODELS_NAMESPACE}" patch inferenceendpoint "${ENDPOINT}" --type=merge \
    -p "{\"spec\":{\"modelName\":\"$1\"}}" >/dev/null
}

cleanup() {
  ensure_context
  section "Cleanup (E2E_CLEANUP=1)"
  kc -n "${E2E_MODELS_NAMESPACE}" delete inferenceendpoint "${ENDPOINT}" --ignore-not-found --wait=true --timeout=180s || true
  # The finalizer flow deletes the feed's ClusterRoleBinding; a leftover (the
  # finalizer removed by hand) is inert, but is removed here.
  kc delete clusterrolebinding "$(feed_binding_name)" --ignore-not-found || true
  hm uninstall "${OPERATOR_RELEASE}" --namespace "${E2E_OPERATOR_NAMESPACE}" --wait || true
  hm uninstall "${STACK_RELEASE}" --namespace "${E2E_STACK_NAMESPACE}" --wait || true
  kc delete namespace "${E2E_MODELS_NAMESPACE}" "${E2E_OPERATOR_NAMESPACE}" "${E2E_STACK_NAMESPACE}" --ignore-not-found --wait=true --timeout=120s || true
  rm -f "${CLUSTER_TOKEN_FILE}"
  rm -rf "${E2E_WORK_DIR}/feed"
  # The CRD carries helm.sh/resource-policy: keep, so uninstall leaves it.
  kc delete crd inferenceendpoints.pylon.nvidia.com --ignore-not-found || true
}

# E2E_DEPLOY_ONLY=1: how to reach the gateway that stays installed. The key
# is referenced through the header file, never printed.
print_access() {
  section "Deployed"
  cat <<EOF
InferenceEndpoint ${E2E_MODELS_NAMESPACE}/${ENDPOINT} is an L2 pool, routable, and everything stays installed.
The gateway checks and the failure paths did not run; run the full test without E2E_DEPLOY_ONLY.

Port-forward the gateway in another terminal:

  kubectl --context ${E2E_KUBE_CONTEXT} -n ${E2E_STACK_NAMESPACE} port-forward svc/${GATEWAY_SERVICE} ${E2E_GATEWAY_LOCAL_PORT}:${GATEWAY_SERVICE_PORT}

Then call it with the CA and the API key in ${E2E_WORK_DIR}:

  curl --cacert "${CA_FILE}" https://127.0.0.1:${E2E_GATEWAY_LOCAL_PORT}/v1/models
  curl --cacert "${CA_FILE}" https://127.0.0.1:${E2E_GATEWAY_LOCAL_PORT}/v1/registry
  curl -N --cacert "${CA_FILE}" https://127.0.0.1:${E2E_GATEWAY_LOCAL_PORT}/v1/chat/completions \\
    -H @"${AUTH_HEADER_FILE}" -H 'Content-Type: application/json' \\
    -d '{"model": "${MODEL}", "messages": [{"role": "user", "content": "hi"}], "stream": true}'
EOF
}

# ---------------------------------------------------------------------------
# Main

main() {
  local T="${E2E_TIMEOUT}"
  case "${E2E_GATEWAY_CHECKS}" in
    0 | 1) ;;
    *) die "E2E_GATEWAY_CHECKS must be 0 or 1, not '${E2E_GATEWAY_CHECKS}'" ;;
  esac
  if [ "${E2E_DEPLOY_ONLY}" = "1" ]; then
    if [ "${E2E_CLEANUP}" = "1" ]; then
      die "E2E_DEPLOY_ONLY=1 leaves everything installed and cannot be combined with E2E_CLEANUP=1"
    fi
    log "E2E_DEPLOY_ONLY=1: stopping once the InferenceEndpoint is routable"
    REMAINING_STEPS="setup|steady state conditions|pool objects and status|printer columns|"
  else
    REMAINING_STEPS="setup|steady state conditions|pool objects and status|printer columns|router checks|gateway checks|tuning without restart|backend scaled to zero|backend restored|model name mismatch|model name restored|routing key removed|routing key restored|endpoint deleted|"
  fi

  section "Setup"
  preflight
  generate_credentials
  create_namespaces
  reset_endpoint
  install_stack || abort
  configure_issuer_registry || abort
  copy_trust_bundle || abort
  create_feed_certificate || abort
  install_operator || abort
  deploy_backend || abort
  apply_endpoint
  step_done

  section "Steady state"
  expect "Ready=True/HealthProbeSucceeded" "${T}" conditions_are Ready=True/HealthProbeSucceeded || abort
  expect "L2Accepted=True/Accepted" "${T}" conditions_are L2Accepted=True/Accepted || abort
  expect "L2Routable=True/Member" "${T}" conditions_are L2Routable=True/Member || abort
  expect "L2Coverage=True/AllStargates" "${T}" conditions_are L2Coverage=True/AllStargates || true
  step_done
  expect "ServiceAccount, projected token, declaration mount, finalizer and generation" "${T}" pool_objects_ok || true
  expect "Pylon: pod UID as replica ID, feed settings, 4434/UDP, feed certificate Secret" "${T}" pylon_feed_ok || true
  expect "relay: 2 replicas of pylon-relay, its ServiceAccount and Role, the Pylon Service, the feed's ClusterRoleBinding" "${T}" relay_objects_ok || true
  expect "relay pods: member of a Stargate replica and reading the Pylon's feed (l2_relay_*)" "${T}" relay_metrics_ok || true
  expect "pool.json declares openai_http, the routing key and the model" "${T}" \
    declaration_has '"backend_kind":"openai_http"' "\"routing_key\":\"${E2E_ROUTING_KEY}\"" "\"models\":[{\"name\":\"${MODEL}\"}]" \
    '"features":["kv_aware_selection"]' '"weight":100' || true
  expect "status.l2.stargates >= 1" "${T}" stargates_at_least 1 || true
  # D-DEP-12: status.l2.replicas lists the relay pods (membership is the relay's).
  expect "status.l2.replicas has one entry per relay pod" "${T}" replicas_count_is 2 || true
  expect "observedGeneration matches generation" "${T}" spec_observed || true
  step_done
  expect "kubectl get inferenceendpoints shows the printer columns" "${T}" printer_columns_ok || true
  kc -n "${E2E_MODELS_NAMESPACE}" get inferenceendpoints || true
  step_done

  if [ "${E2E_DEPLOY_ONLY}" = "1" ]; then
    if [ "${FAIL_COUNT}" -gt 0 ]; then
      dump_diagnostics
    fi
    print_access
    print_summary
    [ "${FAIL_COUNT}" -eq 0 ]
    return
  fi

  section "Data path through the router"
  ensure_context
  if ! start_router_port_forward; then
    fail "port-forward to svc/${ROUTER_SERVICE}" "$(tail -n 5 "${PF_LOG}" | tr '\n' ' ')"
    abort
  fi
  pass "port-forward to svc/${ROUTER_SERVICE} on 127.0.0.1:${E2E_ROUTER_LOCAL_PORT}"
  expect "router: POST /v1/chat/completions with the routing key streams SSE (200), through the pool to the backend" \
    "${T}" router_chat_stream_ok || true
  log "router chat stream: ${LAST_OBSERVED}"
  step_done

  section "Gateway"
  ensure_context
  if [ "${E2E_GATEWAY_CHECKS}" = "1" ]; then
    if ! start_port_forward; then
      fail "port-forward to svc/${GATEWAY_SERVICE}" "$(tail -n 5 "${PF_LOG}" | tr '\n' ' ')"
      abort
    fi
    pass "port-forward to svc/${GATEWAY_SERVICE} on 127.0.0.1:${E2E_GATEWAY_LOCAL_PORT}"
    expect "GET /v1/models lists ${MODEL}" "${T}" models_lists_test_model || true
    expect "GET /v1/registry lists ${MODEL} with inferenceServers 1" "${T}" registry_lists_test_model || true
    expect "POST /v1/chat/completions with key streams SSE (200)" "${T}" chat_stream_ok || true
    log "chat stream: ${LAST_OBSERVED}"
    expect "POST /v1/chat/completions without key is 401" 30 chat_without_key_is_401 || true
    expect "POST /v1/embeddings with key is 403" 30 embeddings_is_403 || true
  else
    GATEWAY_SKIP_REASON="E2E_GATEWAY_CHECKS=0"
    log "SKIP  the gateway checks (${GATEWAY_SKIP_REASON}): the stack's gateway is not exercised, only the router data path"
    skip "gateway checks (${GATEWAY_SKIP_REASON}): /v1/models, /v1/registry, chat with and without key, embeddings"
  fi
  step_done

  section "Tuning without restart (D-DEP-11)"
  local pods
  local relays
  pods="$(transport_pod)"
  relays="$(relay_pods)"
  log "transport pods before tuning: $(printf '%s' "${pods}" | tr '\n' ';')"
  log "relay pods before tuning: $(printf '%s' "${relays}" | tr '\n' ';')"
  patch_weight 50
  expect "spec.l2.weight 50 reaches pool.json" "${T}" declaration_has '"weight":50' || true
  hold "weight 50: the transport pod is neither restarted nor replaced" 20 same_transport_pod "${pods}" || true
  hold "weight 50: the relay pods are neither restarted nor replaced" 10 same_relay_pods "${relays}" || true
  hold "weight 50: L2Routable stays True/Member" 10 conditions_are L2Routable=True/Member || true
  patch_weight 100
  expect "spec.l2.weight 100 reaches pool.json" "${T}" declaration_has '"weight":100' || true
  step_done

  section "Failure path: backend scaled to zero"
  scale_backend 0
  expect "backend at 0: Ready=False/NoReadyEndpoints" "${T}" conditions_are Ready=False/NoReadyEndpoints || true
  hold "backend at 0: L2Routable stays True/Member" 20 conditions_are L2Routable=True/Member || true
  log "backend at 0: $(conditions_are Ready= L2Accepted= L2Routable= L2Coverage= || true; printf '%s' "${LAST_OBSERVED}")"
  step_done
  scale_backend 1
  expect "backend restored: Ready=True/HealthProbeSucceeded" "${T}" conditions_are Ready=True/HealthProbeSucceeded || true
  expect "backend restored: L2Routable=True, L2Coverage=True" "${T}" \
    conditions_are L2Routable=True/Member L2Coverage=True/AllStargates || true
  step_done

  section "Failure path: model name mismatch"
  patch_model_name "${WRONG_MODEL}"
  expect "modelName ${WRONG_MODEL}: Ready=False/ModelNameMismatch" "${T}" conditions_are Ready=False/ModelNameMismatch || true
  expect "modelName ${WRONG_MODEL}: transport Deployment at 0 replicas" "${T}" transport_replicas_are 0 || true
  expect "modelName ${WRONG_MODEL}: relay Deployment at 0 replicas" "${T}" relay_replicas_are 0 || true
  expect "modelName ${WRONG_MODEL}: L2Routable False/ScaledToZero" "${T}" \
    conditions_are L2Routable=False/ScaledToZero L2Coverage=False/NotRoutable || true
  step_done
  patch_model_name "${MODEL}"
  expect "modelName restored: Ready=True/HealthProbeSucceeded" "${T}" conditions_are Ready=True/HealthProbeSucceeded || true
  expect "modelName restored: transport Deployment at 1 replica" "${T}" transport_replicas_are 1 || true
  expect "modelName restored: relay Deployment at 2 replicas" "${T}" relay_replicas_are 2 || true
  expect "modelName restored: L2Routable=True/Member" "${T}" conditions_are L2Routable=True/Member || true
  expect "modelName restored: the router serves ${MODEL} again" "${T}" router_chat_stream_ok || true
  if [ "${E2E_GATEWAY_CHECKS}" = "1" ]; then
    expect "modelName restored: GET /v1/models lists ${MODEL}" "${T}" models_lists_test_model || true
  fi
  step_done

  # D-DEP-13: without the label the pool is withdrawn in place: pool.json
  # goes, the pods withdraw, and only then is the transport scaled to zero.
  # D-DEP-03: restored, the pool is declared again with a higher generation.
  section "Failure path: routing key removed (D-DEP-08, D-DEP-13)"
  ensure_context
  local uid generation_before
  uid="$(kc -n "${E2E_MODELS_NAMESPACE}" get inferenceendpoint "${ENDPOINT}" -o jsonpath='{.metadata.uid}')"
  generation_before="$(status_generation)"
  set_routing_key ""
  expect "no routing key: L2Accepted=False/NoRoutingKey" "${T}" conditions_are L2Accepted=False/NoRoutingKey || true
  expect "no routing key: pool.json removed, ConfigMap kept" "${T}" declaration_key_removed || true
  expect "no routing key: transport Deployment at 0 replicas within ${WITHDRAW_DEADLINE_SECONDS}s, before the removal bound" \
    "${WITHDRAW_DEADLINE_SECONDS}" transport_replicas_are 0 || true
  expect "no routing key: relay Deployment at 0 replicas (it carried the withdrawal, so it stops after the transport and the pool left)" \
    "${T}" relay_replicas_are 0 || true
  expect "no routing key: Event PoolWithdrawn, not PoolWithdrawalTimedOut" 30 pool_withdrawn "${uid}" "scaled the transport" || true
  expect "no routing key: L2Routable=False/NotAccepted" "${T}" conditions_are L2Routable=False/NotAccepted || true
  step_done
  set_routing_key "${E2E_ROUTING_KEY}"
  expect "routing key restored: L2Accepted=True/Accepted" "${T}" conditions_are L2Accepted=True/Accepted || true
  expect "routing key restored: generation raised above ${generation_before:-<none>}" "${T}" \
    generation_raised_above "${generation_before:-0}" || true
  expect "routing key restored: transport Deployment at 1 replica" "${T}" transport_replicas_are 1 || true
  expect "routing key restored: relay Deployment at 2 replicas" "${T}" relay_replicas_are 2 || true
  expect "routing key restored: L2Routable=True/Member" "${T}" conditions_are L2Routable=True/Member || true
  step_done

  section "Failure path: endpoint deleted (D-DEP-13)"
  ensure_context
  uid="$(kc -n "${E2E_MODELS_NAMESPACE}" get inferenceendpoint "${ENDPOINT}" -o jsonpath='{.metadata.uid}')"
  kc -n "${E2E_MODELS_NAMESPACE}" delete inferenceendpoint "${ENDPOINT}" --wait=false >/dev/null
  expect "endpoint deleted: pool.json removed, ConfigMap kept until the finalizer goes" "${T}" declaration_key_removed || true
  # Gone well before the ${REMOVAL_TIMEOUT_SECONDS}s bound, so the pods withdrew the pool.
  expect "endpoint deleted: InferenceEndpoint gone within ${WITHDRAW_DEADLINE_SECONDS}s, before the removal bound" \
    "${WITHDRAW_DEADLINE_SECONDS}" endpoint_gone || true
  expect "endpoint deleted: Event PoolWithdrawn, not PoolWithdrawalTimedOut" 30 pool_withdrawn "${uid}" "released the finalizer" || true
  expect "endpoint deleted: the feed's ClusterRoleBinding deleted by the finalizer flow" "${T}" feed_binding_gone || true
  expect "endpoint deleted: transport Deployment garbage-collected" "${T}" transport_deployment_gone || true
  expect "endpoint deleted: relay Deployment garbage-collected" "${T}" relay_deployment_gone || true
  expect "endpoint deleted: the router refuses ${MODEL} (nothing serves it)" "${T}" router_refuses_model || true
  if [ "${E2E_GATEWAY_CHECKS}" = "1" ]; then
    expect "endpoint deleted: GET /v1/models no longer lists ${MODEL}" "${T}" models_omit_test_model || true
  fi
  step_done

  if [ "${FAIL_COUNT}" -gt 0 ]; then
    dump_diagnostics
  fi

  if [ "${E2E_CLEANUP}" = "1" ]; then
    stop_port_forward
    cleanup
  else
    # Leave the stack in its steady state for inspection. The recreated
    # endpoint's first declaration carries the current time, a higher
    # generation, so Stargate's tombstone for the deleted one does not refuse
    # it.
    ensure_context
    kc -n "${E2E_MODELS_NAMESPACE}" apply -f "${MANIFESTS}/inference-endpoint.yaml" >/dev/null || true
    log "re-applied InferenceEndpoint ${E2E_MODELS_NAMESPACE}/${ENDPOINT} for inspection; set E2E_CLEANUP=1 to remove everything"
  fi

  print_summary
  [ "${FAIL_COUNT}" -eq 0 ]
}

main "$@"
