#!/usr/bin/env bash
# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0
#
# Render checks for the pylon-operator chart. Every case runs helm template and
# asserts on the output with yq and jq.
#
# Usage: scripts/check-render.sh [chart dir]

set -euo pipefail

script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
repo_root="$(cd "${script_dir}/../../../.." && pwd)"
chart_dir="${1:-${script_dir}/../pylon-operator}"
ci_values="${CI_VALUES:-${repo_root}/tools/ci/helm-validate-values/pylon-operator.yaml}"
release="${RELEASE:-pylon-operator}"
namespace="${NAMESPACE:-pylon-operator}"
tmp_dir="$(mktemp -d)"

cleanup() {
  rm -rf "${tmp_dir}"
}
trap cleanup EXIT

fail() {
  echo "FAIL: $*" >&2
  exit 1
}

for tool in helm yq jq; do
  command -v "${tool}" >/dev/null 2>&1 || fail "${tool} not found on PATH"
done

app_version="$(yq -r '.appVersion' "${chart_dir}/Chart.yaml")"

# render <output> [helm args...]: render with the CI values plus overrides.
render() {
  local output="$1"
  shift
  helm template "${release}" "${chart_dir}" \
    --namespace "${namespace}" \
    --values "${ci_values}" \
    "$@" \
    > "${output}"
}

# assert_render_fails <expected error> [helm args...]: render with the chart
# defaults only, plus overrides, and expect the error.
assert_render_fails() {
  local expected_error="$1"
  shift
  local error_file="${tmp_dir}/render-error"
  if helm template "${release}" "${chart_dir}" \
    --namespace "${namespace}" \
    "$@" \
    > /dev/null 2> "${error_file}"; then
    fail "expected render failure: ${expected_error}"
  fi
  grep -Fq -- "${expected_error}" "${error_file}" ||
    fail "render did not return expected error: ${expected_error}; got: $(cat "${error_file}")"
}

count_kind() {  # count_kind <manifest> <kind> [name]
  local filter="select(.kind == \"$2\")"
  if [ -n "${3:-}" ]; then
    filter="select(.kind == \"$2\" and .metadata.name == \"$3\")"
  fi
  yq ea "[${filter}] | length" "$1"
}

deployment_field() {  # deployment_field <manifest> <expression>
  yq -r "select(.kind == \"Deployment\" and .metadata.name == \"${release}\") | $2" "$1"
}

args_of() {
  deployment_field "$1" '.spec.template.spec.containers[0].args[]'
}

has_arg() {
  printf '%s\n' "$1" | grep -qx -- "$2"
}

has_arg_prefix() {
  printf '%s\n' "$1" | grep -q -- "^$2"
}

# Default values: every required value is reported at once.
assert_render_fails "set the required values: image.repository, clusterId, pylon.image.repository, pylon.image.tag"
assert_render_fails "set the required values: clusterId" \
  --set image.repository=example.com/pylon-operator \
  --set pylon.image.repository=example.com/pylon \
  --set pylon.image.tag=1.0.0 \
  --set l2.discoverySeed=https://stargate:443 \
  --set l2.caConfigMap=l2-ca
assert_render_fails "set the required values: pylon.image.repository" \
  --values "${ci_values}" \
  --set-string pylon.image.repository=
assert_render_fails "'/clusterId': 'Spark_01' does not match pattern" \
  --values "${ci_values}" \
  --set clusterId=Spark_01
assert_render_fails "'/watchNamespaces/0': 'Team_A' does not match pattern" \
  --values "${ci_values}" \
  --set 'watchNamespaces={Team_A}'
assert_render_fails "'/transport/replicas': minimum" \
  --values "${ci_values}" \
  --set transport.replicas=0
assert_render_fails "'/transport/terminationGracePeriodSeconds': minimum" \
  --values "${ci_values}" \
  --set transport.terminationGracePeriodSeconds=0
assert_render_fails "'/maxConcurrentReconciles': minimum" \
  --values "${ci_values}" \
  --set maxConcurrentReconciles=0
# The L2 platform settings follow Pylon's own pool-path rules.
assert_render_fails "'/l2/inputTPSCapacity'" \
  --values "${ci_values}" \
  --set l2.inputTPSCapacity=0
assert_render_fails "'/l2/caConfigMap': 'L2_CA' does not match pattern" \
  --values "${ci_values}" \
  --set l2.caConfigMap=L2_CA
assert_render_fails "'/l2/discoverySeed': 'stargate:443' does not match pattern" \
  --values "${ci_values}" \
  --set l2.discoverySeed=stargate:443
assert_render_fails "'/l2/seeds/0': 'stargate' does not match pattern" \
  --values "${ci_values}" \
  --set l2.discoverySeed= \
  --set 'l2.seeds={stargate}'
assert_render_fails "'/l2/allowedFeatures/0': 'KV-Aware' does not match pattern" \
  --values "${ci_values}" \
  --set 'l2.allowedFeatures={KV-Aware}'
assert_render_fails "set l2.discoverySeed (the environment's Stargate seed) or l2.seeds" \
  --values "${ci_values}" \
  --set-string l2.discoverySeed=
assert_render_fails "l2.discoverySeed and l2.seeds are exclusive" \
  --values "${ci_values}" \
  --set 'l2.seeds={stargate:50072}'
assert_render_fails "l2.tlsServerName applies to l2.seeds only" \
  --values "${ci_values}" \
  --set l2.tlsServerName=stargate
assert_render_fails "set l2.caConfigMap (the L2 CA bundle), or l2.tlsInsecure for a local cluster" \
  --values "${ci_values}" \
  --set-string l2.caConfigMap=
assert_render_fails "l2.caConfigMap and l2.tlsInsecure are exclusive" \
  --values "${ci_values}" \
  --set l2.tlsInsecure=true
# D-PXY-15: the relay's trust in the Pylons' feed certificates is explicit too.
assert_render_fails "set l2.feedCAConfigMap (the CA of the Pylons' feed certificates), or l2.feedTLSInsecure for a local cluster" \
  --values "${ci_values}" \
  --set-string l2.feedCAConfigMap=
assert_render_fails "l2.feedCAConfigMap and l2.feedTLSInsecure are exclusive" \
  --values "${ci_values}" \
  --set l2.feedTLSInsecure=true
assert_render_fails "'/l2/feedCAConfigMap': 'Feed_CA' does not match pattern" \
  --values "${ci_values}" \
  --set l2.feedCAConfigMap=Feed_CA
# D-PRL-09: the relay dials one fixed replica or follows the list.
assert_render_fails "'/l2/seeds': maxItems" \
  --values "${ci_values}" \
  --set-string l2.discoverySeed= \
  --set 'l2.seeds={stargate-0:50072,stargate-1:50072}'
# D-SEC-02: the pods' production check refuses the development settings.
assert_render_fails "fail the pods' production configuration check" \
  --values "${ci_values}" \
  --set-string l2.caConfigMap= \
  --set l2.tlsInsecure=true
assert_render_fails "fail the pods' production configuration check" \
  --values "${ci_values}" \
  --set l2.discoverySeed=http://stargate:50071

# CI values render.
default_manifest="${tmp_dir}/default.yaml"
render "${default_manifest}"
default_args="$(args_of "${default_manifest}")"

ci_cluster_id="$(yq -r '.clusterId' "${ci_values}")"
ci_seed="$(yq -r '.l2.discoverySeed' "${ci_values}")"
ci_ca="$(yq -r '.l2.caConfigMap' "${ci_values}")"
ci_pylon_image="$(yq -r '.pylon.image.repository + ":" + .pylon.image.tag' "${ci_values}")"
ci_image_repo="$(yq -r '.image.repository' "${ci_values}")"

has_arg "${default_args}" "--cluster-id=${ci_cluster_id}" || fail "missing --cluster-id"
has_arg "${default_args}" "--pylon-image=${ci_pylon_image}" || fail "missing --pylon-image"
has_arg "${default_args}" "--pylon-image-pull-policy=IfNotPresent" || fail "missing --pylon-image-pull-policy=IfNotPresent"
has_arg "${default_args}" "--transport-replicas=1" || fail "missing --transport-replicas=1"
has_arg "${default_args}" "--transport-termination-grace-period-seconds=110" || fail "missing --transport-termination-grace-period-seconds=110"
has_arg "${default_args}" "--l2-discovery-seed=${ci_seed}" || fail "missing --l2-discovery-seed"
has_arg "${default_args}" "--l2-ca-configmap=${ci_ca}" || fail "missing --l2-ca-configmap"
has_arg "${default_args}" "--l2-feed-ca-configmap=$(yq -r '.l2.feedCAConfigMap' "${ci_values}")" || fail "missing --l2-feed-ca-configmap"
has_arg "${default_args}" "--l2-production-config-check=true" || fail "the pods' production check must be on by default"
! has_arg "${default_args}" "--l2-feed-tls-insecure" || fail "default must verify the Pylons' feed certificates"
! has_arg "${default_args}" "--l2-feed-network-policy" || fail "the feed NetworkPolicy must be off by default"
! has_arg_prefix "${default_args}" "--l2-feed-listen" || fail "the feed binds 0.0.0.0:4434 by default"
assert_render_fails "'/l2/feedListen': '[::]:9000' does not match pattern" \
  --values "${ci_values}" \
  --set-string l2.feedListen='[::]:9000'
has_arg "${default_args}" "--l2-input-tps-capacity=100" || fail "missing --l2-input-tps-capacity=100"
has_arg "${default_args}" "--l2-removal-timeout=2m" || fail "missing --l2-removal-timeout=2m"
! has_arg_prefix "${default_args}" "--l2-seeds" || fail "default must not render fixed seeds"
! has_arg_prefix "${default_args}" "--l2-allowed-features" || fail "default must allow no feature"
! has_arg "${default_args}" "--l2-tls-insecure" || fail "default must verify Stargate's certificate"
has_arg "${default_args}" "--probe-interval=10s" || fail "missing --probe-interval=10s"
has_arg "${default_args}" "--scrape-interval=5s" || fail "missing --scrape-interval=5s"
has_arg "${default_args}" "--max-concurrent-reconciles=8" || fail "missing --max-concurrent-reconciles=8"
has_arg "${default_args}" "--metrics-bind-address=:8080" || fail "missing --metrics-bind-address"
has_arg "${default_args}" "--health-probe-bind-address=:8081" || fail "missing --health-probe-bind-address"
has_arg "${default_args}" "--leader-elect" || fail "leader election must be on by default"
! has_arg_prefix "${default_args}" "--watch-namespaces" || fail "default must watch all namespaces"
for legacy in --router-grpc-address --cluster-credential-secret --trust-bundle-configmap --dev-insecure-transport --initial-input-tps; do
  ! has_arg_prefix "${default_args}" "${legacy}" || fail "legacy flag ${legacy} must be gone"
done

[ "$(deployment_field "${default_manifest}" '.spec.replicas')" = "1" ] || fail "operator must run one replica"
[ "$(deployment_field "${default_manifest}" '.spec.strategy.type')" = "RollingUpdate" ] || fail "leader election should allow RollingUpdate"
[ "$(deployment_field "${default_manifest}" '.spec.template.spec.containers[0].image')" = "${ci_image_repo}:${app_version}" ] ||
  fail "operator image tag must default to the chart appVersion"
[ "$(deployment_field "${default_manifest}" '.spec.template.spec.containers[0].env[] | select(.name == "POD_NAMESPACE") | .valueFrom.fieldRef.fieldPath')" = "metadata.namespace" ] ||
  fail "POD_NAMESPACE must come from the downward API"
[ "$(deployment_field "${default_manifest}" '.spec.template.spec.containers[0].livenessProbe.httpGet | .path + " " + .port')" = "/healthz health" ] ||
  fail "liveness probe must hit /healthz on the health port"
[ "$(deployment_field "${default_manifest}" '.spec.template.spec.containers[0].readinessProbe.httpGet | .path + " " + .port')" = "/readyz health" ] ||
  fail "readiness probe must hit /readyz on the health port"
[ "$(deployment_field "${default_manifest}" '.spec.template.spec.containers[0].ports[] | select(.name == "health") | .containerPort')" = "8081" ] ||
  fail "health port must be 8081"
[ "$(deployment_field "${default_manifest}" '.spec.template.spec.automountServiceAccountToken')" = "true" ] ||
  fail "operator needs its ServiceAccount token"

security_context="$(yq -o=json -I=0 "select(.kind == \"Deployment\") | .spec.template.spec.containers[0].securityContext" "${default_manifest}")"
[ "$(printf '%s' "${security_context}" | jq -r '.runAsNonRoot')" = "true" ] || fail "container must run as non-root"
[ "$(printf '%s' "${security_context}" | jq -r '.readOnlyRootFilesystem')" = "true" ] || fail "root filesystem must be read-only"
[ "$(printf '%s' "${security_context}" | jq -r '.allowPrivilegeEscalation')" = "false" ] || fail "privilege escalation must be off"
[ "$(printf '%s' "${security_context}" | jq -c '.capabilities.drop')" = '["ALL"]' ] || fail "all capabilities must be dropped"
[ "$(deployment_field "${default_manifest}" '.spec.template.spec.securityContext.seccompProfile.type')" = "RuntimeDefault" ] ||
  fail "pod must use the RuntimeDefault seccomp profile"

# No static cluster credential: pools authenticate with projected tokens.
[ "$(count_kind "${default_manifest}" Secret)" = "0" ] || fail "the chart must render no Secret"

# CRD gated by installCRDs, with chart labels and the keep policy.
crd_name="inferenceendpoints.pylon.nvidia.com"
[ "$(count_kind "${default_manifest}" CustomResourceDefinition "${crd_name}")" = "1" ] || fail "installCRDs=true must render the CRD"
[ "$(yq -r "select(.kind == \"CustomResourceDefinition\") | .metadata.labels[\"app.kubernetes.io/instance\"]" "${default_manifest}")" = "${release}" ] ||
  fail "CRD must carry the chart labels"
[ "$(yq -r "select(.kind == \"CustomResourceDefinition\") | .metadata.annotations[\"helm.sh/resource-policy\"]" "${default_manifest}")" = "keep" ] ||
  fail "CRD must carry helm.sh/resource-policy: keep"
no_crd_manifest="${tmp_dir}/no-crd.yaml"
render "${no_crd_manifest}" --set installCRDs=false
[ "$(count_kind "${no_crd_manifest}" CustomResourceDefinition)" = "0" ] || fail "installCRDs=false must not render the CRD"

# RBAC: ClusterRole from config/rbac/role.yaml, bound cluster-wide; leader
# election Role in the release namespace. D-DEP-14: exactly what the operator
# renders, and no Secret.
[ "$(count_kind "${default_manifest}" ClusterRole "${release}")" = "1" ] || fail "missing ClusterRole"
rule_verbs() {  # rule_verbs <resource>
  yq ea -o=json -I=0 "[select(.kind == \"ClusterRole\") | .rules[] | select(.resources[] == \"$1\") | .verbs[]] | sort" "${default_manifest}"
}
[ "$(rule_verbs serviceaccounts)" = '["create","get","list","patch","watch"]' ] || fail "ServiceAccount verbs: $(rule_verbs serviceaccounts)"
[ "$(rule_verbs configmaps)" = '["create","get","list","update","watch"]' ] || fail "ConfigMap verbs: $(rule_verbs configmaps)"
[ "$(rule_verbs namespaces)" = '["get","list","watch"]' ] || fail "Namespace verbs: $(rule_verbs namespaces)"
[ "$(rule_verbs replicasets)" = '["get","list","watch"]' ] || fail "ReplicaSet verbs (the transport's own pods): $(rule_verbs replicasets)"
[ "$(rule_verbs inferenceendpoints)" = '["get","list","patch","watch"]' ] || fail "InferenceEndpoint verbs (the finalizer): $(rule_verbs inferenceendpoints)"
# D-PXY-15: Secrets are read as metadata only, to see that the feed
# certificate exists; no write.
[ "$(rule_verbs secrets)" = '["get","list","watch"]' ] || fail "Secret verbs (metadata reads): $(rule_verbs secrets)"
[ "$(rule_verbs services)" = '["create","get","list","patch","watch"]' ] || fail "Service verbs (the Pylon Service): $(rule_verbs services)"
[ "$(rule_verbs roles)" = '["create","get","list","patch","watch"]' ] || fail "Role verbs (the relay's): $(rule_verbs roles)"
[ "$(rule_verbs rolebindings)" = '["create","get","list","patch","watch"]' ] || fail "RoleBinding verbs (no delete): $(rule_verbs rolebindings)"
[ "$(rule_verbs clusterrolebindings)" = '["create","delete","get","list","patch","watch"]' ] || fail "ClusterRoleBinding verbs (the feed's, deleted by the finalizer flow): $(rule_verbs clusterrolebindings)"
[ "$(rule_verbs networkpolicies)" = '["create","delete","get","list","patch","watch"]' ] || fail "NetworkPolicy verbs: $(rule_verbs networkpolicies)"
bind_rule="$(yq ea -o=json -I=0 '[select(.kind == "ClusterRole") | .rules[] | select(.resources[] == "clusterroles")] | .[0] | [.resourceNames, .verbs]' "${default_manifest}")"
[ "${bind_rule}" = '[["system:auth-delegator"],["bind"]]' ] || fail "the operator may bind only system:auth-delegator: ${bind_rule}"
[ "$(yq -r "select(.kind == \"ClusterRoleBinding\") | .subjects[0].namespace" "${default_manifest}")" = "${namespace}" ] ||
  fail "ClusterRoleBinding must bind the release namespace ServiceAccount"
lease_verbs="$(yq -o=json -I=0 "select(.kind == \"Role\") | .rules[] | select(.apiGroups[0] == \"coordination.k8s.io\") | .verbs" "${default_manifest}")"
[ "${lease_verbs}" = '["get","list","watch","create","update","patch","delete"]' ] || fail "leader election Role has lease verbs ${lease_verbs}"
[ "$(yq -r "select(.kind == \"Role\") | .metadata.namespace" "${default_manifest}")" = "${namespace}" ] ||
  fail "leader election Role must live in the release namespace"
[ "$(yq -r "select(.kind == \"Service\") | .spec.ports[0].targetPort" "${default_manifest}")" = "metrics" ] ||
  fail "metrics Service must target the metrics port"

# Local cluster: fixed seeds with a server name, no CA, insecure TLS.
local_manifest="${tmp_dir}/local.yaml"
render "${local_manifest}" \
  --set-string l2.discoverySeed= \
  --set 'l2.seeds={stargate-0.llm-stack.svc.cluster.local:50072}' \
  --set l2.tlsServerName=stargate.l2.local \
  --set-string l2.caConfigMap= \
  --set l2.tlsInsecure=true \
  --set-string l2.feedCAConfigMap= \
  --set l2.feedTLSInsecure=true \
  --set l2.productionConfigCheck=false
local_args="$(args_of "${local_manifest}")"
has_arg "${local_args}" "--l2-seeds=stargate-0.llm-stack.svc.cluster.local:50072" || fail "l2.seeds must render the one fixed replica"
has_arg "${local_args}" "--l2-feed-tls-insecure" || fail "l2.feedTLSInsecure must reach --l2-feed-tls-insecure"
has_arg "${local_args}" "--l2-production-config-check=false" || fail "l2.productionConfigCheck=false must reach --l2-production-config-check"
! has_arg_prefix "${local_args}" "--l2-feed-ca-configmap" || fail "no feed CA with insecure feed TLS"
has_arg "${local_args}" "--l2-tls-server-name=stargate.l2.local" || fail "l2.tlsServerName must reach --l2-tls-server-name"
has_arg "${local_args}" "--l2-tls-insecure" || fail "l2.tlsInsecure must reach --l2-tls-insecure"
! has_arg_prefix "${local_args}" "--l2-discovery-seed" || fail "no discovery seed with fixed seeds"
! has_arg_prefix "${local_args}" "--l2-ca-configmap" || fail "no CA with insecure TLS"

# watchNamespaces renders one comma-separated flag.
watch_manifest="${tmp_dir}/watch.yaml"
render "${watch_manifest}" --set 'watchNamespaces={team-b,team-a}'
has_arg "$(args_of "${watch_manifest}")" "--watch-namespaces=team-b,team-a" || fail "watchNamespaces must render a comma list"

# Leader election off: no flag and no overlapping rollout.
no_le_manifest="${tmp_dir}/no-leader-election.yaml"
render "${no_le_manifest}" --set leaderElection.enabled=false
! has_arg "$(args_of "${no_le_manifest}")" "--leader-elect" || fail "leaderElection.enabled=false must drop --leader-elect"
[ "$(deployment_field "${no_le_manifest}" '.spec.strategy.type')" = "Recreate" ] || fail "without leader election the rollout must be Recreate"

# A numeric string from --set is accepted for the float flag.
tps_string_manifest="${tmp_dir}/tps-string.yaml"
render "${tps_string_manifest}" --set l2.inputTPSCapacity=12.5
has_arg "$(args_of "${tps_string_manifest}")" "--l2-input-tps-capacity=12.5" || fail "--set l2.inputTPSCapacity=12.5 must render"

# Other flags follow their values; digests use @.
tuned_manifest="${tmp_dir}/tuned.yaml"
render "${tuned_manifest}" \
  --set transport.replicas=2 \
  --set transport.terminationGracePeriodSeconds=120 \
  --set-json l2.inputTPSCapacity=2.5 \
  --set 'l2.allowedFeatures={kv_aware_selection,stateful_responses}' \
  --set l2.removalTimeout=30s \
  --set l2.feedNetworkPolicy=true \
  --set-string l2.feedListen='[::]:4434' \
  --set probeInterval=30s \
  --set scrapeInterval=15s \
  --set maxConcurrentReconciles=2 \
  --set metrics.port=9090 \
  --set healthProbe.port=9091 \
  --set-string pylon.image.tag=sha256:0123456789abcdef \
  --set pylon.image.pullPolicy=Always \
  --set-string image.tag=1.2.3 \
  --set 'extraArgs={--zap-devel}'
tuned_args="$(args_of "${tuned_manifest}")"
has_arg "${tuned_args}" "--transport-replicas=2" || fail "transport.replicas must reach --transport-replicas"
has_arg "${tuned_args}" "--transport-termination-grace-period-seconds=120" || fail "transport.terminationGracePeriodSeconds must reach --transport-termination-grace-period-seconds"
has_arg "${tuned_args}" "--l2-input-tps-capacity=2.5" || fail "l2.inputTPSCapacity must reach --l2-input-tps-capacity"
has_arg "${tuned_args}" "--l2-allowed-features=kv_aware_selection,stateful_responses" || fail "l2.allowedFeatures must render a comma list"
has_arg "${tuned_args}" "--l2-removal-timeout=30s" || fail "l2.removalTimeout must reach --l2-removal-timeout"
has_arg "${tuned_args}" "--l2-feed-network-policy" || fail "l2.feedNetworkPolicy must reach --l2-feed-network-policy"
printf '%s\n' "${tuned_args}" | grep -qxF -- '--l2-feed-listen=[::]:4434' || fail "l2.feedListen must reach --l2-feed-listen"
has_arg "${tuned_args}" "--probe-interval=30s" || fail "probeInterval must reach --probe-interval"
has_arg "${tuned_args}" "--scrape-interval=15s" || fail "scrapeInterval must reach --scrape-interval"
has_arg "${tuned_args}" "--max-concurrent-reconciles=2" || fail "maxConcurrentReconciles must reach --max-concurrent-reconciles"
has_arg "${tuned_args}" "--metrics-bind-address=:9090" || fail "metrics.port must reach --metrics-bind-address"
has_arg "${tuned_args}" "--health-probe-bind-address=:9091" || fail "healthProbe.port must reach --health-probe-bind-address"
has_arg "${tuned_args}" "--pylon-image=$(yq -r '.pylon.image.repository' "${ci_values}")@sha256:0123456789abcdef" ||
  fail "a sha256 pylon tag must render as a digest"
has_arg "${tuned_args}" "--pylon-image-pull-policy=Always" || fail "pylon.image.pullPolicy must reach --pylon-image-pull-policy"
has_arg "${tuned_args}" "--zap-devel" || fail "extraArgs must be appended"
[ "$(deployment_field "${tuned_manifest}" '.spec.template.spec.containers[0].image')" = "${ci_image_repo}:1.2.3" ] ||
  fail "image.tag must override the appVersion"
[ "$(yq -r "select(.kind == \"Service\") | .spec.ports[0].port" "${tuned_manifest}")" = "9090" ] ||
  fail "metrics.port must reach the Service"

# NOTES.txt: helm template does not render it, and helm install --dry-run
# consults the cluster. Render it offline from a copy of the chart that wraps
# the notes in a template.
notes_chart="${tmp_dir}/notes-chart"
cp -R "${chart_dir}" "${notes_chart}"
mkdir -p "${notes_chart}/files"
mv "${notes_chart}/templates/NOTES.txt" "${notes_chart}/files/notes.txt"
printf 'notes: |\n{{ tpl (.Files.Get "files/notes.txt") . | indent 2 }}\n' > "${notes_chart}/templates/zz-notes.yaml"
notes="$(helm template "${release}" "${notes_chart}" --namespace "${namespace}" --values "${ci_values}" \
  --show-only templates/zz-notes.yaml | yq -r '.notes')"
printf '%s\n' "${notes}" | grep -qF "kubectl label namespace models l2.nvidia.com/routing-key=<routing key>" ||
  fail "NOTES must show how to label a namespace with its routing key"
printf '%s\n' "${notes}" | grep -qF "pylon-<InferenceEndpoint name> with rights serve and publish" ||
  fail "NOTES must name the pool service account for the issuer registry"
printf '%s\n' "${notes}" | grep -qF "create configmap ${ci_ca} --from-file=ca.crt=" ||
  fail "NOTES must show how to create the L2 CA ConfigMap"
! printf '%s\n' "${notes}" | grep -qiF 'credential' || fail "NOTES must not describe a cluster credential"

echo "pylon-operator render checks passed"
