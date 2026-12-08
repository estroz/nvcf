#!/usr/bin/env bash
# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

# Top-down drains (L2 SDD D-SG-23): off by default; when enabled, Stargate gets
# --drain-configmaps and its Role reads exactly the two drain ConfigMaps.

set -euo pipefail

chart_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")/../llm-request-router" && pwd)"
work_dir="$(mktemp -d)"
trap 'rm -rf "${work_dir}"' EXIT

fail() {
  echo "drains-render: $*" >&2
  exit 1
}

render() {
  local manifest="$1"
  shift
  helm template llm-request-router "${chart_dir}" \
    --namespace nvcf \
    --set llmRequestRouter.image.repository=stargate \
    "$@" >"${manifest}"
}

assert_render_fails() {
  local expected="$1"
  shift
  local errors="${work_dir}/render-error"
  if helm template llm-request-router "${chart_dir}" \
    --namespace nvcf \
    --set llmRequestRouter.image.repository=stargate \
    "$@" >/dev/null 2>"${errors}"; then
    fail "expected a render failure: ${expected}"
  fi
  grep -Fq "${expected}" "${errors}" || fail "render did not fail with: ${expected}"
}

# Callers pipe this into grep without -q: an early grep exit would SIGPIPE yq
# and fail the pipeline under pipefail.
router_args() {
  yq ea -r \
    'select((.kind == "Deployment" or .kind == "StatefulSet") and .metadata.name == "llm-request-router") | .spec.template.spec.containers[0].args[]' \
    "$1"
}

configmap_rules() {
  yq ea -r -o=json -I=0 \
    'select(.kind == "Role" and .metadata.name == "llm-request-router-pod-reader") | .rules[] | select(.resources[] == "configmaps")' \
    "$1"
}

default_manifest="${work_dir}/default.yaml"
render "${default_manifest}"
if router_args "${default_manifest}" | grep -- '^--drain-configmaps' >/dev/null; then
  fail "drains are on by default"
fi
test -z "$(configmap_rules "${default_manifest}")" || fail "the default Role reads ConfigMaps"

enabled_manifest="${work_dir}/enabled.yaml"
render "${enabled_manifest}" --set llmRequestRouter.drains.enabled=true
router_args "${enabled_manifest}" | grep -x -- '--drain-configmaps=l2-drains,l2-drains-breakglass' >/dev/null ||
  fail "enabled drains did not pass the default ConfigMaps"
router_args "${enabled_manifest}" | grep -x -- '--pod-namespace=$(POD_NAMESPACE)' >/dev/null ||
  fail "the drain ConfigMaps namespace (the pod's) is not passed"
rule="$(configmap_rules "${enabled_manifest}")"
test "$(printf '%s' "${rule}" | jq -c '.resourceNames')" = '["l2-drains","l2-drains-breakglass"]' ||
  fail "the ConfigMap rule is not limited to the drain ConfigMaps: ${rule}"
test "$(printf '%s' "${rule}" | jq -c '.verbs')" = '["get","list","watch"]' ||
  fail "the ConfigMap rule is not read-only: ${rule}"

statefulset_manifest="${work_dir}/statefulset.yaml"
render "${statefulset_manifest}" \
  --set llmRequestRouter.workload.kind=StatefulSet \
  --set llmRequestRouter.drains.enabled=true \
  --set 'llmRequestRouter.drains.configMaps={drains-a,drains-b}'
router_args "${statefulset_manifest}" | grep -x -- '--drain-configmaps=drains-a,drains-b' >/dev/null ||
  fail "custom drain ConfigMaps were not passed to a StatefulSet"
test "$(configmap_rules "${statefulset_manifest}" | jq -c '.resourceNames')" = '["drains-a","drains-b"]' ||
  fail "the ConfigMap rule does not follow the custom names"

assert_render_fails "needs two names" \
  --set llmRequestRouter.drains.enabled=true \
  --set 'llmRequestRouter.drains.configMaps={l2-drains}'
assert_render_fails "must differ" \
  --set llmRequestRouter.drains.enabled=true \
  --set 'llmRequestRouter.drains.configMaps={a,a}'

echo "drains-render: all checks passed"
