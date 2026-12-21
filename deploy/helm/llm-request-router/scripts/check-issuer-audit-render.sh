#!/usr/bin/env bash
# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     https://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

# SDD D-SEC-02 (CC-3, CC-12, CC-13) and D-SEC-06 (SEC-8): the certificate issuer is
# a values choice (any cert-manager Issuer or ClusterIssuer, Vault in NVIDIA
# deployments); audit events and the FIPS key exchange switch render as
# environment variables only when set.

set -euo pipefail

chart_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")/../llm-request-router" && pwd)"
work_dir="$(mktemp -d)"
trap 'rm -rf "${work_dir}"' EXIT

fail() {
  echo "issuer-audit-render: $*" >&2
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

router_env() {
  yq ea -r -o=json -I=0 \
    'select((.kind == "Deployment" or .kind == "StatefulSet") and .metadata.name == "llm-request-router") | .spec.template.spec.containers[0].env[]' \
    "$1"
}

env_value() {
  router_env "$1" | jq -r --arg name "$2" 'select(.name == $name) | .value'
}

issuer() {
  yq ea -r -o=json -I=0 'select(.kind == "Certificate") | .spec' "$1"
}

certificate_args=(
  --set llmRequestRouter.workload.kind=StatefulSet
  --set llmRequestRouter.replicaCount=3
  --set llmRequestRouter.certificate.enabled=true
  --set llmRequestRouter.certificate.secretName=stargate-quic-tls
  --set-string 'llmRequestRouter.kubernetes.advertisedHostnameTemplate=router.stargate.example.internal'
  --set-string 'llmRequestRouter.certificate.dnsNames[0]=*.stargate.example.internal'
)

# Defaults: no audit or FIPS environment, and the default issuer kind is kept.
default_manifest="${work_dir}/default.yaml"
render "${default_manifest}"
router_env "${default_manifest}" | grep -E '"name":"(STARGATE_AUDIT_|L2_TLS_)' >/dev/null &&
  fail "audit or FIPS environment rendered at the defaults"
cluster_issuer="${work_dir}/cluster-issuer.yaml"
render "${cluster_issuer}" "${certificate_args[@]}" \
  --set llmRequestRouter.certificate.issuerRef.name=l2-ca
test "$(issuer "${cluster_issuer}" | jq -c '.issuerRef')" = '{"kind":"ClusterIssuer","name":"l2-ca"}' ||
  fail "the default issuer kind is not ClusterIssuer: $(issuer "${cluster_issuer}")"

# A namespaced Issuer.
namespaced="${work_dir}/issuer.yaml"
render "${namespaced}" "${certificate_args[@]}" \
  --set llmRequestRouter.certificate.issuerRef.kind=Issuer \
  --set llmRequestRouter.certificate.issuerRef.name=l2-ca
test "$(issuer "${namespaced}" | jq -c '.issuerRef')" = '{"kind":"Issuer","name":"l2-ca"}' ||
  fail "a namespaced Issuer was not selected: $(issuer "${namespaced}")"

# The Vault example of values.yaml: 30 days, renewed at 2/3 of the lifetime.
vault="${work_dir}/vault.yaml"
render "${vault}" "${certificate_args[@]}" \
  --set llmRequestRouter.certificate.issuerRef.name=nvidia-vault-pki \
  --set llmRequestRouter.certificate.duration=720h \
  --set llmRequestRouter.certificate.renewBefore=240h
spec="$(issuer "${vault}")"
test "$(printf '%s' "${spec}" | jq -c '[.issuerRef.name, .duration, .renewBefore]')" = '["nvidia-vault-pki","720h","240h"]' ||
  fail "the Vault issuer example did not render: ${spec}"

# An unknown kind needs a group (an external issuer type).
assert_render_fails "issuerRef.kind must be Issuer or ClusterIssuer" "${certificate_args[@]}" \
  --set llmRequestRouter.certificate.issuerRef.name=x \
  --set llmRequestRouter.certificate.issuerRef.kind=VaultIssuer
external="${work_dir}/external.yaml"
render "${external}" "${certificate_args[@]}" \
  --set llmRequestRouter.certificate.issuerRef.name=pca \
  --set llmRequestRouter.certificate.issuerRef.kind=AWSPCAClusterIssuer \
  --set llmRequestRouter.certificate.issuerRef.group=awspca.cert-manager.io
test "$(issuer "${external}" | jq -r '.issuerRef.group')" = "awspca.cert-manager.io" ||
  fail "an external issuer group was not passed"

# Audit to an HTTP collector, with a token file.
audit="${work_dir}/audit.yaml"
render "${audit}" \
  --set llmRequestRouter.audit.sink=http \
  --set llmRequestRouter.audit.httpUrl=https://kratos.example/v1/events \
  --set llmRequestRouter.audit.httpTokenPath=/var/run/secrets/audit/token
test "$(env_value "${audit}" STARGATE_AUDIT_SINK)" = "http" || fail "the http audit sink was not set"
test "$(env_value "${audit}" STARGATE_AUDIT_HTTP_URL)" = "https://kratos.example/v1/events" ||
  fail "the audit URL was not set"
test "$(env_value "${audit}" STARGATE_AUDIT_HTTP_TOKEN_PATH)" = "/var/run/secrets/audit/token" ||
  fail "the audit token path was not set"
assert_render_fails "audit.httpUrl is required" --set llmRequestRouter.audit.sink=http
assert_render_fails "audit.sink must be log or http" --set llmRequestRouter.audit.sink=kafka

# The FIPS key exchange switch.
fips="${work_dir}/fips.yaml"
render "${fips}" --set llmRequestRouter.tls.allowX25519Mlkem768=true
test "$(env_value "${fips}" L2_TLS_ALLOW_X25519_MLKEM768)" = "true" ||
  fail "the X25519MLKEM768 switch was not rendered"

echo "issuer-audit-render: ok"
