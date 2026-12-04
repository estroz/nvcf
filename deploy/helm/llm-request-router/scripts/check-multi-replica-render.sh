#!/usr/bin/env bash
# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

set -eu

chart_dir="${1:-./llm-request-router}"
release="${RELEASE:-llm-request-router}"
namespace="${NAMESPACE:-nvcf}"
compatible_stargate_version="$(yq -r '.appVersion' "${chart_dir}/Chart.yaml")"
tmp_dir="$(mktemp -d)"

cleanup() {
  rm -rf "${tmp_dir}"
}
trap cleanup EXIT

fail() {
  echo "FAIL: $*" >&2
  exit 1
}

render() {
  local output="$1"
  shift
  helm template "${release}" "${chart_dir}" \
    --namespace "${namespace}" \
    --values "${chart_dir}/values.yaml" \
    --set llmRequestRouter.image.repository=stargate \
    "$@" \
    > "${output}"
}

workload_field() {
  local manifest="$1"
  local kind="$2"
  local expression="$3"
  yq -r "select(.kind == \"${kind}\" and .metadata.name == \"llm-request-router\") | ${expression}" "${manifest}" | head -n1
}

workload_args() {
  local manifest="$1"
  local kind="$2"
  yq -r "select(.kind == \"${kind}\" and .metadata.name == \"llm-request-router\") | .spec.template.spec.containers[0].args[]" "${manifest}"
}

backend_router_args() {
  local manifest="$1"
  yq -r 'select(.kind == "Deployment" and .metadata.name == "llm-request-router-backend-router") | .spec.template.spec.containers[0].args[]' "${manifest}"
}

assert_render_fails() {
  local expected_error="$1"
  shift
  local error_file="${tmp_dir}/render-error"
  if helm template "${release}" "${chart_dir}" \
    --namespace "${namespace}" \
    --values "${chart_dir}/values.yaml" \
    --set llmRequestRouter.image.repository=stargate \
    "$@" \
    > /dev/null 2> "${error_file}"; then
    fail "expected render failure: ${expected_error}"
  fi
  grep -Fq "${expected_error}" "${error_file}" || fail "render did not return expected error: ${expected_error}"
}

service_field() {
  local manifest="$1"
  local service_name="$2"
  local expression="$3"
  yq -r "select(.kind == \"Service\" and .metadata.name == \"${service_name}\") | ${expression}" "${manifest}" | head -n1
}

default_manifest="${tmp_dir}/default.yaml"
render "${default_manifest}"

[ "$(yq -r '.llmRequestRouter.backendRouter.image.tag' "${chart_dir}/values.yaml")" = "${compatible_stargate_version}" ] || fail "default router images must use the same release"
[ "$(workload_field "${default_manifest}" Deployment .kind)" = "Deployment" ] || fail "default render did not create Deployment"
[ -z "$(workload_field "${default_manifest}" StatefulSet .kind)" ] || fail "default render also created StatefulSet"
[ "$(workload_field "${default_manifest}" Deployment .spec.replicas)" = "3" ] || fail "default replica count is not 3"
[ "$(workload_field "${default_manifest}" Deployment .spec.strategy.type)" = "RollingUpdate" ] || fail "default Deployment strategy is not RollingUpdate"
[ "$(workload_field "${default_manifest}" Deployment '.spec.strategy.rollingUpdate.maxSurge')" = "1" ] || fail "default Deployment maxSurge is not 1"
[ "$(workload_field "${default_manifest}" Deployment '.spec.strategy.rollingUpdate.maxUnavailable')" = "0" ] || fail "default Deployment maxUnavailable is not 0"
[ "$(workload_field "${default_manifest}" Deployment '.spec.serviceName // ""')" = "" ] || fail "Deployment must not render StatefulSet serviceName"
[ "$(workload_field "${default_manifest}" Deployment '.spec.podManagementPolicy // ""')" = "" ] || fail "Deployment must not render StatefulSet podManagementPolicy"
[ "$(workload_field "${default_manifest}" Deployment '.spec.updateStrategy // ""')" = "" ] || fail "Deployment must not render StatefulSet updateStrategy"
[ "$(service_field "${default_manifest}" "llm-request-router" '.spec.ports[] | select(.name == "http") | .port')" = "8000" ] || fail "request-facing Service does not expose HTTP port 8000"
[ "$(service_field "${default_manifest}" "llm-request-router" '.spec.publishNotReadyAddresses')" != "true" ] || fail "request-facing Service must honor pod readiness"
[ "$(service_field "${default_manifest}" "llm-request-router-headless" '.spec.publishNotReadyAddresses')" = "true" ] || fail "headless discovery Service must publish unready addresses"
[ -z "$(service_field "${default_manifest}" "llm-request-router-headless" '.spec.ports[] | select(.name == "http") | .port')" ] || fail "headless discovery Service must not expose request-facing HTTP"
default_backend_kind="$(yq -r 'select(.kind == "Deployment" and .metadata.name == "llm-request-router-backend-router") | .kind' "${default_manifest}" | head -n1)"
[ "${default_backend_kind}" = "Deployment" ] || fail "default multi-replica Deployment did not infer backend-router enablement"
[ "$(workload_field "${default_manifest}" Deployment '.spec.template.spec.containers[0].image')" = "stargate:${compatible_stargate_version}" ] || fail "default Deployment must render the Stargate ${compatible_stargate_version} compatibility pin"

default_args="$(workload_args "${default_manifest}" Deployment)"
default_backend_args="$(backend_router_args "${default_manifest}")"
printf '%s\n' "${default_args}" | grep -qx -- "--advertised-hostname-template={pod_name}.llm-request-router-headless.${namespace}.svc.cluster.local" || fail "default Deployment missing per-pod advertised hostname template"
printf '%s\n' "${default_args}" | grep -qx -- "--grpc-pylon-dial-addr=http://llm-request-router-backend-router.${namespace}.svc.cluster.local:50071" || fail "default Deployment missing explicit inferred backend-router gRPC dial URI"
printf '%s\n' "${default_args}" | grep -qx -- "--watch-heartbeat-ms=5000" || fail "default Deployment missing Watch heartbeat arg"
printf '%s\n' "${default_args}" | grep -qx -- '--readiness-warmup-ms=60000' || fail "default Deployment missing 60-second readiness warm-up"
printf '%s\n' "${default_args}" | grep -qx -- '--readiness-stabilization-sample-interval-ms=1000' || fail "default Deployment missing readiness stabilization sample interval"
printf '%s\n' "${default_args}" | grep -qx -- '--readiness-stabilization-window=5' || fail "default Deployment missing readiness stabilization window"
printf '%s\n' "${default_backend_args}" | grep -qx -- "--watch-heartbeat-ms=5000" || fail "backend router missing Watch heartbeat arg"

multi_deployment_manifest="${tmp_dir}/multi-deployment.yaml"
render "${multi_deployment_manifest}" \
  --set llmRequestRouter.replicaCount=3 \
  --set llmRequestRouter.backendRouter.enabled=true

multi_deployment_args="$(workload_args "${multi_deployment_manifest}" Deployment)"
printf '%s\n' "${multi_deployment_args}" | grep -qx -- "--advertised-hostname-template={pod_name}.llm-request-router-headless.${namespace}.svc.cluster.local" || fail "multi-replica Deployment missing per-pod advertised hostname template"
printf '%s\n' "${multi_deployment_args}" | grep -qx -- "--grpc-pylon-dial-addr=http://llm-request-router-backend-router.${namespace}.svc.cluster.local:50071" || fail "multi-replica Deployment missing explicit backend-router gRPC dial URI"

statefulset_manifest="${tmp_dir}/statefulset.yaml"
render "${statefulset_manifest}" \
  --set llmRequestRouter.workload.kind=StatefulSet \
  --set llmRequestRouter.replicaCount=3

[ "$(workload_field "${statefulset_manifest}" StatefulSet .kind)" = "StatefulSet" ] || fail "explicit StatefulSet render did not create StatefulSet"
[ -z "$(workload_field "${statefulset_manifest}" Deployment .kind)" ] || fail "explicit StatefulSet render also created Deployment"
[ "$(workload_field "${statefulset_manifest}" StatefulSet .spec.serviceName)" = "llm-request-router-headless" ] || fail "StatefulSet serviceName is not llm-request-router-headless"
[ "$(workload_field "${statefulset_manifest}" StatefulSet .spec.podManagementPolicy)" = "Parallel" ] || fail "StatefulSet podManagementPolicy is not Parallel"
[ "$(workload_field "${statefulset_manifest}" StatefulSet .spec.updateStrategy.type)" = "RollingUpdate" ] || fail "StatefulSet updateStrategy is not RollingUpdate"
[ "$(workload_field "${statefulset_manifest}" StatefulSet '.spec.strategy // ""')" = "" ] || fail "StatefulSet must not render Deployment strategy"
statefulset_backend_kind="$(yq -r 'select(.kind == "Deployment" and .metadata.name == "llm-request-router-backend-router") | .kind' "${statefulset_manifest}" | head -n1)"
[ -z "${statefulset_backend_kind}" ] || fail "pinned StatefulSet unexpectedly inferred backend-router enablement"

statefulset_args="$(workload_args "${statefulset_manifest}" StatefulSet)"
printf '%s\n' "${statefulset_args}" | grep -qx -- "--stargate-discovery-dns-name=llm-request-router-headless.${namespace}.svc.cluster.local" || fail "StatefulSet direct mode missing headless discovery DNS arg"
printf '%s\n' "${statefulset_args}" | grep -qx -- '--reverse-tunnel-pylon-dial-addr=$(POD_IP):50072' || fail "StatefulSet direct mode missing per-pod reverse tunnel address"

assert_render_fails "llmRequestRouter.workload.kind must be Deployment or StatefulSet, got \"DaemonSet\"" \
  --set llmRequestRouter.workload.kind=DaemonSet

assert_render_fails "llmRequestRouter.backendRouter.enabled must be true when llmRequestRouter.workload.kind is Deployment and replicaCount is greater than 1" \
  --set llmRequestRouter.workload.kind=Deployment \
  --set llmRequestRouter.replicaCount=2 \
  --set llmRequestRouter.backendRouter.enabled=false

single_deployment_manifest="${tmp_dir}/single-deployment.yaml"
render "${single_deployment_manifest}" \
  --set llmRequestRouter.workload.kind=Deployment \
  --set llmRequestRouter.replicaCount=1 \
  --set llmRequestRouter.backendRouter.enabled=false

single_deployment_args="$(workload_args "${single_deployment_manifest}" Deployment)"
printf '%s\n' "${single_deployment_args}" | grep -qx -- "--disable-dns-discovery" || fail "single-replica direct Deployment missing --disable-dns-discovery"

assert_render_fails "llmRequestRouter.discovery.disableDnsDiscovery cannot be true when llmRequestRouter.replicaCount is greater than 1; multi-replica routers require DNS discovery" \
  --set llmRequestRouter.workload.kind=StatefulSet \
  --set llmRequestRouter.replicaCount=3 \
  --set llmRequestRouter.backendRouter.enabled=false \
  --set llmRequestRouter.discovery.disableDnsDiscovery=true

assert_render_fails "llmRequestRouter.discovery.watchHeartbeatMs must be greater than 0" \
  --set llmRequestRouter.discovery.watchHeartbeatMs=0

secure_remote_manifest="${tmp_dir}/secure-remote.yaml"
render "${secure_remote_manifest}" \
  --set-string 'llmRequestRouter.discovery.remoteWatchUrls[0]=https://region-b.example.test:50071'

secure_remote_args="$(workload_args "${secure_remote_manifest}" Deployment)"
secure_remote_backend_args="$(backend_router_args "${secure_remote_manifest}")"
printf '%s\n' "${secure_remote_args}" | grep -qx -- '--remote-stargate-url=https://region-b.example.test:50071' || fail "Stargate missing secure remote Watch URI"
printf '%s\n' "${secure_remote_backend_args}" | grep -qx -- '--remote-stargate-url=https://region-b.example.test:50071' || fail "backend router missing secure remote Watch URI"

custom_warmup_manifest="${tmp_dir}/custom-warmup.yaml"
render "${custom_warmup_manifest}" \
  --set llmRequestRouter.readiness.warmupMs=1234

custom_warmup_args="$(workload_args "${custom_warmup_manifest}" Deployment)"
printf '%s\n' "${custom_warmup_args}" | grep -qx -- '--readiness-warmup-ms=1234' || fail "custom readiness warm-up did not reach Stargate args"

assert_render_fails "llmRequestRouter.readiness.warmupMs must be a non-negative integer" \
  --set llmRequestRouter.readiness.warmupMs=-1
assert_render_fails "llmRequestRouter.readiness.warmupMs must be a non-negative integer" \
  --set-string llmRequestRouter.readiness.warmupMs=-0.5
assert_render_fails "llmRequestRouter.readiness.warmupMs must be a non-negative integer" \
  --set-string llmRequestRouter.readiness.warmupMs=invalid

assert_render_fails "llmRequestRouter.discovery.remoteWatchUrls requires https://; set allowInsecureRemoteWatchHttp=true only for development plaintext endpoints" \
  --set-string 'llmRequestRouter.discovery.remoteWatchUrls[0]=http://127.0.0.1:50071'

development_remote_manifest="${tmp_dir}/development-remote.yaml"
render "${development_remote_manifest}" \
  --set llmRequestRouter.discovery.allowInsecureRemoteWatchHttp=true \
  --set-string 'llmRequestRouter.discovery.remoteWatchUrls[0]=http://127.0.0.1:50071'
development_remote_args="$(workload_args "${development_remote_manifest}" Deployment)"
development_remote_backend_args="$(backend_router_args "${development_remote_manifest}")"
printf '%s\n' "${development_remote_args}" | grep -qx -- '--remote-stargate-url=http://127.0.0.1:50071' || fail "development HTTP remote Watch URI was not rendered"
printf '%s\n' "${development_remote_args}" | grep -qx -- '--allow-insecure-remote-watch-http' || fail "Stargate missing development HTTP opt-in"
printf '%s\n' "${development_remote_backend_args}" | grep -qx -- '--allow-insecure-remote-watch-http' || fail "backend router missing development HTTP opt-in"

for invalid_remote_url in \
  'region-b.example.test:50071' \
  'ftp://region-b.example.test:50071' \
  'https://user@region-b.example.test:50071' \
  'https://:50071' \
  'https://region-b.example.test:65536'; do
  assert_render_fails "llmRequestRouter.discovery.remoteWatchUrls entries must be explicit http:// or https:// URIs" \
    --set llmRequestRouter.discovery.allowInsecureRemoteWatchHttp=true \
    --set-string "llmRequestRouter.discovery.remoteWatchUrls[0]=${invalid_remote_url}"
done

# SDD D-DSC-01: replica IDs are unique across the environment when the region is
# set; without it the ID stays the pod name.
default_region_args="$(workload_args "${secure_remote_manifest}" Deployment)"
printf '%s\n' "${default_region_args}" | grep -qx -- '--stargate-id=$(POD_NAME)' || fail "default Stargate ID changed"
if printf '%s\n' "${default_region_args}" | grep -q -- '^--region='; then
  fail "--region rendered without a region"
fi
region_manifest="${tmp_dir}/region.yaml"
render "${region_manifest}" \
  --set llmRequestRouter.discovery.region=region-a \
  --set-string 'llmRequestRouter.discovery.remoteRegions.region-b=https://region-b.example.test:50071'
region_args="$(workload_args "${region_manifest}" Deployment)"
printf '%s\n' "${region_args}" | grep -qx -- '--stargate-id=region-a/$(POD_NAME)' || fail "Stargate ID is not region-qualified"
printf '%s\n' "${region_args}" | grep -qx -- '--region=region-a' || fail "Stargate missing --region"
printf '%s\n' "${region_args}" | grep -qx -- '--remote-region=region-b=https://region-b.example.test:50071' || fail "Stargate missing --remote-region"
printf '%s\n' "${region_args}" | grep -qx -- '--remote-regions-startup-wait-ms=10000' || fail "default startup hold is not 10000 ms"
if printf '%s\n' "${default_region_args}" | grep -q -- '^--remote-regions-startup-wait-ms='; then
  fail "startup hold rendered without remoteRegions"
fi
# SDD D-DSC-01: with the backend router and a region, the replica ingress address WatchStargates
# v2 lists for peers is the address Pylons already dial; without a region the flag is absent;
# discovery.replicaIngressAddress wins.
dial_addr="$(printf '%s\n' "${region_args}" | sed -n 's/^--reverse-tunnel-pylon-dial-addr=//p')"
[[ -n "${dial_addr}" ]] || fail "no --reverse-tunnel-pylon-dial-addr rendered with the backend router"
printf '%s\n' "${region_args}" | grep -qx -- "--replica-ingress-address=${dial_addr}" || fail "--replica-ingress-address is not the reverse tunnel dial address"
if printf '%s\n' "${default_region_args}" | grep -q -- '^--replica-ingress-address='; then
  fail "--replica-ingress-address rendered without a region"
fi
ingress_override_manifest="${tmp_dir}/ingress-override.yaml"
render "${ingress_override_manifest}" \
  --set llmRequestRouter.discovery.region=region-a \
  --set llmRequestRouter.discovery.replicaIngressAddress=ingress.example.test:50072
ingress_override_args="$(workload_args "${ingress_override_manifest}" Deployment)"
printf '%s\n' "${ingress_override_args}" | grep -qx -- '--replica-ingress-address=ingress.example.test:50072' || fail "replicaIngressAddress override not rendered"
[[ "$(printf '%s\n' "${ingress_override_args}" | grep -c -- '^--replica-ingress-address=')" == 1 ]] || fail "--replica-ingress-address rendered more than once"
# SDD D-DSC-04: a short heartbeat shortens the startup hold to two heartbeats, so
# Stargate never has to clamp it.
short_heartbeat_manifest="${tmp_dir}/short-heartbeat.yaml"
render "${short_heartbeat_manifest}" \
  --set llmRequestRouter.discovery.region=region-a \
  --set llmRequestRouter.discovery.watchHeartbeatMs=2000 \
  --set-string 'llmRequestRouter.discovery.remoteRegions.region-b=https://region-b.example.test:50071'
short_heartbeat_args="$(workload_args "${short_heartbeat_manifest}" Deployment)"
printf '%s\n' "${short_heartbeat_args}" | grep -qx -- '--remote-regions-startup-wait-ms=4000' || fail "startup hold is not two heartbeats"
assert_render_fails "llmRequestRouter.discovery.region must not contain /" \
  --set llmRequestRouter.discovery.region=a/b
assert_render_fails "llmRequestRouter.discovery.remoteRegions requires llmRequestRouter.discovery.region" \
  --set-string 'llmRequestRouter.discovery.remoteRegions.region-b=https://region-b.example.test:50071'

echo "dual workload render checks passed"
