#!/usr/bin/env bash
# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0
#
# Builds the Stargate and Pylon images (Pylon with the relay binary
# pylon-relay) with Docker, tagged like the Bazel image_load targets so the
# rest of the workflow is unchanged. See docker/Dockerfile for why Bazel is not
# used for these two. Compatible with bash 3.2.
#
#   E2E_POOL_LINK_SRC  the ai-dynamo checkout with lib/global/pool-link
#                      (default: the path Stargate's Cargo.toml names)

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../../.." && pwd)"
STARGATE_SRC="${REPO_ROOT}/src/libraries/rust/stargate"
STAGE="${E2E_WORK_DIR:-${TMPDIR:-/tmp}/pylon-operator-k3d-e2e}/pool-link-ctx"
STARGATE_IMAGE="${E2E_STARGATE_IMAGE:-src/libraries/rust/stargate/crates/stargate:latest}"
PYLON_IMAGE="${E2E_PYLON_IMAGE:-src/libraries/rust/stargate/crates/pylon:latest}"

command -v docker >/dev/null 2>&1 || { echo "images.sh: docker is required" >&2; exit 2; }

rel="$(sed -n 's/^dynamo-pool-link *= *{[^}]*path *= *"\([^"]*\)".*/\1/p' "${STARGATE_SRC}/Cargo.toml" | head -n 1)"
if [ -z "${rel}" ]; then
  echo "images.sh: ${STARGATE_SRC}/Cargo.toml has no dynamo-pool-link path dependency" >&2
  exit 2
fi
# The dependency's relative path must resolve in the container as on the
# host: put the workspace as many levels below /b as the path has "..".
ups=0
rest="${rel}"
while [ "${rest#../}" != "${rest}" ]; do
  ups=$((ups + 1))
  rest="${rest#../}"
done
stargate_dir="/b"
i=0
while [ "${i}" -lt "${ups}" ]; do
  stargate_dir="${stargate_dir}/d${i}"
  i=$((i + 1))
done
case "${rest}" in
  */lib/global/pool-link) ;;
  *) echo "images.sh: dynamo-pool-link path '${rel}' does not end in lib/global/pool-link" >&2; exit 2 ;;
esac
dynamo_root="/b/${rest%/lib/global/pool-link}"
pool_link_src="${E2E_POOL_LINK_SRC:-$(cd "${STARGATE_SRC}" && cd "${rel%/lib/global/pool-link}" && pwd)}"
[ -f "${pool_link_src}/Cargo.toml" ] && [ -f "${pool_link_src}/lib/global/pool-link/Cargo.toml" ] \
  || { echo "images.sh: ${pool_link_src} has no Cargo.toml and lib/global/pool-link; set E2E_POOL_LINK_SRC" >&2; exit 2; }

# Only what cargo needs: the workspace root manifest (pool-link inherits from
# it) and the crate.
rm -rf "${STAGE}"
mkdir -p "${STAGE}/lib/global"
cp "${pool_link_src}/Cargo.toml" "${STAGE}/Cargo.toml"
tar -C "${pool_link_src}/lib/global" --exclude target --exclude .git -cf - pool-link | tar -C "${STAGE}/lib/global" -xf -

# git_rev DIR: the commit of the checkout holding DIR, with "-dirty" when it has
# uncommitted changes (the staged pool-link is the working tree, not the commit).
git_rev() {
  local rev
  rev="$(git -C "$1" rev-parse HEAD 2>/dev/null)" || { printf 'unknown'; return; }
  if [ -n "$(git -C "$1" status --porcelain 2>/dev/null | head -n 1)" ]; then
    rev="${rev}-dirty"
  fi
  printf '%s' "${rev}"
}
nvcf_commit="$(git_rev "${REPO_ROOT}")"
pool_link_commit="$(git_rev "${pool_link_src}/lib/global/pool-link")"

for pair in "stargate-runtime ${STARGATE_IMAGE}" "pylon-runtime ${PYLON_IMAGE}"; do
  target="${pair%% *}"
  tag="${pair#* }"
  echo "docker build ${tag} (target ${target}, pool-link from ${pool_link_src})"
  docker build -f "${SCRIPT_DIR}/docker/Dockerfile" --target "${target}" \
    --build-context "dynamo=${STAGE}" \
    --build-arg "STARGATE_DIR=${stargate_dir}" --build-arg "DYNAMO_ROOT=${dynamo_root}" \
    --build-arg "NVCF_COMMIT=${nvcf_commit}" --build-arg "POOL_LINK_COMMIT=${pool_link_commit}" \
    -t "${tag}" "${STARGATE_SRC}"
done
rm -rf "${STAGE}"
