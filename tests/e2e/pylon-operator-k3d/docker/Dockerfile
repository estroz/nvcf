# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0
#
# Rust images for the Pylon Operator k3d end-to-end test: Stargate (the LLM
# request router), and Pylon with the pool relay binary `pylon-relay` (L2 SDD
# D-DEP-09, D-PRL-09), which the operator runs as command `pylon-relay` in the
# same image. The Bazel targets build neither pylon-relay nor a Stargate
# workspace with a path dependency outside its directory (dynamo-pool-link, in
# the ai-dynamo checkout), so `images.sh` builds them here.
#
# Build context: the Stargate workspace directory. Named build context
# `dynamo`: a staging directory with the dynamo workspace root Cargo.toml and
# lib/global/pool-link, which images.sh builds and passes. STARGATE_DIR and
# DYNAMO_ROOT are the in-container paths images.sh computes so the workspace's
# relative path dependency resolves as on the host. Native architecture only.
#
#   make -C tests/e2e/pylon-operator-k3d rust-images   # does all of this

ARG STARGATE_DIR=/usr/src/stargate
ARG DYNAMO_ROOT=/usr/src/dynamo-unused

# Pinned by digest (tag 1.97-bookworm, checked 2026-12-11) so the toolchain does
# not move between builds; apt packages follow the Debian bookworm archive.
FROM rust:1.97-bookworm@sha256:0e2bcaef56d041a486784e54104a81aebe0da44bd03019bd70bc0401e42e4a97 AS builder
ARG STARGATE_DIR
ARG DYNAMO_ROOT
RUN apt-get update \
    && apt-get install -y --no-install-recommends build-essential ca-certificates capnproto protobuf-compiler \
    && rm -rf /var/lib/apt/lists/*
WORKDIR ${STARGATE_DIR}
COPY --from=dynamo / ${DYNAMO_ROOT}/
COPY rust-toolchain.toml Cargo.toml Cargo.lock ./
COPY crates ./crates
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/usr/local/cargo/git \
    --mount=type=cache,id=pylon-op-e2e-target,target=${STARGATE_DIR}/target \
    set -eux; \
    touch crates/proto/proto/*.proto crates/protocol/quic.capnp 2>/dev/null || true; \
    cargo build --locked --release -p stargate -p pylon -p pylon-relay; \
    mkdir -p /out; \
    for bin in stargate pylon pylon-relay; do \
        cp target/release/${bin} /out/; \
    done

FROM nvcr.io/nvidia/distroless/cc:v4.1.8@sha256:6578cff0c733f579a3d3dcc9134b7d65fb414dd0b13490d56e2546291222b203 AS runtime-base
# What the image was built from (images.sh passes both; "unknown" otherwise).
# The arguments sit after the builder stage, so they never invalidate its cache.
ARG NVCF_COMMIT=unknown
ARG POOL_LINK_COMMIT=unknown
LABEL org.opencontainers.image.revision="${NVCF_COMMIT}" \
      com.nvidia.pylon-operator-e2e.pool-link-revision="${POOL_LINK_COMMIT}"
USER 1000:1000

FROM runtime-base AS stargate-runtime
COPY --from=builder /out/stargate /usr/local/bin/stargate
ENTRYPOINT ["stargate"]

# Also carries pylon-relay: the relay Deployment runs this image with command
# ["pylon-relay"], as the Pylon Operator renders it.
FROM runtime-base AS pylon-runtime
COPY --from=builder /out/pylon /usr/local/bin/pylon
COPY --from=builder /out/pylon-relay /usr/local/bin/pylon-relay
ENTRYPOINT ["pylon"]
