# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0
#
# Image build for the L2 e2e topology (D-TST-01 (SRD PRC-01)): Stargate (with the
# backend router), Pylon (with the Pylon pool relay, `pylon-relay`, D-DEP-09), mock-dynamo
# and the dev worker-auth fixture from one cargo build. Harness-owned replacement for src/libraries/rust/stargate/Dockerfile,
# which cannot build a Stargate workspace that has a path dependency outside its
# directory (dynamo-pool-link, in the ai-dynamo checkout).
#
# Build context: the Stargate workspace directory (L2_STARGATE_SRC).
# Named build context `dynamo`: a small staging directory with the dynamo
# workspace root Cargo.toml and lib/global/pool-link, which l2.py builds and
# passes as --build-context dynamo=<dir>. STARGATE_DIR and DYNAMO_ROOT are the
# in-container paths l2.py computes so the workspace's relative path dependency
# resolves exactly as on the host. Native architecture only (no cross build).
#
#   l2.py images    # does all of this; do not run docker build by hand

ARG STARGATE_DIR=/usr/src/stargate
ARG DYNAMO_ROOT=/usr/src/dynamo-unused

FROM rust:1.97-bookworm AS builder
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
    --mount=type=cache,id=l2e2e-target,target=${STARGATE_DIR}/target \
    set -eux; \
    touch crates/proto/proto/*.proto crates/protocol/quic.capnp 2>/dev/null || true; \
    cargo build --release -p stargate -p stargate-k8s-router -p mock-dynamo -p pylon -p pylon-relay; \
    mkdir -p /out; \
    for bin in stargate stargate-k8s-router stargate-dev-auth mock-dynamo pylon pylon-relay; do \
        cp target/release/${bin} /out/; \
    done

FROM nvcr.io/nvidia/distroless/cc:v4.1.8@sha256:6578cff0c733f579a3d3dcc9134b7d65fb414dd0b13490d56e2546291222b203 AS runtime-base
USER 1000:1000

# Also carries stargate-k8s-router: the chart runs it from this image.
FROM runtime-base AS stargate-runtime
COPY --from=builder /out/stargate /usr/local/bin/stargate
COPY --from=builder /out/stargate-k8s-router /usr/local/bin/stargate-k8s-router
ENTRYPOINT ["stargate"]

# Also carries pylon-relay (D-DEP-09, D-PRL-09): the relay Deployment runs this image with
# command ["pylon-relay"], as the pylon-operator renders it.
FROM runtime-base AS pylon-runtime
COPY --from=builder /out/pylon /usr/local/bin/pylon
COPY --from=builder /out/pylon-relay /usr/local/bin/pylon-relay
ENTRYPOINT ["pylon"]

FROM runtime-base AS mock-dynamo-runtime
COPY --from=builder /out/mock-dynamo /usr/local/bin/mock-dynamo
ENTRYPOINT ["mock-dynamo"]

FROM runtime-base AS dev-auth-runtime
COPY --from=builder /out/stargate-dev-auth /usr/local/bin/stargate-dev-auth
ENTRYPOINT ["stargate-dev-auth"]
