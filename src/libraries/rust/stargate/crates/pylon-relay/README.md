<!--
SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
SPDX-License-Identifier: Apache-2.0
-->

# pylon-relay: the Pylon pool relay of L2

The separate pool relay for OpenAI HTTP pools (L2 SDD 3.6, D-PRL-09): one Deployment per
InferenceEndpoint, at least two replicas, active-active. Each replica announces the pool to
every Stargate replica, holds its lease, reads every Pylon replica's accounting feed, checks the
engine once for the whole pool (`/health`, `/v1/models` per declared model), and publishes the
pool keyed by Pylon replica. The pool-wide readiness from the engine checks is active or absent
only: one sample through the engine Service never makes the pool inactive; each Pylon's feed
reports its own engine's readiness. The Pylons keep admission, accounting, drain handling and the
serving tunnel, and open no control stream.

The crate is pool-link's relay core (`dynamo-pool-link`, module `relay`) plus the Pylon inputs:
the proxy roster from the Pylon Service's EndpointSlices (`src/roster.rs`) and the pool-wide
state from the engine checks (`src/engine.rs`). Calibration and canaries stay in Pylon.

`src/lib.rs` is the reference: every flag and variable, the ports, probes, mounts, RBAC and
NetworkPolicy the pylon-operator renders for the relay and for the Pylons (D-DEP-09).
`docs/pylon-relay.md` is the operator-facing page. In short:

- Binary: `pylon-relay` (`cargo build --release -p pylon-relay`; in the Pylon image); flags fall
  back to `L2_RELAY_*` variables (`pylon-relay --help`).
- Required: `L2_RELAY_DECLARATION`, `L2_RELAY_SEED`, `L2_RELAY_STARGATE_CA`,
  `L2_RELAY_STARGATE_TOKEN` (audience `stargate`), `L2_RELAY_FEED_TOKEN` (audience `l2-feed`),
  `L2_RELAY_FEED_CA`, `L2_RELAY_PROXY_SERVICE`, `L2_RELAY_FEED_PORT`, `L2_RELAY_ENGINE_URL`,
  `POD_UID`, `POD_NAMESPACE`; `L2_RELAY_PRODUCTION_CONFIG_CHECK=true` in production (refuses
  insecure trust, an http seed, no Stargate token, `--proxy`, a replica ID that is not the pod
  UID).
- HTTP port 8080: `/health` (readiness: a declaration read and a member of a Stargate replica),
  `/live`, `/metrics` (`l2_relay_*`, `pylon_relay_engine_checks_total`).
- RBAC: `endpointslices.discovery.k8s.io` get/list/watch in the endpoint's namespace.

Tests (unit, and end to end over real QUIC with an in-process Stargate, a real Pylon feed and an
in-process engine):

```bash
cargo test -p pylon-relay
```
