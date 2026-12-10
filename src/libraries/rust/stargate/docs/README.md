# Stargate Documentation

Use this page to choose the smallest feature-level context for a change. Exact
external behavior belongs in the linked contract/reference pages, source, and
tests. This page is navigation, not a second architecture specification.

## Features

| Need | Start here | Important code and tests | Detailed contracts |
| --- | --- | --- | --- |
| Run the local stack or make a first request | [Local quickstart](getting-started/local-quickstart.md) | `kustomize/`, `crates/mock-dynamo`, `crates/pylon` | [Pylon onboarding](operations/pylon-onboarding.md) |
| Integrate a gateway or use the HTTP proxy | [API gateway contract](api-gateway-contract.md) | `crates/stargate/src/http_proxy.rs`, `crates/stargate/tests/suite/proxy_contract.rs` | [gRPC API](reference/grpc-api.md), [config and environment](reference/config-and-env.md) |
| Change registration, routing, retries, or clusters | [Multi-backend cluster routing](multi-backend-clusters.md) | `crates/stargate/src/routing_state/`, `crates/stargate/src/load_balancer/`, lifecycle and proxy tests | [Feature and behavior tests](feature-behavior-test-matrix.md) |
| Configure load-balancing algorithms or request overrides | [Load balancer configuration](load-balancer-configuration.md) | `crates/stargate/src/load_balancer/`, `crates/stargate/src/http_proxy/` | [NVCF request-router metrics](../../../../../docs/observability/metrics/llm-request-router/metrics.md), [API gateway contract](api-gateway-contract.md) |
| Add or onboard a pylon model | [Pylon onboarding](operations/pylon-onboarding.md) | `crates/pylon-lib/src/`, `crates/pylon/src/` | [Runtime stats interface](runtime-stats-interface.md), [CLI reference](reference/cli.md) |
| Configure pool or gateway authentication, issuer registry, production checks | [Pool and upstream authentication](pool-authentication.md) | `crates/stargate/src/auth/`, `crates/stargate/src/main/startup.rs` | [API gateway contract](api-gateway-contract.md) |
| Run Pylon as an L2 pool proxy (projected token, pool declaration, accounting feed, session header, readiness, drain) | [Pylon pool path](pylon-pool-path.md) | `crates/pylon-lib/src/l2.rs`, `crates/pylon/src/startup.rs`, `crates/stargate/tests/suite/pylon_pool_path.rs` | [Pylon pool relay](pylon-relay.md), [pool control stream](pool-control-stream.md), [pool authentication](pool-authentication.md) |
| Run the Pylon pool relay (announcement, lease, roster, engine checks, `poolState`) | [Pylon pool relay](pylon-relay.md) | `crates/pylon-relay/`, `crates/pylon-relay/tests/relay.rs` | [Pylon pool path](pylon-pool-path.md), [pool control stream](pool-control-stream.md) |
| Change the handshake v2, the pool control stream, pool membership, leases or freshness | [Pool control stream and pool view](pool-control-stream.md) | `crates/stargate/src/tunnel/reverse/control.rs`, `crates/stargate/src/routing_state/pool_view.rs`, `crates/stargate/src/tunnel/control_tests.rs` | [Pool and upstream authentication](pool-authentication.md), [multi-backend cluster routing](multi-backend-clusters.md) |
| Drain pools top-down (drain ConfigMaps, entry schema, `drain` frame) or set up the GitLab and Argo CD drain source | [L2 top-down drains](l2-drains.md), [GitLab and Argo CD setup](l2-drains-gitops.md) | `crates/stargate/src/drains.rs` and `drains/`, `crates/stargate/src/tunnel/reverse/control.rs`, `deploy/helm/llm-request-router/llm-request-router` | [Pool control stream](pool-control-stream.md), [Pylon pool path](pylon-pool-path.md) |
| Read pool and model state as an operator (metrics, `/debug/state` on the restricted listener) | [Operator read API](operator-read-api.md) | `crates/stargate/src/operator_api.rs`, `crates/stargate/src/operator_api/pool_metrics.rs` | [L2 top-down drains](l2-drains.md), [replica discovery](replica-discovery.md) |
| Change WatchStargates, the replica list, replica states, other regions, or pool coverage | [Stargate replica discovery](replica-discovery.md) | `crates/stargate/src/control_plane/replica_list.rs`, `crates/stargate/src/control_plane/watch_stargates.rs`, `crates/stargate/tests/suite/watch_stargates_v2.rs` | [Pool and upstream authentication](pool-authentication.md), [pool control stream](pool-control-stream.md) |
| Change QUIC, HTTP/3, WebTransport, or backend connectivity | [Tunnel transport selection](tunnel-transports.md) | `crates/protocol/` (re-export; the wire code is `src/wire/` in dynamo-pool-link), `crates/pylon-lib/src/quic_http_tunnel/`, `crates/stargate-k8s-router/` | [Deployment shape](operations/deployment-shape.md) |
| Deploy or operate Stargate and pylon in Kubernetes | [Deployment shape](operations/deployment-shape.md) | `kustomize/`, `scripts/run_k8s_integ.py`, `scripts/run_tilt.py` | [Pylon onboarding](operations/pylon-onboarding.md), [troubleshooting](operations/troubleshooting.md) |
| Debug metrics, traces, or request routing | [Observability](operations/observability.md) | `crates/stargate/src/metrics.rs`, `crates/pylon-lib/src/metrics.rs` | [Metrics reference](reference/metrics.md), [API gateway contract](api-gateway-contract.md) |
| Change tests, coverage, CI, or behavior validation | [Feature and behavior tests](feature-behavior-test-matrix.md) | `scripts/`, focused Rust tests, `scripts/check_pr.sh` | [Coverage and test quality](code-coverage.md), [scripts guide](../scripts/README.md) |
| Run benchmarks or interpret performance evidence | [Local benchmark runner](local-benchmark-runner.md) | `crates/stargate-bench/`, `scripts/profile_stargate_bench.sh` | [Tunnel transport selection](tunnel-transports.md) |
| Find exact flags, environment variables, APIs, or metric names | [CLI reference](reference/cli.md) | `crates/stargate/src/main.rs`, `crates/pylon/src/main.rs`, `crates/proto/proto/` | [Config and environment](reference/config-and-env.md), [gRPC API](reference/grpc-api.md), [metrics](reference/metrics.md) |
| Handle releases or an operational incident | [Release Please layout](release-please.md) | `.release-please-manifest.json`, `.buildkite/`, `scripts/` | [Troubleshooting](operations/troubleshooting.md), [observability](operations/observability.md) |

## Contract Pages

Keep these pages detailed and source-backed because other systems, operators,
or automated checks consume their exact behavior:

- [API gateway contract](api-gateway-contract.md)
- [Runtime stats interface](runtime-stats-interface.md)
- [Tunnel transport selection](tunnel-transports.md)
- [Pool and upstream authentication](pool-authentication.md)
- [Pool control stream and pool view](pool-control-stream.md)
- [Pylon as an L2 pool proxy](pylon-pool-path.md)
- [Pylon pool relay](pylon-relay.md)
- [L2 top-down drains](l2-drains.md) and its internal [GitLab and Argo CD setup](l2-drains-gitops.md)
- [Operator read API](operator-read-api.md)
- [Stargate replica discovery](replica-discovery.md)
- [Multi-backend cluster routing](multi-backend-clusters.md)
- [Load balancer configuration](load-balancer-configuration.md)
- [CLI reference](reference/cli.md)
- [Config and environment](reference/config-and-env.md)
- [gRPC and protobuf API](reference/grpc-api.md)
- [Metrics reference](reference/metrics.md)
- [Feature and behavior tests](feature-behavior-test-matrix.md)

## Diagrams

PlantUML source lives in [diagrams](diagrams/). Render it with:

```bash
scripts/watch_puml.sh docs/diagrams
```
