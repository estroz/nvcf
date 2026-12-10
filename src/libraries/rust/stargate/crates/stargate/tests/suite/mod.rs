// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

mod forwarding_integration;
mod grpc_bind_failure;
mod grpc_forwarding;
mod health_lifecycle;
mod integration;
mod lifecycle;
mod load_balancing;
mod model_routing;
mod multi_model;
mod pool_relay;
mod proxy_contract;
// D-PRL-09 (SRD PRL-01, PSA-10): Pylon's pool path still embeds the relay role that wire protocol 4
// removed (pool-link `relay`), so a protocol 4 Stargate refuses its control stream. Its end-to-end
// tests come back with the Pylon relay (Pylon relay workstream); `pool_relay` covers Stargate's
// side of protocol 4 with pool-link's relay and proxies.
#[cfg(any())]
mod pylon_pool_path;
mod quic_forwarding;
mod registration;
mod request_contract;
mod reverse_tunnel;
mod routing_expressions;
mod routing_key;
mod stats_discovery;
mod watch_stargates_v2;
