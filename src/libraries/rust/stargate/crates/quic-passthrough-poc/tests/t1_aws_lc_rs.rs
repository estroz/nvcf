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

//! T1 (a): the ClientHello of a pool proxy client (pool-link's config builder) with aws-lc-rs
//! installed as the process default, as Pylon and pylon-relay install it. Own test binary: the
//! default provider is process-wide.

mod common;

use common::{NAMES, Region, connect, echo, install_aws_lc_rs};
use quic_passthrough_poc::first_flight::capture;

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn t1_aws_lc_rs_client_hello_spans_two_initials_and_routes() {
    install_aws_lc_rs();
    let region = Region::start(&NAMES).await;
    let flight = capture(region.client_config(), NAMES[0]).await.unwrap();
    eprintln!("T1 aws-lc-rs: {}", serde_json::to_string(&flight).unwrap());
    let hello = &flight.client_hello;
    assert_eq!(hello.server_name.as_deref(), Some(NAMES[0]));
    assert_eq!(hello.key_shares[0].group_name, "X25519MLKEM768");
    assert!(hello.len > 1200, "ClientHello of {} bytes", hello.len);
    assert!(flight.initial_datagrams >= 2);

    // The router reassembles it across the Initials and routes the real connection.
    let router = region.router().await;
    let client = region.client();
    let connection = connect(&client, router.local_addr(), NAMES[0])
        .await
        .unwrap();
    assert_eq!(echo(&connection, b"pq").await, b"pq");
    let counters = router.counters().snapshot();
    assert_eq!(counters.client_hellos_routed, 1);
    assert!(
        counters.held >= 1,
        "the first Initial was held for the second"
    );
}
