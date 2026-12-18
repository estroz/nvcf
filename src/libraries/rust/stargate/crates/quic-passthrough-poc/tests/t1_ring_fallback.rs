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

//! T1 (b): the ClientHello of a pool proxy client with no process default provider installed,
//! so pool-link falls back to ring, as in the Dynamo frontend and dynamo-l2-relay (neither
//! installs one). Own test binary: the default provider is process-wide.

mod common;

use common::{NAMES, Region, connect, echo};
use quic_passthrough_poc::first_flight::capture;

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn t1_ring_client_hello_fits_one_initial_and_routes() {
    assert!(rustls::crypto::CryptoProvider::get_default().is_none());
    let region = Region::start(&NAMES).await;
    let flight = capture(region.client_config(), NAMES[1]).await.unwrap();
    eprintln!("T1 ring: {}", serde_json::to_string(&flight).unwrap());
    let hello = &flight.client_hello;
    assert_eq!(hello.server_name.as_deref(), Some(NAMES[1]));
    assert_eq!(hello.key_shares[0].group_name, "X25519");
    assert!(
        !hello
            .key_shares
            .iter()
            .any(|share| share.group_name.contains("MLKEM"))
    );
    assert_eq!(flight.initial_datagrams, 1);

    let router = region.router().await;
    let client = region.client();
    let connection = connect(&client, router.local_addr(), NAMES[1])
        .await
        .unwrap();
    assert_eq!(echo(&connection, b"classic").await, b"classic");
    let counters = router.counters().snapshot();
    assert_eq!(counters.client_hellos_routed, 1);
    assert_eq!(counters.held, 0);
}
