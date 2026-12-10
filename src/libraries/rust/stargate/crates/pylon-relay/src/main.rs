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

//! The `pylon-relay` binary: the Pylon pool relay of L2 (SDD 3.6, D-PRL-09). See the
//! `pylon_relay` crate docs for what it does and what the pylon-operator renders for it.

use clap::Parser;
use pylon_relay::config::RelayArgs;
use tracing_subscriber::EnvFilter;

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .with_target(false)
        .compact()
        .init();
    // D-SEC-02 (SRD SEC-L2-02): one TLS provider for every connection, as every binary of the
    // workspace (`stargate_tls::install_default_crypto_provider`).
    stargate_tls::install_default_crypto_provider();
    let args = RelayArgs::parse();
    // D-DEP-09 (SRD MDL-01, PSA-08), D-SEC-02 (SRD SEC-L2-02): a bad or insecure configuration
    // fails before anything starts.
    let config = args.resolve(|name| std::env::var(name).ok())?;
    pylon_relay::run_process(config).await
}
