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

//! `qpp-router`: runs the passthrough router, or the terminating baseline, as its own process
//! (the benches measure its CPU time from outside).
//!
//! Prints `LISTEN <addr>` on stdout once bound, then reads commands from stdin: `stats` prints
//! one JSON line of counters, `quit` (or end of input) exits.
//!
//! ```text
//! qpp-router --mode passthrough --backend replica-0.l2.test=1@127.0.0.1:4433
//! qpp-router --mode terminate --backend replica-0.l2.test=1@127.0.0.1:4433 \
//!     --cert relay.pem --key relay-key.pem --ca ca.pem
//! ```

use std::collections::HashMap;
use std::io::{BufRead, Write};
use std::net::SocketAddr;
use std::path::PathBuf;

use anyhow::Context;
use clap::{Parser, ValueEnum};
use quic_passthrough_poc::cid::CidLayout;
use quic_passthrough_poc::router::BackendSpec;
use quic_passthrough_poc::server::{FlowLimits, PassthroughRouter, RouterConfig};
use quic_passthrough_poc::terminating::TerminatingRelay;

#[derive(Clone, Copy, Debug, ValueEnum)]
enum Mode {
    /// Forward QUIC without terminating TLS (the design under test).
    Passthrough,
    /// Terminate TLS and relay streams with stargate-forwarding (today's router).
    Terminate,
    /// Measurement floor: the passthrough router's sockets and tasks without any parsing; every
    /// datagram goes to the first backend.
    PlainRelay,
}

#[derive(Debug, Parser)]
#[command(about = "QUIC passthrough POC router")]
struct Args {
    #[arg(long, value_enum, default_value = "passthrough")]
    mode: Mode,
    #[arg(long, default_value = "127.0.0.1:0")]
    listen: SocketAddr,
    /// A backend as name=server_id@addr (repeat). Terminate mode ignores the server ID.
    #[arg(long = "backend", required = true)]
    backends: Vec<BackendSpec>,
    /// Connection ID layout: config ID, server ID and nonce lengths.
    #[arg(long, default_value_t = 0)]
    config_id: u8,
    #[arg(long, default_value_t = 2)]
    server_id_len: usize,
    #[arg(long, default_value_t = 5)]
    nonce_len: usize,
    /// Terminate mode: the relay's certificate and key (PEM) and the upstream trust (PEM).
    #[arg(long)]
    cert: Option<PathBuf>,
    #[arg(long)]
    key: Option<PathBuf>,
    #[arg(long)]
    ca: Option<PathBuf>,
    /// Flow table bound and new-flow rate limits (total, and per client IP address).
    #[arg(long, default_value_t = FlowLimits::default().max_flows)]
    max_flows: usize,
    /// Capacity reserved for unverified flows (they evict only each other); verified flows get
    /// the rest of --max-flows.
    #[arg(long, default_value_t = FlowLimits::default().max_unverified_flows)]
    max_unverified_flows: usize,
    #[arg(long, default_value_t = FlowLimits::default().new_flows_per_s)]
    new_flows_per_s: f64,
    #[arg(long, default_value_t = FlowLimits::default().new_flows_burst)]
    new_flows_burst: f64,
    #[arg(long, default_value_t = FlowLimits::default().new_flows_per_s_per_source)]
    new_flows_per_s_per_source: f64,
    #[arg(long, default_value_t = FlowLimits::default().new_flows_burst_per_source)]
    new_flows_burst_per_source: f64,
    /// Tokio worker threads; 0 runs everything on one thread (current-thread runtime).
    #[arg(long, default_value_t = 0)]
    threads: usize,
}

enum Running {
    Passthrough(PassthroughRouter),
    Terminate(TerminatingRelay),
}

impl Running {
    fn stats(&self) -> serde_json::Value {
        match self {
            Self::Passthrough(router) => {
                serde_json::to_value(router.counters().snapshot()).unwrap_or_default()
            }
            Self::Terminate(relay) => serde_json::json!({ "relayed": relay.relayed() }),
        }
    }
}

fn read(path: &Option<PathBuf>, what: &str) -> anyhow::Result<String> {
    let path = path
        .as_ref()
        .with_context(|| format!("terminate mode needs --{what}"))?;
    std::fs::read_to_string(path).with_context(|| format!("read {}", path.display()))
}

fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .with_writer(std::io::stderr)
        .init();
    let args = Args::parse();
    let runtime = match args.threads {
        0 => tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?,
        threads => tokio::runtime::Builder::new_multi_thread()
            .worker_threads(threads)
            .enable_all()
            .build()?,
    };
    let running = runtime.block_on(async {
        anyhow::Ok(match args.mode {
            Mode::Passthrough | Mode::PlainRelay => {
                let mut config = RouterConfig::new(args.listen, args.backends.clone());
                config.plain_relay = matches!(args.mode, Mode::PlainRelay);
                config.flows = FlowLimits {
                    max_flows: args.max_flows,
                    max_unverified_flows: args.max_unverified_flows,
                    new_flows_per_s: args.new_flows_per_s,
                    new_flows_burst: args.new_flows_burst,
                    new_flows_per_s_per_source: args.new_flows_per_s_per_source,
                    new_flows_burst_per_source: args.new_flows_burst_per_source,
                    ..FlowLimits::default()
                };
                config.layout = CidLayout {
                    config_id: args.config_id,
                    server_id_len: args.server_id_len,
                    nonce_len: args.nonce_len,
                };
                Running::Passthrough(PassthroughRouter::start(config).await?)
            }
            Mode::Terminate => {
                // As stargate-k8s-router does at startup.
                stargate_tls::install_default_crypto_provider();
                let routes: HashMap<String, SocketAddr> = args
                    .backends
                    .iter()
                    .map(|backend| (backend.name.clone(), backend.addr))
                    .collect();
                Running::Terminate(
                    TerminatingRelay::start(
                        args.listen,
                        routes,
                        &read(&args.cert, "cert")?,
                        &read(&args.key, "key")?,
                        &read(&args.ca, "ca")?,
                    )
                    .await?,
                )
            }
        })
    })?;
    let addr = match &running {
        Running::Passthrough(router) => router.local_addr(),
        Running::Terminate(relay) => relay.local_addr()?,
    };
    // The runtime runs on its own thread, so a current-thread runtime keeps serving while this
    // thread reads commands.
    let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();
    let serving = std::thread::spawn(move || {
        runtime.block_on(async {
            let _ = stop_rx.await;
        });
        runtime
    });
    let mut stdout = std::io::stdout();
    writeln!(stdout, "LISTEN {addr}")?;
    stdout.flush()?;
    for line in std::io::stdin().lock().lines() {
        match line?.trim() {
            "stats" => {
                writeln!(stdout, "{}", running.stats())?;
                stdout.flush()?;
            }
            "quit" => break,
            _ => {}
        }
    }
    let _ = stop_tx.send(());
    let runtime = serving
        .join()
        .map_err(|_| anyhow::anyhow!("router runtime thread panicked"))?;
    {
        let _guard = runtime.enter();
        drop(running);
    }
    runtime.shutdown_timeout(std::time::Duration::from_secs(1));
    Ok(())
}
