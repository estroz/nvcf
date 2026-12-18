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

//! `qpp-bench`: the measurements of RESULTS.md. Every subcommand prints one JSON document on
//! stdout and a human summary on stderr. All numbers are single-machine loopback numbers.
//!
//! - `t1 --provider aws-lc-rs|ring|none`: ClientHello size and Initial datagrams of a pool
//!   proxy client (one provider per process: the default provider is process-wide).
//! - `latency`: added latency per small request: direct, passthrough, terminating.
//! - `throughput`: bulk streams over N connections, router CPU per packet and per GB.
//! - `stall`: stream stall on client rebinding, a flow move, and a router stop.
//! - `flood`: Initial flood drops per second per core.
//!
//! The routers run as `qpp-router` child processes (next to this binary) so their CPU time can
//! be read with `ps`; clients and backends run in this process.

use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, Write};
use std::net::{Ipv4Addr, SocketAddr};
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering::Relaxed};
use std::time::{Duration, Instant};

use anyhow::Context;
use clap::{Parser, Subcommand, ValueEnum};
use quic_passthrough_poc::backend::{
    OP_DOWNLOAD, OP_ECHO, OP_UPLOAD, TestBackend, UdpSink, UdpTotals,
};
use quic_passthrough_poc::certs::{Identity, TestCa};
use quic_passthrough_poc::cid::CidLayout;
use quic_passthrough_poc::client::{client_endpoint, loopback_socket, pool_client_config};
use quic_passthrough_poc::first_flight::capture;
use quic_passthrough_poc::lb::MiniLb;
use quic_passthrough_poc::probe::{PingPong, StallReport};
use quic_passthrough_poc::router::{
    BackendSpec, Counters, CountersSnapshot, Decision, DropReason, Limits, RouterCore, RoutingTable,
};
use quic_passthrough_poc::server::{PassthroughRouter, RouterConfig};
use quic_passthrough_poc::synth::{
    FloodShape, FloodTarget, flood_datagrams, spoofed_short_headers,
};
use serde::Serialize;
use serde_json::{Value, json};

const NAME: &str = "replica-0.l2.test";
const SERVER_ID: u64 = 1;

#[derive(Debug, Parser)]
#[command(about = "QUIC passthrough POC measurements")]
struct Cli {
    /// Tokio worker threads of this process (clients and backends).
    #[arg(long, default_value_t = 4, global = true)]
    threads: usize,
    #[command(subcommand)]
    command: Cmd,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
enum Provider {
    /// Install rustls' aws-lc-rs provider as the process default (Pylon, pylon-relay, Stargate).
    AwsLcRs,
    /// Install rustls' ring provider as the process default.
    Ring,
    /// Install none: pool-link falls back to ring (Dynamo frontend, dynamo-l2-relay).
    None,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum, Serialize)]
#[serde(rename_all = "kebab-case")]
enum Mode {
    /// Client to backend, nothing in between.
    Direct,
    /// Through the passthrough router.
    Passthrough,
    /// Through the TLS-terminating relay (stargate-forwarding).
    Terminate,
    /// Through a plain UDP relay with the router's sockets and tasks but no parsing: the floor
    /// that any userspace forwarder pays on this machine.
    PlainRelay,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum, Serialize)]
#[serde(rename_all = "kebab-case")]
enum Direction {
    /// Backend to client.
    Down,
    /// Client to backend.
    Up,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum, Serialize)]
#[serde(rename_all = "kebab-case")]
enum Scenario {
    /// The client rebinds to a new UDP socket (client to router directly).
    Rebind,
    /// The load balancer moves the flow from router A to router B; A stays up.
    LbMove,
    /// Router A stops (a crashed pod) and the load balancer moves the flow to router B.
    RouterStop,
}

#[derive(Debug, Subcommand)]
enum Cmd {
    /// T1: ClientHello bytes and Initial datagrams of a pool-link client.
    T1 {
        #[arg(long, value_enum)]
        provider: Provider,
        /// Captures; the size varies by a few bytes (quinn adds a random-length GREASE
        /// transport parameter).
        #[arg(long, default_value_t = 20)]
        runs: usize,
    },
    /// T2a: request/response latency over one connection, sequential requests.
    Latency {
        #[arg(long, default_value_t = 5)]
        runs: usize,
        #[arg(long, default_value_t = 5000)]
        requests: usize,
        #[arg(long, default_value_t = 500)]
        warmup: usize,
        /// Request and response body bytes.
        #[arg(long, default_value_t = 64)]
        size: usize,
        /// Router worker threads; 0 runs the router on one thread.
        #[arg(long, default_value_t = 0)]
        router_threads: usize,
    },
    /// T2b: bulk throughput over N connections (one stream each).
    Throughput {
        #[arg(long, default_value_t = 3)]
        runs: usize,
        #[arg(long, value_delimiter = ',', default_value = "8,32,128")]
        conns: Vec<usize>,
        #[arg(long, default_value_t = 5.0)]
        secs: f64,
        #[arg(long, default_value_t = 1.0)]
        warmup_secs: f64,
        #[arg(long, value_enum, value_delimiter = ',', default_value = "down,up")]
        direction: Vec<Direction>,
        #[arg(
            long,
            value_enum,
            value_delimiter = ',',
            default_value = "direct,plain-relay,passthrough,terminate"
        )]
        modes: Vec<Mode>,
        /// Router worker threads; 0 runs the router on one thread.
        #[arg(long, default_value_t = 0)]
        router_threads: usize,
    },
    /// T5, T6: stream stall when the path changes.
    Stall {
        #[arg(long, default_value_t = 5)]
        runs: usize,
        #[arg(long, default_value_t = 2)]
        interval_ms: u64,
        #[arg(
            long,
            value_enum,
            value_delimiter = ',',
            default_value = "rebind,lb-move,router-stop"
        )]
        scenario: Vec<Scenario>,
    },
    /// T8: Initial flood drops per second per core.
    Flood {
        #[arg(long, default_value_t = 5)]
        runs: usize,
        #[arg(long, default_value_t = 2.0)]
        secs: f64,
        /// Distinct flood datagrams, sent in a cycle.
        #[arg(long, default_value_t = 4096)]
        packets: usize,
        /// Sending tasks of the socket flood.
        #[arg(long, default_value_t = 1)]
        senders: usize,
        /// Offered datagrams per second of the socket flood, all senders together; 0 sends as
        /// fast as the senders can.
        #[arg(long, default_value_t = 0)]
        rate: u64,
        /// Flood shapes, each measured on its own.
        #[arg(
            long,
            value_enum,
            value_delimiter = ',',
            default_value = "unknown-name"
        )]
        shape: Vec<Shape>,
        /// New real-client connections (aws-lc-rs, as Pylon) attempted during each socket flood.
        #[arg(long, default_value_t = 0)]
        connects: usize,
        /// Router worker threads; 0 runs the router on one thread.
        #[arg(long, default_value_t = 0)]
        router_threads: usize,
    },
}

/// Flood shapes (see `quic_passthrough_poc::synth`). Every DCID is a well-formed connection ID
/// of the sink backend's server ID.
#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum, Serialize)]
#[serde(rename_all = "kebab-case")]
enum Shape {
    /// Complete single-datagram ClientHellos with unknown or missing names (T8).
    UnknownName,
    /// First halves of two-Initial ClientHellos that never complete.
    HalfHello,
    /// Complete ClientHellos with the sink's name (forwarded by design).
    ValidName,
    /// Initials that do not open, with the sink's server ID.
    Undecryptable,
    /// Short headers with the sink's server ID, two per new source port.
    ShortHeader,
}

fn main() -> anyhow::Result<()> {
    let cli = Cli::parse();
    if let Cmd::T1 { provider, .. } = &cli.command {
        match provider {
            Provider::AwsLcRs => {
                let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
            }
            Provider::Ring => {
                let _ = rustls::crypto::ring::default_provider().install_default();
            }
            Provider::None => {}
        }
    }
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(cli.threads.max(1))
        .enable_all()
        .build()?;
    let output = runtime.block_on(async {
        match cli.command {
            Cmd::T1 { provider, runs } => t1(provider, runs).await,
            Cmd::Latency {
                runs,
                requests,
                warmup,
                size,
                router_threads,
            } => latency(runs, requests, warmup, size, router_threads).await,
            Cmd::Throughput {
                runs,
                conns,
                secs,
                warmup_secs,
                direction,
                modes,
                router_threads,
            } => {
                throughput(
                    runs,
                    &conns,
                    secs,
                    warmup_secs,
                    &direction,
                    &modes,
                    router_threads,
                )
                .await
            }
            Cmd::Stall {
                runs,
                interval_ms,
                scenario,
            } => stall(runs, interval_ms, &scenario).await,
            Cmd::Flood {
                runs,
                secs,
                packets,
                senders,
                rate,
                shape,
                connects,
                router_threads,
            } => {
                let options = FloodOptions {
                    runs,
                    secs,
                    count: packets,
                    senders,
                    rate,
                    connects,
                    threads: router_threads,
                };
                flood(&shape, options).await
            }
        }
    })?;
    println!("{}", serde_json::to_string_pretty(&output)?);
    Ok(())
}

// ---------------------------------------------------------------------------------------------
// Statistics

#[derive(Clone, Copy, Debug, Serialize)]
struct Spread {
    median: f64,
    min: f64,
    max: f64,
}

fn spread(values: &[f64]) -> Spread {
    let mut sorted: Vec<f64> = values.iter().copied().filter(|v| v.is_finite()).collect();
    sorted.sort_by(f64::total_cmp);
    if sorted.is_empty() {
        return Spread {
            median: f64::NAN,
            min: f64::NAN,
            max: f64::NAN,
        };
    }
    let n = sorted.len();
    let median = if n % 2 == 1 {
        sorted[n / 2]
    } else {
        (sorted[n / 2 - 1] + sorted[n / 2]) / 2.0
    };
    Spread {
        median,
        min: sorted[0],
        max: sorted[n - 1],
    }
}

/// Nearest-rank percentile of sorted samples.
fn percentile(sorted: &[f64], q: f64) -> f64 {
    if sorted.is_empty() {
        return f64::NAN;
    }
    let rank = (q * sorted.len() as f64).ceil() as usize;
    sorted[rank.clamp(1, sorted.len()) - 1]
}

fn fmt(spread: Spread, digits: usize) -> String {
    format!(
        "{:.*} [{:.*}..{:.*}]",
        digits, spread.median, digits, spread.min, digits, spread.max
    )
}

// ---------------------------------------------------------------------------------------------
// Setup: one backend, and the routers as child processes

struct Setup {
    ca: TestCa,
    backend: TestBackend,
    relay_identity: Identity,
    dir: tempfile::TempDir,
}

impl Setup {
    async fn new() -> anyhow::Result<Self> {
        let ca = TestCa::new()?;
        let backend =
            TestBackend::start(NAME, SERVER_ID, CidLayout::default(), &ca.issue(&[NAME])?).await?;
        let relay_identity = ca.issue(&[NAME])?;
        Ok(Self {
            ca,
            backend,
            relay_identity,
            dir: tempfile::tempdir()?,
        })
    }

    fn backend_arg(&self, server_id: u64, addr: SocketAddr) -> String {
        format!("{NAME}={server_id}@{addr}")
    }

    fn client(&self) -> anyhow::Result<quinn::Endpoint> {
        client_endpoint(pool_client_config(self.ca.cert_der())?)
    }

    /// Starts the router of `mode` in front of the backend (none for direct).
    fn router(&self, mode: Mode, threads: usize) -> anyhow::Result<Option<RouterChild>> {
        let backend = self.backend_arg(SERVER_ID, self.backend.addr());
        match mode {
            Mode::Direct => Ok(None),
            Mode::Passthrough | Mode::PlainRelay => RouterChild::spawn(&[
                "--mode".into(),
                if mode == Mode::Passthrough {
                    "passthrough".into()
                } else {
                    "plain-relay".into()
                },
                "--backend".into(),
                backend,
                "--threads".into(),
                threads.to_string(),
            ])
            .map(Some),
            Mode::Terminate => {
                let write = |file: &str, content: &str| -> anyhow::Result<String> {
                    let path = self.dir.path().join(file);
                    std::fs::write(&path, content)?;
                    Ok(path.display().to_string())
                };
                RouterChild::spawn(&[
                    "--mode".into(),
                    "terminate".into(),
                    "--backend".into(),
                    backend,
                    "--cert".into(),
                    write("relay.pem", &self.relay_identity.cert_pem)?,
                    "--key".into(),
                    write("relay-key.pem", &self.relay_identity.key_pem)?,
                    "--ca".into(),
                    write("ca.pem", &self.ca.cert_pem())?,
                    "--threads".into(),
                    threads.to_string(),
                ])
                .map(Some)
            }
        }
    }

    fn target(&self, router: &Option<RouterChild>) -> SocketAddr {
        router
            .as_ref()
            .map(|router| router.addr)
            .unwrap_or_else(|| self.backend.addr())
    }
}

/// CPU seconds of a process.
#[derive(Clone, Copy, Debug, Default)]
struct Cpu {
    user: f64,
    system: f64,
}

impl Cpu {
    fn total(self) -> f64 {
        self.user + self.system
    }
    fn since(self, earlier: Cpu) -> Cpu {
        Cpu {
            user: self.user - earlier.user,
            system: self.system - earlier.system,
        }
    }
}

/// \`[[hh:]mm:]ss.cc\` as printed by ps.
fn parse_cpu_time(text: &str) -> anyhow::Result<f64> {
    let mut seconds = 0.0;
    for part in text.split(':') {
        seconds = seconds * 60.0
            + part
                .parse::<f64>()
                .with_context(|| format!("ps {text:?}"))?;
    }
    Ok(seconds)
}

/// A `qpp-router` child process.
struct RouterChild {
    child: Child,
    stdin: ChildStdin,
    stdout: BufReader<ChildStdout>,
    addr: SocketAddr,
}

impl RouterChild {
    fn spawn(args: &[String]) -> anyhow::Result<Self> {
        let exe = std::env::current_exe()?.with_file_name("qpp-router");
        anyhow::ensure!(
            exe.exists(),
            "{} not found: build both binaries (cargo build --release -p quic-passthrough-poc --bins)",
            exe.display()
        );
        let mut child = Command::new(&exe)
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .spawn()
            .with_context(|| format!("spawn {}", exe.display()))?;
        let stdin = child.stdin.take().context("router stdin")?;
        let mut stdout = BufReader::new(child.stdout.take().context("router stdout")?);
        let mut line = String::new();
        stdout.read_line(&mut line)?;
        let addr = line
            .trim()
            .strip_prefix("LISTEN ")
            .with_context(|| format!("unexpected router output {line:?}"))?
            .parse()?;
        Ok(Self {
            child,
            stdin,
            stdout,
            addr,
        })
    }

    fn stats(&mut self) -> anyhow::Result<Value> {
        writeln!(self.stdin, "stats")?;
        self.stdin.flush()?;
        let mut line = String::new();
        self.stdout.read_line(&mut line)?;
        Ok(serde_json::from_str(&line)?)
    }

    fn counters(&mut self) -> anyhow::Result<CountersSnapshot> {
        Ok(serde_json::from_value(self.stats()?)?)
    }

    /// User and system CPU seconds of the router process so far (\`ps\`, 10 ms resolution).
    fn cpu(&self) -> anyhow::Result<Cpu> {
        let output = Command::new("ps")
            .args(["-o", "utime=,stime=", "-p", &self.child.id().to_string()])
            .output()?;
        let text = String::from_utf8(output.stdout)?;
        let mut fields = text.split_whitespace().map(parse_cpu_time);
        match (fields.next(), fields.next()) {
            (Some(user), Some(system)) => Ok(Cpu {
                user: user?,
                system: system?,
            }),
            _ => anyhow::bail!("unexpected ps output {text:?}"),
        }
    }

    fn quit(mut self) {
        let _ = writeln!(self.stdin, "quit");
        let _ = self.stdin.flush();
        let _ = self.child.wait();
    }
}

impl Drop for RouterChild {
    fn drop(&mut self) {
        let _ = self.child.kill();
    }
}

async fn connect(client: &quinn::Endpoint, addr: SocketAddr) -> anyhow::Result<quinn::Connection> {
    Ok(tokio::time::timeout(Duration::from_secs(10), client.connect(addr, NAME)?).await??)
}

// ---------------------------------------------------------------------------------------------
// T1

async fn t1(provider: Provider, runs: usize) -> anyhow::Result<Value> {
    let ca = TestCa::new()?;
    let default = rustls::crypto::CryptoProvider::get_default().is_some();
    let mut flights = Vec::new();
    for _ in 0..runs.max(1) {
        flights.push(capture(pool_client_config(ca.cert_der())?, NAME).await?);
    }
    let lens: Vec<f64> = flights.iter().map(|f| f.client_hello.len as f64).collect();
    let datagrams: Vec<f64> = flights.iter().map(|f| f.initial_datagrams as f64).collect();
    let hello = &flights[0].client_hello;
    let preferred = hello
        .key_shares
        .first()
        .map(|share| share.group_name)
        .unwrap_or("none");
    eprintln!(
        "T1 provider={provider:?} default_installed={default}: ClientHello {} bytes in {} Initial datagram(s); key shares {:?}",
        fmt(spread(&lens), 0),
        fmt(spread(&datagrams), 0),
        hello
            .key_shares
            .iter()
            .map(|share| format!("{}({} B)", share.group_name, share.len))
            .collect::<Vec<_>>()
    );
    Ok(json!({
        "test": "t1",
        "provider": format!("{provider:?}"),
        "default_provider_installed": default,
        "captures": flights.len(),
        "client_hello_bytes": spread(&lens),
        "initial_datagrams": spread(&datagrams),
        "datagram_sizes_first_capture": flights[0].datagram_sizes,
        "preferred_key_share": preferred,
        "key_shares": hello.key_shares,
        "supported_groups": hello
            .supported_groups
            .iter()
            .map(|group| quic_passthrough_poc::tls::group_name(*group))
            .collect::<Vec<_>>(),
    }))
}

// ---------------------------------------------------------------------------------------------
// T2a: latency

#[derive(Clone, Debug, Serialize)]
struct LatencyRun {
    run: usize,
    mode: Mode,
    requests: usize,
    p50_us: f64,
    p90_us: f64,
    p99_us: f64,
    p999_us: f64,
    mean_us: f64,
}

async fn latency_once(
    run: usize,
    mode: Mode,
    requests: usize,
    warmup: usize,
    size: usize,
    threads: usize,
) -> anyhow::Result<LatencyRun> {
    let setup = Setup::new().await?;
    let router = setup.router(mode, threads)?;
    let client = setup.client()?;
    let connection = connect(&client, setup.target(&router)).await?;
    let body = vec![0x61u8; size];
    let mut samples = Vec::with_capacity(requests);
    for index in 0..warmup + requests {
        let started = Instant::now();
        let (mut send, mut recv) = connection.open_bi().await?;
        send.write_all(&[OP_ECHO]).await?;
        send.write_all(&body).await?;
        send.finish()?;
        let response = recv.read_to_end(1 << 20).await?;
        let elapsed = started.elapsed();
        anyhow::ensure!(response.len() == size, "short response");
        if index >= warmup {
            samples.push(elapsed.as_secs_f64() * 1e6);
        }
    }
    connection.close(0u32.into(), b"done");
    client.wait_idle().await;
    if let Some(router) = router {
        router.quit();
    }
    let mean = samples.iter().sum::<f64>() / samples.len() as f64;
    samples.sort_by(f64::total_cmp);
    Ok(LatencyRun {
        run,
        mode,
        requests,
        p50_us: percentile(&samples, 0.50),
        p90_us: percentile(&samples, 0.90),
        p99_us: percentile(&samples, 0.99),
        p999_us: percentile(&samples, 0.999),
        mean_us: mean,
    })
}

const MODES: [Mode; 4] = [
    Mode::Direct,
    Mode::PlainRelay,
    Mode::Passthrough,
    Mode::Terminate,
];

async fn latency(
    runs: usize,
    requests: usize,
    warmup: usize,
    size: usize,
    threads: usize,
) -> anyhow::Result<Value> {
    let mut results: Vec<LatencyRun> = Vec::new();
    for run in 0..runs {
        // Rotate the mode order between runs.
        for offset in 0..MODES.len() {
            let mode = MODES[(run + offset) % MODES.len()];
            let result = latency_once(run, mode, requests, warmup, size, threads).await?;
            eprintln!(
                "latency run {run} {mode:?}: p50 {:.1} us, p99 {:.1} us",
                result.p50_us, result.p99_us
            );
            results.push(result);
        }
    }
    let get = |run: usize, mode: Mode| {
        results
            .iter()
            .find(|r| r.run == run && r.mode == mode)
            .cloned()
    };
    let mut summary = BTreeMap::new();
    for mode in MODES {
        let of = |f: fn(&LatencyRun) -> f64| -> Spread {
            spread(
                &results
                    .iter()
                    .filter(|r| r.mode == mode)
                    .map(f)
                    .collect::<Vec<_>>(),
            )
        };
        let added = |f: fn(&LatencyRun) -> f64, base: Mode| -> Spread {
            spread(
                &(0..runs)
                    .filter_map(|run| Some(f(&get(run, mode)?) - f(&get(run, base)?)))
                    .collect::<Vec<_>>(),
            )
        };
        let (p50, p99) = (of(|r| r.p50_us), of(|r| r.p99_us));
        let (added_p50, added_p99) = (
            added(|r| r.p50_us, Mode::Direct),
            added(|r| r.p99_us, Mode::Direct),
        );
        eprintln!(
            "latency {mode:?}: p50 {} us, p99 {} us; added vs direct: p50 {} us, p99 {} us",
            fmt(p50, 1),
            fmt(p99, 1),
            fmt(added_p50, 1),
            fmt(added_p99, 1),
        );
        summary.insert(
            format!("{mode:?}").to_lowercase(),
            json!({
                "p50_us": p50,
                "p99_us": p99,
                "p999_us": of(|r| r.p999_us),
                "added_vs_direct_p50_us": added_p50,
                "added_vs_direct_p99_us": added_p99,
                "added_vs_terminate_p50_us": added(|r| r.p50_us, Mode::Terminate),
                "added_vs_terminate_p99_us": added(|r| r.p99_us, Mode::Terminate),
            }),
        );
    }
    Ok(json!({
        "test": "latency",
        "params": { "runs": runs, "requests": requests, "warmup": warmup, "size": size, "router_threads": threads },
        "runs": results,
        "summary": summary,
    }))
}

// ---------------------------------------------------------------------------------------------
// T2b: throughput

#[derive(Clone, Debug, Serialize)]
struct ThroughputRun {
    run: usize,
    mode: Mode,
    direction: Direction,
    conns: usize,
    secs: f64,
    /// Stream payload bytes per second, all connections.
    goodput_mbyte_s: f64,
    /// UDP datagrams per second received by the router (both directions): client datagrams
    /// sent plus backend datagrams sent, from quinn's statistics.
    router_rx_datagrams_s: f64,
    /// Average UDP payload of those datagrams.
    avg_datagram_bytes: f64,
    /// For passthrough: the router's own count of datagrams received from both sides.
    router_counted_rx_datagrams_s: Option<f64>,
    /// Router CPU (user plus system) in cores, and the user part alone.
    router_cpu_cores: Option<f64>,
    router_user_cores: Option<f64>,
    /// Router CPU (user plus system) per datagram received, and the user part alone.
    router_cpu_us_per_datagram: Option<f64>,
    router_user_us_per_datagram: Option<f64>,
    /// Router CPU seconds per GB (1e9 bytes) of UDP payload received.
    router_cpu_s_per_gb: Option<f64>,
    /// Stream payload per router CPU-second, Gbit/s per core.
    goodput_gbit_s_per_router_core: Option<f64>,
    /// Packets quinn declared lost and congestion events, client and backend connections, over
    /// the whole run (handshake included).
    lost_packets: u64,
    congestion_events: u64,
    /// Median smoothed RTT of the client connections at the end, microseconds.
    client_rtt_us: f64,
    /// For passthrough and plain-relay: datagrams the router routed but could not send (full
    /// send buffer, or a send error), over the window.
    router_send_drops: Option<u64>,
}

fn loss(connections: &[quinn::Connection]) -> (u64, u64) {
    connections
        .iter()
        .fold((0, 0), |(lost, events), connection| {
            let path = connection.stats().path;
            (lost + path.lost_packets, events + path.congestion_events)
        })
}

fn client_totals(connections: &[quinn::Connection]) -> UdpTotals {
    let mut totals = UdpTotals::default();
    for connection in connections {
        totals.add(&connection.stats());
    }
    totals
}

#[allow(clippy::too_many_arguments)]
async fn throughput_once(
    run: usize,
    mode: Mode,
    direction: Direction,
    conns: usize,
    secs: f64,
    warmup_secs: f64,
    threads: usize,
) -> anyhow::Result<ThroughputRun> {
    let setup = Setup::new().await?;
    let mut router = setup.router(mode, threads)?;
    let target = setup.target(&router);
    let config = pool_client_config(setup.ca.cert_der())?;
    let mut endpoints = Vec::new();
    let mut connecting = tokio::task::JoinSet::new();
    for _ in 0..conns {
        let endpoint = client_endpoint(config.clone())?;
        endpoints.push(endpoint.clone());
        connecting.spawn(async move { connect(&endpoint, target).await });
    }
    let mut connections = Vec::new();
    while let Some(result) = connecting.join_next().await {
        connections.push(result??);
    }
    let bytes = Arc::new(AtomicU64::new(0));
    let stop = Arc::new(AtomicBool::new(false));
    let mut streams = tokio::task::JoinSet::new();
    for connection in &connections {
        let (mut send, mut recv) = connection.open_bi().await?;
        let bytes = bytes.clone();
        let stop = stop.clone();
        match direction {
            Direction::Down => {
                send.write_all(&[OP_DOWNLOAD]).await?;
                streams.spawn(async move {
                    let mut buf = vec![0u8; 64 * 1024];
                    while !stop.load(Relaxed) {
                        match recv.read(&mut buf).await {
                            Ok(Some(read)) => {
                                bytes.fetch_add(read as u64, Relaxed);
                            }
                            _ => break,
                        }
                    }
                    let _ = recv.stop(0u32.into());
                    drop(send);
                });
            }
            Direction::Up => {
                send.write_all(&[OP_UPLOAD]).await?;
                streams.spawn(async move {
                    let chunk = vec![0x5au8; 64 * 1024];
                    while !stop.load(Relaxed) {
                        if send.write_all(&chunk).await.is_err() {
                            break;
                        }
                        bytes.fetch_add(chunk.len() as u64, Relaxed);
                    }
                    let _ = send.reset(0u32.into());
                    drop(recv);
                });
            }
        }
    }
    tokio::time::sleep(Duration::from_secs_f64(warmup_secs)).await;

    let snapshot = |router: &mut Option<RouterChild>| -> anyhow::Result<(Option<Cpu>, Option<CountersSnapshot>)> {
        Ok(match router {
            Some(router) => (
                Some(router.cpu()?),
                if matches!(mode, Mode::Passthrough | Mode::PlainRelay) {
                    Some(router.counters()?)
                } else {
                    None
                },
            ),
            None => (None, None),
        })
    };
    let started = Instant::now();
    let bytes_0 = bytes.load(Relaxed);
    let client_0 = client_totals(&connections);
    let backend_0 = setup.backend.udp_totals();
    let (cpu_0, counters_0) = snapshot(&mut router)?;
    tokio::time::sleep(Duration::from_secs_f64(secs)).await;
    let bytes_1 = bytes.load(Relaxed);
    let client_1 = client_totals(&connections);
    let backend_1 = setup.backend.udp_totals();
    let (cpu_1, counters_1) = snapshot(&mut router)?;
    let elapsed = started.elapsed().as_secs_f64();
    let (client_lost, client_events) = loss(&connections);
    let (backend_lost, backend_events) = loss(&setup.backend.connections());
    let mut rtts: Vec<f64> = connections
        .iter()
        .map(|connection| connection.rtt().as_secs_f64() * 1e6)
        .collect();
    rtts.sort_by(f64::total_cmp);

    stop.store(true, Relaxed);
    for connection in &connections {
        connection.close(0u32.into(), b"done");
    }
    streams.abort_all();
    for endpoint in &endpoints {
        endpoint.wait_idle().await;
    }
    if let Some(router) = router {
        router.quit();
    }

    let client = client_1.since(client_0);
    let backend = backend_1.since(backend_0);
    let rx_datagrams = (client.tx_datagrams + backend.tx_datagrams) as f64;
    let rx_bytes = (client.tx_bytes + backend.tx_bytes) as f64;
    let goodput = (bytes_1 - bytes_0) as f64 / elapsed;
    let cpu_split = match (cpu_0, cpu_1) {
        (Some(a), Some(b)) => Some(b.since(a)),
        _ => None,
    };
    let cpu = cpu_split.map(Cpu::total);
    let counted = match (&counters_0, &counters_1) {
        (Some(a), Some(b)) => Some(
            ((b.datagrams_in - a.datagrams_in) + (b.datagrams_to_clients - a.datagrams_to_clients))
                as f64
                / elapsed,
        ),
        _ => None,
    };
    let send_drops = match (&counters_0, &counters_1) {
        (Some(a), Some(b)) => Some(
            (b.dropped(DropReason::SendBufferFull) + b.send_errors)
                - (a.dropped(DropReason::SendBufferFull) + a.send_errors),
        ),
        _ => None,
    };
    Ok(ThroughputRun {
        run,
        mode,
        direction,
        conns,
        secs: elapsed,
        goodput_mbyte_s: goodput / 1e6,
        router_rx_datagrams_s: rx_datagrams / elapsed,
        avg_datagram_bytes: rx_bytes / rx_datagrams.max(1.0),
        router_counted_rx_datagrams_s: counted,
        router_cpu_cores: cpu.map(|cpu| cpu / elapsed),
        router_user_cores: cpu_split.map(|cpu| cpu.user / elapsed),
        router_cpu_us_per_datagram: cpu.map(|cpu| cpu / rx_datagrams.max(1.0) * 1e6),
        router_user_us_per_datagram: cpu_split.map(|cpu| cpu.user / rx_datagrams.max(1.0) * 1e6),
        router_cpu_s_per_gb: cpu.map(|cpu| cpu / (rx_bytes / 1e9).max(1e-9)),
        goodput_gbit_s_per_router_core: cpu
            .filter(|cpu| *cpu > 0.0)
            .map(|cpu| goodput * 8.0 / 1e9 / (cpu / elapsed)),
        lost_packets: client_lost + backend_lost,
        congestion_events: client_events + backend_events,
        client_rtt_us: percentile(&rtts, 0.5),
        router_send_drops: send_drops,
    })
}

async fn throughput(
    runs: usize,
    conns: &[usize],
    secs: f64,
    warmup_secs: f64,
    directions: &[Direction],
    modes: &[Mode],
    threads: usize,
) -> anyhow::Result<Value> {
    let mut results = Vec::new();
    for run in 0..runs {
        for &direction in directions {
            for &n in conns {
                for offset in 0..modes.len() {
                    let mode = modes[(run + offset) % modes.len()];
                    let result =
                        throughput_once(run, mode, direction, n, secs, warmup_secs, threads)
                            .await?;
                    eprintln!(
                        "throughput run {run} {direction:?} N={n} {mode:?}: {:.0} MB/s, {:.0} dgram/s of {:.0} B, router {:.2} cores ({:.2} user), {:.2} us/dgram ({:.2} user), {:.2} CPU-s/GB; lost {} pkts, {} congestion events, rtt {:.0} us",
                        result.goodput_mbyte_s,
                        result.router_rx_datagrams_s,
                        result.avg_datagram_bytes,
                        result.router_cpu_cores.unwrap_or(f64::NAN),
                        result.router_user_cores.unwrap_or(f64::NAN),
                        result.router_cpu_us_per_datagram.unwrap_or(f64::NAN),
                        result.router_user_us_per_datagram.unwrap_or(f64::NAN),
                        result.router_cpu_s_per_gb.unwrap_or(f64::NAN),
                        result.lost_packets,
                        result.congestion_events,
                        result.client_rtt_us,
                    );
                    results.push(result);
                }
            }
        }
    }
    let mut summary = Vec::new();
    for &direction in directions {
        for &n in conns {
            for &mode in modes {
                let rows: Vec<&ThroughputRun> = results
                    .iter()
                    .filter(|r| r.mode == mode && r.direction == direction && r.conns == n)
                    .collect();
                let col = |f: fn(&ThroughputRun) -> Option<f64>| -> Spread {
                    spread(&rows.iter().filter_map(|r| f(r)).collect::<Vec<_>>())
                };
                let row = json!({
                    "direction": direction,
                    "conns": n,
                    "mode": mode,
                    "goodput_mbyte_s": col(|r| Some(r.goodput_mbyte_s)),
                    "router_rx_datagrams_s": col(|r| Some(r.router_rx_datagrams_s)),
                    "avg_datagram_bytes": col(|r| Some(r.avg_datagram_bytes)),
                    "router_cpu_cores": col(|r| r.router_cpu_cores),
                    "router_cpu_us_per_datagram": col(|r| r.router_cpu_us_per_datagram),
                    "router_user_cores": col(|r| r.router_user_cores),
                    "router_user_us_per_datagram": col(|r| r.router_user_us_per_datagram),
                    "lost_packets": col(|r| Some(r.lost_packets as f64)),
                    "client_rtt_us": col(|r| Some(r.client_rtt_us)),
                    "router_send_drops": col(|r| r.router_send_drops.map(|d| d as f64)),
                    "router_cpu_s_per_gb": col(|r| r.router_cpu_s_per_gb),
                    "goodput_gbit_s_per_router_core": col(|r| r.goodput_gbit_s_per_router_core),
                });
                eprintln!(
                    "throughput {direction:?} N={n} {mode:?}: {} MB/s; router {} cores, {} us/dgram ({} user), {} CPU-s/GB, {} Gbit/s per core",
                    fmt(col(|r| Some(r.goodput_mbyte_s)), 0),
                    fmt(col(|r| r.router_cpu_cores), 2),
                    fmt(col(|r| r.router_cpu_us_per_datagram), 2),
                    fmt(col(|r| r.router_user_us_per_datagram), 2),
                    fmt(col(|r| r.router_cpu_s_per_gb), 2),
                    fmt(col(|r| r.goodput_gbit_s_per_router_core), 2),
                );
                summary.push(row);
            }
        }
    }
    Ok(json!({
        "test": "throughput",
        "params": { "runs": runs, "conns": conns, "secs": secs, "warmup_secs": warmup_secs, "router_threads": threads },
        "runs": results,
        "summary": summary,
    }))
}

// ---------------------------------------------------------------------------------------------
// T5, T6: stall

/// Loss and path validation counters of one connection end.
#[derive(Clone, Copy, Debug, Default, Serialize)]
struct PathCounters {
    lost_packets: u64,
    path_challenges_sent: u64,
    path_challenges_received: u64,
}

impl PathCounters {
    fn of(connection: &quinn::Connection) -> Self {
        let stats = connection.stats();
        Self {
            lost_packets: stats.path.lost_packets,
            path_challenges_sent: stats.frame_tx.path_challenge,
            path_challenges_received: stats.frame_rx.path_challenge,
        }
    }

    fn since(self, earlier: Self) -> Self {
        Self {
            lost_packets: self.lost_packets.saturating_sub(earlier.lost_packets),
            path_challenges_sent: self.path_challenges_sent - earlier.path_challenges_sent,
            path_challenges_received: self.path_challenges_received
                - earlier.path_challenges_received,
        }
    }
}

#[derive(Clone, Debug, Serialize)]
struct StallRun {
    report: StallReport,
    /// The backend saw the connection on a new path (another source address) after the event.
    backend_new_path: bool,
    /// Counters from the event to the end of the run.
    client_after_event: PathCounters,
    backend_after_event: PathCounters,
}

async fn stall_once(scenario: Scenario, interval: Duration) -> anyhow::Result<StallRun> {
    let setup = Setup::new().await?;
    let spec = BackendSpec {
        name: NAME.to_owned(),
        server_id: SERVER_ID,
        addr: setup.backend.addr(),
    };
    let loopback = SocketAddr::from((Ipv4Addr::LOCALHOST, 0));
    let router_a =
        PassthroughRouter::start(RouterConfig::new(loopback, vec![spec.clone()])).await?;
    let router_b = PassthroughRouter::start(RouterConfig::new(loopback, vec![spec])).await?;
    let lb = MiniLb::start(vec![router_a.local_addr(), router_b.local_addr()]).await?;
    let client = setup.client()?;
    let target = match scenario {
        Scenario::Rebind => router_a.local_addr(),
        Scenario::LbMove | Scenario::RouterStop => lb.local_addr(),
    };
    let connection = connect(&client, target).await?;
    let probe = PingPong::start(&connection, interval).await?;
    tokio::time::sleep(Duration::from_millis(500)).await;
    let backend_side = setup
        .backend
        .connections()
        .first()
        .cloned()
        .context("backend has no connection")?;
    let path_before = backend_side.remote_address();
    let client_0 = PathCounters::of(&connection);
    let backend_0 = PathCounters::of(&backend_side);
    let event = Instant::now();
    match scenario {
        Scenario::Rebind => client.rebind(loopback_socket()?)?,
        Scenario::LbMove => lb.switch_to(1),
        Scenario::RouterStop => {
            router_a.stop();
            lb.switch_to(1);
        }
    }
    tokio::time::sleep(Duration::from_millis(1000)).await;
    let report = probe.finish(event, Duration::from_secs(3)).await?;
    let run = StallRun {
        report,
        backend_new_path: backend_side.remote_address() != path_before,
        client_after_event: PathCounters::of(&connection).since(client_0),
        backend_after_event: PathCounters::of(&backend_side).since(backend_0),
    };
    connection.close(0u32.into(), b"done");
    Ok(run)
}

async fn stall(runs: usize, interval_ms: u64, scenarios: &[Scenario]) -> anyhow::Result<Value> {
    let interval = Duration::from_millis(interval_ms);
    let mut results = Vec::new();
    let mut summary = BTreeMap::new();
    for &scenario in scenarios {
        let mut reports = Vec::new();
        let mut new_paths = 0;
        let mut runs_with_loss = 0;
        for run in 0..runs {
            let result = stall_once(scenario, interval).await?;
            let report = result.report.clone();
            let lost =
                result.client_after_event.lost_packets + result.backend_after_event.lost_packets;
            eprintln!(
                "stall {scenario:?} run {run}: continued {}, new path {}, max gap after {:.2} ms at {:+.1} ms (before {:.2} ms), first echo after event {:.2} ms, its rtt {:.2} ms; lost after event {lost}, backend path challenges {}",
                report.continued,
                result.backend_new_path,
                report.max_gap_after_ms,
                report.max_gap_after_offset_ms,
                report.max_gap_before_ms,
                report.first_echo_after_event_ms,
                report.first_rtt_after_event_ms,
                result.backend_after_event.path_challenges_sent,
            );
            new_paths += usize::from(result.backend_new_path);
            runs_with_loss += usize::from(lost > 0);
            results.push(json!({ "scenario": scenario, "run": run, "result": result }));
            reports.push(report);
        }
        let col = |f: fn(&StallReport) -> f64| spread(&reports.iter().map(f).collect::<Vec<_>>());
        let continued = reports.iter().filter(|r| r.continued).count();
        eprintln!(
            "stall {scenario:?}: continued {continued}/{runs}, new path {new_paths}/{runs}, loss after event in {runs_with_loss}/{runs}; max gap after {} ms; first echo after event {} ms; baseline max gap {} ms, median rtt {} ms",
            fmt(col(|r| r.max_gap_after_ms), 2),
            fmt(col(|r| r.first_echo_after_event_ms), 2),
            fmt(col(|r| r.max_gap_before_ms), 2),
            fmt(col(|r| r.median_rtt_before_ms), 3),
        );
        summary.insert(
            format!("{scenario:?}"),
            json!({
                "continued": continued,
                "backend_new_path": new_paths,
                "runs_with_loss_after_event": runs_with_loss,
                "runs": runs,
                "max_gap_after_ms": col(|r| r.max_gap_after_ms),
                "first_echo_after_event_ms": col(|r| r.first_echo_after_event_ms),
                "first_rtt_after_event_ms": col(|r| r.first_rtt_after_event_ms),
                "max_gap_before_ms": col(|r| r.max_gap_before_ms),
                "median_rtt_before_ms": col(|r| r.median_rtt_before_ms),
            }),
        );
    }
    Ok(json!({
        "test": "stall",
        "params": { "runs": runs, "interval_ms": interval_ms },
        "runs": results,
        "summary": summary,
    }))
}

// ---------------------------------------------------------------------------------------------
// T8: flood

const SINK: &str = "sink.l2.test";
const SINK_ID: u64 = 99;

#[derive(Clone, Copy, Debug)]
struct FloodOptions {
    runs: usize,
    secs: f64,
    count: usize,
    senders: usize,
    rate: u64,
    connects: usize,
    threads: usize,
}

fn flood_packets(shape: Shape, count: usize) -> anyhow::Result<Vec<Vec<u8>>> {
    let layout = CidLayout::default();
    let aim = FloodTarget {
        name: SINK,
        layout,
        server_id: SINK_ID,
    };
    let synth = |shape| flood_datagrams(shape, count, &aim);
    match shape {
        Shape::UnknownName => synth(FloodShape::UnknownName),
        Shape::HalfHello => synth(FloodShape::HalfHello),
        Shape::ValidName => synth(FloodShape::ValidName),
        Shape::Undecryptable => synth(FloodShape::UndecryptableWithServerId),
        Shape::ShortHeader => Ok(spoofed_short_headers(count, layout, SINK_ID, 1200)),
    }
}

/// Routing decisions per second on one thread, no sockets, by kind of decision.
fn flood_in_process(
    packets: &[Vec<u8>],
    secs: f64,
) -> anyhow::Result<(f64, BTreeMap<&'static str, u64>)> {
    let layout = CidLayout::default();
    let table = Arc::new(RoutingTable::new(
        vec![
            BackendSpec {
                name: SINK.to_owned(),
                server_id: SINK_ID,
                addr: SocketAddr::from((Ipv4Addr::LOCALHOST, 9)),
            },
            BackendSpec {
                name: NAME.to_owned(),
                server_id: SERVER_ID,
                addr: SocketAddr::from((Ipv4Addr::LOCALHOST, 10)),
            },
        ],
        &layout,
    )?);
    let mut core = RouterCore::new(table, layout, Limits::default(), Arc::new(Counters::new(2)))?;
    let src = SocketAddr::from((Ipv4Addr::LOCALHOST, 5555));
    let deadline = Instant::now() + Duration::from_secs_f64(secs);
    let started = Instant::now();
    let mut kinds: BTreeMap<&'static str, u64> = BTreeMap::new();
    let mut next = packets.iter().cycle();
    while Instant::now() < deadline {
        for packet in next.by_ref().take(256) {
            let kind = match core.route(src, packet, Instant::now()) {
                Decision::Forward { .. } | Decision::ForwardWithHeld { .. } => "forward",
                Decision::ForwardIfFlow { .. } => "forward_if_flow",
                Decision::Held => "held",
                Decision::Drop(_) => "drop",
            };
            *kinds.entry(kind).or_default() += 1;
        }
    }
    let decisions: u64 = kinds.values().sum();
    Ok((decisions as f64 / started.elapsed().as_secs_f64(), kinds))
}

/// Nanoseconds per routing decision for 1252-byte short header datagrams of a known server ID
/// (every datagram after the handshake), one thread, no sockets.
fn short_header_ns(secs: f64) -> anyhow::Result<f64> {
    let layout = CidLayout::default();
    let table = Arc::new(RoutingTable::new(
        vec![BackendSpec {
            name: NAME.to_owned(),
            server_id: SERVER_ID,
            addr: SocketAddr::from((Ipv4Addr::LOCALHOST, 9)),
        }],
        &layout,
    )?);
    let mut core = RouterCore::new(table, layout, Limits::default(), Arc::new(Counters::new(1)))?;
    let packets: Vec<Vec<u8>> = (0..64)
        .map(|_| {
            let mut packet = vec![0x40u8; 1252];
            layout.encode(SERVER_ID, &mut rand::rng(), &mut packet[1..]);
            packet
        })
        .collect();
    let src = SocketAddr::from((Ipv4Addr::LOCALHOST, 5555));
    let deadline = Instant::now() + Duration::from_secs_f64(secs);
    let started = Instant::now();
    let mut decisions = 0u64;
    while Instant::now() < deadline {
        for packet in &packets {
            anyhow::ensure!(
                matches!(
                    core.route(src, packet, Instant::now()),
                    Decision::Forward { .. }
                ),
                "short header not forwarded"
            );
            decisions += 1;
        }
    }
    Ok(started.elapsed().as_secs_f64() * 1e9 / decisions as f64)
}

/// Real clients connecting during a flood: `count` sequential attempts spread over `secs`, each
/// with a 2 s bound. Returns the connect times of those that connected and echoed.
async fn connect_during(setup: &Setup, target: SocketAddr, count: usize, secs: f64) -> Vec<f64> {
    let mut times = Vec::new();
    if count == 0 {
        return times;
    }
    let spacing = Duration::from_secs_f64(secs / (count as f64 + 1.0));
    for _ in 0..count {
        tokio::time::sleep(spacing).await;
        let Ok(client) = setup.client() else {
            continue;
        };
        let started = Instant::now();
        let attempt = async {
            let connection = client.connect(target, NAME)?.await?;
            let (mut send, mut recv) = connection.open_bi().await?;
            send.write_all(&[OP_ECHO, b'x']).await?;
            send.finish()?;
            let reply = recv.read_to_end(16).await?;
            connection.close(0u32.into(), b"done");
            anyhow::ensure!(reply == b"x", "bad echo");
            anyhow::Ok(())
        };
        if let Ok(Ok(())) = tokio::time::timeout(Duration::from_secs(2), attempt).await {
            times.push(started.elapsed().as_secs_f64() * 1e3);
        }
    }
    times
}

async fn flood_once(
    shape: Shape,
    packets: Arc<Vec<Vec<u8>>>,
    options: FloodOptions,
) -> anyhow::Result<Value> {
    let secs = options.secs;
    // (a) One core, decisions only.
    let local = packets.clone();
    let (per_core, kinds) =
        tokio::task::spawn_blocking(move || flood_in_process(&local, secs)).await??;
    let short_ns = tokio::task::spawn_blocking(move || short_header_ns(secs.min(1.0))).await??;

    // (b) Through sockets into a router process; the sink is backend 0, the real backend 1.
    let setup = Setup::new().await?;
    let sink = UdpSink::start().await?;
    let mut router = RouterChild::spawn(&[
        "--mode".into(),
        "passthrough".into(),
        "--backend".into(),
        format!("{SINK}={SINK_ID}@{}", sink.addr()),
        "--backend".into(),
        setup.backend_arg(SERVER_ID, setup.backend.addr()),
        "--threads".into(),
        options.threads.to_string(),
    ])?;
    let target = router.addr;
    let stop = Arc::new(AtomicBool::new(false));
    let sent = Arc::new(AtomicU64::new(0));
    let senders = options.senders.max(1);
    let burst = (options.rate / 1000 / senders as u64).max(1) as usize;
    let rotate = shape == Shape::ShortHeader;
    let mut tasks = tokio::task::JoinSet::new();
    for sender in 0..senders {
        let packets = packets.clone();
        let stop = stop.clone();
        let sent = sent.clone();
        let rate = options.rate;
        tasks.spawn(async move {
            let mut socket = tokio::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await?;
            let mut index = sender;
            let mut ticker = tokio::time::interval(Duration::from_millis(1));
            while !stop.load(Relaxed) {
                if rate > 0 {
                    ticker.tick().await;
                }
                for _ in 0..if rate > 0 { burst } else { 64 } {
                    if rotate && index % 2 == 0 {
                        // Spoofed sources: a new source port every two datagrams.
                        socket = tokio::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await?;
                    }
                    socket
                        .send_to(&packets[index % packets.len()], target)
                        .await?;
                    sent.fetch_add(1, Relaxed);
                    index += senders;
                }
            }
            anyhow::Ok(())
        });
    }
    tokio::time::sleep(Duration::from_millis(300)).await;
    let started = Instant::now();
    let sent_0 = sent.load(Relaxed);
    let cpu_0 = router.cpu()?;
    let counters_0 = router.counters()?;
    let sink_0 = sink.received();
    let connect_times = connect_during(&setup, target, options.connects, secs).await;
    let remaining = Duration::from_secs_f64(secs).saturating_sub(started.elapsed());
    tokio::time::sleep(remaining).await;
    let sent_1 = sent.load(Relaxed);
    let cpu_1 = router.cpu()?;
    let counters_1 = router.counters()?;
    let sink_1 = sink.received();
    let elapsed = started.elapsed().as_secs_f64();
    stop.store(true, Relaxed);
    while let Some(result) = tasks.join_next().await {
        result??;
    }
    router.quit();

    let received = (counters_1.datagrams_in - counters_0.datagrams_in) as f64;
    let drops = (counters_1.total_drops() - counters_0.total_drops()) as f64;
    let to_sink = counters_1.per_backend[0] - counters_0.per_backend[0];
    let cpu = cpu_1.since(cpu_0);
    let drop_delta: BTreeMap<String, u64> = counters_1
        .drops
        .iter()
        .map(|(reason, count)| {
            (
                reason.clone(),
                count - counters_0.drops.get(reason).copied().unwrap_or(0),
            )
        })
        .filter(|(_, count)| *count > 0)
        .collect();
    let mut sorted = connect_times.clone();
    sorted.sort_by(f64::total_cmp);
    Ok(json!({
        "shape": shape,
        "in_process_decisions_per_s_per_core": per_core,
        "in_process_decisions": kinds,
        "in_process_short_header_ns_per_decision": short_ns,
        "socket_offered_per_s": (sent_1 - sent_0) as f64 / elapsed,
        "socket_router_received_per_s": received / elapsed,
        "socket_router_drops_per_s": drops / elapsed,
        "socket_forwarded_to_sink_per_s": to_sink as f64 / elapsed,
        "socket_router_cpu_cores": cpu.total() / elapsed,
        "socket_router_user_cores": cpu.user / elapsed,
        "socket_router_cpu_us_per_datagram": cpu.total() / received.max(1.0) * 1e6,
        "socket_received_per_router_cpu_s": received / cpu.total().max(1e-9),
        "sink_received": sink_1 - sink_0,
        "drops_by_reason": drop_delta,
        "flows_opened": counters_1.flows_opened - counters_0.flows_opened,
        "flows_evicted": counters_1.flows_evicted - counters_0.flows_evicted,
        "end_gauges": {
            "pending_entries": counters_1.pending_entries,
            "initial_flow_entries": counters_1.initial_flow_entries,
            "flow_entries": counters_1.flow_entries,
        },
        "real_connects_attempted": options.connects,
        "real_connects_ok": connect_times.len(),
        "real_connect_ms_median": percentile(&sorted, 0.5),
        "real_connect_ms_max": sorted.last().copied().unwrap_or(f64::NAN),
    }))
}

async fn flood(shapes: &[Shape], options: FloodOptions) -> anyhow::Result<Value> {
    // Real clients as Pylon builds them: aws-lc-rs, a two-Initial ClientHello.
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let mut results = Vec::new();
    let mut summary = BTreeMap::new();
    for &shape in shapes {
        let packets = Arc::new(flood_packets(shape, options.count)?);
        let mut runs = Vec::new();
        for run in 0..options.runs {
            let result = flood_once(shape, packets.clone(), options).await?;
            eprintln!(
                "flood {shape:?} run {run}: in-process {:.0} decisions/s/core {}; sockets: offered {:.0}/s, router received {:.0}/s on {:.2} cores ({:.1} us each), dropped {:.0}/s, to sink {:.0}/s (sink got {}); real connects {}/{} median {:.1} ms; drops {}",
                result["in_process_decisions_per_s_per_core"]
                    .as_f64()
                    .unwrap_or(f64::NAN),
                result["in_process_decisions"],
                result["socket_offered_per_s"].as_f64().unwrap_or(f64::NAN),
                result["socket_router_received_per_s"]
                    .as_f64()
                    .unwrap_or(f64::NAN),
                result["socket_router_cpu_cores"]
                    .as_f64()
                    .unwrap_or(f64::NAN),
                result["socket_router_cpu_us_per_datagram"]
                    .as_f64()
                    .unwrap_or(f64::NAN),
                result["socket_router_drops_per_s"]
                    .as_f64()
                    .unwrap_or(f64::NAN),
                result["socket_forwarded_to_sink_per_s"]
                    .as_f64()
                    .unwrap_or(f64::NAN),
                result["sink_received"],
                result["real_connects_ok"],
                result["real_connects_attempted"],
                result["real_connect_ms_median"]
                    .as_f64()
                    .unwrap_or(f64::NAN),
                result["drops_by_reason"],
            );
            runs.push(result.clone());
            results.push(result);
        }
        let col = |key: &str| {
            spread(
                &runs
                    .iter()
                    .filter_map(|r| r[key].as_f64())
                    .collect::<Vec<_>>(),
            )
        };
        let connects_ok: u64 = runs
            .iter()
            .filter_map(|r| r["real_connects_ok"].as_u64())
            .sum();
        let attempted = options.connects * options.runs;
        eprintln!(
            "flood {shape:?}: in-process {} decisions/s/core; sockets {} received/s on {} cores, {} us per datagram; to sink {} /s; real connects {connects_ok}/{attempted}, median {} ms",
            fmt(col("in_process_decisions_per_s_per_core"), 0),
            fmt(col("socket_router_received_per_s"), 0),
            fmt(col("socket_router_cpu_cores"), 2),
            fmt(col("socket_router_cpu_us_per_datagram"), 1),
            fmt(col("socket_forwarded_to_sink_per_s"), 0),
            fmt(col("real_connect_ms_median"), 1),
        );
        summary.insert(
            format!("{shape:?}"),
            json!({
                "in_process_decisions_per_s_per_core": col("in_process_decisions_per_s_per_core"),
                "in_process_short_header_ns_per_decision": col("in_process_short_header_ns_per_decision"),
                "socket_offered_per_s": col("socket_offered_per_s"),
                "socket_router_received_per_s": col("socket_router_received_per_s"),
                "socket_router_drops_per_s": col("socket_router_drops_per_s"),
                "socket_forwarded_to_sink_per_s": col("socket_forwarded_to_sink_per_s"),
                "socket_router_cpu_cores": col("socket_router_cpu_cores"),
                "socket_router_user_cores": col("socket_router_user_cores"),
                "socket_router_cpu_us_per_datagram": col("socket_router_cpu_us_per_datagram"),
                "socket_received_per_router_cpu_s": col("socket_received_per_router_cpu_s"),
                "sink_received_total": runs.iter().filter_map(|r| r["sink_received"].as_u64()).sum::<u64>(),
                "real_connects_ok": connects_ok,
                "real_connects_attempted": attempted,
                "real_connect_ms_median": col("real_connect_ms_median"),
                "real_connect_ms_max": col("real_connect_ms_max"),
            }),
        );
    }
    Ok(json!({
        "test": "flood",
        "params": {
            "runs": options.runs, "secs": options.secs, "packets": options.count,
            "senders": options.senders, "rate": options.rate, "connects": options.connects,
            "router_threads": options.threads, "shapes": shapes,
        },
        "runs": results,
        "summary": summary,
    }))
}
