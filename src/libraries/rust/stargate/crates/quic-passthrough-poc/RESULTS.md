# QUIC passthrough ingress POC: results

Caveat: these are single-machine loopback numbers from one laptop. They show relative costs
and per-packet CPU, not production capacity. On this machine the kernel's UDP path is about 97%
of the router's CPU time, so absolute rates say more about macOS loopback than about a router
pod on Linux. The userspace share of the CPU time, and the ratios between modes, carry over
best.

The design under test is the note "One Endpoint per Region: a QUIC Passthrough Ingress"
(2026-12-16). The code is this crate; `src/lib.rs` describes the pieces.

## Environment

| Item | Value |
|---|---|
| Machine | MacBook Pro (Mac16,7), Apple M4 Pro, 14 cores (10 performance, 4 efficiency), 48 GB |
| OS | macOS 26.7.1 (25G241), arm64 |
| Toolchain | rustc 1.97.0, `--release` (workspace defaults: opt-level 3, no LTO) |
| Code measured | commit ecff41d09a6b4a8180ba14e99399b8a972b95d24 (`results/environment.txt`); the follow-up sections after the review fixes: commit 5d33de67f62c93333d791211e7653b8a76f2b521 (`results/followup/`) |
| Crates | quinn 0.11.11, quinn-proto 0.11.15, quinn-udp 0.5.14, rustls 0.23.46, aws-lc-rs 1.19.0, ring 0.17.14, tokio 1.52.3 |
| Crypto | backends: aws-lc-rs (as Stargate). Clients: pool-link's builder with the process default provider (none installed in the benches, so ring); T1 varies it |
| Background load | another workload's VM ran throughout: median 0.4 to 1.3 cores, at most 1.9 cores (`results/load.txt`, sampled every 5 s) |

An earlier run of the suite under heavier background load (the VM at up to 7.6 cores) was
discarded: it raised the stall probe's round trip from under 1 ms to 80 to 130 ms before any
event. The reported run had no such burst.

## Summary

| Question | Answer (median [min, max] over runs) |
|---|---|
| T1 ClientHello, aws-lc-rs (Pylon, pylon-relay) | 1514 [1506, 1519] bytes, 2 Initial datagrams, X25519MLKEM768 first |
| T1 ClientHello, ring fallback (Dynamo frontend, dynamo-l2-relay) | 282 [275, 290] bytes, 1 Initial datagram, X25519 |
| T2 added latency per request vs direct, p50 / p99 | passthrough +84 us / +96 us; terminating +104 us / +137 us |
| T2 passthrough vs terminating, p50 / p99 | 20 us / 37 us lower |
| T2 router userspace CPU per datagram | passthrough 0.52 to 0.69 us; terminating 2.74 to 3.25 us (user time is +-10 to 14%, see limits) |
| T2 terminating / passthrough CPU per GB of stream payload | userspace 5.2 to 6.5x; total 1.07 to 1.49x |
| T2 total router CPU (macOS kernel dominated, not for sizing) | passthrough 21.8 to 23.9 us per datagram; terminating 25.2 to 25.7 us |
| T5 client rebind | 20/20 streams continued; first echo after the rebind 2.5 [2.1, 2.8] ms |
| T6 LB moves the flow (router A up) | 20/20 continued; first echo 2.5 [1.6, 3.6] ms |
| T6 router A stops, LB moves the flow | 20/20 continued; first echo 2.9 [1.5, 11.6] ms after the LB switched. The LB switches at the instant A stops, so this excludes the load balancer's failure detection, which takes seconds in the clouds |
| T8 Initial flood (protected, single-datagram Initials with unknown or missing names) | 318k drops/s per core in the router logic (3.1 us each); 48k to 53k drops per router CPU-second through sockets; 0 of these datagrams reached a backend |
| T8 follow-up, five flood shapes after the review fixes (short run) | At 20k datagrams/s every shape left real clients connecting 15/15 (median 2.9 to 7.0 ms) with bounded router state; unknown-name, half-hello and undecryptable floods reached no backend. Unpaced (about 64k/s) a flood saturates the one routing core and real clients connect 1 to 14 of 15 times: the router's socket overflows |
| T3, T4, T7, T9 | pass |

The probe in T5 and T6 sends every 2 ms, so a first echo of about 2.5 ms means no stall
beyond one round trip.

## Tests T3 to T9 (pass/fail)

Integration tests, `cargo test --locked -p quic-passthrough-poc -- --nocapture --test-threads=1`
(output in `results/tests.txt`). Clients are pool-link clients with aws-lc-rs installed, as in
Pylon.

| Test | Result | Evidence |
|---|---|---|
| T3 route by name, client verifies each backend's own certificate, router holds no keys | pass | Two backends; the leaf certificate the client verified equals each backend's; each backend answers with its own name. The router's configuration is names, server IDs and addresses only. A router that maps a name to the wrong backend fails the client's certificate check (`t3_misrouted_name_fails_the_client_certificate_check`). |
| T4 after the handshake every forwarded packet routed by the DCID server ID | pass | 200 small echoes and one 512 KiB echo: datagrams forwarded = datagrams routed by connection ID, 0 by name or original DCID. Whole connection: 2 datagrams by name (the two-Initial ClientHello, the first held for the second), 1 by long-header CID (Initial ACK with Handshake), 796 by short-header CID. |
| T5 client rebinds mid-stream | pass | `Endpoint::rebind` to a new socket; the router opens a new flow, the backend sees a new path, the stream continues. |
| T6 LB moves the flow from router A to router B mid-stream | pass | With A up and with A stopped. Router B saw no handshake and routed every datagram by connection ID. |
| T7 backend application close code | pass | Backend closes with code 3 (pool-link GoAway); the client sees `ApplicationClosed` code 3 and the backend's reason, with no relay copying it. |
| T8 a flood of protected, single-datagram Initials with unknown or missing names never reaches a backend | pass | 2000 protected Initials, random 8 to 20 byte DCIDs, half unknown and half missing names: 1000 + 1000 dropped by reason, a real client connected meanwhile. The "0 at the sink backend" check in this run was vacuous (nothing aimed at the sink). Since the review fixes the flood's DCIDs carry the sink's server ID and the sink is backend 0, so a router that routed these Initials by server ID or to a default backend would hit it. |
| Other flood shapes (`tests/floods.rs`, after the review fixes) | pass | Half-ClientHello, valid-name, undecryptable-with-server-ID and spoofed short-header floods: real clients connect during each flood; half hellos and undecryptable Initials reach no backend; valid-name Initials reach it once each (by design); spoofed short headers create flows only within the rate limits, the flow table stays bounded and an active client's stream continues. Output in `results/followup/tests.txt`. |
| T9 unknown SNI is dropped and the client times out | pass | Unknown name and no name (an IP address as server name sends no SNI): Initials dropped by reason, client ends with `TimedOut` after its idle timeout, no datagram forwarded. |

## T1: ClientHello size and Initial datagrams

Method: the client config is pool-link's `build_quic_client_config` with
`QuicTransportSettings::default()`, as a pool proxy builds it. The client dials a silent UDP
socket; the capture opens its Initials with the Initial keys, reassembles the CRYPTO stream and
parses the ClientHello. 20 captures per provider, one process per provider (the default provider
is process-wide). The size varies by a few bytes because quinn adds a GREASE transport parameter
of random length.

Command: `qpp-bench t1 --provider aws-lc-rs|ring|none --runs 20` (`results/t1-*.json`).

| Process default provider | Key shares offered (bytes) | Supported groups | ClientHello bytes | Initial datagrams |
|---|---|---|---|---|
| aws-lc-rs | X25519MLKEM768 (1216), X25519 (32) | X25519MLKEM768, X25519, secp256r1, secp384r1 | 1514 [1506, 1519] | 2 (1200 + 1200 bytes) |
| ring | X25519 (32) | X25519, secp256r1, secp384r1 | 281 [275, 290] | 1 |
| none (pool-link falls back to ring) | X25519 (32) | X25519, secp256r1, secp384r1 | 282 [275, 290] | 1 |

Per binary (from the source; sizes from the table above):

| Binary | Provider | Where | Preferred key exchange | ClientHello | Initial datagrams |
|---|---|---|---|---|---|
| Pylon | aws-lc-rs | `crates/pylon/src/startup.rs` `install_crypto_provider` calls `stargate_tls::install_default_crypto_provider` | X25519MLKEM768 | about 1.5 KB | 2 |
| pylon-relay | aws-lc-rs | `crates/pylon-relay/src/main.rs` | X25519MLKEM768 | about 1.5 KB | 2 |
| Stargate | aws-lc-rs | `crates/stargate/src/main.rs` | server side; it accepts what clients offer | n/a | n/a |
| stargate-k8s-router (today) | aws-lc-rs | `crates/stargate-k8s-router/src/main.rs` | n/a | n/a | n/a |
| dynamo-l2-relay | none installed, pool-link uses ring | dynamo `lib/global/l2-relay/src/main.rs` installs none | X25519 | about 280 B | 1 |
| Dynamo frontend, L2 tunnels | none installed by the L2 code, pool-link uses ring | dynamo `lib/frontend/llm/src/l2`; only `lib/runtime/src/transports/nats.rs` installs a provider (ring, for TLS NATS) | X25519 | about 280 B | 1 |

## T2: latency and bulk throughput

Method common to T2: `qpp-bench` runs the clients and one backend on a 4-thread tokio runtime.
The router under test is a separate `qpp-router` process on a one-thread (current-thread) tokio
runtime; its CPU time is read with `ps -o utime=,stime=` (10 ms resolution) at the start and
end of each measured window. Every run starts a fresh CA, backend, router and clients. Modes:

- direct: client to backend.
- plain-relay: the passthrough router's sockets and tasks with parsing switched off. This is the
  floor any userspace UDP forwarder pays here.
- passthrough: the router under test.
- terminating: the `stargate_tls` server and client configs with the relay transport and
  `stargate_forwarding::forward_quic_connection_until_shutdown` per connection, as
  `stargate-k8s-router` runs raw QUIC. Only the EndpointSlice lookup is replaced by a static
  table. It runs outside Kubernetes without changes.

The mode order rotates between runs. Tables show the median over runs and [min, max] over runs.

### T2a: added latency per small request

Method: one connection; 1000 warm-up then 10000 sequential requests, each on a new
bidirectional stream: 1 opcode byte and 64 bytes up, 64 bytes back. Latency is from opening the
stream to the end of the response. Per run, p50, p99 and p999 use the nearest-rank method over
the 10000 samples; "added" is computed per run (mode minus direct, or minus terminating, in the
same run). 7 runs.

Command: `qpp-bench latency --runs 7 --requests 10000 --warmup 1000 --size 64`
(`results/latency.json`).

| Mode | p50 (us) | p99 (us) | Added vs direct, p50 | Added vs direct, p99 | vs terminating, p50 | vs terminating, p99 |
|---|---|---|---|---|---|---|
| direct | 108.1 [107.2, 108.7] | 163.2 [157.5, 174.9] | 0 | 0 | -104.2 | -136.8 |
| plain-relay | 191.4 [189.3, 193.5] | 269.1 [254.9, 291.1] | 83.4 [81.3, 85.5] | 105.8 [82.9, 130.8] | -21.3 [-22.5, -18.1] | -34.4 [-44.3, -9.2] |
| passthrough | 192.0 [191.1, 195.4] | 258.9 [256.0, 274.5] | 83.6 [83.1, 87.3] | 95.8 [83.0, 114.3] | -19.9 [-21.7, -14.5] | -36.7 [-49.2, -25.8] |
| terminating | 211.8 [207.6, 215.2] | 299.2 [291.5, 305.1] | 104.2 [100.4, 107.2] | 136.8 [119.7, 140.2] | 0 | 0 |

p999 medians: direct 227 us, plain-relay 332 us, passthrough 352 us, terminating 378 us. In 9
of the 28 runs (all four modes) p999 was about 36 ms (direct) or 71 to 75 ms (through a router or
relay): about 10 requests in 10000 waited tens of milliseconds, in every mode. The cause was not
isolated; a lost datagram recovered by QUIC's probe timeout (which includes the 25 ms max ACK
delay) fits the size of the delays.

Reading: a request crosses the router twice (request and response), so the router adds about
42 us per crossing here, the same as the plain relay: thread wake-ups and two syscalls, not
routing. The routing decision for a short-header packet takes 22 ns (T8 table).

### T2b: bulk throughput and router CPU

Method: N connections (8, 32, 128), each with its own client endpoint as pool-link does, and
one stream each. "down": the backend writes 64 KiB chunks until stopped; "up": the client does.
1 s warm-up, then a 5 s window; 3 runs. Measured over the window:

- goodput: stream payload bytes the receivers read.
- router datagrams/s: UDP datagrams the router received from both sides, from quinn's
  statistics (client datagrams sent plus backend datagrams sent). For passthrough this matches
  the router's own counters within about 5%; the rest are loopback socket-buffer drops.
- router CPU: user plus system CPU of the router process over the window. Per datagram: CPU /
  datagrams received. Per GB: CPU / (UDP payload bytes received / 1e9). Per core: goodput /
  (CPU / window).

Command: `qpp-bench throughput --runs 3 --conns 8,32,128 --secs 5 --warmup-secs 1 --direction
down,up` (`results/throughput.json`).

| Dir | N | Mode | Goodput MB/s | Router dgram/s | Avg dgram B | Router cores | CPU us/dgram | User us/dgram | CPU s/GB | Gbit/s per core |
|---|---|---|---|---|---|---|---|---|---|---|
| down | 8 | direct | 68 [65, 71] | 52064 | 1344 | - | - | - | - | - |
| down | 8 | plain-relay | 32 [32, 35] | 32116 | 1062 | 0.73 [0.70, 0.79] | 22.7 [22.5, 23.5] | 0.57 [0.53, 0.62] | 21.4 [21.1, 21.8] | 0.36 [0.35, 0.37] |
| down | 8 | passthrough | 35 [33, 36] | 33581 | 1071 | 0.77 [0.76, 0.78] | 22.9 [22.8, 23.4] | 0.55 [0.53, 0.58] | 21.5 [21.4, 21.5] | 0.36 [0.35, 0.37] |
| down | 8 | terminating | 23 [22, 27] | 27034 | 882 | 0.69 [0.68, 0.77] | 25.5 [25.4, 26.0] | 2.95 [2.89, 3.19] | 29.4 [28.6, 29.5] | 0.26 [0.26, 0.28] |
| down | 32 | direct | 69 [61, 69] | 53981 | 1310 | - | - | - | - | - |
| down | 32 | passthrough | 32 [31, 35] | 30869 | 1053 | 0.68 [0.66, 0.79] | 22.2 [22.2, 22.2] | 0.67 [0.65, 0.68] | 21.1 [21.1, 21.3] | 0.38 [0.36, 0.38] |
| down | 32 | terminating | 27 [20, 36] | 34187 | 1158 | 0.87 [0.72, 0.90] | 25.4 [25.2, 25.9] | 3.03 [2.94, 3.05] | 21.9 [21.7, 26.9] | 0.25 [0.22, 0.33] |
| down | 128 | direct | 69 [69, 70] | 54055 | 1317 | - | - | - | - | - |
| down | 128 | passthrough | 32 [32, 33] | 31659 | 1046 | 0.71 [0.69, 0.77] | 21.8 [21.8, 22.8] | 0.69 [0.68, 0.71] | 21.1 [20.7, 21.8] | 0.36 [0.34, 0.37] |
| down | 128 | terminating | 26 [26, 28] | 32032 | 1123 | 0.82 [0.78, 0.90] | 25.6 [24.8, 25.8] | 3.25 [3.11, 3.30] | 22.7 [22.3, 22.8] | 0.25 [0.25, 0.26] |
| up | 8 | direct | 46 [44, 55] | 56021 | 826 | - | - | - | - | - |
| up | 8 | passthrough | 31 [23, 35] | 30533 | 1054 | 0.73 [0.65, 0.83] | 23.9 [23.9, 23.9] | 0.52 [0.46, 0.52] | 22.7 [22.7, 26.6] | 0.34 [0.28, 0.34] |
| up | 8 | terminating | 31 [30, 32] | 32019 | 1039 | 0.82 [0.81, 0.93] | 25.2 [25.1, 26.7] | 2.74 [2.62, 2.82] | 25.3 [24.3, 29.2] | 0.31 [0.26, 0.31] |
| up | 32 | passthrough | 32 [32, 34] | 33888 | 1007 | 0.78 [0.78, 0.81] | 23.7 [22.9, 23.8] | 0.53 [0.53, 0.55] | 23.4 [23.1, 23.5] | 0.33 [0.33, 0.33] |
| up | 32 | terminating | 33 [27, 36] | 36312 | 962 | 0.91 [0.83, 0.92] | 25.4 [24.2, 25.4] | 2.88 [2.45, 2.91] | 26.4 [22.4, 28.8] | 0.29 [0.26, 0.32] |
| up | 128 | passthrough | 32 [31, 33] | 34392 | 1005 | 0.80 [0.77, 0.80] | 23.4 [23.3, 23.4] | 0.61 [0.58, 0.64] | 23.3 [23.0, 23.3] | 0.32 [0.32, 0.33] |
| up | 128 | terminating | 34 [34, 34] | 35297 | 1022 | 0.91 [0.91, 0.91] | 25.7 [25.4, 25.9] | 3.16 [2.96, 3.22] | 25.2 [24.3, 25.2] | 0.30 [0.30, 0.30] |

Rows omitted above (plain-relay at N = 32 and 128 and "up", direct "up" at 32 and 128) are in
`results/throughput.json`. In every cell plain-relay is within the run-to-run spread of
passthrough for goodput and total CPU per datagram, and within 0.1 us for user CPU per datagram.
That last margin is one to two `ps` ticks (one tick is about 0.06 us per datagram here), so it
means "not resolved", not "measured as equal".

Reading:

- Passthrough costs the same CPU as the plain UDP relay within this measurement's resolution
  (about 0.1 us per datagram; the short-header decision itself takes 22 ns). Its userspace part
  is 0.5 to 0.7 us per datagram (0.5 to 0.7 CPU-s per GB of UDP payload); the terminating
  relay's is 2.7 to 3.3 us (2.6 to 3.3 CPU-s per GB of UDP payload), about 5 times more.
- Per GB of stream payload (what the tunnels carry) the gap is larger, because the terminating
  relay adds its own packets on two legs: see the table below.
- In total CPU the terminating relay costs 5 to 17% more per datagram here, because the
  kernel's UDP cost (about 22 us per datagram received and sent) dominates both.
- The one-thread router levelled off at 27k to 35k datagrams/s per run (about 32 MB/s) while
  using only 0.62 to 0.83 cores (terminating: 0.68 to 0.93 cores), so it was not CPU-saturated.
  The ceiling of about 33k datagrams/s is unexplained (candidates: the single receive socket,
  wake-up latency, the bench process on the other side); the direct path reached 52k to 59k
  datagrams/s.
- Goodput: in the "down" direction passthrough's median is 19 to 54% higher than
  terminating's. In the "up" direction the two are within the spread at N = 8 and 32, and at
  N = 128 terminating is faster: 34.5 [34.3, 34.5] MB/s against 32.0 [31.2, 33.0].
- Loss and queueing: every mode builds deep queues in the loopback socket buffers (the
  clients' smoothed RTT reached 80 to 760 ms, direct included) and most runs lose packets to
  buffer overflow (up to about 15k per run at N = 128). Rates are closed-loop maxima of this
  machine.

CPU per GB of stream payload (the median over runs of router CPU-seconds per 1e9 bytes of
stream payload read by the receivers; ratio = terminating / passthrough):

| Dir | N | Passthrough user | Terminating user | User ratio | Passthrough total | Terminating total | Total ratio |
|---|---|---|---|---|---|---|---|
| down | 8 | 0.54 | 3.53 | 6.5x | 22.2 | 30.5 | 1.38x |
| down | 32 | 0.64 | 3.79 | 5.9x | 21.3 | 31.7 | 1.49x |
| down | 128 | 0.69 | 4.07 | 5.9x | 22.2 | 32.0 | 1.44x |
| up | 8 | 0.51 | 2.68 | 5.3x | 23.4 | 26.2 | 1.12x |
| up | 32 | 0.56 | 3.18 | 5.7x | 24.2 | 27.8 | 1.15x |
| up | 128 | 0.64 | 3.30 | 5.2x | 24.7 | 26.5 | 1.07x |

The user ratio depends on how runs are paired: ratios of medians give 5.1 to 7.2x, medians of
paired runs 5.0 to 6.4x. The UDP-byte basis above (about 5x user, 5 to 17% total) understates
the gap.

Quotable figures are the userspace costs and the ratios between modes. The total CPU, the
"Gbit/s per core" column and any capacity derived from them are dominated by the macOS kernel's
UDP path (about 22 us per datagram, one syscall per datagram) and must not be used to size
router pods. To size pods, measure the kernel cost per datagram on the Linux nodes (with
recvmmsg/sendmmsg and GSO/GRO it is expected to be far lower) and use: router cores =
datagrams/s through the region, both directions, x (kernel cost + userspace cost per
datagram) / 1e6.

### T2 check after the review fixes

A short re-run at the fixed code (commit 5d33de67f62c93333d791211e7653b8a76f2b521) to check that
latency and throughput did not regress: `STAGES="latency-quick throughput-quick"` (3 latency
runs of 5000 requests; 2 throughput runs of 3 s at N = 8 and 128; raw output in
`results/followup/`).

| Measure | Before (7 or 3 runs) | After (3 or 2 runs) |
|---|---|---|
| Passthrough added latency vs direct, p50 / p99 | 83.6 / 95.8 us | 82.0 [80.2, 83.2] / 64.2 [58.6, 118.8] us |
| Terminating added latency vs direct, p50 / p99 | 104.2 / 136.8 us | 98.2 [96.2, 101.3] / 127.2 [112.0, 166.6] us |
| Passthrough goodput, down N=8 / N=128 | 35 / 32 MB/s | 36 / 36 MB/s |
| Passthrough goodput, up N=8 / N=128 | 31 / 32 MB/s | 35 / 33 MB/s |
| Passthrough CPU per datagram, total (user) | 21.8 to 23.9 us (0.52 to 0.69) | 22.0 to 23.8 us (0.48 to 0.69) |
| Datagrams dropped on a full send buffer | n/a | 0 in every run |

No regression: every "after" median is equal to or better than the earlier one, and the ranges
overlap. The non-blocking sends never found a full buffer on loopback (losses happen at the
receivers).

## T5, T6: stall on rebinding and on a flow move

Method: one connection with a long-lived echo stream; the client sends a 16-byte message every
2 ms and records each echo. After 500 ms the event happens; the run continues 1 s and then waits
for every echo. Scenarios:

- rebind: client straight to router A; `Endpoint::rebind` to a new socket.
- lb-move: client to the mini load balancer, which forwards to router A; at the event it sends
  the flow to router B (A stays up). The LB keeps one upstream socket per client flow, so both
  routers see the same source address, as with a cloud LB that preserves client addresses.
- router-stop: as lb-move, but router A stops (all its tasks and sockets) at the event.

Measured per run: whether every message was echoed in order ("continued"); the time from the
event to the echo of the first message sent after it ("first echo", which includes up to 2 ms
waiting for the next send); that message's round trip; the largest gap between echoes after the
event, and where it started; the largest gap in the 200 ms before the event; lost packets and
PATH_CHALLENGE frames from the event on. 20 runs per scenario.

Command: `qpp-bench stall --runs 20 --interval-ms 2` (`results/stall.json`).

| Scenario | Continued | Backend saw new path | Runs with loss after event | First echo after event (ms) | Its RTT (ms) | Max gap after event (ms) | Max gap before (ms) | RTT before (ms) |
|---|---|---|---|---|---|---|---|---|
| rebind | 20/20 | 20/20 | 0/20 | 2.5 [2.1, 2.8] | 1.02 [0.39, 1.77] | 3.7 [3.6, 20.8] | 3.5 [3.3, 4.6] | 0.72 [0.57, 0.81] |
| lb-move | 20/20 | 20/20 | 0/20 | 2.5 [1.6, 3.6] | 1.16 [0.46, 1.95] | 4.2 [3.8, 20.4] | 3.9 [3.1, 12.0] | 0.95 [0.59, 1.02] |
| router-stop | 20/20 | 20/20 | 3/20 | 2.9 [1.5, 11.6] | 1.09 [0.57, 9.41] | 4.1 [3.8, 20.0] | 3.9 [3.4, 4.1] | 0.96 [0.58, 1.03] |

Reading: there is no measurable stall beyond one round trip after the flow reaches router B.
In router-stop the LB switches at the same instant router A stops, so these numbers exclude the
time a load balancer needs to detect a failed target, which is seconds in the clouds (health
check interval times the failure threshold). In every run the backend validated
the new path (two PATH_CHALLENGE frames: quinn checks the new and the previous path). When router
A stopped, 3 of 20 runs lost one client packet that was in flight through A; quinn recovered it
without a visible stall (first echo 3.1 to 3.5 ms in those runs). The worst first echo (11.6 ms)
came from a run without loss. Gaps of 10 to 21 ms appeared in 3 or 4 runs per scenario, 65 to
930 ms after the event and not at it, and a 12 ms gap also appears before one event: machine
scheduling noise, not the path change.

## T8: Initial flood

Method: 4096 distinct flood Initials of 1200 bytes, each with a random DCID of 8 to 20 bytes,
protected with that DCID's Initial keys (so the router must decrypt), carrying a ClientHello with
an unknown name (half) or no name (half). Three measurements per run, 5 runs:

- In process, one thread: routing decisions per second on the flood packets (no sockets), and
  the decision time for 1252-byte short-header packets of a known server ID.
- Through sockets, paced at 20k datagrams/s, into a `qpp-router` process whose only backend is a
  UDP socket that counts what reaches it.
- Through sockets, unpaced from one sender.

Commands: `qpp-bench flood --runs 5 --secs 2 --rate 20000` and `qpp-bench flood --runs 5 --secs 2
--rate 0 --senders 1` (`results/flood-*.json`).

| Measure | Paced 20k/s | Unpaced |
|---|---|---|
| In-process flood drops per second, one core | 317928 [311924, 319865] | 318953 [316692, 320525] |
| In-process short-header routing decision | 22 ns | 22 ns |
| Offered datagrams/s | 19951 | 65904 [63838, 66790] |
| Received and dropped by the router, per s | 19955 [19941, 19978] | 52118 [43529, 56495] |
| Router CPU, cores (user part) | 0.41 (0.07) | 0.98 (0.19) |
| Drops per router CPU-second | 48289 [47785, 48410] | 52914 [45295, 57601] |
| Datagrams that reached the backend | 0 | 0 |

Reading: opening a flood Initial (key derivation, header protection, AES-GCM over 1200 bytes)
and parsing its ClientHello costs about 3.1 us per core. Through sockets the kernel's receive
path costs more than that here; unpaced, the router's socket overflowed and the kernel dropped
about 20% of the flood before the router read it. None of these flood datagrams reached the
backend in any run.

Scope: this covers one shape only, protected single-datagram Initials whose names are unknown or
missing. The other shapes, and the router fixes they needed, follow.

### T8 follow-up: flood shapes after the review fixes

A review found that the router's handshake and flow state could be exhausted. Fixed in commit
5d33de67f62c93333d791211e7653b8a76f2b521:

- Incomplete ClientHellos: the table bound is checked only when an incomplete one is inserted,
  is 64 per source IP and 4096 in total, and evicts the oldest entry instead of refusing. Before,
  about 2k datagrams/s of half ClientHellos refused every new handshake.
- Original DCIDs and recent first flights: 1024 per source IP, 65536 in total, oldest evicted.
- At most 16 CRYPTO frames, 2 held datagrams and 3000 held bytes per incomplete ClientHello (a
  three-Initial ClientHello still routes; the reviewer suggested one MTU).
- An Initial that does not open is forwarded by its server ID only for a client address that
  sent a first flight to that backend within the Initial TTL (10 s), or that has a flow to it.
- Flows: at most 16384, least recently active evicted (CLOCK; superseded, see "Ingress
  hardening" below); new flows rate limited at 5000/s
  (burst 10000) in total and 200/s (burst 1000) per source IP, with separate budgets for flows
  opened by a ClientHello and by a connection ID, so spoofed short headers cannot starve new
  connections. Reply buffers are 2 KiB.
- Sends never wait; a full send buffer drops the datagram and counts it. The sweep runs on a
  timer.

Method: five shapes, each aimed at a counting sink backend (backend 0) through well-formed
connection IDs of its server ID: unknown-name (as above), half-hello (the first of two Initials,
never completed, naming the sink), valid-name (complete ClientHellos naming the sink),
undecryptable (Initials with the sink's server ID that do not open) and short-header (1200-byte
short headers with the sink's server ID, two per new source port). Per run: the in-process
decision rate on one core; then a 2 s socket flood from one sender into a `qpp-router` process
with default limits, during which 5 real clients built as Pylon builds them (aws-lc-rs, a
two-Initial ClientHello) try to connect to the real backend and echo, each bounded at 2 s. 3 runs
per shape, paced at 20k datagrams/s and unpaced. When connect attempts time out the window runs
longer than 2 s (up to 9 s); rates are per actual window. On loopback every sender, flood and
real client alike, has the source address 127.0.0.1, so the per-source bounds act on both.

Commands: `STAGES="flood-shapes-paced flood-shapes-unpaced" crates/quic-passthrough-poc/run-bench.sh
dir` (run-bench.sh at commit 65f3d8565fa64d2c88051811fd546d24e63a492b; raw output in
`results/followup/flood-shapes-*.json`).

Paced at 20k datagrams/s (the router is not saturated):

| Shape | In-process decisions/s, one core | Router cores (user) | CPU us per datagram | To the sink, per s | Real clients connected | Connect time, median (ms) |
|---|---|---|---|---|---|---|
| unknown-name | 317614 [316085, 320781] | 0.41 (0.07) | 20.5 | 0 | 15/15 | 7.0 [6.9, 7.8] |
| half-hello | 311311 [311053, 312182] | 0.41 (0.07) | 20.7 | 0 | 15/15 | 6.8 [6.3, 7.7] |
| valid-name | 269278 [267257, 269488] | 0.58 (0.10) | 29.2 | 19963 (all, by design) | 15/15 | 2.9 [2.8, 3.7] |
| undecryptable | 369030 [366467, 370973] | 0.40 (0.06) | 20.0 | 0 | 15/15 | 6.9 [6.7, 7.4] |
| short-header | 40.9 million (22 ns each) | 0.22 (0.02) | 11.0 | 1956 [1910, 2076] | 15/15 | 3.3 [2.9, 6.7] |

Unpaced, one sender (about 64k datagrams/s offered; 24k for short-header, whose sender opens a
socket every two datagrams):

| Shape | Router received per s | Router cores (user) | CPU us per datagram | To the sink, per s | Real clients connected | Connect time, median (ms) |
|---|---|---|---|---|---|---|
| unknown-name | 52343 [49755, 54520] | 0.98 (0.19) | 18.6 | 0 | 11/15 | 172 [152, 1297] |
| half-hello | 50184 [48714, 52621] | 0.98 (0.19) | 19.4 | 0 | 6/15 | 181 [176, 185] |
| valid-name | 25148 [24572, 25194] | 0.98 (0.12) | 39.0 | 25147 (all received) | 1/15 | 1796 |
| undecryptable | 53381 [52000, 54284] | 0.98 (0.17) | 18.3 | 0 | 14/15 | 191 [159, 1033] |
| short-header | 18376 [17892, 19416] | 0.23 (0.02) | 12.4 | 2724 [2616, 2817] | 6/15 | 168 [155, 172] |

State stayed bounded in every run: at most 64 incomplete ClientHellos (half-hello: about 20k
evicted per second paced), at most 1024 original DCIDs (valid-name), and new flows at the
configured 200/s per source for short headers. The short-header flood still reaches the sink at
about 2k datagrams/s because macOS reuses the senders' ports (16k ephemeral ports), so later
spoofed packets land on flows admitted earlier; spoofed sources on the internet rarely collide.

Reading:

- Below saturation the router keeps serving real clients through every flood shape, and only
  valid-name Initials (indistinguishable from real clients) and admitted short-header flows reach
  a backend.
- An unpaced flood saturates the single routing core (0.98 cores; valid-name costs twice as much
  per datagram because each one is also forwarded). The router's socket then overflows and the
  kernel drops real clients' Initials with the flood; a Pylon ClientHello needs both of its two
  datagrams, and quinn retransmits only after about 1 s, so connects within 2 s fail at roughly
  the drop rate. This is capacity, not router state: more routing cores per pod, more pods, and
  the source allowlist are the controls.
- The unpaced short-header case is not CPU-bound (0.23 cores) yet the router received only 77%
  of what was offered and real clients connected 6 of 15 times; the cause was not isolated
  (candidates: the sender's socket churn on macOS, the kernel cost of thousands of connected
  flow sockets).

### Ingress hardening (2026-12-21, SDD 0.74, D-DEP-18)

Code changes after the measurements above; the bench figures were not re-run, and these paths
are covered by unit and flood tests (`cargo test`, below):

- Flow table: 65,536 flows per router pod (was 16,384), in two sets with reserved capacities
  that never evict each other. Every new flow, opened by a routed ClientHello or by a connection
  ID, is unverified: at most 16,384 (`--max-unverified-flows`), least recently active evicted
  within the set (CLOCK). A flow is verified by return routability: the router records the
  source connection IDs of the first 2 long-header packets the backend sends on the flow, and a
  later client packet from the same address and port whose destination connection ID is one of
  them verifies it. Verified flows, at most 49,152 (the rest of `--max-flows`), are never
  evicted and leave only by idle timeout (60 s). A forged ClientHello or a spoofed short header
  never sees the backend's connection IDs, so it makes only unverified state. When the verified
  set is full a promotion is skipped and counted (`promotions_skipped`), and the flow stays
  unverified. No packet of an existing flow is refused. Counters: `flows_verified`, gauges
  `verified_flow_entries` and `unverified_flow_entries`. New-flow budgets are still separate for
  ClientHellos and connection IDs.
- Flows moved here by a router pod failover see only short headers from the backend, so they
  stay unverified on the new pod; the unverified set must cover one pod's share of flows, or it
  evicts active tunnels (each a path change at the replica).
- Sizing: each flow is one connected UDP socket, so one ephemeral port and one file descriptor.
  Linux's default `net.ipv4.ip_local_port_range` (32768 to 60999, about 28k ports) and common
  `RLIMIT_NOFILE` values are below 65,536: widen the port range (for example `1024 65535`) and
  raise the fd limit above the flow count, or move to a design that shares sockets across
  flows. Past either limit a new flow fails to open and its datagrams count as send errors.
- Initial retransmissions: an Initial for a pending ClientHello whose CRYPTO bytes are all already
  held is dropped (`duplicate_initial`); one with no CRYPTO data, such as a PING probe, is
  dropped as `initial_without_crypto`. Neither takes one of the 2 held datagrams (3,000 bytes)
  before the completing datagram, so a retransmitted first Initial followed by the second still
  routes, where a third copy used to reject the handshake (`pending_limit`).
- Server ID: 16 bits, the top 2 bits a deployment color (blue 0, green 1, canary 2; 3 reserved)
  and the low 14 bits the StatefulSet ordinal (at most 16,383). `cid::ServerId` encodes and
  parses it, and `--backend name=green:3@addr` accepts the text form. A plain number is a blue
  ordinal and is refused above 16,383.

## Findings that affect the design

1. Two Initial datagrams are the normal case for Pylon. With aws-lc-rs (Pylon, pylon-relay) the
   ClientHello is about 1.5 KB and always spans two Initials, so the router must reassemble
   CRYPTO frames and hold the first datagram until the second arrives (the router held one
   datagram per handshake in T1 and T4). Dynamo-side pool proxies install no provider, fall back
   to ring and offer no post-quantum key exchange: one datagram, and a different key-exchange
   posture between the two pool kinds.
2. quinn gives full control of connection IDs. `ConnectionIdGenerator` sets the length and
   produces every ID the endpoint issues (the handshake's source ID and every
   NEW_CONNECTION_ID); T4 shows every post-handshake packet routed by server ID. The generator is
   per endpoint, so a server ID is per quinn `Endpoint`, which matches one reverse listener per
   Stargate replica. quinn does not re-export `InvalidCid`, so `validate` needs a direct
   quinn-proto dependency (not used here).
3. Packets before the backend's IDs are in use: only the client's first flight (Initials, and
   0-RTT if used) carries the client-chosen DCID (20 random bytes in quinn). After the backend's
   first Initial, the client's remaining Initials (acknowledgements) carry the backend's ID but
   stay protected with the original DCID's keys, so the router cannot open them and must route
   them by server ID. The router tries to open an Initial first and falls back to the server ID;
   this costs one failed open (about 3 us) for one or two Initials per connection, and properly
   protected flood Initials are always opened and dropped by name (T8). The fallback also means
   that an Initial that does not open but carries a well-formed server ID is forwarded to that
   replica, which drops it after its own failed open. Since the review fixes, the router does so
   only for a client address that sent a first flight to that replica within the Initial TTL or
   that has a flow to it (T8 follow-up: undecryptable floods reach no backend). Short headers
   with a well-formed server ID are still forwarded on admitted flows: the plaintext layout lets
   a sender aim them at a chosen replica, and the source allowlist is the control.
4. The router can forget the original DCID without timers: the client's source ID is the same
   in all its long-header packets, so the first one with that source ID and another DCID shows
   that the client switched. A TTL only cleans up abandoned handshakes.
5. The return path is per-flow state. Replies need one socket and task per (client address,
   replica) on the router, so it is a NAT for replies; "no per-connection routing state" holds
   for the client-to-replica direction only. Each flow uses an ephemeral port of the router pod,
   flows expire after 60 s idle (above the 5 s QUIC keep-alive), and a router restart loses them;
   the next client packet recreates the flow on the new router (T6). Since any packet with a
   well-formed server ID can create a flow, the table must be bounded and new flows rate limited
   (T8 follow-up). The limits trade off against failover: when a router pod fails, all its flows
   move at once, so the per-source burst (1000) and the total rate (5000/s, burst 10000) must cover
   a pool host's tunnels and a pod's share of flows, or the excess waits for retransmissions.
6. Path changes work with quinn's defaults (server migration is on; Stargate keeps the default).
   quinn keeps the congestion state across a path change only when the IPv4 address stays and only
   the port changes (`migrate` in quinn-proto). On loopback all routers share 127.0.0.1, so these
   moves kept it. In production a move to another router pod changes the source address, so the
   connection restarts slow start and is limited to 3 times the received bytes until the path is
   validated: expect a short throughput dip after a failover, which this POC does not show.
7. A stopped router loses the packets in flight through it (one in 3 of 20 runs here, recovered
   with no visible stall). When lost packets are the tail of a burst, recovery waits for a probe
   timeout (about the RTT plus the 25 ms default max ACK delay).
8. Silent drops make a wrong name slow to fail: the client waits for its idle timeout (15 s with
   pool-link defaults). The router could answer an unknown name with an Initial
   CONNECTION_CLOSE, since the server's Initial keys also derive from the DCID; the reply is
   smaller than the 1200-byte client Initial, so reflection stays bounded. A pool configured with
   an IP address as server name sends no SNI and cannot be routed.
9. One routing thread is a one-core design. The POC reads all client datagrams on one task; on
   this machine it levelled off at about 33k datagrams/s of tunnel traffic without using a full
   core, for reasons not isolated, and an unpaced flood of about 64k Initials/s saturates it, so
   real clients' Initials are lost in the kernel (T8 follow-up). A production router needs
   several sockets and threads per pod (SO_REUSEPORT, batched receive and send) or more pods.
10. Every table of unauthenticated state needs a bound that evicts rather than refuses. The
    first version refused new entries when full, so about 2k datagrams/s of half ClientHellos
    locked out every new handshake, and about 6.5k/s of valid-name Initials filled the original
    DCID table (review findings, fixed and tested in `tests/floods.rs`). Verified flows are the
    one exception: they leave only by idle timeout, so they must be state no flood can create.
    A routed ClientHello proves nothing about its source (Initial keys are public, names are
    not secret), so flows are verified by return routability instead, and every flow before
    that is unverified state that evicts within its own reserved set (see "Ingress hardening").

## Approximations and limits

- macOS loopback only; Linux kernel costs, batching (recvmmsg, sendmmsg, GSO, GRO) and real
  network latency were not measured.
- Router CPU comes from `ps` with 10 ms resolution over 5 s windows (2 s for floods). For total
  CPU (70 to 90 ticks per window and more) the error is about 1%. User CPU is only 7 to 10 ticks
  per throughput window, so user figures carry +-10 to 14%; one tick is about 0.06 us per
  datagram. The terminating relay's datagram count uses the same definition as passthrough
  (datagrams received on both legs, from quinn's statistics).
- The router runs on one tokio thread. A trial with a 2-worker runtime spent about 25% more CPU
  per datagram (31.6 against 25.5 us) on thread wake-ups for the same traffic, without more
  throughput.
- The mini LB is a userspace UDP forwarder; it stands in for a cloud passthrough LB that keeps
  the client's address per flow.
- QUIC v1 only: quinn implements no other version (also on its main branch for 0.12), so the
  router accepts v1 and drops every other version. QUIC v2 support was removed on 2026-12-18.
- 0-RTT is routed (held with the first flight, then by original DCID or server ID) but untested
  end to end; pool-link does not use it.
- The follow-up measurements (T8 shapes, T2 check) are short runs (2 or 3 runs each) at the
  fixed code, on the same machine with a light background load (`results/followup/load.txt`:
  the other workload's VM at a median of 0 and at most 0.9 cores). Their real-client connect
  times have no no-flood baseline in that run. Everything else in this file was measured before
  the fixes, at commit ecff41d.

## Reproduce

From `src/libraries/rust/stargate`, with `CARGO_TARGET_DIR` set as for any workspace build:

```sh
crates/quic-passthrough-poc/run-bench.sh            # every bench, about 15 minutes, into results/
cargo test --locked -p quic-passthrough-poc -- --nocapture --test-threads=1
```

`results/commands.txt` lists each bench command; `results/*.txt` hold the human summaries and
`results/*.json` the per-run data that the tables above summarize; `results/load.txt` the
machine's CPU use during the run.
