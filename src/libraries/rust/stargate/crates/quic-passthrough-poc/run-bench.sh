#!/usr/bin/env bash
# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0
#
# Runs every measurement of RESULTS.md and writes the raw output to results/ (JSON from stdout,
# the human summary from stderr). Usage, from anywhere:
#
#   crates/quic-passthrough-poc/run-bench.sh [results-dir]
#   STAGES="flood-shapes-paced latency-quick" crates/quic-passthrough-poc/run-bench.sh dir
#
# STAGES selects stages (default: the full suite, t1 to flood-unpaced). The follow-up stages
# (flood-shapes-paced, flood-shapes-unpaced, latency-quick, throughput-quick) re-run what the
# review fixes changed.
#
# Set CARGO_TARGET_DIR as for any build of the workspace. Takes about 15 minutes.
#
# Loopback numbers are sensitive to other load on the machine: results/load.txt samples the
# machine's CPU use every few seconds during the run (top), with the stage that was running and
# the busiest processes (names other than this bench, the kernel and VMs are recorded as "other").
set -euo pipefail

crate_dir="$(cd "$(dirname "$0")" && pwd)"
workspace_dir="$(cd "$crate_dir/../.." && pwd)"
out="${1:-$crate_dir/results}"
mkdir -p "$out"
cd "$workspace_dir"

cargo build --locked --release -p quic-passthrough-poc --bins
bench="${CARGO_TARGET_DIR:-$workspace_dir/target}/release/qpp-bench"

{
  echo "commit: $(git rev-parse HEAD)"
  echo "date: $(date -u +%Y-%m-%dT%H:%M:%SZ)"
  sw_vers 2>/dev/null || uname -a
  system_profiler SPHardwareDataType 2>/dev/null \
    | grep -E "Model Name|Model Identifier|Chip|Total Number of Cores|Memory" || true
  rustc -V
  echo "profile: release (workspace defaults: opt-level 3, no LTO)"
  for crate in quinn quinn-proto quinn-udp rustls aws-lc-rs ring tokio; do
    version="$(awk -v name="$crate" '$0 == "name = \"" name "\"" { getline; print $3; exit }' Cargo.lock)"
    echo "$crate: $version"
  done
} > "$out/environment.txt"

stage_file="$(mktemp)"
echo "setup" > "$stage_file"
: > "$out/load.txt"
(
  # Second sample of each top call: CPU use over the last 4 s, and the busiest processes.
  while true; do
    top -l 2 -s 4 -n 3 -o cpu -stats cpu,command 2>/dev/null \
      | awk -v stage="$(cat "$stage_file")" -v now="$(date -u +%H:%M:%S)" '
          /^CPU usage/ { n++; if (n == 2) { cpu = $0 } ; next }
          n == 2 && /^[0-9.]+ / && count < 3 {
            name = ($2 ~ /^(qpp-|kernel_task|com\.apple\.Virtua|limactl)/) ? $2 : "other"
            top = top " | " $1 " " name; count++
          }
          END { print now " [" stage "] " cpu top }' >> "$out/load.txt"
  done
) &
sampler=$!
trap 'kill "$sampler" 2>/dev/null; rm -f "$stage_file"' EXIT

run() {
  local name="$1"
  shift
  echo "$name" > "$stage_file"
  echo "== $name: qpp-bench $*" >&2
  "$bench" "$@" > "$out/$name.json" 2> "$out/$name.txt"
  echo "qpp-bench $*" >> "$out/commands.txt"
}

: > "$out/commands.txt"
stages="${STAGES:-t1 latency throughput stall flood-paced flood-unpaced}"
want() { [[ " $stages " == *" $1 "* ]]; }
shapes="unknown-name,half-hello,valid-name,undecryptable,short-header"

if want t1; then
  for provider in aws-lc-rs ring none; do
    run "t1-$provider" t1 --provider "$provider" --runs 20
  done
fi
if want latency; then
  run latency latency --runs 7 --requests 10000 --warmup 1000 --size 64
fi
if want throughput; then
  run throughput throughput --runs 3 --conns 8,32,128 --secs 5 --warmup-secs 1 --direction down,up
fi
if want stall; then
  run stall stall --runs 20 --interval-ms 2
fi
if want flood-paced; then
  run flood-paced flood --runs 5 --secs 2 --rate 20000
fi
if want flood-unpaced; then
  run flood-unpaced flood --runs 5 --secs 2 --rate 0 --senders 1
fi
if want flood-shapes-paced; then
  run flood-shapes-paced flood --runs 3 --secs 2 --rate 20000 --shape "$shapes" --connects 5
fi
if want flood-shapes-unpaced; then
  run flood-shapes-unpaced flood --runs 3 --secs 2 --rate 0 --senders 1 --shape "$shapes" \
    --connects 5
fi
if want latency-quick; then
  run latency-quick latency --runs 3 --requests 5000 --warmup 500 --size 64
fi
if want throughput-quick; then
  run throughput-quick throughput --runs 2 --conns 8,128 --secs 3 --warmup-secs 1 \
    --direction down,up --modes plain-relay,passthrough,terminate
fi
echo "results in $out" >&2
