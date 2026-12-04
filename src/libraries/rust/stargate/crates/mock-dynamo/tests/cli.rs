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

use std::process::Command;

#[test]
fn explains_profile_without_starting_server() {
    let output = Command::new(env!("CARGO_BIN_EXE_mock-dynamo"))
        .args(["--explain-profile", "h100-llama-3.1-8b"])
        .output()
        .expect("mock-dynamo process should start");

    assert!(output.status.success());
    let stdout = String::from_utf8(output.stdout).expect("profile explanation should be UTF-8");
    assert!(stdout.contains("context length: 131072 input + output tokens"));
    assert!(stdout.contains("deterministic gaussian distribution over 128..=8192"));
    assert!(stdout.contains("per active request: 164.0 tokens/s average"));
    assert!(stdout.contains("1,000 input tokens: about 162.9 ms average"));
    assert!(stdout.contains("Default engine model: batched"));
    assert!(stdout.contains("Pylon --max-engine-concurrency: num_gpu_workers x 25"));
}

#[test]
fn invalid_http_listen_addr_exits_nonzero() {
    let status = Command::new(env!("CARGO_BIN_EXE_mock-dynamo"))
        .args(["--http-listen-addr", "not-a-socket-addr"])
        .status()
        .expect("mock-dynamo process should start");

    assert!(
        !status.success(),
        "mock-dynamo should reject invalid runtime listen addresses"
    );
}

/// Running mock-dynamo processes that tests send signals to.
#[cfg(unix)]
mod signalled {
    use std::io::{BufRead, BufReader, Read, Write};
    use std::net::TcpStream;
    use std::process::{Child, Command, ExitStatus, Stdio};
    use std::time::{Duration, Instant};

    pub const CHAT: &str = r#"{"model":"m","stream":true,"max_tokens":12,"messages":[{"role":"user","content":"hi"}]}"#;

    /// Starts mock-dynamo on an ephemeral port with `args`; returns it and its address.
    pub fn spawn(args: &[&str]) -> (Child, String) {
        let mut child = Command::new(env!("CARGO_BIN_EXE_mock-dynamo"))
            .args(["--http-listen-addr", "127.0.0.1:0", "--model-name", "m"])
            .args(args)
            .env("NO_COLOR", "1")
            .stdout(Stdio::piped())
            .spawn()
            .expect("mock-dynamo process should start");
        let mut stdout = BufReader::new(child.stdout.take().expect("stdout"));
        let addr = loop {
            let mut line = String::new();
            assert!(
                stdout.read_line(&mut line).unwrap() > 0,
                "mock-dynamo exited"
            );
            if let Some((_, rest)) = line.split_once("addr=") {
                break rest.split_whitespace().next().unwrap().to_owned();
            }
        };
        // Drain the log so the child never blocks on a full pipe.
        std::thread::spawn(move || {
            let mut sink = String::new();
            let _ = stdout.read_to_string(&mut sink);
        });
        (child, addr)
    }

    /// Sends a raw HTTP/1.1 POST of `body` to `path`, without reading the response.
    pub fn post(addr: &str, path: &str, body: &str) -> std::io::Result<TcpStream> {
        let mut stream = TcpStream::connect(addr)?;
        write!(
            stream,
            "POST {path} HTTP/1.1\r\nhost: {addr}\r\ncontent-type: application/json\r\n\
             content-length: {}\r\nconnection: close\r\n\r\n{body}",
            body.len()
        )?;
        Ok(stream)
    }

    pub fn send(child: &Child, signal: &str) {
        let kill = Command::new("kill")
            .args([signal, &child.id().to_string()])
            .status()
            .expect("kill should run");
        assert!(kill.success());
    }

    /// Waits at most `limit` for the process to exit.
    pub fn wait_exit(child: &mut Child, limit: Duration) -> ExitStatus {
        let deadline = Instant::now() + limit;
        loop {
            if let Some(status) = child.try_wait().unwrap() {
                return status;
            }
            if Instant::now() >= deadline {
                let _ = child.kill();
                panic!("mock-dynamo did not exit within {limit:?}");
            }
            std::thread::sleep(Duration::from_millis(20));
        }
    }
}

/// mock-dynamo as a Pod's engine sidecar: on SIGTERM it keeps accepting for the shutdown delay,
/// lets the stream in flight finish, and exits on its own instead of waiting for SIGKILL (as
/// PID 1 in a container it received no SIGTERM at all before it handled the signal).
#[cfg(unix)]
#[test]
fn sigterm_finishes_in_flight_streams_then_exits() {
    use std::io::Read;
    use std::net::TcpStream;
    use std::time::{Duration, Instant};

    use signalled::{CHAT, post, send, spawn, wait_exit};

    let (mut child, addr) = spawn(&[
        "--num-tokens",
        "12",
        "--token-delay-ms",
        "100",
        "--shutdown-delay-ms",
        "500",
    ]);
    let mut in_flight = post(&addr, "/v1/chat/completions", CHAT).expect("stream request");
    let mut first = [0u8; 64];
    assert!(
        in_flight.read(&mut first).unwrap() > 0,
        "the stream started"
    );

    let signalled_at = Instant::now();
    send(&child, "-TERM");
    // Within the shutdown delay a new request is still served.
    std::thread::sleep(Duration::from_millis(100));
    let mut late = post(&addr, "/v1/chat/completions", CHAT).expect("accepted during the delay");
    let mut late_response = String::new();
    late.read_to_string(&mut late_response).unwrap();
    assert!(late_response.starts_with("HTTP/1.1 200"), "{late_response}");
    assert!(late_response.contains("[DONE]"));

    let mut rest = String::new();
    in_flight.read_to_string(&mut rest).unwrap();
    assert!(
        rest.contains("[DONE]"),
        "the in-flight stream finished: {rest}"
    );

    let status = wait_exit(&mut child, Duration::from_secs(10));
    assert!(status.success(), "{status:?}");
    assert!(signalled_at.elapsed() < Duration::from_secs(5));
    assert!(
        TcpStream::connect(&addr).is_err(),
        "nothing listens after the exit"
    );
}

/// A second SIGTERM or SIGINT ends mock-dynamo at once, even within a long shutdown delay and
/// with a stream in flight (an impatient Ctrl-C, or a script's second kill).
#[cfg(unix)]
#[test]
fn a_second_signal_exits_at_once() {
    use std::io::Read;
    use std::time::{Duration, Instant};

    use signalled::{CHAT, post, send, spawn, wait_exit};

    for (first, second) in [("-TERM", "-TERM"), ("-INT", "-INT"), ("-TERM", "-INT")] {
        let (mut child, addr) = spawn(&[
            "--num-tokens",
            "600",
            "--token-delay-ms",
            "100",
            "--shutdown-delay-ms",
            "60000",
        ]);
        let mut in_flight = post(&addr, "/v1/chat/completions", CHAT).expect("stream request");
        let mut head = [0u8; 64];
        assert!(in_flight.read(&mut head).unwrap() > 0, "the stream started");

        send(&child, first);
        std::thread::sleep(Duration::from_millis(200));
        assert!(
            child.try_wait().unwrap().is_none(),
            "{first} alone starts the shutdown delay"
        );
        let second_at = Instant::now();
        send(&child, second);
        let status = wait_exit(&mut child, Duration::from_secs(5));
        assert!(status.success(), "{first} then {second}: {status:?}");
        assert!(
            second_at.elapsed() < Duration::from_secs(2),
            "{first} then {second}"
        );
    }
}
