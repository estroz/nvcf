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

//! A ping-pong probe on one long-lived stream, to see whether a stream survives a path change
//! (client rebinding, the load balancer moving the flow) and how long it stalls.
//!
//! The client sends a 16-byte message (sequence number and padding) every `interval` on one
//! [`crate::backend::OP_PINGPONG`] stream and records when each echo arrives.

use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use serde::Serialize;
use tokio::task::JoinHandle;

use crate::backend::OP_PINGPONG;

const MESSAGE_LEN: usize = 16;

pub struct PingPong {
    started: Instant,
    sent: Arc<Mutex<Vec<Instant>>>,
    echoed: Arc<Mutex<Vec<Instant>>>,
    writer: JoinHandle<anyhow::Result<quinn::SendStream>>,
    reader: JoinHandle<anyhow::Result<()>>,
    stop: Arc<tokio::sync::Notify>,
}

/// What the probe saw around one event (a rebind or a flow move) at `event`.
#[derive(Clone, Debug, Serialize)]
pub struct StallReport {
    pub sent: usize,
    pub echoed: usize,
    /// Every message was echoed, in order: the stream continued.
    pub continued: bool,
    /// Largest gap between consecutive echoes in the 200 ms before the event (normal jitter), ms.
    pub max_gap_before_ms: f64,
    /// Largest gap between consecutive echoes that ends after the event, ms.
    pub max_gap_after_ms: f64,
    /// When that gap started, relative to the event, ms (negative: it spans the event).
    pub max_gap_after_offset_ms: f64,
    /// From the event to the echo of the first message sent after it, ms.
    pub first_echo_after_event_ms: f64,
    /// Round trip of the first message sent after the event, ms.
    pub first_rtt_after_event_ms: f64,
    /// Median round trip before the event, ms.
    pub median_rtt_before_ms: f64,
}

impl PingPong {
    /// Opens the probe stream on `connection` and starts sending.
    pub async fn start(connection: &quinn::Connection, interval: Duration) -> anyhow::Result<Self> {
        let (mut send, mut recv) = connection.open_bi().await?;
        send.write_all(&[OP_PINGPONG]).await?;
        let started = Instant::now();
        let sent = Arc::new(Mutex::new(Vec::new()));
        let echoed = Arc::new(Mutex::new(Vec::new()));
        let stop = Arc::new(tokio::sync::Notify::new());
        let writer = {
            let sent = sent.clone();
            let stop = stop.clone();
            tokio::spawn(async move {
                let mut ticker = tokio::time::interval(interval);
                ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
                let mut seq = 0u64;
                loop {
                    tokio::select! {
                        _ = stop.notified() => break,
                        _ = ticker.tick() => {}
                    }
                    let mut message = [0u8; MESSAGE_LEN];
                    message[..8].copy_from_slice(&seq.to_be_bytes());
                    if let Ok(mut sent) = sent.lock() {
                        sent.push(Instant::now());
                    }
                    send.write_all(&message).await?;
                    seq += 1;
                }
                Ok(send)
            })
        };
        let reader = {
            let echoed = echoed.clone();
            tokio::spawn(async move {
                let mut expected = 0u64;
                let mut message = [0u8; MESSAGE_LEN];
                loop {
                    match recv.read_exact(&mut message).await {
                        Ok(()) => {}
                        Err(quinn::ReadExactError::FinishedEarly(0)) => return Ok(()),
                        Err(error) => return Err(error.into()),
                    }
                    let now = Instant::now();
                    let seq = u64::from_be_bytes(message[..8].try_into()?);
                    anyhow::ensure!(
                        seq == expected,
                        "echo {seq} out of order, expected {expected}"
                    );
                    expected += 1;
                    if let Ok(mut echoed) = echoed.lock() {
                        echoed.push(now);
                    }
                }
            })
        };
        Ok(Self {
            started,
            sent,
            echoed,
            writer,
            reader,
            stop,
        })
    }

    pub fn started(&self) -> Instant {
        self.started
    }

    /// Echoes received so far.
    pub fn echoed(&self) -> usize {
        self.echoed.lock().map(|echoed| echoed.len()).unwrap_or(0)
    }

    /// Stops sending, waits up to `grace` for the remaining echoes, and reports around `event`.
    pub async fn finish(self, event: Instant, grace: Duration) -> anyhow::Result<StallReport> {
        self.stop.notify_one();
        let mut send = self.writer.await??;
        send.finish()?;
        let read = tokio::time::timeout(grace, self.reader).await;
        let sent = self.sent.lock().map(|v| v.clone()).unwrap_or_default();
        let echoed = self.echoed.lock().map(|v| v.clone()).unwrap_or_default();
        let read_ok = matches!(read, Ok(Ok(Ok(()))));
        Ok(report(&sent, &echoed, event, read_ok))
    }
}

fn ms(duration: Duration) -> f64 {
    duration.as_secs_f64() * 1e3
}

fn report(sent: &[Instant], echoed: &[Instant], event: Instant, read_ok: bool) -> StallReport {
    let mut max_gap_before = Duration::ZERO;
    let mut max_gap_after = Duration::ZERO;
    let mut max_gap_after_offset = 0.0;
    for pair in echoed.windows(2) {
        let gap = pair[1].duration_since(pair[0]);
        if pair[1] <= event {
            if event.duration_since(pair[1]) <= Duration::from_millis(200) {
                max_gap_before = max_gap_before.max(gap);
            }
        } else if gap > max_gap_after {
            max_gap_after = gap;
            max_gap_after_offset = if pair[0] >= event {
                ms(pair[0].duration_since(event))
            } else {
                -ms(event.duration_since(pair[0]))
            };
        }
    }
    let first_index = sent.iter().position(|time| *time >= event);
    let first_after = first_index
        .and_then(|index| echoed.get(index))
        .map(|time| time.duration_since(event));
    let first_rtt_after =
        first_index.and_then(|index| Some(echoed.get(index)?.duration_since(sent[index])));
    let mut rtts: Vec<Duration> = sent
        .iter()
        .zip(echoed)
        .filter(|(_, echo)| **echo <= event)
        .map(|(sent, echo)| echo.duration_since(*sent))
        .collect();
    rtts.sort_unstable();
    StallReport {
        sent: sent.len(),
        echoed: echoed.len(),
        continued: read_ok && sent.len() == echoed.len() && !sent.is_empty(),
        max_gap_before_ms: ms(max_gap_before),
        max_gap_after_ms: ms(max_gap_after),
        max_gap_after_offset_ms: max_gap_after_offset,
        first_echo_after_event_ms: first_after.map(ms).unwrap_or(f64::NAN),
        first_rtt_after_event_ms: first_rtt_after.map(ms).unwrap_or(f64::NAN),
        median_rtt_before_ms: rtts
            .get(rtts.len() / 2)
            .copied()
            .map(ms)
            .unwrap_or(f64::NAN),
    }
}
