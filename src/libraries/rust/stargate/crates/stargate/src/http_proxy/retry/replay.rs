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

//! The request body for the first attempt and the replay buffer for retries.
//!
//! The first attempt streams the body to the pool while the same bytes are
//! appended to a bounded replay buffer (`ProxyRetryConfig`,
//! `max_replay_body_bytes`), so a retry before the first response byte can
//! send the body again (SDD 3.2, D-SG-04).
//!
//! Requests that Stargate inspects before placement (the conversation key,
//! SDD 3.4 D-SG-11, and stateful detection, SDD 3.2 D-SG-06) first read the
//! start of the body with [`ReplayableRequestBody::prefetch`]; for Responses
//! requests the "start" is the whole body, up to one chunk past the replay
//! limit (D-SG-06 scans every top-level member). Those bytes
//! become the head of the replay buffer and the start of the first attempt's
//! body: they are read from the caller once and held once, as one `Bytes`
//! that the first attempt and the replay buffer share. Joining the chunks of
//! a multi-chunk head is the one copy the replay buffer always made; a head
//! that arrives as one chunk is not copied at all (D-PERF-01, SRD PER-01).
//! Such a head is a slice of the connection's read buffer and keeps it
//! allocated for the life of the request, usually a few KiB; this is
//! accepted.
//!
//! Design note (D-SG-11): the SDD assumes the body is "already buffered for
//! replay" when placement runs. In Stargate the replay buffer is filled while
//! the first attempt streams, after placement, so the prefetch is what makes
//! the first bytes available before placement. It reads only until the parse
//! window is covered (or the body ends), or for Responses the whole body, and
//! only for requests that are inspected; every other request streams exactly
//! as before.

use std::sync::Arc;
use std::time::Instant;

use axum::body::{Body, BodyDataStream, Bytes};
use axum::http::{HeaderMap, StatusCode};
use futures::StreamExt;
use parking_lot::Mutex;

use crate::http_proxy::prefetch_budget::{BudgetCharge, PrefetchBudget};

pub(in crate::http_proxy) struct ReplayableRequestBody {
    first_body: Option<FirstBody>,
    buffer: Arc<ReplayBuffer>,
    /// The declared `content-length`, when within the limit: sizes the prefetched head.
    declared_len: Option<usize>,
    /// D-SG-06, D-SG-17 (SRD ING-12, OVL-06): the bytes this request holds against the
    /// process-wide prefetch budget; released when the first attempt takes the body (the
    /// request is placed) or when the request ends.
    budget_charge: BudgetCharge,
}

/// The body the first attempt sends.
enum FirstBody {
    /// Not read yet: the first attempt streams it and fills the replay buffer.
    Unread(Body),
    /// Its start was read before placement ([`ReplayableRequestBody::prefetch`]).
    /// `head` is already the head of the replay buffer.
    Prefetched {
        head: Bytes,
        rest: PrefetchRest,
        outcome: PrefetchOutcome,
    },
}

/// What follows a prefetched head.
enum PrefetchRest {
    /// Nothing: the head is the whole body.
    Ended,
    /// The rest of the body, not read yet.
    Stream(BodyDataStream),
    /// Reading failed after the head. The proxy answers without placing the
    /// request ([`PrefetchOutcome::Failed`]); if an attempt ran anyway, it
    /// would send the head and then fail with this error.
    Failed(String),
}

/// How [`ReplayableRequestBody::prefetch`] ended.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(in crate::http_proxy) enum PrefetchOutcome {
    /// The head holds `min_bytes` or the whole body:
    /// [`ReplayableRequestBody::prefetched`] returns it.
    Complete,
    /// The head does not cover `min_bytes`: the deadline passed first, or the
    /// first attempt already took the body. There is nothing to inspect; the
    /// bytes read so far and the rest of the body stream in the first attempt
    /// as without a prefetch.
    Incomplete,
    /// Reading the body failed (the client aborted, or the body is
    /// malformed). The request cannot succeed and must not be placed.
    Failed,
    /// D-SG-06, D-SG-17 (SRD ING-12, OVL-06): the next chunk did not fit the process-wide
    /// prefetch budget. Nothing is held for the request any more; it must not be placed.
    OverBudget,
}

struct ReplayBuffer {
    state: Mutex<ReplayBufferState>,
    max_bytes: usize,
}

struct ReplayBufferingGuard {
    buffer: Arc<ReplayBuffer>,
}

enum ReplayBufferState {
    /// `head` is the prefetched start of the body (empty without a
    /// prefetch); `tail` collects what the first attempt streams after it.
    Buffering {
        head: Bytes,
        tail: Vec<u8>,
    },
    /// The whole body, as `head` followed by `tail`. Kept in two parts so a
    /// prefetched head is never copied into a second buffer.
    Complete {
        head: Bytes,
        tail: Bytes,
    },
    Unavailable,
    PayloadTooLarge,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(in crate::http_proxy) enum ReplayReadiness {
    Ready,
    Incomplete,
    PayloadTooLarge,
}

impl ReplayableRequestBody {
    // D-SG-17 (SRD PER-10): a body that declares more than `max_bytes` (the 64 MiB
    // `max_replay_body_bytes` by default, above the gateways' 50 MiB) is refused with `413`
    // before any byte is read. A chunked body is not refused here: it streams, and its replay
    // buffer is dropped when it passes `max_bytes` (`ReplayBufferState::append`), so memory per
    // request stays bounded but the bytes of all in-flight requests are not capped per replica.
    pub(in crate::http_proxy) fn new(
        headers: &HeaderMap,
        body: Body,
        max_bytes: usize,
    ) -> Result<Self, StatusCode> {
        let declared_len = headers
            .get(axum::http::header::CONTENT_LENGTH)
            .and_then(|value| value.to_str().ok())
            .and_then(|value| value.parse::<usize>().ok());
        if declared_len.is_some_and(|content_length| content_length > max_bytes) {
            return Err(StatusCode::PAYLOAD_TOO_LARGE);
        }

        Ok(Self {
            declared_len,
            budget_charge: BudgetCharge::default(),
            first_body: Some(FirstBody::Unread(body)),
            buffer: Arc::new(ReplayBuffer {
                state: Mutex::new(ReplayBufferState::Buffering {
                    head: Bytes::new(),
                    tail: Vec::new(),
                }),
                max_bytes,
            }),
        })
    }

    // D-SG-11, D-SG-06, D-PERF-01 (SRD SEL-15, ING-12, PER-01): read the start of
    // the body once, before placement, without a second buffer.
    /// Reads the start of the body before the first attempt, so it can be
    /// inspected before placement.
    ///
    /// Reads chunks until at least `min_bytes` are held, the body ends, or
    /// `deadline` passes, and reports which ([`PrefetchOutcome`]). The last
    /// chunk read is kept whole, so the head can exceed `min_bytes` by up to
    /// one chunk. A head that arrives as one chunk is kept without copying
    /// (it keeps the connection's read buffer that the chunk slices alive
    /// for the life of the request, usually a few KiB); otherwise the chunks
    /// are joined once. The head becomes the start of the replay buffer (or
    /// makes it `PayloadTooLarge` when it alone is over the limit) and the
    /// start of the first attempt's body, sharing the same bytes.
    ///
    /// A read error ends the prefetch with [`PrefetchOutcome::Failed`]: the
    /// caller answers without placing the request. When the deadline passes,
    /// the bytes read so far stay the head and the rest streams in the first
    /// attempt ([`PrefetchOutcome::Incomplete`]); waiting for the next chunk
    /// is cancelled without losing data.
    ///
    /// Reads nothing when the first attempt already took the body
    /// ([`PrefetchOutcome::Incomplete`]), and repeats the first outcome when
    /// the body was already prefetched.
    #[cfg(test)]
    pub(in crate::http_proxy) async fn prefetch(
        &mut self,
        min_bytes: usize,
        deadline: Instant,
    ) -> PrefetchOutcome {
        self.prefetch_charged(min_bytes, deadline, None).await
    }

    // D-SG-06, D-SG-17 (SRD ING-12, OVL-06): the whole-body read is charged to the budget.
    /// [`Self::prefetch`], charging every chunk read to `budget` when given. A chunk that does
    /// not fit ends the prefetch with [`PrefetchOutcome::OverBudget`]: the charge is released
    /// at once and the body is left failed, since the request is refused.
    pub(in crate::http_proxy) async fn prefetch_charged(
        &mut self,
        min_bytes: usize,
        deadline: Instant,
        budget: Option<&PrefetchBudget>,
    ) -> PrefetchOutcome {
        let body = match self.first_body.take() {
            Some(FirstBody::Unread(body)) => body,
            other => {
                let outcome = match &other {
                    Some(FirstBody::Prefetched { outcome, .. }) => *outcome,
                    _ => PrefetchOutcome::Incomplete,
                };
                self.first_body = other;
                return outcome;
            }
        };
        let mut stream = body.into_data_stream();
        let mut head = HeadBuilder {
            // A declared length within the limit sizes the joined head once.
            capacity_hint: self
                .declared_len
                .map_or(0, |declared| declared.min(min_bytes)),
            ..HeadBuilder::default()
        };
        let deadline = tokio::time::Instant::from_std(deadline);
        // D-SG-06, D-SG-17 (SRD ING-12, OVL-06): a declared length is charged in full before
        // anything is read, so a body that cannot fit is refused before its upload; chunks past
        // what is charged (a chunked body, or one longer than declared) are charged as read.
        let mut charged = 0usize;
        let upfront = match (budget, self.declared_len) {
            (Some(budget), Some(declared)) => {
                let declared = declared.min(min_bytes);
                let fits = budget.try_charge(&mut self.budget_charge, declared);
                charged = if fits { declared } else { 0 };
                fits
            }
            _ => true,
        };
        let over_budget = |charge: &mut BudgetCharge| {
            *charge = BudgetCharge::default();
            (
                PrefetchRest::Failed("prefetch budget exhausted".to_owned()),
                PrefetchOutcome::OverBudget,
            )
        };
        let (rest, outcome) = if !upfront {
            over_budget(&mut self.budget_charge)
        } else {
            loop {
                if head.len() >= min_bytes {
                    break (PrefetchRest::Stream(stream), PrefetchOutcome::Complete);
                }
                match tokio::time::timeout_at(deadline, stream.next()).await {
                    Ok(Some(Ok(chunk))) => {
                        let needed = (head.len() + chunk.len()).saturating_sub(charged);
                        if let Some(budget) = budget
                            && needed > 0
                        {
                            if !budget.try_charge(&mut self.budget_charge, needed) {
                                break over_budget(&mut self.budget_charge);
                            }
                            charged += needed;
                        }
                        head.push(chunk);
                    }
                    Ok(Some(Err(error))) => {
                        break (
                            PrefetchRest::Failed(error.to_string()),
                            PrefetchOutcome::Failed,
                        );
                    }
                    Ok(None) => break (PrefetchRest::Ended, PrefetchOutcome::Complete),
                    Err(_elapsed) => {
                        break (PrefetchRest::Stream(stream), PrefetchOutcome::Incomplete);
                    }
                }
            }
        };
        let head = head.finish();
        self.buffer.start_with(head.clone(), &rest);
        self.first_body = Some(FirstBody::Prefetched {
            head,
            rest,
            outcome,
        });
        outcome
    }

    /// How many bytes of the body were read before placement, whatever the prefetch's outcome
    /// (0 without a prefetch). Unlike [`Self::buffered_len`], it does not depend on the replay
    /// buffer, which drops a head over its limit.
    pub(in crate::http_proxy) fn prefetched_len(&self) -> usize {
        match &self.first_body {
            Some(FirstBody::Prefetched { head, .. }) => head.len(),
            _ => 0,
        }
    }

    // D-SG-06 (SRD ING-12): the stateful scan must see the whole body.
    /// Whether the prefetch read the whole body: the body ended within it. `false` without a
    /// prefetch, when the prefetch stopped at its `min_bytes` before the end, or when it ended
    /// early (deadline or read error).
    pub(in crate::http_proxy) fn prefetch_reached_end(&self) -> bool {
        matches!(
            &self.first_body,
            Some(FirstBody::Prefetched {
                rest: PrefetchRest::Ended,
                ..
            })
        )
    }

    /// [`Self::prefetched`] as shared bytes, to move the scan off the async workers.
    pub(in crate::http_proxy) fn prefetched_bytes(&self) -> Option<Bytes> {
        match &self.first_body {
            Some(FirstBody::Prefetched {
                head,
                outcome: PrefetchOutcome::Complete,
                ..
            }) => Some(head.clone()),
            _ => None,
        }
    }

    // D-SG-06, D-SG-17 (SRD ING-12, OVL-06): the charge travels with the off-worker scan.
    /// Takes this request's prefetch charge, to hand it to the off-worker scan, which keeps the
    /// bytes charged while it holds them even if the request ends first.
    pub(in crate::http_proxy) fn take_budget_charge(&mut self) -> BudgetCharge {
        std::mem::take(&mut self.budget_charge)
    }

    /// Gives back a charge taken with [`Self::take_budget_charge`].
    pub(in crate::http_proxy) fn restore_budget_charge(&mut self, charge: BudgetCharge) {
        self.budget_charge = charge;
    }

    /// Bytes this request holds against the prefetch budget.
    #[cfg(test)]
    pub(in crate::http_proxy) fn budget_charged(&self) -> usize {
        self.budget_charge.bytes()
    }

    /// The prefetched start of the body, for inspection before placement.
    ///
    /// `Some` only after a [`PrefetchOutcome::Complete`] prefetch. When the
    /// body ended within the prefetch, this is the whole body; otherwise it
    /// holds at least the `min_bytes` the prefetch asked for, so a reader that
    /// needs to know whether the body goes on past `min_bytes - 1` bytes can
    /// tell from its length.
    pub(in crate::http_proxy) fn prefetched(&self) -> Option<&[u8]> {
        match &self.first_body {
            Some(FirstBody::Prefetched {
                head,
                outcome: PrefetchOutcome::Complete,
                ..
            }) => Some(head),
            _ => None,
        }
    }

    pub(in crate::http_proxy) fn body_for_attempt(&mut self) -> Result<Body, StatusCode> {
        // D-SG-06, D-SG-17 (SRD ING-12, OVL-06): placed, so the prefetch charge is released.
        self.budget_charge = BudgetCharge::default();
        match self.first_body.take() {
            Some(FirstBody::Unread(body)) => {
                Ok(self.buffering_body(Bytes::new(), body.into_data_stream()))
            }
            Some(FirstBody::Prefetched { head, rest, .. }) => Ok(match rest {
                PrefetchRest::Ended => Body::from(head),
                PrefetchRest::Stream(stream) => self.buffering_body(head, stream),
                PrefetchRest::Failed(error) => Body::from_stream(futures::stream::iter([
                    Ok(head),
                    Err(std::io::Error::other(error)),
                ])),
            }),
            None => self.buffer.replay_body(),
        }
    }

    pub(in crate::http_proxy) fn buffered_len(&self) -> usize {
        match &*self.buffer.state.lock() {
            ReplayBufferState::Buffering { head, tail } => head.len() + tail.len(),
            ReplayBufferState::Complete { head, tail } => head.len() + tail.len(),
            ReplayBufferState::Unavailable | ReplayBufferState::PayloadTooLarge => 0,
        }
    }

    pub(in crate::http_proxy) fn replay_readiness(&self) -> ReplayReadiness {
        if self.first_body.is_some() {
            ReplayReadiness::Ready
        } else {
            match &*self.buffer.state.lock() {
                ReplayBufferState::Buffering { .. } | ReplayBufferState::Unavailable => {
                    ReplayReadiness::Incomplete
                }
                ReplayBufferState::Complete { .. } => ReplayReadiness::Ready,
                ReplayBufferState::PayloadTooLarge => ReplayReadiness::PayloadTooLarge,
            }
        }
    }

    /// Streams `head` (already in the replay buffer) and then `stream`,
    /// appending each later chunk to the replay buffer.
    fn buffering_body(&self, head: Bytes, mut stream: BodyDataStream) -> Body {
        let buffering = ReplayBufferingGuard {
            buffer: Arc::clone(&self.buffer),
        };
        Body::from_stream(async_stream::stream! {
            if !head.is_empty() {
                yield Ok::<_, std::io::Error>(head);
            }
            while let Some(chunk_result) = stream.next().await {
                match chunk_result {
                    Ok(chunk) => {
                        buffering.buffer.append(&chunk);
                        yield Ok::<_, std::io::Error>(chunk);
                    }
                    Err(error) => {
                        buffering.buffer.abandon();
                        yield Err(std::io::Error::other(error.to_string()));
                        return;
                    }
                }
            }
            buffering.buffer.complete();
        })
    }
}

/// Collects the prefetched chunks: one chunk is kept as is, more are joined.
#[derive(Default)]
struct HeadBuilder {
    single: Option<Bytes>,
    joined: Vec<u8>,
    /// Bytes to reserve when chunks are first joined (the declared length, capped at the
    /// prefetch's `min_bytes`), so a large head is not grown by doubling.
    capacity_hint: usize,
}

impl HeadBuilder {
    fn len(&self) -> usize {
        self.single.as_ref().map_or(self.joined.len(), Bytes::len)
    }

    fn push(&mut self, chunk: Bytes) {
        if chunk.is_empty() {
            return;
        }
        if self.single.is_none() && self.joined.is_empty() {
            self.single = Some(chunk);
            return;
        }
        if let Some(single) = self.single.take() {
            self.joined
                .reserve((single.len() + chunk.len()).max(self.capacity_hint));
            self.joined.extend_from_slice(&single);
        }
        self.joined.extend_from_slice(&chunk);
    }

    fn finish(self) -> Bytes {
        self.single.unwrap_or_else(|| Bytes::from(self.joined))
    }
}

impl ReplayBuffer {
    /// Makes a prefetched `head` the start of the buffer. The buffer is still
    /// empty: the prefetch runs before the first attempt.
    fn start_with(&self, head: Bytes, rest: &PrefetchRest) {
        let mut state = self.state.lock();
        debug_assert!(
            matches!(
                &*state,
                ReplayBufferState::Buffering { head, tail } if head.is_empty() && tail.is_empty()
            ),
            "prefetch must run before the first attempt"
        );
        *state = if head.len() > self.max_bytes {
            ReplayBufferState::PayloadTooLarge
        } else {
            ReplayBufferState::Buffering {
                head,
                tail: Vec::new(),
            }
        };
        match rest {
            PrefetchRest::Ended => state.complete(),
            PrefetchRest::Failed(_) => {
                if matches!(*state, ReplayBufferState::Buffering { .. }) {
                    *state = ReplayBufferState::Unavailable;
                }
            }
            PrefetchRest::Stream(_) => {}
        }
    }

    fn append(&self, chunk: &[u8]) {
        self.state.lock().append(chunk, self.max_bytes);
    }
    fn complete(&self) {
        self.state.lock().complete();
    }

    fn abandon(&self) {
        let mut state = self.state.lock();
        if matches!(*state, ReplayBufferState::Buffering { .. }) {
            *state = ReplayBufferState::Unavailable;
        }
    }

    fn replay_body(&self) -> Result<Body, StatusCode> {
        match &*self.state.lock() {
            ReplayBufferState::Buffering { .. } | ReplayBufferState::Unavailable => {
                Err(StatusCode::BAD_GATEWAY)
            }
            ReplayBufferState::Complete { head, tail } if head.is_empty() => {
                Ok(Body::from(tail.clone()))
            }
            ReplayBufferState::Complete { head, tail } if tail.is_empty() => {
                Ok(Body::from(head.clone()))
            }
            ReplayBufferState::Complete { head, tail } => {
                Ok(Body::from_stream(futures::stream::iter([
                    Ok::<_, std::io::Error>(head.clone()),
                    Ok(tail.clone()),
                ])))
            }
            ReplayBufferState::PayloadTooLarge => Err(StatusCode::PAYLOAD_TOO_LARGE),
        }
    }
}

impl ReplayBufferState {
    fn append(&mut self, chunk: &[u8], max_bytes: usize) {
        match self {
            ReplayBufferState::Buffering { head, tail }
                if (head.len() + tail.len())
                    .checked_add(chunk.len())
                    .is_some_and(|next_len| next_len <= max_bytes) =>
            {
                tail.extend_from_slice(chunk);
            }
            // D-SG-17 (SRD PER-10): past `max_bytes` the buffered bytes are freed and the
            // request can no longer be replayed (a retry then ends in `413`).
            ReplayBufferState::Buffering { .. } => *self = ReplayBufferState::PayloadTooLarge,
            ReplayBufferState::Complete { .. } => {
                panic!("completed replay buffer received another body chunk")
            }
            ReplayBufferState::Unavailable => {
                panic!("unavailable replay buffer received another body chunk")
            }
            ReplayBufferState::PayloadTooLarge => {}
        }
    }

    fn complete(&mut self) {
        match self {
            ReplayBufferState::Buffering { head, tail } => {
                let head = std::mem::take(head);
                let tail = Bytes::from(std::mem::take(tail));
                *self = ReplayBufferState::Complete { head, tail };
            }
            ReplayBufferState::Complete { .. } => {
                panic!("replay buffer completed more than once")
            }
            ReplayBufferState::Unavailable => panic!("unavailable replay buffer completed"),
            ReplayBufferState::PayloadTooLarge => {}
        }
    }
}

impl Drop for ReplayBufferingGuard {
    fn drop(&mut self) {
        self.buffer.abandon();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use std::time::Duration;

    use axum::body::Bytes;
    use axum::http::HeaderValue;

    #[tokio::test]
    async fn replay_body_is_incomplete_until_first_body_reaches_eof() {
        let body = Body::from_stream(async_stream::stream! {
            yield Ok::<_, std::io::Error>(Bytes::from_static(b"partial"));
            futures::future::pending::<()>().await;
        });
        let mut replay_body = ReplayableRequestBody::new(&HeaderMap::new(), body, 1024).unwrap();

        let attempt_body = replay_body.body_for_attempt().unwrap();
        let mut stream = attempt_body.into_data_stream();
        let chunk = tokio::time::timeout(Duration::from_secs(1), stream.next())
            .await
            .expect("body chunk timed out")
            .expect("missing body chunk")
            .expect("body chunk failed");

        assert_eq!(chunk, Bytes::from_static(b"partial"));
        assert_eq!(replay_body.buffered_len(), 7);
        assert_eq!(replay_body.replay_readiness(), ReplayReadiness::Incomplete);
        assert_eq!(
            replay_body.body_for_attempt().err(),
            Some(StatusCode::BAD_GATEWAY)
        );

        drop(stream);
        assert_eq!(
            replay_body.buffered_len(),
            0,
            "abandoning the first-attempt body should release non-replayable bytes"
        );
    }

    #[tokio::test]
    async fn replay_body_replays_only_after_first_body_reaches_eof() {
        let body = Body::from("complete");
        let mut replay_body = ReplayableRequestBody::new(&HeaderMap::new(), body, 1024).unwrap();

        let attempt_body = replay_body.body_for_attempt().unwrap();
        let attempt_bytes = axum::body::to_bytes(attempt_body, 1024).await.unwrap();
        assert_eq!(attempt_bytes, Bytes::from_static(b"complete"));
        assert_eq!(replay_body.replay_readiness(), ReplayReadiness::Ready);

        let replayed_body = replay_body.body_for_attempt().unwrap();
        let replayed_bytes = axum::body::to_bytes(replayed_body, 1024).await.unwrap();
        assert_eq!(replayed_bytes, Bytes::from_static(b"complete"));

        let replayed_again = replay_body.body_for_attempt().unwrap();
        let replayed_again_bytes = axum::body::to_bytes(replayed_again, 1024).await.unwrap();
        assert_eq!(replayed_again_bytes, Bytes::from_static(b"complete"));
    }

    // D-SG-17 (SRD PER-10): past the cap the buffered bytes are freed and the buffer
    // stays unusable, so memory per request is bounded.
    #[tokio::test]
    async fn streamed_replay_overflow_releases_buffer_and_stays_terminal() {
        let body = Body::from_stream(async_stream::stream! {
            yield Ok::<_, std::io::Error>(Bytes::from_static(b"abc"));
            yield Ok::<_, std::io::Error>(Bytes::from_static(b"def"));
            yield Ok::<_, std::io::Error>(Bytes::from_static(b"g"));
        });
        let mut replay_body = ReplayableRequestBody::new(&HeaderMap::new(), body, 4).unwrap();

        let attempt_body = replay_body.body_for_attempt().unwrap();
        let attempt_bytes = axum::body::to_bytes(attempt_body, 1024).await.unwrap();

        assert_eq!(attempt_bytes, Bytes::from_static(b"abcdefg"));
        assert_eq!(
            replay_body.replay_readiness(),
            ReplayReadiness::PayloadTooLarge
        );
        assert_eq!(
            replay_body.buffered_len(),
            0,
            "terminal overflow should release bytes that can no longer be replayed"
        );
        assert_eq!(
            replay_body.body_for_attempt().err(),
            Some(StatusCode::PAYLOAD_TOO_LARGE)
        );
    }

    #[tokio::test]
    async fn replay_body_stream_error_remains_incomplete() {
        let body = Body::from_stream(async_stream::stream! {
            yield Ok::<_, std::io::Error>(Bytes::from_static(b"partial"));
            yield Err::<Bytes, _>(std::io::Error::other("body failed"));
        });
        let mut replay_body = ReplayableRequestBody::new(&HeaderMap::new(), body, 1024).unwrap();

        let attempt_body = replay_body.body_for_attempt().unwrap();
        assert!(axum::body::to_bytes(attempt_body, 1024).await.is_err());

        assert_eq!(
            replay_body.buffered_len(),
            0,
            "body-stream errors should release non-replayable bytes"
        );
        assert_eq!(replay_body.replay_readiness(), ReplayReadiness::Incomplete);
        assert_eq!(
            replay_body.body_for_attempt().err(),
            Some(StatusCode::BAD_GATEWAY)
        );
    }

    // D-SG-17 (SRD PER-10): a declared length over the cap is refused with 413.
    #[test]
    fn replay_body_rejects_content_length_above_limit() {
        let mut headers = HeaderMap::new();
        headers.insert(
            axum::http::header::CONTENT_LENGTH,
            HeaderValue::from_static("1025"),
        );

        assert_eq!(
            ReplayableRequestBody::new(&headers, Body::empty(), 1024).err(),
            Some(StatusCode::PAYLOAD_TOO_LARGE)
        );
    }

    #[test]
    fn untouched_first_body_is_ready_for_retry() {
        let body = Body::from("not-yet-polled");
        let replay_body = ReplayableRequestBody::new(&HeaderMap::new(), body, 1024).unwrap();

        assert_eq!(replay_body.replay_readiness(), ReplayReadiness::Ready);
    }

    fn chunked_body(chunks: &'static [&'static [u8]]) -> Body {
        Body::from_stream(async_stream::stream! {
            for chunk in chunks {
                yield Ok::<_, std::io::Error>(Bytes::from_static(chunk));
            }
        })
    }

    async fn read_all(body: Body) -> Bytes {
        axum::body::to_bytes(body, usize::MAX).await.unwrap()
    }

    fn far() -> Instant {
        Instant::now() + Duration::from_secs(60)
    }

    // D-SG-11, D-PERF-01 (SRD SEL-15, PER-01): a one-chunk body is inspected,
    // sent and replayed from the same bytes.
    #[tokio::test]
    async fn prefetched_single_chunk_body_is_sent_and_replayed_unchanged() {
        let body = Body::from(r#"{"messages":[]}"#);
        let mut replay_body = ReplayableRequestBody::new(&HeaderMap::new(), body, 1024).unwrap();

        assert_eq!(
            replay_body.prefetch(1000, far()).await,
            PrefetchOutcome::Complete
        );

        assert_eq!(replay_body.prefetched(), Some(&br#"{"messages":[]}"#[..]));
        // D-SG-06 (SRD ING-12): the whole body was read.
        assert!(replay_body.prefetch_reached_end());
        assert_eq!(replay_body.replay_readiness(), ReplayReadiness::Ready);
        assert_eq!(replay_body.buffered_len(), 15);
        let first = read_all(replay_body.body_for_attempt().unwrap()).await;
        assert_eq!(first, r#"{"messages":[]}"#);
        assert_eq!(replay_body.replay_readiness(), ReplayReadiness::Ready);
        let replayed = read_all(replay_body.body_for_attempt().unwrap()).await;
        assert_eq!(replayed, first);
    }

    // D-SG-11, D-PERF-01 (SRD SEL-15, PER-01): the prefetch stops once it
    // holds `min_bytes`; the first attempt streams the rest, and a replay
    // sends head and tail.
    #[tokio::test]
    async fn prefetch_stops_at_min_bytes_and_the_rest_streams_after_it() {
        let body = chunked_body(&[b"abc", b"def", b"ghi", b"jkl"]);
        let mut replay_body = ReplayableRequestBody::new(&HeaderMap::new(), body, 1024).unwrap();

        assert_eq!(
            replay_body.prefetch(5, far()).await,
            PrefetchOutcome::Complete
        );

        // Whole chunks: two chunks reach five bytes.
        assert_eq!(replay_body.prefetched(), Some(&b"abcdef"[..]));
        assert!(!replay_body.prefetch_reached_end());
        assert_eq!(replay_body.buffered_len(), 6);
        let first = read_all(replay_body.body_for_attempt().unwrap()).await;
        assert_eq!(first, "abcdefghijkl");
        assert_eq!(replay_body.buffered_len(), 12);
        assert_eq!(replay_body.replay_readiness(), ReplayReadiness::Ready);
        let replayed = read_all(replay_body.body_for_attempt().unwrap()).await;
        assert_eq!(replayed, "abcdefghijkl");
    }

    // D-SG-06, D-SG-17 (SRD ING-12, OVL-06): every chunk read is charged to the budget; the
    // charge is released when the first attempt takes the body; a chunk that does not fit ends
    // the prefetch with nothing held.
    #[tokio::test]
    async fn prefetch_charges_the_budget_until_the_first_attempt() {
        use crate::http_proxy::prefetch_budget::PrefetchBudget;

        let budget = PrefetchBudget::new(100);
        let body = chunked_body(&[b"abc", b"def", b"ghi", b"jkl"]);
        let mut replay_body = ReplayableRequestBody::new(&HeaderMap::new(), body, 1024).unwrap();
        assert_eq!(
            replay_body
                .prefetch_charged(1000, far(), Some(&budget))
                .await,
            PrefetchOutcome::Complete
        );
        assert_eq!(replay_body.budget_charged(), 12);
        assert_eq!(budget.available(), 88);
        let first = read_all(replay_body.body_for_attempt().unwrap()).await;
        assert_eq!(first, "abcdefghijkl");
        assert_eq!(budget.available(), 100, "released once placed");

        let small = PrefetchBudget::new(10);
        let body = chunked_body(&[b"abc", b"def", b"ghi", b"jkl"]);
        let mut replay_body = ReplayableRequestBody::new(&HeaderMap::new(), body, 1024).unwrap();
        assert_eq!(
            replay_body
                .prefetch_charged(1000, far(), Some(&small))
                .await,
            PrefetchOutcome::OverBudget
        );
        assert_eq!(replay_body.budget_charged(), 0);
        assert_eq!(small.available(), 10, "nothing held after the refusal");
        assert_eq!(replay_body.prefetched(), None);

        // A declared length is charged in full before anything is read: over the budget, the
        // request is refused at once; within it, the chunks add nothing more.
        let mut declared = HeaderMap::new();
        declared.insert(
            axum::http::header::CONTENT_LENGTH,
            axum::http::HeaderValue::from_static("12"),
        );
        let stalled =
            Body::from_stream(futures::stream::pending::<Result<Bytes, std::io::Error>>());
        let mut replay_body = ReplayableRequestBody::new(&declared, stalled, 1024).unwrap();
        assert_eq!(
            replay_body
                .prefetch_charged(1000, far(), Some(&small))
                .await,
            PrefetchOutcome::OverBudget,
            "refused before reading the stalled body"
        );
        let body = chunked_body(&[b"abc", b"def", b"ghi", b"jkl"]);
        let mut replay_body = ReplayableRequestBody::new(&declared, body, 1024).unwrap();
        assert_eq!(
            replay_body
                .prefetch_charged(1000, far(), Some(&budget))
                .await,
            PrefetchOutcome::Complete
        );
        assert_eq!(replay_body.budget_charged(), 12);
        drop(replay_body);
        assert_eq!(budget.available(), 100);

        // Dropping a request before placement releases its charge too.
        let body = chunked_body(&[b"abc"]);
        let mut replay_body = ReplayableRequestBody::new(&HeaderMap::new(), body, 1024).unwrap();
        replay_body
            .prefetch_charged(1000, far(), Some(&budget))
            .await;
        assert_eq!(budget.available(), 97);
        drop(replay_body);
        assert_eq!(budget.available(), 100);
    }

    #[tokio::test]
    async fn prefetch_after_the_first_attempt_or_twice_changes_nothing() {
        let mut replay_body =
            ReplayableRequestBody::new(&HeaderMap::new(), Body::from("abc"), 1024).unwrap();
        replay_body.prefetch(1, far()).await;
        assert_eq!(
            replay_body.prefetch(1000, far()).await,
            PrefetchOutcome::Complete
        );
        assert_eq!(replay_body.prefetched(), Some(&b"abc"[..]));

        let mut streamed =
            ReplayableRequestBody::new(&HeaderMap::new(), Body::from("xyz"), 1024).unwrap();
        let first = streamed.body_for_attempt().unwrap();
        assert_eq!(
            streamed.prefetch(1000, far()).await,
            PrefetchOutcome::Incomplete
        );
        assert_eq!(streamed.prefetched(), None);
        assert_eq!(read_all(first).await, "xyz");
    }

    // A read error during the prefetch is reported, so the proxy can answer
    // without placing the request; an attempt would still fail after the
    // head, and nothing is left to replay.
    #[tokio::test]
    async fn prefetch_read_error_is_reported_and_never_replayable() {
        let body = Body::from_stream(async_stream::stream! {
            yield Ok::<_, std::io::Error>(Bytes::from_static(b"partial"));
            yield Err::<Bytes, _>(std::io::Error::other("body failed"));
        });
        let mut replay_body = ReplayableRequestBody::new(&HeaderMap::new(), body, 1024).unwrap();

        assert_eq!(
            replay_body.prefetch(1000, far()).await,
            PrefetchOutcome::Failed
        );

        assert_eq!(replay_body.prefetched(), None);
        let mut stream = replay_body.body_for_attempt().unwrap().into_data_stream();
        assert_eq!(stream.next().await.unwrap().unwrap(), "partial");
        assert!(stream.next().await.unwrap().is_err());
        assert_eq!(replay_body.replay_readiness(), ReplayReadiness::Incomplete);
        assert_eq!(
            replay_body.body_for_attempt().err(),
            Some(StatusCode::BAD_GATEWAY)
        );
    }

    // D-PERF-01 (SRD PER-01): at the deadline the prefetch stops without
    // losing bytes; nothing is inspected and the rest streams as without a
    // prefetch.
    #[tokio::test]
    async fn prefetch_deadline_keeps_the_bytes_and_streams_the_rest() {
        let (sender, receiver) = tokio::sync::mpsc::unbounded_channel::<&'static [u8]>();
        let body = Body::from_stream(
            tokio_stream::wrappers::UnboundedReceiverStream::new(receiver)
                .map(|chunk| Ok::<_, std::io::Error>(Bytes::from_static(chunk))),
        );
        let mut replay_body = ReplayableRequestBody::new(&HeaderMap::new(), body, 1024).unwrap();
        sender.send(b"abc").unwrap();

        let started = Instant::now();
        assert_eq!(
            replay_body
                .prefetch(1000, Instant::now() + Duration::from_millis(50))
                .await,
            PrefetchOutcome::Incomplete
        );
        assert!(started.elapsed() >= Duration::from_millis(50));
        assert_eq!(replay_body.prefetched(), None);
        assert_eq!(replay_body.buffered_len(), 3);
        assert_eq!(replay_body.prefetched_len(), 3);
        assert_eq!(replay_body.replay_readiness(), ReplayReadiness::Ready);

        let first = replay_body.body_for_attempt().unwrap();
        sender.send(b"def").unwrap();
        drop(sender);
        assert_eq!(read_all(first).await, "abcdef");
        let replayed = read_all(replay_body.body_for_attempt().unwrap()).await;
        assert_eq!(replayed, "abcdef");
    }

    // A head over the replay limit is still sent once; only the replay is lost.
    #[tokio::test]
    async fn prefetched_head_over_the_replay_limit_is_sent_but_not_replayable() {
        let body = chunked_body(&[b"abcd", b"efgh", b"ij"]);
        let mut replay_body = ReplayableRequestBody::new(&HeaderMap::new(), body, 6).unwrap();

        replay_body.prefetch(7, far()).await;

        assert_eq!(replay_body.prefetched(), Some(&b"abcdefgh"[..]));
        // D-API-02 (SRD ING-11): the input-token estimate reads this, not the dropped buffer.
        assert_eq!(replay_body.buffered_len(), 0);
        assert_eq!(replay_body.prefetched_len(), 8);
        let first = read_all(replay_body.body_for_attempt().unwrap()).await;
        assert_eq!(first, "abcdefghij");
        assert_eq!(
            replay_body.replay_readiness(),
            ReplayReadiness::PayloadTooLarge
        );
        assert_eq!(replay_body.buffered_len(), 0);
    }

    #[test]
    fn head_builder_keeps_one_chunk_and_joins_several() {
        let one = Bytes::from_static(b"only");
        let mut builder = HeadBuilder::default();
        builder.push(Bytes::new());
        builder.push(one.clone());
        let head = builder.finish();
        assert_eq!(head, one);
        assert_eq!(head.as_ptr(), one.as_ptr(), "one chunk is not copied");

        let mut builder = HeadBuilder::default();
        for chunk in [&b"a"[..], b"bc", b"", b"def"] {
            builder.push(Bytes::copy_from_slice(chunk));
        }
        assert_eq!(builder.len(), 6);
        assert_eq!(builder.finish(), "abcdef");
    }
}
