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

//! Line framing of a successful server-sent event response: SDD 3.2, D-SG-01 (SRD ING-02,
//! ING-03).
//!
//! Stargate forwards an SSE response chunk by chunk (ING-02). When the pool's stream breaks
//! after the head, it ends the caller's stream with an `event: error` (ING-03,
//! `upstream::broken_stream_error_event`). A break can fall in the middle of a line, and a
//! truncated `data:` line ahead of the error event would make the caller's SDK fail on invalid
//! JSON before it reads the error. [`SseFramer`] therefore forwards complete lines only:
//!
//! - Every complete line goes out as soon as its line end arrives. A line ends at LF, CRLF or CR
//!   (the SSE line ends); a CR at the end of a chunk ends its line at once, and an LF at the
//!   start of the next chunk is forwarded as the rest of that CRLF, not as an empty line.
//! - Only the incomplete trailing line is held. Engines write whole lines, so nothing normally
//!   waits; comment lines (keep-alives) and CR-only streams are not delayed.
//! - Each byte is examined once (`memchr` over the new bytes only), so the work is linear in
//!   the stream, however it is split into chunks.
//! - A line longer than [`MAX_HELD_LINE_BYTES`] is forwarded as it arrives (the stream is never
//!   buffered without bound); framing resumes at its line end.
//! - On a failure the held incomplete line is dropped; when an event is open (a non-empty line
//!   forwarded since the last empty line), the error event starts with an empty line, so that
//!   event is dispatched with complete lines only ([`SseFramer::break_prefix`]).
//! - On a clean end the held bytes go out unchanged.

use bytes::{Bytes, BytesMut};

/// The longest incomplete line [`SseFramer`] holds back; a longer one is forwarded as it arrives.
pub(super) const MAX_HELD_LINE_BYTES: usize = 1024 * 1024;

// D-SG-01 (SRD ING-02, ING-03): a broken stream never hands the caller a truncated line.
/// Forwards a server-sent event stream complete lines at a time; see the module docs.
#[derive(Debug, Default)]
pub(super) struct SseFramer {
    /// The incomplete trailing line (never holds a line end).
    held: BytesMut,
    /// The last chunk ended with a CR: an LF at the start of the next one completes that CRLF.
    after_cr: bool,
    /// A non-empty line was forwarded since the last empty line: an event the caller has not
    /// dispatched yet.
    open_event: bool,
    /// The current line was longer than [`MAX_HELD_LINE_BYTES`] and part of it was forwarded.
    passing_line: bool,
    /// Bytes examined, for the linear-work test.
    #[cfg(test)]
    scanned: usize,
}

impl SseFramer {
    /// Takes the next chunk; returns the bytes to forward now, if any.
    pub(super) fn push(&mut self, chunk: &Bytes) -> Option<Bytes> {
        let mut at = 0;
        // The LF of a CRLF split across chunks: part of the previous line end.
        if self.after_cr && !chunk.is_empty() {
            self.after_cr = false;
            if chunk[0] == b'\n' {
                at = 1;
            }
        }
        // The end of the last complete line in `chunk`; a line that starts in `held` (or was
        // passed through) and ends here counts as non-empty.
        let mut forward_end = at;
        let mut line_start = at;
        let mut continues_line = !self.held.is_empty() || self.passing_line;
        while let Some(found) = memchr::memchr2(b'\n', b'\r', &chunk[at..]) {
            #[cfg(test)]
            {
                self.scanned = self.scanned.saturating_add(found + 1);
            }
            let end = at + found;
            let empty = end == line_start && !continues_line;
            self.open_event = !empty;
            continues_line = false;
            self.passing_line = false;
            let next = match (chunk[end], chunk.get(end + 1)) {
                (b'\r', Some(b'\n')) => end + 2,
                (b'\r', None) => {
                    self.after_cr = true;
                    end + 1
                }
                _ => end + 1,
            };
            at = next;
            line_start = next;
            forward_end = next;
        }
        #[cfg(test)]
        {
            self.scanned = self.scanned.saturating_add(chunk.len().saturating_sub(at));
        }
        let rest = &chunk[forward_end..];
        let mut out: Option<Bytes> = if forward_end == 0 {
            None
        } else if self.held.is_empty() {
            Some(chunk.slice(..forward_end))
        } else {
            self.held.extend_from_slice(&chunk[..forward_end]);
            Some(self.held.split().freeze())
        };
        if !rest.is_empty() {
            if self.passing_line {
                out = Some(join(out, chunk.slice(forward_end..)));
            } else {
                self.held.extend_from_slice(rest);
                if self.held.len() > MAX_HELD_LINE_BYTES {
                    // A line too long to hold: forward it as it arrives.
                    self.passing_line = true;
                    self.open_event = true;
                    out = Some(join(out, self.held.split().freeze()));
                }
            }
        }
        out.filter(|bytes| !bytes.is_empty())
    }

    /// The stream broke: drops the held incomplete line and returns what must precede the error
    /// event so the caller dispatches the open event, if any, with complete lines only:
    ///
    /// - part of an over-long line was forwarded: `\n\n` (end that line, then an empty line);
    /// - an event is open: an empty line, `\r\n` right after a CR (a lone `\n` there would be
    ///   read as the rest of that CRLF), else `\n`;
    /// - otherwise nothing.
    pub(super) fn break_prefix(&mut self) -> &'static [u8] {
        self.held.clear();
        if self.passing_line {
            b"\n\n"
        } else if self.open_event {
            if self.after_cr { b"\r\n" } else { b"\n" }
        } else {
            b""
        }
    }

    /// The stream ended cleanly: the held bytes, if any, unchanged.
    pub(super) fn finish(&mut self) -> Option<Bytes> {
        (!self.held.is_empty()).then(|| self.held.split().freeze())
    }
}

/// `first` followed by `second`.
fn join(first: Option<Bytes>, second: Bytes) -> Bytes {
    match first {
        None => second,
        Some(first) => {
            let mut joined = BytesMut::with_capacity(first.len().saturating_add(second.len()));
            joined.extend_from_slice(&first);
            joined.extend_from_slice(&second);
            joined.freeze()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// What the framer forwards for `chunks`, each output kept apart, then what a break (its
    /// prefix and a marker for the error event) or a clean end adds.
    fn frame(chunks: &[&[u8]], broken: bool) -> (Vec<Vec<u8>>, Vec<u8>) {
        let mut framer = SseFramer::default();
        let mut outputs = Vec::new();
        for chunk in chunks {
            outputs.push(
                framer
                    .push(&Bytes::copy_from_slice(chunk))
                    .map_or_else(Vec::new, |bytes| bytes.to_vec()),
            );
        }
        let mut end = Vec::new();
        if broken {
            end.extend_from_slice(framer.break_prefix());
            end.extend_from_slice(b"<ERROR>");
        } else if let Some(rest) = framer.finish() {
            end.extend_from_slice(&rest);
        }
        (outputs, end)
    }

    fn all(outputs: &[Vec<u8>], end: &[u8]) -> String {
        let mut text = outputs.concat();
        text.extend_from_slice(end);
        String::from_utf8(text).unwrap()
    }

    // D-SG-01 (SRD ING-03): every complete line goes out when its line end arrives; a break
    // drops the incomplete line, so no truncated `data:` line precedes the error event.
    #[test]
    fn complete_lines_pass_at_once_and_a_break_drops_the_incomplete_line() {
        let (outputs, end) = frame(&[b"data: {\"a\":1}\n\ndata: {\"b\":", b"2}\n"], true);
        assert_eq!(outputs[0], b"data: {\"a\":1}\n\n");
        assert_eq!(outputs[1], b"data: {\"b\":2}\n");
        assert_eq!(end, b"\n<ERROR>", "the open event is dispatched first");
        // A break inside a line, at an event start: the partial line is dropped and the error
        // event follows the last complete event directly.
        let (outputs, end) = frame(&[b"data: 1\n\ndata: {\"c\":3,\"cho"], true);
        assert_eq!(all(&outputs, &end), "data: 1\n\n<ERROR>");
        for line in all(&outputs, &end).lines() {
            assert!(
                !line.contains("\"cho"),
                "truncated line forwarded: {line:?}"
            );
        }
    }

    // D-SG-01 (SRD ING-03): a break inside a multi-line event, between its lines and inside its
    // second line: the complete lines were forwarded, the event is ended by an empty line, and
    // the partial line is dropped.
    #[test]
    fn a_break_inside_a_multi_line_event() {
        let (outputs, end) = frame(&[b"event: delta\ndata: {\"x\":", b"1}"], true);
        assert_eq!(all(&outputs, &end), "event: delta\n\n<ERROR>");
        let (outputs, end) = frame(&[b"event: delta\n"], true);
        assert_eq!(all(&outputs, &end), "event: delta\n\n<ERROR>");
    }

    // D-SG-01 (SRD ING-03): a break at an event boundary: the error event follows at once.
    #[test]
    fn a_break_at_an_event_boundary() {
        let (outputs, end) = frame(&[b"data: 1\n\n", b"data: 2\n\n"], true);
        assert_eq!(outputs, [b"data: 1\n\n".to_vec(), b"data: 2\n\n".to_vec()]);
        assert_eq!(end, b"<ERROR>");
        // A clean end forwards a trailing partial line unchanged.
        let (outputs, end) = frame(&[b"data: 1\n\nda", b"ta: [DONE]"], false);
        assert_eq!(all(&outputs, &end), "data: 1\n\ndata: [DONE]");
    }

    // D-SG-01 (SRD ING-02): comment lines (keep-alives) pass at once, also without an empty
    // line after them.
    #[test]
    fn keep_alive_comments_pass_at_once() {
        let (outputs, _) = frame(&[b": ping\n", b": ping\n", b"data: 1\n\n"], false);
        assert_eq!(outputs[0], b": ping\n");
        assert_eq!(outputs[1], b": ping\n");
        assert_eq!(outputs[2], b"data: 1\n\n");
    }

    // D-SG-01 (SRD ING-02, ING-03): CRLF, with the empty line's CRLF split across chunks; the
    // LF that completes a CRLF is not read as another empty line.
    #[test]
    fn crlf_split_across_chunks() {
        let (outputs, end) = frame(&[b"data: 1\r\n\r", b"\ndata: 2\r\n\r", b"\n"], true);
        assert_eq!(outputs[0], b"data: 1\r\n\r");
        assert_eq!(outputs[1], b"\ndata: 2\r\n\r");
        assert_eq!(outputs[2], b"\n");
        assert_eq!(end, b"<ERROR>", "both events were complete");
        // An open event that ended its last line with a CR: the empty line is CRLF, so a
        // following LF cannot merge into that CR.
        let (outputs, end) = frame(&[b"data: 1\r"], true);
        assert_eq!(all(&outputs, &end), "data: 1\r\r\n<ERROR>");
    }

    // D-SG-01 (SRD ING-02): a CR-only stream is not delayed: each event goes out with its chunk.
    #[test]
    fn cr_only_streams_pass_at_once() {
        let (outputs, end) = frame(&[b"data: 1\r\r", b"data: 2\r\r"], true);
        assert_eq!(outputs, [b"data: 1\r\r".to_vec(), b"data: 2\r\r".to_vec()]);
        assert_eq!(end, b"<ERROR>");
    }

    // D-SG-01 (SRD ING-02): a line longer than the hold limit is forwarded as it arrives, and
    // framing resumes at its line end; a break inside it ends it before the error event.
    #[test]
    fn an_over_long_line_is_not_held() {
        let big = vec![b'x'; MAX_HELD_LINE_BYTES + 1];
        let (outputs, end) = frame(&[b"data: ", &big, b"y"], true);
        assert_eq!(outputs[0], b"");
        assert_eq!(outputs[1].len(), MAX_HELD_LINE_BYTES + 7);
        assert_eq!(outputs[2], b"y");
        assert_eq!(end, b"\n\n<ERROR>");
        let (outputs, end) = frame(&[b"data: ", &big, b"y\n\ndata: {\"p", b"\n"], true);
        assert_eq!(outputs[2], b"y\n\n");
        assert_eq!(outputs[3], b"data: {\"p\n");
        assert_eq!(end, b"\n<ERROR>");
    }

    // D-SG-01 (SRD ING-02): the work is linear: a 900 KiB data line in 1-byte chunks examines
    // each byte once and finishes in well under a second.
    #[test]
    fn a_long_line_in_one_byte_chunks_is_linear() {
        let mut stream = b"data: ".to_vec();
        stream.extend(std::iter::repeat_n(b'x', 900 * 1024));
        stream.extend_from_slice(b"\n\n");
        let started = std::time::Instant::now();
        let mut framer = SseFramer::default();
        let mut forwarded = 0;
        for byte in &stream {
            if let Some(out) = framer.push(&Bytes::copy_from_slice(std::slice::from_ref(byte))) {
                forwarded += out.len();
            }
        }
        assert_eq!(forwarded, stream.len());
        assert_eq!(framer.scanned, stream.len(), "each byte examined once");
        assert!(
            started.elapsed() < std::time::Duration::from_secs(1),
            "{:?}",
            started.elapsed()
        );
    }

    // D-SG-01 (SRD ING-02): whole lines in one chunk pass without a copy.
    #[test]
    fn whole_lines_pass_without_a_copy() {
        let mut framer = SseFramer::default();
        let chunk = Bytes::from_static(b"data: 1\n\ndata: 2\n\n");
        let out = framer.push(&chunk).unwrap();
        assert_eq!(out.as_ptr(), chunk.as_ptr());
        assert_eq!(out.len(), chunk.len());
        assert_eq!(framer.finish(), None);
    }
}
