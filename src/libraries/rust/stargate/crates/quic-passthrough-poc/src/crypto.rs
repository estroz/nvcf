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

//! Initial packet protection (RFC 9001 section 5) and the CRYPTO stream of the Initial space.
//!
//! Initial keys derive from the client's first destination connection ID and a per-version salt,
//! so any on-path party can remove the protection. Keys come from
//! `rustls::quic::Keys::initial` (through `rustls::quic::Suite::keys`) with the AES-128-GCM
//! suite every QUIC Initial uses.

use rustls::quic::{Suite, Version};

use crate::packet::{LongType, Malformed, read_varint, write_varint};

/// Largest ClientHello the router reassembles. rustls' post-quantum ClientHello is about 1.4 KB;
/// anything beyond this is dropped.
pub const MAX_CLIENT_HELLO: usize = 16 * 1024;
const TAG_LEN: usize = 16;
const SAMPLE_LEN: usize = 16;

/// Why an Initial packet did not open.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OpenError {
    /// Too short to hold a header protection sample.
    TooShort,
    /// Header protection or AEAD failed: not protected with this DCID's Initial keys (for
    /// example a later Initial that already carries the server's connection ID).
    Undecryptable,
}

/// The Initial packet protection of QUIC v1.
#[derive(Clone, Copy)]
pub struct InitialProtection {
    suite: Suite,
}

impl InitialProtection {
    /// AES-128-GCM from the aws-lc-rs provider, the suite of every QUIC Initial.
    pub fn new() -> anyhow::Result<Self> {
        let suite = rustls::crypto::aws_lc_rs::cipher_suite::TLS13_AES_128_GCM_SHA256
            .tls13()
            .and_then(|suite| suite.quic_suite())
            .ok_or_else(|| anyhow::anyhow!("TLS13_AES_128_GCM_SHA256 has no QUIC support"))?;
        Ok(Self { suite })
    }

    /// Removes the protection of a client Initial in place. `packet` is the packet alone
    /// (header start to its end), `pn_offset` the offset of its packet number field. Returns the
    /// decrypted payload (the frames).
    ///
    /// The packet number is taken as its truncated value, which is exact for the first packets
    /// of a connection (the only ones the router opens).
    pub fn open_client_initial<'b>(
        &self,
        dcid: &[u8],
        pn_offset: usize,
        packet: &'b mut [u8],
    ) -> Result<&'b [u8], OpenError> {
        let sample_start = pn_offset + 4;
        if packet.len() < sample_start + SAMPLE_LEN + 1 {
            return Err(OpenError::TooShort);
        }
        // The server side's "remote" keys are the client's.
        let keys = self
            .suite
            .keys(dcid, rustls::Side::Server, Version::V1)
            .remote;
        let mut sample = [0u8; SAMPLE_LEN];
        sample.copy_from_slice(&packet[sample_start..sample_start + SAMPLE_LEN]);
        let (head, rest) = packet.split_at_mut(pn_offset);
        keys.header
            .decrypt_in_place(&sample, &mut head[0], &mut rest[..4])
            .map_err(|_| OpenError::Undecryptable)?;
        let pn_len = usize::from(packet[0] & 0x03) + 1;
        let pn = packet[pn_offset..pn_offset + pn_len]
            .iter()
            .fold(0u64, |pn, byte| (pn << 8) | u64::from(*byte));
        let (header, payload) = packet.split_at_mut(pn_offset + pn_len);
        keys.packet
            .decrypt_in_place(pn, header, payload)
            .map(|plain| plain as &[u8])
            .map_err(|_| OpenError::Undecryptable)
    }

    /// Builds a protected client Initial: `frames` padded with PADDING so the whole packet is
    /// `packet_len` bytes (clients pad Initial datagrams to at least 1200), with a 4-byte packet
    /// number. For synthetic floods and tests.
    pub fn seal_client_initial(
        &self,
        version: u32,
        dcid: &[u8],
        scid: &[u8],
        packet_number: u32,
        frames: &[u8],
        packet_len: usize,
    ) -> anyhow::Result<Vec<u8>> {
        const PN_LEN: usize = 4;
        let mut out = Vec::with_capacity(packet_len.max(frames.len() + 64));
        out.push(0xc0 | (LongType::Initial.to_bits() << 4) | (PN_LEN as u8 - 1));
        out.extend_from_slice(&version.to_be_bytes());
        out.push(u8::try_from(dcid.len())?);
        out.extend_from_slice(dcid);
        out.push(u8::try_from(scid.len())?);
        out.extend_from_slice(scid);
        write_varint(&mut out, 0); // token length
        // Length field: always the 2-octet varint form, so the header size is known up front.
        let header_len = out.len() + 2;
        let payload_len = packet_len
            .saturating_sub(header_len + PN_LEN + TAG_LEN)
            .max(frames.len())
            .max(SAMPLE_LEN);
        let length = PN_LEN + payload_len + TAG_LEN;
        anyhow::ensure!(length < 1 << 14, "Initial packet too long");
        out.extend_from_slice(&(0x4000 | length as u16).to_be_bytes());
        let pn_offset = out.len();
        out.extend_from_slice(&packet_number.to_be_bytes());
        out.extend_from_slice(frames);
        out.resize(pn_offset + PN_LEN + payload_len, 0);

        let keys = self
            .suite
            .keys(dcid, rustls::Side::Client, Version::V1)
            .local;
        let (header, payload) = out.split_at_mut(pn_offset + PN_LEN);
        let tag = keys
            .packet
            .encrypt_in_place(u64::from(packet_number), header, payload)
            .map_err(|error| anyhow::anyhow!("seal Initial: {error}"))?;
        out.extend_from_slice(tag.as_ref());
        let mut sample = [0u8; SAMPLE_LEN];
        sample.copy_from_slice(&out[pn_offset + 4..pn_offset + 4 + SAMPLE_LEN]);
        let (head, rest) = out.split_at_mut(pn_offset);
        keys.header
            .encrypt_in_place(&sample, &mut head[0], &mut rest[..PN_LEN])
            .map_err(|error| anyhow::anyhow!("header protection: {error}"))?;
        Ok(out)
    }
}

/// Calls `on_crypto(offset, data)` for every CRYPTO frame in a decrypted Initial payload.
/// Initial packets may carry only PADDING, PING, ACK, CRYPTO and CONNECTION_CLOSE (RFC 9000
/// section 12.4); anything else is malformed.
pub fn for_each_crypto_frame(
    payload: &[u8],
    mut on_crypto: impl FnMut(u64, &[u8]),
) -> Result<(), Malformed> {
    let mut pos = 0;
    while pos < payload.len() {
        if payload[pos] == 0x00 {
            pos += 1;
            continue;
        }
        match read_varint(payload, &mut pos)? {
            0x01 => {}
            ty @ (0x02 | 0x03) => {
                read_varint(payload, &mut pos)?; // largest acknowledged
                read_varint(payload, &mut pos)?; // ack delay
                let ranges = read_varint(payload, &mut pos)?;
                read_varint(payload, &mut pos)?; // first range
                for _ in 0..ranges {
                    read_varint(payload, &mut pos)?; // gap
                    read_varint(payload, &mut pos)?; // range length
                }
                if ty == 0x03 {
                    for _ in 0..3 {
                        read_varint(payload, &mut pos)?;
                    }
                }
            }
            0x06 => {
                let offset = read_varint(payload, &mut pos)?;
                let len =
                    usize::try_from(read_varint(payload, &mut pos)?).map_err(|_| Malformed)?;
                let data = payload.get(pos..pos + len).ok_or(Malformed)?;
                pos += len;
                on_crypto(offset, data);
            }
            0x1c => {
                read_varint(payload, &mut pos)?; // error code
                read_varint(payload, &mut pos)?; // frame type
                let len =
                    usize::try_from(read_varint(payload, &mut pos)?).map_err(|_| Malformed)?;
                pos = pos.checked_add(len).ok_or(Malformed)?;
            }
            _ => return Err(Malformed),
        }
    }
    if pos > payload.len() {
        return Err(Malformed);
    }
    Ok(())
}

/// What the reassembled CRYPTO stream holds so far.
#[derive(Debug, PartialEq, Eq)]
pub enum ClientHelloStatus<'a> {
    /// Not all of the ClientHello has arrived yet.
    Incomplete,
    /// The stream does not start with a ClientHello.
    NotClientHello,
    /// The ClientHello is longer than [`MAX_CLIENT_HELLO`].
    TooLarge,
    /// The whole ClientHello handshake message, header included.
    Complete(&'a [u8]),
}

/// CRYPTO frames the router accepts for one ClientHello. Real clients send one per Initial
/// (two for a post-quantum ClientHello); a cap keeps reassembly cheap against tiny fragments.
pub const MAX_CRYPTO_FRAMES: usize = 16;

/// Why a CRYPTO frame was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReassemblyError {
    /// Data beyond [`MAX_CLIENT_HELLO`].
    TooLarge,
    /// More than [`MAX_CRYPTO_FRAMES`] frames.
    TooManyFrames,
}

/// Reassembles the start of the Initial CRYPTO stream from frames that arrive in any order and
/// in any number of packets.
#[derive(Debug, Default)]
pub struct CryptoReassembler {
    buf: Vec<u8>,
    /// Received byte ranges, sorted and merged.
    ranges: Vec<(usize, usize)>,
    frames: usize,
}

impl CryptoReassembler {
    /// Adds one CRYPTO frame. Data beyond [`MAX_CLIENT_HELLO`], or more than
    /// [`MAX_CRYPTO_FRAMES`] frames, fails.
    pub fn insert(&mut self, offset: u64, data: &[u8]) -> Result<(), ReassemblyError> {
        self.frames += 1;
        if self.frames > MAX_CRYPTO_FRAMES {
            return Err(ReassemblyError::TooManyFrames);
        }
        let start = usize::try_from(offset).map_err(|_| ReassemblyError::TooLarge)?;
        let end = start
            .checked_add(data.len())
            .ok_or(ReassemblyError::TooLarge)?;
        if end > MAX_CLIENT_HELLO {
            return Err(ReassemblyError::TooLarge);
        }
        if data.is_empty() {
            return Ok(());
        }
        if self.buf.len() < end {
            self.buf.resize(end, 0);
        }
        self.buf[start..end].copy_from_slice(data);
        self.ranges.push((start, end));
        self.ranges.sort_unstable();
        let mut merged: Vec<(usize, usize)> = Vec::with_capacity(self.ranges.len());
        for &(s, e) in &self.ranges {
            match merged.last_mut() {
                Some(last) if s <= last.1 => last.1 = last.1.max(e),
                _ => merged.push((s, e)),
            }
        }
        self.ranges = merged;
        Ok(())
    }

    /// Whether every byte of `len` bytes at `offset` was already received. An empty range is
    /// held. Used to recognise a retransmitted Initial (D-DEP-18).
    pub fn holds(&self, offset: u64, len: usize) -> bool {
        let Ok(start) = usize::try_from(offset) else {
            return false;
        };
        let Some(end) = start.checked_add(len) else {
            return false;
        };
        len == 0
            || self
                .ranges
                .iter()
                .any(|&(held_start, held_end)| held_start <= start && end <= held_end)
    }

    /// Bytes received contiguously from offset 0.
    pub fn contiguous_len(&self) -> usize {
        match self.ranges.first() {
            Some(&(0, end)) => end,
            _ => 0,
        }
    }

    pub fn client_hello(&self) -> ClientHelloStatus<'_> {
        let have = self.contiguous_len();
        if have < 4 {
            return ClientHelloStatus::Incomplete;
        }
        if self.buf[0] != 0x01 {
            return ClientHelloStatus::NotClientHello;
        }
        let body = (usize::from(self.buf[1]) << 16)
            | (usize::from(self.buf[2]) << 8)
            | usize::from(self.buf[3]);
        let total = 4 + body;
        if total > MAX_CLIENT_HELLO {
            return ClientHelloStatus::TooLarge;
        }
        if have < total {
            return ClientHelloStatus::Incomplete;
        }
        ClientHelloStatus::Complete(&self.buf[..total])
    }
}

/// A CRYPTO frame carrying `data` at `offset`.
pub fn crypto_frame(offset: u64, data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(data.len() + 12);
    write_varint(&mut out, 0x06);
    write_varint(&mut out, offset);
    write_varint(&mut out, data.len() as u64);
    out.extend_from_slice(data);
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::packet::{Header, QUIC_V1, parse_header};

    fn open(protection: &InitialProtection, datagram: &[u8]) -> Vec<u8> {
        let Ok(Header::Long(header)) = parse_header(datagram) else {
            panic!("not a long header");
        };
        let mut packet = datagram[..header.end].to_vec();
        protection
            .open_client_initial(header.dcid, header.pn_offset, &mut packet)
            .unwrap()
            .to_vec()
    }

    #[test]
    fn seal_and_open_round_trip() {
        let protection = InitialProtection::new().unwrap();
        {
            let version = QUIC_V1;
            let frames = crypto_frame(0, b"hello");
            let datagram = protection
                .seal_client_initial(version, &[7; 12], &[9; 8], 0, &frames, 1200)
                .unwrap();
            assert_eq!(datagram.len(), 1200);
            let plain = open(&protection, &datagram);
            let mut seen = Vec::new();
            for_each_crypto_frame(&plain, |offset, data| seen.push((offset, data.to_vec())))
                .unwrap();
            assert_eq!(seen, vec![(0, b"hello".to_vec())]);
        }
    }

    #[test]
    fn wrong_dcid_does_not_open() {
        let protection = InitialProtection::new().unwrap();
        let datagram = protection
            .seal_client_initial(QUIC_V1, &[7; 12], &[9; 8], 0, &crypto_frame(0, b"x"), 1200)
            .unwrap();
        let Ok(Header::Long(header)) = parse_header(&datagram) else {
            panic!("not a long header");
        };
        let mut packet = datagram.clone();
        assert_eq!(
            protection.open_client_initial(&[8; 12], header.pn_offset, &mut packet),
            Err(OpenError::Undecryptable)
        );
    }

    #[test]
    fn reassembles_out_of_order_fragments() {
        let mut hello = vec![0x01, 0x00, 0x00, 0x06];
        hello.extend_from_slice(b"abcdef");
        let mut reassembler = CryptoReassembler::default();
        reassembler.insert(5, &hello[5..]).unwrap();
        assert_eq!(reassembler.client_hello(), ClientHelloStatus::Incomplete);
        reassembler.insert(0, &hello[..5]).unwrap();
        assert_eq!(
            reassembler.client_hello(),
            ClientHelloStatus::Complete(&hello[..])
        );
        assert_eq!(
            reassembler.insert(MAX_CLIENT_HELLO as u64, b"x"),
            Err(ReassemblyError::TooLarge)
        );
    }

    #[test]
    fn holds_reports_received_ranges() {
        let mut reassembler = CryptoReassembler::default();
        assert!(reassembler.holds(0, 0));
        assert!(!reassembler.holds(0, 1));
        reassembler.insert(10, &[1; 10]).unwrap();
        reassembler.insert(0, &[1; 5]).unwrap();
        assert!(reassembler.holds(10, 10));
        assert!(reassembler.holds(12, 3));
        assert!(reassembler.holds(0, 5));
        assert!(!reassembler.holds(4, 7));
        assert!(!reassembler.holds(15, 6));
        assert!(!reassembler.holds(u64::MAX, 1));
    }

    #[test]
    fn refuses_many_tiny_fragments() {
        let mut reassembler = CryptoReassembler::default();
        for offset in 0..MAX_CRYPTO_FRAMES as u64 {
            reassembler.insert(offset * 2, b"x").unwrap();
        }
        assert_eq!(
            reassembler.insert(100, b"x"),
            Err(ReassemblyError::TooManyFrames)
        );
    }
}
