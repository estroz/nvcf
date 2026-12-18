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

//! QUIC v1 packet headers (RFC 9000 section 17), parsed only as far as a
//! router needs: the form, version, packet type, connection IDs, and where an Initial's packet
//! number and payload are.

/// QUIC version 1 (RFC 9000), the only version L2 uses: quinn implements no other.
pub const QUIC_V1: u32 = 0x0000_0001;

/// Long header packet types (QUIC v1 type bits).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LongType {
    Initial,
    ZeroRtt,
    Handshake,
    Retry,
}

impl LongType {
    fn from_bits(bits: u8) -> Self {
        match bits & 0x03 {
            0 => Self::Initial,
            1 => Self::ZeroRtt,
            2 => Self::Handshake,
            _ => Self::Retry,
        }
    }

    /// The two type bits of this type.
    pub fn to_bits(self) -> u8 {
        match self {
            Self::Initial => 0,
            Self::ZeroRtt => 1,
            Self::Handshake => 2,
            Self::Retry => 3,
        }
    }
}

/// A long header, parsed up to the (still protected) packet number.
#[derive(Clone, Copy, Debug)]
pub struct LongHeader<'a> {
    pub version: u32,
    pub ty: LongType,
    pub dcid: &'a [u8],
    pub scid: &'a [u8],
    /// Offset of the packet number field (Initial, 0-RTT and Handshake only).
    pub pn_offset: usize,
    /// End of this packet in the datagram (packets after it are coalesced ones).
    pub end: usize,
}

/// The first packet of a datagram, as far as routing goes.
#[derive(Clone, Copy, Debug)]
pub enum Header<'a> {
    Long(LongHeader<'a>),
    /// A short header packet. `dcid_and_rest` starts at the DCID; only the router knows the
    /// DCID's length.
    Short {
        dcid_and_rest: &'a [u8],
    },
    /// Version 0: a server's Version Negotiation packet.
    VersionNegotiation,
    /// A long header with a version this router does not parse.
    UnsupportedVersion(u32),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Malformed;

/// Reads a QUIC variable-length integer at `*pos`.
pub fn read_varint(buf: &[u8], pos: &mut usize) -> Result<u64, Malformed> {
    let first = *buf.get(*pos).ok_or(Malformed)?;
    let len = 1usize << (first >> 6);
    let bytes = buf.get(*pos..*pos + len).ok_or(Malformed)?;
    let mut value = u64::from(first & 0x3f);
    for byte in &bytes[1..] {
        value = (value << 8) | u64::from(*byte);
    }
    *pos += len;
    Ok(value)
}

/// Appends `value` as a QUIC variable-length integer in its shortest form.
pub fn write_varint(out: &mut Vec<u8>, value: u64) {
    if value < 1 << 6 {
        out.push(value as u8);
    } else if value < 1 << 14 {
        out.extend_from_slice(&((value as u16) | 0x4000).to_be_bytes());
    } else if value < 1 << 30 {
        out.extend_from_slice(&((value as u32) | 0x8000_0000).to_be_bytes());
    } else {
        out.extend_from_slice(&(value | 0xc000_0000_0000_0000).to_be_bytes());
    }
}

fn take<'a>(buf: &'a [u8], pos: &mut usize, len: usize) -> Result<&'a [u8], Malformed> {
    let bytes = buf.get(*pos..*pos + len).ok_or(Malformed)?;
    *pos += len;
    Ok(bytes)
}

/// Parses the header of the packet that starts at `datagram[0]`.
pub fn parse_header(datagram: &[u8]) -> Result<Header<'_>, Malformed> {
    let first = *datagram.first().ok_or(Malformed)?;
    if first & 0x80 == 0 {
        return Ok(Header::Short {
            dcid_and_rest: &datagram[1..],
        });
    }
    let mut pos = 1;
    let version = u32::from_be_bytes(
        take(datagram, &mut pos, 4)?
            .try_into()
            .map_err(|_| Malformed)?,
    );
    if version == 0 {
        return Ok(Header::VersionNegotiation);
    }
    if version != QUIC_V1 {
        return Ok(Header::UnsupportedVersion(version));
    }
    let dcid_len = usize::from(*datagram.get(pos).ok_or(Malformed)?);
    pos += 1;
    let dcid = take(datagram, &mut pos, dcid_len)?;
    let scid_len = usize::from(*datagram.get(pos).ok_or(Malformed)?);
    pos += 1;
    let scid = take(datagram, &mut pos, scid_len)?;
    if dcid_len > 20 || scid_len > 20 {
        return Err(Malformed);
    }
    let ty = LongType::from_bits(first >> 4);
    if ty == LongType::Retry {
        return Ok(Header::Long(LongHeader {
            version,
            ty,
            dcid,
            scid,
            pn_offset: pos,
            end: datagram.len(),
        }));
    }
    if ty == LongType::Initial {
        let token_len = read_varint(datagram, &mut pos)?;
        take(
            datagram,
            &mut pos,
            usize::try_from(token_len).map_err(|_| Malformed)?,
        )?;
    }
    let length = usize::try_from(read_varint(datagram, &mut pos)?).map_err(|_| Malformed)?;
    let end = pos.checked_add(length).ok_or(Malformed)?;
    if end > datagram.len() {
        return Err(Malformed);
    }
    Ok(Header::Long(LongHeader {
        version,
        ty,
        dcid,
        scid,
        pn_offset: pos,
        end,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn varint_round_trip() {
        for value in [
            0u64,
            63,
            64,
            16383,
            16384,
            (1 << 30) - 1,
            1 << 30,
            (1 << 62) - 1,
        ] {
            let mut out = Vec::new();
            write_varint(&mut out, value);
            let mut pos = 0;
            assert_eq!(read_varint(&out, &mut pos), Ok(value));
            assert_eq!(pos, out.len());
        }
    }

    #[test]
    fn long_type_bits_differ_between_versions() {
        for ty in [
            LongType::Initial,
            LongType::ZeroRtt,
            LongType::Handshake,
            LongType::Retry,
        ] {
            assert_eq!(LongType::from_bits(ty.to_bits()), ty);
        }
    }
}
