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

//! A minimal TLS 1.3 ClientHello parser (RFC 8446 section 4.1.2): the server name (RFC 6066),
//! and, for measurements, the supported groups and key shares.

use serde::Serialize;

const EXT_SERVER_NAME: u16 = 0x0000;
const EXT_SUPPORTED_GROUPS: u16 = 0x000a;
const EXT_SUPPORTED_VERSIONS: u16 = 0x002b;
const EXT_KEY_SHARE: u16 = 0x0033;

/// One offered key share: its group and the length of its key exchange.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct KeyShare {
    pub group: u16,
    pub group_name: &'static str,
    pub len: usize,
}

/// What the router (and the T1 measurement) reads from a ClientHello.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct ClientHelloInfo {
    /// Length of the handshake message, its 4-byte header included.
    pub len: usize,
    /// The first `host_name` entry of the server_name extension, lowercased.
    pub server_name: Option<String>,
    pub supported_groups: Vec<u16>,
    pub key_shares: Vec<KeyShare>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BadClientHello;

/// Reads past fixed or length-prefixed fields of a byte slice.
struct Reader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    fn bytes(&mut self, len: usize) -> Result<&'a [u8], BadClientHello> {
        let out = self
            .buf
            .get(self.pos..self.pos + len)
            .ok_or(BadClientHello)?;
        self.pos += len;
        Ok(out)
    }
    fn u8(&mut self) -> Result<u8, BadClientHello> {
        Ok(self.bytes(1)?[0])
    }
    fn u16(&mut self) -> Result<u16, BadClientHello> {
        let b = self.bytes(2)?;
        Ok(u16::from_be_bytes([b[0], b[1]]))
    }
    fn vec8(&mut self) -> Result<&'a [u8], BadClientHello> {
        let len = usize::from(self.u8()?);
        self.bytes(len)
    }
    fn vec16(&mut self) -> Result<&'a [u8], BadClientHello> {
        let len = usize::from(self.u16()?);
        self.bytes(len)
    }
    fn done(&self) -> bool {
        self.pos >= self.buf.len()
    }
}

/// Parses a whole ClientHello handshake message (type, 3-byte length, body).
pub fn parse_client_hello(message: &[u8]) -> Result<ClientHelloInfo, BadClientHello> {
    let mut r = Reader {
        buf: message,
        pos: 0,
    };
    if r.u8()? != 0x01 {
        return Err(BadClientHello);
    }
    let len = r.bytes(3)?;
    let body_len = (usize::from(len[0]) << 16) | (usize::from(len[1]) << 8) | usize::from(len[2]);
    let body = r.bytes(body_len)?;
    let mut info = ClientHelloInfo {
        len: 4 + body_len,
        ..ClientHelloInfo::default()
    };

    let mut r = Reader { buf: body, pos: 0 };
    r.u16()?; // legacy_version
    r.bytes(32)?; // random
    r.vec8()?; // legacy_session_id
    r.vec16()?; // cipher_suites
    r.vec8()?; // legacy_compression_methods
    if r.done() {
        return Ok(info);
    }
    let mut exts = Reader {
        buf: r.vec16()?,
        pos: 0,
    };
    while !exts.done() {
        let ty = exts.u16()?;
        let mut data = Reader {
            buf: exts.vec16()?,
            pos: 0,
        };
        match ty {
            EXT_SERVER_NAME => {
                let mut list = Reader {
                    buf: data.vec16()?,
                    pos: 0,
                };
                while !list.done() {
                    let name_type = list.u8()?;
                    let name = list.vec16()?;
                    if name_type == 0 && info.server_name.is_none() {
                        let name = std::str::from_utf8(name).map_err(|_| BadClientHello)?;
                        info.server_name = Some(name.to_ascii_lowercase());
                    }
                }
            }
            EXT_SUPPORTED_GROUPS => {
                let mut list = Reader {
                    buf: data.vec16()?,
                    pos: 0,
                };
                while !list.done() {
                    info.supported_groups.push(list.u16()?);
                }
            }
            EXT_KEY_SHARE => {
                let mut list = Reader {
                    buf: data.vec16()?,
                    pos: 0,
                };
                while !list.done() {
                    let group = list.u16()?;
                    let len = list.vec16()?.len();
                    info.key_shares.push(KeyShare {
                        group,
                        group_name: group_name(group),
                        len,
                    });
                }
            }
            _ => {}
        }
    }
    Ok(info)
}

/// IANA names of the named groups rustls offers.
pub fn group_name(group: u16) -> &'static str {
    match group {
        0x001d => "X25519",
        0x0017 => "secp256r1",
        0x0018 => "secp384r1",
        0x0019 => "secp521r1",
        0x11ec => "X25519MLKEM768",
        0x11eb => "SecP256r1MLKEM768",
        0x0201 => "MLKEM768",
        0x0202 => "MLKEM1024",
        _ => "other",
    }
}

/// A small but well-formed TLS 1.3 ClientHello: one X25519 key share, TLS 1.3 only, and the
/// server name when given. `padding` adds a padding extension (RFC 7685) of that many bytes,
/// to build ClientHellos that span several Initial packets. For floods and tests.
pub fn synthetic_client_hello(server_name: Option<&str>, padding: usize) -> Vec<u8> {
    fn vec16(out: &mut Vec<u8>, data: &[u8]) {
        out.extend_from_slice(&(data.len() as u16).to_be_bytes());
        out.extend_from_slice(data);
    }
    fn ext(out: &mut Vec<u8>, ty: u16, data: &[u8]) {
        out.extend_from_slice(&ty.to_be_bytes());
        vec16(out, data);
    }
    let mut exts = Vec::new();
    if let Some(name) = server_name {
        let mut entry = vec![0u8];
        vec16(&mut entry, name.as_bytes());
        let mut list = Vec::new();
        vec16(&mut list, &entry);
        ext(&mut exts, EXT_SERVER_NAME, &list);
    }
    let mut groups = Vec::new();
    vec16(&mut groups, &0x001du16.to_be_bytes());
    ext(&mut exts, EXT_SUPPORTED_GROUPS, &groups);
    ext(&mut exts, EXT_SUPPORTED_VERSIONS, &[0x02, 0x03, 0x04]);
    let mut share = 0x001du16.to_be_bytes().to_vec();
    vec16(&mut share, &[0x42; 32]);
    let mut shares = Vec::new();
    vec16(&mut shares, &share);
    ext(&mut exts, EXT_KEY_SHARE, &shares);
    if padding > 0 {
        ext(&mut exts, 0x0015, &vec![0u8; padding]);
    }

    let mut body = Vec::new();
    body.extend_from_slice(&[0x03, 0x03]);
    body.extend_from_slice(&[0x11; 32]);
    body.push(0); // empty legacy_session_id
    vec16(&mut body, &[0x13, 0x01]); // TLS_AES_128_GCM_SHA256
    body.extend_from_slice(&[0x01, 0x00]); // null compression
    vec16(&mut body, &exts);

    let mut message = vec![0x01];
    message.extend_from_slice(&(body.len() as u32).to_be_bytes()[1..]);
    message.extend_from_slice(&body);
    message
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_synthetic_client_hello() {
        let hello = synthetic_client_hello(Some("Replica-0.L2.test"), 0);
        let info = parse_client_hello(&hello).unwrap();
        assert_eq!(info.len, hello.len());
        assert_eq!(info.server_name.as_deref(), Some("replica-0.l2.test"));
        assert_eq!(info.supported_groups, vec![0x001d]);
        assert_eq!(info.key_shares[0].group_name, "X25519");
        assert_eq!(info.key_shares[0].len, 32);
    }

    #[test]
    fn missing_server_name_and_truncation() {
        let hello = synthetic_client_hello(None, 2000);
        assert_eq!(parse_client_hello(&hello).unwrap().server_name, None);
        assert!(hello.len() > 2000);
        assert_eq!(
            parse_client_hello(&hello[..hello.len() - 1]),
            Err(BadClientHello)
        );
    }
}
