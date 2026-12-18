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

//! QUIC-LB plaintext connection IDs (draft-ietf-quic-load-balancers-22, "Plaintext CID
//! Algorithm") and the quinn [`ConnectionIdGenerator`] that issues them.
//!
//! Layout of every connection ID a backend issues (fixed length `1 + server_id_len + nonce_len`):
//!
//! ```text
//! octet 0:      CR CR CR r r r r r   CR = config rotation bits (config ID), r = random
//! octets 1..:   server ID (server_id_len octets, big endian, plaintext)
//! remaining:    nonce (random)
//! ```
//!
//! The config ID comes first so that an encrypted layout can be introduced later under a new
//! config ID without breaking routing. Config ID 0b111 is reserved by the draft for connection
//! IDs that follow no configuration.

use std::time::Duration;

use quinn::{ConnectionId, ConnectionIdGenerator, EndpointConfig};
use rand::RngCore;

/// Longest QUIC connection ID (RFC 9000).
pub const MAX_CID_LEN: usize = 20;
/// Config ID the draft reserves for unroutable connection IDs.
pub const UNROUTABLE_CONFIG_ID: u8 = 0b111;

/// The fixed connection ID layout shared by the routers and every backend of a region.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CidLayout {
    /// Config rotation bits, 0 to 6.
    pub config_id: u8,
    /// Octets of server ID, 1 to 8 in this POC (the draft allows up to 15).
    pub server_id_len: usize,
    /// Octets of random nonce, at least 4 (the draft's minimum).
    pub nonce_len: usize,
}

impl Default for CidLayout {
    /// Config ID 0, a 2-octet server ID and a 5-octet nonce: 8-octet connection IDs, quinn's
    /// default length.
    fn default() -> Self {
        Self {
            config_id: 0,
            server_id_len: 2,
            nonce_len: 5,
        }
    }
}

/// Why a connection ID did not decode to a server ID.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CidDecodeError {
    /// Shorter than the layout's length (long headers: not exactly that length).
    WrongLength,
    /// The config rotation bits name another configuration.
    ConfigMismatch,
}

impl CidLayout {
    /// Checks the ranges documented on the fields.
    pub fn validate(&self) -> anyhow::Result<()> {
        anyhow::ensure!(
            self.config_id < UNROUTABLE_CONFIG_ID,
            "config ID must be 0 to 6"
        );
        anyhow::ensure!(
            (1..=8).contains(&self.server_id_len),
            "server ID length must be 1 to 8 octets"
        );
        anyhow::ensure!(self.nonce_len >= 4, "nonce must be at least 4 octets");
        anyhow::ensure!(
            self.cid_len() <= MAX_CID_LEN,
            "connection ID longer than 20 octets"
        );
        Ok(())
    }

    /// Length of every connection ID of this layout.
    pub fn cid_len(&self) -> usize {
        1 + self.server_id_len + self.nonce_len
    }

    /// Largest server ID that fits the layout.
    pub fn max_server_id(&self) -> u64 {
        if self.server_id_len >= 8 {
            u64::MAX
        } else {
            (1u64 << (8 * self.server_id_len)) - 1
        }
    }

    /// Writes a new connection ID for `server_id` into `out` (at least [`Self::cid_len`] long)
    /// and returns its length.
    pub fn encode(&self, server_id: u64, rng: &mut impl RngCore, out: &mut [u8]) -> usize {
        let len = self.cid_len();
        rng.fill_bytes(&mut out[..len]);
        out[0] = (self.config_id << 5) | (out[0] & 0x1f);
        let id = server_id.to_be_bytes();
        out[1..1 + self.server_id_len].copy_from_slice(&id[8 - self.server_id_len..]);
        len
    }

    /// The server ID in `cid`. For a short header pass the bytes after the first octet (at
    /// least [`Self::cid_len`] of them; the rest is the packet). For a long header pass the DCID
    /// field exactly; its length must match.
    pub fn decode(&self, cid: &[u8], exact: bool) -> Result<u64, CidDecodeError> {
        let len = self.cid_len();
        if cid.len() < len || (exact && cid.len() != len) {
            return Err(CidDecodeError::WrongLength);
        }
        if cid[0] >> 5 != self.config_id {
            return Err(CidDecodeError::ConfigMismatch);
        }
        let mut id = [0u8; 8];
        id[8 - self.server_id_len..].copy_from_slice(&cid[1..1 + self.server_id_len]);
        Ok(u64::from_be_bytes(id))
    }
}

/// A quinn connection ID generator that issues QUIC-LB plaintext connection IDs for one
/// server ID. Every connection ID the endpoint issues (the handshake's source connection ID and
/// every NEW_CONNECTION_ID) comes from here.
#[derive(Debug, Clone, Copy)]
pub struct PlaintextCidGenerator {
    layout: CidLayout,
    server_id: u64,
}

impl PlaintextCidGenerator {
    pub fn new(layout: CidLayout, server_id: u64) -> anyhow::Result<Self> {
        layout.validate()?;
        anyhow::ensure!(
            server_id <= layout.max_server_id(),
            "server ID {server_id} does not fit {} octets",
            layout.server_id_len
        );
        Ok(Self { layout, server_id })
    }
}

impl ConnectionIdGenerator for PlaintextCidGenerator {
    fn generate_cid(&mut self) -> ConnectionId {
        let mut bytes = [0u8; MAX_CID_LEN];
        let len = self
            .layout
            .encode(self.server_id, &mut rand::rng(), &mut bytes);
        ConnectionId::new(&bytes[..len])
    }

    fn cid_len(&self) -> usize {
        self.layout.cid_len()
    }

    fn cid_lifetime(&self) -> Option<Duration> {
        None
    }
}

/// An endpoint configuration whose connection IDs carry `server_id` (the Stargate change the
/// design needs: today Stargate uses `EndpointConfig::default()`).
pub fn endpoint_config(layout: CidLayout, server_id: u64) -> anyhow::Result<EndpointConfig> {
    let generator = PlaintextCidGenerator::new(layout, server_id)?;
    let mut config = EndpointConfig::default();
    config.cid_generator(move || Box::new(generator));
    Ok(config)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encode_decode_round_trip() {
        let layout = CidLayout::default();
        let mut generator = PlaintextCidGenerator::new(layout, 0xbeef).unwrap();
        for _ in 0..100 {
            let cid = generator.generate_cid();
            assert_eq!(cid.len(), 8);
            assert_eq!(cid[0] >> 5, 0);
            assert_eq!(layout.decode(&cid, true), Ok(0xbeef));
        }
    }

    #[test]
    fn decode_rejects_other_config_and_length() {
        let layout = CidLayout::default();
        let mut cid = [0u8; 8];
        layout.encode(7, &mut rand::rng(), &mut cid);
        assert_eq!(
            layout.decode(&cid[..7], false),
            Err(CidDecodeError::WrongLength)
        );
        let mut long = [0u8; 9];
        long[..8].copy_from_slice(&cid);
        assert_eq!(layout.decode(&long, true), Err(CidDecodeError::WrongLength));
        assert_eq!(layout.decode(&long, false), Ok(7));
        cid[0] |= 0b001 << 5;
        assert_eq!(
            layout.decode(&cid, true),
            Err(CidDecodeError::ConfigMismatch)
        );
    }

    #[test]
    fn server_id_must_fit() {
        assert!(PlaintextCidGenerator::new(CidLayout::default(), 0x1_0000).is_err());
        assert!(PlaintextCidGenerator::new(CidLayout::default(), 0xffff).is_ok());
    }
}
