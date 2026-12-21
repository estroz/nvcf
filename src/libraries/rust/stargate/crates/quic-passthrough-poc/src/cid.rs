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
//!
//! The server ID of the default layout is 16 bits with a structure ([`ServerId`], SDD 1.3,
//! D-DEP-18): the top 2 bits are a deployment color (blue, green, canary) and the low 14 bits the
//! Stargate StatefulSet ordinal, so two deployments of a region (a blue/green rollout or a canary)
//! never issue the same server ID. The router itself stays agnostic: it maps whatever server ID
//! a backend is configured with, and [`ServerId`] is how that value is built and read.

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

/// Largest StatefulSet ordinal a 16-bit [`ServerId`] carries (14 bits).
pub const MAX_ORDINAL: u16 = (1 << 14) - 1;

/// The deployment color in the top 2 bits of a [`ServerId`].
///
/// Design note: the SDD names three colors for the four values of 2 bits; the fourth (`0b11`) is
/// reserved here and refused by [`ServerId::decode`], so a later color can be added without
/// reinterpreting deployed IDs.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum DeploymentColor {
    /// `0b00`. Also the color of every plain numeric server ID below 16,384, so configurations
    /// written before colors existed keep their meaning.
    Blue = 0,
    /// `0b01`.
    Green = 1,
    /// `0b10`.
    Canary = 2,
}

impl DeploymentColor {
    /// Lower-case name, as [`ServerId`]'s text form uses it.
    pub fn name(self) -> &'static str {
        match self {
            Self::Blue => "blue",
            Self::Green => "green",
            Self::Canary => "canary",
        }
    }
}

impl std::str::FromStr for DeploymentColor {
    type Err = anyhow::Error;

    fn from_str(name: &str) -> anyhow::Result<Self> {
        match name.to_ascii_lowercase().as_str() {
            "blue" => Ok(Self::Blue),
            "green" => Ok(Self::Green),
            "canary" => Ok(Self::Canary),
            _ => anyhow::bail!("unknown deployment color {name:?} (blue, green or canary)"),
        }
    }
}

// D-DEP-18 (SRD DSC-01, DSC-03): the 16-bit server ID, deployment color over replica ordinal.
/// A Stargate replica's 16-bit server ID in the default 2-octet layout: the top 2 bits a
/// [`DeploymentColor`], the low 14 bits the replica's StatefulSet ordinal (0 to [`MAX_ORDINAL`]).
///
/// The ordinal is unique per region and stable across restarts, and quinn allows one connection
/// ID generator per endpoint, which fits one server ID per replica. Text form: `color:ordinal`,
/// for example `green:3`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct ServerId {
    color: DeploymentColor,
    ordinal: u16,
}

impl ServerId {
    /// Fails for an ordinal above [`MAX_ORDINAL`] (16,383): it would spill into the color bits.
    pub fn new(color: DeploymentColor, ordinal: u16) -> anyhow::Result<Self> {
        anyhow::ensure!(
            ordinal <= MAX_ORDINAL,
            "replica ordinal {ordinal} does not fit 14 bits (at most {MAX_ORDINAL})"
        );
        Ok(Self { color, ordinal })
    }

    pub fn color(self) -> DeploymentColor {
        self.color
    }

    pub fn ordinal(self) -> u16 {
        self.ordinal
    }

    /// The 16-bit value carried in the connection ID.
    pub fn encode(self) -> u16 {
        ((self.color as u16) << 14) | self.ordinal
    }

    /// Reads a 16-bit value; fails for the reserved color `0b11`.
    pub fn decode(raw: u16) -> anyhow::Result<Self> {
        let color = match raw >> 14 {
            0 => DeploymentColor::Blue,
            1 => DeploymentColor::Green,
            2 => DeploymentColor::Canary,
            _ => anyhow::bail!("server ID {raw:#06x} uses the reserved color bits 0b11"),
        };
        Ok(Self {
            color,
            ordinal: raw & MAX_ORDINAL,
        })
    }

    /// The value for [`CidLayout::encode`] and [`PlaintextCidGenerator::new`].
    pub fn raw(self) -> u64 {
        u64::from(self.encode())
    }
}

impl TryFrom<u64> for ServerId {
    type Error = anyhow::Error;

    /// The server ID [`CidLayout::decode`] returned for a 2-octet layout.
    fn try_from(raw: u64) -> anyhow::Result<Self> {
        let raw =
            u16::try_from(raw).map_err(|_| anyhow::anyhow!("server ID {raw} exceeds 16 bits"))?;
        Self::decode(raw)
    }
}

impl std::str::FromStr for ServerId {
    type Err = anyhow::Error;

    /// `color:ordinal`, for example `canary:0`.
    fn from_str(text: &str) -> anyhow::Result<Self> {
        let (color, ordinal) = text
            .split_once(':')
            .ok_or_else(|| anyhow::anyhow!("server ID {text:?} is not color:ordinal"))?;
        Self::new(color.parse()?, ordinal.parse()?)
    }
}

impl std::fmt::Display for ServerId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}:{}", self.color.name(), self.ordinal)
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

    // D-DEP-18 (SRD DSC-01, DSC-03): color bits and ordinal round trip through the 16-bit value
    // and a connection ID.
    #[test]
    fn server_id_color_bits_round_trip() {
        let layout = CidLayout::default();
        for color in [
            DeploymentColor::Blue,
            DeploymentColor::Green,
            DeploymentColor::Canary,
        ] {
            for ordinal in [0, 1, 7, 8191, MAX_ORDINAL] {
                let id = ServerId::new(color, ordinal).unwrap();
                assert_eq!(id.encode() >> 14, color as u16);
                assert_eq!(id.encode() & MAX_ORDINAL, ordinal);
                assert_eq!(ServerId::decode(id.encode()).unwrap(), id);
                assert_eq!(id.to_string().parse::<ServerId>().unwrap(), id);
                let mut cid = [0u8; 8];
                layout.encode(id.raw(), &mut rand::rng(), &mut cid);
                let decoded = layout.decode(&cid, true).unwrap();
                assert_eq!(ServerId::try_from(decoded).unwrap(), id);
            }
        }
        assert_eq!(
            ServerId::new(DeploymentColor::Green, 3).unwrap().encode(),
            0x4003
        );
        assert_eq!(
            ServerId::new(DeploymentColor::Canary, 0).unwrap().encode(),
            0x8000
        );
        // Plain numeric IDs from before colors existed read as blue ordinals.
        assert_eq!(
            ServerId::decode(2).unwrap(),
            ServerId::new(DeploymentColor::Blue, 2).unwrap()
        );
    }

    #[test]
    fn server_id_rejects_large_ordinal_and_reserved_color() {
        assert!(ServerId::new(DeploymentColor::Blue, MAX_ORDINAL).is_ok());
        assert!(ServerId::new(DeploymentColor::Blue, 16_384).is_err());
        assert!("green:16384".parse::<ServerId>().is_err());
        assert!("purple:1".parse::<ServerId>().is_err());
        assert!("7".parse::<ServerId>().is_err());
        assert!(ServerId::decode(0xc000).is_err());
        assert!(ServerId::try_from(0x1_0000u64).is_err());
    }

    #[test]
    fn server_id_must_fit() {
        assert!(PlaintextCidGenerator::new(CidLayout::default(), 0x1_0000).is_err());
        assert!(PlaintextCidGenerator::new(CidLayout::default(), 0xffff).is_ok());
    }
}
