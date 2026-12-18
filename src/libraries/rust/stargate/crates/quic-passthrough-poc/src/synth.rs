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

//! Synthetic client packets for flood tests: Initials properly protected with the Initial keys of
//! their DCID (so the router must decrypt them) in several shapes, and spoofed short headers.

use rand::{Rng, RngCore};

use crate::cid::CidLayout;
use crate::crypto::{InitialProtection, crypto_frame};
use crate::packet::QUIC_V1;
use crate::tls::synthetic_client_hello;

/// Which flood Initials to build.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FloodShape {
    /// Complete single-datagram ClientHellos, half with an unknown name, half without a name.
    UnknownName,
    /// The first Initial of a two-Initial ClientHello that never completes. Fills the router's
    /// table of incomplete ClientHellos.
    HalfHello,
    /// Complete single-datagram ClientHellos with the target's name. A router forwards them by
    /// design; the router must keep serving others.
    ValidName,
    /// Initials whose DCID is a well-formed connection ID of the target's server ID but which are
    /// not protected with that DCID's keys, so the router can only route them by server ID.
    UndecryptableWithServerId,
}

/// The backend a flood aims at: every flood DCID is a well-formed connection ID with its server
/// ID, so a router that routed Initials by server ID instead of by name would hit it.
#[derive(Clone, Copy, Debug)]
pub struct FloodTarget<'a> {
    pub name: &'a str,
    pub layout: CidLayout,
    pub server_id: u64,
}

/// `count` flood Initial datagrams of 1200 bytes, each with its own DCID.
pub fn flood_datagrams(
    shape: FloodShape,
    count: usize,
    target: &FloodTarget<'_>,
) -> anyhow::Result<Vec<Vec<u8>>> {
    let protection = InitialProtection::new()?;
    let mut rng = rand::rng();
    let cid_len = target.layout.cid_len();
    (0..count)
        .map(|index| {
            let mut dcid = vec![0u8; cid_len];
            target.layout.encode(target.server_id, &mut rng, &mut dcid);
            let mut scid = [0u8; 8];
            rng.fill_bytes(&mut scid);
            let unknown = format!("unknown-{index}.flood.test");
            let frames = match shape {
                FloodShape::UnknownName => crypto_frame(
                    0,
                    &synthetic_client_hello((index % 2 == 0).then_some(unknown.as_str()), 0),
                ),
                FloodShape::HalfHello => {
                    let hello = synthetic_client_hello(Some(target.name), 1500);
                    crypto_frame(0, &hello[..900])
                }
                FloodShape::ValidName | FloodShape::UndecryptableWithServerId => {
                    crypto_frame(0, &synthetic_client_hello(Some(target.name), 0))
                }
            };
            if shape == FloodShape::UndecryptableWithServerId {
                // Protect with the keys of another DCID of the same length, then put the
                // server-ID DCID in the header: the DCID is authenticated, so it cannot open.
                let mut key_dcid = vec![0u8; cid_len];
                rng.fill_bytes(&mut key_dcid);
                let mut datagram =
                    protection.seal_client_initial(QUIC_V1, &key_dcid, &scid, 0, &frames, 1200)?;
                datagram[6..6 + cid_len].copy_from_slice(&dcid);
                Ok(datagram)
            } else {
                protection.seal_client_initial(QUIC_V1, &dcid, &scid, 0, &frames, 1200)
            }
        })
        .collect()
}

/// `count` flood Initials of the original T8 shape: unknown or missing names and random DCIDs
/// of 8 to 20 bytes.
pub fn flood_initials(count: usize) -> anyhow::Result<Vec<Vec<u8>>> {
    let protection = InitialProtection::new()?;
    let mut rng = rand::rng();
    (0..count)
        .map(|index| {
            let mut dcid = vec![0u8; rng.random_range(8..=20)];
            rng.fill_bytes(&mut dcid);
            let mut scid = [0u8; 8];
            rng.fill_bytes(&mut scid);
            let name = format!("unknown-{index}.flood.test");
            let hello = synthetic_client_hello((index % 2 == 0).then_some(name.as_str()), 0);
            protection.seal_client_initial(QUIC_V1, &dcid, &scid, 0, &crypto_frame(0, &hello), 1200)
        })
        .collect()
}

/// `count` short header packets of `len` bytes whose DCIDs are well-formed connection IDs of
/// `server_id`, with random contents: what an off-path sender who knows the plaintext layout can
/// send. Each creates router flow state when it comes from a new source address.
pub fn spoofed_short_headers(
    count: usize,
    layout: CidLayout,
    server_id: u64,
    len: usize,
) -> Vec<Vec<u8>> {
    let mut rng = rand::rng();
    (0..count)
        .map(|_| {
            let mut packet = vec![0u8; len.max(1 + layout.cid_len() + 20)];
            rng.fill_bytes(&mut packet);
            packet[0] = 0x40 | (packet[0] & 0x3f);
            layout.encode(server_id, &mut rng, &mut packet[1..]);
            packet
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::packet::{Header, parse_header};

    #[test]
    fn undecryptable_initials_carry_the_target_server_id() {
        let layout = CidLayout::default();
        let target = FloodTarget {
            name: "a.test",
            layout,
            server_id: 7,
        };
        for datagram in flood_datagrams(FloodShape::UndecryptableWithServerId, 4, &target).unwrap()
        {
            let Ok(Header::Long(header)) = parse_header(&datagram) else {
                panic!("not a long header");
            };
            assert_eq!(layout.decode(header.dcid, true), Ok(7));
            let mut packet = datagram[..header.end].to_vec();
            assert!(
                InitialProtection::new()
                    .unwrap()
                    .open_client_initial(header.dcid, header.pn_offset, &mut packet)
                    .is_err()
            );
        }
    }
}
