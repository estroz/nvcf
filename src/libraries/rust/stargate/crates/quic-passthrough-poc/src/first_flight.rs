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

//! Captures a real client's first flight (T1): how long its ClientHello is and how many Initial
//! datagrams carry it, as an on-path router sees them.

use std::net::{Ipv4Addr, SocketAddr};
use std::time::Duration;

use serde::Serialize;

use crate::crypto::{
    ClientHelloStatus, CryptoReassembler, InitialProtection, for_each_crypto_frame,
};
use crate::packet::{Header, LongType, parse_header};
use crate::tls::{ClientHelloInfo, parse_client_hello};

#[derive(Clone, Debug, Serialize)]
pub struct FirstFlight {
    pub client_hello: ClientHelloInfo,
    /// Initial datagrams that carried ClientHello bytes.
    pub initial_datagrams: usize,
    /// Their UDP payload sizes.
    pub datagram_sizes: Vec<usize>,
}

/// Dials a silent UDP socket with `config` and `server_name`, captures the client's first
/// datagrams and reassembles the ClientHello from them.
pub async fn capture(
    config: quinn::ClientConfig,
    server_name: &str,
) -> anyhow::Result<FirstFlight> {
    let sniffer = tokio::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await?;
    let endpoint = quinn::Endpoint::client(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))?;
    let connecting = endpoint.connect_with(config, sniffer.local_addr()?, server_name)?;
    let protection = InitialProtection::new()?;
    let mut reassembler = CryptoReassembler::default();
    let mut sizes = Vec::new();
    let mut buf = vec![0u8; 65_535];
    let hello = loop {
        // quinn's first retransmission comes after about a second; the first flight is sent at once.
        let (len, _) =
            tokio::time::timeout(Duration::from_millis(500), sniffer.recv_from(&mut buf))
                .await
                .map_err(|_| anyhow::anyhow!("the client sent no complete ClientHello"))??;
        let datagram = &buf[..len];
        let Ok(Header::Long(header)) = parse_header(datagram) else {
            continue;
        };
        if header.ty != LongType::Initial {
            continue;
        }
        let mut packet = datagram[..header.end].to_vec();
        let Ok(frames) = protection.open_client_initial(header.dcid, header.pn_offset, &mut packet)
        else {
            continue;
        };
        let mut carried = false;
        for_each_crypto_frame(frames, |offset, data| {
            carried |= !data.is_empty();
            let _ = reassembler.insert(offset, data);
        })
        .map_err(|_| anyhow::anyhow!("malformed Initial"))?;
        if carried {
            sizes.push(len);
        }
        match reassembler.client_hello() {
            ClientHelloStatus::Complete(message) => {
                break parse_client_hello(message)
                    .map_err(|_| anyhow::anyhow!("unparsable ClientHello"))?;
            }
            ClientHelloStatus::Incomplete => {}
            other => anyhow::bail!("unexpected CRYPTO stream: {other:?}"),
        }
    };
    drop(connecting);
    endpoint.close(0u32.into(), b"");
    Ok(FirstFlight {
        client_hello: hello,
        initial_datagrams: sizes.len(),
        datagram_sizes: sizes,
    })
}
