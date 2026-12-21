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

//! The passthrough router's routing decision, without I/O: one call per client datagram.
//!
//! - Long header packets whose DCID is a remembered original DCID go to the backend chosen for
//!   it (a retransmitted first flight, 0-RTT).
//! - Initial packets are opened with the Initial keys of their DCID. When that works the packet
//!   is part of a client's first flight: its CRYPTO frames are reassembled (across datagrams,
//!   which are held until the ClientHello is complete), the server name is read and mapped to a
//!   backend, and the original DCID is remembered. A retransmitted Initial whose CRYPTO bytes are
//!   all already held is dropped (SDD 1.3, D-DEP-18). When it does not open, the client already
//!   uses the backend's connection IDs (an Initial acknowledgement), and the DCID is decoded.
//! - Handshake, 0-RTT and short header packets are routed by the server ID in their DCID.
//!
//! The router remembers an original DCID only until the client sends a long header packet with
//! another DCID and the same source connection ID (it switched to the backend's connection IDs),
//! or for [`Limits::initial_ttl`] at most. It also remembers, for the same time, which client
//! address sent a first flight to which backend: an Initial that does not open is forwarded by its
//! server ID only for such a client, or for one that already has a flow ([`Decision::ForwardIfFlow`]).
//!
//! All of this state is for traffic the router cannot authenticate, so every table is bounded in
//! total and per source address, and evicts its oldest entries rather than refusing new ones
//! ([`crate::bounded::BoundedTable`]): a flood cannot lock out new handshakes.

use std::collections::{BTreeMap, HashMap};
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

use crate::bounded::BoundedTable;
use crate::cid::{CidLayout, MAX_ORDINAL, ServerId};
use crate::crypto::{
    ClientHelloStatus, CryptoReassembler, InitialProtection, ReassemblyError, for_each_crypto_frame,
};
use crate::packet::{Header, LongHeader, LongType, parse_header};
use crate::tls::parse_client_hello;

/// One backend (a Stargate replica): the TLS server name it serves, its server ID and address.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BackendSpec {
    pub name: String,
    pub server_id: u64,
    pub addr: SocketAddr,
}

impl std::str::FromStr for BackendSpec {
    type Err = anyhow::Error;

    /// `name=server_id@addr`, for example `replica-0.l2.test=1@127.0.0.1:4433`. The server ID is
    /// `color:ordinal` for the 16-bit [`ServerId`] layout, for example
    /// `replica-3.l2.test=green:3@127.0.0.1:4433`, or a plain number, which is a blue ordinal and
    /// must be at most [`MAX_ORDINAL`] (16,383): a larger plain number would silently land in the
    /// color bits.
    fn from_str(spec: &str) -> anyhow::Result<Self> {
        let (name, rest) = spec
            .split_once('=')
            .ok_or_else(|| anyhow::anyhow!("backend {spec:?} is not name=server_id@addr"))?;
        let (server_id, addr) = rest
            .split_once('@')
            .ok_or_else(|| anyhow::anyhow!("backend {spec:?} is not name=server_id@addr"))?;
        Ok(Self {
            name: name.to_ascii_lowercase(),
            server_id: if server_id.contains(':') {
                server_id.parse::<ServerId>()?.raw()
            } else {
                let ordinal: u64 = server_id.parse()?;
                // D-DEP-18 (SRD DSC-01, DSC-03): a plain number is an ordinal; colors are named.
                anyhow::ensure!(
                    ordinal <= u64::from(MAX_ORDINAL),
                    "server ID {ordinal} of backend {name:?} exceeds the ordinal range; \
                     write it as color:ordinal"
                );
                ordinal
            },
            addr: addr.parse()?,
        })
    }
}

/// The static name and server ID table (in production: the EndpointSlice snapshot).
#[derive(Debug)]
pub struct RoutingTable {
    backends: Vec<BackendSpec>,
    by_name: HashMap<String, usize>,
    by_server_id: HashMap<u64, usize>,
}

impl RoutingTable {
    pub fn new(backends: Vec<BackendSpec>, layout: &CidLayout) -> anyhow::Result<Self> {
        let mut by_name = HashMap::new();
        let mut by_server_id = HashMap::new();
        for (index, backend) in backends.iter().enumerate() {
            anyhow::ensure!(
                backend.server_id <= layout.max_server_id(),
                "server ID {} does not fit the layout",
                backend.server_id
            );
            anyhow::ensure!(
                by_name
                    .insert(backend.name.to_ascii_lowercase(), index)
                    .is_none(),
                "duplicate backend name {}",
                backend.name
            );
            anyhow::ensure!(
                by_server_id.insert(backend.server_id, index).is_none(),
                "duplicate server ID {}",
                backend.server_id
            );
        }
        Ok(Self {
            backends,
            by_name,
            by_server_id,
        })
    }

    pub fn backends(&self) -> &[BackendSpec] {
        &self.backends
    }
}

/// How a forwarded datagram was routed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Route {
    /// First flight: by the ClientHello's server name.
    ServerName = 0,
    /// A remembered original DCID (first-flight retransmission, early 0-RTT).
    OriginalDcid = 1,
    /// The server ID in the DCID of a long header packet (Initial ACK, Handshake, 0-RTT).
    CidLong = 2,
    /// The server ID in the DCID of a short header packet.
    CidShort = 3,
}

impl Route {
    pub const ALL: [Route; 4] = [
        Route::ServerName,
        Route::OriginalDcid,
        Route::CidLong,
        Route::CidShort,
    ];

    pub fn name(self) -> &'static str {
        match self {
            Self::ServerName => "server_name",
            Self::OriginalDcid => "original_dcid",
            Self::CidLong => "cid_long",
            Self::CidShort => "cid_short",
        }
    }
}

/// Why a datagram was dropped.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DropReason {
    Malformed = 0,
    UnsupportedVersion = 1,
    /// Version Negotiation or Retry: only servers send these.
    ServerOnlyPacket = 2,
    UnknownServerName = 3,
    MissingServerName = 4,
    /// An opened Initial whose CRYPTO stream is not a ClientHello, or that has no CRYPTO data.
    NotClientHello = 5,
    BadClientHello = 6,
    ClientHelloTooLarge = 7,
    /// The DCID decoded, but no backend has that server ID.
    UnknownServerId = 8,
    /// The DCID does not follow the layout (length or config ID).
    CidMismatch = 9,
    /// More datagrams or bytes held for one incomplete ClientHello than [`Limits`] allow.
    PendingLimit = 10,
    /// An incomplete ClientHello was not completed in time.
    PendingExpired = 11,
    /// An incomplete ClientHello was evicted to make room for a newer one.
    PendingEvicted = 12,
    /// More CRYPTO frames for one ClientHello than [`crate::crypto::MAX_CRYPTO_FRAMES`].
    TooManyFragments = 13,
    /// An Initial that does not open, with a well-formed server ID, from a client that has neither
    /// a flow to that backend nor a recent first flight to it.
    UnverifiedInitial = 14,
    /// A new client flow was refused by the new-flow rate limits (I/O layer).
    FlowRateLimited = 15,
    /// The socket's send buffer was full (I/O layer; the datagram was routed but not sent).
    SendBufferFull = 16,
    /// A retransmitted Initial whose CRYPTO ranges are all already held for its pending
    /// ClientHello: it adds nothing, so it is neither held nor counted against the pending one.
    DuplicateInitial = 17,
    /// An Initial with no CRYPTO data (for example a PING probe) for a pending ClientHello: the
    /// backend needs nothing from it before the ClientHello, so it is not held either.
    InitialWithoutCrypto = 18,
}

impl DropReason {
    pub const ALL: [DropReason; 19] = [
        DropReason::Malformed,
        DropReason::UnsupportedVersion,
        DropReason::ServerOnlyPacket,
        DropReason::UnknownServerName,
        DropReason::MissingServerName,
        DropReason::NotClientHello,
        DropReason::BadClientHello,
        DropReason::ClientHelloTooLarge,
        DropReason::UnknownServerId,
        DropReason::CidMismatch,
        DropReason::PendingLimit,
        DropReason::PendingExpired,
        DropReason::PendingEvicted,
        DropReason::TooManyFragments,
        DropReason::UnverifiedInitial,
        DropReason::FlowRateLimited,
        DropReason::SendBufferFull,
        DropReason::DuplicateInitial,
        DropReason::InitialWithoutCrypto,
    ];

    pub fn name(self) -> &'static str {
        match self {
            Self::Malformed => "malformed",
            Self::UnsupportedVersion => "unsupported_version",
            Self::ServerOnlyPacket => "server_only_packet",
            Self::UnknownServerName => "unknown_server_name",
            Self::MissingServerName => "missing_server_name",
            Self::NotClientHello => "not_client_hello",
            Self::BadClientHello => "bad_client_hello",
            Self::ClientHelloTooLarge => "client_hello_too_large",
            Self::UnknownServerId => "unknown_server_id",
            Self::CidMismatch => "cid_mismatch",
            Self::PendingLimit => "pending_limit",
            Self::PendingExpired => "pending_expired",
            Self::PendingEvicted => "pending_evicted",
            Self::TooManyFragments => "too_many_fragments",
            Self::UnverifiedInitial => "unverified_initial",
            Self::FlowRateLimited => "flow_rate_limited",
            Self::SendBufferFull => "send_buffer_full",
            Self::DuplicateInitial => "duplicate_initial",
            Self::InitialWithoutCrypto => "initial_without_crypto",
        }
    }
}

/// What to do with one client datagram.
#[derive(Debug, PartialEq, Eq)]
pub enum Decision {
    /// Send it to the backend.
    Forward {
        backend: usize,
        route: Route,
    },
    /// The ClientHello just completed: send the datagrams held for it, in order, then this one.
    ForwardWithHeld {
        backend: usize,
        held: Vec<Vec<u8>>,
    },
    /// An Initial that does not open, routed by its server ID: send it only if this client
    /// address already has a flow to the backend, else drop it as
    /// [`DropReason::UnverifiedInitial`]. Only the I/O layer knows its flows.
    ForwardIfFlow {
        backend: usize,
    },
    /// Held until the ClientHello is complete.
    Held,
    Drop(DropReason),
}

/// Bounds on the router's handshake state.
#[derive(Clone, Copy, Debug)]
pub struct Limits {
    /// How long an original DCID, and a client's first flight to a backend, are remembered at
    /// most.
    pub initial_ttl: Duration,
    /// How long datagrams of an incomplete ClientHello are held.
    pub pending_ttl: Duration,
    /// Incomplete ClientHellos held at once, in total and per source address.
    pub max_pending: usize,
    pub max_pending_per_source: usize,
    /// Incomplete datagrams and their bytes held per pending ClientHello before the completing
    /// datagram arrives: at most 2 (3,000 bytes), so a three-datagram ClientHello still routes
    /// and a 1.5 KB post-quantum one holds one datagram. Retransmitted Initials that add no new
    /// CRYPTO bytes are dropped, not held ([`DropReason::DuplicateInitial`],
    /// [`DropReason::InitialWithoutCrypto`]).
    pub max_held_datagrams: usize,
    pub max_held_bytes: usize,
    /// Original DCIDs (and recent first flights) remembered at once, in total and per source.
    pub max_initial_flows: usize,
    pub max_initial_flows_per_source: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            initial_ttl: Duration::from_secs(10),
            pending_ttl: Duration::from_secs(2),
            max_pending: 4096,
            max_pending_per_source: 64,
            max_held_datagrams: 2,
            max_held_bytes: 3000,
            max_initial_flows: 65_536,
            max_initial_flows_per_source: 1024,
        }
    }
}

/// Router counters. Datagram and byte counts are kept by the I/O layer, the rest by
/// [`RouterCore`]. The `*_entries` fields are gauges.
#[derive(Debug)]
pub struct Counters {
    pub datagrams_in: AtomicU64,
    pub bytes_in: AtomicU64,
    pub datagrams_to_backends: AtomicU64,
    pub bytes_to_backends: AtomicU64,
    pub datagrams_to_clients: AtomicU64,
    pub bytes_to_clients: AtomicU64,
    pub send_errors: AtomicU64,
    pub flows_opened: AtomicU64,
    pub flows_evicted: AtomicU64,
    pub client_hellos_routed: AtomicU64,
    pub held: AtomicU64,
    pub initial_flows_evicted: AtomicU64,
    pub pending_entries: AtomicU64,
    pub initial_flow_entries: AtomicU64,
    pub flow_entries: AtomicU64,
    /// Of `flow_entries`, the verified flows (return routability shown, evicted never) and the
    /// unverified ones (evicted within their own set).
    pub verified_flow_entries: AtomicU64,
    pub unverified_flow_entries: AtomicU64,
    /// Flows promoted to verified, and promotions skipped because the verified set was full
    /// (once per flow).
    pub flows_verified: AtomicU64,
    pub promotions_skipped: AtomicU64,
    routed: [AtomicU64; 4],
    drops: [AtomicU64; DropReason::ALL.len()],
    per_backend: Vec<AtomicU64>,
}

impl Counters {
    pub fn new(backends: usize) -> Self {
        Self {
            datagrams_in: AtomicU64::new(0),
            bytes_in: AtomicU64::new(0),
            datagrams_to_backends: AtomicU64::new(0),
            bytes_to_backends: AtomicU64::new(0),
            datagrams_to_clients: AtomicU64::new(0),
            bytes_to_clients: AtomicU64::new(0),
            send_errors: AtomicU64::new(0),
            flows_opened: AtomicU64::new(0),
            flows_evicted: AtomicU64::new(0),
            client_hellos_routed: AtomicU64::new(0),
            held: AtomicU64::new(0),
            initial_flows_evicted: AtomicU64::new(0),
            pending_entries: AtomicU64::new(0),
            initial_flow_entries: AtomicU64::new(0),
            flow_entries: AtomicU64::new(0),
            verified_flow_entries: AtomicU64::new(0),
            unverified_flow_entries: AtomicU64::new(0),
            flows_verified: AtomicU64::new(0),
            promotions_skipped: AtomicU64::new(0),
            routed: Default::default(),
            drops: Default::default(),
            per_backend: (0..backends).map(|_| AtomicU64::new(0)).collect(),
        }
    }

    pub fn count_route(&self, route: Route, datagrams: u64) {
        self.routed[route as usize].fetch_add(datagrams, Relaxed);
    }

    pub fn count_drop(&self, reason: DropReason, datagrams: u64) {
        self.drops[reason as usize].fetch_add(datagrams, Relaxed);
    }

    pub fn count_backend(&self, backend: usize, datagrams: u64) {
        if let Some(counter) = self.per_backend.get(backend) {
            counter.fetch_add(datagrams, Relaxed);
        }
    }

    pub fn snapshot(&self) -> CountersSnapshot {
        CountersSnapshot {
            datagrams_in: self.datagrams_in.load(Relaxed),
            bytes_in: self.bytes_in.load(Relaxed),
            datagrams_to_backends: self.datagrams_to_backends.load(Relaxed),
            bytes_to_backends: self.bytes_to_backends.load(Relaxed),
            datagrams_to_clients: self.datagrams_to_clients.load(Relaxed),
            bytes_to_clients: self.bytes_to_clients.load(Relaxed),
            send_errors: self.send_errors.load(Relaxed),
            flows_opened: self.flows_opened.load(Relaxed),
            flows_evicted: self.flows_evicted.load(Relaxed),
            client_hellos_routed: self.client_hellos_routed.load(Relaxed),
            held: self.held.load(Relaxed),
            initial_flows_evicted: self.initial_flows_evicted.load(Relaxed),
            pending_entries: self.pending_entries.load(Relaxed),
            initial_flow_entries: self.initial_flow_entries.load(Relaxed),
            flow_entries: self.flow_entries.load(Relaxed),
            verified_flow_entries: self.verified_flow_entries.load(Relaxed),
            unverified_flow_entries: self.unverified_flow_entries.load(Relaxed),
            flows_verified: self.flows_verified.load(Relaxed),
            promotions_skipped: self.promotions_skipped.load(Relaxed),
            routed: Route::ALL
                .iter()
                .map(|route| {
                    (
                        route.name().to_owned(),
                        self.routed[*route as usize].load(Relaxed),
                    )
                })
                .collect(),
            drops: DropReason::ALL
                .iter()
                .map(|reason| {
                    (
                        reason.name().to_owned(),
                        self.drops[*reason as usize].load(Relaxed),
                    )
                })
                .collect(),
            per_backend: self.per_backend.iter().map(|c| c.load(Relaxed)).collect(),
        }
    }
}

/// A copy of [`Counters`] at one time (the `qpp-router` binary prints it as JSON).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct CountersSnapshot {
    pub datagrams_in: u64,
    pub bytes_in: u64,
    pub datagrams_to_backends: u64,
    pub bytes_to_backends: u64,
    pub datagrams_to_clients: u64,
    pub bytes_to_clients: u64,
    pub send_errors: u64,
    pub flows_opened: u64,
    pub flows_evicted: u64,
    pub client_hellos_routed: u64,
    pub held: u64,
    pub initial_flows_evicted: u64,
    pub pending_entries: u64,
    pub initial_flow_entries: u64,
    pub flow_entries: u64,
    pub verified_flow_entries: u64,
    pub unverified_flow_entries: u64,
    pub flows_verified: u64,
    pub promotions_skipped: u64,
    pub routed: BTreeMap<String, u64>,
    pub drops: BTreeMap<String, u64>,
    pub per_backend: Vec<u64>,
}

impl CountersSnapshot {
    pub fn routed(&self, route: Route) -> u64 {
        self.routed.get(route.name()).copied().unwrap_or(0)
    }
    pub fn dropped(&self, reason: DropReason) -> u64 {
        self.drops.get(reason.name()).copied().unwrap_or(0)
    }
    pub fn total_drops(&self) -> u64 {
        self.drops.values().sum()
    }
}

struct InitialFlow {
    backend: usize,
    created: Instant,
    original_dcid: Vec<u8>,
    client_scid: Vec<u8>,
}

struct Pending {
    reassembler: CryptoReassembler,
    held: Vec<Vec<u8>>,
    held_bytes: usize,
    created: Instant,
}

/// The routing state of one router instance.
pub struct RouterCore {
    table: Arc<RoutingTable>,
    layout: CidLayout,
    protection: InitialProtection,
    limits: Limits,
    counters: Arc<Counters>,
    /// Original DCID to backend, until the client uses the backend's connection IDs.
    initial_flows: BoundedTable<Vec<u8>, InitialFlow>,
    /// Client source connection ID to (original DCID, client address), to forget the original
    /// DCID once the client switched. Holds at most one entry per initial flow.
    by_client_cid: HashMap<Vec<u8>, (Vec<u8>, SocketAddr)>,
    /// (client address, backend) of first flights routed recently, with their time.
    first_flights: BoundedTable<(SocketAddr, usize), Instant>,
    pending: BoundedTable<Vec<u8>, Pending>,
    scratch: Vec<u8>,
}

impl RouterCore {
    pub fn new(
        table: Arc<RoutingTable>,
        layout: CidLayout,
        limits: Limits,
        counters: Arc<Counters>,
    ) -> anyhow::Result<Self> {
        layout.validate()?;
        Ok(Self {
            table,
            layout,
            protection: InitialProtection::new()?,
            limits,
            counters,
            initial_flows: BoundedTable::new(
                limits.max_initial_flows,
                limits.max_initial_flows_per_source,
            ),
            by_client_cid: HashMap::new(),
            first_flights: BoundedTable::new(
                limits.max_initial_flows,
                limits.max_initial_flows_per_source,
            ),
            pending: BoundedTable::new(limits.max_pending, limits.max_pending_per_source),
            scratch: Vec::with_capacity(2048),
        })
    }

    pub fn table(&self) -> &RoutingTable {
        &self.table
    }

    /// Original DCIDs currently remembered (handshakes in progress).
    pub fn initial_flows(&self) -> usize {
        self.initial_flows.len()
    }

    /// Incomplete ClientHellos currently held.
    pub fn pending(&self) -> usize {
        self.pending.len()
    }

    /// Routes one datagram from `src`.
    pub fn route(&mut self, src: SocketAddr, datagram: &[u8], now: Instant) -> Decision {
        let decision = match parse_header(datagram) {
            Err(_) => Decision::Drop(DropReason::Malformed),
            Ok(Header::Short { dcid_and_rest }) => self.by_cid(dcid_and_rest, false),
            Ok(Header::VersionNegotiation) => Decision::Drop(DropReason::ServerOnlyPacket),
            Ok(Header::UnsupportedVersion(_)) => Decision::Drop(DropReason::UnsupportedVersion),
            Ok(Header::Long(header)) => self.route_long(src, datagram, header, now),
        };
        match &decision {
            Decision::Forward { route, .. } => self.counters.count_route(*route, 1),
            Decision::ForwardWithHeld { held, .. } => self
                .counters
                .count_route(Route::ServerName, held.len() as u64 + 1),
            // Counted by the I/O layer, which decides.
            Decision::ForwardIfFlow { .. } => {}
            Decision::Held => {
                self.counters.held.fetch_add(1, Relaxed);
            }
            Decision::Drop(reason) => self.counters.count_drop(*reason, 1),
        }
        decision
    }

    /// Forgets expired handshake state; held datagrams of expired ClientHellos count as drops.
    pub fn sweep(&mut self, now: Instant) {
        let ttl = self.limits.initial_ttl;
        for flow in self
            .initial_flows
            .expire(|flow| now.duration_since(flow.created) >= ttl)
        {
            self.forget_client_cid(&flow);
        }
        self.first_flights
            .expire(|created| now.duration_since(*created) >= ttl);
        let pending_ttl = self.limits.pending_ttl;
        for pending in self
            .pending
            .expire(|pending| now.duration_since(pending.created) >= pending_ttl)
        {
            self.counters
                .count_drop(DropReason::PendingExpired, pending.held.len() as u64);
        }
    }

    fn by_cid(&self, cid: &[u8], long: bool) -> Decision {
        match self.layout.decode(cid, long) {
            Ok(server_id) => match self.table.by_server_id.get(&server_id) {
                Some(&backend) => Decision::Forward {
                    backend,
                    route: if long {
                        Route::CidLong
                    } else {
                        Route::CidShort
                    },
                },
                None => Decision::Drop(DropReason::UnknownServerId),
            },
            Err(_) => Decision::Drop(DropReason::CidMismatch),
        }
    }

    fn route_long(
        &mut self,
        src: SocketAddr,
        datagram: &[u8],
        header: LongHeader<'_>,
        now: Instant,
    ) -> Decision {
        if let Some(flow) = self.initial_flows.get(header.dcid) {
            return Decision::Forward {
                backend: flow.backend,
                route: Route::OriginalDcid,
            };
        }
        // A long header packet with the client's connection ID but another DCID: the client
        // switched to the backend's connection IDs, so its original DCID is no longer needed.
        if let Some((original, client)) = self.by_client_cid.get(header.scid)
            && *client == src
        {
            self.initial_flows.remove(original);
            self.by_client_cid.remove(header.scid);
        }
        match header.ty {
            LongType::Retry => Decision::Drop(DropReason::ServerOnlyPacket),
            LongType::Handshake => self.by_cid(header.dcid, true),
            LongType::ZeroRtt => match self.pending.get_mut(header.dcid) {
                // Early 0-RTT of a ClientHello still being reassembled: hold it with the rest.
                Some(pending)
                    if pending.held.len() < self.limits.max_held_datagrams
                        && pending.held_bytes + datagram.len() <= self.limits.max_held_bytes =>
                {
                    pending.held.push(datagram.to_vec());
                    pending.held_bytes += datagram.len();
                    Decision::Held
                }
                Some(_) => Decision::Drop(DropReason::PendingLimit),
                None => self.by_cid(header.dcid, true),
            },
            LongType::Initial => self.route_initial(src, datagram, header, now),
        }
    }

    fn route_initial(
        &mut self,
        src: SocketAddr,
        datagram: &[u8],
        header: LongHeader<'_>,
        now: Instant,
    ) -> Decision {
        let mut scratch = std::mem::take(&mut self.scratch);
        scratch.clear();
        scratch.extend_from_slice(&datagram[..header.end]);
        let decision =
            match self
                .protection
                .open_client_initial(header.dcid, header.pn_offset, &mut scratch)
            {
                Ok(frames) => self.first_flight(src, datagram, header, frames, now),
                // Not protected with this DCID's keys: a later Initial (the client acknowledging the
                // backend's Initial) that already carries a backend connection ID. Only a client that
                // sent a first flight to that backend sends one; anything else waits for the I/O
                // layer's flow check.
                Err(_) => match self.by_cid(header.dcid, true) {
                    Decision::Forward { backend, route } => {
                        let recent =
                            self.first_flights
                                .get(&(src, backend))
                                .is_some_and(|created| {
                                    now.duration_since(*created) < self.limits.initial_ttl
                                });
                        if recent {
                            Decision::Forward { backend, route }
                        } else {
                            Decision::ForwardIfFlow { backend }
                        }
                    }
                    other => other,
                },
            };
        self.scratch = scratch;
        decision
    }

    fn first_flight(
        &mut self,
        src: SocketAddr,
        datagram: &[u8],
        header: LongHeader<'_>,
        frames: &[u8],
        now: Instant,
    ) -> Decision {
        // D-DEP-18 (SRD SEC-L2-11): a retransmitted Initial whose CRYPTO ranges are already all
        // held is dropped before it touches the pending ClientHello, so retransmissions neither
        // use up the held-datagram bound nor reject the handshake they repeat.
        if let Some(pending) = self.pending.get(header.dcid) {
            let mut carries_data = false;
            let mut adds_bytes = false;
            let parsed = for_each_crypto_frame(frames, |offset, data| {
                carries_data |= !data.is_empty();
                adds_bytes |= !pending.reassembler.holds(offset, data.len());
            });
            if parsed.is_ok() && !carries_data {
                return Decision::Drop(DropReason::InitialWithoutCrypto);
            }
            if parsed.is_ok() && !adds_bytes {
                return Decision::Drop(DropReason::DuplicateInitial);
            }
        }
        let mut pending = self.pending.remove(header.dcid).unwrap_or_else(|| Pending {
            reassembler: CryptoReassembler::default(),
            held: Vec::new(),
            held_bytes: 0,
            created: now,
        });
        let mut crypto_frames = 0usize;
        let mut refused = None;
        let parsed = for_each_crypto_frame(frames, |offset, data| {
            crypto_frames += 1;
            if refused.is_none() {
                refused = pending.reassembler.insert(offset, data).err();
            }
        });
        let held = pending.held.len() as u64;
        let reject = |this: &Self, reason| {
            this.counters.count_drop(reason, held);
            Decision::Drop(reason)
        };
        if parsed.is_err() {
            return reject(self, DropReason::Malformed);
        }
        match refused {
            Some(ReassemblyError::TooLarge) => {
                return reject(self, DropReason::ClientHelloTooLarge);
            }
            Some(ReassemblyError::TooManyFrames) => {
                return reject(self, DropReason::TooManyFragments);
            }
            None => {}
        }
        if crypto_frames == 0 && pending.held.is_empty() {
            return Decision::Drop(DropReason::NotClientHello);
        }
        let name = match pending.reassembler.client_hello() {
            ClientHelloStatus::Incomplete => {
                // The only place the pending table grows; a complete ClientHello never waits for
                // room in it.
                if pending.held.len() >= self.limits.max_held_datagrams
                    || pending.held_bytes + datagram.len() > self.limits.max_held_bytes
                {
                    return reject(self, DropReason::PendingLimit);
                }
                pending.held.push(datagram.to_vec());
                pending.held_bytes += datagram.len();
                for evicted in self.pending.insert(header.dcid.to_vec(), src.ip(), pending) {
                    self.counters
                        .count_drop(DropReason::PendingEvicted, evicted.held.len() as u64);
                }
                return Decision::Held;
            }
            ClientHelloStatus::NotClientHello => return reject(self, DropReason::NotClientHello),
            ClientHelloStatus::TooLarge => return reject(self, DropReason::ClientHelloTooLarge),
            ClientHelloStatus::Complete(message) => match parse_client_hello(message) {
                Err(_) => return reject(self, DropReason::BadClientHello),
                Ok(info) => info.server_name,
            },
        };
        let Some(name) = name else {
            return reject(self, DropReason::MissingServerName);
        };
        let Some(&backend) = self.table.by_name.get(&name) else {
            return reject(self, DropReason::UnknownServerName);
        };
        self.remember_first_flight(src, header, backend, now);
        self.counters.client_hellos_routed.fetch_add(1, Relaxed);
        if pending.held.is_empty() {
            Decision::Forward {
                backend,
                route: Route::ServerName,
            }
        } else {
            Decision::ForwardWithHeld {
                backend,
                held: pending.held,
            }
        }
    }

    /// Remembers the original DCID and the (client, backend) pair of a routed first flight,
    /// evicting the oldest entries when full.
    fn remember_first_flight(
        &mut self,
        src: SocketAddr,
        header: LongHeader<'_>,
        backend: usize,
        now: Instant,
    ) {
        let evicted = self.initial_flows.insert(
            header.dcid.to_vec(),
            src.ip(),
            InitialFlow {
                backend,
                created: now,
                original_dcid: header.dcid.to_vec(),
                client_scid: header.scid.to_vec(),
            },
        );
        for flow in evicted {
            self.forget_client_cid(&flow);
            self.counters.initial_flows_evicted.fetch_add(1, Relaxed);
        }
        self.by_client_cid
            .insert(header.scid.to_vec(), (header.dcid.to_vec(), src));
        self.first_flights.insert((src, backend), src.ip(), now);
    }

    /// Drops the client connection ID entry of a forgotten initial flow, if it still points to it.
    fn forget_client_cid(&mut self, flow: &InitialFlow) {
        if self
            .by_client_cid
            .get(&flow.client_scid)
            .is_some_and(|(original, _)| *original == flow.original_dcid)
        {
            self.by_client_cid.remove(&flow.client_scid);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::crypto_frame;
    use crate::packet::QUIC_V1;
    use crate::tls::synthetic_client_hello;

    fn core() -> RouterCore {
        let layout = CidLayout::default();
        let table = RoutingTable::new(
            vec![
                "a.test=1@127.0.0.1:1001".parse().unwrap(),
                "b.test=2@127.0.0.1:1002".parse().unwrap(),
            ],
            &layout,
        )
        .unwrap();
        RouterCore::new(
            Arc::new(table),
            layout,
            Limits::default(),
            Arc::new(Counters::new(2)),
        )
        .unwrap()
    }

    fn src() -> SocketAddr {
        "127.0.0.1:5555".parse().unwrap()
    }

    /// A ClientHello for `name` split over two Initial datagrams.
    fn two_datagram_hello(name: &str, version: u32) -> Vec<Vec<u8>> {
        let protection = InitialProtection::new().unwrap();
        let hello = synthetic_client_hello(Some(name), 1500);
        let split = 900;
        let dcid = [3u8; 20];
        let scid = [4u8; 8];
        vec![
            protection
                .seal_client_initial(
                    version,
                    &dcid,
                    &scid,
                    0,
                    &crypto_frame(0, &hello[..split]),
                    1200,
                )
                .unwrap(),
            protection
                .seal_client_initial(
                    version,
                    &dcid,
                    &scid,
                    1,
                    &crypto_frame(split as u64, &hello[split..]),
                    1200,
                )
                .unwrap(),
        ]
    }

    #[test]
    fn reassembles_client_hello_across_initials_in_any_order() {
        {
            let version = QUIC_V1;
            for reverse in [false, true] {
                let mut core = core();
                let mut datagrams = two_datagram_hello("b.test", version);
                if reverse {
                    datagrams.reverse();
                }
                let now = Instant::now();
                assert_eq!(core.route(src(), &datagrams[0], now), Decision::Held);
                assert_eq!(
                    core.route(src(), &datagrams[1], now),
                    Decision::ForwardWithHeld {
                        backend: 1,
                        held: vec![datagrams[0].clone()]
                    }
                );
                // A retransmission of the first flight follows the remembered DCID.
                assert_eq!(
                    core.route(src(), &datagrams[0], now),
                    Decision::Forward {
                        backend: 1,
                        route: Route::OriginalDcid
                    }
                );
            }
        }
    }

    #[test]
    fn drops_unknown_and_missing_names_with_held_datagrams() {
        let mut core = core();
        let datagrams = two_datagram_hello("c.test", QUIC_V1);
        let now = Instant::now();
        assert_eq!(core.route(src(), &datagrams[0], now), Decision::Held);
        assert_eq!(
            core.route(src(), &datagrams[1], now),
            Decision::Drop(DropReason::UnknownServerName)
        );
        let snapshot = core.counters.snapshot();
        assert_eq!(snapshot.dropped(DropReason::UnknownServerName), 2);

        let protection = InitialProtection::new().unwrap();
        let hello = synthetic_client_hello(None, 0);
        let datagram = protection
            .seal_client_initial(QUIC_V1, &[9; 8], &[1; 8], 0, &crypto_frame(0, &hello), 1200)
            .unwrap();
        assert_eq!(
            core.route(src(), &datagram, now),
            Decision::Drop(DropReason::MissingServerName)
        );
    }

    #[test]
    fn short_header_routes_by_server_id() {
        let mut core = core();
        let layout = CidLayout::default();
        let mut packet = vec![0x40];
        let mut cid = [0u8; 8];
        layout.encode(2, &mut rand::rng(), &mut cid);
        packet.extend_from_slice(&cid);
        packet.extend_from_slice(&[0u8; 40]);
        assert_eq!(
            core.route(src(), &packet, Instant::now()),
            Decision::Forward {
                backend: 1,
                route: Route::CidShort
            }
        );
        layout.encode(3, &mut rand::rng(), &mut packet[1..9]);
        assert_eq!(
            core.route(src(), &packet, Instant::now()),
            Decision::Drop(DropReason::UnknownServerId)
        );
    }

    #[test]
    fn expired_pending_hello_counts_as_dropped() {
        let mut core = core();
        let datagrams = two_datagram_hello("a.test", QUIC_V1);
        let now = Instant::now();
        assert_eq!(core.route(src(), &datagrams[0], now), Decision::Held);
        core.sweep(now + Duration::from_secs(3));
        assert_eq!(
            core.counters.snapshot().dropped(DropReason::PendingExpired),
            1
        );
    }

    fn core_with(limits: Limits) -> RouterCore {
        let layout = CidLayout::default();
        let table = RoutingTable::new(
            vec![
                "a.test=1@127.0.0.1:1001".parse().unwrap(),
                "b.test=2@127.0.0.1:1002".parse().unwrap(),
            ],
            &layout,
        )
        .unwrap();
        RouterCore::new(Arc::new(table), layout, limits, Arc::new(Counters::new(2))).unwrap()
    }

    fn from(ip: u8, port: u16) -> SocketAddr {
        SocketAddr::from(([10, 0, 0, ip], port))
    }

    fn target(name: &str, server_id: u64) -> crate::synth::FloodTarget<'_> {
        crate::synth::FloodTarget {
            name,
            layout: CidLayout::default(),
            server_id,
        }
    }

    // B1: a full table of incomplete ClientHellos must not refuse complete ones, and evicts the
    // oldest incomplete one instead of refusing a new one.
    #[test]
    fn half_hello_flood_does_not_lock_out_handshakes() {
        use crate::synth::{FloodShape, flood_datagrams};
        let mut core = core_with(Limits {
            max_pending: 8,
            max_pending_per_source: 4,
            ..Limits::default()
        });
        let now = Instant::now();
        let halves = flood_datagrams(FloodShape::HalfHello, 40, &target("a.test", 1)).unwrap();
        for (index, half) in halves.iter().enumerate() {
            let src = from(index as u8 % 10, 4000 + index as u16);
            assert_eq!(core.route(src, half, now), Decision::Held);
        }
        assert_eq!(core.pending(), 8);
        // Ten sources at most four each, eight in total: the rest were evicted.
        assert_eq!(
            core.counters.snapshot().dropped(DropReason::PendingEvicted),
            32
        );
        // A complete ClientHello still routes, and so does a two-Initial one.
        let complete = flood_datagrams(FloodShape::ValidName, 1, &target("b.test", 2)).unwrap();
        assert!(matches!(
            core.route(from(99, 1), &complete[0], now),
            Decision::Forward {
                backend: 1,
                route: Route::ServerName
            }
        ));
        let two = two_datagram_hello("a.test", QUIC_V1);
        assert_eq!(core.route(src(), &two[0], now), Decision::Held);
        assert!(matches!(
            core.route(src(), &two[1], now),
            Decision::ForwardWithHeld { backend: 0, .. }
        ));
    }

    // B1: one source cannot hold more than its share of the pending table.
    #[test]
    fn pending_table_is_bounded_per_source() {
        use crate::synth::{FloodShape, flood_datagrams};
        let mut core = core_with(Limits {
            max_pending: 100,
            max_pending_per_source: 3,
            ..Limits::default()
        });
        let now = Instant::now();
        for half in flood_datagrams(FloodShape::HalfHello, 50, &target("a.test", 1)).unwrap() {
            assert_eq!(core.route(from(1, 1), &half, now), Decision::Held);
        }
        assert_eq!(core.pending(), 3);
    }

    // B3: a flood of valid-name Initials evicts old original DCIDs instead of refusing new
    // handshakes.
    #[test]
    fn initial_flows_evict_instead_of_refusing() {
        use crate::synth::{FloodShape, flood_datagrams};
        let mut core = core_with(Limits {
            max_initial_flows: 6,
            max_initial_flows_per_source: 2,
            ..Limits::default()
        });
        let now = Instant::now();
        for (index, datagram) in flood_datagrams(FloodShape::ValidName, 30, &target("a.test", 1))
            .unwrap()
            .iter()
            .enumerate()
        {
            let src = from(index as u8 % 5, 1);
            assert!(matches!(
                core.route(src, datagram, now),
                Decision::Forward {
                    backend: 0,
                    route: Route::ServerName
                }
            ));
        }
        assert!(core.initial_flows() <= 6);
        assert!(core.by_client_cid.len() <= 6);
        assert_eq!(core.counters.snapshot().client_hellos_routed, 30);
    }

    // B5: held bytes are bounded per incomplete ClientHello; a three-Initial ClientHello still
    // routes with the default bound.
    #[test]
    fn held_datagrams_are_bounded_in_bytes() {
        let protection = InitialProtection::new().unwrap();
        let hello = synthetic_client_hello(Some("b.test"), 2400);
        let parts: Vec<Vec<u8>> = hello
            .chunks(1000)
            .enumerate()
            .map(|(index, part)| {
                protection
                    .seal_client_initial(
                        QUIC_V1,
                        &[5; 12],
                        &[6; 8],
                        index as u32,
                        &crypto_frame(index as u64 * 1000, part),
                        1200,
                    )
                    .unwrap()
            })
            .collect();
        assert_eq!(parts.len(), 3);
        let now = Instant::now();
        let mut core = core();
        assert_eq!(core.route(src(), &parts[0], now), Decision::Held);
        assert_eq!(core.route(src(), &parts[1], now), Decision::Held);
        assert!(matches!(
            core.route(src(), &parts[2], now),
            Decision::ForwardWithHeld { backend: 1, ref held } if held.len() == 2
        ));
        let mut tight = core_with(Limits {
            max_held_bytes: 1500,
            ..Limits::default()
        });
        assert_eq!(tight.route(src(), &parts[0], now), Decision::Held);
        assert_eq!(
            tight.route(src(), &parts[1], now),
            Decision::Drop(DropReason::PendingLimit)
        );
    }

    // D-DEP-18 (SRD SEC-L2-11): a retransmitted first Initial adds nothing and is dropped; it
    // neither takes a held slot nor rejects the pending ClientHello, which the second Initial
    // still completes.
    #[test]
    fn duplicate_initial_is_dropped_and_handshake_still_routes() {
        for reverse in [false, true] {
            let mut core = core();
            let mut datagrams = two_datagram_hello("b.test", QUIC_V1);
            if reverse {
                datagrams.reverse();
            }
            let now = Instant::now();
            assert_eq!(core.route(src(), &datagrams[0], now), Decision::Held);
            // More retransmissions than the held-datagram bound (2) would allow.
            for _ in 0..3 {
                assert_eq!(
                    core.route(src(), &datagrams[0], now),
                    Decision::Drop(DropReason::DuplicateInitial)
                );
            }
            assert_eq!(core.pending(), 1);
            assert_eq!(
                core.route(src(), &datagrams[1], now),
                Decision::ForwardWithHeld {
                    backend: 1,
                    held: vec![datagrams[0].clone()]
                }
            );
            let snapshot = core.counters.snapshot();
            assert_eq!(snapshot.dropped(DropReason::DuplicateInitial), 3);
            assert_eq!(snapshot.dropped(DropReason::PendingLimit), 0);
            assert_eq!(snapshot.held, 1);
        }
    }

    // D-DEP-18: a retransmission that repeats held bytes but also carries new ones is not a
    // duplicate; it is held and completes or extends the ClientHello as before.
    #[test]
    fn initial_with_new_crypto_bytes_is_not_a_duplicate() {
        let protection = InitialProtection::new().unwrap();
        let hello = synthetic_client_hello(Some("a.test"), 1500);
        let seal = |pn: u32, frames: &[u8]| {
            protection
                .seal_client_initial(QUIC_V1, &[3; 16], &[4; 8], pn, frames, 1200)
                .unwrap()
        };
        let first = seal(0, &crypto_frame(0, &hello[..700]));
        // Overlaps the held bytes and adds 200 more.
        let overlap = seal(1, &crypto_frame(500, &hello[500..900]));
        let last = seal(2, &crypto_frame(900, &hello[900..]));
        let mut core = core();
        let now = Instant::now();
        assert_eq!(core.route(src(), &first, now), Decision::Held);
        assert_eq!(core.route(src(), &overlap, now), Decision::Held);
        assert_eq!(
            core.route(src(), &last, now),
            Decision::ForwardWithHeld {
                backend: 0,
                held: vec![first, overlap]
            }
        );
    }

    #[test]
    fn backend_spec_accepts_color_and_ordinal() {
        let spec: BackendSpec = "R.test=green:3@127.0.0.1:1".parse().unwrap();
        assert_eq!(spec.name, "r.test");
        assert_eq!(spec.server_id, 0x4003);
        let plain: BackendSpec = "r.test=7@127.0.0.1:1".parse().unwrap();
        assert_eq!(plain.server_id, 7);
        // D-DEP-18 (SRD DSC-01, DSC-03): a plain number above the ordinal range is refused, so
        // it cannot silently pick a color; the same value is accepted in color:ordinal form.
        assert!("r.test=16383@127.0.0.1:1".parse::<BackendSpec>().is_ok());
        assert!("r.test=16384@127.0.0.1:1".parse::<BackendSpec>().is_err());
        assert!("r.test=49152@127.0.0.1:1".parse::<BackendSpec>().is_err());
        let green: BackendSpec = "r.test=green:0@127.0.0.1:1".parse().unwrap();
        assert_eq!(green.server_id, 16_384);
        assert!(
            "r.test=blue:16384@127.0.0.1:1"
                .parse::<BackendSpec>()
                .is_err()
        );
    }

    // D-DEP-18: an Initial with no CRYPTO data during a pending ClientHello is dropped under its
    // own reason, not counted as a retransmission.
    #[test]
    fn initial_without_crypto_during_pending_hello_has_its_own_reason() {
        let protection = InitialProtection::new().unwrap();
        let datagrams = two_datagram_hello("a.test", QUIC_V1);
        // A PING frame (0x01) only, same DCID as the pending ClientHello.
        let ping = protection
            .seal_client_initial(QUIC_V1, &[3u8; 20], &[4u8; 8], 7, &[0x01], 1200)
            .unwrap();
        let mut core = core();
        let now = Instant::now();
        assert_eq!(core.route(src(), &datagrams[0], now), Decision::Held);
        assert_eq!(
            core.route(src(), &ping, now),
            Decision::Drop(DropReason::InitialWithoutCrypto)
        );
        assert!(matches!(
            core.route(src(), &datagrams[1], now),
            Decision::ForwardWithHeld { backend: 0, ref held } if held.len() == 1
        ));
        let snapshot = core.counters.snapshot();
        assert_eq!(snapshot.dropped(DropReason::InitialWithoutCrypto), 1);
        assert_eq!(snapshot.dropped(DropReason::DuplicateInitial), 0);
    }

    // B4: many tiny CRYPTO frames are refused instead of reassembled.
    #[test]
    fn tiny_crypto_fragments_are_refused() {
        let protection = InitialProtection::new().unwrap();
        let hello = synthetic_client_hello(Some("a.test"), 0);
        let mut frames = Vec::new();
        for offset in 0..40u64 {
            frames.extend(crypto_frame(offset * 2, &hello[offset as usize * 2..][..1]));
        }
        let datagram = protection
            .seal_client_initial(QUIC_V1, &[7; 12], &[8; 8], 0, &frames, 1200)
            .unwrap();
        assert_eq!(
            core().route(src(), &datagram, Instant::now()),
            Decision::Drop(DropReason::TooManyFragments)
        );
    }

    // B7: an Initial that does not open is routed by server ID only for a client that sent a
    // first flight to that backend; otherwise the I/O layer must find a flow.
    #[test]
    fn undecryptable_initial_needs_a_recent_first_flight() {
        use crate::synth::{FloodShape, flood_datagrams};
        let mut core = core();
        let now = Instant::now();
        let undecryptable = flood_datagrams(
            FloodShape::UndecryptableWithServerId,
            1,
            &target("b.test", 2),
        )
        .unwrap();
        assert_eq!(
            core.route(src(), &undecryptable[0], now),
            Decision::ForwardIfFlow { backend: 1 }
        );
        let hello = flood_datagrams(FloodShape::ValidName, 1, &target("b.test", 2)).unwrap();
        assert!(matches!(
            core.route(src(), &hello[0], now),
            Decision::Forward { backend: 1, .. }
        ));
        assert_eq!(
            core.route(src(), &undecryptable[0], now),
            Decision::Forward {
                backend: 1,
                route: Route::CidLong
            }
        );
        // Another client address, or the same one after the Initial TTL, needs a flow again.
        assert_eq!(
            core.route(from(1, 1), &undecryptable[0], now),
            Decision::ForwardIfFlow { backend: 1 }
        );
        assert_eq!(
            core.route(src(), &undecryptable[0], now + Duration::from_secs(11)),
            Decision::ForwardIfFlow { backend: 1 }
        );
    }
}
