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

//! The pool path's metrics: what each Stargate replica made of this replica's tunnel, the
//! readiness gate, the declaration and the accounting feed, read at scrape time (SDD 3.5,
//! D-PXY-01, D-PXY-05, D-PXY-15; SDD 5, D-DEP-12; SRD OBS-11, MDL-16, PXY-07, PXY-08).
//!
//! Since the separate relay (SDD 0.68, D-PRL-09, D-DEP-12) membership, the refusals of the pool's
//! announcement and the withdrawal are the pool relay's (`l2_relay_*`, pool-link
//! `relay::metrics`, exported by the Pylon relay's pods, `crates/pylon-relay`). Pylon's
//! `pylon_l2_stargate_member` and `pylon_l2_stargate_replicas` keep their names and labels and now
//! report serving connectivity only (D-DEP-12): what each Stargate replica made of this
//! replica's tunnel, in the shape the Dynamo frontend exports (`dynamo_frontend_l2_*`), so an
//! operator reads both pool proxies alike. `pylon_l2_withdrawn` and
//! `pylon_l2_withdrawn_generation` are gone: see `l2_relay_withdrawn` and
//! `l2_relay_withdrawn_generation` on the relay.
//!
//! | Metric | Type | Labels | Meaning |
//! |---|---|---|---|
//! | `pylon_l2_stargate_member` | gauge | `stargate`, `refusal` | One series per Stargate replica a tunnel runs to (its listed ID with discovery, its TLS server name with `--l2-seed`): 1 while the tunnel is connected (Stargate accepted the handshake), else 0; `refusal` is the bounded code of a refused handshake, empty otherwise |
//! | `pylon_l2_stargate_replicas` | gauge | `state`, `refusal` | Ten series, present at 0: Stargate replicas by this replica's tunnel to them: `member` (connected), `joining` (dialing or handshaking), `not_member` with the refusal code of a refused handshake, `unresponsive` (always 0, kept for the label set); a transient failure counts nowhere |
//! | `pylon_l2_joined` | gauge | none | 1 once a tunnel of this replica was first connected (since start, or since the declaration came back): from then readiness follows Pylon's own state |
//! | `pylon_l2_declared` | gauge | none | 1 while Pylon has a pool declaration and dials Stargate; 0 before the file appears and after it is deleted |
//! | `pylon_l2_feed_connections` | gauge | none | With a feed: pool relay connections to the feed port open now |
//! | `pylon_l2_feed_events_total` | counter | `event` | With a feed: `accepted` and `refused` relay connections, `report` (whole accounting sent), `heartbeat` (time-only reports), `token_expiry` (connections ended when the relay's token expired), from `FeedServer::stats` |
//!
//! Labels are bounded: `stargate` by the environment's Stargate replicas, every other label by a
//! fixed set. Every scrape builds its families afresh from the tunnels, the readiness and the
//! feed, so no series outlives its tunnel and a counter always equals the feed's.

use dynamo_pool_link::client::ReplicaStatus;
use dynamo_pool_link::control::{REFUSAL_CODES, refusal_code};
use dynamo_pool_link::discovery::TunnelState;
use dynamo_pool_link::feed::{FeedServer, FeedServerStats};
use prometheus::core::{Collector, Desc};
use prometheus::proto::MetricFamily;
use prometheus::{IntCounterVec, IntGauge, IntGaugeVec, Opts, Registry};
use std::sync::Arc;

use super::proxy::{PoolReadiness, ProxyLinks};

/// The `state` label values of `pylon_l2_stargate_replicas`.
pub const MEMBER_STATES: [&str; 4] = ["joining", "member", "not_member", "unresponsive"];

/// The `event` label values of `pylon_l2_feed_events_total`.
pub const FEED_EVENTS: [&str; 5] = ["accepted", "refused", "report", "heartbeat", "token_expiry"];

/// The `state` value whose series carry a `refusal` code; every other state's is empty.
const NOT_MEMBER: &str = "not_member";

/// How pool-link words a refused tunnel handshake (`TunnelError::Rejected`) in a retrying
/// tunnel's status; the rest is Stargate's reason.
const HANDSHAKE_REJECTED: &str = "Stargate rejected the tunnel handshake: ";

fn feed_event_counts(stats: &FeedServerStats) -> [u64; FEED_EVENTS.len()] {
    [
        stats.accepted,
        stats.refused,
        stats.reports,
        stats.heartbeats,
        stats.token_expiries,
    ]
}

// D-DEP-12 (SRD MDL-16, MDL-02, OBS-11): the bounded (state, refusal) pairs, every one exported.
/// Every `(state, refusal)` pair of `pylon_l2_stargate_replicas`: each state but `not_member`
/// with an empty refusal, and `not_member` with each of pool-link's refusal codes.
fn member_series() -> impl Iterator<Item = (&'static str, &'static str)> {
    MEMBER_STATES
        .into_iter()
        .filter(|state| *state != NOT_MEMBER)
        .map(|state| (state, ""))
        .chain(REFUSAL_CODES.iter().map(|code| (NOT_MEMBER, *code)))
}

// D-DEP-12 (SRD MDL-16, OBS-11), D-PXY-01 (SRD PXY-01): serving connectivity, from the tunnel.
/// The `(state, refusal)` pair one tunnel counts under, if any: connected is `member`, dialing
/// is `joining`, a handshake Stargate refused is `not_member` with its code; a transient failure
/// and a tunnel that is not running count nowhere.
fn tunnel_member_labels(state: &TunnelState) -> Option<(&'static str, &'static str)> {
    match state {
        TunnelState::Running(ReplicaStatus::Connected(_)) => Some(("member", "")),
        TunnelState::Running(ReplicaStatus::Idle | ReplicaStatus::Connecting { .. }) => {
            Some(("joining", ""))
        }
        TunnelState::Running(ReplicaStatus::Retrying { error, .. }) => error
            .strip_prefix(HANDSHAKE_REJECTED)
            .map(|reason| (NOT_MEMBER, refusal_code(reason))),
        _ => None,
    }
}

fn count(value: usize) -> i64 {
    i64::try_from(value).unwrap_or(i64::MAX)
}

fn name(suffix: &str) -> String {
    format!("pylon_l2_{suffix}")
}

/// Every family, each series at zero.
struct Families {
    member: IntGaugeVec,
    replicas: IntGaugeVec,
    joined: IntGauge,
    declared: IntGauge,
    feed: Option<(IntGauge, IntCounterVec)>,
}

impl Families {
    fn new(with_feed: bool) -> prometheus::Result<Self> {
        let member = IntGaugeVec::new(
            Opts::new(
                name("stargate_member"),
                "Binary gauge, L2 pool path: 1 while this pool proxy replica's tunnel to the \
                 Stargate replica is connected; refusal is the bounded code of a refused \
                 handshake, empty otherwise",
            ),
            &["stargate", "refusal"],
        )?;
        let replicas = IntGaugeVec::new(
            Opts::new(
                name("stargate_replicas"),
                "L2 pool path: Stargate replicas by this pool proxy replica's tunnel to them \
                 (state), and why the handshake was refused (refusal, with state not_member only)",
            ),
            &["state", "refusal"],
        )?;
        for (state, refusal) in member_series() {
            replicas.with_label_values(&[state, refusal]);
        }
        let joined = IntGauge::new(
            name("joined"),
            "Binary gauge, L2 pool path: 1 once a tunnel of this pool proxy replica was first \
             connected; from then readiness follows Pylon's own state",
        )?;
        let declared = IntGauge::new(
            name("declared"),
            "Binary gauge, L2 pool path: 1 while this pool proxy replica has a pool declaration \
             and dials Stargate",
        )?;
        let feed = if with_feed {
            let connections = IntGauge::new(
                name("feed_connections"),
                "L2 pool path: pool relay connections to this replica's accounting feed open now",
            )?;
            let events = IntCounterVec::new(
                Opts::new(
                    name("feed_events_total"),
                    "L2 pool path: accounting feed events since start",
                ),
                &["event"],
            )?;
            for event in FEED_EVENTS {
                events.with_label_values(&[event]);
            }
            Some((connections, events))
        } else {
            None
        };
        Ok(Self {
            member,
            replicas,
            joined,
            declared,
            feed,
        })
    }

    fn collectors(&self) -> Vec<&dyn Collector> {
        let mut collectors: Vec<&dyn Collector> =
            vec![&self.member, &self.replicas, &self.joined, &self.declared];
        if let Some((connections, events)) = &self.feed {
            collectors.push(connections);
            collectors.push(events);
        }
        collectors
    }
}

// D-PXY-01 (SRD PXY-01), D-PXY-05 (SRD PXY-08), D-PXY-15 (SRD PXY-07), D-DEP-12 (SRD MDL-16,
// OBS-11): the tunnels', the readiness gate's and the feed's state, observable.
/// Prometheus collector reading the tunnels, the readiness and the feed at scrape time; it keeps
/// no state of its own.
pub(crate) struct PoolPathMetrics {
    links: ProxyLinks,
    readiness: Arc<PoolReadiness>,
    feed: Option<FeedServer>,
    template: Families,
}

impl PoolPathMetrics {
    /// A collector for the pool path; every series exists, at zero, from the start (the feed's
    /// only with a feed).
    pub(crate) fn new(
        links: ProxyLinks,
        readiness: Arc<PoolReadiness>,
        feed: Option<FeedServer>,
    ) -> prometheus::Result<Self> {
        Ok(Self {
            template: Families::new(feed.is_some())?,
            links,
            readiness,
            feed,
        })
    }

    /// Registers the collector into `registry` (Pylon's metrics registry).
    pub(crate) fn register(self, registry: &Registry) -> prometheus::Result<()> {
        registry.register(Box::new(self))
    }

    fn scrape(&self) -> prometheus::Result<Families> {
        let families = Families::new(self.feed.is_some())?;
        let tunnels = self.links.tunnels();
        let labelled: Vec<(String, (&str, &str))> = tunnels
            .iter()
            .filter_map(|(stargate, state)| {
                tunnel_member_labels(state).map(|labels| (stargate.clone(), labels))
            })
            .collect();
        for (stargate, (state, refusal)) in &labelled {
            families
                .member
                .with_label_values(&[stargate.as_str(), refusal])
                .set(i64::from(*state == "member"));
        }
        for (state, refusal) in member_series() {
            let matching = labelled
                .iter()
                .filter(|(_, labels)| *labels == (state, refusal))
                .count();
            families
                .replicas
                .with_label_values(&[state, refusal])
                .set(count(matching));
        }
        families.joined.set(i64::from(self.readiness.joined()));
        families.declared.set(i64::from(self.readiness.declared()));
        if let (Some((connections, events)), Some(feed)) = (&families.feed, &self.feed) {
            let stats = feed.stats();
            connections.set(i64::try_from(stats.open_connections).unwrap_or(i64::MAX));
            for (event, value) in FEED_EVENTS.into_iter().zip(feed_event_counts(&stats)) {
                events.with_label_values(&[event]).inc_by(value);
            }
        }
        Ok(families)
    }
}

impl Collector for PoolPathMetrics {
    fn desc(&self) -> Vec<&Desc> {
        self.template
            .collectors()
            .into_iter()
            .flat_map(|collector| collector.desc())
            .collect()
    }

    fn collect(&self) -> Vec<MetricFamily> {
        match self.scrape() {
            Ok(families) => families
                .collectors()
                .into_iter()
                .flat_map(|collector| collector.collect())
                .collect(),
            Err(error) => {
                tracing::warn!(%error, "L2 pool path metrics not collected");
                Vec::new()
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;

    // D-DEP-12 (SRD MDL-16, MDL-02, OBS-11): the bounded label sets, and how a tunnel counts: a
    // connection is a member, a dial is joining, a refused handshake is not_member with its
    // code, a transient failure and a tunnel that is not running count nowhere.
    #[test]
    fn tunnels_count_by_their_serving_connectivity() {
        assert_eq!(member_series().count(), 10);
        assert_eq!(
            tunnel_member_labels(&TunnelState::Running(ReplicaStatus::Idle)),
            Some(("joining", ""))
        );
        assert_eq!(
            tunnel_member_labels(&TunnelState::Running(ReplicaStatus::Connecting {
                attempt: 2
            })),
            Some(("joining", ""))
        );
        let refused = |error: &str| {
            TunnelState::Running(ReplicaStatus::Retrying {
                attempt: 1,
                retry_in: Duration::from_secs(1),
                error: error.to_owned(),
            })
        };
        assert_eq!(
            tunnel_member_labels(&refused(&format!(
                "{HANDSHAKE_REJECTED}identity lacks the serve right"
            ))),
            Some((NOT_MEMBER, refusal_code("identity lacks the serve right")))
        );
        assert_eq!(tunnel_member_labels(&refused("connection refused")), None);
        assert_eq!(tunnel_member_labels(&TunnelState::Stopping), None);
        assert_eq!(tunnel_member_labels(&TunnelState::GoneAway), None);
    }
}
