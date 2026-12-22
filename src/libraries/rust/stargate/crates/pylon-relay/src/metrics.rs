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

//! The relay's membership, refusal, withdrawal and coverage as Prometheus metrics, under the
//! names both relay binaries share (pool-link `relay::metrics`) (SDD 5, D-DEP-12; SDD 3.7,
//! D-DSC-05; SDD 3.6, D-PRL-09; SRD MDL-16, MDL-02, OBS-11, DSC-05).
//!
//! The pylon-operator reads membership from these series on the relay's pods (D-DEP-12): they
//! mean what `pylon_l2_stargate_member` and its siblings meant on Pylon while it ran the relay
//! role (Pylon's own series now report serving connectivity only). Every value is read at scrape
//! time from the [`Relay`], the tunnels, the replica-list follower and the engine checks; every
//! series exists, at zero, from the start (the discovery series only with a discovery seed).
//! Labels are bounded; no series carries a Stargate ID, a region or a proxy replica, and only
//! `l2_relay_model_ready` carries a model, one series per declared model.
//!
//! Compatibility kept: the `l2_relay_*` series are the Dynamo relay's (ai-dynamo/dynamo
//! `lib/global/l2-relay/src/metrics.rs`), name for name and label for label (names from pool-link
//! `relay::metrics`), so one operator query reads both relays.
//!
//! | Metric | Type | Labels | Value |
//! |---|---|---|---|
//! | `l2_relay_stargate_replicas` | gauge | `state`, `refusal` | Stargate replicas by what they make of this relay replica (`Relay::status`) |
//! | `l2_relay_events_total` | counter | `event` | `Relay::stats`, one series per field |
//! | `l2_relay_dropped_entries_total` | counter | none | Pool state entries over the frame cap, dropped (should stay 0) |
//! | `l2_relay_withdrawn` | gauge | `cause` | 1 for the current withdrawal cause, 0 for the others |
//! | `l2_relay_withdrawn_generation` | gauge | none | The withdrawn generation, 0 while not withdrawn |
//! | `l2_relay_ready` | gauge | none | 1 once ready (a declaration read and a member of a Stargate replica) |
//! | `l2_relay_proxies` | gauge | `state` | The feed's coverage: `expected`, `connected`, `fresh`; and `ready`, the Pylons connected and ready for at least one declared model (`Relay::ready_proxies`) |
//! | `l2_relay_model_ready` | gauge | `model` | Per declared model, 1 when a Pylon is connected and ready for it (`Relay::model_readiness`) |
//! | `l2_relay_roster_known` | gauge | none | 1 once the proxy roster is known |
//! | `l2_relay_tunnels` | gauge | `state` | Tunnels to Stargate replicas by state |
//! | `l2_relay_discovery_status` | gauge | `status` | 1 for where the replica-list follower stands |
//! | `l2_relay_discovery_listed_replicas` | gauge | none | Replicas in the followed list |
//! | `pylon_relay_engine_checks_total` | counter | `result` | Rounds of engine checks by outcome: `serving`, `unhealthy`, `unknown` (`crate::engine`) |

use dynamo_pool_link::client::ReplicaStatus;
use dynamo_pool_link::control::REFUSAL_CODES;
use dynamo_pool_link::discovery::{DiscoveryStatus, TunnelState};
use dynamo_pool_link::relay::metrics::{
    DISCOVERY_LISTED_REPLICAS, DISCOVERY_STATUS, DROPPED_ENTRIES_TOTAL, EVENTS_TOTAL,
    MEMBER_STATES, MODEL_READY, PROXIES, PROXY_READY_STATE, PROXY_STATES, READY, RELAY_EVENTS,
    ROSTER_KNOWN, STARGATE_REPLICAS, TUNNELS, WITHDRAWN, WITHDRAWN_GENERATION, member_state_label,
    relay_event_values,
};
use dynamo_pool_link::relay::{Relay, WithdrawalCause};
use prometheus::core::{Collector, Desc};
use prometheus::proto::MetricFamily;
use prometheus::{IntCounter, IntCounterVec, IntGauge, IntGaugeVec, Opts, Registry};
use std::sync::Arc;

use crate::engine::EngineCheckStats;
use crate::run::RelayLinks;

/// The engine checks' counter (this relay's own series).
pub const ENGINE_CHECKS_TOTAL: &str = "pylon_relay_engine_checks_total";

/// The `cause` label values of `l2_relay_withdrawn`.
pub const WITHDRAWAL_CAUSES: [WithdrawalCause; 3] = [
    WithdrawalCause::Deleted,
    WithdrawalCause::Refused,
    WithdrawalCause::Undeclared,
];

/// The `state` value whose series carry a refusal code.
const NOT_MEMBER: &str = "not_member";

/// The `state` label values of the tunnels (as the proxies export them), `other` last.
pub const TUNNEL_STATES: [&str; 10] = [
    "idle",
    "connecting",
    "connected",
    "retrying",
    "stopped",
    "stopping",
    "gone_away",
    "not_dialed",
    "restarting",
    "other",
];

/// The `status` label values of the follower.
pub const DISCOVERY_STATUSES: [&str; 6] = [
    "idle",
    "connecting",
    "live",
    "unavailable",
    "refused",
    "stopped",
];

/// Every `(state, refusal)` pair of `l2_relay_stargate_replicas`.
fn member_series() -> impl Iterator<Item = (&'static str, &'static str)> {
    MEMBER_STATES
        .into_iter()
        .filter(|state| *state != NOT_MEMBER)
        .map(|state| (state, ""))
        .chain(REFUSAL_CODES.iter().map(|code| (NOT_MEMBER, *code)))
}

fn tunnel_label(state: &TunnelState) -> &'static str {
    match state {
        TunnelState::Running(ReplicaStatus::Idle) => "idle",
        TunnelState::Running(ReplicaStatus::Connecting { .. }) => "connecting",
        TunnelState::Running(ReplicaStatus::Connected(_)) => "connected",
        TunnelState::Running(ReplicaStatus::Retrying { .. }) => "retrying",
        TunnelState::Running(ReplicaStatus::Stopped) => "stopped",
        TunnelState::Stopping => "stopping",
        TunnelState::GoneAway => "gone_away",
        TunnelState::NotDialed { .. } => "not_dialed",
        TunnelState::Restarting { .. } => "restarting",
        _ => "other",
    }
}

fn discovery_label(status: &DiscoveryStatus) -> &'static str {
    match status {
        DiscoveryStatus::Idle => "idle",
        DiscoveryStatus::Connecting { .. } => "connecting",
        DiscoveryStatus::Live { .. } => "live",
        DiscoveryStatus::Unavailable { .. } => "unavailable",
        DiscoveryStatus::Refused { .. } => "refused",
        DiscoveryStatus::Stopped => "stopped",
    }
}

fn count(value: usize) -> i64 {
    i64::try_from(value).unwrap_or(i64::MAX)
}

/// Every family, each series at zero.
struct Families {
    replicas: IntGaugeVec,
    events: IntCounterVec,
    dropped: IntCounter,
    withdrawn: IntGaugeVec,
    withdrawn_generation: IntGauge,
    ready: IntGauge,
    proxies: IntGaugeVec,
    model_ready: IntGaugeVec,
    roster_known: IntGauge,
    tunnels: IntGaugeVec,
    discovery: Option<(IntGaugeVec, IntGauge)>,
    engine: IntCounterVec,
}

impl Families {
    fn new(with_discovery: bool) -> prometheus::Result<Self> {
        let replicas = IntGaugeVec::new(
            Opts::new(
                STARGATE_REPLICAS,
                "Stargate replicas by what they make of this L2 relay replica, and why not a member",
            ),
            &["state", "refusal"],
        )?;
        for (state, refusal) in member_series() {
            replicas.with_label_values(&[state, refusal]);
        }
        let events = IntCounterVec::new(
            Opts::new(EVENTS_TOTAL, "L2 relay events since start"),
            &["event"],
        )?;
        for event in RELAY_EVENTS {
            events.with_label_values(&[event]);
        }
        let dropped = IntCounter::new(
            DROPPED_ENTRIES_TOTAL,
            "L2 pool state entries over the control-frame cap, dropped",
        )?;
        let withdrawn = IntGaugeVec::new(
            Opts::new(
                WITHDRAWN,
                "Why the L2 pool is withdrawn on this relay replica: 1 for the current cause",
            ),
            &["cause"],
        )?;
        for cause in WITHDRAWAL_CAUSES {
            withdrawn.with_label_values(&[cause.label()]);
        }
        let withdrawn_generation = IntGauge::new(
            WITHDRAWN_GENERATION,
            "The declaration generation the L2 pool is withdrawn at; 0 while not withdrawn",
        )?;
        let ready = IntGauge::new(READY, "Whether this L2 relay replica is ready")?;
        let proxies = IntGaugeVec::new(
            Opts::new(PROXIES, "Pool proxy replicas the L2 relay's feed covers"),
            &["state"],
        )?;
        for state in PROXY_STATES.into_iter().chain([PROXY_READY_STATE]) {
            proxies.with_label_values(&[state]);
        }
        let model_ready = IntGaugeVec::new(
            Opts::new(
                MODEL_READY,
                "Per declared model, 1 when a Pylon is connected and ready for it",
            ),
            &["model"],
        )?;
        let roster_known = IntGauge::new(ROSTER_KNOWN, "Whether the proxy roster is known")?;
        let tunnels = IntGaugeVec::new(
            Opts::new(TUNNELS, "L2 relay tunnels to Stargate replicas by state"),
            &["state"],
        )?;
        for state in TUNNEL_STATES {
            tunnels.with_label_values(&[state]);
        }
        let discovery = if with_discovery {
            let status = IntGaugeVec::new(
                Opts::new(
                    DISCOVERY_STATUS,
                    "Where the L2 relay's replica-list follower stands: 1 for the current status",
                ),
                &["status"],
            )?;
            for value in DISCOVERY_STATUSES {
                status.with_label_values(&[value]);
            }
            let listed = IntGauge::new(
                DISCOVERY_LISTED_REPLICAS,
                "Stargate replicas in the followed L2 replica list",
            )?;
            Some((status, listed))
        } else {
            None
        };
        let engine = IntCounterVec::new(
            Opts::new(
                ENGINE_CHECKS_TOTAL,
                "Rounds of the L2 relay's engine checks by outcome",
            ),
            &["result"],
        )?;
        for result in ["serving", "unhealthy", "unknown"] {
            engine.with_label_values(&[result]);
        }
        Ok(Self {
            replicas,
            events,
            dropped,
            withdrawn,
            withdrawn_generation,
            ready,
            proxies,
            model_ready,
            roster_known,
            tunnels,
            discovery,
            engine,
        })
    }

    fn collectors(&self) -> Vec<&dyn Collector> {
        let mut collectors: Vec<&dyn Collector> = vec![
            &self.replicas,
            &self.events,
            &self.dropped,
            &self.withdrawn,
            &self.withdrawn_generation,
            &self.ready,
            &self.proxies,
            &self.model_ready,
            &self.roster_known,
            &self.tunnels,
            &self.engine,
        ];
        if let Some((status, listed)) = &self.discovery {
            collectors.push(status);
            collectors.push(listed);
        }
        collectors
    }
}

// D-DEP-12 (SRD MDL-16, OBS-11), D-DSC-05 (SRD DSC-05): the relay's state, observable.
/// Prometheus collector reading the [`Relay`] and its [`RelayLinks`] at scrape time; it keeps no
/// state, so a counter always equals the relay's.
pub struct RelayMetrics {
    relay: Relay,
    links: RelayLinks,
    ready: Box<dyn Fn() -> bool + Send + Sync>,
    engine: Option<Arc<EngineCheckStats>>,
    template: Families,
}

impl RelayMetrics {
    /// A collector for `relay`, `links` and the readiness `ready` reports.
    pub fn new(
        relay: Relay,
        links: RelayLinks,
        ready: impl Fn() -> bool + Send + Sync + 'static,
    ) -> prometheus::Result<Self> {
        let template = Families::new(links.discovery().is_some())?;
        Ok(Self {
            relay,
            links,
            ready: Box::new(ready),
            engine: None,
            template,
        })
    }

    /// The same collector, also reading the engine checks' rounds.
    pub fn with_engine_checks(mut self, stats: Arc<EngineCheckStats>) -> Self {
        self.engine = Some(stats);
        self
    }

    /// Registers the collector into `registry`.
    pub fn register(self, registry: &Registry) -> prometheus::Result<()> {
        registry.register(Box::new(self))
    }

    fn scrape(&self) -> prometheus::Result<Families> {
        let families = Families::new(self.template.discovery.is_some())?;
        let status = self.relay.status();
        for (state, refusal) in member_series() {
            let matching = status
                .values()
                .filter(|member| {
                    (
                        member_state_label(member),
                        member.refusal_code().unwrap_or(""),
                    ) == (state, refusal)
                })
                .count();
            families
                .replicas
                .with_label_values(&[state, refusal])
                .set(count(matching));
        }
        let stats = self.relay.stats();
        for (event, value) in RELAY_EVENTS.into_iter().zip(relay_event_values(&stats)) {
            families.events.with_label_values(&[event]).inc_by(value);
        }
        families.dropped.inc_by(stats.dropped_entries);
        let withdrawal = self.relay.withdrawal();
        for cause in WITHDRAWAL_CAUSES {
            families
                .withdrawn
                .with_label_values(&[cause.label()])
                .set(i64::from(withdrawal.is_some_and(|w| w.cause == cause)));
        }
        families.withdrawn_generation.set(
            withdrawal
                .and_then(|w| w.generation)
                .map_or(0, |generation| {
                    i64::try_from(generation).unwrap_or(i64::MAX)
                }),
        );
        families.ready.set(i64::from((self.ready)()));
        let coverage = self.relay.proxy_coverage();
        for (state, value) in PROXY_STATES.into_iter().zip([
            coverage.expected.unwrap_or(0),
            coverage.connected,
            coverage.fresh,
        ]) {
            families
                .proxies
                .with_label_values(&[state])
                .set(count(value));
        }
        // D-DEP-12 (SRD MDL-16, MDL-02): the pylon-operator's L2Routable needs a member relay pod
        // and at least one Pylon connected and ready for the model. pool-link counts only Pylons
        // whose feed is connected, so the ready count never exceeds the connected count and no
        // model is ready while no Pylon is connected; the clamps below only keep this scrape
        // consistent with `coverage`, read a moment earlier.
        families
            .proxies
            .with_label_values(&[PROXY_READY_STATE])
            .set(count(self.relay.ready_proxies().min(coverage.connected)));
        for (model, ready) in self.relay.model_readiness() {
            families
                .model_ready
                .with_label_values(&[model.as_str()])
                .set(i64::from(ready && coverage.connected > 0));
        }
        families
            .roster_known
            .set(i64::from(coverage.expected.is_some()));
        let tunnels = self.links.tunnels();
        for state in TUNNEL_STATES {
            let matching = tunnels
                .values()
                .filter(|t| tunnel_label(t) == state)
                .count();
            families
                .tunnels
                .with_label_values(&[state])
                .set(count(matching));
        }
        if let (Some((status, listed)), Some(discovery)) =
            (&families.discovery, self.links.discovery())
        {
            let current = discovery_label(&discovery.status());
            for value in DISCOVERY_STATUSES {
                status
                    .with_label_values(&[value])
                    .set(i64::from(value == current));
            }
            listed.set(count(discovery.list().len()));
        }
        if let Some(engine) = &self.engine {
            for (result, rounds) in engine.values() {
                families.engine.with_label_values(&[result]).inc_by(rounds);
            }
        }
        Ok(families)
    }
}

impl Collector for RelayMetrics {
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
                tracing::warn!(%error, "L2 relay metrics not collected");
                Vec::new()
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // D-DEP-12 (SRD MDL-16, OBS-11): the bounded label sets: ten member series, every tunnel and
    // follower state named.
    #[test]
    fn labels_are_bounded() {
        assert_eq!(member_series().count(), 10);
        assert_eq!(
            tunnel_label(&TunnelState::Running(ReplicaStatus::Idle)),
            "idle"
        );
        assert_eq!(tunnel_label(&TunnelState::GoneAway), "gone_away");
        assert_eq!(discovery_label(&DiscoveryStatus::Stopped), "stopped");
        assert_eq!(
            WITHDRAWAL_CAUSES.map(WithdrawalCause::label),
            ["deleted", "refused", "undeclared"]
        );
    }
}
