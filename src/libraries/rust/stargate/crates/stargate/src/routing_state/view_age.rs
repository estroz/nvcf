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

//! How old the values in the pool view are: the view age per pool and signal.
//!
//! Implements the view-age part of SDD 3.8, D-API-06 (SRD OBS-05) and the SLI of SDD 4.6,
//! D-OBS-04 (SRD OBS-04, SLO-05: "samples of each pool's readiness and load younger than the
//! freshness window"). Each proxy replica's serving-tunnel session records, for its attached
//! proxy, the oldest value held per signal and how many of the pool's announced models hold one
//! ([`ViewObservations`]); the pool's age per signal is the oldest over its attached proxies, and
//! its missing count the proxy and model pairs without a value (`PoolView::pool_reports`).
//! `operator_api` exports them as `l2_pool_view_age_seconds{pool_id, signal}` and
//! `l2_pool_view_missing{pool_id, signal}`.
//!
//! A value is held for a model once a relay's entry for the proxy replica gave it (the newest
//! entry of the tunnel's process across the pool's relay replicas, D-PRL-04): `readiness` when
//! the entry carried a status, `load` when its stats carried the load counters routing needs
//! (`queue_size`, `queued_input_size`, `num_running_queries`). A value that went stale is still
//! held, and its age keeps growing. A missing value has no age, so the age alone would make a
//! pool where one proxy or model never reported look fresh: a sample of SLO-05 is fresh only
//! when the pool's missing count is 0 and its age is below the freshness window.
//!
//! Signals, named after the SRD: `readiness` is the status and admission group of a proxy's model
//! entry, `load` its stats group (the two freshness groups of `routing_state::relay_state`).
//!
//! An age is the value's age when Stargate received it (the proxy's observation time, the later
//! of its group time and its entry's newest time, against Stargate's wall clock, never negative)
//! plus the time since, on the monotonic clock, the same rule freshness uses (SDD 3.3, D-SG-07).

use std::time::{Duration, Instant};

/// The `signal` label values of `l2_pool_view_age_seconds`.
pub(crate) const VIEW_SIGNALS: [&str; 2] = ["readiness", "load"];

/// When one value was observed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Observation {
    /// When Stargate received it (monotonic).
    pub(crate) received_at: Instant,
    /// Its age at that moment.
    pub(crate) age_at_receipt: Duration,
}

impl Observation {
    /// The value's age at `now`.
    pub(crate) fn age(&self, now: Instant) -> Duration {
        self.age_at_receipt
            .saturating_add(now.saturating_duration_since(self.received_at))
    }

    /// The older of two observations (the larger age), `None` counting as no value.
    pub(crate) fn oldest(left: Option<Self>, right: Option<Self>) -> Option<Self> {
        match (left, right) {
            (Some(left), Some(right)) => {
                let now = left.received_at.max(right.received_at);
                Some(if right.age(now) > left.age(now) {
                    right
                } else {
                    left
                })
            }
            (left, right) => left.or(right),
        }
    }

    /// The newer of two observations (the smaller age).
    pub(crate) fn newest(left: Self, right: Self) -> Self {
        let now = left.received_at.max(right.received_at);
        if right.age(now) < left.age(now) {
            right
        } else {
            left
        }
    }
}

/// The oldest value held per signal (`None` when no value is held), and how many models hold
/// one.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct ViewObservations {
    /// Status and admission.
    pub(crate) readiness: Option<Observation>,
    /// Stats.
    pub(crate) load: Option<Observation>,
    /// Models holding a `readiness` value.
    pub(crate) readiness_held: usize,
    /// Models holding a `load` value.
    pub(crate) load_held: usize,
}

impl ViewObservations {
    /// The older value per signal of `self` and `other`, and the held counts summed.
    pub(crate) fn oldest(self, other: Self) -> Self {
        Self {
            readiness: Observation::oldest(self.readiness, other.readiness),
            load: Observation::oldest(self.load, other.load),
            readiness_held: self.readiness_held + other.readiness_held,
            load_held: self.load_held + other.load_held,
        }
    }

    /// Of `models` announced models, how many hold no value, in the order of [`VIEW_SIGNALS`].
    pub(crate) fn missing(&self, models: usize) -> [usize; 2] {
        [
            models.saturating_sub(self.readiness_held),
            models.saturating_sub(self.load_held),
        ]
    }

    /// Ages at `now`, in the order of [`VIEW_SIGNALS`].
    pub(crate) fn ages(&self, now: Instant) -> [Option<Duration>; 2] {
        [
            self.readiness.map(|observed| observed.age(now)),
            self.load.map(|observed| observed.age(now)),
        ]
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // D-API-06 (SRD OBS-05), D-OBS-04 (SRD SLO-05): ages grow on the monotonic clock from the
    // age at receipt, and the oldest value wins across members and models.
    #[test]
    fn ages_and_oldest() {
        let t0 = Instant::now();
        let early = Observation {
            received_at: t0,
            age_at_receipt: Duration::from_millis(100),
        };
        let late = Observation {
            received_at: t0 + Duration::from_secs(1),
            age_at_receipt: Duration::from_millis(500),
        };
        assert_eq!(
            early.age(t0 + Duration::from_secs(2)),
            Duration::from_millis(2100)
        );
        assert_eq!(
            late.age(t0 + Duration::from_secs(2)),
            Duration::from_millis(1500)
        );
        assert_eq!(Observation::oldest(Some(late), Some(early)), Some(early));
        assert_eq!(Observation::oldest(None, Some(late)), Some(late));
        assert_eq!(Observation::oldest(None, None), None);
        assert_eq!(Observation::newest(early, late), late);

        let pool = ViewObservations {
            readiness: Some(late),
            load: None,
            readiness_held: 1,
            load_held: 0,
        }
        .oldest(ViewObservations {
            readiness: Some(early),
            load: Some(late),
            readiness_held: 2,
            load_held: 1,
        });
        assert_eq!(pool.readiness, Some(early));
        assert_eq!(pool.load, Some(late));
        assert_eq!((pool.readiness_held, pool.load_held), (3, 1));
        assert_eq!(pool.missing(3), [0, 2]);
        assert_eq!(pool.missing(1), [0, 0], "never negative");
        let now = t0 + Duration::from_secs(3);
        assert_eq!(
            pool.ages(now),
            [
                Some(Duration::from_millis(3100)),
                Some(Duration::from_millis(2500))
            ]
        );
        assert_eq!(ViewObservations::default().ages(now), [None, None]);
    }
}
