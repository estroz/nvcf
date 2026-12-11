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

//! A short per-replica penalty after a replica-level refusal: the first step of outlier ejection.
//!
//! D-SG-15 (SDD 3.3; SRD SEL-11): a proxy replica that refused a request because it is faulty
//! (`draining`, `local_connect_failure`, `model_generation_unavailable`,
//! `upstream_unavailable`; the replica-level reasons of `retry::retries_same_pool_first` except
//! `queue_estimate_mismatch`) is not offered for new requests for a window
//! (`--proxy-refusal-penalty-ms`, Proposed 5 s, 0 disables), so a replica no relay has listed (routed with unknown load, with no time limit,
//! D-PRL-09) does not cost every request an attempt. The window is the larger of the setting and
//! the refusal's `x-stargate-retry-after-ms`, capped (`--proxy-refusal-penalty-max-ms`, 30 s).
//!
//! - Scope: `draining` and `local_connect_failure` are about the replica, so they penalise it
//!   for every model; the other reasons are about the model on that replica and penalise it for
//!   that model only.
//! - Not `queue_estimate_mismatch`: it is a load signal, not a fault. The relay's next report
//!   corrects Stargate's estimate, and a penalty would herd the next requests onto the sibling,
//!   which would mismatch in turn. It still retries on a sibling first (`retry.rs`).
//! - Also for replicas that register over the legacy gRPC path (released Pylons): the penalty
//!   keys on the proxy replica, whatever path it registered by; `--proxy-refusal-penalty-ms 0`
//!   turns it off.
//! - Per Stargate replica: the state is this process's, nothing is published.
//! - Never a refusal by itself: the penalty only ranks. Inside a pool the next backend is a
//!   replica that is not penalised, falling back to a penalised one when every unfailed
//!   replica is; across pools a pool whose every replica is penalised is left out unless that
//!   would leave no pool, so the last replica of the only eligible pool is still used
//!   (`run::ProxyRequestRun::refresh_routing_exclusions`, `RoutedClusterState::select_backend_avoiding`).
//! - Exposed as `stargate_proxy_penalised_replicas` and `stargate_proxy_replica_penalties_total`,
//!   and in `/debug/state` (`penalised_replicas`).
//!
//! Design note (D-SG-15): the SDD's outlier ejection is a failure count over a window with
//! bounded probes and a cap on the share of a model's capacity ejected; this is the one-refusal
//! first step, and it ejects at most the replicas that refused within the window.

use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::time::{Duration, Instant};

use dynamo_pool_link::refusal::RETRY_REASON_DRAINING;
use parking_lot::Mutex;
use serde::Serialize;
use stargate_protocol::tunnel_contract::{
    RETRY_REASON_LOCAL_CONNECT_FAILURE, RETRY_REASON_MODEL_GENERATION_UNAVAILABLE,
    RETRY_REASON_UPSTREAM_UNAVAILABLE,
};

use crate::metrics::StargateMetrics;
use crate::routing_state::RegistrationKey;

/// Proposed window of a penalty (D-SG-15).
pub(crate) const DEFAULT_REFUSAL_PENALTY: Duration = Duration::from_secs(5);
/// Longest window, whatever the refusal's retry-after says.
pub(crate) const DEFAULT_REFUSAL_PENALTY_MAX: Duration = Duration::from_secs(30);

/// Whether a refusal with `reason` is about the whole replica (every model) rather than the
/// model on it. `None` for a reason that is not replica-level.
fn replica_wide(reason: &str) -> Option<bool> {
    match reason {
        RETRY_REASON_DRAINING | RETRY_REASON_LOCAL_CONNECT_FAILURE => Some(true),
        RETRY_REASON_MODEL_GENERATION_UNAVAILABLE | RETRY_REASON_UPSTREAM_UNAVAILABLE => {
            Some(false)
        }
        _ => None,
    }
}

#[derive(Debug)]
struct Entry {
    until: Instant,
    reason: String,
}

/// One penalised replica, as `/debug/state` shows it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(crate) struct PenalisedReplica {
    pub(crate) pool_id: Option<String>,
    pub(crate) inference_server_id: String,
    /// The model it is penalised for; `None` for every model.
    pub(crate) model: Option<String>,
    pub(crate) reason: String,
    pub(crate) remaining_ms: u64,
}

/// The penalties of one Stargate replica.
#[derive(Debug)]
pub(crate) struct ReplicaPenalties {
    entries: Mutex<HashMap<(RegistrationKey, Option<String>), Entry>>,
    metrics: Arc<StargateMetrics>,
}

impl ReplicaPenalties {
    pub(crate) fn new(metrics: Arc<StargateMetrics>) -> Self {
        Self {
            entries: Mutex::default(),
            metrics,
        }
    }

    /// Penalises `backend` after a refusal with `reason` for `model`, for `base` or the
    /// refusal's `retry_after` when larger, at most `max`. A zero `base` disables the penalty.
    /// Does nothing for a reason that is not replica-level.
    pub(crate) fn penalise(
        &self,
        backend: RegistrationKey,
        model: &str,
        reason: &str,
        retry_after: Option<Duration>,
        base: Duration,
        max: Duration,
    ) {
        let Some(wide) = replica_wide(reason) else {
            return;
        };
        if base.is_zero() {
            return;
        }
        let window = retry_after
            .map_or(base, |after| after.max(base))
            .min(max.max(base));
        let until = Instant::now() + window;
        let key = (backend, (!wide).then(|| model.to_owned()));
        let mut entries = self.entries.lock();
        entries.retain(|_, entry| entry.until > Instant::now());
        entries.insert(
            key,
            Entry {
                until,
                reason: reason.to_owned(),
            },
        );
        self.metrics.set_proxy_penalised_replicas(entries.len());
        drop(entries);
        self.metrics
            .proxy_replica_penalties_total(model, reason)
            .inc();
    }

    /// The backends penalised for `model` right now (for every model, or for this one).
    pub(crate) fn active_for(&self, model: &str) -> HashSet<RegistrationKey> {
        let now = Instant::now();
        let mut entries = self.entries.lock();
        let before = entries.len();
        entries.retain(|_, entry| entry.until > now);
        if entries.len() != before {
            self.metrics.set_proxy_penalised_replicas(entries.len());
        }
        entries
            .keys()
            .filter(|(_, entry_model)| entry_model.as_deref().is_none_or(|entry| entry == model))
            .map(|(backend, _)| backend.clone())
            .collect()
    }

    /// Every active penalty, for `/debug/state`.
    pub(crate) fn snapshot(&self) -> Vec<PenalisedReplica> {
        let now = Instant::now();
        let mut entries = self.entries.lock();
        entries.retain(|_, entry| entry.until > now);
        self.metrics.set_proxy_penalised_replicas(entries.len());
        let mut replicas: Vec<PenalisedReplica> = entries
            .iter()
            .map(|((backend, model), entry)| PenalisedReplica {
                pool_id: backend.0.clone(),
                inference_server_id: backend.1.clone(),
                model: model.clone(),
                reason: entry.reason.clone(),
                remaining_ms: u64::try_from(entry.until.saturating_duration_since(now).as_millis())
                    .unwrap_or(u64::MAX),
            })
            .collect();
        replicas.sort_by(|a, b| {
            (&a.pool_id, &a.inference_server_id, &a.model).cmp(&(
                &b.pool_id,
                &b.inference_server_id,
                &b.model,
            ))
        });
        replicas
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn penalties() -> ReplicaPenalties {
        ReplicaPenalties::new(StargateMetrics::new().unwrap())
    }

    fn key(id: &str) -> RegistrationKey {
        (Some("pool".to_owned()), id.to_owned())
    }

    // D-SG-15 (SRD SEL-11): a replica-wide reason penalises every model, a model reason one.
    #[test]
    fn scope_follows_the_reason() {
        let penalties = penalties();
        let (base, max) = (Duration::from_secs(5), Duration::from_secs(30));
        penalties.penalise(key("a"), "m1", "draining", None, base, max);
        penalties.penalise(
            key("b"),
            "m1",
            "model_generation_unavailable",
            None,
            base,
            max,
        );
        assert_eq!(
            penalties.active_for("m1"),
            HashSet::from([key("a"), key("b")])
        );
        assert_eq!(penalties.active_for("m2"), HashSet::from([key("a")]));
        // A reason that is not replica-level, a load signal (`queue_estimate_mismatch`) and a
        // zero window penalise nothing.
        penalties.penalise(key("c"), "m1", "upstream_overloaded", None, base, max);
        penalties.penalise(key("c"), "m1", "queue_estimate_mismatch", None, base, max);
        penalties.penalise(key("d"), "m1", "draining", None, Duration::ZERO, max);
        assert_eq!(penalties.snapshot().len(), 2);
    }

    // D-SG-15: the window is the retry-after when larger than the setting, capped.
    #[test]
    fn retry_after_widens_the_window_up_to_the_cap() {
        let penalties = penalties();
        let (base, max) = (Duration::from_secs(5), Duration::from_secs(30));
        penalties.penalise(
            key("a"),
            "m",
            "draining",
            Some(Duration::from_secs(1)),
            base,
            max,
        );
        penalties.penalise(
            key("b"),
            "m",
            "draining",
            Some(Duration::from_secs(20)),
            base,
            max,
        );
        penalties.penalise(
            key("c"),
            "m",
            "draining",
            Some(Duration::from_secs(600)),
            base,
            max,
        );
        let remaining: Vec<u64> = penalties
            .snapshot()
            .iter()
            .map(|replica| replica.remaining_ms / 1000)
            .collect();
        assert_eq!(remaining, [4, 19, 29]);
    }

    // D-SG-15: a penalty ends with its window.
    #[test]
    fn a_penalty_expires() {
        let penalties = penalties();
        penalties.penalise(
            key("a"),
            "m",
            "draining",
            None,
            Duration::from_millis(20),
            Duration::from_secs(1),
        );
        assert_eq!(penalties.active_for("m").len(), 1);
        std::thread::sleep(Duration::from_millis(40));
        assert!(penalties.active_for("m").is_empty());
        assert!(penalties.snapshot().is_empty());
    }
}
