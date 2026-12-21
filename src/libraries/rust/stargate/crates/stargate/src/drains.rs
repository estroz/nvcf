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

//! Top-down drains: the drain set Stargate reads from the L2 control plane and enforces.
//!
//! Implements SDD 3.4, D-SG-23 (SRD MDL-07, MDL-20, DSC-11, RES-12, SLO-07, UC-3): drains are
//! managed top-down. Each replica watches two ConfigMaps in its own namespace, the managed set
//! (`l2-drains`, synced from git by Argo CD, SDD 5 D-DEP-17, not built in the POC) and the
//! break-glass set (`l2-drains-breakglass`, written with `kubectl` in one region). Each data
//! key `<name>.yaml` is one drain entry ([`entry`]). The effective set ([`set`]) is the union
//! of every entry in force; a pool drains while any entry selects it, with the earliest
//! deadline, whatever the pool reports. The pool view evaluates each pool's drain from the set
//! and the pool's last known attributes (`routing_state::pool_view`): one pass over the pools
//! when the set changes ([`run_drain_evaluator`]), one pool when its members announce. It feeds
//! the existing per-pool drain path, so placement takes no new conversations to a draining pool
//! and keeps continuing turns until the deadline, and each control session sends the pool's
//! drain to its proxy in a `drain` frame (D-API-05).
//!
//! - Source ([`watch`]): one list-watch loop per ConfigMap name, the list a most-recent
//!   (quorum) read; a missing ConfigMap is an empty set; a watch error keeps the last set
//!   (RES-12). SDD 4.3, D-PERF-03 (SRD PER-07): a drain stops new conversations as soon as the
//!   replica's watch sees the change.
//! - Readiness (RES-12): a replica with the feature on is not ready until it has read both
//!   ConfigMaps once ([`Drains::synced`]); after `--drain-sync-alert-ms` it logs at error and
//!   sets `l2_drain_sync_overdue`, and stays not ready, so a restart never undrains a pool.
//! - A timer ([`run_expiry_timer`]) re-evaluates the set at the next `endsAt`.
//! - Observability (SLO-07, MDL-20; SDD 3.8 D-API-06, SRD OBS-05): `/debug/state` `drains`
//!   ([`debug`]) and the `l2_drain_*`, `l2_pools_draining` and `l2_models_without_capacity`
//!   metrics. `l2_drain_last_sync_timestamp_seconds` moves on every successful list, watch
//!   event or bookmark, and when a watch call ends cleanly, so it backs a staleness alert even
//!   while the ConfigMaps do not change. Each entry is logged when it applies, changes and
//!   ends, with its name and reason (the SDD's audit line).
//! - Audit events (SDD 4.7, D-SEC-06; SRD PSA-04, PSA-12): the same transitions, an entry's
//!   removal, and every edit of a break-glass entry after the first read are also emitted as
//!   CloudEvents to the audit sink ([`crate::audit`]). Edits seen by the first read are the
//!   baseline this replica starts from, not edits, so a restart does not replay them; the entries
//!   in force at that read are still emitted as applied, since this replica applies them then.
//!
//! With `--drain-configmaps` unset the feature is off: no Kubernetes client starts, readiness
//! is unchanged and no pool drains ([`Drains::disabled`]). In both cases the pool's own
//! `poolHello.desiredState` and `drainDeadlineUnixMs` are ignored.
//!
//! Deviation (D-SG-23): completion is reported in `/debug/state` only (per pool), not as a
//! metric.

pub(crate) mod debug;
mod entry;
mod set;
mod watch;

use std::collections::BTreeMap;
use std::fmt;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use anyhow::Context;
use parking_lot::Mutex;
use stargate_runtime::CriticalTaskGroup;
use tokio::sync::watch as channel;
use tokio_util::sync::CancellationToken;
use tracing::{error, info, warn};

use crate::audit::{AuditEmitter, AuditEventKind};
use crate::metrics::StargateMetrics;

pub(crate) use entry::{PoolAttributes, rfc3339};
pub(crate) use set::{DrainSnapshot, EffectiveDrain, EntryKey, EntryState, FirstMatched};
pub use watch::DrainFeed;

use crate::routing_state::StargateState;
use entry::DrainEntry;
use set::DrainTable;

/// Default `--drain-breakglass-max-ms`: a break-glass entry ends at most 4 h after this replica
/// first sees it (SDD D-SG-23).
pub const DEFAULT_BREAKGLASS_MAX: Duration = Duration::from_secs(4 * 60 * 60);
/// Default `--drain-sync-alert-ms`.
pub const DEFAULT_SYNC_ALERT: Duration = Duration::from_secs(60);

/// Which drain ConfigMap an entry comes from.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum DrainSourceKind {
    /// The managed set (`l2-drains`), synced from git.
    Managed,
    /// The break-glass set (`l2-drains-breakglass`); every entry needs a bounded `endsAt`.
    BreakGlass,
}

impl DrainSourceKind {
    /// Both sources, managed first.
    pub const ALL: [Self; 2] = [Self::Managed, Self::BreakGlass];

    /// The `source` label in metrics and `/debug/state`: `managed` or `breakglass`.
    pub fn label(self) -> &'static str {
        match self {
            Self::Managed => "managed",
            Self::BreakGlass => "breakglass",
        }
    }

    pub(crate) fn index(self) -> usize {
        match self {
            Self::Managed => 0,
            Self::BreakGlass => 1,
        }
    }
}

/// Where drain entries come from.
#[derive(Clone, Debug)]
pub enum DrainSourceConfig {
    /// Watch these two ConfigMaps in `namespace` through the Kubernetes API (in-cluster or
    /// kubeconfig credentials, `kube::Client::try_default`).
    ConfigMaps {
        namespace: String,
        /// The managed set, usually `l2-drains`.
        managed: String,
        /// The break-glass set, usually `l2-drains-breakglass`.
        breakglass: String,
    },
    /// Reads supplied in-process (tests, embedding); see [`DrainFeed`].
    Feed(DrainFeed),
}

/// Top-down drain settings (SDD 3.4, D-SG-23).
#[derive(Clone, Debug)]
pub struct DrainConfig {
    /// Where entries come from; `None` turns the feature off (`--drain-configmaps` unset).
    pub source: Option<DrainSourceConfig>,
    /// Longest a break-glass entry may last after this replica first sees it
    /// (`--drain-breakglass-max-ms`).
    pub breakglass_max: Duration,
    /// When the first read of both ConfigMaps has not completed by then, log at error and set
    /// `l2_drain_sync_overdue` (`--drain-sync-alert-ms`). The replica stays not ready either
    /// way.
    pub sync_alert: Duration,
}

impl Default for DrainConfig {
    fn default() -> Self {
        Self {
            source: None,
            breakglass_max: DEFAULT_BREAKGLASS_MAX,
            sync_alert: DEFAULT_SYNC_ALERT,
        }
    }
}

impl DrainConfig {
    /// Checks the durations: both non-zero.
    pub fn validate(&self) -> Result<(), String> {
        if self.breakglass_max.is_zero() {
            return Err("the break-glass maximum must be greater than zero".to_string());
        }
        if self.sync_alert.is_zero() {
            return Err("the drain sync alert must be greater than zero".to_string());
        }
        Ok(())
    }
}

/// What a [`Drains`] needs besides its source.
#[derive(Clone, Debug)]
pub(crate) struct DrainSettings {
    /// Deadline of an entry without one, after this replica first saw it
    /// (`PoolControlConfig::default_drain_deadline`).
    pub(crate) default_deadline: Duration,
    pub(crate) breakglass_max: Duration,
    /// ConfigMap names per source, for `/debug/state`; empty for a feed.
    pub(crate) configmaps: [String; 2],
    /// Where applied drains and break-glass changes are audited (D-SEC-06).
    pub(crate) audit: AuditEmitter,
}

#[derive(Default)]
struct SourceStatus {
    synced: AtomicBool,
    /// Unix milliseconds of the last complete read; 0 before the first.
    last_read_unix_ms: AtomicU64,
    watch_errors: AtomicU64,
}

/// A source's read status, for `/debug/state`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct SourceStatusView {
    pub(crate) configmap: String,
    pub(crate) synced: bool,
    pub(crate) last_read_unix_ms: Option<u64>,
    pub(crate) watch_errors: u64,
}

/// Per entry, the value that was in force when last logged (`None`: none was).
type LoggedEntries = BTreeMap<EntryKey, Option<Arc<DrainEntry>>>;

struct Inner {
    enabled: bool,
    configmaps: [String; 2],
    table: Mutex<DrainTable>,
    published: channel::Sender<Arc<DrainSnapshot>>,
    /// The version of the last published set.
    versions: AtomicU64,
    /// Cancelled once both sources were read (at once when the feature is off).
    synced: CancellationToken,
    /// Cancelled once the synced set has been applied to every pool in the view (at once when
    /// the feature is off): the readiness and request gate (D-SG-23, RES-12).
    enforced: CancellationToken,
    sources: [SourceStatus; 2],
    metrics: Option<Arc<StargateMetrics>>,
    /// Each entry's value in force as last logged, for the apply, change and end log lines.
    logged: Mutex<LoggedEntries>,
    audit: AuditEmitter,
}

// D-SG-23 (SRD MDL-07, DSC-11, RES-12, UC-3): the replica's drain set, held whatever the pools
// report and kept through watch errors.
/// The replica's drain set: the table of both ConfigMaps, the published effective set, and the
/// sync state. Cheap to clone; every clone shares the same set.
#[derive(Clone)]
pub(crate) struct Drains {
    inner: Arc<Inner>,
}

impl Default for Drains {
    fn default() -> Self {
        Self::disabled()
    }
}

impl fmt::Debug for Drains {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Drains")
            .field("enabled", &self.inner.enabled)
            .field("synced", &self.is_synced())
            .field("entries", &self.snapshot().entries.len())
            .finish()
    }
}

impl Drains {
    /// The feature off: an empty set that never changes, synced from the start.
    pub(crate) fn disabled() -> Self {
        let drains = Self::build(
            false,
            DrainSettings {
                default_deadline: Duration::ZERO,
                breakglass_max: Duration::ZERO,
                configmaps: Default::default(),
                audit: AuditEmitter::disabled(),
            },
            None,
        );
        drains.inner.synced.cancel();
        drains.inner.enforced.cancel();
        drains
    }

    /// An enabled, empty set, not yet synced. Its sources feed it with [`Self::apply_read`].
    pub(crate) fn new(settings: DrainSettings, metrics: Option<Arc<StargateMetrics>>) -> Self {
        let drains = Self::build(true, settings, metrics);
        if let Some(metrics) = &drains.inner.metrics {
            metrics.set_l2_drain_synced(false);
            metrics.set_l2_drain_sync_overdue(false);
            for source in DrainSourceKind::ALL {
                metrics
                    .l2_drain_watch_errors_total(source.label())
                    .inc_by(0);
            }
        }
        drains.publish_entry_metrics(&DrainSnapshot::default(), unix_now_ms());
        drains
    }

    fn build(
        enabled: bool,
        settings: DrainSettings,
        metrics: Option<Arc<StargateMetrics>>,
    ) -> Self {
        Self {
            inner: Arc::new(Inner {
                enabled,
                configmaps: settings.configmaps,
                table: Mutex::new(DrainTable::new(
                    settings.default_deadline,
                    settings.breakglass_max,
                )),
                published: channel::Sender::new(Arc::new(DrainSnapshot {
                    entries: Vec::new(),
                    default_deadline_ms: u64::try_from(settings.default_deadline.as_millis())
                        .unwrap_or(u64::MAX),
                    version: 0,
                })),
                versions: AtomicU64::new(0),
                synced: CancellationToken::new(),
                enforced: CancellationToken::new(),
                sources: Default::default(),
                metrics,
                logged: Mutex::new(BTreeMap::new()),
                audit: settings.audit,
            }),
        }
    }

    /// Whether drains come from a source (`--drain-configmaps` set).
    pub(crate) fn is_enabled(&self) -> bool {
        self.inner.enabled
    }

    /// Whether both sources were read at least once (always, when the feature is off).
    pub(crate) fn is_synced(&self) -> bool {
        self.inner.synced.is_cancelled()
    }

    /// Cancelled once both sources were read at least once.
    pub(crate) fn synced(&self) -> CancellationToken {
        self.inner.synced.clone()
    }

    // D-SG-23 (SRD RES-12): readiness and the request gate wait until the synced set drains
    // every pool it selects, not only until it is read.
    /// Cancelled once a drain evaluation that started after both sources were read has applied
    /// the set to every pool in the view (at once when the feature is off): the readiness and
    /// request gate. Pools that join later are evaluated under the current set as they join.
    pub(crate) fn enforced(&self) -> CancellationToken {
        self.inner.enforced.clone()
    }

    /// Whether [`Self::enforced`] is cancelled.
    pub(crate) fn is_enforced(&self) -> bool {
        self.inner.enforced.is_cancelled()
    }

    fn mark_enforced(&self) {
        if !self.inner.enforced.is_cancelled() {
            self.inner.enforced.cancel();
            info!("drain set enforced: the synced set applies to every pool in the view");
        }
    }

    /// A receiver of the effective set. It is notified when the set changes and when an
    /// `endsAt` passes, so the pool view re-evaluates every pool without a frame.
    pub(crate) fn subscribe(&self) -> channel::Receiver<Arc<DrainSnapshot>> {
        self.inner.published.subscribe()
    }

    /// The effective set now.
    pub(crate) fn snapshot(&self) -> Arc<DrainSnapshot> {
        self.inner.published.borrow().clone()
    }

    /// A source's read status.
    pub(crate) fn source_status(&self, source: DrainSourceKind) -> SourceStatusView {
        let status = &self.inner.sources[source.index()];
        let last = status.last_read_unix_ms.load(Ordering::Acquire);
        SourceStatusView {
            configmap: self.inner.configmaps[source.index()].clone(),
            synced: status.synced.load(Ordering::Acquire),
            last_read_unix_ms: (last != 0).then_some(last),
            watch_errors: status.watch_errors.load(Ordering::Relaxed),
        }
    }

    // D-SG-23 (SRD MDL-07, DSC-11, RES-12): a complete read replaces the source's entries,
    // invalid entries are logged and counted, and the first read marks the source synced.
    /// Applies a complete read of `source`'s ConfigMap (`None`: it does not exist), publishes
    /// the effective set when it changed, and marks the source synced and current.
    pub(crate) fn apply_read(
        &self,
        source: DrainSourceKind,
        read: Option<&BTreeMap<String, String>>,
    ) {
        if !self.inner.enabled {
            return;
        }
        let now = unix_now_ms();
        let was_synced = self.inner.sources[source.index()]
            .synced
            .load(Ordering::Acquire);
        {
            let mut table = self.inner.table.lock();
            let outcome = table.read(source, read, now);
            self.audit_read(source, &outcome, was_synced);
            for (name, error) in &outcome.invalid {
                warn!(
                    source = source.label(),
                    drain = %name,
                    error = %error,
                    "drain entry is invalid; ignoring it (its last valid value, if any, stays in \
                     force)"
                );
            }
            for name in &outcome.removed {
                info!(source = source.label(), drain = %name, "drain entry removed");
            }
            if outcome.changed {
                let mut snapshot = table.snapshot();
                // Under the table lock: versions rise in publish order.
                snapshot.version = self.inner.versions.fetch_add(1, Ordering::Relaxed) + 1;
                let snapshot = Arc::new(snapshot);
                self.inner.published.send_replace(snapshot.clone());
                // Under the table lock, so two sources' reads never leave older counts behind.
                self.log_transitions(&snapshot, now);
                self.publish_entry_metrics(&snapshot, now);
            }
        }
        self.record_current(source);
        let status = &self.inner.sources[source.index()];
        if !status.synced.swap(true, Ordering::AcqRel) {
            info!(
                source = source.label(),
                configmap = %self.inner.configmaps[source.index()],
                exists = read.is_some(),
                entries = read.map_or(0, BTreeMap::len),
                "drain ConfigMap read for the first time"
            );
        }
        if DrainSourceKind::ALL.iter().all(|source| {
            self.inner.sources[source.index()]
                .synced
                .load(Ordering::Acquire)
        }) && !self.inner.synced.is_cancelled()
        {
            self.inner.synced.cancel();
            if let Some(metrics) = &self.inner.metrics {
                metrics.set_l2_drain_synced(true);
            }
            info!("drain set synced: both drain ConfigMaps read");
        }
    }

    // D-SG-23 (SRD RES-12): the source's view is current (a list, a watch event, a bookmark,
    // or a watch call that ended cleanly), for the staleness alert.
    /// Records that `source`'s view is current now: `l2_drain_last_sync_timestamp_seconds`.
    pub(crate) fn record_current(&self, source: DrainSourceKind) {
        if !self.inner.enabled {
            return;
        }
        let now = unix_now_ms();
        self.inner.sources[source.index()]
            .last_read_unix_ms
            .store(now, Ordering::Release);
        if let Some(metrics) = &self.inner.metrics {
            metrics.set_l2_drain_last_sync_timestamp_seconds(source.label(), now / 1000);
        }
    }

    // D-SG-23 (SRD RES-12): without the control plane, the last set stays.
    /// Counts a watch error of `source`; the last set stays in force.
    pub(crate) fn record_watch_error(&self, source: DrainSourceKind, error: &dyn fmt::Display) {
        self.inner.sources[source.index()]
            .watch_errors
            .fetch_add(1, Ordering::Relaxed);
        if let Some(metrics) = &self.inner.metrics {
            metrics.l2_drain_watch_errors_total(source.label()).inc();
        }
        warn!(
            source = source.label(),
            configmap = %self.inner.configmaps[source.index()],
            error = %error,
            "drain ConfigMap watch error; keeping the last drain set"
        );
    }

    /// Re-evaluates the set at the current time: notifies every subscriber (an `endsAt`
    /// passed), and refreshes the logs and metrics.
    pub(crate) fn reevaluate(&self) {
        let _table = self.inner.table.lock();
        self.inner.published.send_modify(|_| {});
        let snapshot = self.snapshot();
        let now = unix_now_ms();
        self.log_transitions(&snapshot, now);
        self.publish_entry_metrics(&snapshot, now);
    }

    // D-SEC-06 (SRD PSA-04, PSA-12): removals of either source and break-glass edits are audit
    // events; edits seen by a source's first read are the baseline, not edits.
    fn audit_read(&self, source: DrainSourceKind, outcome: &set::ReadOutcome, was_synced: bool) {
        for name in &outcome.removed {
            self.inner.audit.emit(
                AuditEventKind::DrainRemoved,
                format!("{}/{name}", source.label()),
                serde_json::json!({"source": source.label(), "drain": name}),
            );
        }
        if source != DrainSourceKind::BreakGlass || !was_synced {
            return;
        }
        for (name, added) in &outcome.edited {
            let error = outcome
                .invalid
                .iter()
                .find(|(invalid, _)| invalid == name)
                .map(|(_, error)| error.clone());
            self.inner.audit.emit(
                AuditEventKind::BreakGlassEdited,
                format!("{}/{name}", source.label()),
                serde_json::json!({
                    "source": source.label(),
                    "drain": name,
                    "action": if *added { "added" } else { "modified" },
                    "valid": error.is_none(),
                    "error": error,
                    "configmap": self.inner.configmaps[source.index()],
                }),
            );
        }
    }

    // D-SEC-06 (SRD PSA-04, PSA-12): an applied drain as an audit event.
    fn audit_transition(
        &self,
        kind: AuditEventKind,
        entry: &set::EntryView,
        applied: &DrainEntry,
        version: u64,
    ) {
        self.inner.audit.emit(
            kind,
            format!("{}/{}", entry.source.label(), entry.name),
            serde_json::json!({
                "source": entry.source.label(),
                "drain": entry.name,
                "reason": applied.reason,
                "selector": applied.selector.audit_json(),
                "deadline": applied.deadline_unix_ms.map(rfc3339),
                "endsAt": applied.ends_at_unix_ms.map(rfc3339),
                "setVersion": version,
            }),
        );
    }

    fn publish_entry_metrics(&self, snapshot: &DrainSnapshot, now_unix_ms: u64) {
        let Some(metrics) = &self.inner.metrics else {
            return;
        };
        let counts = snapshot.counts(now_unix_ms);
        for source in DrainSourceKind::ALL {
            for (column, state) in EntryState::ALL.iter().enumerate() {
                metrics.set_l2_drain_entries(
                    source.label(),
                    state.label(),
                    counts[source.index()][column],
                );
            }
        }
    }

    // D-SG-23 (SRD MDL-07, UC-3): the audit line for each entry applying, changing and ending,
    // with its name and reason (the ticket).
    fn log_transitions(&self, snapshot: &DrainSnapshot, now_unix_ms: u64) {
        let mut logged = self.inner.logged.lock();
        let mut current = BTreeMap::new();
        for entry in &snapshot.entries {
            let key = (entry.source, entry.name.clone());
            let applies = entry
                .applied
                .as_ref()
                .filter(|applied| applied.in_force(now_unix_ms));
            let previously_applied = logged.get(&key).and_then(Option::as_ref);
            match (previously_applied, applies) {
                (None, Some(applied)) => {
                    info!(
                        source = entry.source.label(),
                        drain = %entry.name,
                        reason = %applied.reason,
                        deadline = applied.deadline_unix_ms.map(rfc3339),
                        ends_at = applied.ends_at_unix_ms.map(rfc3339),
                        "drain entry in force"
                    );
                    self.audit_transition(
                        AuditEventKind::DrainApplied,
                        entry,
                        applied,
                        snapshot.version,
                    );
                }
                (Some(before), Some(applied)) if before != applied => {
                    info!(
                        source = entry.source.label(),
                        drain = %entry.name,
                        reason = %applied.reason,
                        deadline = applied.deadline_unix_ms.map(rfc3339),
                        ends_at = applied.ends_at_unix_ms.map(rfc3339),
                        "drain entry changed"
                    );
                    self.audit_transition(
                        AuditEventKind::DrainChanged,
                        entry,
                        applied,
                        snapshot.version,
                    );
                }
                (Some(before), None) if entry.applied.is_some() => {
                    info!(
                        source = entry.source.label(),
                        drain = %entry.name,
                        reason = %before.reason,
                        "drain entry ended at its endsAt"
                    );
                    self.audit_transition(
                        AuditEventKind::DrainEnded,
                        entry,
                        before,
                        snapshot.version,
                    );
                }
                _ => {}
            }
            current.insert(key, applies.cloned());
        }
        *logged = current;
    }
}

/// Wall-clock now, Unix milliseconds.
pub(crate) fn unix_now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|elapsed| u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX))
        .unwrap_or(0)
}

/// The monotonic instant of the wall-clock time `unix_ms`, relative to now. Placement and
/// timers use monotonic time; drain entries state wall-clock times.
pub(crate) fn instant_at_unix_ms(unix_ms: u64) -> Instant {
    let now = Instant::now();
    let now_unix_ms = unix_now_ms();
    if unix_ms >= now_unix_ms {
        now + Duration::from_millis(unix_ms - now_unix_ms)
    } else {
        now.checked_sub(Duration::from_millis(now_unix_ms - unix_ms))
            .unwrap_or(now)
    }
}

// D-SG-23 (SRD MDL-07, DSC-11, UC-3), D-PERF-03 (SRD PER-07): one evaluation pass over the
// pool view per drain-set change (coalesced by the watch channel), with no frame from the pools.
/// Re-evaluates every pool's drain in `state`'s pool view whenever its drain set changes or an
/// `endsAt` passes, until `shutdown`. Does nothing when drains are off.
///
/// D-SG-23 (SRD RES-12): after the first pass that started once both sources were read (that
/// pass reads the set under the pool view's lock, so it applies the synced set or a newer one
/// to every pool), it cancels [`Drains::enforced`]. The sync itself wakes it too, since the
/// last read may not change the set.
pub(crate) async fn run_drain_evaluator(state: Arc<StargateState>, shutdown: CancellationToken) {
    let drains = state.drains().clone();
    if !drains.is_enabled() {
        return;
    }
    let synced = drains.synced();
    let mut snapshots = drains.subscribe();
    loop {
        snapshots.borrow_and_update();
        let synced_before_pass = drains.is_synced();
        state.pools().reevaluate_drains();
        if synced_before_pass {
            drains.mark_enforced();
        }
        tokio::select! {
            _ = shutdown.cancelled() => return,
            changed = snapshots.changed() => {
                if changed.is_err() {
                    return;
                }
            }
            _ = synced.cancelled(), if !synced_before_pass => {}
        }
    }
}

// D-SG-23 (SRD MDL-07, UC-3): an entry stops applying at its endsAt without any read.
/// Re-evaluates `drains` at every `endsAt` as it passes, until `shutdown`.
pub(crate) async fn run_expiry_timer(drains: Drains, shutdown: CancellationToken) {
    let mut snapshots = drains.subscribe();
    loop {
        let now = unix_now_ms();
        let next = snapshots.borrow_and_update().next_end_after(now);
        let wait = next.map(|at| Duration::from_millis(at - now));
        tokio::select! {
            _ = shutdown.cancelled() => return,
            changed = snapshots.changed() => {
                if changed.is_err() {
                    return;
                }
            }
            _ = sleep_or_pending(wait) => {
                if next.is_some_and(|at| unix_now_ms() >= at) {
                    drains.reevaluate();
                }
            }
        }
    }
}

async fn sleep_or_pending(wait: Option<Duration>) {
    match wait {
        Some(wait) => tokio::time::sleep(wait).await,
        None => std::future::pending().await,
    }
}

// D-SG-23 (SRD RES-12): past the startup bound the replica stays not ready and alerts.
/// Logs at error and sets `l2_drain_sync_overdue` when `drains` is not synced `after` its
/// start; clears the gauge once it syncs.
pub(crate) async fn run_sync_alert(
    drains: Drains,
    after: Duration,
    metrics: Option<Arc<StargateMetrics>>,
    shutdown: CancellationToken,
) {
    let synced = drains.synced();
    tokio::select! {
        _ = shutdown.cancelled() => return,
        _ = synced.cancelled() => return,
        _ = tokio::time::sleep(after) => {}
    }
    let unsynced: Vec<&str> = DrainSourceKind::ALL
        .iter()
        .filter(|source| !drains.source_status(**source).synced)
        .map(|source| source.label())
        .collect();
    error!(
        unsynced = ?unsynced,
        after_ms = after.as_millis() as u64,
        "drain ConfigMaps not read in time; this replica stays not ready until they are"
    );
    if let Some(metrics) = &metrics {
        metrics.set_l2_drain_sync_overdue(true);
    }
    tokio::select! {
        _ = shutdown.cancelled() => {}
        _ = synced.cancelled() => {
            if let Some(metrics) = &metrics {
                metrics.set_l2_drain_sync_overdue(false);
            }
            info!("drain set synced after the sync alert");
        }
    }
}

// D-SG-23 (SRD MDL-07, RES-12), D-PERF-03 (SRD PER-07): start the source, the endsAt timer and
// the sync alert; no Kubernetes client when the feature is off.
/// Builds the replica's drain set for `config` and starts its tasks on `tasks`. With no
/// source, returns [`Drains::disabled`] and starts nothing. Fails when the Kubernetes client
/// cannot be built: a replica with the feature on and no client could never become ready.
pub(crate) async fn start(
    config: &DrainConfig,
    default_deadline: Duration,
    metrics: &Arc<StargateMetrics>,
    audit: AuditEmitter,
    tasks: &CriticalTaskGroup,
) -> anyhow::Result<Drains> {
    let Some(source) = &config.source else {
        return Ok(Drains::disabled());
    };
    config.validate().map_err(anyhow::Error::msg)?;
    let configmaps = match source {
        DrainSourceConfig::ConfigMaps {
            managed,
            breakglass,
            ..
        } => [managed.clone(), breakglass.clone()],
        DrainSourceConfig::Feed(_) => Default::default(),
    };
    let drains = Drains::new(
        DrainSettings {
            default_deadline,
            breakglass_max: config.breakglass_max,
            configmaps,
            audit,
        },
        Some(metrics.clone()),
    );
    let tracker = tasks.task_tracker();
    let shutdown = tasks.shutdown_signal();
    match source {
        DrainSourceConfig::ConfigMaps {
            namespace,
            managed,
            breakglass,
        } => {
            let client = kube::Client::try_default()
                .await
                .context("--drain-configmaps needs a Kubernetes client")?;
            for (source, name) in [
                (DrainSourceKind::Managed, managed),
                (DrainSourceKind::BreakGlass, breakglass),
            ] {
                tracker.spawn(watch::run_configmap_watcher(
                    client.clone(),
                    namespace.clone(),
                    name.clone(),
                    source,
                    drains.clone(),
                    shutdown.clone(),
                ));
            }
            info!(
                namespace = %namespace,
                managed = %managed,
                breakglass = %breakglass,
                "watching the drain ConfigMaps; not ready until both are read"
            );
        }
        DrainSourceConfig::Feed(feed) => {
            for source in DrainSourceKind::ALL {
                tracker.spawn(watch::run_feed(
                    feed.clone(),
                    source,
                    drains.clone(),
                    shutdown.clone(),
                ));
            }
        }
    }
    tracker.spawn(run_expiry_timer(drains.clone(), shutdown.clone()));
    tracker.spawn(run_sync_alert(
        drains.clone(),
        config.sync_alert,
        Some(metrics.clone()),
        shutdown,
    ));
    Ok(drains)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// One managed-or-break-glass entry's YAML for tests: `select` is a YAML flow mapping;
    /// times are Unix milliseconds.
    pub(crate) fn entry_yaml(select: &str, deadline: Option<u64>, ends_at: Option<u64>) -> String {
        let mut value = format!("reason: \"test drain\"\nselect: {select}\n");
        if let Some(deadline) = deadline {
            value.push_str(&format!("deadline: \"{}\"\n", rfc3339(deadline)));
        }
        if let Some(ends_at) = ends_at {
            value.push_str(&format!("endsAt: \"{}\"\n", rfc3339(ends_at)));
        }
        value
    }

    /// A ConfigMap's data from `(name, value)` pairs; each name gets its `.yaml` suffix.
    pub(crate) fn configmap(entries: &[(&str, String)]) -> BTreeMap<String, String> {
        entries
            .iter()
            .map(|(name, value)| (format!("{name}.yaml"), value.clone()))
            .collect()
    }

    /// An enabled set with `default_deadline`, recording to `metrics`.
    pub(crate) fn enabled(
        default_deadline: Duration,
        metrics: Option<Arc<StargateMetrics>>,
    ) -> Drains {
        Drains::new(
            DrainSettings {
                default_deadline,
                breakglass_max: DEFAULT_BREAKGLASS_MAX,
                configmaps: ["l2-drains".to_owned(), "l2-drains-breakglass".to_owned()],
                audit: AuditEmitter::disabled(),
            },
            metrics,
        )
    }

    /// [`enabled`] auditing to `audit`.
    pub(crate) fn enabled_with_audit(default_deadline: Duration, audit: AuditEmitter) -> Drains {
        Drains::new(
            DrainSettings {
                default_deadline,
                breakglass_max: DEFAULT_BREAKGLASS_MAX,
                configmaps: ["l2-drains".to_owned(), "l2-drains-breakglass".to_owned()],
                audit,
            },
            None,
        )
    }

    fn gauge(metrics: &StargateMetrics, name: &str, labels: &[(&str, &str)]) -> Option<f64> {
        metrics
            .registry()
            .gather()
            .iter()
            .filter(|family| family.name() == format!("stargate_{name}"))
            .flat_map(|family| family.get_metric().to_vec())
            .find(|metric| {
                labels.iter().all(|(name, value)| {
                    metric
                        .get_label()
                        .iter()
                        .any(|label| label.name() == *name && label.value() == *value)
                })
            })
            .map(|metric| {
                if metric.get_counter().value() != 0.0 {
                    metric.get_counter().value()
                } else {
                    metric.get_gauge().value()
                }
            })
    }

    // D-SG-23 (SRD RES-12): the readiness gate opens only once both ConfigMaps were read; a
    // missing ConfigMap counts as read (an empty set). Off, the set is synced from the start.
    #[test]
    fn synced_only_after_both_sources_were_read() {
        assert!(Drains::disabled().is_synced());
        assert!(!Drains::disabled().is_enabled());

        let metrics = StargateMetrics::new().unwrap();
        let drains = enabled(Duration::from_secs(300), Some(metrics.clone()));
        let synced = drains.synced();
        assert!(!synced.is_cancelled());
        assert_eq!(gauge(&metrics, "l2_drain_synced", &[]), Some(0.0));
        drains.apply_read(DrainSourceKind::Managed, Some(&BTreeMap::new()));
        assert!(!synced.is_cancelled(), "one source read");
        drains.apply_read(DrainSourceKind::BreakGlass, None);
        assert!(synced.is_cancelled(), "both read; the missing one is empty");
        assert_eq!(gauge(&metrics, "l2_drain_synced", &[]), Some(1.0));
        assert!(
            gauge(
                &metrics,
                "l2_drain_last_sync_timestamp_seconds",
                &[("source", "breakglass")]
            )
            .is_some_and(|seconds| seconds > 1.7e9)
        );
    }

    // D-SG-23 (SRD RES-12): a watch error keeps the last set and is counted; invalid entries are
    // counted by state.
    #[test]
    fn a_watch_error_keeps_the_last_set() {
        let metrics = StargateMetrics::new().unwrap();
        let drains = enabled(Duration::from_secs(300), Some(metrics.clone()));
        let mut changes = drains.subscribe();
        drains.apply_read(
            DrainSourceKind::Managed,
            Some(&configmap(&[
                ("good", entry_yaml("{clusters: [c1]}", None, None)),
                ("bad", "reason: r".to_owned()),
            ])),
        );
        assert!(changes.has_changed().unwrap());
        changes.borrow_and_update();
        drains.record_watch_error(DrainSourceKind::Managed, &"connection refused");
        assert!(
            !changes.has_changed().unwrap(),
            "an error publishes nothing"
        );
        assert_eq!(drains.snapshot().entries.len(), 2);
        assert_eq!(
            drains.source_status(DrainSourceKind::Managed).watch_errors,
            1
        );
        assert_eq!(
            gauge(
                &metrics,
                "l2_drain_watch_errors_total",
                &[("source", "managed")]
            ),
            Some(1.0)
        );
        for (state, count) in [("in_force", 1.0), ("invalid", 1.0), ("expired", 0.0)] {
            assert_eq!(
                gauge(
                    &metrics,
                    "l2_drain_entries",
                    &[("source", "managed"), ("state", state)]
                ),
                Some(count),
                "{state}"
            );
        }

        drains.apply_read(
            DrainSourceKind::Managed,
            Some(&configmap(&[
                ("good", entry_yaml("{clusters: [c1]}", None, None)),
                ("bad", "reason: r".to_owned()),
            ])),
        );
        assert!(
            !changes.has_changed().unwrap(),
            "an identical read publishes nothing"
        );
    }

    // D-SG-23 (SRD MDL-07, UC-3): the timer re-evaluates at the next endsAt: subscribers are
    // notified and the entry no longer applies.
    #[tokio::test]
    async fn the_timer_reevaluates_at_the_next_ends_at() {
        let metrics = StargateMetrics::new().unwrap();
        let drains = enabled(Duration::from_secs(300), Some(metrics.clone()));
        let ends_at = unix_now_ms() + 300;
        drains.apply_read(
            DrainSourceKind::BreakGlass,
            Some(&configmap(&[(
                "short",
                entry_yaml("{clusters: [c1]}", None, Some(ends_at)),
            )])),
        );
        let shutdown = CancellationToken::new();
        let timer = tokio::spawn(run_expiry_timer(drains.clone(), shutdown.clone()));
        let mut changes = drains.subscribe();
        changes.borrow_and_update();
        let models = std::collections::BTreeSet::new();
        let pool = PoolAttributes {
            pool_id: "c1/ns/sa",
            cluster_id: "c1",
            region: "r",
            routing_key: None,
            models: &models,
        };
        let evaluate = || {
            drains
                .snapshot()
                .evaluate(&pool, &mut FirstMatched::new(), unix_now_ms())
        };
        assert!(evaluate().is_some());
        tokio::time::timeout(Duration::from_secs(3), changes.changed())
            .await
            .expect("re-evaluated at endsAt")
            .unwrap();
        assert!(unix_now_ms() >= ends_at);
        assert_eq!(evaluate(), None);
        assert_eq!(
            gauge(
                &metrics,
                "l2_drain_entries",
                &[("source", "breakglass"), ("state", "expired")]
            ),
            Some(1.0)
        );
        shutdown.cancel();
        timer.await.unwrap();
    }

    // D-SG-23 (SRD RES-12): past the startup bound, the alert gauge is set; it clears on sync.
    #[tokio::test(start_paused = true)]
    async fn the_sync_alert_fires_after_its_bound_and_clears_on_sync() {
        let metrics = StargateMetrics::new().unwrap();
        let drains = enabled(Duration::from_secs(300), Some(metrics.clone()));
        let shutdown = CancellationToken::new();
        let alert = tokio::spawn(run_sync_alert(
            drains.clone(),
            Duration::from_secs(60),
            Some(metrics.clone()),
            shutdown.clone(),
        ));
        tokio::time::sleep(Duration::from_secs(59)).await;
        assert_eq!(gauge(&metrics, "l2_drain_sync_overdue", &[]), Some(0.0));
        tokio::time::sleep(Duration::from_secs(2)).await;
        assert_eq!(gauge(&metrics, "l2_drain_sync_overdue", &[]), Some(1.0));
        drains.apply_read(DrainSourceKind::Managed, None);
        drains.apply_read(DrainSourceKind::BreakGlass, None);
        alert.await.unwrap();
        assert_eq!(gauge(&metrics, "l2_drain_sync_overdue", &[]), Some(0.0));
    }

    // D-SG-23 (SRD RES-12): the readiness and request gate opens only after an evaluation that
    // started once both sources were read: by then a pool that connected before the sync is
    // already drained. One source read is not enough, and with drains off the gate is open.
    #[tokio::test]
    async fn enforced_only_once_the_synced_set_drains_every_pool() {
        use crate::routing_state::{MemberAdmission, MemberAnnouncement, StargateState};

        assert!(Drains::disabled().is_enforced());
        let drains = enabled(Duration::from_secs(300), None);
        let state = Arc::new(StargateState::new().with_drains(drains.clone()));
        let admitted = state
            .pools()
            .admit(
                MemberAdmission {
                    pool_id: "c1/ns/pool",
                    replica_id: "r1",
                    incarnation: 1,
                    routing_key: None,
                    declaration_generation: None,
                },
                |_| false,
            )
            .unwrap();
        state.pools().announce(
            &admitted.member,
            MemberAnnouncement {
                models: ["m".to_owned()].into(),
                cluster_id: "c1".to_owned(),
                region: "r".to_owned(),
                ..MemberAnnouncement::default()
            },
        );
        assert_eq!(*admitted.drain.borrow(), None, "connected while unsynced");
        let shutdown = CancellationToken::new();
        let evaluator = tokio::spawn(run_drain_evaluator(state.clone(), shutdown.clone()));
        drains.apply_read(
            DrainSourceKind::Managed,
            Some(&configmap(&[(
                "c1",
                entry_yaml("{clusters: [c1]}", Some(unix_now_ms() + 60_000), None),
            )])),
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert!(!drains.is_enforced(), "one source read");
        // The last read does not change the set: the sync alone wakes the evaluator.
        drains.apply_read(DrainSourceKind::BreakGlass, None);
        tokio::time::timeout(Duration::from_secs(3), drains.enforced().cancelled())
            .await
            .expect("enforced");
        assert!(
            admitted.drain.borrow().is_some(),
            "the pool that connected before the sync drains before the gate opens"
        );
        shutdown.cancel();
        evaluator.await.unwrap();
    }

    // D-SG-23 (SRD RES-12): a feed read stands for a complete ConfigMap read.
    #[tokio::test]
    async fn a_feed_applies_reads_and_syncs() {
        let drains = enabled(Duration::from_secs(300), None);
        let feed = DrainFeed::new();
        let shutdown = CancellationToken::new();
        let tasks: Vec<_> = DrainSourceKind::ALL
            .into_iter()
            .map(|source| {
                tokio::spawn(watch::run_feed(
                    feed.clone(),
                    source,
                    drains.clone(),
                    shutdown.clone(),
                ))
            })
            .collect();
        feed.publish(
            DrainSourceKind::Managed,
            Some(configmap(&[(
                "a",
                entry_yaml("{regions: [r]}", None, None),
            )])),
        );
        feed.publish(DrainSourceKind::BreakGlass, None);
        tokio::time::timeout(Duration::from_secs(3), drains.synced().cancelled())
            .await
            .expect("synced");
        assert_eq!(drains.snapshot().entries.len(), 1);
        shutdown.cancel();
        for task in tasks {
            task.await.unwrap();
        }
    }

    // D-SEC-06 (SRD PSA-04, PSA-12): applied drains and break-glass changes reach the audit
    // sink; a source's first read is the baseline, not an edit.
    #[tokio::test]
    async fn applied_drains_and_break_glass_changes_are_audited() {
        use crate::audit::{AuditConfig, AuditEmitter, CloudEvent};

        let (audit, mut queue) = AuditEmitter::with_test_queue(
            &AuditConfig {
                source: "/l2/stargate/r1/sg-0".to_owned(),
                ..AuditConfig::default()
            },
            None,
        );
        let drains = enabled_with_audit(Duration::from_secs(300), audit);
        let ends_at = unix_now_ms() + 3_600_000;
        let mut drain_events = || {
            let mut events: Vec<CloudEvent> = Vec::new();
            while let Ok(event) = queue.try_recv() {
                events.push(event);
            }
            events
                .into_iter()
                .map(|event| (event.event_type, event.subject, event.data))
                .collect::<Vec<_>>()
        };

        drains.apply_read(
            DrainSourceKind::Managed,
            Some(&configmap(&[(
                "upgrade",
                entry_yaml("{clusters: [c1]}", None, None),
            )])),
        );
        drains.apply_read(
            DrainSourceKind::BreakGlass,
            Some(&configmap(&[(
                "bg1",
                entry_yaml("{regions: [r1]}", None, Some(ends_at)),
            )])),
        );
        let events = drain_events();
        let kinds: Vec<(&str, &str)> = events
            .iter()
            .map(|(kind, subject, _)| (*kind, subject.as_str()))
            .collect();
        assert_eq!(
            kinds,
            [
                ("com.nvidia.l2.stargate.drain.applied", "managed/upgrade"),
                ("com.nvidia.l2.stargate.drain.applied", "breakglass/bg1"),
            ],
            "the first reads apply both entries and are not break-glass edits"
        );
        let applied = &events[0].2;
        assert_eq!(applied["source"], "managed");
        assert_eq!(applied["drain"], "upgrade");
        assert_eq!(applied["reason"], "test drain");
        assert_eq!(applied["selector"], serde_json::json!({"clusters": ["c1"]}));
        assert_eq!(applied["deadline"], serde_json::Value::Null);
        assert!(applied["setVersion"].as_u64().is_some());

        // An edit (bg1's reason), an addition and an invalid addition to the break-glass set.
        let edited = entry_yaml("{regions: [r1]}", None, Some(ends_at))
            .replace("test drain", "INC-42 widen");
        drains.apply_read(
            DrainSourceKind::BreakGlass,
            Some(&configmap(&[
                ("bg1", edited),
                ("bg2", entry_yaml("{clusters: [c2]}", None, Some(ends_at))),
                ("bad", "select: {}\n".to_owned()),
            ])),
        );
        let events = drain_events();
        let find = |kind: &str, subject: &str| {
            events
                .iter()
                .find(|(event_kind, event_subject, _)| {
                    *event_kind == kind && event_subject == subject
                })
                .map(|(_, _, data)| data.clone())
                .unwrap_or_else(|| panic!("no {kind} for {subject}: {events:?}"))
        };
        let edit = "com.nvidia.l2.stargate.drain.breakglass_edited";
        assert_eq!(find(edit, "breakglass/bg1")["action"], "modified");
        let added = find(edit, "breakglass/bg2");
        assert_eq!(added["action"], "added");
        assert_eq!(added["valid"], true);
        assert_eq!(added["configmap"], "l2-drains-breakglass");
        let bad = find(edit, "breakglass/bad");
        assert_eq!(bad["valid"], false);
        assert!(bad["error"].as_str().is_some());
        assert_eq!(
            find("com.nvidia.l2.stargate.drain.changed", "breakglass/bg1")["reason"],
            "INC-42 widen"
        );
        find("com.nvidia.l2.stargate.drain.applied", "breakglass/bg2");
        assert_eq!(events.len(), 5, "{events:?}");

        // A removal from either set is audited.
        drains.apply_read(DrainSourceKind::Managed, Some(&configmap(&[])));
        let events = drain_events();
        assert_eq!(events.len(), 1, "{events:?}");
        assert_eq!(events[0].0, "com.nvidia.l2.stargate.drain.removed");
        assert_eq!(events[0].1, "managed/upgrade");
    }
}
