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

//! The drain table (every entry of both ConfigMaps, as last read) and its published snapshot,
//! the effective drain set.
//!
//! Implements SDD 3.4, D-SG-23 (SRD MDL-07, DSC-11, RES-12, UC-3): the effective set is the
//! union of every entry in force; a pool drains while any in-force entry selects it, with the
//! earliest deadline among them. An entry is in force while its `endsAt` is absent or in the
//! future.
//!
//! Default deadline: an entry without `deadline` gives each pool it selects the default grace
//! ([`PoolControlConfig::DEFAULT_DRAIN_DEADLINE`] unless configured) from the moment this
//! replica first saw that entry select that pool ([`DrainSnapshot::evaluate`], per entry and
//! pool). A pool that an entry starts to select later (a selector edit, a model the pool adds,
//! or a pool that joins) gets its own full grace; a pool the entry stops selecting loses its
//! time, and gets a new grace if it is selected again.
//!
//! Break-glass max-age stays per entry: a break-glass entry's `endsAt` must be at most
//! `--drain-breakglass-max-ms` after this replica first saw a valid value of the entry's key
//! (kept across edits, so an edit cannot extend it).
//!
//! Keep last valid per entry (in the style of `auth::issuer_registry`, per key instead of per
//! file): when a key's new value is invalid, the key's last valid value stays in force and the
//! entry reports `invalid` with the error. A key that never had a valid value applies nothing.
//! Removing a key ends its drain.
//!
//! Design note: both times are per replica (D-SG-23 counts them from "this replica"). A replica
//! that starts later counts its grace and its break-glass window from its own first sight, so
//! for a while replicas can disagree. Entries that need one moment everywhere set `deadline`.
//!
//! Design note: keys over the per-ConfigMap entry cap are invalid and do not keep a last valid
//! value, so the cap bounds the entries in force.
//!
//! [`PoolControlConfig::DEFAULT_DRAIN_DEADLINE`]: crate::tunnel::PoolControlConfig::DEFAULT_DRAIN_DEADLINE

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::hash::{Hash, Hasher};
use std::sync::Arc;
use std::time::Duration;

use super::DrainSourceKind;
use super::entry::{
    DrainEntry, MAX_ENTRIES_PER_CONFIGMAP, PoolAttributes, entry_name, parse_entry,
};

/// One pool's drain from the effective set (D-SG-23).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct EffectiveDrain {
    /// Earliest deadline among the matching entries, Unix milliseconds. At or before now:
    /// continuing turns move on at once (the eject case).
    pub(crate) deadline_unix_ms: u64,
    /// Names of the matching entries, sorted and without duplicates.
    pub(crate) names: Vec<String>,
}

/// Identifies an entry: its source and name.
pub(crate) type EntryKey = (DrainSourceKind, String);

/// When each entry first selected one pool on this replica, Unix milliseconds.
pub(crate) type FirstMatched = HashMap<EntryKey, u64>;

/// An entry's state at a given time, as `/debug/state` and `l2_drain_entries` report it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) enum EntryState {
    InForce,
    Expired,
    /// The latest value is invalid (its last valid value may still apply).
    Invalid,
}

impl EntryState {
    pub(crate) const ALL: [Self; 3] = [Self::InForce, Self::Expired, Self::Invalid];

    pub(crate) fn label(self) -> &'static str {
        match self {
            Self::InForce => "in_force",
            Self::Expired => "expired",
            Self::Invalid => "invalid",
        }
    }
}

/// One key of one drain ConfigMap.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct EntryView {
    pub(crate) source: DrainSourceKind,
    /// The key without `.yaml`; the key itself when it has no `.yaml` suffix (invalid).
    pub(crate) name: String,
    /// When this replica first saw a valid value of the key, Unix milliseconds.
    pub(crate) first_seen_unix_ms: Option<u64>,
    /// Why the latest value is invalid; `None` when it is valid.
    pub(crate) error: Option<String>,
    /// The value in force: the latest valid one (kept while a later value is invalid).
    pub(crate) applied: Option<Arc<DrainEntry>>,
}

impl EntryView {
    /// The entry's state at `now_unix_ms`: `invalid` when its latest value is, else whether its
    /// value is in force.
    pub(crate) fn state(&self, now_unix_ms: u64) -> EntryState {
        match (&self.error, &self.applied) {
            (Some(_), _) | (None, None) => EntryState::Invalid,
            (None, Some(applied)) if applied.in_force(now_unix_ms) => EntryState::InForce,
            (None, Some(_)) => EntryState::Expired,
        }
    }

    /// Whether a value of this entry applies at `now_unix_ms`.
    pub(crate) fn applies(&self, now_unix_ms: u64) -> bool {
        self.applied
            .as_ref()
            .is_some_and(|applied| applied.in_force(now_unix_ms))
    }
}

/// The effective drain set, as published to the pool view (D-SG-23).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct DrainSnapshot {
    /// Every key of both ConfigMaps, managed first, each in key order.
    pub(crate) entries: Vec<EntryView>,
    /// The grace of an entry without a deadline, milliseconds, from its first match of a pool.
    pub(crate) default_deadline_ms: u64,
    /// Rises with every published change of the set; the pool view never applies a set older
    /// than one it applied.
    pub(crate) version: u64,
}

impl DrainSnapshot {
    // D-SG-23 (SRD MDL-07, DSC-11, UC-3): a pool drains while any in-force entry selects it,
    // with the earliest deadline; the pool's own report never enters. An entry without a
    // deadline gives each pool its own grace from the entry's first match of it.
    /// The drain of a pool with `pool`'s attributes at `now_unix_ms`, or `None` when no entry in
    /// force selects it. `first_matched` is the pool's record of when each entry first selected
    /// it: entries that select it now are added at `now_unix_ms` if new, and entries that no
    /// longer do are dropped, so a later match starts a new grace.
    pub(crate) fn evaluate(
        &self,
        pool: &PoolAttributes<'_>,
        first_matched: &mut FirstMatched,
        now_unix_ms: u64,
    ) -> Option<EffectiveDrain> {
        let mut deadline: Option<u64> = None;
        let mut names = BTreeSet::new();
        let mut matched: Vec<EntryKey> = Vec::new();
        for entry in &self.entries {
            let Some(applied) = &entry.applied else {
                continue;
            };
            if !applied.in_force(now_unix_ms) || !applied.selector.matches(pool) {
                continue;
            }
            let key = (entry.source, entry.name.clone());
            let first = *first_matched.entry(key.clone()).or_insert(now_unix_ms);
            matched.push(key);
            let entry_deadline = applied
                .deadline_unix_ms
                .unwrap_or_else(|| first.saturating_add(self.default_deadline_ms));
            deadline = Some(deadline.map_or(entry_deadline, |current| current.min(entry_deadline)));
            names.insert(entry.name.as_str());
        }
        first_matched.retain(|key, _| matched.contains(key));
        deadline.map(|deadline_unix_ms| EffectiveDrain {
            deadline_unix_ms,
            names: names.into_iter().map(str::to_owned).collect(),
        })
    }

    /// The first `endsAt` after `now_unix_ms`, when the effective set changes by itself.
    pub(crate) fn next_end_after(&self, now_unix_ms: u64) -> Option<u64> {
        self.entries
            .iter()
            .filter_map(|entry| entry.applied.as_ref()?.ends_at_unix_ms)
            .filter(|ends_at| *ends_at > now_unix_ms)
            .min()
    }

    /// Entries per source and state at `now_unix_ms`, indexed by
    /// [`DrainSourceKind::index`] and [`EntryState::ALL`] order.
    pub(crate) fn counts(&self, now_unix_ms: u64) -> [[usize; 3]; 2] {
        let mut counts = [[0; 3]; 2];
        for entry in &self.entries {
            let state = entry.state(now_unix_ms);
            let column = EntryState::ALL
                .iter()
                .position(|candidate| *candidate == state)
                .unwrap_or(0);
            counts[entry.source.index()][column] += 1;
        }
        counts
    }
}

struct EntryRecord {
    /// Hash of the last value read; `None` forces a re-read (the key was over the cap).
    value_hash: Option<u64>,
    first_seen_unix_ms: Option<u64>,
    error: Option<String>,
    applied: Option<Arc<DrainEntry>>,
}

/// What one read of a ConfigMap changed; for the audit and warning logs.
#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct ReadOutcome {
    /// Whether the snapshot changes.
    pub(crate) changed: bool,
    /// Entries whose latest value became invalid by this read: name and error.
    pub(crate) invalid: Vec<(String, String)>,
    /// Entries whose key left the ConfigMap.
    pub(crate) removed: Vec<String>,
    /// Entries whose value changed in this read, valid or not: name, and whether the key is new
    /// to this replica (D-SEC-06 audits break-glass edits from this).
    pub(crate) edited: Vec<(String, bool)>,
}

/// Every entry of both ConfigMaps, as last read. See the module docs.
pub(crate) struct DrainTable {
    default_deadline: Duration,
    breakglass_max: Duration,
    sources: [BTreeMap<String, EntryRecord>; 2],
}

impl DrainTable {
    /// An empty table. `default_deadline` is the grace of entries without a deadline, from their
    /// first match of a pool; `breakglass_max` the longest a break-glass entry may last after
    /// first sight.
    pub(crate) fn new(default_deadline: Duration, breakglass_max: Duration) -> Self {
        Self {
            default_deadline,
            breakglass_max,
            sources: [BTreeMap::new(), BTreeMap::new()],
        }
    }

    // D-SG-23 (SRD MDL-07, DSC-11, RES-12): one complete read of a ConfigMap replaces its
    // entries; an invalid value keeps the key's last valid one; a bad entry never stops the
    // rest.
    /// Applies one complete read of `source`'s ConfigMap at `now_unix_ms`: `data` is its data
    /// map, `None` when the ConfigMap does not exist (an empty set).
    pub(crate) fn read(
        &mut self,
        source: DrainSourceKind,
        data: Option<&BTreeMap<String, String>>,
        now_unix_ms: u64,
    ) -> ReadOutcome {
        let empty = BTreeMap::new();
        let data = data.unwrap_or(&empty);
        let breakglass_max = self.breakglass_max;
        let records = &mut self.sources[source.index()];
        let mut outcome = ReadOutcome::default();
        records.retain(|key, _| {
            let kept = data.contains_key(key);
            if !kept {
                outcome.removed.push(display_name(key).to_owned());
            }
            kept
        });
        outcome.changed = !outcome.removed.is_empty();
        for (index, (key, value)) in data.iter().enumerate() {
            let record = records.entry(key.clone()).or_insert_with(|| EntryRecord {
                value_hash: None,
                first_seen_unix_ms: None,
                error: None,
                applied: None,
            });
            let before = (record.error.clone(), record.applied.clone());
            if index >= MAX_ENTRIES_PER_CONFIGMAP {
                record.value_hash = None;
                record.first_seen_unix_ms = None;
                record.applied = None;
                record.error = Some(format!(
                    "the ConfigMap has more than {MAX_ENTRIES_PER_CONFIGMAP} entries; keys \
                     after the first {MAX_ENTRIES_PER_CONFIGMAP} are ignored"
                ));
            } else {
                let hash = value_hash(value);
                if record.value_hash == Some(hash) {
                    continue;
                }
                outcome
                    .edited
                    .push((display_name(key).to_owned(), record.value_hash.is_none()));
                record.value_hash = Some(hash);
                let first_seen = record.first_seen_unix_ms.unwrap_or(now_unix_ms);
                let parsed = entry_name(key)
                    .and_then(|_| parse_entry(value, source, first_seen, breakglass_max));
                match parsed {
                    Ok(entry) => {
                        record.first_seen_unix_ms = Some(first_seen);
                        record.error = None;
                        record.applied = Some(Arc::new(entry));
                    }
                    Err(error) => record.error = Some(error),
                }
            }
            if before != (record.error.clone(), record.applied.clone()) {
                outcome.changed = true;
                if let Some(error) = &record.error
                    && before.0.as_ref() != Some(error)
                {
                    outcome
                        .invalid
                        .push((display_name(key).to_owned(), error.clone()));
                }
            }
        }
        outcome
    }

    /// The effective set as last read.
    pub(crate) fn snapshot(&self) -> DrainSnapshot {
        let entries = DrainSourceKind::ALL
            .iter()
            .flat_map(|source| {
                self.sources[source.index()]
                    .iter()
                    .map(move |(key, record)| EntryView {
                        source: *source,
                        name: display_name(key).to_owned(),
                        first_seen_unix_ms: record.first_seen_unix_ms,
                        error: record.error.clone(),
                        applied: record.applied.clone(),
                    })
            })
            .collect();
        DrainSnapshot {
            entries,
            default_deadline_ms: u64::try_from(self.default_deadline.as_millis())
                .unwrap_or(u64::MAX),
            version: 0,
        }
    }
}

fn display_name(key: &str) -> &str {
    entry_name(key).unwrap_or(key)
}

fn value_hash(value: &str) -> u64 {
    let mut hasher = std::collections::hash_map::DefaultHasher::new();
    value.hash(&mut hasher);
    hasher.finish()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::drains::entry::rfc3339;

    const MINUTE_MS: u64 = 60 * 1000;
    const HOUR_MS: u64 = 60 * MINUTE_MS;
    /// 2026-12-09T00:00:00Z.
    const T0: u64 = 1_796_774_400_000;
    const DEFAULT: Duration = Duration::from_secs(5 * 60);
    const BREAKGLASS_MAX: Duration = Duration::from_secs(4 * 60 * 60);
    const MANAGED: DrainSourceKind = DrainSourceKind::Managed;
    const BREAKGLASS: DrainSourceKind = DrainSourceKind::BreakGlass;

    fn table() -> DrainTable {
        DrainTable::new(DEFAULT, BREAKGLASS_MAX)
    }

    fn data(entries: &[(&str, String)]) -> BTreeMap<String, String> {
        entries
            .iter()
            .map(|(key, value)| ((*key).to_owned(), value.clone()))
            .collect()
    }

    fn entry(select: &str, deadline: Option<u64>, ends_at: Option<u64>) -> String {
        let mut value = format!("reason: test\nselect: {select}\n");
        if let Some(deadline) = deadline {
            value.push_str(&format!("deadline: \"{}\"\n", rfc3339(deadline)));
        }
        if let Some(ends_at) = ends_at {
            value.push_str(&format!("endsAt: \"{}\"\n", rfc3339(ends_at)));
        }
        value
    }

    fn models(names: &[&str]) -> BTreeSet<String> {
        names.iter().map(|name| (*name).to_owned()).collect()
    }

    fn pool<'a>(pool_id: &'a str, models: &'a BTreeSet<String>) -> PoolAttributes<'a> {
        PoolAttributes {
            pool_id,
            cluster_id: pool_id.split('/').next().unwrap_or(""),
            region: "us-west-2",
            routing_key: None,
            models,
        }
    }

    /// `snapshot.evaluate` with a fresh first-match record.
    fn drain_at(
        snapshot: &DrainSnapshot,
        pool: &PoolAttributes<'_>,
        now: u64,
    ) -> Option<EffectiveDrain> {
        snapshot.evaluate(pool, &mut FirstMatched::new(), now)
    }

    // D-SG-23 (SRD MDL-07, UC-3): the effective set is the union of both ConfigMaps; the
    // earliest deadline among the matching entries wins; names are listed once, sorted.
    #[test]
    fn the_earliest_deadline_of_every_matching_entry_wins() {
        let mut table = table();
        table.read(
            MANAGED,
            Some(&data(&[
                (
                    "b-late.yaml",
                    entry("{clusters: [c1]}", Some(T0 + 2 * HOUR_MS), None),
                ),
                (
                    "a-other-cluster.yaml",
                    entry("{clusters: [c2]}", Some(T0 + MINUTE_MS), None),
                ),
            ])),
            T0,
        );
        table.read(
            BREAKGLASS,
            Some(&data(&[(
                "c-early.yaml",
                entry("{models: [m]}", Some(T0 + HOUR_MS), Some(T0 + 3 * HOUR_MS)),
            )])),
            T0,
        );
        let snapshot = table.snapshot();
        let served = models(&["m"]);
        assert_eq!(
            drain_at(&snapshot, &pool("c1/ns/sa", &served), T0),
            Some(EffectiveDrain {
                deadline_unix_ms: T0 + HOUR_MS,
                names: vec!["b-late".to_owned(), "c-early".to_owned()],
            })
        );
        let other = models(&["n"]);
        assert_eq!(
            drain_at(&snapshot, &pool("c1/ns/sa", &other), T0),
            Some(EffectiveDrain {
                deadline_unix_ms: T0 + 2 * HOUR_MS,
                names: vec!["b-late".to_owned()],
            }),
            "the model entry selects only pools serving the model"
        );
        assert_eq!(drain_at(&snapshot, &pool("c3/ns/sa", &other), T0), None);
    }

    // D-SG-23 (SRD MDL-07, UC-3): an entry applies until its endsAt, then no longer; the next
    // endsAt is when the set changes by itself.
    #[test]
    fn an_entry_ends_at_its_ends_at() {
        let mut table = table();
        table.read(
            BREAKGLASS,
            Some(&data(&[
                (
                    "short.yaml",
                    entry("{clusters: [c1]}", Some(T0), Some(T0 + HOUR_MS)),
                ),
                (
                    "long.yaml",
                    entry("{clusters: [c2]}", None, Some(T0 + 2 * HOUR_MS)),
                ),
            ])),
            T0,
        );
        let snapshot = table.snapshot();
        let none = models(&[]);
        let c1 = pool("c1/ns/sa", &none);
        assert!(drain_at(&snapshot, &c1, T0 + HOUR_MS - 1).is_some());
        assert_eq!(drain_at(&snapshot, &c1, T0 + HOUR_MS), None, "ended");
        assert_eq!(snapshot.next_end_after(T0), Some(T0 + HOUR_MS));
        assert_eq!(
            snapshot.next_end_after(T0 + HOUR_MS),
            Some(T0 + 2 * HOUR_MS)
        );
        assert_eq!(snapshot.next_end_after(T0 + 2 * HOUR_MS), None);
        let states = |now| {
            snapshot
                .entries
                .iter()
                .map(|entry| (entry.name.clone(), entry.state(now)))
                .collect::<Vec<_>>()
        };
        assert_eq!(
            states(T0 + HOUR_MS),
            [
                ("long".to_owned(), EntryState::InForce),
                ("short".to_owned(), EntryState::Expired)
            ]
        );
        assert_eq!(snapshot.counts(T0 + HOUR_MS)[BREAKGLASS.index()], [1, 1, 0]);
    }

    // D-SG-23 (SRD MDL-07, UC-3): without a deadline, each pool gets the default grace from the
    // entry's first match of it. A pool selected later (a model it adds, a selector edit) gets
    // its own grace; one the entry stopped selecting gets a new grace when selected again.
    #[test]
    fn the_default_deadline_counts_from_the_first_match_of_each_pool() {
        let mut table = table();
        table.read(
            MANAGED,
            Some(&data(&[("d.yaml", entry("{models: [m1]}", None, None))])),
            T0,
        );
        let snapshot = table.snapshot();
        let with_m1 = models(&["m1", "m2"]);
        let without_m1 = models(&["m2"]);
        let mut p = FirstMatched::new();
        let mut q = FirstMatched::new();
        let deadline = |drain: Option<EffectiveDrain>| drain.map(|drain| drain.deadline_unix_ms);

        let p_attrs = pool("c1/ns/p", &with_m1);
        assert_eq!(
            deadline(snapshot.evaluate(&p_attrs, &mut p, T0)),
            Some(T0 + 5 * MINUTE_MS)
        );
        assert_eq!(
            deadline(snapshot.evaluate(&p_attrs, &mut p, T0 + 10 * MINUTE_MS)),
            Some(T0 + 5 * MINUTE_MS),
            "the first match stays"
        );

        let q_before = pool("c1/ns/q", &without_m1);
        assert_eq!(snapshot.evaluate(&q_before, &mut q, T0), None);
        let q_after = pool("c1/ns/q", &with_m1);
        assert_eq!(
            deadline(snapshot.evaluate(&q_after, &mut q, T0 + HOUR_MS)),
            Some(T0 + HOUR_MS + 5 * MINUTE_MS),
            "a pool that adds the model an hour later gets its own grace"
        );

        let p_without = pool("c1/ns/p", &without_m1);
        assert_eq!(snapshot.evaluate(&p_without, &mut p, T0 + HOUR_MS), None);
        assert!(p.is_empty(), "no longer selected: its time is dropped");
        assert_eq!(
            deadline(snapshot.evaluate(&p_attrs, &mut p, T0 + 2 * HOUR_MS)),
            Some(T0 + 2 * HOUR_MS + 5 * MINUTE_MS),
            "selected again: a new grace"
        );

        // An explicit deadline is the same for every pool, whenever it is selected.
        table.read(
            MANAGED,
            Some(&data(&[(
                "d.yaml",
                entry("{models: [m1]}", Some(T0), None),
            )])),
            T0 + 3 * HOUR_MS,
        );
        let snapshot = table.snapshot();
        assert_eq!(
            deadline(snapshot.evaluate(&q_after, &mut FirstMatched::new(), T0 + 3 * HOUR_MS)),
            Some(T0)
        );
    }

    // D-SG-23 (SRD MDL-07, DSC-11, RES-12): an invalid value keeps the key's last valid one and
    // reports invalid; a key without a valid value applies nothing; the other entries apply.
    #[test]
    fn an_invalid_value_keeps_the_last_valid_one() {
        let mut table = table();
        let none = models(&[]);
        let c1 = pool("c1/ns/sa", &none);
        let valid = entry("{clusters: [c1]}", Some(T0 + HOUR_MS), None);
        let outcome = table.read(
            MANAGED,
            Some(&data(&[
                ("good.yaml", valid.clone()),
                ("bad.yaml", "reason: r\n".to_owned()),
                ("no-suffix", valid.clone()),
            ])),
            T0,
        );
        assert!(outcome.changed);
        let mut invalid: Vec<&str> = outcome
            .invalid
            .iter()
            .map(|(name, _)| name.as_str())
            .collect();
        invalid.sort_unstable();
        assert_eq!(invalid, ["bad", "no-suffix"]);
        let snapshot = table.snapshot();
        assert_eq!(
            drain_at(&snapshot, &c1, T0).map(|drain| drain.names),
            Some(vec!["good".to_owned()])
        );
        assert_eq!(snapshot.counts(T0)[MANAGED.index()], [1, 0, 2]);

        let outcome = table.read(
            MANAGED,
            Some(&data(&[("good.yaml", "reason: [broken".to_owned())])),
            T0 + MINUTE_MS,
        );
        assert_eq!(outcome.invalid.len(), 1);
        assert_eq!(outcome.removed.len(), 2);
        let snapshot = table.snapshot();
        let good = &snapshot.entries[0];
        assert_eq!(good.state(T0), EntryState::Invalid);
        assert!(good.applies(T0), "its last valid value still applies");
        assert!(good.error.as_deref().unwrap().contains("not a drain entry"));
        assert_eq!(
            drain_at(&snapshot, &c1, T0).map(|drain| drain.deadline_unix_ms),
            Some(T0 + HOUR_MS),
            "the last valid value still applies"
        );

        let outcome = table.read(
            MANAGED,
            Some(&data(&[("good.yaml", "reason: [broken".to_owned())])),
            T0 + 2 * MINUTE_MS,
        );
        assert_eq!(outcome, ReadOutcome::default(), "an unchanged read");
    }

    // D-SG-23 (SRD MDL-07): break-glass entries end within the maximum after first sight of the
    // entry; an edit cannot push endsAt past it.
    #[test]
    fn break_glass_cannot_be_extended_past_the_maximum() {
        let mut table = table();
        let none = models(&[]);
        let c1 = pool("c1/ns/sa", &none);
        table.read(
            BREAKGLASS,
            Some(&data(&[(
                "bg.yaml",
                entry("{clusters: [c1]}", None, Some(T0 + 3 * HOUR_MS)),
            )])),
            T0,
        );
        let outcome = table.read(
            BREAKGLASS,
            Some(&data(&[(
                "bg.yaml",
                entry("{clusters: [c1]}", None, Some(T0 + 6 * HOUR_MS)),
            )])),
            T0 + 2 * HOUR_MS,
        );
        assert_eq!(outcome.invalid.len(), 1, "{outcome:?}");
        let snapshot = table.snapshot();
        assert!(drain_at(&snapshot, &c1, T0 + 3 * HOUR_MS - 1).is_some());
        assert_eq!(
            drain_at(&snapshot, &c1, T0 + 3 * HOUR_MS),
            None,
            "the kept value ends at its own endsAt"
        );
    }

    // D-SG-23 (SRD MDL-07): at most 1000 entries per ConfigMap; the keys after the cap are
    // invalid and keep nothing.
    #[test]
    fn entries_over_the_cap_are_invalid() {
        let mut table = table();
        let value = entry("{clusters: [c1]}", None, None);
        let over: BTreeMap<String, String> = (0..=MAX_ENTRIES_PER_CONFIGMAP)
            .map(|index| (format!("e{index:04}.yaml"), value.clone()))
            .collect();
        let outcome = table.read(MANAGED, Some(&over), T0);
        assert_eq!(outcome.invalid.len(), 1);
        assert_eq!(outcome.invalid[0].0, "e1000");
        assert_eq!(table.snapshot().counts(T0)[MANAGED.index()], [1000, 0, 1]);

        let mut fewer = over.clone();
        fewer.remove("e0000.yaml");
        table.read(MANAGED, Some(&fewer), T0);
        assert_eq!(
            table.snapshot().counts(T0)[MANAGED.index()],
            [1000, 0, 0],
            "a key back under the cap is read again"
        );
    }

    // D-SG-23 (SRD RES-12): a missing ConfigMap is an empty set.
    #[test]
    fn a_missing_configmap_is_an_empty_set() {
        let mut table = table();
        table.read(
            MANAGED,
            Some(&data(&[("d.yaml", entry("{clusters: [c1]}", None, None))])),
            T0,
        );
        let outcome = table.read(MANAGED, None, T0);
        assert_eq!(outcome.removed, ["d"]);
        assert!(table.snapshot().entries.is_empty());
    }
}
