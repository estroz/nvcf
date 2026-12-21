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

//! One drain entry: its ConfigMap key, its YAML value, validation and the selector.
//!
//! Implements the entry format of SDD 3.4, D-SG-23 (SRD MDL-07, DSC-11, UC-3), as written by
//! the drain source of SDD 5, D-DEP-17 (documented only; the POC has no GitOps pipeline):
//!
//! ```yaml
//! # key: <name>.yaml
//! reason: "driver upgrade on cluster-a, INC-1234"   # required, non-empty
//! select:                                           # required, at least one field non-empty
//!   pools: ["<cluster>/<namespace>/<service-account>"]
//!   clusters: ["<cluster id>"]
//!   regions: ["us-west-2"]
//!   models: ["meta/llama-3.1-8b-instruct"]
//!   routingKeys: ["<routing key>"]
//! deadline: "2026-12-09T10:00:00Z"   # optional; at or before now: immediate (eject)
//! endsAt: "2026-12-09T18:00:00Z"     # optional; required for break-glass entries
//! ```
//!
//! Within a selector field values are ORed; every field that is set must match (AND). A
//! `models` selector matches a pool serving any listed model and drains the whole pool.
//!
//! Caps (anything over a cap makes the entry invalid): 16 KiB per value
//! ([`MAX_ENTRY_VALUE_BYTES`]), 256 values per selector field ([`MAX_SELECTOR_VALUES`]); the
//! 1000 entries per ConfigMap ([`MAX_ENTRIES_PER_CONFIGMAP`]) are enforced by the drain table.
//!
//! Design note: unknown fields make an entry invalid (`deny_unknown_fields`), so a misspelt
//! `endsAt` or `deadline` raises the invalid-entry alert instead of silently draining with
//! the default deadline or without an end. A newer entry format therefore needs every
//! Stargate replica upgraded before entries use it.
//!
//! Design note: in `routingKeys` the empty string selects unscoped pools (no routing key), as
//! in the issuer registry's `routing_keys`. Every other selector value must be non-empty, a
//! pool ID must have its three `/`-separated parts and a cluster ID has no `/`, so a typo is
//! reported rather than selecting nothing.
//!
//! Times are RFC 3339 with an offset (`Z` or `+hh:mm`), parsed by jiff (re-exported by
//! `k8s-openapi`), and kept as Unix milliseconds; a time before the epoch counts as 0.

use std::collections::BTreeSet;
use std::time::Duration;

use k8s_openapi::jiff::Timestamp;
use serde::Deserialize;

use super::DrainSourceKind;

/// Every data key of a drain ConfigMap is `<name>.yaml`.
pub(crate) const ENTRY_KEY_SUFFIX: &str = ".yaml";
/// Most entries one ConfigMap may hold; keys after the first this many, in key order, are
/// invalid.
pub(crate) const MAX_ENTRIES_PER_CONFIGMAP: usize = 1000;
/// Largest entry value, in bytes.
pub(crate) const MAX_ENTRY_VALUE_BYTES: usize = 16 * 1024;
/// Most values in one selector field.
pub(crate) const MAX_SELECTOR_VALUES: usize = 256;

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct EntryDocument {
    reason: Option<String>,
    select: Option<SelectorDocument>,
    deadline: Option<String>,
    ends_at: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct SelectorDocument {
    pools: Option<Vec<String>>,
    clusters: Option<Vec<String>>,
    regions: Option<Vec<String>>,
    models: Option<Vec<String>>,
    routing_keys: Option<Vec<String>>,
}

/// The attributes of one pool (as one member sees it) that drain selectors match.
#[derive(Clone, Copy, Debug)]
pub(crate) struct PoolAttributes<'a> {
    /// Authenticated pool ID, `<cluster>/<namespace>/<service account>` (D-SEC-05).
    pub(crate) pool_id: &'a str,
    /// `PoolIdentity::cluster_id`.
    pub(crate) cluster_id: &'a str,
    /// `PoolPrincipal::region`, from the issuer registry.
    pub(crate) region: &'a str,
    /// The routing key the connection is bound to; `None` is unscoped.
    pub(crate) routing_key: Option<&'a str>,
    /// The models the member announced and the namespace declares (D-SEC-07).
    pub(crate) models: &'a BTreeSet<String>,
}

/// Which pools an entry drains. An empty field is not set; at least one field is set.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct DrainSelector {
    pub(crate) pools: BTreeSet<String>,
    pub(crate) clusters: BTreeSet<String>,
    pub(crate) regions: BTreeSet<String>,
    pub(crate) models: BTreeSet<String>,
    /// `""` selects unscoped pools.
    pub(crate) routing_keys: BTreeSet<String>,
}

impl DrainSelector {
    // D-SEC-06 (SRD PSA-04, PSA-12): what an audited drain selected.
    /// The selector as audit event data: each set field as a list, unset fields left out.
    pub(crate) fn audit_json(&self) -> serde_json::Value {
        let mut fields = serde_json::Map::new();
        for (name, values) in [
            ("pools", &self.pools),
            ("clusters", &self.clusters),
            ("regions", &self.regions),
            ("models", &self.models),
            ("routingKeys", &self.routing_keys),
        ] {
            if !values.is_empty() {
                fields.insert(name.to_owned(), serde_json::json!(values));
            }
        }
        serde_json::Value::Object(fields)
    }

    // D-SG-23 (SRD MDL-07, UC-3): values ORed within a field, set fields ANDed; a model match
    // drains the whole pool.
    /// Whether this selector selects `pool`.
    pub(crate) fn matches(&self, pool: &PoolAttributes<'_>) -> bool {
        let field =
            |values: &BTreeSet<String>, value: &str| values.is_empty() || values.contains(value);
        field(&self.pools, pool.pool_id)
            && field(&self.clusters, pool.cluster_id)
            && field(&self.regions, pool.region)
            && field(&self.routing_keys, pool.routing_key.unwrap_or(""))
            && (self.models.is_empty()
                || pool.models.iter().any(|model| self.models.contains(model)))
    }

    fn is_empty(&self) -> bool {
        self.pools.is_empty()
            && self.clusters.is_empty()
            && self.regions.is_empty()
            && self.models.is_empty()
            && self.routing_keys.is_empty()
    }
}

/// A valid drain entry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct DrainEntry {
    /// Why, usually with a ticket; logged when the entry applies and ends.
    pub(crate) reason: String,
    pub(crate) selector: DrainSelector,
    /// Explicit deadline, Unix milliseconds; `None`: each pool the entry selects gets the default
    /// grace from the entry's first match of it on this replica.
    pub(crate) deadline_unix_ms: Option<u64>,
    /// When the entry stops applying, Unix milliseconds; `None`: until it is removed.
    pub(crate) ends_at_unix_ms: Option<u64>,
}

impl DrainEntry {
    /// Whether the entry applies at `now_unix_ms`: no `endsAt`, or `endsAt` still ahead.
    pub(crate) fn in_force(&self, now_unix_ms: u64) -> bool {
        self.ends_at_unix_ms
            .is_none_or(|ends_at| now_unix_ms < ends_at)
    }
}

/// The entry name of a ConfigMap data key: the key without `.yaml`.
pub(crate) fn entry_name(key: &str) -> Result<&str, String> {
    match key.strip_suffix(ENTRY_KEY_SUFFIX) {
        Some(name) if !name.is_empty() => Ok(name),
        _ => Err(format!(
            "key {key:?} is not <name>{ENTRY_KEY_SUFFIX}: each key of a drain ConfigMap is one \
             drain"
        )),
    }
}

// D-SG-23 (SRD MDL-07, DSC-11, UC-3): validate one entry; break-glass entries end within
// `breakglass_max` of first sight.
/// Parses and validates the value of one entry of `source`.
///
/// `first_seen_unix_ms` is when this replica first saw a valid value under the entry's key (or
/// now, for a key without one): a break-glass entry's `endsAt` must be at most
/// `breakglass_max` after it. Errors are one line, for logs and `/debug/state`.
pub(crate) fn parse_entry(
    value: &str,
    source: DrainSourceKind,
    first_seen_unix_ms: u64,
    breakglass_max: Duration,
) -> Result<DrainEntry, String> {
    if value.len() > MAX_ENTRY_VALUE_BYTES {
        return Err(format!(
            "value is {} bytes, over the {} byte cap",
            value.len(),
            MAX_ENTRY_VALUE_BYTES
        ));
    }
    let document: EntryDocument =
        serde_yaml_ng::from_str(value).map_err(|error| format!("not a drain entry: {error}"))?;
    let reason = document.reason.unwrap_or_default();
    if reason.trim().is_empty() {
        return Err("reason is required".to_string());
    }
    let selector = selector(document.select.unwrap_or_default())?;
    let deadline_unix_ms = document
        .deadline
        .as_deref()
        .map(|text| unix_ms("deadline", text))
        .transpose()?;
    let ends_at_unix_ms = document
        .ends_at
        .as_deref()
        .map(|text| unix_ms("endsAt", text))
        .transpose()?;
    if source == DrainSourceKind::BreakGlass {
        let latest = first_seen_unix_ms
            .saturating_add(u64::try_from(breakglass_max.as_millis()).unwrap_or(u64::MAX));
        match ends_at_unix_ms {
            None => return Err("break-glass entries need endsAt".to_string()),
            Some(ends_at) if ends_at > latest => {
                return Err(format!(
                    "break-glass endsAt is more than {} ms after this replica first saw the \
                     entry",
                    breakglass_max.as_millis()
                ));
            }
            Some(_) => {}
        }
    }
    Ok(DrainEntry {
        reason,
        selector,
        deadline_unix_ms,
        ends_at_unix_ms,
    })
}

fn selector(document: SelectorDocument) -> Result<DrainSelector, String> {
    let selector = DrainSelector {
        pools: field("pools", document.pools, |value| {
            let parts: Vec<&str> = value.split('/').collect();
            parts.len() == 3 && parts.iter().all(|part| !part.is_empty())
        })?,
        clusters: field("clusters", document.clusters, |value| {
            !value.is_empty() && !value.contains('/')
        })?,
        regions: field("regions", document.regions, |value| !value.is_empty())?,
        models: field("models", document.models, |value| !value.is_empty())?,
        routing_keys: field("routingKeys", document.routing_keys, |_| true)?,
    };
    if selector.is_empty() {
        return Err("select needs at least one non-empty field".to_string());
    }
    Ok(selector)
}

fn field(
    name: &str,
    values: Option<Vec<String>>,
    valid: impl Fn(&str) -> bool,
) -> Result<BTreeSet<String>, String> {
    let values = values.unwrap_or_default();
    if values.len() > MAX_SELECTOR_VALUES {
        return Err(format!(
            "select.{name} has {} values, over the cap of {MAX_SELECTOR_VALUES}",
            values.len()
        ));
    }
    if let Some(bad) = values.iter().find(|value| !valid(value)) {
        return Err(format!("select.{name} has an invalid value {bad:?}"));
    }
    Ok(values.into_iter().collect())
}

fn unix_ms(field: &str, text: &str) -> Result<u64, String> {
    let timestamp: Timestamp = text
        .trim()
        .parse()
        .map_err(|error| format!("{field} is not an RFC 3339 time: {error}"))?;
    Ok(u64::try_from(timestamp.as_millisecond()).unwrap_or(0))
}

/// `unix_ms` as RFC 3339 in UTC, for logs and `/debug/state`.
pub(crate) fn rfc3339(unix_ms: u64) -> String {
    i64::try_from(unix_ms)
        .ok()
        .and_then(|millis| Timestamp::from_millisecond(millis).ok())
        .map_or_else(|| unix_ms.to_string(), |timestamp| timestamp.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    const HOUR_MS: u64 = 60 * 60 * 1000;
    /// 2026-12-09T00:00:00Z.
    const FIRST_SEEN: u64 = 1_796_774_400_000;
    const BREAKGLASS_MAX: Duration = Duration::from_secs(4 * 60 * 60);

    fn parse(source: DrainSourceKind, value: &str) -> Result<DrainEntry, String> {
        parse_entry(value, source, FIRST_SEEN, BREAKGLASS_MAX)
    }

    fn managed(value: &str) -> Result<DrainEntry, String> {
        parse(DrainSourceKind::Managed, value)
    }

    fn error(result: Result<DrainEntry, String>) -> String {
        result.expect_err("invalid entry")
    }

    #[test]
    fn rfc3339_round_trips() {
        assert_eq!(rfc3339(FIRST_SEEN), "2026-12-09T00:00:00Z");
        assert_eq!(
            unix_ms("deadline", "2026-12-09T00:00:00Z"),
            Ok(FIRST_SEEN),
            "the helper's own output parses back"
        );
    }

    // D-SG-23 (SRD MDL-07, UC-3): a full entry parses with every selector field, both times
    // (any offset) and a multi-line reason.
    #[test]
    fn a_full_entry_parses() {
        let entry = managed(
            r#"
reason: "driver upgrade on cluster-a, INC-1234"
select:
  pools: ["c1/team-a/pool"]
  clusters: [c1, c2]
  regions: [us-west-2]
  models: ["meta/llama-3.1-8b-instruct"]
  routingKeys: ["tenant-a", ""]
deadline: "2026-12-09T10:00:00Z"
endsAt: 2026-12-09T20:00:00+02:00
"#,
        )
        .expect("valid entry");
        assert_eq!(entry.reason, "driver upgrade on cluster-a, INC-1234");
        assert_eq!(
            entry.selector.clusters,
            BTreeSet::from(["c1".to_string(), "c2".to_string()])
        );
        assert!(entry.selector.routing_keys.contains(""));
        assert_eq!(entry.deadline_unix_ms, Some(FIRST_SEEN + 10 * HOUR_MS));
        assert_eq!(entry.ends_at_unix_ms, Some(FIRST_SEEN + 18 * HOUR_MS));

        let minimal = managed("reason: r\nselect: {regions: [eu]}\n").expect("minimal entry");
        assert_eq!(minimal.deadline_unix_ms, None);
        assert_eq!(minimal.ends_at_unix_ms, None);
        assert!(minimal.selector.pools.is_empty());
    }

    // D-SG-23 (SRD MDL-07, DSC-11): every invalid shape is refused with its reason.
    #[test]
    fn invalid_entries_are_refused_with_a_reason() {
        for (value, expected) in [
            ("select: {regions: [eu]}", "reason is required"),
            (
                "reason: '  '\nselect: {regions: [eu]}",
                "reason is required",
            ),
            ("reason: r", "select needs at least one non-empty field"),
            (
                "reason: r\nselect: {pools: [], models: null}",
                "select needs at least one non-empty field",
            ),
            ("reason: r\nselect: {regions: ['']}", "select.regions"),
            ("reason: r\nselect: {models: ['']}", "select.models"),
            ("reason: r\nselect: {pools: [c1/ns]}", "select.pools"),
            ("reason: r\nselect: {pools: [c1//sa]}", "select.pools"),
            ("reason: r\nselect: {clusters: [c1/ns]}", "select.clusters"),
            ("reason: r\nselect: {region: [eu]}", "not a drain entry"),
            (
                "reason: r\nselect: {regions: [eu]}\nendAt: x",
                "not a drain entry",
            ),
            ("reason: r\nselect: {regions: eu}", "not a drain entry"),
            ("- a list", "not a drain entry"),
            (
                "reason: r\nselect: {regions: [eu]}\ndeadline: tomorrow",
                "deadline is not an RFC 3339 time",
            ),
            (
                "reason: r\nselect: {regions: [eu]}\ndeadline: 2026-12-09T10:00:00",
                "deadline is not an RFC 3339 time",
            ),
            (
                "reason: r\nselect: {regions: [eu]}\nendsAt: 1796774400000",
                "endsAt is not an RFC 3339 time",
            ),
        ] {
            let error = error(managed(value));
            assert!(error.contains(expected), "{value:?}: {error}");
        }
    }

    // D-SG-23 (SRD MDL-07): the caps, at and over each.
    #[test]
    fn caps_make_an_entry_invalid() {
        let values = |count: usize| {
            (0..count)
                .map(|index| format!("m{index}"))
                .collect::<Vec<_>>()
                .join(", ")
        };
        managed(&format!(
            "reason: r\nselect: {{models: [{}]}}",
            values(MAX_SELECTOR_VALUES)
        ))
        .expect("at the selector cap");
        let over = error(managed(&format!(
            "reason: r\nselect: {{models: [{}]}}",
            values(MAX_SELECTOR_VALUES + 1)
        )));
        assert!(over.contains("over the cap of 256"), "{over}");

        let base = "reason: r\nselect: {regions: [eu]}\n";
        let padded = |len: usize| format!("{base}#{}", "x".repeat(len - base.len() - 1));
        managed(&padded(MAX_ENTRY_VALUE_BYTES)).expect("at the size cap");
        let over = error(managed(&padded(MAX_ENTRY_VALUE_BYTES + 1)));
        assert!(over.contains("over the 16384 byte cap"), "{over}");
    }

    // D-SG-23 (SRD MDL-07, RES-12): break-glass entries need endsAt at most the maximum after
    // first sight; managed entries need neither.
    #[test]
    fn break_glass_entries_end_within_the_maximum() {
        let value = |ends_at: Option<u64>| {
            let mut value = "reason: r\nselect: {clusters: [c1]}\n".to_string();
            if let Some(ends_at) = ends_at {
                value.push_str(&format!("endsAt: \"{}\"\n", rfc3339(ends_at)));
            }
            value
        };
        let breakglass = |ends_at| parse(DrainSourceKind::BreakGlass, &value(ends_at));
        assert!(error(breakglass(None)).contains("break-glass entries need endsAt"));
        breakglass(Some(FIRST_SEEN + 4 * HOUR_MS)).expect("exactly the maximum");
        breakglass(Some(FIRST_SEEN - HOUR_MS)).expect("already ended is valid (expired)");
        let over = error(breakglass(Some(FIRST_SEEN + 4 * HOUR_MS + 1000)));
        assert!(over.contains("more than 14400000 ms"), "{over}");
        managed(&value(None)).expect("managed entries need no endsAt");
        managed(&value(Some(FIRST_SEEN + 48 * HOUR_MS))).expect("nor a bounded one");
    }

    #[test]
    fn keys_name_entries() {
        assert_eq!(
            entry_name("cluster-a-upgrade.yaml"),
            Ok("cluster-a-upgrade")
        );
        for key in ["cluster-a-upgrade", ".yaml", "a.yml", "a.yaml.bak"] {
            assert!(entry_name(key).is_err(), "{key}");
        }
    }

    // D-SG-23 (SRD MDL-07, UC-3): selector semantics. Values OR within a field, set fields
    // AND; a pool serving any listed model matches; `""` selects unscoped pools.
    #[test]
    fn selectors_or_within_a_field_and_across_fields() {
        let models = BTreeSet::from(["m1".to_string(), "m2".to_string()]);
        let pool = PoolAttributes {
            pool_id: "c1/team-a/pool",
            cluster_id: "c1",
            region: "us-west-2",
            routing_key: Some("tenant-a"),
            models: &models,
        };
        let unscoped = PoolAttributes {
            routing_key: None,
            ..pool
        };
        let set = |values: &[&str]| values.iter().map(|value| value.to_string()).collect();
        let select = |build: &dyn Fn(&mut DrainSelector)| {
            let mut selector = DrainSelector::default();
            build(&mut selector);
            selector
        };
        let cases: Vec<(&str, DrainSelector, bool, bool)> = vec![
            (
                "pool ID",
                select(&|s| s.pools = set(&["c1/team-a/pool"])),
                true,
                true,
            ),
            (
                "other pool ID",
                select(&|s| s.pools = set(&["c1/team-b/pool"])),
                false,
                false,
            ),
            (
                "cluster OR",
                select(&|s| s.clusters = set(&["c9", "c1"])),
                true,
                true,
            ),
            (
                "region",
                select(&|s| s.regions = set(&["us-east-1"])),
                false,
                false,
            ),
            (
                "any served model",
                select(&|s| s.models = set(&["m2", "m9"])),
                true,
                true,
            ),
            (
                "unserved model",
                select(&|s| s.models = set(&["m9"])),
                false,
                false,
            ),
            (
                "routing key",
                select(&|s| s.routing_keys = set(&["tenant-a"])),
                true,
                false,
            ),
            (
                "unscoped",
                select(&|s| s.routing_keys = set(&[""])),
                false,
                true,
            ),
            (
                "cluster AND model",
                select(&|s| {
                    s.clusters = set(&["c1"]);
                    s.models = set(&["m1"]);
                }),
                true,
                true,
            ),
            (
                "cluster AND other region",
                select(&|s| {
                    s.clusters = set(&["c1"]);
                    s.regions = set(&["eu"]);
                }),
                false,
                false,
            ),
            (
                "every field",
                select(&|s| {
                    s.pools = set(&["c1/team-a/pool"]);
                    s.clusters = set(&["c1"]);
                    s.regions = set(&["us-west-2"]);
                    s.models = set(&["m1"]);
                    s.routing_keys = set(&["tenant-a", ""]);
                }),
                true,
                true,
            ),
        ];
        for (name, selector, scoped_matches, unscoped_matches) in cases {
            assert_eq!(selector.matches(&pool), scoped_matches, "{name}, scoped");
            assert_eq!(
                selector.matches(&unscoped),
                unscoped_matches,
                "{name}, unscoped"
            );
        }
        let no_models = BTreeSet::new();
        let silent = PoolAttributes {
            models: &no_models,
            ..pool
        };
        assert!(
            !select(&|s| s.models = set(&["m1"])).matches(&silent),
            "a pool that announced no model serves none"
        );
    }
}
