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

//! The pool path's membership and withdrawal metrics: what each Stargate replica makes of this
//! replica, and whether and why the pool is withdrawn on it, in the shape the Dynamo frontend
//! exports (`dynamo_frontend_l2_*`, ai-dynamo/dynamo `lib/frontend/llm/src/l2/metrics.rs`), so
//! an operator reads both pool proxies alike.
//!
//! Implements:
//!
//! - SDD 3.5, D-PXY-05 (SRD PXY-08, MDL-02): membership per Stargate replica stays visible
//!   although readiness stops following it after the first join.
//! - SDD 5, D-DEP-12 (SRD MDL-16, MDL-02, OBS-11): why a Stargate replica does not count this
//!   replica a member, as one of pool-link's bounded refusal codes (`control::REFUSAL_CODES`).
//! - SDD 3.6, D-PRL-02 (SRD PRL-02, DSC-07): the withdrawal and its cause and generation, read
//!   together from `RelayRole::withdrawal`.
//!
//! | Metric | Labels | Series | Meaning |
//! |---|---|---|---|
//! | `pylon_l2_stargate_member` | `stargate`, `refusal` | one per Stargate replica the relay role has a status for | 1 while that Stargate replica counts this replica a member, else 0; `refusal` is the bounded code of a `NotMember` reason, empty otherwise |
//! | `pylon_l2_stargate_replicas` | `state`, `refusal` | ten, all present at 0 from the start | Stargate replicas by what they make of this replica: `joining`, `member`, `unresponsive` with an empty refusal, and `not_member` with each refusal code |
//! | `pylon_l2_withdrawn` | `cause` | three (`deleted`, `refused`, `undeclared`), present at 0 from the start | 1 for why the pool is withdrawn on this replica, 0 for the other causes; all 0 while not withdrawn |
//! | `pylon_l2_withdrawn_generation` | none | one | The generation the pool is withdrawn at (Unix milliseconds); 0 while not withdrawn, or withdrawn without a generation |
//!
//! Withdrawn without a generation is `pylon_l2_withdrawn{cause=...} == 1` with
//! `pylon_l2_withdrawn_generation == 0`. `sum(pylon_l2_stargate_member)` counts the Stargate
//! replicas that count this replica a member; `sum by (state) (pylon_l2_stargate_replicas)`
//! counts them by state whatever the refusal. The series exist only on the pool path, from the
//! pool proxy's start.
//!
//! Design note (D-DEP-12): `pylon_l2_stargate_member` keeps its per-Stargate shape (it existed
//! before the refusal codes; the Stargate replicas of an environment bound the `stargate`
//! values) and gains `refusal`, so a query by `stargate` alone is unchanged. Each Stargate
//! replica has exactly one series; when its refusal changes, the old series is removed.
//! `pylon_l2_stargate_replicas` is the frontend's aggregate shape, without a Stargate ID.

use std::collections::BTreeMap;

use dynamo_pool_link::control::REFUSAL_CODES;
use dynamo_pool_link::relay::{MemberState, Withdrawal, WithdrawalCause};

use crate::PylonMetrics;

/// The `state` label values of `pylon_l2_stargate_replicas`, one per `MemberState` kind.
pub const MEMBER_STATES: [&str; 4] = ["joining", "member", "not_member", "unresponsive"];

/// The `cause` label values of `pylon_l2_withdrawn`, one per `WithdrawalCause`.
pub const WITHDRAWAL_CAUSES: [&str; 3] = ["deleted", "refused", "undeclared"];

/// The `state` value whose series carry a `refusal` code; every other state's is empty.
const NOT_MEMBER: &str = "not_member";

fn state_label(state: &MemberState) -> &'static str {
    match state {
        MemberState::Joining => "joining",
        MemberState::Member => "member",
        MemberState::NotMember { .. } => NOT_MEMBER,
        MemberState::Unresponsive => "unresponsive",
    }
}

/// The `refusal` label of one Stargate replica's view of this replica: the bounded code of a
/// `NotMember` reason, empty otherwise.
fn refusal_label(state: &MemberState) -> &'static str {
    state.refusal_code().unwrap_or("")
}

// D-DEP-12 (SRD MDL-16, MDL-02, OBS-11): the bounded (state, refusal) pairs, every one exported.
/// Every `(state, refusal)` pair of `pylon_l2_stargate_replicas`: each state but `not_member`
/// with an empty refusal, and `not_member` with each of pool-link's refusal codes.
fn replica_series() -> impl Iterator<Item = (&'static str, &'static str)> {
    MEMBER_STATES
        .into_iter()
        .filter(|state| *state != NOT_MEMBER)
        .map(|state| (state, ""))
        .chain(REFUSAL_CODES.iter().map(|code| (NOT_MEMBER, *code)))
}

fn cause_label(cause: WithdrawalCause) -> &'static str {
    match cause {
        WithdrawalCause::Deleted => "deleted",
        WithdrawalCause::Refused => "refused",
        WithdrawalCause::Undeclared => "undeclared",
    }
}

/// The `pylon_l2_withdrawn_generation` value: the withdrawn generation, 0 when the pool is not
/// withdrawn or was withdrawn without one. A generation above `i64::MAX` saturates.
fn withdrawn_generation(withdrawal: Option<&Withdrawal>) -> i64 {
    withdrawal
        .and_then(|withdrawal| withdrawal.generation)
        .map_or(0, |generation| {
            i64::try_from(generation).unwrap_or(i64::MAX)
        })
}

/// Creates the bounded series at 0, so they are present from the pool proxy's start.
pub(crate) fn init(metrics: &PylonMetrics) {
    for (state, refusal) in replica_series() {
        metrics.observe_l2_stargate_replicas(state, refusal, 0);
    }
    for cause in WITHDRAWAL_CAUSES {
        metrics.observe_l2_withdrawn(cause, false);
    }
    metrics.observe_l2_withdrawn_generation(0);
}

// D-PXY-05 (SRD PXY-08, MDL-02), D-DEP-12 (SRD MDL-16, OBS-11): membership per Stargate replica
// and in aggregate, with the bounded refusal code.
/// Sets `pylon_l2_stargate_member` for every Stargate replica in `status`, removing the series
/// of those no longer in it and of a refusal that changed (`exported` holds the refusal label
/// each Stargate replica's series has), and sets `pylon_l2_stargate_replicas` from the same
/// status.
pub(crate) fn export_membership(
    metrics: &PylonMetrics,
    status: &BTreeMap<String, MemberState>,
    exported: &mut BTreeMap<String, &'static str>,
) {
    exported.retain(|stargate, refusal| {
        let current = status.get(stargate).map(refusal_label);
        if current != Some(*refusal) {
            metrics.forget_l2_stargate_member(stargate, refusal);
        }
        current.is_some()
    });
    for (stargate, state) in status {
        let refusal = refusal_label(state);
        metrics.observe_l2_stargate_member(stargate, refusal, *state == MemberState::Member);
        exported.insert(stargate.clone(), refusal);
    }
    for (state, refusal) in replica_series() {
        let count = status
            .values()
            .filter(|member| (state_label(member), refusal_label(member)) == (state, refusal))
            .count();
        metrics.observe_l2_stargate_replicas(state, refusal, count);
    }
}

// D-PRL-02 (SRD PRL-02, DSC-07), D-DEP-12 (SRD MDL-16, OBS-11): the withdrawal, cause and
// generation read together.
/// Sets `pylon_l2_withdrawn` and `pylon_l2_withdrawn_generation` from the relay role's
/// withdrawal (`RelayRole::withdrawal`; `None` while the pool is announced).
pub(crate) fn export_withdrawal(metrics: &PylonMetrics, withdrawal: Option<Withdrawal>) {
    let current = withdrawal.map(|withdrawal| cause_label(withdrawal.cause));
    for cause in WITHDRAWAL_CAUSES {
        metrics.observe_l2_withdrawn(cause, current == Some(cause));
    }
    metrics.observe_l2_withdrawn_generation(withdrawn_generation(withdrawal.as_ref()));
}

#[cfg(test)]
mod tests {
    use super::*;

    fn text(metrics: &PylonMetrics) -> String {
        metrics.gather_text().unwrap()
    }

    // D-DEP-12 (SRD MDL-16, MDL-02, OBS-11): one series per Stargate replica with its refusal
    // code; a changed refusal or a forgotten replica leaves no stale series; the aggregate has
    // the frontend's ten series.
    #[test]
    fn membership_is_exported_per_stargate_replica_and_in_aggregate() {
        let metrics = PylonMetrics::new().unwrap();
        init(&metrics);
        let initial = text(&metrics);
        for (state, refusal) in replica_series() {
            assert!(
                initial.contains(&format!(
                    "pylon_l2_stargate_replicas{{refusal=\"{refusal}\",state=\"{state}\"}} 0"
                )),
                "{state} {refusal}: {initial}"
            );
        }
        assert_eq!(replica_series().count(), 10);

        let mut exported = BTreeMap::new();
        let refused = |reason: &str| MemberState::NotMember {
            reason: reason.to_owned(),
        };
        let status = BTreeMap::from([
            ("region-a/sg-0".to_owned(), MemberState::Member),
            ("region-a/sg-1".to_owned(), MemberState::Joining),
            (
                "region-a/sg-2".to_owned(),
                refused("routing key is not the one declared for this pool"),
            ),
        ]);
        export_membership(&metrics, &status, &mut exported);
        let text_now = text(&metrics);
        for sample in [
            r#"pylon_l2_stargate_member{refusal="",stargate="region-a/sg-0"} 1"#,
            r#"pylon_l2_stargate_member{refusal="",stargate="region-a/sg-1"} 0"#,
            r#"pylon_l2_stargate_member{refusal="routing_key_conflict",stargate="region-a/sg-2"} 0"#,
            r#"pylon_l2_stargate_replicas{refusal="",state="member"} 1"#,
            r#"pylon_l2_stargate_replicas{refusal="",state="joining"} 1"#,
            r#"pylon_l2_stargate_replicas{refusal="routing_key_conflict",state="not_member"} 1"#,
            r#"pylon_l2_stargate_replicas{refusal="other",state="not_member"} 0"#,
        ] {
            assert!(text_now.contains(sample), "{sample}: {text_now}");
        }

        // sg-0 is refused as withdrawn, sg-1 is forgotten.
        let status = BTreeMap::from([
            (
                "region-a/sg-0".to_owned(),
                refused("pool withdrawn at generation 7"),
            ),
            (
                "region-a/sg-2".to_owned(),
                refused("routing key is not the one declared for this pool"),
            ),
        ]);
        export_membership(&metrics, &status, &mut exported);
        let text_now = text(&metrics);
        assert!(text_now.contains(
            r#"pylon_l2_stargate_member{refusal="pool_withdrawn",stargate="region-a/sg-0"} 0"#
        ));
        assert!(
            !text_now.contains(r#"pylon_l2_stargate_member{refusal="",stargate="region-a/sg-0"}"#),
            "the old series of sg-0 is gone: {text_now}"
        );
        assert!(!text_now.contains("region-a/sg-1"), "{text_now}");
        assert!(text_now.contains(r#"pylon_l2_stargate_replicas{refusal="",state="member"} 0"#));
        assert!(text_now.contains(
            r#"pylon_l2_stargate_replicas{refusal="pool_withdrawn",state="not_member"} 1"#
        ));
        assert_eq!(
            exported,
            BTreeMap::from([
                ("region-a/sg-0".to_owned(), "pool_withdrawn"),
                ("region-a/sg-2".to_owned(), "routing_key_conflict"),
            ])
        );
    }

    // D-PRL-02 (SRD PRL-02, DSC-07): the cause is 1 for the current one only; the generation is
    // 0 when there is none, and saturates.
    #[test]
    fn the_withdrawal_is_exported_with_its_cause_and_generation() {
        let metrics = PylonMetrics::new().unwrap();
        init(&metrics);
        let at = |cause, generation| Withdrawal { cause, generation };
        let samples = |deleted, refused, undeclared, generation: i64| {
            let text_now = text(&metrics);
            for (cause, value) in [
                ("deleted", deleted),
                ("refused", refused),
                ("undeclared", undeclared),
            ] {
                let sample = format!("pylon_l2_withdrawn{{cause=\"{cause}\"}} {value}");
                assert!(text_now.contains(&sample), "{sample}: {text_now}");
            }
            let sample = format!("pylon_l2_withdrawn_generation {generation}\n");
            assert!(text_now.contains(&sample), "{sample}: {text_now}");
        };
        samples(0, 0, 0, 0);
        export_withdrawal(&metrics, Some(at(WithdrawalCause::Undeclared, None)));
        samples(0, 0, 1, 0);
        export_withdrawal(&metrics, None);
        samples(0, 0, 0, 0);
        export_withdrawal(
            &metrics,
            Some(at(WithdrawalCause::Deleted, Some(1_796_083_200_000))),
        );
        samples(1, 0, 0, 1_796_083_200_000);
        export_withdrawal(&metrics, Some(at(WithdrawalCause::Refused, None)));
        samples(0, 1, 0, 0);
        assert_eq!(
            withdrawn_generation(Some(&at(WithdrawalCause::Deleted, Some(u64::MAX)))),
            i64::MAX
        );
    }
}
