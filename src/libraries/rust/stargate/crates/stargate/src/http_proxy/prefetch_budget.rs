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

//! The process-wide byte budget for request bodies held whole before placement: SDD 3.2,
//! D-SG-06 (SRD ING-12), bounded as one of Stargate's own limits, D-SG-17 (SRD OVL-06, PER-10).
//!
//! Every `/v1/responses` body is read whole before placement for the stateful scan (D-SG-06),
//! and held from arrival through the routing wait. The replay limit bounds one body (64 MiB by
//! default); this budget bounds all bodies held before placement together:
//!
//! - A declared `content-length` is charged in full before any byte is read, so a body that
//!   cannot fit is refused before its upload; a chunked body (or bytes past the declared
//!   length) is charged chunk by chunk as it is read ([`PrefetchBudget::try_charge`]).
//! - The charge is released when the request is placed (its first attempt takes the body,
//!   `ReplayableRequestBody::body_for_attempt`) or ends, whichever comes first. A scan on the
//!   blocking pool (`body_inspection`) holds the charge while it holds the body, so a request
//!   reset during its scan does not free the charge before the bytes.
//! - A request that does not fit is refused with `503 stargate_overloaded` and `Retry-After`
//!   (pool-link's catalog code for Stargate's own limits), counted in
//!   `stargate_prefetch_budget_refusals_total`. There is no queue: under pressure a chunked
//!   upload can be refused part way.
//! - Startup refuses a budget of 0 or one below `--proxy-max-replay-body-bytes`, so a body the
//!   replay limit admits can always fit an idle budget and the retryable `503` is never
//!   permanent for it.
//!
//! The budget covers bodies before the first attempt only. After it, the replay buffer keeps
//! the body for retries (as it does for every endpoint), bounded per request by the replay
//! limit and not charged here: a request whose first attempt gets a retryable refusal waits
//! for capacity again holding its body uncharged.
//!
//! Set with `--proxy-prefetch-body-budget-bytes` (`STARGATE_PROXY_PREFETCH_BODY_BUDGET_BYTES`),
//! default [`DEFAULT_PREFETCH_BODY_BUDGET_BYTES`] (1 GiB). Only Responses bodies read whole are
//! charged: the 256 KiB conversation-key window of chat and completions requests is small and
//! bounded per request, and bodies that stream during an attempt are not held before placement.
//!
//! Design note (D-SG-17): the SDD bounds memory per request (the replay limit) but not the
//! memory held across requests; this budget fills that gap before placement until the SDD
//! names it. Replay buffers after the first attempt remain bounded per request only.

use std::sync::Arc;

use tokio::sync::{OwnedSemaphorePermit, Semaphore};

/// Default budget: 1 GiB held before placement across all requests.
pub const DEFAULT_PREFETCH_BODY_BUDGET_BYTES: usize = 1024 * 1024 * 1024;

/// `Retry-After` of the refusal when the budget is exhausted, in milliseconds: bodies held
/// before placement are released within the prefetch deadline or at placement.
pub(crate) const BUDGET_EXHAUSTED_RETRY_AFTER_MS: u64 = 1_000;

/// The budget, shared by every request of the process.
#[derive(Debug)]
pub(crate) struct PrefetchBudget {
    semaphore: Arc<Semaphore>,
    bytes: usize,
}

/// Bytes charged to the budget by one request; released on drop.
#[derive(Debug, Default)]
pub(crate) struct BudgetCharge {
    permit: Option<OwnedSemaphorePermit>,
}

impl BudgetCharge {
    /// Bytes held.
    #[cfg(test)]
    pub(crate) fn bytes(&self) -> usize {
        self.permit
            .as_ref()
            .map_or(0, OwnedSemaphorePermit::num_permits)
    }
}

impl PrefetchBudget {
    /// A budget of `bytes`, capped at what a semaphore can count.
    pub(crate) fn new(bytes: usize) -> Self {
        let bytes = bytes.min(Semaphore::MAX_PERMITS);
        Self {
            semaphore: Arc::new(Semaphore::new(bytes)),
            bytes,
        }
    }

    // D-SG-06, D-SG-17 (SRD ING-12, OVL-06): charge each chunk; refuse when it does not fit.
    /// Charges `bytes` more to `charge`. Returns `false`, charging nothing, when the budget
    /// cannot hold them now.
    pub(crate) fn try_charge(&self, charge: &mut BudgetCharge, bytes: usize) -> bool {
        if bytes == 0 {
            return true;
        }
        let Ok(count) = u32::try_from(bytes) else {
            return false;
        };
        match Arc::clone(&self.semaphore).try_acquire_many_owned(count) {
            Ok(permit) => {
                match &mut charge.permit {
                    Some(held) => held.merge(permit),
                    None => charge.permit = Some(permit),
                }
                true
            }
            Err(_) => false,
        }
    }

    /// Bytes not held by any request now.
    pub(crate) fn available(&self) -> usize {
        self.semaphore.available_permits()
    }

    /// The configured budget.
    pub(crate) fn bytes(&self) -> usize {
        self.bytes
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // D-SG-06, D-SG-17 (SRD ING-12, OVL-06): charges add up, a chunk that does not fit is
    // refused without charging, and dropping a charge releases it.
    #[test]
    fn charges_are_bounded_and_released_on_drop() {
        let budget = PrefetchBudget::new(100);
        let mut first = BudgetCharge::default();
        assert!(budget.try_charge(&mut first, 60));
        assert!(budget.try_charge(&mut first, 0));
        assert_eq!(first.bytes(), 60);
        let mut second = BudgetCharge::default();
        assert!(!budget.try_charge(&mut second, 41));
        assert_eq!(second.bytes(), 0);
        assert!(budget.try_charge(&mut second, 40));
        assert_eq!(budget.available(), 0);
        drop(first);
        assert_eq!(budget.available(), 60);
        drop(second);
        assert_eq!(budget.available(), budget.bytes());
    }
}
