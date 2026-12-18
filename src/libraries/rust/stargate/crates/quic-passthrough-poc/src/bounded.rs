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

//! Bounded router state: a table with a global and a per-source size bound that evicts the
//! oldest entries instead of refusing new ones, and a token bucket for rate limits.
//!
//! The router keeps state for traffic it has not authenticated (incomplete ClientHellos, original
//! DCIDs, recent first flights, client flows). Refusing new entries when such a table is full lets
//! a flood lock out every new handshake; evicting the oldest keeps the router serving, and the
//! per-source bound keeps one source from evicting everyone else's entries.

use std::borrow::Borrow;
use std::collections::{HashMap, VecDeque};
use std::hash::Hash;
use std::net::IpAddr;
use std::time::Instant;

struct Slot<V> {
    value: V,
    seq: u64,
    source: IpAddr,
}

struct SourceQueue<K> {
    live: usize,
    /// Insertion order of this source's entries; may hold removed ones (skipped lazily).
    order: VecDeque<(u64, K)>,
}

/// A map bounded to `max_total` entries and `max_per_source` entries per source address.
/// Inserting into a full table evicts the oldest entry of the same source when that source is at
/// its bound, else the oldest entry overall. Every operation is amortized O(1).
pub struct BoundedTable<K, V> {
    map: HashMap<K, Slot<V>>,
    /// Insertion order of all entries; may hold removed ones (skipped lazily).
    order: VecDeque<(u64, K)>,
    sources: HashMap<IpAddr, SourceQueue<K>>,
    next_seq: u64,
    max_total: usize,
    max_per_source: usize,
}

impl<K: Hash + Eq + Clone, V> BoundedTable<K, V> {
    pub fn new(max_total: usize, max_per_source: usize) -> Self {
        Self {
            map: HashMap::new(),
            order: VecDeque::new(),
            sources: HashMap::new(),
            next_seq: 0,
            max_total: max_total.max(1),
            max_per_source: max_per_source.max(1),
        }
    }

    pub fn len(&self) -> usize {
        self.map.len()
    }

    pub fn is_empty(&self) -> bool {
        self.map.is_empty()
    }

    pub fn get<Q>(&self, key: &Q) -> Option<&V>
    where
        K: Borrow<Q>,
        Q: Hash + Eq + ?Sized,
    {
        self.map.get(key).map(|slot| &slot.value)
    }

    pub fn get_mut<Q>(&mut self, key: &Q) -> Option<&mut V>
    where
        K: Borrow<Q>,
        Q: Hash + Eq + ?Sized,
    {
        self.map.get_mut(key).map(|slot| &mut slot.value)
    }

    pub fn contains_key<Q>(&self, key: &Q) -> bool
    where
        K: Borrow<Q>,
        Q: Hash + Eq + ?Sized,
    {
        self.map.contains_key(key)
    }

    pub fn remove<Q>(&mut self, key: &Q) -> Option<V>
    where
        K: Borrow<Q>,
        Q: Hash + Eq + ?Sized,
    {
        let slot = self.map.remove(key)?;
        self.forget_source(slot.source);
        Some(slot.value)
    }

    /// Inserts `value` under `key` for `source` and returns the values evicted to make room.
    pub fn insert(&mut self, key: K, source: IpAddr, value: V) -> Vec<V> {
        let mut evicted = Vec::new();
        if let Some(old) = self.remove(&key) {
            evicted.push(old);
        }
        let at_source_bound = self
            .sources
            .get(&source)
            .is_some_and(|queue| queue.live >= self.max_per_source);
        if at_source_bound {
            evicted.extend(self.evict_oldest_of(source));
        }
        while self.map.len() >= self.max_total {
            match self.evict_oldest() {
                Some(value) => evicted.push(value),
                None => break,
            }
        }
        let seq = self.next_seq;
        self.next_seq += 1;
        self.order.push_back((seq, key.clone()));
        let queue = self.sources.entry(source).or_insert_with(|| SourceQueue {
            live: 0,
            order: VecDeque::new(),
        });
        queue.live += 1;
        queue.order.push_back((seq, key.clone()));
        if queue.order.len() > 2 * queue.live + 16 {
            let map = &self.map;
            queue
                .order
                .retain(|(seq, key)| map.get(key).is_some_and(|slot| slot.seq == *seq));
            // The new entry is not in the map yet; it was just pushed, keep it.
            queue.order.push_back((seq, key.clone()));
        }
        self.map.insert(key, Slot { value, seq, source });
        if self.order.len() > 2 * self.map.len() + 64 {
            let map = &self.map;
            self.order
                .retain(|(seq, key)| map.get(key).is_some_and(|slot| slot.seq == *seq));
        }
        evicted
    }

    /// Removes entries from the oldest on while `expired` holds, and returns them.
    pub fn expire(&mut self, mut expired: impl FnMut(&V) -> bool) -> Vec<V> {
        let mut removed = Vec::new();
        while let Some((seq, key)) = self.order.front() {
            match self.map.get(key) {
                Some(slot) if slot.seq == *seq => {
                    if !expired(&slot.value) {
                        break;
                    }
                    let key = key.clone();
                    self.order.pop_front();
                    if let Some(value) = self.remove(&key) {
                        removed.push(value);
                    }
                }
                _ => {
                    self.order.pop_front();
                }
            }
        }
        removed
    }

    fn evict_oldest(&mut self) -> Option<V> {
        while let Some((seq, key)) = self.order.pop_front() {
            if self.map.get(&key).is_some_and(|slot| slot.seq == seq) {
                return self.remove(&key);
            }
        }
        None
    }

    fn evict_oldest_of(&mut self, source: IpAddr) -> Option<V> {
        loop {
            let (seq, key) = self.sources.get_mut(&source)?.order.pop_front()?;
            if self.map.get(&key).is_some_and(|slot| slot.seq == seq) {
                return self.remove(&key);
            }
        }
    }

    fn forget_source(&mut self, source: IpAddr) {
        if let Some(queue) = self.sources.get_mut(&source) {
            queue.live = queue.live.saturating_sub(1);
            if queue.live == 0 {
                self.sources.remove(&source);
            }
        }
    }
}

/// A token bucket: `rate` tokens per second up to `burst`.
#[derive(Clone, Copy, Debug)]
pub struct TokenBucket {
    tokens: f64,
    last: Instant,
    rate: f64,
    burst: f64,
}

impl TokenBucket {
    pub fn new(rate: f64, burst: f64, now: Instant) -> Self {
        Self {
            tokens: burst,
            last: now,
            rate,
            burst,
        }
    }

    /// Takes one token if there is one.
    pub fn take(&mut self, now: Instant) -> bool {
        let elapsed = now.saturating_duration_since(self.last).as_secs_f64();
        self.last = now;
        self.tokens = (self.tokens + elapsed * self.rate).min(self.burst);
        if self.tokens >= 1.0 {
            self.tokens -= 1.0;
            true
        } else {
            false
        }
    }

    /// Whether a token is available now, without taking it.
    pub fn has_token(&mut self, now: Instant) -> bool {
        let elapsed = now.saturating_duration_since(self.last).as_secs_f64();
        self.last = now;
        self.tokens = (self.tokens + elapsed * self.rate).min(self.burst);
        self.tokens >= 1.0
    }

    /// The bucket is full again: it can be forgotten without changing any decision.
    pub fn is_full(&self, now: Instant) -> bool {
        let elapsed = now.saturating_duration_since(self.last).as_secs_f64();
        self.tokens + elapsed * self.rate >= self.burst
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;
    use std::time::Duration;

    fn ip(last: u8) -> IpAddr {
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, last))
    }

    #[test]
    fn evicts_oldest_of_the_source_then_oldest_overall() {
        let mut table = BoundedTable::new(4, 2);
        assert!(table.insert(1, ip(1), "a1").is_empty());
        assert!(table.insert(2, ip(1), "a2").is_empty());
        // Source 1 is at its bound: its oldest goes.
        assert_eq!(table.insert(3, ip(1), "a3"), vec!["a1"]);
        assert!(table.insert(4, ip(2), "b1").is_empty());
        assert!(table.insert(5, ip(3), "c1").is_empty());
        // Full: the oldest overall goes.
        assert_eq!(table.insert(6, ip(4), "d1"), vec!["a2"]);
        assert_eq!(table.len(), 4);
        assert_eq!(table.get(&3), Some(&"a3"));
        assert_eq!(table.remove(&3), Some("a3"));
        assert!(!table.contains_key(&3));
    }

    #[test]
    fn stays_bounded_under_churn_from_one_source() {
        let mut table = BoundedTable::new(1000, 10);
        for key in 0..100_000u32 {
            table.insert(key, ip(1), key);
            if key % 3 == 0 {
                table.remove(&key);
            }
        }
        assert!(table.len() <= 10);
        assert!(table.order.len() <= 2 * table.len() + 64);
        assert!(
            table
                .sources
                .values()
                .all(|q| q.order.len() <= 2 * q.live + 17)
        );
    }

    #[test]
    fn expires_oldest_first() {
        let mut table = BoundedTable::new(10, 10);
        for key in 0..5u32 {
            table.insert(key, ip(1), key);
        }
        assert_eq!(table.expire(|value| *value < 3), vec![0, 1, 2]);
        assert_eq!(table.len(), 2);
    }

    #[test]
    fn token_bucket_refills_at_rate() {
        let start = Instant::now();
        let mut bucket = TokenBucket::new(10.0, 2.0, start);
        assert!(bucket.take(start));
        assert!(bucket.take(start));
        assert!(!bucket.take(start));
        assert!(bucket.take(start + Duration::from_millis(100)));
        assert!(!bucket.is_full(start + Duration::from_millis(100)));
        assert!(bucket.is_full(start + Duration::from_secs(1)));
    }
}
