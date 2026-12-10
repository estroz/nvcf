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

//! Serving tunnels per pool on this replica.
//!
//! Implements the tunnel side of SDD 3.7, D-DSC-05 (SRD DSC-05, OBS-11) and the "connected
//! tunnels" series of SDD 3.8, D-API-06 (SRD OBS-05): the acceptor of a pool's serving tunnel
//! holds a [`TunnelGuard`] for as long as the tunnel is open, so this replica knows, per pool,
//! how many tunnels its proxies hold here, independently of the pool's announcement (its
//! control-stream members in the pool view). Coverage compares the two
//! (`control_plane::coverage`): an announcement with no tunnels, and tunnels with no
//! announcement.
//!
//! Today the serving tunnel of a v2 pool proxy replica also carries its control stream, so the
//! guard lives with the v2 session (`tunnel::reverse::handshake`). With a separate pool relay
//! (protocol 4: proxies' tunnels carry requests only, the relay's connection carries only the
//! control stream), the acceptor of each proxy tunnel holds a guard and the relay's connection
//! holds none; nothing here changes. Tunnels of registration-stream pools (v1 handshakes) are not
//! counted: their membership path is the registration (SDD D-SG-30).
//!
//! Pool IDs come from authenticated principals (the issuer registry bounds them), never from a
//! frame or a request.

use std::collections::BTreeMap;
use std::sync::Arc;

use parking_lot::Mutex;

/// Live serving tunnels per pool ID. Cloning shares the counts.
#[derive(Clone, Debug, Default)]
pub(crate) struct PoolTunnels {
    counts: Arc<Mutex<BTreeMap<String, usize>>>,
}

impl PoolTunnels {
    // D-DSC-05 (SRD OBS-11): a tunnel counts for its authenticated pool while the guard lives.
    /// Counts one open serving tunnel of `pool_id` until the returned guard is dropped.
    pub(crate) fn track(&self, pool_id: &str) -> TunnelGuard {
        *self.counts.lock().entry(pool_id.to_owned()).or_default() += 1;
        TunnelGuard {
            tunnels: self.clone(),
            pool_id: pool_id.to_owned(),
        }
    }

    /// Open serving tunnels per pool; pools without one are absent.
    pub(crate) fn snapshot(&self) -> BTreeMap<String, usize> {
        self.counts.lock().clone()
    }

    /// Open serving tunnels of `pool_id`.
    #[cfg(test)]
    pub(crate) fn count(&self, pool_id: &str) -> usize {
        self.counts.lock().get(pool_id).copied().unwrap_or(0)
    }
}

/// One open serving tunnel of a pool; dropping it uncounts the tunnel.
#[derive(Debug)]
pub(crate) struct TunnelGuard {
    tunnels: PoolTunnels,
    pool_id: String,
}

impl Drop for TunnelGuard {
    fn drop(&mut self) {
        let mut counts = self.tunnels.counts.lock();
        if let Some(count) = counts.get_mut(&self.pool_id) {
            *count = count.saturating_sub(1);
            if *count == 0 {
                counts.remove(&self.pool_id);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // D-DSC-05 (SRD OBS-11): counts follow the guards; a pool without tunnels is absent.
    #[test]
    fn guards_count_tunnels_per_pool() {
        let tunnels = PoolTunnels::default();
        let a1 = tunnels.track("c/ns/a");
        let a2 = tunnels.track("c/ns/a");
        let b = tunnels.track("c/ns/b");
        assert_eq!(tunnels.count("c/ns/a"), 2);
        assert_eq!(
            tunnels.snapshot(),
            BTreeMap::from([("c/ns/a".to_owned(), 2), ("c/ns/b".to_owned(), 1)])
        );
        drop(a1);
        drop(b);
        assert_eq!(tunnels.count("c/ns/a"), 1);
        assert!(
            !tunnels.snapshot().contains_key("c/ns/b"),
            "no tunnel, no entry"
        );
        drop(a2);
        assert!(tunnels.snapshot().is_empty());
    }
}
