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

//! Compile shim for pool-link wire protocol 4 (temporary, owned by the Pylon relay workstream).
//!
//! pool-link protocol 4 (SDD 3.6, D-PRL-09) removed the relay role that ran inside every pool
//! proxy (`dynamo_pool_link::control::RelayRole` and its `LoadSource`, `RolePhase`,
//! `MemberState`, ...): announcement, lease and state publication moved to the separate pool
//! relay (`dynamo_pool_link::relay::Relay`), and a pool proxy's tunnels carry requests only.
//! Pylon's pool path (`super::proxy`) still embeds the role. Until the Pylon relay workstream
//! replaces it (a Pylon relay binary, and Pylon as a proxy with a feed server), this module maps
//! the removed names onto pool-link's relay so the crate compiles; nothing else changes.
//!
//! Behaviour with this shim: Pylon's pool path runs a `Relay` (with no pool-wide state source)
//! as its tunnel client's control hook. A protocol 4 Stargate refuses that control stream on a
//! proxy's serve-only identity (`identity lacks the publish right ...`), so the pool path joins no
//! Stargate replica and never turns ready until the Pylon relay lands. `load_changed` and
//! `report_replica_draining` do nothing: the separate relay reads a proxy's accounting and
//! drain from its feed (D-PXY-15).
//!
//! Design note: this file and the import lines that name it are the whole change to Pylon in
//! the Stargate workstream (B1); the Pylon relay workstream deletes them.

use std::ops::Deref;
use std::sync::Arc;
use std::time::Duration;

use dynamo_pool_link::auth::TokenProvider;
use dynamo_pool_link::client::ConnectedStargates;
use dynamo_pool_link::control::{PoolDeclaration, RelayError};
pub use dynamo_pool_link::feed::LoadSource;
use dynamo_pool_link::names::BackendKind;
pub use dynamo_pool_link::relay::RelayPhase as RolePhase;
use dynamo_pool_link::relay::{InMemoryPoolState, Relay, RelayBuilder};
pub use dynamo_pool_link::relay::{MemberState, RelayTiming, WithdrawalCause, WithdrawnWait};

/// The removed embedded relay role, as pool-link's separate relay (see the module docs).
#[derive(Clone, Debug)]
pub struct RelayRole(Relay);

/// Builds a [`RelayRole`].
pub struct RelayRoleBuilder(RelayBuilder);

impl RelayRoleBuilder {
    /// The token the relay presents in `tokenRefresh`.
    pub fn token(self, provider: TokenProvider) -> Self {
        Self(self.0.token(provider))
    }

    /// The relay's timings.
    pub fn timing(self, timing: RelayTiming) -> Self {
        Self(self.0.timing(timing))
    }

    /// Builds the relay.
    pub fn build(self) -> Result<RelayRole, RelayError> {
        self.0.build().map(RelayRole)
    }
}

impl RelayRole {
    /// A role for `declaration`; `_load` is not read (the separate relay reads the feed).
    pub fn builder(
        declaration: PoolDeclaration,
        _load: Arc<dyn LoadSource>,
        connected: ConnectedStargates,
    ) -> RelayRoleBuilder {
        RelayRoleBuilder(Relay::builder(
            declaration,
            Arc::new(InMemoryPoolState::new()),
            connected,
        ))
    }

    /// A role without a declaration yet; `_load` is not read.
    pub fn builder_undeclared(
        backend_kind: BackendKind,
        _load: Arc<dyn LoadSource>,
        connected: ConnectedStargates,
    ) -> RelayRoleBuilder {
        RelayRoleBuilder(Relay::builder_undeclared(
            backend_kind,
            Arc::new(InMemoryPoolState::new()),
            connected,
        ))
    }

    /// Did publish the accounting; nothing to do without the embedded role.
    pub fn load_changed(&self) {}

    /// Did report every model draining on SIGTERM; nothing to do without the embedded role.
    pub async fn report_replica_draining(&self, _timeout: Duration) -> bool {
        true
    }
}

impl Deref for RelayRole {
    type Target = Relay;

    fn deref(&self) -> &Relay {
        &self.0
    }
}
