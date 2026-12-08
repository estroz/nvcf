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

//! Reading the drain ConfigMaps: one Kubernetes watcher per ConfigMap, or an in-process feed.
//!
//! Implements the source side of SDD 3.4, D-SG-23 (SRD MDL-07, RES-12) and SDD 4.3, D-PERF-03
//! (SRD PER-07): each replica list-watches `l2-drains` and `l2-drains-breakglass` in its own
//! namespace through the Kubernetes API (not a mounted volume), so a change reaches the
//! replica within a watch event. One `kube` watcher per name, with a field selector
//! `metadata.name=<name>` (so RBAC can name the two ConfigMaps) and the default backoff, as
//! in `stargate-k8s-router`'s EndpointSlice watcher (`Init`, `InitApply`, `InitDone`).
//!
//! - A missing ConfigMap is an empty set.
//! - A watch error keeps the last set and is counted; the watcher retries with its backoff.
//! - A ConfigMap's set is first applied at its first `InitDone` (a complete list), which also
//!   marks it synced for readiness.
//!
//! Only the ConfigMap's `data` is read; `binaryData` is ignored.

use std::collections::BTreeMap;
use std::time::Duration;

use futures::StreamExt;
use k8s_openapi::api::core::v1::ConfigMap;
use kube::runtime::WatchStreamExt;
use kube::runtime::watcher::{self, Event};
use kube::{Api, Client, ResourceExt};
use tokio::sync::watch;
use tokio_util::sync::CancellationToken;
use tracing::{debug, error};

use super::{DrainSourceKind, Drains};

/// A complete read of one ConfigMap: its data, `None` when it does not exist.
pub(crate) type ConfigMapRead = Option<BTreeMap<String, String>>;

/// One ConfigMap's watch as a state machine over `kube` watcher events.
pub(crate) struct ConfigMapWatch {
    name: String,
    /// The relist in progress (`Init` seen, `InitDone` not yet): what it has listed so far.
    relist: Option<ConfigMapRead>,
}

impl ConfigMapWatch {
    pub(crate) fn new(name: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            relist: None,
        }
    }

    // D-SG-23 (SRD RES-12): a relist replaces the set only once complete; a missing ConfigMap
    // is an empty set.
    /// Feeds one event; returns a complete read of the ConfigMap when the event completes one:
    /// `InitDone` (the end of a list) or a change after it.
    pub(crate) fn on_event(&mut self, event: Event<ConfigMap>) -> Option<ConfigMapRead> {
        match event {
            Event::Init => {
                self.relist = Some(None);
                None
            }
            Event::InitApply(config_map) => {
                if config_map.name_any() == self.name {
                    self.relist = Some(Some(config_map.data.unwrap_or_default()));
                }
                None
            }
            Event::InitDone => Some(self.relist.take().flatten()),
            Event::Apply(config_map) => (config_map.name_any() == self.name)
                .then(|| Some(config_map.data.unwrap_or_default())),
            Event::Delete(config_map) => (config_map.name_any() == self.name).then_some(None),
        }
    }
}

// D-SG-23 (SRD MDL-07, RES-12), D-PERF-03 (SRD PER-07): one watcher per drain ConfigMap.
/// Watches the ConfigMap `name` in `namespace` and applies every complete read to `drains` as
/// `source`, until `shutdown`. Errors keep the last set.
pub(crate) async fn run_configmap_watcher(
    client: Client,
    namespace: String,
    name: String,
    source: DrainSourceKind,
    drains: Drains,
    shutdown: CancellationToken,
) {
    let config = watcher::Config::default().fields(&format!("metadata.name={name}"));
    let mut state = ConfigMapWatch::new(name.clone());
    loop {
        let mut events = Box::pin(
            watcher::watcher(
                Api::<ConfigMap>::namespaced(client.clone(), &namespace),
                config.clone(),
            )
            .default_backoff(),
        );
        loop {
            tokio::select! {
                _ = shutdown.cancelled() => return,
                event = events.next() => match event {
                    Some(Ok(event)) => {
                        if let Some(read) = state.on_event(event) {
                            debug!(
                                source = source.label(),
                                configmap = %name,
                                exists = read.is_some(),
                                "drain ConfigMap read"
                            );
                            drains.apply_read(source, read.as_ref());
                        }
                    }
                    Some(Err(error)) => drains.record_watch_error(source, &error),
                    None => break,
                },
            }
        }
        // The watcher stream does not end by itself; if it does, start a new one rather than
        // leave the replica without updates.
        error!(
            source = source.label(),
            configmap = %name,
            "drain ConfigMap watch ended; restarting it, keeping the last set"
        );
        tokio::select! {
            _ = shutdown.cancelled() => return,
            _ = tokio::time::sleep(Duration::from_secs(1)) => {}
        }
        state = ConfigMapWatch::new(name.clone());
    }
}

/// Drain ConfigMap reads supplied in-process instead of by Kubernetes, for tests and embedding.
///
/// Each [`DrainFeed::publish`] stands for one complete read of that ConfigMap (a watcher's
/// `InitDone` or a later change): the runtime applies it and counts the source as synced, so
/// readiness waits for one read of each source, as with the watchers.
#[derive(Clone, Debug)]
pub struct DrainFeed {
    sources: [watch::Sender<Option<ConfigMapRead>>; 2],
}

impl Default for DrainFeed {
    fn default() -> Self {
        Self::new()
    }
}

impl DrainFeed {
    /// A feed with no read yet of either source.
    pub fn new() -> Self {
        Self {
            sources: [watch::Sender::new(None), watch::Sender::new(None)],
        }
    }

    /// Publishes a complete read of `source`'s ConfigMap: its data map (`<name>.yaml` keys to
    /// entry YAML), or `None` for a missing ConfigMap.
    pub fn publish(&self, source: DrainSourceKind, data: Option<BTreeMap<String, String>>) {
        self.sources[source.index()].send_replace(Some(data));
    }

    fn subscribe(&self, source: DrainSourceKind) -> watch::Receiver<Option<ConfigMapRead>> {
        self.sources[source.index()].subscribe()
    }
}

/// Applies every read published to `feed` for `source`, until `shutdown`.
pub(crate) async fn run_feed(
    feed: DrainFeed,
    source: DrainSourceKind,
    drains: Drains,
    shutdown: CancellationToken,
) {
    let mut reads = feed.subscribe(source);
    reads.mark_changed();
    loop {
        tokio::select! {
            _ = shutdown.cancelled() => return,
            changed = reads.changed() => {
                if changed.is_err() {
                    return;
                }
                let read = reads.borrow_and_update().clone();
                if let Some(read) = read {
                    drains.apply_read(source, read.as_ref());
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use k8s_openapi::apimachinery::pkg::apis::meta::v1::ObjectMeta;

    use super::*;

    fn config_map(name: &str, entries: &[(&str, &str)]) -> ConfigMap {
        ConfigMap {
            metadata: ObjectMeta {
                name: Some(name.to_owned()),
                namespace: Some("l2".to_owned()),
                ..ObjectMeta::default()
            },
            data: Some(
                entries
                    .iter()
                    .map(|(key, value)| ((*key).to_owned(), (*value).to_owned()))
                    .collect(),
            ),
            ..ConfigMap::default()
        }
    }

    fn keys(read: &ConfigMapRead) -> Option<Vec<String>> {
        read.as_ref().map(|data| data.keys().cloned().collect())
    }

    // D-SG-23 (SRD RES-12): the list is applied once complete; an empty list is a missing
    // ConfigMap (an empty set).
    #[test]
    fn a_list_is_read_at_init_done() {
        let mut watch = ConfigMapWatch::new("l2-drains");
        assert_eq!(watch.on_event(Event::Init), None);
        assert_eq!(
            watch.on_event(Event::InitApply(config_map(
                "l2-drains",
                &[("a.yaml", "x")]
            ))),
            None
        );
        let read = watch.on_event(Event::InitDone).expect("a complete read");
        assert_eq!(keys(&read), Some(vec!["a.yaml".to_owned()]));

        assert_eq!(watch.on_event(Event::Init), None);
        let read = watch.on_event(Event::InitDone).expect("a complete read");
        assert_eq!(read, None, "nothing listed: missing");
    }

    // D-SG-23 (SRD MDL-07): changes after the list are complete reads; a delete is an empty
    // set; another ConfigMap's events are ignored.
    #[test]
    fn changes_after_the_list_are_reads() {
        let mut watch = ConfigMapWatch::new("l2-drains");
        watch.on_event(Event::Init);
        watch.on_event(Event::InitDone);
        let read = watch
            .on_event(Event::Apply(config_map("l2-drains", &[("b.yaml", "y")])))
            .expect("a read");
        assert_eq!(keys(&read), Some(vec!["b.yaml".to_owned()]));
        let read = watch
            .on_event(Event::Delete(config_map("l2-drains", &[])))
            .expect("a read");
        assert_eq!(read, None);
        assert_eq!(
            watch.on_event(Event::Apply(config_map("other", &[("c.yaml", "z")]))),
            None
        );
        let empty = ConfigMap {
            data: None,
            ..config_map("l2-drains", &[])
        };
        assert_eq!(
            watch.on_event(Event::Apply(empty)),
            Some(Some(BTreeMap::new())),
            "no data: no entries"
        );
    }

    // D-SG-23 (SRD RES-12): a relist cut short by a new Init starts over.
    #[test]
    fn a_restarted_relist_starts_over() {
        let mut watch = ConfigMapWatch::new("l2-drains");
        watch.on_event(Event::Init);
        watch.on_event(Event::InitApply(config_map(
            "l2-drains",
            &[("a.yaml", "x")],
        )));
        watch.on_event(Event::Init);
        assert_eq!(watch.on_event(Event::InitDone), Some(None));
    }
}
