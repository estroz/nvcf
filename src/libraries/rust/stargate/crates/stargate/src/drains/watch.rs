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

//! Reading the drain ConfigMaps: one list-watch loop per ConfigMap, or an in-process feed.
//!
//! Implements the source side of SDD 3.4, D-SG-23 (SRD MDL-07, RES-12) and SDD 4.3, D-PERF-03
//! (SRD PER-07): each replica list-watches `l2-drains` and `l2-drains-breakglass` in its own
//! namespace through the Kubernetes API (not a mounted volume), so a change reaches the
//! replica within a watch event. Each list and watch carries the field selector
//! `metadata.name=<name>`, so RBAC can name the two ConfigMaps (`resourceNames`).
//!
//! - The list is a most-recent (quorum) read: it sends no `resourceVersion`, so a restarted
//!   replica never becomes ready on a lagging apiserver cache.
//! - A missing ConfigMap is an empty set.
//! - The watch asks for bookmarks and lasts at most [`WATCH_TIMEOUT_SECS`]; the apiserver then
//!   ends it and the loop watches again from the last resource version. A `410 Gone` (the
//!   version is too old) starts over with a new list.
//! - A watch or list error keeps the last set, is counted, and is retried with an exponential
//!   backoff (800 ms doubling to 30 s, reset by a success).
//! - Every successful list, watch event, bookmark and cleanly ended watch call stamps
//!   `l2_drain_last_sync_timestamp_seconds`, so the gauge backs a staleness alert even while
//!   the ConfigMap does not change ([`Drains::record_current`]).
//! - The first complete read marks the source synced for readiness.
//!
//! Only the ConfigMap's `data` is read; `binaryData` is ignored.
//!
//! Design note: this is a small list-watch loop of its own rather than `kube::runtime::watcher`
//! (which `stargate-k8s-router` uses), because that watcher consumes bookmarks and re-watches
//! silently, so it cannot stamp the sync time without a change.

use std::collections::BTreeMap;
use std::time::Duration;

use futures::StreamExt;
use k8s_openapi::api::core::v1::ConfigMap;
use kube::api::{ListParams, ObjectList, WatchEvent, WatchParams};
use kube::{Api, Client, ResourceExt};
use tokio::sync::watch;
use tokio_util::sync::CancellationToken;
use tracing::debug;

use super::{DrainSourceKind, Drains};

/// A complete read of one ConfigMap: its data, `None` when it does not exist.
pub(crate) type ConfigMapRead = Option<BTreeMap<String, String>>;

/// The longest one watch call lasts; the apiserver ends it and the loop watches again.
pub(crate) const WATCH_TIMEOUT_SECS: u32 = 290;
const BACKOFF_INITIAL: Duration = Duration::from_millis(800);
const BACKOFF_MAX: Duration = Duration::from_secs(30);

/// What one list result or watch event means for the drain set.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Step {
    /// A complete read of the ConfigMap: apply it.
    Read(ConfigMapRead),
    /// Nothing changed, and the view is current (a bookmark, an event of another object, or a
    /// watch call that ended cleanly).
    Current,
    /// The watch cannot go on: count the error and start over with a new list.
    Relist(String),
}

/// One ConfigMap's list-watch state: its name and the resource version to watch from.
pub(crate) struct ConfigMapWatch {
    name: String,
    resource_version: Option<String>,
}

impl ConfigMapWatch {
    pub(crate) fn new(name: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            resource_version: None,
        }
    }

    fn selector(&self) -> String {
        format!("metadata.name={}", self.name)
    }

    // D-SG-23 (SRD RES-12): the first read is never from a lagging cache.
    /// The list: by name, a most-recent (quorum) read (no `resourceVersion`).
    pub(crate) fn list_params(&self) -> ListParams {
        ListParams::default().fields(&self.selector())
    }

    /// The watch: by name, with bookmarks, at most [`WATCH_TIMEOUT_SECS`].
    pub(crate) fn watch_params(&self) -> WatchParams {
        WatchParams::default()
            .fields(&self.selector())
            .timeout(WATCH_TIMEOUT_SECS)
    }

    /// The version the next watch starts from; `None` before a list.
    pub(crate) fn resource_version(&self) -> Option<&str> {
        self.resource_version.as_deref()
    }

    /// A successful list.
    pub(crate) fn on_list(&mut self, list: ObjectList<ConfigMap>) -> Step {
        self.resource_version = list.metadata.resource_version.clone();
        let data = list
            .items
            .into_iter()
            .find(|config_map| config_map.name_any() == self.name)
            .map(|config_map| config_map.data.unwrap_or_default());
        Step::Read(data)
    }

    // D-SG-23 (SRD MDL-07, RES-12): a change is a complete read; a deleted ConfigMap is an
    // empty set; a bookmark only says the view is current.
    /// One watch event.
    pub(crate) fn on_event(&mut self, event: WatchEvent<ConfigMap>) -> Step {
        match event {
            WatchEvent::Added(config_map) | WatchEvent::Modified(config_map) => {
                self.resource_version = config_map.resource_version();
                if config_map.name_any() == self.name {
                    Step::Read(Some(config_map.data.unwrap_or_default()))
                } else {
                    Step::Current
                }
            }
            WatchEvent::Deleted(config_map) => {
                self.resource_version = config_map.resource_version();
                if config_map.name_any() == self.name {
                    Step::Read(None)
                } else {
                    Step::Current
                }
            }
            WatchEvent::Bookmark(bookmark) => {
                self.resource_version = Some(bookmark.metadata.resource_version);
                Step::Current
            }
            WatchEvent::Error(status) => {
                self.resource_version = None;
                Step::Relist(format!("watch error {}: {}", status.code, status.message))
            }
        }
    }
}

/// Exponential backoff after errors.
struct Backoff {
    next: Duration,
}

impl Backoff {
    fn new() -> Self {
        Self {
            next: BACKOFF_INITIAL,
        }
    }

    fn reset(&mut self) {
        self.next = BACKOFF_INITIAL;
    }

    /// Waits the current backoff, then doubles it; `false` when `shutdown` came first.
    async fn wait(&mut self, shutdown: &CancellationToken) -> bool {
        let wait = self.next;
        self.next = (self.next * 2).min(BACKOFF_MAX);
        tokio::select! {
            _ = shutdown.cancelled() => false,
            _ = tokio::time::sleep(wait) => true,
        }
    }
}

/// How one watch call ended.
enum WatchEnd {
    /// The apiserver ended it: watch again.
    Ended,
    /// It failed: watch again after the backoff.
    Failed,
    /// It must start over with a list, after the backoff.
    Relist,
    Shutdown,
}

// D-SG-23 (SRD MDL-07, RES-12), D-PERF-03 (SRD PER-07): one list-watch loop per drain ConfigMap.
/// Lists and watches the ConfigMap `name` in `namespace` and applies every complete read to
/// `drains` as `source`, until `shutdown`. Errors keep the last set.
pub(crate) async fn run_configmap_watcher(
    client: Client,
    namespace: String,
    name: String,
    source: DrainSourceKind,
    drains: Drains,
    shutdown: CancellationToken,
) {
    let api = Api::<ConfigMap>::namespaced(client, &namespace);
    let mut state = ConfigMapWatch::new(name.clone());
    let mut backoff = Backoff::new();
    loop {
        let params = state.list_params();
        let listed = tokio::select! {
            _ = shutdown.cancelled() => return,
            listed = api.list(&params) => listed,
        };
        match listed {
            Ok(list) => {
                backoff.reset();
                if let Step::Read(read) = state.on_list(list) {
                    debug!(source = source.label(), configmap = %name, exists = read.is_some(), "drain ConfigMap listed");
                    drains.apply_read(source, read.as_ref());
                }
            }
            Err(error) => {
                drains.record_watch_error(source, &error);
                if !backoff.wait(&shutdown).await {
                    return;
                }
                continue;
            }
        }
        loop {
            match watch_once(&api, &mut state, source, &drains, &mut backoff, &shutdown).await {
                WatchEnd::Ended => {}
                WatchEnd::Failed => {
                    if !backoff.wait(&shutdown).await {
                        return;
                    }
                }
                WatchEnd::Relist => {
                    if !backoff.wait(&shutdown).await {
                        return;
                    }
                    break;
                }
                WatchEnd::Shutdown => return,
            }
        }
    }
}

/// One watch call from the state's resource version, applied as it streams.
async fn watch_once(
    api: &Api<ConfigMap>,
    state: &mut ConfigMapWatch,
    source: DrainSourceKind,
    drains: &Drains,
    backoff: &mut Backoff,
    shutdown: &CancellationToken,
) -> WatchEnd {
    let Some(version) = state.resource_version().map(ToOwned::to_owned) else {
        return WatchEnd::Relist;
    };
    let params = state.watch_params();
    let started = tokio::select! {
        _ = shutdown.cancelled() => return WatchEnd::Shutdown,
        started = api.watch(&params, &version) => started,
    };
    let stream = match started {
        Ok(stream) => stream,
        Err(error) => {
            drains.record_watch_error(source, &error);
            return match &error {
                kube::Error::Api(status) if status.code == 410 => WatchEnd::Relist,
                _ => WatchEnd::Failed,
            };
        }
    };
    let mut stream = std::pin::pin!(stream);
    loop {
        let event = tokio::select! {
            _ = shutdown.cancelled() => return WatchEnd::Shutdown,
            event = stream.next() => event,
        };
        match event {
            None => {
                // The apiserver ended the call (its timeout): the view was current until now.
                drains.record_current(source);
                return WatchEnd::Ended;
            }
            Some(Ok(event)) => match state.on_event(event) {
                Step::Read(read) => {
                    backoff.reset();
                    drains.apply_read(source, read.as_ref());
                }
                Step::Current => {
                    backoff.reset();
                    drains.record_current(source);
                }
                Step::Relist(message) => {
                    drains.record_watch_error(source, &message);
                    return WatchEnd::Relist;
                }
            },
            Some(Err(error)) => {
                drains.record_watch_error(source, &error);
                return WatchEnd::Failed;
            }
        }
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
    use std::sync::{Arc, Mutex};

    use k8s_openapi::apimachinery::pkg::apis::meta::v1::{ListMeta, ObjectMeta};
    use kube::api::TypeMeta;
    use kube::core::watch::{Bookmark, BookmarkMeta};

    use super::*;
    use crate::drains::tests::enabled;

    fn config_map(name: &str, version: &str, entries: &[(&str, &str)]) -> ConfigMap {
        ConfigMap {
            metadata: ObjectMeta {
                name: Some(name.to_owned()),
                namespace: Some("l2".to_owned()),
                resource_version: Some(version.to_owned()),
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

    fn list(version: &str, items: Vec<ConfigMap>) -> ObjectList<ConfigMap> {
        ObjectList {
            types: TypeMeta::default(),
            metadata: ListMeta {
                resource_version: Some(version.to_owned()),
                ..ListMeta::default()
            },
            items,
        }
    }

    fn keys(step: Step) -> Option<Vec<String>> {
        match step {
            Step::Read(read) => read.map(|data| data.keys().cloned().collect()),
            other => panic!("expected a read, got {other:?}"),
        }
    }

    // D-SG-23 (SRD RES-12): a list is a complete read and sets the version to watch from; an
    // empty list is a missing ConfigMap (an empty set); the list is a most-recent read by name.
    #[test]
    fn a_list_is_a_complete_read() {
        let mut watch = ConfigMapWatch::new("l2-drains");
        let params = watch.list_params();
        assert_eq!(params.resource_version, None, "a most-recent (quorum) read");
        assert_eq!(
            params.field_selector.as_deref(),
            Some("metadata.name=l2-drains")
        );
        let watch_params = watch.watch_params();
        assert!(watch_params.bookmarks);
        assert_eq!(watch_params.timeout, Some(WATCH_TIMEOUT_SECS));

        let step = watch.on_list(list(
            "10",
            vec![config_map("l2-drains", "9", &[("a.yaml", "x")])],
        ));
        assert_eq!(keys(step), Some(vec!["a.yaml".to_owned()]));
        assert_eq!(watch.resource_version(), Some("10"));
        assert_eq!(watch.on_list(list("11", Vec::new())), Step::Read(None));
    }

    // D-SG-23 (SRD MDL-07, RES-12): changes are complete reads, a delete is an empty set, a
    // bookmark or another object's event only advances the version, and an error relists.
    #[test]
    fn watch_events_map_to_reads_and_bookmarks() {
        let mut watch = ConfigMapWatch::new("l2-drains");
        watch.on_list(list("10", Vec::new()));
        let step = watch.on_event(WatchEvent::Added(config_map(
            "l2-drains",
            "11",
            &[("b.yaml", "y")],
        )));
        assert_eq!(keys(step), Some(vec!["b.yaml".to_owned()]));
        assert_eq!(watch.resource_version(), Some("11"));
        let empty = ConfigMap {
            data: None,
            ..config_map("l2-drains", "12", &[])
        };
        assert_eq!(
            watch.on_event(WatchEvent::Modified(empty)),
            Step::Read(Some(BTreeMap::new())),
            "no data: no entries"
        );
        assert_eq!(
            watch.on_event(WatchEvent::Modified(config_map("other", "13", &[]))),
            Step::Current
        );
        assert_eq!(
            watch.on_event(WatchEvent::Deleted(config_map("l2-drains", "14", &[]))),
            Step::Read(None)
        );
        let bookmark = Bookmark {
            types: TypeMeta::default(),
            metadata: BookmarkMeta {
                resource_version: "20".to_owned(),
                annotations: BTreeMap::new(),
            },
        };
        assert_eq!(
            watch.on_event(WatchEvent::Bookmark(bookmark)),
            Step::Current
        );
        assert_eq!(watch.resource_version(), Some("20"));
        let gone = kube::core::Status {
            code: 410,
            message: "too old resource version".to_owned(),
            ..kube::core::Status::default()
        };
        assert!(matches!(
            watch.on_event(WatchEvent::Error(Box::new(gone))),
            Step::Relist(_)
        ));
        assert_eq!(
            watch.resource_version(),
            None,
            "the next watch needs a new list"
        );
    }

    // D-SG-23 (SRD RES-12), D-PERF-03 (SRD PER-07): against a fake API server, the loop lists
    // with a most-recent read by name, watches from the list's version with bookmarks, applies
    // a change, and stamps the sync time on a bookmark without a change.
    #[tokio::test]
    async fn the_loop_lists_watches_and_stamps_bookmarks() {
        let requests = Arc::new(Mutex::new(Vec::<String>::new()));
        let service = tower::service_fn({
            let requests = requests.clone();
            move |request: http::Request<kube::client::Body>| {
                let uri = request.uri().to_string();
                let calls = {
                    let mut requests = requests.lock().unwrap();
                    requests.push(uri.clone());
                    requests.len()
                };
                async move {
                    let body = match calls {
                        1 => serde_json::to_vec(&list(
                            "10",
                            vec![config_map("l2-drains", "9", &[("a.yaml", "x")])],
                        ))
                        .unwrap(),
                        2 => {
                            let bookmark = serde_json::json!({
                                "type": "BOOKMARK",
                                "object": {"kind": "ConfigMap", "apiVersion": "v1",
                                           "metadata": {"resourceVersion": "11"}}
                            });
                            let modified = serde_json::json!({
                                "type": "MODIFIED",
                                "object": config_map("l2-drains", "12", &[("b.yaml", "y")]),
                            });
                            format!("{bookmark}\n{modified}\n").into_bytes()
                        }
                        // Later watches never answer: the test ends first.
                        _ => std::future::pending::<Vec<u8>>().await,
                    };
                    Ok::<_, std::io::Error>(
                        http::Response::builder()
                            .status(200)
                            .header("content-type", "application/json")
                            .body(kube::client::Body::from(body))
                            .unwrap(),
                    )
                }
            }
        });
        let client = Client::new(service, "l2");
        let drains = enabled(Duration::from_secs(300), None);
        let mut changes = drains.subscribe();
        let shutdown = CancellationToken::new();
        let task = tokio::spawn(run_configmap_watcher(
            client,
            "l2".to_owned(),
            "l2-drains".to_owned(),
            DrainSourceKind::Managed,
            drains.clone(),
            shutdown.clone(),
        ));
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        while requests.lock().unwrap().len() < 3 {
            assert!(
                tokio::time::Instant::now() < deadline,
                "{:?}",
                requests.lock()
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        changes.borrow_and_update();
        let names: Vec<String> = drains
            .snapshot()
            .entries
            .iter()
            .map(|entry| entry.name.clone())
            .collect();
        assert_eq!(names, ["b"], "the watched change is applied");
        assert!(drains.source_status(DrainSourceKind::Managed).synced);
        assert!(
            drains
                .source_status(DrainSourceKind::Managed)
                .last_read_unix_ms
                .is_some()
        );
        let requests = requests.lock().unwrap().clone();
        assert!(
            requests[0].contains("fieldSelector=metadata.name%3Dl2-drains"),
            "{}",
            requests[0]
        );
        assert!(!requests[0].contains("resourceVersion"), "{}", requests[0]);
        assert!(requests[1].contains("watch=true"), "{}", requests[1]);
        assert!(
            requests[1].contains("resourceVersion=10"),
            "{}",
            requests[1]
        );
        assert!(
            requests[1].contains("allowWatchBookmarks=true"),
            "{}",
            requests[1]
        );
        assert!(
            requests[2].contains("resourceVersion=12"),
            "{}",
            requests[2]
        );
        shutdown.cancel();
        task.await.unwrap();
    }

    // D-SG-23 (SRD RES-12): a bookmark stamps the sync time without changing the set.
    #[test]
    fn current_reads_stamp_the_sync_time() {
        let drains = enabled(Duration::from_secs(300), None);
        assert_eq!(
            drains
                .source_status(DrainSourceKind::Managed)
                .last_read_unix_ms,
            None
        );
        drains.record_current(DrainSourceKind::Managed);
        assert!(
            drains
                .source_status(DrainSourceKind::Managed)
                .last_read_unix_ms
                .is_some()
        );
        assert!(
            !drains.source_status(DrainSourceKind::Managed).synced,
            "not a complete read"
        );
    }
}
