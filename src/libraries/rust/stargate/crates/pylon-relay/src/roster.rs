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

//! The proxy roster: the Pylon Service's EndpointSlices, as pool-link's `relay::ProxyRoster`
//! (SDD 3.5, D-PXY-15; SDD 3.6, D-PRL-09; SRD PXY-07, PRL-07).
//!
//! Each relay replica watches the EndpointSlices of the pool's Pylon Service (label
//! `kubernetes.io/service-name`) and dials every Pylon pod's feed port: the relay dials the
//! proxies, so proxies need no discovery of the relay (decided 2026-12-09). One
//! `feed::ProxyEndpoint` per endpoint ([`roster_from_slices`]):
//!
//! - `replica_id` is the endpoint's `targetRef.uid`, the pod UID Pylon sends in its tunnel
//!   handshake (with the feed, Pylon's replica ID must be `POD_UID`), so Stargate can join the
//!   relay's per-proxy state with its tunnels;
//! - `dial_addr` is the endpoint's first address with the feed port (`[addr]:port` for IPv6);
//! - `server_name` is the name on the Pylons' feed certificate (the Service's DNS name).
//!
//! An endpoint whose `conditions.serving` is false is not expected (it is gone or not started);
//! an unset `serving` defers to `ready`, as the EndpointSlice API defines it. A terminating
//! endpoint that still serves stays in the roster, so its draining reaches Stargate through its
//! feed. An endpoint without a pod `targetRef` or an address is skipped. A pod listed in several
//! slices (dual-stack Services have one slice per address family) is one proxy replica: its IPv4
//! address wins, else the first address seen.
//!
//! Serving falls back to ready: Pylon is unready until a tunnel first connects (D-PXY-05), and an
//! EndpointSlice reports such a pod with `serving` false (or unset with `ready` false), so the
//! relay starts reading a new Pylon once it can serve, and the pool total waits for it no longer
//! than that.
//!
//! The roster is `None` until the first complete listing (`InitDone`), so the relay never sends
//! a roster it does not know; a watch that fails is retried by `kube`'s watcher with backoff, and
//! the last roster stays meanwhile (an API-server outage changes nothing).
//!
//! Compatibility kept: the rules are the Dynamo relay's roster's (ai-dynamo/dynamo
//! `lib/global/l2-relay/src/roster.rs`), copied, so both relays expect the same proxies from the
//! same slices. Design note (D-DEP-01): the EndpointSlice watch needs a Kubernetes client, which
//! pool-link must not depend on (RELAY.md), so each relay binary has its copy.

use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;
use std::time::Duration;

use dynamo_pool_link::feed::ProxyEndpoint;
use dynamo_pool_link::relay::ProxyRoster;
use futures::StreamExt;
use k8s_openapi::api::discovery::v1::EndpointSlice;
use kube::Api;
use kube::runtime::watcher;
use tokio::sync::watch;
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;

/// The label EndpointSlices carry with their Service's name.
pub const SERVICE_NAME_LABEL: &str = "kubernetes.io/service-name";

// D-PXY-15 (SRD PXY-07, PRL-07): the expected roster, from the Pylon Service's endpoints.
/// The proxy replicas `slices` list, one per pod, sorted by replica ID; see the module docs for
/// the rules.
pub fn roster_from_slices<'a>(
    slices: impl IntoIterator<Item = &'a EndpointSlice>,
    feed_port: u16,
    server_name: &str,
) -> Vec<ProxyEndpoint> {
    // Per pod UID: (is IPv4, the address).
    let mut pods: BTreeMap<String, (bool, String)> = BTreeMap::new();
    for slice in slices {
        let ipv4 = slice.address_type == "IPv4";
        for endpoint in &slice.endpoints {
            // EndpointSlice semantics: an unset `serving` defers to `ready`; both unset count as
            // serving.
            let serving = endpoint
                .conditions
                .as_ref()
                .and_then(|conditions| conditions.serving.or(conditions.ready))
                .unwrap_or(true);
            if !serving {
                continue;
            }
            let Some(uid) = endpoint
                .target_ref
                .as_ref()
                .filter(|target| target.kind.as_deref().is_none_or(|kind| kind == "Pod"))
                .and_then(|target| target.uid.clone())
                .filter(|uid| !uid.is_empty())
            else {
                continue;
            };
            let Some(address) = endpoint.addresses.first().filter(|a| !a.is_empty()) else {
                continue;
            };
            let better = match pods.get(&uid) {
                None => true,
                Some((known_ipv4, _)) => ipv4 && !known_ipv4,
            };
            if better {
                pods.insert(uid, (ipv4, address.clone()));
            }
        }
    }
    pods.into_iter()
        .map(|(uid, (_, address))| {
            let dial_addr = if address.contains(':') {
                format!("[{address}]:{feed_port}")
            } else {
                format!("{address}:{feed_port}")
            };
            ProxyEndpoint::new(uid, dial_addr, server_name)
        })
        .collect()
}

// D-PXY-15 (SRD PXY-07, PRL-07), D-PRL-09 (SRD PRL-07): the roster the relay's feed follows.
/// A [`ProxyRoster`] fed by a watch of the Pylon Service's EndpointSlices. Dropping it stops
/// the watch.
pub struct EndpointSliceRoster {
    sender: watch::Sender<Option<Vec<ProxyEndpoint>>>,
    cancel: CancellationToken,
    task: JoinHandle<()>,
}

impl Drop for EndpointSliceRoster {
    fn drop(&mut self) {
        self.cancel.cancel();
        self.task.abort();
    }
}

impl EndpointSliceRoster {
    /// Watches the EndpointSlices of `service` in `namespace` with `client` (RBAC: `get`, `list`
    /// and `watch` on `endpointslices.discovery.k8s.io` in that namespace). Must be called inside
    /// a Tokio runtime.
    pub fn start(
        client: kube::Client,
        namespace: &str,
        service: &str,
        feed_port: u16,
        server_name: impl Into<String>,
    ) -> Arc<Self> {
        let api: Api<EndpointSlice> = Api::namespaced(client, namespace);
        let config = watcher::Config::default().labels(&format!("{SERVICE_NAME_LABEL}={service}"));
        let (sender, _) = watch::channel(None);
        let cancel = CancellationToken::new();
        let task = tokio::spawn(follow(
            watcher(api, config),
            sender.clone(),
            RosterShape {
                feed_port,
                server_name: server_name.into(),
                service: service.to_owned(),
            },
            Duration::from_secs(1),
            cancel.clone(),
        ));
        Arc::new(Self {
            sender,
            cancel,
            task,
        })
    }

    /// The roster now.
    pub fn get(&self) -> Option<Vec<ProxyEndpoint>> {
        self.sender.borrow().clone()
    }
}

impl ProxyRoster for EndpointSliceRoster {
    fn subscribe(&self) -> watch::Receiver<Option<Vec<ProxyEndpoint>>> {
        self.sender.subscribe()
    }
}

/// What the roster's entries are made of, besides the slices.
struct RosterShape {
    feed_port: u16,
    server_name: String,
    service: String,
}

// D-PXY-15 (SRD PXY-07, PRL-07): the roster follows the watch; unknown until the first complete
// listing, replaced whole on every relist, kept through a failed watch.
/// Follows `events` (kube's EndpointSlice watcher) into `sender` until `cancel`: the slices of a
/// listing are applied together at its `InitDone` (the roster stays unknown until the first one),
/// `Apply` and `Delete` change one slice, and an error keeps the last roster and paces the next
/// poll by `error_pause` (the watcher retries on it).
async fn follow<S>(
    events: S,
    sender: watch::Sender<Option<Vec<ProxyEndpoint>>>,
    shape: RosterShape,
    error_pause: Duration,
    cancel: CancellationToken,
) where
    S: futures::Stream<Item = Result<watcher::Event<EndpointSlice>, watcher::Error>> + Send,
{
    let RosterShape {
        feed_port,
        server_name,
        service,
    } = shape;
    let mut slices: HashMap<String, EndpointSlice> = HashMap::new();
    // A relist's slices, applied at `InitDone`.
    let mut relisting: Option<HashMap<String, EndpointSlice>> = None;
    let mut stream = events.boxed();
    let mut failing = false;
    loop {
        let event = tokio::select! {
            () = cancel.cancelled() => return,
            event = stream.next() => event,
        };
        let Some(event) = event else { return };
        let event = match event {
            Ok(event) => {
                if failing {
                    tracing::info!(%service, "EndpointSlice watch recovered");
                    failing = false;
                }
                event
            }
            Err(error) => {
                if !failing {
                    tracing::warn!(%service, %error, "EndpointSlice watch failed; the last proxy roster stays");
                    failing = true;
                }
                // The watcher retries on its next poll; pace it.
                tokio::select! {
                    () = cancel.cancelled() => return,
                    () = tokio::time::sleep(error_pause) => {}
                }
                continue;
            }
        };
        let changed = match event {
            watcher::Event::Init => {
                relisting = Some(HashMap::new());
                false
            }
            watcher::Event::InitApply(slice) => {
                if let Some(relist) = relisting.as_mut() {
                    relist.insert(slice_key(&slice), slice);
                }
                false
            }
            watcher::Event::InitDone => {
                slices = relisting.take().unwrap_or_default();
                true
            }
            watcher::Event::Apply(slice) => {
                slices.insert(slice_key(&slice), slice);
                true
            }
            watcher::Event::Delete(slice) => {
                slices.remove(&slice_key(&slice));
                true
            }
        };
        // Before the first complete listing the roster stays unknown.
        if changed && relisting.is_none() {
            let roster = roster_from_slices(slices.values(), feed_port, &server_name);
            sender.send_if_modified(|current| {
                if current.as_ref() == Some(&roster) {
                    return false;
                }
                tracing::info!(%service, proxies = roster.len(), "proxy roster changed");
                *current = Some(roster);
                true
            });
        }
    }
}

fn slice_key(slice: &EndpointSlice) -> String {
    slice.metadata.name.clone().unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use k8s_openapi::api::core::v1::ObjectReference;
    use k8s_openapi::api::discovery::v1::{Endpoint, EndpointConditions};
    use k8s_openapi::apimachinery::pkg::apis::meta::v1::ObjectMeta;

    use super::*;

    const SERVER_NAME: &str = "pylon-pool-a.team-a.svc";

    fn endpoint(uid: Option<&str>, address: &str, serving: Option<bool>) -> Endpoint {
        Endpoint {
            addresses: vec![address.to_owned()],
            conditions: Some(EndpointConditions {
                ready: serving,
                serving,
                terminating: None,
            }),
            target_ref: uid.map(|uid| ObjectReference {
                kind: Some("Pod".to_owned()),
                uid: Some(uid.to_owned()),
                ..ObjectReference::default()
            }),
            ..Endpoint::default()
        }
    }

    fn slice(name: &str, address_type: &str, endpoints: Vec<Endpoint>) -> EndpointSlice {
        EndpointSlice {
            metadata: ObjectMeta {
                name: Some(name.to_owned()),
                ..ObjectMeta::default()
            },
            address_type: address_type.to_owned(),
            endpoints,
            ports: None,
        }
    }

    // D-PXY-15 (SRD PXY-07, PRL-07): one proxy replica per serving pod: its UID, its address with
    // the feed port, the Service's name for the certificate.
    #[test]
    fn serving_pods_become_proxy_replicas() {
        let slices = [slice(
            "pylon-pool-a-abc",
            "IPv4",
            vec![
                endpoint(Some("uid-2"), "10.0.0.2", Some(true)),
                endpoint(Some("uid-1"), "10.0.0.1", None),
                // Not serving: not expected.
                endpoint(Some("uid-3"), "10.0.0.3", Some(false)),
                // `serving` unset defers to `ready`: not ready, not expected.
                Endpoint {
                    conditions: Some(EndpointConditions {
                        ready: Some(false),
                        serving: None,
                        terminating: None,
                    }),
                    ..endpoint(Some("uid-5"), "10.0.0.5", None)
                },
                // Both unset: serving.
                Endpoint {
                    conditions: None,
                    ..endpoint(Some("uid-6"), "10.0.0.6", None)
                },
                // No pod behind it: skipped.
                endpoint(None, "10.0.0.4", Some(true)),
            ],
        )];
        assert_eq!(
            roster_from_slices(&slices, 4434, SERVER_NAME),
            [
                ProxyEndpoint::new("uid-1", "10.0.0.1:4434", SERVER_NAME),
                ProxyEndpoint::new("uid-2", "10.0.0.2:4434", SERVER_NAME),
                ProxyEndpoint::new("uid-6", "10.0.0.6:4434", SERVER_NAME),
            ]
        );
    }

    // D-PXY-15 (SRD PXY-07): a terminating pod that still serves stays, so its draining report
    // reaches Stargate; a dual-stack pod is one replica, IPv4 first; IPv6 is bracketed.
    #[test]
    fn terminating_and_dual_stack_pods() {
        let mut terminating = endpoint(Some("uid-1"), "10.0.0.1", Some(true));
        terminating.conditions.as_mut().unwrap().terminating = Some(true);
        terminating.conditions.as_mut().unwrap().ready = Some(false);
        let slices = [
            slice(
                "pylon-pool-a-v6",
                "IPv6",
                vec![
                    endpoint(Some("uid-1"), "fd00::1", Some(true)),
                    endpoint(Some("uid-2"), "fd00::2", Some(true)),
                ],
            ),
            slice("pylon-pool-a-v4", "IPv4", vec![terminating]),
        ];
        assert_eq!(
            roster_from_slices(&slices, 4434, SERVER_NAME),
            [
                ProxyEndpoint::new("uid-1", "10.0.0.1:4434", SERVER_NAME),
                ProxyEndpoint::new("uid-2", "[fd00::2]:4434", SERVER_NAME),
            ]
        );
    }

    #[test]
    fn no_slices_no_proxies() {
        assert!(roster_from_slices(&[], 4434, SERVER_NAME).is_empty());
    }

    /// One watcher event, as the fake watch stream delivers it.
    type WatchEvent = Result<watcher::Event<EndpointSlice>, watcher::Error>;

    /// The roster's watch loop on a fake watcher stream the test feeds.
    fn follow_fake() -> (
        futures::channel::mpsc::UnboundedSender<WatchEvent>,
        watch::Receiver<Option<Vec<ProxyEndpoint>>>,
        CancellationToken,
    ) {
        let (events, stream) = futures::channel::mpsc::unbounded::<WatchEvent>();
        let (sender, roster) = watch::channel(None);
        let cancel = CancellationToken::new();
        tokio::spawn(follow(
            stream,
            sender,
            RosterShape {
                feed_port: 4434,
                server_name: SERVER_NAME.to_owned(),
                service: "pylon-pool-a".to_owned(),
            },
            Duration::from_millis(1),
            cancel.clone(),
        ));
        (events, roster, cancel)
    }

    fn ids(roster: &Option<Vec<ProxyEndpoint>>) -> Option<Vec<String>> {
        roster.as_ref().map(|roster| {
            roster
                .iter()
                .map(|endpoint| endpoint.replica_id.clone())
                .collect()
        })
    }

    async fn next_roster(
        roster: &mut watch::Receiver<Option<Vec<ProxyEndpoint>>>,
    ) -> Option<Vec<String>> {
        tokio::time::timeout(Duration::from_secs(5), roster.changed())
            .await
            .expect("a roster change")
            .unwrap();
        ids(&roster.borrow_and_update())
    }

    // D-PXY-15 (SRD PXY-07, PRL-07): the watch loop: unknown until the first complete listing (no
    // partial roster during it); then each apply and delete; a relist replaces the roster whole
    // (a slice not listed again is gone); a watch error keeps the last roster.
    #[tokio::test]
    async fn the_watch_loop_publishes_complete_rosters_only() {
        let (events, mut roster, cancel) = follow_fake();
        let send = |event: WatchEvent| events.unbounded_send(event).unwrap();
        let a = slice(
            "slice-a",
            "IPv4",
            vec![endpoint(Some("uid-1"), "10.0.0.1", Some(true))],
        );
        let b = slice(
            "slice-b",
            "IPv4",
            vec![endpoint(Some("uid-2"), "10.0.0.2", Some(true))],
        );

        // The first listing: nothing published until it is complete.
        send(Ok(watcher::Event::Init));
        send(Ok(watcher::Event::InitApply(a.clone())));
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert_eq!(
            ids(&roster.borrow()),
            None,
            "a partial listing is never published"
        );
        send(Ok(watcher::Event::InitApply(b.clone())));
        send(Ok(watcher::Event::InitDone));
        assert_eq!(
            next_roster(&mut roster).await,
            Some(vec!["uid-1".to_owned(), "uid-2".to_owned()])
        );

        // A pod added to a slice, then a slice deleted.
        let mut a2 = a.clone();
        a2.endpoints
            .push(endpoint(Some("uid-3"), "10.0.0.3", Some(true)));
        send(Ok(watcher::Event::Apply(a2.clone())));
        assert_eq!(
            next_roster(&mut roster).await,
            Some(vec![
                "uid-1".to_owned(),
                "uid-2".to_owned(),
                "uid-3".to_owned()
            ])
        );
        send(Ok(watcher::Event::Delete(b.clone())));
        assert_eq!(
            next_roster(&mut roster).await,
            Some(vec!["uid-1".to_owned(), "uid-3".to_owned()])
        );

        // A watch error keeps the roster; the relist that follows replaces it whole, and only
        // when complete.
        send(Err(watcher::Error::NoResourceVersion));
        send(Ok(watcher::Event::Init));
        let c = slice(
            "slice-c",
            "IPv4",
            vec![endpoint(Some("uid-4"), "10.0.0.4", Some(true))],
        );
        send(Ok(watcher::Event::InitApply(c)));
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert_eq!(
            ids(&roster.borrow()),
            Some(vec!["uid-1".to_owned(), "uid-3".to_owned()]),
            "the last roster stays through an error and a relist in progress"
        );
        send(Ok(watcher::Event::InitDone));
        assert_eq!(
            next_roster(&mut roster).await,
            Some(vec!["uid-4".to_owned()])
        );
        cancel.cancel();
    }

    // D-PXY-15 (SRD PXY-07, PRL-07): a pod that turns unready (serving false, not terminating)
    // leaves the roster at the next slice update; a terminating pod that still serves stays.
    #[tokio::test]
    async fn an_unready_pod_leaves_the_roster() {
        let (events, mut roster, cancel) = follow_fake();
        let send = |event: WatchEvent| events.unbounded_send(event).unwrap();
        let with = |serving: bool, terminating: bool| {
            let mut pylon = endpoint(Some("uid-1"), "10.0.0.1", Some(serving));
            pylon.conditions.as_mut().unwrap().terminating = Some(terminating);
            slice(
                "slice-a",
                "IPv4",
                vec![pylon, endpoint(Some("uid-2"), "10.0.0.2", Some(true))],
            )
        };
        send(Ok(watcher::Event::Init));
        send(Ok(watcher::Event::InitApply(with(true, false))));
        send(Ok(watcher::Event::InitDone));
        assert_eq!(
            next_roster(&mut roster).await,
            Some(vec!["uid-1".to_owned(), "uid-2".to_owned()])
        );
        send(Ok(watcher::Event::Apply(with(false, false))));
        assert_eq!(
            next_roster(&mut roster).await,
            Some(vec!["uid-2".to_owned()]),
            "unready and not terminating: gone"
        );
        send(Ok(watcher::Event::Apply(with(true, true))));
        assert_eq!(
            next_roster(&mut roster).await,
            Some(vec!["uid-1".to_owned(), "uid-2".to_owned()]),
            "terminating but serving: listed"
        );
        cancel.cancel();
    }
}
