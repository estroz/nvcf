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

//! Audit events: state-changing management actions as CloudEvents to a configurable sink.
//!
//! Implements SDD 4.7, D-SEC-06 (SRD PSA-04, PSA-12; the SEC-8 compliance path of SDD 4.2, which
//! D-SEC-09 points to): Stargate emits each applied drain, each break-glass drain change and
//! each applied issuer registry change as a CloudEvent ([`AuditEventKind`]). The sink is a setting ([`AuditSinkConfig`]):
//!
//! - `log` (default, OSS): one structured log line per event, target `stargate::audit`, with the
//!   whole event as JSON in the `event` field.
//! - `http`: each event is POSTed to a URL in CloudEvents structured mode
//!   (`application/cloudevents+json`), with an optional bearer token file re-read per request.
//!   NVIDIA deployments point it at Kratos Audit.
//!
//! Bounded by design: the `http` sink has one queue of `queue_capacity` events (default 1,024)
//! and one sender task that posts them in order with a timeout. An event that finds the queue
//! full is dropped, and an event the sink refuses or cannot take (an error status, a timeout, a
//! connection failure) is dropped after one attempt; both are counted in
//! `stargate_l2_audit_events_total{sink,result}` and logged at warn. Emitting never blocks and
//! never fails the drain path, so a sink outage cannot hold back a drain (SRD RES-12).
//!
//! Every replica emits its own events: each one applies the drain set itself, so a drain
//! applied in a region of three replicas yields three `drain.applied` events, told apart by
//! `source` (the replica). Consumers that want one event per drain deduplicate on `subject` and
//! `type`.
//!
//! Issuer registry changes: Stargate polls the registry file and applies a changed, valid file
//! without a restart (D-SG-19). Each applied change after startup is an
//! `issuer_registry.applied` event ([`run_issuer_registry_audit`]) carrying the revisions and the
//! clusters (by ID and issuer URL) and namespaces added, removed or changed. The registry holds
//! no secrets, and the event carries only names, never key material or file paths. The file
//! loaded at startup is the baseline, not an event.
//!
//! Deviation (D-SEC-06): the SDD also lists drain merges and declaration deletions as audit
//! events. Both happen in CI, not in Stargate, so CI emits them; the sink here is Stargate's.

use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use anyhow::{Context, Result};
use serde::Serialize;
use stargate_runtime::CriticalTaskGroup;
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;
use tracing::{info, warn};

use crate::auth::issuer_registry::{RegistrySnapshot, TrustedCluster};
use crate::metrics::StargateMetrics;

/// The CloudEvents specification version of every event.
pub const CLOUDEVENTS_SPEC_VERSION: &str = "1.0";
/// Content type of a structured-mode CloudEvent POST.
pub const CLOUDEVENTS_CONTENT_TYPE: &str = "application/cloudevents+json";
/// Default `--audit-queue-capacity`.
pub const DEFAULT_AUDIT_QUEUE_CAPACITY: usize = 1024;
/// Largest `--audit-queue-capacity`: bounds what a long sink outage can hold in memory.
pub const MAX_AUDIT_QUEUE_CAPACITY: usize = 65_536;
/// Default `--audit-http-timeout-ms`.
pub const DEFAULT_AUDIT_HTTP_TIMEOUT: Duration = Duration::from_secs(5);

/// Where audit events go.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub enum AuditSinkConfig {
    /// A structured log line per event (the OSS default).
    #[default]
    Log,
    /// POST each event to `url`.
    Http {
        /// `http` or `https` URL of the collector (Kratos Audit in NVIDIA deployments).
        url: String,
        /// Bearer token file, re-read on every POST so a rotated token needs no restart.
        token_path: Option<PathBuf>,
    },
}

impl AuditSinkConfig {
    /// The `sink` label of the audit metrics: `log` or `http`.
    pub fn label(&self) -> &'static str {
        match self {
            Self::Log => "log",
            Self::Http { .. } => "http",
        }
    }
}

// D-SEC-06 (SRD PSA-04, PSA-12): the audit sink is a setting; the default is the structured log.
/// Audit settings (`--audit-*`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuditConfig {
    pub sink: AuditSinkConfig,
    /// The CloudEvents `source` of this replica's events, for example
    /// `/l2/stargate/us-east-1/stargate-0`.
    pub source: String,
    /// Events the `http` sink holds before it drops new ones (at least 1).
    pub queue_capacity: usize,
    /// Deadline of one POST, connection included.
    pub http_timeout: Duration,
}

impl Default for AuditConfig {
    fn default() -> Self {
        Self {
            sink: AuditSinkConfig::Log,
            source: "/l2/stargate".to_owned(),
            queue_capacity: DEFAULT_AUDIT_QUEUE_CAPACITY,
            http_timeout: DEFAULT_AUDIT_HTTP_TIMEOUT,
        }
    }
}

impl AuditConfig {
    /// Checks the settings: a non-empty source, a capacity from 1 to
    /// [`MAX_AUDIT_QUEUE_CAPACITY`], a positive timeout, and an `http` or `https` URL for the
    /// `http` sink. Error messages carry the URL redacted ([`redact_url`]).
    pub fn validate(&self) -> Result<(), String> {
        if self.source.trim().is_empty() {
            return Err("the audit event source must not be empty".to_owned());
        }
        if !(1..=MAX_AUDIT_QUEUE_CAPACITY).contains(&self.queue_capacity) {
            return Err(format!(
                "the audit queue capacity must be from 1 to {MAX_AUDIT_QUEUE_CAPACITY}"
            ));
        }
        if self.http_timeout.is_zero() {
            return Err("the audit HTTP timeout must be greater than zero".to_owned());
        }
        if let AuditSinkConfig::Http { url, .. } = &self.sink {
            let parsed =
                url::Url::parse(url).map_err(|error| format!("invalid audit HTTP URL: {error}"))?;
            if !matches!(parsed.scheme(), "http" | "https") {
                return Err(format!(
                    "the audit HTTP URL must be http or https: {}",
                    redact_url(url)
                ));
            }
        }
        Ok(())
    }
}

/// What happened, as the CloudEvent `type` says.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AuditEventKind {
    /// A drain entry came in force on this replica (either source).
    DrainApplied,
    /// A drain entry in force changed (reason, deadline, `endsAt` or selector).
    DrainChanged,
    /// A drain entry stopped applying at its `endsAt`.
    DrainEnded,
    /// A drain entry's key left its ConfigMap.
    DrainRemoved,
    /// An entry of the break-glass ConfigMap was added or modified, valid or not.
    BreakGlassEdited,
    /// A changed issuer registry was applied.
    IssuerRegistryApplied,
}

impl AuditEventKind {
    /// The CloudEvent `type`.
    pub fn event_type(self) -> &'static str {
        match self {
            Self::DrainApplied => "com.nvidia.l2.stargate.drain.applied",
            Self::DrainChanged => "com.nvidia.l2.stargate.drain.changed",
            Self::DrainEnded => "com.nvidia.l2.stargate.drain.ended",
            Self::DrainRemoved => "com.nvidia.l2.stargate.drain.removed",
            Self::BreakGlassEdited => "com.nvidia.l2.stargate.drain.breakglass_edited",
            Self::IssuerRegistryApplied => "com.nvidia.l2.stargate.issuer_registry.applied",
        }
    }
}

// D-SEC-06 (SRD PSA-04, PSA-12): one audit event, CloudEvents 1.0 structured mode.
/// One audit event as a CloudEvent (structured JSON mode).
#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct CloudEvent {
    pub specversion: &'static str,
    /// Unique per event (UUID v4).
    pub id: String,
    /// The emitting replica ([`AuditConfig::source`]).
    pub source: String,
    #[serde(rename = "type")]
    pub event_type: &'static str,
    /// What the event is about, for drains `<source>/<entry name>` (`managed/upgrade-a`).
    pub subject: String,
    /// RFC 3339, UTC.
    pub time: String,
    pub datacontenttype: &'static str,
    pub data: serde_json::Value,
}

#[derive(Debug)]
enum Sink {
    Log,
    Http(mpsc::Sender<CloudEvent>),
}

struct Inner {
    source: String,
    sink: Sink,
    sink_label: &'static str,
    metrics: Option<Arc<StargateMetrics>>,
    dropped: AtomicU64,
}

/// Emits audit events to the configured sink. Cheap to clone; [`Self::disabled`] emits nothing.
#[derive(Clone, Default)]
pub struct AuditEmitter {
    inner: Option<Arc<Inner>>,
}

impl std::fmt::Debug for AuditEmitter {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("AuditEmitter")
            .field("sink", &self.inner.as_ref().map(|inner| inner.sink_label))
            .finish()
    }
}

impl AuditEmitter {
    /// An emitter that drops every event without counting it (tests, embedding).
    pub fn disabled() -> Self {
        Self::default()
    }

    /// Builds the emitter of `config` and, for the `http` sink, starts its sender task on
    /// `tasks`; the task stops at shutdown, dropping what is still queued.
    pub fn start(
        config: &AuditConfig,
        metrics: Option<Arc<StargateMetrics>>,
        tasks: &CriticalTaskGroup,
    ) -> Result<Self> {
        config.validate().map_err(anyhow::Error::msg)?;
        match &config.sink {
            AuditSinkConfig::Log => Ok(Self::with_sink(config, Sink::Log, metrics)),
            AuditSinkConfig::Http { url, token_path } => {
                let client = reqwest::Client::builder()
                    .timeout(config.http_timeout)
                    .redirect(reqwest::redirect::Policy::none())
                    .build()
                    .context("failed to build the audit HTTP client")?;
                let (sender, receiver) = mpsc::channel(config.queue_capacity);
                let emitter = Self::with_sink(config, Sink::Http(sender), metrics);
                tasks.task_tracker().spawn(run_http_sink(
                    receiver,
                    HttpSink {
                        client,
                        url: url.clone(),
                        token_path: token_path.clone(),
                    },
                    emitter.clone(),
                    tasks.shutdown_signal(),
                ));
                info!(url = %redact_url(url), capacity = config.queue_capacity, "audit events go to an HTTP sink");
                Ok(emitter)
            }
        }
    }

    fn with_sink(config: &AuditConfig, sink: Sink, metrics: Option<Arc<StargateMetrics>>) -> Self {
        let sink_label = config.sink.label();
        if let Some(metrics) = &metrics {
            for result in [
                "emitted",
                "delivered",
                "dropped_queue_full",
                "dropped_sink_error",
            ] {
                metrics.l2_audit_events_total(sink_label, result).inc_by(0);
            }
        }
        Self {
            inner: Some(Arc::new(Inner {
                source: config.source.clone(),
                sink,
                sink_label,
                metrics,
                dropped: AtomicU64::new(0),
            })),
        }
    }

    // D-SEC-06 (SRD PSA-04, PSA-12): emitting never blocks; a full queue drops and counts.
    /// Emits one event of `kind` about `subject` with `data`. Never blocks: with the `http` sink
    /// a full queue drops the event and counts it.
    pub fn emit(&self, kind: AuditEventKind, subject: String, data: serde_json::Value) {
        let Some(inner) = &self.inner else {
            return;
        };
        let event = CloudEvent {
            specversion: CLOUDEVENTS_SPEC_VERSION,
            id: uuid::Uuid::new_v4().to_string(),
            source: inner.source.clone(),
            event_type: kind.event_type(),
            subject,
            time: crate::drains::rfc3339(crate::drains::unix_now_ms()),
            datacontenttype: "application/json",
            data,
        };
        match &inner.sink {
            Sink::Log => {
                let json = serde_json::to_string(&event).unwrap_or_default();
                info!(
                    target: "stargate::audit",
                    event_type = event.event_type,
                    subject = %event.subject,
                    event = %json,
                    "audit event"
                );
                self.count("emitted");
            }
            Sink::Http(sender) => match sender.try_send(event) {
                Ok(()) => self.count("emitted"),
                Err(mpsc::error::TrySendError::Full(event)) => {
                    self.record_drop("dropped_queue_full");
                    warn!(
                        event_type = event.event_type,
                        subject = %event.subject,
                        "audit queue full; audit event dropped"
                    );
                }
                Err(mpsc::error::TrySendError::Closed(event)) => {
                    self.record_drop("dropped_sink_error");
                    warn!(
                        event_type = event.event_type,
                        subject = %event.subject,
                        "audit sink stopped; audit event dropped"
                    );
                }
            },
        }
    }

    /// Events dropped so far (queue full or sink error).
    pub fn dropped(&self) -> u64 {
        self.inner
            .as_ref()
            .map_or(0, |inner| inner.dropped.load(Ordering::Relaxed))
    }

    fn count(&self, result: &str) {
        if let Some(inner) = &self.inner
            && let Some(metrics) = &inner.metrics
        {
            metrics
                .l2_audit_events_total(inner.sink_label, result)
                .inc();
        }
    }

    fn record_drop(&self, result: &str) {
        if let Some(inner) = &self.inner {
            inner.dropped.fetch_add(1, Ordering::Relaxed);
        }
        self.count(result);
    }

    /// An `http`-sink emitter whose queue the caller drains (tests).
    #[cfg(test)]
    pub(crate) fn with_test_queue(
        config: &AuditConfig,
        metrics: Option<Arc<StargateMetrics>>,
    ) -> (Self, mpsc::Receiver<CloudEvent>) {
        let (sender, receiver) = mpsc::channel(config.queue_capacity);
        (
            Self::with_sink(config, Sink::Http(sender), metrics),
            receiver,
        )
    }
}

// D-SEC-06 (SRD PSA-04, PSA-12): issuer registry changes are audit events.
/// What changed between two registry snapshots, as audit event data: revisions, clusters added
/// and removed (ID and issuer URL), clusters whose entry changed (ID), and namespaces added and
/// removed (`<cluster>/<namespace>`). Names only: no keys, CA paths or other file contents.
pub(crate) fn issuer_registry_change(
    previous: &RegistrySnapshot,
    current: &RegistrySnapshot,
) -> serde_json::Value {
    let clusters = |snapshot: &RegistrySnapshot| {
        snapshot
            .clusters()
            .map(|cluster| (cluster.config.cluster_id.clone(), cluster.clone()))
            .collect::<BTreeMap<_, _>>()
    };
    let namespaces =
        |snapshot: &RegistrySnapshot| {
            snapshot
                .clusters()
                .flat_map(|cluster| {
                    cluster.config.namespaces.iter().map(|namespace| {
                        format!("{}/{}", cluster.config.cluster_id, namespace.name)
                    })
                })
                .collect::<BTreeSet<_>>()
        };
    let (before, after) = (clusters(previous), clusters(current));
    let cluster_summary = |ids: Vec<&String>, from: &BTreeMap<String, Arc<TrustedCluster>>| {
        ids.into_iter()
            .map(|id| serde_json::json!({"clusterId": id, "issuer": from[id].config.issuer}))
            .collect::<Vec<_>>()
    };
    let added = after
        .keys()
        .filter(|id| !before.contains_key(*id))
        .collect();
    let removed = before
        .keys()
        .filter(|id| !after.contains_key(*id))
        .collect();
    let changed: Vec<&String> = after
        .iter()
        .filter(|(id, cluster)| {
            before
                .get(*id)
                .is_some_and(|old| old.config != cluster.config)
        })
        .map(|(id, _)| id)
        .collect();
    let (namespaces_before, namespaces_after) = (namespaces(previous), namespaces(current));
    serde_json::json!({
        "revision": current.revision,
        "previousRevision": previous.revision,
        "addedClusters": cluster_summary(added, &after),
        "removedClusters": cluster_summary(removed, &before),
        "changedClusters": changed,
        "addedNamespaces": namespaces_after.difference(&namespaces_before).collect::<Vec<_>>(),
        "removedNamespaces": namespaces_before.difference(&namespaces_after).collect::<Vec<_>>(),
    })
}

// D-SEC-06 (SRD PSA-04, PSA-12): every registry change applied after startup is audited.
/// Emits an `issuer_registry.applied` event for every snapshot `registry` publishes after the
/// one current when this starts, until `shutdown` or the registry is dropped.
pub(crate) async fn run_issuer_registry_audit(
    mut registry: tokio::sync::watch::Receiver<Arc<RegistrySnapshot>>,
    audit: AuditEmitter,
    shutdown: CancellationToken,
) {
    let mut previous = registry.borrow_and_update().clone();
    loop {
        tokio::select! {
            _ = shutdown.cancelled() => return,
            changed = registry.changed() => {
                if changed.is_err() {
                    return;
                }
            }
        }
        let current = registry.borrow_and_update().clone();
        audit.emit(
            AuditEventKind::IssuerRegistryApplied,
            format!("issuer_registry/{}", current.revision),
            issuer_registry_change(&previous, &current),
        );
        previous = current;
    }
}

// D-SEC-06 (SRD PSA-04, PSA-12): the collector URL may carry credentials; logs never do.
/// The URL for logs: scheme, host, port and path only, without userinfo, query or fragment.
/// A URL that does not parse is shown as `<invalid URL>`.
pub fn redact_url(url: &str) -> String {
    match url::Url::parse(url) {
        Ok(mut parsed) => {
            let _ = parsed.set_username("");
            let _ = parsed.set_password(None);
            parsed.set_query(None);
            parsed.set_fragment(None);
            parsed.to_string()
        }
        Err(_) => "<invalid URL>".to_owned(),
    }
}

struct HttpSink {
    client: reqwest::Client,
    url: String,
    token_path: Option<PathBuf>,
}

impl HttpSink {
    async fn post(&self, event: &CloudEvent) -> Result<()> {
        let body = serde_json::to_vec(event).context("failed to encode the audit event")?;
        let mut request = self
            .client
            .post(&self.url)
            .header(http::header::CONTENT_TYPE, CLOUDEVENTS_CONTENT_TYPE)
            .body(body);
        if let Some(path) = &self.token_path {
            let token = tokio::fs::read_to_string(path)
                .await
                .with_context(|| format!("failed to read the audit token {}", path.display()))?;
            request = request.bearer_auth(token.trim());
        }
        // reqwest's error text includes the request URL; drop it so credentials in the URL's
        // userinfo or query never reach the logs.
        let response = request
            .send()
            .await
            .map_err(reqwest::Error::without_url)
            .context("audit POST failed")?;
        let status = response.status();
        anyhow::ensure!(status.is_success(), "audit sink answered {status}");
        Ok(())
    }
}

/// Posts queued events one at a time until `shutdown`. A failed POST drops its event (one
/// attempt, counted); the next event is tried as usual, so the sink recovers without a restart.
async fn run_http_sink(
    mut receiver: mpsc::Receiver<CloudEvent>,
    sink: HttpSink,
    emitter: AuditEmitter,
    shutdown: CancellationToken,
) {
    loop {
        let event = tokio::select! {
            _ = shutdown.cancelled() => return,
            event = receiver.recv() => match event {
                Some(event) => event,
                None => return,
            },
        };
        match sink.post(&event).await {
            Ok(()) => emitter.count("delivered"),
            Err(error) => {
                emitter.record_drop("dropped_sink_error");
                warn!(
                    event_type = event.event_type,
                    subject = %event.subject,
                    error = %format!("{error:#}"),
                    "audit event not delivered; dropped"
                );
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn counter(metrics: &StargateMetrics, sink: &str, result: &str) -> f64 {
        metrics
            .registry()
            .gather()
            .iter()
            .filter(|family| family.name() == "stargate_l2_audit_events_total")
            .flat_map(|family| family.get_metric().to_vec())
            .find(|metric| {
                let label = |name: &str| {
                    metric
                        .get_label()
                        .iter()
                        .find(|label| label.name() == name)
                        .map(|label| label.value().to_owned())
                };
                label("sink").as_deref() == Some(sink) && label("result").as_deref() == Some(result)
            })
            .map_or(0.0, |metric| metric.get_counter().value())
    }

    // D-SEC-06 (SRD PSA-04, PSA-12): the event is a CloudEvents 1.0 structured-mode document.
    #[tokio::test]
    async fn an_event_has_the_cloudevents_shape() {
        let config = AuditConfig {
            source: "/l2/stargate/r1/stargate-0".to_owned(),
            queue_capacity: 4,
            ..AuditConfig::default()
        };
        let (emitter, mut queue) = AuditEmitter::with_test_queue(&config, None);
        emitter.emit(
            AuditEventKind::DrainApplied,
            "breakglass/upgrade-a".to_owned(),
            serde_json::json!({"source": "breakglass", "drain": "upgrade-a"}),
        );
        let event = queue.recv().await.expect("queued event");
        let json = serde_json::to_value(&event).expect("event JSON");
        assert_eq!(json["specversion"], "1.0");
        assert_eq!(json["type"], "com.nvidia.l2.stargate.drain.applied");
        assert_eq!(json["source"], "/l2/stargate/r1/stargate-0");
        assert_eq!(json["subject"], "breakglass/upgrade-a");
        assert_eq!(json["datacontenttype"], "application/json");
        assert_eq!(json["data"]["drain"], "upgrade-a");
        assert!(uuid::Uuid::parse_str(json["id"].as_str().unwrap()).is_ok());
        let time = json["time"].as_str().unwrap();
        assert!(
            time.parse::<k8s_openapi::jiff::Timestamp>().is_ok(),
            "time is RFC 3339: {time}"
        );
        let keys: Vec<&str> = json
            .as_object()
            .unwrap()
            .keys()
            .map(String::as_str)
            .collect();
        assert_eq!(
            keys.len(),
            8,
            "only the CloudEvents attributes and data: {keys:?}"
        );
    }

    // D-SEC-06 (SRD PSA-04, PSA-12): a full queue drops new events and counts them; emitting
    // never blocks.
    #[tokio::test]
    async fn a_full_queue_drops_and_counts() {
        let metrics = StargateMetrics::new().expect("metrics");
        let config = AuditConfig {
            sink: AuditSinkConfig::Http {
                url: "http://127.0.0.1:9/audit".to_owned(),
                token_path: None,
            },
            queue_capacity: 2,
            ..AuditConfig::default()
        };
        let (emitter, mut queue) = AuditEmitter::with_test_queue(&config, Some(metrics.clone()));
        for index in 0..5 {
            emitter.emit(
                AuditEventKind::DrainRemoved,
                format!("managed/d{index}"),
                serde_json::Value::Null,
            );
        }
        assert_eq!(emitter.dropped(), 3);
        assert_eq!(counter(&metrics, "http", "emitted"), 2.0);
        assert_eq!(counter(&metrics, "http", "dropped_queue_full"), 3.0);
        // The queue kept the oldest events, in order.
        assert_eq!(queue.recv().await.unwrap().subject, "managed/d0");
        assert_eq!(queue.recv().await.unwrap().subject, "managed/d1");
        // Room again: the next event is queued.
        emitter.emit(
            AuditEventKind::DrainRemoved,
            "managed/d5".to_owned(),
            serde_json::Value::Null,
        );
        assert_eq!(emitter.dropped(), 3);
        assert_eq!(queue.recv().await.unwrap().subject, "managed/d5");
    }

    // D-SEC-06 (SRD PSA-04, PSA-12): the HTTP sink POSTs structured CloudEvents with the bearer
    // token, and a sink that is down drops and counts without stopping the sender.
    #[tokio::test]
    async fn the_http_sink_posts_events_and_drops_when_the_sink_fails() {
        use std::sync::Mutex;

        let received: Arc<Mutex<Vec<(String, String, serde_json::Value)>>> = Arc::default();
        let failing = Arc::new(std::sync::atomic::AtomicBool::new(true));
        let app = {
            let received = received.clone();
            let failing = failing.clone();
            axum::Router::new().route(
                "/audit",
                axum::routing::post(move |headers: http::HeaderMap, body: axum::body::Bytes| {
                    let received = received.clone();
                    let failing = failing.clone();
                    async move {
                        if failing.load(Ordering::Relaxed) {
                            return http::StatusCode::SERVICE_UNAVAILABLE;
                        }
                        let header = |name: &str| {
                            headers
                                .get(name)
                                .and_then(|value| value.to_str().ok())
                                .unwrap_or_default()
                                .to_owned()
                        };
                        received.lock().unwrap().push((
                            header("content-type"),
                            header("authorization"),
                            serde_json::from_slice(&body).unwrap(),
                        ));
                        http::StatusCode::ACCEPTED
                    }
                }),
            )
        };
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });

        let token = tempfile::NamedTempFile::new().unwrap();
        std::fs::write(token.path(), "audit-token\n").unwrap();
        let metrics = StargateMetrics::new().expect("metrics");
        let config = AuditConfig {
            sink: AuditSinkConfig::Http {
                url: format!("http://{addr}/audit"),
                token_path: Some(token.path().to_owned()),
            },
            source: "/l2/stargate/r1/stargate-0".to_owned(),
            ..AuditConfig::default()
        };
        let (tasks, _failures) = CriticalTaskGroup::new("audit test");
        let emitter = AuditEmitter::start(&config, Some(metrics.clone()), &tasks).unwrap();

        emitter.emit(
            AuditEventKind::DrainApplied,
            "managed/a".to_owned(),
            serde_json::json!({"drain": "a"}),
        );
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        while counter(&metrics, "http", "dropped_sink_error") < 1.0 {
            assert!(
                tokio::time::Instant::now() < deadline,
                "failure not counted"
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(emitter.dropped(), 1);

        failing.store(false, Ordering::Relaxed);
        emitter.emit(
            AuditEventKind::BreakGlassEdited,
            "breakglass/b".to_owned(),
            serde_json::json!({"drain": "b"}),
        );
        while counter(&metrics, "http", "delivered") < 1.0 {
            assert!(
                tokio::time::Instant::now() < deadline,
                "event not delivered"
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        let received = received.lock().unwrap().clone();
        assert_eq!(received.len(), 1);
        let (content_type, authorization, event) = &received[0];
        assert_eq!(content_type, CLOUDEVENTS_CONTENT_TYPE);
        assert_eq!(authorization, "Bearer audit-token");
        assert_eq!(
            event["type"],
            "com.nvidia.l2.stargate.drain.breakglass_edited"
        );
        assert_eq!(event["subject"], "breakglass/b");
        tasks.begin_shutdown();
    }

    // D-SEC-06 (SRD PSA-04, PSA-12): credentials in the collector URL never reach the logs.
    #[test]
    fn the_logged_url_has_no_userinfo_or_query() {
        assert_eq!(
            redact_url("https://user:secret@kratos.example:8443/v1/events?key=abc#frag"),
            "https://kratos.example:8443/v1/events"
        );
        assert_eq!(redact_url("not a url"), "<invalid URL>");
        let error = AuditConfig {
            sink: AuditSinkConfig::Http {
                url: "ftp://user:secret@kratos.example/?key=abc".to_owned(),
                token_path: None,
            },
            ..AuditConfig::default()
        }
        .validate()
        .unwrap_err();
        assert!(
            !error.contains("secret") && !error.contains("abc"),
            "{error}"
        );
    }

    // D-SEC-06 (SRD PSA-04, PSA-12): a POST failure is logged without the URL.
    #[tokio::test]
    async fn a_post_error_does_not_carry_the_url() {
        let sink = HttpSink {
            client: reqwest::Client::new(),
            url: "http://user:secret@127.0.0.1:9/audit?key=abc".to_owned(),
            token_path: None,
        };
        let event = CloudEvent {
            specversion: CLOUDEVENTS_SPEC_VERSION,
            id: "1".to_owned(),
            source: "/l2/stargate".to_owned(),
            event_type: AuditEventKind::DrainApplied.event_type(),
            subject: "managed/a".to_owned(),
            time: "2026-12-21T00:00:00Z".to_owned(),
            datacontenttype: "application/json",
            data: serde_json::Value::Null,
        };
        let error = format!("{:#}", sink.post(&event).await.unwrap_err());
        assert!(
            !error.contains("secret") && !error.contains("key=abc"),
            "{error}"
        );
    }

    // D-SEC-06 (SRD PSA-04, PSA-12): an applied issuer registry change is an audit event with
    // the clusters and namespaces added, removed and changed; the startup file is the baseline.
    #[tokio::test]
    async fn an_applied_issuer_registry_change_is_audited() {
        use crate::auth::issuer_registry::{IssuerRegistry, ReloadOutcome};

        let cluster = |id: &str, namespaces: &[&str], region: &str| {
            let mut text = format!(
                "  - cluster_id: {id}\n    region: {region}\n    issuer: https://issuer.{id}\n    \
                 jwks: {{url: 'https://issuer.{id}/keys'}}\n    namespaces:\n"
            );
            for namespace in namespaces {
                text.push_str(&format!(
                    "      - name: {namespace}\n        identities:\n          - \
                     service_account: pool\n            rights: [serve]\n"
                ));
            }
            text
        };
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("registry.yaml");
        std::fs::write(
            &path,
            format!(
                "version: 1\nclusters:\n{}{}",
                cluster("c1", &["team-a"], "r1"),
                cluster("c2", &["team-x"], "r1")
            ),
        )
        .unwrap();
        let registry = IssuerRegistry::load(&path).unwrap();
        let (audit, mut queue) = AuditEmitter::with_test_queue(&AuditConfig::default(), None);
        let shutdown = CancellationToken::new();
        let task = tokio::spawn(run_issuer_registry_audit(
            registry.subscribe(),
            audit,
            shutdown.clone(),
        ));
        tokio::task::yield_now().await;
        assert!(
            queue.try_recv().is_err(),
            "the startup file is not an event"
        );

        // c1 gains team-b, c2 is removed, c3 is added.
        std::fs::write(
            &path,
            format!(
                "version: 1\nclusters:\n{}{}",
                cluster("c1", &["team-a", "team-b"], "r1"),
                cluster("c3", &["team-c"], "r2")
            ),
        )
        .unwrap();
        assert_eq!(registry.reload(), ReloadOutcome::Applied { revision: 2 });
        let event = tokio::time::timeout(Duration::from_secs(5), queue.recv())
            .await
            .expect("an event")
            .unwrap();
        assert_eq!(
            event.event_type,
            "com.nvidia.l2.stargate.issuer_registry.applied"
        );
        assert_eq!(event.subject, "issuer_registry/2");
        assert_eq!(
            event.data,
            serde_json::json!({
                "revision": 2,
                "previousRevision": 1,
                "addedClusters": [{"clusterId": "c3", "issuer": "https://issuer.c3"}],
                "removedClusters": [{"clusterId": "c2", "issuer": "https://issuer.c2"}],
                "changedClusters": ["c1"],
                "addedNamespaces": ["c1/team-b", "c3/team-c"],
                "removedNamespaces": ["c2/team-x"],
            })
        );
        assert!(!event.data.to_string().contains("keys"), "no JWKS source");
        shutdown.cancel();
        task.await.unwrap();
    }

    #[test]
    fn the_config_is_validated() {
        assert!(AuditConfig::default().validate().is_ok());
        let http = |url: &str| AuditConfig {
            sink: AuditSinkConfig::Http {
                url: url.to_owned(),
                token_path: None,
            },
            ..AuditConfig::default()
        };
        assert!(http("https://kratos.example/v1/events").validate().is_ok());
        assert!(http("ftp://kratos.example").validate().is_err());
        assert!(http("not a url").validate().is_err());
        assert!(
            AuditConfig {
                queue_capacity: 0,
                ..AuditConfig::default()
            }
            .validate()
            .is_err()
        );
    }
}
