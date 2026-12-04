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

//! The pool declaration file of a Pylon pool (SDD 3.6, D-PRL-01, D-PRL-06; SRD PRL-01, DSC-04,
//! DSC-11, MDL-09).
//!
//! Every replica of the pool mounts the same file (the L2 pool chart's values, rendered with
//! `toJson`), so every replica announces the same declaration in `poolHello`. The file is read at
//! startup (an invalid file fails startup) and then watched (`super::proxy`).
//!
//! # Format
//!
//! JSON, one object, unknown fields refused. Compatibility kept: this is the format of the Dynamo
//! frontend's declaration file (ai-dynamo/dynamo `lib/frontend/llm/src/l2/config.rs`,
//! `PoolConfig`, branch `l2/frontend`), field for field and rule for rule, except the default
//! and the only accepted `backend_kind`, which is `openai_http` for Pylon:
//!
//! ```json
//! {
//!   "backend_kind": "openai_http",
//!   "features": ["stateful_responses"],
//!   "routing_key": "team-a",
//!   "models": [{"name": "meta/llama-3.1-8b-instruct", "metadata": {"tier": "standard"}}],
//!   "desired_state": "active",
//!   "weight": 100
//! }
//! ```
//!
//! - `backend_kind`: optional, default `openai_http`; Pylon refuses any other kind.
//! - `features`: optional names from pool-link's `names` list; unknown names are dropped with a
//!   warning, so a file written for a newer release still loads (SRD SVC-04).
//! - `routing_key`: optional, not empty. Stargate refuses a `poolHello` whose key is not the one
//!   the namespace declares in its issuer registry (a permanent refusal, D-SEC-07).
//! - `models`: required, at least one, names unique and not empty; `metadata` is an optional
//!   string map, sent sorted by key.
//! - `desired_state`: `active` (default) or `draining`. A draining pool needs
//!   `drain_deadline_unix_ms`, or `drain_started_unix_ms`, from which the deadline is the start
//!   plus 5 minutes (pool-link's `DEFAULT_POOL_DRAIN`), so every replica announces the same
//!   deadline (D-SG-23); an active one may have neither.
//! - `weight`: optional, 0 to 100 (D-SG-25).
//!
//! # Reading the file
//!
//! [`read_declaration`] is the one reader, for startup and for the watcher: it reads at most
//! [`MAX_POOL_DECLARATION_BYTES`] (the control-frame cap; a larger file is refused without being
//! read whole), refuses text that is not UTF-8 instead of decoding it lossily, parses
//! ([`parse_pool_declaration`]) and checks that the declaration fits one `poolHello`
//! ([`check_announcement_size`], the Dynamo frontend's rule). A declaration that cannot be
//! announced therefore fails startup, and a change to one is refused by the watcher, instead of
//! failing every control stream at runtime.
//!
//! Design note (D-DEP-01, D-PRL-06): both pool proxies must parse this file identically, so by
//! the placement rule of D-DEP-01 the parser belongs in pool-link (`control::declaration`), where
//! it is moving. This copy follows the Dynamo frontend's rules and its tests mirror them. To
//! switch, replace the bodies of [`parse_pool_declaration`] and [`check_announcement_size`] with
//! pool-link's; [`read_declaration`] and everything that calls it stay.
//!
//! Design note (D-PRL-06): the size cap is the control-frame cap (256 KiB), not the frontend's
//! 1 MiB: a declaration must fit one `poolHello` frame anyway, and its JSON is no smaller than
//! the frame's encoding unless it carries padding.

use std::collections::{BTreeMap, BTreeSet};
use std::io::Read as _;
use std::path::Path;

use dynamo_pool_link::control::{DEFAULT_POOL_DRAIN, PoolDeclaration};
use dynamo_pool_link::names::{BackendKind, Feature, parse_declared_features};
use dynamo_pool_link::wire::control::{
    ControlFrame, DesiredState, MAX_CONNECTED_STARGATES, MAX_CONTROL_FRAME_BYTES,
    MAX_METADATA_ENTRIES_PER_MODEL, MAX_MODELS_PER_FRAME, MAX_POOL_WEIGHT, ModelAnnouncement,
    PoolHello, encode_control_frame,
};
use serde::Deserialize;

/// Largest declaration file read: the control-frame cap (256 KiB,
/// `wire::control::MAX_CONTROL_FRAME_BYTES`). A real declaration is a few KiB.
pub const MAX_POOL_DECLARATION_BYTES: u64 = MAX_CONTROL_FRAME_BYTES as u64;

/// Room reserved per connected Stargate ID (`<region>/<pod>`, D-DSC-01) when checking that a
/// declaration fits one `poolHello`: 128 bytes for each of `MAX_CONNECTED_STARGATES` IDs, as the
/// Dynamo frontend reserves.
pub const ANNOUNCEMENT_STARGATE_ID_BYTES: usize = 128;

/// Why a declaration file was refused. Startup fails with it; the watcher logs it and keeps the
/// declaration it has.
#[derive(Debug, thiserror::Error)]
pub enum DeclarationError {
    /// The file could not be read.
    #[error("cannot read the L2 pool declaration {path}: {source}")]
    Read {
        /// The file.
        path: String,
        /// The I/O error.
        source: std::io::Error,
    },
    /// The file is not a valid declaration.
    #[error("invalid L2 pool declaration {path}: {message}")]
    Invalid {
        /// The file.
        path: String,
        /// What is wrong.
        message: String,
    },
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct DeclarationFile {
    #[serde(default)]
    backend_kind: Option<BackendKind>,
    #[serde(default)]
    features: Vec<String>,
    #[serde(default)]
    routing_key: Option<String>,
    models: Vec<DeclarationModel>,
    #[serde(default)]
    desired_state: DesiredStateName,
    #[serde(default)]
    drain_started_unix_ms: Option<u64>,
    #[serde(default)]
    drain_deadline_unix_ms: Option<u64>,
    #[serde(default)]
    weight: Option<u8>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct DeclarationModel {
    name: String,
    #[serde(default)]
    metadata: BTreeMap<String, String>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "snake_case")]
enum DesiredStateName {
    #[default]
    Active,
    Draining,
}

// D-PRL-01 (SRD PRL-01, DSC-04, MDL-09), D-PRL-06 (SRD DSC-11): the pool's declaration, as the
// relay role announces it.
/// Parses and validates a declaration (the module docs list the rules). Returns the
/// declaration and the feature names this build does not know (not announced).
pub fn parse_pool_declaration(json: &str) -> Result<(PoolDeclaration, Vec<String>), String> {
    let file: DeclarationFile = serde_json::from_str(json).map_err(|error| error.to_string())?;
    let backend_kind = file.backend_kind.unwrap_or(BackendKind::OpenAiHttp);
    if backend_kind != BackendKind::OpenAiHttp {
        return Err(format!(
            "backend_kind {backend_kind} is not served by Pylon; expected openai_http"
        ));
    }
    if file.routing_key.as_deref() == Some("") {
        return Err("routing_key must not be empty".to_owned());
    }
    if file.models.is_empty() {
        return Err("models must list at least one model".to_owned());
    }
    if file.models.len() > MAX_MODELS_PER_FRAME {
        return Err(format!(
            "{} models exceed the limit of {MAX_MODELS_PER_FRAME}",
            file.models.len()
        ));
    }
    let mut names = BTreeSet::new();
    for model in &file.models {
        if model.name.trim().is_empty() {
            return Err("model names must not be empty".to_owned());
        }
        if !names.insert(model.name.as_str()) {
            return Err(format!("model {:?} is declared twice", model.name));
        }
        if model.metadata.len() > MAX_METADATA_ENTRIES_PER_MODEL {
            return Err(format!(
                "model {:?} has more than {MAX_METADATA_ENTRIES_PER_MODEL} metadata entries",
                model.name
            ));
        }
    }
    // D-SG-23 (SRD MDL-07), D-PRL-06 (SRD DSC-11): one deadline, computed from the file, so every
    // replica announces the same one.
    let (desired_state, drain_deadline_unix_ms) = match file.desired_state {
        DesiredStateName::Active => {
            if file.drain_started_unix_ms.is_some() || file.drain_deadline_unix_ms.is_some() {
                return Err(
                    "drain_started_unix_ms and drain_deadline_unix_ms need desired_state draining"
                        .to_owned(),
                );
            }
            (DesiredState::Active, None)
        }
        DesiredStateName::Draining => {
            let deadline = file.drain_deadline_unix_ms.or_else(|| {
                file.drain_started_unix_ms
                    .map(|started| started.saturating_add(DEFAULT_POOL_DRAIN.as_millis() as u64))
            });
            let Some(deadline) = deadline else {
                return Err(
                    "a draining pool needs drain_deadline_unix_ms or drain_started_unix_ms"
                        .to_owned(),
                );
            };
            (DesiredState::Draining, Some(deadline))
        }
    };
    if file.weight.is_some_and(|weight| weight > MAX_POOL_WEIGHT) {
        return Err(format!("weight must be at most {MAX_POOL_WEIGHT}"));
    }
    let declared = parse_declared_features(&file.features);
    let declaration = PoolDeclaration {
        backend_kind,
        features: declared.known,
        routing_key: file.routing_key,
        models: file
            .models
            .into_iter()
            .map(|model| ModelAnnouncement {
                name: model.name,
                metadata: model.metadata.into_iter().collect(),
            })
            .collect(),
        desired_state,
        drain_deadline_unix_ms,
        weight: file.weight,
    };
    // pool-link's own rules (wire limits) on top; they agree with the checks above.
    declaration.validate().map_err(|error| error.to_string())?;
    Ok((declaration, declared.unknown))
}

// D-PRL-01 (SRD PRL-01, DSC-04), D-PRL-06 (SRD DSC-11): a declaration that cannot be announced
// is refused when it is read, not at the first announcement.
/// Checks that a `poolHello` carrying `declaration` fits one control frame
/// (`MAX_CONTROL_FRAME_BYTES`, 256 KiB) with `replica_id`, the largest incarnation and revision,
/// and `MAX_CONNECTED_STARGATES` connected Stargate IDs of [`ANNOUNCEMENT_STARGATE_ID_BYTES`]
/// bytes each: the Dynamo frontend's `check_announcement_size`, rule for rule. Fails with the
/// encoder's message otherwise.
pub fn check_announcement_size(
    declaration: &PoolDeclaration,
    replica_id: &str,
) -> Result<(), String> {
    let features: BTreeSet<Feature> = declaration.features.iter().copied().collect();
    let hello = PoolHello {
        replica_id: replica_id.to_owned(),
        incarnation: u64::MAX,
        revision: u64::MAX,
        backend_kind: declaration.backend_kind.as_str().to_owned(),
        features: features
            .into_iter()
            .map(|feature| feature.as_str().to_owned())
            .collect(),
        routing_key: declaration.routing_key.clone(),
        models: declaration.models.clone(),
        desired_state: Some(declaration.desired_state),
        drain_deadline_unix_ms: declaration.drain_deadline_unix_ms,
        weight: declaration.weight,
        connected_stargates: vec![
            "s".repeat(ANNOUNCEMENT_STARGATE_ID_BYTES);
            MAX_CONNECTED_STARGATES
        ],
    };
    encode_control_frame(&ControlFrame::PoolHello(hello))
        .map(|_| ())
        .map_err(|error| {
            format!(
                "the declaration does not fit one poolHello control frame (limit \
                 {MAX_CONTROL_FRAME_BYTES} bytes, with room for {MAX_CONNECTED_STARGATES} \
                 connected Stargate IDs): {error}"
            )
        })
}

/// A declaration read from its file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReadDeclaration {
    /// The file's contents, as read.
    pub text: String,
    /// The declaration.
    pub declaration: PoolDeclaration,
    /// Declared feature names this build does not know; not announced.
    pub unknown_features: Vec<String>,
}

impl DeclarationError {
    /// Whether the file does not exist (the watcher's sign of a deleted declaration).
    pub fn is_not_found(&self) -> bool {
        matches!(self, Self::Read { source, .. } if source.kind() == std::io::ErrorKind::NotFound)
    }
}

/// The file's text: at most [`MAX_POOL_DECLARATION_BYTES`], read with a bound (a file that grows
/// past the cap is refused without being read whole), and strictly UTF-8. Blocking.
fn read_declaration_text(path: &Path) -> Result<String, DeclarationError> {
    let invalid = |message: String| DeclarationError::Invalid {
        path: path.display().to_string(),
        message,
    };
    let read_error = |source| DeclarationError::Read {
        path: path.display().to_string(),
        source,
    };
    let file = std::fs::File::open(path).map_err(read_error)?;
    let mut contents = Vec::new();
    file.take(MAX_POOL_DECLARATION_BYTES + 1)
        .read_to_end(&mut contents)
        .map_err(read_error)?;
    if contents.len() as u64 > MAX_POOL_DECLARATION_BYTES {
        return Err(invalid(format!(
            "larger than {MAX_POOL_DECLARATION_BYTES} bytes"
        )));
    }
    String::from_utf8(contents).map_err(|_| invalid("not UTF-8".to_owned()))
}

/// Parses already read `text` ([`parse_pool_declaration`]) and checks that `replica_id` can
/// announce it ([`check_announcement_size`]), naming `path` in errors.
fn declaration_from_text(
    path: &Path,
    text: String,
    replica_id: &str,
) -> Result<ReadDeclaration, DeclarationError> {
    let invalid = |message: String| DeclarationError::Invalid {
        path: path.display().to_string(),
        message,
    };
    let (declaration, unknown_features) = parse_pool_declaration(&text).map_err(invalid)?;
    check_announcement_size(&declaration, replica_id).map_err(invalid)?;
    Ok(ReadDeclaration {
        text,
        declaration,
        unknown_features,
    })
}

// D-PRL-06 (SRD DSC-11): one bounded, strict reader for startup and for the watcher.
/// Reads the declaration file at `path`: bounded, strictly UTF-8, parsed
/// ([`parse_pool_declaration`]) and checked to fit one `poolHello` from `replica_id`
/// ([`check_announcement_size`]). Blocking; the watcher calls it off the async runtime.
pub fn read_declaration(
    path: &Path,
    replica_id: &str,
) -> Result<ReadDeclaration, DeclarationError> {
    declaration_from_text(path, read_declaration_text(path)?, replica_id)
}

/// Reads the declaration file at startup ([`read_declaration`]) and logs the feature names this
/// build does not know.
pub fn load_pool_declaration(
    path: &Path,
    replica_id: &str,
) -> Result<PoolDeclaration, DeclarationError> {
    let read = read_declaration(path, replica_id)?;
    warn_unknown_features(path, &read.unknown_features);
    Ok(read.declaration)
}

/// Logs declared feature names this build does not know (they are not announced).
pub(crate) fn warn_unknown_features(path: &Path, unknown: &[String]) {
    if !unknown.is_empty() {
        tracing::warn!(
            path = %path.display(),
            unknown = ?unknown,
            "L2 pool declaration names features this build does not know; they are not announced"
        );
    }
}

#[cfg(test)]
mod tests {
    use dynamo_pool_link::names::Feature;

    use super::*;

    const POOL: &str = r#"{"models": [{"name": "model-a"}]}"#;

    // D-PRL-01 (SRD PRL-01, DSC-04), D-PRL-06 (SRD DSC-11): every field of the shared format.
    #[test]
    fn declaration_parses_every_field() {
        let (declaration, unknown) = parse_pool_declaration(
            r#"{
                "backend_kind": "openai_http",
                "features": ["stateful_responses", "kv_aware_selection", "from_the_future"],
                "routing_key": "team-a",
                "models": [
                    {"name": "model-a", "metadata": {"z": "1", "a": "2"}},
                    {"name": "model-b"}
                ],
                "desired_state": "draining",
                "drain_started_unix_ms": 1000,
                "weight": 40
            }"#,
        )
        .unwrap();
        assert_eq!(declaration.backend_kind, BackendKind::OpenAiHttp);
        assert_eq!(
            declaration.features,
            [Feature::KvAwareSelection, Feature::StatefulResponses]
        );
        assert_eq!(unknown, ["from_the_future"]);
        assert_eq!(declaration.routing_key.as_deref(), Some("team-a"));
        assert_eq!(declaration.models.len(), 2);
        assert_eq!(
            declaration.models[0].metadata,
            [
                ("a".to_owned(), "2".to_owned()),
                ("z".to_owned(), "1".to_owned())
            ]
        );
        assert_eq!(declaration.desired_state, DesiredState::Draining);
        assert_eq!(declaration.drain_deadline_unix_ms, Some(1000 + 300_000));
        assert_eq!(declaration.weight, Some(40));

        let (minimal, _) = parse_pool_declaration(POOL).unwrap();
        assert_eq!(minimal.backend_kind, BackendKind::OpenAiHttp);
        assert_eq!(minimal.desired_state, DesiredState::Active);
        assert_eq!(minimal.drain_deadline_unix_ms, None);
        assert!(minimal.features.is_empty());
        assert_eq!(minimal.routing_key, None);
    }

    // The Dynamo frontend's rules, case for case, with Pylon's backend kind.
    #[test]
    fn declaration_rejects_each_broken_rule() {
        for (json, expected) in [
            (r#"{"models": []}"#, "at least one model"),
            (r#"{"models": [{"name": ""}]}"#, "must not be empty"),
            (
                r#"{"models": [{"name": "a"}, {"name": "a"}]}"#,
                "declared twice",
            ),
            (
                r#"{"backend_kind": "dynamo", "models": [{"name": "a"}]}"#,
                "expected openai_http",
            ),
            (
                r#"{"backend_kind": "triton", "models": [{"name": "a"}]}"#,
                "unknown backend kind",
            ),
            (
                r#"{"routing_key": "", "models": [{"name": "a"}]}"#,
                "routing_key",
            ),
            (
                r#"{"desired_state": "draining", "models": [{"name": "a"}]}"#,
                "draining pool needs",
            ),
            (
                r#"{"drain_deadline_unix_ms": 5, "models": [{"name": "a"}]}"#,
                "need desired_state draining",
            ),
            (r#"{"weight": 101, "models": [{"name": "a"}]}"#, "weight"),
            (
                r#"{"models": [{"name": "a"}], "extra": 1}"#,
                "unknown field",
            ),
            (
                r#"{"models": [{"name": "a", "metadata": {"k": 1}}]}"#,
                "invalid type",
            ),
        ] {
            let error = parse_pool_declaration(json).unwrap_err();
            assert!(error.contains(expected), "{json}: {error}");
        }
    }

    #[test]
    fn declaration_file_errors_name_the_path() {
        let missing =
            load_pool_declaration(Path::new("/nonexistent/l2/pool.json"), "pod-1").unwrap_err();
        assert!(matches!(missing, DeclarationError::Read { .. }));
        assert!(missing.is_not_found());
        let dir = tempfile::tempdir().unwrap();
        let bad = dir.path().join("pool.json");
        std::fs::write(&bad, "{").unwrap();
        let error = load_pool_declaration(&bad, "pod-1").unwrap_err();
        assert!(!error.is_not_found());
        assert!(error.to_string().contains(bad.to_str().unwrap()), "{error}");
        std::fs::write(&bad, POOL).unwrap();
        assert_eq!(
            load_pool_declaration(&bad, "pod-1").unwrap().models[0].name,
            "model-a"
        );
    }

    // D-PRL-06 (SRD DSC-11): the reader is bounded and strict, so the watcher can never announce
    // what startup would refuse.
    #[test]
    fn declaration_reader_refuses_oversize_and_non_utf8_files() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("pool.json");
        let oversize = format!(
            r#"{{"models": [{{"name": "model-a"}}]}}{}"#,
            " ".repeat(MAX_POOL_DECLARATION_BYTES as usize)
        );
        std::fs::write(&path, oversize).unwrap();
        let error = read_declaration(&path, "pod-1").unwrap_err().to_string();
        assert!(error.contains("larger than 262144 bytes"), "{error}");

        let mut non_utf8 = br#"{"models": [{"name": "model-"#.to_vec();
        non_utf8.extend([0xff, b'"', b'}', b']', b'}']);
        std::fs::write(&path, non_utf8).unwrap();
        let error = read_declaration(&path, "pod-1").unwrap_err().to_string();
        assert!(error.contains("not UTF-8"), "{error}");

        std::fs::write(&path, POOL).unwrap();
        let read = read_declaration(&path, "pod-1").unwrap();
        assert_eq!(read.text, POOL);
        assert_eq!(read.declaration.models[0].name, "model-a");
    }

    // D-PRL-01 (SRD PRL-01, DSC-04): a declaration that cannot be announced in one poolHello is
    // refused when it is read, as the Dynamo frontend refuses it.
    #[test]
    fn declaration_that_does_not_fit_one_pool_hello_is_refused() {
        let (small, _) = parse_pool_declaration(POOL).unwrap();
        check_announcement_size(&small, "pod-uid-1").unwrap();

        // Every rule passes, but the hello would be about 290 KiB.
        let models: Vec<serde_json::Value> = (0..256)
            .map(|index| {
                let metadata: serde_json::Map<String, serde_json::Value> = (0..16)
                    .map(|entry| (format!("key-{entry}"), "v".repeat(40).into()))
                    .collect();
                serde_json::json!({"name": format!("model-{index}"), "metadata": metadata})
            })
            .collect();
        let json = serde_json::json!({"models": models}).to_string();
        assert!(
            json.len() as u64 <= MAX_POOL_DECLARATION_BYTES,
            "{}",
            json.len()
        );
        let (large, _) = parse_pool_declaration(&json).unwrap();
        let error = check_announcement_size(&large, "pod-uid-1").unwrap_err();
        assert!(error.contains("does not fit one poolHello"), "{error}");

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("pool.json");
        std::fs::write(&path, json).unwrap();
        let error = read_declaration(&path, "pod-uid-1")
            .unwrap_err()
            .to_string();
        assert!(error.contains("does not fit one poolHello"), "{error}");
    }
}
