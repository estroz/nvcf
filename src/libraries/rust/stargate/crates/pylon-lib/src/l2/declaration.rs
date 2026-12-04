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
//! Design note (D-DEP-01, D-PRL-06): both pool proxies must parse this file identically, so by
//! the placement rule of D-DEP-01 the parser belongs in pool-link (`control::declaration`). It is
//! not there yet; this copy follows the Dynamo frontend's rules and its tests mirror them.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use dynamo_pool_link::control::{DEFAULT_POOL_DRAIN, PoolDeclaration};
use dynamo_pool_link::names::{BackendKind, parse_declared_features};
use dynamo_pool_link::wire::control::{
    DesiredState, MAX_METADATA_ENTRIES_PER_MODEL, MAX_MODELS_PER_FRAME, MAX_POOL_WEIGHT,
    ModelAnnouncement,
};
use serde::Deserialize;

/// Largest declaration file read (1 MiB), as the Dynamo frontend; a real one is a few KiB.
pub const MAX_POOL_DECLARATION_BYTES: u64 = 1024 * 1024;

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

/// Reads and validates the declaration file at `path` ([`parse_pool_declaration`]), logging
/// unknown feature names. Fails on a file larger than [`MAX_POOL_DECLARATION_BYTES`].
pub fn load_pool_declaration(path: &Path) -> Result<PoolDeclaration, DeclarationError> {
    let read_error = |source| DeclarationError::Read {
        path: path.display().to_string(),
        source,
    };
    let metadata = std::fs::metadata(path).map_err(read_error)?;
    if metadata.len() > MAX_POOL_DECLARATION_BYTES {
        return Err(DeclarationError::Invalid {
            path: path.display().to_string(),
            message: format!("larger than {MAX_POOL_DECLARATION_BYTES} bytes"),
        });
    }
    let text = std::fs::read_to_string(path).map_err(read_error)?;
    parse_declaration_text(path, &text)
}

/// [`parse_pool_declaration`] for the contents of the file at `path`, logging unknown feature
/// names and naming the file in errors.
pub(crate) fn parse_declaration_text(
    path: &Path,
    text: &str,
) -> Result<PoolDeclaration, DeclarationError> {
    let (declaration, unknown) =
        parse_pool_declaration(text).map_err(|message| DeclarationError::Invalid {
            path: path.display().to_string(),
            message,
        })?;
    if !unknown.is_empty() {
        tracing::warn!(
            path = %path.display(),
            unknown = ?unknown,
            "L2 pool declaration names features this build does not know; they are not announced"
        );
    }
    Ok(declaration)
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
        let missing = load_pool_declaration(Path::new("/nonexistent/l2/pool.json")).unwrap_err();
        assert!(matches!(missing, DeclarationError::Read { .. }));
        let dir = tempfile::tempdir().unwrap();
        let bad = dir.path().join("pool.json");
        std::fs::write(&bad, "{").unwrap();
        let error = load_pool_declaration(&bad).unwrap_err().to_string();
        assert!(error.contains(bad.to_str().unwrap()), "{error}");
        std::fs::write(&bad, POOL).unwrap();
        assert_eq!(
            load_pool_declaration(&bad).unwrap().models[0].name,
            "model-a"
        );
    }
}
