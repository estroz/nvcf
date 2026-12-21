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

//! The process's TLS crypto provider: aws-lc-rs, and in FIPS builds its FIPS module.
//!
//! Implements SDD 4.7, D-SEC-02 (SRD SEC-L2-02, PSA-01; compliance path CC-13 from SDD 4.2):
//! every Stargate and Pylon binary installs one rustls provider before any TLS is set up
//! ([`install_default_crypto_provider`]).
//!
//! - Default build: aws-lc-rs's default provider, unchanged from before this module: key
//!   exchange X25519MLKEM768, X25519, P-256, P-384 (rustls's `DEFAULT_KX_GROUPS`).
//! - FIPS build (cargo feature `fips`, off by default): aws-lc-rs is built with its `fips`
//!   feature (the aws-lc FIPS module, `aws-lc-fips-sys`), the provider is rustls's FIPS
//!   provider, and key exchange is limited to the FIPS-approved groups SecP256r1MLKEM768, P-256
//!   and P-384 ([`fips_kx_groups`]). X25519MLKEM768 is offered only when the operator sets
//!   [`ALLOW_X25519_MLKEM768_ENV`] (default off), because the SDD allows it only once Security
//!   accepts that hybrid. A FIPS build refuses to start when the module is not in FIPS mode.
//!
//! The switch is an environment variable rather than a flag so that every binary (Stargate,
//! Pylon, pylon-relay, the router) reads it the same way before it parses its arguments.
//!
//! Design note: the SDD says every component builds aws-lc-rs with its `fips` feature. Cargo
//! unifies that feature across the workspace (aws-lc-rs is one package), so one `fips` feature
//! on a binary also moves jsonwebtoken, kube and the OTLP exporter onto the FIPS module.

use anyhow::{Result, bail};
use rustls::crypto::aws_lc_rs::kx_group;
use rustls::crypto::{CryptoProvider, SupportedKxGroup};

/// Whether this binary was built with the `fips` cargo feature.
pub const FIPS_BUILD: bool = cfg!(feature = "fips");

/// Environment variable that adds X25519MLKEM768 to the FIPS key exchange groups (`true` or
/// `false`, default `false`). Ignored by default builds, which offer it already.
pub const ALLOW_X25519_MLKEM768_ENV: &str = "L2_TLS_ALLOW_X25519_MLKEM768";

/// Which provider to install and which key exchange groups it offers.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CryptoPolicy {
    /// Use rustls's FIPS provider and the FIPS-approved groups. Needs a `fips` build.
    pub fips: bool,
    /// In FIPS mode, also offer X25519MLKEM768 (after SecP256r1MLKEM768). Has no effect
    /// outside FIPS mode.
    pub allow_x25519_mlkem768: bool,
}

impl CryptoPolicy {
    /// The policy of this build: FIPS mode exactly when built with the `fips` feature, with the
    /// X25519MLKEM768 switch read from `value` (the [`ALLOW_X25519_MLKEM768_ENV`] value).
    ///
    /// Fails on a value other than `true`, `false`, `1`, `0` or empty, so a typo never
    /// silently changes the offered groups.
    pub fn for_build(allow_x25519_mlkem768: Option<&str>) -> Result<Self> {
        let allow_x25519_mlkem768 = match allow_x25519_mlkem768.map(str::trim) {
            None | Some("") | Some("false") | Some("0") => false,
            Some("true") | Some("1") => true,
            Some(other) => {
                bail!("{ALLOW_X25519_MLKEM768_ENV} must be true or false, not {other:?}")
            }
        };
        Ok(Self {
            fips: FIPS_BUILD,
            allow_x25519_mlkem768,
        })
    }

    /// [`Self::for_build`] with the switch read from the process environment.
    pub fn from_env() -> Result<Self> {
        Self::for_build(std::env::var(ALLOW_X25519_MLKEM768_ENV).ok().as_deref())
    }
}

// D-SEC-02 (SRD SEC-L2-02, PSA-01): FIPS mode (CC-13) limits key exchange to FIPS-approved groups.
/// The key exchange groups offered in FIPS mode, most preferred first: SecP256r1MLKEM768, then
/// X25519MLKEM768 when allowed, then P-256 and P-384.
///
/// The hybrid comes first so a client's first key share is post-quantum, as in default builds
/// where X25519MLKEM768 leads. Every group returned here is FIPS-approved when the aws-lc module
/// runs in FIPS mode: rustls judges a hybrid by the component that comes first on the wire,
/// ML-KEM for X25519MLKEM768 and P-256 for SecP256r1MLKEM768, both approved.
pub fn fips_kx_groups(allow_x25519_mlkem768: bool) -> Vec<&'static dyn SupportedKxGroup> {
    let mut groups: Vec<&'static dyn SupportedKxGroup> = vec![kx_group::SECP256R1MLKEM768];
    if allow_x25519_mlkem768 {
        groups.push(kx_group::X25519MLKEM768);
    }
    groups.extend([kx_group::SECP256R1, kx_group::SECP384R1]);
    groups
}

/// Builds the provider `policy` asks for.
///
/// Fails when `policy.fips` is set in a build without the `fips` feature, and, in a FIPS build,
/// when the resulting provider is not FIPS (the aws-lc module is not in FIPS mode).
pub fn crypto_provider(policy: CryptoPolicy) -> Result<CryptoProvider> {
    if !policy.fips {
        return Ok(rustls::crypto::aws_lc_rs::default_provider());
    }
    fips_provider(policy.allow_x25519_mlkem768)
}

#[cfg(feature = "fips")]
fn fips_provider(allow_x25519_mlkem768: bool) -> Result<CryptoProvider> {
    let mut provider = rustls::crypto::default_fips_provider();
    provider.kx_groups = fips_kx_groups(allow_x25519_mlkem768);
    anyhow::ensure!(
        provider.fips(),
        "the rustls FIPS provider is not in FIPS mode: the aws-lc FIPS module failed its self \
         test or was not built in FIPS mode"
    );
    Ok(provider)
}

#[cfg(not(feature = "fips"))]
fn fips_provider(_allow_x25519_mlkem768: bool) -> Result<CryptoProvider> {
    bail!("FIPS mode needs a build with the `fips` cargo feature")
}

/// Installs the provider of `policy` as the process default. Returns `Ok(false)` when a
/// provider was already installed; that one stays.
pub fn try_install_crypto_provider(policy: CryptoPolicy) -> Result<bool> {
    Ok(crypto_provider(policy)?.install_default().is_ok())
}

/// The process default provider, or aws-lc-rs's default when none is installed yet.
///
/// Used where this crate needs signature algorithms or a key loader outside a rustls config
/// (chain validation, the resolver's key parsing), so those follow the FIPS provider too.
pub fn active_crypto_provider() -> std::sync::Arc<CryptoProvider> {
    CryptoProvider::get_default()
        .cloned()
        .unwrap_or_else(|| std::sync::Arc::new(rustls::crypto::aws_lc_rs::default_provider()))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn group_names(groups: &[&'static dyn SupportedKxGroup]) -> Vec<String> {
        groups
            .iter()
            .map(|group| format!("{:?}", group.name()))
            .collect()
    }

    // D-SEC-02 (SRD SEC-L2-02): FIPS key exchange is SecP256r1MLKEM768, P-256 and P-384, with
    // X25519MLKEM768 only behind the switch.
    #[test]
    fn fips_groups_are_the_approved_list_with_x25519_mlkem768_behind_the_switch() {
        assert_eq!(
            group_names(&fips_kx_groups(false)),
            ["secp256r1MLKEM768", "secp256r1", "secp384r1"]
        );
        assert_eq!(
            group_names(&fips_kx_groups(true)),
            [
                "secp256r1MLKEM768",
                "X25519MLKEM768",
                "secp256r1",
                "secp384r1"
            ]
        );
    }

    // D-SEC-02 (SRD SEC-L2-02): default builds keep today's groups.
    #[test]
    fn default_policy_keeps_the_aws_lc_rs_default_groups() {
        let policy = CryptoPolicy::default();
        let provider = crypto_provider(policy).expect("default provider");
        assert_eq!(
            group_names(&provider.kx_groups),
            group_names(&rustls::crypto::aws_lc_rs::default_provider().kx_groups)
        );
        if !FIPS_BUILD {
            assert_eq!(
                group_names(&provider.kx_groups),
                ["X25519MLKEM768", "X25519", "secp256r1", "secp384r1"]
            );
        }
    }

    #[test]
    fn the_switch_parses_strictly() {
        for (value, expected) in [
            (None, false),
            (Some(""), false),
            (Some("false"), false),
            (Some("0"), false),
            (Some("true"), true),
            (Some(" 1 "), true),
        ] {
            let policy = CryptoPolicy::for_build(value).expect("valid value");
            assert_eq!(policy.allow_x25519_mlkem768, expected, "{value:?}");
            assert_eq!(policy.fips, FIPS_BUILD);
        }
        assert!(CryptoPolicy::for_build(Some("yes")).is_err());
    }

    #[cfg(not(feature = "fips"))]
    #[test]
    fn fips_mode_is_refused_without_the_feature() {
        let error = crypto_provider(CryptoPolicy {
            fips: true,
            allow_x25519_mlkem768: false,
        })
        .expect_err("a default build has no FIPS module");
        assert!(format!("{error:#}").contains("`fips` cargo feature"));
    }

    // D-SEC-02 (SRD SEC-L2-02, PSA-01): the FIPS build's provider is FIPS and offers only the
    // approved groups (CC-13).
    #[cfg(feature = "fips")]
    #[test]
    fn fips_build_provider_offers_only_approved_groups() {
        let policy = CryptoPolicy::for_build(None).expect("policy");
        assert!(policy.fips);
        let provider = crypto_provider(policy).expect("FIPS provider");
        assert!(provider.fips());
        assert_eq!(
            group_names(&provider.kx_groups),
            ["secp256r1MLKEM768", "secp256r1", "secp384r1"]
        );
        let allowed = crypto_provider(CryptoPolicy {
            fips: true,
            allow_x25519_mlkem768: true,
        })
        .expect("FIPS provider with the hybrid");
        assert!(allowed.fips());
        assert_eq!(
            group_names(&allowed.kx_groups),
            [
                "secp256r1MLKEM768",
                "X25519MLKEM768",
                "secp256r1",
                "secp384r1"
            ]
        );
    }
}
