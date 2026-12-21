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

//! Certificates as files that change under a running process: a server certificate resolver
//! and a client trust verifier whose material is swapped in place.
//!
//! Implements SDD 4.7, D-SEC-02 (SRD SEC-L2-02, PSA-01; compliance paths CC-3 and CC-12 from SDD
//! 4.2): Stargate and the pool components read `tls.crt`, `tls.key` and the CA bundle from a
//! mounted path and hot-reload them when they change, with no restart, through a rustls
//! certificate resolver.
//!
//! - [`ReloadingCertResolver`] is the server side: every rustls and QUIC server config of a
//!   listener is built once around it ([`build_quic_server_config_with_resolver`]), and a reload
//!   swaps the certified key it hands to each new handshake. Established connections keep the
//!   certificate they were accepted with.
//! - [`ReloadingTrustVerifier`] is the client side: a WebPKI verifier over a trust bundle that
//!   a reload replaces for every later handshake made with the same client config.
//!
//! Who watches the files: `ServerIdentityReloadTask` (in this crate) polls the mounted files,
//! validates a changed generation and then swaps it in here. The poll, not a filesystem
//! notification, is deliberate: Kubernetes projects a Secret update by swapping a `..data`
//! symlink, which inotify-style watches on the file paths miss, and the poll bounds the delay
//! (`DEFAULT_TLS_RELOAD_INTERVAL`).

use std::sync::{Arc, RwLock};

use anyhow::{Context, Result, ensure};
use quinn::{ClientConfig, ServerConfig};
use rustls::client::WebPkiServerVerifier;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::server::{ClientHello, ResolvesServerCert};
use rustls::sign::CertifiedKey;
use rustls::{DigitallySignedStruct, Error, SignatureScheme};

use crate::{ServerTlsIdentity, active_crypto_provider, quic_client_config};

// D-SEC-02 (SRD SEC-L2-02, PSA-01): the served certificate is a file reloaded without a restart.
/// A rustls certificate resolver whose certificate and key can be replaced while the listener
/// runs. Every new handshake gets the certified key in force at that moment.
#[derive(Debug)]
pub struct ReloadingCertResolver {
    current: RwLock<Arc<CertifiedKey>>,
}

impl ReloadingCertResolver {
    /// A resolver serving `identity` (a generated self-signed identity is generated here).
    pub fn from_identity(identity: &ServerTlsIdentity) -> Result<Arc<Self>> {
        Ok(Arc::new(Self {
            current: RwLock::new(Arc::new(certified_key(identity)?)),
        }))
    }

    /// Serves `key` to every handshake from now on.
    pub fn replace(&self, key: Arc<CertifiedKey>) {
        // A poisoned lock still holds a complete Arc: a writer only assigns it.
        *self
            .current
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = key;
    }

    /// The certified key in force.
    pub fn current(&self) -> Arc<CertifiedKey> {
        self.current
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }
}

impl ResolvesServerCert for ReloadingCertResolver {
    fn resolve(&self, _client_hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        Some(self.current())
    }
}

/// Parses `identity` into a rustls certified key with the process's crypto provider.
///
/// Fails when the PEM holds no certificate or no private key, or when the key does not match
/// the leaf certificate.
pub fn certified_key(identity: &ServerTlsIdentity) -> Result<CertifiedKey> {
    let (cert_pem, key_pem) = identity.pem_pair()?;
    let chain = rustls_pemfile::certs(&mut &*cert_pem)
        .collect::<std::result::Result<Vec<_>, _>>()
        .context("failed to parse TLS certificate PEM")?;
    ensure!(!chain.is_empty(), "no certificate found in TLS PEM");
    let key = rustls_pemfile::private_key(&mut &*key_pem)
        .context("failed to parse TLS private key PEM")?
        .context("no private key found in TLS PEM")?;
    CertifiedKey::from_der(chain, key, &active_crypto_provider())
        .context("TLS certificate and private key do not form a usable identity")
}

/// Builds a QUIC server config whose certificate comes from `resolver` on each handshake.
pub fn build_quic_server_config_with_resolver(
    resolver: Arc<dyn ResolvesServerCert>,
    alpn_protocols: Vec<Vec<u8>>,
) -> Result<ServerConfig> {
    let mut tls = rustls::ServerConfig::builder()
        .with_no_client_auth()
        .with_cert_resolver(resolver);
    tls.alpn_protocols = alpn_protocols;
    Ok(ServerConfig::with_crypto(Arc::new(
        quinn::crypto::rustls::QuicServerConfig::try_from(tls)
            .context("failed to build QUIC server config")?,
    )))
}

// D-SEC-02 (SRD SEC-L2-02, PSA-01): the CA bundle is a file reloaded without a restart.
/// A server certificate verifier over a trust bundle that can be replaced while clients run.
///
/// Each handshake is verified against the bundle in force when it starts; connections already
/// established are not re-verified.
#[derive(Debug)]
pub struct ReloadingTrustVerifier {
    current: RwLock<Arc<WebPkiServerVerifier>>,
}

impl ReloadingTrustVerifier {
    /// A verifier trusting every certificate in the PEM bundle `trust_pem`.
    pub fn from_pem(trust_pem: &[u8]) -> Result<Arc<Self>> {
        Ok(Arc::new(Self {
            current: RwLock::new(webpki_verifier(trust_pem)?),
        }))
    }

    /// Replaces the trust bundle for every later handshake. On error the bundle in force stays.
    pub fn replace_from_pem(&self, trust_pem: &[u8]) -> Result<()> {
        let verifier = webpki_verifier(trust_pem)?;
        *self
            .current
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = verifier;
        Ok(())
    }

    fn current(&self) -> Arc<WebPkiServerVerifier> {
        self.current
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }
}

/// Builds a WebPKI verifier from a PEM bundle; every certificate in it is a trust anchor.
fn webpki_verifier(trust_pem: &[u8]) -> Result<Arc<WebPkiServerVerifier>> {
    let mut roots = rustls::RootCertStore::empty();
    for cert in rustls_pemfile::certs(&mut &*trust_pem) {
        roots
            .add(cert.context("failed to parse cert PEM")?)
            .context("failed to add cert to root store")?;
    }
    ensure!(
        !roots.is_empty(),
        "TLS trust bundle contains no certificates"
    );
    WebPkiServerVerifier::builder_with_provider(Arc::new(roots), active_crypto_provider())
        .build()
        .context("failed to build TLS trust verifier")
}

impl ServerCertVerifier for ReloadingTrustVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        now: UnixTime,
    ) -> std::result::Result<ServerCertVerified, Error> {
        self.current().verify_server_cert(
            end_entity,
            intermediates,
            server_name,
            ocsp_response,
            now,
        )
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, Error> {
        self.current().verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, Error> {
        self.current().verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.current().supported_verify_schemes()
    }
}

/// Builds a QUIC client config that verifies servers with `verifier` and advertises `alpn`.
pub fn build_quic_client_config_with_verifier(
    verifier: Arc<dyn ServerCertVerifier>,
    alpn_protocols: Vec<Vec<u8>>,
) -> Result<ClientConfig> {
    let mut tls = rustls::ClientConfig::builder()
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_no_client_auth();
    tls.alpn_protocols = alpn_protocols;
    quic_client_config(tls)
}
