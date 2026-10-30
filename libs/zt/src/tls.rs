//! TLS 1.3 configs that pin the step-ca root and authenticate Devices (ADR-0008).
//! Shared by the client, the Policy API and hbbs/hbbr. Frozen in `DESIGN.md` § tls.

use std::sync::Arc;

use rustls::{pki_types::CertificateDer, ClientConfig, ServerConfig};

use crate::{
    cert::{Anchors, Certified, Reject},
    Fingerprint,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SigAlg {
    EcdsaP256Sha256,
    RsaPkcs1Sha256,
}

/// A private key that never leaves its store (TPM, Secure Enclave, or another process).
pub trait RemoteSigner: Send + Sync + std::fmt::Debug {
    fn alg(&self) -> SigAlg;
    /// Signs `message`, hashing it with SHA-256 itself. ECDSA signatures are DER.
    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, String>;
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TlsError {
    BadChain,
    BadKey,
    Rustls(String),
}

impl std::fmt::Display for TlsError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            TlsError::BadChain => f.write_str("bad_certificate_chain"),
            TlsError::BadKey => f.write_str("bad_private_key"),
            TlsError::Rustls(e) => write!(f, "rustls: {e}"),
        }
    }
}

impl std::error::Error for TlsError {}

/// Client side: authenticates with the Device certificate `chain` (leaf first, root last),
/// whose key is `signer`. The server must present a chain ending in the root pinned by
/// `root_fingerprint`, with serverAuth and a SAN matching the dialled name or IP.
pub fn client_config(
    chain: Vec<Vec<u8>>,
    signer: Arc<dyn RemoteSigner>,
    root_fingerprint: Fingerprint,
) -> Result<ClientConfig, TlsError> {
    let _ = (chain, signer, root_fingerprint);
    todo!("M2-M5: tls")
}

/// Client side without a client certificate (Device registration before approval).
pub fn client_config_anonymous(root_fingerprint: Fingerprint) -> Result<ClientConfig, TlsError> {
    let _ = root_fingerprint;
    todo!("M2-M5: tls")
}

/// Server side. `key_pkcs8` is the server's own software key. With `require_device`, a client
/// must present a chain that `cert::verify_chain(.., Kind::Device, ..)` accepts with
/// `dates_ok`; without it, a client certificate is optional but verified the same way if sent.
pub fn server_config(
    chain: Vec<Vec<u8>>,
    key_pkcs8: Vec<u8>,
    anchors: Anchors,
    require_device: bool,
) -> Result<ServerConfig, TlsError> {
    let _ = (chain, key_pkcs8, anchors, require_device);
    todo!("M2-M5: tls")
}

/// After the handshake: the Device the peer authenticated as, from `peer_certificates()`.
pub fn peer_device(
    certs: &[CertificateDer<'_>],
    anchors: &Anchors,
    now_unix: i64,
) -> Result<Certified, Reject> {
    let _ = (certs, anchors, now_unix);
    todo!("M2-M5: tls")
}
