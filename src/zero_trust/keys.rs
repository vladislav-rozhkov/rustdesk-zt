//! Key store abstraction (docs/zt/contracts.md §3). Backends live in `src/platform/zt_keys/`.

use hbb_common::ResultType;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyRole {
    Device,
    Operator,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyAlg {
    EcdsaP256Sha256,
    RsaPkcs1Sha256,
}

pub trait ZtKey: Send + Sync {
    fn role(&self) -> KeyRole;
    fn alg(&self) -> KeyAlg;
    /// DER SubjectPublicKeyInfo.
    fn spki(&self) -> &[u8];
    /// Signs `message`; the implementation hashes it with SHA-256. ECDSA signatures are DER.
    /// Blocking: an Operator key shows the User presence prompt, so call it from `spawn_blocking`.
    fn sign(&self, message: &[u8]) -> ResultType<Vec<u8>>;
}

pub fn open(role: KeyRole) -> ResultType<Option<Box<dyn ZtKey>>> {
    let _ = role;
    hbb_common::bail!("zero trust key store not implemented yet")
}

/// Refuses to create a key without TPM2 or a Secure Enclave, except in `zt-lab` builds.
pub fn create(role: KeyRole) -> ResultType<Box<dyn ZtKey>> {
    let _ = role;
    hbb_common::bail!("zero trust key store not implemented yet")
}
