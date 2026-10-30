//! Zero Trust verification shared by the client, the Policy API and the hbbs/hbbr fork.
//! The interface is frozen in `DESIGN.md`.

use std::time::Duration;

pub mod broker;
pub mod cert;
pub mod cooldown;
pub mod policy;
#[cfg(feature = "tls")]
pub mod tls;
pub mod transcript;
mod verdict;

pub use verdict::{Decision, DenyReason, Identity, Verdict, Warning};

/// SHA-256 of a DER SubjectPublicKeyInfo.
pub type Fingerprint = [u8; 32];

pub const SKEW_SECS: i64 = 300;
pub const COOLDOWN: Duration = Duration::from_secs(300);
pub const BUNDLE_MAX_AGE_SECS: i64 = 7 * 24 * 3600;

pub fn fingerprint_hex(fp: &Fingerprint) -> String {
    hex::encode(fp)
}

pub fn spki_fingerprint(spki_der: &[u8]) -> Fingerprint {
    let digest = ring::digest::digest(&ring::digest::SHA256, spki_der);
    let mut fp = [0u8; 32];
    fp.copy_from_slice(digest.as_ref());
    fp
}
