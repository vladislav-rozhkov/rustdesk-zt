use serde::{Deserialize, Serialize};

use crate::{cert::Certified, Verdict};

pub const POLICY_DOMAIN: &[u8] = b"rustdesk-zt-policy-v1\0";
pub const BUNDLE_VERSION: u32 = 1;

/// Wire form: JSON `{"payload": "<base64>", "signature": "<base64>"}`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedBundle {
    #[serde(with = "b64")]
    pub payload: Vec<u8>,
    #[serde(with = "b64")]
    pub signature: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Bundle {
    pub version: u32,
    pub assistee_id: String,
    /// Strictly increasing per Assistee; older bundles are ignored.
    pub seq: u64,
    pub issued_at: i64,
    pub expires_at: i64,
    pub host_tags: Vec<String>,
    pub rules: Vec<Rule>,
    pub denylist: Denylist,
    pub snapshots: Vec<IdentitySnapshot>,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Rule {
    pub subject: Subject,
    /// Device fingerprint, lowercase hex.
    pub device: String,
    pub targets: Vec<Target>,
    pub access: Access,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(tag = "type", content = "value", rename_all = "lowercase")]
pub enum Subject {
    /// Lowercased email.
    User(String),
    Group(String),
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(tag = "type", content = "value", rename_all = "lowercase")]
pub enum Target {
    Id(String),
    Tag(String),
}

/// `Unattended` also grants `Attended`.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize,
)]
#[serde(rename_all = "lowercase")]
pub enum Access {
    Attended,
    Unattended,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Denylist {
    /// Lowercased emails.
    pub users: Vec<String>,
    /// Device fingerprints, lowercase hex.
    pub devices: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IdentitySnapshot {
    pub device: String,
    pub user: String,
    pub groups: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PolicyError {
    Malformed,
    BadSignature,
    UnsupportedVersion,
    WrongAssistee,
    BadFingerprint,
    BadSigningKey,
}

impl PolicyError {
    pub fn code(&self) -> &'static str {
        match self {
            PolicyError::Malformed => "malformed_bundle",
            PolicyError::BadSignature => "bad_bundle_signature",
            PolicyError::UnsupportedVersion => "unsupported_bundle_version",
            PolicyError::WrongAssistee => "bundle_for_other_assistee",
            PolicyError::BadFingerprint => "bad_fingerprint",
            PolicyError::BadSigningKey => "bad_signing_key",
        }
    }
}

impl std::fmt::Display for PolicyError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.code())
    }
}

impl std::error::Error for PolicyError {}

/// The Assistant's verified certificates and the access the Assistee's approve mode needs.
#[derive(Debug, Clone, Copy)]
pub struct Request<'a> {
    pub assistant_device: &'a Certified,
    pub assistant_operator: &'a Certified,
    pub wanted: Access,
}

/// Verifies the Ed25519 signature, then parses and validates the payload.
pub fn open_bundle(
    signed: &SignedBundle,
    policy_pk: &[u8; 32],
    assistee_id: &str,
) -> Result<Bundle, PolicyError> {
    let _ = (signed, policy_pk, assistee_id);
    todo!("M1: policy")
}

/// For the Policy API: `pkcs8` is an Ed25519 private key in PKCS#8 DER.
pub fn sign_bundle(bundle: &Bundle, pkcs8: &[u8]) -> Result<SignedBundle, PolicyError> {
    let _ = (bundle, pkcs8);
    todo!("M1: policy")
}

pub fn is_expired(bundle: &Bundle, now_unix: i64) -> bool {
    let _ = (bundle, now_unix);
    todo!("M1: policy")
}

/// See `DESIGN.md` § policy.
pub fn authorize(bundle: Option<&Bundle>, req: &Request, now_unix: i64) -> Verdict {
    let _ = (bundle, req, now_unix);
    todo!("M1: policy")
}

/// True when `new` grants anything `old` does not (DESIGN.md § Widening).
pub fn widens(old: Option<&Bundle>, new: &Bundle) -> bool {
    let _ = (old, new);
    todo!("M1: policy")
}

mod b64 {
    use base64::{engine::general_purpose::STANDARD, Engine};
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(v: &[u8], s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&STANDARD.encode(v))
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<u8>, D::Error> {
        let s = String::deserialize(d)?;
        STANDARD.decode(s).map_err(serde::de::Error::custom)
    }
}
