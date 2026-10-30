use crate::Fingerprint;

/// Placeholder arc under the documentation PEN; see `docs/zt/cert-profile.md`.
pub const OID_ARC: &str = "1.3.6.1.4.1.32473.946368395";
pub const OID_GROUPS: &str = "1.3.6.1.4.1.32473.946368395.1";
pub const OID_LAB: &str = "1.3.6.1.4.1.32473.946368395.2";
pub const ID_URI_PREFIX: &str = "urn:rustdesk-zt:id:";
pub const MAX_CHAIN_LEN: usize = 4;

/// Trust anchors fixed at build time.
#[derive(Debug, Clone)]
pub struct Anchors {
    /// SHA-256 of the step-ca root certificate DER.
    pub root_fingerprint: Fingerprint,
    /// Only `zt-lab` builds accept certificates carrying the `lab` extension.
    pub accept_lab: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Device,
    Operator,
}

/// A leaf certificate whose chain verified against the pinned root.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Certified {
    pub kind: Kind,
    pub fingerprint: Fingerprint,
    pub spki: Vec<u8>,
    pub subject: String,
    /// Device certificates only.
    pub rustdesk_id: Option<String>,
    /// Operator certificates only: the lowercased email SAN.
    pub user: Option<String>,
    /// Operator certificates only.
    pub groups: Vec<String>,
    pub lab: bool,
    /// Every certificate in the chain is within its validity period, ± `SKEW_SECS`.
    pub dates_ok: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reject {
    Malformed,
    EmptyChain,
    ChainTooLong,
    UntrustedRoot,
    IssuerMismatch,
    BadSignature,
    UnsupportedAlgorithm,
    NotCa,
    PathLength,
    LeafIsCa,
    BadKeyUsage,
    NotClientAuth,
    UnknownCriticalExtension,
    WrongKind,
    MissingIdentity,
    BadGroups,
    LabCertificate,
    IdMismatch,
}

impl Reject {
    pub fn code(&self) -> &'static str {
        match self {
            Reject::Malformed => "malformed_certificate",
            Reject::EmptyChain => "empty_chain",
            Reject::ChainTooLong => "chain_too_long",
            Reject::UntrustedRoot => "untrusted_root",
            Reject::IssuerMismatch => "issuer_mismatch",
            Reject::BadSignature => "bad_signature",
            Reject::UnsupportedAlgorithm => "unsupported_algorithm",
            Reject::NotCa => "issuer_not_ca",
            Reject::PathLength => "path_length_exceeded",
            Reject::LeafIsCa => "leaf_is_ca",
            Reject::BadKeyUsage => "bad_key_usage",
            Reject::NotClientAuth => "not_client_auth",
            Reject::UnknownCriticalExtension => "unknown_critical_extension",
            Reject::WrongKind => "wrong_certificate_kind",
            Reject::MissingIdentity => "missing_identity",
            Reject::BadGroups => "bad_groups_extension",
            Reject::LabCertificate => "lab_certificate",
            Reject::IdMismatch => "id_mismatch",
        }
    }
}

impl std::fmt::Display for Reject {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.code())
    }
}

impl std::error::Error for Reject {}

/// Verifies a leaf-first chain ending in the pinned root. See `DESIGN.md` § cert.
pub fn verify_chain(
    chain: &[Vec<u8>],
    kind: Kind,
    anchors: &Anchors,
    now_unix: i64,
) -> Result<Certified, Reject> {
    let _ = (chain, kind, anchors, now_unix);
    todo!("M1: cert")
}
