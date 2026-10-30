use crate::{cert::Reject, policy::Access, Fingerprint};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Verdict {
    pub decision: Decision,
    /// Set whenever both Assistant certificates verified, including on denial.
    pub identity: Option<Identity>,
    pub warnings: Vec<Warning>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Decision {
    Allow(Access),
    Deny(DenyReason),
}

/// The Verified identity shown in the CM and written to logs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Identity {
    pub user: String,
    /// Effective groups: for unattended access, only those also in the Identity snapshot.
    pub groups: Vec<String>,
    pub device_fingerprint: Fingerprint,
    pub device_id: String,
    pub device_subject: String,
    pub lab: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Warning {
    UnreliableClock,
    BundleExpired,
    AccessChangePending,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DenyReason {
    NoBundle,
    Denylisted,
    NoMatchingRule,
    CertificateDates,
    BundleExpired,
    NoIdentitySnapshot,
    Certificate(Reject),
}

impl Verdict {
    pub fn deny(reason: DenyReason) -> Self {
        Verdict {
            decision: Decision::Deny(reason),
            identity: None,
            warnings: Vec::new(),
        }
    }

    pub fn is_allowed(&self) -> bool {
        matches!(self.decision, Decision::Allow(_))
    }
}

impl Warning {
    pub fn code(&self) -> &'static str {
        match self {
            Warning::UnreliableClock => "unreliable_clock",
            Warning::BundleExpired => "bundle_expired",
            Warning::AccessChangePending => "access_change_pending",
        }
    }
}

impl DenyReason {
    pub fn code(&self) -> &'static str {
        match self {
            DenyReason::NoBundle => "no_policy_bundle",
            DenyReason::Denylisted => "denylisted",
            DenyReason::NoMatchingRule => "no_matching_rule",
            DenyReason::CertificateDates => "certificate_dates",
            DenyReason::BundleExpired => "bundle_expired",
            DenyReason::NoIdentitySnapshot => "no_identity_snapshot",
            DenyReason::Certificate(r) => r.code(),
        }
    }
}

impl std::fmt::Display for DenyReason {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.code())
    }
}
