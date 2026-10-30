//! What the Connection Manager shows about a session the gate let through, and the local
//! confirmation `certificate` approve mode asks for before accepting it (ADR-0001).

use hbb_common::{bail, ResultType};
use serde_derive::{Deserialize, Serialize};
use zt::{policy::Bundle, Verdict, Warning};

/// Carried in `ipc::Data::Login` and serialized to the CM UI as the `zt` field of `Client`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CmIdentity {
    pub user: String,
    pub groups: Vec<String>,
    /// The Assistant's RustDesk ID from its Device certificate.
    pub device_id: String,
    pub device_subject: String,
    /// Lowercase hex SHA-256 of the Assistant's Device certificate.
    pub device_fingerprint: String,
    pub lab: bool,
    /// No Identity snapshot in the active bundle matches this user on this Device.
    pub unregistered: bool,
    pub unreliable_clock: bool,
    pub bundle_expired: bool,
    pub change_pending: bool,
    /// Accepting needs a local Windows Hello or Touch ID confirmation first.
    pub confirm_presence: bool,
}

impl CmIdentity {
    /// `None` when the verdict carries no Verified identity.
    pub fn new(verdict: &Verdict, active: Option<&Bundle>, confirm_presence: bool) -> Option<Self> {
        let identity = verdict.identity.as_ref()?;
        let device_fingerprint = zt::fingerprint_hex(&identity.device_fingerprint);
        let unregistered = !active.is_some_and(|b| {
            b.snapshots.iter().any(|s| {
                s.device == device_fingerprint && s.user.to_lowercase() == identity.user
            })
        });
        let warned = |w| verdict.warnings.contains(&w);
        Some(CmIdentity {
            user: identity.user.clone(),
            groups: identity.groups.clone(),
            device_id: identity.device_id.clone(),
            device_subject: identity.device_subject.clone(),
            device_fingerprint,
            lab: identity.lab,
            unregistered,
            unreliable_clock: warned(Warning::UnreliableClock),
            bundle_expired: warned(Warning::BundleExpired),
            change_pending: warned(Warning::AccessChangePending),
            confirm_presence,
        })
    }
}

/// `certificate` mode, and any legacy password mode, which it replaces, ask for a local
/// confirmation unless `allow-logon-screen-password` lets the logon or lock screen fall back
/// to `click`.
pub fn needs_presence(approve_mode: &str, logon_fallback: bool) -> bool {
    approve_mode != "click" && approve_mode != "unattended" && !logon_fallback
}

/// Asks the person at this Assistee to confirm with Windows Hello or Touch ID. Blocking.
pub fn confirm_presence(peer: &str) -> ResultType<()> {
    let reason = format!(
        "{} {peer}",
        crate::lang::translate("Confirm the remote session from".to_owned())
    );
    if !crate::platform::zt_consent::confirm_presence(&reason)? {
        bail!("the local confirmation was not given");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_click_and_unattended_skip_the_local_confirmation() {
        for mode in ["", "certificate", "password", "both", "password-click"] {
            assert!(needs_presence(mode, false), "{mode}");
        }
        assert!(!needs_presence("click", false));
        assert!(!needs_presence("unattended", false));
        assert!(!needs_presence("certificate", true));
    }
}
