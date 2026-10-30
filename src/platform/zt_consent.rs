//! A local user-presence check for `certificate` approve mode (ADR-0001): Windows Hello through
//! `UserConsentVerifier`, Touch ID or the login password through `LAContext` on macOS.

use hbb_common::{bail, ResultType};

/// Shows the platform prompt with `reason` and blocks until the person answers. `Ok(false)`
/// means they cancelled or failed it; `Err` means no prompt could be shown.
pub fn confirm_presence(reason: &str) -> ResultType<bool> {
    let _ = reason;
    bail!("local confirmation is not supported on this platform")
}
