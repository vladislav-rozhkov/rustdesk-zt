//! A local user-presence check for `certificate` approve mode (ADR-0001): Windows Hello through
//! `UserConsentVerifier`, Touch ID or the login password through `LAContext` on macOS.

use hbb_common::ResultType;

#[cfg(windows)]
mod imp {
    use crate::platform::zt_keys::windows_passport::{anchor_window, init_winrt, werr};
    use hbb_common::{bail, ResultType};
    use windows::{
        core::{factory, HSTRING},
        Security::Credentials::UI::{
            UserConsentVerificationResult, UserConsentVerifier, UserConsentVerifierAvailability,
        },
        Win32::{Foundation::HWND, System::WinRT::IUserConsentVerifierInterop},
    };
    use windows_future::IAsyncOperation;

    pub fn confirm_presence(reason: &str) -> ResultType<bool> {
        init_winrt();
        let availability = UserConsentVerifier::CheckAvailabilityAsync()
            .and_then(|op| op.get())
            .map_err(|e| werr("checking Windows Hello", e))?;
        if availability != UserConsentVerifierAvailability::Available {
            bail!(
                "Windows Hello is not available (availability {})",
                availability.0
            );
        }
        let message = HSTRING::from(reason);
        let operation = match anchor_window().and_then(|w| request_for_window(w.Value, &message)) {
            Some(op) => op,
            None => UserConsentVerifier::RequestVerificationAsync(&message)
                .map_err(|e| werr("requesting verification", e))?,
        };
        let result = operation
            .get()
            .map_err(|e| werr("requesting verification", e))?;
        match result {
            UserConsentVerificationResult::Verified => Ok(true),
            UserConsentVerificationResult::DeviceNotPresent
            | UserConsentVerificationResult::NotConfiguredForUser
            | UserConsentVerificationResult::DisabledByPolicy
            | UserConsentVerificationResult::DeviceBusy => {
                bail!("Windows Hello cannot verify (result {})", result.0)
            }
            _ => Ok(false),
        }
    }

    // None when the interop factory is missing or the call fails.
    fn request_for_window(
        window: u64,
        message: &HSTRING,
    ) -> Option<IAsyncOperation<UserConsentVerificationResult>> {
        let interop = factory::<UserConsentVerifier, IUserConsentVerifierInterop>().ok()?;
        unsafe {
            interop.RequestVerificationForWindowAsync(HWND(window as usize as *mut _), message)
        }
        .ok()
    }
}

#[cfg(target_os = "macos")]
mod imp {
    use hbb_common::{bail, ResultType};
    use std::ffi::{c_char, CStr, CString};

    const VERIFIED: i32 = 1;
    const DECLINED: i32 = 0;

    extern "C" {
        fn zt_consent_confirm(reason: *const c_char, out_msg: *mut u8, out_msg_len: usize) -> i32;
    }

    pub fn confirm_presence(reason: &str) -> ResultType<bool> {
        let reason = CString::new(reason.replace('\0', " "))?;
        let mut msg = [0u8; 256];
        let code = unsafe { zt_consent_confirm(reason.as_ptr(), msg.as_mut_ptr(), msg.len()) };
        match code {
            VERIFIED => Ok(true),
            DECLINED => Ok(false),
            _ => {
                msg[msg.len() - 1] = 0;
                let text = CStr::from_bytes_until_nul(&msg)
                    .map(|s| s.to_string_lossy().into_owned())
                    .unwrap_or_default();
                bail!("local confirmation is unavailable: {}", text)
            }
        }
    }
}

#[cfg(not(any(windows, target_os = "macos")))]
mod imp {
    use hbb_common::{bail, ResultType};

    pub fn confirm_presence(reason: &str) -> ResultType<bool> {
        let _ = reason;
        bail!("local confirmation is not supported on this platform")
    }
}

/// Shows the platform prompt with `reason` and blocks until the person answers. `Ok(false)`
/// means they cancelled or failed it; `Err` means no prompt could be shown.
pub fn confirm_presence(reason: &str) -> ResultType<bool> {
    imp::confirm_presence(reason)
}
