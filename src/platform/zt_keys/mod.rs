//! Key store backends (docs/zt/contracts.md §3). Which process may hold the Device key, and the
//! IPC proxy for the others, are in `crate::zero_trust::keys`.

mod encoding;
#[cfg(target_os = "macos")]
mod macos_se;
#[cfg(feature = "zt-lab")]
mod soft;
#[cfg(windows)]
#[cfg_attr(feature = "zt-lab", allow(dead_code))]
pub(crate) mod windows_passport;
#[cfg(windows)]
#[cfg_attr(feature = "zt-lab", allow(dead_code))]
mod windows_pcp;

use crate::zero_trust::keys::{KeyRole, ZtKey};
use hbb_common::ResultType;

/// Whether this process may use the Device key itself rather than ask the process that does.
pub fn holds_device_key() -> bool {
    if cfg!(feature = "zt-lab") {
        return true;
    }
    #[cfg(windows)]
    return crate::zero_trust::anchors::CLIENT_ONLY || crate::platform::is_root();
    #[cfg(target_os = "macos")]
    return crate::platform::is_root();
    #[cfg(not(any(windows, target_os = "macos")))]
    return false;
}

pub fn open(role: KeyRole) -> ResultType<Option<Box<dyn ZtKey>>> {
    #[cfg(feature = "zt-lab")]
    return soft::open(role);
    #[cfg(not(feature = "zt-lab"))]
    {
        #[cfg(windows)]
        return match role {
            KeyRole::Device => windows_pcp::open(),
            KeyRole::Operator => windows_passport::open(),
        };
        #[cfg(target_os = "macos")]
        return macos_se::open(role);
        #[cfg(not(any(windows, target_os = "macos")))]
        {
            let _ = role;
            hbb_common::bail!("zero trust keys need Windows or macOS")
        }
    }
}

pub fn create(role: KeyRole) -> ResultType<Box<dyn ZtKey>> {
    #[cfg(feature = "zt-lab")]
    return soft::create(role);
    #[cfg(not(feature = "zt-lab"))]
    {
        #[cfg(windows)]
        return match role {
            KeyRole::Device => windows_pcp::create(),
            KeyRole::Operator => windows_passport::create(),
        };
        #[cfg(target_os = "macos")]
        return macos_se::create(role);
        #[cfg(not(any(windows, target_os = "macos")))]
        {
            let _ = role;
            hbb_common::bail!("zero trust keys need Windows or macOS")
        }
    }
}
