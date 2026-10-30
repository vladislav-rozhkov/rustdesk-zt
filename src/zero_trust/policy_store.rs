//! The Assistee's Policy bundles (ADR-0005, ADR-0006), restored from disk on first use.

use std::{
    sync::Mutex,
    time::{Duration, Instant},
};

use hbb_common::{config::Config, lazy_static::lazy_static, log};
use zt::{
    cooldown::PolicyState,
    policy::{open_bundle, Bundle, SignedBundle},
};

pub const ACTIVE: &str = "bundle.json";
pub const PENDING: &str = "bundle-pending.json";

lazy_static! {
    static ref STATE: Mutex<Option<PolicyState>> = Default::default();
    static ref ORIGIN: Instant = Instant::now();
}

fn load(name: &str) -> Option<Bundle> {
    let path = super::material::path(name);
    let json = match std::fs::read(&path) {
        Ok(json) => json,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return None,
        Err(e) => {
            log::warn!("zt: can't read {}: {e}", path.display());
            return None;
        }
    };
    let opened = serde_json::from_slice::<SignedBundle>(&json)
        .map_err(|e| e.to_string())
        .and_then(|signed| {
            open_bundle(
                &signed,
                &super::anchors::POLICY_PUBLIC_KEY,
                &Config::get_id(),
            )
            .map_err(|e| e.to_string())
        });
    match opened {
        Ok(bundle) => Some(bundle),
        Err(e) => {
            log::warn!("zt: ignoring {name}: {e}");
            None
        }
    }
}

/// Runs `f` on the policy state and the monotonic time since this process started.
pub fn with_state<T>(f: impl FnOnce(&mut PolicyState, Duration) -> T) -> T {
    let mut state = STATE.lock().unwrap();
    let now = ORIGIN.elapsed();
    let state =
        state.get_or_insert_with(|| PolicyState::restore(load(ACTIVE), load(PENDING), now));
    f(state, now)
}
