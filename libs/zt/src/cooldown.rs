use std::time::Duration;

use crate::{
    policy::{Bundle, Request},
    Verdict,
};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Offer {
    Applied,
    Pending { remaining: Duration },
    Ignored,
}

/// The Assistee's active and pending Policy bundles. See `DESIGN.md` § cooldown.
#[derive(Debug, Clone, Default)]
pub struct PolicyState {
    active: Option<Bundle>,
    pending: Option<(Bundle, Duration)>,
}

impl PolicyState {
    pub fn new() -> Self {
        Self::default()
    }

    /// After a restart: the pending countdown starts again from `now_mono`.
    pub fn restore(active: Option<Bundle>, pending: Option<Bundle>, now_mono: Duration) -> Self {
        let _ = (active, pending, now_mono);
        todo!("M1: cooldown")
    }

    /// `bundle` must come from `policy::open_bundle`.
    pub fn offer(&mut self, bundle: Bundle, now_mono: Duration) -> Offer {
        let _ = (bundle, now_mono);
        todo!("M1: cooldown")
    }

    /// Promotes the pending bundle once the Cooldown has elapsed; true if it did.
    pub fn tick(&mut self, now_mono: Duration) -> bool {
        let _ = now_mono;
        todo!("M1: cooldown")
    }

    pub fn active(&self) -> Option<&Bundle> {
        self.active.as_ref()
    }

    pub fn pending(&self) -> Option<&Bundle> {
        self.pending.as_ref().map(|(b, _)| b)
    }

    pub fn authorize(&mut self, req: &Request, now_unix: i64, now_mono: Duration) -> Verdict {
        let _ = (req, now_unix, now_mono);
        todo!("M1: cooldown")
    }
}
