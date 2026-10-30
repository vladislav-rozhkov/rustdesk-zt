use std::time::Duration;

use crate::{
    policy::{self, widens, Bundle, Request},
    Verdict, Warning, COOLDOWN,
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
        let mut state = Self {
            active,
            pending: None,
        };
        if let Some(pending) = pending {
            let newer = state.active.as_ref().map_or(true, |a| pending.seq > a.seq);
            if newer {
                if widens(state.active.as_ref(), &pending) {
                    state.pending = Some((pending, now_mono));
                } else {
                    state.active = Some(pending);
                }
            }
        }
        state
    }

    /// `bundle` must come from `policy::open_bundle`.
    pub fn offer(&mut self, bundle: Bundle, now_mono: Duration) -> Offer {
        let newest = self
            .active
            .iter()
            .chain(self.pending())
            .map(|b| b.seq)
            .max();
        if newest.is_some_and(|seq| bundle.seq <= seq) {
            return Offer::Ignored;
        }
        if !widens(self.active.as_ref(), &bundle) {
            self.active = Some(bundle);
            self.pending = None;
            return Offer::Applied;
        }
        if let Some((pending, since)) = self.pending.as_mut() {
            if !widens(Some(pending), &bundle) {
                *pending = bundle;
                return Offer::Pending {
                    remaining: remaining(*since, now_mono),
                };
            }
        }
        self.pending = Some((bundle, now_mono));
        Offer::Pending {
            remaining: COOLDOWN,
        }
    }

    /// Promotes the pending bundle once the Cooldown has elapsed; true if it did.
    pub fn tick(&mut self, now_mono: Duration) -> bool {
        let elapsed = matches!(
            &self.pending,
            Some((_, since)) if now_mono.checked_sub(*since).is_some_and(|e| e >= COOLDOWN)
        );
        if !elapsed {
            return false;
        }
        match self.pending.take() {
            Some((bundle, _)) => {
                self.active = Some(bundle);
                true
            }
            None => false,
        }
    }

    pub fn active(&self) -> Option<&Bundle> {
        self.active.as_ref()
    }

    pub fn pending(&self) -> Option<&Bundle> {
        self.pending.as_ref().map(|(b, _)| b)
    }

    pub fn authorize(&mut self, req: &Request, now_unix: i64, now_mono: Duration) -> Verdict {
        self.tick(now_mono);
        let mut verdict = policy::authorize(self.active.as_ref(), req, now_unix);
        if let Some((pending, _)) = &self.pending {
            // The Policy API always sends its full latest state, so a restriction made during a
            // countdown arrives inside the pending bundle. Requiring both bundles to allow
            // applies its restrictions at once while its widenings still wait.
            let newest = policy::authorize(Some(pending), req, now_unix);
            if !newest.is_allowed() {
                if verdict.is_allowed() {
                    verdict = newest;
                }
            } else if let (Some(id), Some(newest_id)) = (verdict.identity.as_mut(), newest.identity)
            {
                id.groups.retain(|g| newest_id.groups.contains(g));
            }
            verdict.warnings.push(Warning::AccessChangePending);
        }
        verdict
    }
}

fn remaining(since: Duration, now_mono: Duration) -> Duration {
    COOLDOWN.saturating_sub(now_mono.saturating_sub(since))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        cert::{Certified, Kind},
        fingerprint_hex,
        policy::{Access, Denylist, Rule, Subject, Target, BUNDLE_VERSION},
        verdict::Decision,
    };

    const ASSISTEE: &str = "123456789";
    const NOW: i64 = 1_000_000;
    const DEV_FP: [u8; 32] = [7; 32];

    fn secs(s: u64) -> Duration {
        Duration::from_secs(s)
    }

    fn user_rule(user: &str, access: Access) -> Rule {
        Rule {
            subject: Subject::User(user.into()),
            device: fingerprint_hex(&DEV_FP),
            targets: vec![Target::Id(ASSISTEE.into())],
            access,
        }
    }

    fn bundle(seq: u64, rules: Vec<Rule>) -> Bundle {
        Bundle {
            version: BUNDLE_VERSION,
            assistee_id: ASSISTEE.into(),
            seq,
            issued_at: NOW - 100,
            expires_at: NOW + 1000,
            host_tags: vec![],
            rules,
            denylist: Denylist::default(),
            snapshots: vec![],
        }
    }

    fn attended(user: &str) -> Bundle {
        bundle(1, vec![user_rule(user, Access::Attended)])
    }

    fn widened(seq: u64) -> Bundle {
        bundle(
            seq,
            vec![
                user_rule("alice@example.com", Access::Attended),
                user_rule("bob@example.com", Access::Attended),
            ],
        )
    }

    fn state_with_active(b: Bundle) -> PolicyState {
        PolicyState::restore(Some(b), None, secs(0))
    }

    fn cert(kind: Kind, user: Option<&str>) -> Certified {
        Certified {
            kind,
            fingerprint: if user.is_some() { [1; 32] } else { DEV_FP },
            spki: vec![],
            subject: "CN=x".into(),
            rustdesk_id: if user.is_some() {
                None
            } else {
                Some("555".into())
            },
            user: user.map(String::from),
            groups: vec![],
            lab: false,
            dates_ok: true,
        }
    }

    fn can_attend(s: &mut PolicyState, user: &str, now_mono: Duration) -> (bool, Verdict) {
        let op = cert(Kind::Operator, Some(user));
        let dev = cert(Kind::Device, None);
        let req = Request {
            assistant_device: &dev,
            assistant_operator: &op,
            wanted: Access::Attended,
        };
        let v = s.authorize(&req, NOW, now_mono);
        (v.decision == Decision::Allow(Access::Attended), v)
    }

    #[test]
    fn restriction_applies_immediately_and_widening_waits() {
        let mut s = state_with_active(widened(1));
        assert_eq!(
            s.offer(attended("alice@example.com").with_seq(2), secs(10)),
            Offer::Applied
        );
        assert_eq!(s.active().map(|b| b.seq), Some(2));

        let w = widened(3);
        assert_eq!(
            s.offer(w, secs(100)),
            Offer::Pending {
                remaining: COOLDOWN
            }
        );
        assert_eq!(s.active().map(|b| b.seq), Some(2));
        assert_eq!(s.pending().map(|b| b.seq), Some(3));
        assert!(!s.tick(secs(100 + 299)));
        assert_eq!(s.active().map(|b| b.seq), Some(2));
        assert!(s.tick(secs(100 + 300)));
        assert_eq!(s.active().map(|b| b.seq), Some(3));
        assert!(s.pending().is_none());
    }

    #[test]
    fn restriction_during_countdown_drops_pending() {
        let mut s = state_with_active(attended("alice@example.com"));
        s.offer(widened(2), secs(0));
        assert!(s.pending().is_some());
        let restricted = bundle(3, vec![]);
        assert_eq!(s.offer(restricted, secs(10)), Offer::Applied);
        assert_eq!(s.active().map(|b| b.seq), Some(3));
        assert!(s.pending().is_none());
        assert!(!s.tick(secs(1000)));
        assert_eq!(s.active().map(|b| b.seq), Some(3));
    }

    #[test]
    fn non_widening_refresh_keeps_timer_and_further_widening_restarts() {
        let mut s = state_with_active(attended("alice@example.com"));
        s.offer(widened(2), secs(0));

        let refreshed = widened(3);
        assert_eq!(
            s.offer(refreshed, secs(100)),
            Offer::Pending {
                remaining: secs(200)
            }
        );
        assert_eq!(s.pending().map(|b| b.seq), Some(3));
        assert!(!s.tick(secs(299)));
        assert!(s.tick(secs(300)));
        assert_eq!(s.active().map(|b| b.seq), Some(3));

        let mut s = state_with_active(attended("alice@example.com"));
        s.offer(widened(2), secs(0));
        let mut even_wider = widened(3);
        even_wider
            .rules
            .push(user_rule("carol@example.com", Access::Attended));
        assert_eq!(
            s.offer(even_wider, secs(100)),
            Offer::Pending {
                remaining: COOLDOWN
            }
        );
        assert!(!s.tick(secs(300)));
        assert!(s.tick(secs(400)));
        assert_eq!(s.active().map(|b| b.seq), Some(3));
    }

    #[test]
    fn stale_seq_is_ignored() {
        let mut s = state_with_active(bundle(5, vec![]));
        assert_eq!(s.offer(widened(5), secs(0)), Offer::Ignored);
        assert_eq!(s.offer(widened(4), secs(0)), Offer::Ignored);
        s.offer(widened(7), secs(0));
        assert_eq!(s.offer(bundle(6, vec![]), secs(1)), Offer::Ignored);
        assert_eq!(s.active().map(|b| b.seq), Some(5));
        assert_eq!(s.pending().map(|b| b.seq), Some(7));
    }

    #[test]
    fn restore_restarts_countdown_and_authorize_reports_pending() {
        let active = attended("alice@example.com");
        let mut s = PolicyState::restore(Some(active), Some(widened(2)), secs(50));
        assert_eq!(s.active().map(|b| b.seq), Some(1));
        assert_eq!(s.pending().map(|b| b.seq), Some(2));

        let (ok, v) = can_attend(&mut s, "bob@example.com", secs(50 + 299));
        assert!(!ok);
        assert_eq!(v.warnings, vec![Warning::AccessChangePending]);

        let (ok, v) = can_attend(&mut s, "bob@example.com", secs(50 + 300));
        assert!(ok);
        assert!(v.warnings.is_empty());
        assert!(s.pending().is_none());
    }

    #[test]
    fn restore_applies_non_widening_and_drops_stale_pending() {
        let s = PolicyState::restore(
            Some(widened(1)),
            Some(attended("alice@example.com").with_seq(2)),
            secs(0),
        );
        assert_eq!(s.active().map(|b| b.seq), Some(2));
        assert!(s.pending().is_none());

        let s = PolicyState::restore(Some(bundle(5, vec![])), Some(widened(5)), secs(0));
        assert_eq!(s.active().map(|b| b.seq), Some(5));
        assert!(s.pending().is_none());
    }

    #[test]
    fn clock_going_backwards_never_promotes_or_panics() {
        let mut s = state_with_active(attended("alice@example.com"));
        s.offer(widened(2), secs(1000));
        assert!(!s.tick(secs(10)));
        assert_eq!(
            s.offer(widened(3), secs(10)),
            Offer::Pending {
                remaining: COOLDOWN
            }
        );
    }

    #[test]
    fn restriction_inside_full_state_bundle_applies_during_countdown() {
        let alice = "alice@example.com";
        let carol = "carol@example.com";
        let rules = |users: &[&str]| {
            users
                .iter()
                .map(|u| user_rule(u, Access::Attended))
                .collect::<Vec<_>>()
        };
        let mut s = state_with_active(bundle(1, rules(&[alice, carol])));
        s.offer(
            bundle(2, rules(&[alice, carol, "bob@example.com"])),
            secs(0),
        );
        // Latest full state: carol removed, the bob widening still pending.
        let offered = s.offer(bundle(3, rules(&[alice, "bob@example.com"])), secs(10));
        assert!(matches!(offered, Offer::Pending { .. }));

        let (carol_ok, v) = can_attend(&mut s, carol, secs(11));
        assert!(!carol_ok);
        assert!(v.warnings.contains(&Warning::AccessChangePending));
        assert!(!can_attend(&mut s, "bob@example.com", secs(11)).0);
        assert!(can_attend(&mut s, alice, secs(11)).0);
        assert!(can_attend(&mut s, "bob@example.com", secs(300)).0);
        assert!(!can_attend(&mut s, carol, secs(300)).0);
    }

    trait WithSeq {
        fn with_seq(self, seq: u64) -> Self;
    }

    impl WithSeq for Bundle {
        fn with_seq(mut self, seq: u64) -> Self {
            self.seq = seq;
            self
        }
    }
}
