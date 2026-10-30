//! The Assistee's Policy bundles (ADR-0005, ADR-0006), restored from disk on first use and
//! written back whenever the active or pending bundle changes.

use std::{
    collections::HashMap,
    path::{Path, PathBuf},
    sync::Mutex,
    time::{Duration, Instant},
};

use hbb_common::{config::Config, lazy_static::lazy_static, log, ResultType};
use zt::{
    cooldown::{Offer, PolicyState},
    policy::{open_bundle, Bundle, PolicyError, SignedBundle},
};

pub const ACTIVE: &str = "bundle.json";
pub const PENDING: &str = "bundle-pending.json";

lazy_static! {
    static ref STATE: Mutex<Option<Store>> = Default::default();
    static ref ORIGIN: Instant = Instant::now();
}

/// The state plus the signed form of every bundle in it, keyed by `seq`, so a restart can
/// verify what it restores.
struct Store {
    state: PolicyState,
    signed: HashMap<u64, SignedBundle>,
}

fn zt_dir() -> PathBuf {
    Config::path("zt")
}

fn load(
    dir: &Path,
    name: &str,
    policy_pk: &[u8; 32],
    assistee_id: &str,
) -> Option<(Bundle, SignedBundle)> {
    let path = dir.join(name);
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
            open_bundle(&signed, policy_pk, assistee_id)
                .map(|bundle| (bundle, signed))
                .map_err(|e| e.to_string())
        });
    match opened {
        Ok(loaded) => Some(loaded),
        Err(e) => {
            log::warn!("zt: ignoring {name}: {e}");
            None
        }
    }
}

fn write_or_remove(dir: &Path, name: &str, signed: Option<&SignedBundle>) -> ResultType<()> {
    let path = dir.join(name);
    match signed {
        Some(signed) => {
            std::fs::create_dir_all(dir)?;
            super::enroll::write_atomic(&path, &serde_json::to_vec(signed)?)
        }
        None => match std::fs::remove_file(&path) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e.into()),
            _ => Ok(()),
        },
    }
}

fn seqs(state: &PolicyState) -> (Option<u64>, Option<u64>) {
    (
        state.active().map(|b| b.seq),
        state.pending().map(|b| b.seq),
    )
}

impl Store {
    fn load(dir: &Path, policy_pk: &[u8; 32], assistee_id: &str, now_mono: Duration) -> Self {
        let mut signed = HashMap::new();
        let mut open = |name| {
            load(dir, name, policy_pk, assistee_id).map(|(bundle, s)| {
                signed.insert(bundle.seq, s);
                bundle
            })
        };
        let (active, pending) = (open(ACTIVE), open(PENDING));
        Self {
            state: PolicyState::restore(active, pending, now_mono),
            signed,
        }
    }

    /// The active file is written before the pending one is removed, so a crash in between
    /// leaves a pending file that is not newer, which `restore` ignores.
    fn persist(&mut self, dir: &Path) {
        let (active, pending) = seqs(&self.state);
        self.signed
            .retain(|seq, _| Some(*seq) == active || Some(*seq) == pending);
        for (name, seq) in [(ACTIVE, active), (PENDING, pending)] {
            let signed = match seq {
                Some(seq) => match self.signed.get(&seq) {
                    Some(signed) => Some(signed),
                    None => continue,
                },
                None => None,
            };
            if let Err(e) = write_or_remove(dir, name, signed) {
                hbb_common::throttled_log!(
                    Duration::from_secs(600),
                    warn,
                    "zt: can't save {name}: {e:#}"
                );
            }
        }
    }

    fn with_state<T>(
        &mut self,
        dir: &Path,
        now_mono: Duration,
        f: impl FnOnce(&mut PolicyState, Duration) -> T,
    ) -> T {
        let before = seqs(&self.state);
        let out = f(&mut self.state, now_mono);
        if seqs(&self.state) != before {
            self.persist(dir);
        }
        out
    }

    fn offer(
        &mut self,
        dir: &Path,
        signed: SignedBundle,
        policy_pk: &[u8; 32],
        assistee_id: &str,
        now_mono: Duration,
    ) -> Result<Offer, PolicyError> {
        let bundle = open_bundle(&signed, policy_pk, assistee_id)?;
        let seq = bundle.seq;
        self.with_state(dir, now_mono, |state, now| state.tick(now));
        let before = seqs(&self.state);
        let offered = self.state.offer(bundle, now_mono);
        if offered != Offer::Ignored {
            self.signed.insert(seq, signed);
        }
        if seqs(&self.state) != before {
            self.persist(dir);
        }
        Ok(offered)
    }
}

/// Runs `f` on the policy state and the monotonic time since this process started.
pub fn with_state<T>(f: impl FnOnce(&mut PolicyState, Duration) -> T) -> T {
    let mut guard = STATE.lock().unwrap();
    let now = ORIGIN.elapsed();
    let dir = zt_dir();
    let store = guard.get_or_insert_with(|| {
        Store::load(
            &dir,
            &super::anchors::POLICY_PUBLIC_KEY,
            &Config::get_id(),
            now,
        )
    });
    store.with_state(&dir, now, f)
}

/// Verifies a bundle from the Policy API and offers it to the cooldown state machine. A bundle
/// that doesn't verify leaves the state and the files as they are.
pub fn offer(signed: SignedBundle) -> Result<Offer, PolicyError> {
    let mut guard = STATE.lock().unwrap();
    let now = ORIGIN.elapsed();
    let dir = zt_dir();
    let (pk, id) = (super::anchors::POLICY_PUBLIC_KEY, Config::get_id());
    let store = guard.get_or_insert_with(|| Store::load(&dir, &pk, &id, now));
    store.offer(&dir, signed, &pk, &id, now)
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicU32, Ordering};

    use ring::{
        rand::SystemRandom,
        signature::{Ed25519KeyPair, KeyPair},
    };
    use zt::{
        fingerprint_hex,
        policy::{sign_bundle, Access, Denylist, Rule, Subject, Target, BUNDLE_VERSION},
        COOLDOWN,
    };

    use super::*;

    const ID: &str = "123456789";

    struct Keys {
        pkcs8: Vec<u8>,
        public: [u8; 32],
    }

    fn keys() -> Keys {
        let pkcs8 = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new())
            .unwrap()
            .as_ref()
            .to_vec();
        let public = Ed25519KeyPair::from_pkcs8(&pkcs8)
            .unwrap()
            .public_key()
            .as_ref()
            .try_into()
            .unwrap();
        Keys { pkcs8, public }
    }

    fn rule(user: &str) -> Rule {
        Rule {
            subject: Subject::User(user.into()),
            device: fingerprint_hex(&[7; 32]),
            targets: vec![Target::Id(ID.into())],
            access: Access::Attended,
        }
    }

    fn signed(k: &Keys, seq: u64, users: &[&str]) -> SignedBundle {
        let bundle = Bundle {
            version: BUNDLE_VERSION,
            assistee_id: ID.into(),
            seq,
            issued_at: 0,
            expires_at: i64::MAX,
            host_tags: vec![],
            rules: users.iter().map(|u| rule(u)).collect(),
            denylist: Denylist::default(),
            snapshots: vec![],
        };
        sign_bundle(&bundle, &k.pkcs8).unwrap()
    }

    fn on_disk(dir: &Path, name: &str) -> Option<u64> {
        let json = std::fs::read(dir.join(name)).ok()?;
        let signed: SignedBundle = serde_json::from_slice(&json).unwrap();
        Some(
            serde_json::from_slice::<Bundle>(&signed.payload)
                .unwrap()
                .seq,
        )
    }

    fn secs(s: u64) -> Duration {
        Duration::from_secs(s)
    }

    struct TempDir(PathBuf);

    impl TempDir {
        fn new() -> Self {
            static N: AtomicU32 = AtomicU32::new(0);
            let n = N.fetch_add(1, Ordering::Relaxed);
            Self(std::env::temp_dir().join(format!("zt-store-{}-{n}", std::process::id())))
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn applied_and_pending_bundles_are_saved_and_promotion_rewrites_them() {
        let (k, tmp) = (keys(), TempDir::new());
        let dir = tmp.0.as_path();
        let mut store = Store::load(dir, &k.public, ID, secs(0));

        let a = signed(&k, 1, &[]);
        assert_eq!(
            store.offer(dir, a, &k.public, ID, secs(0)),
            Ok(Offer::Applied)
        );
        assert_eq!(on_disk(dir, ACTIVE), Some(1));
        assert_eq!(on_disk(dir, PENDING), None);

        let b = signed(&k, 2, &["alice"]);
        let offered = store.offer(dir, b, &k.public, ID, secs(10)).unwrap();
        assert!(matches!(offered, Offer::Pending { .. }));
        assert_eq!(on_disk(dir, ACTIVE), Some(1));
        assert_eq!(on_disk(dir, PENDING), Some(2));

        store.with_state(dir, secs(10) + COOLDOWN, |s, now| s.tick(now));
        assert_eq!(on_disk(dir, ACTIVE), Some(2));
        assert_eq!(on_disk(dir, PENDING), None);

        let restored = Store::load(dir, &k.public, ID, secs(0));
        assert_eq!(restored.state.active().map(|b| b.seq), Some(2));
    }

    #[test]
    fn a_bad_signature_is_dropped_and_changes_nothing() {
        let (k, tmp) = (keys(), TempDir::new());
        let dir = tmp.0.as_path();
        let mut store = Store::load(dir, &k.public, ID, secs(0));
        let a = signed(&k, 1, &[]);
        store.offer(dir, a, &k.public, ID, secs(0)).unwrap();

        let forged = signed(&keys(), 2, &[]);
        assert_eq!(
            store.offer(dir, forged, &k.public, ID, secs(1)),
            Err(PolicyError::BadSignature)
        );
        assert_eq!(store.state.active().map(|b| b.seq), Some(1));
        assert_eq!(on_disk(dir, ACTIVE), Some(1));
        assert_eq!(on_disk(dir, PENDING), None);
    }

    #[test]
    fn a_stale_bundle_is_not_saved() {
        let (k, tmp) = (keys(), TempDir::new());
        let dir = tmp.0.as_path();
        let mut store = Store::load(dir, &k.public, ID, secs(0));
        let newer = signed(&k, 5, &[]);
        store.offer(dir, newer, &k.public, ID, secs(0)).unwrap();
        let old = signed(&k, 3, &[]);
        assert_eq!(
            store.offer(dir, old, &k.public, ID, secs(1)),
            Ok(Offer::Ignored)
        );
        assert_eq!(on_disk(dir, ACTIVE), Some(5));
    }
}
