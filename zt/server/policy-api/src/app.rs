use std::{collections::HashMap, sync::Mutex};

use ring::signature::{Ed25519KeyPair, KeyPair};
use serde_json::json;
use tokio::sync::broadcast;
use zt::{
    broker::{sign_broker_policy, BrokerPolicy, BROKER_VERSION},
    cert::Anchors,
    policy::sign_bundle,
    Fingerprint, BUNDLE_MAX_AGE_SECS,
};

use crate::{
    bundle::{broker_pairs, build_bundles},
    db::{load_state, Db},
    jwk::JwkSigner,
    util::now_unix,
};

pub struct OidcConfig {
    pub issuer: String,
    pub client_id: String,
    pub client_secret: String,
    pub redirect_uri: String,
}

pub struct Config {
    pub lab: bool,
    pub ca_url: String,
    pub root_fingerprint: Fingerprint,
    /// Ed25519 policy key, PKCS#8 DER.
    pub policy_key: Vec<u8>,
    pub broker_token: String,
    pub oidc: OidcConfig,
}

/// `Some` provisioner entries are the JWK keys that mint one-time Device tokens.
pub struct Minter {
    pub devices: JwkSigner,
    pub devices_lab: Option<JwkSigner>,
}

pub struct Session {
    pub email: String,
    pub csrf: String,
    pub expires: i64,
}

pub struct PendingLogin {
    pub verifier: String,
    pub nonce: String,
    pub expires: i64,
}

#[derive(Clone)]
pub struct BundleEvent {
    pub assistee_id: String,
    pub json: String,
}

pub struct App {
    pub cfg: Config,
    pub db: Db,
    pub minter: Minter,
    pub sessions: Mutex<HashMap<String, Session>>,
    pub logins: Mutex<HashMap<String, PendingLogin>>,
    pub events: broadcast::Sender<BundleEvent>,
}

impl App {
    pub fn new(cfg: Config, db: Db, minter: Minter) -> Self {
        App {
            cfg,
            db,
            minter,
            sessions: Mutex::new(HashMap::new()),
            logins: Mutex::new(HashMap::new()),
            events: broadcast::channel(256).0,
        }
    }

    pub fn anchors(&self) -> Anchors {
        Anchors {
            root_fingerprint: self.cfg.root_fingerprint,
            accept_lab: self.cfg.lab,
        }
    }

    pub fn policy_public_key_hex(&self) -> Option<String> {
        let pair = Ed25519KeyPair::from_pkcs8(&self.cfg.policy_key).ok()?;
        Some(hex::encode(pair.public_key().as_ref()))
    }

    /// Rebuilds every Assistee's bundle and the broker policy. A bundle whose content changed
    /// is re-signed with the next `seq` and pushed; with `resign_older_than` an unchanged one
    /// that old is re-signed as well.
    pub fn republish(&self, resign_older_than: Option<i64>) -> Result<(), String> {
        let now = now_unix();
        let mut pushed = Vec::new();
        {
            let mut conn = self.db.lock();
            let tx = conn.transaction().map_err(|e| e.to_string())?;
            let state = load_state(&tx).map_err(|e| e.to_string())?;
            let stale = |issued: i64| resign_older_than.is_some_and(|age| now - issued >= age);

            for (id, mut bundle) in build_bundles(&state) {
                let content = serde_json::to_string(&bundle).map_err(|e| e.to_string())?;
                let stored: Option<(i64, i64, String)> = optional_row(
                    &tx,
                    "SELECT seq, issued_at, content FROM bundles WHERE assistee_id = ?1",
                    &id,
                )?;
                if let Some((_, issued, old)) = &stored {
                    if *old == content && !stale(*issued) {
                        continue;
                    }
                }
                let seq = stored.map_or(0, |s| s.0) + 1;
                bundle.seq = seq as u64;
                bundle.issued_at = now;
                bundle.expires_at = now + BUNDLE_MAX_AGE_SECS;
                let signed =
                    sign_bundle(&bundle, &self.cfg.policy_key).map_err(|e| e.to_string())?;
                let signed = serde_json::to_string(&signed).map_err(|e| e.to_string())?;
                tx.execute(
                    "INSERT INTO bundles(assistee_id, seq, issued_at, content, signed) VALUES (?1, ?2, ?3, ?4, ?5)
                     ON CONFLICT(assistee_id) DO UPDATE SET seq = ?2, issued_at = ?3, content = ?4, signed = ?5",
                    rusqlite::params![id, seq, now, content, signed],
                )
                .map_err(|e| e.to_string())?;
                crate::db::write_audit(
                    &tx,
                    "system",
                    "bundle_published",
                    &json!({"assistee_id": id, "seq": seq}),
                    now,
                )
                .map_err(|e| e.to_string())?;
                pushed.push(BundleEvent {
                    assistee_id: id,
                    json: signed,
                });
            }

            let mut policy = BrokerPolicy {
                version: BROKER_VERSION,
                seq: 0,
                issued_at: 0,
                expires_at: 0,
                pairs: broker_pairs(&state),
            };
            let content = serde_json::to_string(&policy).map_err(|e| e.to_string())?;
            let stored: Option<(i64, i64, String)> = optional_row(
                &tx,
                "SELECT seq, issued_at, content FROM broker WHERE id = ?1",
                &1,
            )?;
            let unchanged = stored
                .as_ref()
                .is_some_and(|(_, issued, old)| *old == content && !stale(*issued));
            if !unchanged {
                let seq = stored.map_or(0, |s| s.0) + 1;
                policy.seq = seq as u64;
                policy.issued_at = now;
                policy.expires_at = now + BUNDLE_MAX_AGE_SECS;
                let signed =
                    sign_broker_policy(&policy, &self.cfg.policy_key).map_err(|e| e.to_string())?;
                let signed = serde_json::to_string(&signed).map_err(|e| e.to_string())?;
                tx.execute(
                    "INSERT INTO broker(id, seq, issued_at, content, signed) VALUES (1, ?1, ?2, ?3, ?4)
                     ON CONFLICT(id) DO UPDATE SET seq = ?1, issued_at = ?2, content = ?3, signed = ?4",
                    rusqlite::params![seq, now, content, signed],
                )
                .map_err(|e| e.to_string())?;
            }
            tx.commit().map_err(|e| e.to_string())?;
        }
        for event in pushed {
            let _ = self.events.send(event);
        }
        Ok(())
    }

    pub fn republish_logged(&self) {
        if let Err(e) = self.republish(None) {
            log::error!("republish failed: {e}");
        }
    }
}

fn optional_row<P: rusqlite::ToSql>(
    tx: &rusqlite::Transaction,
    sql: &str,
    key: &P,
) -> Result<Option<(i64, i64, String)>, String> {
    use rusqlite::OptionalExtension;
    tx.query_row(sql, [key], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
        .optional()
        .map_err(|e| e.to_string())
}
