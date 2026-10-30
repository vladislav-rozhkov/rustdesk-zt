use std::{
    path::Path,
    sync::{Mutex, MutexGuard, PoisonError},
};

use rusqlite::{params, Connection, OptionalExtension};
use serde::Serialize;
use zt::policy::{Access, Denylist, IdentitySnapshot, Subject, Target};

pub type DbError = rusqlite::Error;

pub const MAX_PENDING: i64 = 500;
const MAX_NONCES_PER_DEVICE: i64 = 8;

const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS devices(
  fingerprint TEXT PRIMARY KEY, rustdesk_id TEXT NOT NULL, spki BLOB NOT NULL,
  hostname TEXT NOT NULL, role TEXT NOT NULL, state TEXT NOT NULL,
  host_tags TEXT NOT NULL DEFAULT '[]', registered_at INTEGER NOT NULL,
  decided_by TEXT, decided_at INTEGER);
CREATE TABLE IF NOT EXISTS nonces(
  fingerprint TEXT NOT NULL, nonce BLOB NOT NULL, expires_at INTEGER NOT NULL,
  PRIMARY KEY(fingerprint, nonce));
CREATE TABLE IF NOT EXISTS rules(
  id INTEGER PRIMARY KEY AUTOINCREMENT, subject_type TEXT NOT NULL, subject TEXT NOT NULL,
  device TEXT NOT NULL, targets TEXT NOT NULL, access TEXT NOT NULL,
  created_by TEXT NOT NULL, created_at INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS denylist(
  kind TEXT NOT NULL, value TEXT NOT NULL, added_by TEXT NOT NULL, added_at INTEGER NOT NULL,
  PRIMARY KEY(kind, value));
CREATE TABLE IF NOT EXISTS snapshots(
  device TEXT PRIMARY KEY, user TEXT NOT NULL, groups TEXT NOT NULL, updated_at INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS bundles(
  assistee_id TEXT PRIMARY KEY, seq INTEGER NOT NULL, issued_at INTEGER NOT NULL,
  content TEXT NOT NULL, signed TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS broker(
  id INTEGER PRIMARY KEY CHECK(id = 1), seq INTEGER NOT NULL, issued_at INTEGER NOT NULL,
  content TEXT NOT NULL, signed TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS audit(
  id INTEGER PRIMARY KEY AUTOINCREMENT, ts INTEGER NOT NULL, actor TEXT NOT NULL,
  action TEXT NOT NULL, detail TEXT NOT NULL);
CREATE TRIGGER IF NOT EXISTS audit_no_update BEFORE UPDATE ON audit
  BEGIN SELECT RAISE(ABORT, 'audit log is append-only'); END;
CREATE TRIGGER IF NOT EXISTS audit_no_delete BEFORE DELETE ON audit
  BEGIN SELECT RAISE(ABORT, 'audit log is append-only'); END;
";

pub struct Db(Mutex<Connection>);

#[derive(Debug, Clone, Serialize)]
pub struct DeviceRow {
    pub fingerprint: String,
    pub rustdesk_id: String,
    pub spki: Vec<u8>,
    pub hostname: String,
    pub role: String,
    pub state: String,
    pub host_tags: Vec<String>,
    pub registered_at: i64,
    pub decided_by: Option<String>,
    pub decided_at: Option<i64>,
}

#[derive(Debug, Clone)]
pub struct RuleRow {
    pub id: i64,
    pub subject: Subject,
    pub device: String,
    pub targets: Vec<Target>,
    pub access: Access,
    pub created_by: String,
    pub created_at: i64,
}

#[derive(Debug, Clone)]
pub struct AuditRow {
    pub id: i64,
    pub ts: i64,
    pub actor: String,
    pub action: String,
    pub detail: String,
}

/// Everything bundle building reads, loaded under one lock.
pub struct State {
    pub devices: Vec<DeviceRow>,
    pub rules: Vec<RuleRow>,
    pub denylist: Denylist,
    pub snapshots: Vec<IdentitySnapshot>,
}

#[derive(Debug, PartialEq, Eq)]
pub enum RegisterOutcome {
    Created,
    Existing,
    IdMismatch,
    TooManyPending,
}

#[derive(Debug, PartialEq, Eq)]
pub enum DecideOutcome {
    Done,
    NotFound,
    NotPending,
    IdInUse,
}

pub struct StoredBundle {
    pub seq: u64,
    pub issued_at: i64,
    pub content: String,
    pub signed: String,
}

fn row_to_device(r: &rusqlite::Row) -> rusqlite::Result<DeviceRow> {
    let tags: String = r.get(6)?;
    Ok(DeviceRow {
        fingerprint: r.get(0)?,
        rustdesk_id: r.get(1)?,
        spki: r.get(2)?,
        hostname: r.get(3)?,
        role: r.get(4)?,
        state: r.get(5)?,
        host_tags: serde_json::from_str(&tags).unwrap_or_default(),
        registered_at: r.get(7)?,
        decided_by: r.get(8)?,
        decided_at: r.get(9)?,
    })
}

const DEVICE_COLS: &str =
    "fingerprint, rustdesk_id, spki, hostname, role, state, host_tags, registered_at, decided_by, decided_at";

fn subject_parts(s: &Subject) -> (&'static str, &str) {
    match s {
        Subject::User(u) => ("user", u),
        Subject::Group(g) => ("group", g),
    }
}

fn access_str(a: Access) -> &'static str {
    match a {
        Access::Attended => "attended",
        Access::Unattended => "unattended",
    }
}

pub fn write_audit(
    conn: &Connection,
    actor: &str,
    action: &str,
    detail: &serde_json::Value,
    now: i64,
) -> rusqlite::Result<()> {
    conn.execute(
        "INSERT INTO audit(ts, actor, action, detail) VALUES (?1, ?2, ?3, ?4)",
        params![now, actor, action, detail.to_string()],
    )?;
    Ok(())
}

impl Db {
    pub fn open(path: &Path) -> rusqlite::Result<Db> {
        Self::init(Connection::open(path)?)
    }

    pub fn open_in_memory() -> rusqlite::Result<Db> {
        Self::init(Connection::open_in_memory()?)
    }

    fn init(conn: Connection) -> rusqlite::Result<Db> {
        conn.pragma_update(None, "journal_mode", "WAL")?;
        conn.pragma_update(None, "synchronous", "FULL")?;
        conn.execute_batch(SCHEMA)?;
        Ok(Db(Mutex::new(conn)))
    }

    pub fn lock(&self) -> MutexGuard<'_, Connection> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub fn audit(&self, actor: &str, action: &str, detail: serde_json::Value, now: i64) {
        if let Err(e) = write_audit(&self.lock(), actor, action, &detail, now) {
            log::error!("audit write failed: {e}");
        }
    }

    pub fn register_device(
        &self,
        fp: &str,
        rustdesk_id: &str,
        spki: &[u8],
        hostname: &str,
        role: &str,
        now: i64,
    ) -> rusqlite::Result<RegisterOutcome> {
        let mut conn = self.lock();
        let tx = conn.transaction()?;
        let existing: Option<String> = tx
            .query_row(
                "SELECT rustdesk_id FROM devices WHERE fingerprint = ?1",
                [fp],
                |r| r.get(0),
            )
            .optional()?;
        match existing {
            Some(id) if id == rustdesk_id => return Ok(RegisterOutcome::Existing),
            Some(_) => return Ok(RegisterOutcome::IdMismatch),
            None => {}
        }
        let pending: i64 = tx.query_row(
            "SELECT COUNT(*) FROM devices WHERE state = 'pending'",
            [],
            |r| r.get(0),
        )?;
        if pending >= MAX_PENDING {
            return Ok(RegisterOutcome::TooManyPending);
        }
        tx.execute(
            "INSERT INTO devices(fingerprint, rustdesk_id, spki, hostname, role, state, registered_at)
             VALUES (?1, ?2, ?3, ?4, ?5, 'pending', ?6)",
            params![fp, rustdesk_id, spki, hostname, role, now],
        )?;
        write_audit(
            &tx,
            "anonymous",
            "device_registered",
            &serde_json::json!({"fingerprint": fp, "rustdesk_id": rustdesk_id, "hostname": hostname, "role": role}),
            now,
        )?;
        tx.commit()?;
        Ok(RegisterOutcome::Created)
    }

    pub fn device(&self, fp: &str) -> rusqlite::Result<Option<DeviceRow>> {
        self.lock()
            .query_row(
                &format!("SELECT {DEVICE_COLS} FROM devices WHERE fingerprint = ?1"),
                [fp],
                row_to_device,
            )
            .optional()
    }

    pub fn devices(&self) -> rusqlite::Result<Vec<DeviceRow>> {
        let conn = self.lock();
        let mut stmt = conn.prepare(&format!(
            "SELECT {DEVICE_COLS} FROM devices ORDER BY registered_at DESC, fingerprint"
        ))?;
        let rows = stmt.query_map([], row_to_device)?.collect();
        rows
    }

    pub fn is_device_denied(&self, fp: &str) -> rusqlite::Result<bool> {
        self.lock()
            .query_row(
                "SELECT 1 FROM denylist WHERE kind = 'device' AND value = ?1",
                [fp],
                |_| Ok(()),
            )
            .optional()
            .map(|r| r.is_some())
    }

    pub fn decide_device(
        &self,
        fp: &str,
        approve: bool,
        tags: &[String],
        actor: &str,
        now: i64,
    ) -> rusqlite::Result<DecideOutcome> {
        let mut conn = self.lock();
        let tx = conn.transaction()?;
        let row: Option<(String, String, String)> = tx
            .query_row(
                "SELECT state, rustdesk_id, role FROM devices WHERE fingerprint = ?1",
                [fp],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()?;
        let Some((state, id, _role)) = row else {
            return Ok(DecideOutcome::NotFound);
        };
        if state != "pending" {
            return Ok(DecideOutcome::NotPending);
        }
        if approve {
            let clash: i64 = tx.query_row(
                "SELECT COUNT(*) FROM devices WHERE state = 'approved' AND rustdesk_id = ?1",
                [&id],
                |r| r.get(0),
            )?;
            if clash > 0 {
                return Ok(DecideOutcome::IdInUse);
            }
        }
        let new_state = if approve { "approved" } else { "rejected" };
        let tags_json = serde_json::to_string(tags).unwrap_or_else(|_| "[]".into());
        tx.execute(
            "UPDATE devices SET state = ?2, host_tags = ?3, decided_by = ?4, decided_at = ?5 WHERE fingerprint = ?1",
            params![fp, new_state, tags_json, actor, now],
        )?;
        write_audit(
            &tx,
            actor,
            if approve {
                "device_approved"
            } else {
                "device_rejected"
            },
            &serde_json::json!({"fingerprint": fp, "rustdesk_id": id, "host_tags": tags}),
            now,
        )?;
        tx.commit()?;
        Ok(DecideOutcome::Done)
    }

    pub fn set_host_tags(
        &self,
        fp: &str,
        tags: &[String],
        actor: &str,
        now: i64,
    ) -> rusqlite::Result<bool> {
        let mut conn = self.lock();
        let tx = conn.transaction()?;
        let tags_json = serde_json::to_string(tags).unwrap_or_else(|_| "[]".into());
        let n = tx.execute(
            "UPDATE devices SET host_tags = ?2 WHERE fingerprint = ?1 AND state = 'approved'",
            params![fp, tags_json],
        )?;
        if n == 1 {
            write_audit(
                &tx,
                actor,
                "host_tags_changed",
                &serde_json::json!({"fingerprint": fp, "host_tags": tags}),
                now,
            )?;
        }
        tx.commit()?;
        Ok(n == 1)
    }

    /// Stores a fresh single-use nonce, dropping expired ones and the oldest beyond the cap.
    pub fn new_nonce(&self, fp: &str, nonce: &[u8], now: i64, ttl: i64) -> rusqlite::Result<()> {
        let conn = self.lock();
        conn.execute("DELETE FROM nonces WHERE expires_at < ?1", [now])?;
        conn.execute(
            "DELETE FROM nonces WHERE fingerprint = ?1 AND rowid NOT IN
             (SELECT rowid FROM nonces WHERE fingerprint = ?1 ORDER BY expires_at DESC LIMIT ?2)",
            params![fp, MAX_NONCES_PER_DEVICE - 1],
        )?;
        conn.execute(
            "INSERT INTO nonces(fingerprint, nonce, expires_at) VALUES (?1, ?2, ?3)",
            params![fp, nonce, now + ttl],
        )?;
        Ok(())
    }

    /// Consumes the nonce; true only if it existed for this Device and had not expired.
    pub fn take_nonce(&self, fp: &str, nonce: &[u8], now: i64) -> rusqlite::Result<bool> {
        let expires: Option<i64> = self
            .lock()
            .query_row(
                "DELETE FROM nonces WHERE fingerprint = ?1 AND nonce = ?2 RETURNING expires_at",
                params![fp, nonce],
                |r| r.get(0),
            )
            .optional()?;
        Ok(expires.is_some_and(|e| e >= now))
    }

    pub fn rules(&self) -> rusqlite::Result<Vec<RuleRow>> {
        let conn = self.lock();
        load_rules(&conn)
    }

    pub fn add_rule(
        &self,
        subject: &Subject,
        device: &str,
        targets: &[Target],
        access: Access,
        actor: &str,
        now: i64,
    ) -> rusqlite::Result<Option<i64>> {
        let mut conn = self.lock();
        let tx = conn.transaction()?;
        let approved: i64 = tx.query_row(
            "SELECT COUNT(*) FROM devices WHERE fingerprint = ?1 AND state = 'approved'",
            [device],
            |r| r.get(0),
        )?;
        if approved == 0 {
            return Ok(None);
        }
        let (stype, sval) = subject_parts(subject);
        let targets_json = serde_json::to_string(targets).unwrap_or_else(|_| "[]".into());
        tx.execute(
            "INSERT INTO rules(subject_type, subject, device, targets, access, created_by, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![stype, sval, device, targets_json, access_str(access), actor, now],
        )?;
        let id = tx.last_insert_rowid();
        write_audit(
            &tx,
            actor,
            "rule_added",
            &serde_json::json!({"id": id, "subject": {"type": stype, "value": sval}, "device": device,
                "targets": targets, "access": access_str(access)}),
            now,
        )?;
        tx.commit()?;
        Ok(Some(id))
    }

    pub fn delete_rule(&self, id: i64, actor: &str, now: i64) -> rusqlite::Result<bool> {
        let mut conn = self.lock();
        let tx = conn.transaction()?;
        let n = tx.execute("DELETE FROM rules WHERE id = ?1", [id])?;
        if n == 1 {
            write_audit(
                &tx,
                actor,
                "rule_deleted",
                &serde_json::json!({"id": id}),
                now,
            )?;
        }
        tx.commit()?;
        Ok(n == 1)
    }

    pub fn denylist(&self) -> rusqlite::Result<Denylist> {
        let conn = self.lock();
        load_denylist(&conn)
    }

    pub fn denylist_entries(&self) -> rusqlite::Result<Vec<(String, String, String, i64)>> {
        let conn = self.lock();
        let mut stmt = conn
            .prepare("SELECT kind, value, added_by, added_at FROM denylist ORDER BY kind, value")?;
        let rows = stmt
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)))?
            .collect();
        rows
    }

    pub fn denylist_add(
        &self,
        kind: &str,
        value: &str,
        actor: &str,
        now: i64,
    ) -> rusqlite::Result<()> {
        let mut conn = self.lock();
        let tx = conn.transaction()?;
        let n = tx.execute(
            "INSERT OR IGNORE INTO denylist(kind, value, added_by, added_at) VALUES (?1, ?2, ?3, ?4)",
            params![kind, value, actor, now],
        )?;
        if n == 1 {
            write_audit(
                &tx,
                actor,
                "denylist_added",
                &serde_json::json!({"kind": kind, "value": value}),
                now,
            )?;
        }
        tx.commit()
    }

    pub fn denylist_remove(
        &self,
        kind: &str,
        value: &str,
        actor: &str,
        now: i64,
    ) -> rusqlite::Result<bool> {
        let mut conn = self.lock();
        let tx = conn.transaction()?;
        let n = tx.execute(
            "DELETE FROM denylist WHERE kind = ?1 AND value = ?2",
            params![kind, value],
        )?;
        if n == 1 {
            write_audit(
                &tx,
                actor,
                "denylist_removed",
                &serde_json::json!({"kind": kind, "value": value}),
                now,
            )?;
        }
        tx.commit()?;
        Ok(n == 1)
    }

    /// Returns true if the snapshot changed.
    pub fn upsert_snapshot(&self, snap: &IdentitySnapshot, now: i64) -> rusqlite::Result<bool> {
        let mut conn = self.lock();
        let tx = conn.transaction()?;
        let groups = serde_json::to_string(&snap.groups).unwrap_or_else(|_| "[]".into());
        let old: Option<(String, String)> = tx
            .query_row(
                "SELECT user, groups FROM snapshots WHERE device = ?1",
                [&snap.device],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        let changed = old.as_ref() != Some(&(snap.user.clone(), groups.clone()));
        tx.execute(
            "INSERT INTO snapshots(device, user, groups, updated_at) VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT(device) DO UPDATE SET user = ?2, groups = ?3, updated_at = ?4",
            params![snap.device, snap.user, groups, now],
        )?;
        if changed {
            write_audit(
                &tx,
                &format!("device:{}", snap.device),
                "identity_snapshot",
                &serde_json::json!({"user": snap.user, "groups": snap.groups}),
                now,
            )?;
        }
        tx.commit()?;
        Ok(changed)
    }

    pub fn audit_rows(&self, limit: i64) -> rusqlite::Result<Vec<AuditRow>> {
        let conn = self.lock();
        let mut stmt = conn
            .prepare("SELECT id, ts, actor, action, detail FROM audit ORDER BY id DESC LIMIT ?1")?;
        let rows = stmt
            .query_map([limit], |r| {
                Ok(AuditRow {
                    id: r.get(0)?,
                    ts: r.get(1)?,
                    actor: r.get(2)?,
                    action: r.get(3)?,
                    detail: r.get(4)?,
                })
            })?
            .collect();
        rows
    }

    pub fn stored_bundle(&self, assistee_id: &str) -> rusqlite::Result<Option<StoredBundle>> {
        self.lock()
            .query_row(
                "SELECT seq, issued_at, content, signed FROM bundles WHERE assistee_id = ?1",
                [assistee_id],
                |r| {
                    Ok(StoredBundle {
                        seq: r.get::<_, i64>(0)? as u64,
                        issued_at: r.get(1)?,
                        content: r.get(2)?,
                        signed: r.get(3)?,
                    })
                },
            )
            .optional()
    }

    pub fn stored_broker(&self) -> rusqlite::Result<Option<StoredBundle>> {
        self.lock()
            .query_row(
                "SELECT seq, issued_at, content, signed FROM broker WHERE id = 1",
                [],
                |r| {
                    Ok(StoredBundle {
                        seq: r.get::<_, i64>(0)? as u64,
                        issued_at: r.get(1)?,
                        content: r.get(2)?,
                        signed: r.get(3)?,
                    })
                },
            )
            .optional()
    }
}

pub fn load_rules(conn: &Connection) -> rusqlite::Result<Vec<RuleRow>> {
    let mut stmt = conn.prepare(
        "SELECT id, subject_type, subject, device, targets, access, created_by, created_at FROM rules ORDER BY id",
    )?;
    let rows = stmt.query_map([], |r| {
        let stype: String = r.get(1)?;
        let sval: String = r.get(2)?;
        let targets: String = r.get(4)?;
        let access: String = r.get(5)?;
        Ok(RuleRow {
            id: r.get(0)?,
            subject: if stype == "user" {
                Subject::User(sval)
            } else {
                Subject::Group(sval)
            },
            device: r.get(3)?,
            targets: serde_json::from_str(&targets).unwrap_or_default(),
            access: if access == "unattended" {
                Access::Unattended
            } else {
                Access::Attended
            },
            created_by: r.get(6)?,
            created_at: r.get(7)?,
        })
    })?;
    rows.collect()
}

pub fn load_denylist(conn: &Connection) -> rusqlite::Result<Denylist> {
    let mut list = Denylist::default();
    let mut stmt = conn.prepare("SELECT kind, value FROM denylist ORDER BY value")?;
    let rows = stmt.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))?;
    for row in rows {
        let (kind, value) = row?;
        if kind == "user" {
            list.users.push(value);
        } else {
            list.devices.push(value);
        }
    }
    Ok(list)
}

pub fn load_state(conn: &Connection) -> rusqlite::Result<State> {
    let mut stmt = conn.prepare(&format!("SELECT {DEVICE_COLS} FROM devices"))?;
    let devices = stmt
        .query_map([], row_to_device)?
        .collect::<Result<Vec<_>, _>>()?;
    let mut stmt = conn.prepare("SELECT device, user, groups FROM snapshots ORDER BY device")?;
    let snapshots = stmt
        .query_map([], |r| {
            let groups: String = r.get(2)?;
            Ok(IdentitySnapshot {
                device: r.get(0)?,
                user: r.get(1)?,
                groups: serde_json::from_str(&groups).unwrap_or_default(),
            })
        })?
        .collect::<Result<Vec<_>, _>>()?;
    Ok(State {
        devices,
        rules: load_rules(conn)?,
        denylist: load_denylist(conn)?,
        snapshots,
    })
}
