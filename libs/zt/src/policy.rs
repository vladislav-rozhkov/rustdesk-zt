use std::collections::BTreeSet;

use ring::signature::{Ed25519KeyPair, UnparsedPublicKey, ED25519};
use serde::{Deserialize, Serialize};

use crate::{
    cert::{Certified, Kind, Reject},
    fingerprint_hex,
    verdict::Decision,
    DenyReason, Identity, Verdict, Warning, BUNDLE_MAX_AGE_SECS,
};

pub const POLICY_DOMAIN: &[u8] = b"rustdesk-zt-policy-v1\0";
pub const BUNDLE_VERSION: u32 = 1;

/// Wire form: JSON `{"payload": "<base64>", "signature": "<base64>"}`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedBundle {
    #[serde(with = "b64")]
    pub payload: Vec<u8>,
    #[serde(with = "b64")]
    pub signature: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Bundle {
    pub version: u32,
    pub assistee_id: String,
    /// Strictly increasing per Assistee; older bundles are ignored.
    pub seq: u64,
    pub issued_at: i64,
    pub expires_at: i64,
    pub host_tags: Vec<String>,
    pub rules: Vec<Rule>,
    pub denylist: Denylist,
    pub snapshots: Vec<IdentitySnapshot>,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Rule {
    pub subject: Subject,
    /// Device fingerprint, lowercase hex.
    pub device: String,
    pub targets: Vec<Target>,
    pub access: Access,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(tag = "type", content = "value", rename_all = "lowercase")]
pub enum Subject {
    /// Lowercased email.
    User(String),
    Group(String),
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(tag = "type", content = "value", rename_all = "lowercase")]
pub enum Target {
    Id(String),
    Tag(String),
}

/// `Unattended` also grants `Attended`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Access {
    Attended,
    Unattended,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Denylist {
    /// Lowercased emails.
    pub users: Vec<String>,
    /// Device fingerprints, lowercase hex.
    pub devices: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IdentitySnapshot {
    pub device: String,
    pub user: String,
    pub groups: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PolicyError {
    Malformed,
    BadSignature,
    UnsupportedVersion,
    WrongAssistee,
    BadFingerprint,
    BadSigningKey,
}

impl PolicyError {
    pub fn code(&self) -> &'static str {
        match self {
            PolicyError::Malformed => "malformed_bundle",
            PolicyError::BadSignature => "bad_bundle_signature",
            PolicyError::UnsupportedVersion => "unsupported_bundle_version",
            PolicyError::WrongAssistee => "bundle_for_other_assistee",
            PolicyError::BadFingerprint => "bad_fingerprint",
            PolicyError::BadSigningKey => "bad_signing_key",
        }
    }
}

impl std::fmt::Display for PolicyError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.code())
    }
}

impl std::error::Error for PolicyError {}

/// The Assistant's verified certificates and the access the Assistee's approve mode needs.
#[derive(Debug, Clone, Copy)]
pub struct Request<'a> {
    pub assistant_device: &'a Certified,
    pub assistant_operator: &'a Certified,
    pub wanted: Access,
}

/// Verifies the Ed25519 signature, then parses and validates the payload.
pub fn open_bundle(
    signed: &SignedBundle,
    policy_pk: &[u8; 32],
    assistee_id: &str,
) -> Result<Bundle, PolicyError> {
    let mut message = Vec::with_capacity(POLICY_DOMAIN.len() + signed.payload.len());
    message.extend_from_slice(POLICY_DOMAIN);
    message.extend_from_slice(&signed.payload);
    UnparsedPublicKey::new(&ED25519, policy_pk)
        .verify(&message, &signed.signature)
        .map_err(|_| PolicyError::BadSignature)?;

    let bundle: Bundle =
        serde_json::from_slice(&signed.payload).map_err(|_| PolicyError::Malformed)?;
    if bundle.version != BUNDLE_VERSION {
        return Err(PolicyError::UnsupportedVersion);
    }
    if bundle.assistee_id != assistee_id {
        return Err(PolicyError::WrongAssistee);
    }
    let rules = bundle.rules.iter().map(|r| &r.device);
    let denied = bundle.denylist.devices.iter();
    let snaps = bundle.snapshots.iter().map(|s| &s.device);
    if !rules
        .chain(denied)
        .chain(snaps)
        .all(|f| is_fingerprint_hex(f))
    {
        return Err(PolicyError::BadFingerprint);
    }
    Ok(bundle)
}

/// For the Policy API: `pkcs8` is an Ed25519 private key in PKCS#8 DER.
pub fn sign_bundle(bundle: &Bundle, pkcs8: &[u8]) -> Result<SignedBundle, PolicyError> {
    let key = Ed25519KeyPair::from_pkcs8(pkcs8).map_err(|_| PolicyError::BadSigningKey)?;
    let payload = serde_json::to_vec(bundle).map_err(|_| PolicyError::Malformed)?;
    let mut message = Vec::with_capacity(POLICY_DOMAIN.len() + payload.len());
    message.extend_from_slice(POLICY_DOMAIN);
    message.extend_from_slice(&payload);
    let signature = key.sign(&message).as_ref().to_vec();
    Ok(SignedBundle { payload, signature })
}

pub fn is_expired(bundle: &Bundle, now_unix: i64) -> bool {
    let limit = bundle
        .expires_at
        .min(bundle.issued_at.saturating_add(BUNDLE_MAX_AGE_SECS));
    now_unix > limit
}

/// See `DESIGN.md` § policy.
pub fn authorize(bundle: Option<&Bundle>, req: &Request, now_unix: i64) -> Verdict {
    let device = req.assistant_device;
    let operator = req.assistant_operator;
    if device.kind != Kind::Device || operator.kind != Kind::Operator {
        return Verdict::deny(DenyReason::Certificate(Reject::WrongKind));
    }
    let (Some(user), Some(device_id)) = (operator.user.as_deref(), device.rustdesk_id.as_deref())
    else {
        return Verdict::deny(DenyReason::Certificate(Reject::MissingIdentity));
    };
    let user = user.to_lowercase();
    let device_hex = fingerprint_hex(&device.fingerprint);
    let cert_groups: BTreeSet<&str> = operator.groups.iter().map(String::as_str).collect();

    let verdict = |decision: Decision, groups: &BTreeSet<&str>, warnings: Vec<Warning>| Verdict {
        decision,
        identity: Some(Identity {
            user: user.clone(),
            groups: groups.iter().map(|g| g.to_string()).collect(),
            device_fingerprint: device.fingerprint,
            device_id: device_id.to_string(),
            device_subject: device.subject.clone(),
            lab: device.lab || operator.lab,
        }),
        warnings,
    };
    let deny = |reason: DenyReason, groups: &BTreeSet<&str>| {
        verdict(Decision::Deny(reason), groups, Vec::new())
    };

    let Some(bundle) = bundle else {
        return deny(DenyReason::NoBundle, &cert_groups);
    };

    let denied_user = bundle
        .denylist
        .users
        .iter()
        .any(|u| u.to_lowercase() == user);
    let denied_device = bundle
        .denylist
        .devices
        .iter()
        .any(|d| d.eq_ignore_ascii_case(&device_hex));
    if denied_user || denied_device {
        return deny(DenyReason::Denylisted, &cert_groups);
    }

    let dates_ok = device.dates_ok && operator.dates_ok;
    let expired = is_expired(bundle, now_unix);
    let mut warnings = Vec::new();
    let effective: BTreeSet<&str> = match req.wanted {
        Access::Unattended => {
            if !dates_ok {
                return deny(DenyReason::CertificateDates, &cert_groups);
            }
            if expired {
                return deny(DenyReason::BundleExpired, &cert_groups);
            }
            let snapshot = bundle.snapshots.iter().find(|s| s.device == device_hex);
            let Some(snapshot) = snapshot.filter(|s| s.user.to_lowercase() == user) else {
                return deny(DenyReason::NoIdentitySnapshot, &cert_groups);
            };
            let snap_groups: BTreeSet<&str> = snapshot.groups.iter().map(String::as_str).collect();
            cert_groups.intersection(&snap_groups).copied().collect()
        }
        Access::Attended => {
            if !dates_ok {
                warnings.push(Warning::UnreliableClock);
            }
            if expired {
                warnings.push(Warning::BundleExpired);
            }
            cert_groups
        }
    };

    let matched = bundle.rules.iter().any(|rule| {
        rule.device == device_hex
            && rule.access >= req.wanted
            && targets_bundle(rule, bundle)
            && match &rule.subject {
                Subject::User(u) => u.to_lowercase() == user,
                Subject::Group(g) => effective.contains(g.as_str()),
            }
    });
    if matched {
        verdict(Decision::Allow(req.wanted), &effective, warnings)
    } else {
        verdict(
            Decision::Deny(DenyReason::NoMatchingRule),
            &effective,
            warnings,
        )
    }
}

/// True when `new` grants anything `old` does not (DESIGN.md § Widening).
pub fn widens(old: Option<&Bundle>, new: &Bundle) -> bool {
    let new_grants = grant_set(new);
    let old_grants = old.map(grant_set).unwrap_or_default();
    if !new_grants.is_subset(&old_grants) {
        return true;
    }

    let Some(old) = old else {
        return !new.snapshots.is_empty();
    };
    let lower =
        |users: &[String]| -> BTreeSet<String> { users.iter().map(|u| u.to_lowercase()).collect() };
    let devices = |list: &[String]| -> BTreeSet<String> {
        list.iter().map(|d| d.to_ascii_lowercase()).collect()
    };
    if !lower(&old.denylist.users).is_subset(&lower(&new.denylist.users))
        || !devices(&old.denylist.devices).is_subset(&devices(&new.denylist.devices))
    {
        return true;
    }

    new.snapshots.iter().any(|snap| {
        let Some(prev) = old.snapshots.iter().find(|s| s.device == snap.device) else {
            return true;
        };
        prev.user.to_lowercase() != snap.user.to_lowercase()
            || !snap.groups.iter().all(|g| prev.groups.contains(g))
    })
}

fn is_fingerprint_hex(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn targets_bundle(rule: &Rule, bundle: &Bundle) -> bool {
    rule.targets.iter().any(|t| match t {
        Target::Id(id) => *id == bundle.assistee_id,
        Target::Tag(tag) => bundle.host_tags.contains(tag),
    })
}

fn grant_set(bundle: &Bundle) -> BTreeSet<(Subject, String, Access)> {
    let mut grants = BTreeSet::new();
    for rule in bundle.rules.iter().filter(|r| targets_bundle(r, bundle)) {
        let subject = match &rule.subject {
            Subject::User(u) => Subject::User(u.to_lowercase()),
            Subject::Group(g) => Subject::Group(g.clone()),
        };
        grants.insert((subject.clone(), rule.device.clone(), Access::Attended));
        if rule.access == Access::Unattended {
            grants.insert((subject, rule.device.clone(), Access::Unattended));
        }
    }
    grants
}

mod b64 {
    use base64::{engine::general_purpose::STANDARD, Engine};
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(v: &[u8], s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&STANDARD.encode(v))
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<u8>, D::Error> {
        let s = String::deserialize(d)?;
        STANDARD.decode(s).map_err(serde::de::Error::custom)
    }
}

#[cfg(test)]
mod tests {
    use ring::{
        rand::SystemRandom,
        signature::{Ed25519KeyPair, KeyPair},
    };

    use super::*;
    use crate::cert::Kind;

    const ASSISTEE: &str = "123456789";
    const NOW: i64 = 1_000_000;
    const DEV_FP: [u8; 32] = [7; 32];

    fn dev_hex() -> String {
        fingerprint_hex(&DEV_FP)
    }

    fn other_hex() -> String {
        fingerprint_hex(&[9; 32])
    }

    fn device(dates_ok: bool) -> Certified {
        Certified {
            kind: Kind::Device,
            fingerprint: DEV_FP,
            spki: vec![],
            subject: "CN=laptop".into(),
            rustdesk_id: Some("555".into()),
            user: None,
            groups: vec![],
            lab: false,
            dates_ok,
        }
    }

    fn operator(groups: &[&str], dates_ok: bool) -> Certified {
        Certified {
            kind: Kind::Operator,
            fingerprint: [1; 32],
            spki: vec![],
            subject: "CN=alice".into(),
            rustdesk_id: None,
            user: Some("alice@example.com".into()),
            groups: groups.iter().map(|g| g.to_string()).collect(),
            lab: false,
            dates_ok,
        }
    }

    fn rule(subject: Subject, device: String, targets: Vec<Target>, access: Access) -> Rule {
        Rule {
            subject,
            device,
            targets,
            access,
        }
    }

    fn user_rule(access: Access) -> Rule {
        rule(
            Subject::User("alice@example.com".into()),
            dev_hex(),
            vec![Target::Id(ASSISTEE.into())],
            access,
        )
    }

    fn bundle(rules: Vec<Rule>) -> Bundle {
        Bundle {
            version: BUNDLE_VERSION,
            assistee_id: ASSISTEE.into(),
            seq: 1,
            issued_at: NOW - 100,
            expires_at: NOW + 1000,
            host_tags: vec![],
            rules,
            denylist: Denylist::default(),
            snapshots: vec![],
        }
    }

    fn snapshot(user: &str, groups: &[&str]) -> IdentitySnapshot {
        IdentitySnapshot {
            device: dev_hex(),
            user: user.into(),
            groups: groups.iter().map(|g| g.to_string()).collect(),
        }
    }

    fn check(b: Option<&Bundle>, op: &Certified, dev: &Certified, wanted: Access) -> Verdict {
        let req = Request {
            assistant_device: dev,
            assistant_operator: op,
            wanted,
        };
        authorize(b, &req, NOW)
    }

    fn key() -> (Vec<u8>, [u8; 32]) {
        let pkcs8 = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).unwrap();
        let pair = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).unwrap();
        let mut pk = [0u8; 32];
        pk.copy_from_slice(pair.public_key().as_ref());
        (pkcs8.as_ref().to_vec(), pk)
    }

    #[test]
    fn sign_open_roundtrip_and_rejections() {
        let (sk, pk) = key();
        let b = bundle(vec![user_rule(Access::Attended)]);
        let signed = sign_bundle(&b, &sk).unwrap();
        assert_eq!(open_bundle(&signed, &pk, ASSISTEE), Ok(b.clone()));

        let mut tampered = signed.clone();
        tampered.payload[0] ^= 1;
        assert_eq!(
            open_bundle(&tampered, &pk, ASSISTEE),
            Err(PolicyError::BadSignature)
        );

        let (_, other_pk) = key();
        assert_eq!(
            open_bundle(&signed, &other_pk, ASSISTEE),
            Err(PolicyError::BadSignature)
        );
        assert_eq!(
            open_bundle(&signed, &pk, "other"),
            Err(PolicyError::WrongAssistee)
        );

        let mut v2 = b.clone();
        v2.version = 2;
        let signed_v2 = sign_bundle(&v2, &sk).unwrap();
        assert_eq!(
            open_bundle(&signed_v2, &pk, ASSISTEE),
            Err(PolicyError::UnsupportedVersion)
        );

        for bad in [
            "abcd".to_string(),
            fingerprint_hex(&[0xab; 32]).to_uppercase(),
        ] {
            let mut b = bundle(vec![]);
            b.denylist.devices.push(bad);
            let signed = sign_bundle(&b, &sk).unwrap();
            assert_eq!(
                open_bundle(&signed, &pk, ASSISTEE),
                Err(PolicyError::BadFingerprint)
            );
        }

        let json = serde_json::to_string(&signed).unwrap();
        let back: SignedBundle = serde_json::from_str(&json).unwrap();
        assert_eq!(back, signed);
    }

    #[test]
    fn no_bundle_denies() {
        let v = check(None, &operator(&[], true), &device(true), Access::Attended);
        assert_eq!(v.decision, Decision::Deny(DenyReason::NoBundle));
    }

    #[test]
    fn missing_identity_denies_without_identity() {
        let mut op = operator(&[], true);
        op.user = None;
        let b = bundle(vec![user_rule(Access::Attended)]);
        let v = check(Some(&b), &op, &device(true), Access::Attended);
        assert_eq!(
            v.decision,
            Decision::Deny(DenyReason::Certificate(Reject::MissingIdentity))
        );
        assert!(v.identity.is_none());
    }

    #[test]
    fn rule_matching() {
        let op = operator(&["ops"], true);
        let dev = device(true);
        let allow = Decision::Allow(Access::Attended);
        let nomatch = Decision::Deny(DenyReason::NoMatchingRule);

        let b = bundle(vec![user_rule(Access::Attended)]);
        let v = check(Some(&b), &op, &dev, Access::Attended);
        assert_eq!(v.decision, allow);
        let id = v.identity.unwrap();
        assert_eq!(id.user, "alice@example.com");
        assert_eq!(id.groups, vec!["ops".to_string()]);
        assert_eq!(id.device_id, "555");

        let mut r = user_rule(Access::Attended);
        r.subject = Subject::User("ALICE@example.com".into());
        let b = bundle(vec![r]);
        assert_eq!(check(Some(&b), &op, &dev, Access::Attended).decision, allow);

        let mut r = user_rule(Access::Attended);
        r.subject = Subject::Group("ops".into());
        let b = bundle(vec![r]);
        assert_eq!(check(Some(&b), &op, &dev, Access::Attended).decision, allow);

        let mut r = user_rule(Access::Attended);
        r.subject = Subject::Group("Ops".into());
        let b = bundle(vec![r]);
        assert_eq!(
            check(Some(&b), &op, &dev, Access::Attended).decision,
            nomatch
        );

        let b = bundle(vec![]);
        assert_eq!(
            check(Some(&b), &op, &dev, Access::Attended).decision,
            nomatch
        );

        let mut r = user_rule(Access::Attended);
        r.device = other_hex();
        let b = bundle(vec![r]);
        assert_eq!(
            check(Some(&b), &op, &dev, Access::Attended).decision,
            nomatch
        );

        let mut r = user_rule(Access::Attended);
        r.targets = vec![Target::Tag("lab".into())];
        let mut b = bundle(vec![r]);
        assert_eq!(
            check(Some(&b), &op, &dev, Access::Attended).decision,
            nomatch
        );
        b.host_tags = vec!["lab".into()];
        assert_eq!(check(Some(&b), &op, &dev, Access::Attended).decision, allow);

        let mut r = user_rule(Access::Attended);
        r.targets = vec![Target::Id("other".into()), Target::Tag("other".into())];
        let b = bundle(vec![r]);
        assert_eq!(
            check(Some(&b), &op, &dev, Access::Attended).decision,
            nomatch
        );
    }

    #[test]
    fn access_levels() {
        let op = operator(&[], true);
        let dev = device(true);
        let mut b = bundle(vec![user_rule(Access::Attended)]);
        b.snapshots = vec![snapshot("alice@example.com", &[])];
        assert_eq!(
            check(Some(&b), &op, &dev, Access::Unattended).decision,
            Decision::Deny(DenyReason::NoMatchingRule)
        );
        let mut b = bundle(vec![user_rule(Access::Unattended)]);
        b.snapshots = vec![snapshot("alice@example.com", &[])];
        assert_eq!(
            check(Some(&b), &op, &dev, Access::Unattended).decision,
            Decision::Allow(Access::Unattended)
        );
        assert_eq!(
            check(Some(&b), &op, &dev, Access::Attended).decision,
            Decision::Allow(Access::Attended)
        );
    }

    #[test]
    fn denylist_applies_in_both_modes() {
        let op = operator(&[], true);
        let dev = device(true);
        let denied = Decision::Deny(DenyReason::Denylisted);
        for wanted in [Access::Attended, Access::Unattended] {
            let mut b = bundle(vec![user_rule(Access::Unattended)]);
            b.snapshots = vec![snapshot("alice@example.com", &[])];
            b.denylist.users = vec!["Alice@Example.com".into()];
            assert_eq!(check(Some(&b), &op, &dev, wanted).decision, denied);

            let mut b = bundle(vec![user_rule(Access::Unattended)]);
            b.snapshots = vec![snapshot("alice@example.com", &[])];
            b.denylist.devices = vec![dev_hex()];
            assert_eq!(check(Some(&b), &op, &dev, wanted).decision, denied);
        }
    }

    #[test]
    fn unattended_needs_matching_snapshot_and_intersects_groups() {
        let op = operator(&["ops", "extra"], true);
        let dev = device(true);
        let mut group_rule = user_rule(Access::Unattended);
        group_rule.subject = Subject::Group("extra".into());

        let b = bundle(vec![user_rule(Access::Unattended)]);
        assert_eq!(
            check(Some(&b), &op, &dev, Access::Unattended).decision,
            Decision::Deny(DenyReason::NoIdentitySnapshot)
        );

        let mut b = bundle(vec![user_rule(Access::Unattended)]);
        b.snapshots = vec![snapshot("bob@example.com", &[])];
        assert_eq!(
            check(Some(&b), &op, &dev, Access::Unattended).decision,
            Decision::Deny(DenyReason::NoIdentitySnapshot)
        );

        let mut b = bundle(vec![group_rule]);
        b.snapshots = vec![snapshot("alice@example.com", &["ops"])];
        let v = check(Some(&b), &op, &dev, Access::Unattended);
        assert_eq!(v.decision, Decision::Deny(DenyReason::NoMatchingRule));
        assert_eq!(v.identity.unwrap().groups, vec!["ops".to_string()]);

        let mut r = user_rule(Access::Attended);
        r.subject = Subject::Group("extra".into());
        let mut b = bundle(vec![r]);
        b.snapshots = vec![snapshot("alice@example.com", &["ops"])];
        assert_eq!(
            check(Some(&b), &op, &dev, Access::Attended).decision,
            Decision::Allow(Access::Attended)
        );
    }

    #[test]
    fn unreliable_clock() {
        let op = operator(&[], false);
        let dev = device(true);
        let mut b = bundle(vec![user_rule(Access::Unattended)]);
        b.snapshots = vec![snapshot("alice@example.com", &[])];
        let v = check(Some(&b), &op, &dev, Access::Attended);
        assert_eq!(v.decision, Decision::Allow(Access::Attended));
        assert_eq!(v.warnings, vec![Warning::UnreliableClock]);
        let v = check(Some(&b), &op, &dev, Access::Unattended);
        assert_eq!(v.decision, Decision::Deny(DenyReason::CertificateDates));
    }

    #[test]
    fn expired_bundle() {
        let op = operator(&[], true);
        let dev = device(true);
        let mut by_expiry = bundle(vec![user_rule(Access::Unattended)]);
        by_expiry.snapshots = vec![snapshot("alice@example.com", &[])];
        by_expiry.expires_at = NOW - 1;
        let mut by_age = by_expiry.clone();
        by_age.expires_at = i64::MAX;
        by_age.issued_at = NOW - BUNDLE_MAX_AGE_SECS - 1;
        for b in [by_expiry, by_age] {
            let v = check(Some(&b), &op, &dev, Access::Unattended);
            assert_eq!(v.decision, Decision::Deny(DenyReason::BundleExpired));
            let v = check(Some(&b), &op, &dev, Access::Attended);
            assert_eq!(v.decision, Decision::Allow(Access::Attended));
            assert_eq!(v.warnings, vec![Warning::BundleExpired]);
        }
    }

    #[test]
    fn widening() {
        let attended = bundle(vec![user_rule(Access::Attended)]);
        let empty = bundle(vec![]);
        assert!(widens(None, &attended));
        assert!(!widens(None, &empty));

        assert!(widens(Some(&empty), &attended));
        assert!(!widens(Some(&attended), &empty));

        let unattended = bundle(vec![user_rule(Access::Unattended)]);
        assert!(widens(Some(&attended), &unattended));
        assert!(!widens(Some(&unattended), &attended));

        let tagged = bundle(vec![rule(
            Subject::User("alice@example.com".into()),
            dev_hex(),
            vec![Target::Tag("lab".into())],
            Access::Attended,
        )]);
        let mut with_tag = tagged.clone();
        with_tag.host_tags = vec!["lab".into()];
        assert!(widens(Some(&tagged), &with_tag));
        assert!(!widens(Some(&with_tag), &tagged));

        let mut denying = empty.clone();
        denying.denylist.users = vec!["bob@example.com".into()];
        assert!(widens(Some(&denying), &empty));
        assert!(!widens(Some(&empty), &denying));

        let mut snap = empty.clone();
        snap.snapshots = vec![snapshot("alice@example.com", &["a"])];
        let mut more = empty.clone();
        more.snapshots = vec![snapshot("alice@example.com", &["a", "b"])];
        let mut other_user = empty.clone();
        other_user.snapshots = vec![snapshot("bob@example.com", &["a"])];
        assert!(widens(Some(&snap), &more));
        assert!(!widens(Some(&more), &snap));
        assert!(widens(Some(&snap), &other_user));
        assert!(!widens(Some(&snap), &empty));

        let mut refreshed = snap.clone();
        refreshed.seq = 9;
        refreshed.issued_at += 5;
        refreshed.expires_at += 5;
        assert!(!widens(Some(&snap), &refreshed));
    }
}
