//! The Assistee's gate (ADR-0001, ADR-0002, ADR-0007). A child module of `connection`, so its
//! hooks there stay one line each.

use super::*;
use crate::zero_trust::{cm::CmIdentity, kx::KxRecord, material, policy_store};
use hbb_common::anyhow::anyhow;
use std::time::Duration;
use zt::{
    cert::{Anchors, Certified, Kind, Reject},
    cooldown::PolicyState,
    policy::{Access, Request},
    transcript::{verify_proof, Proof, Purpose, NONCE_LEN},
    Decision, DenyReason, Verdict,
};

pub(super) const LOGIN_MSG_ZT_DENIED: &str = "Access denied by zero trust policy";
pub(super) const LOGIN_MSG_ZT_CERTIFICATE: &str = "Zero trust certificate rejected";
pub(super) const LOGIN_MSG_ZT_UNAVAILABLE: &str = "The remote device can't prove its identity";

/// The Assistant's verified Device and Operator certificates and the access it asked for.
type Granted = (Certified, Certified, Access);

pub(super) struct Session {
    kx: KxRecord,
    nonce: [u8; NONCE_LEN],
    /// Set only by a login the policy allowed.
    granted: Option<Granted>,
    cm: Option<CmIdentity>,
}

#[derive(Debug, PartialEq, Eq)]
enum Outcome {
    /// Refused with this login error; no CM is started.
    Refuse(&'static str),
    /// A person at the Assistee must accept in the CM.
    AskCm,
    Accept,
}

/// `unattended` takes no prompt; `click` and `certificate` (the default, and what any legacy
/// password mode becomes) both need a person at the Assistee, which the CM asks for.
fn wanted_access(approve_mode: &str) -> Access {
    if approve_mode == "unattended" {
        Access::Unattended
    } else {
        Access::Attended
    }
}

/// `allow-logon-screen-password` at the logon or lock screen, where `certificate` mode falls
/// back to `click` (ADR-0001). The same screens the legacy login branch checks.
fn logon_fallback() -> bool {
    if crate::get_builtin_option(keys::OPTION_ALLOW_LOGON_SCREEN_PASSWORD) != "Y" {
        return false;
    }
    #[cfg(target_os = "windows")]
    return crate::platform::is_prelogin()
        || crate::platform::is_locked()
        || crate::platform::is_logon_ui().unwrap_or_else(|e| {
            log::error!("zt: can't detect the logon UI: {e:?}");
            false
        });
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    return crate::platform::is_prelogin() || crate::platform::is_locked();
    #[cfg(any(target_os = "android", target_os = "ios"))]
    return crate::platform::is_prelogin();
}

fn deny_message(reason: &DenyReason) -> &'static str {
    match reason {
        DenyReason::Certificate(_) => LOGIN_MSG_ZT_CERTIFICATE,
        _ => LOGIN_MSG_ZT_DENIED,
    }
}

/// The Assistant's Device and Operator certificates, if both proofs verify.
fn verify(
    session: &Session,
    lr: &LoginRequest,
    assistee_id: &str,
    anchors: &Anchors,
    now: i64,
) -> Result<(Certified, Certified), Reject> {
    let transcript = session.kx.transcript(&lr.my_id, assistee_id, &session.nonce);
    let check = |chain: &[Bytes], signature: &[u8], kind, purpose| {
        let chain = crate::zero_trust::chain_bytes(chain);
        verify_proof(
            &Proof {
                chain: &chain,
                signature,
            },
            kind,
            purpose,
            &transcript,
            anchors,
            now,
        )
    };
    let device = check(
        &lr.zt_device_chain,
        &lr.zt_device_signature,
        Kind::Device,
        Purpose::AssistantDevice,
    );
    let operator = check(
        &lr.zt_operator_chain,
        &lr.zt_operator_signature,
        Kind::Operator,
        Purpose::AssistantOperator,
    );
    Ok((device?, operator?))
}

fn authorize(
    state: &mut PolicyState,
    now_mono: Duration,
    granted: Option<&Granted>,
    now: i64,
) -> Verdict {
    match granted {
        Some((device, operator, wanted)) => state.authorize(
            &Request {
                assistant_device: device,
                assistant_operator: operator,
                wanted: *wanted,
            },
            now,
            now_mono,
        ),
        None => Verdict::deny(DenyReason::Certificate(Reject::EmptyChain)),
    }
}

/// The login decision: what to grant if anything, the verdict to log, and what happens next.
fn decide(
    state: &mut PolicyState,
    now_mono: Duration,
    verified: Result<(Certified, Certified), Reject>,
    wanted: Access,
    now: i64,
) -> (Option<Granted>, Verdict, Outcome) {
    let (granted, verdict) = match verified {
        Ok((device, operator)) => {
            let granted = (device, operator, wanted);
            let verdict = authorize(state, now_mono, Some(&granted), now);
            (Some(granted), verdict)
        }
        Err(r) => (None, Verdict::deny(DenyReason::Certificate(r))),
    };
    match verdict.decision {
        Decision::Deny(reason) => (None, verdict, Outcome::Refuse(deny_message(&reason))),
        Decision::Allow(Access::Unattended) => (granted, verdict, Outcome::Accept),
        Decision::Allow(Access::Attended) => (granted, verdict, Outcome::AskCm),
    }
}

impl Connection {
    /// Before the `Hash` goes out: binds a fresh nonce and this Device's proof to it.
    pub(super) async fn zt_prove_device(&mut self) -> bool {
        match self.zt_sign_hash().await {
            Ok(()) => true,
            Err(e) => {
                log::warn!("zt: #{} can't prove this Device: {e}", self.inner.id);
                self.send_login_error(LOGIN_MSG_ZT_UNAVAILABLE).await;
                false
            }
        }
    }

    async fn zt_sign_hash(&mut self) -> ResultType<()> {
        let kx = crate::zero_trust::kx::take(self.stream.local_addr())
            .ok_or_else(|| anyhow!(crate::zero_trust::MSG_UNENCRYPTED))?;
        let nonce: [u8; NONCE_LEN] = hbb_common::rand::random();
        let message = kx
            .transcript("", &Config::get_id(), &nonce)
            .signed_bytes(Purpose::AssisteeDevice);
        let (chain, signature) = tokio::task::spawn_blocking(move || -> ResultType<_> {
            let chain = material::device_chain()?
                .ok_or_else(|| anyhow!(crate::zero_trust::MSG_NOT_ENROLLED))?;
            let key = crate::zero_trust::keys::open(crate::zero_trust::keys::KeyRole::Device)?
                .ok_or_else(|| anyhow!(crate::zero_trust::MSG_NOT_ENROLLED))?;
            let signature = key.sign(&message)?;
            Ok((chain, signature))
        })
        .await??;
        self.hash.zt_nonce = nonce.to_vec().into();
        self.hash.zt_device_chain = chain.into_iter().map(Bytes::from).collect();
        self.hash.zt_device_signature = signature.into();
        self.zt = Some(Session {
            kx,
            nonce,
            granted: None,
            cm: None,
        });
        Ok(())
    }

    /// The login branch: replaces every password and approve-mode path. Always `Some`; the
    /// `Option` keeps the legacy branch after the hook reachable code.
    pub(super) async fn zt_login(&mut self) -> Option<bool> {
        let lr = self.lr.clone();
        let now = crate::zero_trust::now_unix();
        let verified = match self.zt.as_ref() {
            Some(session) => verify(
                session,
                &lr,
                &Config::get_id(),
                &crate::zero_trust::anchors::cert_anchors(),
                now,
            ),
            None => Err(Reject::EmptyChain),
        };
        let approve_mode = Config::get_option(keys::OPTION_APPROVE_MODE);
        let wanted = wanted_access(&approve_mode);
        let confirm = crate::zero_trust::cm::needs_presence(&approve_mode, logon_fallback());
        let (granted, verdict, outcome, cm) = policy_store::with_state(|state, now_mono| {
            let (granted, verdict, outcome) = decide(state, now_mono, verified, wanted, now);
            let cm = granted
                .as_ref()
                .and_then(|_| CmIdentity::new(&verdict, state.active(), confirm));
            (granted, verdict, outcome, cm)
        });
        if let Some(session) = self.zt.as_mut() {
            session.granted = granted;
            session.cm = cm;
        }
        let who = verdict
            .identity
            .as_ref()
            .map(|i| format!("{} on {}", i.user, i.device_id))
            .unwrap_or_else(|| lr.my_id.clone());
        let warnings: Vec<_> = verdict.warnings.iter().map(|w| w.code()).collect();
        match verdict.decision {
            Decision::Deny(reason) => {
                log::info!("zt: #{} denied {who}: {}", self.inner.id, reason.code())
            }
            Decision::Allow(access) => log::info!(
                "zt: #{} {who} verified for {access:?} access, warnings {warnings:?}",
                self.inner.id
            ),
        }
        match outcome {
            Outcome::Refuse(message) => {
                self.send_login_error(message).await;
                sleep(1.).await;
                return Some(false);
            }
            Outcome::Accept => {
                if !self.send_logon_response_and_keep_alive().await {
                    return Some(false);
                }
                self.try_start_cm(lr.my_id, lr.my_name, self.authorized);
            }
            Outcome::AskCm => {
                self.try_start_cm(lr.my_id, lr.my_name, false);
                self.send_login_error(crate::client::LOGIN_MSG_NO_PASSWORD_ACCESS)
                    .await;
            }
        }
        Some(true)
    }

    pub(super) fn zt_cm_identity(&self) -> Option<CmIdentity> {
        self.zt.as_ref().and_then(|s| s.cm.clone())
    }

    /// The final authorization point. A CM accept (`ipc::Data::Authorize`), a switch-sides
    /// login or anything else reaching `send_logon_response_and_keep_alive` still needs a login
    /// this gate allowed, and the policy is asked again in case it changed meanwhile.
    pub(super) async fn zt_may_authorize(&mut self) -> bool {
        let granted = self.zt.as_ref().and_then(|s| s.granted.as_ref());
        let now = crate::zero_trust::now_unix();
        let verdict =
            policy_store::with_state(|state, now_mono| authorize(state, now_mono, granted, now));
        if let Decision::Deny(reason) = verdict.decision {
            log::info!(
                "zt: #{} authorization refused: {}",
                self.inner.id,
                reason.code()
            );
            self.send_login_error(deny_message(&reason)).await;
            return false;
        }
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rcgen::{
        date_time_ymd, BasicConstraints, Certificate, CertificateParams, DistinguishedName, DnType,
        ExtendedKeyUsagePurpose, IsCa, KeyPair, KeyUsagePurpose, SanType,
    };
    use ring::{
        digest::{digest, SHA256},
        rand::SystemRandom,
        signature::{EcdsaKeyPair, ECDSA_P256_SHA256_ASN1_SIGNING},
    };
    use zt::policy::{Bundle, Denylist, Rule, Subject, Target, BUNDLE_VERSION};

    const ASSISTANT_ID: &str = "111222333";
    const ASSISTEE_ID: &str = "444555666";
    const USER: &str = "alice@example.com";

    fn now() -> i64 {
        date_time_ymd(2030, 1, 1).unix_timestamp() + 12 * 3600
    }

    fn dn(cn: &str) -> DistinguishedName {
        let mut dn = DistinguishedName::new();
        dn.push(DnType::CommonName, cn);
        dn
    }

    fn ca_params(cn: &str) -> CertificateParams {
        let mut p = CertificateParams::new(Vec::new()).unwrap();
        p.distinguished_name = dn(cn);
        p.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        p.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
        p.not_before = date_time_ymd(2020, 1, 1);
        p.not_after = date_time_ymd(2040, 1, 1);
        p
    }

    struct Pki {
        root: Certificate,
        inter: Certificate,
        inter_key: KeyPair,
    }

    impl Pki {
        fn new() -> Self {
            let root_key = KeyPair::generate().unwrap();
            let root = ca_params("zt test root").self_signed(&root_key).unwrap();
            let inter_key = KeyPair::generate().unwrap();
            let inter = ca_params("zt test intermediate")
                .signed_by(&inter_key, &root, &root_key)
                .unwrap();
            Pki {
                root,
                inter,
                inter_key,
            }
        }

        fn anchors(&self) -> Anchors {
            let mut root_fingerprint = [0u8; 32];
            root_fingerprint.copy_from_slice(digest(&SHA256, self.root.der()).as_ref());
            Anchors {
                root_fingerprint,
                accept_lab: false,
            }
        }

        /// A leaf under the intermediate: the chain (leaf first) and its signature over `message`.
        fn prove(&self, sans: Vec<SanType>, message: &[u8]) -> (Vec<Bytes>, Bytes) {
            let key = KeyPair::generate().unwrap();
            let mut p = CertificateParams::new(Vec::new()).unwrap();
            p.distinguished_name = dn("zt test leaf");
            p.subject_alt_names = sans;
            p.key_usages = vec![KeyUsagePurpose::DigitalSignature];
            p.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
            p.not_before = date_time_ymd(2030, 1, 1);
            p.not_after = date_time_ymd(2030, 1, 2);
            let leaf = p.signed_by(&key, &self.inter, &self.inter_key).unwrap();
            let pair = EcdsaKeyPair::from_pkcs8(
                &ECDSA_P256_SHA256_ASN1_SIGNING,
                &key.serialize_der(),
                &SystemRandom::new(),
            )
            .unwrap();
            let signature = pair.sign(&SystemRandom::new(), message).unwrap();
            let chain = [leaf.der(), self.inter.der(), self.root.der()]
                .iter()
                .map(|c| Bytes::from(c.to_vec()))
                .collect();
            (chain, Bytes::from(signature.as_ref().to_vec()))
        }
    }

    fn session() -> Session {
        Session {
            kx: KxRecord {
                initiator_pk: vec![1; 32],
                responder_pk: vec![2; 32],
                advertised: 1,
                picked: 1,
            },
            nonce: [7; NONCE_LEN],
            granted: None,
            cm: None,
        }
    }

    fn login(pki: &Pki, session: &Session) -> LoginRequest {
        let transcript = session.kx.transcript(ASSISTANT_ID, ASSISTEE_ID, &session.nonce);
        let device_sans = vec![SanType::URI(
            format!("urn:rustdesk-zt:id:{ASSISTANT_ID}")
                .as_str()
                .try_into()
                .unwrap(),
        )];
        let operator_sans = vec![
            SanType::Rfc822Name(USER.try_into().unwrap()),
            SanType::URI("https://idp.example#sub-1".try_into().unwrap()),
        ];
        let (device_chain, device_sig) = pki.prove(
            device_sans,
            &transcript.signed_bytes(Purpose::AssistantDevice),
        );
        let (operator_chain, operator_sig) = pki.prove(
            operator_sans,
            &transcript.signed_bytes(Purpose::AssistantOperator),
        );
        let mut lr = LoginRequest::default();
        lr.my_id = ASSISTANT_ID.to_owned();
        lr.zt_device_chain = device_chain;
        lr.zt_device_signature = device_sig;
        lr.zt_operator_chain = operator_chain;
        lr.zt_operator_signature = operator_sig;
        lr
    }

    fn bundle(seq: u64, device: &Certified, access: Access, denied_users: &[&str]) -> Bundle {
        Bundle {
            version: BUNDLE_VERSION,
            assistee_id: ASSISTEE_ID.to_owned(),
            seq,
            issued_at: now() - 60,
            expires_at: now() + 3600,
            host_tags: Vec::new(),
            rules: vec![Rule {
                subject: Subject::User(USER.to_owned()),
                device: zt::fingerprint_hex(&device.fingerprint),
                targets: vec![Target::Id(ASSISTEE_ID.to_owned())],
                access,
            }],
            denylist: Denylist {
                users: denied_users.iter().map(|u| u.to_string()).collect(),
                devices: Vec::new(),
            },
            snapshots: Vec::new(),
        }
    }

    fn verified(pki: &Pki, session: &Session) -> Result<(Certified, Certified), Reject> {
        let lr = login(pki, session);
        verify(session, &lr, ASSISTEE_ID, &pki.anchors(), now())
    }

    #[test]
    fn a_login_without_certificates_is_refused_without_a_cm() {
        let pki = Pki::new();
        let mut lr = LoginRequest::default();
        lr.my_id = ASSISTANT_ID.to_owned();
        let verified = verify(&session(), &lr, ASSISTEE_ID, &pki.anchors(), now());
        let mut state = PolicyState::new();
        let (granted, _, outcome) = decide(
            &mut state,
            Duration::ZERO,
            verified,
            wanted_access("click"),
            now(),
        );
        assert_eq!(outcome, Outcome::Refuse(LOGIN_MSG_ZT_CERTIFICATE));
        assert!(granted.is_none());
    }

    #[test]
    fn valid_proofs_with_an_attended_rule_ask_the_cm() {
        let pki = Pki::new();
        let verified = verified(&pki, &session());
        let device = verified.as_ref().unwrap().0.clone();
        let mut state = PolicyState::restore(
            Some(bundle(1, &device, Access::Attended, &[])),
            None,
            Duration::ZERO,
        );
        let (granted, _, outcome) = decide(
            &mut state,
            Duration::ZERO,
            verified,
            wanted_access("click"),
            now(),
        );
        assert_eq!(outcome, Outcome::AskCm);
        assert!(granted.is_some());
    }

    #[test]
    fn unattended_mode_with_only_an_attended_rule_is_denied() {
        let pki = Pki::new();
        let verified = verified(&pki, &session());
        let device = verified.as_ref().unwrap().0.clone();
        let mut state = PolicyState::restore(
            Some(bundle(1, &device, Access::Attended, &[])),
            None,
            Duration::ZERO,
        );
        let (granted, _, outcome) = decide(
            &mut state,
            Duration::ZERO,
            verified,
            wanted_access("unattended"),
            now(),
        );
        assert_eq!(outcome, Outcome::Refuse(LOGIN_MSG_ZT_DENIED));
        assert!(granted.is_none());
    }

    #[test]
    fn a_cm_accept_needs_a_granted_login_and_a_policy_that_still_allows_it() {
        let pki = Pki::new();
        let verified = verified(&pki, &session());
        let device = verified.as_ref().unwrap().0.clone();
        let mut state = PolicyState::restore(
            Some(bundle(1, &device, Access::Attended, &[])),
            None,
            Duration::ZERO,
        );
        let (granted, _, _) = decide(
            &mut state,
            Duration::ZERO,
            verified,
            wanted_access("click"),
            now(),
        );
        assert!(!authorize(&mut state, Duration::ZERO, None, now()).is_allowed());
        assert!(authorize(&mut state, Duration::ZERO, granted.as_ref(), now()).is_allowed());

        state.offer(bundle(2, &device, Access::Attended, &[USER]), Duration::ZERO);
        assert!(!authorize(&mut state, Duration::ZERO, granted.as_ref(), now()).is_allowed());
    }
}
