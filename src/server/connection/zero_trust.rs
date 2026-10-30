//! The Assistee's gate (ADR-0001, ADR-0002, ADR-0007). A child module of `connection`, so its
//! hooks there stay one line each.

use super::*;
use crate::zero_trust::{kx::KxRecord, material, policy_store};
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
            let chain = material::read_chain(material::DEVICE_CHAIN)?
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
        let wanted = wanted_access(&Config::get_option(keys::OPTION_APPROVE_MODE));
        let (granted, verdict, outcome) = policy_store::with_state(|state, now_mono| {
            decide(state, now_mono, verified, wanted, now)
        });
        if let Some(session) = self.zt.as_mut() {
            session.granted = granted;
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
