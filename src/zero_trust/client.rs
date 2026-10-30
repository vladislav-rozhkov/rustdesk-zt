//! The Assistant's side of login (ADR-0002): check the Assistee's Device proof, then answer the
//! `Hash` with a `LoginRequest` carrying the Device and Operator proofs. No password is sent.

use std::sync::{Arc, RwLock};

use base::message_proto::{message, Hash};
use hbb_common::{anyhow::anyhow, bail, bytes::Bytes, log, tokio, ResultType, Stream};
use zt::{
    cert::Kind,
    transcript::{verify_proof, Proof, Purpose, NONCE_LEN},
};

use super::{
    keys::{self, KeyRole},
    material, MSG_NOT_ENROLLED, MSG_NO_OPERATOR, MSG_PEER_REJECTED, MSG_UNENCRYPTED,
};
use crate::client::{Interface, LoginConfigHandler};

/// Always `Some` in a `zero-trust` build. The `Option` keeps the password login after the hook
/// in `client::handle_hash` reachable code rather than dead code.
pub async fn handle_hash(
    lc: Arc<RwLock<LoginConfigHandler>>,
    hash: &Hash,
    interface: &impl Interface,
    peer: &mut Stream,
) -> Option<bool> {
    Some(match login(lc, hash, peer).await {
        Ok(()) => true,
        Err(e) => {
            interface.msgbox("error", "Login Error", &e.to_string(), "");
            false
        }
    })
}

async fn login(
    lc: Arc<RwLock<LoginConfigHandler>>,
    hash: &Hash,
    peer: &mut Stream,
) -> ResultType<()> {
    let kx = super::kx::take(peer.local_addr()).ok_or_else(|| anyhow!(MSG_UNENCRYPTED))?;
    let nonce: [u8; NONCE_LEN] = hash.zt_nonce[..]
        .try_into()
        .map_err(|_| anyhow!(MSG_PEER_REJECTED))?;
    let assistee_id = lc.read().unwrap().get_id().to_owned();
    let anchors = super::anchors::cert_anchors();
    let assistee_chain = super::chain_bytes(&hash.zt_device_chain);
    let assistee = verify_proof(
        &Proof {
            chain: &assistee_chain,
            signature: &hash.zt_device_signature,
        },
        Kind::Device,
        Purpose::AssisteeDevice,
        &kx.transcript("", &assistee_id, &nonce),
        &anchors,
        super::now_unix(),
    )
    .map_err(|e| {
        log::warn!("zt: {assistee_id} presented a Device proof that failed: {e}");
        anyhow!(MSG_PEER_REJECTED)
    })?;
    // ADR-0007: a wrong Assistant clock must never block a session.
    if !assistee.dates_ok {
        log::warn!("zt: {assistee_id}'s certificate dates disagree with this clock");
    }

    let mut msg = lc
        .read()
        .unwrap()
        .create_login_msg(String::new(), String::new(), Vec::new());
    let Some(message::Union::LoginRequest(lr)) = msg.union.as_mut() else {
        bail!("login message without a login request");
    };
    let transcript = kx.transcript(&lr.my_id, &assistee_id, &nonce);
    let device_msg = transcript.signed_bytes(Purpose::AssistantDevice);
    let operator_msg = transcript.signed_bytes(Purpose::AssistantOperator);
    let proofs = tokio::task::spawn_blocking(move || -> ResultType<_> {
        let device_chain =
            material::read_chain(material::DEVICE_CHAIN)?.ok_or_else(|| anyhow!(MSG_NOT_ENROLLED))?;
        let device = keys::open(KeyRole::Device)?.ok_or_else(|| anyhow!(MSG_NOT_ENROLLED))?;
        let operator_chain = material::read_chain(material::OPERATOR_CHAIN)?
            .ok_or_else(|| anyhow!(MSG_NO_OPERATOR))?;
        let operator = keys::open(KeyRole::Operator)?.ok_or_else(|| anyhow!(MSG_NO_OPERATOR))?;
        let device_signature = device.sign(&device_msg)?;
        let operator_signature = operator.sign(&operator_msg)?;
        Ok((device_chain, device_signature, operator_chain, operator_signature))
    })
    .await??;
    let (device_chain, device_signature, operator_chain, operator_signature) = proofs;
    lr.zt_device_chain = device_chain.into_iter().map(Bytes::from).collect();
    lr.zt_device_signature = device_signature.into();
    lr.zt_operator_chain = operator_chain.into_iter().map(Bytes::from).collect();
    lr.zt_operator_signature = operator_signature.into();
    peer.send(&msg).await
}
