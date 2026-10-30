use crate::cert::{Anchors, Certified, Kind, Reject};

pub const DOMAIN: &[u8] = b"rustdesk-zt-v1";
pub const NONCE_LEN: usize = 32;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Purpose {
    AssistantDevice,
    AssistantOperator,
    AssisteeDevice,
}

impl Purpose {
    pub fn label(&self) -> &'static str {
        match self {
            Purpose::AssistantDevice => "assistant-device",
            Purpose::AssistantOperator => "assistant-operator",
            Purpose::AssisteeDevice => "assistee-device",
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub struct Transcript<'a> {
    pub assistant_id: &'a str,
    pub assistee_id: &'a str,
    pub nonce: &'a [u8; NONCE_LEN],
    /// `KxTranscript.initiator_pk`: the Assistant's ephemeral box public key.
    pub assistant_kx_pk: &'a [u8],
    /// `KxTranscript.responder_pk`: the Assistee's ephemeral box public key.
    pub assistee_kx_pk: &'a [u8],
    pub kx_advertised: u32,
    pub kx_picked: u32,
}

impl Transcript<'_> {
    /// The bytes each proof signs. For `AssisteeDevice`, `assistant_id` is encoded empty.
    pub fn signed_bytes(&self, purpose: Purpose) -> Vec<u8> {
        let _ = purpose;
        todo!("M1: transcript")
    }
}

/// A certificate chain (leaf first) and a signature by its leaf key.
#[derive(Debug, Clone, Copy)]
pub struct Proof<'a> {
    pub chain: &'a [Vec<u8>],
    pub signature: &'a [u8],
}

/// ECDSA P-256 / SHA-256 (DER signature) or RSA PKCS#1 v1.5 / SHA-256 (2048-8192 bits).
pub fn verify_signature(spki_der: &[u8], message: &[u8], signature: &[u8]) -> Result<(), Reject> {
    let _ = (spki_der, message, signature);
    todo!("M1: transcript")
}

/// Chain, signature over the transcript, and the RustDesk ID for the signer's role.
pub fn verify_proof(
    proof: &Proof,
    kind: Kind,
    purpose: Purpose,
    transcript: &Transcript,
    anchors: &Anchors,
    now_unix: i64,
) -> Result<Certified, Reject> {
    let _ = (proof, kind, purpose, transcript, anchors, now_unix);
    todo!("M1: transcript")
}
