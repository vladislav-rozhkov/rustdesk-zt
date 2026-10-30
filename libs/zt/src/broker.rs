use ring::signature::{Ed25519KeyPair, UnparsedPublicKey, ED25519};
use serde::{Deserialize, Serialize};

pub const BROKER_DOMAIN: &[u8] = b"rustdesk-zt-broker-v1\0";
pub const BROKER_VERSION: u32 = 1;

/// Wire form: JSON `{"payload": "<base64>", "signature": "<base64>"}`, like `SignedBundle`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedBrokerPolicy {
    #[serde(with = "b64")]
    pub payload: Vec<u8>,
    #[serde(with = "b64")]
    pub signature: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BrokerPolicy {
    pub version: u32,
    pub seq: u64,
    pub issued_at: i64,
    pub expires_at: i64,
    pub pairs: Vec<BrokerPair>,
}

/// hbbs brokers a request only when the (Assistant Device, Assistee ID) pair is listed.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct BrokerPair {
    /// Device fingerprint, lowercase hex.
    pub assistant_device: String,
    pub assistee_id: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BrokerError {
    Malformed,
    BadSignature,
    UnsupportedVersion,
    BadFingerprint,
    BadSigningKey,
}

impl BrokerError {
    pub fn code(&self) -> &'static str {
        match self {
            BrokerError::Malformed => "malformed_broker_policy",
            BrokerError::BadSignature => "bad_broker_policy_signature",
            BrokerError::UnsupportedVersion => "unsupported_broker_policy_version",
            BrokerError::BadFingerprint => "bad_fingerprint",
            BrokerError::BadSigningKey => "bad_signing_key",
        }
    }
}

impl std::fmt::Display for BrokerError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.code())
    }
}

impl std::error::Error for BrokerError {}

fn signed_message(payload: &[u8]) -> Vec<u8> {
    let mut message = Vec::with_capacity(BROKER_DOMAIN.len() + payload.len());
    message.extend_from_slice(BROKER_DOMAIN);
    message.extend_from_slice(payload);
    message
}

/// For the Policy API: `pkcs8` is the Ed25519 policy key in PKCS#8 DER.
pub fn sign_broker_policy(
    policy: &BrokerPolicy,
    pkcs8: &[u8],
) -> Result<SignedBrokerPolicy, BrokerError> {
    let key = Ed25519KeyPair::from_pkcs8(pkcs8).map_err(|_| BrokerError::BadSigningKey)?;
    let payload = serde_json::to_vec(policy).map_err(|_| BrokerError::Malformed)?;
    let signature = key.sign(&signed_message(&payload)).as_ref().to_vec();
    Ok(SignedBrokerPolicy { payload, signature })
}

/// Verifies the Ed25519 signature, then parses and validates the payload.
pub fn open_broker_policy(
    signed: &SignedBrokerPolicy,
    policy_pk: &[u8; 32],
) -> Result<BrokerPolicy, BrokerError> {
    UnparsedPublicKey::new(&ED25519, policy_pk)
        .verify(&signed_message(&signed.payload), &signed.signature)
        .map_err(|_| BrokerError::BadSignature)?;
    let policy: BrokerPolicy =
        serde_json::from_slice(&signed.payload).map_err(|_| BrokerError::Malformed)?;
    if policy.version != BROKER_VERSION {
        return Err(BrokerError::UnsupportedVersion);
    }
    let valid =
        |f: &str| f.len() == 64 && f.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'));
    if !policy.pairs.iter().all(|p| valid(&p.assistant_device)) {
        return Err(BrokerError::BadFingerprint);
    }
    Ok(policy)
}

pub fn is_expired(policy: &BrokerPolicy, now_unix: i64) -> bool {
    now_unix > policy.expires_at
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

    fn keys() -> (Vec<u8>, [u8; 32]) {
        let pkcs8 = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).unwrap();
        let pair = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).unwrap();
        let mut pk = [0u8; 32];
        pk.copy_from_slice(pair.public_key().as_ref());
        (pkcs8.as_ref().to_vec(), pk)
    }

    fn policy() -> BrokerPolicy {
        BrokerPolicy {
            version: BROKER_VERSION,
            seq: 3,
            issued_at: 100,
            expires_at: 200,
            pairs: vec![BrokerPair {
                assistant_device: "ab".repeat(32),
                assistee_id: "123456789".into(),
            }],
        }
    }

    #[test]
    fn round_trip() {
        let (sk, pk) = keys();
        let signed = sign_broker_policy(&policy(), &sk).unwrap();
        let json = serde_json::to_string(&signed).unwrap();
        let back: SignedBrokerPolicy = serde_json::from_str(&json).unwrap();
        assert_eq!(open_broker_policy(&back, &pk).unwrap(), policy());
    }

    #[test]
    fn rejects_tampering_and_wrong_key() {
        let (sk, pk) = keys();
        let (_, other_pk) = keys();
        let mut signed = sign_broker_policy(&policy(), &sk).unwrap();
        assert_eq!(
            open_broker_policy(&signed, &other_pk),
            Err(BrokerError::BadSignature)
        );
        signed.payload.push(b' ');
        assert_eq!(
            open_broker_policy(&signed, &pk),
            Err(BrokerError::BadSignature)
        );
    }

    #[test]
    fn rejects_bundle_domain_signature() {
        let (sk, pk) = keys();
        let pair = Ed25519KeyPair::from_pkcs8(&sk).unwrap();
        let payload = serde_json::to_vec(&policy()).unwrap();
        let mut message = b"rustdesk-zt-policy-v1\0".to_vec();
        message.extend_from_slice(&payload);
        let signed = SignedBrokerPolicy {
            payload,
            signature: pair.sign(&message).as_ref().to_vec(),
        };
        assert_eq!(
            open_broker_policy(&signed, &pk),
            Err(BrokerError::BadSignature)
        );
    }

    #[test]
    fn rejects_version_and_fingerprint() {
        let (sk, pk) = keys();
        let mut p = policy();
        p.version = 2;
        let signed = sign_broker_policy(&p, &sk).unwrap();
        assert_eq!(
            open_broker_policy(&signed, &pk),
            Err(BrokerError::UnsupportedVersion)
        );
        let mut p = policy();
        p.pairs[0].assistant_device = "AB".repeat(32);
        let signed = sign_broker_policy(&p, &sk).unwrap();
        assert_eq!(
            open_broker_policy(&signed, &pk),
            Err(BrokerError::BadFingerprint)
        );
    }

    #[test]
    fn expiry() {
        assert!(!is_expired(&policy(), 200));
        assert!(is_expired(&policy(), 201));
    }
}
