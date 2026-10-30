use crate::cert::{verify_chain, Anchors, Certified, Kind, Reject};
use ring::signature::{UnparsedPublicKey, ECDSA_P256_SHA256_ASN1, RSA_PKCS1_2048_8192_SHA256};
use x509_parser::{
    der_parser::asn1_rs::FromDer,
    oid_registry::{OID_EC_P256, OID_KEY_TYPE_EC_PUBLIC_KEY, OID_PKCS1_RSAENCRYPTION},
    public_key::PublicKey,
    x509::SubjectPublicKeyInfo,
};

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
        let assistant_id = match purpose {
            Purpose::AssisteeDevice => "",
            _ => self.assistant_id,
        };
        let mut out = DOMAIN.to_vec();
        for field in [
            purpose.label().as_bytes(),
            assistant_id.as_bytes(),
            self.assistee_id.as_bytes(),
            self.nonce.as_slice(),
            self.assistant_kx_pk,
            self.assistee_kx_pk,
        ] {
            out.extend_from_slice(&u32::try_from(field.len()).unwrap_or(u32::MAX).to_be_bytes());
            out.extend_from_slice(field);
        }
        out.extend_from_slice(&self.kx_advertised.to_be_bytes());
        out.extend_from_slice(&self.kx_picked.to_be_bytes());
        out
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
    let (rest, spki) = SubjectPublicKeyInfo::from_der(spki_der).map_err(|_| Reject::Malformed)?;
    if !rest.is_empty() {
        return Err(Reject::Malformed);
    }
    let alg = &spki.algorithm.algorithm;
    let key = &spki.subject_public_key.data;
    if *alg == OID_KEY_TYPE_EC_PUBLIC_KEY {
        let is_p256 = spki
            .algorithm
            .parameters
            .as_ref()
            .and_then(|p| p.as_oid().ok())
            .is_some_and(|curve| curve == OID_EC_P256);
        if !is_p256 {
            return Err(Reject::UnsupportedAlgorithm);
        }
        UnparsedPublicKey::new(&ECDSA_P256_SHA256_ASN1, key)
            .verify(message, signature)
            .map_err(|_| Reject::BadSignature)
    } else if *alg == OID_PKCS1_RSAENCRYPTION {
        let modulus = match spki.parsed() {
            Ok(PublicKey::RSA(rsa)) => rsa.modulus,
            _ => return Err(Reject::Malformed),
        };
        let significant = match modulus.iter().position(|&b| b != 0) {
            Some(first) => &modulus[first..],
            None => return Err(Reject::Malformed),
        };
        let bits = significant.len() * 8 - significant[0].leading_zeros() as usize;
        if !(2048..=8192).contains(&bits) {
            return Err(Reject::UnsupportedAlgorithm);
        }
        UnparsedPublicKey::new(&RSA_PKCS1_2048_8192_SHA256, key)
            .verify(message, signature)
            .map_err(|_| Reject::BadSignature)
    } else {
        Err(Reject::UnsupportedAlgorithm)
    }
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
    let expected_kind = match purpose {
        Purpose::AssistantOperator => Kind::Operator,
        Purpose::AssistantDevice | Purpose::AssisteeDevice => Kind::Device,
    };
    if kind != expected_kind {
        return Err(Reject::WrongKind);
    }
    let certified = verify_chain(proof.chain, kind, anchors, now_unix)?;
    verify_signature(
        &certified.spki,
        &transcript.signed_bytes(purpose),
        proof.signature,
    )?;
    let role_id = match purpose {
        Purpose::AssistantDevice => Some(transcript.assistant_id),
        Purpose::AssisteeDevice => Some(transcript.assistee_id),
        Purpose::AssistantOperator => None,
    };
    if let Some(role_id) = role_id {
        if certified.rustdesk_id.as_deref() != Some(role_id) {
            return Err(Reject::IdMismatch);
        }
    }
    Ok(certified)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cert::test_support::{now, rsa_key, Leaf, Pki};
    use rcgen::KeyPair;
    use ring::{
        rand::SystemRandom,
        signature::{EcdsaKeyPair, RsaKeyPair, ECDSA_P256_SHA256_ASN1_SIGNING, RSA_PKCS1_SHA256},
    };

    const NONCE: [u8; NONCE_LEN] = [7; NONCE_LEN];
    const PK_A: [u8; 32] = [1; 32];
    const PK_B: [u8; 32] = [2; 32];

    fn transcript<'a>(assistant_id: &'a str, assistee_id: &'a str) -> Transcript<'a> {
        Transcript {
            assistant_id,
            assistee_id,
            nonce: &NONCE,
            assistant_kx_pk: &PK_A,
            assistee_kx_pk: &PK_B,
            kx_advertised: 3,
            kx_picked: 1,
        }
    }

    fn sign_p256(key: &KeyPair, msg: &[u8]) -> Vec<u8> {
        let rng = SystemRandom::new();
        let pair =
            EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &key.serialize_der(), &rng)
                .unwrap();
        pair.sign(&rng, msg).unwrap().as_ref().to_vec()
    }

    fn sign_rsa(key: &KeyPair, msg: &[u8]) -> Vec<u8> {
        let pair = RsaKeyPair::from_pkcs8(&key.serialize_der()).unwrap();
        let mut sig = vec![0; pair.public().modulus_len()];
        pair.sign(&RSA_PKCS1_SHA256, &SystemRandom::new(), msg, &mut sig)
            .unwrap();
        sig
    }

    #[test]
    fn signed_bytes_layout() {
        let t = transcript("ab", "c");
        let mut expected = b"rustdesk-zt-v1".to_vec();
        for f in [&b"assistant-device"[..], b"ab", b"c", &NONCE, &PK_A, &PK_B] {
            expected.extend_from_slice(&(f.len() as u32).to_be_bytes());
            expected.extend_from_slice(f);
        }
        expected.extend_from_slice(&3u32.to_be_bytes());
        expected.extend_from_slice(&1u32.to_be_bytes());
        assert_eq!(t.signed_bytes(Purpose::AssistantDevice), expected);
    }

    #[test]
    fn signed_bytes_separates_purposes_and_fields() {
        let t = transcript("a1", "b2");
        let d = t.signed_bytes(Purpose::AssistantDevice);
        let o = t.signed_bytes(Purpose::AssistantOperator);
        let e = t.signed_bytes(Purpose::AssisteeDevice);
        assert!(d != o && d != e && o != e);

        // The Assistee signs without the Assistant's ID.
        let other = transcript("zz", "b2");
        assert_eq!(e, other.signed_bytes(Purpose::AssisteeDevice));
        assert_ne!(d, other.signed_bytes(Purpose::AssistantDevice));

        let split_a = transcript("ab", "c").signed_bytes(Purpose::AssistantDevice);
        let split_b = transcript("a", "bc").signed_bytes(Purpose::AssistantDevice);
        assert_ne!(split_a, split_b);

        let mut moved = t;
        moved.kx_picked = 2;
        assert_ne!(d, moved.signed_bytes(Purpose::AssistantDevice));
    }

    #[test]
    fn p256_and_rsa_proofs_verify() {
        let pki = Pki::new();
        let a = pki.anchors(false);
        let t = transcript("111", "222");

        let key = KeyPair::generate().unwrap();
        let chain = pki.chain(&key, Leaf::device("111"));
        let sig = sign_p256(&key, &t.signed_bytes(Purpose::AssistantDevice));
        let proof = Proof {
            chain: &chain,
            signature: &sig,
        };
        let c = verify_proof(
            &proof,
            Kind::Device,
            Purpose::AssistantDevice,
            &t,
            &a,
            now(),
        )
        .unwrap();
        assert_eq!(c.rustdesk_id.as_deref(), Some("111"));

        let rsa = rsa_key();
        let chain = pki.chain(&rsa, Leaf::device("222"));
        let sig = sign_rsa(&rsa, &t.signed_bytes(Purpose::AssisteeDevice));
        let proof = Proof {
            chain: &chain,
            signature: &sig,
        };
        verify_proof(&proof, Kind::Device, Purpose::AssisteeDevice, &t, &a, now()).unwrap();

        let chain = pki.chain(&key, Leaf::operator("Op@Example.com", None));
        let sig = sign_p256(&key, &t.signed_bytes(Purpose::AssistantOperator));
        let proof = Proof {
            chain: &chain,
            signature: &sig,
        };
        let c = verify_proof(
            &proof,
            Kind::Operator,
            Purpose::AssistantOperator,
            &t,
            &a,
            now(),
        )
        .unwrap();
        assert_eq!(c.user.as_deref(), Some("op@example.com"));
    }

    #[test]
    fn proof_is_bound_to_purpose_and_transcript() {
        let pki = Pki::new();
        let a = pki.anchors(false);
        let t = transcript("111", "222");
        let key = KeyPair::generate().unwrap();
        let chain = pki.chain(&key, Leaf::device("111"));
        let sig = sign_p256(&key, &t.signed_bytes(Purpose::AssistantDevice));
        let proof = Proof {
            chain: &chain,
            signature: &sig,
        };
        let verify = |t: &Transcript, p| verify_proof(&proof, Kind::Device, p, t, &a, now());

        assert!(verify(&t, Purpose::AssistantDevice).is_ok());
        assert_eq!(
            verify(&t, Purpose::AssisteeDevice),
            Err(Reject::BadSignature)
        );

        let other_pk = [9u8; 32];
        let mut tampered = t;
        tampered.assistee_kx_pk = &other_pk;
        assert_eq!(
            verify(&tampered, Purpose::AssistantDevice),
            Err(Reject::BadSignature)
        );
        let mut tampered = t;
        tampered.assistant_kx_pk = &other_pk;
        assert_eq!(
            verify(&tampered, Purpose::AssistantDevice),
            Err(Reject::BadSignature)
        );
        let mut tampered = t;
        tampered.kx_picked = 0;
        assert_eq!(
            verify(&tampered, Purpose::AssistantDevice),
            Err(Reject::BadSignature)
        );

        let mut bad_sig = sig.clone();
        let last = bad_sig.len() - 1;
        bad_sig[last] ^= 1;
        let proof = Proof {
            chain: &chain,
            signature: &bad_sig,
        };
        assert_eq!(
            verify_proof(
                &proof,
                Kind::Device,
                Purpose::AssistantDevice,
                &t,
                &a,
                now()
            ),
            Err(Reject::BadSignature)
        );
    }

    #[test]
    fn device_id_must_match_its_role() {
        let pki = Pki::new();
        let a = pki.anchors(false);
        let key = KeyPair::generate().unwrap();
        let chain = pki.chain(&key, Leaf::device("111"));

        // A valid signature, but the transcript names a different Assistant.
        let t = transcript("999", "222");
        let sig = sign_p256(&key, &t.signed_bytes(Purpose::AssistantDevice));
        let proof = Proof {
            chain: &chain,
            signature: &sig,
        };
        assert_eq!(
            verify_proof(
                &proof,
                Kind::Device,
                Purpose::AssistantDevice,
                &t,
                &a,
                now()
            ),
            Err(Reject::IdMismatch)
        );

        // The Assistant's certificate presented in the Assistee role.
        let t = transcript("111", "222");
        let sig = sign_p256(&key, &t.signed_bytes(Purpose::AssisteeDevice));
        let proof = Proof {
            chain: &chain,
            signature: &sig,
        };
        assert_eq!(
            verify_proof(&proof, Kind::Device, Purpose::AssisteeDevice, &t, &a, now()),
            Err(Reject::IdMismatch)
        );
    }

    #[test]
    fn kind_must_match_purpose() {
        let pki = Pki::new();
        let a = pki.anchors(false);
        let t = transcript("111", "222");
        let key = KeyPair::generate().unwrap();
        let chain = pki.chain(&key, Leaf::device("111"));
        let sig = sign_p256(&key, &t.signed_bytes(Purpose::AssistantOperator));
        let proof = Proof {
            chain: &chain,
            signature: &sig,
        };
        assert_eq!(
            verify_proof(
                &proof,
                Kind::Device,
                Purpose::AssistantOperator,
                &t,
                &a,
                now()
            ),
            Err(Reject::WrongKind)
        );
        assert_eq!(
            verify_proof(
                &proof,
                Kind::Operator,
                Purpose::AssistantDevice,
                &t,
                &a,
                now()
            ),
            Err(Reject::WrongKind)
        );
        assert_eq!(
            verify_proof(
                &proof,
                Kind::Operator,
                Purpose::AssisteeDevice,
                &t,
                &a,
                now()
            ),
            Err(Reject::WrongKind)
        );
    }

    #[test]
    fn unsupported_and_malformed_keys() {
        let key = KeyPair::generate().unwrap();
        let spki = key.public_key_der();
        assert_eq!(
            verify_signature(&spki, b"m", b"bad"),
            Err(Reject::BadSignature)
        );
        assert_eq!(
            verify_signature(&[1, 2, 3], b"m", b"s"),
            Err(Reject::Malformed)
        );
        let mut trailing = spki.clone();
        trailing.push(0);
        assert_eq!(
            verify_signature(&trailing, b"m", b"s"),
            Err(Reject::Malformed)
        );

        let ed = KeyPair::generate_for(&rcgen::PKCS_ED25519).unwrap();
        assert_eq!(
            verify_signature(&ed.public_key_der(), b"m", b"s"),
            Err(Reject::UnsupportedAlgorithm)
        );
        let p384 = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P384_SHA384);
        if let Ok(p384) = p384 {
            assert_eq!(
                verify_signature(&p384.public_key_der(), b"m", b"s"),
                Err(Reject::UnsupportedAlgorithm)
            );
        }
    }
}
