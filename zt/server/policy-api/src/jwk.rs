#![allow(deprecated)] // aes 0.8 still uses generic-array 0.14
//! step-ca JWK provisioner tokens: decrypts the provisioner's `encryptedKey` (a JWE compact
//! serialisation, PBES2-HS256+A128KW with A256GCM) and signs ES256 one-time tokens with it.

use std::num::NonZeroU32;

use aes::{
    cipher::{generic_array::GenericArray, BlockDecrypt, KeyInit},
    Aes128,
};
use p256::ecdsa::{signature::Signer, Signature, SigningKey};
use ring::{
    aead::{Aad, LessSafeKey, Nonce, UnboundKey, AES_256_GCM},
    pbkdf2,
};
use serde_json::{json, Value};

use crate::util::{b64url_decode, b64url_encode, now_unix, random_token};

const PBES2_ALG: &str = "PBES2-HS256+A128KW";
const ONE_TIME_TOKEN_SECS: i64 = 300;

pub struct JwkSigner {
    pub name: String,
    kid: String,
    key: SigningKey,
}

impl JwkSigner {
    pub fn new(name: &str, kid: &str, key: SigningKey) -> Self {
        JwkSigner {
            name: name.to_string(),
            kid: kid.to_string(),
            key,
        }
    }

    /// `provisioner` is an entry of `authority.provisioners` in step-ca's `ca.json`.
    pub fn from_provisioner(provisioner: &Value, password: &[u8]) -> Result<Self, String> {
        let name = provisioner["name"]
            .as_str()
            .ok_or("provisioner without name")?;
        let kid = provisioner["key"]["kid"]
            .as_str()
            .ok_or("provisioner without kid")?;
        let enc = provisioner["encryptedKey"]
            .as_str()
            .ok_or("provisioner without encryptedKey")?;
        let jwk = decrypt_jwe(enc, password)?;
        let jwk: Value = serde_json::from_slice(&jwk).map_err(|_| "decrypted key is not JSON")?;
        if jwk["kty"] != "EC" || jwk["crv"] != "P-256" {
            return Err("provisioner key is not EC P-256".into());
        }
        let d = jwk["d"]
            .as_str()
            .and_then(b64url_decode)
            .ok_or("provisioner key without d")?;
        let key = SigningKey::from_slice(&d).map_err(|_| "bad EC private key")?;
        Ok(Self::new(name, kid, key))
    }

    /// Signs a step-ca one-time token (valid 5 minutes) for `sub` with the given SANs.
    pub fn mint(&self, ca_url: &str, sub: &str, sans: &[String]) -> String {
        let now = now_unix();
        let header = json!({"alg": "ES256", "typ": "JWT", "kid": self.kid});
        let claims = json!({
            "iss": self.name,
            "aud": format!("{}/1.0/sign", ca_url.trim_end_matches('/')),
            "sub": sub,
            "sans": sans,
            "nbf": now,
            "iat": now,
            "exp": now + ONE_TIME_TOKEN_SECS,
            "jti": random_token(16),
        });
        let signing_input = format!(
            "{}.{}",
            b64url_encode(header.to_string().as_bytes()),
            b64url_encode(claims.to_string().as_bytes())
        );
        let sig: Signature = self.key.sign(signing_input.as_bytes());
        format!("{signing_input}.{}", b64url_encode(&sig.to_bytes()))
    }
}

fn decrypt_jwe(compact: &str, password: &[u8]) -> Result<Vec<u8>, String> {
    let parts: Vec<&str> = compact.split('.').collect();
    let [protected, wrapped, iv, ciphertext, tag] = parts[..] else {
        return Err("not a JWE compact serialisation".into());
    };
    let header: Value = b64url_decode(protected)
        .and_then(|h| serde_json::from_slice(&h).ok())
        .ok_or("bad JWE header")?;
    if header["alg"] != PBES2_ALG || header["enc"] != "A256GCM" {
        return Err("unsupported JWE algorithms".into());
    }
    let p2c = header["p2c"]
        .as_u64()
        .and_then(|c| u32::try_from(c).ok())
        .and_then(NonZeroU32::new)
        .ok_or("bad p2c")?;
    let p2s = header["p2s"]
        .as_str()
        .and_then(b64url_decode)
        .ok_or("bad p2s")?;
    let mut salt = PBES2_ALG.as_bytes().to_vec();
    salt.push(0);
    salt.extend_from_slice(&p2s);
    let mut kek = [0u8; 16];
    pbkdf2::derive(pbkdf2::PBKDF2_HMAC_SHA256, p2c, &salt, password, &mut kek);

    let wrapped = b64url_decode(wrapped).ok_or("bad wrapped key")?;
    let cek = aes_key_unwrap(&kek, &wrapped).ok_or("wrong password or corrupt key")?;
    if cek.len() != 32 {
        return Err("unexpected content key size".into());
    }

    let iv = b64url_decode(iv).ok_or("bad iv")?;
    let mut data = b64url_decode(ciphertext).ok_or("bad ciphertext")?;
    data.extend_from_slice(&b64url_decode(tag).ok_or("bad tag")?);
    let key = UnboundKey::new(&AES_256_GCM, &cek).map_err(|_| "bad content key")?;
    let nonce = Nonce::try_assume_unique_for_key(&iv).map_err(|_| "bad iv length")?;
    let plain = LessSafeKey::new(key)
        .open_in_place(nonce, Aad::from(protected.as_bytes()), &mut data)
        .map_err(|_| "decryption failed")?;
    Ok(plain.to_vec())
}

/// RFC 3394 AES key unwrap.
fn aes_key_unwrap(kek: &[u8; 16], wrapped: &[u8]) -> Option<Vec<u8>> {
    if wrapped.len() < 24 || wrapped.len() % 8 != 0 {
        return None;
    }
    let cipher = Aes128::new(GenericArray::from_slice(kek));
    let n = wrapped.len() / 8 - 1;
    let mut a = [0u8; 8];
    a.copy_from_slice(&wrapped[..8]);
    let mut r: Vec<[u8; 8]> = wrapped[8..]
        .chunks(8)
        .map(|c| {
            let mut b = [0u8; 8];
            b.copy_from_slice(c);
            b
        })
        .collect();
    for j in (0..6u64).rev() {
        for i in (1..=n).rev() {
            let t = (n as u64) * j + i as u64;
            let mut block = [0u8; 16];
            block[..8].copy_from_slice(&a);
            for (x, y) in block[..8].iter_mut().zip(t.to_be_bytes()) {
                *x ^= y;
            }
            block[8..].copy_from_slice(&r[i - 1]);
            let mut b = GenericArray::clone_from_slice(&block);
            cipher.decrypt_block(&mut b);
            a.copy_from_slice(&b[..8]);
            r[i - 1].copy_from_slice(&b[8..]);
        }
    }
    if a != [0xA6; 8] {
        return None;
    }
    Some(r.concat())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc3394_vector() {
        // RFC 3394 section 4.1: 128-bit KEK wrapping 128-bit key data.
        let kek: [u8; 16] = hex_lit("000102030405060708090A0B0C0D0E0F");
        let wrapped = hexv("1FA68B0A8112B447AEF34BD8FB5A7B829D3E862371D2CFE5");
        assert_eq!(
            aes_key_unwrap(&kek, &wrapped).unwrap(),
            hexv("00112233445566778899AABBCCDDEEFF")
        );
        let mut bad = wrapped.clone();
        bad[0] ^= 1;
        assert!(aes_key_unwrap(&kek, &bad).is_none());
    }

    fn hexv(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    fn hex_lit<const N: usize>(s: &str) -> [u8; N] {
        hexv(s).try_into().unwrap()
    }

    #[test]
    fn minted_token_verifies() {
        use p256::ecdsa::{signature::Verifier, VerifyingKey};
        let key = SigningKey::random(&mut p256::elliptic_curve::rand_core::OsRng);
        let vk = VerifyingKey::from(&key);
        let signer = JwkSigner::new("devices", "kid1", key);
        let token = signer.mint(
            "https://ca:9100/",
            "urn:rustdesk-zt:id:1",
            &["urn:rustdesk-zt:id:1".into()],
        );
        let parts: Vec<&str> = token.split('.').collect();
        let sig = Signature::from_slice(&b64url_decode(parts[2]).unwrap()).unwrap();
        vk.verify(format!("{}.{}", parts[0], parts[1]).as_bytes(), &sig)
            .unwrap();
        let claims: Value = serde_json::from_slice(&b64url_decode(parts[1]).unwrap()).unwrap();
        assert_eq!(claims["iss"], "devices");
        assert_eq!(claims["aud"], "https://ca:9100/1.0/sign");
        assert_eq!(claims["sans"][0], "urn:rustdesk-zt:id:1");
        assert_eq!(
            claims["exp"].as_i64().unwrap() - claims["iat"].as_i64().unwrap(),
            300
        );
    }
}
