//! Software P-256 keys for lab builds only (docs/adr/0011). No prompts, no hardware.

use super::encoding::p256_spki;
use crate::zero_trust::keys::{KeyAlg, KeyRole, ZtKey};
use hbb_common::{anyhow::anyhow, bail, config::Config, log, ResultType};
use ring::{
    rand::SystemRandom,
    signature::{EcdsaKeyPair, KeyPair, ECDSA_P256_SHA256_ASN1_SIGNING},
};
use std::{io::Write, path::PathBuf};

struct SoftKey {
    role: KeyRole,
    pair: EcdsaKeyPair,
    spki: Vec<u8>,
}

fn key_path(role: KeyRole) -> PathBuf {
    Config::path("zt").join(match role {
        KeyRole::Device => "lab-device.key",
        KeyRole::Operator => "lab-operator.key",
    })
}

fn load(role: KeyRole, pkcs8: &[u8]) -> ResultType<Box<dyn ZtKey>> {
    let pair =
        EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, pkcs8, &SystemRandom::new())
            .map_err(|_| anyhow!("invalid software key file"))?;
    let spki = p256_spki(pair.public_key().as_ref())?;
    Ok(Box::new(SoftKey { role, pair, spki }))
}

pub fn open(role: KeyRole) -> ResultType<Option<Box<dyn ZtKey>>> {
    match std::fs::read(key_path(role)) {
        Ok(pkcs8) => load(role, &pkcs8).map(Some),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e.into()),
    }
}

pub fn create(role: KeyRole) -> ResultType<Box<dyn ZtKey>> {
    let path = key_path(role);
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir)?;
    }
    let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &SystemRandom::new())
        .map_err(|_| anyhow!("software key generation failed"))?;
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    let mut file = match options.open(&path) {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
            bail!("a lab {:?} key already exists", role)
        }
        Err(e) => return Err(e.into()),
    };
    file.write_all(pkcs8.as_ref())?;
    log::info!("created lab software {:?} key", role);
    load(role, pkcs8.as_ref())
}

impl ZtKey for SoftKey {
    fn role(&self) -> KeyRole {
        self.role
    }

    fn alg(&self) -> KeyAlg {
        KeyAlg::EcdsaP256Sha256
    }

    fn spki(&self) -> &[u8] {
        &self.spki
    }

    fn sign(&self, message: &[u8]) -> ResultType<Vec<u8>> {
        let sig = self
            .pair
            .sign(&SystemRandom::new(), message)
            .map_err(|_| anyhow!("software key signing failed"))?;
        Ok(sig.as_ref().to_vec())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn create_open_sign_roundtrip() {
        let pkcs8 =
            EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &SystemRandom::new())
                .unwrap();
        let key = load(KeyRole::Device, pkcs8.as_ref()).unwrap();
        assert_eq!(key.alg(), KeyAlg::EcdsaP256Sha256);
        let sig = key.sign(b"transcript").unwrap();
        zt::transcript::verify_signature(key.spki(), b"transcript", &sig).unwrap();
        assert!(zt::transcript::verify_signature(key.spki(), b"other", &sig).is_err());
        let again = load(KeyRole::Device, pkcs8.as_ref()).unwrap();
        assert_eq!(again.spki(), key.spki());
    }
}

#[cfg(test)]
mod raw_signature_tests {
    use super::super::encoding::ecdsa_raw_to_der;
    use super::*;
    use ring::signature::ECDSA_P256_SHA256_FIXED_SIGNING;

    #[test]
    fn converted_raw_signature_verifies() {
        let rng = SystemRandom::new();
        let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng).unwrap();
        let pair = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, pkcs8.as_ref(), &rng)
            .unwrap();
        let spki = p256_spki(pair.public_key().as_ref()).unwrap();
        for i in 0..32u8 {
            let msg = [i; 7];
            let raw = pair.sign(&rng, &msg).unwrap();
            let der = ecdsa_raw_to_der(raw.as_ref()).unwrap();
            zt::transcript::verify_signature(&spki, &msg, &der).unwrap();
        }
    }
}
