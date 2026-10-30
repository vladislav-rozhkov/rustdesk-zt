//! Device key: a non-exportable ECDSA P-256 key in the TPM, through the Microsoft Platform
//! Crypto Provider (docs/adr/0004).

use super::encoding::{ecdsa_raw_to_der, p256_point_from_ecc_blob, p256_spki};
use crate::zero_trust::{
    anchors::CLIENT_ONLY,
    keys::{KeyAlg, KeyRole, ZtKey},
};
use hbb_common::{anyhow::anyhow, bail, log, ResultType};
use sha2::{Digest, Sha256};
use std::sync::Mutex;
use windows::{
    core::{w, PCWSTR},
    Win32::Security::{Cryptography::*, OBJECT_SECURITY_INFORMATION},
};

const CONTAINER: PCWSTR = w!("rustdesk-zt-device");
const NTE_BAD_KEYSET: i32 = 0x8009_0016_u32 as i32;
const NTE_NO_KEY: i32 = 0x8009_000D_u32 as i32;
const NO_TPM: &str = "This device has no TPM 2.0; zero trust enrollment requires one";

struct Handles {
    provider: NCRYPT_PROV_HANDLE,
    key: NCRYPT_KEY_HANDLE,
}

pub struct PcpKey {
    handles: Mutex<Handles>,
    spki: Vec<u8>,
}

impl Drop for PcpKey {
    fn drop(&mut self) {
        if let Ok(h) = self.handles.get_mut() {
            unsafe {
                let _ = NCryptFreeObject(NCRYPT_HANDLE(h.key.0));
                let _ = NCryptFreeObject(NCRYPT_HANDLE(h.provider.0));
            }
        }
    }
}

fn hr(what: &str, e: windows::core::Error) -> hbb_common::anyhow::Error {
    anyhow!("{what} failed: 0x{:08X} {}", e.code().0 as u32, e.message())
}

// The installed build keeps one machine-wide Device; the MSIX build has no service, so its
// Device is per Windows user.
fn scope() -> NCRYPT_FLAGS {
    if CLIENT_ONLY {
        NCRYPT_FLAGS(0)
    } else {
        NCRYPT_MACHINE_KEY_FLAG
    }
}

fn open_provider() -> windows::core::Result<NCRYPT_PROV_HANDLE> {
    let mut provider = NCRYPT_PROV_HANDLE::default();
    unsafe { NCryptOpenStorageProvider(&mut provider, MS_PLATFORM_CRYPTO_PROVIDER, 0) }?;
    Ok(provider)
}

fn free(provider: NCRYPT_PROV_HANDLE, key: Option<NCRYPT_KEY_HANDLE>) {
    unsafe {
        if let Some(key) = key {
            let _ = NCryptFreeObject(NCRYPT_HANDLE(key.0));
        }
        let _ = NCryptFreeObject(NCRYPT_HANDLE(provider.0));
    }
}

fn ensure_not_exportable(key: NCRYPT_KEY_HANDLE) -> ResultType<()> {
    let mut policy = [0u8; 4];
    let mut len = 0u32;
    unsafe {
        NCryptGetProperty(
            NCRYPT_HANDLE(key.0),
            NCRYPT_EXPORT_POLICY_PROPERTY,
            Some(&mut policy),
            &mut len,
            OBJECT_SECURITY_INFORMATION(0),
        )
    }
    .map_err(|e| hr("reading the key export policy", e))?;
    if len != 4 || u32::from_le_bytes(policy) != 0 {
        bail!("the Device key is exportable");
    }
    Ok(())
}

fn public_spki(key: NCRYPT_KEY_HANDLE) -> ResultType<Vec<u8>> {
    let mut len = 0u32;
    unsafe {
        NCryptExportKey(
            key,
            None,
            BCRYPT_ECCPUBLIC_BLOB,
            None,
            None,
            &mut len,
            NCRYPT_FLAGS(0),
        )
    }
    .map_err(|e| hr("exporting the public key", e))?;
    let mut blob = vec![0u8; len as usize];
    unsafe {
        NCryptExportKey(
            key,
            None,
            BCRYPT_ECCPUBLIC_BLOB,
            None,
            Some(&mut blob),
            &mut len,
            NCRYPT_FLAGS(0),
        )
    }
    .map_err(|e| hr("exporting the public key", e))?;
    blob.truncate(len as usize);
    p256_spki(&p256_point_from_ecc_blob(&blob)?)
}

fn into_key(provider: NCRYPT_PROV_HANDLE, key: NCRYPT_KEY_HANDLE) -> ResultType<Box<dyn ZtKey>> {
    match ensure_not_exportable(key).and_then(|()| public_spki(key)) {
        Ok(spki) => Ok(Box::new(PcpKey {
            handles: Mutex::new(Handles { provider, key }),
            spki,
        })),
        Err(e) => {
            free(provider, Some(key));
            Err(e)
        }
    }
}

pub fn open() -> ResultType<Option<Box<dyn ZtKey>>> {
    let provider = match open_provider() {
        Ok(p) => p,
        Err(e) => {
            log::debug!(
                "platform crypto provider unavailable: 0x{:08X}",
                e.code().0 as u32
            );
            return Ok(None);
        }
    };
    let mut key = NCRYPT_KEY_HANDLE::default();
    match unsafe { NCryptOpenKey(provider, &mut key, CONTAINER, CERT_KEY_SPEC(0), scope()) } {
        Ok(()) => into_key(provider, key).map(Some),
        Err(e) if e.code().0 == NTE_BAD_KEYSET || e.code().0 == NTE_NO_KEY => {
            free(provider, None);
            Ok(None)
        }
        Err(e) => {
            free(provider, None);
            Err(hr("opening the Device key", e))
        }
    }
}

pub fn create() -> ResultType<Box<dyn ZtKey>> {
    let provider = open_provider().map_err(|e| {
        log::warn!(
            "platform crypto provider unavailable: 0x{:08X}",
            e.code().0 as u32
        );
        anyhow!(NO_TPM)
    })?;
    let mut key = NCRYPT_KEY_HANDLE::default();
    if let Err(e) = unsafe {
        NCryptCreatePersistedKey(
            provider,
            &mut key,
            BCRYPT_ECDSA_P256_ALGORITHM,
            CONTAINER,
            CERT_KEY_SPEC(0),
            scope(),
        )
    } {
        free(provider, None);
        return Err(hr("creating the Device key", e));
    }
    if let Err(e) = unsafe { NCryptFinalizeKey(key, NCRYPT_FLAGS(0)) } {
        free(provider, Some(key));
        return Err(hr("finalizing the Device key", e));
    }
    if let Err(e) = ensure_not_exportable(key) {
        // The delete call also releases the key handle.
        let _ = unsafe { NCryptDeleteKey(key, 0) };
        free(provider, None);
        return Err(e);
    }
    log::info!("created TPM Device key");
    into_key(provider, key)
}

impl ZtKey for PcpKey {
    fn role(&self) -> KeyRole {
        KeyRole::Device
    }

    fn alg(&self) -> KeyAlg {
        KeyAlg::EcdsaP256Sha256
    }

    fn spki(&self) -> &[u8] {
        &self.spki
    }

    fn sign(&self, message: &[u8]) -> ResultType<Vec<u8>> {
        let digest = Sha256::digest(message);
        let handles = self
            .handles
            .lock()
            .map_err(|_| anyhow!("Device key lock poisoned"))?;
        let mut len = 0u32;
        unsafe { NCryptSignHash(handles.key, None, &digest, None, &mut len, NCRYPT_FLAGS(0)) }
            .map_err(|e| hr("signing with the Device key", e))?;
        let mut raw = vec![0u8; len as usize];
        unsafe {
            NCryptSignHash(
                handles.key,
                None,
                &digest,
                Some(&mut raw),
                &mut len,
                NCRYPT_FLAGS(0),
            )
        }
        .map_err(|e| hr("signing with the Device key", e))?;
        raw.truncate(len as usize);
        ecdsa_raw_to_der(&raw)
    }
}
