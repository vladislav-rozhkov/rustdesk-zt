//! macOS Secure Enclave keys. UNTESTED on hardware: the lab Mac has no Secure Enclave.
//!
//! Operator: a permanent Secure Enclave key with user-presence access control, through
//! Security.framework (the prompt is Touch ID or the device passcode).
//!
//! Device: a CryptoKit `SecureEnclave` key (macos_se.swift, docs/adr/0004). The root daemon
//! stores the opaque `dataRepresentation` blob itself, so no keychain group is involved.

use super::encoding::p256_spki;
use crate::zero_trust::keys::{KeyAlg, KeyRole, ZtKey};
use core_foundation::{
    base::{CFRelease, CFType, CFTypeRef, TCFType},
    boolean::CFBoolean,
    data::{CFData, CFDataRef},
    dictionary::{CFDictionary, CFDictionaryRef},
    error::{CFError, CFErrorRef},
    number::CFNumber,
    string::CFStringRef,
};
use hbb_common::{anyhow::anyhow, bail, log, ResultType};
use std::{ffi::c_void, io::Write, os::unix::fs::MetadataExt, path::PathBuf, ptr};

type SecKeyRef = *mut c_void;

const TAG: &[u8] = b"com.rustdesk.zt.operator";
const ERR_SEC_ITEM_NOT_FOUND: i32 = -25300;
const ACCESS_CONTROL_USER_PRESENCE: usize = 1 << 0;
const ACCESS_CONTROL_PRIVATE_KEY_USAGE: usize = 1 << 30;
const DEVICE_BLOB: &str = "device-se.key";
const NO_SECURE_ENCLAVE: &str =
    "This Mac has no Secure Enclave; zero trust enrollment requires one";
const BLOB_CAPACITY: usize = 4096;
const POINT_LEN: usize = 65;
const SIGNATURE_CAPACITY: usize = 80;

extern "C" {
    fn zt_se_available() -> i32;
    fn zt_se_create(
        out_blob: *mut u8,
        out_blob_len: *mut usize,
        out_pub: *mut u8,
        out_pub_len: *mut usize,
    ) -> i32;
    fn zt_se_public(
        blob: *const u8,
        blob_len: usize,
        out_pub: *mut u8,
        out_pub_len: *mut usize,
    ) -> i32;
    fn zt_se_sign(
        blob: *const u8,
        blob_len: usize,
        msg: *const u8,
        msg_len: usize,
        out_sig: *mut u8,
        out_sig_len: *mut usize,
    ) -> i32;
}

#[link(name = "Security", kind = "framework")]
extern "C" {
    static kSecClass: CFStringRef;
    static kSecClassKey: CFStringRef;
    static kSecAttrKeyType: CFStringRef;
    static kSecAttrKeyTypeECSECPrimeRandom: CFStringRef;
    static kSecAttrKeySizeInBits: CFStringRef;
    static kSecAttrTokenID: CFStringRef;
    static kSecAttrTokenIDSecureEnclave: CFStringRef;
    static kSecPrivateKeyAttrs: CFStringRef;
    static kSecAttrIsPermanent: CFStringRef;
    static kSecAttrApplicationTag: CFStringRef;
    static kSecAttrAccessControl: CFStringRef;
    static kSecAttrAccessibleWhenUnlockedThisDeviceOnly: CFStringRef;
    static kSecAttrKeyClass: CFStringRef;
    static kSecAttrKeyClassPrivate: CFStringRef;
    static kSecReturnRef: CFStringRef;
    static kSecMatchLimit: CFStringRef;
    static kSecMatchLimitOne: CFStringRef;
    static kSecUseDataProtectionKeychain: CFStringRef;
    static kSecKeyAlgorithmECDSASignatureMessageX962SHA256: CFStringRef;

    fn SecAccessControlCreateWithFlags(
        allocator: *const c_void,
        protection: CFTypeRef,
        flags: usize,
        error: *mut CFErrorRef,
    ) -> CFTypeRef;
    fn SecKeyCreateRandomKey(parameters: CFDictionaryRef, error: *mut CFErrorRef) -> SecKeyRef;
    fn SecItemCopyMatching(query: CFDictionaryRef, result: *mut CFTypeRef) -> i32;
    fn SecKeyCopyPublicKey(key: SecKeyRef) -> SecKeyRef;
    fn SecKeyCopyExternalRepresentation(key: SecKeyRef, error: *mut CFErrorRef) -> CFDataRef;
    fn SecKeyCreateSignature(
        key: SecKeyRef,
        algorithm: CFStringRef,
        data: CFDataRef,
        error: *mut CFErrorRef,
    ) -> CFDataRef;
}

struct SecureEnclaveKey {
    key: SecKeyRef,
    spki: Vec<u8>,
}

// A SecKey is an immutable, thread-safe Core Foundation object.
unsafe impl Send for SecureEnclaveKey {}
unsafe impl Sync for SecureEnclaveKey {}

impl Drop for SecureEnclaveKey {
    fn drop(&mut self) {
        unsafe { CFRelease(self.key as CFTypeRef) };
    }
}

fn constant(c: CFStringRef) -> CFType {
    unsafe { CFType::wrap_under_get_rule(c as CFTypeRef) }
}

fn dictionary(pairs: &[(CFType, CFType)]) -> CFDictionary<CFType, CFType> {
    CFDictionary::from_CFType_pairs(pairs)
}

fn cf_error(error: CFErrorRef) -> String {
    if error.is_null() {
        return "unknown error".to_owned();
    }
    let error = unsafe { CFError::wrap_under_create_rule(error) };
    format!("{} (code {})", error.description(), error.code())
}

fn public_spki(key: SecKeyRef) -> ResultType<Vec<u8>> {
    let public = unsafe { SecKeyCopyPublicKey(key) };
    if public.is_null() {
        bail!("the Operator key has no public key");
    }
    let mut error = ptr::null_mut();
    let point = unsafe { SecKeyCopyExternalRepresentation(public, &mut error) };
    unsafe { CFRelease(public as CFTypeRef) };
    if point.is_null() {
        bail!(
            "reading the Operator public key failed: {}",
            cf_error(error)
        );
    }
    let point = unsafe { CFData::wrap_under_create_rule(point) };
    p256_spki(point.bytes())
}

fn wrap(key: SecKeyRef) -> ResultType<Box<dyn ZtKey>> {
    match public_spki(key) {
        Ok(spki) => Ok(Box::new(SecureEnclaveKey { key, spki })),
        Err(e) => {
            unsafe { CFRelease(key as CFTypeRef) };
            Err(e)
        }
    }
}

pub fn open(role: KeyRole) -> ResultType<Option<Box<dyn ZtKey>>> {
    if role == KeyRole::Device {
        return open_device();
    }
    let query = dictionary(&[
        (
            constant(unsafe { kSecClass }),
            constant(unsafe { kSecClassKey }),
        ),
        (
            constant(unsafe { kSecAttrApplicationTag }),
            CFData::from_buffer(TAG).as_CFType(),
        ),
        (
            constant(unsafe { kSecAttrKeyClass }),
            constant(unsafe { kSecAttrKeyClassPrivate }),
        ),
        (
            constant(unsafe { kSecReturnRef }),
            CFBoolean::true_value().as_CFType(),
        ),
        (
            constant(unsafe { kSecMatchLimit }),
            constant(unsafe { kSecMatchLimitOne }),
        ),
        (
            constant(unsafe { kSecUseDataProtectionKeychain }),
            CFBoolean::true_value().as_CFType(),
        ),
    ]);
    let mut found: CFTypeRef = ptr::null();
    let status = unsafe { SecItemCopyMatching(query.as_concrete_TypeRef(), &mut found) };
    match status {
        0 if !found.is_null() => wrap(found as SecKeyRef).map(Some),
        ERR_SEC_ITEM_NOT_FOUND => Ok(None),
        s => bail!("looking up the Operator key failed: OSStatus {s}"),
    }
}

pub fn create(role: KeyRole) -> ResultType<Box<dyn ZtKey>> {
    if role == KeyRole::Device {
        return create_device();
    }
    let mut error = ptr::null_mut();
    let access = unsafe {
        SecAccessControlCreateWithFlags(
            ptr::null(),
            kSecAttrAccessibleWhenUnlockedThisDeviceOnly as CFTypeRef,
            ACCESS_CONTROL_USER_PRESENCE | ACCESS_CONTROL_PRIVATE_KEY_USAGE,
            &mut error,
        )
    };
    if access.is_null() {
        bail!(
            "creating the Operator access control failed: {}",
            cf_error(error)
        );
    }
    let access = unsafe { CFType::wrap_under_create_rule(access) };
    let private_attributes = dictionary(&[
        (
            constant(unsafe { kSecAttrIsPermanent }),
            CFBoolean::true_value().as_CFType(),
        ),
        (
            constant(unsafe { kSecAttrApplicationTag }),
            CFData::from_buffer(TAG).as_CFType(),
        ),
        (constant(unsafe { kSecAttrAccessControl }), access),
    ]);
    let parameters = dictionary(&[
        (
            constant(unsafe { kSecAttrKeyType }),
            constant(unsafe { kSecAttrKeyTypeECSECPrimeRandom }),
        ),
        (
            constant(unsafe { kSecAttrKeySizeInBits }),
            CFNumber::from(256i32).as_CFType(),
        ),
        (
            constant(unsafe { kSecAttrTokenID }),
            constant(unsafe { kSecAttrTokenIDSecureEnclave }),
        ),
        (
            constant(unsafe { kSecUseDataProtectionKeychain }),
            CFBoolean::true_value().as_CFType(),
        ),
        (
            constant(unsafe { kSecPrivateKeyAttrs }),
            private_attributes.as_CFType(),
        ),
    ]);
    let mut error = ptr::null_mut();
    let key = unsafe { SecKeyCreateRandomKey(parameters.as_concrete_TypeRef(), &mut error) };
    if key.is_null() {
        bail!(
            "creating the Operator key failed: {}; zero trust enrollment requires a Mac with a Secure Enclave",
            cf_error(error)
        );
    }
    log::info!("created Secure Enclave Operator key");
    wrap(key)
}

impl ZtKey for SecureEnclaveKey {
    fn role(&self) -> KeyRole {
        KeyRole::Operator
    }

    fn alg(&self) -> KeyAlg {
        KeyAlg::EcdsaP256Sha256
    }

    fn spki(&self) -> &[u8] {
        &self.spki
    }

    fn sign(&self, message: &[u8]) -> ResultType<Vec<u8>> {
        let data = CFData::from_buffer(message);
        let mut error = ptr::null_mut();
        let signature = unsafe {
            SecKeyCreateSignature(
                self.key,
                kSecKeyAlgorithmECDSASignatureMessageX962SHA256,
                data.as_concrete_TypeRef(),
                &mut error,
            )
        };
        if signature.is_null() {
            return Err(anyhow!(
                "signing with the Operator key failed: {}",
                cf_error(error)
            ));
        }
        let signature = unsafe { CFData::wrap_under_create_rule(signature) };
        Ok(signature.bytes().to_vec())
    }
}

struct DeviceKey {
    blob: Vec<u8>,
    spki: Vec<u8>,
}

fn blob_path() -> PathBuf {
    hbb_common::config::Config::path("zt").join(DEVICE_BLOB)
}

fn device_key(blob: Vec<u8>) -> ResultType<DeviceKey> {
    let mut point = [0u8; POINT_LEN];
    let mut len = point.len();
    let rc = unsafe { zt_se_public(blob.as_ptr(), blob.len(), point.as_mut_ptr(), &mut len) };
    if rc != 0 {
        bail!("the Device key blob is unusable (code {rc})");
    }
    let spki = p256_spki(&point[..len])?;
    Ok(DeviceKey { blob, spki })
}

fn read_blob(path: &std::path::Path) -> ResultType<Option<Vec<u8>>> {
    use std::io::Read;
    let file = match std::fs::File::open(path) {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e.into()),
    };
    // Checked on the open descriptor, so the file cannot change between check and read.
    let meta = file.metadata()?;
    if !meta.is_file() || meta.uid() != 0 || meta.mode() & 0o177 != 0 {
        bail!(
            "refusing the Device key file {}: it must be a regular file owned by root with mode 0600",
            path.display()
        );
    }
    let mut blob = Vec::new();
    (&file)
        .take(BLOB_CAPACITY as u64 + 1)
        .read_to_end(&mut blob)?;
    if blob.is_empty() || blob.len() > BLOB_CAPACITY {
        bail!("the Device key file {} has an invalid size", path.display());
    }
    Ok(Some(blob))
}

fn open_device() -> ResultType<Option<Box<dyn ZtKey>>> {
    match read_blob(&blob_path())? {
        Some(blob) => Ok(Some(Box::new(device_key(blob)?))),
        None => Ok(None),
    }
}

fn create_device() -> ResultType<Box<dyn ZtKey>> {
    if unsafe { zt_se_available() } != 1 {
        bail!(NO_SECURE_ENCLAVE);
    }
    let path = blob_path();
    if path.symlink_metadata().is_ok() {
        bail!("a Device key already exists at {}", path.display());
    }
    let dir = path.parent().ok_or_else(|| anyhow!("no key directory"))?;
    std::fs::create_dir_all(dir)?;

    let mut blob = vec![0u8; BLOB_CAPACITY];
    let mut blob_len = blob.len();
    let mut point = [0u8; POINT_LEN];
    let mut point_len = point.len();
    let rc = unsafe {
        zt_se_create(
            blob.as_mut_ptr(),
            &mut blob_len,
            point.as_mut_ptr(),
            &mut point_len,
        )
    };
    match rc {
        0 => {}
        -3 => bail!(NO_SECURE_ENCLAVE),
        rc => bail!("creating the Device key failed (code {rc})"),
    }
    blob.truncate(blob_len);
    let spki = p256_spki(&point[..point_len])?;

    // A private temporary file hard-linked into place: link fails if the target exists, so
    // a concurrent create can never overwrite a blob.
    let tmp = dir.join(format!("{DEVICE_BLOB}.{}.tmp", std::process::id()));
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    let result = (|| -> ResultType<()> {
        let mut file = options.open(&tmp)?;
        file.write_all(&blob)?;
        file.sync_all()?;
        std::fs::hard_link(&tmp, &path).map_err(|e| {
            if e.kind() == std::io::ErrorKind::AlreadyExists {
                anyhow!("a Device key already exists at {}", path.display())
            } else {
                e.into()
            }
        })
    })();
    let _ = std::fs::remove_file(&tmp);
    result?;
    // A non-root creator leaves a file open() refuses; do not leave it behind.
    if let Err(e) = read_blob(&path) {
        let _ = std::fs::remove_file(&path);
        return Err(e);
    }
    log::info!("created Secure Enclave Device key");
    Ok(Box::new(DeviceKey { blob, spki }))
}

impl ZtKey for DeviceKey {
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
        let mut signature = [0u8; SIGNATURE_CAPACITY];
        let mut len = signature.len();
        let rc = unsafe {
            zt_se_sign(
                self.blob.as_ptr(),
                self.blob.len(),
                message.as_ptr(),
                message.len(),
                signature.as_mut_ptr(),
                &mut len,
            )
        };
        if rc != 0 {
            bail!("signing with the Device key failed (code {rc})");
        }
        Ok(signature[..len].to_vec())
    }
}
