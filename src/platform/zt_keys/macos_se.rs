//! macOS Secure Enclave keys. UNTESTED on hardware: the lab Mac has no Secure Enclave.
//!
//! Operator: a permanent Secure Enclave key with user-presence access control, through
//! Security.framework (the prompt is Touch ID or the device passcode).
//!
//! Device: not implemented. docs/adr/0004 wants a CryptoKit `SecureEnclave` key whose wrapped
//! blob RustDesk stores itself, so a root daemon can use it without a keychain group.
//! Security.framework cannot do that: a Secure Enclave `SecKey` has no exportable blob, and a
//! permanent one needs the data protection keychain, which Apple does not support for
//! daemons. CryptoKit is Swift-only, and this repository compiles no Swift, so the Device
//! backend waits for a decision on adding a Swift shim.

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
use std::{ffi::c_void, ptr};

type SecKeyRef = *mut c_void;

const TAG: &[u8] = b"com.rustdesk.zt.operator";
const ERR_SEC_ITEM_NOT_FOUND: i32 = -25300;
const ACCESS_CONTROL_USER_PRESENCE: usize = 1 << 0;
const ACCESS_CONTROL_PRIVATE_KEY_USAGE: usize = 1 << 30;
const NO_DEVICE_BACKEND: &str =
    "the macOS Device key needs a CryptoKit Secure Enclave backend, which is not built yet";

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
        bail!(NO_DEVICE_BACKEND);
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
        bail!(NO_DEVICE_BACKEND);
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
