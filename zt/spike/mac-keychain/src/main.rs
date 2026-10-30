use core_foundation::{
    base::{CFType, TCFType},
    boolean::CFBoolean,
    data::CFData,
    dictionary::CFMutableDictionary,
    error::CFError,
    number::CFNumber,
    string::CFString,
};
use core_foundation_sys::{
    base::{CFRelease, CFTypeRef},
    dictionary::CFDictionaryRef,
    error::CFErrorRef,
};
use rcgen::{
    CertificateParams, DnType, Error as RcErr, PublicKeyData, SanType, SignatureAlgorithm, SigningKey,
    PKCS_ECDSA_P256_SHA256,
};
use security_framework::os::macos::keychain::SecKeychain;
use security_framework_sys::{
    base::SecKeyRef,
    item::*,
    key::*,
    keychain_item::SecItemDelete,
};
use sha2::{Digest, Sha256};
use std::ptr;

type R<T> = Result<T, String>;
const LABEL: &str = "rustdesk-zt-spike-device-key";
const TAG: &[u8] = b"com.rustdesk.zt.spike.device";

extern "C" {
    static kSecAttrAccess: core_foundation_sys::string::CFStringRef;
    fn SecAccessCreate(d: core_foundation_sys::string::CFStringRef, t: CFTypeRef, a: *mut security_framework_sys::base::SecAccessRef) -> i32;
    static kSecAttrApplicationTag: core_foundation_sys::string::CFStringRef;
    static kSecUseDataProtectionKeychain: core_foundation_sys::string::CFStringRef;
    static kSecMatchLimitOne: core_foundation_sys::string::CFStringRef;
    fn SecItemCopyMatching(q: CFDictionaryRef, out: *mut CFTypeRef) -> i32;
    fn SecKeyCreateRandomKey(p: CFDictionaryRef, e: *mut CFErrorRef) -> SecKeyRef;
    fn SecKeyCopyPublicKey(k: SecKeyRef) -> SecKeyRef;
    fn SecKeyCopyExternalRepresentation(k: SecKeyRef, e: *mut CFErrorRef) -> core_foundation_sys::data::CFDataRef;
    fn SecKeyCreateSignature(
        k: SecKeyRef,
        a: core_foundation_sys::string::CFStringRef,
        d: core_foundation_sys::data::CFDataRef,
        e: *mut CFErrorRef,
    ) -> core_foundation_sys::data::CFDataRef;
}

fn cf_err(e: CFErrorRef) -> String {
    if e.is_null() {
        return "unknown CFError".into();
    }
    let e = unsafe { CFError::wrap_under_create_rule(e) };
    format!("{} (domain {}, code {})", e.description(), e.domain(), e.code())
}

fn keychain() -> R<Option<SecKeychain>> {
    match std::env::var("ZT_KEYCHAIN") {
        Ok(p) => SecKeychain::open(&p).map(Some).map_err(|e| format!("open keychain {p}: {e}")),
        Err(_) => Ok(None),
    }
}

fn dp() -> bool {
    std::env::var("ZT_DP").is_ok()
}

fn base_dict(kc: &Option<SecKeychain>) -> CFMutableDictionary<CFType, CFType> {
    let mut d = CFMutableDictionary::<CFType, CFType>::new();
    unsafe {
        d.set(CFType::wrap_under_get_rule(kSecClass as _), CFType::wrap_under_get_rule(kSecClassKey as _));
        d.set(CFString::wrap_under_get_rule(kSecAttrLabel).as_CFType(), CFString::new(LABEL).as_CFType());
        d.set(
            CFType::wrap_under_get_rule(kSecAttrApplicationTag as _),
            CFData::from_buffer(TAG).as_CFType(),
        );
    }
    if dp() {
        unsafe {
            d.set(
                CFType::wrap_under_get_rule(kSecUseDataProtectionKeychain as _),
                CFBoolean::true_value().as_CFType(),
            );
        }
    } else if let Some(kc) = kc {
        unsafe {
            d.set(CFType::wrap_under_get_rule(kSecUseKeychain as _), kc.as_CFType());
        }
    }
    d
}

fn create() -> R<()> {
    let kc = keychain()?;
    let mut d = base_dict(&kc);
    unsafe {
        d.set(CFType::wrap_under_get_rule(kSecAttrKeyType as _), CFType::wrap_under_get_rule(kSecAttrKeyTypeECSECPrimeRandom as _));
        d.set(CFType::wrap_under_get_rule(kSecAttrKeySizeInBits as _), CFNumber::from(256i32).as_CFType());
        d.set(CFType::wrap_under_get_rule(kSecAttrIsPermanent as _), CFBoolean::true_value().as_CFType());
    }
    if std::env::var("ZT_ANYAPP").is_ok() {
        let mut acc: security_framework_sys::base::SecAccessRef = ptr::null_mut();
        let st = unsafe { SecAccessCreate(CFString::new(LABEL).as_concrete_TypeRef(), ptr::null(), &mut acc) };
        if st != 0 {
            return Err(format!("SecAccessCreate {st}"));
        }
        unsafe { d.set(CFType::wrap_under_get_rule(kSecAttrAccess as _), CFType::wrap_under_create_rule(acc as _)) };
    }
    let mut e = ptr::null_mut();
    let k = unsafe { SecKeyCreateRandomKey(d.as_concrete_TypeRef() as _, &mut e) };
    if k.is_null() {
        return Err(format!("SecKeyCreateRandomKey: {}", cf_err(e)));
    }
    let spki = spki_of(k)?;
    unsafe { CFRelease(k as _) };
    println!("created; SPKI sha256 = {}", hex(&Sha256::digest(&spki)));
    Ok(())
}

fn find(public: bool) -> R<SecKeyRef> {
    let kc = keychain()?;
    let mut d = base_dict(&kc);
    unsafe {
        d.set(CFType::wrap_under_get_rule(kSecReturnRef as _), CFBoolean::true_value().as_CFType());
        d.set(CFType::wrap_under_get_rule(kSecAttrKeyClass as _), CFType::wrap_under_get_rule((if public { kSecAttrKeyClassPublic } else { kSecAttrKeyClassPrivate }) as _));
        d.set(CFType::wrap_under_get_rule(kSecMatchLimit as _), CFType::wrap_under_get_rule(kSecMatchLimitOne as _));
    }
    if let Some(kc) = &kc {
        if !dp() {
            let list = core_foundation::array::CFArray::from_CFTypes(&[kc.clone()]);
            unsafe { d.set(CFType::wrap_under_get_rule(kSecMatchSearchList as _), list.as_CFType()) };
        }
    }
    let mut out: CFTypeRef = ptr::null();
    let st = unsafe { SecItemCopyMatching(d.as_concrete_TypeRef() as _, &mut out) };
    if st != 0 || out.is_null() {
        return Err(format!("SecItemCopyMatching OSStatus {st}"));
    }
    Ok(out as SecKeyRef)
}

fn point_of(priv_key: SecKeyRef) -> R<Vec<u8>> {
    let p = unsafe { SecKeyCopyPublicKey(priv_key) };
    if p.is_null() {
        return Err("SecKeyCopyPublicKey null".into());
    }
    let r = pub_point(p);
    unsafe { CFRelease(p as _) };
    r
}

fn pub_point(p: SecKeyRef) -> R<Vec<u8>> {
    unsafe {
        let mut e = ptr::null_mut();
        let d = SecKeyCopyExternalRepresentation(p, &mut e);
        if d.is_null() {
            return Err(format!("SecKeyCopyExternalRepresentation: {}", cf_err(e)));
        }
        Ok(CFData::wrap_under_create_rule(d).bytes().to_vec())
    }
}

fn spki_of(k: SecKeyRef) -> R<Vec<u8>> {
    Ok(Remote { key: k, point: point_of(k)? }.subject_public_key_info())
}

struct Remote {
    key: SecKeyRef,
    point: Vec<u8>,
}

impl PublicKeyData for Remote {
    fn der_bytes(&self) -> &[u8] {
        &self.point
    }
    fn algorithm(&self) -> &'static SignatureAlgorithm {
        &PKCS_ECDSA_P256_SHA256
    }
}

impl SigningKey for Remote {
    fn sign(&self, msg: &[u8]) -> Result<Vec<u8>, RcErr> {
        let digest = Sha256::digest(msg);
        let data = CFData::from_buffer(&digest);
        let mut e = ptr::null_mut();
        let s = unsafe {
            SecKeyCreateSignature(
                self.key,
                kSecKeyAlgorithmECDSASignatureDigestX962SHA256,
                data.as_concrete_TypeRef(),
                &mut e,
            )
        };
        if s.is_null() {
            eprintln!("SecKeyCreateSignature: {}", cf_err(e));
            return Err(RcErr::RemoteKeyError);
        }
        Ok(unsafe { CFData::wrap_under_create_rule(s) }.bytes().to_vec())
    }
}

fn csr(out: &str) -> R<()> {
    let k = find(false)?;
    let pubk = find(true)?;
    let remote = Remote { key: k, point: pub_point(pubk)? };
    let mut p = CertificateParams::default();
    p.distinguished_name.push(DnType::CommonName, "123456789");
    p.subject_alt_names = vec![SanType::URI(
        "urn:rustdesk-zt:id:123456789".try_into().map_err(|e: RcErr| e.to_string())?,
    )];
    let req = p.serialize_request(&remote).map_err(|e| e.to_string())?;
    std::fs::write(out, req.pem().map_err(|e| e.to_string())?).map_err(|e| e.to_string())?;
    println!("wrote {out}; SPKI sha256 = {}", hex(&Sha256::digest(remote.subject_public_key_info())));
    Ok(())
}

fn delete() -> R<()> {
    let kc = keychain()?;
    let mut d = base_dict(&kc);
    if let (Some(kc), false) = (&kc, dp()) {
        let list = core_foundation::array::CFArray::from_CFTypes(&[kc.clone()]);
        unsafe { d.set(CFType::wrap_under_get_rule(kSecMatchSearchList as _), list.as_CFType()) };
    }
    for public in [false, true] {
        d.set(
            unsafe { CFType::wrap_under_get_rule(kSecAttrKeyClass as _) },
            unsafe { CFType::wrap_under_get_rule((if public { kSecAttrKeyClassPublic } else { kSecAttrKeyClassPrivate }) as _) },
        );
        let st = unsafe { SecItemDelete(d.as_concrete_TypeRef() as _) };
        println!("SecItemDelete {} key OSStatus {st}", if public { "public" } else { "private" });
    }
    Ok(())
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn main() {
    let a: Vec<String> = std::env::args().collect();
    let r = match a.get(1).map(String::as_str) {
        Some("create") => create(),
        Some("csr") if a.len() > 2 => csr(&a[2]),
        Some("delete") => delete(),
        _ => Err("usage: spike create | csr <out.csr> | delete  (env ZT_KEYCHAIN=<path>, ZT_DP=1)".into()),
    };
    if let Err(e) = r {
        eprintln!("error: {e}");
        std::process::exit(1);
    }
}
