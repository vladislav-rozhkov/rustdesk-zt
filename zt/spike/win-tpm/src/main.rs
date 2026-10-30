use rcgen::{
    CertificateParams, DnType, Error as RcErr, PublicKeyData, SanType, SignatureAlgorithm,
    SigningKey, PKCS_ECDSA_P256_SHA256,
};
use sha2::{Digest, Sha256};
use windows::{
    core::{w, PCWSTR},
    Win32::Security::Cryptography::*,
};

type R<T> = Result<T, String>;
const NAME: PCWSTR = w!("rustdesk-zt-device-spike");

fn e(what: &'static str) -> impl Fn(windows::core::Error) -> String {
    move |x| format!("{what}: 0x{:08X} {}", x.code().0 as u32, x.message())
}

struct Prov(NCRYPT_PROV_HANDLE);
impl Drop for Prov {
    fn drop(&mut self) {
        unsafe {
            let _ = NCryptFreeObject(NCRYPT_HANDLE(self.0 .0));
        }
    }
}
struct Key(NCRYPT_KEY_HANDLE);
impl Drop for Key {
    fn drop(&mut self) {
        unsafe {
            let _ = NCryptFreeObject(NCRYPT_HANDLE(self.0 .0));
        }
    }
}

fn prov() -> R<Prov> {
    let mut h = NCRYPT_PROV_HANDLE::default();
    unsafe { NCryptOpenStorageProvider(&mut h, MS_PLATFORM_CRYPTO_PROVIDER, 0) }
        .map_err(e("NCryptOpenStorageProvider"))?;
    Ok(Prov(h))
}

fn open(p: &Prov) -> R<Key> {
    let mut k = NCRYPT_KEY_HANDLE::default();
    unsafe { NCryptOpenKey(p.0, &mut k, NAME, CERT_KEY_SPEC(0), NCRYPT_MACHINE_KEY_FLAG) }
        .map_err(e("NCryptOpenKey"))?;
    Ok(Key(k))
}

fn create(alg: &str) -> R<()> {
    let p = prov()?;
    let algid = if alg == "rsa" { BCRYPT_RSA_ALGORITHM } else { BCRYPT_ECDSA_P256_ALGORITHM };
    let mut k = NCRYPT_KEY_HANDLE::default();
    unsafe {
        NCryptCreatePersistedKey(p.0, &mut k, algid, NAME, CERT_KEY_SPEC(0), NCRYPT_MACHINE_KEY_FLAG)
    }
    .map_err(e("NCryptCreatePersistedKey"))?;
    let k = Key(k);
    if alg == "rsa" {
        let len: u32 = 2048;
        unsafe {
            NCryptSetProperty(NCRYPT_HANDLE(k.0 .0), NCRYPT_LENGTH_PROPERTY, &len.to_le_bytes(), NCRYPT_FLAGS(0))
        }
        .map_err(e("NCryptSetProperty(length)"))?;
    }
    unsafe { NCryptFinalizeKey(k.0, NCRYPT_FLAGS(0)) }.map_err(e("NCryptFinalizeKey"))?;
    println!("created {alg} machine key in Platform Crypto Provider");
    let mut buf = [0u8; 4];
    let mut n = 0u32;
    if unsafe {
        NCryptGetProperty(NCRYPT_HANDLE(k.0 .0), NCRYPT_EXPORT_POLICY_PROPERTY, Some(&mut buf), &mut n, windows::Win32::Security::OBJECT_SECURITY_INFORMATION(0))
    }
    .is_ok()
    {
        println!("export policy property = 0x{:08x}", u32::from_le_bytes(buf));
    }
    export_check(&k);
    Ok(())
}

fn export_check(k: &Key) {
    for (label, ty) in [
        ("PRIVATE", BCRYPT_PRIVATE_KEY_BLOB),
        ("ECCPRIVATE", BCRYPT_ECCPRIVATE_BLOB),
        ("RSAPRIVATE", BCRYPT_RSAPRIVATE_BLOB),
    ] {
        let mut n = 0u32;
        let r = unsafe { NCryptExportKey(k.0, None, ty, None, None, &mut n, NCRYPT_FLAGS(0)) };
        match r {
            Ok(()) => println!("export {label}: UNEXPECTEDLY OK, {n} bytes"),
            Err(x) => println!("export {label}: 0x{:08X} {}", x.code().0 as u32, x.message()),
        }
    }
}

fn point(k: &Key) -> R<Vec<u8>> {
    let mut n = 0u32;
    unsafe { NCryptExportKey(k.0, None, BCRYPT_ECCPUBLIC_BLOB, None, None, &mut n, NCRYPT_FLAGS(0)) }
        .map_err(e("NCryptExportKey(size)"))?;
    let mut b = vec![0u8; n as usize];
    unsafe {
        NCryptExportKey(k.0, None, BCRYPT_ECCPUBLIC_BLOB, None, Some(&mut b), &mut n, NCRYPT_FLAGS(0))
    }
    .map_err(e("NCryptExportKey"))?;
    if b.len() < 72 {
        return Err("short public blob".into());
    }
    let magic = u32::from_le_bytes([b[0], b[1], b[2], b[3]]);
    let cb = u32::from_le_bytes([b[4], b[5], b[6], b[7]]) as usize;
    if magic != 0x3153_4345 || cb != 32 {
        return Err(format!("not P-256 ECDSA public blob (magic 0x{magic:08x}, cb {cb})"));
    }
    let mut p = vec![4u8];
    p.extend_from_slice(&b[8..72]);
    Ok(p)
}

fn der_int(v: &[u8]) -> Vec<u8> {
    let mut v: Vec<u8> = v.iter().copied().skip_while(|&x| x == 0).collect();
    if v.is_empty() {
        v.push(0);
    }
    if v[0] & 0x80 != 0 {
        v.insert(0, 0);
    }
    let mut o = vec![2, v.len() as u8];
    o.extend(v);
    o
}

fn rs_to_der(rs: &[u8]) -> Vec<u8> {
    let (r, s) = rs.split_at(rs.len() / 2);
    let mut body = der_int(r);
    body.extend(der_int(s));
    let mut o = vec![0x30, body.len() as u8];
    o.extend(body);
    o
}

fn sign_digest(k: &Key, digest: &[u8]) -> R<Vec<u8>> {
    let mut n = 0u32;
    unsafe { NCryptSignHash(k.0, None, digest, None, &mut n, NCRYPT_FLAGS(0)) }
        .map_err(e("NCryptSignHash(size)"))?;
    let mut s = vec![0u8; n as usize];
    unsafe { NCryptSignHash(k.0, None, digest, Some(&mut s), &mut n, NCRYPT_FLAGS(0)) }
        .map_err(e("NCryptSignHash"))?;
    s.truncate(n as usize);
    Ok(rs_to_der(&s))
}

struct Remote {
    key: Key,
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
        sign_digest(&self.key, &Sha256::digest(msg)).map_err(|x| {
            eprintln!("{x}");
            RcErr::RemoteKeyError
        })
    }
}

fn remote() -> R<Remote> {
    let p = prov()?;
    let key = open(&p)?;
    let point = point(&key)?;
    std::mem::forget(p);
    Ok(Remote { key, point })
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn pubkey() -> R<()> {
    let r = remote()?;
    let spki = r.subject_public_key_info();
    let b64 = base64(&spki);
    println!("-----BEGIN PUBLIC KEY-----");
    for c in b64.as_bytes().chunks(64) {
        println!("{}", String::from_utf8_lossy(c));
    }
    println!("-----END PUBLIC KEY-----");
    println!("SPKI sha256 = {}", hex(&Sha256::digest(&spki)));
    Ok(())
}

fn base64(d: &[u8]) -> String {
    const T: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut o = String::new();
    for c in d.chunks(3) {
        let n = (c[0] as u32) << 16 | (*c.get(1).unwrap_or(&0) as u32) << 8 | *c.get(2).unwrap_or(&0) as u32;
        for i in 0..4 {
            if i <= c.len() {
                o.push(T[(n >> (18 - 6 * i) & 63) as usize] as char)
            } else {
                o.push('=')
            }
        }
    }
    o
}

fn csr(id: &str, out: &str) -> R<()> {
    let r = remote()?;
    let mut p = CertificateParams::default();
    p.distinguished_name.push(DnType::CommonName, id);
    p.subject_alt_names = vec![SanType::URI(
        format!("urn:rustdesk-zt:id:{id}").try_into().map_err(|x: RcErr| x.to_string())?,
    )];
    let req = p.serialize_request(&r).map_err(|x| x.to_string())?;
    std::fs::write(out, req.pem().map_err(|x| x.to_string())?).map_err(|x| x.to_string())?;
    println!("wrote {out}; SPKI sha256 = {}", hex(&Sha256::digest(r.subject_public_key_info())));
    Ok(())
}

fn sign(f: &str) -> R<()> {
    let p = prov()?;
    let k = open(&p)?;
    let d = Sha256::digest(std::fs::read(f).map_err(|x| x.to_string())?);
    println!("{}", hex(&sign_digest(&k, &d)?));
    Ok(())
}

fn delete() -> R<()> {
    let p = prov()?;
    let k = open(&p)?;
    let h = k.0;
    std::mem::forget(k);
    unsafe { NCryptDeleteKey(h, 0) }.map_err(e("NCryptDeleteKey"))?;
    println!("deleted");
    Ok(())
}

fn main() {
    let a: Vec<String> = std::env::args().collect();
    let r = match a.get(1).map(String::as_str) {
        Some("create") => create(a.get(2).map(String::as_str).unwrap_or("ec")),
        Some("csr") if a.len() > 3 => csr(&a[2], &a[3]),
        Some("sign") if a.len() > 2 => sign(&a[2]),
        Some("pubkey") => pubkey(),
        Some("delete") => delete(),
        _ => Err("usage: spike create [ec|rsa] | csr <id> <out.csr> | sign <file> | pubkey | delete".into()),
    };
    if let Err(x) = r {
        eprintln!("error: {x}");
        std::process::exit(1);
    }
}
