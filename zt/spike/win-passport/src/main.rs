use std::time::Instant;

use rcgen::{
    CertificateParams, DistinguishedName, DnType, Error as RcError, PublicKeyData, SignatureAlgorithm,
    SigningKey, PKCS_RSA_SHA256,
};
use windows::{
    core::HSTRING,
    Security::Credentials::{
        KeyCredential, KeyCredentialCreationOption, KeyCredentialManager, KeyCredentialStatus,
    },
    Security::Cryptography::CryptographicBuffer,
    Security::Cryptography::Core::CryptographicPublicKeyBlobType,
    Win32::System::WinRT::{RoInitialize, RO_INIT_MULTITHREADED},
};

const NAME: &str = "rustdesk-zt-spike";

type R<T> = Result<T, Box<dyn std::error::Error>>;

fn status_ok(s: KeyCredentialStatus, what: &str) -> R<()> {
    eprintln!("[{:?}] {} status = {:?} ({})", Instant::now(), what, s, s.0);
    if s == KeyCredentialStatus::Success {
        Ok(())
    } else {
        Err(format!("{what}: KeyCredentialStatus {:?}", s).into())
    }
}

fn buf_bytes(b: &windows::Storage::Streams::IBuffer) -> R<Vec<u8>> {
    let mut v = windows::core::Array::<u8>::new();
    CryptographicBuffer::CopyToByteArray(b, &mut v)?;
    Ok(v.to_vec())
}

fn open() -> R<KeyCredential> {
    let r = KeyCredentialManager::OpenAsync(&HSTRING::from(NAME))?.join()?;
    status_ok(r.Status()?, "OpenAsync")?;
    Ok(r.Credential()?)
}

fn spki(c: &KeyCredential) -> R<Vec<u8>> {
    let b = c.RetrievePublicKeyWithBlobType(CryptographicPublicKeyBlobType::X509SubjectPublicKeyInfo)?;
    buf_bytes(&b)
}

// returns (content start, content len, total len) of a DER TLV at `d`
fn tlv(d: &[u8]) -> (usize, usize) {
    let l = d[1] as usize;
    if l < 0x80 {
        (2, l)
    } else {
        let n = l & 0x7f;
        let mut len = 0;
        for i in 0..n {
            len = (len << 8) | d[2 + i] as usize;
        }
        (2 + n, len)
    }
}

// RSAPublicKey bytes inside the SPKI bit string
fn rsa_pub_from_spki(spki: &[u8]) -> Vec<u8> {
    let (s, _) = tlv(spki);
    let inner = &spki[s..];
    let (s2, l2) = tlv(inner); // AlgorithmIdentifier
    let bits = &inner[s2 + l2..];
    let (s3, l3) = tlv(bits);
    bits[s3 + 1..s3 + l3].to_vec() // skip unused-bits byte
}

struct HelloKey {
    cred: KeyCredential,
    pubkey: Vec<u8>,
}

impl PublicKeyData for HelloKey {
    fn der_bytes(&self) -> &[u8] {
        &self.pubkey
    }
    fn algorithm(&self) -> &'static SignatureAlgorithm {
        &PKCS_RSA_SHA256
    }
}

impl SigningKey for HelloKey {
    fn sign(&self, msg: &[u8]) -> Result<Vec<u8>, RcError> {
        let t = Instant::now();
        eprintln!("signing {} bytes: HELLO PROMPT EXPECTED NOW", msg.len());
        let r = (|| -> R<Vec<u8>> {
            let buf = CryptographicBuffer::CreateFromByteArray(msg)?;
            let res = self.cred.RequestSignAsync(&buf)?.join()?;
            status_ok(res.Status()?, "RequestSignAsync")?;
            buf_bytes(&res.Result()?)
        })();
        eprintln!("sign took {:?}", t.elapsed());
        r.map_err(|e| {
            eprintln!("sign error: {e}");
            RcError::RemoteKeyError
        })
    }
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn main() -> R<()> {
    unsafe { RoInitialize(RO_INIT_MULTITHREADED)? };
    let args: Vec<String> = std::env::args().collect();
    let cmd = args.get(1).map(String::as_str).unwrap_or("");
    println!("session id: {}", unsafe {
        let mut s = 0u32;
        windows::Win32::System::RemoteDesktop::ProcessIdToSessionId(
            windows::Win32::System::Threading::GetCurrentProcessId(),
            &mut s,
        )?;
        s
    });
    match cmd {
        "supported" => {
            println!("IsSupported: {}", KeyCredentialManager::IsSupportedAsync()?.join()?);
        }
        "create" => {
            println!("IsSupported: {}", KeyCredentialManager::IsSupportedAsync()?.join()?);
            eprintln!("create: HELLO PROMPT MAY APPEAR NOW");
            let t = Instant::now();
            let r = KeyCredentialManager::RequestCreateAsync(
                &HSTRING::from(NAME),
                KeyCredentialCreationOption::ReplaceExisting,
            )?
            .join()?;
            println!("create took {:?}", t.elapsed());
            status_ok(r.Status()?, "RequestCreateAsync")?;
            println!("spki: {}", hex(&spki(&r.Credential()?)?));
        }
        "pubkey" => {
            let c = open()?;
            println!("spki: {}", hex(&spki(&c)?));
        }
        "csr" => {
            let out = args.get(2).ok_or("csr <out.csr>")?;
            let cred = open()?;
            let pubkey = rsa_pub_from_spki(&spki(&cred)?);
            let key = HelloKey { cred, pubkey };
            let mut p = CertificateParams::new(Vec::<String>::new())?;
            let mut dn = DistinguishedName::new();
            dn.push(DnType::CommonName, "alice");
            p.distinguished_name = dn;
            let csr = p.serialize_request(&key)?;
            std::fs::write(out, csr.pem()?)?;
            println!("wrote {out}");
        }
        "delete" => {
            eprintln!("delete: HELLO PROMPT MAY APPEAR NOW");
            KeyCredentialManager::DeleteAsync(&HSTRING::from(NAME))?.join()?;
            println!("deleted");
        }
        _ => println!("usage: spike supported|create|pubkey|csr <out>|delete"),
    }
    Ok(())
}
