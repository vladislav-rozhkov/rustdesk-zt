//! DER and key-blob conversions shared by the key backends.

use hbb_common::{bail, ResultType};

const P256_SPKI_PREFIX: [u8; 26] = [
    0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08, 0x2a,
    0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00,
];
const RSA_ENCRYPTION_OID: [u8; 9] = [0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01];
const BCRYPT_ECDSA_PUBLIC_P256_MAGIC: u32 = 0x3153_4345;

/// SubjectPublicKeyInfo for an uncompressed P-256 point (`04 || X || Y`).
#[cfg_attr(
    not(any(windows, target_os = "macos", feature = "zt-lab")),
    allow(dead_code)
)]
pub fn p256_spki(point: &[u8]) -> ResultType<Vec<u8>> {
    if point.len() != 65 || point[0] != 4 {
        bail!("not an uncompressed P-256 point");
    }
    let mut spki = P256_SPKI_PREFIX.to_vec();
    spki.extend_from_slice(point);
    Ok(spki)
}

/// The uncompressed point inside a `BCRYPT_ECCPUBLIC_BLOB` of an ECDSA P-256 key.
#[cfg_attr(not(any(windows, test)), allow(dead_code))]
pub fn p256_point_from_ecc_blob(blob: &[u8]) -> ResultType<Vec<u8>> {
    if blob.len() != 72 {
        bail!("unexpected public key blob length {}", blob.len());
    }
    let magic = u32::from_le_bytes([blob[0], blob[1], blob[2], blob[3]]);
    let cb_key = u32::from_le_bytes([blob[4], blob[5], blob[6], blob[7]]);
    if magic != BCRYPT_ECDSA_PUBLIC_P256_MAGIC || cb_key != 32 {
        bail!("public key blob is not ECDSA P-256");
    }
    let mut point = Vec::with_capacity(65);
    point.push(4);
    point.extend_from_slice(&blob[8..72]);
    Ok(point)
}

fn der_integer(out: &mut Vec<u8>, bytes: &[u8]) {
    let start = bytes
        .iter()
        .position(|&b| b != 0)
        .unwrap_or(bytes.len() - 1);
    let bytes = &bytes[start..];
    let pad = bytes[0] & 0x80 != 0;
    out.push(0x02);
    out.push((bytes.len() + usize::from(pad)) as u8);
    if pad {
        out.push(0);
    }
    out.extend_from_slice(bytes);
}

/// Raw `r || s` (as returned by NCrypt for P-256) to an ASN.1 DER `ECDSA-Sig-Value`.
#[cfg_attr(not(any(windows, test)), allow(dead_code))]
pub fn ecdsa_raw_to_der(raw: &[u8]) -> ResultType<Vec<u8>> {
    if raw.len() != 64 {
        bail!("unexpected raw ECDSA signature length {}", raw.len());
    }
    let mut body = Vec::with_capacity(70);
    der_integer(&mut body, &raw[..32]);
    der_integer(&mut body, &raw[32..]);
    let mut der = Vec::with_capacity(body.len() + 2);
    der.push(0x30);
    der.push(body.len() as u8);
    der.extend_from_slice(&body);
    Ok(der)
}

/// One DER element: `(tag, content, rest)`.
fn read_tlv(d: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let (&tag, d) = d.split_first()?;
    let (&first, d) = d.split_first()?;
    let (len, d) = if first < 0x80 {
        (usize::from(first), d)
    } else {
        let n = usize::from(first & 0x7f);
        if n == 0 || n > 2 || d.len() < n {
            return None;
        }
        let len = d[..n]
            .iter()
            .fold(0usize, |l, &b| (l << 8) | usize::from(b));
        (len, &d[n..])
    };
    if d.len() < len {
        return None;
    }
    Some((tag, &d[..len], &d[len..]))
}

/// Checks that `spki` is exactly an RSA-2048 SubjectPublicKeyInfo.
#[cfg_attr(not(any(windows, test)), allow(dead_code))]
pub fn check_rsa2048_spki(spki: &[u8]) -> ResultType<()> {
    fn parse(spki: &[u8]) -> Option<bool> {
        let (tag, spki, rest) = read_tlv(spki)?;
        if tag != 0x30 || !rest.is_empty() {
            return None;
        }
        let (tag, alg, spki) = read_tlv(spki)?;
        if tag != 0x30 {
            return None;
        }
        let (tag, oid, _params) = read_tlv(alg)?;
        if tag != 0x06 || oid != RSA_ENCRYPTION_OID {
            return None;
        }
        let (tag, bits, rest) = read_tlv(spki)?;
        if tag != 0x03 || !rest.is_empty() || bits.first() != Some(&0) {
            return None;
        }
        let (tag, key, rest) = read_tlv(&bits[1..])?;
        if tag != 0x30 || !rest.is_empty() {
            return None;
        }
        let (tag, modulus, key) = read_tlv(key)?;
        if tag != 0x02 {
            return None;
        }
        let (tag, _exponent, rest) = read_tlv(key)?;
        if tag != 0x02 || !rest.is_empty() {
            return None;
        }
        let modulus = match modulus.split_first() {
            Some((0, m)) => m,
            _ => modulus,
        };
        Some(modulus.len() == 256 && modulus[0] & 0x80 != 0)
    }
    match parse(spki) {
        Some(true) => Ok(()),
        Some(false) => bail!("RSA public key is not 2048 bits"),
        None => bail!("not an RSA SubjectPublicKeyInfo"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn raw_signature_to_der_pads_and_trims() {
        let mut raw = [0u8; 64];
        raw[0] = 0x80; // high bit set: needs a leading zero
        raw[31] = 0x01;
        raw[32..63].fill(0); // s has 31 leading zero bytes after trimming
        raw[63] = 0x7f;
        let der = ecdsa_raw_to_der(&raw).unwrap();
        let mut want = vec![0x30, 0x26, 0x02, 0x21, 0x00, 0x80];
        want.extend_from_slice(&[0; 30]);
        want.push(0x01);
        want.extend_from_slice(&[0x02, 0x01, 0x7f]);
        assert_eq!(der, want);
        assert!(ecdsa_raw_to_der(&raw[..63]).is_err());
    }

    #[test]
    fn ecc_blob_to_point_and_spki() {
        let mut blob = vec![0x45, 0x43, 0x53, 0x31, 32, 0, 0, 0];
        blob.extend((1..=64).map(|b| b as u8));
        let point = p256_point_from_ecc_blob(&blob).unwrap();
        assert_eq!(point.len(), 65);
        assert_eq!(point[0], 4);
        assert_eq!(&point[1..], &blob[8..]);
        let spki = p256_spki(&point).unwrap();
        assert_eq!(spki.len(), 91);
        assert_eq!(&spki[..2], &[0x30, 0x59]);
        assert_eq!(&spki[26..], &point[..]);
        blob[0] = 0x44; // ECDH magic
        assert!(p256_point_from_ecc_blob(&blob).is_err());
    }

    fn rsa_spki(modulus_len: usize, top: u8) -> Vec<u8> {
        let mut modulus = vec![0u8]; // DER leading zero
        modulus.push(top);
        modulus.extend(std::iter::repeat(0x11).take(modulus_len - 1));
        let mut key = vec![0x02, 0x82, (modulus.len() >> 8) as u8, modulus.len() as u8];
        key.extend_from_slice(&modulus);
        key.extend_from_slice(&[0x02, 0x03, 0x01, 0x00, 0x01]);
        let mut seq = vec![0x30, 0x82, (key.len() >> 8) as u8, key.len() as u8];
        seq.extend_from_slice(&key);
        let mut bits = vec![
            0x03,
            0x82,
            ((seq.len() + 1) >> 8) as u8,
            (seq.len() + 1) as u8,
            0,
        ];
        bits.extend_from_slice(&seq);
        let mut body = vec![0x30, 0x0d, 0x06, 0x09];
        body.extend_from_slice(&RSA_ENCRYPTION_OID);
        body.extend_from_slice(&[0x05, 0x00]);
        body.extend_from_slice(&bits);
        let mut out = vec![0x30, 0x82, (body.len() >> 8) as u8, body.len() as u8];
        out.extend_from_slice(&body);
        out
    }

    #[test]
    fn rsa_spki_must_be_2048_bits() {
        assert!(check_rsa2048_spki(&rsa_spki(256, 0x80)).is_ok());
        assert!(check_rsa2048_spki(&rsa_spki(128, 0x80)).is_err());
        assert!(check_rsa2048_spki(&rsa_spki(256, 0x40)).is_err());
        assert!(
            check_rsa2048_spki(&p256_spki(&[&[4u8][..], &[7u8; 64]].concat()).unwrap()).is_err()
        );
        let mut trailing = rsa_spki(256, 0x80);
        trailing.push(0);
        assert!(check_rsa2048_spki(&trailing).is_err());
    }
}
