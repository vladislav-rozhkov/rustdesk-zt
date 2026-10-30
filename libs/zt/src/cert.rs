use crate::{spki_fingerprint, Fingerprint, SKEW_SECS};
use ring::digest::{digest, SHA256};
use x509_parser::{
    certificate::X509Certificate,
    der_parser::asn1_rs::{FromDer, Utf8String},
    error::X509Error,
    extensions::{
        BasicConstraints, ExtendedKeyUsage, GeneralName, KeyUsage, ParsedExtension,
        SubjectAlternativeName,
    },
    oid_registry::{
        OID_PKCS1_SHA256WITHRSA, OID_PKCS1_SHA384WITHRSA, OID_PKCS1_SHA512WITHRSA,
        OID_SIG_ECDSA_WITH_SHA256, OID_SIG_ECDSA_WITH_SHA384, OID_SIG_ED25519,
        OID_X509_EXT_AUTHORITY_KEY_IDENTIFIER, OID_X509_EXT_BASIC_CONSTRAINTS,
        OID_X509_EXT_EXTENDED_KEY_USAGE, OID_X509_EXT_KEY_USAGE, OID_X509_EXT_SUBJECT_ALT_NAME,
        OID_X509_EXT_SUBJECT_KEY_IDENTIFIER,
    },
    parse_x509_certificate,
};

/// Placeholder arc under the documentation PEN; see `docs/zt/cert-profile.md`.
pub const OID_ARC: &str = "1.3.6.1.4.1.32473.946368395";
pub const OID_GROUPS: &str = "1.3.6.1.4.1.32473.946368395.1";
pub const OID_LAB: &str = "1.3.6.1.4.1.32473.946368395.2";
pub const ID_URI_PREFIX: &str = "urn:rustdesk-zt:id:";
pub const MAX_CHAIN_LEN: usize = 4;

const ZT_URI_PREFIX: &str = "urn:rustdesk-zt:";

/// Trust anchors fixed at build time.
#[derive(Debug, Clone)]
pub struct Anchors {
    /// SHA-256 of the step-ca root certificate DER.
    pub root_fingerprint: Fingerprint,
    /// Only `zt-lab` builds accept certificates carrying the `lab` extension.
    pub accept_lab: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Device,
    Operator,
}

/// A leaf certificate whose chain verified against the pinned root.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Certified {
    pub kind: Kind,
    pub fingerprint: Fingerprint,
    pub spki: Vec<u8>,
    pub subject: String,
    /// Device certificates only.
    pub rustdesk_id: Option<String>,
    /// Operator certificates only: the lowercased email SAN.
    pub user: Option<String>,
    /// Operator certificates only.
    pub groups: Vec<String>,
    pub lab: bool,
    /// Every certificate in the chain is within its validity period, ± `SKEW_SECS`.
    pub dates_ok: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reject {
    Malformed,
    EmptyChain,
    ChainTooLong,
    UntrustedRoot,
    IssuerMismatch,
    BadSignature,
    UnsupportedAlgorithm,
    NotCa,
    PathLength,
    LeafIsCa,
    BadKeyUsage,
    NotClientAuth,
    UnknownCriticalExtension,
    WrongKind,
    MissingIdentity,
    BadGroups,
    LabCertificate,
    IdMismatch,
}

impl Reject {
    pub fn code(&self) -> &'static str {
        match self {
            Reject::Malformed => "malformed_certificate",
            Reject::EmptyChain => "empty_chain",
            Reject::ChainTooLong => "chain_too_long",
            Reject::UntrustedRoot => "untrusted_root",
            Reject::IssuerMismatch => "issuer_mismatch",
            Reject::BadSignature => "bad_signature",
            Reject::UnsupportedAlgorithm => "unsupported_algorithm",
            Reject::NotCa => "issuer_not_ca",
            Reject::PathLength => "path_length_exceeded",
            Reject::LeafIsCa => "leaf_is_ca",
            Reject::BadKeyUsage => "bad_key_usage",
            Reject::NotClientAuth => "not_client_auth",
            Reject::UnknownCriticalExtension => "unknown_critical_extension",
            Reject::WrongKind => "wrong_certificate_kind",
            Reject::MissingIdentity => "missing_identity",
            Reject::BadGroups => "bad_groups_extension",
            Reject::LabCertificate => "lab_certificate",
            Reject::IdMismatch => "id_mismatch",
        }
    }
}

impl std::fmt::Display for Reject {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.code())
    }
}

impl std::error::Error for Reject {}

/// The extensions of one certificate that this verifier acts on.
#[derive(Default)]
struct Exts<'c> {
    basic: Option<&'c BasicConstraints>,
    key_usage: Option<&'c KeyUsage>,
    ext_key_usage: Option<&'c ExtendedKeyUsage<'c>>,
    san: Option<&'c SubjectAlternativeName<'c>>,
    groups: Option<&'c [u8]>,
    lab: bool,
}

/// Known extensions: basicConstraints, keyUsage, extendedKeyUsage, subjectAltName,
/// the two key identifiers (ignored) and the two ARC extensions. Any other critical
/// extension, nameConstraints included, is rejected because it would go unenforced.
fn scan<'c>(cert: &'c X509Certificate<'_>) -> Result<Exts<'c>, Reject> {
    let mut out = Exts::default();
    for ext in cert.extensions() {
        let parsed = ext.parsed_extension();
        if ext.oid == OID_X509_EXT_BASIC_CONSTRAINTS {
            match parsed {
                ParsedExtension::BasicConstraints(b) => out.basic = Some(b),
                _ => return Err(Reject::Malformed),
            }
        } else if ext.oid == OID_X509_EXT_KEY_USAGE {
            match parsed {
                ParsedExtension::KeyUsage(k) => out.key_usage = Some(k),
                _ => return Err(Reject::Malformed),
            }
        } else if ext.oid == OID_X509_EXT_EXTENDED_KEY_USAGE {
            match parsed {
                ParsedExtension::ExtendedKeyUsage(k) => out.ext_key_usage = Some(k),
                _ => return Err(Reject::Malformed),
            }
        } else if ext.oid == OID_X509_EXT_SUBJECT_ALT_NAME {
            match parsed {
                ParsedExtension::SubjectAlternativeName(s) => out.san = Some(s),
                _ => return Err(Reject::Malformed),
            }
        } else if ext.oid == OID_X509_EXT_AUTHORITY_KEY_IDENTIFIER
            || ext.oid == OID_X509_EXT_SUBJECT_KEY_IDENTIFIER
        {
        } else if ext.oid.to_id_string() == OID_GROUPS {
            out.groups = Some(ext.value);
        } else if ext.oid.to_id_string() == OID_LAB {
            if ext.value != [0x05, 0x00] {
                return Err(Reject::Malformed);
            }
            out.lab = true;
        } else if ext.critical {
            return Err(Reject::UnknownCriticalExtension);
        }
    }
    Ok(out)
}

fn parse_cert(der: &[u8]) -> Result<X509Certificate<'_>, Reject> {
    match parse_x509_certificate(der) {
        Ok(([], cert)) => Ok(cert),
        _ => Err(Reject::Malformed),
    }
}

fn check_signature(cert: &X509Certificate<'_>, issuer: &X509Certificate<'_>) -> Result<(), Reject> {
    // x509-parser also verifies SHA-1 RSA; only the algorithms of DESIGN.md are allowed.
    let alg = &cert.signature_algorithm.algorithm;
    let supported = *alg == OID_PKCS1_SHA256WITHRSA
        || *alg == OID_PKCS1_SHA384WITHRSA
        || *alg == OID_PKCS1_SHA512WITHRSA
        || *alg == OID_SIG_ECDSA_WITH_SHA256
        || *alg == OID_SIG_ECDSA_WITH_SHA384
        || *alg == OID_SIG_ED25519;
    if !supported {
        return Err(Reject::UnsupportedAlgorithm);
    }
    if cert.tbs_certificate.signature != cert.signature_algorithm {
        return Err(Reject::Malformed);
    }
    cert.verify_signature(Some(issuer.public_key()))
        .map_err(|e| match e {
            X509Error::SignatureUnsupportedAlgorithm => Reject::UnsupportedAlgorithm,
            _ => Reject::BadSignature,
        })
}

fn within(cert: &X509Certificate<'_>, now_unix: i64) -> bool {
    let v = cert.validity();
    v.not_before.timestamp().saturating_sub(SKEW_SECS) <= now_unix
        && now_unix <= v.not_after.timestamp().saturating_add(SKEW_SECS)
}

fn valid_id(id: &str) -> bool {
    !id.is_empty()
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

fn parse_groups(value: &[u8]) -> Result<Vec<String>, Reject> {
    let (rest, s) = Utf8String::from_der(value).map_err(|_| Reject::BadGroups)?;
    if !rest.is_empty() {
        return Err(Reject::BadGroups);
    }
    serde_json::from_str::<Vec<String>>(&s.string()).map_err(|_| Reject::BadGroups)
}

/// Verifies a leaf-first chain ending in the pinned root. See `DESIGN.md` § cert.
///
/// The DER certificates of a PEM chain file, in file order. Anything but
/// `CERTIFICATE` blocks gives `Malformed`.
pub fn chain_from_pem(pem: &[u8]) -> Result<Vec<Vec<u8>>, Reject> {
    let mut chain = Vec::new();
    for block in x509_parser::pem::Pem::iter_from_buffer(pem) {
        let block = block.map_err(|_| Reject::Malformed)?;
        if block.label != "CERTIFICATE" {
            return Err(Reject::Malformed);
        }
        chain.push(block.contents);
    }
    if chain.is_empty() {
        return Err(Reject::EmptyChain);
    }
    Ok(chain)
}

/// Identity SAN rules: evidence of the other kind (an email SAN on a Device
/// request, or an `urn:rustdesk-zt:` URI on an Operator request) gives
/// `WrongKind`; a wrong count of identity SANs of the requested kind gives
/// `MissingIdentity`.
pub fn verify_chain(
    chain: &[Vec<u8>],
    kind: Kind,
    anchors: &Anchors,
    now_unix: i64,
) -> Result<Certified, Reject> {
    let root_der = chain.last().ok_or(Reject::EmptyChain)?;
    if chain.len() > MAX_CHAIN_LEN {
        return Err(Reject::ChainTooLong);
    }
    let certs = chain
        .iter()
        .map(|der| parse_cert(der))
        .collect::<Result<Vec<_>, _>>()?;
    if digest(&SHA256, root_der).as_ref() != anchors.root_fingerprint {
        return Err(Reject::UntrustedRoot);
    }

    let mut dates_ok = true;
    let mut leaf_exts = None;
    for (i, cert) in certs.iter().enumerate() {
        let issuer = certs.get(i + 1).unwrap_or(cert);
        let exts = scan(cert)?;
        if cert.issuer().as_raw() != issuer.subject().as_raw() {
            return Err(Reject::IssuerMismatch);
        }
        check_signature(cert, issuer)?;
        dates_ok &= within(cert, now_unix);
        if i == 0 {
            leaf_exts = Some(exts);
            continue;
        }
        let basic = exts.basic.ok_or(Reject::NotCa)?;
        if !basic.ca {
            return Err(Reject::NotCa);
        }
        if let Some(ku) = exts.key_usage {
            if !ku.key_cert_sign() {
                return Err(Reject::BadKeyUsage);
            }
        }
        if let Some(max) = basic.path_len_constraint {
            if u32::try_from(i - 1).map_or(true, |below| below > max) {
                return Err(Reject::PathLength);
            }
        }
    }

    let leaf = certs.first().ok_or(Reject::EmptyChain)?;
    let exts = leaf_exts.ok_or(Reject::EmptyChain)?;
    if exts.basic.is_some_and(|b| b.ca) {
        return Err(Reject::LeafIsCa);
    }
    if !exts.key_usage.is_some_and(|ku| ku.digital_signature()) {
        return Err(Reject::BadKeyUsage);
    }
    if !exts.ext_key_usage.is_some_and(|eku| eku.client_auth) {
        return Err(Reject::NotClientAuth);
    }

    let mut zt_uris = Vec::new();
    let mut emails = Vec::new();
    if let Some(san) = exts.san {
        for name in &san.general_names {
            match name {
                GeneralName::URI(u)
                    if u.get(..ZT_URI_PREFIX.len())
                        .is_some_and(|p| p.eq_ignore_ascii_case(ZT_URI_PREFIX)) =>
                {
                    zt_uris.push(*u)
                }
                GeneralName::RFC822Name(e) => emails.push(*e),
                _ => {}
            }
        }
    }

    let (rustdesk_id, user, groups) = match kind {
        Kind::Device => {
            if !emails.is_empty() {
                return Err(Reject::WrongKind);
            }
            let [uri] = zt_uris[..] else {
                return Err(Reject::MissingIdentity);
            };
            let id = uri
                .strip_prefix(ID_URI_PREFIX)
                .filter(|id| valid_id(id))
                .ok_or(Reject::MissingIdentity)?;
            (Some(id.to_owned()), None, Vec::new())
        }
        Kind::Operator => {
            if !zt_uris.is_empty() {
                return Err(Reject::WrongKind);
            }
            let [email] = emails[..] else {
                return Err(Reject::MissingIdentity);
            };
            if email.is_empty() {
                return Err(Reject::MissingIdentity);
            }
            let groups = match exts.groups {
                Some(value) => parse_groups(value)?,
                None => Vec::new(),
            };
            (None, Some(email.to_lowercase()), groups)
        }
    };

    if exts.lab && !anchors.accept_lab {
        return Err(Reject::LabCertificate);
    }

    let spki = leaf.tbs_certificate.subject_pki.raw.to_vec();
    Ok(Certified {
        kind,
        fingerprint: spki_fingerprint(&spki),
        spki,
        subject: leaf.subject().to_string(),
        rustdesk_id,
        user,
        groups,
        lab: exts.lab,
        dates_ok,
    })
}

#[cfg(test)]
pub(crate) mod test_support {
    use super::{Anchors, ID_URI_PREFIX};
    use rcgen::{
        date_time_ymd, BasicConstraints, Certificate, CertificateParams, CustomExtension,
        DistinguishedName, DnType, ExtendedKeyUsagePurpose, IsCa, KeyPair, KeyUsagePurpose,
        SanType, PKCS_RSA_SHA256,
    };

    const RSA_PKCS8_B64: &str = concat!(
        "MIIEvgIBADANBgkqhkiG9w0BAQEFAASCBKgwggSkAgEAAoIBAQCq+Qy7PwRu3lXzSMZ2EwoF4Mmj",
        "EorOphBl41yvv9CsCAWw2ugYSqNOhjtUTcGifjmQP3RUFsM+U2LMnHZSJ1Sm3T6eqPX9cupXhGi0",
        "GF8XWKjXHEONucyKRG6jCDCt7hYnfKfR6ImobYsef3/mMJ1ObequTBatSvmxkIX6v84iKtboGmrr",
        "9b3Ew3OMAxJFX9gjatQO4n3NPsTL8zSP3bzNghNX2ftMg7IpG0JfeqoYc5YUBcUrlqhveKxM/UTt",
        "ZPEm9EwWpY7PZaPbF+WJb5wNL4TryEjikEf79mxziLtzOQHL540L4lKh27u2O5EmtJP8C+s9CcWd",
        "AvIWFqFtVjbtAgMBAAECggEAFYsgQY/lPRsi9W7cIxCvGKKEhdnWR8fBFTWa/kJLRwITxX8v86+j",
        "+EcNvse1eIYzNqvoOphLrdTQBDxK5Hs0PXpvY4qixHbwdGqoztirUsPHMqPLF1asIVgSINTtXV08",
        "yWj5tId6oRB8kTE7qoPBrppHEgNgcCGcaPVvDHOSw9cxTpgSKuiSB/wNeBfR17CQ7EGmL8xkvmHt",
        "f+bp2Xkkdls2RhWCPmyoOW+Cy1MtdtCXR7y9CsxXUOMsZ5B2M3Y6qnPpjU5FBWwfD05uautr4iJ0",
        "HJLfIO9wxma//YOQ7MFTqQIAbx1sMbZs/dOfTXCqJoegixa+g0xpMpVV3tFYgQKBgQDZHXVY9kkO",
        "r7m0UWIftPli15EfMBu6lsiNhfYz8HJVLVOMx+wyFMszxCaHhKT9Vbi9d75oXHFwBVz0f50NWaG/",
        "Z2JDqhMYq+XQGAwQkCXXG6VBAghY12JyksTm4074PIWQoVSqglnQk8UxXRt+k84pI7HYhUkRQifJ",
        "eEWaWOvWvQKBgQDJmAJ7NMSmIwwuk860s+nxNbLRiBTtqLU2SWKw4MyfoLAWTRlcuAij5truOjE5",
        "oEGCHA+pdMSO3fjVamVusq/4YHGbQ/ei2b7OA3sB4dtiMMUoeh5Px0VXPq0DuedZrcvLnVjeqJmU",
        "Xzo7Gow6eB3rpSV2o+9HexFU6n6dbRm78QKBgQDAuBpavjq5M5hWi8ratCyN5SUnFu/2HzOkE94n",
        "2m3SV6qLE0cAaV6584nzzvUY/kc+vxSf1DbJJamOSdxhZkdh++XIhCXxR1x163KCHUHJf/ufCavZ",
        "GE6FvuvSusB1LlusttfNhmks8I4gNDJcl9xuvgV2WVEzZZKljgHScM3ezQKBgQCU+zryNJgTs5kA",
        "HwnG76M3OJkTUn8s994b5XYDA88VNRqNEKNqqzLvdd9b6TORw8ZF0lkcwYe1kYOgrMWTXoi/hP7Q",
        "YRV0i3kAJQBV7sVDtokuFbmq+bhb9pzEQTIhS1ht/LW9r1n4lbuiDEePuk9aY6zhFdvytpejarzx",
        "uLwo8QKBgAOT1Ff0PjLTfcA4E/uSehq8oR4HOOxsvJKEqJlBRfsZOKzNSlqBz2weoVASVYM8TLZ8",
        "smRVfOTX64dX0hKMhydY8Dv1JZC9pZdbGK6q2jiPqZ0ptByFZmOz7hczw5J+D21aTM8MDvec0e5P",
        "2LWl7qAlr1XK1PrFHyexvhkH4n25",
    );

    pub const ARC_GROUPS: &[u64] = &[1, 3, 6, 1, 4, 1, 32473, 946368395, 1];
    pub const ARC_LAB: &[u64] = &[1, 3, 6, 1, 4, 1, 32473, 946368395, 2];
    pub const ARC_UNKNOWN: &[u64] = &[1, 3, 6, 1, 4, 1, 32473, 946368395, 99];

    /// Midpoint of the default leaf validity.
    pub fn now() -> i64 {
        leaf_not_before() + 12 * 3600
    }

    pub fn leaf_not_before() -> i64 {
        date_time_ymd(2030, 1, 1).unix_timestamp()
    }

    pub fn leaf_not_after() -> i64 {
        date_time_ymd(2030, 1, 2).unix_timestamp()
    }

    pub fn der_utf8(s: &str) -> Vec<u8> {
        assert!(s.len() < 0x10000);
        let mut out = vec![0x0c];
        match s.len() {
            n if n < 0x80 => out.push(n as u8),
            n => out.extend_from_slice(&[0x82, (n >> 8) as u8, n as u8]),
        }
        out.extend_from_slice(s.as_bytes());
        out
    }

    pub fn ext(oid: &[u64], content: Vec<u8>, critical: bool) -> CustomExtension {
        let mut e = CustomExtension::from_oid_content(oid, content);
        e.set_criticality(critical);
        e
    }

    pub fn uri(s: &str) -> SanType {
        SanType::URI(s.try_into().unwrap())
    }

    pub fn email(s: &str) -> SanType {
        SanType::Rfc822Name(s.try_into().unwrap())
    }

    pub fn rsa_key() -> KeyPair {
        use base64::{engine::general_purpose::STANDARD, Engine};
        let der = STANDARD.decode(RSA_PKCS8_B64).unwrap();
        KeyPair::from_pkcs8_der_and_sign_algo(&der.as_slice().into(), &PKCS_RSA_SHA256).unwrap()
    }

    pub struct Leaf {
        pub sans: Vec<SanType>,
        pub exts: Vec<CustomExtension>,
        pub key_usages: Vec<KeyUsagePurpose>,
        pub ekus: Vec<ExtendedKeyUsagePurpose>,
        pub is_ca: IsCa,
    }

    impl Leaf {
        pub fn new(sans: Vec<SanType>) -> Self {
            Leaf {
                sans,
                exts: Vec::new(),
                key_usages: vec![KeyUsagePurpose::DigitalSignature],
                ekus: vec![ExtendedKeyUsagePurpose::ClientAuth],
                is_ca: IsCa::NoCa,
            }
        }

        pub fn device(id: &str) -> Self {
            Self::new(vec![uri(&format!("{ID_URI_PREFIX}{id}"))])
        }

        pub fn operator(mail: &str, groups: Option<&str>) -> Self {
            let mut leaf = Self::new(vec![email(mail), uri("https://idp.example#sub-1")]);
            if let Some(g) = groups {
                leaf.exts.push(ext(ARC_GROUPS, der_utf8(g), false));
            }
            leaf
        }

        pub fn with_ext(mut self, e: CustomExtension) -> Self {
            self.exts.push(e);
            self
        }
    }

    pub struct Pki {
        pub root: Certificate,
        pub inter: Certificate,
        pub inter_key: KeyPair,
    }

    fn dn(cn: &str) -> DistinguishedName {
        let mut dn = DistinguishedName::new();
        dn.push(DnType::CommonName, cn);
        dn
    }

    fn ca_params(cn: &str, is_ca: IsCa) -> CertificateParams {
        let mut p = CertificateParams::new(Vec::new()).unwrap();
        p.distinguished_name = dn(cn);
        p.is_ca = is_ca;
        p.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
        p.not_before = date_time_ymd(2020, 1, 1);
        p.not_after = date_time_ymd(2040, 1, 1);
        p
    }

    impl Pki {
        pub fn new() -> Self {
            Self::with_inter(IsCa::Ca(BasicConstraints::Unconstrained))
        }

        pub fn with_inter(inter_is_ca: IsCa) -> Self {
            let root_key = KeyPair::generate().unwrap();
            let root = ca_params("zt test root", IsCa::Ca(BasicConstraints::Unconstrained))
                .self_signed(&root_key)
                .unwrap();
            let inter_key = KeyPair::generate().unwrap();
            let inter = ca_params("zt test intermediate", inter_is_ca)
                .signed_by(&inter_key, &root, &root_key)
                .unwrap();
            Pki {
                root,
                inter,
                inter_key,
            }
        }

        pub fn anchors(&self, accept_lab: bool) -> Anchors {
            let digest = ring::digest::digest(&ring::digest::SHA256, self.root.der());
            let mut root_fingerprint = [0u8; 32];
            root_fingerprint.copy_from_slice(digest.as_ref());
            Anchors {
                root_fingerprint,
                accept_lab,
            }
        }

        /// Issues a leaf under the intermediate; returns the chain, leaf first, root last.
        pub fn chain(&self, leaf_key: &KeyPair, leaf: Leaf) -> Vec<Vec<u8>> {
            let mut p = CertificateParams::new(Vec::new()).unwrap();
            p.distinguished_name = dn("zt test leaf");
            p.subject_alt_names = leaf.sans;
            p.custom_extensions = leaf.exts;
            p.key_usages = leaf.key_usages;
            p.extended_key_usages = leaf.ekus;
            p.is_ca = leaf.is_ca;
            p.not_before = date_time_ymd(2030, 1, 1);
            p.not_after = date_time_ymd(2030, 1, 2);
            let cert = p.signed_by(leaf_key, &self.inter, &self.inter_key).unwrap();
            vec![
                cert.der().to_vec(),
                self.inter.der().to_vec(),
                self.root.der().to_vec(),
            ]
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{
        test_support::{
            der_utf8, email, ext, now, rsa_key, uri, Leaf, Pki, ARC_GROUPS, ARC_LAB, ARC_UNKNOWN,
        },
        *,
    };
    use crate::spki_fingerprint;
    use rcgen::{BasicConstraints, ExtendedKeyUsagePurpose, IsCa, KeyPair, KeyUsagePurpose};

    #[test]
    fn pem_chain_roundtrips_in_order() {
        use base64::Engine;
        let block = |label: &str, der: &[u8]| {
            let b64 = base64::engine::general_purpose::STANDARD.encode(der);
            format!("-----BEGIN {label}-----\n{b64}\n-----END {label}-----\n")
        };
        let pki = Pki::new();
        let chain = pki.chain(&p256(), Leaf::device("1"));
        let pem: String = chain.iter().map(|der| block("CERTIFICATE", der)).collect();
        assert_eq!(chain_from_pem(pem.as_bytes()).unwrap(), chain);
        assert_eq!(chain_from_pem(b"").unwrap_err(), Reject::EmptyChain);
        let key = block("PRIVATE KEY", &[1, 2, 3]);
        assert_eq!(chain_from_pem(key.as_bytes()).unwrap_err(), Reject::Malformed);
    }

    fn p256() -> KeyPair {
        KeyPair::generate().unwrap()
    }

    fn device_chain(pki: &Pki) -> Vec<Vec<u8>> {
        pki.chain(&p256(), Leaf::device("123456789"))
    }

    #[test]
    fn valid_device_chain() {
        let pki = Pki::new();
        let key = p256();
        let chain = pki.chain(&key, Leaf::device("abc_DEF-9"));
        let c = verify_chain(&chain, Kind::Device, &pki.anchors(false), now()).unwrap();
        assert_eq!(c.kind, Kind::Device);
        assert_eq!(c.rustdesk_id.as_deref(), Some("abc_DEF-9"));
        assert_eq!(c.user, None);
        assert!(c.groups.is_empty());
        assert!(!c.lab);
        assert!(c.dates_ok);
        assert_eq!(c.fingerprint, spki_fingerprint(&key.public_key_der()));
        assert_eq!(c.spki, key.public_key_der());
        assert!(c.subject.contains("zt test leaf"));
    }

    #[test]
    fn valid_operator_chain() {
        let pki = Pki::new();
        let chain = pki.chain(
            &p256(),
            Leaf::operator("Alice@Example.COM", Some(r#"["helpdesk","ops"]"#)),
        );
        let c = verify_chain(&chain, Kind::Operator, &pki.anchors(false), now()).unwrap();
        assert_eq!(c.kind, Kind::Operator);
        assert_eq!(c.user.as_deref(), Some("alice@example.com"));
        assert_eq!(c.groups, vec!["helpdesk", "ops"]);
        assert_eq!(c.rustdesk_id, None);
        assert!(c.dates_ok);

        let no_groups = pki.chain(&p256(), Leaf::operator("bob@example.com", None));
        let c = verify_chain(&no_groups, Kind::Operator, &pki.anchors(false), now()).unwrap();
        assert!(c.groups.is_empty());
    }

    #[test]
    fn chain_length_limits() {
        let pki = Pki::new();
        let a = pki.anchors(false);
        assert_eq!(
            verify_chain(&[], Kind::Device, &a, now()),
            Err(Reject::EmptyChain)
        );
        let one = device_chain(&pki);
        let long: Vec<Vec<u8>> = one
            .iter()
            .cycle()
            .take(MAX_CHAIN_LEN + 1)
            .cloned()
            .collect();
        assert_eq!(
            verify_chain(&long, Kind::Device, &a, now()),
            Err(Reject::ChainTooLong)
        );
        assert_eq!(
            verify_chain(&[vec![1, 2, 3]], Kind::Device, &a, now()),
            Err(Reject::Malformed)
        );
    }

    #[test]
    fn wrong_root_and_foreign_issuer() {
        let pki = Pki::new();
        let chain = device_chain(&pki);
        let mut anchors = pki.anchors(false);
        anchors.root_fingerprint[0] ^= 1;
        assert_eq!(
            verify_chain(&chain, Kind::Device, &anchors, now()),
            Err(Reject::UntrustedRoot)
        );

        // Same names, different keys: chaining by name succeeds, the signature must not.
        let other = Pki::new();
        let foreign = other.chain(&p256(), Leaf::device("1"));
        let spliced = vec![
            foreign[0].clone(),
            pki.inter.der().to_vec(),
            pki.root.der().to_vec(),
        ];
        assert_eq!(
            verify_chain(&spliced, Kind::Device, &pki.anchors(false), now()),
            Err(Reject::BadSignature)
        );

        // Chain that does not end in the pinned root.
        let truncated = vec![chain[0].clone(), chain[1].clone()];
        assert!(verify_chain(&truncated, Kind::Device, &pki.anchors(false), now()).is_err());

        let mut wrong_order = chain.clone();
        wrong_order.swap(1, 2);
        assert!(verify_chain(&wrong_order, Kind::Device, &pki.anchors(false), now()).is_err());
    }

    #[test]
    fn ca_and_leaf_constraints() {
        let pki = Pki::with_inter(IsCa::NoCa);
        let chain = device_chain(&pki);
        assert_eq!(
            verify_chain(&chain, Kind::Device, &pki.anchors(false), now()),
            Err(Reject::NotCa)
        );

        let pki = Pki::new();
        let mut leaf = Leaf::device("1");
        leaf.ekus = vec![ExtendedKeyUsagePurpose::ServerAuth];
        let chain = pki.chain(&p256(), leaf);
        assert_eq!(
            verify_chain(&chain, Kind::Device, &pki.anchors(false), now()),
            Err(Reject::NotClientAuth)
        );

        let mut leaf = Leaf::device("1");
        leaf.ekus = Vec::new();
        let chain = pki.chain(&p256(), leaf);
        assert_eq!(
            verify_chain(&chain, Kind::Device, &pki.anchors(false), now()),
            Err(Reject::NotClientAuth)
        );

        let mut leaf = Leaf::device("1");
        leaf.key_usages = vec![KeyUsagePurpose::KeyEncipherment];
        let chain = pki.chain(&p256(), leaf);
        assert_eq!(
            verify_chain(&chain, Kind::Device, &pki.anchors(false), now()),
            Err(Reject::BadKeyUsage)
        );

        let mut leaf = Leaf::device("1");
        leaf.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        let chain = pki.chain(&p256(), leaf);
        assert_eq!(
            verify_chain(&chain, Kind::Device, &pki.anchors(false), now()),
            Err(Reject::LeafIsCa)
        );

        let leaf = Leaf::device("1").with_ext(ext(ARC_UNKNOWN, vec![0x05, 0x00], true));
        let chain = pki.chain(&p256(), leaf);
        assert_eq!(
            verify_chain(&chain, Kind::Device, &pki.anchors(false), now()),
            Err(Reject::UnknownCriticalExtension)
        );

        // The same extension, non-critical, is ignored.
        let leaf = Leaf::device("1").with_ext(ext(ARC_UNKNOWN, vec![0x05, 0x00], false));
        let chain = pki.chain(&p256(), leaf);
        assert!(verify_chain(&chain, Kind::Device, &pki.anchors(false), now()).is_ok());
    }

    #[test]
    fn path_length_is_honoured() {
        let pki = Pki::with_inter(IsCa::Ca(BasicConstraints::Constrained(0)));
        let chain = device_chain(&pki);
        assert!(verify_chain(&chain, Kind::Device, &pki.anchors(false), now()).is_ok());
    }

    #[test]
    fn identity_rules() {
        let pki = Pki::new();
        let a = pki.anchors(false);
        let id = |s: &str| uri(&format!("{ID_URI_PREFIX}{s}"));
        let check = |sans: Vec<rcgen::SanType>, kind| {
            let chain = pki.chain(&p256(), Leaf::new(sans));
            verify_chain(&chain, kind, &a, now()).unwrap_err()
        };

        assert_eq!(
            check(vec![id("1"), id("2")], Kind::Device),
            Reject::MissingIdentity
        );
        assert_eq!(
            check(vec![id("1"), uri("urn:rustdesk-zt:other:x")], Kind::Device),
            Reject::MissingIdentity
        );
        assert_eq!(
            check(vec![id("1"), email("a@b.c")], Kind::Device),
            Reject::WrongKind
        );
        assert_eq!(check(vec![], Kind::Device), Reject::MissingIdentity);
        assert_eq!(check(vec![id("")], Kind::Device), Reject::MissingIdentity);
        assert_eq!(
            check(vec![id("a b")], Kind::Device),
            Reject::MissingIdentity
        );
        assert_eq!(
            check(vec![id("a/b")], Kind::Device),
            Reject::MissingIdentity
        );

        assert_eq!(
            check(vec![email("a@b.c"), id("1")], Kind::Operator),
            Reject::WrongKind
        );
        assert_eq!(
            check(vec![email("a@b.c"), email("d@e.f")], Kind::Operator),
            Reject::MissingIdentity
        );
        assert_eq!(check(vec![], Kind::Operator), Reject::MissingIdentity);

        // A leaf of one kind presented as the other.
        let device = device_chain(&pki);
        assert_eq!(
            verify_chain(&device, Kind::Operator, &a, now()),
            Err(Reject::WrongKind)
        );
        let operator = pki.chain(&p256(), Leaf::operator("a@b.c", None));
        assert_eq!(
            verify_chain(&operator, Kind::Device, &a, now()),
            Err(Reject::WrongKind)
        );
    }

    #[test]
    fn malformed_groups() {
        let pki = Pki::new();
        let a = pki.anchors(false);
        let utf8 = |s: &str| der_utf8(s);
        let cases: Vec<Vec<u8>> = vec![
            utf8("not json"),
            utf8(r#"{"a":1}"#),
            utf8("[1,2]"),
            utf8(r#"["a",null]"#),
            // PrintableString instead of UTF8String.
            vec![0x13, 0x02, b'[', b']'],
            // UTF8String followed by trailing bytes.
            [utf8("[]"), vec![0x00]].concat(),
            Vec::new(),
        ];
        for content in cases {
            let leaf = Leaf::operator("a@b.c", None).with_ext(ext(ARC_GROUPS, content, false));
            let chain = pki.chain(&p256(), leaf);
            assert_eq!(
                verify_chain(&chain, Kind::Operator, &a, now()),
                Err(Reject::BadGroups)
            );
        }
        let empty = Leaf::operator("a@b.c", Some("[]"));
        let chain = pki.chain(&p256(), empty);
        assert!(verify_chain(&chain, Kind::Operator, &a, now())
            .unwrap()
            .groups
            .is_empty());
    }

    #[test]
    fn lab_extension() {
        let pki = Pki::new();
        let lab = || Leaf::device("1").with_ext(ext(ARC_LAB, vec![0x05, 0x00], false));
        let chain = pki.chain(&p256(), lab());
        assert_eq!(
            verify_chain(&chain, Kind::Device, &pki.anchors(false), now()),
            Err(Reject::LabCertificate)
        );
        let c = verify_chain(&chain, Kind::Device, &pki.anchors(true), now()).unwrap();
        assert!(c.lab);

        let bad = Leaf::device("1").with_ext(ext(ARC_LAB, vec![0x01], false));
        let chain = pki.chain(&p256(), bad);
        assert_eq!(
            verify_chain(&chain, Kind::Device, &pki.anchors(true), now()),
            Err(Reject::Malformed)
        );
    }

    #[test]
    fn validity_is_reported_not_enforced() {
        let pki = Pki::new();
        let a = pki.anchors(false);
        let chain = device_chain(&pki);
        let nb = super::test_support::leaf_not_before();
        let na = super::test_support::leaf_not_after();
        let dates_ok = |t: i64| verify_chain(&chain, Kind::Device, &a, t).unwrap().dates_ok;

        assert!(dates_ok(nb + 1));
        assert!(dates_ok(nb - SKEW_SECS));
        assert!(dates_ok(na + SKEW_SECS));
        assert!(!dates_ok(nb - SKEW_SECS - 1));
        assert!(!dates_ok(na + SKEW_SECS + 1));
        assert!(!dates_ok(0));
        assert!(!dates_ok(i64::MAX));
    }

    #[test]
    fn rsa_leaf_is_accepted() {
        let pki = Pki::new();
        let chain = pki.chain(&rsa_key(), Leaf::device("1"));
        assert!(verify_chain(&chain, Kind::Device, &pki.anchors(false), now()).is_ok());
    }
}
