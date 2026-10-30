//! TLS 1.3 configs that pin the step-ca root and authenticate Devices (ADR-0008).
//! Shared by the client, the Policy API and hbbs/hbbr. Frozen in `DESIGN.md` § tls.

use std::sync::Arc;

use rustls::{
    client::{
        danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier},
        ResolvesClientCert, Resumption, WebPkiServerVerifier,
    },
    crypto::{ring as ring_provider, CryptoProvider},
    pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName, UnixTime},
    server::{
        danger::{ClientCertVerified, ClientCertVerifier},
        ClientHello, NoServerSessionStorage, ResolvesServerCert,
    },
    sign::{CertifiedKey, Signer, SigningKey},
    version, CertificateError, ClientConfig, ConfigBuilder, DigitallySignedStruct,
    DistinguishedName, Error, RootCertStore, ServerConfig, SignatureAlgorithm, SignatureScheme,
};

use crate::{
    cert::{verify_chain, Anchors, Certified, Kind, Reject},
    Fingerprint,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SigAlg {
    EcdsaP256Sha256,
    RsaPkcs1Sha256,
}

/// A private key that never leaves its store (TPM, Secure Enclave, or another process).
pub trait RemoteSigner: Send + Sync + std::fmt::Debug {
    fn alg(&self) -> SigAlg;
    /// Signs `message`, hashing it with SHA-256 itself. ECDSA signatures are DER.
    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, String>;
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TlsError {
    BadChain,
    BadKey,
    Rustls(String),
}

impl std::fmt::Display for TlsError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            TlsError::BadChain => f.write_str("bad_certificate_chain"),
            TlsError::BadKey => f.write_str("bad_private_key"),
            TlsError::Rustls(e) => write!(f, "rustls: {e}"),
        }
    }
}

impl std::error::Error for TlsError {}

fn provider() -> Arc<CryptoProvider> {
    Arc::new(ring_provider::default_provider())
}

fn rustls_err(e: Error) -> TlsError {
    TlsError::Rustls(e.to_string())
}

/// Accepts a server chain only if it ends in the pinned root; webpki then checks everything
/// else with that root as its sole trust anchor.
#[derive(Debug)]
struct PinnedRootVerifier {
    root_fingerprint: Fingerprint,
    provider: Arc<CryptoProvider>,
}

impl ServerCertVerifier for PinnedRootVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, Error> {
        let (root, intermediates) = intermediates
            .split_last()
            .ok_or_else(|| Error::General("zt: server chain has no root".into()))?;
        if ring::digest::digest(&ring::digest::SHA256, root.as_ref()).as_ref()
            != self.root_fingerprint
        {
            return Err(Error::InvalidCertificate(CertificateError::UnknownIssuer));
        }
        let mut roots = RootCertStore::empty();
        roots.add(root.clone())?;
        let inner =
            WebPkiServerVerifier::builder_with_provider(Arc::new(roots), self.provider.clone())
                .build()
                .map_err(|e| Error::General(format!("zt: {e}")))?;
        inner.verify_server_cert(end_entity, intermediates, server_name, &[], now)
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

/// A `SigningKey` over a key held elsewhere. Only P-256 ECDSA can sign TLS 1.3
/// CertificateVerify: TLS 1.3 forbids PKCS#1 v1.5 there, so an RSA signer offers no scheme and
/// no client certificate is sent.
#[derive(Debug)]
struct RemoteKey(Arc<dyn RemoteSigner>);

impl SigningKey for RemoteKey {
    fn choose_scheme(&self, offered: &[SignatureScheme]) -> Option<Box<dyn Signer>> {
        match self.0.alg() {
            SigAlg::EcdsaP256Sha256
                if offered.contains(&SignatureScheme::ECDSA_NISTP256_SHA256) =>
            {
                Some(Box::new(RemoteSign(self.0.clone())))
            }
            _ => None,
        }
    }

    fn algorithm(&self) -> SignatureAlgorithm {
        match self.0.alg() {
            SigAlg::EcdsaP256Sha256 => SignatureAlgorithm::ECDSA,
            SigAlg::RsaPkcs1Sha256 => SignatureAlgorithm::RSA,
        }
    }
}

#[derive(Debug)]
struct RemoteSign(Arc<dyn RemoteSigner>);

impl Signer for RemoteSign {
    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, Error> {
        self.0
            .sign(message)
            .map_err(|e| Error::General(format!("zt: signer: {e}")))
    }

    fn scheme(&self) -> SignatureScheme {
        SignatureScheme::ECDSA_NISTP256_SHA256
    }
}

#[derive(Debug)]
struct DeviceCert(Arc<CertifiedKey>);

impl ResolvesClientCert for DeviceCert {
    fn resolve(
        &self,
        _root_hint_subjects: &[&[u8]],
        sigschemes: &[SignatureScheme],
    ) -> Option<Arc<CertifiedKey>> {
        self.0.key.choose_scheme(sigschemes).map(|_| self.0.clone())
    }

    fn has_certs(&self) -> bool {
        true
    }
}

fn client_builder(
    root_fingerprint: Fingerprint,
) -> Result<ConfigBuilder<ClientConfig, rustls::client::WantsClientCert>, TlsError> {
    let provider = provider();
    Ok(ClientConfig::builder_with_provider(provider.clone())
        .with_protocol_versions(&[&version::TLS13])
        .map_err(rustls_err)?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(PinnedRootVerifier {
            root_fingerprint,
            provider,
        })))
}

/// Client side: authenticates with the Device certificate `chain` (leaf first, root last),
/// whose key is `signer`. The server must present a chain ending in the root pinned by
/// `root_fingerprint`, with serverAuth and a SAN matching the dialled name or IP.
pub fn client_config(
    chain: Vec<Vec<u8>>,
    signer: Arc<dyn RemoteSigner>,
    root_fingerprint: Fingerprint,
) -> Result<ClientConfig, TlsError> {
    if chain.is_empty() {
        return Err(TlsError::BadChain);
    }
    let chain = chain.into_iter().map(CertificateDer::from).collect();
    let key = CertifiedKey::new(chain, Arc::new(RemoteKey(signer)));
    let mut config = client_builder(root_fingerprint)?
        .with_client_cert_resolver(Arc::new(DeviceCert(Arc::new(key))));
    config.resumption = Resumption::disabled();
    Ok(config)
}

/// Client side without a client certificate (Device registration before approval).
pub fn client_config_anonymous(root_fingerprint: Fingerprint) -> Result<ClientConfig, TlsError> {
    let mut config = client_builder(root_fingerprint)?.with_no_client_auth();
    config.resumption = Resumption::disabled();
    Ok(config)
}

#[derive(Debug)]
struct DeviceVerifier {
    anchors: Anchors,
    require_device: bool,
    provider: Arc<CryptoProvider>,
}

impl ClientCertVerifier for DeviceVerifier {
    fn offer_client_auth(&self) -> bool {
        true
    }

    fn client_auth_mandatory(&self) -> bool {
        self.require_device
    }

    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        &[]
    }

    fn verify_client_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        now: UnixTime,
    ) -> Result<ClientCertVerified, Error> {
        let chain: Vec<Vec<u8>> = std::iter::once(end_entity)
            .chain(intermediates)
            .map(|c| c.as_ref().to_vec())
            .collect();
        let now = i64::try_from(now.as_secs())
            .map_err(|_| Error::General("zt: clock out of range".into()))?;
        let device = verify_chain(&chain, Kind::Device, &self.anchors, now)
            .map_err(|r| Error::General(format!("zt: client certificate: {}", r.code())))?;
        if !device.dates_ok {
            return Err(Error::InvalidCertificate(CertificateError::Expired));
        }
        Ok(ClientCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

#[derive(Debug)]
struct ServerCert(Arc<CertifiedKey>);

impl ResolvesServerCert for ServerCert {
    fn resolve(&self, _client_hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        Some(self.0.clone())
    }
}

/// Server side. `key_pkcs8` is the server's own software key. With `require_device`, a client
/// must present a chain that `cert::verify_chain(.., Kind::Device, ..)` accepts with
/// `dates_ok`; without it, a client certificate is optional but verified the same way if sent.
pub fn server_config(
    chain: Vec<Vec<u8>>,
    key_pkcs8: Vec<u8>,
    anchors: Anchors,
    require_device: bool,
) -> Result<ServerConfig, TlsError> {
    if chain.is_empty() {
        return Err(TlsError::BadChain);
    }
    let chain: Vec<CertificateDer<'static>> = chain.into_iter().map(CertificateDer::from).collect();
    let key = ring_provider::sign::any_supported_type(&PrivateKeyDer::Pkcs8(
        PrivatePkcs8KeyDer::from(key_pkcs8),
    ))
    .map_err(|_| TlsError::BadKey)?;
    let certified = CertifiedKey::new(chain, key);
    certified.keys_match().map_err(|_| TlsError::BadKey)?;

    let provider = provider();
    let verifier = DeviceVerifier {
        anchors,
        require_device,
        provider: provider.clone(),
    };
    let mut config = ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&version::TLS13])
        .map_err(rustls_err)?
        .with_client_cert_verifier(Arc::new(verifier))
        .with_cert_resolver(Arc::new(ServerCert(Arc::new(certified))));
    config.send_tls13_tickets = 0;
    config.session_storage = Arc::new(NoServerSessionStorage {});
    Ok(config)
}

/// After the handshake: the Device the peer authenticated as, from `peer_certificates()`.
pub fn peer_device(
    certs: &[CertificateDer<'_>],
    anchors: &Anchors,
    now_unix: i64,
) -> Result<Certified, Reject> {
    if certs.is_empty() {
        return Err(Reject::EmptyChain);
    }
    let chain: Vec<Vec<u8>> = certs.iter().map(|c| c.as_ref().to_vec()).collect();
    verify_chain(&chain, Kind::Device, anchors, now_unix)
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use rcgen::{ExtendedKeyUsagePurpose, KeyPair, SanType};
    use ring::{
        rand::SystemRandom,
        signature::{EcdsaKeyPair, ECDSA_P256_SHA256_ASN1_SIGNING},
    };
    use rustls::{
        time_provider::TimeProvider, ClientConnection, ProtocolVersion, ServerConnection,
    };

    use super::*;
    use crate::{
        cert::test_support::{now, Leaf, Pki},
        spki_fingerprint,
    };

    const NAME: &str = "zt.test";

    #[derive(Debug)]
    struct Clock(u64);

    impl TimeProvider for Clock {
        fn current_time(&self) -> Option<UnixTime> {
            Some(UnixTime::since_unix_epoch(Duration::from_secs(self.0)))
        }
    }

    #[derive(Debug)]
    struct RingSigner(EcdsaKeyPair);

    impl RemoteSigner for RingSigner {
        fn alg(&self) -> SigAlg {
            SigAlg::EcdsaP256Sha256
        }

        fn sign(&self, message: &[u8]) -> Result<Vec<u8>, String> {
            self.0
                .sign(&SystemRandom::new(), message)
                .map(|s| s.as_ref().to_vec())
                .map_err(|e| e.to_string())
        }
    }

    #[derive(Debug)]
    struct RsaStub;

    impl RemoteSigner for RsaStub {
        fn alg(&self) -> SigAlg {
            SigAlg::RsaPkcs1Sha256
        }

        fn sign(&self, _message: &[u8]) -> Result<Vec<u8>, String> {
            Err("unused".into())
        }
    }

    fn signer(key: &KeyPair) -> Arc<dyn RemoteSigner> {
        let rng = SystemRandom::new();
        let pair =
            EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &key.serialize_der(), &rng)
                .unwrap();
        Arc::new(RingSigner(pair))
    }

    fn server_chain(
        pki: &Pki,
        ekus: Vec<ExtendedKeyUsagePurpose>,
        dns: &str,
    ) -> (Vec<Vec<u8>>, Vec<u8>) {
        let key = KeyPair::generate().unwrap();
        let mut leaf = Leaf::new(vec![SanType::DnsName(dns.try_into().unwrap())]);
        leaf.ekus = ekus;
        (pki.chain(&key, leaf), key.serialize_der())
    }

    fn good_server(pki: &Pki) -> (Vec<Vec<u8>>, Vec<u8>) {
        server_chain(pki, vec![ExtendedKeyUsagePurpose::ServerAuth], NAME)
    }

    type Client = (Vec<Vec<u8>>, Arc<dyn RemoteSigner>);

    fn device(pki: &Pki, leaf: Leaf) -> Client {
        let key = KeyPair::generate().unwrap();
        (pki.chain(&key, leaf), signer(&key))
    }

    fn fp(pki: &Pki) -> Fingerprint {
        pki.anchors(false).root_fingerprint
    }

    struct Run {
        result: Result<(), String>,
        client: ClientConnection,
        server: ServerConnection,
    }

    fn handshake(
        mut client_cfg: ClientConfig,
        mut server_cfg: ServerConfig,
        name: &str,
        server_now: u64,
    ) -> Run {
        client_cfg.time_provider = Arc::new(Clock(now() as u64));
        server_cfg.time_provider = Arc::new(Clock(server_now));
        let mut client = ClientConnection::new(
            Arc::new(client_cfg),
            ServerName::try_from(name.to_string()).unwrap(),
        )
        .unwrap();
        let mut server = ServerConnection::new(Arc::new(server_cfg)).unwrap();
        let result = pump(&mut client, &mut server);
        Run {
            result,
            client,
            server,
        }
    }

    fn pump(client: &mut ClientConnection, server: &mut ServerConnection) -> Result<(), String> {
        for _ in 0..16 {
            if !client.is_handshaking() && !server.is_handshaking() {
                return Ok(());
            }
            let mut buf = Vec::new();
            client.write_tls(&mut buf).map_err(|e| e.to_string())?;
            if !buf.is_empty() {
                server.read_tls(&mut &buf[..]).map_err(|e| e.to_string())?;
                server.process_new_packets().map_err(|e| e.to_string())?;
            }
            let mut buf = Vec::new();
            server.write_tls(&mut buf).map_err(|e| e.to_string())?;
            if !buf.is_empty() {
                client.read_tls(&mut &buf[..]).map_err(|e| e.to_string())?;
                client.process_new_packets().map_err(|e| e.to_string())?;
            }
        }
        Err("handshake did not finish".into())
    }

    fn run(
        pki: &Pki,
        server: (Vec<Vec<u8>>, Vec<u8>),
        client: Option<Client>,
        require_device: bool,
    ) -> Run {
        let client_cfg = match client {
            Some((chain, signer)) => client_config(chain, signer, fp(pki)).unwrap(),
            None => client_config_anonymous(fp(pki)).unwrap(),
        };
        let server_cfg =
            server_config(server.0, server.1, pki.anchors(false), require_device).unwrap();
        handshake(client_cfg, server_cfg, NAME, now() as u64)
    }

    fn err_of(run: &Run) -> &str {
        run.result.as_ref().expect_err("handshake must fail")
    }

    #[test]
    fn mtls_handshake_identifies_the_device() {
        let pki = Pki::new();
        let dev = device(&pki, Leaf::device("123456789"));
        let leaf_der = dev.0[0].clone();
        let r = run(&pki, good_server(&pki), Some(dev), true);
        r.result.as_ref().unwrap();

        let certs = r.server.peer_certificates().expect("client sent a chain");
        let who = peer_device(certs, &pki.anchors(false), now()).unwrap();
        assert_eq!(who.rustdesk_id.as_deref(), Some("123456789"));
        let spki = x509_parser::parse_x509_certificate(&leaf_der)
            .unwrap()
            .1
            .public_key()
            .raw
            .to_vec();
        assert_eq!(who.fingerprint, spki_fingerprint(&spki));
    }

    #[test]
    fn only_tls13_is_negotiated() {
        let pki = Pki::new();
        let r = run(
            &pki,
            good_server(&pki),
            Some(device(&pki, Leaf::device("1"))),
            true,
        );
        r.result.as_ref().unwrap();
        assert_eq!(r.client.protocol_version(), Some(ProtocolVersion::TLSv1_3));
        assert_eq!(r.server.protocol_version(), Some(ProtocolVersion::TLSv1_3));
    }

    #[test]
    fn server_under_another_root_is_refused() {
        let pki = Pki::new();
        let other = Pki::new();
        let r = run(
            &pki,
            good_server(&other),
            Some(device(&pki, Leaf::device("1"))),
            true,
        );
        assert!(err_of(&r).contains("UnknownIssuer"), "{:?}", r.result);
    }

    #[test]
    fn server_chain_without_the_root_is_refused() {
        let pki = Pki::new();
        let (mut chain, key) = good_server(&pki);
        chain.pop();
        let r = run(
            &pki,
            (chain, key),
            Some(device(&pki, Leaf::device("1"))),
            true,
        );
        r.result.expect_err("chain must carry the pinned root");
    }

    #[test]
    fn server_leaf_without_server_auth_is_refused() {
        let pki = Pki::new();
        let server = server_chain(&pki, vec![ExtendedKeyUsagePurpose::ClientAuth], NAME);
        let r = run(&pki, server, Some(device(&pki, Leaf::device("1"))), true);
        assert!(
            err_of(&r).contains("server authentication"),
            "{:?}",
            r.result
        );
    }

    #[test]
    fn server_name_mismatch_is_refused() {
        let pki = Pki::new();
        let client_cfg = client_config_anonymous(fp(&pki)).unwrap();
        let (chain, key) = good_server(&pki);
        let server_cfg = server_config(chain, key, pki.anchors(false), false).unwrap();
        let r = handshake(client_cfg, server_cfg, "other.test", now() as u64);
        assert!(err_of(&r).contains("not valid for name"), "{:?}", r.result);
    }

    #[test]
    fn required_device_without_a_certificate_is_refused() {
        let pki = Pki::new();
        let r = run(&pki, good_server(&pki), None, true);
        r.result.expect_err("anonymous client must be refused");
    }

    #[test]
    fn client_certificate_from_an_untrusted_root_is_refused() {
        let pki = Pki::new();
        let other = Pki::new();
        let r = run(
            &pki,
            good_server(&pki),
            Some(device(&other, Leaf::device("1"))),
            true,
        );
        assert!(err_of(&r).contains("client certificate"), "{:?}", r.result);
    }

    #[test]
    fn operator_certificate_is_not_a_device() {
        let pki = Pki::new();
        let operator = device(&pki, Leaf::operator("ann@example.test", None));
        let r = run(&pki, good_server(&pki), Some(operator), true);
        assert!(err_of(&r).contains("client certificate"), "{:?}", r.result);
    }

    #[test]
    fn expired_client_certificate_is_refused() {
        let pki = Pki::new();
        let dev = device(&pki, Leaf::device("1"));
        let client_cfg = client_config(dev.0, dev.1, fp(&pki)).unwrap();
        let (chain, key) = good_server(&pki);
        let server_cfg = server_config(chain, key, pki.anchors(false), true).unwrap();
        let later = now() as u64 + 3 * 24 * 3600;
        let r = handshake(client_cfg, server_cfg, NAME, later);
        assert!(err_of(&r).contains("Expired"), "{:?}", r.result);
    }

    #[test]
    fn optional_client_auth_admits_an_anonymous_client() {
        let pki = Pki::new();
        let r = run(&pki, good_server(&pki), None, false);
        r.result.as_ref().unwrap();
        assert!(r.server.peer_certificates().is_none());
    }

    #[test]
    fn optional_client_auth_still_verifies_a_presented_certificate() {
        let pki = Pki::new();
        let other = Pki::new();
        let r = run(
            &pki,
            good_server(&pki),
            Some(device(&other, Leaf::device("1"))),
            false,
        );
        r.result.expect_err("a bad certificate must not be ignored");
    }

    #[test]
    fn rsa_signer_sends_no_certificate() {
        let pki = Pki::new();
        let dev = device(&pki, Leaf::device("1"));
        let client_cfg = client_config(dev.0, Arc::new(RsaStub), fp(&pki)).unwrap();
        let (chain, key) = good_server(&pki);
        let server_cfg = server_config(chain, key, pki.anchors(false), true).unwrap();
        let r = handshake(client_cfg, server_cfg, NAME, now() as u64);
        r.result.expect_err("RSA cannot authenticate under TLS 1.3");
    }

    #[test]
    fn empty_chains_and_bad_keys_are_rejected() {
        let pki = Pki::new();
        let (chain, key) = good_server(&pki);
        let anchors = pki.anchors(false);
        assert_eq!(
            server_config(Vec::new(), key.clone(), anchors.clone(), true).unwrap_err(),
            TlsError::BadChain
        );
        assert_eq!(
            server_config(chain.clone(), vec![1, 2, 3], anchors.clone(), true).unwrap_err(),
            TlsError::BadKey
        );
        let other_key = KeyPair::generate().unwrap().serialize_der();
        assert_eq!(
            server_config(chain, other_key, anchors.clone(), true).unwrap_err(),
            TlsError::BadKey
        );
        let dev = device(&pki, Leaf::device("1"));
        assert_eq!(
            client_config(Vec::new(), dev.1, fp(&pki)).unwrap_err(),
            TlsError::BadChain
        );
        assert_eq!(
            peer_device(&[], &anchors, now()).unwrap_err(),
            Reject::EmptyChain
        );
    }
}
