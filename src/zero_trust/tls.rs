//! Mutual TLS 1.3 to hbbs and hbbr with the Device certificate (docs/adr/0008,
//! docs/zt/contracts.md §7). Replaces `socket_client::connect_tcp` at every chokepoint that
//! reaches either server; the result is an ordinary `Stream::Tcp`.

use std::{
    net::IpAddr,
    sync::{Arc, Mutex},
    time::{Duration, SystemTime},
};

use hbb_common::{
    allow_err,
    anyhow::anyhow,
    bail,
    config::{use_ws, Config},
    lazy_static::lazy_static,
    log,
    tcp::FramedStream,
    tokio::{
        self,
        net::{lookup_host, TcpStream},
    },
    ResultType, Stream,
};
use tokio_rustls::{
    rustls::{pki_types::ServerName, ClientConfig},
    TlsConnector,
};
use zt::{
    cert::{verify_chain, Kind},
    tls::{self, RemoteSigner, SigAlg},
};

use super::{
    anchors,
    keys::{self, KeyAlg, KeyRole, ZtKey},
    material, now_unix, MSG_NOT_ENROLLED,
};

pub const MSG_DIRECT_REFUSED: &str = "Zero trust connects through the relay only, enter the ID";
pub const MSG_NO_PROXY: &str = "Zero trust does not support a proxy";
pub const MSG_NO_WEBSOCKET: &str = "Zero trust does not support WebSocket";

#[derive(Clone, PartialEq, Eq)]
struct Stamp {
    modified: Option<SystemTime>,
    len: u64,
}

struct Loaded {
    stamp: Stamp,
    config: Arc<ClientConfig>,
}

lazy_static! {
    static ref LOADED: Mutex<Option<Loaded>> = Mutex::new(None);
}

struct KeySigner(Box<dyn ZtKey>);

impl std::fmt::Debug for KeySigner {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("KeySigner")
    }
}

impl RemoteSigner for KeySigner {
    fn alg(&self) -> SigAlg {
        match self.0.alg() {
            KeyAlg::EcdsaP256Sha256 => SigAlg::EcdsaP256Sha256,
            KeyAlg::RsaPkcs1Sha256 => SigAlg::RsaPkcs1Sha256,
        }
    }

    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, String> {
        self.0.sign(message).map_err(|e| e.to_string())
    }
}

fn is_fresh(loaded: &Stamp, on_disk: &Stamp) -> bool {
    loaded == on_disk
}

fn stamp() -> ResultType<Option<Stamp>> {
    match std::fs::metadata(material::path(material::DEVICE_CHAIN)) {
        Ok(m) => Ok(Some(Stamp {
            modified: m.modified().ok(),
            len: m.len(),
        })),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e.into()),
    }
}

// Blocking: reads files and may ask the privileged process for the Device key. The cached
// config is reused until the chain file changes, which is how a renewal is picked up; the key
// is opened again then too, in case it was replaced.
fn client_config() -> ResultType<Arc<ClientConfig>> {
    let on_disk = stamp()?.ok_or_else(|| anyhow!(MSG_NOT_ENROLLED))?;
    if let Some(l) = LOADED.lock().unwrap().as_ref() {
        if is_fresh(&l.stamp, &on_disk) {
            return Ok(l.config.clone());
        }
    }
    let chain = material::read_chain(material::DEVICE_CHAIN)?
        .ok_or_else(|| anyhow!(MSG_NOT_ENROLLED))?;
    let key = keys::open(KeyRole::Device)?.ok_or_else(|| anyhow!(MSG_NOT_ENROLLED))?;
    // Dates are the server's call: an expired chain fails there, and a renewal replaces it.
    let certified = verify_chain(&chain, Kind::Device, &anchors::cert_anchors(), now_unix())
        .map_err(|e| anyhow!("The Device certificate is not valid: {e}"))?;
    if certified.spki != key.spki() {
        bail!("The Device certificate does not belong to the Device key");
    }
    let config = Arc::new(
        tls::client_config(
            chain,
            Arc::new(KeySigner(key)),
            anchors::ROOT_FINGERPRINT,
        )
        .map_err(|e| anyhow!("{e}"))?,
    );
    *LOADED.lock().unwrap() = Some(Loaded {
        stamp: on_disk,
        config: config.clone(),
    });
    Ok(config)
}

/// Drop-in for `socket_client::connect_tcp` towards hbbs and hbbr: dials `target` (`host:port`)
/// and runs TLS 1.3 with the Device certificate, pinned to the built-in root.
pub async fn connect_tcp<T: std::fmt::Display>(target: T, ms_timeout: u64) -> ResultType<Stream> {
    let target = target.to_string();
    if use_ws() {
        bail!(MSG_NO_WEBSOCKET);
    }
    if Config::get_socks().is_some() {
        bail!(MSG_NO_PROXY);
    }
    let config = tokio::task::spawn_blocking(client_config).await??;
    connect_with(config, &target, ms_timeout).await
}

async fn connect_with(
    config: Arc<ClientConfig>,
    target: &str,
    ms_timeout: u64,
) -> ResultType<Stream> {
    let name = server_name(target)?;
    match tokio::time::timeout(
        Duration::from_millis(ms_timeout),
        dial(config, target, name),
    )
    .await
    {
        Ok(result) => result,
        Err(_) => bail!("Timed out connecting to {target}"),
    }
}

async fn dial(
    config: Arc<ClientConfig>,
    target: &str,
    name: ServerName<'static>,
) -> ResultType<Stream> {
    let mut last = None;
    for addr in lookup_host(target).await? {
        match TcpStream::connect(addr).await {
            Ok(tcp) => {
                allow_err!(tcp.set_nodelay(true));
                // The framed stream must report the real socket, `kx` keys on it.
                let local = tcp.local_addr()?;
                let tls = TlsConnector::from(config)
                    .connect(name, tcp)
                    .await
                    .map_err(|e| anyhow!("TLS connection to {target} failed: {e}"))?;
                return Ok(Stream::Tcp(FramedStream::from(tls, local)));
            }
            Err(e) => last = Some(e),
        }
    }
    match last {
        Some(e) => Err(anyhow!("Failed to connect to {target}: {e}")),
        None => bail!("Failed to look up {target}"),
    }
}

fn host_of(target: &str) -> &str {
    if let Some((host, _)) = target
        .strip_prefix('[')
        .and_then(|rest| rest.split_once(']'))
    {
        return host;
    }
    match target.rsplit_once(':') {
        Some((host, port))
            if !host.contains(':') && !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit()) =>
        {
            host
        }
        _ => target,
    }
}

/// The name the server certificate must match: the host as dialled, IP or DNS.
fn server_name(target: &str) -> ResultType<ServerName<'static>> {
    let host = host_of(target);
    if let Ok(ip) = host.parse::<IpAddr>() {
        return Ok(ServerName::IpAddress(ip.into()));
    }
    ServerName::try_from(host.to_owned()).map_err(|e| anyhow!("Invalid server name {host}: {e}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_server_name_is_the_host_as_dialled() {
        let ip = |s: &str| ServerName::IpAddress(s.parse::<IpAddr>().unwrap().into());
        let dns = |s: &str| ServerName::try_from(s.to_owned()).unwrap();
        assert_eq!(server_name("192.168.0.214:21116").unwrap(), ip("192.168.0.214"));
        assert_eq!(server_name("[::1]:21117").unwrap(), ip("::1"));
        assert_eq!(server_name("::1").unwrap(), ip("::1"));
        assert_eq!(server_name("hbbs.example.com:21116").unwrap(), dns("hbbs.example.com"));
        assert_eq!(server_name("hbbs.example.com").unwrap(), dns("hbbs.example.com"));
        assert!(server_name("bad host:21116").is_err());
    }

    #[test]
    fn a_chain_is_reloaded_when_the_file_changes() {
        let stamp = |len| Stamp {
            modified: None,
            len,
        };
        assert!(is_fresh(&stamp(1), &stamp(1)));
        assert!(!is_fresh(&stamp(1), &stamp(2)));
        let later = Stamp {
            modified: Some(SystemTime::UNIX_EPOCH + Duration::from_secs(1)),
            len: 1,
        };
        assert!(!is_fresh(&stamp(1), &later));
    }
}

#[cfg(all(test, feature = "zero-trust"))]
mod handshake_tests {
    use hbb_common::tokio::net::TcpListener;
    use rcgen::{
        BasicConstraints, Certificate, CertificateParams, DistinguishedName, DnType,
        ExtendedKeyUsagePurpose, IsCa, KeyPair, KeyUsagePurpose, SanType,
    };
    use ring::{
        rand::SystemRandom,
        signature::{EcdsaKeyPair, ECDSA_P256_SHA256_ASN1_SIGNING},
    };
    use tokio_rustls::TlsAcceptor;

    use super::*;

    #[derive(Debug)]
    struct SoftSigner(EcdsaKeyPair);

    impl RemoteSigner for SoftSigner {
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

    fn params(cn: &str, is_ca: IsCa) -> CertificateParams {
        let mut p = CertificateParams::new(Vec::new()).unwrap();
        let mut dn = DistinguishedName::new();
        dn.push(DnType::CommonName, cn);
        p.distinguished_name = dn;
        p.is_ca = is_ca;
        p
    }


    struct Pki {
        root: Certificate,
        inter: Certificate,
        inter_key: KeyPair,
    }

    impl Pki {
        fn new() -> Self {
            let root_key = KeyPair::generate().unwrap();
            let mut p = params("root", IsCa::Ca(BasicConstraints::Unconstrained));
            p.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
            let root = p.self_signed(&root_key).unwrap();
            let inter_key = KeyPair::generate().unwrap();
            let mut p = params("intermediate", IsCa::Ca(BasicConstraints::Unconstrained));
            p.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
            let inter = p.signed_by(&inter_key, &root, &root_key).unwrap();
            Pki {
                root,
                inter,
                inter_key,
            }
        }

        fn anchors(&self) -> zt::cert::Anchors {
            let digest = ring::digest::digest(&ring::digest::SHA256, self.root.der());
            let mut root_fingerprint = [0u8; 32];
            root_fingerprint.copy_from_slice(digest.as_ref());
            zt::cert::Anchors {
                root_fingerprint,
                accept_lab: false,
            }
        }

        fn chain(
            &self,
            key: &KeyPair,
            san: SanType,
            eku: ExtendedKeyUsagePurpose,
        ) -> Vec<Vec<u8>> {
            let mut p = params("leaf", IsCa::NoCa);
            p.subject_alt_names = vec![san];
            p.key_usages = vec![KeyUsagePurpose::DigitalSignature];
            p.extended_key_usages = vec![eku];
            let leaf = p.signed_by(key, &self.inter, &self.inter_key).unwrap();
            vec![
                leaf.der().to_vec(),
                self.inter.der().to_vec(),
                self.root.der().to_vec(),
            ]
        }
    }

    #[tokio::test]
    async fn the_server_sees_the_device_and_the_stream_reports_the_real_socket() {
        let pki = Pki::new();

        let server_key = KeyPair::generate().unwrap();
        let server_chain = pki.chain(
            &server_key,
            SanType::IpAddress("127.0.0.1".parse().unwrap()),
            ExtendedKeyUsagePurpose::ServerAuth,
        );
        let server_config = tls::server_config(
            server_chain,
            server_key.serialize_der(),
            pki.anchors(),
            true,
        )
        .unwrap();

        let device_key = KeyPair::generate().unwrap();
        let device_chain = pki.chain(
            &device_key,
            SanType::URI(
                format!("{}123456789", zt::cert::ID_URI_PREFIX)
                    .as_str()
                    .try_into()
                    .unwrap(),
            ),
            ExtendedKeyUsagePurpose::ClientAuth,
        );
        let pair = EcdsaKeyPair::from_pkcs8(
            &ECDSA_P256_SHA256_ASN1_SIGNING,
            &device_key.serialize_der(),
            &SystemRandom::new(),
        )
        .unwrap();
        let client_config = tls::client_config(
            device_chain,
            Arc::new(SoftSigner(pair)),
            pki.anchors().root_fingerprint,
        )
        .unwrap();

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target = listener.local_addr().unwrap().to_string();
        let acceptor = TlsAcceptor::from(Arc::new(server_config));
        let anchors = pki.anchors();
        let server = tokio::spawn(async move {
            let (tcp, peer) = listener.accept().await.unwrap();
            let tls = acceptor.accept(tcp).await.unwrap();
            let device = {
                let certs = tls.get_ref().1.peer_certificates().unwrap();
                tls::peer_device(certs, &anchors, now_unix()).unwrap()
            };
            let mut framed = FramedStream::from(tls, peer);
            let received = framed.next_timeout(5_000).await.unwrap().unwrap();
            (peer, device.rustdesk_id, received)
        });

        let mut stream = connect_with(Arc::new(client_config), &target, 5_000)
            .await
            .unwrap();
        let local = stream.local_addr();
        stream.send_raw(b"ping".to_vec()).await.unwrap();

        let (peer, id, received) = server.await.unwrap();
        assert_eq!(local, peer);
        assert_eq!(id.as_deref(), Some("123456789"));
        assert_eq!(&received[..], b"ping");
    }
}
