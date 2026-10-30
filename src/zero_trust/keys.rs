//! Key store abstraction (docs/zt/contracts.md §3). Backends live in `src/platform/zt_keys/`.

use crate::{ipc::Data, platform::zt_keys};
use hbb_common::{allow_err, anyhow::anyhow, bail, log, tokio, ResultType};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyRole {
    Device,
    Operator,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyAlg {
    EcdsaP256Sha256,
    RsaPkcs1Sha256,
}

pub trait ZtKey: Send + Sync {
    fn role(&self) -> KeyRole;
    fn alg(&self) -> KeyAlg;
    /// DER SubjectPublicKeyInfo.
    fn spki(&self) -> &[u8];
    /// Signs `message`; the implementation hashes it with SHA-256. ECDSA signatures are DER.
    /// Blocking: an Operator key shows the User presence prompt, so call it from `spawn_blocking`.
    fn sign(&self, message: &[u8]) -> ResultType<Vec<u8>>;
}

/// The Device key in a process that may not use it is reached through the process that may.
pub fn open(role: KeyRole) -> ResultType<Option<Box<dyn ZtKey>>> {
    if role == KeyRole::Device && !zt_keys::holds_device_key() {
        return DeviceKeyProxy::open();
    }
    zt_keys::open(role)
}

/// Refuses to create a key without TPM2 or a Secure Enclave, except in `zt-lab` builds.
pub fn create(role: KeyRole) -> ResultType<Box<dyn ZtKey>> {
    if role == KeyRole::Device && !zt_keys::holds_device_key() {
        bail!("the Device key can only be created by the privileged RustDesk process");
    }
    zt_keys::create(role)
}

const CONNECT_TIMEOUT_MS: u64 = 1_000;
const REPLY_TIMEOUT_MS: u64 = 10_000;
// A transcript is a few hundred bytes; this only bounds what a local peer can make us hash.
const MAX_SIGN_MESSAGE: usize = 64 * 1024;

struct DeviceKeyProxy {
    spki: Vec<u8>,
}

impl DeviceKeyProxy {
    fn open() -> ResultType<Option<Box<dyn ZtKey>>> {
        match request(Data::ZtDevicePublicKey(None))? {
            Data::ZtDevicePublicKey(Some(spki)) if !spki.is_empty() => {
                log::info!("using the Device key held by the privileged process");
                Ok(Some(Box::new(DeviceKeyProxy { spki })))
            }
            Data::ZtDevicePublicKey(_) => Ok(None),
            _ => bail!("unexpected reply to the Device public key request"),
        }
    }
}

impl ZtKey for DeviceKeyProxy {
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
        match request(Data::ZtSign {
            message: message.to_vec(),
        })? {
            Data::ZtSigned(Ok(signature)) => Ok(signature),
            Data::ZtSigned(Err(e)) => bail!("the privileged process refused to sign: {e}"),
            _ => bail!("unexpected reply to the sign request"),
        }
    }
}

// The key traits are synchronous, so the exchange runs on its own thread with its own runtime:
// callers may or may not be inside a Tokio runtime, and blocking one is not allowed.
pub(super) fn request(request: Data) -> ResultType<Data> {
    std::thread::Builder::new()
        .name("zt-key-ipc".to_owned())
        .spawn(move || {
            tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()?
                .block_on(exchange(request))
        })?
        .join()
        .map_err(|_| anyhow!("Device key IPC thread panicked"))?
}

#[cfg(not(any(windows, target_os = "macos")))]
async fn exchange(_request: Data) -> ResultType<Data> {
    bail!("no Device key service on this platform")
}

#[cfg(any(windows, target_os = "macos"))]
async fn exchange(request: Data) -> ResultType<Data> {
    #[cfg(windows)]
    let mut conn = crate::ipc::connect(CONNECT_TIMEOUT_MS, "").await?;
    // Requires the peer to be root, so a process listening on the socket path cannot pose as
    // the daemon.
    #[cfg(target_os = "macos")]
    let mut conn = crate::ipc::connect_trusted_device_service(CONNECT_TIMEOUT_MS).await?;
    conn.send(&request).await?;
    match conn.next_timeout(REPLY_TIMEOUT_MS).await? {
        Some(reply) => Ok(reply),
        None => bail!("the privileged process sent no reply"),
    }
}

/// Server side of the Device key proxy: signs, or reports the public key of, the Device key
/// only. No request can reach the Operator key.
pub async fn handle_ipc(stream: &mut crate::ipc::Connection, data: Data) {
    let reply = match data {
        Data::ZtSign { message } => Data::ZtSigned(
            sign_with_device_key(message)
                .await
                .map_err(|e| e.to_string()),
        ),
        Data::ZtDevicePublicKey(None) => {
            Data::ZtDevicePublicKey(match tokio::task::spawn_blocking(open_device_key).await {
                Ok(Ok(Some(key))) => Some(key.spki().to_vec()),
                _ => None,
            })
        }
        _ => return,
    };
    allow_err!(stream.send(&reply).await);
}

fn open_device_key() -> ResultType<Option<Box<dyn ZtKey>>> {
    if !zt_keys::holds_device_key() {
        bail!("this process does not hold the Device key");
    }
    zt_keys::open(KeyRole::Device)
}

async fn sign_with_device_key(message: Vec<u8>) -> ResultType<Vec<u8>> {
    if message.len() > MAX_SIGN_MESSAGE {
        bail!("message too large");
    }
    tokio::task::spawn_blocking(move || match open_device_key()? {
        Some(key) => key.sign(&message),
        None => bail!("no Device key"),
    })
    .await?
}
