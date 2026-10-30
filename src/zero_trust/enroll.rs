//! Device and Operator enrollment against the Policy API and step-ca (ADR-0003, 0004, 0006).
//!
//! RustDesk owns the keys and writes the CSRs; the `step` CLI only runs `step ca sign`.
//! Nothing here reads a trust anchor from config: URLs and the root come from `anchors`.
#![allow(dead_code)]

use std::{
    ffi::OsString,
    fs,
    path::{Path, PathBuf},
    process::{Command, Stdio},
    sync::Arc,
    time::{Duration, Instant},
};

use base::config::keys::OPTION_ZT_STEP_PATH;
use hbb_common::{
    base64::{engine::general_purpose::STANDARD, Engine},
    bail,
    config::Config,
    log,
    sha2::{Digest, Sha256},
    tokio::{self, time::sleep},
    tokio_util::sync::CancellationToken,
    ResultType,
};
use rcgen::{
    CertificateParams, DistinguishedName, DnType, Ia5String, KeyPair, RemoteKeyPair, SanType,
    SignatureAlgorithm, PKCS_ECDSA_P256_SHA256, PKCS_RSA_SHA256,
};
use serde_derive::{Deserialize, Serialize};
use zt::{
    cert::{verify_chain, Kind},
    fingerprint_hex, spki_fingerprint,
    tls::{self, RemoteSigner, SigAlg},
};

use super::{
    anchors,
    keys::{self, KeyAlg, KeyRole, ZtKey},
};

const REGISTER_PREFIX: &[u8] = b"rustdesk-zt-register-v1\0";
const TOKEN_PREFIX: &[u8] = b"rustdesk-zt-token-v1\0";
const APPROVAL_POLL: Duration = Duration::from_secs(15);
const HTTP_TIMEOUT: Duration = Duration::from_secs(30);
const DEVICE_STEP_TIMEOUT: Duration = Duration::from_secs(120);
const OPERATOR_STEP_TIMEOUT: Duration = Duration::from_secs(600);
const MIN_BACKOFF: Duration = Duration::from_secs(60);
const MAX_BACKOFF: Duration = Duration::from_secs(30 * 60);
const MAX_IDLE: Duration = Duration::from_secs(10 * 60);
const RENEW_LOG_INTERVAL: Duration = Duration::from_secs(30 * 60);

const DEVICE_FILE: &str = "device.crt";
const OPERATOR_FILE: &str = "operator.crt";
const ROOT_FILE: &str = "root.crt";
const REGISTRATION_FILE: &str = "device-registration.json";

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DeviceState {
    NotEnrolled,
    /// Registered and waiting for Helpdesk to compare `approval_code` and approve.
    Pending { approval_code: String },
    /// A Device certificate is on disk and chains to the pinned root. `not_after` is unix
    /// seconds; it may already be in the past.
    Enrolled { chain: Vec<Vec<u8>>, not_after: i64 },
}

fn zt_dir() -> PathBuf {
    Config::path("zt")
}

fn now_unix() -> i64 {
    hbb_common::chrono::Utc::now().timestamp()
}

// ---------------------------------------------------------------- pure helpers

/// First 20 hex digits of the fingerprint in groups of 4, e.g. `3f2a-91c0-77de-0b14-5e6a`.
pub fn approval_code(fp_hex: &str) -> String {
    let digits: Vec<char> = fp_hex.chars().take(20).collect();
    digits
        .chunks(4)
        .map(|c| c.iter().collect::<String>())
        .collect::<Vec<_>>()
        .join("-")
}

pub fn registration_message(rustdesk_id: &str, spki: &[u8]) -> Vec<u8> {
    let mut m = REGISTER_PREFIX.to_vec();
    m.extend_from_slice(rustdesk_id.as_bytes());
    m.push(0);
    m.extend_from_slice(spki);
    m
}

pub fn token_message(fp_hex: &str, nonce: &[u8]) -> Vec<u8> {
    let mut m = TOKEN_PREFIX.to_vec();
    m.extend_from_slice(fp_hex.as_bytes());
    m.push(0);
    m.extend_from_slice(nonce);
    m
}

/// Renew after two thirds of the validity.
pub fn renewal_time(not_before: i64, not_after: i64) -> i64 {
    not_before + (not_after - not_before).max(0) * 2 / 3
}

fn pem_encode(label: &str, der: &[u8]) -> String {
    let b64 = STANDARD.encode(der);
    let mut out = format!("-----BEGIN {label}-----\n");
    for line in b64.as_bytes().chunks(64) {
        out.push_str(&String::from_utf8_lossy(line));
        out.push('\n');
    }
    out.push_str(&format!("-----END {label}-----\n"));
    out
}

fn pem_decode_all(pem: &str, label: &str) -> ResultType<Vec<Vec<u8>>> {
    let begin = format!("-----BEGIN {label}-----");
    let end = format!("-----END {label}-----");
    let mut out = Vec::new();
    let mut body: Option<String> = None;
    for line in pem.lines().map(str::trim) {
        if line == begin {
            body = Some(String::new());
        } else if line == end {
            let b64 = body.take().unwrap_or_default();
            out.push(STANDARD.decode(b64)?);
        } else if let Some(b) = body.as_mut() {
            b.push_str(line);
        }
    }
    Ok(out)
}

/// The root DER from `pem`, only if its SHA-256 equals the pinned fingerprint.
fn checked_root_der(pem: &str, expected: &[u8; 32]) -> ResultType<Vec<u8>> {
    let ders = pem_decode_all(pem, "CERTIFICATE")?;
    match ders.into_iter().next() {
        Some(der) if Sha256::digest(&der).as_slice() == expected => Ok(der),
        Some(_) => bail!("the CA root does not match the pinned fingerprint"),
        None => bail!("no certificate in the CA root response"),
    }
}

/// step-ca returns the leaf and intermediates; verification needs the pinned root last.
fn with_root(mut chain: Vec<Vec<u8>>, root: &[u8]) -> Vec<Vec<u8>> {
    if chain.last().map(Vec::as_slice) != Some(root) {
        chain.push(root.to_vec());
    }
    chain
}

fn der_tlv(buf: &[u8], tag: u8) -> Option<(&[u8], &[u8])> {
    let (&t, rest) = buf.split_first()?;
    if t != tag {
        return None;
    }
    let (&l, rest) = rest.split_first()?;
    let (len, rest) = if l < 0x80 {
        (l as usize, rest)
    } else {
        let n = (l & 0x7f) as usize;
        if n == 0 || n > 3 || rest.len() < n {
            return None;
        }
        let len = rest[..n].iter().fold(0usize, |a, b| (a << 8) | *b as usize);
        (len, &rest[n..])
    };
    if rest.len() < len {
        return None;
    }
    Some((&rest[..len], &rest[len..]))
}

/// The subjectPublicKey bits of a DER SubjectPublicKeyInfo, the form `RemoteKeyPair` wants.
fn spki_key_bits(spki: &[u8]) -> Option<&[u8]> {
    let (body, _) = der_tlv(spki, 0x30)?;
    let (_, rest) = der_tlv(body, 0x30)?;
    let (bits, _) = der_tlv(rest, 0x03)?;
    match bits.split_first() {
        Some((0, key)) => Some(key),
        _ => None,
    }
}

struct CsrSigner {
    key: Arc<dyn ZtKey>,
    public: Vec<u8>,
}

impl RemoteKeyPair for CsrSigner {
    fn public_key(&self) -> &[u8] {
        &self.public
    }

    fn sign(&self, msg: &[u8]) -> Result<Vec<u8>, rcgen::Error> {
        self.key.sign(msg).map_err(|_| rcgen::Error::RemoteKeyError)
    }

    fn algorithm(&self) -> &'static SignatureAlgorithm {
        match self.key.alg() {
            KeyAlg::EcdsaP256Sha256 => &PKCS_ECDSA_P256_SHA256,
            KeyAlg::RsaPkcs1Sha256 => &PKCS_RSA_SHA256,
        }
    }
}

/// DER CSR for `key`, subject CN `cn` and at most one URI SAN. Blocking: `key.sign` may prompt.
fn build_csr(key: Arc<dyn ZtKey>, cn: &str, uri_san: Option<&str>) -> ResultType<Vec<u8>> {
    let Some(bits) = spki_key_bits(key.spki()) else {
        bail!("malformed public key from the key store");
    };
    let public = bits.to_vec();
    let mut params = CertificateParams::new(Vec::<String>::new())?;
    let mut dn = DistinguishedName::new();
    dn.push(DnType::CommonName, cn);
    params.distinguished_name = dn;
    if let Some(uri) = uri_san {
        params
            .subject_alt_names
            .push(SanType::URI(Ia5String::try_from(uri.to_owned())?));
    }
    let pair = KeyPair::from_remote(Box::new(CsrSigner { key, public }))?;
    let csr = params.serialize_request(&pair)?;
    Ok(csr.der().as_ref().to_vec())
}

/// (not_before, not_after) of a DER certificate, unix seconds.
pub(super) fn validity(der: &[u8]) -> ResultType<(i64, i64)> {
    let params = CertificateParams::from_ca_cert_der(&der.into())?;
    Ok((
        params.not_before.unix_timestamp(),
        params.not_after.unix_timestamp(),
    ))
}

// ---------------------------------------------------------------- files

pub(super) fn write_atomic(path: &Path, data: &[u8]) -> ResultType<()> {
    let tmp = path.with_extension(format!("tmp-{}", std::process::id()));
    fs::write(&tmp, data)?;
    if let Err(e) = fs::rename(&tmp, path) {
        let _ = fs::remove_file(&tmp);
        return Err(e.into());
    }
    Ok(())
}

fn read_chain(file: &str) -> Option<Vec<Vec<u8>>> {
    super::material::read_chain(file)
        .ok()
        .flatten()
        .filter(|c| !c.is_empty())
}

/// The Device chain on disk, if it chains to the pinned root. Dates are not checked. Only the
/// process that holds the Device key has the file; the others use `material::device_chain`.
pub fn device_chain() -> Option<Vec<Vec<u8>>> {
    let chain = read_chain(DEVICE_FILE)?;
    verify_chain(&chain, Kind::Device, &anchors::cert_anchors(), now_unix()).ok()?;
    Some(chain)
}

/// The Operator chain on disk, if it verifies and is within its dates. The Assistant uses this
/// only to decide whether to enroll again; it never blocks a connection (ADR-0007).
pub fn operator_chain() -> Option<Vec<Vec<u8>>> {
    let chain = read_chain(OPERATOR_FILE)?;
    let ok = verify_chain(&chain, Kind::Operator, &anchors::cert_anchors(), now_unix()).ok()?;
    ok.dates_ok.then_some(chain)
}

#[derive(Serialize, Deserialize)]
struct Registration {
    rustdesk_id: String,
    fingerprint: String,
    approval_code: String,
}

fn read_registration() -> Option<Registration> {
    let s = fs::read_to_string(zt_dir().join(REGISTRATION_FILE)).ok()?;
    serde_json::from_str(&s).ok()
}

pub fn device_status() -> DeviceState {
    if let Some(chain) = device_chain() {
        if let Some(Ok((_, not_after))) = chain.first().map(|c| validity(c)) {
            return DeviceState::Enrolled { chain, not_after };
        }
    }
    match read_registration() {
        Some(r) => DeviceState::Pending {
            approval_code: r.approval_code,
        },
        None => DeviceState::NotEnrolled,
    }
}

// ---------------------------------------------------------------- HTTP

struct KeySigner(Arc<dyn ZtKey>);

impl std::fmt::Debug for KeySigner {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "KeySigner({:?})", self.0.role())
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

fn policy_client(config: impl std::any::Any) -> ResultType<reqwest::Client> {
    Ok(reqwest::Client::builder()
        .no_proxy()
        .use_preconfigured_tls(config)
        .timeout(HTTP_TIMEOUT)
        .build()?)
}

fn anonymous_client() -> ResultType<reqwest::Client> {
    policy_client(tls::client_config_anonymous(anchors::ROOT_FINGERPRINT)?)
}

pub(super) fn mtls_client(chain: Vec<Vec<u8>>, key: Arc<dyn ZtKey>) -> ResultType<reqwest::Client> {
    policy_client(tls::client_config(
        chain,
        Arc::new(KeySigner(key)),
        anchors::ROOT_FINGERPRINT,
    )?)
}

#[derive(Deserialize)]
struct ErrorBody {
    error: String,
}

/// Sends `body` as JSON (or nothing) and returns the response body of a 2xx answer.
async fn call<B: serde::Serialize>(
    client: &reqwest::Client,
    method: reqwest::Method,
    path: &str,
    body: Option<&B>,
) -> ResultType<Vec<u8>> {
    let url = format!("{}{}", anchors::POLICY_API_URL.trim_end_matches('/'), path);
    let mut req = client.request(method, url);
    if let Some(b) = body {
        req = req.json(b);
    }
    let resp = req.send().await?;
    let status = resp.status();
    let bytes = resp.bytes().await?;
    if status.is_success() {
        return Ok(bytes.to_vec());
    }
    match serde_json::from_slice::<ErrorBody>(&bytes) {
        Ok(e) => bail!("policy API {path}: {} ({status})", e.error),
        Err(_) => bail!("policy API {path}: {status}"),
    }
}

#[derive(Serialize)]
struct RegisterRequest<'a> {
    rustdesk_id: &'a str,
    spki: String,
    hostname: String,
    role: &'static str,
    signature: String,
}

#[derive(Deserialize)]
struct RegisterResponse {
    fingerprint: String,
    approval_code: String,
}

#[derive(Deserialize)]
struct StatusResponse {
    state: String,
}

#[derive(Deserialize)]
struct ChallengeResponse {
    nonce: String,
}

#[derive(Serialize)]
struct TokenRequest<'a> {
    nonce: &'a str,
    signature: String,
}

#[derive(Deserialize)]
struct TokenResponse {
    token: String,
}

#[derive(Serialize)]
struct OperatorUpload {
    chain: Vec<String>,
}

async fn blocking<T: Send + 'static>(
    f: impl FnOnce() -> ResultType<T> + Send + 'static,
) -> ResultType<T> {
    tokio::task::spawn_blocking(f).await?
}

// ---------------------------------------------------------------- step

#[cfg(windows)]
pub fn is_msix() -> bool {
    #[link(name = "kernel32")]
    extern "system" {
        fn GetCurrentPackageFullName(len: *mut u32, name: *mut u16) -> i32;
    }
    const ERROR_INSUFFICIENT_BUFFER: i32 = 122;
    let mut len = 0u32;
    // SAFETY: a null buffer with len 0 only asks for the required length.
    unsafe { GetCurrentPackageFullName(&mut len, std::ptr::null_mut()) == ERROR_INSUFFICIENT_BUFFER }
}

#[cfg(not(windows))]
pub fn is_msix() -> bool {
    false
}

fn step_file_name() -> &'static str {
    if cfg!(windows) {
        "step.exe"
    } else {
        "step"
    }
}

pub fn locate_step() -> ResultType<PathBuf> {
    const INSTALL_HINT: &str = "install the Smallstep `step` CLI (https://smallstep.com/docs/step-cli/installation/)";
    if is_msix() {
        let bundled = std::env::current_exe()?
            .parent()
            .map(|d| d.join(step_file_name()));
        return match bundled {
            Some(p) if p.is_file() => Ok(p),
            _ => bail!("the bundled step binary is missing from the application package"),
        };
    }
    let configured = Config::get_option(OPTION_ZT_STEP_PATH);
    if !configured.trim().is_empty() {
        let p = PathBuf::from(configured.trim());
        if p.is_file() {
            return Ok(p);
        }
        bail!(
            "the configured step path {} does not exist; {INSTALL_HINT} or fix the option",
            p.display()
        );
    }
    let found = std::env::var_os("PATH").and_then(|paths| {
        std::env::split_paths(&paths)
            .map(|d| d.join(step_file_name()))
            .find(|p| p.is_file())
    });
    match found {
        Some(p) => Ok(p),
        None => bail!("the step command was not found; {INSTALL_HINT}"),
    }
}

/// Runs `step` with stderr captured to a file in `dir`. The command line is never logged and
/// `secret` is scrubbed from the returned error.
fn run_step(
    args: &[OsString],
    secret: Option<&str>,
    dir: &Path,
    timeout: Duration,
) -> ResultType<()> {
    let step = locate_step()?;
    let err_path = dir.join("step.err");
    let mut cmd = Command::new(step);
    cmd.args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(fs::File::create(&err_path)?);
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        cmd.creation_flags(CREATE_NO_WINDOW);
    }
    let mut child = cmd.spawn()?;
    let deadline = Instant::now() + timeout;
    let status = loop {
        if let Some(s) = child.try_wait()? {
            break s;
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            bail!("step did not finish within {} s", timeout.as_secs());
        }
        std::thread::sleep(Duration::from_millis(200));
    };
    if status.success() {
        return Ok(());
    }
    let mut msg = fs::read_to_string(&err_path).unwrap_or_default();
    if let Some(s) = secret.filter(|s| !s.is_empty()) {
        msg = msg.replace(s, "<redacted>");
    }
    let msg = msg.trim();
    let tail: String = msg
        .chars()
        .rev()
        .take(600)
        .collect::<Vec<_>>()
        .into_iter()
        .rev()
        .collect();
    bail!("step failed ({status}): {tail}")
}

/// The pinned root PEM path, fetched from step-ca by fingerprint on first use.
async fn ensure_root() -> ResultType<(PathBuf, Vec<u8>)> {
    let path = zt_dir().join(ROOT_FILE);
    if let Ok(pem) = fs::read_to_string(&path) {
        if let Ok(der) = checked_root_der(&pem, &anchors::ROOT_FINGERPRINT) {
            return Ok((path, der));
        }
    }
    // The CA certificate can't be verified before we hold the root, so the check is the
    // SHA-256 of what comes back against the pinned fingerprint.
    let client = reqwest::Client::builder()
        .no_proxy()
        .danger_accept_invalid_certs(true)
        .timeout(HTTP_TIMEOUT)
        .build()?;
    let url = format!(
        "{}/root/{}",
        anchors::CA_URL.trim_end_matches('/'),
        hex::encode(anchors::ROOT_FINGERPRINT)
    );
    let resp = client.get(url).send().await?.error_for_status()?;
    #[derive(Deserialize)]
    struct RootResponse {
        ca: String,
    }
    let pem = resp.json::<RootResponse>().await?.ca;
    let der = checked_root_der(&pem, &anchors::ROOT_FINGERPRINT)?;
    fs::create_dir_all(zt_dir())?;
    write_atomic(&path, pem_encode("CERTIFICATE", &der).as_bytes())?;
    Ok((path, der))
}

struct TempDir(PathBuf);

impl TempDir {
    fn new() -> ResultType<Self> {
        let p = zt_dir().join(format!("step-{}", hbb_common::uuid::Uuid::new_v4().simple()));
        fs::create_dir_all(&p)?;
        Ok(Self(p))
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// Runs `step ca sign` over `csr_der` with `extra` auth args and returns the chain, root last.
async fn sign_with_step(
    csr_der: Vec<u8>,
    extra: Vec<OsString>,
    secret: Option<String>,
    timeout: Duration,
) -> ResultType<Vec<Vec<u8>>> {
    let (root_path, root_der) = ensure_root().await?;
    blocking(move || {
        let dir = TempDir::new()?;
        let csr = dir.0.join("req.csr");
        let crt = dir.0.join("out.crt");
        fs::write(&csr, pem_encode("CERTIFICATE REQUEST", &csr_der))?;
        let mut args: Vec<OsString> = vec![
            "ca".into(),
            "sign".into(),
            "--ca-url".into(),
            anchors::CA_URL.into(),
            "--root".into(),
            root_path.into(),
        ];
        args.extend(extra);
        args.push(csr.into());
        args.push(crt.clone().into());
        run_step(&args, secret.as_deref(), &dir.0, timeout)?;
        let chain = pem_decode_all(&fs::read_to_string(&crt)?, "CERTIFICATE")?;
        if chain.is_empty() {
            bail!("step returned no certificate");
        }
        Ok(with_root(chain, &root_der))
    })
    .await
}

// ---------------------------------------------------------------- Device

fn device_provisioner_hint() -> &'static str {
    if cfg!(feature = "zt-lab") {
        "devices-lab"
    } else {
        "devices"
    }
}

/// Challenge, signature, token, CSR, `step ca sign`, verification; returns the verified chain.
async fn issue_device_certificate(
    client: &reqwest::Client,
    key: &Arc<dyn ZtKey>,
) -> ResultType<Vec<Vec<u8>>> {
    let id = Config::get_id();
    let fp_hex = fingerprint_hex(&spki_fingerprint(key.spki()));
    let none: Option<&()> = None;
    let challenge: ChallengeResponse = serde_json::from_slice(
        &call(
            client,
            reqwest::Method::POST,
            &format!("/v1/devices/{fp_hex}/challenge"),
            none,
        )
        .await?,
    )?;
    let nonce = STANDARD.decode(&challenge.nonce)?;
    let message = token_message(&fp_hex, &nonce);
    let signature = {
        let key = key.clone();
        blocking(move || key.sign(&message)).await?
    };
    let token: TokenResponse = serde_json::from_slice(
        &call(
            client,
            reqwest::Method::POST,
            &format!("/v1/devices/{fp_hex}/token"),
            Some(&TokenRequest {
                nonce: &challenge.nonce,
                signature: STANDARD.encode(signature),
            }),
        )
        .await?,
    )?;

    let csr = {
        let key = key.clone();
        let id = id.clone();
        // step-ca requires the CSR CN to equal the token subject, which the Policy API sets
        // to the URN.
        blocking(move || {
            let urn = format!("{}{id}", zt::cert::ID_URI_PREFIX);
            build_csr(key, &urn, Some(&urn))
        })
        .await?
    };
    let chain = sign_with_step(
        csr,
        vec!["--token".into(), token.token.clone().into()],
        Some(token.token),
        DEVICE_STEP_TIMEOUT,
    )
    .await
    .map_err(|e| e.context(format!("{} certificate request", device_provisioner_hint())))?;

    let certified = verify_chain(&chain, Kind::Device, &anchors::cert_anchors(), now_unix())
        .map_err(|r| hbb_common::anyhow::anyhow!("issued Device chain rejected: {r}"))?;
    if !certified.dates_ok {
        bail!("issued Device chain is outside its validity period; check the system clock");
    }
    if certified.spki != key.spki() {
        bail!("issued Device certificate is for a different key");
    }
    if certified.rustdesk_id.as_deref() != Some(id.as_str()) {
        bail!("issued Device certificate carries a different RustDesk ID");
    }
    fs::create_dir_all(zt_dir())?;
    let pem: String = chain
        .iter()
        .map(|d| pem_encode("CERTIFICATE", d))
        .collect();
    write_atomic(&zt_dir().join(DEVICE_FILE), pem.as_bytes())?;
    Ok(chain)
}

fn refuse_portable() -> ResultType<()> {
    if !is_msix() && !crate::platform::is_installed() {
        bail!("Zero Trust enrollment needs an installed RustDesk or the store package; a portable copy is not supported");
    }
    Ok(())
}

fn open_or_create(role: KeyRole) -> ResultType<Arc<dyn ZtKey>> {
    let key = match keys::open(role)? {
        Some(k) => k,
        None => keys::create(role)?,
    };
    Ok(Arc::from(key))
}

/// Registers this Device (once), waits for Helpdesk approval, then obtains its certificate.
/// Cancelling stops the wait; the registration stays, so the next call resumes it.
pub async fn enroll_device(cancel: CancellationToken) -> ResultType<DeviceState> {
    refuse_portable()?;
    let key = blocking(|| open_or_create(KeyRole::Device)).await?;
    if let DeviceState::Enrolled { chain, not_after } = device_status() {
        let same_key = verify_chain(&chain, Kind::Device, &anchors::cert_anchors(), now_unix())
            .is_ok_and(|v| v.spki == key.spki());
        if same_key {
            return Ok(DeviceState::Enrolled { chain, not_after });
        }
    }
    let id = Config::get_id();
    let fp_hex = fingerprint_hex(&spki_fingerprint(key.spki()));
    let code = approval_code(&fp_hex);
    let client = anonymous_client()?;

    let registered = read_registration()
        .is_some_and(|r| r.fingerprint == fp_hex && r.rustdesk_id == id);
    if !registered {
        let message = registration_message(&id, key.spki());
        let signature = {
            let key = key.clone();
            blocking(move || key.sign(&message)).await?
        };
        let body = RegisterRequest {
            rustdesk_id: &id,
            spki: STANDARD.encode(key.spki()),
            hostname: hbb_common::whoami::fallible::hostname().unwrap_or_default(),
            role: if anchors::CLIENT_ONLY {
                "client-only"
            } else {
                "full"
            },
            signature: STANDARD.encode(signature),
        };
        let resp: RegisterResponse = serde_json::from_slice(
            &call(&client, reqwest::Method::POST, "/v1/devices", Some(&body)).await?,
        )?;
        if resp.fingerprint != fp_hex || resp.approval_code != code {
            bail!("the Policy API answered with a different fingerprint than this Device's key");
        }
        fs::create_dir_all(zt_dir())?;
        let reg = Registration {
            rustdesk_id: id,
            fingerprint: fp_hex.clone(),
            approval_code: code,
        };
        write_atomic(
            &zt_dir().join(REGISTRATION_FILE),
            serde_json::to_string(&reg)?.as_bytes(),
        )?;
    }

    let none: Option<&()> = None;
    loop {
        let status: StatusResponse = serde_json::from_slice(
            &call(
                &client,
                reqwest::Method::GET,
                &format!("/v1/devices/{fp_hex}"),
                none,
            )
            .await?,
        )?;
        match status.state.as_str() {
            "approved" => break,
            "rejected" => {
                let _ = fs::remove_file(zt_dir().join(REGISTRATION_FILE));
                bail!("Helpdesk rejected this Device");
            }
            _ => {}
        }
        tokio::select! {
            _ = cancel.cancelled() => bail!("enrollment cancelled"),
            _ = sleep(APPROVAL_POLL) => {}
        }
    }

    let chain = issue_device_certificate(&client, &key).await?;
    let _ = fs::remove_file(zt_dir().join(REGISTRATION_FILE));
    let (_, not_after) = validity(&chain[0])?;
    Ok(DeviceState::Enrolled { chain, not_after })
}

/// Seconds to wait before the next look, after renewing if it was due.
async fn renew_once() -> ResultType<Duration> {
    let Some(chain) = device_chain() else {
        return Ok(MIN_BACKOFF);
    };
    let (not_before, not_after) = validity(&chain[0])?;
    let due = renewal_time(not_before, not_after);
    let now = now_unix();
    if now < due {
        return Ok(Duration::from_secs((due - now) as u64).min(MAX_IDLE));
    }
    let Some(key) = blocking(|| keys::open(KeyRole::Device)).await? else {
        return Ok(MAX_IDLE);
    };
    let key: Arc<dyn ZtKey> = Arc::from(key);
    issue_device_certificate(&anonymous_client()?, &key).await?;
    log::info!("Device certificate renewed");
    Ok(Duration::from_secs(1))
}

/// Keeps the Device certificate fresh. Run it in the process that owns the Device key.
pub async fn renew_device_loop() {
    let mut backoff = MIN_BACKOFF;
    loop {
        let wait = match renew_once().await {
            Ok(wait) => {
                backoff = MIN_BACKOFF;
                wait
            }
            Err(e) => {
                hbb_common::throttled_log!(
                    RENEW_LOG_INTERVAL,
                    warn,
                    "Device certificate renewal failed: {e:#}"
                );
                let wait = backoff;
                backoff = (backoff * 2).min(MAX_BACKOFF);
                wait
            }
        };
        sleep(wait).await;
    }
}

// ---------------------------------------------------------------- Operator

fn operator_provisioner() -> &'static str {
    if cfg!(feature = "zt-lab") {
        "authentik-lab"
    } else {
        "authentik"
    }
}

/// Runs the OIDC flow through `step` in the user's browser, stores the Operator certificate
/// and uploads it. The key prompts for user presence on the CSR signature.
pub async fn enroll_operator() -> ResultType<Vec<Vec<u8>>> {
    let Some(device_chain) = blocking(super::material::device_chain).await? else {
        bail!("this Device is not enrolled yet; enroll the Device first");
    };
    let key = blocking(|| open_or_create(KeyRole::Operator)).await?;
    let csr = {
        let key = key.clone();
        blocking(move || build_csr(key, "operator", None)).await?
    };
    let chain = sign_with_step(
        csr,
        vec!["--provisioner".into(), operator_provisioner().into()],
        None,
        OPERATOR_STEP_TIMEOUT,
    )
    .await?;
    let certified = verify_chain(&chain, Kind::Operator, &anchors::cert_anchors(), now_unix())
        .map_err(|r| hbb_common::anyhow::anyhow!("issued Operator chain rejected: {r}"))?;
    if !certified.dates_ok {
        bail!("issued Operator chain is outside its validity period; check the system clock");
    }
    if certified.spki != key.spki() {
        bail!("issued Operator certificate is for a different key");
    }
    fs::create_dir_all(zt_dir())?;
    let pem: String = chain
        .iter()
        .map(|d| pem_encode("CERTIFICATE", d))
        .collect();
    write_atomic(&zt_dir().join(OPERATOR_FILE), pem.as_bytes())?;
    upload_operator_certificate(&device_chain, &chain)
        .await
        .map_err(|e| e.context("the Operator certificate was issued but not uploaded"))?;
    Ok(chain)
}

/// Sends the Operator chain to the Policy API for the Identity snapshot (ADR-0006).
pub async fn upload_operator_certificate(
    device_chain: &[Vec<u8>],
    operator_chain: &[Vec<u8>],
) -> ResultType<()> {
    let device_key: Arc<dyn ZtKey> = match blocking(|| keys::open(KeyRole::Device)).await? {
        Some(k) => Arc::from(k),
        None => bail!("the Device key is not available in this process"),
    };
    let client = mtls_client(device_chain.to_vec(), device_key)?;
    let body = OperatorUpload {
        chain: operator_chain.iter().map(|d| STANDARD.encode(d)).collect(),
    };
    call(
        &client,
        reqwest::Method::POST,
        "/v1/operator-certificate",
        Some(&body),
    )
    .await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use rcgen::{date_time_ymd, CertificateSigningRequestParams};
    use ring::{
        rand::SystemRandom,
        signature::{EcdsaKeyPair, KeyPair as _, ECDSA_P256_SHA256_ASN1_SIGNING},
    };

    const P256_SPKI_HEADER: [u8; 26] = [
        0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08,
        0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00,
    ];

    struct TestKey {
        pair: EcdsaKeyPair,
        spki: Vec<u8>,
    }

    impl TestKey {
        fn arc() -> Arc<dyn ZtKey> {
            let rng = SystemRandom::new();
            let pkcs8 =
                EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng).unwrap();
            let pair =
                EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, pkcs8.as_ref(), &rng)
                    .unwrap();
            let mut spki = P256_SPKI_HEADER.to_vec();
            spki.extend_from_slice(pair.public_key().as_ref());
            Arc::new(TestKey { pair, spki })
        }
    }

    impl ZtKey for TestKey {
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
            let sig = self
                .pair
                .sign(&SystemRandom::new(), message)
                .map_err(|_| hbb_common::anyhow::anyhow!("sign"))?;
            Ok(sig.as_ref().to_vec())
        }
    }

    #[test]
    fn approval_code_groups_first_twenty_digits() {
        let fp = "3f2a91c077de0b145e6aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        assert_eq!(approval_code(fp), "3f2a-91c0-77de-0b14-5e6a");
    }

    #[test]
    fn signed_messages_have_the_contract_layout() {
        assert_eq!(
            registration_message("123456789", &[0xaa, 0xbb]),
            b"rustdesk-zt-register-v1\x00123456789\x00\xaa\xbb".to_vec()
        );
        assert_eq!(
            token_message("abcd", &[1, 2, 3]),
            b"rustdesk-zt-token-v1\0abcd\0\x01\x02\x03".to_vec()
        );
    }

    #[test]
    fn renews_at_two_thirds_of_validity() {
        assert_eq!(renewal_time(1_000, 1_000 + 24 * 3600), 1_000 + 16 * 3600);
    }

    #[test]
    fn root_must_match_the_pinned_fingerprint() {
        let key = KeyPair::generate().unwrap();
        let cert = CertificateParams::new(Vec::<String>::new())
            .unwrap()
            .self_signed(&key)
            .unwrap();
        let pem = pem_encode("CERTIFICATE", cert.der());
        let fp: [u8; 32] = Sha256::digest(cert.der().as_ref()).into();
        assert_eq!(checked_root_der(&pem, &fp).unwrap(), cert.der().to_vec());
        assert!(checked_root_der(&pem, &[0u8; 32]).is_err());
        assert_eq!(
            with_root(vec![vec![1], vec![2]], &[3]),
            vec![vec![1], vec![2], vec![3]]
        );
        assert_eq!(
            with_root(vec![vec![1], vec![3]], &[3]),
            vec![vec![1], vec![3]]
        );
    }

    #[test]
    fn validity_reads_the_certificate_dates() {
        let key = KeyPair::generate().unwrap();
        let mut params = CertificateParams::new(Vec::<String>::new()).unwrap();
        params.not_before = date_time_ymd(2030, 1, 1);
        params.not_after = date_time_ymd(2030, 1, 2);
        let cert = params.self_signed(&key).unwrap();
        assert_eq!(
            validity(cert.der()).unwrap(),
            (
                date_time_ymd(2030, 1, 1).unix_timestamp(),
                date_time_ymd(2030, 1, 2).unix_timestamp()
            )
        );
    }

    #[test]
    fn device_csr_has_the_id_subject_and_uri_san() {
        let key = TestKey::arc();
        let der = build_csr(key, "123456789", Some("urn:rustdesk-zt:id:123456789")).unwrap();
        // from_der verifies the CSR signature, so this also proves the remote signer works.
        let csr = CertificateSigningRequestParams::from_der(&der.as_slice().into()).unwrap();
        assert_eq!(
            csr.params.distinguished_name.get(&DnType::CommonName),
            Some(&rcgen::DnValue::Utf8String("123456789".into()))
        );
        assert_eq!(csr.params.subject_alt_names.len(), 1);
        assert!(matches!(
            &csr.params.subject_alt_names[0],
            SanType::URI(u) if u.as_str() == "urn:rustdesk-zt:id:123456789"
        ));
    }

    #[test]
    fn operator_csr_has_no_sans() {
        let key = TestKey::arc();
        let der = build_csr(key, "operator", None).unwrap();
        let csr = CertificateSigningRequestParams::from_der(&der.as_slice().into()).unwrap();
        assert!(csr.params.subject_alt_names.is_empty());
        assert_eq!(
            csr.params.distinguished_name.get(&DnType::CommonName),
            Some(&rcgen::DnValue::Utf8String("operator".into()))
        );
    }

    /// Lab check against a running step-ca (needs `--features zt-lab`, `step` on PATH):
    /// `ZT_CHECK_ID=<id> ZT_CHECK_TOKEN=<devices-lab token> cargo test --features zt-lab
    /// lab_device_issue -- --ignored`.
    #[tokio::test]
    #[ignore]
    async fn lab_device_issue() {
        let id = std::env::var("ZT_CHECK_ID").unwrap();
        let token = std::env::var("ZT_CHECK_TOKEN").unwrap();
        let key = TestKey::arc();
        let csr = build_csr(
            key.clone(),
            &id,
            Some(&format!("{}{id}", zt::cert::ID_URI_PREFIX)),
        )
        .unwrap();
        let chain = sign_with_step(
            csr,
            vec!["--token".into(), token.clone().into()],
            Some(token),
            DEVICE_STEP_TIMEOUT,
        )
        .await
        .unwrap();
        let certified =
            verify_chain(&chain, Kind::Device, &anchors::cert_anchors(), now_unix()).unwrap();
        assert!(certified.dates_ok && certified.lab);
        assert_eq!(certified.spki, key.spki());
        assert_eq!(certified.rustdesk_id.as_deref(), Some(id.as_str()));
        let out = std::env::temp_dir().join("zt-m2b-check-device.crt");
        let pem: String = chain.iter().map(|d| pem_encode("CERTIFICATE", d)).collect();
        write_atomic(&out, pem.as_bytes()).unwrap();
        let back = pem_decode_all(&fs::read_to_string(&out).unwrap(), "CERTIFICATE").unwrap();
        assert_eq!(back, chain);
        let (nb, na) = validity(&chain[0]).unwrap();
        println!(
            "chain len {}, renew at {} (not_before {nb}, not_after {na})",
            chain.len(),
            renewal_time(nb, na)
        );
        let _ = fs::remove_file(out);
    }

    /// Same for the Operator path: `ZT_CHECK_OIDC_TOKEN=<id_token>` stands in for the browser.
    #[tokio::test]
    #[ignore]
    async fn lab_operator_issue() {
        let id_token = std::env::var("ZT_CHECK_OIDC_TOKEN").unwrap();
        let key = TestKey::arc();
        let csr = build_csr(key.clone(), "operator", None).unwrap();
        let chain = sign_with_step(
            csr,
            vec![
                "--provisioner".into(),
                operator_provisioner().into(),
                "--token".into(),
                id_token.clone().into(),
            ],
            Some(id_token),
            OPERATOR_STEP_TIMEOUT,
        )
        .await
        .unwrap();
        let certified =
            verify_chain(&chain, Kind::Operator, &anchors::cert_anchors(), now_unix()).unwrap();
        assert!(certified.dates_ok && certified.lab);
        assert_eq!(certified.spki, key.spki());
        println!("operator {:?} groups {:?}", certified.user, certified.groups);
    }

    #[test]
    fn spki_key_bits_extracts_the_ec_point() {
        let key = TestKey::arc();
        let bits = spki_key_bits(key.spki()).unwrap();
        assert_eq!(bits.len(), 65);
        assert_eq!(bits[0], 4);
    }
}
