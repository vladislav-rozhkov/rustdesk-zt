# Zero Trust contracts (frozen for M2-M5)

These are the interfaces between the parallel workstreams. Changing one needs the lead engineer. Use the vocabulary in `GLOSSARY.md`, and see `libs/zt/DESIGN.md` for verification and policy logic.

## 1. Cargo features (root `rustdesk` crate)
- `zero-trust`: every fork build enables it. It depends on `libs/zt`. With the feature off, the code is upstream as-is.
- `zt-lab = ["zero-trust"]`: adds the software key backend and accepts `lab` certificates (`Anchors.accept_lab`). It also makes enrollment use the `-lab` provisioners.

## 2. Built-in trust anchors (`src/zero_trust/anchors.rs`, lead)
These are compile-time `env!` values, so a build without them fails to compile:

| Env var at build time | Meaning |
|---|---|
| `ZT_ROOT_FINGERPRINT` | SHA-256 of the step-ca root certificate DER, as hex |
| `ZT_POLICY_PUBLIC_KEY` | Ed25519 policy public key, 32 bytes as hex |
| `ZT_POLICY_API_URL` | e.g. `https://192.168.0.214:21120` |
| `ZT_CA_URL` | e.g. `https://192.168.0.214:9100` |
| `ZT_CLIENT_ONLY` | `1` for the MSIX build: no Assistee role |

`anchors()` returns these as a struct. Nothing reads them from config at runtime.

## 3. Key store (`src/zero_trust/keys.rs` + `src/platform/zt_keys/*`, M2)
```rust
pub enum KeyRole { Device, Operator }
pub enum KeyAlg { EcdsaP256Sha256, RsaPkcs1Sha256 }
pub trait ZtKey: Send + Sync {
    fn role(&self) -> KeyRole;
    fn alg(&self) -> KeyAlg;
    fn spki(&self) -> &[u8];                 // DER SubjectPublicKeyInfo
    /// Signs `message` (the implementation hashes it with SHA-256). ECDSA returns DER.
    /// Blocking. An Operator key shows the User presence prompt; call it from spawn_blocking.
    fn sign(&self, message: &[u8]) -> ResultType<Vec<u8>>;
}
pub fn open(role: KeyRole) -> ResultType<Option<Box<dyn ZtKey>>>;
pub fn create(role: KeyRole) -> ResultType<Box<dyn ZtKey>>;   // refuses without TPM2/SE in release builds
```

Backends:

| | Device | Operator |
|---|---|---|
| Windows, installed | PCP machine key `rustdesk-zt-device`, opened by `--server` (SYSTEM) | Passport key `rustdesk-zt-operator` via `KeyCredentialManager`, with the prompt anchored to the RustDesk window |
| Windows, MSIX | PCP **user** key `rustdesk-zt-device` | as installed |
| macOS | CryptoKit SE key, blob in a root-only file, held by the root daemon | SE key with user-presence access control, per user |
| `zt-lab` | software P-256 in `<config>/zt/lab-*.key` (Windows), or keychain/file (macOS) | software P-256; no prompt |

In a process that can't hold the Device key, such as the Windows GUI as a user or any macOS non-daemon process, `open(Device)` returns a proxy whose `sign` goes over IPC. On Windows that is the main pipe to `--server`. On macOS it is the `_service` socket to the daemon. The request is `ipc::Data::ZtSign { message }`, and the reply is `ZtSigned(Result<Vec<u8>, String>)`. The request has no role field: the privileged side signs only with the Device key, never with the Operator key. `ZtDevicePublicKey(None)` asks for the Device SPKI, and the reply is `ZtDevicePublicKey(Some(spki))`.

## 4. Device material on disk (M2)
Directory: `Config::path("zt")` of the process that owns the Device key. The certificate and chain are public, so other processes may read them over IPC (`ZtDeviceChain`) instead.
- `device.crt`: PEM chain, leaf first, including the root.
- `bundle.json`: the active `SignedBundle`. `bundle-pending.json`: the pending one.
- The Operator chain is per user: `Config::path("zt")/operator.crt` of the user process.

## 5. Policy API HTTP (M4 server, M2/M3 clients)
- **Base and TLS:** the base is `ZT_POLICY_API_URL`. The server certificate comes from step-ca with serverAuth and an IP/DNS SAN. Clients verify it against the pinned root. `mTLS` below means a client certificate that is a Device certificate verifying as `Kind::Device`.
- **JSON:** bodies are JSON, and binary values are standard base64.
- **Errors:** `{"error": "<code>"}` with a 4xx status.

| Method, path | Auth | Request | Response |
|---|---|---|---|
| `POST /v1/devices` | none | `{rustdesk_id, spki, hostname, role: "full"\|"client-only", signature}` | `201 {fingerprint, approval_code}` |
| `GET /v1/devices/{fp}` | none | | `{state: "pending"\|"approved"\|"rejected"}` |
| `POST /v1/devices/{fp}/challenge` | none | | `{nonce}` (32 bytes, single use, 5 min) |
| `POST /v1/devices/{fp}/token` | none | `{nonce, signature}` | `{token, ca_url, provisioner}` |
| `GET /v1/bundle` | mTLS | | `SignedBundle` for the certificate's RustDesk ID, or `404 {"error":"no_bundle"}` |
| `GET /v1/events` | mTLS | | SSE. `event: bundle` with `data: <SignedBundle JSON>` on every change for this Assistee, and `: ping` every 30 s |
| `POST /v1/operator-certificate` | mTLS | `{chain: [der...]}` | `204`. Updates the Identity snapshot of the calling Device |
| `GET /v1/broker-policy` | internal listener only (Compose network, not published); header `Authorization: Bearer <broker_token Docker secret>` | | signed broker policy (§6) |

The signatures above are made by the Device key over these messages:
- registration: `"rustdesk-zt-register-v1\0" || rustdesk_id || 0x00 || spki`;
- token: `"rustdesk-zt-token-v1\0" || fp_hex || 0x00 || nonce`.

The server verifies each signature against the `spki` it stored.

- **Fingerprint:** `fp` is `zt::fingerprint_hex(spki_fingerprint(spki))`.
- **Approval code:** the first 20 hex digits of `fp` in groups of 4, e.g. `3f2a-91c0-77de-0b14-5e6a`. The Peer shows this code, and Helpdesk compares it before approving.
- **Token:** a JWK one-time token for provisioner `devices` (or `devices-lab` for lab Devices), with subject and SAN `urn:rustdesk-zt:id:<id>`, valid 5 min. step-ca requires the CSR's CN to equal the token subject, so the client's CSR uses the same URN as CN and as its one URI SAN.
  - **Renewal** uses the same challenge and token path before the 24h expiry, so `step` never needs the key.
  - The server refuses a token when the Device is not approved, is on the Denylist, or the RustDesk ID differs from the one registered.
- **Operator certificate upload:** the server verifies the chain with `zt::cert::verify_chain(.., Kind::Operator, ..)`. The snapshot is `{device: caller fp, user, groups}`.
- **Bundles:** any change rebuilds and re-signs the affected per-Assistee bundles with a strictly increasing `seq`. The Policy API never labels changes; Assistees decide what widens.

## 6. hbbs and hbbr (M5)
- **TLS listeners:** all hbbs and hbbr TCP listeners speak TLS 1.3 with mutual auth: 21115, 21116, 21117. UDP, WebSocket 21118/21119 and the punch paths are off in ZT mode. The client certificate must verify as `Kind::Device` with `zt::cert`.
- **Server certificates:** they carry serverAuth and the server's IP/DNS SANs. They are issued by a new step-ca JWK provisioner `services` (M5 adds it to the lab stack).
- **Registration:** `RegisterPeer`/`RegisterPk` arrive over the TLS TCP connection. hbbs refuses an `id` that differs from the certificate's RustDesk ID, and binds the id to the certificate fingerprint.
- **Broker policy:** hbbs polls `GET /v1/broker-policy` every 60 s. It is defined in the new module `libs/zt/src/broker.rs`, which M4 adds; the change is additive.
  - It is `SignedBrokerPolicy { payload, signature }`, with the same JSON/base64 wire form as `SignedBundle`.
  - The signature is Ed25519 with the policy key over `"rustdesk-zt-broker-v1\0" || payload`.
  - The payload is `BrokerPolicy { version: 1, seq, issued_at, expires_at, pairs: [{assistant_device: fp_hex, assistee_id}] }`.
  - `open_broker_policy(signed, policy_pk)` verifies the signature, then parses.
  - Every rule contributes its pairs at once, with no Cooldown. hbbs is defence in depth, and the Assistee still enforces the Cooldown.
  - hbbs brokers a request only for a listed pair. With no valid or unexpired broker policy, it brokers nothing.
- **Relay tickets:** hbbs signs `{uuid, assistant_fp, assistee_fp, exp}` with its own Ed25519 key and pushes it to hbbr over an internal-only channel on the Compose network. hbbr pairs two sockets for a uuid only when the two TLS client fingerprints match the ticket. hbbr logs session metadata: uuid, both fps and ids, start, end, bytes each way.
- **No client wire changes:** the client sends the same `rendezvous.proto` messages, wrapped in TLS. `rendezvous.proto` and `hbb_common` are untouched.

## 7. Client transport (M5, client side)
- **Connector:** `src/zero_trust/tls.rs` provides a rustls client connector with the Device key as a custom `SigningKey` and a verifier pinned to the root. It is installed at the hbbs/hbbr connect chokepoints listed in `docs/research/rendezvous-transport.md` §4.
- **Under `zero-trust`:** `disable-udp` is forced, `force-always-relay` is forced, direct IP and `direct-server` are refused, and P2P punch/LAN/IPv6 are off.

## 8. Ports (lab)
- Policy API: 21120/tcp (https).
- hbbs: 21115 and 21116/tcp (TLS).
- hbbr: 21117/tcp (TLS).
- The internal hbbs to hbbr ticket channel is not published.
- step-ca: 9100. Authentik: 9000/9443.
