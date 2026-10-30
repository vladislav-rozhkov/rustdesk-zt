---
status: accepted
---
# RustDesk owns the hardware keys; `step` only talks to the CA

The `step` CLI can't be the key owner. Its `capi` and `tpmkms` backends have no Passport (NGC) support, so it can't create a key that requires Windows Hello. On macOS, a Secure Enclave key created by a separately signed `step` binary is stored in that binary's keychain access group, where RustDesk likely can't use it. Details are in `docs/research/step-hardware-keys.md`.

So RustDesk creates and uses both keys itself:

| Platform | Operator key | Device key |
|---|---|---|
| Windows | `KeyCredentialManager` (Passport KSP). Windows Hello prompts on every signature. Likely RSA-2048 only. | TPM machine key in the Microsoft Platform Crypto Provider |
| macOS | Secure Enclave, in RustDesk's keychain group, with user-presence access control | CryptoKit `SecureEnclave` key; RustDesk stores the wrapped key blob itself in a root-only file, with no keychain group |

RustDesk also writes the certificate requests (CSRs). The `step` binary only runs `step ca sign`, plus renewal. It is installed separately for EXE/dmg installs and bundled in the MSIX.
- For the Operator certificate, `step` runs the OIDC browser flow.
- For the Device certificate, it uses a JWK one-time token.

`step-kms-plugin` is not used.

This keeps the user's requirement that the existing step installation does the CA work, while the keys never leave hardware.

**Amended 2026-10-30 (spike 3, `zt/spike/mac-keychain/NOTES.md`).** The macOS Device key was first planned in RustDesk's keychain group. Apple DTS states that a `launchd` daemon can't use the data protection keychain or the Secure Enclave through it (https://developer.apple.com/forums/thread/799625). A CryptoKit `SecureEnclave` key with a self-stored blob is reported to work from a daemon, but without official support (https://developer.apple.com/forums/thread/804612). Before first login it needs an accessibility of "always". The maintainer chose the CryptoKit blob. It must be verified on real hardware through the manual checklist, because the lab Mac has no Secure Enclave.

**Amended 2026-10-30 (process model).**
- **Who holds the Device key:** on Windows it is the `--server` process, which runs as SYSTEM in the user's session. On macOS it is the root daemon. RustDesk's other processes run as the logged-on user, and they ask that privileged process to sign over the existing IPC. The Windows main pipe admits only peers in the same session, or SYSTEM, running the same executable.
- **The resulting signing service:** a local process that passes that check can obtain Device signatures. It can never obtain Operator signatures, because those need User presence. This is a known limit.
- **MSIX:** the client-only build has no service, so its Device key is a **user-scope** Platform Crypto Provider key, still TPM-bound and non-exportable. That gives one Device per Windows user.
- **Portable mode:** an uninstalled copy is not supported under `zero-trust` and refuses to enroll.

These were the maintainer's decisions.

A spike must prove these three points before anything is built on them:
1. A Passport key can sign a CSR.
2. The macOS root service can use the Secure Enclave Device key.
3. `step ca sign` with Authentik OIDC works.
