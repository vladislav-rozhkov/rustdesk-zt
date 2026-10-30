# macOS keychain key + CSR spike

Question: can Rust create a P-256 keychain key, reopen it from a later process, and sign a PKCS#10 CSR that verifies? Plus: what does the real Secure Enclave (SE) path need?

Tags: **[verified here]** (ran on `ssh mac`, macOS 27.2 arm64 VM, no SE, no Touch ID), **[Apple docs: url]**, **[uncertain]**.

## 1. What the spike does

- `src/main.rs`: `spike create | csr <out> | delete`. Env `ZT_KEYCHAIN=<path>` selects the keychain, `ZT_DP=1` uses the data protection keychain, `ZT_ANYAPP=1` creates the key with a no-trusted-list `SecAccess`.
- `security-framework-sys` / `core-foundation` FFI: `SecKeyCreateRandomKey` (EC 256, permanent, `kSecUseKeychain`, label + application tag), `SecItemCopyMatching` to reopen, `SecKeyCreateSignature` to sign. `rcgen` 0.14 builds the CSR via its `SigningKey` + `PublicKeyData` traits (0.14's replacement for 0.13's `RemoteKeyPair`); the private key never leaves the keychain.
- Test keychain: `~/Library/Keychains/zt-test.keychain-db` on the Mac (no auto-lock; password only in `/tmp/fresh.sh` on the Mac). Left in place; `/tmp/fresh.sh` on the Mac recreates it. Built in `~/spike` on the Mac.

## 2. Done-condition results

1. `spike create`, then `spike csr /tmp/t.csr` in a new process **[verified here]**
```
created; SPKI sha256 = c0e4775450a99f9d45125d59d14ed57743f64879e019e5cea314063720d51140
wrote /tmp/t.csr; SPKI sha256 = c0e4775450a99f9d45125d59d14ed57743f64879e019e5cea314063720d51140
```
2. `openssl req -in /tmp/t.csr -noout -verify -text` **[verified here]**: `verify OK`, `Subject: CN=123456789`, `id-ecPublicKey / prime256v1`, `URI:urn:rustdesk-zt:id:123456789`, `Signature Algorithm: ecdsa-with-SHA256`.
3. `step certificate inspect /tmp/t.csr` **[verified here]**: Subject `CN=123456789`, ECDSA P-256, SAN `URI:urn:rustdesk-zt:id:123456789`, `ECDSA-SHA256`. `openssl req -pubkey | openssl pkey -pubin -outform der | shasum -a 256` = `c0e47754...d51140`, identical to `spike create`.
4. Ad-hoc signed (`codesign -s -`) **[verified here]**: works the same (create + csr in separate processes, `verify OK`). The plain binary is already linker-signed ad-hoc (`flags=0x20002(adhoc,linker-signed)`). Keys are bound to the creating binary's code identity: a key created by binary A cannot be used by differently-signed binary B in the same user session (public export `-25293 CSSMERR_CSP_OPERATION_AUTH_DENIED`, signing `-25308 CSSMERR_CSP_NO_USER_INTERACTION`; the legacy ACL would prompt, but SSH has no UI). A rebuild changes the identity too.
5. Bonus **[verified here]**
   - Data protection keychain (`kSecUseDataProtectionKeychain=true`), unentitled, with both linker-signed and ad-hoc signed binaries: `SecKeyCreateRandomKey ... OSStatus -34018 (errSecMissingEntitlement)`, "failed to add key to keychain".
   - `sudo` running `spike csr` against the user's test keychain, key created by the user: works (`wrote /tmp/root1.csr`, same SPKI), also with HOME preserved. Root creating a key in that keychain then reading it from a new root process: works; the user can then read the root-created key too. Root with no `ZT_KEYCHAIN` (its own default keychain): `SecKeyCreateRandomKey -25308 failed to generate CDSA key`.

Gotchas found:
- Legacy (file keychain) keys are CDSA refs: `kSecKeyAlgorithmECDSASignatureMessageX962SHA256` returns `-50 algorithm not supported by the key`; use `...DigestX962SHA256` and hash the message yourself. Whether SE keys accept the message variant is **[uncertain]**; pre-hashing and the digest variant is the safe common path.
- A `kSecClassKey` query by label/tag matches both private and public key items; set `kSecAttrKeyClass`. Exporting the public key from a reopened private ref failed `-25293` in some runs; looking up the public key item separately is reliable.
- `SecItemDelete` with the private-key query leaves the public key item; delete both classes (the spike does). Stale items from earlier binaries produced confusing -25293/-25308 errors during this spike.

## 3. Real path: SE Device key used by a root LaunchDaemon

Nothing here was testable (no SE).

- Apple DTS: "We don't support accessing the data protection keychain or the SE from a `launchd` daemon." and "Using the SE from a `launchd` daemon is not supported. Please don't go down this path." **[Apple docs: https://developer.apple.com/forums/thread/799625]** (DTS forum answer, not formal documentation).
- Later DTS reply: the data protection keychain "is not available to third-party `launchd` daemons" (per TN3137), so SE was unavailable to daemons when the DP keychain was the only way. With CryptoKit (`SecureEnclave.P256.Signing.PrivateKey`) a key can be created without the keychain: "AFAICT this does actually work", but "I don't have an official answer" on support. **[Apple docs: https://developer.apple.com/forums/thread/804612]**
- CryptoKit's default accessibility is `kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly`: before any user has logged in, use fails `errSecInteractionNotAllowed (-25308)`; DTS suggests `kSecAttrAccessibleAlways` (deprecated) if the daemon must work pre-login. **[Apple docs: https://developer.apple.com/forums/thread/804612]**
- "The Secure Enclave doesn't store keys", it wraps them; the blob can be kept in a file or the keychain (same thread). So a daemon could keep the CryptoKit `dataRepresentation` in a root-owned file. One forum user reports storing it in the System keychain as a generic password, unsanctioned. **[Apple docs: https://developer.apple.com/forums/thread/799625]** **[uncertain]** whether the blob is usable by a process other than its creator.
- Older reports: SE key creation worked as root from a shell but failed under launchd (`errSecInternal` / generic failure). **[Apple docs: https://developer.apple.com/forums/thread/115833 , https://developer.apple.com/forums/thread/129563]** (forum reports, pre-CryptoKit guidance).
- Does an SE key need the DP keychain? With `SecKeyCreateRandomKey` + `kSecAttrTokenIDSecureEnclave`: in practice yes (Smallstep mackms sets `kSecUseDataProtectionKeychain` for SE keys; `docs/research/step-hardware-keys.md` section 3). With CryptoKit: no keychain needed. SE keys in the System/file keychain: **[uncertain]**, no documentation found.
- Entitlements: `keychain-access-groups` and `com.apple.application-identifier` (`TEAMID.com.rustdesk...`) are restricted entitlements; on macOS they need an embedded provisioning profile (`Contents/embedded.provisionprofile`) matching the App ID, otherwise launch is refused or keychain calls return -34018. **[uncertain: general knowledge; Apple pages (sharing-access-to-keychain-items..., TN3137) returned only titles when fetched; verify]**. Observed here: unentitled gives -34018 (section 2, step 5).
- A bare executable cannot carry a provisioning profile; a LaunchDaemon helper inside `RustDesk.app/Contents/MacOS/` could share the bundle's profile **[uncertain]**.
- Access group naming: `<TeamID>.<reverse-dns>` (e.g. `ABCDE12345.com.rustdesk.zt`), listed in `keychain-access-groups` of the daemon, the `--server` agent and the GUI, all signed by the same team. **[uncertain]**
- For the software stand-in, root is not a blocker: root could use the user's file-keychain key here. For hardware the blocker is Apple support, not permissions.

## 4. Operator key: SE key with user presence, used from the per-user GUI

Not testable here (no Touch ID).

- `kSecAccessControlUserPresence`: Touch ID or device passcode fallback. `kSecAccessControlBiometryCurrentSet`: biometry only, key invalidated when enrolled fingerprints change, no passcode fallback (mackms `bio=true`, `docs/research/step-hardware-keys.md` section 3). Add `.privateKeyUsage` for SE keys. **[Apple docs: https://developer.apple.com/documentation/security/secaccesscontrolcreateflags]** (from memory, page not read).
- The GUI runs in a user login session, so the DP keychain is available there (TN3137 excludes only daemons). With `SecKeyCreateRandomKey` + DP keychain it needs `keychain-access-groups` + profile as above. With CryptoKit `SecureEnclave.P256.Signing.PrivateKey(accessControl:)` and RustDesk storing `dataRepresentation` itself, no keychain entitlement is needed for the key **[uncertain]**.
- Mac without Touch ID: UserPresence falls back to passcode; BiometryCurrentSet cannot be created **[uncertain]**.
- A prompt needs a UI session; whether the `--server` agent can show the LAContext prompt without UI is **[uncertain]**.

## 5. Verdict

**Works with changes; the Device key in a root daemon is unsupported by Apple and is a risk, not a given.** The software stand-in is fully verified: keychain key, reopened in a new process, rcgen CSR signed through an external signer, `openssl` verify OK, `step certificate inspect` OK, fingerprint matches (keys are tied to the creating binary's code identity). For hardware: (a) the Operator key (SE + UserPresence) in the per-user GUI is the mainstream path, needing a Developer ID signature with `keychain-access-groups` and an embedded profile, or CryptoKit with self-stored blobs; (b) the Device key in a root LaunchDaemon via the data protection keychain is explicitly "not supported" by Apple DTS; it works only through CryptoKit `SecureEnclave` with RustDesk storing the wrapped key itself (DTS: "does actually work", no official support), with accessibility chosen to survive pre-login. ADR-0004's "both keys in Secure Enclave in RustDesk's keychain group, Device key used by the root service" should become: Device key = CryptoKit SE key with a self-stored blob (no keychain group), accepted as unsupported-but-working with a fallback decision if Apple breaks it; Operator key = SE + UserPresence in the GUI. An on-hardware spike (real Mac, Developer ID cert, LaunchDaemon started at boot, before and after login) is needed before building.

## 6. Open questions

- Does a CryptoKit-wrapped SE key blob work from a LaunchDaemon at boot on real hardware, before and after login? Is it usable by a process other than its creator?
- Exact entitlement/profile requirements for a Developer ID app plus an embedded LaunchDaemon helper.
- Calling CryptoKit from Rust (Swift static lib or C shim) versus Security.framework only.
