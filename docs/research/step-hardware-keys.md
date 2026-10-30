# step CLI and hardware-bound keys (Windows TPM2, macOS Secure Enclave)

Research date 2026-10-30. Sources: master branches of smallstep/cli, smallstep/step-kms-plugin (v0.17.0), smallstep/crypto (v0.91.0, per cli go.mod) and smallstep/certificates (v0.30.2, per cli go.mod), read from raw.githubusercontent.com. Microsoft and Apple behaviour is marked **[knowledge]** where it was not re-fetched. smallstep.com docs pages were not read in full (fetch declined mid-session), so template/provisioner docs claims come from source code. Nothing was installed.

## 0. Headline findings

1. `step ca certificate` cannot use a hardware key. `command/ca/certificate.go` always generates a software key (`flow.CreateSignRequest` -> `keyutil.GenerateKey`) and writes it to the `<key-file>` argument ("File to write the private key"). The `--kms` flag is registered but the file only reads it to reject `--attestation-uri` + `--kms`. Required flow: create key with `step-kms-plugin`, make a CSR with `step certificate create --csr --key <uri>`, then `step ca sign <csr> <crt>`.
2. `step` has no KMS drivers for these backends; it shells out to the `step-kms-plugin` binary (`internal/plugin`, `cryptoutil.newKMSSigner`), which must be on PATH or in `$(step path --base)/plugins`. The plugin links in awskms, azurekms, capi, cloudkms, mackms, pkcs11, platform (`kms:`), softkms, sshagentkms, tpmkms, yubikey. v0.17.0 ships windows amd64/arm64 zips and darwin amd64/arm64 tarballs. An MSIX bundling `step` must also bundle `step-kms-plugin`.
3. No step backend can gate a Windows key on Windows Hello. capi/tpmkms contain no Passport KSP reference, no `NCRYPT_UI_POLICY`, no silent flag.
4. macOS `mackms` supports `se=true` and `bio=true`, but has no access-group parameter and requires code-signing/entitlements; sharing the key with RustDesk is doubtful (section 3).
5. Windows `tpmkms` keys are real CNG keys in the Microsoft Platform Crypto Provider with container name `app-<name>`; Rust can open them via NCrypt (section 4).

## 1. KMS URIs

| URI | Windows | macOS | Key types |
|---|---|---|---|
| `tpmkms:` | yes, via PCP/CNG | not useful (no TPM) | RSA (PKCS1v15/PSS, default 2048), ECDSA P-256/384/521 at KMS layer; Windows PCP creator handles RSA, ECDSA_P256, ECDSA_P384. AKs: RSA 2048 only |
| `capi:` (Windows only, `//go:build windows && !nocapi`) | yes | no | ECDSA P-256 (default)/P-384/P-521, RSA |
| `mackms:` | no | yes | Keychain: EC P-256/384/521, RSA (default 3072). Secure Enclave: EC only (P-256, or P-384 via SHA384; RSA and P-521 rejected). Apple documents only P-256 for SE: P-384 [uncertain] |
| `pkcs11:` | needs vendor module | needs vendor module | module dependent |
| `kms:` (platform) | maps to tpmkms with `enable-cng=true`; `backend=capi` selects capi | maps to mackms | as backend |

Platform `kms:` mappings (crypto/kms/platform/kms_windows.go, kms_darwin.go):
- Windows `kms:name=X;hw=true` -> tpmkms. With `backend=capi` -> `capi:key=X;provider=Microsoft Platform Crypto Provider;skip-find-certificate-key=true`.
- macOS `kms:name=X;hw=true` -> `mackms:label=X;se=true;keychain=dataProtection`.

### Flow (key, CSR, certificate)

```
step-kms-plugin create tpmkms:name=device                    # EC P-256 default
step-kms-plugin create --kty EC --crv P384 tpmkms:name=k
step-kms-plugin create --kty RSA --size 4096 tpmkms:name=r
step-kms-plugin create 'mackms:label=operator;se=true;bio=true'   # form from mackms doc comment
step certificate create --csr --key 'tpmkms:name=device' device device.csr
step ca sign --provisioner authentik --console operator.csr operator.crt   # OIDC
step ca sign --token "$OTT" device.csr device.crt                          # JWK
step-kms-plugin certificate --import cert.pem tpmkms:name=my-key           # store cert with key
```
`create --json` prints the URI to reuse; the mackms response URI is `mackms:label=..;tag=..;hash=<sha1 pubkey>[;se=true][;bio=true]`. `step ca sign` flags: `--token --provisioner --not-after --not-before --set --set-file --console --kms`. `step certificate create --csr` with a `bio=true` key will sign with the key and thus prompt [not verified live].

## 2. Windows Hello / user-presence gating

- tpmkms: no user-presence option. `pcp_windows.go` creates keys with `NCryptCreatePersistedKey`, optional `Length`, and `PCP_KEY_USAGE_POLICY` only when policy != 0 (application keys pass 0). No UI policy.
- capi URI params: `provider, key, sha1, key-id, store-location, store, intermediate-store(-location), cn, serial, issuer, friendly-name, description, key-spec, skip-find-certificate-key, delete-key, key-scope`, plus PIN. Providers: Microsoft Software KSP (default; only one `ImportKey` supports), Microsoft Smart Card KSP (CreateKey refuses it), Microsoft Platform Crypto Provider. Passport is not mentioned. With PCP, capi returns "user store cannot be used with the Microsoft Platform Crypto Provider" (`getKeyFlags`), so capi+PCP key creation is machine-store only. PIN for PCP is set by hashing it (UTF-16) into `NCRYPT_PCP_USAGE_AUTH_PROPERTY`. No `NCRYPT_UI_POLICY`, no `NCRYPT_SILENT_FLAG`.
- Closest in step: a PCP key with a PIN authValue through capi. This is a secret passed in the URI, not a Hello prompt.
- Alternative, RustDesk creates the key itself [knowledge, not re-verified]: `KeyCredentialManager.RequestCreateAsync` creates a key in the Microsoft Passport KSP (NGC; TPM-backed when available); each `RequestSignAsync` shows the Hello prompt. Public key via `RetrievePublicKey`. I believe KeyCredential keys are RSA 2048 only [uncertain], so P-256 for the Operator key may not be possible. RustDesk would build the CSR (sign CertificationRequestInfo via RequestSignAsync) and run `step ca sign operator.csr operator.crt`. This works since `step ca sign` takes any CSR file. Whether PCP honours `NCRYPT_UI_POLICY` is unknown to me [uncertain].

## 3. macOS mackms (crypto/kms/mackms/mackms.go)

- Params: `label` (kSecAttrLabel; required for create/delete), `tag` (kSecAttrApplicationTag, default `com.smallstep.crypto`, `tag=` unsets), `hash` (kSecAttrApplicationLabel = SHA-1 of pubkey), `se`, `bio`, `keychain` (`dataProtection`|`login`), cert lookup params. No `access-group`; `kSecAttrAccessGroup` does not appear in the file.
- `se=true`: doc says "requires the application to be code-signed with the appropriate entitlements". Key made with `SecKeyCreateRandomKey`, `kSecAttrTokenID=SecureEnclave`, access control `kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly` + `kSecAccessControlPrivateKeyUsage`.
- `bio=true`: adds `kSecAccessControlAnd | kSecAccessControlBiometryCurrentSet`; doc: sign/verify "require Touch ID or Face ID", requires SE. BiometryCurrentSet invalidates the key if fingerprints are added/removed; no passcode fallback.
- Lookup (`getPrivateKey`): `SecItemCopyMatching` on class key / private / label / tag / hash, `kSecUseDataProtectionKeychain` true for SE keys. No access group in the query.
- DP keychain: comment says Apple recommends always setting it and that it "requires a code-signed application".

Cross-app use by RustDesk [inference from Apple semantics, not verified]: with no access group given, a DP-keychain item goes to the creating binary's default group (first `keychain-access-groups` entry / application-identifier, team-ID prefixed). A different app with another team ID or group cannot find it. A separately installed `step-kms-plugin` signed by Smallstep (if signed with those entitlements at all; unknown) therefore creates keys RustDesk cannot see. Options: (a) RustDesk creates the SE key itself via Security.framework and passes a CSR to `step ca sign` (simplest); (b) ship a fork-signed `step-kms-plugin` under RustDesk's team ID/access group; (c) software/login-keychain key (not hardware bound). Unsigned or unentitled binaries get errSecMissingEntitlement (-34018) [knowledge].

## 4. Windows TPM keys from Rust via NCrypt

Verified from `tpm/internal/key/pcp_windows.go`, `tpm/names.go`, `tpm/key.go`, `kms/tpmkms/tpmkms.go`:
- tpmkms on Windows calls `NCryptOpenStorageProvider("Microsoft Platform Crypto Provider")` and `NCryptCreatePersistedKey` with container name `app-<name>` (`prefixKey`; AKs use `ak-`). `key-scope=machine` adds `NCRYPT_MACHINE_KEY_FLAG` (0x20); the returned URI keeps `;key-scope=machine`. Default scope is the current user's key store.
- So Rust can `NCryptOpenStorageProvider(MS_PLATFORM_CRYPTO_PROVIDER)`, `NCryptOpenKey(hProv, &h, "app-<name>", 0, flags)` (flags = `NCRYPT_MACHINE_KEY_FLAG` for machine keys) and `NCryptSignHash` (ECDSA gives raw r||s; hash the challenge first). For a LocalSystem service use `key-scope=machine`; user-scope keys sit in the creating user's profile store and LocalSystem will not see them [knowledge of CNG]. Whether `step-kms-plugin create` exposes `key-scope` through its CLI path: it is a URI parameter of tpmkms (`tpmkms:name=device;key-scope=machine`), so should work [not run].
- Storage directory ("dirstore"): metadata JSON for keys the KMS manages. Library default is the relative path `tpm` (CWD-relative) unless `storage-directory` is set in the URI/options; "By default newly created TPM objects won't be persisted, so can't be readily used" (source comment). Default used by step-kms-plugin not verified. NCrypt itself needs only the container name, not the dirstore. Use an absolute `storage-directory=C:\ProgramData\...` for any step operation by another account.
- `enable-cng=true` (default via `kms:`) puts certs in the Windows cert store (user `My`; `store-location=machine` optional) and associates them to the key via `capi:key=app-<name>;provider=Microsoft Platform Crypto Provider;skip-find-certificate-key=...`.
- Cross-process: any process of the same user (user scope) or any admin/SYSTEM process (machine scope) can open by name [knowledge]; TPM key blob is bound to that TPM.

## 5. OIDC provisioner

- Non-interactive-ish: omit `--token`, pass `--provisioner/--issuer <name>`; CLI runs the OIDC flow (`step oauth`) in the browser, or with `--console` in the terminal (doc: "Completes the flow inside the terminal instead of opening a browser"). Doc examples: `step ca certificate joe@example.com joe.crt joe.key --issuer Google --console`; `step ca certificate --token $(step oauth --oidc --bare) ...`. Same for `step ca sign`. For OIDC, `certificate.go` skips the CN check ("validated on the server side").
- Default SANs (certificates `oidc.go` AuthorizeSign): email, plus URI SAN `iss#sub` when issuer is a URL.
- id_token payload struct has `groups []string`; provisioner `groups`/`admins`/`domains` options validate it.
- Template data: `data.SetToken(<token claims>)` is set (`oidc.go`, key `Token`), so `.Token.email`, `.Token.groups`, `.Token.sub` are available to templates. Authentik must emit `groups` in the id_token (scope mapping) and the client must request it [uncertain; stock `step oauth` scopes not checked].
- Default X.509 template: `{"subject": {{ toJson .Subject }}, "sans": {{ toJson .SANs }}, "keyUsage": [...], "extKeyUsage": ["serverAuth","clientAuth"]}`. Template vars include `.Subject .SANs .Insecure.CR .Token .Webhooks`. Custom extension JSON (`x509util.Extension`): `{"id": "<oid>", "critical": false, "value": <[]byte, base64 in JSON>}` in an `"extensions"` array. The value must be DER; building DER inside a template (e.g. via helper functions) not verified [uncertain]. Easier: carry groups as a SAN URI/otherName or subject OU.

## 6. JWK tokens and renewal

- `step ca token <subject> --san A --san B`: the token's `sans` claim; per flag text the CSR SANs must match the token SANs 1:1. `--san` is incompatible with `--ssh/--host/--principal/--revoke`. Other flags: `--not-after/--not-before/--cert-not-after`, `--key`, `--kms` (e.g. `--kms yubikey:... --key yubikey:slot-id=82`), `--x5c-*`, `--renew`; CSR confirmation (`cnf`) claim support exists. With JWK, `step ca certificate` errors if subject differs from the token's CN.
- `step ca renew <crt> <key-or-uri>`: key may be a KMS URI (`step ca renew yubikey.crt 'yubikey:slot-id=9a?pin-value=123456'`, or `--kms <uri> crt 'pkcs11:id=4001'`); `tlsLoadX509KeyPair` calls `cryptoutil.CreateSigner(kms, keyFile)`, which calls step-kms-plugin, so tpmkms/capi/mackms URIs work the same [not run]. Renew keeps the same key.
- Flags: `--daemon` (default renew at 2/3 of validity), `--expires-in`, `--renew-period` (needs `--daemon`; exclusive with `--expires-in`), `--exec`, `--pid/--signal`, `--out`, `--force`, `--mtls[=false]`. `--expires-in` must be less than the cert validity.
- Expired certs: `DefaultAuthorizeRenew` rejects if renewal is disabled, cert not yet valid, or expired and `!AllowRenewalAfterExpiry`. Provisioner claims `allowRenewalAfterExpiry: true` / `disableRenewal`. CLI doc: mTLS renewal works "except when the certificate is expired and renewal after expiry is allowed by the CA" (expired cert requires token-based renew: `api/renew.go` accepts `Authorization: Bearer`). Exact CLI invocation for post-expiry renewal not traced [uncertain]; `--mtls=false` is the token path.

## 7. Duration limits

- Global defaults (`authority/config/config.go`): TLS min 5m, max 24h, default 24h. User SSH 5m/24h/16h; host SSH 5m/30d/30d.
- Provisioner `claims`: `minTLSCertDuration`, `maxTLSCertDuration`, `defaultTLSCertDuration`. `claims.go`: if the provisioner default is below the global min, effective min drops to the default; if above the global max, effective max rises to the default. So a provisioner default >24h widens the cap; keep default <= 24h, and set `maxTLSCertDuration` explicitly.
- Signing applies `profileDefaultDuration(default)` and `newValidityValidator(min, max)`: a `--not-after` beyond max errors, no clamping.
- Renewed lifetime equals prior lifetime [knowledge, not verified].

## Uncertain / open items

1. Whether Smallstep's released darwin `step-kms-plugin` carries entitlements needed for `se=true`; otherwise errSecMissingEntitlement.
2. Cross-app SE key visibility (access-group inference).
3. P-384 on Secure Enclave.
4. Hello gating via PCP NCrypt UI policy; ECDSA in KeyCredentialManager.
5. Authentik `groups` in id_token; DER building for custom extensions in templates.
6. Default tpmkms storage dir used by step-kms-plugin on Windows.
7. CLI flags for post-expiry renewal.
8. Live prompt behaviour of `bio=true` during CSR signing.
