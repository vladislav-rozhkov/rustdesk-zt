# Spike: TPM machine key in the Platform Crypto Provider, used as LocalSystem

Date 2026-10-30. Code: `zt/spike/win-tpm/` (windows 0.62, rcgen 0.14 with a custom `SigningKey`, sha2). Build:
`cargo build --release --target-dir C:\Users\rustdesk\target-spike-tpm`.
CLI: `spike create [ec|rsa]`, `csr <id> <out>`, `sign <file>`, `pubkey`, `delete`. Key name `rustdesk-zt-device-spike`,
provider `MS_PLATFORM_CRYPTO_PROVIDER`, flag `NCRYPT_MACHINE_KEY_FLAG` on Create and Open.

Peer: rustdesk-peer, Windows 11, vTPM 2.0. Notes on method: `Z:` is not mapped in the SSH logon session, so the exe went over `scp`
to `C:\zt-spike` (not via the share). "LocalSystem" = scheduled task `/RU SYSTEM` (`C:\zt-spike\runsys.cmd`, each call is a fresh process).

## Results

1. Create as LocalSystem: works.
   ```
   created ec machine key in Platform Crypto Provider
   export policy property = 0x00000000
   export PRIVATE:    0x8009000A Invalid type specified.   (NTE_BAD_TYPE)
   export ECCPRIVATE: 0x8009000A Invalid type specified.
   export RSAPRIVATE: 0x8009000A Invalid type specified.
   ```
   Export policy 0 and every private blob export refused: not exportable.
   Create from the admin SSH user (elevated) also works (`NCryptCreatePersistedKey` needed no extra right); the machine key
   is a single namespace, so the admin-created key and SYSTEM see the same key name (key created by SYSTEM, opened by admin below).
2. Separate LocalSystem processes: `spike pubkey` and `spike csr 123456789 C:\zt-spike\t.csr` both opened the key by name.
   ```
   SPKI sha256 = 70775cec7460949f7311146f9550396af3837fe17d9e756d0373101f9f2c30e8
   ```
   The admin SSH user (elevated Administrators) also opened it, signed, and made a CSR with the same SPKI hash.
3. CSR verification (copied back): `step certificate inspect t.csr` shows `Subject: CN=123456789`, ECDSA P-256, `URI:urn:rustdesk-zt:id:123456789`,
   `Signature Algorithm: ECDSA-SHA256`. `openssl req -verify`: `Certificate request self-signature verify OK`.
   SPKI sha256 from the CSR via openssl = `70775cec...30e8`, identical to `spike pubkey`.
   `spike sign` (DER ECDSA over SHA-256 of a file) verified independently: `openssl dgst -sha256 -verify pub.pem -signature sig.der file` -> `Verified OK`.
4. Lab CA (provisioner `devices`, token minted on rustdesk-server, used once, not saved): `step ca sign` on the peer succeeded.
   `step certificate inspect t.crt`: Issuer `O=RustDesk ZT Lab CA, CN=RustDesk ZT Lab CA Intermediate CA`, Subject `CN=123456789`,
   P-256, Key Usage critical, EKU `Client Authentication`, `URI:urn:rustdesk-zt:id:123456789`, valid 24h1m,
   public key sha256 = `70775cec...30e8` (same key).
5. Standard user (temporary local user `ztstd`; needed `SeBatchLogonRight` granted via secedit to run a scheduled task as it):
   ```
   desktop-sb5ko2i\ztstd
   error: NCryptOpenKey: 0x80090010 Access denied.   (NTE_PERM) for pubkey, csr, sign, delete
   ```
   Non-admin, non-SYSTEM user cannot open the key, as expected. (Machine PCP keys default ACL: SYSTEM and Administrators.)
6. Algorithms: ECDSA P-256 create/finalize/sign works. RSA-2048 `create rsa` works (same non-exportable result; `NCryptSetProperty` length 2048 before finalize);
   the spike's `pubkey` is ECC-only so it errored `0x80090029` on the RSA key (spike limitation, not a TPM one). RSA key deleted, EC re-created.
7. Reboot persistence: yes. The first EC key (`70775cec...30e8`, steps 1-5) was deleted before the RSA test and a new EC key was created afterwards, so the hash changed. Immediately before `shutdown /r /t 3`, in the same ssh command, `runsys.cmd pubkey | findstr SPKI` printed `SPKI sha256 = 46a9f6abd603645c1736af791a7827f447f98b609027be49a2d78170d0b19c4e`; after the peer came back (about 25 minutes), a new SYSTEM process printed the identical line. The machine key survives reboot.
8. Real service: `sc create ztspike binPath= "cmd.exe /c ..." obj= LocalSystem` returned 1053 immediately and the wrapper did not produce output; a non-service exe is not a usable test, so only the scheduled-task SYSTEM identity (same SID S-1-5-18, same token class) was tested. A real service host was not built.

## Gotchas found
- windows 0.62: `NCryptExportKey` export-key arg is `Option<NCRYPT_KEY_HANDLE>`; `NCryptGetProperty` flags need `Win32_Security` feature.
- rcgen 0.14: implement `PublicKeyData` (`der_bytes` = uncompressed EC point, `algorithm`) + `SigningKey::sign` returning an ASN.1 DER ECDSA signature. NCrypt returns raw r||s (64 bytes), so convert to DER. Hash with SHA-256 first, pass the digest to `NCryptSignHash` with no padding info.
- BCRYPT_ECCPUBLIC_BLOB magic 0x31534345 ("ECS1"), then cbKey (32), X, Y.
- Do not call `NCryptFreeObject` on a key before `NCryptDeleteKey` (delete frees the handle).

## Verdict
Yes for the part that was tested: a non-exportable machine-scope ECDSA P-256 key in the TPM through the Platform Crypto Provider can be created by SYSTEM, opened by name in a later separate SYSTEM process, and used to sign a PKCS#10 CSR (rcgen remote key) that step-ca accepted and turned into a Device certificate with the URI SAN and clientAuth; the private key is not exportable; a standard user is denied; Administrators can also use it (so admin-level malware on the host can use the key, though not extract it). ADR-0004's assumption holds, with one open item: a real service host process (only scheduled-task SYSTEM tested).

## Cleanup
Done on the peer: key deleted, tasks zt-spike/zt-std removed, user ztstd deleted, SeBatchLogonRight restored via secedit from the pre-change export (not re-verified), C:\zt-spike removed.
