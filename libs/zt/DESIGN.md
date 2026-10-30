# `zt` crate: frozen interface (M1)

This crate holds Zero Trust verification shared by the client, the Policy API and the hbbs/hbbr fork.
Use the vocabulary in `GLOSSARY.md`. The decisions behind it are ADR-0002 to 0007 and 0011, and the certificate profile is `docs/zt/cert-profile.md`.

The crate is pure logic. It does no I/O and reads no clock: callers pass `now_unix` (wall clock, seconds) and `now_mono` (a `Duration` since an arbitrary monotonic origin such as boot).
Every security failure returns a typed reason with a stable `code()` string, for logs and `LOGIN_ERROR_MAP`.
Nothing here logs.

The public signatures below are frozen. Changing one needs the lead engineer.

## Constants (`lib.rs`)
- `SKEW_SECS = 300`: allowed clock skew on certificate validity (ADR-0007).
- `COOLDOWN = 300 s`: the monotonic delay before a widening bundle applies (ADR-0006).
- `BUNDLE_MAX_AGE_SECS = 7 days`: maximum bundle lifetime (ADR-0005).
- `type Fingerprint = [u8; 32]`: the SHA-256 of a DER SubjectPublicKeyInfo. Its text form is lowercase hex (`fingerprint_hex`).

## `cert`: chain verification
`verify_chain(chain, kind, anchors, now_unix) -> Result<Certified, Reject>`

The chain is DER certificates ordered leaf first, root last, at most 4. The root is included. Rules:
1. The last certificate's SHA-256(DER) equals `anchors.root_fingerprint`, and it is self-signed.
2. Each certificate's issuer equals the next certificate's subject, and the next certificate's key verifies its signature. Supported certificate signature algorithms are ECDSA P-256/P-384 with SHA-256/384, RSA PKCS#1 v1.5 with SHA-256/384/512, and Ed25519. Anything else gives `UnsupportedAlgorithm`.
3. Every certificate except the leaf has basicConstraints CA=true, and keyCertSign if it carries keyUsage. pathLenConstraint is honoured.
4. The leaf is not a CA. Its keyUsage must be present and include digitalSignature, and its extendedKeyUsage must be present and include clientAuth.
5. Any unknown critical extension in any certificate gives `UnknownCriticalExtension`.
6. **Device** leaf: exactly one URI SAN, starting with `urn:rustdesk-zt:id:`. The ID that follows is non-empty and uses only `[A-Za-z0-9_-]`. The leaf has no email SAN. **Operator** leaf: exactly one email SAN, lowercased into `user`, and no `urn:rustdesk-zt:` URI SAN. If the groups extension `ARC.1` is present, it must be a DER UTF8String holding a JSON array of strings; otherwise the result is `BadGroups`. An absent groups extension means no groups.
7. If the leaf carries the `lab` extension `ARC.2`, then `lab = true`. When `!anchors.accept_lab`, the result is `LabCertificate`.
8. Validity is **reported, not enforced**. `dates_ok` is true only if every certificate satisfies `not_before - SKEW <= now <= not_after + SKEW`. The caller applies ADR-0007.

## `transcript`: proof of possession (ADR-0002, as amended)
The signed bytes are:
`"rustdesk-zt-v1" || lp(purpose) || lp(assistant_id) || lp(assistee_id) || lp(nonce) || lp(assistant_kx_pk) || lp(assistee_kx_pk) || u32be(kx_advertised) || u32be(kx_picked)`

- `lp(x)` is `u32be(len(x)) || x`.
- `purpose` is one of `assistant-device`, `assistant-operator`, `assistee-device`.
- For `assistee-device`, `assistant_id` is always encoded empty.
- The kx public keys are the NaCl box ephemerals: the Assistant's from `PublicKey.asymmetric_value` (`KxTranscript.initiator_pk`), and the Assistee's from its `SignedId` (`responder_pk`).

`verify_signature(spki_der, message, signature)` accepts ECDSA P-256 with SHA-256 and a DER signature, and RSA PKCS#1 v1.5 with SHA-256 and a 2048-8192-bit key. Anything else gives `UnsupportedAlgorithm`.

Signers hash the message with SHA-256 themselves.

`verify_proof(proof, kind, purpose, transcript, anchors, now_unix)` does three things:
1. It runs `verify_chain`.
2. It verifies the signature over `transcript.signed_bytes(purpose)` with the leaf key.
3. For a Device proof, it checks the certificate's RustDesk ID against the ID for that role: `assistant_id` for `assistant-device`, `assistee_id` for `assistee-device`. A mismatch gives `IdMismatch`.

It also requires `kind` to match `purpose`: Operator with `assistant-operator`, Device with the other two.

## `policy`: Policy bundle (ADR-0005)
- **Wire format:** `SignedBundle { payload, signature }` is serialised as JSON with base64 fields. `signature` is Ed25519 over `"rustdesk-zt-policy-v1\0" || payload`.
- **`open_bundle(signed, policy_pk, assistee_id)`** verifies the signature, then parses the payload. It rejects:
  - a `version` other than 1;
  - an `assistee_id` that differs from the local ID;
  - malformed fingerprints, which must be 64 lowercase hex characters.
- **`sign_bundle(bundle, pkcs8)`** is for the Policy API.
- **Expiry:** a bundle is expired when `now_unix > min(expires_at, issued_at + BUNDLE_MAX_AGE_SECS)`.
- **User matching:** all user comparisons are on lowercased email. Group names are compared exactly.

`authorize(bundle: Option<&Bundle>, req, now_unix) -> Verdict` takes `req = { assistant_device, assistant_operator, wanted }` and decides as follows:
1. If there is no bundle, the result is `Deny(NoBundle)`.
2. If the user is on the Denylist, or the Device fingerprint is on the Denylist, the result is `Deny(Denylisted)`.
3. **Unattended:**
   - Both certificates must have `dates_ok`, otherwise `Deny(CertificateDates)`.
   - The bundle must not be expired, otherwise `Deny(BundleExpired)`.
   - There must be an Identity snapshot for the Device fingerprint whose `user` equals the certificate user, otherwise `Deny(NoIdentitySnapshot)`.
   - The effective groups are the certificate groups ∩ the snapshot groups.
4. **Attended:**
   - The effective groups are the certificate groups.
   - If a certificate's dates are bad, add `Warning::UnreliableClock`.
   - If the bundle is expired, add `Warning::BundleExpired`.
5. A rule matches when all of the following hold:
   - `rule.device == hex(device fingerprint)`;
   - a target is `Id(assistee_id)`, or `Tag(t)` with `t ∈ bundle.host_tags`;
   - the subject is `User(user)` or `Group(g ∈ effective groups)`;
   - `rule.access >= wanted`, where `Unattended` also grants `Attended`.
6. If no rule matches, the result is `Deny(NoMatchingRule)`. Otherwise it is `Allow(wanted)`, with the identity and the warnings.

**Widening** is decided by the Assistee, never by a server label. `widens(old, new)` is true when any of these holds:
- the grant set of `new` is not a subset of the grant set of `old`. A grant set is the `(subject, device, access)` entries of the rules whose targets match that bundle's own `assistee_id` or `host_tags`, where Unattended expands to Unattended plus Attended. A missing `old` has an empty grant set.
- a Denylist entry of `old` is missing from `new`;
- an Identity snapshot in `new` has no counterpart in `old`, a different user, or groups that `old` lacks.

## `cooldown`: Cooldown state machine (ADR-0006)
`PolicyState` holds `active: Option<Bundle>` and `pending: Option<(Bundle, since)>`.

`offer(bundle, now_mono)` takes a bundle already returned by `open_bundle`:
- If `bundle.seq <= max(active.seq, pending.seq)`, it returns `Ignored`.
- If `!widens(active, bundle)`, the bundle becomes `active` at once, any pending bundle is dropped, and it returns `Applied`.
- If there is a pending bundle and `!widens(pending, bundle)`, the bundle replaces the pending one and **keeps** its timer. It returns `Pending`.
- Otherwise the bundle becomes pending with `since = now_mono`, and it returns `Pending`.

The other operations:
- **`tick(now_mono)`:** promotes the pending bundle once `now_mono - since >= COOLDOWN`.
- **`restore(active, pending, now_mono)`:** after a restart, the pending timer starts again from `now_mono`.
- **`authorize(&mut self, req, now_unix, now_mono)`:** ticks first, then runs `policy::authorize` on `active`. While a bundle is pending, the session must also be allowed by the pending bundle, and the effective groups are intersected. The Policy API sends full state, so a restriction made during a countdown arrives inside the pending bundle. This rule applies that restriction immediately, while the widening still waits. It adds `Warning::AccessChangePending` while a bundle is pending.

## `tls` (feature `tls`, rustls 0.23 with ring)
TLS 1.3 only, and no session resumption tickets with client auth.

| Function | Role |
|---|---|
| `client_config(chain, signer, root_fp)` | Client with a Device certificate |
| `client_config_anonymous(root_fp)` | Client without a certificate, for Device registration |
| `server_config(chain, key_pkcs8, anchors, require_device)` | Server, requiring or allowing a Device certificate |
| `peer_device(certs, anchors, now)` | Server, after the handshake: which Device the peer is |

**Server certificate check (the two client configs).** The server's presented chain must end in a certificate whose SHA-256(DER) equals `root_fp`. The remaining checks go through rustls' webpki verifier, using that root as the only trust anchor: chain, validity, serverAuth EKU and the name or IP SAN.

**Client signing.** In `client_config`, the client signs with `RemoteSigner`, wrapped as a rustls `SigningKey`. It offers only the scheme of `signer.alg()`: `ECDSA_NISTP256_SHA256` or `RSA_PKCS1_SHA256`. Rustls asks for PKCS#1 v1.5 under TLS 1.3 only in client CertificateVerify for legacy keys, and TLS 1.3 forbids PKCS#1 there. So an RSA (Passport) key can't do TLS 1.3 client auth. Device keys are P-256, so this doesn't arise.

**Client certificate check (`server_config`).** A custom `ClientCertVerifier` runs `cert::verify_chain(.., Kind::Device, anchors, now)` and also requires `dates_ok`, because the server clock is trusted. Handshake signatures are checked with the webpki-supported schemes.

**`peer_device`.** It returns the verified Device from `peer_certificates()`.

## `verdict`
- **`Verdict`** holds `decision`, `identity` and `warnings`.
  - `decision` is `Allow(Access)` or `Deny(DenyReason)`.
  - `identity` is set whenever both certificates verified. It contains `user`, the effective `groups`, `device_fingerprint`, `device_id`, `device_subject` and `lab`.
  - `warnings` contains any of `UnreliableClock`, `BundleExpired` and `AccessChangePending`.
- **`DenyReason`** is one of `NoBundle`, `Denylisted`, `NoMatchingRule`, `CertificateDates`, `BundleExpired`, `NoIdentitySnapshot` and `Certificate(Reject)`.
