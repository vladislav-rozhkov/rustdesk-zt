# Certificate profile

Fixed by the lead engineer for M0; `libs/zt` parses exactly this.

OID arc: `1.3.6.1.4.1.32473.946368395`. **Placeholder**: it sits under IANA's documentation PEN 32473 (RFC 5612) and must be replaced with the company's own PEN arc before release. Every component must stay below 2^31: Go's `crypto/x509` (used by step-ca) rejects larger OID components, so a UUID arc under `2.25` cannot be used. Written `ARC` below.

| Item | Encoding |
|---|---|
| RustDesk ID (Device certificate) | URI SAN `urn:rustdesk-zt:id:<RustDesk ID>`; exactly one |
| Groups extension (Operator certificate) | OID `ARC.1`, non-critical; value is a DER UTF8String whose content is a JSON array of group names, e.g. `["rustdesk-helpdesk","ops"]` |
| `lab` extension | OID `ARC.2`, non-critical; value DER NULL (`05 00`) |
| Operator identity | email SAN from the id_token (step-ca OIDC default) and URI SAN `iss#sub` |
| Device fingerprint | SHA-256 of the certificate's DER SubjectPublicKeyInfo, lowercase hex |

step-ca provisioners:

| Name | Type | Issues | Template adds |
|---|---|---|---|
| `authentik` | OIDC | Operator certificate | groups extension from `.Token.groups` |
| `devices` | JWK (one-time tokens minted by the Policy API) | Device certificate | URI SAN from the token |
| `authentik-lab` | OIDC | Operator certificate, `zt-lab` builds | as `authentik`, plus `lab` |
| `devices-lab` | JWK | Device certificate, `zt-lab` builds | as `devices`, plus `lab` |

All four: `maxTLSCertDuration` and `defaultTLSCertDuration` 24h, extended key usage `clientAuth`, key usage `digitalSignature`.
