---
status: accepted
---
# Access is decided by a signed Policy bundle, per Assistee, enforced locally

The Policy API is a Rust service (axum + SQLite). Helpdesk signs in through Authentik and must be in the group `rustdesk-helpdesk`. The API issues each Assistee its own bundle, signed with an Ed25519 policy key. A bundle contains:
- only the Allowlist rules that target that Assistee;
- the global Denylist;
- the Identity snapshots of the Devices those rules name.

A rule has the shape `{subject: user|group, device: fingerprint, targets: RustDesk IDs or Host tags, access: unattended|attended}`. There are no device wildcards: outsource Devices are approved the same way as staff Devices.

How an Assistee uses the bundle:
- It verifies the signature with the policy public key compiled into the build.
- It caches the last valid bundle, and denies everything when it has none.
- Bundles expire after 7 days. With an expired bundle, unattended access is denied and attended access proceeds with a warning.

Revocation relies on the 24h certificate expiry plus the Denylist. There is no CRL or OCSP.

Three values are built-in settings fixed at build time: the step-ca root fingerprint, the policy public key and the Policy API URL. A local admin on an endpoint can't swap them, and rotating them requires a new release.

## Consequences

- Whoever holds the policy signing key can grant access, subject to the Cooldown. The key is a Docker secret on the server. No second approver is required for now. Every change goes to an append-only audit log naming the approver. This is a known limit.
- Per-Assistee bundles avoid handing every endpoint the full access map.
