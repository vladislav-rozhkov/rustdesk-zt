---
status: accepted
---
# Two certificates per Peer: Device and Operator

Every Peer, including client-only MSIX peers, holds two kinds of certificate:

- **Device certificate**: a non-interactive machine key in TPM2 or the Secure Enclave. Its SAN carries the Peer's RustDesk ID. It is issued after Helpdesk approval and renewed automatically before its 24h expiry.
- **Operator certificate**, needed only when the Peer acts as Assistant: its key requires user presence once per session. It is issued through Authentik OIDC, carries the username, email and groups, and is re-issued through SSO when it expires.

The Allowlist tuple (user, group, Device) is therefore proven by two independent keys. A stolen SSO session on an unapproved laptop fails. So does an approved laptop used by someone who isn't on the Allowlist.

A single user-presence key was rejected for two reasons. The Device must authenticate to hbbs/hbbr and to other peers without prompting. And an unattended Assistee has nobody present to do Touch ID or Windows Hello.

Groups go in a custom X.509 extension, written by a step-ca template from the id_token `groups` claim. OU was rejected because it is easily misparsed. A Device is identified by the SHA-256 of its public key, never by hostname or RustDesk ID alone.
