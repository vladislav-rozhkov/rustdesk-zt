# Glossary

Domain terms for connection access and the Zero Trust work in this fork.

## Roles

**Assistant**: the RustDesk user who sees and controls another machine. Acts as the client in a session.

**Assistee**: the device being controlled. Acts as the host in a session.

**Peer**: a RustDesk installation in either role. A machine can be an Assistant and an Assistee at different times.

**Client-only peer**: a Peer that can only act as Assistant (the MSIX distribution). It never accepts sessions.

**Helpdesk**: the people who install Peers and approve them through the Policy API.

## Connection modes

**Unattended connection**: a session the Assistee accepts automatically, without any local prompt, because the Assistant's certificate verifies and an allowlist rule grants unattended access.

**Attended connection**: a session where, after the Assistant's certificate verifies, a person at the Assistee also approves it (`click` or `certificate` approve mode).

**Connection Manager (CM)**: the on-host window where the local user sees and accepts or rejects incoming sessions.

## Approval

**Approve mode**: how an incoming session is approved once the certificate has verified:
- `click`: the local user accepts in the CM.
- `certificate`: the local user accepts with TouchID or PIN (default attended mode). On the logon or lock screen it falls back to `click`.
- `unattended`: no prompt; the allowlist alone decides.

The Assistant's certificate is verified in every mode; no approve mode replaces it.
_Avoid_: credential mode, password mode, password-click

**Credential**: the thing an Assistant presents to be authorized. In this fork it is always a certificate plus proof of possession of its key; passwords are not credentials.

## Zero Trust terms

**Zero Trust access**: the trust anchor is a hardware-protected certificate. A session is authorized only when the Assistant proves possession of a certificate whose private key is held in TPM2 (Windows) or the Secure Enclave (macOS) and released after user presence. Both peers verify each other's certificates themselves; the rendezvous server is not trusted to vouch for either.

**Verified identity**: an Authentik SSO identity (user and group claims) carried in a certificate that has verified.

**Device**: a Peer's hardware key, identified by the fingerprint of its public key. Hostnames and RustDesk IDs do not identify a Device.

**Device certificate**: a step-ca certificate binding a Device's non-interactive machine key to the Peer's RustDesk ID. Every Peer has one, including client-only peers. It identifies the Device to other Peers and to the rendezvous server.
_Avoid_: host certificate, machine certificate

**Operator certificate**: a step-ca certificate issued through SSO that carries the Verified identity of the person using a Peer as Assistant. Its key requires User presence on every use.
_Avoid_: user certificate, client certificate

**Host tag**: a label Helpdesk assigns to an Assistee at approval, used by Allowlist rules to target groups of Assistees.

**Cooldown**: the 5-minute delay between announcing a change that widens access (a policy change or an operator's identity change) to Assistees and applying it. Changes that narrow access are applied immediately.

**Identity snapshot**: the user and groups last confirmed by the Policy API for the operator of a Device. An Operator certificate that matches it needs no Cooldown.

**Unreliable clock**: an Assistee clock that a certificate's validity period disagrees with. Attended sessions proceed with a warning; unattended sessions are refused.

**User presence**: a local check (Windows Hello or Touch ID) that a person is at the device, performed once per session before a key is used or a session is accepted.

**Allowlist**: the set of rules, each granting a user or group on a specific Device attended or unattended access to some Assistees (by RustDesk ID or Host tag), that an Assistee accepts. Everything not on it is denied.
_Avoid_: whitelist

**Denylist**: users or Devices that are refused immediately, before their certificates expire.

**Policy bundle**: the Allowlist and Denylist, signed by the policy key, which Assistees cache and enforce on their own.

**Policy API**: the service where Helpdesk approves Peers and edits the Allowlist, and which issues Policy bundles. It can publish policy but cannot make an Assistee accept anything that isn't in a signed Policy bundle.
