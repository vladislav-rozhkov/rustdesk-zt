---
status: accepted
---
# Peers verify each other end to end, bound to the session transcript

The rendezvous server is not trusted to vouch for anyone. Each peer verifies the other's certificate chain against the pinned step-ca root, and proves it holds its private key by signing a transcript. The transcript contains:
- the domain tag `rustdesk-zt-v1`;
- both RustDesk IDs;
- a 32-byte nonce from the Assistee (a new `Hash` field, tag 3);
- both ephemeral key-exchange public keys.

The proofs travel as follows:
- The Assistant sends both of its certificate chains and both signatures in new `LoginRequest` fields (tag 20 onwards).
- Before login, the Assistee signs the same transcript with its Device key.
- The Assistant checks that the RustDesk ID in the Assistee's Device certificate equals the ID it dialed.

Both sides refuse to fall back to an unencrypted connection, because without the key exchange there is nothing to bind the signatures to.

**Amended 2026-10-30.** The Assistee signs before it receives the `LoginRequest`, so it does not yet know the Assistant's RustDesk ID. Its Device proof therefore leaves the Assistant ID field empty. It still binds the Assistee ID, the nonce, both ephemeral key-exchange public keys and the key-exchange versions. Every signature also starts with a purpose label after the domain tag, `assistant-device`, `assistant-operator` or `assistee-device`, so a signature made for one purpose can't be replayed as another. The Assistee's chain and signature travel in new `Hash` fields 4 and 5, next to the nonce. The Assistant's two signatures cover the full transcript, including both IDs. This was the maintainer's decision.

All message changes are in `libs/base/protos/message.proto`, which this fork owns, so `hbb_common` is untouched. Freshness comes from the nonce, never from the Assistant's clock.

## Considered options

- Trusting the existing rendezvous-signed `IdPk` for the Assistee's identity: rejected, because it makes hbbs a trust anchor.
- Reusing the password `challenge` as the nonce: rejected, because at 6 characters it is too short.
