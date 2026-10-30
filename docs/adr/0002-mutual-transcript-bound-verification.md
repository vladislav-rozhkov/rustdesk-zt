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

All message changes are in `libs/base/protos/message.proto`, which this fork owns, so `hbb_common` is untouched. Freshness comes from the nonce, never from the Assistant's clock.

## Considered options

- Trusting the existing rendezvous-signed `IdPk` for the Assistee's identity: rejected, because it makes hbbs a trust anchor.
- Reusing the password `challenge` as the nonce: rejected, because at 6 characters it is too short.
