---
status: accepted
---
# Attended sessions tolerate an Unreliable clock; unattended sessions do not

Industrial Assistees often have wrong clocks, and an Assistee can't always tell "my clock is ahead" from "the certificate has expired".

Validity periods are checked only against the verifier's clock, with ±5 minutes of skew allowed. The Assistant never checks the dates on its own certificates.

In an **attended** session, if the validity check is the only failure, the session proceeds and the CM shows a red banner: "Assistee clock unreliable — certificate dates not checked". The human at the Assistee is the backstop. The chain, the signatures, the Policy bundle and the Denylist are still enforced.

In an **unattended** session, any validity failure denies the session.
