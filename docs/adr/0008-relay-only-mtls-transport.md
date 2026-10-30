---
status: accepted
---
# hbbs/hbbr are reached over mTLS, and every session is relayed

**Mutual TLS with the server.** Peers authenticate to hbbs and hbbr with their Device certificate over mutual TLS. They verify the server's step-ca certificate against the pinned root.

**Registration and hbbs.** Registration always uses TCP, through the client's existing `disable-udp` path, because UDP can't carry mTLS. The hbbs fork adds TCP registration. It also:
- refuses to register an ID that differs from the RustDesk ID in the Device certificate;
- enforces the device-and-target part of the policy, since it never sees Operator certificates;
- refuses to broker a connection for a pair that isn't approved.

**hbbr.** hbbs issues a short-lived signed relay ticket `{uuid, Assistant Device fingerprint, Assistee Device fingerprint}`. hbbr pairs two sockets only when each side's mTLS certificate matches that ticket.

**No direct connections.** Peer-to-peer connections are disabled: TCP, UDP and IPv6 hole punching, LAN direct, direct IP and `direct-server`. Every session therefore passes through infrastructure we control, so session recording can be added reliably later (ADR-0010).

The server checks are defence in depth. The end-to-end peer verification of ADR-0002 still decides.

The client-side TLS connector lives in this repo's client code, not in `hbb_common`. If touching `hbb_common` turns out to be unavoidable, the change must be minimal and justified in the PR.

## Considered options

- WebSocket mode behind an mTLS reverse proxy: needs no TLS code in hbbs. Rejected because hbbs still can't bind the registered ID to the certificate, and this mode skips the NaCl key exchange with hbbs.
- Signed rendezvous messages: rejected because they require changing `rendezvous.proto` in `hbb_common`.
