---
status: accepted
---
# Session recording is deferred; relay-only keeps the door open

Sessions are encrypted end to end between the peers, so the relay sees only ciphertext. The chosen future design keeps the rendezvous server untrusted: hbbr records the ciphertext, and the Assistant seals the session key to a recording public key (key escrow). Terminating encryption at the relay was rejected, because it makes the server a man in the middle.

This implementation does only two things toward recording: it forces relay (ADR-0008), and hbbr logs session metadata (who, when, duration, bytes). Recording itself gets its own ADR and milestone.
