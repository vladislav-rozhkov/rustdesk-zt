---
status: accepted
---
# Widening changes are announced, then applied after a 5-minute Cooldown

The Cooldown gives the team headroom to react when SSO or Helpdesk is compromised. It applies to any change that widens access: a Device approval, a new or broadened rule, or a change to an operator's identity.

**Widening changes.** The change is first announced to all Assistees as a pending signed bundle. The announcement goes over the Policy API's SSE stream, with the 5-minute poll as a fallback. Each Assistee applies the bundle after 5 minutes of its own **monotonic** clock (time since boot), counted from when it received the bundle. A reboot restarts the countdown. A later restriction or cancellation replaces the pending bundle. During a countdown, the CM/tray shows "Access change pending".

**Restrictions.** Removals and Denylist entries are signed and applied immediately.

The Cooldown never trusts the certificate's `notBefore` or any wall-clock time. The server can't shorten it, and can't inject unsigned access.

**Identity changes.** An operator's identity change is detected through the **Identity snapshot**, again without wall-clock time. After each enrollment, the Assistant uploads its new Operator certificate to the Policy API over Device-certificate mTLS.

| Result of comparing with the previous snapshot | Effect |
|---|---|
| Same user and groups | Nothing changes. Unattended access works immediately, so daily re-enrollment costs nothing. |
| Groups added, or a different user on the Device | Widening change, so it goes through the Cooldown |
| Groups removed | Restriction, so it applies immediately |

For unattended access, an Assistee ignores any group in the certificate that isn't in the snapshot. Attended access may use it.

## Considered options

- Requiring the Operator certificate to be at least 5 minutes old: rejected. It trusts certificate time and penalises every re-enrollment.
- Syncing Authentik group membership into the Policy API: rejected for now, because it is an extra integration that can break.
