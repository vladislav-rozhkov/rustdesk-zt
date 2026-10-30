# M2a key store check (2026-10-30)

The harness includes the product backends from `src/platform/zt_keys/` unchanged via `#[path]`.

## Windows PCP Device key
- SYSTEM, machine scope: create, reopen from a second process (same SPKI), sign, verify with `zt::transcript::verify_signature`, tampered message rejected, second create refused (`0x8009000F`), delete.
- `rustdesk`, user scope (`client-only`): the same.
- DER signatures of 70, 71 and 72 bytes, so the r||s padding and trimming paths ran.

## Windows Hello (Passport) Operator key, console session 1, maintainer at the PIN prompt
- Window-anchored (`RequestCreateForWindowAsync` / `RequestSignForWindowAsync`): create (130 s, including the human), then two signatures (6.3 s and 2.4 s). RSA-2048, 256-byte signatures, verified; tampered message rejected. **The prompts appeared in front of all windows.** This fixes the spike-2 behaviour, where they opened behind other windows.
- No anchor window (fallback API): open the existing key, two signatures (4.0 s and 2.2 s), verified.
- Delete worked.
