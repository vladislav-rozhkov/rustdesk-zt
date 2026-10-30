# win-passport spike: NOTES (incomplete, blocked on the Hello prompt)

Code: `Cargo.toml`, `src/main.rs` (CLI `supported|create|pubkey|csr <out>|delete`; rcgen `SigningKey` impl whose `sign` calls `KeyCredential::RequestSignAsync`, algorithm PKCS_RSA_SHA256, RSAPublicKey parsed out of the Hello SPKI). Builds clean with windows 0.62.2 / rcgen 0.14.10.
Build: `cargo build --target-dir C:\Users\rustdesk\target-spike-passport`; exe copied to `C:\Users\rustdesk\zt-spike\spike.exe`.

## Step 1: session-1 launch works
Scheduled task `zt-passport` (`/RU rustdesk /IT`, created with `/Create ... /F`; `/Change` prompts for a password, so recreate instead) running a cmd that prints its session id:
```
1
desktop-u10vhkl\rustdesk
```
`spike supported` from the task: `session id: 1`, `IsSupported: true`.

## Step 2: `spike create`, blocked
`runner.cmd` -> `run1.cmd` runs supported, create, pubkey, csr, csr (second CSR for the caching bonus), output to `zt-spike\out1.txt`. Started 15:31:29. Output stopped at:
```
create: HELLO PROMPT MAY APPEAR NOW
```
`RequestCreateAsync(..., ReplaceExisting)` had not returned after 11+ minutes. `spike.exe` (pid 13028) was still alive in session 1. Unknown: whether the prompt is showing on the desktop waiting for the PIN, or Hello has no anchor window in a console app and never displayed it. A screenshot task from session 1 also failed (exit 1), so I could not look at the screen.
So key creation prompts (or hangs), i.e. at least 1 prompt for create, but nothing past it is verified. Steps 3-7 not run. No token was fetched.

## Next
If the maintainer answers the pending prompt, the running process continues and `out1.txt` fills (create, pubkey, csr x2; expect 2 more prompts). If nothing is on screen, kill it and try the anchored variant (IKeyCredentialManagerInterop::RequestCreateForWindowAsync with GetConsoleWindow or a hidden window), not yet written.
Re-run: `schtasks /Run /TN zt-passport` (task and scripts in `C:\Users\rustdesk\zt-spike`), then read `out1.txt`.

## Completion (lead engineer, 2026-10-30 15:47-15:50)
- The `create` step waited 939 s only because the Windows Security dialog opened *behind* other windows. The console app has no owner window. Once the maintainer found the dialog and entered the PIN, `RequestCreateAsync` returned status 0. **For M2:** anchor the prompt with `IKeyCredentialManagerInterop::RequestCreateForWindowAsync` / `RequestSignForWindowAsync`, using the CM or main window HWND.
- Key: RSA 2048 (SPKI `rsaEncryption`). The SPKI sha256 is `5d5f04402df9432814b4e29b91baeb858c8a8091eaa54c9698ef2de2844ee9d3`. `pubkey` gives the same value from a new process.
- `csr1` and `csr2` each called `RequestSignAsync` (status 0, 3.3 s and 1.6 s). The maintainer saw **one Hello dialog per signature**, two in total, so presence is not cached between signatures.
- `openssl req -verify` printed `self-signature verify OK` for both CSRs, with `sha256WithRSAEncryption`.
- `step ca sign --provisioner authentik --token <alice id_token> alice.csr alice.crt` printed `✔ Certificate: alice.crt`. The certificate carries the SAN `email:alice@zt.lab`, `URI:http://192.168.0.214:9000/application/o/step-ca/#<sub>`, extension `1.3.6.1.4.1.32473.946368395.1` = UTF8String `["rustdesk-helpdesk","rustdesk-ops"]`, and Not After 24h later. Its public key sha256 equals the Hello key's.
- No ECDSA option was tried. `KeyCredentialManager` exposes no algorithm choice, so the Operator key is RSA-2048 with PKCS#1 v1.5 SHA-256.

**Verdict: works as ADR-0004 assumes.** RustDesk owns the Passport key and builds the CSR, and `step ca sign` issues the certificate through Authentik OIDC. The key is left in place (`spike delete` would prompt).
