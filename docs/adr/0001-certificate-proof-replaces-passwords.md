---
status: accepted
---
# Every session requires certificate proof; passwords are removed

Under the cargo feature `zero-trust`, which every fork build enables, an Assistee authorizes a session only after the Assistant proves possession of a valid Operator certificate and a valid Device certificate. The following are unreachable, and there is no runtime switch back:
- the `password`, `both` and `password-click` approve modes;
- permanent and temporary passwords;
- 2FA used as the primary credential.

Approve mode only decides what happens *after* the certificates verify:
- `click`: the local user accepts in the CM.
- `certificate`: the local user confirms with TouchID or PIN. This is the default attended mode. On the logon or lock screen it falls back to `click`.
- `unattended`: no prompt; the Policy bundle decides.

With the feature off, the code is upstream as-is, so upstream merges stay cheap.

## Consequences

- The gate lives in a new module, and `src/server/connection.rs` gets only thin hooks. The gate must cover the final authorization point, `send_logon_response_and_keep_alive`, because today a CM click (`ipc::Data::Authorize`) bypasses the earlier approve-mode branch.
- The certificate check also applies on the logon screen. `allow-logon-screen-password` only lets `certificate` mode fall back to `click`.
