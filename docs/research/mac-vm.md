# macOS VM survey (`ssh mac`)

Surveyed 2026-10-30, read-only.

## System
- macOS 27.2 (build 26B123), arm64, Apple M5 (Virtual), model VirtualMac2,1; 6 cores, 10 GB RAM
- Hostname rustdesks-Virtual-Machine.local; user `rustdesk`
- IPs: 192.168.64.23 (en0, NAT, gateway 192.168.64.1), 100.103.126.227 (utun/VPN-like), 127.0.0.1
- Disk: / 59 GiB, 32 GiB free

## Toolchains
- No developer tools: `xcode-select -p` fails (no CLT, no Xcode). `/usr/bin/swift`, `clang`, `git` are shims; git works only via shim state not verified, swift/clang fail with "No developer tools were found" (xcode-select would pop an install request).
- Absent: rustc, cargo, rustup, brew, flutter, cmake, vcpkg, pkg-config.
- Present: /usr/bin/python3 (shim; version not obtained, likely also CLT-gated), /usr/bin/git (shim; unverified).
- Absent: step, step-kms-plugin.

## Secure Enclave / keychain
- Secure Enclave absent as expected: `system_profiler SPiBridgeDataType` shows only a virtual controller (VirtualMac2,1); `bioutil -r` fails ("Failed to obtain Touch ID user configuration"). No Touch ID.
- Login keychain exists (`~/Library/Keychains/login.keychain-db`, default, listed with System.keychain).
- Over SSH it is NOT usable: `security show-keychain-info` and `security add-generic-password` both fail with "User interaction is not allowed" (locked / no GUI-session unlock). Probe item was not created, nothing to clean up.
- Throwaway EC key test via swift NOT possible (no swift toolchain). Expect SecKeyCreateRandomKey with a permanent key to also fail while locked; non-permanent (in-memory) keys do not need the keychain. Unverified.
- Workaround options: unlock via `security unlock-keychain ~/Library/Keychains/login.keychain-db` (needs the user password), or run from the GUI console session (Terminal in VM), or create a dedicated test keychain with `security create-keychain`.

## Code signing
- `security find-identity -v -p codesigning`: 0 valid identities.
- Ad-hoc `codesign -s -` works on a copy of /bin/echo (verified, temp dir deleted).

## GUI session
- `who`: `rustdesk console` (since Oct 30 11:05) plus ssh tty. Console owner = rustdesk, so a GUI login exists.
- TCC (screen recording / accessibility) state not inspected (needs sqlite3/GUI; not checked). Uncertain.

## Network
- From VM: 192.168.0.214 answers ping (~4.8 ms) but TCP 22, 21115-21119 all closed/filtered (nc -z; may be firewall, or server not listening on those, or nc -G semantics; UDP probe of 21116 inconclusive). 
- 192.168.0.216: ping 100% loss, TCP 22 closed/filtered.
- 192.168.0.215 (Windows host): TCP 22 open. 
- Outbound internet OK: `curl -sI https://github.com` -> HTTP/2 200.
- VM is NAT'd on 192.168.64.0/24; reaching 192.168.0.x works through the host's NAT (outbound only).

## Shared directory
- virtiofs mount: `/Volumes/My Shared Files` containing `macshare/` (top level; macshare contains one 37-byte file `setup`).
