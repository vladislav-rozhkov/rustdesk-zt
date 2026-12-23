# Zero Trust lab log

Running log of the lab: hosts, versions, ports, tunnels, and how to rebuild it.

## Hosts

| Host | Address | Role | State |
|---|---|---|---|
| local Windows 11 | 192.168.0.215 | build host, primary Assistant | admin shell; TPM 2.0 (IBM vTPM 8217.4131.22.13878) |
| `ssh rustdesk-peer` | 192.168.0.216 | Assistee | Windows 11 26300; admin over OpenSSH; Windows Time stopped (Unreliable clock tests) |
| `ssh rustdesk-server` | 192.168.0.214 | all Linux infrastructure | Ubuntu 24.04, kernel 6.8.0-147, Docker 29.9.2, Compose v5.6.1, passwordless sudo |
| `ssh mac` | 192.168.64.23 (NAT) | second Assistant (`zt-lab`) | macOS 27.2 arm64 VM, no Secure Enclave, no Touch ID |

## Shares

- `C:\Users\rustdesk\rustdesk\share` = `Z:\` on rustdesk-peer = `/mnt/rustdesk` on rustdesk-server (CIFS, user smbuser1). Verified 2026-10-30. Never put Docker volumes on it.
- Mac: `/Volumes/My Shared Files/macshare` (virtiofs), separate.

## Toolchains

### macOS (2026-10-30)
- Command Line Tools for Xcode 27.2 (`sudo softwareupdate -i "Command Line Tools for Xcode 27.2-27.2"`), Apple clang 21.0.0. Passwordless sudo enabled by the maintainer.
- rustup, minimal profile, stable rustc 1.99.1, in `~/.cargo`.
- step 0.31.0 in `~/bin/step` (release tarball `step_darwin_0.31.0_arm64.tar.gz`).

## M0 spike results

### Spike 3: macOS keychain key signs a CSR (2026-10-30), passed
- Code: `zt/spike/mac-keychain/` (standalone cargo project), built in `~/spike` on the Mac.
- Test keychain: `~/Library/Keychains/zt-test.keychain-db`, no auto-lock (lab only; its password is in `/tmp/fresh.sh` on the Mac). `/tmp/fresh.sh` on the Mac recreates it.
- Re-verified by the lead: `spike create`, then `spike csr` in a new process, give the same SPKI sha256. `openssl req -verify` prints `verify OK`. The CSR carries the SAN `URI:urn:rustdesk-zt:id:123456789`.
- Without the keychain entitlement, the data protection keychain fails with -34018. Root can use the user's file keychain.
- The macOS Device key design changed (ADR-0004 amended): it is now a CryptoKit SE key with a self-stored blob. It is unverified, because the VM has no Secure Enclave.

## Lab identity stack (`rustdesk-server`, Compose profile `lab`)

Files: `zt/server/` (`compose.yaml`, `gen-env.sh`, `.env.example`, `blueprints/zt-lab.yaml`, `step-ca/{init.sh,start.sh,templates/}`, `scripts/oidc-login.py`). Server copy: `~/zt/server/`.

| Service | Image | Port (host) |
|---|---|---|
| Authentik server + worker | `ghcr.io/goauthentik/server:2026.8.5` (no redis needed) | 9000 http, 9443 https |
| Authentik DB | `postgres:16-alpine` | internal |
| step-ca | `smallstep/step-ca:0.30.2` | 9100 (container 9000) |

- Root CA fingerprint (changes on every `down -v`): `6b78b84bd644b7147e4471de49ad7e950be57d5ee8227845b6846d62fd82c1fb`. CA TLS SAN: IP 192.168.0.214.
- Secrets live only on the server: `~/zt/server/.env` (akadmin, API token, alice/bob passwords) and `~/zt/server/secrets/{ca_password,jwk_password}`.
- Authentik: groups `rustdesk-helpdesk` and `rustdesk-ops`. alice is in both, bob is in ops only. Public OAuth2 apps `step-ca` and `step-ca-lab` with grants auth-code, refresh and device-code, and redirects `http://127\.0\.0\.1:[0-9]+(/.*)?` and the OOB URN. The scope mapping "ZT email and groups" puts `groups` under the `email` scope, because `step oauth` asks only for `openid email`.
- id_token issuer: `http://192.168.0.214:9000/application/o/<slug>/`, built from the request host, so everyone must use the IP. Authentik is plain http in the lab only; production needs https.
- Provisioners: `devices`, `devices-lab` (JWK), `authentik`, `authentik-lab` (OIDC). Validity is min 5m, max and default 24h. step-ca backdates `notBefore` by 1m, so a certificate lasts 24h1m.
- The OID arc changed twice: Go's x509 parser rejects any OID component of 2^31 or more. It is now the placeholder `1.3.6.1.4.1.32473.946368395` (see `docs/zt/cert-profile.md`).
- Headless login for tests: `python3 ~/zt/server/scripts/oidc-login.py alice "$ALICE_PASSWORD" [client_id]` prints an id_token. Interactive login: `step ca sign --provisioner authentik --console csr crt` (device flow).
- Verified by the lead, 2026-10-30:
  - `devices` issues a URI SAN with clientAuth.
  - `devices-lab` adds `ARC.2` (`05 00`).
  - `authentik` issues email SAN `alice@zt.lab`, the `iss#sub` URI and `ARC.1` = UTF8String `["rustdesk-helpdesk","rustdesk-ops"]`.
  - `authentik-lab` issues the same plus `ARC.2`.
  - `--not-after 25h` is refused.
- Reachability: from the Mac and from rustdesk-peer, `curl` to `:9100/health` and to `:9000/-/health/live/` succeeds. There is no firewall on the server (ufw inactive), and the Mac sees no filtering.

Host prerequisite: `/etc/systemd/system/docker.service.d/godebug.conf` sets `Environment=GODEBUG=tlsmlkem=0`. Without it, Docker image pulls time out on this network, which drops Go's post-quantum ClientHello. Install the `step` CLI 0.30.2 deb on the server.

Rebuild from scratch (from the repo root on 192.168.0.215):
```
tar -C zt -cf - server | ssh rustdesk-server 'mkdir -p ~/zt && tar -C ~/zt -xmf -'
ssh rustdesk-server 'cd ~/zt/server && ./gen-env.sh && docker compose --profile lab down -v && docker compose --profile lab up -d'
# ~3 min until step-ca is healthy (it waits for the Authentik blueprints)
ssh rustdesk-server 'cd ~/zt/server && docker compose --profile lab exec -T step-ca step certificate fingerprint /home/step/certs/root_ca.crt'
step ca bootstrap --ca-url https://192.168.0.214:9100 --fingerprint <fp>
```
HTTPS for Authentik (2026-10-30). `step oauth`, which `step ca sign` runs for an OIDC provisioner, refuses an `http://` provider (`options.Validate`, "use a valid provider: google or github"). Authentik 2026.8 serves only its built-in certificate to clients that send no SNI, which is every client that dials by IP, so a brand web certificate doesn't help.
- `step-ca/start.sh` runs `step-ca/authentik-tls.sh` before step-ca starts and every 12 h after that. The script issues a 24 h certificate for `192.168.0.214` from the intermediate key into the `step` volume (`/home/step/authentik-tls/`).
- The lab-only `authentik-tls` service (nginx) serves that certificate on 9443, proxies to `authentik-server:9000` with `X-Forwarded-Proto: https`, and reloads hourly. Authentik no longer publishes its own 9443.
- The OIDC provisioners' `configurationEndpoint` is `https://192.168.0.214:9443/...` (`init.sh` `oidc_https`; it migrates an existing CA too). step-ca runs with `SSL_CERT_FILE` set to the lab root.
- id_tokens from that endpoint carry the issuer `https://192.168.0.214:9443/application/o/<slug>/`, so new Operator certificates have the https `iss#sub` URI. `scripts/oidc-login.py` uses https and `ZT_ROOT_CERT` (default `~/.step/certs/root_ca.crt`).
- The Policy API's Helpdesk login still uses http 9000. Only `step` needs https.
- Every Assistant that runs `step` must trust the lab root in its OS store, because `step` on Windows checks the IdP against the Windows store. On Windows, run as admin `certutil -addstore Root root.crt`. On macOS, `security add-trusted-cert -d -r trustRoot -k /Library/Keychains/System.keychain root.crt`. Production Authentik has a Let's Encrypt certificate, so this step is lab only.
- Checked 2026-10-30: `oidc-login.py alice … step-ca-lab` plus `step ca sign --provisioner authentik-lab --token` issues a certificate with `URI:https://192.168.0.214:9443/application/o/step-ca-lab/#<sub>`.

To restart, use `docker compose --profile lab restart`. `start.sh` holds step-ca until Authentik is up, because otherwise step-ca disables the OIDC provisioners until its next restart.

### Policy API (M4, `zt/server/policy-api/`, Compose service `policy-api`, default profile)

- Ports: 21120/tcp https (published), 21121/tcp https (internal broker-policy listener, not published). Both use the `services` certificate. `ZT_LAB=true` in `.env` selects `devices-lab` for Device tokens and accepts lab certificates.
- New step-ca JWK provisioner `services` (serverAuth + clientAuth, 24h, template `templates/services.json`). `init.sh` adds it to an existing CA without a rebuild: `docker compose --profile lab run --rm step-ca-init && docker compose --profile lab restart step-ca`. hbbs/hbbr (M5) use the same provisioner. The Policy API container runs `step ca certificate` at start and `step ca renew` every 12 h; the server reloads the file.
- Authentik app `policy-api` (confidential, redirect `https://192.168.0.214:21120/auth/callback`) comes from the blueprint; its secret is `POLICY_API_OIDC_SECRET` in `.env` and `secrets/policy_api_oidc_secret`.
- Secrets (server only): `secrets/policy_key` (Ed25519 PKCS#8, made with `policy-api keygen`), `secrets/broker_token`, `secrets/policy_api_oidc_secret`, `secrets/jwk_password`. First time: `./gen-env.sh`, build the image, then `docker run --rm --user root -v $PWD/secrets:/out zt-policy-api:local keygen /out/policy_key` (prints the public key hex for `ZT_POLICY_PUBLIC_KEY`), `sudo chown rustdesk secrets/policy_key; chmod 600 secrets/policy_key`.
- Sync and build (the `zt` crate is a named build context, so `libs/zt` must sit at `~/zt/libs/zt`; files must be LF, not CRLF):
  `tar -C libs -cf - zt | ssh rustdesk-server 'mkdir -p ~/zt/libs && tar -C ~/zt/libs -xmf -'`, then on the server `BUILDX_BAKE_ENTITLEMENTS_FS=0 docker compose --profile lab up -d --build policy-api` (the variable lets buildx read the context outside the project directory).
- Checks: `python3 scripts/helpdesk.py alice "$ALICE_PASSWORD"` logs in headlessly (bob gets 403), and `scripts/lab-device-demo.sh` runs register, approve, token and `step ca sign` end to end.
- A CSR for `step ca sign --token` needs CN and SAN both equal to `urn:rustdesk-zt:id:<id>` (step-ca checks the CSR against the token subject and SANs).


### hbbs and hbbr (M5, `zt/server/hbbs/`, Compose services `hbbs` and `hbbr`, default profile)

- One image `zt-hbbs:local`, built from the server fork (`rustdesk-server-zt`, features `zero-trust`) with `libs/zt` as a named build context. Both containers run as uid 1000.
- Published ports: 21115/tcp and 21116/tcp (hbbs, mTLS), 21117/tcp (hbbr, mTLS). No UDP, no 21118/21119. hbbr's ticket listener 21130/tcp is `expose`d only (compose network), hbbs pushes tickets to `hbbr:21130`.
- Broker URL: `https://policy-api:21121` (internal listener, `services` certificate with SAN `policy-api`). `ZT_BROKER_CA_FILE=/step/certs/root_ca.crt` makes hbbs's reqwest trust that root and nothing else (`tls_built_in_root_certs(false)`); verification stays on.
- Server certificates: `hbbs/entrypoint.sh` runs `step ca certificate` against the `services` provisioner (password from the `jwk_password` secret), SANs `${ZT_HOST}` plus the service name, converts the EC key with `step crypto key format --pem --pkcs8` (the server code reads PKCS#8 only, so no server change), writes `leaf, intermediate, root` to `/tls/server.crt`, and repeats every 12 h; the server reloads the files each minute. It first checks that `/step/certs/root_ca.crt` has the fingerprint in `ZT_ROOT_FINGERPRINT`.
- Ticket key: hbbs creates `/ticket/ticket_key.p8` (+ `.pub`) on first start in volume `zt-ticket`; hbbr mounts it read-only and reads the `.pub`. hbbs state is in volume `hbbs-data`.
- Env in `.env` (not secrets): `ZT_SERVER_DIR` (server fork checkout, `../../rustdesk-server-zt` on the lab server), `ZT_ROOT_FINGERPRINT`, `ZT_POLICY_PUBLIC_KEY`, `ZT_ACCEPT_LAB` (`Y` in the lab). Docker secrets used: `broker_token`, `jwk_password`. `ZT_ROOT_FINGERPRINT` changes whenever the CA is rebuilt.
- Sync and rebuild (LF endings are required; the fork needs its tracked `db_v2.sqlite3` for sqlx's compile-time checks, and `libs/zt` at `~/zt/libs/zt`):
  ```
  tar -C libs -cf - zt | ssh rustdesk-server 'tar -C ~/zt/libs -xmf -'
  tar -C ../rustdesk-server-zt --exclude=./target --exclude=./.git --exclude=./.env --exclude='*.sqlite3' --exclude=./libs/hbb_common/target -cf - . | ssh rustdesk-server 'mkdir -p ~/rustdesk-server-zt && tar -C ~/rustdesk-server-zt -xmf -'
  scp ../rustdesk-server-zt/db_v2.sqlite3 rustdesk-server:rustdesk-server-zt/
  ssh rustdesk-server 'cd ~/rustdesk-server-zt && find . -type f \( -name "*.rs" -o -name "*.toml" -o -name Cargo.lock \) -exec sed -i "s/\r$//" {} +'
  ssh rustdesk-server 'cd ~/zt/server && BUILDX_BAKE_ENTITLEMENTS_FS=0 docker compose --profile lab up -d --build'
  ```
  (also strip CR from `*.sh`, `*.yaml`, `Dockerfile` under `~/zt/server` and `*.rs`, `*.toml` under `~/zt/libs/zt`.) A Rust rebuild takes about 6 min; there is no cargo cache between builds.

- Checks from outside (2026-10-30, from 192.168.0.215 with OpenSSL 3.5; `s_client -cert` sends only the leaf, so the Device chain goes in with `-cert_chain`):
  - `openssl s_client -connect 192.168.0.214:21116 -tls1_3 -CAfile root.crt` without a client certificate: handshake completes, then `tlsv13 alert certificate required` (116).
  - Same with `-cert chain.crt -cert_chain rest.crt -key key.pem` (Device cert from `lab-device-demo.sh`): `Verification: OK`, chain `CN=192.168.0.214` / Intermediate / Root, root sha256 `6B:78:B8:4B:...:FD:82:C1:FB`, TLSv1.3.
  - `-tls1_2`: `alert protocol version` (70). TCP 21118, 21119, 21130, 21121 closed; UDP 21116 gets no reply and the host has no UDP socket on it.
  - A `RegisterPeer` over that TLS connection with the certificate's own ID gets `RegisterPeerResponse`; with another ID the connection is closed and hbbs logs `refused registration of "111111111" by device ... (certificate id 993370058)`.
### Windows build host (192.168.0.215, 2026-10-30)
- VS 2022 Build Tools 17.14 (MSVC 14.44.35207, Windows SDK 10.0.26100.0). LLVM 15.0.6 in `C:\Program Files\LLVM`. vcpkg in `C:\vcpkg` at commit 9e593bb18e, with dependencies installed by `vcpkg install --triplet x64-windows-static --x-install-root=C:/vcpkg/installed` (`VCPKG_DEFAULT_HOST_TRIPLET=x64-windows-static`). Python 3.12.10, CMake 4.4.4, step 0.31.0, Flutter 3.24.5 in `C:\flutter`. Docker is not installed (not needed).
- User env: `VCPKG_ROOT=C:\vcpkg`, `LIBCLANG_PATH=C:\Program Files\LLVM\bin`. PATH includes LLVM, Python and `C:\flutter\bin`.
- `cargo check` of the root package (default features) passes. `--features flutter` needs the gitignored `src/bridge_generated.rs`, which comes from CI codegen and is not available locally yet.
- Claude's shell runs in **session 0**. The console desktop is session 1. Anything that shows a Windows Hello prompt must be launched into session 1, e.g. with `schtasks /RU rustdesk /IT`.
- Windows Hello PIN is provisioned for `rustdesk` on both Windows hosts (`KeyCredentialManager.IsSupportedAsync()` = True). `dsregcmd`'s `NgcSet: NO` is misleading from session 0.

### rustdesk-peer (192.168.0.216)
- step 0.31.0 installed machine-wide (`C:\Program Files\WinGet\Links` on the machine PATH, so LocalSystem can find it). VC++ 2015-2022 x64 redistributable 14.51.36247.0.

### Spike 1: Passport key, CSR, `step ca sign` through Authentik OIDC (2026-10-30), passed
- Code: `zt/spike/win-passport/`. Run artifacts are in `C:\Users\rustdesk\zt-spike\`. The Hello key `zt-spike` is still present for user rustdesk.
- RSA-2048 key. Each signature shows one Hello dialog. The CSR verifies, and the authentik provisioner issued an Operator certificate with the email SAN and the groups extension. The public key matches. Details are in `zt/spike/win-passport/NOTES.md`.
- The first dialog opened behind other windows. A windowless process must anchor the prompt with `RequestCreateForWindowAsync` / `RequestSignForWindowAsync`.

### Spike 2: TPM machine key used as LocalSystem (2026-10-30), passed
- Code: `zt/spike/win-tpm/`, run on rustdesk-peer. Everything on the peer has been cleaned up: key, tasks, temporary user `ztstd`, `C:\zt-spike`.
- The ECDSA P-256 key is in `MS_PLATFORM_CRYPTO_PROVIDER` with `NCRYPT_MACHINE_KEY_FLAG`. It was created by SYSTEM and reopened by name in separate SYSTEM processes. Private export is refused (`0x8009000A`). A standard user is denied (`0x80090010`). Elevated admins can sign with it, but can't export it.
- The CSR verifies, and the `devices` provisioner issued a Device certificate with the same public key. The key survived a reboot (agent's evidence; details in `zt/spike/win-tpm/NOTES.md`).
- SYSTEM was tested through `schtasks /RU SYSTEM`, not inside a real service host. That gets verified in M2 with the RustDesk service.
- After `shutdown /r`, the peer took about 25 minutes to come back. Avoid rebooting it unless a test needs it.

### Flutter bridge and Windows build (2026-10-30)
- Codegen as in `.github/workflows/bridge.yml`: Rust 1.75, `cargo-expand` 1.0.95, `flutter_rust_bridge_codegen` 1.80.1 (`--features uuid --locked`). Re-run with `zt/dev/gen-bridge.sh`. It uses local Flutter 3.24.5. CI uses 3.22.3 with an `extended_text` downgrade, and that difference hasn't been a problem so far.
- Windows build as in CI: `RUSTUP_TOOLCHAIN=1.75 python build.py --portable --flutter --skip-portable-pack --hwcodec --vram`. Re-run with `zt/dev/build-windows.sh`, which takes about 14 min cold. One-time manual steps on `C:\flutter`: copy the custom engine zip `rustdesk/engine` `windows-x64-release` into `bin\cache\artifacts\engine\windows-x64-release\`, and apply `.github/patches/flutter_3.24.4_dropdown_menu_enableFilter.diff`.
- Output is `flutter\build\windows\x64\runner\Release\rustdesk.exe`. Run from that directory, `--version` prints `1.5.1`. usbmmidd and the printer driver are not bundled.
- The bash shell doesn't inherit the user env vars, so export `VCPKG_ROOT` and `LIBCLANG_PATH` yourself; the scripts do this.

## M7 distribution checks (2026-12-23)

Use [the distribution guide](../../zt/dist/README.md) for builds and [the Compose guide](../../zt/server/README.md) for the new production mounts and existing lab migration. Keep the existing lab environment and volumes separate from production. No live bootstrap, service replacement or enrollment was needed for these checks.

Windows x64 used Rust 1.75, Flutter 3.24.5, the existing generated bridge and Windows SDK MakeAppx. The disposable inputs were `ab` repeated 32 times for the root fingerprint, `cd` repeated 32 times for the public key, `https://policy.example.invalid` and `https://ca.example.invalid`. They cannot enroll a real Peer. The normal build session ended before linking. To reproduce the local verification, use the guide's variables and run these commands from a checkout prepared as above. CI keeps the standard release linker settings.

```powershell
$env:RUSTUP_TOOLCHAIN = '1.75'
$env:ZT_CLIENT_ONLY = '1' # 0 for exe
$env:ZT_MSIX_RUNNER = $env:ZT_CLIENT_ONLY
cargo test --locked --offline --lib --features zero-trust,flutter zero_trust_client_only
$features = python build.py --flutter --hwcodec --vram --zero-trust --print-features
cargo rustc --locked --offline --lib --release --features $features -- -C lto=off -C codegen-units=12
Push-Location flutter
flutter build windows --release --no-pub
Pop-Location
Copy-Item target/release/deps/dylib_virtual_display.dll flutter/build/windows/x64/runner/Release
./zt/dist/windows.ps1 -Format msix # or exe
```

The client-only test passed (1 passed, 0 failed, 259 filtered out). It exercised the settings and an actual loopback refusal before handshake. The unpacked MSIX contained 99 files including the pinned step 0.31.0 executable and its license. A temporary native probe ran the core with `--version` and read the installation and outgoing-only flags. Both were set for MSIX and clear for the full build. The MSIX runner lacked the early service-control command. No package was installed and no service-control command was invoked.

On `ssh rustdesk-server`, Docker Compose v5.8.1 resolved synthetic configurations with `docker compose config --format json` and `docker compose --profile lab config --format json`. Default gave hbbs, hbbr and policy-api. Lab added authentik-db, authentik-server, authentik-worker, authentik-tls, step-ca-init and step-ca. Dependencies, mounts, secrets, endpoints and flags were inspected. Both entrypoints passed `sh -n`. This was configuration verification only.

Actionlint 1.7.12 passed both distribution workflows. Synthetic profile checks exercised the macOS keychain group and rejected a different bundle ID. Mac access failed with `ssh: connect to host 100.103.126.227 port 22: Connection timed out`. No Mac build, hosted job, signing, notarization or hardware session was verified.

The unsigned EXE contained the exact packed data blob. Decompression found 103 files including the printer and display INF files, the full DLL and no step executable. Both packaged DLLs matched their build outputs and contained all four disposable inputs. The standard build used `hwcodec,vram,flutter` with the same public inputs left in the environment. None appeared in its DLL. The service-control command was present in the full and standard runners. Both returned version 1.5.1 with both flags clear. Authenticode reported `NotSigned` for both distributions. Package identity, installed step lookup, service installation and live sessions were not exercised.

Observed failures before implementation and expected input rejections follow.

```text
build.py: error: unrecognized arguments: --zero-trust
error while interpolating services.authentik-db.environment.POSTGRES_PASSWORD: required variable PG_PASS is missing a value: run ./gen-env.sh
ZT_ROOT_FINGERPRINT must contain 64 lowercase hex characters
ZT_POLICY_PUBLIC_KEY must contain 64 lowercase hex characters
ZT_POLICY_API_URL must be an HTTPS URL without credentials
ZT_CA_URL must be an HTTPS URL without credentials
Zero Trust requires a fresh cargo build and ZT_CLIENT_ONLY=0 or 1
Developer ID profile does not match the application bundle ID
```

### M7 regression surface

* `build.py` opts into the release feature, validates public inputs and sets the Windows runner switch. `flutter/windows/runner/CMakeLists.txt` and `main.cpp` exclude the native service-control path that otherwise executes before Rust loads.
* `src/common.rs` sets the client-only UI and mediator settings before custom configuration. `src/platform/windows.rs` blocks application installation, service installation and service startup independently. `src/server.rs` rejects incoming connections at the shared TCP and relay entry point. These changes only apply to client-only Zero Trust builds. `src/server/connection.rs` adds a loopback test only.
* `zt/server/compose.yaml` and `zt/server/.env.example` separate production identity settings, credentials and mounts from the lab. `zt/server/hbbs/entrypoint.sh` and `zt/server/policy-api/entrypoint.sh` read the services password for TLS issuance. Existing labs need the three environment additions in the Compose guide.
* This log records verification. All distribution workflows, packers and guides are new. The standard workflow, Flutter manifest, standard entitlements, submodules and server fork are unchanged.
