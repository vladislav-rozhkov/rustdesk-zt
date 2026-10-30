# M6 consent spike

Throwaway harness for `src/platform/zt_consent.rs` on Windows. It opens a visible top-level
window, then asks `UserConsentVerifier` (through `IUserConsentVerifierInterop`) to verify with
that window as owner. Check that the Windows Hello PIN/biometric prompt appears in front of it.

Build (not a workspace member):

    cd zt\spike\m6-consent
    cargo build --release

Launch in the console session (the shell session is session 0 and cannot show a prompt):

    schtasks /create /tn zt-consent /tr "cmd /c C:\path\to\zt\spike\m6-consent\target\release\consent.exe > C:\path\to\consent.log 2>&1" /sc once /st 00:00 /it /f
    schtasks /run /tn zt-consent
    type C:\path\to\consent.log
    schtasks /delete /tn zt-consent /f

`consent.log` prints `availability 0` (Available), then `result: Ok("result code 0")` after a
successful verification. Result codes: 0 Verified, 1 DeviceNotPresent, 2 NotConfiguredForUser,
3 DisabledByPolicy, 4 DeviceBusy, 5 RetriesExhausted, 6 Canceled.
