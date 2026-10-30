---
status: accepted
---
# Software keys exist only in `zt-lab` builds

The test Mac has neither a Secure Enclave nor Touch ID, and real user presence (Windows Hello, Touch ID) can't be automated over SSH. Key storage therefore sits behind one abstraction with four backends:
- TPM, Passport (Windows Hello) and Secure Enclave, which ship in releases;
- a software key backend (the keychain on macOS, a file on Windows), compiled only with the cargo feature `zt-lab`, which no release build enables.

Automated lab runs use the software backend. The hardware backends are verified through a manual checklist.

Lab builds mark their certificates with a `lab` extension, and release Assistees reject any certificate carrying it. In a release build, a machine without TPM2 or a Secure Enclave refuses to enroll with a clear error.
