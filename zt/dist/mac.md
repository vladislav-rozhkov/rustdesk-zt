# Zero Trust macOS distribution

The reusable Mac workflow consumes the standard bridge artifact and four public trust settings from the caller repository. It targets Apple silicon on macOS 12.3 or later. Install the Smallstep CLI separately and configure its absolute path in RustDesk if the daemon cannot find it on PATH.

Without `ZT_MAC_P12_BASE64`, the workflow uploads an unsigned test DMG. Flutter and Xcode may apply ad hoc signatures. This package cannot establish the signed Operator keychain group or prove hardware enrollment.

For a signed build, set `ZT_MAC_BUNDLE_ID` to the registered bundle identifier if it differs from the Runner default. Configure these GitHub Actions secrets only for trusted builds.

* `ZT_MAC_P12_BASE64`, `ZT_MAC_P12_PASSWORD` and `ZT_MAC_IDENTITY` supply the Developer ID Application certificate with its private key, import password and signing identity (unquoted).
* `ZT_MAC_PROFILE_BASE64` supplies the Developer ID provisioning profile for that explicit App ID. Its keychain groups must authorize the App ID. The GUI uses that group for Operator keys. The service uses the Device key blob per ADR-0004.
* `ZT_MAC_NOTARY_KEY_BASE64`, `ZT_MAC_NOTARY_KEY_ID` and `ZT_MAC_NOTARY_ISSUER` supply the App Store Connect team API private key (.p8), key ID and issuer UUID for notarytool.

Once signing is enabled, signing or notarization failures stop artifact upload. On a real Mac, verify Gatekeeper acceptance, launch the installed app, check Operator enrollment and Touch ID on successive sessions, then verify daemon Device signing before login.
