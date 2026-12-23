# Zero Trust distributions

Run the manual `Zero Trust distributions` workflow on a trusted revision. It uses the existing bridge generation job and separate Windows x64 and [Apple silicon](mac.md) jobs. No release is published. Configure four public repository variables even for unsigned builds.

| Variable | Value |
| --- | --- |
| `ZT_ROOT_FINGERPRINT` | SHA-256 of the DER root, 64 lowercase hex characters |
| `ZT_POLICY_PUBLIC_KEY` | Ed25519 public key, 64 lowercase hex characters |
| `ZT_POLICY_API_URL` | HTTPS Policy API base URL |
| `ZT_CA_URL` | HTTPS step-ca base URL |

Use disposable public inputs for test builds. These inputs are compiled into the application. Neither platform selects `zt-lab`. The client-only MSIX has a per-user TPM key and includes step beside the runner. The full EXE installs the service. Install step separately for the EXE and DMG and make it available to the service as well as the user.

## Windows

Use a fresh build directory per format with the Windows prerequisites in [LAB.md](../../docs/zt/LAB.md) and the generated bridge. Run from the repository root in PowerShell with the four environment variables set. The MSIX packer downloads Smallstep CLI 0.31.0 and verifies the archive hash. The EXE packer downloads the standard x64 display and printer drivers and checks their hashes.

```powershell
$format = 'msix' # or exe
$env:ZT_CLIENT_ONLY = if ($format -eq 'msix') { '1' } else { '0' }
python -m pip install -r libs/portable/requirements.txt
python build.py --zero-trust --portable --flutter --skip-portable-pack --hwcodec --vram
if ($LASTEXITCODE) { throw 'Build failed' }
./zt/dist/windows.ps1 -Format $format
```

Artifacts land in `target/zt`. Without signing credentials the MSIX is for inspection and needs signing before normal installation. CI uses Microsoft Artifact Signing when `ZT_AZURE_CLIENT_SECRET` is set. Supply that secret and `ZT_AZURE_CLIENT_ID` and `ZT_AZURE_TENANT_ID` through the Actions secret store. Configure variables `ZT_SIGN_ENDPOINT`, `ZT_SIGN_ACCOUNT`, `ZT_SIGN_PROFILE_EXE` (company identity), `ZT_SIGN_PROFILE_MSIX` and `ZT_MSIX_PUBLISHER` (exact profile certificate subject). The EXE job signs installed binaries before packing. Both jobs check the final signature. A signing failure fails the job.

For server configuration see [the Compose instructions](../server/README.md).
