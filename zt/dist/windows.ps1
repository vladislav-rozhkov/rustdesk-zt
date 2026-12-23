param([Parameter(Mandatory)][ValidateSet("msix","exe")][string]$Format)
$ErrorActionPreference = 'Stop'
$release = Resolve-Path flutter/build/windows/x64/runner/Release
$out = New-Item -ItemType Directory -Force target/zt
if (Test-Path "$release/step.exe") { throw "Unexpected step.exe in Flutter output" }
$stage = New-Item -ItemType Directory "$env:TEMP/zt-$([guid]::NewGuid())"
Copy-Item "$release/*" $stage -Recurse
if ($Format -eq 'exe') {
    function Expand-DriverArchive($url, $hash) {
        $archive = "$stage.zip"
        Invoke-WebRequest $url -OutFile $archive
        if ((Get-FileHash $archive).Hash -ne $hash) { throw "Incorrect driver checksum for $url" }
        Expand-Archive $archive $stage
        Remove-Item -LiteralPath $archive
    }
    Expand-DriverArchive https://github.com/rustdesk-org/rdev/releases/download/usbmmidd_v2/usbmmidd_v2.zip 629B51E9944762BAE73948171C65D09A79595CF4C771A82EBC003FBBA5B24F51
    $display = "$stage/usbmmidd_v2"
    Remove-Item -LiteralPath "$display/Win32/usbmmIdd.dll", "$display/deviceinstaller64.exe", "$display/deviceinstaller.exe", "$display/usbmmidd.bat"
    $base = 'https://github.com/rustdesk/hbb_common/releases/download/driver'
    Expand-DriverArchive "$base/rustdesk_printer_driver_v4-1.4.zip" C4CF4D3B48C4D9079B243EDC43BB1DB03B076282BC259C9F49883E9DB20FA8B5
    Expand-DriverArchive "$base/printer_driver_adapter.zip" E90E5D52C8807B4C6293C78A52479338715E0BF396B1B34802777B8C452E6781
    New-Item -ItemType Directory "$stage/drivers"
    Move-Item -LiteralPath "$stage/rustdesk_printer_driver_v4-1.4" -Destination "$stage/drivers/RustDeskPrinterDriver"

    Push-Location libs/portable
    try {
        python generate.py -f "$stage" -o . -e "$stage/rustdesk.exe"
        if ($LASTEXITCODE) { throw 'EXE packing failed' }
    } finally { Pop-Location }
    Copy-Item target/release/rustdesk-portable-packer.exe "$out/RustDesk-ZT-install.exe"
    return
}

$archive = "$stage.zip"
Invoke-WebRequest https://github.com/smallstep/cli/releases/download/v0.31.0/step_windows_0.31.0_amd64.zip -OutFile $archive
if ((Get-FileHash $archive).Hash -ne '3B8DC1245FB1DFFE3B57BF10CAC9B3DA9808ED42F7274F869085E1086214D0F4') {
    throw 'Incorrect Smallstep CLI archive checksum'
}
Expand-Archive $archive "$stage-step"
Remove-Item -LiteralPath $archive
Copy-Item "$stage-step/step_0.31.0/bin/step.exe" "$stage/step.exe"
Copy-Item "$stage-step/step_0.31.0/LICENSE" "$stage/step-LICENSE.txt"
$publisher = if ($env:ZT_MSIX_PUBLISHER) { [Security.SecurityElement]::Escape($env:ZT_MSIX_PUBLISHER) } else { 'CN=RustDesk Test' }
$version = (Select-String '^version: (\d+\.\d+\.\d+)\+' flutter/pubspec.yaml).Matches[0].Groups[1].Value
Add-Type -AssemblyName System.Drawing
$icon = [Drawing.Icon]::new((Resolve-Path flutter/windows/runner/resources/app_icon.ico).Path, 256, 256)
foreach ($size in 44,50,150) {
    $bitmap = [Drawing.Bitmap]::new($icon.ToBitmap(), $size, $size)
    $bitmap.Save("$stage/logo$size.png", [Drawing.Imaging.ImageFormat]::Png)
    $bitmap.Dispose()
}
@"
<Package xmlns="http://schemas.microsoft.com/appx/manifest/foundation/windows10"
 xmlns:uap="http://schemas.microsoft.com/appx/manifest/uap/windows10"
 xmlns:rescap="http://schemas.microsoft.com/appx/manifest/foundation/windows10/restrictedcapabilities"
 IgnorableNamespaces="uap rescap">
 <Identity Name="RustDesk.ZT" Publisher="$publisher" Version="$version.0" ProcessorArchitecture="x64"/>
 <Properties><DisplayName>RustDesk ZT</DisplayName><PublisherDisplayName>RustDesk</PublisherDisplayName><Logo>logo50.png</Logo></Properties>
 <Dependencies><TargetDeviceFamily Name="Windows.Desktop" MinVersion="10.0.19041.0" MaxVersionTested="10.0.26100.0"/></Dependencies>
 <Resources><Resource Language="en-us"/></Resources>
 <Applications><Application Id="RustDesk" Executable="rustdesk.exe" EntryPoint="Windows.FullTrustApplication">
  <uap:VisualElements DisplayName="RustDesk ZT" Description="RustDesk Assistant" BackgroundColor="transparent"
   Square150x150Logo="logo150.png" Square44x44Logo="logo44.png"/>
 </Application></Applications>
 <Capabilities><rescap:Capability Name="runFullTrust"/></Capabilities>
</Package>
"@ | Set-Content "$stage/AppxManifest.xml" -Encoding utf8
$make = Get-ChildItem "${env:ProgramFiles(x86)}/Windows Kits/10/bin/*/x64/makeappx.exe" | Sort-Object FullName | Select-Object -Last 1
& $make.FullName pack /o /d $stage /p "$out/RustDesk-ZT.msix"
if ($LASTEXITCODE) { throw 'MSIX packing failed' }
