param(
    [switch]$Sign,
    [string]$CertificateThumbprint,
    [string]$TimestampUrl,
    [string]$SignTool,
    [string]$ISCC = "${env:ProgramFiles(x86)}\Inno Setup 6\ISCC.exe"
)
$ErrorActionPreference = "Stop"
Set-StrictMode -Version Latest
Set-Location (Join-Path $PSScriptRoot "..\..")
function Invoke-Checked([string]$Exe, [string[]]$Arguments) {
    & $Exe @Arguments
    if ($LASTEXITCODE -ne 0) { throw "$Exe failed ($LASTEXITCODE)" }
}
if (-not (Test-Path $ISCC -PathType Leaf)) { throw "Inno Setup compiler missing" }
if ($Sign) {
    if ($CertificateThumbprint -notmatch '^[A-Fa-f0-9]{40}$' -or
        $TimestampUrl -notmatch '^https://[A-Za-z0-9.-]+(?::[0-9]+)?(?:/[A-Za-z0-9._/-]*)?$' -or
        -not $SignTool -or -not (Test-Path $SignTool -PathType Leaf)) {
        throw "Signing requires an explicit certificate thumbprint, HTTPS timestamp URL and SignTool path"
    }
    $cert = Get-Item "Cert:\CurrentUser\My\$CertificateThumbprint"
    if (-not $cert.HasPrivateKey) { throw "Signing certificate has no accessible private key" }
}
# Fresh disposable build, without copying repository data or credentials.
foreach ($name in @("PulseDesktop","PulsePilot","installer")) {
    $target = Join-Path "dist" $name
    if (Test-Path $target) { Remove-Item $target -Recurse -Force }
}
Invoke-Checked "python" @("-m","PyInstaller","--noconfirm","--clean","--onedir","--windowed","--name","PulseDesktop","--paths",".","release/windows/desktop_entry.py")
Invoke-Checked "python" @("-m","PyInstaller","--noconfirm","--clean","--onedir","--console","--name","PulsePilot","--paths",".","release/windows/pilot_entry.py")
$compile = @("release/windows/pulse.iss")
if ($Sign) {
    foreach ($file in @("dist/PulseDesktop/PulseDesktop.exe","dist/PulsePilot/PulsePilot.exe")) {
        Invoke-Checked $SignTool @("sign","/sha1",$CertificateThumbprint,"/fd","SHA256","/tr",$TimestampUrl,"/td","SHA256",$file)
        Invoke-Checked $SignTool @("verify","/pa","/all","/tw",$file)
    }
    # Inno substitutes $q with a quote and $f with the quoted file path.
    $command = '$q' + $SignTool + '$q sign /sha1 ' + $CertificateThumbprint + ' /fd SHA256 /tr ' + $TimestampUrl + ' /td SHA256 $f'
    $compile = @("/DSignedBuild",("/Spulse="+$command),"release/windows/pulse.iss")
}
Invoke-Checked $ISCC $compile
$installer = Get-ChildItem "dist/installer/*Setup*.exe"
if (@($installer).Count -ne 1) { throw "Expected one installer" }
if ($Sign) {
    Invoke-Checked $SignTool @("verify","/pa","/all","/tw",$installer.FullName)
    $signature = Get-AuthenticodeSignature $installer.FullName
    if ($signature.Status -ne "Valid" -or $signature.SignerCertificate.Thumbprint -ne $CertificateThumbprint -or
        $null -eq $signature.TimeStamperCertificate) { throw "Installer signature validation failed" }
}
else {
    if ($installer.Name -notlike "*UNSIGNED.exe") { throw "Unsigned artifact must be labeled" }
}
(Get-FileHash -Algorithm SHA256 $installer.FullName).Hash.ToLowerInvariant() + "  " + $installer.Name |
    Set-Content -Encoding ascii "dist/installer/SHA256SUMS.txt"
Write-Host "Private installer build completed. Signed: $Sign"
