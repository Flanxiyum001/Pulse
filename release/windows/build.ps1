param(
    [switch]$Sign,
    [string]$CertificateThumbprint,
    [string]$ExpectedPublisher,
    [string]$ExpectedCertificateSha256,
    [string]$TimestampUrl,
    [string]$SignTool,
    [string]$ISCC = "${env:ProgramFiles(x86)}\Inno Setup 6\ISCC.exe"
)
$ErrorActionPreference = "Stop"
Set-StrictMode -Version Latest
Set-Location (Join-Path $PSScriptRoot "..\..")
. (Join-Path $PSScriptRoot "authenticode.ps1")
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
    Assert-PublisherPin $ExpectedPublisher $ExpectedCertificateSha256
    if (-not $cert.HasPrivateKey -or $cert.NotBefore -gt (Get-Date) -or $cert.NotAfter -le (Get-Date) -or
        $cert.Subject -cne $ExpectedPublisher -or (Get-CertificateSha256 $cert) -ne $ExpectedCertificateSha256) {
        throw "Signing certificate unavailable, expired or inconsistent with approved identity"
    }
    $eku = @($cert.Extensions | Where-Object { $_.Oid.Value -eq "2.5.29.37" })
    if ($eku.Count -ne 1 -or -not ($eku[0].EnhancedKeyUsages | Where-Object { $_.Value -eq "1.3.6.1.5.5.7.3.3" })) { throw "Explicit code-signing EKU required" }
    if (-not [IO.Path]::IsPathFullyQualified($SignTool) -or $SignTool -match '[\r\n"    if (-not $cert.HasPrivateKey) { throw "Signing certificate has no accessible private key" }|<>^%]') { throw "Use an ordinary absolute SignTool path" }
}
# Fresh disposable build, without copying repository data or credentials.
foreach ($name in @("PulseDesktop","PulsePilot","installer","installer-candidate")) {
    $target = Join-Path "dist" $name
    if (Test-Path $target) { Remove-Item $target -Recurse -Force }
}
Invoke-Checked "python" @("-m","PyInstaller","--noconfirm","--clean","--onedir","--windowed","--name","PulseDesktop","--paths",".","release/windows/desktop_entry.py")
Invoke-Checked "python" @("-m","PyInstaller","--noconfirm","--clean","--onedir","--console","--name","PulsePilot","--paths",".","release/windows/pilot_entry.py")
$compile = @("release/windows/pulse.iss")
if ($Sign) {
    foreach ($file in @("dist/PulseDesktop/PulseDesktop.exe","dist/PulsePilot/PulsePilot.exe")) {
        Invoke-Checked $SignTool @("sign","/sha1",$CertificateThumbprint,"/fd","SHA256","/tr",$TimestampUrl,"/td","SHA256",$file)
        Assert-Authenticode $file $SignTool $ExpectedPublisher $ExpectedCertificateSha256
    }
    # Inno substitutes $q with a quote and $f with the quoted file path.
    $command = '$q' + $SignTool + '$q sign /sha1 ' + $CertificateThumbprint + ' /fd SHA256 /tr ' + $TimestampUrl + ' /td SHA256 $f'
    $candidateDir = Join-Path (Get-Location).Path "dist\installer-candidate"
    $compile = @("/DSignedBuild",("/O"+$candidateDir),("/Spulse="+$command),"release/windows/pulse.iss")
}
Invoke-Checked $ISCC $compile
$outputDir = if ($Sign) { "dist/installer-candidate" } else { "dist/installer" }
$installer = @(Get-ChildItem -LiteralPath $outputDir -Filter "*Setup*.exe" -File)
if ($installer.Count -ne 1) { throw "Expected one installer" }
$installer = $installer[0]
if ($Sign) {
    Assert-Authenticode $installer.FullName $SignTool $ExpectedPublisher $ExpectedCertificateSha256
    [ordered]@{
        version = 1
        status = "signed_candidate_requires_independent_acceptance"
        publisher = $ExpectedPublisher
        certificate_sha256 = $ExpectedCertificateSha256.ToLowerInvariant()
        installer = $installer.Name
        installer_sha256 = (Get-FileHash -LiteralPath $installer.FullName -Algorithm SHA256).Hash.ToLowerInvariant()
        desktop_sha256 = (Get-FileHash -LiteralPath "dist/PulseDesktop/PulseDesktop.exe" -Algorithm SHA256).Hash.ToLowerInvariant()
        pilot_sha256 = (Get-FileHash -LiteralPath "dist/PulsePilot/PulsePilot.exe" -Algorithm SHA256).Hash.ToLowerInvariant()
    } | ConvertTo-Json | Set-Content -Encoding utf8 (Join-Path $outputDir "SIGNING-CANDIDATE.json")
} else {
    if ($installer.Name -notlike "*UNSIGNED.exe" -or (Get-AuthenticodeSignature -LiteralPath $installer.FullName).Status -ne "NotSigned") { throw "Expected unsigned test installer" }
}
(Get-FileHash -Algorithm SHA256 -LiteralPath $installer.FullName).Hash.ToLowerInvariant() + "  " + $installer.Name |
    Set-Content -Encoding ascii (Join-Path $outputDir "SHA256SUMS.txt")
Write-Host "Private installer candidate built. Signed: $Sign. No release authorization."
