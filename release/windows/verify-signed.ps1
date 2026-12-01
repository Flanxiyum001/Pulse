param(
    [Parameter(Mandatory)][string]$Installer,
    [Parameter(Mandatory)][string]$Manifest,
    [Parameter(Mandatory)][string]$ExpectedInstallerSha256,
    [Parameter(Mandatory)][string]$ExpectedPublisher,
    [Parameter(Mandatory)][string]$ExpectedCertificateSha256,
    [Parameter(Mandatory)][string]$SignTool,
    [switch]$DisposableVm
)
$ErrorActionPreference = "Stop"
Set-StrictMode -Version Latest
. (Join-Path $PSScriptRoot "authenticode.ps1")
if (-not $DisposableVm) { throw "Use only a fresh disposable Windows VM; explicitly pass -DisposableVm" }
Assert-FileSha256 $Installer $ExpectedInstallerSha256
Assert-Authenticode $Installer $SignTool $ExpectedPublisher $ExpectedCertificateSha256
$record = Get-Content -LiteralPath $Manifest -Raw | ConvertFrom-Json
if ($record.version -ne 1 -or $record.status -ne "signed_candidate_requires_independent_acceptance" -or
    $record.publisher -cne $ExpectedPublisher -or $record.certificate_sha256 -ne $ExpectedCertificateSha256 -or
    $record.installer_sha256 -ne $ExpectedInstallerSha256 -or $record.installer -cne (Split-Path -Leaf $Installer)) { throw "Manifest mismatch" }
$existing = @("HKCU:\Software\Microsoft\Windows\CurrentVersion\Uninstall\{34C06B57-6573-4A12-8454-37C8413D1B97}_is1",
              "HKLM:\Software\Microsoft\Windows\CurrentVersion\Uninstall\{34C06B57-6573-4A12-8454-37C8413D1B97}_is1",
              "HKLM:\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\{34C06B57-6573-4A12-8454-37C8413D1B97}_is1")
if (($existing | Where-Object { Test-Path -LiteralPath $_ }) -or (Get-Process PulseDesktop,PulsePilot -ErrorAction SilentlyContinue)) { throw "Existing Pulse installation/process detected" }
$target = Join-Path ([IO.Path]::GetTempPath()) ("pulse-signed-review-"+[Guid]::NewGuid().ToString("N"))
$p = Start-Process -FilePath (Resolve-Path -LiteralPath $Installer).Path -ArgumentList @("/VERYSILENT","/SUPPRESSMSGBOXES","/NORESTART",('/DIR="'+$target+'"')) -Wait -PassThru
if ($p.ExitCode -ne 0) { throw "Install failed. Discard VM." }
$desktop = Join-Path $target "desktop\PulseDesktop.exe"
$pilot = Join-Path $target "pilot\PulsePilot.exe"
$uninstaller = Join-Path $target "unins000.exe"
# Verify installed programs before executing them, including the uninstaller.
Assert-FileSha256 $desktop $record.desktop_sha256
Assert-FileSha256 $pilot $record.pilot_sha256
foreach ($file in @($desktop,$pilot,$uninstaller)) { Assert-Authenticode $file $SignTool $ExpectedPublisher $ExpectedCertificateSha256 }
try {
    & $pilot --help
    if ($LASTEXITCODE -ne 0) { throw "Installed pilot failed" }
    if (Get-Process PulseDesktop,PulsePilot -ErrorAction SilentlyContinue) { throw "Unexpected running process" }
} finally {
    Assert-Authenticode $uninstaller $SignTool $ExpectedPublisher $ExpectedCertificateSha256
    $p = Start-Process -FilePath $uninstaller -ArgumentList @("/VERYSILENT","/SUPPRESSMSGBOXES","/NORESTART") -Wait -PassThru
    if ($p.ExitCode -ne 0) { throw "Uninstall failed. Discard VM." }
}
if ((Test-Path $desktop) -or (Test-Path $pilot)) { throw "Installed executables remain" }
Write-Host "Signed candidate acceptance checks passed on this VM; no public release authorization."
