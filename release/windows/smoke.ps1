$ErrorActionPreference = "Stop"
Set-StrictMode -Version Latest
$installer = Get-ChildItem "dist/installer/*UNSIGNED.exe"
if (@($installer).Count -ne 1) { throw "Expected unsigned test installer" }
$target = Join-Path $env:RUNNER_TEMP ("pulse-install-" + [Guid]::NewGuid().ToString("N"))
$p = Start-Process $installer.FullName -ArgumentList @("/VERYSILENT","/SUPPRESSMSGBOXES","/NORESTART",("/DIR="+$target)) -Wait -PassThru
if ($p.ExitCode -ne 0) { throw "Installation failed" }
try {
    $desktop = Join-Path $target "desktop\PulseDesktop.exe"
    $pilot = Join-Path $target "pilot\PulsePilot.exe"
    if (-not (Test-Path $desktop) -or -not (Test-Path $pilot)) { throw "Installed executables missing" }
    & $pilot --help
    if ($LASTEXITCODE -ne 0) { throw "Pilot help failed" }
    if (Get-Process PulseDesktop,PulsePilot -ErrorAction SilentlyContinue) { throw "Unexpected running process" }
} finally {
    $uninstaller = Join-Path $target "unins000.exe"
    if (-not (Test-Path $uninstaller)) { throw "Uninstaller missing" }
    $p = Start-Process $uninstaller -ArgumentList @("/VERYSILENT","/SUPPRESSMSGBOXES","/NORESTART") -Wait -PassThru
    if ($p.ExitCode -ne 0) { throw "Uninstall failed" }
}
if ((Test-Path $desktop) -or (Test-Path $pilot)) { throw "Installed executables remain" }
