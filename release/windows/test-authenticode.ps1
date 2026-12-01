$ErrorActionPreference = "Stop"
Set-StrictMode -Version Latest
. (Join-Path $PSScriptRoot "authenticode.ps1")
function Expect-Rejected([scriptblock]$Action) {
    $rejected = $false
    try { & $Action } catch { $rejected = $true }
    if (-not $rejected) { throw "Expected rejection" }
}
Expect-Rejected { Assert-PublisherPin "" ("a"*64) }
Expect-Rejected { Assert-PublisherPin "CN=Test" "bad" }
$installer = @(Get-ChildItem "dist/installer/*UNSIGNED.exe")
if ($installer.Count -ne 1) { throw "Missing unsigned fixture" }
$installer = $installer[0]
$hash = (Get-FileHash -LiteralPath $installer.FullName -Algorithm SHA256).Hash
Assert-FileSha256 $installer.FullName $hash
Expect-Rejected { Assert-FileSha256 $installer.FullName ("0"*64) }
$kit = Join-Path ([Environment]::GetEnvironmentVariable("ProgramFiles(x86)")) "Windows Kits\10\bin"
$tool = Get-ChildItem $kit -Filter signtool.exe -Recurse -File | Where-Object { $_.Directory.Name -eq "x64" } | Sort-Object FullName -Descending | Select-Object -First 1
if ($null -eq $tool) { throw "Windows SDK SignTool missing" }
Expect-Rejected { Assert-Authenticode $installer.FullName $tool.FullName "CN=Test" ("a"*64) }
$temp = Join-Path $env:RUNNER_TEMP ("pulse-mutated-"+[Guid]::NewGuid().ToString("N")+".exe")
try {
    Copy-Item -LiteralPath $installer.FullName -Destination $temp
    [IO.File]::AppendAllText($temp,"tamper")
    Expect-Rejected { Assert-FileSha256 $temp $hash }
} finally { Remove-Item -LiteralPath $temp -Force -ErrorAction SilentlyContinue }
Write-Host "Unsigned and tampered artifact rejection checks passed."

# SignTool's expected failure leaves LASTEXITCODE nonzero; all assertions above passed.
exit 0
