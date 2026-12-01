# Windows trust verification; never modifies the trust store.
function Get-CertificateSha256($Certificate) {
    $sha = [Security.Cryptography.SHA256]::Create()
    try { ([BitConverter]::ToString($sha.ComputeHash($Certificate.RawData))).Replace("-","").ToLowerInvariant() }
    finally { $sha.Dispose() }
}
function Assert-PublisherPin([string]$Subject,[string]$Fingerprint) {
    if ([string]::IsNullOrWhiteSpace($Subject) -or $Fingerprint -notmatch '^[a-fA-F0-9]{64}$') { throw "Approved publisher subject and certificate SHA-256 required" }
}
function Assert-Authenticode([string]$Path,[string]$Tool,[string]$Subject,[string]$Fingerprint) {
    Assert-PublisherPin $Subject $Fingerprint
    if (-not (Test-Path -LiteralPath $Path -PathType Leaf) -or -not (Test-Path -LiteralPath $Tool -PathType Leaf)) { throw "File or SignTool missing" }
    & $Tool verify /pa /all /tw /v $Path
    if ($LASTEXITCODE -ne 0) { throw "Signature verification failed: $Path" }
    $sig = Get-AuthenticodeSignature -LiteralPath $Path
    if ($sig.Status -ne "Valid" -or $null -eq $sig.SignerCertificate -or $null -eq $sig.TimeStamperCertificate) { throw "Valid timestamped signature required" }
    if ($sig.SignerCertificate.Subject -cne $Subject -or (Get-CertificateSha256 $sig.SignerCertificate) -ne $Fingerprint) { throw "Publisher mismatch" }
}
function Assert-FileSha256([string]$Path,[string]$Expected) {
    if ($Expected -notmatch '^[a-fA-F0-9]{64}$' -or -not (Test-Path -LiteralPath $Path -PathType Leaf) -or (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash -ne $Expected) { throw "File hash mismatch: $Path" }
}
