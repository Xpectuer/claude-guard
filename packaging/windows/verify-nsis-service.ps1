#Requires -Version 5.1
# Compile-time release gate invoked by claude-guard.nsi (!system) so direct `makensis` builds
# CANNOT embed a dev/placeholder/tampered claude-guard-service.exe into a release installer (R3-P1-05).
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)][string]$ServiceBin,
    [Parameter(Mandatory = $true)][string]$ExpectedServiceSha256,
    [string]$ExpectedPubkeySha256 = ""
)

$ErrorActionPreference = "Stop"
Set-StrictMode -Version Latest

if ($ExpectedServiceSha256 -notmatch '^[0-9a-fA-F]{64}$') {
    throw "Release NSIS build requires exact 64-hex EXPECTED_SERVICE_SHA256, got '$ExpectedServiceSha256'"
}
$expectedSvcLower = $ExpectedServiceSha256.ToLowerInvariant()

$resolvedBin = if ([System.IO.Path]::IsPathRooted($ServiceBin)) {
    $ServiceBin
} else {
    Join-Path $PSScriptRoot $ServiceBin
}

if (-not (Test-Path -LiteralPath $resolvedBin -PathType Leaf)) {
    throw "Release NSIS gate failed: missing SERVICE_BIN at '$resolvedBin'"
}
$item = Get-Item -LiteralPath $resolvedBin -Force -ErrorAction Stop
if (($item.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
    throw "Release NSIS gate failed: SERVICE_BIN cannot be a reparse point ('$resolvedBin')"
}

$actualSha = (Get-FileHash -LiteralPath $resolvedBin -Algorithm SHA256 -ErrorAction Stop).Hash.ToLowerInvariant()
if ($actualSha -ne $expectedSvcLower) {
    throw "Release NSIS gate failed: SERVICE_BIN SHA-256 ($actualSha) does not match EXPECTED_SERVICE_SHA256 ($expectedSvcLower)"
}

$buildInfoRaw = & $resolvedBin --print-build-info 2>&1
if ($LASTEXITCODE -ne 0) {
    throw "Release NSIS gate failed executing '$resolvedBin --print-build-info' (exit $LASTEXITCODE): $buildInfoRaw"
}
$buildInfo = ($buildInfoRaw | Out-String) | ConvertFrom-Json
if ($buildInfo.target_os -ne "windows" -or $buildInfo.target_arch -ne "x86_64") {
    throw "Release NSIS gate failed: target mismatch os=$($buildInfo.target_os) arch=$($buildInfo.target_arch)"
}

$PlaceholderB64 = "WJg/J6r1cM2K8vG3N4w6T1u7y0b3c5d7e9f1a3b5c78="
$PlaceholderSha = "532ee095a3dde52f3f0844fa061f8d717986e141cd6e2ebaaaebc49c86867927"
if (-not [bool]$buildInfo.release_trust_root -or
    ($buildInfo.trust_root_mode -ne "release") -or
    [bool]$buildInfo.is_placeholder_pubkey -or
    ($buildInfo.builtin_pubkey_b64 -eq $PlaceholderB64) -or
    ($buildInfo.pubkey_sha256.ToLowerInvariant() -eq $PlaceholderSha)) {
    throw "Release NSIS gate failed: '$resolvedBin' is NOT built with --features release-trust-root and a non-placeholder Ed25519 trust root"
}

if (-not [string]::IsNullOrWhiteSpace($ExpectedPubkeySha256)) {
    if ($ExpectedPubkeySha256 -notmatch '^[0-9a-fA-F]{64}$') {
        throw "Release NSIS gate failed: EXPECTED_PUBKEY_SHA256 must be 64-hex, got '$ExpectedPubkeySha256'"
    }
    if ($buildInfo.pubkey_sha256.ToLowerInvariant() -ne $ExpectedPubkeySha256.ToLowerInvariant()) {
        throw "Release NSIS gate failed: compiled pubkey_sha256 ($($buildInfo.pubkey_sha256)) != EXPECTED_PUBKEY_SHA256 ($ExpectedPubkeySha256)"
    }
}

Write-Output "Verified release SERVICE_BIN ($resolvedBin): sha256=$actualSha trust_root_mode=$($buildInfo.trust_root_mode)"
