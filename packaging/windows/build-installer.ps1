#Requires -Version 5.1
[CmdletBinding()]
param(
    [string]$Version = "0.1.0",
    [string]$StageDir = "dist\stage-windows",
    [string]$ServiceBin = "target\x86_64-pc-windows-msvc\release\claude-guard-service.exe",
    [string]$UiBin = "apps\desktop\src-tauri\target\x86_64-pc-windows-msvc\release\claude-guard-ui.exe",
    [string]$ExpectedPubkeySha256 = "",
    [switch]$AllowDevService,
    [string]$MakeNsisExe = "makensis.exe"
)

$ErrorActionPreference = "Stop"
Set-StrictMode -Version Latest

$ScriptDir = $PSScriptRoot
$PackagingDir = Split-Path -Parent $ScriptDir
$RepoRoot = Split-Path -Parent $PackagingDir
$ManifestPath = Join-Path $PackagingDir "assets-manifest.json"
$NsiPath = Join-Path $ScriptDir "claude-guard.nsi"

if (-not [System.IO.Path]::IsPathRooted($StageDir)) { $StageDir = Join-Path $RepoRoot $StageDir }
if (-not [System.IO.Path]::IsPathRooted($ServiceBin)) { $ServiceBin = Join-Path $RepoRoot $ServiceBin }
if (-not [System.IO.Path]::IsPathRooted($UiBin)) { $UiBin = Join-Path $RepoRoot $UiBin }

if (-not (Test-Path -LiteralPath $ManifestPath -PathType Leaf)) { throw "Missing manifest: $ManifestPath" }
if (-not (Test-Path -LiteralPath $ServiceBin -PathType Leaf)) { throw "Missing service binary: $ServiceBin" }
if (-not (Test-Path -LiteralPath $UiBin -PathType Leaf)) { throw "Missing UI binary: $UiBin" }

$manifest = Get-Content -LiteralPath $ManifestPath -Raw | ConvertFrom-Json
$winSpec = $manifest.mihomo.targets.'windows-amd64'
$mihomoSrc = Join-Path $StageDir $winSpec.stage_binary_names[0]
if (-not (Test-Path -LiteralPath $mihomoSrc -PathType Leaf)) {
    $mihomoSrc = Join-Path $StageDir "mihomo.exe"
}
$geoipSrc = Join-Path $StageDir $manifest.geo_databases.assets.'geoip.metadb'.filename
$geositeSrc = Join-Path $StageDir $manifest.geo_databases.assets.'geosite.dat'.filename

function Assert-AssetHash {
    param([string]$Path, [string]$ExpectedSha, [int64]$ExpectedSize, [string]$Label)
    $item = Get-Item -LiteralPath $Path -Force -ErrorAction Stop
    if (($item.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
        throw "Asset $Label cannot be a reparse point: $Path"
    }
    if ($item.Length -ne $ExpectedSize) {
        throw "Asset $Label size mismatch: expected $ExpectedSize, got $($item.Length)"
    }
    $actual = (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($actual -ne $ExpectedSha.ToLowerInvariant()) {
        throw "Asset $Label SHA-256 mismatch: expected $ExpectedSha, got $actual"
    }
}

Assert-AssetHash -Path $mihomoSrc -ExpectedSha $winSpec.binary_sha256 -ExpectedSize $winSpec.binary_size -Label "mihomo-windows-amd64.exe"
Assert-AssetHash -Path $geoipSrc -ExpectedSha $manifest.geo_databases.assets.'geoip.metadb'.sha256 -ExpectedSize $manifest.geo_databases.assets.'geoip.metadb'.size -Label "geoip.metadb"
Assert-AssetHash -Path $geositeSrc -ExpectedSha $manifest.geo_databases.assets.'geosite.dat'.sha256 -ExpectedSize $manifest.geo_databases.assets.'geosite.dat'.size -Label "geosite.dat"

# R2-P1-06: Copy claude-guard-service.exe ONCE into an isolated temp workspace BEFORE verifying
# `--print-build-info` and computing the bound `EXPECTED_SERVICE_SHA256`.
$TempBuildDir = Join-Path $env:TEMP ("cg-win-pkg-" + [Guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Path $TempBuildDir -Force | Out-Null
try {
    $CopiedService = Join-Path $TempBuildDir "claude-guard-service.exe"
    $CopiedUi = Join-Path $TempBuildDir "claude-guard-ui.exe"
    [System.IO.File]::Copy($ServiceBin, $CopiedService, $true)
    [System.IO.File]::Copy($UiBin, $CopiedUi, $true)

    $serviceSha256 = (Get-FileHash -LiteralPath $CopiedService -Algorithm SHA256).Hash.ToLowerInvariant()
    $buildInfoRaw = & $CopiedService --print-build-info 2>&1
    if ($LASTEXITCODE -ne 0) {
        throw "Failed running '$CopiedService --print-build-info' (exit $LASTEXITCODE): $buildInfoRaw"
    }
    $buildInfo = ($buildInfoRaw | Out-String) | ConvertFrom-Json
    if ($buildInfo.target_os -ne "windows" -or $buildInfo.target_arch -ne "x86_64") {
        throw "Service binary target mismatch: os=$($buildInfo.target_os) arch=$($buildInfo.target_arch)"
    }

    $PlaceholderSha = "532ee095a3dde52f3f0844fa061f8d717986e141cd6e2ebaaaebc49c86867927"
    $PlaceholderB64 = "WJg/J6r1cM2K8vG3N4w6T1u7y0b3c5d7e9f1a3b5c78="
    if (-not $AllowDevService) {
        if (-not [bool]$buildInfo.release_trust_root -or ($buildInfo.trust_root_mode -ne "release") -or [bool]$buildInfo.is_placeholder_pubkey -or ($buildInfo.builtin_pubkey_b64 -eq $PlaceholderB64) -or ($buildInfo.pubkey_sha256.ToLowerInvariant() -eq $PlaceholderSha)) {
            throw "Release Windows installer MUST embed a release-trust-root claude-guard-service.exe with a non-placeholder Ed25519 root key (pass -AllowDevService only for internal dev installers)"
        }
    }
    if (-not [string]::IsNullOrWhiteSpace($ExpectedPubkeySha256)) {
        if ($buildInfo.pubkey_sha256.ToLowerInvariant() -ne $ExpectedPubkeySha256.ToLowerInvariant()) {
            throw "Pubkey SHA-256 mismatch: expected $ExpectedPubkeySha256, got $($buildInfo.pubkey_sha256)"
        }
    }

    $allowFlag = if ($AllowDevService) { "1" } else { "0" }
    $builtinPubB64 = ([string]$buildInfo.builtin_pubkey_b64).Trim()
    $nsisArgs = @(
        "/DVERSION=$Version",
        "/DSTAGE_DIR=$StageDir",
        "/DMIHOMO_BIN=$mihomoSrc",
        "/DSERVICE_BIN=$CopiedService",
        "/DUI_BIN=$CopiedUi",
        "/DALLOW_DEV_SERVICE=$allowFlag",
        "/DEXPECTED_SERVICE_SHA256=$serviceSha256",
        "/DEXPECTED_PUBKEY_SHA256=$ExpectedPubkeySha256",
        "/DEXPECTED_ADMIN_PUBKEY_B64=$builtinPubB64",
        $NsiPath
    )
    & $MakeNsisExe @nsisArgs
    if ($LASTEXITCODE -ne 0) {
        throw "makensis failed with exit code $LASTEXITCODE"
    }
} finally {
    if (Test-Path -LiteralPath $TempBuildDir) {
        Remove-Item -LiteralPath $TempBuildDir -Recurse -Force -ErrorAction SilentlyContinue
    }
}
