#Requires -Version 5.1
#Requires -RunAsAdministrator
[CmdletBinding()]
param(
    [string]$InstallDir = (Join-Path $env:ProgramFiles "ClaudeGuard"),
    [string]$StateDir = (Join-Path $env:ProgramData "ClaudeGuard"),
    [string]$ManifestPath = "",
    [string]$MihomoSha256 = "",
    [string]$GeoipSha256 = "",
    [string]$GeositeSha256 = "",
    [switch]$SkipStart
)

$ErrorActionPreference = "Stop"
Set-StrictMode -Version Latest

$ServiceName = "ClaudeGuardService"
$DisplayName = "Claude Guard Service"
$Description = "Privileged TUN and Fail-Closed routing daemon for Claude Guard (Singapore Fixed Exit)."

$BinDir = Join-Path $StateDir "bin"
$DataDir = Join-Path $StateDir "data"
$LogsDir = Join-Path $StateDir "logs"
$ScriptsDir = Join-Path $StateDir "scripts"

$ServiceExe = Join-Path $BinDir "claude-guard-service.exe"
$MihomoExe = Join-Path $BinDir "mihomo.exe"
$GeoipPath = Join-Path $DataDir "geoip.metadb"
$GeositePath = Join-Path $DataDir "geosite.dat"
$RuntimeYaml = Join-Path $DataDir "runtime.yaml"
$TeamkeyPath = Join-Path $StateDir "teamkey.bin"
$HandshakeTokenPath = Join-Path $StateDir "ipc-handshake.token"
$PeerExePath = Join-Path $InstallDir "claude-guard-ui.exe"

if ([string]::IsNullOrWhiteSpace($ManifestPath)) {
    $Candidate1 = Join-Path $StateDir "assets-manifest.json"
    $Candidate2 = Join-Path (Split-Path -Parent $PSScriptRoot) "assets-manifest.json"
    if (Test-Path -LiteralPath $Candidate1) {
        $ManifestPath = $Candidate1
    } elseif (Test-Path -LiteralPath $Candidate2) {
        $ManifestPath = $Candidate2
    }
}

if (-not [string]::IsNullOrWhiteSpace($ManifestPath) -and (Test-Path -LiteralPath $ManifestPath)) {
    $manifest = Get-Content -LiteralPath $ManifestPath -Raw | ConvertFrom-Json
    if ([string]::IsNullOrWhiteSpace($MihomoSha256)) {
        $MihomoSha256 = $manifest.mihomo.targets.'windows-amd64'.binary_sha256
    }
    if ([string]::IsNullOrWhiteSpace($GeoipSha256)) {
        $GeoipSha256 = $manifest.geo_databases.assets.'geoip.metadb'.sha256
    }
    if ([string]::IsNullOrWhiteSpace($GeositeSha256)) {
        $GeositeSha256 = $manifest.geo_databases.assets.'geosite.dat'.sha256
    }
}

foreach ($pair in @(
    @{ Name = "MihomoSha256"; Value = $MihomoSha256 },
    @{ Name = "GeoipSha256"; Value = $GeoipSha256 },
    @{ Name = "GeositeSha256"; Value = $GeositeSha256 }
)) {
    if ($pair.Value -notmatch '^[0-9a-fA-F]{64}$') {
        throw "Invalid or missing 64-hex SHA-256 pin for $($pair.Name)."
    }
}

$MihomoSha256 = $MihomoSha256.ToLowerInvariant()
$GeoipSha256 = $GeoipSha256.ToLowerInvariant()
$GeositeSha256 = $GeositeSha256.ToLowerInvariant()

function Assert-FileSha256 {
    param(
        [Parameter(Mandatory = $true)][string]$Path,
        [Parameter(Mandatory = $true)][string]$ExpectedSha256,
        [Parameter(Mandatory = $true)][string]$Label
    )
    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) {
        throw "Missing required file for ${Label}: $Path"
    }
    $actual = (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($actual -ne $ExpectedSha256) {
        throw "SHA-256 verification failed for $Label ($Path): expected $ExpectedSha256, got $actual"
    }
}

if (-not (Test-Path -LiteralPath $ServiceExe -PathType Leaf)) {
    throw "Missing claude-guard-service.exe at $ServiceExe"
}

# Verify embedded-Wintun mihomo.exe and offline Geo DBs before exposing service.
Assert-FileSha256 -Path $MihomoExe -ExpectedSha256 $MihomoSha256 -Label "mihomo.exe (embedded Wintun)"
Assert-FileSha256 -Path $GeoipPath -ExpectedSha256 $GeoipSha256 -Label "geoip.metadb"
Assert-FileSha256 -Path $GeositePath -ExpectedSha256 $GeositeSha256 -Label "geosite.dat"

# Stop any prior service instance cleanly before hardening ACLs and reconfiguring.
$existing = Get-Service -Name $ServiceName -ErrorAction SilentlyContinue
if ($null -ne $existing -and $existing.Status -ne [System.ServiceProcess.ServiceControllerStatus]::Stopped) {
    & sc.exe stop $ServiceName | Out-Null
    $deadline = (Get-Date).AddSeconds(20)
    while ((Get-Date) -lt $deadline) {
        $existing.Refresh()
        if ($existing.Status -eq [System.ServiceProcess.ServiceControllerStatus]::Stopped) {
            break
        }
        Start-Sleep -Milliseconds 300
    }
}

foreach ($dir in @($StateDir, $BinDir, $DataDir, $LogsDir, $ScriptsDir)) {
    if (-not (Test-Path -LiteralPath $dir -PathType Container)) {
        New-Item -ItemType Directory -Path $dir -Force | Out-Null
    }
}

function Invoke-IcaclsChecked {
    param([Parameter(Mandatory = $true)][string[]]$Arguments)
    & icacls.exe @Arguments | Out-Null
    if ($LASTEXITCODE -ne 0) {
        throw "icacls failed (exit $LASTEXITCODE): icacls $($Arguments -join ' ')"
    }
}

# Universal well-known SIDs (locale-independent):
# - *S-1-5-18     = NT AUTHORITY\SYSTEM
# - *S-1-5-32-544 = BUILTIN\Administrators
# - *S-1-5-32-545 = BUILTIN\Users
#
# %ProgramData%\ClaudeGuard: SYSTEM + Administrators Full; Users hold non-inherited traverse-only (X)
# so standard interactive UI users can reach ipc-handshake.token (whose per-session read ACE is
# maintained dynamically by guard-service) without gaining directory write/listing rights.
Invoke-IcaclsChecked @($StateDir, "/inheritance:r", "/grant:r", "*S-1-5-18:(OI)(CI)F", "*S-1-5-32-544:(OI)(CI)F", "*S-1-5-32-545:(X)")
Invoke-IcaclsChecked @($StateDir, "/setowner", "*S-1-5-32-544")

# %ProgramData%\ClaudeGuard\bin: SYSTEM + Administrators Full; Users Read+Execute only (zero write).
Invoke-IcaclsChecked @($BinDir, "/inheritance:r", "/grant:r", "*S-1-5-18:(OI)(CI)F", "*S-1-5-32-544:(OI)(CI)F", "*S-1-5-32-545:(OI)(CI)RX")
Invoke-IcaclsChecked @($BinDir, "/setowner", "*S-1-5-32-544", "/T")

# %ProgramData%\ClaudeGuard\data, logs, scripts: ServiceOnly (SYSTEM + Administrators Full; no Users access).
foreach ($serviceOnlyDir in @($DataDir, $LogsDir, $ScriptsDir)) {
    Invoke-IcaclsChecked @($serviceOnlyDir, "/inheritance:r", "/grant:r", "*S-1-5-18:(OI)(CI)F", "*S-1-5-32-544:(OI)(CI)F")
    Invoke-IcaclsChecked @($serviceOnlyDir, "/setowner", "*S-1-5-32-544", "/T")
}

$binPathCmd = "`"$ServiceExe`" --service --endpoint \\.\pipe\claude-guard --mihomo-bin `"$MihomoExe`" --mihomo-sha256 $MihomoSha256 --data-dir `"$DataDir`" --geoip-sha256 $GeoipSha256 --geosite-sha256 $GeositeSha256 --runtime-yaml `"$RuntimeYaml`" --teamkey-path `"$TeamkeyPath`" --handshake-token-file `"$HandshakeTokenPath`" --allow-peer-exe `"$PeerExePath`""

if ($null -eq (Get-Service -Name $ServiceName -ErrorAction SilentlyContinue)) {
    New-Service `
        -Name $ServiceName `
        -BinaryPathName $binPathCmd `
        -DisplayName $DisplayName `
        -Description $Description `
        -StartupType Automatic | Out-Null
} else {
    # Update existing service ImagePath, start type, and LocalSystem account cleanly.
    Set-ItemProperty -LiteralPath "HKLM:\SYSTEM\CurrentControlSet\Services\$ServiceName" -Name "ImagePath" -Value $binPathCmd
    & sc.exe config $ServiceName start= auto obj= LocalSystem DisplayName= $DisplayName | Out-Null
    if ($LASTEXITCODE -ne 0) {
        throw "sc.exe config failed with exit code $LASTEXITCODE"
    }
    & sc.exe description $ServiceName $Description | Out-Null
}

# Configure automatic restart on unexpected crash or non-zero exit code.
& sc.exe failure $ServiceName reset= 86400 actions= restart/3000/restart/5000/restart/10000 | Out-Null
if ($LASTEXITCODE -ne 0) {
    throw "sc.exe failure failed with exit code $LASTEXITCODE"
}
& sc.exe failureflag $ServiceName 1 | Out-Null
if ($LASTEXITCODE -ne 0) {
    throw "sc.exe failureflag failed with exit code $LASTEXITCODE"
}

if (-not $SkipStart) {
    & sc.exe start $ServiceName | Out-Null
    if ($LASTEXITCODE -ne 0) {
        throw "sc.exe start $ServiceName failed with exit code $LASTEXITCODE"
    }
}

Write-Output "Configured Windows service '$ServiceName' (LocalSystem, --service, SHA-256 pinned)."
