#Requires -Version 5.1
#Requires -RunAsAdministrator
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)][string]$StageDir,
    [string]$InstallDir = (Join-Path $env:ProgramFiles "ClaudeGuard"),
    [string]$StateDir = (Join-Path $env:ProgramData "ClaudeGuard"),
    [string]$ExpectedServiceSha256 = "",
    [string]$ExpectedPubkeySha256 = "",
    [string]$MihomoSha256 = "",
    [string]$GeoipSha256 = "",
    [string]$GeositeSha256 = "",
    [switch]$AllowDevService,
    [switch]$SkipStart
)

$ErrorActionPreference = "Stop"
Set-StrictMode -Version Latest

$ServiceName = "ClaudeGuardService"
$DisplayName = "Claude Guard Service"
$Description = "Privileged TUN and Fail-Closed routing daemon for Claude Guard (Singapore Fixed Exit)."

$SidSystem = New-Object System.Security.Principal.SecurityIdentifier("S-1-5-18")
$SidAdmins = New-Object System.Security.Principal.SecurityIdentifier("S-1-5-32-544")
$SidUsers = New-Object System.Security.Principal.SecurityIdentifier("S-1-5-32-545")
$SidTrustedInstaller = New-Object System.Security.Principal.SecurityIdentifier("S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464")

$AdminOwners = @($SidSystem.Value, $SidAdmins.Value)
$SystemParentOwners = @($SidSystem.Value, $SidAdmins.Value, $SidTrustedInstaller.Value)

# R2-P1-01: Single-bit access masks only! NEVER include composite FullControl / Modify / Write enum
# constants because their shared Read/Execute/Synchronize bits false-positive on normal Users:RX!
# - Ancestor modify mask (0x500D0040): DELETE | WRITE_DAC | WRITE_OWNER | FILE_DELETE_CHILD | GENERIC_ALL | GENERIC_WRITE
# - Leaf write mask (0x500D0156): AncestorModifyMask | FILE_WRITE_DATA | FILE_APPEND_DATA | FILE_WRITE_EA | FILE_WRITE_ATTRIBUTES
$AncestorModifyMask64 = [Int64]0x500D0040
$LeafWriteMask64 = [Int64]0x500D0156

function Test-IsReparsePoint {
    param([Parameter(Mandatory = $true)][string]$Path)
    if (-not (Test-Path -LiteralPath $Path)) {
        return $false
    }
    $item = Get-Item -LiteralPath $Path -Force -ErrorAction Stop
    return (($item.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0)
}

function Assert-PathDaclSafe {
    param(
        [Parameter(Mandatory = $true)][string]$Path,
        [Parameter(Mandatory = $true)][string[]]$TrustedOwners,
        [Parameter(Mandatory = $true)][Int64]$ForbiddenBitMask,
        [Parameter(Mandatory = $true)][string]$Label,
        [switch]$IgnoreInheritOnly
    )
    if (Test-IsReparsePoint -Path $Path) {
        throw "Security boundary violation ($Label): reparse point / junction rejected at '$Path'"
    }
    $acl = Get-Acl -LiteralPath $Path -ErrorAction Stop
    $ownerSid = $acl.GetOwner([System.Security.Principal.SecurityIdentifier]).Value
    if ($TrustedOwners -notcontains $ownerSid) {
        throw "Security boundary violation ($Label): untrusted owner '$ownerSid' at '$Path'"
    }
    foreach ($rule in @($acl.GetAccessRules($true, $true, [System.Security.Principal.SecurityIdentifier]))) {
        if ($IgnoreInheritOnly -and (($rule.PropagationFlags -band [System.Security.AccessControl.PropagationFlags]::InheritOnly) -ne 0)) {
            continue
        }
        $sid = $rule.IdentityReference.Value
        if ($TrustedOwners -contains $sid) {
            continue
        }
        $raw64 = [Int64]$rule.FileSystemRights
        if (($rule.AccessControlType -eq [System.Security.AccessControl.AccessControlType]::Allow) -and (($raw64 -band $ForbiddenBitMask) -ne 0)) {
            throw "Security boundary violation ($Label): '$Path' grants unsafe right ($($rule.FileSystemRights)) to SID $sid"
        }
    }
}

function Assert-ExactProtectedAclSet {
    param(
        [Parameter(Mandatory = $true)][string]$Path,
        [Parameter(Mandatory = $true)][System.Security.AccessControl.FileSystemAccessRule[]]$ExpectedRules,
        [Parameter(Mandatory = $true)][string]$Label,
        [switch]$AllowInheritedFromVerifiedParent
    )
    if (Test-IsReparsePoint -Path $Path) {
        throw "Security boundary violation ($Label): reparse point rejected at '$Path'"
    }
    $acl = Get-Acl -LiteralPath $Path -ErrorAction Stop
    if (-not $AllowInheritedFromVerifiedParent -and -not $acl.AreAccessRulesProtected) {
        throw "Security boundary violation ($Label): '$Path' does not have protected DACL"
    }
    $ownerSid = $acl.GetOwner([System.Security.Principal.SecurityIdentifier]).Value
    if ($AdminOwners -notcontains $ownerSid) {
        throw "Security boundary violation ($Label): unexpected owner '$ownerSid' at '$Path' (expected SYSTEM or Administrators)"
    }
    $actualRules = @($acl.GetAccessRules($true, $true, [System.Security.Principal.SecurityIdentifier]))
    if ($actualRules.Count -ne $ExpectedRules.Count) {
        throw "Security boundary violation ($Label): expected $($ExpectedRules.Count) ACEs on '$Path', found $($actualRules.Count)"
    }
    $matchedActual = New-Object 'bool[]' $actualRules.Count
    foreach ($exp in $ExpectedRules) {
        $expSid = $exp.IdentityReference.Value
        $expRights = [Int64]$exp.FileSystemRights
        $expInh = [Int32]$exp.InheritanceFlags
        $expProp = [Int32]$exp.PropagationFlags
        $expType = $exp.AccessControlType
        $foundIdx = -1
        for ($i = 0; $i -lt $actualRules.Count; $i++) {
            if ($matchedActual[$i]) { continue }
            $act = $actualRules[$i]
            if (-not $AllowInheritedFromVerifiedParent -and $act.IsInherited) {
                throw "Security boundary violation ($Label): unexpected inherited ACE on '$Path' for SID $($act.IdentityReference.Value)"
            }
            if (($act.IdentityReference.Value -eq $expSid) -and
                ($act.AccessControlType -eq $expType) -and
                (([Int64]$act.FileSystemRights) -eq $expRights) -and
                (([Int32]$act.InheritanceFlags) -eq $expInh) -and
                (([Int32]$act.PropagationFlags) -eq $expProp)) {
                $foundIdx = $i
                break
            }
        }
        if ($foundIdx -lt 0) {
            throw "Security boundary violation ($Label): missing exact expected ACE on '$Path' (SID=$expSid Rights=0x$($expRights.ToString('X')) Inh=$expInh Prop=$expProp Type=$expType)"
        }
        $matchedActual[$foundIdx] = $true
    }
}

function Assert-TrustedAdminExclusiveDir {
    param(
        [Parameter(Mandatory = $true)][string]$DirPath,
        [Parameter(Mandatory = $true)][string]$Label,
        [switch]$AllowProtectedParentInheritance
    )
    $full = [System.IO.Path]::GetFullPath($DirPath).TrimEnd('\')
    $root = [System.IO.Path]::GetPathRoot($full)
    $parts = $full.Substring($root.Length).Split('\', [System.StringSplitOptions]::RemoveEmptyEntries)
    $cur = $root.TrimEnd('\')
    for ($i = 0; $i -lt $parts.Count; $i++) {
        $cur = "$cur\$($parts[$i])"
        if (-not (Test-Path -LiteralPath $cur)) {
            throw "Required directory missing for ${Label}: $cur"
        }
        if ($i -lt ($parts.Count - 1)) {
            Assert-PathDaclSafe -Path $cur -TrustedOwners $SystemParentOwners -ForbiddenBitMask $AncestorModifyMask64 -Label "$Label ancestor" -IgnoreInheritOnly
        }
    }
    if (-not (Test-Path -LiteralPath $full -PathType Container)) {
        throw "Required directory missing for ${Label}: $full"
    }
    $expectedAdminRules = Build-WhitelistDirectoryRules -Mode "AdminOnly"
    Assert-ExactProtectedAclSet -Path $full -ExpectedRules $expectedAdminRules -Label $Label -AllowInheritedFromVerifiedParent:$AllowProtectedParentInheritance
}

# R2-P1-01: Top-down recursive trust validation — validates EACH parent's reparse/owner/DACL
# BEFORE ever opening or listing its children!
function Assert-SubtreeTrustedTopDown {
    param(
        [Parameter(Mandatory = $true)][string]$DirPath,
        [Parameter(Mandatory = $true)][string]$Label
    )
    Assert-PathDaclSafe -Path $DirPath -TrustedOwners $AdminOwners -ForbiddenBitMask $LeafWriteMask64 -Label $Label
    $children = @(Get-ChildItem -LiteralPath $DirPath -Force -ErrorAction Stop)
    foreach ($entry in $children) {
        if (($entry.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
            throw "Security boundary violation ($Label): reparse point rejected at '$($entry.FullName)'"
        }
        Assert-PathDaclSafe -Path $entry.FullName -TrustedOwners $AdminOwners -ForbiddenBitMask $LeafWriteMask64 -Label $Label
        if ($entry.PSIsContainer) {
            Assert-SubtreeTrustedTopDown -DirPath $entry.FullName -Label $Label
        }
    }
}

function Test-ExactProductRootMarkerBytes {
    param([Parameter(Mandatory = $true)][string]$MarkerPath)
    $expectedBytes = [System.Text.Encoding]::UTF8.GetBytes("claude-guard-product-root-v1`n")
    $actualBytes = [System.IO.File]::ReadAllBytes($MarkerPath)
    if ($actualBytes.Length -ne $expectedBytes.Length) {
        return $false
    }
    for ($i = 0; $i -lt $expectedBytes.Length; $i++) {
        if ($actualBytes[$i] -ne $expectedBytes[$i]) {
            return $false
        }
    }
    return $true
}

function Get-LocalDriveInspection {
    param([Parameter(Mandatory = $true)][string]$DriveRoot)
    if (-not ([System.Management.Automation.PSTypeName]'ClaudeGuardNative.DriveGuard').Type) {
        Add-Type -TypeDefinition @"
using System;
using System.Runtime.InteropServices;

namespace ClaudeGuardNative {
    public static class DriveGuard {
        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        public static extern uint GetDriveTypeW(string lpRootPathName);

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        public static extern uint QueryDosDeviceW(string lpDeviceName, [Out] char[] lpTargetPath, uint ucchMax);

        public static string QueryDosTarget(string dosDeviceName) {
            var buf = new char[1024];
            uint n = QueryDosDeviceW(dosDeviceName, buf, (uint)buf.Length);
            if (n == 0) {
                return "";
            }
            int end = Array.IndexOf(buf, '\0');
            if (end < 0) {
                end = (int)Math.Min(n, (uint)buf.Length);
            }
            return new string(buf, 0, end);
        }
    }
}
"@ -ErrorAction Stop
    }
    $driveInfoType = ([System.IO.DriveInfo]::new($DriveRoot)).DriveType.ToString()
    $win32Type = [uint32][ClaudeGuardNative.DriveGuard]::GetDriveTypeW($DriveRoot)
    $dosName = $DriveRoot.Substring(0, 2)
    $dosTarget = [ClaudeGuardNative.DriveGuard]::QueryDosTarget($dosName)
    return [PSCustomObject]@{
        DriveType      = $driveInfoType
        Win32DriveType = $win32Type
        DosTarget      = $dosTarget
    }
}

function Resolve-ValidatedLocalAbsolutePath {
    param(
        [Parameter(Mandatory = $true)][string]$TargetPath,
        [Parameter(Mandatory = $true)][string]$Label
    )
    if ([string]::IsNullOrWhiteSpace($TargetPath) -or $TargetPath.StartsWith('\\') -or ($TargetPath -notmatch '^[A-Za-z]:[\\/]')) {
        throw "Security boundary violation ($Label): '$TargetPath' must be a full drive-rooted local path (neither UNC nor drive-relative)"
    }
    $rawSegments = @($TargetPath.Substring(3).Split([char[]]@('\', '/'), [System.StringSplitOptions]::RemoveEmptyEntries))
    foreach ($seg in $rawSegments) {
        if ($seg -eq '..' -or $seg -eq '.') {
            throw "Security boundary violation ($Label): '$TargetPath' must not contain '.' or '..' traversal segments"
        }
    }
    $full = [System.IO.Path]::GetFullPath($TargetPath).TrimEnd('\')
    if ($full -notmatch '^[A-Za-z]:\\') {
        throw "Security boundary violation ($Label): '$full' is not a canonical local drive path"
    }
    $driveRoot = $full.Substring(0, 2) + "\"
    $drv = Get-LocalDriveInspection -DriveRoot $driveRoot
    if (($drv.Win32DriveType -eq 4) -or ($drv.DriveType -eq "Network")) {
        throw "Security boundary violation ($Label): '$full' resides on a session-mapped or network drive ($driveRoot, DriveType=Network / DRIVE_REMOTE), forbidden for LocalSystem"
    }
    if (($drv.DosTarget -like "\Device\LanmanRedirector*") -or ($drv.DosTarget -like "\Device\Mup*") -or ($drv.DosTarget -like "\Device\WebDavRedirector*")) {
        throw "Security boundary violation ($Label): '$full' resolves through a network redirector ($driveRoot -> $($drv.DosTarget)), forbidden"
    }
    if ($drv.DosTarget -like "\??\*") {
        throw "Security boundary violation ($Label): '$full' resolves through a per-session subst drive mapping ($driveRoot -> $($drv.DosTarget)), invisible to LocalSystem"
    }
    if (($drv.Win32DriveType -ne 3) -or ($drv.DriveType -ne "Fixed")) {
        throw "Security boundary violation ($Label): '$full' must reside on a local fixed drive (got $driveRoot DriveType=$($drv.DriveType), Win32=$($drv.Win32DriveType))"
    }
    return $full
}

function Test-WindowsNativePeBinary {
    param([Parameter(Mandatory = $true)][string]$Path)
    if (Test-IsReparsePoint -Path $Path) { return $false }
    $item = Get-Item -LiteralPath $Path -Force -ErrorAction SilentlyContinue
    if ($null -eq $item -or $item.PSIsContainer -or $item.Length -lt 64) { return $false }
    try {
        $fs = [System.IO.File]::Open($Path, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, [System.IO.FileShare]::ReadWrite)
        try {
            $hdr = New-Object 'byte[]' 64
            if ($fs.Read($hdr, 0, 64) -ne 64) { return $false }
            if ($hdr[0] -ne 0x4D -or $hdr[1] -ne 0x5A) { return $false }
            $peOff = [BitConverter]::ToInt32($hdr, 60)
            if ($peOff -lt 64 -or ($peOff + 4) -gt $item.Length -or $peOff -gt 1048576) { return $false }
            $fs.Seek($peOff, [System.IO.SeekOrigin]::Begin) | Out-Null
            $sig = New-Object 'byte[]' 4
            if ($fs.Read($sig, 0, 4) -ne 4) { return $false }
            return ($sig[0] -eq 0x50 -and $sig[1] -eq 0x45 -and $sig[2] -eq 0 -and $sig[3] -eq 0)
        } finally {
            $fs.Dispose()
        }
    } catch {
        return $false
    }
}

function Test-VerifiedWindowsServiceBinary {
    param([Parameter(Mandatory = $true)][string]$SvcExePath)
    if (-not (Test-WindowsNativePeBinary -Path $SvcExePath)) { return $false }
    try {
        $rawBytes = [System.IO.File]::ReadAllBytes($SvcExePath)
        $asciiText = [System.Text.Encoding]::ASCII.GetString($rawBytes)
        if (-not ($asciiText.Contains("release_trust_root") -and $asciiText.Contains("builtin_pubkey_b64"))) {
            return $false
        }
        $outRaw = & $SvcExePath --print-build-info 2>$null
        if ($LASTEXITCODE -ne 0) { return $false }
        $info = ($outRaw | Out-String) | ConvertFrom-Json
        if ($info.target_os -ne "windows") { return $false }
        if ($info.trust_root_mode -notin @("release", "dev")) { return $false }
        if ([string]::IsNullOrWhiteSpace($info.pubkey_sha256) -or ($info.pubkey_sha256 -notmatch '^[0-9a-fA-F]{64}$')) { return $false }
        if ([string]::IsNullOrWhiteSpace($info.builtin_pubkey_b64)) { return $false }
        $vkBytes = [Convert]::FromBase64String([string]$info.builtin_pubkey_b64)
        return ($vkBytes.Length -eq 32)
    } catch {
        return $false
    }
}

function Test-SignedTeamkeyEnvelopeFile {
    param([Parameter(Mandatory = $true)][string]$TeamkeyPath)
    if (Test-IsReparsePoint -Path $TeamkeyPath) { return $false }
    if (-not (Test-Path -LiteralPath $TeamkeyPath -PathType Leaf)) { return $false }
    try {
        $tkEnvelope = Get-Content -LiteralPath $TeamkeyPath -Raw -ErrorAction Stop | ConvertFrom-Json
        if ([int]$tkEnvelope.v -ne 1) { return $false }
        $nonce = [Convert]::FromBase64String([string]$tkEnvelope.nonce)
        $ct = [Convert]::FromBase64String([string]$tkEnvelope.ciphertext)
        $sig = [Convert]::FromBase64String([string]$tkEnvelope.signature)
        return ($nonce.Length -eq 12 -and $ct.Length -ge 16 -and $sig.Length -eq 64)
    } catch {
        return $false
    }
}

function Test-WindowsKnownSupportTreeEntries {
    param([Parameter(Mandatory = $true)][string]$RootDir)
    $entries = @(Get-ChildItem -LiteralPath $RootDir -Force -ErrorAction Stop)
    foreach ($entry in $entries) {
        if (($entry.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
            return $false
        }
        $nameLower = $entry.Name.ToLowerInvariant()
        if (-not $entry.PSIsContainer) {
            if ($nameLower -notin @(".claude-guard-product-root", "teamkey.bin", "ipc-handshake.token", "assets-manifest.json")) {
                return $false
            }
        } else {
            if ($nameLower -notin @("bin", "data", "scripts", "logs")) {
                return $false
            }
            foreach ($sub in @(Get-ChildItem -LiteralPath $entry.FullName -Force -ErrorAction Stop)) {
                if (($sub.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0 -or $sub.PSIsContainer) {
                    return $false
                }
                $subLower = $sub.Name.ToLowerInvariant()
                switch ($nameLower) {
                    "bin" {
                        if ($subLower -notin @("claude-guard-service.exe", "mihomo.exe", "wintun.dll")) { return $false }
                    }
                    "data" {
                        if (($subLower -notin @("geoip.metadb", "geosite.dat", "runtime.yaml", "mihomo.state.json", "managed-network-state.json", "cache.db")) -and
                            (-not ($subLower.StartsWith("runtime.yaml.tmp.") -and $subLower.Length -gt "runtime.yaml.tmp.".Length))) {
                            return $false
                        }
                    }
                    "scripts" {
                        if ($subLower -ne "uninstall-cleanup.ps1") { return $false }
                    }
                    "logs" {
                        if (-not $subLower.EndsWith(".log")) { return $false }
                    }
                }
            }
        }
    }
    return $true
}

function Test-WindowsLegacyRootLooksGenuine {
    param([Parameter(Mandatory = $true)][string]$RootDir)
    $entries = @(Get-ChildItem -LiteralPath $RootDir -Force -ErrorAction Stop)
    if ($entries.Count -eq 0) {
        return $true
    }
    if (-not (Test-WindowsKnownSupportTreeEntries -RootDir $RootDir)) {
        return $false
    }

    $svcExe = Join-Path $RootDir "bin\claude-guard-service.exe"
    if (-not (Test-VerifiedWindowsServiceBinary -SvcExePath $svcExe)) {
        return $false
    }
    if (Test-SignedTeamkeyEnvelopeFile -TeamkeyPath (Join-Path $RootDir "teamkey.bin")) {
        return $true
    }
    $mihomoExe = Join-Path $RootDir "bin\mihomo.exe"
    $geoipFile = Join-Path $RootDir "data\geoip.metadb"
    if ((Test-WindowsNativePeBinary -Path $mihomoExe) -and (Test-Path -LiteralPath $geoipFile -PathType Leaf)) {
        $geoText = [System.Text.Encoding]::ASCII.GetString([System.IO.File]::ReadAllBytes($geoipFile))
        if ($geoText.Contains("MaxMind.com")) {
            return $true
        }
    }
    try {
        $targetSvcName = if ($null -ne (Get-Variable -Name ServiceName -ErrorAction SilentlyContinue)) { $ServiceName } else { "ClaudeGuardService" }
        $svcCim = Get-CimInstance Win32_Service -Filter "Name='$targetSvcName'" -ErrorAction Stop
        if ($null -ne $svcCim -and -not [string]::IsNullOrWhiteSpace($svcCim.PathName)) {
            $svcExeFull = [System.IO.Path]::GetFullPath($svcExe)
            if ($svcCim.PathName.IndexOf($svcExeFull, [System.StringComparison]::OrdinalIgnoreCase) -ge 0) {
                return $true
            }
        }
    } catch {}
    return $false
}

function Assert-ProductDirectoryIdentity {
    param(
        [Parameter(Mandatory = $true)][string]$TargetPath,
        [Parameter(Mandatory = $true)][string]$OfficialDefaultPath,
        [Parameter(Mandatory = $true)][string]$Label,
        [switch]$RequireExistingOwnershipProof,
        [switch]$AllowProgramFiles
    )
    $full = Resolve-ValidatedLocalAbsolutePath -TargetPath $TargetPath -Label $Label
    $root = [System.IO.Path]::GetPathRoot($full).TrimEnd('\')
    if ($full.Length -le ($root.Length + 1)) {
        throw "Security boundary violation ($Label): '$full' is too shallow"
    }
    $rel = $full.Substring($root.Length).TrimStart('\')
    $parts = @($rel.Split('\', [System.StringSplitOptions]::RemoveEmptyEntries))
    if ($parts.Count -lt 2) {
        throw "Security boundary violation ($Label): '$full' must target a dedicated ClaudeGuard product subdirectory"
    }
    $firstLower = $parts[0].ToLowerInvariant()
    $secondLower = if ($parts.Count -ge 2) { $parts[1].ToLowerInvariant() } else { "" }
    $forbiddenFirst = @("windows", "system32", "syswow64", "users")
    if (-not $AllowProgramFiles) {
        $forbiddenFirst += @("program files", "program files (x86)")
        foreach ($pfEnv in @($env:ProgramFiles, ${env:ProgramFiles(x86)})) {
            if (-not [string]::IsNullOrWhiteSpace($pfEnv)) {
                $pfFull = [System.IO.Path]::GetFullPath($pfEnv).TrimEnd('\')
                if ([string]::Equals($full, $pfFull, [System.StringComparison]::OrdinalIgnoreCase) -or
                    $full.StartsWith("$pfFull\", [System.StringComparison]::OrdinalIgnoreCase)) {
                    throw "Security boundary violation ($Label): '$full' points inside Program Files; refusing runtime state directory target"
                }
            }
        }
    }
    if (($firstLower -in $forbiddenFirst) -or ($firstLower -eq "programdata" -and $secondLower -eq "microsoft")) {
        throw "Security boundary violation ($Label): '$full' points inside a forbidden Windows OS or per-user directory"
    }
    $leaf = $parts[$parts.Count - 1]
    if ($leaf.ToLowerInvariant() -notin @("claudeguard", "claude-guard")) {
        throw "Security boundary violation ($Label): leaf directory '$leaf' is not a dedicated Claude Guard product root (expected ClaudeGuard or claude-guard)"
    }
    $item = Get-Item -LiteralPath $full -Force -ErrorAction SilentlyContinue
    if ($null -eq $item) {
        return $full
    }
    if (-not $item.PSIsContainer -or (Test-IsReparsePoint -Path $full)) {
        throw "Security boundary violation ($Label): '$full' must be a non-reparse directory"
    }
    if (-not $RequireExistingOwnershipProof) {
        return $full
    }

    $markerPath = Join-Path $full ".claude-guard-product-root"
    $mItem = Get-Item -LiteralPath $markerPath -Force -ErrorAction SilentlyContinue
    if ($null -ne $mItem) {
        if (Test-IsReparsePoint -Path $markerPath) {
            throw "Security boundary violation ($Label): product marker '$markerPath' must not be a reparse point"
        }
        if ($mItem.PSIsContainer) {
            throw "Security boundary violation ($Label): product marker '$markerPath' must be a regular file"
        }
        Assert-PathDaclSafe -Path $markerPath -TrustedOwners $AdminOwners -ForbiddenBitMask $LeafWriteMask64 -Label "$Label product marker"
        if (-not (Test-ExactProductRootMarkerBytes -MarkerPath $markerPath)) {
            throw "Security boundary violation ($Label): invalid Claude Guard product marker content at '$markerPath'"
        }
        if (-not (Test-WindowsKnownSupportTreeEntries -RootDir $full)) {
            throw "Security boundary violation ($Label): mixed or unexpected non-product files inside '$full'; refusing to upgrade or mutate"
        }
        return $full
    }

    $officialFull = [System.IO.Path]::GetFullPath($OfficialDefaultPath).TrimEnd('\')
    $isOfficial = [string]::Equals($full, $officialFull, [System.StringComparison]::OrdinalIgnoreCase)
    if ($isOfficial -and (Test-WindowsLegacyRootLooksGenuine -RootDir $full)) {
        return $full
    }

    throw "Security boundary violation ($Label): existing directory '$full' lacks verified .claude-guard-product-root ownership proof; refusing to stop service or alter directory permissions"
}

function Write-ProductRootMarkerAtomic {
    param([Parameter(Mandatory = $true)][string]$StateDir)
    $markerPath = Join-Path $StateDir ".claude-guard-product-root"
    $existingMarker = Get-Item -LiteralPath $markerPath -Force -ErrorAction SilentlyContinue
    if ($null -ne $existingMarker) {
        if (Test-IsReparsePoint -Path $markerPath) {
            throw "Refusing to overwrite reparse point product marker '$markerPath'"
        }
        if ($existingMarker.PSIsContainer) {
            throw "Refusing to overwrite directory at product marker '$markerPath'"
        }
        Assert-PathDaclSafe -Path $markerPath -TrustedOwners $AdminOwners -ForbiddenBitMask $LeafWriteMask64 -Label "existing product marker"
        if (Test-ExactProductRootMarkerBytes -MarkerPath $markerPath) {
            Set-ExactProtectedFileAcl -Path $markerPath
            return
        }
        throw "Refusing to overwrite unexpected or corrupted product marker at '$markerPath'"
    }
    $tmpMarker = Join-Path $StateDir (".cg-root-marker-" + [Guid]::NewGuid().ToString("N"))
    try {
        [System.IO.File]::WriteAllText($tmpMarker, "claude-guard-product-root-v1`n", (New-Object System.Text.UTF8Encoding($false)))
        Set-ExactProtectedFileAcl -Path $tmpMarker
        $postCheck = Get-Item -LiteralPath $markerPath -Force -ErrorAction SilentlyContinue
        if ($null -ne $postCheck) {
            [System.IO.File]::Replace($tmpMarker, $markerPath, [System.Management.Automation.Language.NullString]::Value, $true)
        } else {
            [System.IO.File]::Move($tmpMarker, $markerPath)
        }
        Set-ExactProtectedFileAcl -Path $markerPath
    } finally {
        if (Test-Path -LiteralPath $tmpMarker) {
            Remove-Item -LiteralPath $tmpMarker -Force -ErrorAction SilentlyContinue
        }
    }
}

function Assert-TrustedTargetFromAncestors {
    param(
        [Parameter(Mandatory = $true)][string]$TargetPath,
        [Parameter(Mandatory = $true)][string]$Label
    )
    $full = [System.IO.Path]::GetFullPath($TargetPath).TrimEnd('\')
    $root = [System.IO.Path]::GetPathRoot($full)
    if ([string]::IsNullOrWhiteSpace($root) -or $full.Length -le $root.Length) {
        throw "Invalid target path for ${Label}: $TargetPath"
    }
    $parts = $full.Substring($root.Length).Split('\', [System.StringSplitOptions]::RemoveEmptyEntries)
    $cur = $root.TrimEnd('\')
    for ($i = 0; $i -lt ($parts.Count - 1); $i++) {
        $cur = "$cur\$($parts[$i])"
        if (Test-Path -LiteralPath $cur) {
            Assert-PathDaclSafe -Path $cur -TrustedOwners $SystemParentOwners -ForbiddenBitMask $AncestorModifyMask64 -Label "$Label ancestor" -IgnoreInheritOnly
        }
    }
    if (-not (Test-Path -LiteralPath $full)) {
        return
    }
    $rootItem = Get-Item -LiteralPath $full -Force -ErrorAction Stop
    if (-not $rootItem.PSIsContainer) {
        throw "Security boundary violation ($Label): expected directory at '$full', found non-directory"
    }
    Assert-SubtreeTrustedTopDown -DirPath $full -Label $Label
}

function Build-WhitelistDirectoryRules {
    param([ValidateSet("AdminOnly", "StateRoot", "UsersRx")][string]$Mode)
    $inh = [System.Security.AccessControl.InheritanceFlags]::ContainerInherit -bor [System.Security.AccessControl.InheritanceFlags]::ObjectInherit
    $prop = [System.Security.AccessControl.PropagationFlags]::None
    $allow = [System.Security.AccessControl.AccessControlType]::Allow
    $full = [System.Security.AccessControl.FileSystemRights]::FullControl
    $rules = @(
        (New-Object System.Security.AccessControl.FileSystemAccessRule($SidSystem, $full, $inh, $prop, $allow)),
        (New-Object System.Security.AccessControl.FileSystemAccessRule($SidAdmins, $full, $inh, $prop, $allow))
    )
    if ($Mode -eq "StateRoot") {
        # Include Synchronize (0x100000) explicitly alongside ExecuteFile (0x20) so expected bitmask
        # matches NTFS stored FileSystemRights exactly during 1-to-1 ACE set verification (R3-P1-01).
        $rules += (New-Object System.Security.AccessControl.FileSystemAccessRule(
            $SidUsers,
            ([System.Security.AccessControl.FileSystemRights]::ExecuteFile -bor [System.Security.AccessControl.FileSystemRights]::Synchronize),
            [System.Security.AccessControl.InheritanceFlags]::None,
            $prop,
            $allow
        ))
    } elseif ($Mode -eq "UsersRx") {
        $rules += (New-Object System.Security.AccessControl.FileSystemAccessRule(
            $SidUsers,
            [System.Security.AccessControl.FileSystemRights]::ReadAndExecute,
            $inh,
            $prop,
            $allow
        ))
    }
    return ,$rules
}

function Set-ExactProtectedDirectoryAcl {
    param(
        [Parameter(Mandatory = $true)][string]$Path,
        [Parameter(Mandatory = $true)][System.Security.AccessControl.FileSystemAccessRule[]]$DesiredRules,
        [Parameter(Mandatory = $true)][string[]]$AllowedSids
    )
    $acl = Get-Acl -LiteralPath $Path -ErrorAction Stop
    $acl.SetOwner($SidAdmins)
    $acl.SetAccessRuleProtection($true, $false)
    foreach ($existing in @($acl.GetAccessRules($true, $true, [System.Security.Principal.SecurityIdentifier]))) {
        [void]$acl.RemoveAccessRuleAll($existing)
    }
    foreach ($desired in $DesiredRules) {
        [void]$acl.AddAccessRule($desired)
    }
    Set-Acl -LiteralPath $Path -AclObject $acl -ErrorAction Stop
    $null = $AllowedSids
    Assert-ExactProtectedAclSet -Path $Path -ExpectedRules $DesiredRules -Label "protected directory"
}

function Ensure-HardenedDirectory {
    param(
        [Parameter(Mandatory = $true)][string]$Path,
        [Parameter(Mandatory = $true)][ValidateSet("AdminOnly", "StateRoot", "UsersRx")][string]$Mode
    )
    if (Test-IsReparsePoint -Path $Path) {
        throw "Refusing to operate on reparse point '$Path'"
    }
    $rules = Build-WhitelistDirectoryRules -Mode $Mode
    $allowed = if ($Mode -eq "AdminOnly") { $AdminOwners } else { @($SidSystem.Value, $SidAdmins.Value, $SidUsers.Value) }
    if (-not (Test-Path -LiteralPath $Path)) {
        $initSec = New-Object System.Security.AccessControl.DirectorySecurity
        $initSec.SetOwner($SidAdmins)
        $initSec.SetAccessRuleProtection($true, $false)
        foreach ($r in $rules) { [void]$initSec.AddAccessRule($r) }
        [void][System.IO.Directory]::CreateDirectory($Path, $initSec)
    }
    if (Test-IsReparsePoint -Path $Path) {
        throw "Directory became reparse point during creation: '$Path'"
    }
    Set-ExactProtectedDirectoryAcl -Path $Path -DesiredRules $rules -AllowedSids $allowed
}

function Set-ExactProtectedFileAcl {
    param(
        [Parameter(Mandatory = $true)][string]$Path,
        [switch]$AllowUsersReadExecute
    )
    if (Test-IsReparsePoint -Path $Path) {
        throw "Refusing to set ACL on reparse point file '$Path'"
    }
    $acl = Get-Acl -LiteralPath $Path -ErrorAction Stop
    $acl.SetOwner($SidAdmins)
    $acl.SetAccessRuleProtection($true, $false)
    foreach ($existing in @($acl.GetAccessRules($true, $true, [System.Security.Principal.SecurityIdentifier]))) {
        [void]$acl.RemoveAccessRuleAll($existing)
    }
    $allow = [System.Security.AccessControl.AccessControlType]::Allow
    $full = [System.Security.AccessControl.FileSystemRights]::FullControl
    $noneInh = [System.Security.AccessControl.InheritanceFlags]::None
    $noneProp = [System.Security.AccessControl.PropagationFlags]::None
    $desiredRules = @(
        (New-Object System.Security.AccessControl.FileSystemAccessRule($SidSystem, $full, $noneInh, $noneProp, $allow)),
        (New-Object System.Security.AccessControl.FileSystemAccessRule($SidAdmins, $full, $noneInh, $noneProp, $allow))
    )
    if ($AllowUsersReadExecute) {
        $rx = [System.Security.AccessControl.FileSystemRights]::ReadAndExecute
        $desiredRules += (New-Object System.Security.AccessControl.FileSystemAccessRule($SidUsers, $rx, $noneInh, $noneProp, $allow))
    }
    foreach ($dr in $desiredRules) {
        [void]$acl.AddAccessRule($dr)
    }
    Set-Acl -LiteralPath $Path -AclObject $acl -ErrorAction Stop
    Assert-ExactProtectedAclSet -Path $Path -ExpectedRules $desiredRules -Label "protected file"
}

# R2-P1-01: Same-volume atomic file replacement via File.Replace() + transaction journal rollback.
$script:PublishedRollbackLog = [System.Collections.ArrayList]::new()

function Publish-VerifiedFileAtomic {
    param(
        [Parameter(Mandatory = $true)][string]$SourcePath,
        [Parameter(Mandatory = $true)][string]$DestinationPath,
        [switch]$AllowUsersReadExecute
    )
    if (Test-IsReparsePoint -Path $SourcePath) { throw "Staging source is a reparse point: '$SourcePath'" }
    if (-not (Test-Path -LiteralPath $SourcePath -PathType Leaf)) { throw "Missing staging source file: '$SourcePath'" }
    $dstDir = Split-Path -Parent $DestinationPath
    if (Test-IsReparsePoint -Path $dstDir) { throw "Destination parent is a reparse point: '$dstDir'" }
    if ((Test-Path -LiteralPath $DestinationPath) -and (Test-IsReparsePoint -Path $DestinationPath)) {
        throw "Refusing to overwrite destination reparse point: '$DestinationPath'"
    }

    $id = [Guid]::NewGuid().ToString("N")
    $tmpPath = Join-Path $dstDir ".tmp-$id"
    $bakPath = Join-Path $dstDir ".bak-$id"
    try {
        [System.IO.File]::Copy($SourcePath, $tmpPath, $true)
        Set-ExactProtectedFileAcl -Path $tmpPath -AllowUsersReadExecute:$AllowUsersReadExecute
        if (Test-Path -LiteralPath $DestinationPath) {
            [System.IO.File]::Replace($tmpPath, $DestinationPath, $bakPath, $true)
            [void]$script:PublishedRollbackLog.Add(@{ Dest = $DestinationPath; Backup = $bakPath; HadExisting = $true; Rx = [bool]$AllowUsersReadExecute; Restored = $false })
        } else {
            [System.IO.File]::Move($tmpPath, $DestinationPath)
            [void]$script:PublishedRollbackLog.Add(@{ Dest = $DestinationPath; Backup = $null; HadExisting = $false; Rx = [bool]$AllowUsersReadExecute; Restored = $false })
        }
        Set-ExactProtectedFileAcl -Path $DestinationPath -AllowUsersReadExecute:$AllowUsersReadExecute
    } finally {
        if (Test-Path -LiteralPath $tmpPath) {
            try { Remove-Item -LiteralPath $tmpPath -Force -ErrorAction Stop } catch { Write-Warning "Temp publish file cleanup warning for '$tmpPath': $_" }
        }
    }
}

function Invoke-PublishRollback {
    $rollbackFailures = [System.Collections.ArrayList]::new()
    for ($i = $script:PublishedRollbackLog.Count - 1; $i -ge 0; $i--) {
        $item = $script:PublishedRollbackLog[$i]
        $restoreTmp = $null
        try {
            if ($item.HadExisting) {
                if ($null -eq $item.Backup -or -not (Test-Path -LiteralPath $item.Backup -PathType Leaf)) {
                    throw "Pre-existing file '$($item.Dest)' cannot be rolled back because backup '$($item.Backup)' is missing; refusing to delete live file"
                }
                if (Test-IsReparsePoint -Path $item.Backup) {
                    throw "Backup file '$($item.Backup)' became a reparse point"
                }
                $dstDir = Split-Path -Parent $item.Dest
                if ((Test-Path -LiteralPath $item.Dest) -and (Test-IsReparsePoint -Path $item.Dest)) {
                    throw "Destination '$($item.Dest)' became a reparse point"
                }
                $restoreTmp = Join-Path $dstDir (".rbk-" + [Guid]::NewGuid().ToString("N"))
                [System.IO.File]::Copy($item.Backup, $restoreTmp, $true)
                Set-ExactProtectedFileAcl -Path $restoreTmp -AllowUsersReadExecute:($item.Rx)
                if (Test-Path -LiteralPath $item.Dest) {
                    [System.IO.File]::Replace($restoreTmp, $item.Dest, [System.Management.Automation.Language.NullString]::Value, $true)
                } else {
                    [System.IO.File]::Move($restoreTmp, $item.Dest)
                }
                Set-ExactProtectedFileAcl -Path $item.Dest -AllowUsersReadExecute:($item.Rx)
                $item.Restored = $true
            } else {
                if (Test-Path -LiteralPath $item.Dest) {
                    if (Test-IsReparsePoint -Path $item.Dest) {
                        throw "Newly created file '$($item.Dest)' became a reparse point"
                    }
                    [System.IO.File]::Delete($item.Dest)
                }
                $item.Restored = $true
            }
        } catch {
            $item.Restored = $false
            $diag = "Rollback failure restoring '$($item.Dest)' (HadExisting=$($item.HadExisting), Backup='$($item.Backup)'): $_"
            [void]$rollbackFailures.Add($diag)
            Write-Warning $diag
        } finally {
            if ($null -ne $restoreTmp -and (Test-Path -LiteralPath $restoreTmp)) {
                try { Remove-Item -LiteralPath $restoreTmp -Force -ErrorAction Stop } catch { Write-Warning "Failed removing temp rollback file '$restoreTmp': $_" }
            }
        }
    }
    return $rollbackFailures
}

function Clear-PublishBackups {
    foreach ($item in $script:PublishedRollbackLog) {
        if ($null -ne $item.Backup -and (Test-Path -LiteralPath $item.Backup -PathType Leaf)) {
            Remove-Item -LiteralPath $item.Backup -Force -ErrorAction Stop
        }
    }
}

# R3-P1-04: Win32 process handle guard binding OpenProcess(PROCESS_TERMINATE | SYNCHRONIZE | QUERY_LIMITED_INFORMATION)
# to exact ExecutablePath + FILETIME creation time so PID reuse & CIM query failures are strictly impossible.
if (-not ([System.Management.Automation.PSTypeName]'ClaudeGuardNative.ProcessGuard').Type) {
    Add-Type -TypeDefinition @"
using System;
using System.Runtime.InteropServices;
using System.Text;

namespace ClaudeGuardNative {
    public static class ProcessGuard {
        public const uint PROCESS_TERMINATE = 0x0001;
        public const uint PROCESS_QUERY_LIMITED_INFORMATION = 0x1000;
        public const uint SYNCHRONIZE = 0x00100000;
        public const uint WAIT_OBJECT_0 = 0x00000000;
        public const uint WAIT_TIMEOUT = 0x00000102;

        [DllImport("kernel32.dll", SetLastError = true)]
        public static extern IntPtr OpenProcess(uint dwDesiredAccess, [MarshalAs(UnmanagedType.Bool)] bool bInheritHandle, uint dwProcessId);

        [DllImport("kernel32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        public static extern bool CloseHandle(IntPtr hObject);

        [DllImport("kernel32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        public static extern bool GetProcessTimes(IntPtr hProcess, out long lpCreationTime, out long lpExitTime, out long lpKernelTime, out long lpUserTime);

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        public static extern bool QueryFullProcessImageNameW(IntPtr hProcess, uint dwFlags, StringBuilder lpExeName, ref uint lpdwSize);

        [DllImport("kernel32.dll", SetLastError = true)]
        public static extern uint WaitForSingleObject(IntPtr hHandle, uint dwMilliseconds);

        [DllImport("kernel32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        public static extern bool TerminateProcess(IntPtr hProcess, uint uExitCode);

        public static DateTime GetCreationTimeUtc(IntPtr hProcess) {
            long c, e, k, u;
            if (!GetProcessTimes(hProcess, out c, out e, out k, out u)) {
                throw new System.ComponentModel.Win32Exception(Marshal.GetLastWin32Error());
            }
            return DateTime.FromFileTimeUtc(c);
        }

        public static string GetImagePath(IntPtr hProcess) {
            uint cap = 32768;
            var sb = new StringBuilder((int)cap);
            if (!QueryFullProcessImageNameW(hProcess, 0, sb, ref cap)) {
                throw new System.ComponentModel.Win32Exception(Marshal.GetLastWin32Error());
            }
            return sb.ToString(0, (int)cap);
        }
    }
}
"@ -ErrorAction Stop
}

function Open-VerifiedProcessHandle {
    param(
        [Parameter(Mandatory = $true)][int]$ProcessId,
        [Parameter(Mandatory = $true)][datetime]$ExpectedCreationDate,
        [string]$ExpectedExePath = ""
    )
    $access = [ClaudeGuardNative.ProcessGuard]::PROCESS_TERMINATE -bor [ClaudeGuardNative.ProcessGuard]::PROCESS_QUERY_LIMITED_INFORMATION -bor [ClaudeGuardNative.ProcessGuard]::SYNCHRONIZE
    $h = [ClaudeGuardNative.ProcessGuard]::OpenProcess($access, $false, [uint32]$ProcessId)
    if ($h -eq [IntPtr]::Zero) {
        $err = [System.Runtime.InteropServices.Marshal]::GetLastWin32Error()
        if ($err -eq 87) {
            return [IntPtr]::Zero # Process already exited before OpenProcess
        }
        throw "Fail-closed: OpenProcess failed for PID $ProcessId (win32 error $err)"
    }
    try {
        $handleCt = [ClaudeGuardNative.ProcessGuard]::GetCreationTimeUtc($h)
        $cimCt = [DateTime]::SpecifyKind($ExpectedCreationDate.ToUniversalTime(), [System.DateTimeKind]::Utc)
        if ([Math]::Abs(($handleCt - $cimCt).TotalSeconds) -gt 2.0) {
            throw "PID reuse detected on PID $ProcessId (handle CreationTime=$handleCt vs CIM=$cimCt)"
        }
        if (-not [string]::IsNullOrWhiteSpace($ExpectedExePath)) {
            $img = [System.IO.Path]::GetFullPath([ClaudeGuardNative.ProcessGuard]::GetImagePath($h)).ToLowerInvariant()
            $exp = [System.IO.Path]::GetFullPath($ExpectedExePath).ToLowerInvariant()
            if ($img -ne $exp) {
                throw "Process image path mismatch on PID $ProcessId (handle='$img', expected='$exp')"
            }
        }
        return $h
    } catch {
        [void][ClaudeGuardNative.ProcessGuard]::CloseHandle($h)
        throw
    }
}

function Get-CimProcessStrict {
    param([Parameter(Mandatory = $true)][int]$ProcessId)
    try {
        return Get-CimInstance Win32_Process -Filter "ProcessId=$ProcessId" -ErrorAction Stop
    } catch {
        throw "Fail-closed: Win32_Process CIM query failed for PID ${ProcessId}: $_"
    }
}

function Assert-FileSha256 {
    param(
        [Parameter(Mandatory = $true)][string]$Path,
        [Parameter(Mandatory = $true)][string]$ExpectedSha256,
        [Parameter(Mandatory = $true)][string]$Label
    )
    if (Test-IsReparsePoint -Path $Path) { throw "Security boundary violation: $Label is a reparse point ($Path)" }
    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) { throw "Missing required file for ${Label}: $Path" }
    $actual = (Get-FileHash -LiteralPath $Path -Algorithm SHA256 -ErrorAction Stop).Hash.ToLowerInvariant()
    if ($actual -ne $ExpectedSha256.ToLowerInvariant()) {
        throw "SHA-256 verification failed for $Label ($Path): expected $ExpectedSha256, got $actual"
    }
}

# R2-P1-05: Strict fail-closed SCM existence/1072 check (using sc.exe qc before any file write!).
function Assert-ScmServiceNotMarkedForDeletion {
    param([Parameter(Mandatory = $true)][string]$Name)
    & sc.exe qc $Name | Out-Null
    $rc = $LASTEXITCODE
    if ($rc -eq 0) {
        return $true
    }
    if ($rc -eq 1060) {
        return $false
    }
    if ($rc -eq 1072) {
        throw "Service '$Name' is currently marked for deletion (ERROR_SERVICE_MARKED_FOR_DELETE / 1072). Close open SCM tools or reboot Windows before reinstalling."
    }
    throw "Failed querying Windows SCM for '$Name' via sc.exe qc (win32 error $rc; fail-closed)"
}

function Snapshot-ExistingScmServiceState {
    param([Parameter(Mandatory = $true)][string]$Name)
    $exists = Assert-ScmServiceNotMarkedForDeletion -Name $Name
    if (-not $exists) {
        return @{ Exists = $false; WasRunning = $false }
    }
    $cim = Get-CimInstance Win32_Service -Filter "Name='$Name'" -ErrorAction Stop
    if ($null -eq $cim) {
        throw "SCM reported '$Name' present but Win32_Service query returned null"
    }
    $regPath = "HKLM:\SYSTEM\CurrentControlSet\Services\$Name"
    $regProps = Get-ItemProperty -LiteralPath $regPath -ErrorAction Stop
    $imgPath = if ($regProps.PSObject.Properties['ImagePath']) { [string]$regProps.ImagePath } else { [string]$cim.PathName }
    $startVal = if ($regProps.PSObject.Properties['Start']) { [int]$regProps.Start } else { 2 }
    $objName = if ($regProps.PSObject.Properties['ObjectName']) { [string]$regProps.ObjectName } else { [string]$cim.StartName }
    $hasDescProp = ($null -ne $regProps.PSObject.Properties['Description'])
    $failureActions = if ($regProps.PSObject.Properties['FailureActions']) { $regProps.FailureActions } else { $null }
    $failureFlag = if ($regProps.PSObject.Properties['FailureActionsOnNonCrashFailures']) { [int]$regProps.FailureActionsOnNonCrashFailures } else { $null }
    $wasRunning = ($cim.State -eq "Running" -or $cim.State -eq "Start Pending")
    return @{
        Exists = $true
        WasRunning = $wasRunning
        ImagePath = $imgPath
        StartValue = $startVal
        ObjectName = $objName
        DisplayName = [string]$cim.DisplayName
        HasDescription = $hasDescProp
        Description = if ($null -ne $cim.Description) { [string]$cim.Description } else { "" }
        FailureActions = $failureActions
        FailureFlag = $failureFlag
    }
}

function Restore-PreviousScmServiceState {
    param(
        [Parameter(Mandatory = $true)][string]$Name,
        [Parameter(Mandatory = $true)][hashtable]$Snapshot,
        [switch]$AllowRestartPrevious
    )
    if (-not $Snapshot.Exists) {
        & sc.exe qc $Name | Out-Null
        if ($LASTEXITCODE -eq 0) {
            & sc.exe delete $Name | Out-Null
            if ($LASTEXITCODE -ne 0 -and $LASTEXITCODE -ne 1060) {
                throw "SCM rollback failed deleting newly created '$Name' (exit $LASTEXITCODE)"
            }
            $delDeadline = (Get-Date).AddSeconds(10)
            $confirmed = $false
            while ((Get-Date) -lt $delDeadline) {
                & sc.exe qc $Name | Out-Null
                if ($LASTEXITCODE -eq 1060) { $confirmed = $true; break }
                Start-Sleep -Milliseconds 250
            }
            if (-not $confirmed) {
                throw "SCM rollback could not confirm deletion of '$Name' (1060 not observed)"
            }
        } elseif ($LASTEXITCODE -ne 1060) {
            throw "SCM rollback failed querying '$Name' (exit $LASTEXITCODE)"
        }
        return
    }

    $startMode = switch ($Snapshot.StartValue) {
        2 { "auto" }
        3 { "demand" }
        4 { "disabled" }
        default { "auto" }
    }
    $objName = if ([string]::IsNullOrWhiteSpace($Snapshot.ObjectName)) { "LocalSystem" } else { $Snapshot.ObjectName }
    & sc.exe config $Name start= $startMode obj= $objName DisplayName= $Snapshot.DisplayName | Out-Null
    if ($LASTEXITCODE -ne 0) {
        throw "SCM rollback failed restoring config for '$Name' (exit $LASTEXITCODE)"
    }
    $regPath = "HKLM:\SYSTEM\CurrentControlSet\Services\$Name"
    Set-ItemProperty -LiteralPath $regPath -Name "ImagePath" -Value $Snapshot.ImagePath -ErrorAction Stop
    if ($Snapshot.HasDescription -and -not [string]::IsNullOrWhiteSpace($Snapshot.Description)) {
        & sc.exe description $Name $Snapshot.Description | Out-Null
        if ($LASTEXITCODE -ne 0) {
            throw "SCM rollback failed restoring description for '$Name' (exit $LASTEXITCODE)"
        }
    } else {
        $curReg = Get-ItemProperty -LiteralPath $regPath -ErrorAction Stop
        if ($null -ne $curReg.PSObject.Properties['Description']) {
            Remove-ItemProperty -LiteralPath $regPath -Name "Description" -ErrorAction Stop
        }
    }

    if ($null -ne $Snapshot.FailureActions) {
        Set-ItemProperty -LiteralPath $regPath -Name "FailureActions" -Value ([byte[]]$Snapshot.FailureActions) -ErrorAction Stop
    } else {
        & sc.exe failure $Name reset= 0 actions= "" | Out-Null
        if ($LASTEXITCODE -ne 0) {
            throw "SCM rollback failed clearing FailureActions for '$Name' (exit $LASTEXITCODE)"
        }
        $curReg = Get-ItemProperty -LiteralPath $regPath -ErrorAction Stop
        if ($null -ne $curReg.PSObject.Properties['FailureActions']) {
            Remove-ItemProperty -LiteralPath $regPath -Name "FailureActions" -ErrorAction Stop
        }
    }

    if ($null -ne $Snapshot.FailureFlag) {
        Set-ItemProperty -LiteralPath $regPath -Name "FailureActionsOnNonCrashFailures" -Value ([int]$Snapshot.FailureFlag) -ErrorAction Stop
    } else {
        & sc.exe failureflag $Name 0 | Out-Null
        if ($LASTEXITCODE -ne 0) {
            throw "SCM rollback failed clearing FailureActionsOnNonCrashFailures for '$Name' (exit $LASTEXITCODE)"
        }
        $curReg = Get-ItemProperty -LiteralPath $regPath -ErrorAction Stop
        if ($null -ne $curReg.PSObject.Properties['FailureActionsOnNonCrashFailures']) {
            Remove-ItemProperty -LiteralPath $regPath -Name "FailureActionsOnNonCrashFailures" -ErrorAction Stop
        }
    }

    if ($AllowRestartPrevious -and $Snapshot.WasRunning) {
        Restart-ServiceAndConfirmRunning -Name $Name
    }
}

function Restart-ServiceAndConfirmRunning {
    param([Parameter(Mandatory = $true)][string]$Name)
    $svcInit = Get-CimInstance Win32_Service -Filter "Name='$Name'" -ErrorAction Stop
    if ($null -eq $svcInit) {
        throw "Cannot restart pre-upgrade '$Name': Win32_Service returned null"
    }
    if ($svcInit.State -eq "Running") {
        return
    }
    if ($svcInit.State -eq "Stop Pending") {
        $stopWaitDeadline = (Get-Date).AddSeconds(25)
        while ((Get-Date) -lt $stopWaitDeadline) {
            $svcPoll = Get-CimInstance Win32_Service -Filter "Name='$Name'" -ErrorAction Stop
            if ($null -ne $svcPoll -and $svcPoll.State -eq "Stopped") { break }
            Start-Sleep -Milliseconds 250
        }
        $svcAfterStop = Get-CimInstance Win32_Service -Filter "Name='$Name'" -ErrorAction Stop
        if ($null -ne $svcAfterStop -and $svcAfterStop.State -eq "Running") { return }
        if ($null -eq $svcAfterStop -or $svcAfterStop.State -ne "Stopped") {
            $stateDesc = if ($null -eq $svcAfterStop) { "<null>" } else { $svcAfterStop.State }
            throw "Pre-upgrade '$Name' remained in '$stateDesc' state; cannot restart cleanly"
        }
    }
    $svcPreStart = Get-CimInstance Win32_Service -Filter "Name='$Name'" -ErrorAction Stop
    if ($null -ne $svcPreStart -and $svcPreStart.State -ne "Start Pending" -and $svcPreStart.State -ne "Running") {
        & sc.exe start $Name | Out-Null
        if ($LASTEXITCODE -ne 0) {
            throw "Failed restarting pre-upgrade '$Name' (sc.exe start exit $LASTEXITCODE)"
        }
    }
    $restartDeadline = (Get-Date).AddSeconds(20)
    while ((Get-Date) -lt $restartDeadline) {
        $svcNow = Get-CimInstance Win32_Service -Filter "Name='$Name'" -ErrorAction Stop
        if ($null -ne $svcNow -and $svcNow.State -eq "Running") { return }
        if ($null -ne $svcNow -and $svcNow.State -eq "Stopped") {
            throw "Pre-upgrade '$Name' stopped unexpectedly during rollback restart"
        }
        Start-Sleep -Milliseconds 250
    }
    throw "Pre-upgrade '$Name' failed reaching Running state during rollback restart"
}

function Stop-ExistingServiceAndConfirmExit {
    param([Parameter(Mandatory = $true)][string]$Name)
    $exists = Assert-ScmServiceNotMarkedForDeletion -Name $Name
    if (-not $exists) {
        return $false
    }
    $cim = Get-CimInstance Win32_Service -Filter "Name='$Name'" -ErrorAction Stop
    if ($null -eq $cim) {
        throw "SCM reported '$Name' present but Win32_Service query returned null"
    }
    $trackedPid = [int]$cim.ProcessId
    $procHandle = [IntPtr]::Zero
    if ($trackedPid -gt 0) {
        $pInfo = Get-CimProcessStrict -ProcessId $trackedPid
        if ($null -eq $pInfo) {
            $recheck = Get-CimInstance Win32_Service -Filter "Name='$Name'" -ErrorAction Stop
            if ($null -ne $recheck -and ([int]$recheck.ProcessId -eq $trackedPid) -and ($recheck.State -ne "Stopped")) {
                throw "Fail-closed: Win32_Service reports active PID $trackedPid for '$Name' but Win32_Process returned null"
            }
        } else {
            $svcExeExpect = ""
            if (-not [string]::IsNullOrWhiteSpace($cim.PathName)) {
                $trimmed = $cim.PathName.Trim()
                if ($trimmed.StartsWith('"')) {
                    $qEnd = $trimmed.IndexOf('"', 1)
                    if ($qEnd -gt 1) { $svcExeExpect = $trimmed.Substring(1, $qEnd - 1) }
                } else {
                    $svcExeExpect = $trimmed.Split(' ')[0]
                }
            }
            $procHandle = Open-VerifiedProcessHandle -ProcessId $trackedPid -ExpectedCreationDate $pInfo.CreationDate -ExpectedExePath $svcExeExpect
        }
    }

    try {
        if ($cim.State -ne "Stopped") {
            & sc.exe stop $Name | Out-Null
            if ($LASTEXITCODE -ne 0 -and $LASTEXITCODE -ne 1062) {
                throw "sc.exe stop $Name failed with exit code $LASTEXITCODE"
            }
        }

        if ($procHandle -ne [IntPtr]::Zero) {
            $waitRc = [ClaudeGuardNative.ProcessGuard]::WaitForSingleObject($procHandle, 25000)
            if ($waitRc -ne [ClaudeGuardNative.ProcessGuard]::WAIT_OBJECT_0) {
                throw "Timed out waiting on Win32 process handle for service PID $trackedPid to exit (wait=$waitRc)"
            }
        }

        $deadline = (Get-Date).AddSeconds(25)
        while ((Get-Date) -lt $deadline) {
            $cimNow = Get-CimInstance Win32_Service -Filter "Name='$Name'" -ErrorAction Stop
            if ($null -ne $cimNow -and $cimNow.State -eq "Stopped") {
                return $true
            }
            Start-Sleep -Milliseconds 250
        }
        throw "Existing service '$Name' failed reaching STOPPED state within 25s"
    } finally {
        if ($procHandle -ne [IntPtr]::Zero) {
            [void][ClaudeGuardNative.ProcessGuard]::CloseHandle($procHandle)
        }
    }
}

function Stop-ExactTargetProcesses {
    param([Parameter(Mandatory = $true)][string[]]$TargetExePaths)
    $normalizedTargets = @($TargetExePaths | ForEach-Object { [System.IO.Path]::GetFullPath($_).ToLowerInvariant() })
    try {
        $allProcs = @(Get-CimInstance Win32_Process -ErrorAction Stop)
    } catch {
        throw "Fail-closed: Win32_Process enumeration failed: $_"
    }
    $handles = [System.Collections.ArrayList]::new()
    try {
        foreach ($proc in $allProcs) {
            $exe = $proc.ExecutablePath
            if ([string]::IsNullOrWhiteSpace($exe)) { continue }
            $norm = [System.IO.Path]::GetFullPath($exe).ToLowerInvariant()
            if ($normalizedTargets -contains $norm) {
                $h = Open-VerifiedProcessHandle -ProcessId ([int]$proc.ProcessId) -ExpectedCreationDate $proc.CreationDate -ExpectedExePath $norm
                if ($h -ne [IntPtr]::Zero) {
                    [void]$handles.Add([PSCustomObject]@{ Pid = [int]$proc.ProcessId; Handle = $h; Exe = $norm })
                }
            }
        }
        foreach ($item in $handles) {
            $w = [ClaudeGuardNative.ProcessGuard]::WaitForSingleObject($item.Handle, 0)
            if ($w -eq [ClaudeGuardNative.ProcessGuard]::WAIT_TIMEOUT) {
                if (-not [ClaudeGuardNative.ProcessGuard]::TerminateProcess($item.Handle, 1)) {
                    $err = [System.Runtime.InteropServices.Marshal]::GetLastWin32Error()
                    $wPost = [ClaudeGuardNative.ProcessGuard]::WaitForSingleObject($item.Handle, 0)
                    if ($wPost -ne [ClaudeGuardNative.ProcessGuard]::WAIT_OBJECT_0) {
                        throw "Fail-closed: TerminateProcess failed for PID $($item.Pid) ($($item.Exe)) with win32 error $err"
                    }
                }
            }
        }
        foreach ($item in $handles) {
            $waitRc = [ClaudeGuardNative.ProcessGuard]::WaitForSingleObject($item.Handle, 10000)
            if ($waitRc -ne [ClaudeGuardNative.ProcessGuard]::WAIT_OBJECT_0) {
                throw "Fail-closed: verified target process PID $($item.Pid) ($($item.Exe)) did not exit within 10s (wait=$waitRc)"
            }
        }
    } finally {
        foreach ($item in $handles) {
            if ($item.Handle -ne [IntPtr]::Zero) {
                [void][ClaudeGuardNative.ProcessGuard]::CloseHandle($item.Handle)
            }
        }
    }
}

# 1. Verify the isolated staging directory FIRST.
Assert-TrustedAdminExclusiveDir -DirPath $StageDir -Label "install stage"
Assert-TrustedAdminExclusiveDir -DirPath $PSScriptRoot -Label "install scripts stage" -AllowProtectedParentInheritance

$StagedManifest = Join-Path $StageDir "assets-manifest.json"
$StagedServiceExe = Join-Path $StageDir "bin\claude-guard-service.exe"
$StagedMihomoExe = Join-Path $StageDir "bin\mihomo.exe"
$StagedGeoip = Join-Path $StageDir "data\geoip.metadb"
$StagedGeosite = Join-Path $StageDir "data\geosite.dat"
$StagedUiExe = Join-Path $StageDir "ui\claude-guard-ui.exe"
$StagedUninstallScript = Join-Path $StageDir "scripts\uninstall-cleanup.ps1"

foreach ($stagedFile in @($StagedManifest, $StagedServiceExe, $StagedMihomoExe, $StagedGeoip, $StagedGeosite, $StagedUiExe, $StagedUninstallScript)) {
    if (-not (Test-Path -LiteralPath $stagedFile -PathType Leaf) -or (Test-IsReparsePoint -Path $stagedFile)) {
        throw "Missing or invalid staged file: $stagedFile"
    }
}

$manifest = Get-Content -LiteralPath $StagedManifest -Raw -ErrorAction Stop | ConvertFrom-Json
if ([string]::IsNullOrWhiteSpace($MihomoSha256)) { $MihomoSha256 = $manifest.mihomo.targets.'windows-amd64'.binary_sha256 }
if ([string]::IsNullOrWhiteSpace($GeoipSha256)) { $GeoipSha256 = $manifest.geo_databases.assets.'geoip.metadb'.sha256 }
if ([string]::IsNullOrWhiteSpace($GeositeSha256)) { $GeositeSha256 = $manifest.geo_databases.assets.'geosite.dat'.sha256 }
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

Assert-FileSha256 -Path $StagedMihomoExe -ExpectedSha256 $MihomoSha256 -Label "staged mihomo.exe"
Assert-FileSha256 -Path $StagedGeoip -ExpectedSha256 $GeoipSha256 -Label "staged geoip.metadb"
Assert-FileSha256 -Path $StagedGeosite -ExpectedSha256 $GeositeSha256 -Label "staged geosite.dat"

# 2. P1-05 & R2-P1-06: Enforce compile-time bound ExpectedServiceSha256 & --print-build-info!
$StagedServiceSha256 = (Get-FileHash -LiteralPath $StagedServiceExe -Algorithm SHA256 -ErrorAction Stop).Hash.ToLowerInvariant()
if (-not $AllowDevService) {
    if ($ExpectedServiceSha256 -notmatch '^[0-9a-fA-F]{64}$') {
        throw "ExpectedServiceSha256 (64-hex) is mandatory for release Windows installations"
    }
    if ($StagedServiceSha256 -ne $ExpectedServiceSha256.ToLowerInvariant()) {
        throw "Staged claude-guard-service.exe SHA-256 ($StagedServiceSha256) does not match installer compile-time pin ($ExpectedServiceSha256)"
    }
} elseif (-not [string]::IsNullOrWhiteSpace($ExpectedServiceSha256) -and ($StagedServiceSha256 -ne $ExpectedServiceSha256.ToLowerInvariant())) {
    throw "Staged claude-guard-service.exe SHA-256 ($StagedServiceSha256) does not match ExpectedServiceSha256 ($ExpectedServiceSha256)"
}

$buildInfoRaw = & $StagedServiceExe --print-build-info 2>&1
if ($LASTEXITCODE -ne 0) {
    throw "Failed executing staged claude-guard-service.exe --print-build-info (exit $LASTEXITCODE): $buildInfoRaw"
}
$buildInfo = ($buildInfoRaw | Out-String) | ConvertFrom-Json
if ($buildInfo.target_os -ne "windows" -or $buildInfo.target_arch -ne "x86_64") {
    throw "Service build-info target mismatch: os=$($buildInfo.target_os) arch=$($buildInfo.target_arch)"
}
$PlaceholderB64 = "WJg/J6r1cM2K8vG3N4w6T1u7y0b3c5d7e9f1a3b5c78="
$PlaceholderSha256 = "532ee095a3dde52f3f0844fa061f8d717986e141cd6e2ebaaaebc49c86867927"
if (-not $AllowDevService) {
    if (-not [bool]$buildInfo.release_trust_root -or ($buildInfo.trust_root_mode -ne "release") -or [bool]$buildInfo.is_placeholder_pubkey -or ($buildInfo.builtin_pubkey_b64 -eq $PlaceholderB64) -or ($buildInfo.pubkey_sha256.ToLowerInvariant() -eq $PlaceholderSha256)) {
        throw "Refusing to install non-release-trust-root or placeholder-key service binary without -AllowDevService"
    }
}
if (-not [string]::IsNullOrWhiteSpace($ExpectedPubkeySha256)) {
    if ($ExpectedPubkeySha256 -notmatch '^[0-9a-fA-F]{64}$') { throw "ExpectedPubkeySha256 must be 64-hex" }
    if ($buildInfo.pubkey_sha256.ToLowerInvariant() -ne $ExpectedPubkeySha256.ToLowerInvariant()) {
        throw "Service pubkey_sha256 mismatch: expected $ExpectedPubkeySha256, got $($buildInfo.pubkey_sha256)"
    }
}

# 3. Canonicalize and validate targets top-down BEFORE deriving child paths, stopping prior service, or modifying files!
$StateDir = Assert-ProductDirectoryIdentity -TargetPath $StateDir -OfficialDefaultPath (Join-Path $env:ProgramData "ClaudeGuard") -Label "StateDir" -RequireExistingOwnershipProof
$InstallDir = Assert-ProductDirectoryIdentity -TargetPath $InstallDir -OfficialDefaultPath (Join-Path $env:ProgramFiles "ClaudeGuard") -Label "InstallDir" -AllowProgramFiles
Assert-TrustedTargetFromAncestors -TargetPath $StateDir -Label "StateDir ($StateDir)"
Assert-TrustedTargetFromAncestors -TargetPath $InstallDir -Label "InstallDir ($InstallDir)"
if ([string]::Equals($StateDir, $InstallDir, [System.StringComparison]::OrdinalIgnoreCase)) {
    throw "Security boundary violation: StateDir and InstallDir must remain distinct directories"
}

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
$DestManifest = Join-Path $StateDir "assets-manifest.json"
$DestUninstallScript = Join-Path $ScriptsDir "uninstall-cleanup.ps1"

$ProductMarkerPath = Join-Path $StateDir ".claude-guard-product-root"

# R4-P1-02 & R5-P1-02: Capture complete pre-upgrade SCM snapshot BEFORE entering transaction try/catch!
$previousScmSnapshot = Snapshot-ExistingScmServiceState -Name $ServiceName
$serviceAlreadyExists = [bool]$previousScmSnapshot.Exists

$ServiceStopAttempted = $false
$FilesPublished = $false
$ScmReconfigured = $false

# 4. Unified transactional installation (covering old service stop, target process stop, directory/file ACL hardening,
#    atomic file replacement, SCM reconfiguration, and service start) with stage-aware rollback on any error.
try {
    if ($serviceAlreadyExists) {
        $ServiceStopAttempted = $true
        [void](Stop-ExistingServiceAndConfirmExit -Name $ServiceName)
    }
    Stop-ExactTargetProcesses -TargetExePaths @($ServiceExe, $MihomoExe, $PeerExePath)

    Ensure-HardenedDirectory -Path $StateDir -Mode "StateRoot"
    Write-ProductRootMarkerAtomic -StateDir $StateDir
    [void](Assert-ProductDirectoryIdentity -TargetPath $StateDir -OfficialDefaultPath (Join-Path $env:ProgramData "ClaudeGuard") -Label "StateDir" -RequireExistingOwnershipProof)
    Ensure-HardenedDirectory -Path $BinDir -Mode "UsersRx"
    Ensure-HardenedDirectory -Path $DataDir -Mode "AdminOnly"
    Ensure-HardenedDirectory -Path $LogsDir -Mode "AdminOnly"
    Ensure-HardenedDirectory -Path $ScriptsDir -Mode "AdminOnly"
    Ensure-HardenedDirectory -Path $InstallDir -Mode "UsersRx"

    foreach ($dirPair in @(
        @{ Path = $BinDir; Rx = $true },
        @{ Path = $InstallDir; Rx = $true },
        @{ Path = $DataDir; Rx = $false },
        @{ Path = $LogsDir; Rx = $false },
        @{ Path = $ScriptsDir; Rx = $false }
    )) {
        foreach ($existingFile in @(Get-ChildItem -LiteralPath $dirPair.Path -File -Force -ErrorAction Stop)) {
            Set-ExactProtectedFileAcl -Path $existingFile.FullName -AllowUsersReadExecute:($dirPair.Rx)
        }
    }
    if (Test-Path -LiteralPath $DestManifest -PathType Leaf) {
        Set-ExactProtectedFileAcl -Path $DestManifest
    }

    # 5. Atomic same-volume replacement + SCM configuration.
    $FilesPublished = $true
    Publish-VerifiedFileAtomic -SourcePath $StagedUiExe -DestinationPath $PeerExePath -AllowUsersReadExecute
    Publish-VerifiedFileAtomic -SourcePath $StagedServiceExe -DestinationPath $ServiceExe -AllowUsersReadExecute
    Publish-VerifiedFileAtomic -SourcePath $StagedMihomoExe -DestinationPath $MihomoExe -AllowUsersReadExecute
    Publish-VerifiedFileAtomic -SourcePath $StagedGeoip -DestinationPath $GeoipPath
    Publish-VerifiedFileAtomic -SourcePath $StagedGeosite -DestinationPath $GeositePath
    Publish-VerifiedFileAtomic -SourcePath $StagedManifest -DestinationPath $DestManifest
    Publish-VerifiedFileAtomic -SourcePath $StagedUninstallScript -DestinationPath $DestUninstallScript

    Assert-FileSha256 -Path $ServiceExe -ExpectedSha256 $StagedServiceSha256 -Label "installed claude-guard-service.exe"
    Assert-FileSha256 -Path $MihomoExe -ExpectedSha256 $MihomoSha256 -Label "installed mihomo.exe"
    Assert-FileSha256 -Path $GeoipPath -ExpectedSha256 $GeoipSha256 -Label "installed geoip.metadb"
    Assert-FileSha256 -Path $GeositePath -ExpectedSha256 $GeositeSha256 -Label "installed geosite.dat"

    $binPathCmd = "`"$ServiceExe`" --service --endpoint \\.\pipe\claude-guard --mihomo-bin `"$MihomoExe`" --mihomo-sha256 $MihomoSha256 --product-root `"$StateDir`" --data-dir `"$DataDir`" --geoip-sha256 $GeoipSha256 --geosite-sha256 $GeositeSha256 --runtime-yaml `"$RuntimeYaml`" --teamkey-path `"$TeamkeyPath`" --handshake-token-file `"$HandshakeTokenPath`" --allow-peer-exe `"$PeerExePath`""

    $ScmReconfigured = $true
    if (-not $serviceAlreadyExists) {
        New-Service `
            -Name $ServiceName `
            -BinaryPathName $binPathCmd `
            -DisplayName $DisplayName `
            -Description $Description `
            -StartupType Automatic | Out-Null
    } else {
        & sc.exe config $ServiceName start= auto obj= LocalSystem DisplayName= $DisplayName | Out-Null
        if ($LASTEXITCODE -eq 1072) {
            throw "Service '$ServiceName' became marked for deletion (1072); aborting"
        }
        if ($LASTEXITCODE -ne 0) {
            throw "sc.exe config $ServiceName failed with exit code $LASTEXITCODE"
        }
        Set-ItemProperty -LiteralPath "HKLM:\SYSTEM\CurrentControlSet\Services\$ServiceName" -Name "ImagePath" -Value $binPathCmd -ErrorAction Stop
        & sc.exe description $ServiceName $Description | Out-Null
        if ($LASTEXITCODE -ne 0) {
            throw "sc.exe description $ServiceName failed with exit code $LASTEXITCODE"
        }
    }

    & sc.exe failure $ServiceName reset= 86400 actions= restart/3000/restart/5000/restart/10000 | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "sc.exe failure $ServiceName failed with exit code $LASTEXITCODE" }
    & sc.exe failureflag $ServiceName 1 | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "sc.exe failureflag $ServiceName failed with exit code $LASTEXITCODE" }

    if (-not $SkipStart) {
        & sc.exe start $ServiceName | Out-Null
        if ($LASTEXITCODE -eq 1072) { throw "Service '$ServiceName' is marked for deletion (1072)" }
        if ($LASTEXITCODE -ne 0) { throw "sc.exe start $ServiceName failed with exit code $LASTEXITCODE" }
        $startDeadline = (Get-Date).AddSeconds(20)
        while ((Get-Date) -lt $startDeadline) {
            $svcNow = Get-CimInstance Win32_Service -Filter "Name='$ServiceName'" -ErrorAction Stop
            if ($null -ne $svcNow -and $svcNow.State -eq "Running") { break }
            if ($null -ne $svcNow -and $svcNow.State -eq "Stopped") {
                throw "ClaudeGuardService stopped unexpectedly during startup"
            }
            Start-Sleep -Milliseconds 250
        }
        $svcFinal = Get-CimInstance Win32_Service -Filter "Name='$ServiceName'" -ErrorAction Stop
        if ($null -eq $svcFinal -or $svcFinal.State -ne "Running") {
            throw "ClaudeGuardService failed reaching Running state within timeout"
        }
    }
} catch {
    $installError = $_
    $stopNewError = $null
    $scmRollbackError = $null
    $fileRollbackFailures = @()

    if ($FilesPublished -or $ScmReconfigured) {
        # R4-P1-02 rollback sequence: 1) stop any newly started service/processes FIRST before touching files;
        # 2) rollback files safely via backup copy + ACL + File.Replace; 3) restore SCM config (or restart pre-existing untouched service).
        try {
            [void](Stop-ExistingServiceAndConfirmExit -Name $ServiceName)
            Stop-ExactTargetProcesses -TargetExePaths @($ServiceExe, $MihomoExe, $PeerExePath)
        } catch {
            $stopNewError = $_
        }

        if ($null -eq $stopNewError -and $FilesPublished) {
            $fileRollbackFailures = @(Invoke-PublishRollback)
        } elseif ($null -ne $stopNewError -and $FilesPublished) {
            $fileRollbackFailures = @("Skipped file rollback because stopping newly started service/processes failed: $stopNewError")
        }

        if ($null -eq $stopNewError) {
            $canRestartPrev = ($fileRollbackFailures.Count -eq 0)
            try {
                if ($ScmReconfigured) {
                    Restore-PreviousScmServiceState -Name $ServiceName -Snapshot $previousScmSnapshot -AllowRestartPrevious:$canRestartPrev
                } elseif ($canRestartPrev -and $previousScmSnapshot.Exists -and $previousScmSnapshot.WasRunning) {
                    Restart-ServiceAndConfirmRunning -Name $ServiceName
                }
            } catch {
                $scmRollbackError = $_
            }
        }
    } elseif ($ServiceStopAttempted -and $previousScmSnapshot.Exists -and $previousScmSnapshot.WasRunning) {
        # R5-P1-02: Failure occurred after stopping (or requesting stop of) the pre-upgrade service,
        # BEFORE any payload files or SCM settings were modified -> recover prior service back to Running!
        try {
            Restart-ServiceAndConfirmRunning -Name $ServiceName
        } catch {
            $scmRollbackError = "Failed restarting untouched pre-upgrade service after early failure: $_"
        }
    }

    if ($null -eq $stopNewError -and $null -eq $scmRollbackError -and $fileRollbackFailures.Count -eq 0) {
        try {
            Clear-PublishBackups
        } catch {
            Write-Warning "Post-rollback backup cleanup warning: $_"
        }
    } else {
        # R3-P1-01 & R4-P1-02: NEVER invoke Clear-PublishBackups when any stop, file, or SCM rollback step fails!
        Write-Warning "Preserving publish backups under '$BinDir', '$DataDir', '$StateDir', '$InstallDir' because rollback was incomplete."
    }

    if ($null -ne $stopNewError -or $null -ne $scmRollbackError -or $fileRollbackFailures.Count -gt 0) {
        $details = @("Install failed: $installError")
        if ($null -ne $stopNewError) { $details += "Stopping new service failed: $stopNewError" }
        if ($null -ne $scmRollbackError) { $details += "SCM rollback/recovery failed: $scmRollbackError" }
        if ($fileRollbackFailures.Count -gt 0) { $details += ("File rollback failures (backups preserved): " + ($fileRollbackFailures -join " | ")) }
        throw ($details -join "; ")
    }
    throw
}

# 6. Post-commit best-effort backup cleanup OUTSIDE transaction try/catch (warnings never trigger rollback!).
try {
    Clear-PublishBackups
} catch {
    Write-Warning "Post-install backup cleanup warning (service already installed cleanly): $_"
}
