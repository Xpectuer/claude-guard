#Requires -Version 5.1
#Requires -RunAsAdministrator
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)][string]$StageDir,
    [string]$InstallDir = (Join-Path $env:ProgramFiles "ClaudeGuard"),
    [string]$StateDir = (Join-Path $env:ProgramData "ClaudeGuard"),
    [string]$ExpectedServiceSha256 = "",
    [string]$ExpectedPubkeySha256 = "",
    [string]$ExpectedAdminPubkeyB64 = "",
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
    $full = [System.IO.Path]::GetFullPath($TargetPath)
    if ($full -notmatch '^[A-Za-z]:\\') {
        throw "Security boundary violation ($Label): '$full' is not a canonical local drive path"
    }
    $driveRoot = $full.Substring(0, 2) + "\"
    if ($full.Length -gt $driveRoot.Length) {
        $full = $full.TrimEnd('\', '/')
    }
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
    if ([string]::IsNullOrWhiteSpace($drv.DosTarget)) {
        throw "Security boundary violation ($Label): failed resolving DOS device target for '$driveRoot' via QueryDosDeviceW (empty/unknown volume mapping), refusing to proceed"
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

function Test-IsHex24TempName {
    param(
        [Parameter(Mandatory = $true)][string]$Name,
        [Parameter(Mandatory = $true)][string]$Prefix
    )
    if (-not $Name.StartsWith($Prefix, [System.StringComparison]::Ordinal)) {
        return $false
    }
    $suffix = $Name.Substring($Prefix.Length)
    return ($suffix -cmatch '^[0-9a-f]{24}$')
}

function Get-TrustedAdminPubkeyB64 {
    param([string]$OverridePubkeyB64 = "")
    if (-not [string]::IsNullOrWhiteSpace($OverridePubkeyB64)) {
        return $OverridePubkeyB64.Trim()
    }
    $varObj = Get-Variable -Name ExpectedAdminPubkeyB64 -ErrorAction SilentlyContinue
    if ($null -ne $varObj -and -not [string]::IsNullOrWhiteSpace([string]$varObj.Value)) {
        return ([string]$varObj.Value).Trim()
    }
    return "WJg/J6r1cM2K8vG3N4w6T1u7y0b3c5d7e9f1a3b5c78="
}

function Get-WindowsServiceExecutablePath {
    param([string]$PathName)
    if ([string]::IsNullOrWhiteSpace($PathName)) { return "" }
    $trimmed = $PathName.Trim()
    if ($trimmed.StartsWith('"')) {
        $qEnd = $trimmed.IndexOf('"', 1)
        if ($qEnd -gt 1) { return $trimmed.Substring(1, $qEnd - 1) }
        return ""
    }
    return $trimmed.Split(' ')[0]
}

function Test-WindowsServiceScmBoundToRoot {
    param([Parameter(Mandatory = $true)][string]$SvcExePath)
    if (-not (Test-WindowsNativePeBinary -Path $SvcExePath)) { return $false }
    try {
        $svcVar = Get-Variable -Name ServiceName -ErrorAction SilentlyContinue
        $targetSvcName = if ($null -ne $svcVar -and -not [string]::IsNullOrWhiteSpace([string]$svcVar.Value)) { [string]$svcVar.Value } else { "ClaudeGuardService" }
        $snapshot = Snapshot-ExistingScmServiceState -Name $targetSvcName
        if (-not $snapshot.Exists) { return $false }
        Assert-ExistingServiceBoundToRequestedStateDir -ScmSnapshot $snapshot -RequestedServiceExePath $SvcExePath -Label $targetSvcName
        return $true
    } catch {
        return $false
    }
}

function ConvertTo-CanonicalServiceExecutablePath {
    # A file path with a trailing directory separator is invalid, even when the directory argument permits one.
    param([string]$Path)
    if ([string]::IsNullOrWhiteSpace($Path)) { return "" }
    $p = $Path.Trim()
    if ($p.Length -ge 2 -and $p.StartsWith('"') -and $p.EndsWith('"')) {
        $p = $p.Substring(1, $p.Length - 2).Trim()
    }
    if ($p.IndexOf('"') -ge 0 -or $p -notmatch '^[A-Za-z]:\\' -or $p -match '[\\/]$|(^|[\\/])\.{1,2}([\\/]|$)') {
        return ""
    }
    try {
        return [System.IO.Path]::GetFullPath($p)
    } catch {
        return ""
    }
}

function Assert-ExistingServiceBoundToRequestedStateDir {
    # Run before service stops, SCM mutations, and file/journal writes. Case-only StateDir variants require proof
    # of directory identity because Windows supports case-sensitive directories.
    param(
        [Parameter(Mandatory = $true)]$ScmSnapshot,
        [Parameter(Mandatory = $true)][string]$RequestedServiceExePath,
        [string]$Label = "ClaudeGuardService"
    )
    $exInfo = Get-SnapshotPropOrKey -Obj $ScmSnapshot -Names @("Exists", "existed")
    if (-not $exInfo.Found -or -not ($exInfo.Value -is [bool])) {
        throw "Security boundary violation: SCM snapshot for '$Label' lacks a boolean Exists field; refusing to stop or reconfigure the existing service"
    }
    if (-not [bool]$exInfo.Value) {
        return
    }
    $requestedExe = ConvertTo-CanonicalServiceExecutablePath -Path $RequestedServiceExePath
    if ([string]::IsNullOrWhiteSpace($requestedExe)) {
        throw "Security boundary violation: requested service executable path '$RequestedServiceExePath' is not a canonical local absolute path"
    }
    $imgInfo = Get-SnapshotPropOrKey -Obj $ScmSnapshot -Names @("ImagePath", "BinaryPathName", "binary_path_name", "image_path")
    $imgRaw = if ($imgInfo.Found -and $null -ne $imgInfo.Value) { [string]$imgInfo.Value } else { "" }
    $kindInfo = Get-SnapshotPropOrKey -Obj $ScmSnapshot -Names @("ImagePathValueKind")
    # sc.exe qc does not supply the registry kind. Treat percent signs in that fallback as potentially expandable.
    if ($imgRaw -match '%[^%\r\n]+%' -or
        (($null -eq $kindInfo.Value -or $kindInfo.Value -eq [Microsoft.Win32.RegistryValueKind]::ExpandString) -and $imgRaw.Contains('%'))) {
        throw "Security boundary violation: existing service '$Label' ImagePath contains an expandable environment reference; refusing to stop or reconfigure it (uninstall the existing installation first)"
    }
    $rawExe = Get-WindowsServiceExecutablePath -PathName $imgRaw
    $boundExe = ConvertTo-CanonicalServiceExecutablePath -Path $rawExe
    if ([string]::IsNullOrWhiteSpace($boundExe)) {
        throw "Security boundary violation: existing service '$Label' ImagePath '$imgRaw' does not name a canonical local service executable; refusing to stop or reconfigure it (uninstall the existing installation first)"
    }
    $refusal = "Security boundary violation: existing service '$Label' is registered to '$boundExe' but this install targets '$requestedExe'. Refusing cross-root -StateDir change before stopping the service or touching SCM, files, or journals; uninstall the existing installation from its original StateDir first."
    # Check the raw spelling so path normalization cannot hide a different fixed product segment.
    $segments = @($rawExe -split '[\\/]')
    $binSegment = $segments[-2]
    $exeSegment = $segments[-1]
    if (-not [string]::Equals($binSegment, "bin", [System.StringComparison]::Ordinal) -or
        -not [string]::Equals($exeSegment, "claude-guard-service.exe", [System.StringComparison]::Ordinal)) {
        throw "Security boundary violation: existing service '$Label' ImagePath must use the exact relative path 'bin\claude-guard-service.exe' (found '$binSegment\$exeSegment'); refusing to use it."
    }
    if (-not $requestedExe.EndsWith('\bin\claude-guard-service.exe', [System.StringComparison]::Ordinal)) {
        throw "Security boundary violation: requested service executable '$requestedExe' must use the exact relative path 'bin\claude-guard-service.exe'"
    }
    $existingRoot = [System.IO.Path]::GetDirectoryName([System.IO.Path]::GetDirectoryName($boundExe))
    $requestedRoot = [System.IO.Path]::GetDirectoryName([System.IO.Path]::GetDirectoryName($requestedExe))
    if ([string]::Equals($existingRoot, $requestedRoot, [System.StringComparison]::Ordinal)) { return }
    if (-not [string]::Equals($existingRoot, $requestedRoot, [System.StringComparison]::OrdinalIgnoreCase)) {
        throw $refusal
    }
    try {
        $boundIdentity = Get-DirectoryIdentity -DirPath $existingRoot
        $requestedIdentity = Get-DirectoryIdentity -DirPath $requestedRoot
    } catch {
        throw "$refusal Could not verify case-only StateDir directory identity: $($_.Exception.Message)"
    }
    if ($boundIdentity.VolumeSerialNumber -ne $requestedIdentity.VolumeSerialNumber -or
        $boundIdentity.FileIndexHigh -ne $requestedIdentity.FileIndexHigh -or
        $boundIdentity.FileIndexLow -ne $requestedIdentity.FileIndexLow) {
        throw "$refusal Case-only StateDir paths have different directory identities."
    }
}

function Test-WindowsPinnedOfficialAssets {
    param([Parameter(Mandatory = $true)][string]$RootDir)
    $mihomoExe = Join-Path $RootDir "bin\mihomo.exe"
    $geoipFile = Join-Path $RootDir "data\geoip.metadb"
    $geositeFile = Join-Path $RootDir "data\geosite.dat"
    if (-not (Test-WindowsNativePeBinary -Path $mihomoExe)) { return $false }
    foreach ($asset in @($geoipFile, $geositeFile)) {
        if (Test-IsReparsePoint -Path $asset) { return $false }
        if (-not (Test-Path -LiteralPath $asset -PathType Leaf)) { return $false }
    }
    try {
        $actualMihomo = (Get-FileHash -LiteralPath $mihomoExe -Algorithm SHA256 -ErrorAction Stop).Hash.ToLowerInvariant()
        $actualGeoip = (Get-FileHash -LiteralPath $geoipFile -Algorithm SHA256 -ErrorAction Stop).Hash.ToLowerInvariant()
        $actualGeosite = (Get-FileHash -LiteralPath $geositeFile -Algorithm SHA256 -ErrorAction Stop).Hash.ToLowerInvariant()
        return (
            ($actualMihomo -eq "3252ed9449c0e904fd07452b18366b90da77e14a5696e567de11d7839d6cf4b6") -and
            ($actualGeoip -eq "fd85e0deff7bd11d984a95062f13a02552c0349a1f3a9b245e71160ab3598367") -and
            ($actualGeosite -eq "b17bad0a2b2a46d9cab7de45327a73e81aca9e362faf7c44c1430704acba86e3")
        )
    } catch {
        return $false
    }
}

function Test-SignedTeamkeyEnvelopeFile {
    param(
        [Parameter(Mandatory = $true)][string]$TeamkeyPath,
        [string]$TrustedAdminPubkeyB64 = ""
    )
    if (Test-IsReparsePoint -Path $TeamkeyPath) { return $false }
    $tkItem = Get-Item -LiteralPath $TeamkeyPath -Force -ErrorAction SilentlyContinue
    if ($null -eq $tkItem -or $tkItem.PSIsContainer -or $tkItem.Length -le 0 -or $tkItem.Length -gt 1048576) { return $false }
    if (-not ([System.Management.Automation.PSTypeName]'ClaudeGuardNative.Ed25519Verifier').Type) {
        $edSrc = @"
using System;
using System.Numerics;
using System.Security.Cryptography;

namespace ClaudeGuardNative {
    public sealed class EdPoint {
        public BigInteger X;
        public BigInteger Y;
        public BigInteger Z;
        public BigInteger T;
        public EdPoint(BigInteger x, BigInteger y, BigInteger z, BigInteger t) {
            X = x; Y = y; Z = z; T = t;
        }
    }

    public static class Ed25519Verifier {
        private static readonly BigInteger Q;
        private static readonly BigInteger L;
        private static readonly BigInteger D;
        private static readonly BigInteger I;
        private static readonly BigInteger Bx;
        private static readonly BigInteger By;
        private static readonly byte[] ZeroPointBytes;

        static Ed25519Verifier() {
            Q = BigInteger.Pow(2, 255) - 19;
            L = BigInteger.Pow(2, 252) + BigInteger.Parse("27742317777372353535851937790883648493");
            D = ModQ((-121665) * BigInteger.ModPow(121666, Q - 2, Q));
            I = BigInteger.ModPow(2, (Q - 1) / 4, Q);
            By = ModQ(4 * BigInteger.ModPow(5, Q - 2, Q));
            Bx = RecoverX(By);
            ZeroPointBytes = new byte[32];
            ZeroPointBytes[0] = 1;
        }

        private static BigInteger ModQ(BigInteger x) {
            BigInteger r = x % Q;
            return r.Sign < 0 ? r + Q : r;
        }

        private static BigInteger ModL(BigInteger x) {
            BigInteger r = x % L;
            return r.Sign < 0 ? r + L : r;
        }

        private static BigInteger FromLeUnsigned(byte[] b, int offset, int len) {
            byte[] ext = new byte[len + 1];
            Array.Copy(b, offset, ext, 0, len);
            return new BigInteger(ext);
        }

        private static BigInteger RecoverX(BigInteger y) {
            BigInteger y2 = ModQ(y * y);
            BigInteger xx = ModQ(ModQ(y2 - 1) * BigInteger.ModPow(ModQ(D * y2 + 1), Q - 2, Q));
            BigInteger x = BigInteger.ModPow(xx, (Q + 3) / 8, Q);
            if (ModQ(x * x - xx) != BigInteger.Zero) {
                x = ModQ(x * I);
            }
            if (!x.IsEven) {
                x = Q - x;
            }
            return x;
        }

        private static EdPoint Add(EdPoint p1, EdPoint p2) {
            BigInteger a = ModQ((p1.Y - p1.X) * (p2.Y - p2.X));
            BigInteger b = ModQ((p1.Y + p1.X) * (p2.Y + p2.X));
            BigInteger c = ModQ(p1.T * 2 * D * p2.T);
            BigInteger d = ModQ(p1.Z * 2 * p2.Z);
            BigInteger e = ModQ(b - a);
            BigInteger f = ModQ(d - c);
            BigInteger g = ModQ(d + c);
            BigInteger h = ModQ(b + a);
            return new EdPoint(ModQ(e * f), ModQ(g * h), ModQ(f * g), ModQ(e * h));
        }

        private static EdPoint ScalarMult(EdPoint p, BigInteger e) {
            EdPoint r = new EdPoint(BigInteger.Zero, BigInteger.One, BigInteger.One, BigInteger.Zero);
            EdPoint cur = p;
            BigInteger k = e;
            while (k.Sign > 0) {
                if (!k.IsEven) {
                    r = Add(r, cur);
                }
                cur = Add(cur, cur);
                k >>= 1;
            }
            return r;
        }

        private static EdPoint DecodePoint(byte[] b) {
            if (b == null || b.Length != 32) return null;
            BigInteger yRaw = FromLeUnsigned(b, 0, 32);
            bool sign = (b[31] & 0x80) != 0;
            BigInteger y = yRaw & ((BigInteger.One << 255) - 1);
            if (y >= Q) return null;
            BigInteger y2 = ModQ(y * y);
            BigInteger u = ModQ(y2 - 1);
            BigInteger v = ModQ(D * y2 + 1);
            BigInteger xx = ModQ(u * BigInteger.ModPow(v, Q - 2, Q));
            BigInteger x = BigInteger.ModPow(xx, (Q + 3) / 8, Q);
            if (ModQ(x * x - xx) != BigInteger.Zero) {
                x = ModQ(x * I);
            }
            if (ModQ(x * x - xx) != BigInteger.Zero) return null;
            if ((!x.IsEven) != sign) {
                if (x.IsZero) return null;
                x = Q - x;
            }
            return new EdPoint(x, y, BigInteger.One, ModQ(x * y));
        }

        private static byte[] EncodePoint(EdPoint p) {
            BigInteger zi = BigInteger.ModPow(p.Z, Q - 2, Q);
            BigInteger x = ModQ(p.X * zi);
            BigInteger y = ModQ(p.Y * zi);
            byte[] yLe = y.ToByteArray();
            byte[] outBytes = new byte[32];
            int copyLen = Math.Min(yLe.Length, 32);
            Array.Copy(yLe, 0, outBytes, 0, copyLen);
            if (!x.IsEven) {
                outBytes[31] |= 0x80;
            }
            return outBytes;
        }

        private static bool BytesEqual(byte[] a, byte[] b) {
            if (a == null || b == null || a.Length != b.Length) return false;
            int diff = 0;
            for (int i = 0; i < a.Length; i++) diff |= a[i] ^ b[i];
            return diff == 0;
        }

        private static bool IsSmallOrder(EdPoint p) {
            return BytesEqual(EncodePoint(ScalarMult(p, new BigInteger(8))), ZeroPointBytes);
        }

        public static bool VerifyStrict(byte[] pk, byte[] msg, byte[] sig) {
            if (pk == null || pk.Length != 32 || sig == null || sig.Length != 64 || msg == null) {
                return false;
            }
            byte[] rBytes = new byte[32];
            Array.Copy(sig, 0, rBytes, 0, 32);
            EdPoint aPt = DecodePoint(pk);
            EdPoint rPt = DecodePoint(rBytes);
            BigInteger s = FromLeUnsigned(sig, 32, 32);
            if (aPt == null || rPt == null || s >= L) return false;
            if (IsSmallOrder(aPt) || IsSmallOrder(rPt)) return false;
            if (!BytesEqual(EncodePoint(aPt), pk) || !BytesEqual(EncodePoint(rPt), rBytes)) return false;

            byte[] digestInput = new byte[32 + 32 + msg.Length];
            Array.Copy(rBytes, 0, digestInput, 0, 32);
            Array.Copy(pk, 0, digestInput, 32, 32);
            Array.Copy(msg, 0, digestInput, 64, msg.Length);
            byte[] digest;
            using (SHA512 sha = SHA512.Create()) {
                digest = sha.ComputeHash(digestInput);
            }
            BigInteger h = ModL(FromLeUnsigned(digest, 0, 64));
            EdPoint bPt = new EdPoint(Bx, By, BigInteger.One, ModQ(Bx * By));
            EdPoint lhs1 = ScalarMult(bPt, s);
            EdPoint rhs1 = Add(rPt, ScalarMult(aPt, h));
            if (!BytesEqual(EncodePoint(lhs1), EncodePoint(rhs1))) return false;
            EdPoint lhs8 = ScalarMult(bPt, s * 8);
            EdPoint rhs8 = ScalarMult(rhs1, 8);
            return BytesEqual(EncodePoint(lhs8), EncodePoint(rhs8));
        }
    }
}
"@
        Add-Type -TypeDefinition $edSrc -ReferencedAssemblies @("System.Numerics") -ErrorAction Stop
    }
    try {
        $tkEnvelope = Get-Content -LiteralPath $TeamkeyPath -Raw -ErrorAction Stop | ConvertFrom-Json
        if ($null -eq $tkEnvelope.v -or ($tkEnvelope.v -is [bool]) -or ([int]$tkEnvelope.v -ne 1)) { return $false }
        $nonce = [Convert]::FromBase64String([string]$tkEnvelope.nonce)
        $ct = [Convert]::FromBase64String([string]$tkEnvelope.ciphertext)
        $sig = [Convert]::FromBase64String([string]$tkEnvelope.signature)
        if ($nonce.Length -ne 12 -or $ct.Length -lt 16 -or $sig.Length -ne 64) { return $false }
        $pkB64 = Get-TrustedAdminPubkeyB64 -OverridePubkeyB64 $TrustedAdminPubkeyB64
        $pkBytes = [Convert]::FromBase64String($pkB64)
        if ($pkBytes.Length -ne 32) { return $false }

        $ms = New-Object System.IO.MemoryStream
        try {
            $domainBytes = [byte[]](0x63,0x6c,0x61,0x75,0x64,0x65,0x2d,0x67,0x75,0x61,0x72,0x64,0x2e,0x74,0x65,0x61,0x6d,0x6b,0x65,0x79,0x2e,0x76,0x31,0x00)
            $ms.Write($domainBytes, 0, $domainBytes.Length)
            $vInt = [uint32]1
            $nLen = [uint32]$nonce.Length
            $cLen = [uint32]$ct.Length
            foreach ($u in @($vInt, $nLen)) {
                $be = [byte[]]((($u -shr 24) -band 0xff), (($u -shr 16) -band 0xff), (($u -shr 8) -band 0xff), ($u -band 0xff))
                $ms.Write($be, 0, 4)
            }
            $ms.Write($nonce, 0, $nonce.Length)
            $cBe = [byte[]]((($cLen -shr 24) -band 0xff), (($cLen -shr 16) -band 0xff), (($cLen -shr 8) -band 0xff), ($cLen -band 0xff))
            $ms.Write($cBe, 0, 4)
            $ms.Write($ct, 0, $ct.Length)
            $msgBytes = $ms.ToArray()
        } finally {
            $ms.Dispose()
        }
        return [ClaudeGuardNative.Ed25519Verifier]::VerifyStrict($pkBytes, $msgBytes, $sig)
    } catch {
        return $false
    }
}

function Initialize-FileIdentityGuardType {
    if (-not ([System.Management.Automation.PSTypeName]'ClaudeGuardNative.FileIdentityGuard').Type) {
        Add-Type -TypeDefinition @"
using System;
using System.ComponentModel;
using System.IO;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using Microsoft.Win32.SafeHandles;

namespace ClaudeGuardNative {
    public sealed class FileIdentitySnapshot {
        public uint VolumeSerialNumber;
        public uint FileIndexHigh;
        public uint FileIndexLow;
        public uint FileAttributes;
        public string Sha256Hex;
    }

    public static class FileIdentityGuard {
        public const uint FILE_READ_DATA = 0x00000001;
        public const uint FILE_READ_ATTRIBUTES = 0x00000080;
        public const uint FILE_WRITE_ATTRIBUTES = 0x00000100;
        public const uint DELETE = 0x00010000;

        public const uint FILE_SHARE_READ = 0x00000001;
        public const uint FILE_SHARE_WRITE = 0x00000002;
        public const uint FILE_SHARE_DELETE = 0x00000004;

        public const uint OPEN_EXISTING = 3;

        public const uint FILE_ATTRIBUTE_READONLY = 0x00000001;
        public const uint FILE_ATTRIBUTE_DIRECTORY = 0x00000010;
        public const uint FILE_ATTRIBUTE_NORMAL = 0x00000080;
        public const uint FILE_ATTRIBUTE_REPARSE_POINT = 0x00000400;

        public const uint FILE_FLAG_BACKUP_SEMANTICS = 0x02000000;
        public const uint FILE_FLAG_OPEN_REPARSE_POINT = 0x00200000;

        public const uint FILE_TYPE_DISK = 0x0001;
        public const int ERROR_FILE_NOT_FOUND = 2;
        public const int FileBasicInfoClass = 0;
        public const int FileDispositionInfoClass = 4;

        [StructLayout(LayoutKind.Sequential)]
        public struct BY_HANDLE_FILE_INFORMATION {
            public uint dwFileAttributes;
            public uint ftCreationTimeLow;
            public uint ftCreationTimeHigh;
            public uint ftLastAccessTimeLow;
            public uint ftLastAccessTimeHigh;
            public uint ftLastWriteTimeLow;
            public uint ftLastWriteTimeHigh;
            public uint dwVolumeSerialNumber;
            public uint nFileSizeHigh;
            public uint nFileSizeLow;
            public uint nNumberOfLinks;
            public uint nFileIndexHigh;
            public uint nFileIndexLow;
        }

        [StructLayout(LayoutKind.Sequential)]
        public struct FILE_BASIC_INFO {
            public long CreationTime;
            public long LastAccessTime;
            public long LastWriteTime;
            public long ChangeTime;
            public uint FileAttributes;
        }

        [StructLayout(LayoutKind.Sequential)]
        public struct FILE_DISPOSITION_INFO {
            public byte DeleteFile;
        }

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern SafeFileHandle CreateFileW(
            string lpFileName,
            uint dwDesiredAccess,
            uint dwShareMode,
            IntPtr lpSecurityAttributes,
            uint dwCreationDisposition,
            uint dwFlagsAndAttributes,
            IntPtr hTemplateFile);

        [DllImport("kernel32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool GetFileInformationByHandle(
            SafeFileHandle hFile,
            out BY_HANDLE_FILE_INFORMATION lpFileInformation);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern uint GetFileType(SafeFileHandle hFile);

        [DllImport("kernel32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool ReadFile(
            SafeFileHandle hFile,
            byte[] lpBuffer,
            uint nNumberOfBytesToRead,
            out uint lpNumberOfBytesRead,
            IntPtr lpOverlapped);

        [DllImport("kernel32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool SetFileInformationByHandle(
            SafeFileHandle hFile,
            int FileInformationClass,
            ref FILE_BASIC_INFO lpFileInformation,
            uint dwBufferSize);

        [DllImport("kernel32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool SetFileInformationByHandle(
            SafeFileHandle hFile,
            int FileInformationClass,
            ref FILE_DISPOSITION_INFO lpFileInformation,
            uint dwBufferSize);

        private static string ComputeSha256FromHandle(SafeFileHandle hFile) {
            byte[] buffer = new byte[65536];
            using (SHA256 sha = SHA256.Create()) {
                while (true) {
                    uint bytesRead = 0;
                    if (!ReadFile(hFile, buffer, (uint)buffer.Length, out bytesRead, IntPtr.Zero)) {
                        int err = Marshal.GetLastWin32Error();
                        throw new Win32Exception(err, "ReadFile failed while hashing file handle (win32 error " + err + ")");
                    }
                    if (bytesRead == 0) {
                        break;
                    }
                    sha.TransformBlock(buffer, 0, (int)bytesRead, null, 0);
                }
                sha.TransformFinalBlock(new byte[0], 0, 0);
                return BitConverter.ToString(sha.Hash).Replace("-", "").ToLowerInvariant();
            }
        }

        private static BY_HANDLE_FILE_INFORMATION InspectRegularDiskFileHandle(SafeFileHandle hFile, string pathLabel) {
            uint fType = GetFileType(hFile);
            if (fType != FILE_TYPE_DISK) {
                throw new InvalidOperationException("Security boundary violation: '" + pathLabel + "' is not a regular disk file (FileType=" + fType + ")");
            }
            BY_HANDLE_FILE_INFORMATION info;
            if (!GetFileInformationByHandle(hFile, out info)) {
                int err = Marshal.GetLastWin32Error();
                throw new Win32Exception(err, "GetFileInformationByHandle failed for '" + pathLabel + "' (win32 error " + err + ")");
            }
            if ((info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0) {
                throw new InvalidOperationException("Security boundary violation: refusing reparse point / symlink at '" + pathLabel + "'");
            }
            if ((info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0) {
                throw new InvalidOperationException("Security boundary violation: refusing directory where regular file expected at '" + pathLabel + "'");
            }
            return info;
        }

        public static FileIdentitySnapshot GetDirectoryIdentity(string dirPath) {
            using (SafeFileHandle h = CreateFileW(
                dirPath,
                FILE_READ_ATTRIBUTES,
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                IntPtr.Zero,
                OPEN_EXISTING,
                FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
                IntPtr.Zero)) {
                if (h.IsInvalid) {
                    int err = Marshal.GetLastWin32Error();
                    throw new Win32Exception(err, "CreateFileW failed opening directory '" + dirPath + "' (win32 error " + err + ")");
                }
                BY_HANDLE_FILE_INFORMATION info;
                if (!GetFileInformationByHandle(h, out info)) {
                    int err = Marshal.GetLastWin32Error();
                    throw new Win32Exception(err, "GetFileInformationByHandle failed for directory '" + dirPath + "' (win32 error " + err + ")");
                }
                if ((info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0) {
                    throw new InvalidOperationException("Security boundary violation: directory '" + dirPath + "' is a reparse point");
                }
                if ((info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) == 0) {
                    throw new InvalidOperationException("Security boundary violation: '" + dirPath + "' is not a directory");
                }
                return new FileIdentitySnapshot {
                    VolumeSerialNumber = info.dwVolumeSerialNumber,
                    FileIndexHigh = info.nFileIndexHigh,
                    FileIndexLow = info.nFileIndexLow,
                    FileAttributes = info.dwFileAttributes
                };
            }
        }

        public static FileIdentitySnapshot GetFileIdentityAndSha256(string path, bool computeSha256) {
            uint access = computeSha256 ? (FILE_READ_DATA | FILE_READ_ATTRIBUTES) : FILE_READ_ATTRIBUTES;
            using (SafeFileHandle h = CreateFileW(
                path,
                access,
                FILE_SHARE_READ,
                IntPtr.Zero,
                OPEN_EXISTING,
                FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS,
                IntPtr.Zero)) {
                if (h.IsInvalid) {
                    int err = Marshal.GetLastWin32Error();
                    throw new Win32Exception(err, "CreateFileW failed opening '" + path + "' (win32 error " + err + ")");
                }
                BY_HANDLE_FILE_INFORMATION info = InspectRegularDiskFileHandle(h, path);
                string shaHex = computeSha256 ? ComputeSha256FromHandle(h) : "";
                FileIdentitySnapshot snap = new FileIdentitySnapshot();
                snap.VolumeSerialNumber = info.dwVolumeSerialNumber;
                snap.FileIndexHigh = info.nFileIndexHigh;
                snap.FileIndexLow = info.nFileIndexLow;
                snap.FileAttributes = info.dwFileAttributes;
                snap.Sha256Hex = shaHex;
                return snap;
            }
        }

        public static bool VerifyAndDeleteOwnedFile(
            string path,
            bool moveFailed,
            string[] stagedTempPaths,
            bool hasIdentityEvidence,
            uint expectedVolumeSerial,
            uint expectedFileIndexHigh,
            uint expectedFileIndexLow,
            string expectedSha256) {
            uint access = FILE_READ_DATA | FILE_READ_ATTRIBUTES | FILE_WRITE_ATTRIBUTES | DELETE;
            using (SafeFileHandle h = CreateFileW(
                path,
                access,
                FILE_SHARE_READ,
                IntPtr.Zero,
                OPEN_EXISTING,
                FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS,
                IntPtr.Zero)) {
                if (h.IsInvalid) {
                    int err = Marshal.GetLastWin32Error();
                    if (err == ERROR_FILE_NOT_FOUND) {
                        if (moveFailed) {
                            throw new InvalidOperationException("New destination '" + path + "' atomic Move failed; transaction cannot verify destination");
                        }
                        return false;
                    }
                    throw new Win32Exception(err, "CreateFileW failed opening '" + path + "' for verified single-handle delete (win32 error " + err + ")");
                }

                BY_HANDLE_FILE_INFORMATION info = InspectRegularDiskFileHandle(h, path);

                if (moveFailed) {
                    throw new InvalidOperationException("New destination '" + path + "' was not created by this transaction (atomic Move failed); refusing to delete foreign destination file");
                }
                if (stagedTempPaths != null) {
                    for (int i = 0; i < stagedTempPaths.Length; i++) {
                        string tp = stagedTempPaths[i];
                        if (string.IsNullOrWhiteSpace(tp)) {
                            continue;
                        }
                        if (File.Exists(tp) || Directory.Exists(tp)) {
                            throw new InvalidOperationException("New destination '" + path + "' ownership unproven: staged source '" + tp + "' still exists so the atomic Move never happened; refusing to delete foreign destination file");
                        }
                    }
                }
                if (!hasIdentityEvidence) {
                    throw new InvalidOperationException("New destination '" + path + "' lacks staged_volume_serial/staged_file_index identity evidence in WAL; refusing to delete foreign destination file");
                }
                if (string.IsNullOrEmpty(expectedSha256)) {
                    throw new InvalidOperationException("New destination '" + path + "' lacks staged_sha256 fingerprint; refusing unverified deletion");
                }
                if (info.dwVolumeSerialNumber != expectedVolumeSerial ||
                    info.nFileIndexHigh != expectedFileIndexHigh ||
                    info.nFileIndexLow != expectedFileIndexLow) {
                    throw new InvalidOperationException(
                        "New destination '" + path + "' volume/file-id mismatch (expected vol=0x" +
                        expectedVolumeSerial.ToString("X8") + ", id=0x" + expectedFileIndexHigh.ToString("X8") +
                        "_0x" + expectedFileIndexLow.ToString("X8") + "; actual vol=0x" +
                        info.dwVolumeSerialNumber.ToString("X8") + ", id=0x" + info.nFileIndexHigh.ToString("X8") +
                        "_0x" + info.nFileIndexLow.ToString("X8") + "); refusing to delete foreign destination file");
                }

                string actualSha = ComputeSha256FromHandle(h);
                if (!string.Equals(actualSha, expectedSha256, StringComparison.OrdinalIgnoreCase)) {
                    throw new InvalidOperationException(
                        "New destination '" + path + "' SHA-256 (" + actualSha + ") does not match recorded staged_sha256 (" + expectedSha256 + "); refusing unverified deletion");
                }

                if ((info.dwFileAttributes & FILE_ATTRIBUTE_READONLY) != 0) {
                    uint clearedAttrs = info.dwFileAttributes & ~FILE_ATTRIBUTE_READONLY;
                    if (clearedAttrs == 0) {
                        clearedAttrs = FILE_ATTRIBUTE_NORMAL;
                    }
                    FILE_BASIC_INFO basicInfo = new FILE_BASIC_INFO();
                    basicInfo.CreationTime = 0;
                    basicInfo.LastAccessTime = 0;
                    basicInfo.LastWriteTime = 0;
                    basicInfo.ChangeTime = 0;
                    basicInfo.FileAttributes = clearedAttrs;
                    if (!SetFileInformationByHandle(h, FileBasicInfoClass, ref basicInfo, (uint)Marshal.SizeOf(typeof(FILE_BASIC_INFO)))) {
                        int err = Marshal.GetLastWin32Error();
                        throw new Win32Exception(err, "SetFileInformationByHandle(FileBasicInfo) failed clearing ReadOnly attribute on '" + path + "' (win32 error " + err + ")");
                    }
                }

                FILE_DISPOSITION_INFO dispInfo = new FILE_DISPOSITION_INFO();
                dispInfo.DeleteFile = 1;
                if (!SetFileInformationByHandle(h, FileDispositionInfoClass, ref dispInfo, (uint)Marshal.SizeOf(typeof(FILE_DISPOSITION_INFO)))) {
                    int err = Marshal.GetLastWin32Error();
                    throw new Win32Exception(err, "SetFileInformationByHandle(FileDispositionInfo) failed marking '" + path + "' for deletion (win32 error " + err + ")");
                }
                return true;
            }
        }
    }
}
"@ -ErrorAction Stop
    }
}

function Get-DirectoryVolumeSerial {
    param([Parameter(Mandatory = $true)][string]$DirPath)
    Initialize-FileIdentityGuardType
    return [ClaudeGuardNative.FileIdentityGuard]::GetDirectoryIdentity($DirPath).VolumeSerialNumber
}

function Get-DirectoryIdentity {
    param([Parameter(Mandatory = $true)][string]$DirPath)
    Initialize-FileIdentityGuardType
    return [ClaudeGuardNative.FileIdentityGuard]::GetDirectoryIdentity($DirPath)
}

function Get-FileIdentityAndSha256 {
    param(
        [Parameter(Mandatory = $true)][string]$Path,
        [switch]$ComputeSha256
    )
    Initialize-FileIdentityGuardType
    return [ClaudeGuardNative.FileIdentityGuard]::GetFileIdentityAndSha256($Path, [bool]$ComputeSha256)
}

function Get-FileSha256Hex {
    param([Parameter(Mandatory = $true)][string]$Path)
    return (Get-FileIdentityAndSha256 -Path $Path -ComputeSha256).Sha256Hex
}

function ConvertTo-OptionalUInt32 {
    param(
        $Value,
        [Parameter(Mandatory = $true)][string]$FieldName
    )
    if ($null -eq $Value) {
        return $null
    }
    if (($Value -is [bool]) -or ($Value -is [string]) -or ($Value -is [double]) -or ($Value -is [float]) -or ($Value -is [decimal])) {
        throw "Invalid non-integer value for journal field '$FieldName'"
    }
    if ($Value -is [uint64]) {
        $u64 = [uint64]$Value
        if ($u64 -gt [uint64][uint32]::MaxValue) {
            throw "Out-of-range uint32 value ($u64) for journal field '$FieldName'"
        }
        return [uint32]$u64
    }
    if (-not (($Value -is [byte]) -or ($Value -is [int16]) -or ($Value -is [int32]) -or ($Value -is [int64]) -or ($Value -is [uint16]) -or ($Value -is [uint32]))) {
        throw "Unsupported type for journal field '$FieldName'"
    }
    $val64 = [int64]$Value
    if ($val64 -lt 0 -or $val64 -gt [int64][uint32]::MaxValue) {
        throw "Out-of-range uint32 value ($val64) for journal field '$FieldName'"
    }
    return [uint32]$val64
}

function Test-IsBakGuidName {
    param([Parameter(Mandatory = $true)][string]$Name)
    return ($Name -cmatch '^\.bak-[0-9a-f]{32}$')
}

function Test-IsPublishTempGuidName {
    param([Parameter(Mandatory = $true)][string]$Name)
    return ($Name -cmatch '^\.(tmp|rbk)-[0-9a-f]{32}$')
}

function ConvertTo-ScmStartTypeFromValue {
    param([Parameter(Mandatory = $true)][int]$StartValue)
    switch ($StartValue) {
        0 { return "boot" }
        1 { return "system" }
        2 { return "auto" }
        3 { return "demand" }
        4 { return "disabled" }
        default { throw "Unsupported SCM StartValue '$StartValue'" }
    }
}

function ConvertTo-ScmStartValueFromType {
    param([Parameter(Mandatory = $true)][string]$StartType)
    switch ($StartType.Trim().ToLowerInvariant()) {
        "boot"      { return 0 }
        "system"    { return 1 }
        "auto"      { return 2 }
        "automatic" { return 2 }
        "demand"    { return 3 }
        "manual"    { return 3 }
        "disabled"  { return 4 }
        default { throw "Unsupported SCM StartType '$StartType'" }
    }
}

function Get-SnapshotPropOrKey {
    param(
        [Parameter(Mandatory = $true)]$Obj,
        [Parameter(Mandatory = $true)][string[]]$Names
    )
    if ($Obj -is [System.Collections.IDictionary]) {
        foreach ($n in $Names) {
            if ($Obj.Contains($n)) {
                return [PSCustomObject]@{ Found = $true; Value = $Obj[$n] }
            }
        }
        return [PSCustomObject]@{ Found = $false; Value = $null }
    }
    foreach ($n in $Names) {
        $p = $Obj.PSObject.Properties[$n]
        if ($null -ne $p) {
            return [PSCustomObject]@{ Found = $true; Value = $p.Value }
        }
    }
    return [PSCustomObject]@{ Found = $false; Value = $null }
}

function ConvertTo-NormalizedScmSnapshot {
    param(
        [Parameter(Mandatory = $true)]$Snapshot,
        [string]$DefaultServiceName = ""
    )
    if ([string]::IsNullOrWhiteSpace($DefaultServiceName)) {
        $svcVar = Get-Variable -Name ServiceName -ErrorAction SilentlyContinue
        $DefaultServiceName = if ($null -ne $svcVar -and -not [string]::IsNullOrWhiteSpace([string]$svcVar.Value)) { [string]$svcVar.Value } else { "ClaudeGuardService" }
    }
    $exInfo = Get-SnapshotPropOrKey -Obj $Snapshot -Names @("Exists", "existed")
    if (-not $exInfo.Found -or -not ($exInfo.Value -is [bool])) {
        throw "SCM snapshot is missing required boolean Exists/existed field"
    }
    $existedVal = [bool]$exInfo.Value

    $svcInfo = Get-SnapshotPropOrKey -Obj $Snapshot -Names @("ServiceName", "service_name")
    $svcNameVal = if ($svcInfo.Found -and $null -ne $svcInfo.Value -and -not [string]::IsNullOrWhiteSpace([string]$svcInfo.Value)) {
        ([string]$svcInfo.Value).Trim()
    } else {
        $DefaultServiceName
    }

    $cfgVerInfo = Get-SnapshotPropOrKey -Obj $Snapshot -Names @("ConfigVersion", "config_version")

    if (-not $existedVal) {
        $res = @{
            Exists            = $false
            ServiceName       = $svcNameVal
            WasRunning        = $false
            ImagePath         = $null
            BinaryPathName    = $null
            StartValue        = $null
            StartType         = $null
            ObjectName        = $null
            DisplayName       = $null
            HasDescription    = $false
            Description       = $null
            FailureActions    = $null
            FailureActionsB64 = $null
            FailureFlag       = $null
            Sddl              = $null
        }
        if ($cfgVerInfo.Found) { $res['ConfigVersion'] = $cfgVerInfo.Value }
        return $res
    }

    $wrInfo = Get-SnapshotPropOrKey -Obj $Snapshot -Names @("WasRunning", "was_running")
    $wasRunningVal = if ($wrInfo.Found -and $null -ne $wrInfo.Value) { [bool]$wrInfo.Value } else { $false }

    $binInfo = Get-SnapshotPropOrKey -Obj $Snapshot -Names @("BinaryPathName", "ImagePath", "binary_path_name", "image_path")
    $binPathVal = if ($binInfo.Found -and $null -ne $binInfo.Value -and -not [string]::IsNullOrWhiteSpace([string]$binInfo.Value)) {
        [string]$binInfo.Value
    } else {
        throw "SCM snapshot with existed=true is missing non-empty BinaryPathName/ImagePath"
    }

    $svInfo = Get-SnapshotPropOrKey -Obj $Snapshot -Names @("StartValue", "start_value")
    $stInfo = Get-SnapshotPropOrKey -Obj $Snapshot -Names @("StartType", "start_type", "StartMode", "start_mode")
    $startValInt = $null
    $startTypeStr = $null
    if ($svInfo.Found -and $null -ne $svInfo.Value) {
        $startValInt = [int]$svInfo.Value
        $startTypeStr = ConvertTo-ScmStartTypeFromValue -StartValue $startValInt
    }
    if ($stInfo.Found -and $null -ne $stInfo.Value -and -not [string]::IsNullOrWhiteSpace([string]$stInfo.Value)) {
        $parsedStartVal = ConvertTo-ScmStartValueFromType -StartType ([string]$stInfo.Value)
        $parsedStartType = ConvertTo-ScmStartTypeFromValue -StartValue $parsedStartVal
        if ($null -ne $startValInt -and $startValInt -ne $parsedStartVal) {
            throw "SCM snapshot start_value ($startValInt) mismatches start_type ($($stInfo.Value))"
        }
        $startValInt = $parsedStartVal
        $startTypeStr = $parsedStartType
    }
    if ($null -eq $startValInt) {
        $startValInt = 2
        $startTypeStr = "auto"
    }

    $objInfo = Get-SnapshotPropOrKey -Obj $Snapshot -Names @("ObjectName", "object_name", "StartName", "start_name")
    $objNameVal = if ($objInfo.Found -and $null -ne $objInfo.Value -and -not [string]::IsNullOrWhiteSpace([string]$objInfo.Value)) {
        [string]$objInfo.Value
    } else {
        "LocalSystem"
    }

    $dispInfo = Get-SnapshotPropOrKey -Obj $Snapshot -Names @("DisplayName", "display_name")
    $displayNameVal = if ($dispInfo.Found -and $null -ne $dispInfo.Value -and -not [string]::IsNullOrWhiteSpace([string]$dispInfo.Value)) {
        [string]$dispInfo.Value
    } else {
        throw "SCM snapshot with existed=true is missing non-empty DisplayName"
    }

    $descInfo = Get-SnapshotPropOrKey -Obj $Snapshot -Names @("Description", "description")
    $hdInfo = Get-SnapshotPropOrKey -Obj $Snapshot -Names @("HasDescription", "has_description")
    $hasDescVal = if ($hdInfo.Found -and $null -ne $hdInfo.Value) {
        [bool]$hdInfo.Value
    } else {
        ($descInfo.Found -and $null -ne $descInfo.Value -and [string]$descInfo.Value -ne "")
    }
    $descVal = if ($hasDescVal -and $descInfo.Found -and $null -ne $descInfo.Value) { [string]$descInfo.Value } else { $null }

    $faBytesInfo = Get-SnapshotPropOrKey -Obj $Snapshot -Names @("FailureActions", "failure_actions")
    $faB64Info = Get-SnapshotPropOrKey -Obj $Snapshot -Names @("FailureActionsB64", "failure_actions_b64")
    [byte[]]$failActBytes = $null
    $failActB64 = $null
    if ($faBytesInfo.Found -and $null -ne $faBytesInfo.Value) {
        $failActBytes = [byte[]]$faBytesInfo.Value
        if ($failActBytes.Length -gt 0) {
            $failActB64 = [Convert]::ToBase64String($failActBytes)
        } else {
            $failActBytes = $null
        }
    } elseif ($faB64Info.Found -and $null -ne $faB64Info.Value -and -not [string]::IsNullOrWhiteSpace([string]$faB64Info.Value)) {
        $failActB64 = [string]$faB64Info.Value
        $failActBytes = [Convert]::FromBase64String($failActB64)
        if ($failActBytes.Length -eq 0) {
            $failActBytes = $null
            $failActB64 = $null
        }
    }

    $ffInfo = Get-SnapshotPropOrKey -Obj $Snapshot -Names @("FailureFlag", "failure_flag")
    $failFlagVal = if ($ffInfo.Found -and $null -ne $ffInfo.Value) { [int]$ffInfo.Value } else { $null }

    $sddlInfo = Get-SnapshotPropOrKey -Obj $Snapshot -Names @("Sddl", "sddl")
    $sddlVal = if ($sddlInfo.Found -and $null -ne $sddlInfo.Value -and -not [string]::IsNullOrWhiteSpace([string]$sddlInfo.Value)) { [string]$sddlInfo.Value } else { $null }

    $res = @{
        Exists            = $true
        ServiceName       = $svcNameVal
        WasRunning        = $wasRunningVal
        ImagePath         = $binPathVal
        BinaryPathName    = $binPathVal
        StartValue        = $startValInt
        StartType         = $startTypeStr
        ObjectName        = $objNameVal
        DisplayName       = $displayNameVal
        HasDescription    = $hasDescVal
        Description       = $descVal
        FailureActions    = $failActBytes
        FailureActionsB64 = $failActB64
        FailureFlag       = $failFlagVal
        Sddl              = $sddlVal
    }
    if ($cfgVerInfo.Found) { $res['ConfigVersion'] = $cfgVerInfo.Value }
    return $res
}

function ConvertTo-ValidJournalScmSnapshot {
    param(
        [Parameter(Mandatory = $true)]$ScmSnapshotRaw,
        [string]$ExpectedServiceName = ""
    )
    try {
        if ($null -eq $ScmSnapshotRaw) { return $null }
        if (($ScmSnapshotRaw -is [string]) -or ($ScmSnapshotRaw -is [bool]) -or ($ScmSnapshotRaw -is [ValueType]) -or
            (($ScmSnapshotRaw -is [System.Collections.IEnumerable]) -and -not ($ScmSnapshotRaw -is [System.Collections.IDictionary]))) {
            return $null
        }
        if ([string]::IsNullOrWhiteSpace($ExpectedServiceName)) {
            $svcVar = Get-Variable -Name ServiceName -ErrorAction SilentlyContinue
            $ExpectedServiceName = if ($null -ne $svcVar -and -not [string]::IsNullOrWhiteSpace([string]$svcVar.Value)) { [string]$svcVar.Value } else { "ClaudeGuardService" }
        }
        $allowedKeys = @(
            'existed', 'service_name', 'was_running', 'binary_path_name',
            'start_type', 'start_value', 'object_name', 'display_name',
            'has_description', 'description', 'failure_actions_b64', 'failure_flag', 'sddl'
        )
        $propNames = @($ScmSnapshotRaw.PSObject.Properties | ForEach-Object { $_.Name })
        foreach ($pn in $propNames) {
            if ($allowedKeys -notcontains $pn) { return $null }
        }

        $exProp = $ScmSnapshotRaw.PSObject.Properties['existed']
        $snProp = $ScmSnapshotRaw.PSObject.Properties['service_name']
        $wrProp = $ScmSnapshotRaw.PSObject.Properties['was_running']
        $hdProp = $ScmSnapshotRaw.PSObject.Properties['has_description']
        if ($null -eq $exProp -or -not ($exProp.Value -is [bool])) { return $null }
        if ($null -eq $wrProp -or -not ($wrProp.Value -is [bool])) { return $null }
        if ($null -eq $hdProp -or -not ($hdProp.Value -is [bool])) { return $null }
        if ($null -eq $snProp -or -not ($snProp.Value -is [string]) -or [string]::IsNullOrWhiteSpace($snProp.Value)) { return $null }
        $svcNameVal = $snProp.Value.Trim()
        if ($svcNameVal -cne $snProp.Value -or $svcNameVal -notmatch '^[A-Za-z0-9_.-]{1,256}$') { return $null }
        if (-not [string]::Equals($svcNameVal, $ExpectedServiceName, [System.StringComparison]::OrdinalIgnoreCase)) { return $null }

        $existedVal = [bool]$exProp.Value
        $wasRunningVal = [bool]$wrProp.Value
        $hasDescVal = [bool]$hdProp.Value

        $bpProp = $ScmSnapshotRaw.PSObject.Properties['binary_path_name']
        $stProp = $ScmSnapshotRaw.PSObject.Properties['start_type']
        $svProp = $ScmSnapshotRaw.PSObject.Properties['start_value']
        $onProp = $ScmSnapshotRaw.PSObject.Properties['object_name']
        $dnProp = $ScmSnapshotRaw.PSObject.Properties['display_name']
        $dsProp = $ScmSnapshotRaw.PSObject.Properties['description']
        $faProp = $ScmSnapshotRaw.PSObject.Properties['failure_actions_b64']
        $ffProp = $ScmSnapshotRaw.PSObject.Properties['failure_flag']
        $sdProp = $ScmSnapshotRaw.PSObject.Properties['sddl']

        if (-not $existedVal) {
            if ($wasRunningVal -or $hasDescVal) { return $null }
            foreach ($mustNullProp in @($bpProp, $stProp, $svProp, $onProp, $dnProp, $dsProp, $faProp, $ffProp, $sdProp)) {
                if ($null -ne $mustNullProp -and $null -ne $mustNullProp.Value) { return $null }
            }
            return (ConvertTo-NormalizedScmSnapshot -Snapshot $ScmSnapshotRaw -DefaultServiceName $ExpectedServiceName)
        }

        if ($null -eq $bpProp -or -not ($bpProp.Value -is [string]) -or [string]::IsNullOrWhiteSpace($bpProp.Value)) { return $null }
        $binPathVal = $bpProp.Value
        if ($binPathVal -match '[\x00\r\n]' -or $binPathVal.Contains('..')) { return $null }
        $exeExtracted = Get-WindowsServiceExecutablePath -PathName $binPathVal
        if ([string]::IsNullOrWhiteSpace($exeExtracted) -or $exeExtracted.Contains('..') -or ($exeExtracted -notmatch '^[A-Za-z]:\\')) { return $null }

        if ($null -eq $stProp -or -not ($stProp.Value -is [string]) -or [string]::IsNullOrWhiteSpace($stProp.Value)) { return $null }
        $startTypeRaw = $stProp.Value
        $startTypeLower = $startTypeRaw.ToLowerInvariant()
        if ($startTypeRaw -cne $startTypeLower -or ($startTypeLower -notin @("boot", "system", "auto", "demand", "disabled"))) { return $null }
        $expectedStartVal = ConvertTo-ScmStartValueFromType -StartType $startTypeLower

        if ($null -ne $svProp -and $null -ne $svProp.Value) {
            $svTyped = ConvertTo-OptionalUInt32 -Value $svProp.Value -FieldName "scm_snapshot.start_value"
            if ([int]$svTyped -ne $expectedStartVal) { return $null }
        }

        if ($null -eq $onProp -or -not ($onProp.Value -is [string]) -or [string]::IsNullOrWhiteSpace($onProp.Value) -or ($onProp.Value -match '[\x00\r\n]')) { return $null }
        if ($null -eq $dnProp -or -not ($dnProp.Value -is [string]) -or [string]::IsNullOrWhiteSpace($dnProp.Value) -or ($dnProp.Value -match '[\x00\r\n]')) { return $null }

        if ($hasDescVal) {
            if ($null -eq $dsProp -or -not ($dsProp.Value -is [string]) -or ($dsProp.Value -match '\x00')) { return $null }
        } else {
            if ($null -ne $dsProp -and $null -ne $dsProp.Value) { return $null }
        }

        if ($null -ne $faProp -and $null -ne $faProp.Value) {
            if (-not ($faProp.Value -is [string]) -or [string]::IsNullOrEmpty($faProp.Value) -or ($faProp.Value -match '\s')) { return $null }
            $decodedFa = [Convert]::FromBase64String($faProp.Value)
            if ($null -eq $decodedFa -or $decodedFa.Length -le 0 -or $decodedFa.Length -gt 65536) { return $null }
        }

        if ($null -ne $ffProp -and $null -ne $ffProp.Value) {
            $ffTyped = ConvertTo-OptionalUInt32 -Value $ffProp.Value -FieldName "scm_snapshot.failure_flag"
            if (([int]$ffTyped) -notin @(0, 1)) { return $null }
        }

        if ($null -ne $sdProp -and $null -ne $sdProp.Value) {
            if (-not ($sdProp.Value -is [string]) -or [string]::IsNullOrWhiteSpace($sdProp.Value) -or ($sdProp.Value -match '[\x00\r\n]')) { return $null }
        }

        return (ConvertTo-NormalizedScmSnapshot -Snapshot $ScmSnapshotRaw -DefaultServiceName $ExpectedServiceName)
    } catch {
        return $null
    }
}

function Get-TrustedRecordedBackupEntries {
    param(
        [Parameter(Mandatory = $true)][string]$RootDir,
        [string]$InstallDirPath = "",
        [switch]$AllowAnyClaudeGuardInstallDir
    )
    $journalPath = Join-Path (Join-Path $RootDir "data") "install-backups.json"
    if (Test-IsReparsePoint -Path $journalPath) {
        return [PSCustomObject]@{ Valid = $false; Exists = $true; RecoveryState = "invalid"; ScmSnapshot = $null; Entries = @() }
    }
    $jItem = Get-Item -LiteralPath $journalPath -Force -ErrorAction SilentlyContinue
    if ($null -eq $jItem) {
        return [PSCustomObject]@{ Valid = $true; Exists = $false; RecoveryState = "none"; ScmSnapshot = $null; Entries = @() }
    }
    if ($jItem.PSIsContainer -or $jItem.Length -le 0 -or $jItem.Length -gt 1048576) {
        return [PSCustomObject]@{ Valid = $false; Exists = $true; RecoveryState = "invalid"; ScmSnapshot = $null; Entries = @() }
    }
    try {
        Assert-PathDaclSafe -Path $journalPath -TrustedOwners $AdminOwners -ForbiddenBitMask $LeafWriteMask64 -Label "install backup journal"
        $doc = Get-Content -LiteralPath $journalPath -Raw -Encoding UTF8 -ErrorAction Stop | ConvertFrom-Json
        if ($null -eq $doc) { return [PSCustomObject]@{ Valid = $false; Exists = $true; RecoveryState = "invalid"; ScmSnapshot = $null; Entries = @() } }
        $vProp = $doc.PSObject.Properties['v']
        $bProp = $doc.PSObject.Properties['backups']
        $recProp = $doc.PSObject.Properties['recovery_state']
        $scmProp = $doc.PSObject.Properties['scm_snapshot']
        if ($null -eq $vProp -or ($vProp.Value -is [bool]) -or ([int]$vProp.Value -ne 1)) { return [PSCustomObject]@{ Valid = $false; Exists = $true; RecoveryState = "invalid"; ScmSnapshot = $null; Entries = @() } }
        $recStateVal = if ($null -ne $recProp -and -not [string]::IsNullOrWhiteSpace([string]$recProp.Value)) { ([string]$recProp.Value).ToLowerInvariant() } else { "none" }
        if ($recStateVal -notin @("none", "in_progress", "rolling_back", "incomplete", "settled")) {
            return [PSCustomObject]@{ Valid = $false; Exists = $true; RecoveryState = "invalid"; ScmSnapshot = $null; Entries = @() }
        }
        $validatedScmSnapshot = $null
        if ($null -ne $scmProp -and $null -ne $scmProp.Value) {
            $validatedScmSnapshot = ConvertTo-ValidJournalScmSnapshot -ScmSnapshotRaw $scmProp.Value
            if ($null -eq $validatedScmSnapshot) {
                return [PSCustomObject]@{ Valid = $false; Exists = $true; RecoveryState = "invalid"; ScmSnapshot = $null; Entries = @() }
            }
        }
        if ($null -eq $bProp -or $null -eq $bProp.Value -or ($bProp.Value -is [string]) -or (-not ($bProp.Value -is [System.Collections.IEnumerable]))) {
            return [PSCustomObject]@{ Valid = $false; Exists = $true; RecoveryState = "invalid"; ScmSnapshot = $null; Entries = @() }
        }
        $normRoot = [System.IO.Path]::GetFullPath($RootDir).TrimEnd('\')
        $normInstall = if (-not [string]::IsNullOrWhiteSpace($InstallDirPath)) { [System.IO.Path]::GetFullPath($InstallDirPath).TrimEnd('\') } else { "" }
        $allowedDestRel = @{
            "bin"     = @("claude-guard-service.exe", "mihomo.exe", "wintun.dll")
            "data"    = @("geoip.metadb", "geosite.dat")
            "scripts" = @("uninstall-cleanup.ps1")
        }
        $validated = New-Object System.Collections.ArrayList
        foreach ($entry in @($bProp.Value)) {
            $destProp = $entry.PSObject.Properties['dest']
            $bakProp = $entry.PSObject.Properties['backup']
            $tempProp = $entry.PSObject.Properties['temp_paths']
            $rxProp = $entry.PSObject.Properties['rx']
            $hadProp = $entry.PSObject.Properties['had_existing']
            $stateProp = $entry.PSObject.Properties['state']
            $shaProp = $entry.PSObject.Properties['staged_sha256']
            $volProp = $entry.PSObject.Properties['staged_volume_serial']
            $idxHighProp = $entry.PSObject.Properties['staged_file_index_high']
            $idxLowProp = $entry.PSObject.Properties['staged_file_index_low']
            if ($null -eq $destProp -or [string]::IsNullOrWhiteSpace([string]$destProp.Value)) {
                return [PSCustomObject]@{ Valid = $false; Exists = $true; RecoveryState = "invalid"; ScmSnapshot = $null; Entries = @() }
            }
            $rxVal = if ($null -ne $rxProp -and $null -ne $rxProp.Value) { [bool]$rxProp.Value } else { $false }
            $hadVal = if ($null -ne $hadProp -and $null -ne $hadProp.Value) { [bool]$hadProp.Value } else { $true }
            $stateVal = if ($null -ne $stateProp -and -not [string]::IsNullOrWhiteSpace([string]$stateProp.Value)) { ([string]$stateProp.Value).ToLowerInvariant() } else { "applied" }
            if ($stateVal -notin @("prepared", "applied", "committed", "rolled_back")) {
                return [PSCustomObject]@{ Valid = $false; Exists = $true; RecoveryState = "invalid"; ScmSnapshot = $null; Entries = @() }
            }
            if ($stateVal -eq "committed" -and $recStateVal -in @("in_progress", "rolling_back", "incomplete")) {
                return [PSCustomObject]@{ Valid = $false; Exists = $true; RecoveryState = "invalid"; ScmSnapshot = $null; Entries = @() }
            }
            $stagedShaVal = ""
            if ($null -ne $shaProp -and -not [string]::IsNullOrWhiteSpace([string]$shaProp.Value)) {
                $rawSha = ([string]$shaProp.Value).Trim()
                if ($rawSha -notmatch '^[0-9a-fA-F]{64}$') {
                    return [PSCustomObject]@{ Valid = $false; Exists = $true; RecoveryState = "invalid"; ScmSnapshot = $null; Entries = @() }
                }
                $stagedShaVal = $rawSha.ToLowerInvariant()
            }
            $stagedVolSerial = if ($null -ne $volProp) { ConvertTo-OptionalUInt32 -Value $volProp.Value -FieldName "staged_volume_serial" } else { $null }
            $stagedIdxHigh = if ($null -ne $idxHighProp) { ConvertTo-OptionalUInt32 -Value $idxHighProp.Value -FieldName "staged_file_index_high" } else { $null }
            $stagedIdxLow = if ($null -ne $idxLowProp) { ConvertTo-OptionalUInt32 -Value $idxLowProp.Value -FieldName "staged_file_index_low" } else { $null }
            $idNullCount = 0
            foreach ($idPart in @($stagedVolSerial, $stagedIdxHigh, $stagedIdxLow)) {
                if ($null -eq $idPart) { $idNullCount++ }
            }
            if ($idNullCount -ne 0 -and $idNullCount -ne 3) {
                return [PSCustomObject]@{ Valid = $false; Exists = $true; RecoveryState = "invalid"; ScmSnapshot = $null; Entries = @() }
            }
            $destRaw = [string]$destProp.Value
            if ($destRaw.Contains('..')) { return [PSCustomObject]@{ Valid = $false; Exists = $true; RecoveryState = "invalid"; ScmSnapshot = $null; Entries = @() } }
            $destFull = [System.IO.Path]::GetFullPath($destRaw).TrimEnd('\')
            $destParent = [System.IO.Path]::GetFullPath((Split-Path -Parent $destFull)).TrimEnd('\')
            $destName = (Split-Path -Leaf $destFull).ToLowerInvariant()
            $parentOk = $false
            if ([string]::Equals($destParent, $normRoot, [System.StringComparison]::OrdinalIgnoreCase)) {
                if ($destName -eq "assets-manifest.json") { $parentOk = $true }
            } elseif (-not [string]::IsNullOrWhiteSpace($normInstall) -and [string]::Equals($destParent, $normInstall, [System.StringComparison]::OrdinalIgnoreCase)) {
                if ($destName -eq "claude-guard-ui.exe") { $parentOk = $true }
            } else {
                foreach ($subKey in $allowedDestRel.Keys) {
                    $subFull = [System.IO.Path]::GetFullPath((Join-Path $normRoot $subKey)).TrimEnd('\')
                    if ([string]::Equals($destParent, $subFull, [System.StringComparison]::OrdinalIgnoreCase)) {
                        if ($allowedDestRel[$subKey] -contains $destName) {
                            $parentOk = $true
                        }
                        break
                    }
                }
                # Allow uninstall/install journal validation of InstallDir UI backups when -InstallDir wasn't supplied explicitly,
                # ONLY if destName is strictly claude-guard-ui.exe and parent leaf is ClaudeGuard/claude-guard.
                if (-not $parentOk -and $destName -eq "claude-guard-ui.exe") {
                    if ($AllowAnyClaudeGuardInstallDir) {
                        $uiLeaf = (Split-Path -Leaf $destParent).ToLowerInvariant()
                        if ($uiLeaf -in @("claudeguard", "claude-guard")) {
                            $parentOk = $true
                        }
                    } else {
                        foreach ($pfBase in @($env:ProgramFiles, ${env:ProgramFiles(x86)})) {
                            if (-not [string]::IsNullOrWhiteSpace($pfBase)) {
                                $pfTarget = [System.IO.Path]::GetFullPath((Join-Path $pfBase "ClaudeGuard")).TrimEnd('\')
                                if ([string]::Equals($destParent, $pfTarget, [System.StringComparison]::OrdinalIgnoreCase)) {
                                    $parentOk = $true
                                    break
                                }
                            }
                        }
                    }
                }
            }
            if (-not $parentOk) {
                return [PSCustomObject]@{ Valid = $false; Exists = $true; RecoveryState = "invalid"; ScmSnapshot = $null; Entries = @() }
            }

            $bakRaw = if ($null -ne $bakProp -and $null -ne $bakProp.Value) { [string]$bakProp.Value } else { "" }
            $bakFull = $null
            $bakLower = ""
            if ($hadVal) {
                if ([string]::IsNullOrWhiteSpace($bakRaw) -or $bakRaw.Contains('..')) {
                    return [PSCustomObject]@{ Valid = $false; Exists = $true; RecoveryState = "invalid"; ScmSnapshot = $null; Entries = @() }
                }
                $bakFull = [System.IO.Path]::GetFullPath($bakRaw).TrimEnd('\')
                $bakParent = [System.IO.Path]::GetFullPath((Split-Path -Parent $bakFull)).TrimEnd('\')
                if (-not [string]::Equals($destParent, $bakParent, [System.StringComparison]::OrdinalIgnoreCase)) {
                    return [PSCustomObject]@{ Valid = $false; Exists = $true; RecoveryState = "invalid"; ScmSnapshot = $null; Entries = @() }
                }
                $bakName = Split-Path -Leaf $bakFull
                if (-not (Test-IsBakGuidName -Name $bakName)) {
                    return [PSCustomObject]@{ Valid = $false; Exists = $true; RecoveryState = "invalid"; ScmSnapshot = $null; Entries = @() }
                }
                if (Test-IsReparsePoint -Path $bakFull) { return [PSCustomObject]@{ Valid = $false; Exists = $true; RecoveryState = "invalid"; ScmSnapshot = $null; Entries = @() } }
                if (Test-Path -LiteralPath $bakFull) {
                    $bItem = Get-Item -LiteralPath $bakFull -Force -ErrorAction SilentlyContinue
                    if ($null -eq $bItem -or $bItem.PSIsContainer) { return [PSCustomObject]@{ Valid = $false; Exists = $true; RecoveryState = "invalid"; ScmSnapshot = $null; Entries = @() } }
                    Assert-PathDaclSafe -Path $bakFull -TrustedOwners $AdminOwners -ForbiddenBitMask $LeafWriteMask64 -Label "recorded backup"
                }
                $bakLower = $bakFull.ToLowerInvariant()
            } else {
                if (-not [string]::IsNullOrWhiteSpace($bakRaw)) {
                    return [PSCustomObject]@{ Valid = $false; Exists = $true; RecoveryState = "invalid"; ScmSnapshot = $null; Entries = @() }
                }
            }

            $tempPathsList = New-Object System.Collections.ArrayList
            $tempPathsLowerList = New-Object System.Collections.ArrayList
            if ($null -ne $tempProp -and $null -ne $tempProp.Value) {
                if (($tempProp.Value -is [string]) -or (-not ($tempProp.Value -is [System.Collections.IEnumerable]))) {
                    return [PSCustomObject]@{ Valid = $false; Exists = $true; RecoveryState = "invalid"; ScmSnapshot = $null; Entries = @() }
                }
                foreach ($tpRawObj in @($tempProp.Value)) {
                    $tpRaw = if ($null -ne $tpRawObj) { [string]$tpRawObj } else { "" }
                    if ([string]::IsNullOrWhiteSpace($tpRaw) -or $tpRaw.Contains('..')) {
                        return [PSCustomObject]@{ Valid = $false; Exists = $true; RecoveryState = "invalid"; ScmSnapshot = $null; Entries = @() }
                    }
                    $tpFull = [System.IO.Path]::GetFullPath($tpRaw).TrimEnd('\')
                    $tpParent = [System.IO.Path]::GetFullPath((Split-Path -Parent $tpFull)).TrimEnd('\')
                    if (-not [string]::Equals($destParent, $tpParent, [System.StringComparison]::OrdinalIgnoreCase)) {
                        return [PSCustomObject]@{ Valid = $false; Exists = $true; RecoveryState = "invalid"; ScmSnapshot = $null; Entries = @() }
                    }
                    $tpName = Split-Path -Leaf $tpFull
                    if (-not (Test-IsPublishTempGuidName -Name $tpName)) {
                        return [PSCustomObject]@{ Valid = $false; Exists = $true; RecoveryState = "invalid"; ScmSnapshot = $null; Entries = @() }
                    }
                    if (Test-IsReparsePoint -Path $tpFull) {
                        return [PSCustomObject]@{ Valid = $false; Exists = $true; RecoveryState = "invalid"; ScmSnapshot = $null; Entries = @() }
                    }
                    if (Test-Path -LiteralPath $tpFull) {
                        $tItem = Get-Item -LiteralPath $tpFull -Force -ErrorAction SilentlyContinue
                        if ($null -eq $tItem -or $tItem.PSIsContainer) { return [PSCustomObject]@{ Valid = $false; Exists = $true; RecoveryState = "invalid"; ScmSnapshot = $null; Entries = @() } }
                        Assert-PathDaclSafe -Path $tpFull -TrustedOwners $AdminOwners -ForbiddenBitMask $LeafWriteMask64 -Label "recorded temp artifact"
                    }
                    [void]$tempPathsList.Add($tpFull)
                    [void]$tempPathsLowerList.Add($tpFull.ToLowerInvariant())
                }
            }

            [void]$validated.Add([PSCustomObject]@{
                Dest                = $destFull
                Backup              = $bakFull
                BackupLower         = $bakLower
                TempPaths           = [string[]]@($tempPathsList.ToArray())
                TempPathsLower      = [string[]]@($tempPathsLowerList.ToArray())
                Rx                  = $rxVal
                HadExisting         = $hadVal
                State               = $stateVal
                StagedSha256        = $stagedShaVal
                StagedVolumeSerial  = $stagedVolSerial
                StagedFileIndexHigh = $stagedIdxHigh
                StagedFileIndexLow  = $stagedIdxLow
            })
        }
        return [PSCustomObject]@{ Valid = $true; Exists = $true; RecoveryState = $recStateVal; ScmSnapshot = $validatedScmSnapshot; Entries = @($validated.ToArray()) }
    } catch {
        return [PSCustomObject]@{ Valid = $false; Exists = $true; RecoveryState = "invalid"; ScmSnapshot = $null; Entries = @() }
    }
}

function Get-InstallJournalRecoveryDisposition {
    # R14 P1: Pure, read-only classification of an already-validated install backup journal (the result of
    # Get-TrustedRecordedBackupEntries). Shared by the install entry and Recover-InterruptedInstallBackups so both agree:
    #   "None"        - no journal on disk.
    #   "CleanupOnly" - the prior transaction already reached a durable terminal state (`settled` with only
    #                   committed/rolled_back entries, or legacy `none` with only committed entries). Destination files AND
    #                   SCM are final; only leftover `.bak-*`/temp artifacts and the journal remain. Callers MUST NOT stop
    #                   the service, touch SCM, or touch destination files for this disposition.
    #   "Recover"     - uncommitted or interrupted rollback (`in_progress`, `rolling_back`, `incomplete`, pending
    #                   prepared/applied entries, ...). Files and/or SCM must be rolled back, so callers stop the service first.
    param([Parameter(Mandatory = $true)]$JournalCheck)
    if ($null -eq $JournalCheck -or (-not [bool]$JournalCheck.Valid)) {
        throw "Security boundary violation: refusing to classify an unreadable or untrusted install backup journal"
    }
    if (-not [bool]$JournalCheck.Exists) {
        return "None"
    }
    $recState = ([string]$JournalCheck.RecoveryState).ToLowerInvariant()
    [array]$entryStates = @(@($JournalCheck.Entries) | Where-Object { $null -ne $_ } | ForEach-Object { ([string]$_.State).ToLowerInvariant() })
    $pendingCount = @($entryStates | Where-Object { $_ -in @("prepared", "applied") }).Count
    $committedCount = @($entryStates | Where-Object { $_ -eq "committed" }).Count
    $terminalCount = @($entryStates | Where-Object { $_ -in @("committed", "rolled_back") }).Count
    if ($recState -eq "settled" -and $pendingCount -eq 0 -and $terminalCount -eq $entryStates.Count) {
        return "CleanupOnly"
    }
    if ($recState -eq "none" -and $entryStates.Count -gt 0 -and $committedCount -eq $entryStates.Count) {
        return "CleanupOnly"
    }
    return "Recover"
}

function Test-WindowsKnownSupportTreeEntries {
    param([Parameter(Mandatory = $true)][string]$RootDir)
    $backupRes = Get-TrustedRecordedBackupEntries -RootDir $RootDir -AllowAnyClaudeGuardInstallDir
    if ($null -eq $backupRes -or (-not $backupRes.Valid)) {
        return $false
    }
    $recordedBackupMap = @{}
    $recordedTempMap = @{}
    foreach ($rb in @($backupRes.Entries)) {
        if (-not [string]::IsNullOrWhiteSpace($rb.BackupLower)) {
            $recordedBackupMap[$rb.BackupLower] = $true
        }
        foreach ($tpLower in @($rb.TempPathsLower)) {
            if (-not [string]::IsNullOrWhiteSpace($tpLower)) {
                $recordedTempMap[$tpLower] = $true
            }
        }
    }
    $rootNames = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
    foreach ($entry in @(Get-ChildItem -LiteralPath $RootDir -Force -ErrorAction Stop)) {
        if (-not $rootNames.Add($entry.Name) -or ($entry.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
            return $false
        }
        $nameOrig = $entry.Name
        if (-not $entry.PSIsContainer) {
            $entryFullLower = [System.IO.Path]::GetFullPath($entry.FullName).TrimEnd('\').ToLowerInvariant()
            $rootOk = ([Array]::IndexOf(@(".claude-guard-product-root", "teamkey.bin", "ipc-handshake.token", "assets-manifest.json"), $nameOrig) -ge 0) -or
                (Test-IsHex24TempName -Name $nameOrig -Prefix ".cg-hs-token.") -or
                (Test-IsHex24TempName -Name $nameOrig -Prefix ".claude-guard-protected.tmp.") -or
                (Test-IsHex24TempName -Name $nameOrig -Prefix ".cg-root-marker.") -or
                ((Test-IsBakGuidName -Name $nameOrig) -and $recordedBackupMap.ContainsKey($entryFullLower)) -or
                ((Test-IsPublishTempGuidName -Name $nameOrig) -and $recordedTempMap.ContainsKey($entryFullLower))
            if (-not $rootOk) {
                return $false
            }
        } else {
            if ([Array]::IndexOf(@("bin", "data", "scripts", "logs"), $nameOrig) -lt 0) {
                return $false
            }
            $subNames = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
            foreach ($sub in @(Get-ChildItem -LiteralPath $entry.FullName -Force -ErrorAction Stop)) {
                if (-not $subNames.Add($sub.Name) -or ($sub.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0 -or $sub.PSIsContainer) {
                    return $false
                }
                $subOrig = $sub.Name
                $subFullLower = [System.IO.Path]::GetFullPath($sub.FullName).TrimEnd('\').ToLowerInvariant()
                $isRecordedBak = (Test-IsBakGuidName -Name $subOrig) -and $recordedBackupMap.ContainsKey($subFullLower)
                $isRecordedTemp = (Test-IsPublishTempGuidName -Name $subOrig) -and $recordedTempMap.ContainsKey($subFullLower)
                switch ($nameOrig) {
                    "bin" {
                        if ([Array]::IndexOf(@("claude-guard-service.exe", "mihomo.exe", "wintun.dll"), $subOrig) -lt 0 -and (-not $isRecordedBak) -and (-not $isRecordedTemp)) { return $false }
                    }
                    "data" {
                        $dataOk = ([Array]::IndexOf(@("geoip.metadb", "geosite.dat", "runtime.yaml", "mihomo.state.json", "managed-network-state.json", "cache.db", "install-backups.json"), $subOrig) -ge 0) -or
                            (Test-IsHex24TempName -Name $subOrig -Prefix "runtime.yaml.tmp.") -or
                            (Test-IsHex24TempName -Name $subOrig -Prefix ".claude-guard-protected.tmp.") -or
                            $isRecordedBak -or
                            $isRecordedTemp
                        if (-not $dataOk) {
                            return $false
                        }
                    }
                    "scripts" {
                        if (-not [string]::Equals($subOrig, "uninstall-cleanup.ps1", [System.StringComparison]::Ordinal) -and (-not $isRecordedBak) -and (-not $isRecordedTemp)) { return $false }
                    }
                    "logs" {
                        if (-not $subOrig.EndsWith(".log", [System.StringComparison]::OrdinalIgnoreCase)) { return $false }
                    }
                }
            }
        }
    }
    return $true
}

function Test-WindowsLegacyRootLooksGenuine {
    param(
        [Parameter(Mandatory = $true)][string]$RootDir,
        [string]$TrustedAdminPubkeyB64 = ""
    )
    $entries = @(Get-ChildItem -LiteralPath $RootDir -Force -ErrorAction Stop)
    if ($entries.Count -eq 0) {
        return $true
    }
    if (-not (Test-WindowsKnownSupportTreeEntries -RootDir $RootDir)) {
        return $false
    }

    $svcExe = Join-Path $RootDir "bin\claude-guard-service.exe"
    if (-not (Test-WindowsNativePeBinary -Path $svcExe)) {
        return $false
    }
    Assert-PathDaclSafe -Path $svcExe -TrustedOwners $AdminOwners -ForbiddenBitMask $LeafWriteMask64 -Label "legacy service binary"

    if (Test-WindowsServiceScmBoundToRoot -SvcExePath $svcExe) {
        return $true
    }
    if (Test-SignedTeamkeyEnvelopeFile -TeamkeyPath (Join-Path $RootDir "teamkey.bin") -TrustedAdminPubkeyB64 $TrustedAdminPubkeyB64) {
        return $true
    }
    if (Test-WindowsPinnedOfficialAssets -RootDir $RootDir) {
        return $true
    }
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
    Assert-TrustedTargetFromAncestors -TargetPath $full -Label $Label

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
    $tmpMarker = Join-Path $StateDir (".cg-root-marker." + ([Guid]::NewGuid().ToString("N").Substring(0, 24)))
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
$script:InstallBackupJournalPath = ""
$script:CurrentRunModifiedBackupJournal = $false
$script:PublishTerminalStatePersisted = $null
$script:RecoveryMutatedDestination = $false
$script:RecoveryIncomplete = $false
$script:InstallScmSnapshot = $null
$script:RecoveryExpectedServiceExePath = ""

function Test-NullableStringsEqualExact {
    param($Left, $Right)
    if ($null -eq $Left -and $null -eq $Right) { return $true }
    if ($null -eq $Left -or $null -eq $Right) { return $false }
    return ([string]$Left -ceq [string]$Right)
}

function Test-NullableIntsEqualExact {
    param($Left, $Right)
    if ($null -eq $Left -and $null -eq $Right) { return $true }
    if ($null -eq $Left -or $null -eq $Right) { return $false }
    return ([int64]$Left -eq [int64]$Right)
}

function Assert-JournalScmSnapshotMatchesExpected {
    param(
        [Parameter(Mandatory = $true)]$OnDiskDoc,
        [Parameter(Mandatory = $true)]$ExpectedSnapshot,
        [Parameter(Mandatory = $true)][string]$Label
    )
    $normExp = ConvertTo-NormalizedScmSnapshot -Snapshot $ExpectedSnapshot
    $scmProp = $OnDiskDoc.PSObject.Properties['scm_snapshot']
    if ($null -eq $scmProp -or $null -eq $scmProp.Value) {
        throw "$Label read back missing scm_snapshot"
    }
    $readSnap = ConvertTo-ValidJournalScmSnapshot -ScmSnapshotRaw $scmProp.Value -ExpectedServiceName $normExp.ServiceName
    if ($null -eq $readSnap) {
        throw "$Label read back invalid scm_snapshot"
    }
    if (([bool]$readSnap.Exists -ne [bool]$normExp.Exists) -or
        (-not [string]::Equals([string]$readSnap.ServiceName, [string]$normExp.ServiceName, [System.StringComparison]::OrdinalIgnoreCase)) -or
        ([bool]$readSnap.WasRunning -ne [bool]$normExp.WasRunning) -or
        ([bool]$readSnap.HasDescription -ne [bool]$normExp.HasDescription) -or
        (-not (Test-NullableStringsEqualExact $readSnap.BinaryPathName $normExp.BinaryPathName)) -or
        (-not (Test-NullableStringsEqualExact $readSnap.StartType $normExp.StartType)) -or
        (-not (Test-NullableIntsEqualExact $readSnap.StartValue $normExp.StartValue)) -or
        (-not (Test-NullableStringsEqualExact $readSnap.ObjectName $normExp.ObjectName)) -or
        (-not (Test-NullableStringsEqualExact $readSnap.DisplayName $normExp.DisplayName)) -or
        (-not (Test-NullableStringsEqualExact $readSnap.Description $normExp.Description)) -or
        (-not (Test-NullableStringsEqualExact $readSnap.FailureActionsB64 $normExp.FailureActionsB64)) -or
        (-not (Test-NullableIntsEqualExact $readSnap.FailureFlag $normExp.FailureFlag)) -or
        (-not (Test-NullableStringsEqualExact $readSnap.Sddl $normExp.Sddl))) {
        throw "$Label read-back scm_snapshot mismatch"
    }
}

function Assert-JournalScmSnapshotReadback {
    param(
        [Parameter(Mandatory = $true)][string]$JournalPath,
        [Parameter(Mandatory = $true)]$ExpectedSnapshot,
        [string]$ExpectedRecoveryState = "",
        [string]$Label = "install backup journal"
    )
    if (-not (Test-Path -LiteralPath $JournalPath -PathType Leaf) -or (Test-IsReparsePoint -Path $JournalPath)) {
        throw "$Label '$JournalPath' missing or not a regular file after write"
    }
    Assert-PathDaclSafe -Path $JournalPath -TrustedOwners $AdminOwners -ForbiddenBitMask $LeafWriteMask64 -Label $Label
    $onDisk = Get-Content -LiteralPath $JournalPath -Raw -Encoding UTF8 -ErrorAction Stop | ConvertFrom-Json
    if ($null -eq $onDisk) {
        throw "$Label '$JournalPath' read back null JSON"
    }
    $vProp = $onDisk.PSObject.Properties['v']
    $recProp = $onDisk.PSObject.Properties['recovery_state']
    if ($null -eq $vProp -or ($vProp.Value -is [bool]) -or ([int]$vProp.Value -ne 1)) {
        throw "$Label '$JournalPath' read back invalid schema version"
    }
    if (-not [string]::IsNullOrWhiteSpace($ExpectedRecoveryState)) {
        $diskRecState = if ($null -ne $recProp -and -not [string]::IsNullOrWhiteSpace([string]$recProp.Value)) { ([string]$recProp.Value).ToLowerInvariant() } else { "" }
        if ($diskRecState -ne $ExpectedRecoveryState.ToLowerInvariant()) {
            throw "$Label '$JournalPath' read-back mismatch: expected recovery_state='$ExpectedRecoveryState', got '$diskRecState'"
        }
    }
    Assert-JournalScmSnapshotMatchesExpected -OnDiskDoc $onDisk -ExpectedSnapshot $ExpectedSnapshot -Label $Label
}

function Write-InstallBackupJournalPayloadAtomic {
    param(
        [Parameter(Mandatory = $true)][string]$JournalPath,
        [AllowEmptyCollection()][array]$Entries = @(),
        [ValidateSet("none", "in_progress", "rolling_back", "incomplete", "settled")][string]$RecoveryState = "none",
        [switch]$MarkOwnedByCurrentRun,
        $ScmSnapshot = $null
    )
    if ([string]::IsNullOrWhiteSpace($JournalPath)) { return }
    $jDir = Split-Path -Parent $JournalPath
    if (-not (Test-Path -LiteralPath $jDir -PathType Container)) { return }
    if (Test-IsReparsePoint -Path $jDir) { throw "Backup journal directory is a reparse point: '$jDir'" }
    if ((Test-Path -LiteralPath $JournalPath) -and (Test-IsReparsePoint -Path $JournalPath)) {
        throw "Refusing to overwrite reparse point backup journal: '$JournalPath'"
    }
    $effectiveScmInput = if ($PSBoundParameters.ContainsKey('ScmSnapshot')) {
        $ScmSnapshot
    } elseif ((Test-Path Variable:script:InstallScmSnapshot) -and ($null -ne $script:InstallScmSnapshot)) {
        $script:InstallScmSnapshot
    } else {
        $null
    }
    $scmOutObj = $null
    if ($null -ne $effectiveScmInput) {
        $normScm = ConvertTo-NormalizedScmSnapshot -Snapshot $effectiveScmInput
        $scmOutObj = [PSCustomObject]@{
            existed             = [bool]$normScm.Exists
            service_name        = [string]$normScm.ServiceName
            was_running         = [bool]$normScm.WasRunning
            binary_path_name    = $normScm.BinaryPathName
            start_type          = $normScm.StartType
            start_value         = $normScm.StartValue
            object_name         = $normScm.ObjectName
            display_name        = $normScm.DisplayName
            has_description     = [bool]$normScm.HasDescription
            description         = $normScm.Description
            failure_actions_b64 = $normScm.FailureActionsB64
            failure_flag        = $normScm.FailureFlag
            sddl                = $normScm.Sddl
        }
    }
    $entriesOut = @()
    if ($null -eq $Entries) { $Entries = @() }
    foreach ($item in @($Entries)) {
        if ($null -eq $item) { continue }
        $isDict = $item -is [System.Collections.IDictionary]
        $itemDest = if ($isDict) { [string]$item['Dest'] } else { [string]$item.Dest }
        $itemBakRaw = if ($isDict) { $item['Backup'] } else { $item.Backup }
        $itemRx = if ($isDict) { [bool]$item['Rx'] } else { [bool]$item.Rx }
        $itemHad = if ($isDict) { [bool]$item['HadExisting'] } else { [bool]$item.HadExisting }
        $rawState = if ($isDict) {
            if ($item.Contains('State') -and -not [string]::IsNullOrWhiteSpace([string]$item['State'])) { [string]$item['State'] } else { "prepared" }
        } else {
            if (-not [string]::IsNullOrWhiteSpace([string]$item.State)) { [string]$item.State } else { "prepared" }
        }
        $rawSha = if ($isDict) {
            if ($item.Contains('StagedSha256') -and -not [string]::IsNullOrWhiteSpace([string]$item['StagedSha256'])) { ([string]$item['StagedSha256']).ToLowerInvariant() } else { "" }
        } else {
            $pSha = $item.PSObject.Properties['StagedSha256']
            if ($null -ne $pSha -and -not [string]::IsNullOrWhiteSpace([string]$pSha.Value)) { ([string]$pSha.Value).ToLowerInvariant() } else { "" }
        }
        $rawVolSerial = if ($isDict) {
            if ($item.Contains('StagedVolumeSerial')) { ConvertTo-OptionalUInt32 -Value $item['StagedVolumeSerial'] -FieldName "staged_volume_serial" } else { $null }
        } else {
            $pVol = $item.PSObject.Properties['StagedVolumeSerial']
            if ($null -ne $pVol) { ConvertTo-OptionalUInt32 -Value $pVol.Value -FieldName "staged_volume_serial" } else { $null }
        }
        $rawIdxHigh = if ($isDict) {
            if ($item.Contains('StagedFileIndexHigh')) { ConvertTo-OptionalUInt32 -Value $item['StagedFileIndexHigh'] -FieldName "staged_file_index_high" } else { $null }
        } else {
            $pIdxH = $item.PSObject.Properties['StagedFileIndexHigh']
            if ($null -ne $pIdxH) { ConvertTo-OptionalUInt32 -Value $pIdxH.Value -FieldName "staged_file_index_high" } else { $null }
        }
        $rawIdxLow = if ($isDict) {
            if ($item.Contains('StagedFileIndexLow')) { ConvertTo-OptionalUInt32 -Value $item['StagedFileIndexLow'] -FieldName "staged_file_index_low" } else { $null }
        } else {
            $pIdxL = $item.PSObject.Properties['StagedFileIndexLow']
            if ($null -ne $pIdxL) { ConvertTo-OptionalUInt32 -Value $pIdxL.Value -FieldName "staged_file_index_low" } else { $null }
        }
        $rawTemps = if ($isDict) {
            if ($item.Contains('TempPaths') -and $null -ne $item['TempPaths']) { $item['TempPaths'] } else { @() }
        } else {
            if ($null -ne $item.TempPaths) { $item.TempPaths } else { @() }
        }
        $tempArrList = New-Object System.Collections.ArrayList
        foreach ($tp in @($rawTemps)) {
            if (-not [string]::IsNullOrWhiteSpace([string]$tp)) {
                [void]$tempArrList.Add([string]$tp)
            }
        }
        [string[]]$tempArr = @($tempArrList.ToArray())
        $itemBakOut = if ($null -ne $itemBakRaw -and -not [string]::IsNullOrWhiteSpace([string]$itemBakRaw)) { [string]$itemBakRaw } else { $null }
        $itemShaOut = if (-not [string]::IsNullOrWhiteSpace($rawSha)) { $rawSha } else { $null }
        $itemVolOut = if ($null -ne $rawVolSerial) { [int64][uint32]$rawVolSerial } else { $null }
        $itemIdxHOut = if ($null -ne $rawIdxHigh) { [int64][uint32]$rawIdxHigh } else { $null }
        $itemIdxLOut = if ($null -ne $rawIdxLow) { [int64][uint32]$rawIdxLow } else { $null }
        $entriesOut += [PSCustomObject]@{
            dest                   = $itemDest
            backup                 = $itemBakOut
            temp_paths             = $tempArr
            rx                     = $itemRx
            had_existing           = $itemHad
            state                  = $rawState
            staged_sha256          = $itemShaOut
            staged_volume_serial   = $itemVolOut
            staged_file_index_high = $itemIdxHOut
            staged_file_index_low  = $itemIdxLOut
        }
    }
    if ($null -ne $scmOutObj) {
        $payloadObj = [PSCustomObject]@{
            v              = 1
            recovery_state = $RecoveryState
            scm_snapshot   = $scmOutObj
            backups        = @($entriesOut)
        }
    } else {
        $payloadObj = [PSCustomObject]@{
            v              = 1
            recovery_state = $RecoveryState
            backups        = @($entriesOut)
        }
    }
    $jsonText = ($payloadObj | ConvertTo-Json -Depth 6 -Compress) + "`n"
    $tmpJournal = Join-Path $jDir (".claude-guard-protected.tmp." + [Guid]::NewGuid().ToString("N").Substring(0, 24))
    try {
        [System.IO.File]::WriteAllText($tmpJournal, $jsonText, (New-Object System.Text.UTF8Encoding($false)))
        Set-ExactProtectedFileAcl -Path $tmpJournal
        if (Test-Path -LiteralPath $JournalPath) {
            [System.IO.File]::Replace($tmpJournal, $JournalPath, [System.Management.Automation.Language.NullString]::Value, $true)
        } else {
            [System.IO.File]::Move($tmpJournal, $JournalPath)
        }
        if ($MarkOwnedByCurrentRun) {
            $script:CurrentRunModifiedBackupJournal = $true
        }
        Set-ExactProtectedFileAcl -Path $JournalPath
    } finally {
        if (Test-Path -LiteralPath $tmpJournal) {
            Remove-Item -LiteralPath $tmpJournal -Force -ErrorAction SilentlyContinue
        }
    }
}

function Save-InstallScmSnapshotAtomic {
    param(
        [Parameter(Mandatory = $true)][string]$JournalPath,
        [Parameter(Mandatory = $true)]$ScmSnapshot,
        [ValidateSet("none", "in_progress", "rolling_back", "incomplete", "settled")][string]$RecoveryState = "in_progress"
    )
    if ([string]::IsNullOrWhiteSpace($JournalPath)) {
        throw "Backup journal path is required before persisting SCM snapshot"
    }
    $normSnap = ConvertTo-NormalizedScmSnapshot -Snapshot $ScmSnapshot
    $script:InstallScmSnapshot = $normSnap
    [array]$entriesToSave = @()
    if ((Test-Path Variable:script:PublishedRollbackLog) -and ($null -ne $script:PublishedRollbackLog) -and ($script:PublishedRollbackLog.Count -gt 0)) {
        $entriesToSave = @($script:PublishedRollbackLog.ToArray())
    }
    Write-InstallBackupJournalPayloadAtomic -JournalPath $JournalPath -Entries $entriesToSave -RecoveryState $RecoveryState -MarkOwnedByCurrentRun -ScmSnapshot $normSnap
    Assert-JournalScmSnapshotReadback -JournalPath $JournalPath -ExpectedSnapshot $normSnap -ExpectedRecoveryState $RecoveryState -Label "pre-SCM snapshot journal"
}

function Save-InstallBackupJournalAtomic {
    param(
        [Parameter(Mandatory = $true)][string]$JournalPath,
        [ValidateSet("none", "in_progress", "rolling_back", "incomplete", "settled")][string]$RecoveryState = "none",
        $ScmSnapshot = $null
    )
    if ([string]::IsNullOrWhiteSpace($JournalPath)) { return }
    $effectiveScm = if ($PSBoundParameters.ContainsKey('ScmSnapshot')) {
        $ScmSnapshot
    } elseif ((Test-Path Variable:script:InstallScmSnapshot) -and ($null -ne $script:InstallScmSnapshot)) {
        $script:InstallScmSnapshot
    } else {
        $null
    }
    [array]$entriesToSave = @()
    if ((Test-Path Variable:script:PublishedRollbackLog) -and ($null -ne $script:PublishedRollbackLog) -and ($script:PublishedRollbackLog.Count -gt 0)) {
        $entriesToSave = @($script:PublishedRollbackLog.ToArray())
    }
    if ($null -ne $effectiveScm) {
        Write-InstallBackupJournalPayloadAtomic -JournalPath $JournalPath -Entries $entriesToSave -RecoveryState $RecoveryState -MarkOwnedByCurrentRun -ScmSnapshot $effectiveScm
    } else {
        Write-InstallBackupJournalPayloadAtomic -JournalPath $JournalPath -Entries $entriesToSave -RecoveryState $RecoveryState -MarkOwnedByCurrentRun
    }
}

function Recover-InterruptedInstallBackups {
    param(
        [Parameter(Mandatory = $true)][string]$StateDirPath,
        [string]$InstallDirPath = ""
    )
    $journalPath = Join-Path (Join-Path $StateDirPath "data") "install-backups.json"
    $backupRes = Get-TrustedRecordedBackupEntries -RootDir $StateDirPath -InstallDirPath $InstallDirPath
    if ($null -eq $backupRes -or (-not $backupRes.Valid)) {
        throw "Security boundary violation: unreadable or untrusted install backup journal at '$journalPath'"
    }
    if (-not $backupRes.Exists) {
        $script:RecoveryMutatedDestination = $false
        $script:RecoveryIncomplete = $false
        return
    }
    $journalScmSnapshot = $backupRes.ScmSnapshot
    $journalStateList = New-Object System.Collections.ArrayList
    foreach ($entry in @($backupRes.Entries)) {
        [void]$journalStateList.Add(@{
            Dest                = $entry.Dest
            Backup              = $entry.Backup
            TempPaths           = [string[]]@($entry.TempPaths)
            Rx                  = $entry.Rx
            HadExisting         = $entry.HadExisting
            State               = $entry.State
            StagedSha256        = $entry.StagedSha256
            StagedVolumeSerial  = $entry.StagedVolumeSerial
            StagedFileIndexHigh = $entry.StagedFileIndexHigh
            StagedFileIndexLow  = $entry.StagedFileIndexLow
        })
    }

    $recStateIn = ([string]$backupRes.RecoveryState).ToLowerInvariant()
    # R14 P1: `committed`/`settled` journals are cleanup-only: never stop the service, never run SCM recovery, never
    # touch destination files; only prune leftover temps/backups and then the journal itself.
    $journalCleanupOnly = ((Get-InstallJournalRecoveryDisposition -JournalCheck $backupRes) -eq "CleanupOnly")
    $hasRolledBack = $false
    $hasPending = $false
    foreach ($je in @($journalStateList)) {
        $stCheck = ([string]$je['State']).ToLowerInvariant()
        if ($stCheck -eq "rolled_back") { $hasRolledBack = $true }
        if ($stCheck -in @("prepared", "applied")) { $hasPending = $true }
    }
    $priorRecoveryInFlight = ($recStateIn -in @("in_progress", "rolling_back", "incomplete")) -or ($hasRolledBack -and $hasPending)
    $script:RecoveryMutatedDestination = $priorRecoveryInFlight
    $script:RecoveryIncomplete = $priorRecoveryInFlight
    $scmRecoveryEntered = $false

    try {
        if ((-not $journalCleanupOnly) -and ($null -ne $journalScmSnapshot) -and $hasPending) {
            [void](Stop-ExistingServiceAndConfirmExit -Name $journalScmSnapshot.ServiceName)
        }

        for ($i = $journalStateList.Count - 1; $i -ge 0; $i--) {
            $je = $journalStateList[$i]
            $st = ([string]$je['State']).ToLowerInvariant()
            $bak = $je['Backup']
            $dst = $je['Dest']
            $rx = [bool]$je['Rx']
            $hadExisting = [bool]$je['HadExisting']
            $stagedSha = if ($je.ContainsKey('StagedSha256') -and $null -ne $je['StagedSha256']) { ([string]$je['StagedSha256']).ToLowerInvariant() } else { "" }

            if (($st -eq "committed" -and $recStateIn -notin @("in_progress", "rolling_back", "incomplete")) -or $st -eq "rolled_back") {
                # Terminal state already reached: NEVER touch destination files; only prune orphaned temp artifacts.
                foreach ($tp in @($je['TempPaths'])) {
                    if (-not [string]::IsNullOrWhiteSpace([string]$tp)) {
                        if (Test-IsReparsePoint -Path $tp) {
                            throw "Security boundary violation: recorded temp artifact became reparse point '$tp'"
                        }
                        if (Test-Path -LiteralPath $tp -PathType Leaf) {
                            Remove-Item -LiteralPath $tp -Force -ErrorAction Stop
                        }
                    }
                }
                continue
            } elseif ($st -eq "prepared") {
                if ($hadExisting) {
                    $bakCreatedBeforeCrash = (-not [string]::IsNullOrWhiteSpace([string]$bak)) -and (Test-Path -LiteralPath $bak -PathType Leaf)
                    if ($bakCreatedBeforeCrash) {
                        if (Test-IsReparsePoint -Path $bak) {
                            throw "Security boundary violation: recorded backup became reparse point '$bak'"
                        }
                        if ((Test-Path -LiteralPath $dst) -and (Test-IsReparsePoint -Path $dst)) {
                            throw "Security boundary violation: destination became reparse point '$dst'"
                        }
                        $restoreTmp = Join-Path (Split-Path -Parent $dst) (".rbk-" + [Guid]::NewGuid().ToString("N"))
                        $je['TempPaths'] = @($je['TempPaths']) + @($restoreTmp)
                        Write-InstallBackupJournalPayloadAtomic -JournalPath $journalPath -Entries $journalStateList -RecoveryState "in_progress" -ScmSnapshot $journalScmSnapshot
                        try {
                            [System.IO.File]::Copy($bak, $restoreTmp, $true)
                            Set-ExactProtectedFileAcl -Path $restoreTmp -AllowUsersReadExecute:$rx
                            $script:RecoveryMutatedDestination = $true
                            if (Test-Path -LiteralPath $dst) {
                                [System.IO.File]::Replace($restoreTmp, $dst, [System.Management.Automation.Language.NullString]::Value, $true)
                            } else {
                                [System.IO.File]::Move($restoreTmp, $dst)
                            }
                            Set-ExactProtectedFileAcl -Path $dst -AllowUsersReadExecute:$rx
                        } finally {
                            if (Test-Path -LiteralPath $restoreTmp) {
                                Remove-Item -LiteralPath $restoreTmp -Force -ErrorAction SilentlyContinue
                            }
                        }
                    }
                } else {
                    # Window 3 + R12 P2: For new files (HadExisting=false), verify & delete on ONE Win32 handle only when
                    # `.tmp-<GUID>` was consumed, WAL file-ID evidence matches, and SHA-256 matches `staged_sha256`.
                    $deletedNew = Remove-VerifiedOwnedNewDestination `
                        -DestinationPath $dst `
                        -StagedSha256 $stagedSha `
                        -TempPaths @($je['TempPaths']) `
                        -StagedVolumeSerial $je['StagedVolumeSerial'] `
                        -StagedFileIndexHigh $je['StagedFileIndexHigh'] `
                        -StagedFileIndexLow $je['StagedFileIndexLow']
                    if ($deletedNew) {
                        $script:RecoveryMutatedDestination = $true
                    }
                }
                foreach ($tp in @($je['TempPaths'])) {
                    if (-not [string]::IsNullOrWhiteSpace([string]$tp)) {
                        if (Test-IsReparsePoint -Path $tp) {
                            throw "Security boundary violation: recorded temp artifact became reparse point '$tp'"
                        }
                        if (Test-Path -LiteralPath $tp -PathType Leaf) {
                            Remove-Item -LiteralPath $tp -Force -ErrorAction Stop
                        }
                    }
                }
                $je['State'] = "rolled_back"
                $je['TempPaths'] = @()
                Write-InstallBackupJournalPayloadAtomic -JournalPath $journalPath -Entries $journalStateList -RecoveryState "in_progress" -ScmSnapshot $journalScmSnapshot
            } elseif ($st -eq "applied") {
                if ($hadExisting) {
                    if ([string]::IsNullOrWhiteSpace([string]$bak) -or (-not (Test-Path -LiteralPath $bak -PathType Leaf))) {
                        throw "Pre-existing file '$dst' cannot be recovered because recorded backup '$bak' is missing"
                    }
                    if (Test-IsReparsePoint -Path $bak) {
                        throw "Security boundary violation: recorded backup became reparse point '$bak'"
                    }
                    if ((Test-Path -LiteralPath $dst) -and (Test-IsReparsePoint -Path $dst)) {
                        throw "Security boundary violation: destination became reparse point '$dst'"
                    }
                    $restoreTmp = Join-Path (Split-Path -Parent $dst) (".rbk-" + [Guid]::NewGuid().ToString("N"))
                    $je['TempPaths'] = @($je['TempPaths']) + @($restoreTmp)
                    Write-InstallBackupJournalPayloadAtomic -JournalPath $journalPath -Entries $journalStateList -RecoveryState "in_progress" -ScmSnapshot $journalScmSnapshot
                    try {
                        [System.IO.File]::Copy($bak, $restoreTmp, $true)
                        Set-ExactProtectedFileAcl -Path $restoreTmp -AllowUsersReadExecute:$rx
                        $script:RecoveryMutatedDestination = $true
                        if (Test-Path -LiteralPath $dst) {
                            [System.IO.File]::Replace($restoreTmp, $dst, [System.Management.Automation.Language.NullString]::Value, $true)
                        } else {
                            [System.IO.File]::Move($restoreTmp, $dst)
                        }
                        Set-ExactProtectedFileAcl -Path $dst -AllowUsersReadExecute:$rx
                    } finally {
                        if (Test-Path -LiteralPath $restoreTmp) {
                            Remove-Item -LiteralPath $restoreTmp -Force -ErrorAction SilentlyContinue
                        }
                    }
                } else {
                    $deletedNew = Remove-VerifiedOwnedNewDestination `
                        -DestinationPath $dst `
                        -StagedSha256 $stagedSha `
                        -TempPaths @($je['TempPaths']) `
                        -StagedVolumeSerial $je['StagedVolumeSerial'] `
                        -StagedFileIndexHigh $je['StagedFileIndexHigh'] `
                        -StagedFileIndexLow $je['StagedFileIndexLow']
                    if ($deletedNew) {
                        $script:RecoveryMutatedDestination = $true
                    }
                }
                foreach ($tp in @($je['TempPaths'])) {
                    if (-not [string]::IsNullOrWhiteSpace([string]$tp)) {
                        if (Test-IsReparsePoint -Path $tp) {
                            throw "Security boundary violation: recorded temp artifact became reparse point '$tp'"
                        }
                        if (Test-Path -LiteralPath $tp -PathType Leaf) {
                            Remove-Item -LiteralPath $tp -Force -ErrorAction Stop
                        }
                    }
                }
                $je['State'] = "rolled_back"
                $je['TempPaths'] = @()
                Write-InstallBackupJournalPayloadAtomic -JournalPath $journalPath -Entries $journalStateList -RecoveryState "in_progress" -ScmSnapshot $journalScmSnapshot
            }
        }

        $hasAnyBak = $false
        foreach ($je in @($journalStateList)) {
            $bak = $je['Backup']
            if (-not [string]::IsNullOrWhiteSpace([string]$bak) -and (Test-Path -LiteralPath $bak -PathType Leaf)) {
                $hasAnyBak = $true
            }
            if (([string]$je['State']).ToLowerInvariant() -ne "committed") {
                $je['State'] = "rolled_back"
            }
            $je['TempPaths'] = @()
        }

        if ((-not $journalCleanupOnly) -and ($null -ne $journalScmSnapshot)) {
            $preScmRecState = if ($recStateIn -eq "rolling_back") { "rolling_back" } else { "in_progress" }
            Write-InstallBackupJournalPayloadAtomic -JournalPath $journalPath -Entries $journalStateList -RecoveryState $preScmRecState -ScmSnapshot $journalScmSnapshot
            $scmRecoveryEntered = $true
            $expectedSvcExe = Join-Path (Join-Path $StateDirPath "bin") "claude-guard-service.exe"
            Invoke-UnifiedScmRecovery `
                -SvcName $journalScmSnapshot.ServiceName `
                -Snapshot $journalScmSnapshot `
                -ScmReconfigured $true `
                -ServiceStopAttempted $true `
                -AllowRestartPrevious $true `
                -ExpectedServiceExePath $expectedSvcExe
        }

        if ($hasAnyBak -and (-not $journalCleanupOnly)) {
            # Persist post-restore state ONLY after both file restore and SCM recovery succeeded, before deleting `.bak-*`.
            Write-InstallBackupJournalPayloadAtomic -JournalPath $journalPath -Entries $journalStateList -RecoveryState "settled" -ScmSnapshot $journalScmSnapshot
        }
        if ($hasAnyBak) {
            foreach ($je in @($journalStateList)) {
                $bak = $je['Backup']
                if (-not [string]::IsNullOrWhiteSpace([string]$bak) -and (Test-Path -LiteralPath $bak -PathType Leaf)) {
                    if (Test-IsReparsePoint -Path $bak) {
                        throw "Security boundary violation: recorded backup became reparse point '$bak'"
                    }
                    Remove-Item -LiteralPath $bak -Force -ErrorAction Stop
                }
            }
        }
        if (Test-Path -LiteralPath $journalPath) {
            Remove-Item -LiteralPath $journalPath -Force -ErrorAction Stop
        }
        $script:RecoveryMutatedDestination = $false
        $script:RecoveryIncomplete = $false
    } catch {
        $recErr = $_
        if ($script:RecoveryMutatedDestination -or $priorRecoveryInFlight -or $scmRecoveryEntered) {
            $script:RecoveryIncomplete = $true
            try {
                Write-InstallBackupJournalPayloadAtomic -JournalPath $journalPath -Entries $journalStateList -RecoveryState "incomplete" -ScmSnapshot $journalScmSnapshot
            } catch {
                Write-Warning "Failed persisting incomplete recovery state to '$journalPath': $_"
            }
            throw "Prior install backup recovery stopped incomplete after mutating destination files or SCM (recovery_state=incomplete; refusing old service restart until recovery completes): $recErr"
        }
        $script:RecoveryIncomplete = $false
        throw $recErr
    }
}

function Publish-VerifiedFileAtomic {
    param(
        [Parameter(Mandatory = $true)][string]$SourcePath,
        [Parameter(Mandatory = $true)][string]$DestinationPath,
        [string]$BackupJournalPath = "",
        [switch]$AllowUsersReadExecute
    )
    if (-not (Test-Path Variable:script:PublishedRollbackLog) -or $null -eq $script:PublishedRollbackLog) {
        $script:PublishedRollbackLog = [System.Collections.ArrayList]::new()
    }
    $effectiveJournal = if (-not [string]::IsNullOrWhiteSpace($BackupJournalPath)) {
        $BackupJournalPath
    } elseif (Test-Path Variable:script:InstallBackupJournalPath) {
        [string]$script:InstallBackupJournalPath
    } else {
        ""
    }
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
    $hadExisting = (Test-Path -LiteralPath $DestinationPath)
    $stagedSha256 = Get-FileSha256Hex -Path $SourcePath
    # WAL phase 1 ("prepared"): persist journal entry + `.tmp-<GUID>` + staged SHA-256 BEFORE creating temp artifact or moving onto target.
    # Intentionally leaves volume/file-ID fields null here so any crash prior to Copy holds ZERO file-ID ownership evidence.
    $entry = @{
        Dest                = $DestinationPath
        Backup              = if ($hadExisting) { $bakPath } else { $null }
        TempPaths           = @($tmpPath)
        HadExisting         = $hadExisting
        State               = "prepared"
        StagedSha256        = $stagedSha256
        StagedVolumeSerial  = $null
        StagedFileIndexHigh = $null
        StagedFileIndexLow  = $null
        Rx                  = [bool]$AllowUsersReadExecute
        Restored            = $false
        MoveFailed          = $false
    }
    $script:PublishTerminalStatePersisted = $null
    [void]$script:PublishedRollbackLog.Add($entry)
    if (-not [string]::IsNullOrWhiteSpace($effectiveJournal)) {
        Save-InstallBackupJournalAtomic -JournalPath $effectiveJournal
    }
    $moveFailed = $false
    $moveOrReplaceSucceeded = $false
    $preMoveWalAttempted = $false
    try {
        [System.IO.File]::Copy($SourcePath, $tmpPath, $true)
        Set-ExactProtectedFileAcl -Path $tmpPath -AllowUsersReadExecute:$AllowUsersReadExecute
        $tmpIdentity = Get-FileIdentityAndSha256 -Path $tmpPath -ComputeSha256
        if ($tmpIdentity.Sha256Hex -ne $stagedSha256) {
            throw "Temp staged copy SHA-256 mismatch for '$DestinationPath': expected $stagedSha256, got $($tmpIdentity.Sha256Hex)"
        }
        $dstDirVolSerial = Get-DirectoryVolumeSerial -DirPath $dstDir
        if ($tmpIdentity.VolumeSerialNumber -ne $dstDirVolSerial) {
            throw "Security boundary violation: staged temp file '$tmpPath' (vol=0x$($tmpIdentity.VolumeSerialNumber.ToString('X8'))) is not on same volume as destination directory '$dstDir' (vol=0x$($dstDirVolSerial.ToString('X8')))"
        }
        $entry.StagedVolumeSerial = [uint32]$tmpIdentity.VolumeSerialNumber
        $entry.StagedFileIndexHigh = [uint32]$tmpIdentity.FileIndexHigh
        $entry.StagedFileIndexLow = [uint32]$tmpIdentity.FileIndexLow
        $preMoveWalAttempted = $true
        if (-not [string]::IsNullOrWhiteSpace($effectiveJournal)) {
            Save-InstallBackupJournalAtomic -JournalPath $effectiveJournal
        }
        if ($hadExisting) {
            try {
                [System.IO.File]::Replace($tmpPath, $DestinationPath, $bakPath, $true)
                $moveOrReplaceSucceeded = $true
            } catch {
                if (Test-Path -LiteralPath $bakPath -PathType Leaf) {
                    $entry.State = "applied"
                    if (-not [string]::IsNullOrWhiteSpace($effectiveJournal)) {
                        try { Save-InstallBackupJournalAtomic -JournalPath $effectiveJournal } catch { Write-Warning "Failed recording applied journal state for '$DestinationPath': $_" }
                    }
                }
                throw
            }
            # WAL phase 2 ("applied"): File.Replace committed on disk and materialized `.bak-<GUID>`.
            $entry.State = "applied"
            if (-not [string]::IsNullOrWhiteSpace($effectiveJournal)) {
                Save-InstallBackupJournalAtomic -JournalPath $effectiveJournal
            }
        } else {
            try {
                [System.IO.File]::Move($tmpPath, $DestinationPath)
                $moveOrReplaceSucceeded = $true
            } catch {
                # R11 P2: A failed Move NEVER proves ownership of a same-named destination (e.g. a competing writer created
                # it after the `$hadExisting` probe). Keep the entry `prepared`, keep the `.tmp-<GUID>` source as on-disk
                # evidence that this Move never happened, and flag the destination as foreign so rollback refuses deletion.
                $moveFailed = $true
                $entry.MoveFailed = $true
                throw "Atomic Move onto new destination '$DestinationPath' failed (entry kept 'prepared'; any same-named destination is foreign and will NOT be deleted): $_"
            }
            $movedIdentity = Get-FileIdentityAndSha256 -Path $DestinationPath
            if ($movedIdentity.VolumeSerialNumber -ne $entry.StagedVolumeSerial -or
                $movedIdentity.FileIndexHigh -ne $entry.StagedFileIndexHigh -or
                $movedIdentity.FileIndexLow -ne $entry.StagedFileIndexLow) {
                throw "Security boundary violation: moved destination '$DestinationPath' did not preserve staged same-volume file ID (expected vol=0x$($entry.StagedVolumeSerial.ToString('X8')) id=0x$($entry.StagedFileIndexHigh.ToString('X8'))_0x$($entry.StagedFileIndexLow.ToString('X8')), got vol=0x$($movedIdentity.VolumeSerialNumber.ToString('X8')) id=0x$($movedIdentity.FileIndexHigh.ToString('X8'))_0x$($movedIdentity.FileIndexLow.ToString('X8')))"
            }
            $entry.State = "applied"
            if (-not [string]::IsNullOrWhiteSpace($effectiveJournal)) {
                Save-InstallBackupJournalAtomic -JournalPath $effectiveJournal
            }
        }
        Set-ExactProtectedFileAcl -Path $DestinationPath -AllowUsersReadExecute:$AllowUsersReadExecute
    } finally {
        if ((-not $moveFailed) -and (-not $preMoveWalAttempted -or $moveOrReplaceSucceeded) -and (Test-Path -LiteralPath $tmpPath)) {
            try { Remove-Item -LiteralPath $tmpPath -Force -ErrorAction Stop } catch { Write-Warning "Temp publish file cleanup warning for '$tmpPath': $_" }
        }
    }
}

function Remove-VerifiedOwnedNewDestination {
    # R12 P2: Single-handle Win32 ownership check + deletion for HadExisting=false targets (in-process rollback and cross-process recovery).
    # Opens the target once via CreateFileW(FILE_READ_DATA|FILE_READ_ATTRIBUTES|FILE_WRITE_ATTRIBUTES|DELETE, FILE_SHARE_READ, FILE_FLAG_OPEN_REPARSE_POINT)
    # and on that SAME handle verifies regular disk file (non-dir/non-reparse), Move succeeded, staged `.tmp-<GUID>` consumed,
    # VolumeSerialNumber + FileIndexHigh/Low match WAL, and streaming SHA-256 == staged_sha256 before clearing ReadOnly (if set)
    # via FileBasicInfo and deleting via SetFileInformationByHandle(FileDispositionInfo) prior to closing the handle.
    param(
        [Parameter(Mandatory = $true)][string]$DestinationPath,
        [string]$StagedSha256 = "",
        [AllowEmptyCollection()][array]$TempPaths = @(),
        [bool]$MoveFailed = $false,
        $StagedVolumeSerial = $null,
        $StagedFileIndexHigh = $null,
        $StagedFileIndexLow = $null
    )
    Initialize-FileIdentityGuardType
    $parentDir = Split-Path -Parent $DestinationPath
    if (-not [string]::IsNullOrWhiteSpace($parentDir) -and (Test-IsReparsePoint -Path $parentDir)) {
        throw "Security boundary violation: parent directory of '$DestinationPath' is a reparse point ('$parentDir')"
    }
    $stagedTempCandidates = New-Object System.Collections.ArrayList
    foreach ($tp in @($TempPaths)) {
        if ([string]::IsNullOrWhiteSpace([string]$tp)) { continue }
        $tpStr = [string]$tp
        $tpLeaf = Split-Path -Leaf $tpStr
        if ($tpLeaf -cmatch '^\.tmp-[0-9a-f]{32}$') {
            if (Test-IsReparsePoint -Path $tpStr) {
                throw "Security boundary violation: recorded staged temp '$tpStr' became a reparse point"
            }
            [void]$stagedTempCandidates.Add($tpStr)
        }
    }
    $hasIdentity = ($null -ne $StagedVolumeSerial) -and ($null -ne $StagedFileIndexHigh) -and ($null -ne $StagedFileIndexLow)
    $volVal = if ($hasIdentity) { ConvertTo-OptionalUInt32 -Value $StagedVolumeSerial -FieldName "staged_volume_serial" } else { [uint32]0 }
    $idxHighVal = if ($hasIdentity) { ConvertTo-OptionalUInt32 -Value $StagedFileIndexHigh -FieldName "staged_file_index_high" } else { [uint32]0 }
    $idxLowVal = if ($hasIdentity) { ConvertTo-OptionalUInt32 -Value $StagedFileIndexLow -FieldName "staged_file_index_low" } else { [uint32]0 }
    $shaNormalized = if (-not [string]::IsNullOrWhiteSpace($StagedSha256)) { $StagedSha256.Trim().ToLowerInvariant() } else { "" }

    return [ClaudeGuardNative.FileIdentityGuard]::VerifyAndDeleteOwnedFile(
        $DestinationPath,
        $MoveFailed,
        [string[]]@($stagedTempCandidates.ToArray()),
        $hasIdentity,
        $volVal,
        $idxHighVal,
        $idxLowVal,
        $shaNormalized
    )
}

function Confirm-RollbackJournalNonTerminal {
    # R12 P1: Atomically persists and reads back a verified non-terminal journal state (`rolling_back` with pre-commit
    # entry states) BEFORE any target file, SCM, or backup is modified during rollback. Fail-closed on any write/ACL/readback failure.
    param([string]$BackupJournalPath = "")
    $hasEntries = (Test-Path Variable:script:PublishedRollbackLog) -and ($null -ne $script:PublishedRollbackLog) -and ($script:PublishedRollbackLog.Count -gt 0)
    $ownsJournal = (Test-Path Variable:script:CurrentRunModifiedBackupJournal) -and ([bool]$script:CurrentRunModifiedBackupJournal)
    $effectiveJournal = if (-not [string]::IsNullOrWhiteSpace($BackupJournalPath)) {
        $BackupJournalPath
    } elseif (Test-Path Variable:script:InstallBackupJournalPath) {
        [string]$script:InstallBackupJournalPath
    } else {
        ""
    }
    if ([string]::IsNullOrWhiteSpace($effectiveJournal)) {
        return
    }
    $journalExistsOnDisk = Test-Path -LiteralPath $effectiveJournal
    if (-not $ownsJournal -and -not ($hasEntries -and $journalExistsOnDisk)) {
        return
    }
    $effectiveScm = if ((Test-Path Variable:script:InstallScmSnapshot) -and ($null -ne $script:InstallScmSnapshot)) {
        $script:InstallScmSnapshot
    } else {
        $null
    }

    $snapshot = New-Object System.Collections.ArrayList
    if ($hasEntries) {
        foreach ($item in $script:PublishedRollbackLog) {
            $clone = @{}
            foreach ($k in @($item.Keys)) {
                $clone[$k] = $item[$k]
            }
            $stVal = if ($clone.ContainsKey('State') -and -not [string]::IsNullOrWhiteSpace([string]$clone['State'])) {
                ([string]$clone['State']).ToLowerInvariant()
            } else {
                "applied"
            }
            if ($stVal -eq "committed") {
                throw "Refusing rollback: rollback log entry '$($clone['Dest'])' already transitioned in-memory state to 'committed'"
            }
            $clone['State'] = $stVal
            [void]$snapshot.Add($clone)
        }
    }

    $script:PublishTerminalStatePersisted = $null
    if ($null -ne $effectiveScm) {
        Write-InstallBackupJournalPayloadAtomic -JournalPath $effectiveJournal -Entries @($snapshot) -RecoveryState "rolling_back" -MarkOwnedByCurrentRun -ScmSnapshot $effectiveScm
    } else {
        Write-InstallBackupJournalPayloadAtomic -JournalPath $effectiveJournal -Entries @($snapshot) -RecoveryState "rolling_back" -MarkOwnedByCurrentRun
    }

    if (-not (Test-Path -LiteralPath $effectiveJournal -PathType Leaf) -or (Test-IsReparsePoint -Path $effectiveJournal)) {
        throw "Non-terminal rollback journal '$effectiveJournal' missing or not a regular file after write"
    }
    Assert-PathDaclSafe -Path $effectiveJournal -TrustedOwners $AdminOwners -ForbiddenBitMask $LeafWriteMask64 -Label "rollback non-terminal journal"
    $onDisk = Get-Content -LiteralPath $effectiveJournal -Raw -Encoding UTF8 -ErrorAction Stop | ConvertFrom-Json
    if ($null -eq $onDisk) {
        throw "Non-terminal rollback journal '$effectiveJournal' read back null JSON"
    }
    $vProp = $onDisk.PSObject.Properties['v']
    $recProp = $onDisk.PSObject.Properties['recovery_state']
    $bProp = $onDisk.PSObject.Properties['backups']
    if ($null -eq $vProp -or ($vProp.Value -is [bool]) -or ([int]$vProp.Value -ne 1)) {
        throw "Non-terminal rollback journal '$effectiveJournal' read back invalid schema version"
    }
    $diskRecState = if ($null -ne $recProp -and -not [string]::IsNullOrWhiteSpace([string]$recProp.Value)) { ([string]$recProp.Value).ToLowerInvariant() } else { "" }
    if ($diskRecState -ne "rolling_back") {
        throw "Non-terminal rollback journal '$effectiveJournal' read-back mismatch: expected recovery_state='rolling_back', got '$diskRecState'"
    }
    if ($null -ne $effectiveScm) {
        Assert-JournalScmSnapshotMatchesExpected -OnDiskDoc $onDisk -ExpectedSnapshot $effectiveScm -Label "Non-terminal rollback journal '$effectiveJournal'"
    }
    if ($null -eq $bProp -or $null -eq $bProp.Value -or ($bProp.Value -is [string]) -or (-not ($bProp.Value -is [System.Collections.IEnumerable]))) {
        throw "Non-terminal rollback journal '$effectiveJournal' read back missing/invalid backups array"
    }
    $diskBackups = @($bProp.Value)
    if ($diskBackups.Count -ne $snapshot.Count) {
        throw "Non-terminal rollback journal '$effectiveJournal' entry count mismatch ($($diskBackups.Count)/$($snapshot.Count))"
    }
    for ($idx = 0; $idx -lt $snapshot.Count; $idx++) {
        $expectedItem = $snapshot[$idx]
        $db = $diskBackups[$idx]
        $dbDestProp = $db.PSObject.Properties['dest']
        $dbStateProp = $db.PSObject.Properties['state']
        $dbHadProp = $db.PSObject.Properties['had_existing']
        $dbDest = if ($null -ne $dbDestProp) { [string]$dbDestProp.Value } else { "" }
        $dbState = if ($null -ne $dbStateProp -and -not [string]::IsNullOrWhiteSpace([string]$dbStateProp.Value)) { ([string]$dbStateProp.Value).ToLowerInvariant() } else { "" }
        $dbHad = if ($null -ne $dbHadProp -and $null -ne $dbHadProp.Value) { [bool]$dbHadProp.Value } else { $true }
        $expDest = [System.IO.Path]::GetFullPath([string]$expectedItem['Dest']).TrimEnd('\')
        $actDest = if (-not [string]::IsNullOrWhiteSpace($dbDest)) { [System.IO.Path]::GetFullPath($dbDest).TrimEnd('\') } else { "" }
        if (-not [string]::Equals($actDest, $expDest, [System.StringComparison]::OrdinalIgnoreCase)) {
            throw "Non-terminal rollback journal '$effectiveJournal' entry #$idx dest mismatch (got '$actDest', expected '$expDest')"
        }
        if ($dbState -eq "committed" -or $dbState -ne ([string]$expectedItem['State']).ToLowerInvariant() -or $dbState -notin @("prepared", "applied", "rolled_back")) {
            throw "Non-terminal rollback journal '$effectiveJournal' entry '$expDest' read back state '$dbState' instead of expected non-committed '$($expectedItem['State'])'"
        }
        if ($dbHad -ne [bool]$expectedItem['HadExisting']) {
            throw "Non-terminal rollback journal '$effectiveJournal' entry '$expDest' had_existing mismatch"
        }
    }
}

function Invoke-PublishRollback {
    param(
        [string]$BackupJournalPath = "",
        [switch]$NonTerminalStateConfirmed
    )
    if (-not (Test-Path Variable:script:PublishedRollbackLog) -or $null -eq $script:PublishedRollbackLog) {
        return @()
    }
    if (-not $NonTerminalStateConfirmed) {
        Confirm-RollbackJournalNonTerminal -BackupJournalPath $BackupJournalPath
    }
    $effectiveJournal = if (-not [string]::IsNullOrWhiteSpace($BackupJournalPath)) {
        $BackupJournalPath
    } elseif (Test-Path Variable:script:InstallBackupJournalPath) {
        [string]$script:InstallBackupJournalPath
    } else {
        ""
    }
    $ownsJournal = (Test-Path Variable:script:CurrentRunModifiedBackupJournal) -and ([bool]$script:CurrentRunModifiedBackupJournal)
    $script:PublishTerminalStatePersisted = $null
    $rollbackFailures = [System.Collections.ArrayList]::new()
    for ($i = $script:PublishedRollbackLog.Count - 1; $i -ge 0; $i--) {
        $item = $script:PublishedRollbackLog[$i]
        $restoreTmp = $null
        try {
            $itemState = if ($item.ContainsKey('State') -and -not [string]::IsNullOrWhiteSpace([string]$item.State)) { ([string]$item.State).ToLowerInvariant() } else { "applied" }
            if ($itemState -eq "committed" -or $itemState -eq "rolled_back") {
                $item.Restored = $true
                continue
            }
            if ($item.HadExisting) {
                $bakPresent = ($null -ne $item.Backup) -and (Test-Path -LiteralPath $item.Backup -PathType Leaf)
                if ($itemState -eq "prepared" -and (-not $bakPresent)) {
                    if ((Test-Path -LiteralPath $item.Dest -PathType Leaf) -and (-not (Test-IsReparsePoint -Path $item.Dest))) {
                        # Replacement failed before File.Replace created `.bak-<GUID>`; original file is intact!
                        $item.State = "rolled_back"
                        $item.Restored = $true
                        if ($ownsJournal -and -not [string]::IsNullOrWhiteSpace($effectiveJournal)) {
                            Save-InstallBackupJournalAtomic -JournalPath $effectiveJournal -RecoveryState "rolling_back"
                        }
                        continue
                    }
                    throw "Prepared file '$($item.Dest)' cannot verify intact original target and backup '$($item.Backup)' is absent"
                }
                if (-not $bakPresent) {
                    throw "Pre-existing file '$($item.Dest)' cannot be rolled back because backup '$($item.Backup)' is missing (state='$itemState'); refusing to delete live file"
                }
                if (Test-IsReparsePoint -Path $item.Backup) {
                    throw "Backup file '$($item.Backup)' became a reparse point"
                }
                $dstDir = Split-Path -Parent $item.Dest
                if ((Test-Path -LiteralPath $item.Dest) -and (Test-IsReparsePoint -Path $item.Dest)) {
                    throw "Destination '$($item.Dest)' became a reparse point"
                }
                $restoreTmp = Join-Path $dstDir (".rbk-" + [Guid]::NewGuid().ToString("N"))
                [array]$existingTemps = @()
                if ($item.ContainsKey('TempPaths') -and $null -ne $item.TempPaths) {
                    $existingTemps = @($item.TempPaths)
                }
                $item.TempPaths = @($existingTemps) + @($restoreTmp)
                if ($ownsJournal -and -not [string]::IsNullOrWhiteSpace($effectiveJournal)) {
                    Save-InstallBackupJournalAtomic -JournalPath $effectiveJournal -RecoveryState "rolling_back"
                }
                [System.IO.File]::Copy($item.Backup, $restoreTmp, $true)
                Set-ExactProtectedFileAcl -Path $restoreTmp -AllowUsersReadExecute:($item.Rx)
                if (Test-Path -LiteralPath $item.Dest) {
                    [System.IO.File]::Replace($restoreTmp, $item.Dest, [System.Management.Automation.Language.NullString]::Value, $true)
                } else {
                    [System.IO.File]::Move($restoreTmp, $item.Dest)
                }
                Set-ExactProtectedFileAcl -Path $item.Dest -AllowUsersReadExecute:($item.Rx)
                $item.State = "rolled_back"
                $item.Restored = $true
                if ($ownsJournal -and -not [string]::IsNullOrWhiteSpace($effectiveJournal)) {
                    Save-InstallBackupJournalAtomic -JournalPath $effectiveJournal -RecoveryState "rolling_back"
                }
            } else {
                # R12 P2: For BOTH `prepared` and `applied` new files, verify & delete on ONE Win32 handle only when Move
                # succeeded, `.tmp-<GUID>` was consumed, VolumeSerialNumber+FileIndex match WAL, and SHA-256 == staged_sha256.
                $expectedSha = if ($item.ContainsKey('StagedSha256') -and $null -ne $item['StagedSha256']) { ([string]$item['StagedSha256']).ToLowerInvariant() } else { "" }
                [array]$itemTemps = @()
                if ($item.ContainsKey('TempPaths') -and $null -ne $item['TempPaths']) {
                    $itemTemps = @($item['TempPaths'])
                }
                $itemMoveFailed = $item.ContainsKey('MoveFailed') -and [bool]$item['MoveFailed']
                $itemVolSerial = if ($item.ContainsKey('StagedVolumeSerial')) { $item['StagedVolumeSerial'] } else { $null }
                $itemIdxHigh = if ($item.ContainsKey('StagedFileIndexHigh')) { $item['StagedFileIndexHigh'] } else { $null }
                $itemIdxLow = if ($item.ContainsKey('StagedFileIndexLow')) { $item['StagedFileIndexLow'] } else { $null }
                [void](Remove-VerifiedOwnedNewDestination `
                    -DestinationPath $item.Dest `
                    -StagedSha256 $expectedSha `
                    -TempPaths $itemTemps `
                    -MoveFailed $itemMoveFailed `
                    -StagedVolumeSerial $itemVolSerial `
                    -StagedFileIndexHigh $itemIdxHigh `
                    -StagedFileIndexLow $itemIdxLow)
                $item.State = "rolled_back"
                $item.Restored = $true
                if ($ownsJournal -and -not [string]::IsNullOrWhiteSpace($effectiveJournal)) {
                    Save-InstallBackupJournalAtomic -JournalPath $effectiveJournal -RecoveryState "rolling_back"
                }
            }
        } catch {
            $item.Restored = $false
            $diag = "Rollback failure restoring '$($item.Dest)' (HadExisting=$($item.HadExisting), State=$($item.State), Backup='$($item.Backup)'): $_"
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

function Save-PublishTerminalState {
    # R11 P1: Durable transaction commit point. Atomically persists every journal entry as `$TerminalState` with
    # recovery_state=settled, re-reads the journal from disk to CONFIRM the terminal state landed, and only then
    # flips the in-memory rollback log. Any failure throws (callers inside the install transaction MUST roll back);
    # the in-memory log keeps its pre-commit states so Invoke-PublishRollback can still restore every file.
    param(
        [string]$BackupJournalPath = "",
        [ValidateSet("committed", "rolled_back")][string]$TerminalState = "committed"
    )
    $hasEntries = (Test-Path Variable:script:PublishedRollbackLog) -and ($null -ne $script:PublishedRollbackLog) -and ($script:PublishedRollbackLog.Count -gt 0)
    $ownsJournal = (Test-Path Variable:script:CurrentRunModifiedBackupJournal) -and ([bool]$script:CurrentRunModifiedBackupJournal)
    if (-not $hasEntries -and (-not ($ownsJournal -and ($TerminalState -eq "committed")))) {
        $script:PublishTerminalStatePersisted = $TerminalState
        return
    }
    $effectiveJournal = if (-not [string]::IsNullOrWhiteSpace($BackupJournalPath)) {
        $BackupJournalPath
    } elseif (Test-Path Variable:script:InstallBackupJournalPath) {
        [string]$script:InstallBackupJournalPath
    } else {
        ""
    }
    $effectiveScm = if ((Test-Path Variable:script:InstallScmSnapshot) -and ($null -ne $script:InstallScmSnapshot)) {
        $script:InstallScmSnapshot
    } else {
        $null
    }
    if ($ownsJournal -and (-not [string]::IsNullOrWhiteSpace($effectiveJournal))) {
        $snapshot = New-Object System.Collections.ArrayList
        if ($hasEntries) {
            foreach ($item in $script:PublishedRollbackLog) {
                $clone = @{}
                foreach ($k in @($item.Keys)) { $clone[$k] = $item[$k] }
                $clone['State'] = $TerminalState
                [void]$snapshot.Add($clone)
            }
        }
        try {
            if ($null -ne $effectiveScm) {
                Write-InstallBackupJournalPayloadAtomic -JournalPath $effectiveJournal -Entries @($snapshot) -RecoveryState "settled" -MarkOwnedByCurrentRun -ScmSnapshot $effectiveScm
            } else {
                Write-InstallBackupJournalPayloadAtomic -JournalPath $effectiveJournal -Entries @($snapshot) -RecoveryState "settled" -MarkOwnedByCurrentRun
            }
            if (-not (Test-Path -LiteralPath $effectiveJournal -PathType Leaf) -or (Test-IsReparsePoint -Path $effectiveJournal)) {
                throw "journal '$effectiveJournal' missing or not a regular file after terminal write"
            }
            Assert-PathDaclSafe -Path $effectiveJournal -TrustedOwners $AdminOwners -ForbiddenBitMask $LeafWriteMask64 -Label "terminal backup journal"
            $onDisk = Get-Content -LiteralPath $effectiveJournal -Raw -Encoding UTF8 -ErrorAction Stop | ConvertFrom-Json
            $diskBackups = @($onDisk.backups)
            if ([string]$onDisk.recovery_state -ne "settled" -or $diskBackups.Count -ne $snapshot.Count) {
                throw "journal '$effectiveJournal' read-back mismatch (recovery_state='$($onDisk.recovery_state)', entries=$($diskBackups.Count)/$($snapshot.Count))"
            }
            if ($null -ne $effectiveScm) {
                Assert-JournalScmSnapshotMatchesExpected -OnDiskDoc $onDisk -ExpectedSnapshot $effectiveScm -Label "terminal backup journal '$effectiveJournal'"
            }
            foreach ($db in $diskBackups) {
                if (([string]$db.state).ToLowerInvariant() -ne $TerminalState) {
                    throw "journal '$effectiveJournal' entry '$($db.dest)' read back state '$($db.state)' instead of '$TerminalState'"
                }
            }
        } catch {
            throw "Failed durably persisting '$TerminalState'/settled terminal state to install backup journal; transaction NOT committed: $_"
        }
    }
    if ($hasEntries) {
        foreach ($item in $script:PublishedRollbackLog) {
            $item.State = $TerminalState
        }
    }
    $script:PublishTerminalStatePersisted = $TerminalState
}

function Clear-PublishBackups {
    param(
        [string]$BackupJournalPath = "",
        [ValidateSet("committed", "rolled_back")][string]$TerminalState = "committed"
    )
    $effectiveJournal = if (-not [string]::IsNullOrWhiteSpace($BackupJournalPath)) {
        $BackupJournalPath
    } elseif (Test-Path Variable:script:InstallBackupJournalPath) {
        [string]$script:InstallBackupJournalPath
    } else {
        ""
    }
    # Window 1 / R11 P1: Backups/temps/journal are deleted ONLY after the terminal state is durably confirmed on disk.
    # Inside the install transaction the commit is persisted by Save-PublishTerminalState; here it is skipped when
    # already persisted, otherwise persisted now (a failure throws BEFORE any `.bak-*` is touched).
    $alreadyPersisted = (Test-Path Variable:script:PublishTerminalStatePersisted) -and ([string]$script:PublishTerminalStatePersisted -eq $TerminalState)
    if ($alreadyPersisted -and (Test-Path Variable:script:PublishedRollbackLog) -and ($null -ne $script:PublishedRollbackLog)) {
        foreach ($item in $script:PublishedRollbackLog) {
            if (([string]$item.State).ToLowerInvariant() -ne $TerminalState) { $alreadyPersisted = $false }
        }
    }
    if (-not $alreadyPersisted) {
        Save-PublishTerminalState -BackupJournalPath $effectiveJournal -TerminalState $TerminalState
    }
    $ownsJournal = (Test-Path Variable:script:CurrentRunModifiedBackupJournal) -and ([bool]$script:CurrentRunModifiedBackupJournal)
    $removedAllTrackedBackups = $true
    if (Test-Path Variable:script:PublishedRollbackLog) {
        foreach ($item in $script:PublishedRollbackLog) {
            if ($item.ContainsKey('TempPaths') -and $null -ne $item.TempPaths) {
                foreach ($tp in @($item.TempPaths)) {
                    if (-not [string]::IsNullOrWhiteSpace([string]$tp) -and (Test-Path -LiteralPath $tp -PathType Leaf)) {
                        Remove-Item -LiteralPath $tp -Force -ErrorAction Stop
                    }
                    if (-not [string]::IsNullOrWhiteSpace([string]$tp) -and (Test-Path -LiteralPath $tp)) {
                        $removedAllTrackedBackups = $false
                    }
                }
            }
            if ($null -ne $item.Backup -and (Test-Path -LiteralPath $item.Backup -PathType Leaf)) {
                Remove-Item -LiteralPath $item.Backup -Force -ErrorAction Stop
            }
            if ($null -ne $item.Backup -and (Test-Path -LiteralPath $item.Backup)) {
                $removedAllTrackedBackups = $false
            }
        }
    }
    # Remove the trusted backup journal ONLY if this transaction actually created/updated it AND all tracked backups were removed!
    if ($ownsJournal -and $removedAllTrackedBackups -and (-not [string]::IsNullOrWhiteSpace($effectiveJournal)) -and (Test-Path -LiteralPath $effectiveJournal)) {
        Remove-Item -LiteralPath $effectiveJournal -Force -ErrorAction Stop
        $script:CurrentRunModifiedBackupJournal = $false
    }
}

function Invoke-InstallFailureRollback {
    param(
        [Parameter(Mandatory = $true)]$InstallError,
        [Parameter(Mandatory = $true)][string]$SvcName,
        [Parameter(Mandatory = $true)][string[]]$TargetExePaths,
        [Parameter(Mandatory = $true)]$PreviousScmSnapshot,
        [bool]$ServiceStopAttempted = $false,
        [bool]$FilesPublished = $false,
        [bool]$ScmReconfigured = $false,
        [bool]$RecoveryIncomplete = $false,
        [string]$BackupJournalPath = "",
        [string]$PreserveDirsNote = ""
    )
    $stopNewError = $null
    $scmRollbackError = $null
    $fileRollbackFailures = @()
    $isRecoveryIncomplete = $RecoveryIncomplete -or ((Test-Path Variable:script:RecoveryIncomplete) -and ([bool]$script:RecoveryIncomplete))
    $normPrevSnap = ConvertTo-NormalizedScmSnapshot -Snapshot $PreviousScmSnapshot -DefaultServiceName $SvcName

    # R12 P1: Atomically persist and read back a verified non-terminal journal state (`rolling_back` with pre-commit
    # entry states) BEFORE stopping/reconfiguring SCM or modifying/deleting ANY target file or backup. Fail closed on error.
    try {
        Confirm-RollbackJournalNonTerminal -BackupJournalPath $BackupJournalPath
    } catch {
        throw "Rollback aborted (fail-closed) before touching files, SCM, or backups because non-terminal journal state could not be confirmed on disk: $_ (original install error: $InstallError)"
    }
    $ownsJournal = (Test-Path Variable:script:CurrentRunModifiedBackupJournal) -and ([bool]$script:CurrentRunModifiedBackupJournal)

    if ($FilesPublished -or $ScmReconfigured) {
        try {
            [void](Stop-ExistingServiceAndConfirmExit -Name $SvcName)
            Stop-ExactTargetProcesses -TargetExePaths $TargetExePaths
        } catch {
            $stopNewError = $_
        }

        if ($null -eq $stopNewError -and $FilesPublished) {
            $fileRollbackFailures = @(Invoke-PublishRollback -BackupJournalPath $BackupJournalPath -NonTerminalStateConfirmed)
        } elseif ($null -ne $stopNewError -and $FilesPublished) {
            $fileRollbackFailures = @("Skipped file rollback because stopping newly started service/processes failed: $stopNewError")
        }

        if ($null -eq $stopNewError -and ($fileRollbackFailures.Count -eq 0) -and (-not $isRecoveryIncomplete)) {
            $expectedSvcExe = ""
            foreach ($tp in @($TargetExePaths)) {
                if (-not [string]::IsNullOrWhiteSpace([string]$tp) -and ((Split-Path -Leaf ([string]$tp)) -ieq "claude-guard-service.exe")) {
                    $expectedSvcExe = [string]$tp
                    break
                }
            }
            try {
                Invoke-UnifiedScmRecovery `
                    -SvcName $SvcName `
                    -Snapshot $normPrevSnap `
                    -ScmReconfigured $ScmReconfigured `
                    -ServiceStopAttempted $ServiceStopAttempted `
                    -AllowRestartPrevious $true `
                    -ExpectedServiceExePath $expectedSvcExe
            } catch {
                $scmRollbackError = $_
            }
        }
    } elseif ($ServiceStopAttempted -and $normPrevSnap.Exists -and $normPrevSnap.WasRunning) {
        if ($isRecoveryIncomplete) {
            $scmRollbackError = "Refusing to restart pre-upgrade service '$SvcName' because prior install backup recovery stopped incomplete (file/SCM version consistency unverified)"
        } else {
            try {
                Invoke-UnifiedScmRecovery `
                    -SvcName $SvcName `
                    -Snapshot $normPrevSnap `
                    -ScmReconfigured $false `
                    -ServiceStopAttempted $true `
                    -AllowRestartPrevious $true
            } catch {
                $scmRollbackError = "Failed restarting untouched pre-upgrade service after early failure: $_"
            }
        }
    }

    if ($ownsJournal) {
        if ($null -eq $stopNewError -and $null -eq $scmRollbackError -and $fileRollbackFailures.Count -eq 0 -and (-not $isRecoveryIncomplete)) {
            try {
                Clear-PublishBackups -BackupJournalPath $BackupJournalPath -TerminalState "rolled_back"
            } catch {
                Write-Warning "Post-rollback backup cleanup warning: $_"
            }
        } elseif (-not [string]::IsNullOrWhiteSpace($PreserveDirsNote)) {
            Write-Warning "Preserving publish backups under $PreserveDirsNote because rollback was incomplete."
        }
    }

    if ($null -ne $stopNewError -or $null -ne $scmRollbackError -or $fileRollbackFailures.Count -gt 0) {
        $details = @("Install failed: $InstallError")
        if ($null -ne $stopNewError) { $details += "Stopping new service failed: $stopNewError" }
        if ($null -ne $scmRollbackError) { $details += "SCM rollback/recovery failed: $scmRollbackError" }
        if ($fileRollbackFailures.Count -gt 0) { $details += ("File rollback failures (backups preserved): " + ($fileRollbackFailures -join " | ")) }
        throw ($details -join "; ")
    }
    throw $InstallError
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
    $global:LASTEXITCODE = 0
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

function Get-ScmRegistryConfiguration {
    param(
        [Parameter(Mandatory = $true)][string]$Name,
        [Microsoft.Win32.RegistryKey]$RegistryRoot = [Microsoft.Win32.Registry]::LocalMachine,
        [string]$SubKeyPath = "SYSTEM\CurrentControlSet\Services\$Name"
    )
    $key = $RegistryRoot.OpenSubKey($SubKeyPath, $false)
    if ($null -eq $key) {
        throw "SCM registry configuration missing for '$Name' at '$SubKeyPath'"
    }
    try {
        $imagePath = $key.GetValue("ImagePath", $null, [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
        $imagePathKind = $null
        if ($null -ne $imagePath) {
            $imagePathKind = $key.GetValueKind("ImagePath")
            if ($imagePathKind -notin @([Microsoft.Win32.RegistryValueKind]::String, [Microsoft.Win32.RegistryValueKind]::ExpandString) -or
                $imagePath -isnot [string]) {
                throw "SCM registry ImagePath for '$Name' must be a string"
            }
        }
        return @{
            ImagePath                        = $imagePath
            ImagePathValueKind               = $imagePathKind
            Start                            = $key.GetValue("Start")
            ObjectName                       = $key.GetValue("ObjectName")
            Description                      = $key.GetValue("Description")
            FailureActions                   = $key.GetValue("FailureActions")
            FailureActionsOnNonCrashFailures = $key.GetValue("FailureActionsOnNonCrashFailures")
        }
    } finally {
        $key.Dispose()
    }
}

function Get-ScmBinaryPathNameFromQc {
    param([Parameter(Mandatory = $true)][string]$Name)
    $lines = @(& sc.exe qc $Name)
    $rc = $LASTEXITCODE
    $global:LASTEXITCODE = 0
    $fields = @($lines | Select-String -Pattern '^\s*BINARY_PATH_NAME\s*:\s*(.+)$')
    if ($rc -ne 0 -or $fields.Count -ne 1) {
        throw "Unable to read an unambiguous BINARY_PATH_NAME for '$Name' via sc.exe qc (exit $rc; fail-closed)"
    }
    return $fields[0].Matches[0].Groups[1].Value
}

function Snapshot-ExistingScmServiceState {
    param([Parameter(Mandatory = $true)][string]$Name)
    $exists = Assert-ScmServiceNotMarkedForDeletion -Name $Name
    if (-not $exists) {
        return @{
            Exists            = $false
            ServiceName       = $Name
            WasRunning        = $false
            ImagePath         = $null
            BinaryPathName    = $null
            StartValue        = $null
            StartType         = $null
            ObjectName        = $null
            DisplayName       = $null
            HasDescription    = $false
            Description       = $null
            FailureActions    = $null
            FailureActionsB64 = $null
            FailureFlag       = $null
            Sddl              = $null
        }
    }
    $cim = Get-CimInstance Win32_Service -Filter "Name='$Name'" -ErrorAction Stop
    if ($null -eq $cim) {
        throw "SCM reported '$Name' present but Win32_Service query returned null"
    }
    $regProps = Get-ScmRegistryConfiguration -Name $Name
    $imgPath = if ($null -ne $regProps.ImagePath) { $regProps.ImagePath } else { Get-ScmBinaryPathNameFromQc -Name $Name }
    $startVal = if ($null -ne $regProps.Start) { [int]$regProps.Start } else { 2 }
    $startType = ConvertTo-ScmStartTypeFromValue -StartValue $startVal
    $objName = if (-not [string]::IsNullOrWhiteSpace([string]$regProps.ObjectName)) { [string]$regProps.ObjectName } elseif (-not [string]::IsNullOrWhiteSpace([string]$cim.StartName)) { [string]$cim.StartName } else { "LocalSystem" }
    $hasDescProp = ($null -ne $regProps.Description)
    $descVal = if ($hasDescProp) {
        if ($null -ne $cim.Description) { [string]$cim.Description } elseif ($null -ne $regProps.Description) { [string]$regProps.Description } else { "" }
    } else {
        $null
    }
    [byte[]]$failureActions = $regProps.FailureActions
    $failureActionsB64 = if ($null -ne $failureActions -and $failureActions.Length -gt 0) { [Convert]::ToBase64String($failureActions) } else { $null }
    if ($null -eq $failureActionsB64) { $failureActions = $null }
    $failureFlag = if ($null -ne $regProps.FailureActionsOnNonCrashFailures) { [int]$regProps.FailureActionsOnNonCrashFailures } else { $null }
    $wasRunning = ($cim.State -eq "Running" -or $cim.State -eq "Start Pending")
    return @{
        Exists            = $true
        ServiceName       = $Name
        WasRunning        = $wasRunning
        ImagePath         = $imgPath
        ImagePathValueKind = $regProps.ImagePathValueKind
        BinaryPathName    = $imgPath
        StartValue        = $startVal
        StartType         = $startType
        ObjectName        = $objName
        DisplayName       = [string]$cim.DisplayName
        HasDescription    = $hasDescProp
        Description       = $descVal
        FailureActions    = $failureActions
        FailureActionsB64 = $failureActionsB64
        FailureFlag       = $failureFlag
        Sddl              = $null
    }
}

function Restore-PreviousScmServiceState {
    param(
        [Parameter(Mandatory = $true)][string]$Name,
        [Parameter(Mandatory = $true)]$Snapshot,
        [switch]$AllowRestartPrevious
    )
    $normSnap = ConvertTo-NormalizedScmSnapshot -Snapshot $Snapshot -DefaultServiceName $Name
    if (-not $normSnap.Exists) {
        & sc.exe qc $Name | Out-Null
        $qcRc = $LASTEXITCODE
        $global:LASTEXITCODE = 0
        if ($qcRc -eq 0) {
            [void](Stop-ExistingServiceAndConfirmExit -Name $Name)
            & sc.exe delete $Name | Out-Null
            $delRc = $LASTEXITCODE
            $global:LASTEXITCODE = 0
            if ($delRc -ne 0 -and $delRc -ne 1060) {
                throw "SCM rollback failed deleting newly created '$Name' (exit $delRc)"
            }
            $delDeadline = (Get-Date).AddSeconds(10)
            $confirmed = $false
            while ((Get-Date) -lt $delDeadline) {
                & sc.exe qc $Name | Out-Null
                $pollRc = $LASTEXITCODE
                $global:LASTEXITCODE = 0
                if ($pollRc -eq 1060) { $confirmed = $true; break }
                Start-Sleep -Milliseconds 250
            }
            if (-not $confirmed) {
                throw "SCM rollback could not confirm deletion of '$Name' (1060 not observed)"
            }
        } elseif ($qcRc -eq 1072) {
            throw "SCM rollback failed: service '$Name' is marked for deletion (1072)"
        } elseif ($qcRc -ne 1060) {
            throw "SCM rollback failed querying '$Name' (exit $qcRc)"
        }
        return
    }

    $existsNow = Assert-ScmServiceNotMarkedForDeletion -Name $Name
    if (-not $existsNow) {
        throw "SCM rollback failed: pre-existing service '$Name' is missing from SCM (1060)"
    }
    $curCim = Get-CimInstance Win32_Service -Filter "Name='$Name'" -ErrorAction Stop
    if ($null -eq $curCim) {
        throw "SCM rollback failed: Win32_Service query returned null for '$Name'"
    }
    $regPath = "HKLM:\SYSTEM\CurrentControlSet\Services\$Name"
    $curReg = Get-ScmRegistryConfiguration -Name $Name
    $curImg = if ($null -ne $curReg.ImagePath) { $curReg.ImagePath } else { Get-ScmBinaryPathNameFromQc -Name $Name }
    $curStart = if ($null -ne $curReg.Start) { [int]$curReg.Start } else { -1 }
    $curObj = if (-not [string]::IsNullOrWhiteSpace([string]$curReg.ObjectName)) { [string]$curReg.ObjectName } else { [string]$curCim.StartName }
    $curDisp = [string]$curCim.DisplayName
    $curHasDesc = ($null -ne $curReg.Description)
    $curDesc = if ($curHasDesc) {
        if ($null -ne $curCim.Description) { [string]$curCim.Description } elseif ($null -ne $curReg.Description) { [string]$curReg.Description } else { "" }
    } else {
        ""
    }
    [byte[]]$curFailBytes = $curReg.FailureActions
    $curFailFlag = if ($null -ne $curReg.FailureActionsOnNonCrashFailures) { [int]$curReg.FailureActionsOnNonCrashFailures } else { $null }

    $targetImg = [string]$normSnap.ImagePath
    $targetStart = if ($null -ne $normSnap.StartValue) { [int]$normSnap.StartValue } else { 2 }
    $targetObj = if ([string]::IsNullOrWhiteSpace($normSnap.ObjectName)) { "LocalSystem" } else { [string]$normSnap.ObjectName }
    $targetDisp = [string]$normSnap.DisplayName
    $targetHasDesc = [bool]$normSnap.HasDescription
    $targetDesc = if ($targetHasDesc -and $null -ne $normSnap.Description) { [string]$normSnap.Description } else { "" }
    [byte[]]$targetFailBytes = $normSnap.FailureActions
    $targetFailFlag = $normSnap.FailureFlag

    $failBytesEqual = $false
    if ($null -eq $curFailBytes -and $null -eq $targetFailBytes) {
        $failBytesEqual = $true
    } elseif ($null -ne $curFailBytes -and $null -ne $targetFailBytes -and $curFailBytes.Length -eq $targetFailBytes.Length) {
        $failBytesEqual = $true
        for ($bi = 0; $bi -lt $curFailBytes.Length; $bi++) {
            if ($curFailBytes[$bi] -ne $targetFailBytes[$bi]) { $failBytesEqual = $false; break }
        }
    }
    $descMatches = if ($targetHasDesc -and -not [string]::IsNullOrWhiteSpace($targetDesc)) {
        $curHasDesc -and ($curDesc -eq $targetDesc)
    } else {
        (-not $curHasDesc) -or [string]::IsNullOrWhiteSpace($curDesc)
    }
    $configAlreadyMatches = [string]::Equals($curImg, $targetImg, [System.StringComparison]::Ordinal) -and
        ($curStart -eq $targetStart) -and
        [string]::Equals($curObj, $targetObj, [System.StringComparison]::OrdinalIgnoreCase) -and
        ($curDisp -eq $targetDisp) -and
        $descMatches -and
        $failBytesEqual -and
        (Test-NullableIntsEqualExact $curFailFlag $targetFailFlag)

    if (-not $configAlreadyMatches) {
        if ($curCim.State -ne "Stopped") {
            [void](Stop-ExistingServiceAndConfirmExit -Name $Name)
        }
        $startMode = if (-not [string]::IsNullOrWhiteSpace($normSnap.StartType)) {
            [string]$normSnap.StartType
        } else {
            ConvertTo-ScmStartTypeFromValue -StartValue $targetStart
        }
        & sc.exe config $Name start= $startMode obj= $targetObj DisplayName= $targetDisp | Out-Null
        $cfgRc = $LASTEXITCODE
        $global:LASTEXITCODE = 0
        if ($cfgRc -ne 0) {
            throw "SCM rollback failed restoring config for '$Name' (exit $cfgRc)"
        }
        Set-ItemProperty -LiteralPath $regPath -Name "ImagePath" -Value $targetImg -ErrorAction Stop
        if ($targetHasDesc -and -not [string]::IsNullOrWhiteSpace($targetDesc)) {
            & sc.exe description $Name $targetDesc | Out-Null
            $descRc = $LASTEXITCODE
            $global:LASTEXITCODE = 0
            if ($descRc -ne 0) {
                throw "SCM rollback failed restoring description for '$Name' (exit $descRc)"
            }
        } else {
            $curRegAfter = Get-ScmRegistryConfiguration -Name $Name
            if ($null -ne $curRegAfter.Description) {
                Remove-ItemProperty -LiteralPath $regPath -Name "Description" -ErrorAction Stop
            }
        }

        if ($null -ne $targetFailBytes) {
            Set-ItemProperty -LiteralPath $regPath -Name "FailureActions" -Value ([byte[]]$targetFailBytes) -ErrorAction Stop
        } else {
            & sc.exe failure $Name reset= 0 actions= "" | Out-Null
            $faRc = $LASTEXITCODE
            $global:LASTEXITCODE = 0
            if ($faRc -ne 0) {
                throw "SCM rollback failed clearing FailureActions for '$Name' (exit $faRc)"
            }
            $curRegAfter = Get-ScmRegistryConfiguration -Name $Name
            if ($null -ne $curRegAfter.FailureActions) {
                Remove-ItemProperty -LiteralPath $regPath -Name "FailureActions" -ErrorAction Stop
            }
        }

        if ($null -ne $targetFailFlag) {
            Set-ItemProperty -LiteralPath $regPath -Name "FailureActionsOnNonCrashFailures" -Value ([int]$targetFailFlag) -ErrorAction Stop
        } else {
            & sc.exe failureflag $Name 0 | Out-Null
            $ffRc = $LASTEXITCODE
            $global:LASTEXITCODE = 0
            if ($ffRc -ne 0) {
                throw "SCM rollback failed clearing FailureActionsOnNonCrashFailures for '$Name' (exit $ffRc)"
            }
            $curRegAfter = Get-ScmRegistryConfiguration -Name $Name
            if ($null -ne $curRegAfter.FailureActionsOnNonCrashFailures) {
                Remove-ItemProperty -LiteralPath $regPath -Name "FailureActionsOnNonCrashFailures" -ErrorAction Stop
            }
        }
    }

    $postReg = Get-ScmRegistryConfiguration -Name $Name
    $postImg = [string]$postReg.ImagePath
    if ((Test-Path Variable:script:RecoveryExpectedServiceExePath) -and (-not [string]::IsNullOrWhiteSpace([string]$script:RecoveryExpectedServiceExePath))) {
        $restoredSnapshot = @{ Exists = $true; ImagePath = $postImg; ImagePathValueKind = $postReg.ImagePathValueKind }
        Assert-ExistingServiceBoundToRequestedStateDir -ScmSnapshot $restoredSnapshot -RequestedServiceExePath $script:RecoveryExpectedServiceExePath -Label $Name
    }
    if (-not [string]::Equals($postImg, $targetImg, [System.StringComparison]::Ordinal)) {
        throw "SCM rollback verification failed: restored ImagePath '$postImg' != expected '$targetImg'"
    }
    $postStart = if ($null -ne $postReg.Start) { [int]$postReg.Start } else { -1 }
    if ($postStart -ne $targetStart) {
        throw "SCM rollback verification failed: restored Start=$postStart != expected Start=$targetStart"
    }
    $postExe = ConvertTo-CanonicalServiceExecutablePath -Path (Get-WindowsServiceExecutablePath -PathName $postImg)
    if ([string]::IsNullOrWhiteSpace($postExe) -or (Test-IsReparsePoint -Path $postExe) -or (-not (Test-Path -LiteralPath $postExe -PathType Leaf))) {
        throw "SCM rollback verification failed: restored service ImagePath executable '$postExe' is missing or invalid on disk"
    }

    if ($AllowRestartPrevious -and $normSnap.WasRunning) {
        Restart-ServiceAndConfirmRunning -Name $Name
    } else {
        $postCim = Get-CimInstance Win32_Service -Filter "Name='$Name'" -ErrorAction Stop
        if ($null -eq $postCim) {
            throw "SCM rollback verification failed: Win32_Service returned null for '$Name'"
        }
        if ($postCim.State -ne "Stopped") {
            [void](Stop-ExistingServiceAndConfirmExit -Name $Name)
        }
    }
}

function Invoke-UnifiedScmRecovery {
    param(
        [Parameter(Mandatory = $true)][string]$SvcName,
        [Parameter(Mandatory = $true)]$Snapshot,
        [bool]$ScmReconfigured = $true,
        [bool]$ServiceStopAttempted = $false,
        [bool]$AllowRestartPrevious = $true,
        [string]$ExpectedServiceExePath = ""
    )
    $normSnap = ConvertTo-NormalizedScmSnapshot -Snapshot $Snapshot -DefaultServiceName $SvcName
    if ($ScmReconfigured) {
        $script:RecoveryExpectedServiceExePath = if (-not [string]::IsNullOrWhiteSpace($ExpectedServiceExePath)) { $ExpectedServiceExePath } else { "" }
        try {
            Restore-PreviousScmServiceState -Name $SvcName -Snapshot $normSnap -AllowRestartPrevious:$AllowRestartPrevious
        } finally {
            $script:RecoveryExpectedServiceExePath = ""
        }
    } elseif ($ServiceStopAttempted -and $AllowRestartPrevious -and $normSnap.Exists -and $normSnap.WasRunning) {
        Restart-ServiceAndConfirmRunning -Name $SvcName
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
        $startRc = $LASTEXITCODE
        $global:LASTEXITCODE = 0
        if ($startRc -ne 0) {
            throw "Failed restarting pre-upgrade '$Name' (sc.exe start exit $startRc)"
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
            $stopRc = $LASTEXITCODE
            $global:LASTEXITCODE = 0
            if ($stopRc -ne 0 -and $stopRc -ne 1062) {
                throw "sc.exe stop $Name failed with exit code $stopRc"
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
$script:PublishedRollbackLog = [System.Collections.ArrayList]::new()
$script:InstallBackupJournalPath = Join-Path $DataDir "install-backups.json"
$script:CurrentRunModifiedBackupJournal = $false
$script:PublishTerminalStatePersisted = $null
$script:RecoveryMutatedDestination = $false
$script:RecoveryIncomplete = $false
$script:InstallScmSnapshot = $null
$script:RecoveryExpectedServiceExePath = ""

# R4-P1-02 & R5-P1-02: Capture complete pre-upgrade SCM snapshot BEFORE entering transaction try/catch!
$previousScmSnapshot = Snapshot-ExistingScmServiceState -Name $ServiceName
$serviceAlreadyExists = [bool]$previousScmSnapshot.Exists

# R14 P2: Read-only cross-root guard OUTSIDE (before) the transaction: an already-registered service must be bound to THIS
# -StateDir's bin\claude-guard-service.exe. A cross-root -StateDir change (old service under root A, request for root B)
# fails closed here, before ANY service stop, SCM mutation, or file/journal write under A or B.
Assert-ExistingServiceBoundToRequestedStateDir -ScmSnapshot $previousScmSnapshot -RequestedServiceExePath $ServiceExe -Label $ServiceName

$ServiceStopAttempted = $false
$FilesPublished = $false
$ScmReconfigured = $false

# 4. Unified transactional installation (covering old service stop, target process stop, directory/file ACL hardening,
#    interrupted-backup recovery, atomic file replacement, SCM reconfiguration, and service start) with stage-aware rollback.
try {
    $priorJournalCheck = Get-TrustedRecordedBackupEntries -RootDir $StateDir -InstallDirPath $InstallDir
    if ($null -eq $priorJournalCheck -or (-not $priorJournalCheck.Valid)) {
        throw "Security boundary violation: unreadable or untrusted install backup journal at '$($script:InstallBackupJournalPath)'"
    }
    # R14 P1: Classify the on-disk journal read-only BEFORE any service stop.
    $priorJournalDisposition = Get-InstallJournalRecoveryDisposition -JournalCheck $priorJournalCheck

    if ($priorJournalCheck.Exists) {
        if ($priorJournalDisposition -eq "Recover") {
            # Uncommitted / interrupted-rollback journal: destination files and/or SCM must be rolled back, so stop the
            # service and target processes BEFORE recovery touches them.
            if ($serviceAlreadyExists) {
                $ServiceStopAttempted = $true
                [void](Stop-ExistingServiceAndConfirmExit -Name $ServiceName)
            }
            Stop-ExactTargetProcesses -TargetExePaths @($ServiceExe, $MihomoExe, $PeerExePath)
        }
        # R14 P1: A `committed`/`settled` (CleanupOnly) journal only prunes leftover backups/temps and the journal. The running
        # service is NOT stopped before that cleanup, so the new transaction below samples its TRUE pre-stop WasRunning/SCM state.

        Ensure-HardenedDirectory -Path $StateDir -Mode "StateRoot"
        Write-ProductRootMarkerAtomic -StateDir $StateDir
        [void](Assert-ProductDirectoryIdentity -TargetPath $StateDir -OfficialDefaultPath (Join-Path $env:ProgramData "ClaudeGuard") -Label "StateDir" -RequireExistingOwnershipProof)
        Ensure-HardenedDirectory -Path $BinDir -Mode "UsersRx"
        Ensure-HardenedDirectory -Path $DataDir -Mode "AdminOnly"
        Ensure-HardenedDirectory -Path $LogsDir -Mode "AdminOnly"
        Ensure-HardenedDirectory -Path $ScriptsDir -Mode "AdminOnly"
        Ensure-HardenedDirectory -Path $InstallDir -Mode "UsersRx"

        # Reclaim/recover any interrupted prior transaction (files + prior SCM state), or only prune leftovers of a
        # committed/settled one, before re-snapshotting.
        Recover-InterruptedInstallBackups -StateDirPath $StateDir -InstallDirPath $InstallDir

        $previousScmSnapshot = Snapshot-ExistingScmServiceState -Name $ServiceName
        $serviceAlreadyExists = [bool]$previousScmSnapshot.Exists
        $ServiceStopAttempted = $false
        Assert-ExistingServiceBoundToRequestedStateDir -ScmSnapshot $previousScmSnapshot -RequestedServiceExePath $ServiceExe -Label $ServiceName
        $script:InstallScmSnapshot = $previousScmSnapshot
        Save-InstallScmSnapshotAtomic -JournalPath $script:InstallBackupJournalPath -ScmSnapshot $previousScmSnapshot -RecoveryState "in_progress"

        if ($serviceAlreadyExists) {
            $ServiceStopAttempted = $true
            [void](Stop-ExistingServiceAndConfirmExit -Name $ServiceName)
        }
        Stop-ExactTargetProcesses -TargetExePaths @($ServiceExe, $MihomoExe, $PeerExePath)
    } else {
        Ensure-HardenedDirectory -Path $StateDir -Mode "StateRoot"
        Write-ProductRootMarkerAtomic -StateDir $StateDir
        [void](Assert-ProductDirectoryIdentity -TargetPath $StateDir -OfficialDefaultPath (Join-Path $env:ProgramData "ClaudeGuard") -Label "StateDir" -RequireExistingOwnershipProof)
        Ensure-HardenedDirectory -Path $DataDir -Mode "AdminOnly"

        $script:InstallScmSnapshot = $previousScmSnapshot
        Save-InstallScmSnapshotAtomic -JournalPath $script:InstallBackupJournalPath -ScmSnapshot $previousScmSnapshot -RecoveryState "in_progress"

        if ($serviceAlreadyExists) {
            $ServiceStopAttempted = $true
            [void](Stop-ExistingServiceAndConfirmExit -Name $ServiceName)
        }
        Stop-ExactTargetProcesses -TargetExePaths @($ServiceExe, $MihomoExe, $PeerExePath)

        Ensure-HardenedDirectory -Path $BinDir -Mode "UsersRx"
        Ensure-HardenedDirectory -Path $LogsDir -Mode "AdminOnly"
        Ensure-HardenedDirectory -Path $ScriptsDir -Mode "AdminOnly"
        Ensure-HardenedDirectory -Path $InstallDir -Mode "UsersRx"
    }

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
        $cfgRc = $LASTEXITCODE
        $global:LASTEXITCODE = 0
        if ($cfgRc -eq 1072) {
            throw "Service '$ServiceName' became marked for deletion (1072); aborting"
        }
        if ($cfgRc -ne 0) {
            throw "sc.exe config $ServiceName failed with exit code $cfgRc"
        }
        Set-ItemProperty -LiteralPath "HKLM:\SYSTEM\CurrentControlSet\Services\$ServiceName" -Name "ImagePath" -Value $binPathCmd -ErrorAction Stop
        & sc.exe description $ServiceName $Description | Out-Null
        $descRc = $LASTEXITCODE
        $global:LASTEXITCODE = 0
        if ($descRc -ne 0) {
            throw "sc.exe description $ServiceName failed with exit code $descRc"
        }
    }

    & sc.exe failure $ServiceName reset= 86400 actions= restart/3000/restart/5000/restart/10000 | Out-Null
    $faRc = $LASTEXITCODE
    $global:LASTEXITCODE = 0
    if ($faRc -ne 0) { throw "sc.exe failure $ServiceName failed with exit code $faRc" }
    & sc.exe failureflag $ServiceName 1 | Out-Null
    $ffRc = $LASTEXITCODE
    $global:LASTEXITCODE = 0
    if ($ffRc -ne 0) { throw "sc.exe failureflag $ServiceName failed with exit code $ffRc" }

    if (-not $SkipStart) {
        & sc.exe start $ServiceName | Out-Null
        $startRc = $LASTEXITCODE
        $global:LASTEXITCODE = 0
        if ($startRc -eq 1072) { throw "Service '$ServiceName' is marked for deletion (1072)" }
        if ($startRc -ne 0) { throw "sc.exe start $ServiceName failed with exit code $startRc" }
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

    # 6. R11 P1: Transaction commit point INSIDE the success boundary. Durably persist and read back every journal entry as
    #    `committed` + recovery_state=settled BEFORE reporting success. Any failure here enters the catch below and rolls
    #    back files + SCM; the installer NEVER reports success while the on-disk journal still says `applied`.
    Save-PublishTerminalState -TerminalState "committed"
} catch {
    Invoke-InstallFailureRollback `
        -InstallError $_ `
        -SvcName $ServiceName `
        -TargetExePaths @($ServiceExe, $MihomoExe, $PeerExePath) `
        -PreviousScmSnapshot $previousScmSnapshot `
        -ServiceStopAttempted $ServiceStopAttempted `
        -FilesPublished $FilesPublished `
        -ScmReconfigured $ScmReconfigured `
        -RecoveryIncomplete ([bool]$script:RecoveryIncomplete) `
        -BackupJournalPath $script:InstallBackupJournalPath `
        -PreserveDirsNote "'$BinDir', '$DataDir', '$StateDir', '$InstallDir'"
}

# 7. Post-commit best-effort cleanup OUTSIDE the transaction: the journal is already durably `committed`/settled on disk,
#    so deleting `.tmp-*`/`.bak-*`/journal may only warn; a retry merely prunes leftovers and NEVER rolls back published files.
try {
    Clear-PublishBackups -TerminalState "committed"
} catch {
    Write-Warning "Post-install backup cleanup warning (transaction already committed on disk; leftovers pruned on next run): $_"
}
$global:LASTEXITCODE = 0
exit 0
