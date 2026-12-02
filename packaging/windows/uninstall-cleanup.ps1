#Requires -Version 5.1
#Requires -RunAsAdministrator
[CmdletBinding()]
param(
    [string]$StateDir = (Join-Path $env:ProgramData "ClaudeGuard"),
    [string]$InstallDir = "",
    [string]$ExpectedAdminPubkeyB64 = ""
)

$ErrorActionPreference = "Stop"
Set-StrictMode -Version Latest

$ServiceName = "ClaudeGuardService"
$ProductMarkerFileName = ".claude-guard-product-root"

$SidSystem = New-Object System.Security.Principal.SecurityIdentifier("S-1-5-18")
$SidAdmins = New-Object System.Security.Principal.SecurityIdentifier("S-1-5-32-544")
$SidTrustedInstaller = New-Object System.Security.Principal.SecurityIdentifier("S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464")
$AdminOwners = @($SidSystem.Value, $SidAdmins.Value)
$SystemParentOwners = @($SidSystem.Value, $SidAdmins.Value, $SidTrustedInstaller.Value)
$AncestorModifyMask64 = [Int64]0x500D0040
$LeafWriteMask64 = [Int64]0x500D0156

function Test-IsReparsePoint {
    param([Parameter(Mandatory = $true)][string]$Path)
    if (-not (Test-Path -LiteralPath $Path)) { return $false }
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
        throw "Security boundary violation ($Label): reparse point rejected at '$Path'"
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
        if ($TrustedOwners -contains $sid) { continue }
        $raw64 = [Int64]$rule.FileSystemRights
        if (($rule.AccessControlType -eq [System.Security.AccessControl.AccessControlType]::Allow) -and (($raw64 -band $ForbiddenBitMask) -ne 0)) {
            throw "Security boundary violation ($Label): '$Path' grants unsafe right ($($rule.FileSystemRights)) to SID $sid"
        }
    }
}

# Validate full chain top-down down to leaf target (including $StateDir\data and marker!).
function Assert-TrustedChain {
    param(
        [Parameter(Mandatory = $true)][string]$TargetPath,
        [Parameter(Mandatory = $true)][string]$Label
    )
    $full = [System.IO.Path]::GetFullPath($TargetPath).TrimEnd('\')
    $root = [System.IO.Path]::GetPathRoot($full)
    if ([string]::IsNullOrWhiteSpace($root) -or $full.Length -le $root.Length) {
        throw "Invalid path for ${Label}: $TargetPath"
    }
    $parts = @($full.Substring($root.Length).Split('\', [System.StringSplitOptions]::RemoveEmptyEntries))
    $productIdx = $parts.Count - 1
    for ($j = $parts.Count - 1; $j -ge 0; $j--) {
        $segLower = $parts[$j].ToLowerInvariant()
        if ($segLower -in @("claudeguard", "claude-guard")) {
            $productIdx = $j
            break
        }
    }
    $cur = $root.TrimEnd('\')
    for ($i = 0; $i -lt $parts.Count; $i++) {
        $cur = "$cur\$($parts[$i])"
        if (-not (Test-Path -LiteralPath $cur)) { break }
        if ($i -lt $productIdx) {
            Assert-PathDaclSafe -Path $cur -TrustedOwners $SystemParentOwners -ForbiddenBitMask $AncestorModifyMask64 -Label "$Label ancestor" -IgnoreInheritOnly
        } else {
            Assert-PathDaclSafe -Path $cur -TrustedOwners $AdminOwners -ForbiddenBitMask $LeafWriteMask64 -Label $Label
        }
    }
}

function Remove-DirectoryTreeNoReparse {
    param([Parameter(Mandatory = $true)][string]$DirPath)
    if (-not (Test-Path -LiteralPath $DirPath)) { return }
    Assert-PathDaclSafe -Path $DirPath -TrustedOwners $AdminOwners -ForbiddenBitMask $LeafWriteMask64 -Label "cleanup dir"
    $entries = @(Get-ChildItem -LiteralPath $DirPath -Force -ErrorAction Stop)
    foreach ($entry in $entries) {
        if (($entry.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
            throw "Security boundary violation: refusing to traverse or delete reparse point '$($entry.FullName)'"
        }
        if ($entry.PSIsContainer) {
            Remove-DirectoryTreeNoReparse -DirPath $entry.FullName
        } else {
            [System.IO.File]::Delete($entry.FullName)
        }
    }
    [System.IO.Directory]::Delete($DirPath, $false)
}

function Read-TrustedOwnershipMarker {
    param([Parameter(Mandatory = $true)][string]$MarkerPath)
    $dataParent = Split-Path -Parent $MarkerPath
    Assert-TrustedChain -TargetPath $dataParent -Label "DataDir"
    if (-not (Test-Path -LiteralPath $MarkerPath -PathType Leaf)) {
        return $null
    }
    Assert-PathDaclSafe -Path $MarkerPath -TrustedOwners $AdminOwners -ForbiddenBitMask $LeafWriteMask64 -Label "ownership marker"
    return (Get-Content -LiteralPath $MarkerPath -Raw -Encoding UTF8 -ErrorAction Stop | ConvertFrom-Json)
}

function Ensure-ProcessGuardNativeType {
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
}

function Open-VerifiedProcessHandle {
    param(
        [Parameter(Mandatory = $true)][int]$ProcessId,
        [Parameter(Mandatory = $true)][datetime]$ExpectedCreationDate,
        [string]$ExpectedExePath = ""
    )
    Ensure-ProcessGuardNativeType
    $access = [ClaudeGuardNative.ProcessGuard]::PROCESS_TERMINATE -bor [ClaudeGuardNative.ProcessGuard]::PROCESS_QUERY_LIMITED_INFORMATION -bor [ClaudeGuardNative.ProcessGuard]::SYNCHRONIZE
    $h = [ClaudeGuardNative.ProcessGuard]::OpenProcess($access, $false, [uint32]$ProcessId)
    if ($h -eq [IntPtr]::Zero) {
        $err = [System.Runtime.InteropServices.Marshal]::GetLastWin32Error()
        if ($err -eq 87) {
            return [IntPtr]::Zero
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

function Remove-StateDirExceptRetainedPaths {
    param(
        [Parameter(Mandatory = $true)][string]$RootDir,
        [Parameter(Mandatory = $true)][string[]]$PathsToKeep
    )
    if ($null -eq (Get-Item -LiteralPath $RootDir -Force -ErrorAction SilentlyContinue)) { return }
    $normKeepSet = @()
    $normKeepDirSet = @()
    foreach ($kp in $PathsToKeep) {
        if ([string]::IsNullOrWhiteSpace($kp)) { continue }
        if ($null -ne (Get-Item -LiteralPath $kp -Force -ErrorAction SilentlyContinue)) {
            $normFull = [System.IO.Path]::GetFullPath($kp).TrimEnd('\').ToLowerInvariant()
            $normKeepSet += $normFull
            $curParent = Split-Path -Parent $normFull
            $normRoot = [System.IO.Path]::GetFullPath($RootDir).TrimEnd('\').ToLowerInvariant()
            while (-not [string]::IsNullOrWhiteSpace($curParent) -and $curParent.Length -ge $normRoot.Length) {
                if ($normKeepDirSet -notcontains $curParent) { $normKeepDirSet += $curParent }
                if ($curParent -eq $normRoot) { break }
                $curParent = Split-Path -Parent $curParent
            }
        }
    }
    foreach ($entry in @(Get-ChildItem -LiteralPath $RootDir -Force -ErrorAction Stop)) {
        if (($entry.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
            throw "Security boundary violation: refusing to traverse reparse point '$($entry.FullName)'"
        }
        $normEntry = [System.IO.Path]::GetFullPath($entry.FullName).TrimEnd('\').ToLowerInvariant()
        if ($normKeepSet -contains $normEntry) {
            continue
        }
        if ($entry.PSIsContainer -and ($normKeepDirSet -contains $normEntry)) {
            Remove-StateDirExceptRetainedPaths -RootDir $entry.FullName -PathsToKeep $PathsToKeep
        } elseif ($entry.PSIsContainer) {
            Remove-DirectoryTreeNoReparse -DirPath $entry.FullName
        } else {
            [System.IO.File]::Delete($entry.FullName)
        }
    }
}

function Try-GetNetAdapterGuid {
    param([Parameter(Mandatory = $true)]$Adapter)
    $prop = $Adapter.PSObject.Properties['InterfaceGuid']
    if ($null -eq $prop -or $null -eq $prop.Value) { return $null }
    $g = [Guid]::Empty
    if ([Guid]::TryParse([string]$prop.Value, [ref]$g)) { return $g }
    return $null
}

function Try-GetNetAdapterNetLuid {
    param([Parameter(Mandatory = $true)]$Adapter)
    # R4-P1-04: MSFT_NetAdapter exposes NetLuid (NOT InterfaceLuid).
    $prop = $Adapter.PSObject.Properties['NetLuid']
    if ($null -eq $prop -or $null -eq $prop.Value) { return $null }
    [uint64]$val = 0
    if ([uint64]::TryParse([string]$prop.Value, [ref]$val)) { return $val }
    return $null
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
        $svcCim = Get-CimInstance Win32_Service -Filter "Name='$targetSvcName'" -ErrorAction Stop
        if ($null -eq $svcCim -or [string]::IsNullOrWhiteSpace($svcCim.PathName)) { return $false }
        $boundRaw = Get-WindowsServiceExecutablePath -PathName $svcCim.PathName
        if ([string]::IsNullOrWhiteSpace($boundRaw)) { return $false }
        $boundFull = [System.IO.Path]::GetFullPath($boundRaw).TrimEnd('\')
        $svcExeFull = [System.IO.Path]::GetFullPath($SvcExePath).TrimEnd('\')
        return [string]::Equals($boundFull, $svcExeFull, [System.StringComparison]::OrdinalIgnoreCase)
    } catch {
        return $false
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
        $tkEnvelope = Get-Content -LiteralPath $TeamkeyPath -Raw -Encoding UTF8 -ErrorAction Stop | ConvertFrom-Json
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

function Test-IsBakGuidName {
    param([Parameter(Mandatory = $true)][string]$Name)
    return ($Name -cmatch '^\.bak-[0-9a-f]{32}$')
}

function Test-IsPublishTempGuidName {
    param([Parameter(Mandatory = $true)][string]$Name)
    return ($Name -cmatch '^\.(tmp|rbk)-[0-9a-f]{32}$')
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
            $hadProp = $entry.PSObject.Properties['had_existing']
            $stateProp = $entry.PSObject.Properties['state']
            $shaProp = $entry.PSObject.Properties['staged_sha256']
            if ($null -eq $destProp -or [string]::IsNullOrWhiteSpace([string]$destProp.Value)) {
                return [PSCustomObject]@{ Valid = $false; Exists = $true; RecoveryState = "invalid"; ScmSnapshot = $null; Entries = @() }
            }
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
            $idPresentCount = 0
            foreach ($idField in @('staged_volume_serial', 'staged_file_index_high', 'staged_file_index_low')) {
                $idProp = $entry.PSObject.Properties[$idField]
                if ($null -ne $idProp -and $null -ne $idProp.Value) {
                    $idVal = $idProp.Value
                    if (($idVal -is [bool]) -or ($idVal -is [string]) -or ($idVal -is [double]) -or ($idVal -is [float]) -or ($idVal -is [decimal])) {
                        return [PSCustomObject]@{ Valid = $false; Exists = $true; RecoveryState = "invalid"; ScmSnapshot = $null; Entries = @() }
                    }
                    if ($idVal -is [uint64]) {
                        if ([uint64]$idVal -gt [uint64][uint32]::MaxValue) {
                            return [PSCustomObject]@{ Valid = $false; Exists = $true; RecoveryState = "invalid"; ScmSnapshot = $null; Entries = @() }
                        }
                    } else {
                        $idVal64 = [int64]$idVal
                        if ($idVal64 -lt 0 -or $idVal64 -gt [int64][uint32]::MaxValue) {
                            return [PSCustomObject]@{ Valid = $false; Exists = $true; RecoveryState = "invalid"; ScmSnapshot = $null; Entries = @() }
                        }
                    }
                    $idPresentCount++
                }
            }
            if ($idPresentCount -ne 0 -and $idPresentCount -ne 3) {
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
                Dest           = $destFull
                Backup         = $bakFull
                BackupLower    = $bakLower
                TempPaths      = [string[]]@($tempPathsList.ToArray())
                TempPathsLower = [string[]]@($tempPathsLowerList.ToArray())
                HadExisting    = $hadVal
                State          = $stateVal
                StagedSha256   = $stagedShaVal
            })
        }
        return [PSCustomObject]@{ Valid = $true; Exists = $true; RecoveryState = $recStateVal; ScmSnapshot = $validatedScmSnapshot; Entries = @($validated.ToArray()) }
    } catch {
        return [PSCustomObject]@{ Valid = $false; Exists = $true; RecoveryState = "invalid"; ScmSnapshot = $null; Entries = @() }
    }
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
    $entries = @(Get-ChildItem -LiteralPath $RootDir -Force -ErrorAction Stop)
    foreach ($entry in $entries) {
        if (($entry.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
            return $false
        }
        $nameOrig = $entry.Name
        $nameLower = $nameOrig.ToLowerInvariant()
        if (-not $entry.PSIsContainer) {
            $entryFullLower = [System.IO.Path]::GetFullPath($entry.FullName).TrimEnd('\').ToLowerInvariant()
            $rootOk = ($nameLower -in @(".claude-guard-product-root", "teamkey.bin", "ipc-handshake.token", "assets-manifest.json")) -or
                (Test-IsHex24TempName -Name $nameOrig -Prefix ".cg-hs-token.") -or
                (Test-IsHex24TempName -Name $nameOrig -Prefix ".claude-guard-protected.tmp.") -or
                (Test-IsHex24TempName -Name $nameOrig -Prefix ".cg-root-marker.") -or
                ((Test-IsBakGuidName -Name $nameOrig) -and $recordedBackupMap.ContainsKey($entryFullLower)) -or
                ((Test-IsPublishTempGuidName -Name $nameOrig) -and $recordedTempMap.ContainsKey($entryFullLower))
            if (-not $rootOk) {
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
                $subOrig = $sub.Name
                $subLower = $subOrig.ToLowerInvariant()
                $subFullLower = [System.IO.Path]::GetFullPath($sub.FullName).TrimEnd('\').ToLowerInvariant()
                $isRecordedBak = (Test-IsBakGuidName -Name $subOrig) -and $recordedBackupMap.ContainsKey($subFullLower)
                $isRecordedTemp = (Test-IsPublishTempGuidName -Name $subOrig) -and $recordedTempMap.ContainsKey($subFullLower)
                switch ($nameLower) {
                    "bin" {
                        if (($subLower -notin @("claude-guard-service.exe", "mihomo.exe", "wintun.dll")) -and (-not $isRecordedBak) -and (-not $isRecordedTemp)) { return $false }
                    }
                    "data" {
                        $dataOk = ($subLower -in @("geoip.metadb", "geosite.dat", "runtime.yaml", "mihomo.state.json", "managed-network-state.json", "cache.db", "install-backups.json")) -or
                            (Test-IsHex24TempName -Name $subOrig -Prefix "runtime.yaml.tmp.") -or
                            (Test-IsHex24TempName -Name $subOrig -Prefix ".claude-guard-protected.tmp.") -or
                            $isRecordedBak -or
                            $isRecordedTemp
                        if (-not $dataOk) {
                            return $false
                        }
                    }
                    "scripts" {
                        if (($subLower -ne "uninstall-cleanup.ps1") -and (-not $isRecordedBak) -and (-not $isRecordedTemp)) { return $false }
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

function Assert-SubtreeChildrenDaclSafe {
    param(
        [Parameter(Mandatory = $true)][string]$DirPath,
        [Parameter(Mandatory = $true)][string]$Label
    )
    Assert-PathDaclSafe -Path $DirPath -TrustedOwners $AdminOwners -ForbiddenBitMask $LeafWriteMask64 -Label $Label
    foreach ($entry in @(Get-ChildItem -LiteralPath $DirPath -Force -ErrorAction Stop)) {
        if (($entry.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
            throw "Security boundary violation ($Label): reparse point rejected at '$($entry.FullName)'"
        }
        Assert-PathDaclSafe -Path $entry.FullName -TrustedOwners $AdminOwners -ForbiddenBitMask $LeafWriteMask64 -Label $Label
        if ($entry.PSIsContainer) {
            Assert-SubtreeChildrenDaclSafe -DirPath $entry.FullName -Label $Label
        }
    }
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

function Assert-StateRootIdentityBeforeDelete {
    param(
        [Parameter(Mandatory = $true)][string]$TargetPath,
        [string]$OfficialDefaultPath = (Join-Path $env:ProgramData "ClaudeGuard")
    )
    $full = Resolve-ValidatedLocalAbsolutePath -TargetPath $TargetPath -Label "StateDir"
    $root = [System.IO.Path]::GetPathRoot($full).TrimEnd('\')
    if ($full.Length -le ($root.Length + 1)) {
        throw "Security boundary violation (StateDir): '$full' is too shallow"
    }
    $rel = $full.Substring($root.Length).TrimStart('\')
    $parts = @($rel.Split('\', [System.StringSplitOptions]::RemoveEmptyEntries))
    if ($parts.Count -lt 2) {
        throw "Security boundary violation (StateDir): '$full' must target a dedicated ClaudeGuard product subdirectory"
    }
    $firstLower = $parts[0].ToLowerInvariant()
    $secondLower = if ($parts.Count -ge 2) { $parts[1].ToLowerInvariant() } else { "" }
    if (($firstLower -in @("windows", "program files", "program files (x86)", "system32", "syswow64", "users")) -or
        ($firstLower -eq "programdata" -and $secondLower -eq "microsoft")) {
        throw "Security boundary violation (StateDir): '$full' points inside a forbidden Windows OS directory"
    }
    foreach ($pfEnv in @($env:ProgramFiles, ${env:ProgramFiles(x86)})) {
        if (-not [string]::IsNullOrWhiteSpace($pfEnv)) {
            $pfFull = [System.IO.Path]::GetFullPath($pfEnv).TrimEnd('\')
            if ([string]::Equals($full, $pfFull, [System.StringComparison]::OrdinalIgnoreCase) -or
                $full.StartsWith("$pfFull\", [System.StringComparison]::OrdinalIgnoreCase)) {
                throw "Security boundary violation (StateDir): '$full' points inside Program Files"
            }
        }
    }
    $leaf = $parts[$parts.Count - 1]
    if ($leaf.ToLowerInvariant() -notin @("claudeguard", "claude-guard")) {
        throw "Security boundary violation (StateDir): leaf directory '$leaf' is not ClaudeGuard/claude-guard"
    }
    $item = Get-Item -LiteralPath $full -Force -ErrorAction SilentlyContinue
    if ($null -eq $item) { return $full }
    if (-not $item.PSIsContainer -or (Test-IsReparsePoint -Path $full)) {
        throw "Security boundary violation (StateDir): '$full' must be a non-reparse directory"
    }
    Assert-TrustedChain -TargetPath $full -Label "StateDir"
    Assert-SubtreeChildrenDaclSafe -DirPath $full -Label "StateDir"

    $markerPath = Join-Path $full ".claude-guard-product-root"
    $mItem = Get-Item -LiteralPath $markerPath -Force -ErrorAction SilentlyContinue
    if ($null -ne $mItem) {
        if (Test-IsReparsePoint -Path $markerPath) {
            throw "Security boundary violation (StateDir): product marker '$markerPath' must not be a reparse point"
        }
        if ($mItem.PSIsContainer) {
            throw "Security boundary violation (StateDir): product marker '$markerPath' must be a regular file"
        }
        Assert-PathDaclSafe -Path $markerPath -TrustedOwners $AdminOwners -ForbiddenBitMask $LeafWriteMask64 -Label "StateDir product marker"
        $expectedBytes = [System.Text.Encoding]::UTF8.GetBytes("claude-guard-product-root-v1`n")
        $actualBytes = [System.IO.File]::ReadAllBytes($markerPath)
        if ($actualBytes.Length -ne $expectedBytes.Length) {
            throw "Security boundary violation (StateDir): invalid Claude Guard product marker content at '$markerPath'"
        }
        for ($i = 0; $i -lt $expectedBytes.Length; $i++) {
            if ($actualBytes[$i] -ne $expectedBytes[$i]) {
                throw "Security boundary violation (StateDir): invalid Claude Guard product marker content at '$markerPath'"
            }
        }
        if (-not (Test-WindowsKnownSupportTreeEntries -RootDir $full)) {
            throw "Security boundary violation (StateDir): mixed or unexpected non-product files inside '$full'; refusing to delete"
        }
        return $full
    }

    $officialFull = [System.IO.Path]::GetFullPath($OfficialDefaultPath).TrimEnd('\')
    if ([string]::Equals($full, $officialFull, [System.StringComparison]::OrdinalIgnoreCase) -and
        (Test-WindowsLegacyRootLooksGenuine -RootDir $full)) {
        return $full
    }

    throw "Security boundary violation (StateDir): refusing to stop service or delete unverified directory '$full' lacking valid .claude-guard-product-root"
}

function Invoke-ScExe {
    param([Parameter(Mandatory = $true)][string[]]$Arguments)
    & sc.exe @Arguments | Out-Null
    return [int]$LASTEXITCODE
}

function Stop-ClaudeGuardScmAndProcesses {
    param(
        [Parameter(Mandatory = $true)][string]$SvcName,
        [Parameter(Mandatory = $true)][string]$BinDirPath,
        [string]$InstallDirPath = ""
    )
    Ensure-ProcessGuardNativeType
    Write-Output "==> Stopping Windows service '$SvcName' prior to network & state cleanup..."
    $qcRc = Invoke-ScExe -Arguments @("qc", $SvcName)
    if ($qcRc -eq 1072) {
        throw "ClaudeGuardService is already marked for deletion (1072); reboot Windows or close SCM tools and retry uninstall"
    } elseif ($qcRc -ne 0 -and $qcRc -ne 1060) {
        throw "Failed querying Windows SCM for '$SvcName' (sc.exe qc win32 error $qcRc)"
    }

    if ($qcRc -eq 0) {
        $cim = Get-CimInstance Win32_Service -Filter "Name='$SvcName'" -ErrorAction Stop
        if ($null -eq $cim) {
            throw "SCM reported '$SvcName' present but Win32_Service returned null"
        }
        $svcPid = [int]$cim.ProcessId
        $svcHandle = [IntPtr]::Zero
        if ($svcPid -gt 0) {
            $pSvc = Get-CimProcessStrict -ProcessId $svcPid
            if ($null -eq $pSvc) {
                $recheck = Get-CimInstance Win32_Service -Filter "Name='$SvcName'" -ErrorAction Stop
                if ($null -ne $recheck -and ([int]$recheck.ProcessId -eq $svcPid) -and ($recheck.State -ne "Stopped")) {
                    throw "Fail-closed: Win32_Service reports active PID $svcPid for '$SvcName' but Win32_Process returned null"
                }
            } else {
                $svcExeExpect = Get-WindowsServiceExecutablePath -PathName $cim.PathName
                $svcHandle = Open-VerifiedProcessHandle -ProcessId $svcPid -ExpectedCreationDate $pSvc.CreationDate -ExpectedExePath $svcExeExpect
            }
        }

        try {
            if ($cim.State -ne "Stopped") {
                $stopRc = Invoke-ScExe -Arguments @("stop", $SvcName)
                if ($stopRc -ne 0 -and $stopRc -ne 1062) {
                    throw "sc.exe stop $SvcName failed (exit $stopRc); leaving files and SCM registration intact for retry"
                }
                if ($svcHandle -ne [IntPtr]::Zero) {
                    $waitRc = [ClaudeGuardNative.ProcessGuard]::WaitForSingleObject($svcHandle, 25000)
                    if ($waitRc -ne [ClaudeGuardNative.ProcessGuard]::WAIT_OBJECT_0) {
                        throw "Timed out waiting on Win32 handle for service PID $svcPid (wait=$waitRc); preserving files and SCM registration for retry"
                    }
                }
                $deadline = (Get-Date).AddSeconds(25)
                while ((Get-Date) -lt $deadline) {
                    $cimNow = Get-CimInstance Win32_Service -Filter "Name='$SvcName'" -ErrorAction Stop
                    if ($null -ne $cimNow -and $cimNow.State -eq "Stopped") {
                        break
                    }
                    Start-Sleep -Milliseconds 250
                }
                $cimFinal = Get-CimInstance Win32_Service -Filter "Name='$SvcName'" -ErrorAction Stop
                if ($null -ne $cimFinal -and $cimFinal.State -ne "Stopped") {
                    throw "ClaudeGuardService did not finish stopping within timeout; preserving files and SCM registration for retry"
                }
            } elseif ($svcHandle -ne [IntPtr]::Zero) {
                $waitRc = [ClaudeGuardNative.ProcessGuard]::WaitForSingleObject($svcHandle, 25000)
                if ($waitRc -ne [ClaudeGuardNative.ProcessGuard]::WAIT_OBJECT_0) {
                    throw "Service PID $svcPid still alive despite Stopped state (wait=$waitRc); preserving files and SCM registration for retry"
                }
            }
        } finally {
            if ($svcHandle -ne [IntPtr]::Zero) {
                [void][ClaudeGuardNative.ProcessGuard]::CloseHandle($svcHandle)
            }
        }

        $cim = $null
        [GC]::Collect()
        [GC]::WaitForPendingFinalizers()
    }

    Write-Output "==> Verifying exit of exact Claude Guard processes (OpenProcess + CreationTime + ExecutablePath)..."
    $targetExes = @(
        [System.IO.Path]::GetFullPath((Join-Path $BinDirPath "claude-guard-service.exe")).ToLowerInvariant(),
        [System.IO.Path]::GetFullPath((Join-Path $BinDirPath "mihomo.exe")).ToLowerInvariant()
    )
    if (-not [string]::IsNullOrWhiteSpace($InstallDirPath)) {
        $targetExes += [System.IO.Path]::GetFullPath((Join-Path $InstallDirPath "claude-guard-ui.exe")).ToLowerInvariant()
    }

    try {
        $allProcs = @(Get-CimInstance Win32_Process -ErrorAction Stop)
    } catch {
        throw "Fail-closed: Win32_Process enumeration failed during uninstall: $_"
    }
    $procHandles = [System.Collections.ArrayList]::new()
    try {
        foreach ($proc in $allProcs) {
            $exe = $proc.ExecutablePath
            if ([string]::IsNullOrWhiteSpace($exe)) { continue }
            $norm = [System.IO.Path]::GetFullPath($exe).ToLowerInvariant()
            if ($targetExes -contains $norm) {
                $h = Open-VerifiedProcessHandle -ProcessId ([int]$proc.ProcessId) -ExpectedCreationDate $proc.CreationDate -ExpectedExePath $norm
                if ($h -ne [IntPtr]::Zero) {
                    [void]$procHandles.Add([PSCustomObject]@{ Pid = [int]$proc.ProcessId; Handle = $h; Exe = $norm })
                }
            }
        }
        foreach ($item in $procHandles) {
            $w = [ClaudeGuardNative.ProcessGuard]::WaitForSingleObject($item.Handle, 0)
            if ($w -eq [ClaudeGuardNative.ProcessGuard]::WAIT_TIMEOUT) {
                if (-not [ClaudeGuardNative.ProcessGuard]::TerminateProcess($item.Handle, 1)) {
                    $err = [System.Runtime.InteropServices.Marshal]::GetLastWin32Error()
                    $wPost = [ClaudeGuardNative.ProcessGuard]::WaitForSingleObject($item.Handle, 0)
                    if ($wPost -ne [ClaudeGuardNative.ProcessGuard]::WAIT_OBJECT_0) {
                        throw "Fail-closed: TerminateProcess failed for PID $($item.Pid) ($($item.Exe)) (win32 error $err)"
                    }
                }
            }
        }
        foreach ($item in $procHandles) {
            $waitRc = [ClaudeGuardNative.ProcessGuard]::WaitForSingleObject($item.Handle, 10000)
            if ($waitRc -ne [ClaudeGuardNative.ProcessGuard]::WAIT_OBJECT_0) {
                throw "Managed Claude Guard process PID $($item.Pid) ($($item.Exe)) refused to exit (wait=$waitRc); preserving files for retry"
            }
        }
    } finally {
        foreach ($item in $procHandles) {
            if ($item.Handle -ne [IntPtr]::Zero) {
                [void][ClaudeGuardNative.ProcessGuard]::CloseHandle($item.Handle)
            }
        }
    }
}

function Remove-ClaudeGuardScmService {
    param([Parameter(Mandatory = $true)][string]$SvcName)
    $qcRc = Invoke-ScExe -Arguments @("qc", $SvcName)
    if ($qcRc -eq 1060) {
        return
    }
    if ($qcRc -eq 1072) {
        throw "ClaudeGuardService is marked for deletion (1072); close SCM handles or reboot and retry uninstall"
    }
    if ($qcRc -ne 0) {
        throw "Failed querying Windows SCM for '$SvcName' prior to delete (sc.exe qc win32 error $qcRc)"
    }

    Write-Output "==> Removing Windows service '$SvcName' after network ownership cleanup..."
    $delRc = Invoke-ScExe -Arguments @("delete", $SvcName)
    if ($delRc -eq 1072) {
        throw "ClaudeGuardService is marked for deletion (1072); close SCM handles or reboot and retry uninstall"
    }
    if ($delRc -ne 0 -and $delRc -ne 1060) {
        throw "sc.exe delete $SvcName failed with exit code $delRc"
    }

    $delDeadline = (Get-Date).AddSeconds(10)
    $deletedConfirmed = $false
    while ((Get-Date) -lt $delDeadline) {
        $postRc = Invoke-ScExe -Arguments @("qc", $SvcName)
        if ($postRc -eq 1060) {
            $deletedConfirmed = $true
            break
        }
        Start-Sleep -Milliseconds 250
    }
    if (-not $deletedConfirmed) {
        throw "Failed confirming ClaudeGuardService deletion (sc.exe qc did not return 1060 within timeout)"
    }
}

# R2-P1-04 & R3-P1-03: Strict schema + AND (interface_guid AND interface_luid when both present)
# + ErrorAction Stop on Get-NetRoute / Remove-NetRoute, always preserving product marker/legacy proof
# AND ownership marker + retry script on failure!
function Invoke-WindowsNetworkOwnershipCleanup {
    param(
        $OwnershipState,
        [Parameter(Mandatory = $true)][string]$StateDirPath,
        [Parameter(Mandatory = $true)][string]$BinDirPath,
        [Parameter(Mandatory = $true)][string]$DataDirPath,
        [Parameter(Mandatory = $true)][string]$OwnershipMarkerFilePath,
        [Parameter(Mandatory = $true)][string]$RetryScriptFilePath,
        [Parameter(Mandatory = $true)][string]$ProductMarkerFilePath
    )
    try {
        if ($null -ne $OwnershipState) {
            $routesProp = $OwnershipState.PSObject.Properties['owned_tun_routes']
            if ($null -eq $routesProp -or $null -eq $routesProp.Value -or -not ($routesProp.Value -is [System.Collections.IEnumerable]) -or ($routesProp.Value -is [string])) {
                throw "Invalid schema in managed-network-state.json: owned_tun_routes array is required"
            }
            $ownedRoutes = @($routesProp.Value)
            if ($ownedRoutes.Count -gt 0) {
                $allAdapters = @(Get-NetAdapter -IncludeHidden -ErrorAction Stop)
                foreach ($entry in $ownedRoutes) {
                    $guidProp = $entry.PSObject.Properties['interface_guid']
                    $luidProp = $entry.PSObject.Properties['interface_luid']
                    $prefixProp = $entry.PSObject.Properties['destination_prefix']
                    $nextHopProp = $entry.PSObject.Properties['next_hop']
                    $reqGuid = if ($null -ne $guidProp -and $null -ne $guidProp.Value) { [string]$guidProp.Value } else { "" }
                    $reqLuid = if ($null -ne $luidProp -and $null -ne $luidProp.Value) { [string]$luidProp.Value } else { "" }
                    $prefix = if ($null -ne $prefixProp -and $null -ne $prefixProp.Value) { [string]$prefixProp.Value } else { "" }
                    $nextHop = if ($null -ne $nextHopProp -and $null -ne $nextHopProp.Value) { [string]$nextHopProp.Value } else { "" }

                    $hasGuid = -not [string]::IsNullOrWhiteSpace($reqGuid)
                    $hasLuid = -not [string]::IsNullOrWhiteSpace($reqLuid)
                    if ((-not $hasGuid -and -not $hasLuid) -or [string]::IsNullOrWhiteSpace($prefix) -or [string]::IsNullOrWhiteSpace($nextHop)) {
                        throw "Malformed route ownership entry missing interface_guid/interface_luid, destination_prefix, or next_hop"
                    }

                    $parsedGuid = [Guid]::Empty
                    if ($hasGuid -and -not [Guid]::TryParse($reqGuid, [ref]$parsedGuid)) {
                        throw "Invalid interface_guid '$reqGuid' in managed-network-state.json"
                    }
                    [uint64]$parsedLuid = 0
                    if ($hasLuid -and -not [uint64]::TryParse($reqLuid, [ref]$parsedLuid)) {
                        throw "Invalid interface_luid '$reqLuid' in managed-network-state.json"
                    }

                    if ($hasGuid -and $hasLuid) {
                        $guidOnlyConflicts = @($allAdapters | Where-Object {
                            $ag = Try-GetNetAdapterGuid -Adapter $_
                            $al = Try-GetNetAdapterNetLuid -Adapter $_
                            ($null -ne $ag) -and ($ag -eq $parsedGuid) -and (($null -eq $al) -or ($al -ne $parsedLuid))
                        })
                        $luidOnlyConflicts = @($allAdapters | Where-Object {
                            $ag = Try-GetNetAdapterGuid -Adapter $_
                            $al = Try-GetNetAdapterNetLuid -Adapter $_
                            ($null -ne $al) -and ($al -eq $parsedLuid) -and (($null -eq $ag) -or ($ag -ne $parsedGuid))
                        })
                        if ($guidOnlyConflicts.Count -gt 0 -or $luidOnlyConflicts.Count -gt 0) {
                            throw "Self-inconsistent adapter identity in managed-network-state.json: interface_guid '$reqGuid' and interface_luid '$reqLuid' do not map to the same MSFT_NetAdapter"
                        }
                        $matchedAdapters = @($allAdapters | Where-Object {
                            $ag = Try-GetNetAdapterGuid -Adapter $_
                            $al = Try-GetNetAdapterNetLuid -Adapter $_
                            ($null -ne $ag) -and ($ag -eq $parsedGuid) -and ($null -ne $al) -and ($al -eq $parsedLuid)
                        })
                    } elseif ($hasGuid) {
                        $matchedAdapters = @($allAdapters | Where-Object {
                            $ag = Try-GetNetAdapterGuid -Adapter $_
                            ($null -ne $ag) -and ($ag -eq $parsedGuid)
                        })
                    } else {
                        $matchedAdapters = @($allAdapters | Where-Object {
                            $al = Try-GetNetAdapterNetLuid -Adapter $_
                            ($null -ne $al) -and ($al -eq $parsedLuid)
                        })
                    }

                    foreach ($adp in $matchedAdapters) {
                        $ifIndex = if ($adp.PSObject.Properties['InterfaceIndex'] -and $null -ne $adp.InterfaceIndex) { [int]$adp.InterfaceIndex } else { [int]$adp.ifIndex }
                        $ifaceRoutes = @(Get-NetRoute -InterfaceIndex $ifIndex -ErrorAction Stop)
                        $matchingRoutes = @($ifaceRoutes | Where-Object {
                            ($_.DestinationPrefix -eq $prefix) -and ($_.NextHop -eq $nextHop)
                        })
                        foreach ($r in $matchingRoutes) {
                            Remove-NetRoute -InterfaceIndex $ifIndex -DestinationPrefix $r.DestinationPrefix -NextHop $r.NextHop -Confirm:$false -ErrorAction Stop
                        }
                    }
                }
            }
        } else {
            Write-Output "INFO: no Claude Guard managed-network-state.json ownership record found; preserving existing third-party VPN/TUN adapters and routes."
        }
    } catch {
        $netCleanupErr = $_
        # Preserve product-root ownership marker (or legacy ownership proof files when unmarked) alongside
        # managed-network-state.json, install backup journal, and retry script so retry OR reinstall passes!
        $keepPaths = @(
            $ProductMarkerFilePath,
            $OwnershipMarkerFilePath,
            $RetryScriptFilePath,
            (Join-Path $BinDirPath "claude-guard-service.exe"),
            (Join-Path $BinDirPath "mihomo.exe"),
            (Join-Path $StateDirPath "teamkey.bin"),
            (Join-Path $StateDirPath "ipc-handshake.token"),
            (Join-Path $DataDirPath "geoip.metadb"),
            (Join-Path $DataDirPath "geosite.dat"),
            (Join-Path $DataDirPath "runtime.yaml"),
            (Join-Path $DataDirPath "mihomo.state.json"),
            (Join-Path $DataDirPath "install-backups.json")
        )
        $recordedBackups = Get-TrustedRecordedBackupEntries -RootDir $StateDirPath -AllowAnyClaudeGuardInstallDir
        if ($null -eq $recordedBackups -or (-not $recordedBackups.Valid)) {
            $journalPathDiag = Join-Path $DataDirPath "install-backups.json"
            throw "Route ownership cleanup failed ($netCleanupErr); additionally install backup journal at '$journalPathDiag' is invalid or unreadable, so directory cleanup was aborted and the full directory tree was preserved"
        }
        foreach ($rb in @($recordedBackups.Entries)) {
            if (-not [string]::IsNullOrWhiteSpace($rb.Backup)) {
                $keepPaths += $rb.Backup
            }
            foreach ($tp in @($rb.TempPaths)) {
                if (-not [string]::IsNullOrWhiteSpace($tp)) {
                    $keepPaths += $tp
                }
            }
        }
        if ($null -ne (Get-Item -LiteralPath $OwnershipMarkerFilePath -Force -ErrorAction SilentlyContinue)) {
            Remove-StateDirExceptRetainedPaths -RootDir $StateDirPath -PathsToKeep $keepPaths
        }
        throw "Route ownership cleanup failed; retained $OwnershipMarkerFilePath, ownership proof, and $RetryScriptFilePath for retry: $netCleanupErr"
    }
}

function Remove-StateDirVolatileArtifacts {
    param(
        [Parameter(Mandatory = $true)][string]$StateDirPath,
        [string]$InstallDirPath = ""
    )
    if (-not (Test-Path -LiteralPath $StateDirPath)) { return }
    $journalPath = Join-Path (Join-Path $StateDirPath "data") "install-backups.json"
    if (Test-Path -LiteralPath $journalPath) {
        $recorded = Get-TrustedRecordedBackupEntries -RootDir $StateDirPath -InstallDirPath $InstallDirPath -AllowAnyClaudeGuardInstallDir
        if ($null -eq $recorded -or (-not $recorded.Valid)) {
            throw "Security boundary violation: refusing to purge unreadable or untrusted install backup journal at '$journalPath'"
        }
        foreach ($rb in @($recorded.Entries)) {
            foreach ($tp in @($rb.TempPaths)) {
                if (-not [string]::IsNullOrWhiteSpace($tp)) {
                    if (Test-IsReparsePoint -Path $tp) {
                        throw "Security boundary violation: refusing to remove reparse point '$tp'"
                    }
                    if (Test-Path -LiteralPath $tp -PathType Leaf) {
                        [System.IO.File]::Delete($tp)
                    }
                }
            }
            if (-not [string]::IsNullOrWhiteSpace($rb.Backup)) {
                if (Test-IsReparsePoint -Path $rb.Backup) {
                    throw "Security boundary violation: refusing to remove reparse point '$($rb.Backup)'"
                }
                if (Test-Path -LiteralPath $rb.Backup -PathType Leaf) {
                    [System.IO.File]::Delete($rb.Backup)
                }
            }
        }
        if (-not (Test-IsReparsePoint -Path $journalPath)) {
            [System.IO.File]::Delete($journalPath)
        }
    }

    $volatileRootFiles = @("ipc-handshake.token", "assets-manifest.json")
    $volatileDataFiles = @("runtime.yaml", "mihomo.state.json", "managed-network-state.json", "cache.db")
    $keepProofPaths = @(
        (Join-Path $StateDirPath ".claude-guard-product-root"),
        (Join-Path $StateDirPath "teamkey.bin"),
        (Join-Path $StateDirPath "bin\claude-guard-service.exe"),
        (Join-Path $StateDirPath "bin\mihomo.exe"),
        (Join-Path $StateDirPath "bin\wintun.dll"),
        (Join-Path $StateDirPath "data\geoip.metadb"),
        (Join-Path $StateDirPath "data\geosite.dat"),
        (Join-Path $StateDirPath "scripts\uninstall-cleanup.ps1")
    )
    $keepMap = @{}
    foreach ($kp in $keepProofPaths) {
        $keepMap[[System.IO.Path]::GetFullPath($kp).TrimEnd('\').ToLowerInvariant()] = $true
    }

    foreach ($relRoot in $volatileRootFiles) {
        $p = Join-Path $StateDirPath $relRoot
        if ((Test-Path -LiteralPath $p -PathType Leaf) -and (-not (Test-IsReparsePoint -Path $p))) {
            [System.IO.File]::Delete($p)
        }
    }
    foreach ($relData in $volatileDataFiles) {
        $p = Join-Path (Join-Path $StateDirPath "data") $relData
        if ((Test-Path -LiteralPath $p -PathType Leaf) -and (-not (Test-IsReparsePoint -Path $p))) {
            [System.IO.File]::Delete($p)
        }
    }
    $logsSub = Join-Path $StateDirPath "logs"
    if ((Test-Path -LiteralPath $logsSub -PathType Container) -and (-not (Test-IsReparsePoint -Path $logsSub))) {
        Remove-DirectoryTreeNoReparse -DirPath $logsSub
    }
    foreach ($entry in @(Get-ChildItem -LiteralPath $StateDirPath -Force -ErrorAction Stop)) {
        if (($entry.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
            throw "Security boundary violation: reparse point rejected at '$($entry.FullName)'"
        }
        $fullLower = [System.IO.Path]::GetFullPath($entry.FullName).TrimEnd('\').ToLowerInvariant()
        if (-not $entry.PSIsContainer) {
            if (-not $keepMap.ContainsKey($fullLower)) {
                [System.IO.File]::Delete($entry.FullName)
            }
        } elseif ($entry.Name.ToLowerInvariant() -eq "data") {
            foreach ($sub in @(Get-ChildItem -LiteralPath $entry.FullName -Force -ErrorAction Stop)) {
                if (($sub.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
                    throw "Security boundary violation: reparse point rejected at '$($sub.FullName)'"
                }
                $subFullLower = [System.IO.Path]::GetFullPath($sub.FullName).TrimEnd('\').ToLowerInvariant()
                if (-not $sub.PSIsContainer -and (-not $keepMap.ContainsKey($subFullLower))) {
                    [System.IO.File]::Delete($sub.FullName)
                }
            }
        }
    }
}

function Set-UninstallProtectedFileAcl {
    param([Parameter(Mandatory = $true)][string]$Path)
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
    [void]$acl.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule($SidSystem, $full, $noneInh, $noneProp, $allow)))
    [void]$acl.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule($SidAdmins, $full, $noneInh, $noneProp, $allow)))
    Set-Acl -LiteralPath $Path -AclObject $acl -ErrorAction Stop
    Assert-PathDaclSafe -Path $Path -TrustedOwners $AdminOwners -ForbiddenBitMask $LeafWriteMask64 -Label "uninstall protected file"
}

function Write-UninstallProductRootMarkerIfMissing {
    param([Parameter(Mandatory = $true)][string]$StateDirPath)
    if (-not (Test-Path -LiteralPath $StateDirPath -PathType Container)) { return }
    if (Test-IsReparsePoint -Path $StateDirPath) {
        throw "Security boundary violation: StateDir '$StateDirPath' became a reparse point"
    }
    $entries = @(Get-ChildItem -LiteralPath $StateDirPath -Force -ErrorAction Stop)
    if ($entries.Count -eq 0) {
        return
    }
    $markerPath = Join-Path $StateDirPath $ProductMarkerFileName
    if (Test-Path -LiteralPath $markerPath) {
        return
    }
    if (Test-IsReparsePoint -Path $markerPath) {
        throw "Security boundary violation: reparse point at product marker '$markerPath'"
    }
    # Solidify verified legacy/SCM/teamkey/pinned-asset ownership into durable `.claude-guard-product-root`
    # BEFORE stopping/deleting SCM service or child files so any late interruption remains retryable.
    $tmpMarker = Join-Path $StateDirPath (".cg-root-marker." + ([Guid]::NewGuid().ToString("N").Substring(0, 24)))
    try {
        [System.IO.File]::WriteAllText($tmpMarker, "claude-guard-product-root-v1`n", (New-Object System.Text.UTF8Encoding($false)))
        Set-UninstallProtectedFileAcl -Path $tmpMarker
        [System.IO.File]::Move($tmpMarker, $markerPath)
        Set-UninstallProtectedFileAcl -Path $markerPath
    } finally {
        if (Test-Path -LiteralPath $tmpMarker) {
            Remove-Item -LiteralPath $tmpMarker -Force -ErrorAction SilentlyContinue
        }
    }
}

function Remove-StateDirOwnershipProofLast {
    param([Parameter(Mandatory = $true)][string]$DirPath)
    if (-not (Test-Path -LiteralPath $DirPath)) { return }
    Assert-PathDaclSafe -Path $DirPath -TrustedOwners $AdminOwners -ForbiddenBitMask $LeafWriteMask64 -Label "final cleanup dir"

    # 1) Remove child binaries, assets, teamkey, and companion uninstall script BEFORE removing subdirs
    #    or `.claude-guard-product-root`.
    $proofOrder = @(
        "data\geoip.metadb",
        "data\geosite.dat",
        "bin\wintun.dll",
        "bin\mihomo.exe",
        "scripts\uninstall-cleanup.ps1",
        "teamkey.bin",
        "bin\claude-guard-service.exe"
    )
    foreach ($rel in $proofOrder) {
        $p = Join-Path $DirPath $rel
        if (Test-IsReparsePoint -Path $p) {
            throw "Security boundary violation: refusing to remove reparse point '$p'"
        }
        if (Test-Path -LiteralPath $p -PathType Leaf) {
            [System.IO.File]::Delete($p)
        }
    }

    # 2) Remove all known subdirectories strictly BEFORE deleting `.claude-guard-product-root`.
    foreach ($subName in @("logs", "data", "bin", "scripts")) {
        $subPath = Join-Path $DirPath $subName
        if (Test-IsReparsePoint -Path $subPath) {
            throw "Security boundary violation: refusing to remove reparse point directory '$subPath'"
        }
        if (Test-Path -LiteralPath $subPath) {
            Remove-DirectoryTreeNoReparse -DirPath $subPath
        }
    }

    # Verify nothing remains in StateDir besides the product root marker before deleting final proof!
    foreach ($rem in @(Get-ChildItem -LiteralPath $DirPath -Force -ErrorAction Stop)) {
        if (($rem.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
            throw "Security boundary violation: unexpected reparse point '$($rem.FullName)' before final proof deletion"
        }
        if ($rem.Name.ToLowerInvariant() -ne $ProductMarkerFileName) {
            throw "Unexpected remaining entry '$($rem.FullName)' inside StateDir; preserving '$ProductMarkerFileName' for retry"
        }
    }

    # 3) Remove `.claude-guard-product-root` ONLY as the very last file step, then empty root dir.
    $markerPath = Join-Path $DirPath $ProductMarkerFileName
    if (Test-IsReparsePoint -Path $markerPath) {
        throw "Security boundary violation: refusing to remove reparse point '$markerPath'"
    }
    if (Test-Path -LiteralPath $markerPath -PathType Leaf) {
        [System.IO.File]::Delete($markerPath)
    }
    Remove-DirectoryTreeNoReparse -DirPath $DirPath
}

function Invoke-FlushWindowsDns {
    & ipconfig.exe /flushdns | Out-Null
    if ($LASTEXITCODE -ne 0) {
        Write-Warning "ipconfig.exe /flushdns returned exit code $LASTEXITCODE"
    }
}

function Invoke-WindowsUninstallTransaction {
    param(
        [Parameter(Mandatory = $true)][string]$StateDirPath,
        [string]$InstallDirPath = "",
        [string]$OfficialDefaultStatePath = (Join-Path $env:ProgramData "ClaudeGuard"),
        [switch]$SkipFlushDns
    )
    $resolvedStateDir = Assert-StateRootIdentityBeforeDelete -TargetPath $StateDirPath -OfficialDefaultPath $OfficialDefaultStatePath
    $resolvedInstallDir = ""
    if (-not [string]::IsNullOrWhiteSpace($InstallDirPath)) {
        $resolvedInstallDir = Resolve-ValidatedLocalAbsolutePath -TargetPath $InstallDirPath -Label "InstallDir"
        Assert-TrustedChain -TargetPath $resolvedInstallDir -Label "InstallDir"
    }

    $binDirPath = Join-Path $resolvedStateDir "bin"
    $dataDirPath = Join-Path $resolvedStateDir "data"
    $scriptsDirPath = Join-Path $resolvedStateDir "scripts"
    $ownershipMarkerFilePath = Join-Path $dataDirPath "managed-network-state.json"
    $retryScriptFilePath = Join-Path $scriptsDirPath "uninstall-cleanup.ps1"
    $productMarkerFilePath = Join-Path $resolvedStateDir $ProductMarkerFileName

    $ownershipStateObj = Read-TrustedOwnershipMarker -MarkerPath $ownershipMarkerFilePath
    Write-UninstallProductRootMarkerIfMissing -StateDirPath $resolvedStateDir
    Stop-ClaudeGuardScmAndProcesses -SvcName $ServiceName -BinDirPath $binDirPath -InstallDirPath $resolvedInstallDir

    # Run network ownership cleanup BEFORE removing SCM or product ownership proofs so failures preserve
    # everything needed for retry uninstall or reinstall!
    Write-Output "==> Checking Claude Guard network ownership record before route cleanup..."
    Invoke-WindowsNetworkOwnershipCleanup `
        -OwnershipState $ownershipStateObj `
        -StateDirPath $resolvedStateDir `
        -BinDirPath $binDirPath `
        -DataDirPath $dataDirPath `
        -OwnershipMarkerFilePath $ownershipMarkerFilePath `
        -RetryScriptFilePath $retryScriptFilePath `
        -ProductMarkerFilePath $productMarkerFilePath

    # Step 1 after network cleanup: remove volatile runtime files, logs, and recorded backups while keeping
    # `.claude-guard-product-root`, `teamkey.bin`, `bin\claude-guard-service.exe`, `scripts\uninstall-cleanup.ps1`,
    # and the SCM registration intact until all downstream steps finish.
    Remove-StateDirVolatileArtifacts -StateDirPath $resolvedStateDir -InstallDirPath $resolvedInstallDir

    Remove-ClaudeGuardScmService -SvcName $ServiceName

    if (-not $SkipFlushDns) {
        Write-Output "==> Flushing Windows DNS resolver cache..."
        Invoke-FlushWindowsDns
    }

    Write-Output "==> Removing protected ownership proof and state directory '$resolvedStateDir'..."
    Remove-StateDirOwnershipProofLast -DirPath $resolvedStateDir
}

Invoke-WindowsUninstallTransaction -StateDirPath $StateDir -InstallDirPath $InstallDir

Write-Output "Claude Guard Windows cleanup complete."
