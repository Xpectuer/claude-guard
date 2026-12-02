#Requires -Version 5.1
#Requires -RunAsAdministrator
[CmdletBinding()]
param(
    [string]$StateDir = (Join-Path $env:ProgramData "ClaudeGuard"),
    [string]$InstallDir = ""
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
    $parts = $full.Substring($root.Length).Split('\', [System.StringSplitOptions]::RemoveEmptyEntries)
    $cur = $root.TrimEnd('\')
    for ($i = 0; $i -lt $parts.Count; $i++) {
        $cur = "$cur\$($parts[$i])"
        if (-not (Test-Path -LiteralPath $cur)) { break }
        if ($i -le 0) {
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
    return (Get-Content -LiteralPath $MarkerPath -Raw -ErrorAction Stop | ConvertFrom-Json)
}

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
    return $full
}

function Test-WindowsLegacyRootLooksGenuine {
    param([Parameter(Mandatory = $true)][string]$RootDir)
    $entries = @(Get-ChildItem -LiteralPath $RootDir -Force -ErrorAction Stop)
    if ($entries.Count -eq 0) {
        return $true
    }
    $hasUnmistakableProof = $false
    foreach ($entry in $entries) {
        if (($entry.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
            return $false
        }
        $nameLower = $entry.Name.ToLowerInvariant()
        if (-not $entry.PSIsContainer) {
            if ($nameLower -in @("teamkey.bin", "ipc-handshake.token")) {
                $hasUnmistakableProof = $true
            } elseif ($nameLower -eq "assets-manifest.json") {
                # Generic manifest alone is not unmistakable proof.
            } else {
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
                        if ($subLower -eq "claude-guard-service.exe") { $hasUnmistakableProof = $true }
                    }
                    "data" {
                        if ($subLower -notin @("geoip.metadb", "geosite.dat", "runtime.yaml", "mihomo.state.json", "managed-network-state.json")) { return $false }
                        if ($subLower -in @("runtime.yaml", "mihomo.state.json")) { $hasUnmistakableProof = $true }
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
    return $hasUnmistakableProof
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
        return $full
    }

    $officialFull = [System.IO.Path]::GetFullPath($OfficialDefaultPath).TrimEnd('\')
    if ([string]::Equals($full, $officialFull, [System.StringComparison]::OrdinalIgnoreCase) -and
        (Test-WindowsLegacyRootLooksGenuine -RootDir $full)) {
        return $full
    }

    throw "Security boundary violation (StateDir): refusing to stop service or delete unverified directory '$full' lacking valid .claude-guard-product-root"
}

$StateDir = Assert-StateRootIdentityBeforeDelete -TargetPath $StateDir
if (-not [string]::IsNullOrWhiteSpace($InstallDir)) {
    $InstallDir = Resolve-ValidatedLocalAbsolutePath -TargetPath $InstallDir -Label "InstallDir"
}

$BinDir = Join-Path $StateDir "bin"
$DataDir = Join-Path $StateDir "data"
$ScriptsDir = Join-Path $StateDir "scripts"
$OwnershipMarkerPath = Join-Path $DataDir "managed-network-state.json"
$RetryScriptPath = Join-Path $ScriptsDir "uninstall-cleanup.ps1"
$ProductMarkerPath = Join-Path $StateDir $ProductMarkerFileName

Assert-TrustedChain -TargetPath $StateDir -Label "StateDir"
if (-not [string]::IsNullOrWhiteSpace($InstallDir)) {
    Assert-TrustedChain -TargetPath $InstallDir -Label "InstallDir"
}

$ownershipState = Read-TrustedOwnershipMarker -MarkerPath $OwnershipMarkerPath

Write-Output "==> Stopping and removing Windows service '$ServiceName'..."
& sc.exe qc $ServiceName | Out-Null
$qcRc = $LASTEXITCODE
if ($qcRc -eq 1072) {
    throw "ClaudeGuardService is already marked for deletion (1072); reboot Windows or close SCM tools and retry uninstall"
} elseif ($qcRc -ne 0 -and $qcRc -ne 1060) {
    throw "Failed querying Windows SCM for '$ServiceName' (sc.exe qc win32 error $qcRc)"
}

if ($qcRc -eq 0) {
    $cim = Get-CimInstance Win32_Service -Filter "Name='$ServiceName'" -ErrorAction Stop
    if ($null -eq $cim) {
        throw "SCM reported '$ServiceName' present but Win32_Service returned null"
    }
    $svcPid = [int]$cim.ProcessId
    $svcHandle = [IntPtr]::Zero
    if ($svcPid -gt 0) {
        $pSvc = Get-CimProcessStrict -ProcessId $svcPid
        if ($null -eq $pSvc) {
            $recheck = Get-CimInstance Win32_Service -Filter "Name='$ServiceName'" -ErrorAction Stop
            if ($null -ne $recheck -and ([int]$recheck.ProcessId -eq $svcPid) -and ($recheck.State -ne "Stopped")) {
                throw "Fail-closed: Win32_Service reports active PID $svcPid for '$ServiceName' but Win32_Process returned null"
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
            $svcHandle = Open-VerifiedProcessHandle -ProcessId $svcPid -ExpectedCreationDate $pSvc.CreationDate -ExpectedExePath $svcExeExpect
        }
    }

    try {
        if ($cim.State -ne "Stopped") {
            & sc.exe stop $ServiceName | Out-Null
            if ($LASTEXITCODE -ne 0 -and $LASTEXITCODE -ne 1062) {
                throw "sc.exe stop $ServiceName failed (exit $LASTEXITCODE); leaving files intact for retry"
            }
            if ($svcHandle -ne [IntPtr]::Zero) {
                $waitRc = [ClaudeGuardNative.ProcessGuard]::WaitForSingleObject($svcHandle, 25000)
                if ($waitRc -ne [ClaudeGuardNative.ProcessGuard]::WAIT_OBJECT_0) {
                    throw "Timed out waiting on Win32 handle for service PID $svcPid (wait=$waitRc); preserving files for retry"
                }
            }
            $deadline = (Get-Date).AddSeconds(25)
            while ((Get-Date) -lt $deadline) {
                $cimNow = Get-CimInstance Win32_Service -Filter "Name='$ServiceName'" -ErrorAction Stop
                if ($null -ne $cimNow -and $cimNow.State -eq "Stopped") {
                    break
                }
                Start-Sleep -Milliseconds 250
            }
            $cimFinal = Get-CimInstance Win32_Service -Filter "Name='$ServiceName'" -ErrorAction Stop
            if ($null -ne $cimFinal -and $cimFinal.State -ne "Stopped") {
                throw "ClaudeGuardService did not finish stopping within timeout; preserving files for retry"
            }
        } elseif ($svcHandle -ne [IntPtr]::Zero) {
            $waitRc = [ClaudeGuardNative.ProcessGuard]::WaitForSingleObject($svcHandle, 25000)
            if ($waitRc -ne [ClaudeGuardNative.ProcessGuard]::WAIT_OBJECT_0) {
                throw "Service PID $svcPid still alive despite Stopped state (wait=$waitRc); preserving files for retry"
            }
        }
    } finally {
        if ($svcHandle -ne [IntPtr]::Zero) {
            [void][ClaudeGuardNative.ProcessGuard]::CloseHandle($svcHandle)
        }
    }

    # Release WMI/ServiceController references cleanly before sc.exe delete, then verify 1060!
    $cim = $null
    [GC]::Collect()
    [GC]::WaitForPendingFinalizers()

    & sc.exe delete $ServiceName | Out-Null
    $delRc = $LASTEXITCODE
    if ($delRc -eq 1072) {
        throw "ClaudeGuardService is marked for deletion (1072); close SCM handles or reboot and retry uninstall"
    }
    if ($delRc -ne 0 -and $delRc -ne 1060) {
        throw "sc.exe delete $ServiceName failed with exit code $delRc"
    }

    $delDeadline = (Get-Date).AddSeconds(10)
    $deletedConfirmed = $false
    while ((Get-Date) -lt $delDeadline) {
        & sc.exe qc $ServiceName | Out-Null
        if ($LASTEXITCODE -eq 1060) {
            $deletedConfirmed = $true
            break
        }
        Start-Sleep -Milliseconds 250
    }
    if (-not $deletedConfirmed) {
        throw "Failed confirming ClaudeGuardService deletion (sc.exe qc did not return 1060 within timeout)"
    }
}

Write-Output "==> Verifying exit of exact Claude Guard processes (OpenProcess + CreationTime + ExecutablePath)..."
$targetExes = @(
    [System.IO.Path]::GetFullPath((Join-Path $BinDir "claude-guard-service.exe")).ToLowerInvariant(),
    [System.IO.Path]::GetFullPath((Join-Path $BinDir "mihomo.exe")).ToLowerInvariant()
)
if (-not [string]::IsNullOrWhiteSpace($InstallDir)) {
    $targetExes += [System.IO.Path]::GetFullPath((Join-Path $InstallDir "claude-guard-ui.exe")).ToLowerInvariant()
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
        # Preserve product-root ownership marker (or legacy ownership proof files when unmarked) alongside
        # managed-network-state.json and retry script so retry uninstall OR reinstall keeps passing strict gates!
        $keepPaths = @(
            $ProductMarkerFilePath,
            $OwnershipMarkerFilePath,
            $RetryScriptFilePath,
            (Join-Path $BinDirPath "claude-guard-service.exe"),
            (Join-Path $StateDirPath "teamkey.bin"),
            (Join-Path $StateDirPath "ipc-handshake.token"),
            (Join-Path $DataDirPath "geoip.metadb"),
            (Join-Path $DataDirPath "runtime.yaml"),
            (Join-Path $DataDirPath "mihomo.state.json")
        )
        if ($null -ne (Get-Item -LiteralPath $OwnershipMarkerFilePath -Force -ErrorAction SilentlyContinue)) {
            Remove-StateDirExceptRetainedPaths -RootDir $StateDirPath -PathsToKeep $keepPaths
        }
        throw "Route ownership cleanup failed; retained $OwnershipMarkerFilePath, ownership proof, and $RetryScriptFilePath for retry: $_"
    }
}

Write-Output "==> Checking Claude Guard network ownership record before route cleanup..."
Invoke-WindowsNetworkOwnershipCleanup `
    -OwnershipState $ownershipState `
    -StateDirPath $StateDir `
    -BinDirPath $BinDir `
    -DataDirPath $DataDir `
    -OwnershipMarkerFilePath $OwnershipMarkerPath `
    -RetryScriptFilePath $RetryScriptPath `
    -ProductMarkerFilePath $ProductMarkerPath

Write-Output "==> Removing protected state directory '$StateDir'..."
Remove-DirectoryTreeNoReparse -DirPath $StateDir

Write-Output "==> Flushing Windows DNS resolver cache..."
& ipconfig.exe /flushdns | Out-Null
if ($LASTEXITCODE -ne 0) {
    Write-Warning "ipconfig.exe /flushdns returned exit code $LASTEXITCODE"
}

Write-Output "Claude Guard Windows cleanup complete."
