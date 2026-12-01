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

function Assert-TrustedAdminExclusiveDir {
    param(
        [Parameter(Mandatory = $true)][string]$DirPath,
        [Parameter(Mandatory = $true)][string]$Label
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
    Assert-PathDaclSafe -Path $full -TrustedOwners $AdminOwners -ForbiddenBitMask $LeafWriteMask64 -Label $Label
    $acl = Get-Acl -LiteralPath $full -ErrorAction Stop
    if (-not $acl.AreAccessRulesProtected) {
        throw "Security boundary violation ($Label): '$full' must protect DACL against inheritance"
    }
    foreach ($rule in @($acl.GetAccessRules($true, $true, [System.Security.Principal.SecurityIdentifier]))) {
        if (($AdminOwners -notcontains $rule.IdentityReference.Value) -or ($rule.AccessControlType -ne [System.Security.AccessControl.AccessControlType]::Allow)) {
            throw "Security boundary violation ($Label): '$full' contains non-admin or non-Allow ACE for SID $($rule.IdentityReference.Value)"
        }
    }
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
        $rules += (New-Object System.Security.AccessControl.FileSystemAccessRule(
            $SidUsers,
            [System.Security.AccessControl.FileSystemRights]::ExecuteFile,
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
    foreach ($existing in @($acl.GetAccessRules($true, $true, [System.Security.Principal.IdentityReference]))) {
        [void]$acl.RemoveAccessRuleAll($existing)
    }
    foreach ($desired in $DesiredRules) {
        [void]$acl.AddAccessRule($desired)
    }
    Set-Acl -LiteralPath $Path -AclObject $acl -ErrorAction Stop

    $verified = Get-Acl -LiteralPath $Path -ErrorAction Stop
    if (-not $verified.AreAccessRulesProtected) {
        throw "Failed enabling protected DACL on '$Path'"
    }
    $ownerSid = $verified.GetOwner([System.Security.Principal.SecurityIdentifier]).Value
    if ($AdminOwners -notcontains $ownerSid) {
        throw "Failed locking owner of '$Path' to SYSTEM/Administrators (got $ownerSid)"
    }
    $vRules = @($verified.GetAccessRules($true, $true, [System.Security.Principal.SecurityIdentifier]))
    if ($vRules.Count -ne $AllowedSids.Count) {
        throw "Unexpected ACE count ($($vRules.Count) vs $($AllowedSids.Count)) on '$Path'"
    }
    foreach ($vRule in $vRules) {
        if (($AllowedSids -notcontains $vRule.IdentityReference.Value) -or ($vRule.AccessControlType -ne [System.Security.AccessControl.AccessControlType]::Allow)) {
            throw "Unexpected leftover or non-Allow ACE for SID $($vRule.IdentityReference.Value) on '$Path'"
        }
    }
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
    foreach ($existing in @($acl.GetAccessRules($true, $true, [System.Security.Principal.IdentityReference]))) {
        [void]$acl.RemoveAccessRuleAll($existing)
    }
    $allow = [System.Security.AccessControl.AccessControlType]::Allow
    $full = [System.Security.AccessControl.FileSystemRights]::FullControl
    [void]$acl.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule($SidSystem, $full, $allow)))
    [void]$acl.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule($SidAdmins, $full, $allow)))
    $allowedSids = @($SidSystem.Value, $SidAdmins.Value)
    if ($AllowUsersReadExecute) {
        $rx = [System.Security.AccessControl.FileSystemRights]::ReadAndExecute
        [void]$acl.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule($SidUsers, $rx, $allow)))
        $allowedSids += $SidUsers.Value
    }
    Set-Acl -LiteralPath $Path -AclObject $acl -ErrorAction Stop

    $verified = Get-Acl -LiteralPath $Path -ErrorAction Stop
    if (-not $verified.AreAccessRulesProtected) {
        throw "Failed enabling protected DACL on file '$Path'"
    }
    $ownerSid = $verified.GetOwner([System.Security.Principal.SecurityIdentifier]).Value
    if ($AdminOwners -notcontains $ownerSid) {
        throw "Failed locking owner of file '$Path' to SYSTEM/Administrators (got $ownerSid)"
    }
    $vRules = @($verified.GetAccessRules($true, $true, [System.Security.Principal.SecurityIdentifier]))
    if ($vRules.Count -ne $allowedSids.Count) {
        throw "Unexpected file ACE count on '$Path'"
    }
    foreach ($vRule in $vRules) {
        if (($allowedSids -notcontains $vRule.IdentityReference.Value) -or ($vRule.AccessControlType -ne [System.Security.AccessControl.AccessControlType]::Allow)) {
            throw "Unexpected leftover file ACE for SID $($vRule.IdentityReference.Value) on '$Path'"
        }
    }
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
            [void]$script:PublishedRollbackLog.Add(@{ Dest = $DestinationPath; Backup = $bakPath; Rx = [bool]$AllowUsersReadExecute })
        } else {
            [System.IO.File]::Move($tmpPath, $DestinationPath)
            [void]$script:PublishedRollbackLog.Add(@{ Dest = $DestinationPath; Backup = $null; Rx = [bool]$AllowUsersReadExecute })
        }
        Set-ExactProtectedFileAcl -Path $DestinationPath -AllowUsersReadExecute:$AllowUsersReadExecute
    } finally {
        if (Test-Path -LiteralPath $tmpPath) {
            Remove-Item -LiteralPath $tmpPath -Force -ErrorAction SilentlyContinue
        }
    }
}

function Invoke-PublishRollback {
    for ($i = $script:PublishedRollbackLog.Count - 1; $i -ge 0; $i--) {
        $item = $script:PublishedRollbackLog[$i]
        try {
            if ($null -ne $item.Backup -and (Test-Path -LiteralPath $item.Backup -PathType Leaf)) {
                if (Test-Path -LiteralPath $item.Dest) {
                    [System.IO.File]::Replace($item.Backup, $item.Dest, $null, $true)
                } else {
                    [System.IO.File]::Move($item.Backup, $item.Dest)
                }
                Set-ExactProtectedFileAcl -Path $item.Dest -AllowUsersReadExecute:($item.Rx)
            } elseif (Test-Path -LiteralPath $item.Dest -PathType Leaf) {
                [System.IO.File]::Delete($item.Dest)
            }
        } catch {
            Write-Warning "Rollback warning on $($item.Dest): $_"
        }
    }
}

function Clear-PublishBackups {
    foreach ($item in $script:PublishedRollbackLog) {
        if ($null -ne $item.Backup -and (Test-Path -LiteralPath $item.Backup -PathType Leaf)) {
            Remove-Item -LiteralPath $item.Backup -Force -ErrorAction SilentlyContinue
        }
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
    $trackedCreated = $null
    if ($trackedPid -gt 0) {
        $pInfo = Get-CimInstance Win32_Process -Filter "ProcessId=$trackedPid" -ErrorAction SilentlyContinue
        if ($null -ne $pInfo) { $trackedCreated = $pInfo.CreationDate }
    }

    if ($cim.State -ne "Stopped") {
        & sc.exe stop $Name | Out-Null
        if ($LASTEXITCODE -ne 0 -and $LASTEXITCODE -ne 1062) {
            throw "sc.exe stop $Name failed with exit code $LASTEXITCODE"
        }
    }

    $deadline = (Get-Date).AddSeconds(25)
    while ((Get-Date) -lt $deadline) {
        $cimNow = Get-CimInstance Win32_Service -Filter "Name='$Name'" -ErrorAction Stop
        $pidAlive = $false
        if ($trackedPid -gt 0 -and $null -ne $trackedCreated) {
            $pNow = Get-CimInstance Win32_Process -Filter "ProcessId=$trackedPid" -ErrorAction SilentlyContinue
            if ($null -ne $pNow -and $pNow.CreationDate -eq $trackedCreated) { $pidAlive = $true }
        }
        if ($null -ne $cimNow -and $cimNow.State -eq "Stopped" -and -not $pidAlive) {
            return $true
        }
        Start-Sleep -Milliseconds 250
    }
    throw "Existing service '$Name' failed reaching STOPPED state or service PID failed to exit within 25s"
}

function Stop-ExactTargetProcesses {
    param([Parameter(Mandatory = $true)][string[]]$TargetExePaths)
    $normalizedTargets = @($TargetExePaths | ForEach-Object { [System.IO.Path]::GetFullPath($_).ToLowerInvariant() })
    $allProcs = @(Get-CimInstance Win32_Process -ErrorAction Stop)
    $tracked = @()
    foreach ($proc in $allProcs) {
        $exe = $proc.ExecutablePath
        if ([string]::IsNullOrWhiteSpace($exe)) { continue }
        $norm = [System.IO.Path]::GetFullPath($exe).ToLowerInvariant()
        if ($normalizedTargets -contains $norm) {
            $tracked += [PSCustomObject]@{ Pid = [int]$proc.ProcessId; Created = $proc.CreationDate; Exe = $norm }
        }
    }
    if ($tracked.Count -eq 0) {
        return
    }
    foreach ($t in $tracked) {
        $cur = Get-CimInstance Win32_Process -Filter "ProcessId=$($t.Pid)" -ErrorAction SilentlyContinue
        if ($null -ne $cur -and $cur.CreationDate -eq $t.Created -and $cur.ExecutablePath -and ([System.IO.Path]::GetFullPath($cur.ExecutablePath).ToLowerInvariant() -eq $t.Exe)) {
            Stop-Process -Id $t.Pid -Force -ErrorAction Stop
        }
    }
    $deadline = (Get-Date).AddSeconds(10)
    while ((Get-Date) -lt $deadline) {
        $stillAlive = $false
        foreach ($t in $tracked) {
            $cur = Get-CimInstance Win32_Process -Filter "ProcessId=$($t.Pid)" -ErrorAction SilentlyContinue
            if ($null -ne $cur -and $cur.CreationDate -eq $t.Created) {
                $stillAlive = $true
                break
            }
        }
        if (-not $stillAlive) { return }
        Start-Sleep -Milliseconds 200
    }
    throw "Timed out waiting for exact target processes ($($normalizedTargets -join ', ')) to exit"
}

# 1. Verify the isolated staging directory FIRST.
Assert-TrustedAdminExclusiveDir -DirPath $StageDir -Label "install stage"
Assert-TrustedAdminExclusiveDir -DirPath $PSScriptRoot -Label "install scripts stage"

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

# 3. Validate existing targets top-down and confirm prior service (no 1072!) & processes exited BEFORE modifying files!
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

Assert-TrustedTargetFromAncestors -TargetPath $StateDir -Label "StateDir (%ProgramData%\ClaudeGuard)"
Assert-TrustedTargetFromAncestors -TargetPath $InstallDir -Label "InstallDir (%ProgramFiles%\ClaudeGuard)"

$serviceAlreadyExists = Stop-ExistingServiceAndConfirmExit -Name $ServiceName
Stop-ExactTargetProcesses -TargetExePaths @($ServiceExe, $MihomoExe, $PeerExePath)

# 4. Harden destination directories BEFORE publishing files.
Ensure-HardenedDirectory -Path $StateDir -Mode "StateRoot"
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

# 5. Atomic same-volume replacement with rollback on failure.
try {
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

    $binPathCmd = "`"$ServiceExe`" --service --endpoint \\.\pipe\claude-guard --mihomo-bin `"$MihomoExe`" --mihomo-sha256 $MihomoSha256 --data-dir `"$DataDir`" --geoip-sha256 $GeoipSha256 --geosite-sha256 $GeositeSha256 --runtime-yaml `"$RuntimeYaml`" --teamkey-path `"$TeamkeyPath`" --handshake-token-file `"$HandshakeTokenPath`" --allow-peer-exe `"$PeerExePath`""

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
    Clear-PublishBackups
} catch {
    Invoke-PublishRollback
    Clear-PublishBackups
    throw
}
