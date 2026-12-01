#Requires -Version 5.1
#Requires -RunAsAdministrator
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)][string]$StageDir,
    [string]$InstallDir = (Join-Path $env:ProgramFiles "ClaudeGuard"),
    [string]$StateDir = (Join-Path $env:ProgramData "ClaudeGuard"),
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
# Aligns with crates/config-compiler/src/fs_trust.rs:
# - Ancestors (e.g. C:\ProgramData) may allow non-admins CreateFiles/CreateDirectories, but NEVER
#   Modify/Delete/WriteDac/WriteOwner/FullControl on the ancestor itself.
# - Target/leaf dirs and files forbid all write/create/append/modify/delete/ownership rights.
$AncestorModifyMask = [System.Security.AccessControl.FileSystemRights]::DeleteSubdirectoriesAndFiles `
    -bor [System.Security.AccessControl.FileSystemRights]::Delete `
    -bor [System.Security.AccessControl.FileSystemRights]::ChangePermissions `
    -bor [System.Security.AccessControl.FileSystemRights]::TakeOwnership `
    -bor [System.Security.AccessControl.FileSystemRights]::FullControl
$WriteRightsMask = [System.Security.AccessControl.FileSystemRights]::Write `
    -bor [System.Security.AccessControl.FileSystemRights]::WriteData `
    -bor [System.Security.AccessControl.FileSystemRights]::AppendData `
    -bor [System.Security.AccessControl.FileSystemRights]::Modify `
    -bor $AncestorModifyMask

function Test-IsReparsePoint {
    param([Parameter(Mandatory = $true)][string]$Path)
    if (-not (Test-Path -LiteralPath $Path)) {
        return $false
    }
    $item = Get-Item -LiteralPath $Path -Force
    return (($item.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0)
}

function Assert-NoReparseInAncestors {
    param(
        [Parameter(Mandatory = $true)][string]$TargetPath,
        [Parameter(Mandatory = $true)][string]$Label
    )
    $full = [System.IO.Path]::GetFullPath($TargetPath).TrimEnd('\')
    $root = [System.IO.Path]::GetPathRoot($full)
    if ([string]::IsNullOrWhiteSpace($root) -or $full.Length -le $root.Length) {
        throw "Invalid target path for ${Label}: $TargetPath"
    }
    $rel = $full.Substring($root.Length)
    $parts = $rel.Split('\', [System.StringSplitOptions]::RemoveEmptyEntries)
    $acc = $root.TrimEnd('\')
    foreach ($part in $parts) {
        $acc = "$acc\$part"
        if (Test-Path -LiteralPath $acc) {
            if (Test-IsReparsePoint -Path $acc) {
                throw "Security boundary violation ($Label): reparse point / junction rejected at '$acc'"
            }
        }
    }
}

function Assert-TrustedAdminExclusiveDir {
    param(
        [Parameter(Mandatory = $true)][string]$DirPath,
        [Parameter(Mandatory = $true)][string]$Label
    )
    Assert-NoReparseInAncestors -TargetPath $DirPath -Label $Label
    if (-not (Test-Path -LiteralPath $DirPath -PathType Container)) {
        throw "Required directory missing for ${Label}: $DirPath"
    }
    $acl = Get-Acl -LiteralPath $DirPath
    $ownerSid = $acl.GetOwner([System.Security.Principal.SecurityIdentifier]).Value
    if ($AdminOwners -notcontains $ownerSid) {
        throw "Security boundary violation ($Label): '$DirPath' owner '$ownerSid' is not SYSTEM or Administrators"
    }
    if (-not $acl.AreAccessRulesProtected) {
        throw "Security boundary violation ($Label): '$DirPath' must disable DACL inheritance"
    }
    $rules = @($acl.GetAccessRules($true, $true, [System.Security.Principal.SecurityIdentifier]))
    if ($rules.Count -eq 0) {
        throw "Security boundary violation ($Label): '$DirPath' has empty DACL"
    }
    foreach ($rule in $rules) {
        $sid = $rule.IdentityReference.Value
        if ($AdminOwners -notcontains $sid) {
            throw "Security boundary violation ($Label): '$DirPath' contains non-admin ACE for SID $sid"
        }
        if ($rule.AccessControlType -ne [System.Security.AccessControl.AccessControlType]::Allow) {
            throw "Security boundary violation ($Label): '$DirPath' contains unexpected non-Allow ACE"
        }
    }
}

function Assert-TrustedExistingTargetOrSubtree {
    param(
        [Parameter(Mandatory = $true)][string]$TargetPath,
        [Parameter(Mandatory = $true)][string]$Label,
        [switch]$AllowUsersReadOnly
    )
    $full = [System.IO.Path]::GetFullPath($TargetPath).TrimEnd('\')
    Assert-NoReparseInAncestors -TargetPath $full -Label $Label

    $parent = Split-Path -Parent $full
    if (-not [string]::IsNullOrWhiteSpace($parent) -and (Test-Path -LiteralPath $parent -PathType Container)) {
        $parentAcl = Get-Acl -LiteralPath $parent
        $parentOwner = $parentAcl.GetOwner([System.Security.Principal.SecurityIdentifier]).Value
        if ($SystemParentOwners -notcontains $parentOwner) {
            throw "Security boundary violation ($Label parent): '$parent' owner '$parentOwner' is untrusted"
        }
        foreach ($rule in @($parentAcl.GetAccessRules($true, $true, [System.Security.Principal.SecurityIdentifier]))) {
            if (($rule.PropagationFlags -band [System.Security.AccessControl.PropagationFlags]::InheritOnly) -ne 0) {
                continue
            }
            if ($rule.AccessControlType -eq [System.Security.AccessControl.AccessControlType]::Allow) {
                $sid = $rule.IdentityReference.Value
                $rawMask = [Int64]$rule.FileSystemRights
                $rawUnsafe = ($rawMask -band 0x500D0040) -ne 0
                if (($SystemParentOwners -notcontains $sid) -and ((($rule.FileSystemRights -band $AncestorModifyMask) -ne 0) -or $rawUnsafe)) {
                    throw "Security boundary violation ($Label parent): '$parent' grants modify/ownership right ($($rule.FileSystemRights)) to non-admin SID $sid"
                }
            }
        }
    }

    if (-not (Test-Path -LiteralPath $full)) {
        return
    }
    $rootItem = Get-Item -LiteralPath $full -Force
    if (-not $rootItem.PSIsContainer) {
        throw "Security boundary violation ($Label): expected directory at '$full', found file"
    }

    $pathsToCheck = @($full)
    foreach ($child in @(Get-ChildItem -LiteralPath $full -Recurse -Force -ErrorAction Stop)) {
        if (($child.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
            throw "Security boundary violation ($Label): pre-existing reparse point / junction rejected at '$($child.FullName)'"
        }
        $pathsToCheck += $child.FullName
    }

    foreach ($p in $pathsToCheck) {
        $acl = Get-Acl -LiteralPath $p
        $ownerSid = $acl.GetOwner([System.Security.Principal.SecurityIdentifier]).Value
        if ($AdminOwners -notcontains $ownerSid) {
            throw "Security boundary violation ($Label): pre-existing entry '$p' has untrusted owner '$ownerSid' (refusing in-place write/ACL append)"
        }
        foreach ($rule in @($acl.GetAccessRules($true, $true, [System.Security.Principal.SecurityIdentifier]))) {
            $sid = $rule.IdentityReference.Value
            if ($AdminOwners -contains $sid) {
                continue
            }
            if ($AllowUsersReadOnly -and $sid -eq $SidUsers.Value -and $rule.AccessControlType -eq [System.Security.AccessControl.AccessControlType]::Allow) {
                if (($rule.FileSystemRights -band $WriteRightsMask) -ne 0) {
                    throw "Security boundary violation ($Label): pre-existing entry '$p' grants non-admin write/modify right ($($rule.FileSystemRights)) to SID $sid"
                }
                continue
            }
            if ($rule.AccessControlType -eq [System.Security.AccessControl.AccessControlType]::Allow -and (($rule.FileSystemRights -band $WriteRightsMask) -ne 0)) {
                throw "Security boundary violation ($Label): pre-existing entry '$p' grants write/modify right ($($rule.FileSystemRights)) to non-admin SID $sid"
            }
        }
    }
}

function New-AdminOnlyDirectorySecurity {
    $sec = New-Object System.Security.AccessControl.DirectorySecurity
    $sec.SetOwner($SidAdmins)
    $sec.SetAccessRuleProtection($true, $false)
    $inherit = [System.Security.AccessControl.InheritanceFlags]::ContainerInherit -bor [System.Security.AccessControl.InheritanceFlags]::ObjectInherit
    $prop = [System.Security.AccessControl.PropagationFlags]::None
    $allow = [System.Security.AccessControl.AccessControlType]::Allow
    $full = [System.Security.AccessControl.FileSystemRights]::FullControl
    $sec.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule($SidSystem, $full, $inherit, $prop, $allow)))
    $sec.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule($SidAdmins, $full, $inherit, $prop, $allow)))
    return $sec
}

function New-StateRootDirectorySecurity {
    $sec = New-AdminOnlyDirectorySecurity
    $traverse = [System.Security.AccessControl.FileSystemRights]::ExecuteFile
    $sec.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule(
        $SidUsers,
        $traverse,
        [System.Security.AccessControl.InheritanceFlags]::None,
        [System.Security.AccessControl.PropagationFlags]::None,
        [System.Security.AccessControl.AccessControlType]::Allow
    )))
    return $sec
}

function New-UsersReadExecuteDirectorySecurity {
    $sec = New-AdminOnlyDirectorySecurity
    $inherit = [System.Security.AccessControl.InheritanceFlags]::ContainerInherit -bor [System.Security.AccessControl.InheritanceFlags]::ObjectInherit
    $rx = [System.Security.AccessControl.FileSystemRights]::ReadAndExecute
    $sec.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule(
        $SidUsers,
        $rx,
        $inherit,
        [System.Security.AccessControl.PropagationFlags]::None,
        [System.Security.AccessControl.AccessControlType]::Allow
    )))
    return $sec
}

function Set-ExactProtectedFileAcl {
    param(
        [Parameter(Mandatory = $true)][string]$Path,
        [switch]$AllowUsersReadExecute
    )
    if (Test-IsReparsePoint -Path $Path) {
        throw "Refusing to set ACL on reparse point file '$Path'"
    }
    $acl = Get-Acl -LiteralPath $Path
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
    Set-Acl -LiteralPath $Path -AclObject $acl

    $verified = Get-Acl -LiteralPath $Path
    if (-not $verified.AreAccessRulesProtected) {
        throw "Failed enabling protected DACL on file '$Path'"
    }
    $ownerSid = $verified.GetOwner([System.Security.Principal.SecurityIdentifier]).Value
    if ($AdminOwners -notcontains $ownerSid) {
        throw "Failed locking owner of file '$Path' to SYSTEM/Administrators (got $ownerSid)"
    }
    foreach ($vRule in @($verified.GetAccessRules($true, $true, [System.Security.Principal.SecurityIdentifier]))) {
        if ($allowedSids -notcontains $vRule.IdentityReference.Value) {
            throw "Unexpected leftover file ACE for SID $($vRule.IdentityReference.Value) on '$Path'"
        }
    }
}

function Set-ExactProtectedDirectoryAcl {
    param(
        [Parameter(Mandatory = $true)][string]$Path,
        [Parameter(Mandatory = $true)][System.Security.AccessControl.FileSystemAccessRule[]]$DesiredRules,
        [Parameter(Mandatory = $true)][string[]]$AllowedSids
    )
    $acl = Get-Acl -LiteralPath $Path
    $acl.SetOwner($SidAdmins)
    $acl.SetAccessRuleProtection($true, $false)
    foreach ($existing in @($acl.GetAccessRules($true, $true, [System.Security.Principal.IdentityReference]))) {
        [void]$acl.RemoveAccessRuleAll($existing)
    }
    foreach ($desired in $DesiredRules) {
        [void]$acl.AddAccessRule($desired)
    }
    Set-Acl -LiteralPath $Path -AclObject $acl

    $verified = Get-Acl -LiteralPath $Path
    if (-not $verified.AreAccessRulesProtected) {
        throw "Failed enabling protected DACL on '$Path'"
    }
    $ownerSid = $verified.GetOwner([System.Security.Principal.SecurityIdentifier]).Value
    if ($AdminOwners -notcontains $ownerSid) {
        throw "Failed locking owner of '$Path' to SYSTEM/Administrators (got $ownerSid)"
    }
    foreach ($vRule in @($verified.GetAccessRules($true, $true, [System.Security.Principal.SecurityIdentifier]))) {
        if ($AllowedSids -notcontains $vRule.IdentityReference.Value) {
            throw "Unexpected leftover ACE for SID $($vRule.IdentityReference.Value) on '$Path'"
        }
    }
}

function Ensure-HardenedDirectory {
    param(
        [Parameter(Mandatory = $true)][string]$Path,
        [Parameter(Mandatory = $true)][System.Security.AccessControl.DirectorySecurity]$InitialSecurity,
        [Parameter(Mandatory = $true)][System.Security.AccessControl.FileSystemAccessRule[]]$DesiredRules,
        [Parameter(Mandatory = $true)][string[]]$AllowedSids
    )
    if (Test-IsReparsePoint -Path $Path) {
        throw "Refusing to operate on reparse point '$Path'"
    }
    if (-not (Test-Path -LiteralPath $Path)) {
        [void][System.IO.Directory]::CreateDirectory($Path, $InitialSecurity)
    }
    if (Test-IsReparsePoint -Path $Path) {
        throw "Directory became reparse point during creation: '$Path'"
    }
    $item = Get-Item -LiteralPath $Path -Force
    if (-not $item.PSIsContainer) {
        throw "Expected directory at '$Path', found regular file"
    }
    Set-ExactProtectedDirectoryAcl -Path $Path -DesiredRules $DesiredRules -AllowedSids $AllowedSids
}

function Publish-VerifiedFileAtomic {
    param(
        [Parameter(Mandatory = $true)][string]$SourcePath,
        [Parameter(Mandatory = $true)][string]$DestinationPath,
        [switch]$AllowUsersReadExecute
    )
    if (Test-IsReparsePoint -Path $SourcePath) {
        throw "Staging source is a reparse point: '$SourcePath'"
    }
    if (-not (Test-Path -LiteralPath $SourcePath -PathType Leaf)) {
        throw "Missing staging source file: '$SourcePath'"
    }
    $dstDir = Split-Path -Parent $DestinationPath
    if (Test-IsReparsePoint -Path $dstDir) {
        throw "Destination parent is a reparse point: '$dstDir'"
    }
    if ((Test-Path -LiteralPath $DestinationPath) -and (Test-IsReparsePoint -Path $DestinationPath)) {
        throw "Refusing to overwrite destination reparse point: '$DestinationPath'"
    }

    $tmpName = ".tmp-" + [Guid]::NewGuid().ToString("N")
    $tmpPath = Join-Path $dstDir $tmpName
    try {
        [System.IO.File]::Copy($SourcePath, $tmpPath, $true)
        Set-ExactProtectedFileAcl -Path $tmpPath -AllowUsersReadExecute:$AllowUsersReadExecute
        if (Test-Path -LiteralPath $DestinationPath) {
            [System.IO.File]::Delete($DestinationPath)
        }
        [System.IO.File]::Move($tmpPath, $DestinationPath)
        Set-ExactProtectedFileAcl -Path $DestinationPath -AllowUsersReadExecute:$AllowUsersReadExecute
    } finally {
        if (Test-Path -LiteralPath $tmpPath) {
            Remove-Item -LiteralPath $tmpPath -Force -ErrorAction SilentlyContinue
        }
    }
}

function Assert-FileSha256 {
    param(
        [Parameter(Mandatory = $true)][string]$Path,
        [Parameter(Mandatory = $true)][string]$ExpectedSha256,
        [Parameter(Mandatory = $true)][string]$Label
    )
    if (Test-IsReparsePoint -Path $Path) {
        throw "Security boundary violation: $Label is a reparse point ($Path)"
    }
    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) {
        throw "Missing required file for ${Label}: $Path"
    }
    $actual = (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($actual -ne $ExpectedSha256.ToLowerInvariant()) {
        throw "SHA-256 verification failed for $Label ($Path): expected $ExpectedSha256, got $actual"
    }
}

function Stop-ExactTargetProcesses {
    param([Parameter(Mandatory = $true)][string[]]$TargetExePaths)
    $normalizedTargets = @($TargetExePaths | ForEach-Object { [System.IO.Path]::GetFullPath($_) })
    $matching = @(Get-CimInstance Win32_Process -ErrorAction SilentlyContinue | Where-Object {
        $exe = $_.ExecutablePath
        if ([string]::IsNullOrWhiteSpace($exe)) { return $false }
        $norm = [System.IO.Path]::GetFullPath($exe)
        return ($normalizedTargets -contains $norm)
    })

    if ($matching.Count -eq 0) {
        return
    }

    foreach ($proc in $matching) {
        Stop-Process -Id $proc.ProcessId -Force -ErrorAction Stop
    }

    $deadline = (Get-Date).AddSeconds(10)
    while ((Get-Date) -lt $deadline) {
        $remaining = @(Get-CimInstance Win32_Process -ErrorAction SilentlyContinue | Where-Object {
            $exe = $_.ExecutablePath
            if ([string]::IsNullOrWhiteSpace($exe)) { return $false }
            return ($normalizedTargets -contains [System.IO.Path]::GetFullPath($exe))
        })
        if ($remaining.Count -eq 0) {
            return
        }
        Start-Sleep -Milliseconds 200
    }
    throw "Timed out waiting for active processes ($($normalizedTargets -join ', ')) to exit before file replacement"
}

function Stop-ExistingServiceAndConfirmExit {
    param([Parameter(Mandatory = $true)][string]$Name)
    $svc = Get-Service -Name $Name -ErrorAction SilentlyContinue
    if ($null -eq $svc) {
        return
    }
    $cim = Get-CimInstance Win32_Service -Filter "Name='$Name'" -ErrorAction SilentlyContinue
    if ($null -ne $cim -and $cim.State -ne "Stopped") {
        & sc.exe stop $Name | Out-Null
        if ($LASTEXITCODE -ne 0 -and $LASTEXITCODE -ne 1062) {
            throw "sc.exe stop $Name failed with exit code $LASTEXITCODE"
        }
    }
    $deadline = (Get-Date).AddSeconds(25)
    while ((Get-Date) -lt $deadline) {
        $svc.Refresh()
        $cimNow = Get-CimInstance Win32_Service -Filter "Name='$Name'" -ErrorAction SilentlyContinue
        $svcPid = if ($null -ne $cimNow) { [int]$cimNow.ProcessId } else { 0 }
        $pidAlive = ($svcPid -gt 0) -and ($null -ne (Get-Process -Id $svcPid -ErrorAction SilentlyContinue))
        if ($svc.Status -eq [System.ServiceProcess.ServiceControllerStatus]::Stopped -and -not $pidAlive) {
            return
        }
        Start-Sleep -Milliseconds 250
    }
    throw "Existing service '$Name' did not reach STOPPED state before timeout; aborting before replacing binaries"
}

# 1. Verify the isolated staging directory itself BEFORE reading or running anything from it!
Assert-TrustedAdminExclusiveDir -DirPath $StageDir -Label "install stage"
Assert-TrustedAdminExclusiveDir -DirPath $PSScriptRoot -Label "install scripts stage"

$StagedManifest = Join-Path $StageDir "assets-manifest.json"
$StagedServiceExe = Join-Path $StageDir "bin\claude-guard-service.exe"
$StagedMihomoExe = Join-Path $StageDir "bin\mihomo.exe"
$StagedGeoip = Join-Path $StageDir "data\geoip.metadb"
$StagedGeosite = Join-Path $StageDir "data\geosite.dat"
$StagedUiExe = Join-Path $StageDir "ui\claude-guard-ui.exe"
$StagedUninstallScript = Join-Path $StageDir "scripts\uninstall-cleanup.ps1"

if (Test-Path -LiteralPath $StagedManifest -PathType Leaf) {
    if (Test-IsReparsePoint -Path $StagedManifest) {
        throw "Staged assets-manifest.json is a reparse point"
    }
    $manifest = Get-Content -LiteralPath $StagedManifest -Raw | ConvertFrom-Json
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

# 2. Verify all staged binaries/assets BEFORE touching target directories!
Assert-FileSha256 -Path $StagedMihomoExe -ExpectedSha256 $MihomoSha256 -Label "staged mihomo.exe"
Assert-FileSha256 -Path $StagedGeoip -ExpectedSha256 $GeoipSha256 -Label "staged geoip.metadb"
Assert-FileSha256 -Path $StagedGeosite -ExpectedSha256 $GeositeSha256 -Label "staged geosite.dat"
if (-not (Test-Path -LiteralPath $StagedServiceExe -PathType Leaf) -or (Test-IsReparsePoint -Path $StagedServiceExe)) {
    throw "Missing or invalid staged claude-guard-service.exe at $StagedServiceExe"
}
if (-not (Test-Path -LiteralPath $StagedUiExe -PathType Leaf) -or (Test-IsReparsePoint -Path $StagedUiExe)) {
    throw "Missing or invalid staged claude-guard-ui.exe at $StagedUiExe"
}
if (-not (Test-Path -LiteralPath $StagedUninstallScript -PathType Leaf) -or (Test-IsReparsePoint -Path $StagedUninstallScript)) {
    throw "Missing or invalid staged uninstall-cleanup.ps1 at $StagedUninstallScript"
}
if (-not (Test-Path -LiteralPath $StagedManifest -PathType Leaf)) {
    throw "Missing staged assets-manifest.json at $StagedManifest"
}

# 3. P1-05: Enforce release-trust-root verification of staged claude-guard-service.exe!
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
    if (-not [bool]$buildInfo.release_trust_root -or [bool]$buildInfo.is_placeholder_pubkey -or ($buildInfo.builtin_pubkey_b64 -eq $PlaceholderB64) -or ($buildInfo.pubkey_sha256.ToLowerInvariant() -eq $PlaceholderSha256)) {
        throw "Refusing to install non-release-trust-root or placeholder-key service binary without -AllowDevService"
    }
}
if (-not [string]::IsNullOrWhiteSpace($ExpectedPubkeySha256)) {
    if ($ExpectedPubkeySha256 -notmatch '^[0-9a-fA-F]{64}$') {
        throw "ExpectedPubkeySha256 must be a 64-hex string"
    }
    if ($buildInfo.pubkey_sha256.ToLowerInvariant() -ne $ExpectedPubkeySha256.ToLowerInvariant()) {
        throw "Service pubkey_sha256 mismatch: expected $ExpectedPubkeySha256, got $($buildInfo.pubkey_sha256)"
    }
}

$StagedServiceSha256 = (Get-FileHash -LiteralPath $StagedServiceExe -Algorithm SHA256).Hash.ToLowerInvariant()

# 4. Compute destination paths and validate existing ancestor + target trust boundaries BEFORE touching them!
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

Assert-TrustedExistingTargetOrSubtree -TargetPath $StateDir -Label "StateDir (%ProgramData%\ClaudeGuard)" -AllowUsersReadOnly
Assert-TrustedExistingTargetOrSubtree -TargetPath $InstallDir -Label "InstallDir (%ProgramFiles%\ClaudeGuard)" -AllowUsersReadOnly

# 5. P1-07: Stop prior service & confirm exit BEFORE replacing binaries!
Stop-ExistingServiceAndConfirmExit -Name $ServiceName
Stop-ExactTargetProcesses -TargetExePaths @($ServiceExe, $MihomoExe, $PeerExePath)

# 6. P0-01: Lock down target directories with SetAccessRuleProtection($true, $false) + stripped
#    non-whitelist ACEs BEFORE copying any files!
$secStateRoot = New-StateRootDirectorySecurity
$secBinAndUi = New-UsersReadExecuteDirectorySecurity
$secServiceOnly = New-AdminOnlyDirectorySecurity

$rulesStateRoot = @($secStateRoot.GetAccessRules($true, $false, [System.Security.Principal.SecurityIdentifier]))
$rulesBinAndUi = @($secBinAndUi.GetAccessRules($true, $false, [System.Security.Principal.SecurityIdentifier]))
$rulesServiceOnly = @($secServiceOnly.GetAccessRules($true, $false, [System.Security.Principal.SecurityIdentifier]))
$sidsAdminsAndUsers = @($SidSystem.Value, $SidAdmins.Value, $SidUsers.Value)

Ensure-HardenedDirectory -Path $StateDir -InitialSecurity $secStateRoot -DesiredRules $rulesStateRoot -AllowedSids $sidsAdminsAndUsers
Ensure-HardenedDirectory -Path $BinDir -InitialSecurity $secBinAndUi -DesiredRules $rulesBinAndUi -AllowedSids $sidsAdminsAndUsers
Ensure-HardenedDirectory -Path $DataDir -InitialSecurity $secServiceOnly -DesiredRules $rulesServiceOnly -AllowedSids $AdminOwners
Ensure-HardenedDirectory -Path $LogsDir -InitialSecurity $secServiceOnly -DesiredRules $rulesServiceOnly -AllowedSids $AdminOwners
Ensure-HardenedDirectory -Path $ScriptsDir -InitialSecurity $secServiceOnly -DesiredRules $rulesServiceOnly -AllowedSids $AdminOwners
Ensure-HardenedDirectory -Path $InstallDir -InitialSecurity $secBinAndUi -DesiredRules $rulesBinAndUi -AllowedSids $sidsAdminsAndUsers

# Reset/harden any existing files inside StateDir & InstallDir before replacement.
foreach ($dirPair in @(
    @{ Path = $BinDir; Rx = $true },
    @{ Path = $InstallDir; Rx = $true },
    @{ Path = $DataDir; Rx = $false },
    @{ Path = $LogsDir; Rx = $false },
    @{ Path = $ScriptsDir; Rx = $false }
)) {
    foreach ($existingFile in @(Get-ChildItem -LiteralPath $dirPair.Path -File -Force -ErrorAction SilentlyContinue)) {
        Set-ExactProtectedFileAcl -Path $existingFile.FullName -AllowUsersReadExecute:($dirPair.Rx)
    }
}
if (Test-Path -LiteralPath $DestManifest -PathType Leaf) {
    Set-ExactProtectedFileAcl -Path $DestManifest
}

# 7. Atomically publish verified payload files into the already-hardened target directories.
Publish-VerifiedFileAtomic -SourcePath $StagedUiExe -DestinationPath $PeerExePath -AllowUsersReadExecute
Publish-VerifiedFileAtomic -SourcePath $StagedServiceExe -DestinationPath $ServiceExe -AllowUsersReadExecute
Publish-VerifiedFileAtomic -SourcePath $StagedMihomoExe -DestinationPath $MihomoExe -AllowUsersReadExecute
Publish-VerifiedFileAtomic -SourcePath $StagedGeoip -DestinationPath $GeoipPath
Publish-VerifiedFileAtomic -SourcePath $StagedGeosite -DestinationPath $GeositePath
Publish-VerifiedFileAtomic -SourcePath $StagedManifest -DestinationPath $DestManifest
Publish-VerifiedFileAtomic -SourcePath $StagedUninstallScript -DestinationPath $DestUninstallScript

# Re-verify hashes AFTER final disk write inside hardened directories.
Assert-FileSha256 -Path $ServiceExe -ExpectedSha256 $StagedServiceSha256 -Label "installed claude-guard-service.exe"
Assert-FileSha256 -Path $MihomoExe -ExpectedSha256 $MihomoSha256 -Label "installed mihomo.exe"
Assert-FileSha256 -Path $GeoipPath -ExpectedSha256 $GeoipSha256 -Label "installed geoip.metadb"
Assert-FileSha256 -Path $GeositePath -ExpectedSha256 $GeositeSha256 -Label "installed geosite.dat"

# 8. Register / update Windows Service and fail closed on MARKED_FOR_DELETE (1072) or SCM errors.
$binPathCmd = "`"$ServiceExe`" --service --endpoint \\.\pipe\claude-guard --mihomo-bin `"$MihomoExe`" --mihomo-sha256 $MihomoSha256 --data-dir `"$DataDir`" --geoip-sha256 $GeoipSha256 --geosite-sha256 $GeositeSha256 --runtime-yaml `"$RuntimeYaml`" --teamkey-path `"$TeamkeyPath`" --handshake-token-file `"$HandshakeTokenPath`" --allow-peer-exe `"$PeerExePath`""

if ($null -eq (Get-Service -Name $ServiceName -ErrorAction SilentlyContinue)) {
    New-Service `
        -Name $ServiceName `
        -BinaryPathName $binPathCmd `
        -DisplayName $DisplayName `
        -Description $Description `
        -StartupType Automatic | Out-Null
} else {
    & sc.exe config $ServiceName start= auto obj= LocalSystem DisplayName= $DisplayName | Out-Null
    if ($LASTEXITCODE -eq 1072) {
        throw "Service '$ServiceName' is marked for deletion (ERROR_SERVICE_MARKED_FOR_DELETE / 1072). Close any SCM tools / reboot Windows and re-run installation."
    }
    if ($LASTEXITCODE -ne 0) {
        throw "sc.exe config $ServiceName failed with exit code $LASTEXITCODE"
    }
    Set-ItemProperty -LiteralPath "HKLM:\SYSTEM\CurrentControlSet\Services\$ServiceName" -Name "ImagePath" -Value $binPathCmd
    & sc.exe description $ServiceName $Description | Out-Null
    if ($LASTEXITCODE -ne 0) {
        throw "sc.exe description $ServiceName failed with exit code $LASTEXITCODE"
    }
}

& sc.exe failure $ServiceName reset= 86400 actions= restart/3000/restart/5000/restart/10000 | Out-Null
if ($LASTEXITCODE -ne 0) {
    throw "sc.exe failure $ServiceName failed with exit code $LASTEXITCODE"
}
& sc.exe failureflag $ServiceName 1 | Out-Null
if ($LASTEXITCODE -ne 0) {
    throw "sc.exe failureflag $ServiceName failed with exit code $LASTEXITCODE"
}

if (-not $SkipStart) {
    & sc.exe start $ServiceName | Out-Null
    if ($LASTEXITCODE -eq 1072) {
        throw "Service '$ServiceName' cannot start because it is marked for deletion (1072). Reboot Windows and retry."
    }
    if ($LASTEXITCODE -ne 0) {
        throw "sc.exe start $ServiceName failed with exit code $LASTEXITCODE"
    }
    $startDeadline = (Get-Date).AddSeconds(20)
    $svcStart = Get-Service -Name $ServiceName
    while ((Get-Date) -lt $startDeadline) {
        $svcStart.Refresh()
        if ($svcStart.Status -eq [System.ServiceProcess.ServiceControllerStatus]::Running) {
            break
        }
        if ($svcStart.Status -eq [System.ServiceProcess.ServiceControllerStatus]::Stopped) {
            throw "ClaudeGuardService stopped unexpectedly during startup; inspect logs"
        }
        Start-Sleep -Milliseconds 250
    }
    $svcStart.Refresh()
    if ($svcStart.Status -ne [System.ServiceProcess.ServiceControllerStatus]::Running) {
        throw "ClaudeGuardService did not reach RUNNING status within timeout (current: $($svcStart.Status))"
    }
}
