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
$BinDir = Join-Path $StateDir "bin"
$DataDir = Join-Path $StateDir "data"
$OwnershipMarkerPath = Join-Path $DataDir "managed-network-state.json"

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

function Remove-StateDirExceptRetainedMarker {
    param(
        [Parameter(Mandatory = $true)][string]$RootDir,
        [Parameter(Mandatory = $true)][string]$MarkerToKeep
    )
    $normKeep = [System.IO.Path]::GetFullPath($MarkerToKeep).ToLowerInvariant()
    $normData = [System.IO.Path]::GetFullPath((Split-Path -Parent $MarkerToKeep)).ToLowerInvariant()
    if (-not (Test-Path -LiteralPath $RootDir)) { return }
    foreach ($entry in @(Get-ChildItem -LiteralPath $RootDir -Force -ErrorAction Stop)) {
        $normEntry = [System.IO.Path]::GetFullPath($entry.FullName).ToLowerInvariant()
        if ($normEntry -eq $normData) {
            foreach ($df in @(Get-ChildItem -LiteralPath $entry.FullName -Force -ErrorAction Stop)) {
                $normDf = [System.IO.Path]::GetFullPath($df.FullName).ToLowerInvariant()
                if ($normDf -ne $normKeep) {
                    if ($df.PSIsContainer) { Remove-DirectoryTreeNoReparse -DirPath $df.FullName }
                    else { [System.IO.File]::Delete($df.FullName) }
                }
            }
        } elseif ($entry.PSIsContainer) {
            Remove-DirectoryTreeNoReparse -DirPath $entry.FullName
        } else {
            [System.IO.File]::Delete($entry.FullName)
        }
    }
}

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
    $svcCreated = $null
    if ($svcPid -gt 0) {
        $pSvc = Get-CimInstance Win32_Process -Filter "ProcessId=$svcPid" -ErrorAction SilentlyContinue
        if ($null -ne $pSvc) { $svcCreated = $pSvc.CreationDate }
    }

    if ($cim.State -ne "Stopped") {
        & sc.exe stop $ServiceName | Out-Null
        if ($LASTEXITCODE -ne 0 -and $LASTEXITCODE -ne 1062) {
            throw "sc.exe stop $ServiceName failed (exit $LASTEXITCODE); leaving files intact for retry"
        }
        $deadline = (Get-Date).AddSeconds(25)
        while ((Get-Date) -lt $deadline) {
            $cimNow = Get-CimInstance Win32_Service -Filter "Name='$ServiceName'" -ErrorAction Stop
            $pidAlive = $false
            if ($svcPid -gt 0 -and $null -ne $svcCreated) {
                $pNow = Get-CimInstance Win32_Process -Filter "ProcessId=$svcPid" -ErrorAction SilentlyContinue
                if ($null -ne $pNow -and $pNow.CreationDate -eq $svcCreated) { $pidAlive = $true }
            }
            if ($null -ne $cimNow -and $cimNow.State -eq "Stopped" -and -not $pidAlive) {
                break
            }
            Start-Sleep -Milliseconds 250
        }
        $cimFinal = Get-CimInstance Win32_Service -Filter "Name='$ServiceName'" -ErrorAction Stop
        $pidStillAlive = $false
        if ($svcPid -gt 0 -and $null -ne $svcCreated) {
            $pFinal = Get-CimInstance Win32_Process -Filter "ProcessId=$svcPid" -ErrorAction SilentlyContinue
            if ($null -ne $pFinal -and $pFinal.CreationDate -eq $svcCreated) { $pidStillAlive = $true }
        }
        if ($null -ne $cimFinal -and ($cimFinal.State -ne "Stopped" -or $pidStillAlive)) {
            throw "ClaudeGuardService did not finish stopping within timeout; preserving files for retry"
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

Write-Output "==> Verifying exit of exact Claude Guard processes (path + CreationDate)..."
$targetExes = @(
    [System.IO.Path]::GetFullPath((Join-Path $BinDir "claude-guard-service.exe")).ToLowerInvariant(),
    [System.IO.Path]::GetFullPath((Join-Path $BinDir "mihomo.exe")).ToLowerInvariant()
)
if (-not [string]::IsNullOrWhiteSpace($InstallDir)) {
    $targetExes += [System.IO.Path]::GetFullPath((Join-Path $InstallDir "claude-guard-ui.exe")).ToLowerInvariant()
}

$allProcs = @(Get-CimInstance Win32_Process -ErrorAction Stop)
$tracked = @()
foreach ($proc in $allProcs) {
    $exe = $proc.ExecutablePath
    if ([string]::IsNullOrWhiteSpace($exe)) { continue }
    $norm = [System.IO.Path]::GetFullPath($exe).ToLowerInvariant()
    if ($targetExes -contains $norm) {
        $tracked += [PSCustomObject]@{ Pid = [int]$proc.ProcessId; Created = $proc.CreationDate; Exe = $norm }
    }
}
foreach ($t in $tracked) {
    $cur = Get-CimInstance Win32_Process -Filter "ProcessId=$($t.Pid)" -ErrorAction SilentlyContinue
    if ($null -ne $cur -and $cur.CreationDate -eq $t.Created -and $cur.ExecutablePath -and ([System.IO.Path]::GetFullPath($cur.ExecutablePath).ToLowerInvariant() -eq $t.Exe)) {
        Stop-Process -Id $t.Pid -Force -ErrorAction Stop
    }
}
if ($tracked.Count -gt 0) {
    $procDeadline = (Get-Date).AddSeconds(10)
    while ((Get-Date) -lt $procDeadline) {
        $stillAlive = $false
        foreach ($t in $tracked) {
            $cur = Get-CimInstance Win32_Process -Filter "ProcessId=$($t.Pid)" -ErrorAction SilentlyContinue
            if ($null -ne $cur -and $cur.CreationDate -eq $t.Created) {
                $stillAlive = $true
                break
            }
        }
        if (-not $stillAlive) { break }
        Start-Sleep -Milliseconds 200
    }
    foreach ($t in $tracked) {
        $curFinal = Get-CimInstance Win32_Process -Filter "ProcessId=$($t.Pid)" -ErrorAction SilentlyContinue
        if ($null -ne $curFinal -and $curFinal.CreationDate -eq $t.Created) {
            throw "Managed Claude Guard process PID $($t.Pid) refused to exit; preserving files for retry"
        }
    }
}

# R2-P1-04: Cleanup ONLY routes matching BOTH stable interface LUID/GUID AND exact (DestinationPrefix, NextHop);
# if route cleanup fails, preserve managed-network-state.json for retry!
Write-Output "==> Checking Claude Guard network ownership record before route cleanup..."
try {
    if ($null -ne $ownershipState -and $ownershipState.PSObject.Properties['owned_tun_routes']) {
        $ownedRoutes = @($ownershipState.owned_tun_routes)
        foreach ($entry in $ownedRoutes) {
            $reqGuid = if ($entry.PSObject.Properties['interface_guid']) { [string]$entry.interface_guid } else { "" }
            $reqLuid = if ($entry.PSObject.Properties['interface_luid']) { [string]$entry.interface_luid } else { "" }
            $prefix = if ($entry.PSObject.Properties['destination_prefix']) { [string]$entry.destination_prefix } else { "" }
            $nextHop = if ($entry.PSObject.Properties['next_hop']) { [string]$entry.next_hop } else { "" }
            if (([string]::IsNullOrWhiteSpace($reqGuid) -and [string]::IsNullOrWhiteSpace($reqLuid)) -or [string]::IsNullOrWhiteSpace($prefix) -or [string]::IsNullOrWhiteSpace($nextHop)) {
                Write-Output "INFO: skipping incomplete route ownership entry missing interface_guid/interface_luid, destination_prefix, or next_hop."
                continue
            }
            $matchedAdapters = @(Get-NetAdapter -IncludeHidden -ErrorAction Stop | Where-Object {
                ($reqGuid -and ($_.InterfaceGuid -eq $reqGuid)) -or ($reqLuid -and ($_.InterfaceLuid.ToString() -eq $reqLuid))
            })
            foreach ($adp in $matchedAdapters) {
                $matchingRoutes = @(Get-NetRoute -InterfaceIndex $adp.ifIndex -DestinationPrefix $prefix -ErrorAction SilentlyContinue | Where-Object {
                    $_.NextHop -eq $nextHop
                })
                foreach ($r in $matchingRoutes) {
                    Remove-NetRoute -InterfaceIndex $adp.ifIndex -DestinationPrefix $r.DestinationPrefix -NextHop $r.NextHop -Confirm:$false -ErrorAction Stop
                }
            }
        }
    } else {
        Write-Output "INFO: no Claude Guard managed-network-state.json ownership record found; preserving existing third-party VPN/TUN adapters and routes."
    }
} catch {
    if (Test-Path -LiteralPath $OwnershipMarkerPath -PathType Leaf) {
        Remove-StateDirExceptRetainedMarker -RootDir $StateDir -MarkerToKeep $OwnershipMarkerPath
    }
    throw "Route ownership cleanup failed; retained $OwnershipMarkerPath for retry: $_"
}

Write-Output "==> Removing protected state directory '$StateDir'..."
Remove-DirectoryTreeNoReparse -DirPath $StateDir

Write-Output "==> Flushing Windows DNS resolver cache..."
& ipconfig.exe /flushdns | Out-Null
if ($LASTEXITCODE -ne 0) {
    Write-Warning "ipconfig.exe /flushdns returned exit code $LASTEXITCODE"
}

Write-Output "Claude Guard Windows cleanup complete."
