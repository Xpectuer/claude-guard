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
$AdminOwners = @($SidSystem.Value, $SidAdmins.Value)
$WriteRightsMask = [System.Security.AccessControl.FileSystemRights]::Write `
    -bor [System.Security.AccessControl.FileSystemRights]::Modify `
    -bor [System.Security.AccessControl.FileSystemRights]::TakeOwnership `
    -bor [System.Security.AccessControl.FileSystemRights]::ChangePermissions `
    -bor [System.Security.AccessControl.FileSystemRights]::FullControl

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
        throw "Invalid path for ${Label}: $TargetPath"
    }
    $rel = $full.Substring($root.Length)
    $parts = $rel.Split('\', [System.StringSplitOptions]::RemoveEmptyEntries)
    $acc = $root.TrimEnd('\')
    foreach ($part in $parts) {
        $acc = "$acc\$part"
        if ((Test-Path -LiteralPath $acc) -and (Test-IsReparsePoint -Path $acc)) {
            throw "Security boundary violation ($Label): reparse point rejected at '$acc'"
        }
    }
}

function Remove-DirectoryTreeNoReparse {
    param([Parameter(Mandatory = $true)][string]$DirPath)
    if (-not (Test-Path -LiteralPath $DirPath)) {
        return
    }
    if (Test-IsReparsePoint -Path $DirPath) {
        throw "Security boundary violation: refusing to remove reparse point directory '$DirPath'"
    }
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
    if (-not (Test-Path -LiteralPath $MarkerPath -PathType Leaf)) {
        return $null
    }
    if (Test-IsReparsePoint -Path $MarkerPath) {
        Write-Warning "Ignoring reparse-point ownership marker: $MarkerPath"
        return $null
    }
    $acl = Get-Acl -LiteralPath $MarkerPath
    $ownerSid = $acl.GetOwner([System.Security.Principal.SecurityIdentifier]).Value
    if ($AdminOwners -notcontains $ownerSid) {
        Write-Warning "Ignoring ownership marker with untrusted owner ($ownerSid): $MarkerPath"
        return $null
    }
    foreach ($rule in @($acl.GetAccessRules($true, $true, [System.Security.Principal.SecurityIdentifier]))) {
        $sid = $rule.IdentityReference.Value
        if (($AdminOwners -notcontains $sid) -and $rule.AccessControlType -eq [System.Security.AccessControl.AccessControlType]::Allow -and (($rule.FileSystemRights -band $WriteRightsMask) -ne 0)) {
            Write-Warning "Ignoring ownership marker writable by non-admin SID ${sid}: $MarkerPath"
            return $null
        }
    }
    return (Get-Content -LiteralPath $MarkerPath -Raw | ConvertFrom-Json)
}

Assert-NoReparseInAncestors -TargetPath $StateDir -Label "StateDir"
$ownershipState = Read-TrustedOwnershipMarker -MarkerPath $OwnershipMarkerPath

Write-Output "==> Stopping and deleting Windows service '$ServiceName'..."
$svc = Get-Service -Name $ServiceName -ErrorAction SilentlyContinue
if ($null -ne $svc) {
    $cim = Get-CimInstance Win32_Service -Filter "Name='$ServiceName'" -ErrorAction SilentlyContinue
    if ($svc.Status -ne [System.ServiceProcess.ServiceControllerStatus]::Stopped) {
        & sc.exe stop $ServiceName | Out-Null
        if ($LASTEXITCODE -ne 0 -and $LASTEXITCODE -ne 1062) {
            throw "sc.exe stop $ServiceName failed with exit code $LASTEXITCODE; leaving files intact for retry"
        }
    }
    $deadline = (Get-Date).AddSeconds(25)
    while ((Get-Date) -lt $deadline) {
        $svc.Refresh()
        $cimNow = Get-CimInstance Win32_Service -Filter "Name='$ServiceName'" -ErrorAction SilentlyContinue
        $svcPid = if ($null -ne $cimNow) { [int]$cimNow.ProcessId } else { 0 }
        $pidAlive = ($svcPid -gt 0) -and ($null -ne (Get-Process -Id $svcPid -ErrorAction SilentlyContinue))
        if ($svc.Status -eq [System.ServiceProcess.ServiceControllerStatus]::Stopped -and -not $pidAlive) {
            break
        }
        Start-Sleep -Milliseconds 250
    }
    $svc.Refresh()
    $cimFinal = Get-CimInstance Win32_Service -Filter "Name='$ServiceName'" -ErrorAction SilentlyContinue
    $finalPid = if ($null -ne $cimFinal) { [int]$cimFinal.ProcessId } else { 0 }
    if ($svc.Status -ne [System.ServiceProcess.ServiceControllerStatus]::Stopped -or ($finalPid -gt 0 -and $null -ne (Get-Process -Id $finalPid -ErrorAction SilentlyContinue))) {
        throw "ClaudeGuardService did not stop cleanly within timeout; preserving state for retry"
    }

    & sc.exe delete $ServiceName | Out-Null
    if ($LASTEXITCODE -eq 1072) {
        throw "ClaudeGuardService is marked for deletion (ERROR_SERVICE_MARKED_FOR_DELETE / 1072); close any open Services snap-in or reboot and retry uninstall"
    }
    if ($LASTEXITCODE -ne 0 -and $LASTEXITCODE -ne 1060) {
        throw "sc.exe delete $ServiceName failed with exit code $LASTEXITCODE"
    }
}

Write-Output "==> Verifying exit of exact Claude Guard processes..."
$targetExes = @(
    [System.IO.Path]::GetFullPath((Join-Path $BinDir "claude-guard-service.exe")),
    [System.IO.Path]::GetFullPath((Join-Path $BinDir "mihomo.exe"))
)
if (-not [string]::IsNullOrWhiteSpace($InstallDir)) {
    Assert-NoReparseInAncestors -TargetPath $InstallDir -Label "InstallDir"
    $targetExes += [System.IO.Path]::GetFullPath((Join-Path $InstallDir "claude-guard-ui.exe"))
}

$targets = @(Get-CimInstance Win32_Process -ErrorAction SilentlyContinue | Where-Object {
    $exe = $_.ExecutablePath
    if ([string]::IsNullOrWhiteSpace($exe)) { return $false }
    return ($targetExes -contains [System.IO.Path]::GetFullPath($exe))
})
foreach ($proc in $targets) {
    Stop-Process -Id $proc.ProcessId -Force -ErrorAction Stop
}
if ($targets.Count -gt 0) {
    $procDeadline = (Get-Date).AddSeconds(10)
    while ((Get-Date) -lt $procDeadline) {
        $alive = @(Get-CimInstance Win32_Process -ErrorAction SilentlyContinue | Where-Object {
            $exe = $_.ExecutablePath
            if ([string]::IsNullOrWhiteSpace($exe)) { return $false }
            return ($targetExes -contains [System.IO.Path]::GetFullPath($exe))
        })
        if ($alive.Count -eq 0) {
            break
        }
        Start-Sleep -Milliseconds 200
    }
    $aliveFinal = @(Get-CimInstance Win32_Process -ErrorAction SilentlyContinue | Where-Object {
        $exe = $_.ExecutablePath
        if ([string]::IsNullOrWhiteSpace($exe)) { return $false }
        return ($targetExes -contains [System.IO.Path]::GetFullPath($exe))
    })
    if ($aliveFinal.Count -gt 0) {
        throw "Managed Claude Guard process(es) refused to exit; preserving files for retry"
    }
}

Write-Output "==> Checking Claude Guard network ownership record before route cleanup..."
if ($null -ne $ownershipState -and $ownershipState.PSObject.Properties['owned_tun_routes']) {
    $ownedRoutes = @($ownershipState.owned_tun_routes)
    foreach ($entry in $ownedRoutes) {
        $ifaceName = $entry.interface_alias
        $prefix = $entry.destination_prefix
        if ([string]::IsNullOrWhiteSpace($ifaceName) -or [string]::IsNullOrWhiteSpace($prefix)) {
            continue
        }
        $matchingRoutes = @(Get-NetRoute -InterfaceAlias $ifaceName -DestinationPrefix $prefix -ErrorAction SilentlyContinue)
        foreach ($r in $matchingRoutes) {
            Remove-NetRoute -InterfaceIndex $r.InterfaceIndex -DestinationPrefix $r.DestinationPrefix -Confirm:$false -ErrorAction Stop
        }
    }
} else {
    Write-Output "INFO: no Claude Guard managed-network-state.json ownership record found; skipping Wintun/TUN route cleanup to preserve third-party VPN adapters and routes."
}

Write-Output "==> Removing protected state directory '$StateDir'..."
Remove-DirectoryTreeNoReparse -DirPath $StateDir

Write-Output "==> Flushing Windows DNS resolver cache..."
& ipconfig.exe /flushdns | Out-Null
if ($LASTEXITCODE -ne 0) {
    Write-Warning "ipconfig.exe /flushdns returned exit code $LASTEXITCODE"
}

Write-Output "Claude Guard Windows cleanup complete."
