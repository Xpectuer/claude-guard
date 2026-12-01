#Requires -Version 5.1
#Requires -RunAsAdministrator
[CmdletBinding()]
param(
    [string]$StateDir = (Join-Path $env:ProgramData "ClaudeGuard")
)

$ErrorActionPreference = "Continue"
Set-StrictMode -Version Latest

$ServiceName = "ClaudeGuardService"
$BinDir = Join-Path $StateDir "bin"

Write-Output "==> Stopping and deleting Windows service '$ServiceName'..."
$svc = Get-Service -Name $ServiceName -ErrorAction SilentlyContinue
if ($null -ne $svc) {
    if ($svc.Status -ne [System.ServiceProcess.ServiceControllerStatus]::Stopped) {
        & sc.exe stop $ServiceName | Out-Null
        $deadline = (Get-Date).AddSeconds(20)
        while ((Get-Date) -lt $deadline) {
            $svc.Refresh()
            if ($svc.Status -eq [System.ServiceProcess.ServiceControllerStatus]::Stopped) {
                break
            }
            Start-Sleep -Milliseconds 300
        }
    }
    & sc.exe delete $ServiceName | Out-Null
}

Write-Output "==> Terminating any lingering processes under '$BinDir'..."
$normalizedBinPrefix = [System.IO.Path]::GetFullPath($BinDir).TrimEnd('\') + "\"
$targets = Get-CimInstance Win32_Process -ErrorAction SilentlyContinue | Where-Object {
    $_.ExecutablePath -and $_.ExecutablePath.StartsWith($normalizedBinPrefix, [System.StringComparison]::OrdinalIgnoreCase)
}
foreach ($proc in $targets) {
    try {
        Stop-Process -Id $proc.ProcessId -Force -ErrorAction SilentlyContinue
    } catch {
        # Best-effort cleanup during uninstall.
    }
}

Write-Output "==> Cleaning stale Wintun adapters and TUN routes..."
try {
    $tunAdapters = Get-NetAdapter -IncludeHidden -ErrorAction SilentlyContinue | Where-Object {
        $_.InterfaceDescription -like "*Wintun*" -or
        $_.Name -like "*ClaudeGuard*" -or
        $_.Name -eq "Meta"
    }
    foreach ($adapter in $tunAdapters) {
        $ifIndex = $adapter.ifIndex
        $routes = Get-NetRoute -InterfaceIndex $ifIndex -ErrorAction SilentlyContinue
        foreach ($route in $routes) {
            Remove-NetRoute -InterfaceIndex $ifIndex -DestinationPrefix $route.DestinationPrefix -Confirm:$false -ErrorAction SilentlyContinue
        }
    }

    # Remove orphaned Claude Guard Fake-IP / IPv6 TUN blackhole prefixes if still present without active adapter.
    foreach ($stalePrefix in @("198.18.0.0/15", "fdfe:dcba:9876::/48")) {
        Get-NetRoute -DestinationPrefix $stalePrefix -ErrorAction SilentlyContinue | ForEach-Object {
            Remove-NetRoute -InterfaceIndex $_.InterfaceIndex -DestinationPrefix $_.DestinationPrefix -Confirm:$false -ErrorAction SilentlyContinue
        }
    }
} catch {
    # Fallback via route.exe if NetTCPIP module is unavailable.
    & route.exe delete 198.18.0.0 mask 255.254.0.0 | Out-Null
}

Write-Output "==> Removing protected state directory '$StateDir'..."
if (Test-Path -LiteralPath $StateDir) {
    Remove-Item -LiteralPath $StateDir -Recurse -Force -ErrorAction SilentlyContinue
}

Write-Output "==> Flushing Windows DNS resolver cache..."
& ipconfig.exe /flushdns | Out-Null

Write-Output "Claude Guard Windows cleanup complete."
