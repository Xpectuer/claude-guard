#Requires -Version 5.1
$ErrorActionPreference = "Stop"
Set-StrictMode -Version Latest

# Regression suite for packaging/windows/{install-service.ps1,uninstall-cleanup.ps1}.
# Parses live AST FunctionDefinitionAst blocks directly out of the production scripts and
# exercises them under real Windows PowerShell 5.1 (DACLs, File.Replace NullString, custom
# StateDir canonicalization, mixed-tree rejection, and route-failure retry recovery).

$RepoRoot = (Resolve-Path (Join-Path $PSScriptRoot "..\..\..")).Path
$InstallScript = Join-Path $RepoRoot "packaging\windows\install-service.ps1"
$UninstallScript = Join-Path $RepoRoot "packaging\windows\uninstall-cleanup.ps1"

function Get-ExtractedScriptFunctionsCode {
    param(
        [Parameter(Mandatory = $true)][string]$ScriptPath,
        [Parameter(Mandatory = $true)][string[]]$Names
    )
    $parseErrors = $null
    $ast = [System.Management.Automation.Language.Parser]::ParseFile($ScriptPath, [ref]$null, [ref]$parseErrors)
    if ($parseErrors -and $parseErrors.Count -gt 0) {
        throw "Failed parsing ${ScriptPath}: $($parseErrors[0].Message)"
    }
    $defs = $ast.FindAll({ param($node) $node -is [System.Management.Automation.Language.FunctionDefinitionAst] }, $true)
    $byName = @{}
    foreach ($d in $defs) {
        $byName[$d.Name] = $d.Extent.Text
    }
    $out = New-Object System.Collections.Generic.List[string]
    foreach ($n in $Names) {
        if (-not $byName.ContainsKey($n)) {
            throw "Missing function '$n' in '$ScriptPath'"
        }
        $out.Add($byName[$n])
    }
    return ($out -join "`r`n")
}

# Constants expected by install-service.ps1 / uninstall-cleanup.ps1 helper functions.
$SidSystem = New-Object System.Security.Principal.SecurityIdentifier("S-1-5-18")
$SidAdmins = New-Object System.Security.Principal.SecurityIdentifier("S-1-5-32-544")
$SidUsers = New-Object System.Security.Principal.SecurityIdentifier("S-1-5-32-545")
$SidTrustedInstaller = New-Object System.Security.Principal.SecurityIdentifier("S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464")
$AdminOwners = @($SidSystem.Value, $SidAdmins.Value)
$SystemParentOwners = @($SidSystem.Value, $SidAdmins.Value, $SidTrustedInstaller.Value)
$AncestorModifyMask64 = [Int64]0x500D0040
$LeafWriteMask64 = [Int64]0x500D0156
$ProductMarkerFileName = ".claude-guard-product-root"

. ([scriptblock]::Create((Get-ExtractedScriptFunctionsCode -ScriptPath $InstallScript -Names @(
    "Test-IsReparsePoint",
    "Assert-PathDaclSafe",
    "Assert-ExactProtectedAclSet",
    "Build-WhitelistDirectoryRules",
    "Set-ExactProtectedDirectoryAcl",
    "Ensure-HardenedDirectory",
    "Set-ExactProtectedFileAcl",
    "Test-ExactProductRootMarkerBytes",
    "Resolve-ValidatedLocalAbsolutePath",
    "Test-WindowsLegacyRootLooksGenuine",
    "Assert-ProductDirectoryIdentity",
    "Write-ProductRootMarkerAtomic"
))))

. ([scriptblock]::Create((Get-ExtractedScriptFunctionsCode -ScriptPath $UninstallScript -Names @(
    "Remove-DirectoryTreeNoReparse",
    "Remove-StateDirExceptRetainedPaths",
    "Try-GetNetAdapterGuid",
    "Try-GetNetAdapterNetLuid",
    "Assert-StateRootIdentityBeforeDelete",
    "Invoke-WindowsNetworkOwnershipCleanup"
))))

function Assert-ThrowsContaining {
    param(
        [Parameter(Mandatory = $true)][string]$Description,
        [Parameter(Mandatory = $true)][scriptblock]$Action,
        [string]$ExpectedPattern = ""
    )
    $threw = $false
    try {
        & $Action | Out-Null
    } catch {
        $threw = $true
        if (-not [string]::IsNullOrWhiteSpace($ExpectedPattern) -and ($_.Exception.Message -notmatch $ExpectedPattern)) {
            throw "FAIL ($Description): threw '$($_.Exception.Message)', expected pattern '$ExpectedPattern'"
        }
    }
    if (-not $threw) {
        throw "FAIL ($Description): expected exception but succeeded"
    }
    Write-Output "  PASS (rejected): $Description"
}

$BaseTemp = if (-not [string]::IsNullOrWhiteSpace($env:RUNNER_TEMP)) {
    $env:RUNNER_TEMP
} else {
    Join-Path $env:SystemDrive "Temp"
}
if (-not (Test-Path -LiteralPath $BaseTemp)) {
    New-Item -ItemType Directory -Path $BaseTemp -Force | Out-Null
}
$Sandbox = Join-Path $BaseTemp ("cg-win-pkg-test-" + [Guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Path $Sandbox -Force | Out-Null

# Lock parent sandbox and OfficialSim parent to SY + BA so ACL checks succeed deterministically.
Set-ExactProtectedDirectoryAcl -Path $Sandbox -DesiredRules (Build-WhitelistDirectoryRules -Mode "AdminOnly") -AllowedSids $AdminOwners

try {
    $OfficialSimRoot = Join-Path (Join-Path $Sandbox "ProgramDataSim") "ClaudeGuard"
    New-Item -ItemType Directory -Path (Split-Path -Parent $OfficialSimRoot) -Force | Out-Null
    Set-ExactProtectedDirectoryAcl -Path (Split-Path -Parent $OfficialSimRoot) -DesiredRules (Build-WhitelistDirectoryRules -Mode "AdminOnly") -AllowedSids $AdminOwners

    Write-Output "== 1. Custom -StateDir canonicalization, traversal rejection, and Program Files guard =="
    Assert-ThrowsContaining "rejects drive-relative StateDir" {
        Assert-ProductDirectoryIdentity -TargetPath "C:ClaudeGuard" -OfficialDefaultPath $OfficialSimRoot -Label "StateDir"
    } "drive-relative"
    Assert-ThrowsContaining "rejects '..' traversal in StateDir" {
        Assert-ProductDirectoryIdentity -TargetPath "$Sandbox\foo\..\ClaudeGuard" -OfficialDefaultPath $OfficialSimRoot -Label "StateDir"
    } "traversal"
    Assert-ThrowsContaining "rejects StateDir inside Program Files" {
        Assert-ProductDirectoryIdentity -TargetPath "C:\Program Files\ClaudeGuard" -OfficialDefaultPath $OfficialSimRoot -Label "StateDir"
    } "Program Files|forbidden"

    $trailingState = "$Sandbox\CustomRoot\ClaudeGuard\"
    $canonicalState = Assert-ProductDirectoryIdentity -TargetPath $trailingState -OfficialDefaultPath $OfficialSimRoot -Label "StateDir" -RequireExistingOwnershipProof
    if ($canonicalState -cne "$Sandbox\CustomRoot\ClaudeGuard") {
        throw "Expected canonical StateDir without trailing backslash, got '$canonicalState'"
    }
    $canonicalInstall = Assert-ProductDirectoryIdentity -TargetPath "C:\Program Files\ClaudeGuard\" -OfficialDefaultPath "C:\Program Files\ClaudeGuard" -Label "InstallDir" -AllowProgramFiles
    if ($canonicalInstall -cne "C:\Program Files\ClaudeGuard") {
        throw "Expected canonical InstallDir without trailing backslash, got '$canonicalInstall'"
    }
    Write-Output "  PASS: StateDir/InstallDir canonicalized identically prior to SCM invocation"

    Write-Output "== 2. PowerShell 5.1 File.Replace second install, exact marker bytes, and mixed-tree rejection =="
    $MarkedRoot = Join-Path (Join-Path $Sandbox "SecondInstall") "ClaudeGuard"
    Ensure-HardenedDirectory -Path (Split-Path -Parent $MarkedRoot) -Mode "AdminOnly"
    Ensure-HardenedDirectory -Path $MarkedRoot -Mode "StateRoot"
    Write-ProductRootMarkerAtomic -StateDir $MarkedRoot
    # Second call exercises PS 5.1 existing-marker validation AND direct File.Replace with NullString!
    Write-ProductRootMarkerAtomic -StateDir $MarkedRoot
    $markerFile = Join-Path $MarkedRoot ".claude-guard-product-root"
    [System.IO.File]::WriteAllText($markerFile, "claude-guard-product-root-v1`n", (New-Object System.Text.UTF8Encoding($false)))
    Set-ExactProtectedFileAcl -Path $markerFile
    $tmpReplaceSrc = Join-Path $MarkedRoot ".cg-test-replace.tmp"
    [System.IO.File]::WriteAllText($tmpReplaceSrc, "claude-guard-product-root-v1`n", (New-Object System.Text.UTF8Encoding($false)))
    [System.IO.File]::Replace($tmpReplaceSrc, $markerFile, [System.Management.Automation.Language.NullString]::Value, $true)
    if (-not (Test-ExactProductRootMarkerBytes -MarkerPath $markerFile)) {
        throw "Marker bytes mismatched after PS 5.1 File.Replace NullString replacement"
    }
    [void](Assert-ProductDirectoryIdentity -TargetPath $MarkedRoot -OfficialDefaultPath $OfficialSimRoot -Label "StateDir" -RequireExistingOwnershipProof)

    # Corrupt marker (CRLF instead of LF) MUST fail!
    [System.IO.File]::WriteAllText($markerFile, "claude-guard-product-root-v1`r`n", (New-Object System.Text.UTF8Encoding($false)))
    Set-ExactProtectedFileAcl -Path $markerFile
    Assert-ThrowsContaining "rejects CRLF marker content without .Trim()" {
        Assert-ProductDirectoryIdentity -TargetPath $MarkedRoot -OfficialDefaultPath $OfficialSimRoot -Label "StateDir" -RequireExistingOwnershipProof
    } "invalid Claude Guard product marker"
    Remove-DirectoryTreeNoReparse -DirPath (Split-Path -Parent $MarkedRoot)

    # Mixed unmarked official directory (service exe + unrelated sibling file) MUST fail without mutating anything!
    Ensure-HardenedDirectory -Path $OfficialSimRoot -Mode "StateRoot"
    Ensure-HardenedDirectory -Path (Join-Path $OfficialSimRoot "bin") -Mode "UsersRx"
    $mixedSvc = Join-Path $OfficialSimRoot "bin\claude-guard-service.exe"
    $mixedUnrelated = Join-Path $OfficialSimRoot "unrelated.txt"
    [System.IO.File]::WriteAllText($mixedSvc, "stub", [System.Text.Encoding]::ASCII)
    [System.IO.File]::WriteAllText($mixedUnrelated, "keep-me", [System.Text.Encoding]::ASCII)
    Set-ExactProtectedFileAcl -Path $mixedSvc -AllowUsersReadExecute
    Set-ExactProtectedFileAcl -Path $mixedUnrelated
    Assert-ThrowsContaining "rejects mixed unmarked official directory (service exe + unrelated sibling)" {
        Assert-ProductDirectoryIdentity -TargetPath $OfficialSimRoot -OfficialDefaultPath $OfficialSimRoot -Label "StateDir" -RequireExistingOwnershipProof
    } "lacks verified .claude-guard-product-root"
    Assert-ThrowsContaining "uninstaller rejects mixed unmarked official directory without deleting" {
        Assert-StateRootIdentityBeforeDelete -TargetPath $OfficialSimRoot -OfficialDefaultPath $OfficialSimRoot
    } "lacks verified .claude-guard-product-root"
    if ([System.IO.File]::ReadAllText($mixedUnrelated) -ne "keep-me") {
        throw "Mixed tree test altered unrelated sibling file"
    }
    Remove-DirectoryTreeNoReparse -DirPath $OfficialSimRoot
    Write-Output "  PASS: PS 5.1 File.Replace, exact byte checks, and mixed-tree rejection passed"

    Write-Output "== 3. Route cleanup failure preserves ownership proof for retry uninstall AND reinstall (marked + legacy) =="
    $script:SimulateRouteFailure = $true
    $FakeGuid = "11111111-2222-3333-4444-555555555555"
    $FakeLuid = [uint64]42

    function Get-NetAdapter {
        param([switch]$IncludeHidden, $ErrorAction)
        return @([PSCustomObject]@{
            InterfaceGuid = "{$FakeGuid}"
            NetLuid = $FakeLuid
            InterfaceIndex = 99
        })
    }
    function Get-NetRoute {
        param([int]$InterfaceIndex, $ErrorAction)
        if ($script:SimulateRouteFailure) {
            throw "Simulated Get-NetRoute failure on adapter $InterfaceIndex"
        }
        return @([PSCustomObject]@{
            DestinationPrefix = "0.0.0.0/1"
            NextHop = "198.18.0.1"
        })
    }
    function Remove-NetRoute {
        param([int]$InterfaceIndex, [string]$DestinationPrefix, [string]$NextHop, [switch]$Confirm, $ErrorAction)
    }

    $RouteJson = "{`"owned_tun_routes`":[{`"interface_guid`":`"$FakeGuid`",`"interface_luid`":$FakeLuid,`"destination_prefix`":`"0.0.0.0/1`",`"next_hop`":`"198.18.0.1`"}]}"

    # Scenario 3A: Marked install -> cleanup fails -> marker + ownership + retry script preserved -> retry uninstall AND reinstall pass!
    $MarkedFailRoot = Join-Path (Join-Path $Sandbox "MarkedRetry") "ClaudeGuard"
    Ensure-HardenedDirectory -Path (Split-Path -Parent $MarkedFailRoot) -Mode "AdminOnly"
    Ensure-HardenedDirectory -Path $MarkedFailRoot -Mode "StateRoot"
    Ensure-HardenedDirectory -Path (Join-Path $MarkedFailRoot "bin") -Mode "UsersRx"
    Ensure-HardenedDirectory -Path (Join-Path $MarkedFailRoot "data") -Mode "AdminOnly"
    Ensure-HardenedDirectory -Path (Join-Path $MarkedFailRoot "scripts") -Mode "AdminOnly"
    Write-ProductRootMarkerAtomic -StateDir $MarkedFailRoot
    $mSvc = Join-Path $MarkedFailRoot "bin\claude-guard-service.exe"
    $mNet = Join-Path $MarkedFailRoot "data\managed-network-state.json"
    $mRetry = Join-Path $MarkedFailRoot "scripts\uninstall-cleanup.ps1"
    [System.IO.File]::WriteAllText($mSvc, "svc", [System.Text.Encoding]::ASCII); Set-ExactProtectedFileAcl -Path $mSvc -AllowUsersReadExecute
    [System.IO.File]::WriteAllText($mNet, $RouteJson, (New-Object System.Text.UTF8Encoding($false))); Set-ExactProtectedFileAcl -Path $mNet
    [System.IO.File]::WriteAllText($mRetry, "# retry stub", [System.Text.Encoding]::ASCII); Set-ExactProtectedFileAcl -Path $mRetry

    $script:SimulateRouteFailure = $true
    Assert-ThrowsContaining "marked uninstall fails when Get-NetRoute fails" {
        Invoke-WindowsNetworkOwnershipCleanup `
            -OwnershipState ($RouteJson | ConvertFrom-Json) `
            -StateDirPath $MarkedFailRoot `
            -BinDirPath (Join-Path $MarkedFailRoot "bin") `
            -DataDirPath (Join-Path $MarkedFailRoot "data") `
            -OwnershipMarkerFilePath $mNet `
            -RetryScriptFilePath $mRetry `
            -ProductMarkerFilePath (Join-Path $MarkedFailRoot ".claude-guard-product-root")
    } "Route ownership cleanup failed"

    if (-not (Test-Path -LiteralPath (Join-Path $MarkedFailRoot ".claude-guard-product-root") -PathType Leaf)) {
        throw "Product marker was deleted on failed marked network cleanup!"
    }
    # Both retry uninstall gate AND reinstall gate must still succeed after failure!
    [void](Assert-StateRootIdentityBeforeDelete -TargetPath $MarkedFailRoot -OfficialDefaultPath $OfficialSimRoot)
    [void](Assert-ProductDirectoryIdentity -TargetPath $MarkedFailRoot -OfficialDefaultPath $OfficialSimRoot -Label "StateDir" -RequireExistingOwnershipProof)
    Write-ProductRootMarkerAtomic -StateDir $MarkedFailRoot

    # Fault clears -> retry succeeds completely!
    $script:SimulateRouteFailure = $false
    Invoke-WindowsNetworkOwnershipCleanup `
        -OwnershipState ($RouteJson | ConvertFrom-Json) `
        -StateDirPath $MarkedFailRoot `
        -BinDirPath (Join-Path $MarkedFailRoot "bin") `
        -DataDirPath (Join-Path $MarkedFailRoot "data") `
        -OwnershipMarkerFilePath $mNet `
        -RetryScriptFilePath $mRetry `
        -ProductMarkerFilePath (Join-Path $MarkedFailRoot ".claude-guard-product-root")
    Remove-DirectoryTreeNoReparse -DirPath $MarkedFailRoot
    if (Test-Path -LiteralPath $MarkedFailRoot) {
        throw "Marked root still exists after retry cleanup completion"
    }
    Write-Output "  PASS: Marked install survived cleanup failure and passed retry uninstall & reinstall"

    # Scenario 3B: Valid unmarked legacy install -> cleanup fails -> legacy ownership proof preserved -> retry uninstall AND reinstall pass!
    Ensure-HardenedDirectory -Path $OfficialSimRoot -Mode "StateRoot"
    Ensure-HardenedDirectory -Path (Join-Path $OfficialSimRoot "bin") -Mode "UsersRx"
    Ensure-HardenedDirectory -Path (Join-Path $OfficialSimRoot "data") -Mode "AdminOnly"
    Ensure-HardenedDirectory -Path (Join-Path $OfficialSimRoot "scripts") -Mode "AdminOnly"
    $lSvc = Join-Path $OfficialSimRoot "bin\claude-guard-service.exe"
    $lNet = Join-Path $OfficialSimRoot "data\managed-network-state.json"
    $lRetry = Join-Path $OfficialSimRoot "scripts\uninstall-cleanup.ps1"
    [System.IO.File]::WriteAllText($lSvc, "svc", [System.Text.Encoding]::ASCII); Set-ExactProtectedFileAcl -Path $lSvc -AllowUsersReadExecute
    [System.IO.File]::WriteAllText($lNet, $RouteJson, (New-Object System.Text.UTF8Encoding($false))); Set-ExactProtectedFileAcl -Path $lNet
    [System.IO.File]::WriteAllText($lRetry, "# retry stub", [System.Text.Encoding]::ASCII); Set-ExactProtectedFileAcl -Path $lRetry

    $script:SimulateRouteFailure = $true
    Assert-ThrowsContaining "unmarked legacy uninstall fails when Get-NetRoute fails" {
        Invoke-WindowsNetworkOwnershipCleanup `
            -OwnershipState ($RouteJson | ConvertFrom-Json) `
            -StateDirPath $OfficialSimRoot `
            -BinDirPath (Join-Path $OfficialSimRoot "bin") `
            -DataDirPath (Join-Path $OfficialSimRoot "data") `
            -OwnershipMarkerFilePath $lNet `
            -RetryScriptFilePath $lRetry `
            -ProductMarkerFilePath (Join-Path $OfficialSimRoot ".claude-guard-product-root")
    } "Route ownership cleanup failed"

    if (-not (Test-Path -LiteralPath $lSvc -PathType Leaf)) {
        throw "Legacy service ownership proof '$lSvc' was deleted on failed network cleanup!"
    }
    if (Test-Path -LiteralPath (Join-Path $OfficialSimRoot ".claude-guard-product-root")) {
        throw "Unmarked legacy failure must not fabricate product marker"
    }
    # Both retry uninstall gate AND reinstall upgrade gate must succeed cleanly!
    [void](Assert-StateRootIdentityBeforeDelete -TargetPath $OfficialSimRoot -OfficialDefaultPath $OfficialSimRoot)
    [void](Assert-ProductDirectoryIdentity -TargetPath $OfficialSimRoot -OfficialDefaultPath $OfficialSimRoot -Label "StateDir" -RequireExistingOwnershipProof)

    $script:SimulateRouteFailure = $false
    Invoke-WindowsNetworkOwnershipCleanup `
        -OwnershipState ($RouteJson | ConvertFrom-Json) `
        -StateDirPath $OfficialSimRoot `
        -BinDirPath (Join-Path $OfficialSimRoot "bin") `
        -DataDirPath (Join-Path $OfficialSimRoot "data") `
        -OwnershipMarkerFilePath $lNet `
        -RetryScriptFilePath $lRetry `
        -ProductMarkerFilePath (Join-Path $OfficialSimRoot ".claude-guard-product-root")
    Remove-DirectoryTreeNoReparse -DirPath $OfficialSimRoot
    if (Test-Path -LiteralPath $OfficialSimRoot) {
        throw "Unmarked legacy root still exists after retry cleanup completion"
    }
    Write-Output "  PASS: Unmarked legacy install survived cleanup failure and passed retry uninstall & reinstall"
} finally {
    if (Test-Path -LiteralPath $Sandbox) {
        Remove-Item -LiteralPath $Sandbox -Recurse -Force -ErrorAction SilentlyContinue
    }
}

Write-Output "ALL_WINDOWS_PKG_LIFECYCLE_TESTS_PASSED"
