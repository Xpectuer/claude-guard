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
$ServiceName = "ClaudeGuardService"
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
    "Get-LocalDriveInspection",
    "Resolve-ValidatedLocalAbsolutePath",
    "Test-WindowsNativePeBinary",
    "Test-VerifiedWindowsServiceBinary",
    "Test-SignedTeamkeyEnvelopeFile",
    "Test-WindowsKnownSupportTreeEntries",
    "Test-WindowsLegacyRootLooksGenuine",
    "Assert-ProductDirectoryIdentity",
    "Write-ProductRootMarkerAtomic"
))))

. ([scriptblock]::Create((Get-ExtractedScriptFunctionsCode -ScriptPath $UninstallScript -Names @(
    "Assert-TrustedChain",
    "Read-TrustedOwnershipMarker",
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

    Write-Output "== 1. Custom -StateDir/-InstallDir canonicalization, traversal rejection, mapped-drive rejection, and Program Files guard =="
    Assert-ThrowsContaining "rejects drive-relative StateDir" {
        Assert-ProductDirectoryIdentity -TargetPath "C:ClaudeGuard" -OfficialDefaultPath $OfficialSimRoot -Label "StateDir"
    } "drive-relative"
    Assert-ThrowsContaining "rejects '..' traversal in StateDir" {
        Assert-ProductDirectoryIdentity -TargetPath "$Sandbox\foo\..\ClaudeGuard" -OfficialDefaultPath $OfficialSimRoot -Label "StateDir"
    } "traversal"
    Assert-ThrowsContaining "rejects StateDir inside Program Files" {
        Assert-ProductDirectoryIdentity -TargetPath "C:\Program Files\ClaudeGuard" -OfficialDefaultPath $OfficialSimRoot -Label "StateDir"
    } "Program Files|forbidden"

    # Session-mapped network drive (`DriveType=Network` / `DRIVE_REMOTE`), redirectors, and `subst`
    # mappings MUST be rejected BEFORE deriving child paths or stopping existing services!
    $origGetLocalDriveInspection = (Get-Item -Path Function:\Get-LocalDriveInspection -ErrorAction Stop).ScriptBlock
    $script:MockDriveMode = "Network"
    function Get-LocalDriveInspection {
        param([Parameter(Mandatory = $true)][string]$DriveRoot)
        switch ($script:MockDriveMode) {
            "Network" {
                return [PSCustomObject]@{
                    DriveType      = "Network"
                    Win32DriveType = [uint32]4
                    DosTarget      = "\Device\LanmanRedirector\;Z:0000000000012345\filesrv\share"
                }
            }
            "Subst" {
                return [PSCustomObject]@{
                    DriveType      = "Fixed"
                    Win32DriveType = [uint32]3
                    DosTarget      = "\??\C:\Users\alice\MappedRoot"
                }
            }
            "NoRoot" {
                return [PSCustomObject]@{
                    DriveType      = "NoRootDirectory"
                    Win32DriveType = [uint32]1
                    DosTarget      = ""
                }
            }
        }
    }
    try {
        Assert-ThrowsContaining "installer rejects session-mapped Network StateDir (DRIVE_REMOTE)" {
            Assert-ProductDirectoryIdentity -TargetPath "Z:\Custom\ClaudeGuard" -OfficialDefaultPath $OfficialSimRoot -Label "StateDir" -RequireExistingOwnershipProof
        } "DriveType=Network|DRIVE_REMOTE"
        Assert-ThrowsContaining "installer rejects session-mapped Network InstallDir (DRIVE_REMOTE)" {
            Assert-ProductDirectoryIdentity -TargetPath "Z:\Apps\ClaudeGuard" -OfficialDefaultPath "C:\Program Files\ClaudeGuard" -Label "InstallDir" -AllowProgramFiles
        } "DriveType=Network|DRIVE_REMOTE"
        Assert-ThrowsContaining "uninstaller rejects session-mapped Network StateDir (DRIVE_REMOTE)" {
            Assert-StateRootIdentityBeforeDelete -TargetPath "Z:\Custom\ClaudeGuard" -OfficialDefaultPath $OfficialSimRoot
        } "DriveType=Network|DRIVE_REMOTE"

        $script:MockDriveMode = "Subst"
        Assert-ThrowsContaining "installer rejects per-session subst virtual drive" {
            Assert-ProductDirectoryIdentity -TargetPath "X:\Custom\ClaudeGuard" -OfficialDefaultPath $OfficialSimRoot -Label "StateDir" -RequireExistingOwnershipProof
        } "subst"

        $script:MockDriveMode = "NoRoot"
        Assert-ThrowsContaining "installer rejects unavailable / unmapped drive root" {
            Assert-ProductDirectoryIdentity -TargetPath "Q:\Custom\ClaudeGuard" -OfficialDefaultPath $OfficialSimRoot -Label "StateDir" -RequireExistingOwnershipProof
        } "local fixed drive"
    } finally {
        Set-Item -Path Function:\Get-LocalDriveInspection -Value $origGetLocalDriveInspection
    }

    $trailingState = "$Sandbox\CustomRoot\ClaudeGuard\"
    $canonicalState = Assert-ProductDirectoryIdentity -TargetPath $trailingState -OfficialDefaultPath $OfficialSimRoot -Label "StateDir" -RequireExistingOwnershipProof
    if ($canonicalState -cne "$Sandbox\CustomRoot\ClaudeGuard") {
        throw "Expected canonical StateDir without trailing backslash, got '$canonicalState'"
    }
    $canonicalInstall = Assert-ProductDirectoryIdentity -TargetPath "C:\Program Files\ClaudeGuard\" -OfficialDefaultPath "C:\Program Files\ClaudeGuard" -Label "InstallDir" -AllowProgramFiles
    if ($canonicalInstall -cne "C:\Program Files\ClaudeGuard") {
        throw "Expected canonical InstallDir without trailing backslash, got '$canonicalInstall'"
    }
    Write-Output "  PASS: StateDir/InstallDir canonicalized and session-mapped/network/subst drives rejected prior to SCM stop"

    # Build a genuine native .NET PE binary implementing `--print-build-info` + static markers once.
    $RealPeSvc = Join-Path $Sandbox "mock-claude-guard-service.exe"
    $svcCode = @'
using System;
public static class release_trust_root {}
public static class builtin_pubkey_b64 {}
public static class MockServiceMain {
    public static int Main(string[] args) {
        if (args.Length > 0 && args[0] == "--print-build-info") {
            Console.WriteLine("{\"target_os\":\"windows\",\"trust_root_mode\":\"dev\",\"release_trust_root\":false,\"pubkey_sha256\":\"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\",\"builtin_pubkey_b64\":\"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\"}");
            return 0;
        }
        return 0;
    }
}
'@
    Add-Type -TypeDefinition $svcCode -OutputAssembly $RealPeSvc -OutputType ConsoleApplication -ErrorAction Stop
    Set-ExactProtectedFileAcl -Path $RealPeSvc -AllowUsersReadExecute

    $sigBytes = New-Object 'byte[]' 64
    for ($k = 0; $k -lt 64; $k++) { $sigBytes[$k] = 0x53 }
    $FakeSigB64 = [Convert]::ToBase64String($sigBytes)
    $FakeNonceB64 = [Convert]::ToBase64String((New-Object 'byte[]' 12))
    $FakeCtB64 = [Convert]::ToBase64String((New-Object 'byte[]' 32))
    $ValidTeamkeyJson = "{`"v`":1,`"nonce`":`"$FakeNonceB64`",`"ciphertext`":`"$FakeCtB64`",`"signature`":`"$FakeSigB64`"}"

    Write-Output "== 2. File.Replace, exact marker bytes, cache.db / runtime.yaml.tmp.*, and legacy ownership proof =="
    $MarkedRoot = Join-Path (Join-Path $Sandbox "SecondInstall") "ClaudeGuard"
    Ensure-HardenedDirectory -Path (Split-Path -Parent $MarkedRoot) -Mode "AdminOnly"
    Ensure-HardenedDirectory -Path $MarkedRoot -Mode "StateRoot"
    Ensure-HardenedDirectory -Path (Join-Path $MarkedRoot "data") -Mode "AdminOnly"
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
    # Marked install/uninstall MUST permit runtime-generated data\cache.db & data\runtime.yaml.tmp.*!
    $mCache = Join-Path $MarkedRoot "data\cache.db"
    $mYamlTmp = Join-Path $MarkedRoot "data\runtime.yaml.tmp.12345"
    [System.IO.File]::WriteAllText($mCache, "bolt", [System.Text.Encoding]::ASCII); Set-ExactProtectedFileAcl -Path $mCache
    [System.IO.File]::WriteAllText($mYamlTmp, "tmp", [System.Text.Encoding]::ASCII); Set-ExactProtectedFileAcl -Path $mYamlTmp
    [void](Assert-ProductDirectoryIdentity -TargetPath $MarkedRoot -OfficialDefaultPath $OfficialSimRoot -Label "StateDir" -RequireExistingOwnershipProof)
    [void](Assert-StateRootIdentityBeforeDelete -TargetPath $MarkedRoot -OfficialDefaultPath $OfficialSimRoot)

    # Corrupt marker (CRLF instead of LF) MUST fail!
    [System.IO.File]::WriteAllText($markerFile, "claude-guard-product-root-v1`r`n", (New-Object System.Text.UTF8Encoding($false)))
    Set-ExactProtectedFileAcl -Path $markerFile
    Assert-ThrowsContaining "rejects CRLF marker content without .Trim()" {
        Assert-ProductDirectoryIdentity -TargetPath $MarkedRoot -OfficialDefaultPath $OfficialSimRoot -Label "StateDir" -RequireExistingOwnershipProof
    } "invalid Claude Guard product marker"
    Remove-DirectoryTreeNoReparse -DirPath (Split-Path -Parent $MarkedRoot)

    # Unmarked directory with plain data\runtime.yaml + data\cache.db + data\runtime.yaml.tmp.* ALONE (no verified binary)
    # MUST fail WITHOUT altering runtime.yaml!
    Ensure-HardenedDirectory -Path $OfficialSimRoot -Mode "StateRoot"
    Ensure-HardenedDirectory -Path (Join-Path $OfficialSimRoot "data") -Mode "AdminOnly"
    $plainYaml = Join-Path $OfficialSimRoot "data\runtime.yaml"
    $plainCache = Join-Path $OfficialSimRoot "data\cache.db"
    $plainTmp = Join-Path $OfficialSimRoot "data\runtime.yaml.tmp.999"
    [System.IO.File]::WriteAllText($plainYaml, "mixed-port: 7890`n", [System.Text.Encoding]::ASCII); Set-ExactProtectedFileAcl -Path $plainYaml
    [System.IO.File]::WriteAllText($plainCache, "cache", [System.Text.Encoding]::ASCII); Set-ExactProtectedFileAcl -Path $plainCache
    [System.IO.File]::WriteAllText($plainTmp, "tmp", [System.Text.Encoding]::ASCII); Set-ExactProtectedFileAcl -Path $plainTmp
    Assert-ThrowsContaining "rejects plain data\runtime.yaml + cache.db without verified PE binary" {
        Assert-ProductDirectoryIdentity -TargetPath $OfficialSimRoot -OfficialDefaultPath $OfficialSimRoot -Label "StateDir" -RequireExistingOwnershipProof
    } "lacks verified .claude-guard-product-root"
    Assert-ThrowsContaining "uninstaller rejects plain data\runtime.yaml without deleting" {
        Assert-StateRootIdentityBeforeDelete -TargetPath $OfficialSimRoot -OfficialDefaultPath $OfficialSimRoot
    } "lacking valid \.claude-guard-product-root"
    if ([System.IO.File]::ReadAllText($plainYaml) -ne "mixed-port: 7890`n") {
        throw "Rejected plain runtime.yaml directory mutated file contents!"
    }

    # Text stub claude-guard-service.exe + mixed unmarked official directory MUST fail without mutating anything!
    Ensure-HardenedDirectory -Path (Join-Path $OfficialSimRoot "bin") -Mode "UsersRx"
    $mixedSvc = Join-Path $OfficialSimRoot "bin\claude-guard-service.exe"
    $mixedTk = Join-Path $OfficialSimRoot "teamkey.bin"
    $mixedUnrelated = Join-Path $OfficialSimRoot "unrelated.txt"
    [System.IO.File]::WriteAllText($mixedSvc, "stub", [System.Text.Encoding]::ASCII); Set-ExactProtectedFileAcl -Path $mixedSvc -AllowUsersReadExecute
    [System.IO.File]::WriteAllText($mixedTk, $ValidTeamkeyJson, [System.Text.Encoding]::ASCII); Set-ExactProtectedFileAcl -Path $mixedTk
    Assert-ThrowsContaining "rejects plain text stub at bin\claude-guard-service.exe" {
        Assert-ProductDirectoryIdentity -TargetPath $OfficialSimRoot -OfficialDefaultPath $OfficialSimRoot -Label "StateDir" -RequireExistingOwnershipProof
    } "lacks verified .claude-guard-product-root"

    # Replace stub with genuine compiled PE binary + signed teamkey + cache.db + runtime.yaml.tmp.* -> PASSES,
    # unless an unrelated sibling file is also present!
    [System.IO.File]::Copy($RealPeSvc, $mixedSvc, $true); Set-ExactProtectedFileAcl -Path $mixedSvc -AllowUsersReadExecute
    [void](Assert-ProductDirectoryIdentity -TargetPath $OfficialSimRoot -OfficialDefaultPath $OfficialSimRoot -Label "StateDir" -RequireExistingOwnershipProof)
    [void](Assert-StateRootIdentityBeforeDelete -TargetPath $OfficialSimRoot -OfficialDefaultPath $OfficialSimRoot)

    [System.IO.File]::WriteAllText($mixedUnrelated, "keep-me", [System.Text.Encoding]::ASCII)
    Set-ExactProtectedFileAcl -Path $mixedUnrelated
    Assert-ThrowsContaining "rejects mixed unmarked official directory (verified PE exe + unrelated sibling)" {
        Assert-ProductDirectoryIdentity -TargetPath $OfficialSimRoot -OfficialDefaultPath $OfficialSimRoot -Label "StateDir" -RequireExistingOwnershipProof
    } "lacks verified .claude-guard-product-root"
    Assert-ThrowsContaining "uninstaller rejects mixed unmarked official directory without deleting" {
        Assert-StateRootIdentityBeforeDelete -TargetPath $OfficialSimRoot -OfficialDefaultPath $OfficialSimRoot
    } "lacking valid \.claude-guard-product-root"
    if ([System.IO.File]::ReadAllText($mixedUnrelated) -ne "keep-me") {
        throw "Mixed tree test altered unrelated sibling file"
    }
    Remove-DirectoryTreeNoReparse -DirPath $OfficialSimRoot
    Write-Output "  PASS: File.Replace, cache.db/runtime.yaml.tmp.* handling, PE proof, and mixed/unmarked rejection passed"

    Write-Output "== 3. Route cleanup failure preserves on-disk state and passes FULL disk-reloaded retry recovery =="
    $script:SimulateRouteFailure = $true
    $script:RemovedRoutes = [System.Collections.ArrayList]::new()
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
        [void]$script:RemovedRoutes.Add("$InterfaceIndex|$DestinationPrefix|$NextHop")
    }

    $RouteJson = "{`"owned_tun_routes`":[{`"interface_guid`":`"$FakeGuid`",`"interface_luid`":$FakeLuid,`"destination_prefix`":`"0.0.0.0/1`",`"next_hop`":`"198.18.0.1`"}]}"

    # Scenario 3A: Marked install -> cleanup fails -> marker + on-disk ownership JSON + retry script preserved ->
    # reload state STRICTLY FROM DISK (zero in-memory JSON reuse!) -> verify retry uninstall & reinstall!
    $MarkedFailRoot = Join-Path (Join-Path $Sandbox "MarkedRetry") "ClaudeGuard"
    Ensure-HardenedDirectory -Path (Split-Path -Parent $MarkedFailRoot) -Mode "AdminOnly"
    Ensure-HardenedDirectory -Path $MarkedFailRoot -Mode "StateRoot"
    Ensure-HardenedDirectory -Path (Join-Path $MarkedFailRoot "bin") -Mode "UsersRx"
    Ensure-HardenedDirectory -Path (Join-Path $MarkedFailRoot "data") -Mode "AdminOnly"
    Ensure-HardenedDirectory -Path (Join-Path $MarkedFailRoot "scripts") -Mode "AdminOnly"
    Write-ProductRootMarkerAtomic -StateDir $MarkedFailRoot
    $mSvc = Join-Path $MarkedFailRoot "bin\claude-guard-service.exe"
    $mNet = Join-Path $MarkedFailRoot "data\managed-network-state.json"
    $mCache = Join-Path $MarkedFailRoot "data\cache.db"
    $mTmp = Join-Path $MarkedFailRoot "data\runtime.yaml.tmp.42"
    $mRetry = Join-Path $MarkedFailRoot "scripts\uninstall-cleanup.ps1"
    [System.IO.File]::Copy($RealPeSvc, $mSvc, $true); Set-ExactProtectedFileAcl -Path $mSvc -AllowUsersReadExecute
    [System.IO.File]::WriteAllText($mNet, $RouteJson, (New-Object System.Text.UTF8Encoding($false))); Set-ExactProtectedFileAcl -Path $mNet
    [System.IO.File]::WriteAllText($mCache, "cache", [System.Text.Encoding]::ASCII); Set-ExactProtectedFileAcl -Path $mCache
    [System.IO.File]::WriteAllText($mTmp, "tmp", [System.Text.Encoding]::ASCII); Set-ExactProtectedFileAcl -Path $mTmp
    [System.IO.File]::WriteAllText($mRetry, "# retry stub", [System.Text.Encoding]::ASCII); Set-ExactProtectedFileAcl -Path $mRetry

    $script:SimulateRouteFailure = $true
    $initialDiskState = Read-TrustedOwnershipMarker -MarkerPath $mNet
    Assert-ThrowsContaining "marked uninstall fails when Get-NetRoute fails" {
        Invoke-WindowsNetworkOwnershipCleanup `
            -OwnershipState $initialDiskState `
            -StateDirPath $MarkedFailRoot `
            -BinDirPath (Join-Path $MarkedFailRoot "bin") `
            -DataDirPath (Join-Path $MarkedFailRoot "data") `
            -OwnershipMarkerFilePath $mNet `
            -RetryScriptFilePath $mRetry `
            -ProductMarkerFilePath (Join-Path $MarkedFailRoot ".claude-guard-product-root")
    } "Route ownership cleanup failed"
    $initialDiskState = $null

    if (-not (Test-Path -LiteralPath (Join-Path $MarkedFailRoot ".claude-guard-product-root") -PathType Leaf)) {
        throw "Product marker was deleted on failed marked network cleanup!"
    }
    if (-not (Test-Path -LiteralPath $mNet -PathType Leaf)) {
        throw "Ownership marker '$mNet' was deleted on failed network cleanup!"
    }
    if (-not (Test-Path -LiteralPath $mRetry -PathType Leaf)) {
        throw "Retry script '$mRetry' was deleted on failed network cleanup!"
    }
    if ((Test-Path -LiteralPath $mCache) -or (Test-Path -LiteralPath $mTmp)) {
        throw "Transient cache.db/runtime.yaml.tmp.* should have been pruned during failed cleanup retention"
    }
    # Both retry uninstall gate AND reinstall gate must still succeed against real persisted disk tree!
    Assert-TrustedChain -TargetPath $MarkedFailRoot -Label "StateDir"
    [void](Assert-StateRootIdentityBeforeDelete -TargetPath $MarkedFailRoot -OfficialDefaultPath $OfficialSimRoot)
    [void](Assert-ProductDirectoryIdentity -TargetPath $MarkedFailRoot -OfficialDefaultPath $OfficialSimRoot -Label "StateDir" -RequireExistingOwnershipProof)
    Write-ProductRootMarkerAtomic -StateDir $MarkedFailRoot

    # Fault clears -> reload ownership state STRICTLY FROM DISK via Read-TrustedOwnershipMarker!
    $script:SimulateRouteFailure = $false
    $script:RemovedRoutes.Clear()
    $reloadedMarkedState = Read-TrustedOwnershipMarker -MarkerPath $mNet
    if ($null -eq $reloadedMarkedState -or $reloadedMarkedState.owned_tun_routes.Count -ne 1) {
        throw "Failed reloading persisted managed-network-state.json from disk for marked retry"
    }
    Invoke-WindowsNetworkOwnershipCleanup `
        -OwnershipState $reloadedMarkedState `
        -StateDirPath $MarkedFailRoot `
        -BinDirPath (Join-Path $MarkedFailRoot "bin") `
        -DataDirPath (Join-Path $MarkedFailRoot "data") `
        -OwnershipMarkerFilePath $mNet `
        -RetryScriptFilePath $mRetry `
        -ProductMarkerFilePath (Join-Path $MarkedFailRoot ".claude-guard-product-root")
    if ($script:RemovedRoutes.Count -ne 1 -or $script:RemovedRoutes[0] -ne "99|0.0.0.0/1|198.18.0.1") {
        throw "Retry from persisted disk state did not invoke expected Remove-NetRoute (got $($script:RemovedRoutes -join ','))"
    }
    Remove-DirectoryTreeNoReparse -DirPath $MarkedFailRoot
    if (Test-Path -LiteralPath $MarkedFailRoot) {
        throw "Marked root still exists after retry cleanup completion"
    }
    Write-Output "  PASS: Marked install survived cleanup failure and completed full disk-reloaded retry & reinstall"

    # Scenario 3B: Valid unmarked legacy install (verified PE + signed teamkey.bin) -> cleanup fails ->
    # legacy ownership proof + on-disk JSON + retry script preserved -> reload STRICTLY FROM DISK and finish!
    Ensure-HardenedDirectory -Path $OfficialSimRoot -Mode "StateRoot"
    Ensure-HardenedDirectory -Path (Join-Path $OfficialSimRoot "bin") -Mode "UsersRx"
    Ensure-HardenedDirectory -Path (Join-Path $OfficialSimRoot "data") -Mode "AdminOnly"
    Ensure-HardenedDirectory -Path (Join-Path $OfficialSimRoot "scripts") -Mode "AdminOnly"
    $lSvc = Join-Path $OfficialSimRoot "bin\claude-guard-service.exe"
    $lTk = Join-Path $OfficialSimRoot "teamkey.bin"
    $lNet = Join-Path $OfficialSimRoot "data\managed-network-state.json"
    $lCache = Join-Path $OfficialSimRoot "data\cache.db"
    $lTmp = Join-Path $OfficialSimRoot "data\runtime.yaml.tmp.77"
    $lRetry = Join-Path $OfficialSimRoot "scripts\uninstall-cleanup.ps1"
    [System.IO.File]::Copy($RealPeSvc, $lSvc, $true); Set-ExactProtectedFileAcl -Path $lSvc -AllowUsersReadExecute
    [System.IO.File]::WriteAllText($lTk, $ValidTeamkeyJson, [System.Text.Encoding]::ASCII); Set-ExactProtectedFileAcl -Path $lTk
    [System.IO.File]::WriteAllText($lNet, $RouteJson, (New-Object System.Text.UTF8Encoding($false))); Set-ExactProtectedFileAcl -Path $lNet
    [System.IO.File]::WriteAllText($lCache, "cache", [System.Text.Encoding]::ASCII); Set-ExactProtectedFileAcl -Path $lCache
    [System.IO.File]::WriteAllText($lTmp, "tmp", [System.Text.Encoding]::ASCII); Set-ExactProtectedFileAcl -Path $lTmp
    [System.IO.File]::WriteAllText($lRetry, "# retry stub", [System.Text.Encoding]::ASCII); Set-ExactProtectedFileAcl -Path $lRetry

    $script:SimulateRouteFailure = $true
    $legacyInitialState = Read-TrustedOwnershipMarker -MarkerPath $lNet
    Assert-ThrowsContaining "unmarked legacy uninstall fails when Get-NetRoute fails" {
        Invoke-WindowsNetworkOwnershipCleanup `
            -OwnershipState $legacyInitialState `
            -StateDirPath $OfficialSimRoot `
            -BinDirPath (Join-Path $OfficialSimRoot "bin") `
            -DataDirPath (Join-Path $OfficialSimRoot "data") `
            -OwnershipMarkerFilePath $lNet `
            -RetryScriptFilePath $lRetry `
            -ProductMarkerFilePath (Join-Path $OfficialSimRoot ".claude-guard-product-root")
    } "Route ownership cleanup failed"
    $legacyInitialState = $null

    if (-not (Test-Path -LiteralPath $lSvc -PathType Leaf) -or -not (Test-Path -LiteralPath $lTk -PathType Leaf)) {
        throw "Legacy ownership proof ($lSvc / $lTk) was deleted on failed network cleanup!"
    }
    if (-not (Test-Path -LiteralPath $lNet -PathType Leaf) -or -not (Test-Path -LiteralPath $lRetry -PathType Leaf)) {
        throw "Legacy managed-network-state.json or retry script missing on disk after failed cleanup!"
    }
    if (Test-Path -LiteralPath (Join-Path $OfficialSimRoot ".claude-guard-product-root")) {
        throw "Unmarked legacy failure must not fabricate product marker"
    }
    # Both retry uninstall gate AND reinstall upgrade gate must succeed cleanly against persisted disk tree!
    Assert-TrustedChain -TargetPath $OfficialSimRoot -Label "StateDir"
    [void](Assert-StateRootIdentityBeforeDelete -TargetPath $OfficialSimRoot -OfficialDefaultPath $OfficialSimRoot)
    [void](Assert-ProductDirectoryIdentity -TargetPath $OfficialSimRoot -OfficialDefaultPath $OfficialSimRoot -Label "StateDir" -RequireExistingOwnershipProof)

    $script:SimulateRouteFailure = $false
    $script:RemovedRoutes.Clear()
    $reloadedLegacyState = Read-TrustedOwnershipMarker -MarkerPath $lNet
    if ($null -eq $reloadedLegacyState -or $reloadedLegacyState.owned_tun_routes.Count -ne 1) {
        throw "Failed reloading persisted managed-network-state.json from disk for legacy retry"
    }
    Invoke-WindowsNetworkOwnershipCleanup `
        -OwnershipState $reloadedLegacyState `
        -StateDirPath $OfficialSimRoot `
        -BinDirPath (Join-Path $OfficialSimRoot "bin") `
        -DataDirPath (Join-Path $OfficialSimRoot "data") `
        -OwnershipMarkerFilePath $lNet `
        -RetryScriptFilePath $lRetry `
        -ProductMarkerFilePath (Join-Path $OfficialSimRoot ".claude-guard-product-root")
    if ($script:RemovedRoutes.Count -ne 1 -or $script:RemovedRoutes[0] -ne "99|0.0.0.0/1|198.18.0.1") {
        throw "Legacy retry from persisted disk state did not invoke expected Remove-NetRoute (got $($script:RemovedRoutes -join ','))"
    }
    Remove-DirectoryTreeNoReparse -DirPath $OfficialSimRoot
    if (Test-Path -LiteralPath $OfficialSimRoot) {
        throw "Unmarked legacy root still exists after retry cleanup completion"
    }
    Write-Output "  PASS: Unmarked legacy install survived cleanup failure and completed full disk-reloaded retry & reinstall"
} finally {
    if (Test-Path -LiteralPath $Sandbox) {
        Remove-Item -LiteralPath $Sandbox -Recurse -Force -ErrorAction SilentlyContinue
    }
}

Write-Output "ALL_WINDOWS_PKG_LIFECYCLE_TESTS_PASSED"
