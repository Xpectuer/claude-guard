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
    if ($parseErrors -and @($parseErrors).Count -gt 0) {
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

$ExpectedAdminPubkeyB64 = ""

. ([scriptblock]::Create((Get-ExtractedScriptFunctionsCode -ScriptPath $InstallScript -Names @(
    "Test-IsReparsePoint",
    "Assert-PathDaclSafe",
    "Assert-ExactProtectedAclSet",
    "Assert-SubtreeTrustedTopDown",
    "Assert-TrustedTargetFromAncestors",
    "Build-WhitelistDirectoryRules",
    "Set-ExactProtectedDirectoryAcl",
    "Ensure-HardenedDirectory",
    "Set-ExactProtectedFileAcl",
    "Test-ExactProductRootMarkerBytes",
    "Get-LocalDriveInspection",
    "Resolve-ValidatedLocalAbsolutePath",
    "Test-WindowsNativePeBinary",
    "Test-IsHex24TempName",
    "Get-TrustedAdminPubkeyB64",
    "Get-WindowsServiceExecutablePath",
    "Test-WindowsServiceScmBoundToRoot",
    "ConvertTo-CanonicalServiceExecutablePath",
    "Assert-ExistingServiceBoundToRequestedStateDir",
    "Test-WindowsPinnedOfficialAssets",
    "Test-SignedTeamkeyEnvelopeFile",
    "Test-IsBakGuidName",
    "Test-IsPublishTempGuidName",
    "ConvertTo-ScmStartTypeFromValue",
    "ConvertTo-ScmStartValueFromType",
    "Get-SnapshotPropOrKey",
    "ConvertTo-NormalizedScmSnapshot",
    "ConvertTo-ValidJournalScmSnapshot",
    "Initialize-FileIdentityGuardType",
    "Get-DirectoryVolumeSerial",
    "Get-DirectoryIdentity",
    "Get-FileIdentityAndSha256",
    "Get-FileSha256Hex",
    "ConvertTo-OptionalUInt32",
    "Get-TrustedRecordedBackupEntries",
    "Get-InstallJournalRecoveryDisposition",
    "Test-WindowsKnownSupportTreeEntries",
    "Test-WindowsLegacyRootLooksGenuine",
    "Assert-ProductDirectoryIdentity",
    "Write-ProductRootMarkerAtomic",
    "Test-NullableStringsEqualExact",
    "Test-NullableIntsEqualExact",
    "Assert-JournalScmSnapshotMatchesExpected",
    "Assert-JournalScmSnapshotReadback",
    "Write-InstallBackupJournalPayloadAtomic",
    "Save-InstallScmSnapshotAtomic",
    "Save-InstallBackupJournalAtomic",
    "Recover-InterruptedInstallBackups",
    "Publish-VerifiedFileAtomic",
    "Remove-VerifiedOwnedNewDestination",
    "Confirm-RollbackJournalNonTerminal",
    "Invoke-PublishRollback",
    "Save-PublishTerminalState",
    "Clear-PublishBackups",
    "Invoke-InstallFailureRollback",
    "Assert-ScmServiceNotMarkedForDeletion",
    "Get-ScmRegistryConfiguration",
    "Get-ScmBinaryPathNameFromQc",
    "Snapshot-ExistingScmServiceState",
    "Restore-PreviousScmServiceState",
    "Invoke-UnifiedScmRecovery",
    "Restart-ServiceAndConfirmRunning",
    "Stop-ExistingServiceAndConfirmExit",
    "Stop-ExactTargetProcesses",
    "Assert-FileSha256"
))))

. ([scriptblock]::Create((Get-ExtractedScriptFunctionsCode -ScriptPath $UninstallScript -Names @(
    "Assert-TrustedChain",
    "Assert-SubtreeChildrenDaclSafe",
    "Read-TrustedOwnershipMarker",
    "Remove-DirectoryTreeNoReparse",
    "Remove-StateDirExceptRetainedPaths",
    "Ensure-ProcessGuardNativeType",
    "Open-VerifiedProcessHandle",
    "Get-CimProcessStrict",
    "Try-GetNetAdapterGuid",
    "Try-GetNetAdapterNetLuid",
    "Set-UninstallProtectedFileAcl",
    "Write-UninstallProductRootMarkerIfMissing",
    "Remove-StateDirVolatileArtifacts",
    "Remove-StateDirOwnershipProofLast",
    "Assert-StateRootIdentityBeforeDelete",
    "Invoke-ScExe",
    "Stop-ClaudeGuardScmAndProcesses",
    "Invoke-WindowsNetworkOwnershipCleanup",
    "Remove-ClaudeGuardScmService",
    "Invoke-FlushWindowsDns",
    "Invoke-WindowsUninstallTransaction"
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

# Exercise the production ancestor walk on directories this fixture controls.
# Runner temp can sit below a workspace whose parent grants Authenticated Users Modify.
$volumeRoot = [System.IO.Path]::GetPathRoot($env:SystemRoot)
$Sandbox = Join-Path $volumeRoot ("cg-win-pkg-test-" + [Guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Path $Sandbox | Out-Null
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
            "UnknownDos" {
                return [PSCustomObject]@{
                    DriveType      = "Fixed"
                    Win32DriveType = [uint32]3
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

        $script:MockDriveMode = "UnknownDos"
        Assert-ThrowsContaining "installer rejects empty/unknown QueryDosDeviceW mapping even when DriveType=Fixed" {
            Assert-ProductDirectoryIdentity -TargetPath "R:\Custom\ClaudeGuard" -OfficialDefaultPath $OfficialSimRoot -Label "StateDir" -RequireExistingOwnershipProof
        } "QueryDosDeviceW|empty/unknown"
        Assert-ThrowsContaining "uninstaller rejects empty/unknown QueryDosDeviceW mapping even when DriveType=Fixed" {
            Assert-StateRootIdentityBeforeDelete -TargetPath "R:\Custom\ClaudeGuard" -OfficialDefaultPath $OfficialSimRoot
        } "QueryDosDeviceW|empty/unknown"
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

    # A file-open probe records execution only. It implements no service or build-info interface.
    $CanaryExecutedMarker = Join-Path $Sandbox "canary-executed.flag"
    $CanaryFlagEscaped = $CanaryExecutedMarker.Replace("\", "\\")
    $RealPeSvc = Join-Path $Sandbox "execution-probe.exe"
    $svcCode = @"
using System.IO;
public static class ExecutionProbe {
    public static int Main() {
        File.WriteAllText("$CanaryFlagEscaped", "EXECUTED");
        return 1;
    }
}
"@
    Add-Type -TypeDefinition $svcCode -OutputAssembly $RealPeSvc -OutputType ConsoleApplication -ErrorAction Stop
    Set-ExactProtectedFileAcl -Path $RealPeSvc -AllowUsersReadExecute

    # Real RFC 8032 Ed25519 signer (C# 5 compatible) to generate cryptographically valid TeamKeyEnvelope fixtures.
    if (-not ([System.Management.Automation.PSTypeName]'ClaudeGuardTestCrypto.Ed25519TestSigner').Type) {
        $signerSrc = @"
using System;
using System.Numerics;
using System.Security.Cryptography;

namespace ClaudeGuardTestCrypto {
    public sealed class TestPt {
        public BigInteger X, Y, Z, T;
        public TestPt(BigInteger x, BigInteger y, BigInteger z, BigInteger t) { X = x; Y = y; Z = z; T = t; }
    }

    public static class Ed25519TestSigner {
        private static readonly BigInteger Q;
        private static readonly BigInteger L;
        private static readonly BigInteger D;
        private static readonly BigInteger I;
        private static readonly BigInteger Bx;
        private static readonly BigInteger By;

        static Ed25519TestSigner() {
            Q = BigInteger.Pow(2, 255) - 19;
            L = BigInteger.Pow(2, 252) + BigInteger.Parse("27742317777372353535851937790883648493");
            D = ModQ((-121665) * BigInteger.ModPow(121666, Q - 2, Q));
            I = BigInteger.ModPow(2, (Q - 1) / 4, Q);
            By = ModQ(4 * BigInteger.ModPow(5, Q - 2, Q));
            Bx = RecoverX(By);
        }

        private static BigInteger ModQ(BigInteger x) { BigInteger r = x % Q; return r.Sign < 0 ? r + Q : r; }
        private static BigInteger ModL(BigInteger x) { BigInteger r = x % L; return r.Sign < 0 ? r + L : r; }
        private static BigInteger FromLeUnsigned(byte[] b, int offset, int len) {
            byte[] ext = new byte[len + 1];
            Array.Copy(b, offset, ext, 0, len);
            return new BigInteger(ext);
        }
        private static byte[] ToLe32(BigInteger x) {
            byte[] raw = x.ToByteArray();
            byte[] res = new byte[32];
            Array.Copy(raw, 0, res, 0, Math.Min(raw.Length, 32));
            return res;
        }
        private static BigInteger RecoverX(BigInteger y) {
            BigInteger y2 = ModQ(y * y);
            BigInteger xx = ModQ(ModQ(y2 - 1) * BigInteger.ModPow(ModQ(D * y2 + 1), Q - 2, Q));
            BigInteger x = BigInteger.ModPow(xx, (Q + 3) / 8, Q);
            if (ModQ(x * x - xx) != BigInteger.Zero) x = ModQ(x * I);
            if (!x.IsEven) x = Q - x;
            return x;
        }
        private static TestPt Add(TestPt p1, TestPt p2) {
            BigInteger a = ModQ((p1.Y - p1.X) * (p2.Y - p2.X));
            BigInteger b = ModQ((p1.Y + p1.X) * (p2.Y + p2.X));
            BigInteger c = ModQ(p1.T * 2 * D * p2.T);
            BigInteger d = ModQ(p1.Z * 2 * p2.Z);
            BigInteger e = ModQ(b - a);
            BigInteger f = ModQ(d - c);
            BigInteger g = ModQ(d + c);
            BigInteger h = ModQ(b + a);
            return new TestPt(ModQ(e * f), ModQ(g * h), ModQ(f * g), ModQ(e * h));
        }
        private static TestPt ScalarMult(TestPt p, BigInteger e) {
            TestPt r = new TestPt(BigInteger.Zero, BigInteger.One, BigInteger.One, BigInteger.Zero);
            TestPt cur = p;
            BigInteger k = e;
            while (k.Sign > 0) {
                if (!k.IsEven) r = Add(r, cur);
                cur = Add(cur, cur);
                k >>= 1;
            }
            return r;
        }
        private static byte[] EncodePoint(TestPt p) {
            BigInteger zi = BigInteger.ModPow(p.Z, Q - 2, Q);
            BigInteger x = ModQ(p.X * zi);
            BigInteger y = ModQ(p.Y * zi);
            byte[] outBytes = ToLe32(y);
            if (!x.IsEven) outBytes[31] |= 0x80;
            return outBytes;
        }
        public static string DerivePublicKeyB64(byte[] seed32) {
            byte[] h;
            using (SHA512 sha = SHA512.Create()) h = sha.ComputeHash(seed32);
            h[0] &= 248; h[31] &= 127; h[31] |= 64;
            BigInteger a = FromLeUnsigned(h, 0, 32);
            TestPt bPt = new TestPt(Bx, By, BigInteger.One, ModQ(Bx * By));
            return Convert.ToBase64String(EncodePoint(ScalarMult(bPt, a)));
        }
        public static string SignTeamkeyJson(byte[] seed32, byte[] nonce12, byte[] ct) {
            byte[] h;
            using (SHA512 sha = SHA512.Create()) {
                h = sha.ComputeHash(seed32);
                byte[] sBytes = new byte[32]; Array.Copy(h, 0, sBytes, 0, 32);
                sBytes[0] &= 248; sBytes[31] &= 127; sBytes[31] |= 64;
                BigInteger a = FromLeUnsigned(sBytes, 0, 32);
                TestPt bPt = new TestPt(Bx, By, BigInteger.One, ModQ(Bx * By));
                byte[] pk = EncodePoint(ScalarMult(bPt, a));

                byte[] domain = new byte[] {0x63,0x6c,0x61,0x75,0x64,0x65,0x2d,0x67,0x75,0x61,0x72,0x64,0x2e,0x74,0x65,0x61,0x6d,0x6b,0x65,0x79,0x2e,0x76,0x31,0x00};
                byte[] msg = new byte[domain.Length + 4 + 4 + nonce12.Length + 4 + ct.Length];
                int pos = 0;
                Array.Copy(domain, 0, msg, pos, domain.Length); pos += domain.Length;
                msg[pos++] = 0; msg[pos++] = 0; msg[pos++] = 0; msg[pos++] = 1;
                msg[pos++] = 0; msg[pos++] = 0; msg[pos++] = 0; msg[pos++] = (byte)nonce12.Length;
                Array.Copy(nonce12, 0, msg, pos, nonce12.Length); pos += nonce12.Length;
                msg[pos++] = (byte)((ct.Length >> 24) & 0xff); msg[pos++] = (byte)((ct.Length >> 16) & 0xff); msg[pos++] = (byte)((ct.Length >> 8) & 0xff); msg[pos++] = (byte)(ct.Length & 0xff);
                Array.Copy(ct, 0, msg, pos, ct.Length);

                byte[] rIn = new byte[32 + msg.Length];
                Array.Copy(h, 32, rIn, 0, 32);
                Array.Copy(msg, 0, rIn, 32, msg.Length);
                BigInteger r = ModL(FromLeUnsigned(sha.ComputeHash(rIn), 0, 64));
                byte[] rPtBytes = EncodePoint(ScalarMult(bPt, r));

                byte[] kIn = new byte[32 + 32 + msg.Length];
                Array.Copy(rPtBytes, 0, kIn, 0, 32);
                Array.Copy(pk, 0, kIn, 32, 32);
                Array.Copy(msg, 0, kIn, 64, msg.Length);
                BigInteger k = ModL(FromLeUnsigned(sha.ComputeHash(kIn), 0, 64));
                BigInteger sVal = ModL(r + k * a);
                byte[] sig = new byte[64];
                Array.Copy(rPtBytes, 0, sig, 0, 32);
                Array.Copy(ToLe32(sVal), 0, sig, 32, 32);
                return "{\"v\":1,\"nonce\":\"" + Convert.ToBase64String(nonce12) + "\",\"ciphertext\":\"" + Convert.ToBase64String(ct) + "\",\"signature\":\"" + Convert.ToBase64String(sig) + "\"}";
            }
        }
    }
}
"@
        Add-Type -TypeDefinition $signerSrc -ReferencedAssemblies @("System.Numerics") -ErrorAction Stop
    }

    $SeedTrusted = New-Object 'byte[]' 32; for ($i = 0; $i -lt 32; $i++) { $SeedTrusted[$i] = 0x11 }
    $SeedWrong = New-Object 'byte[]' 32; for ($i = 0; $i -lt 32; $i++) { $SeedWrong[$i] = 0x22 }
    $Nonce12 = New-Object 'byte[]' 12; for ($i = 0; $i -lt 12; $i++) { $Nonce12[$i] = 0x4E }
    $Ct32 = New-Object 'byte[]' 32; for ($i = 0; $i -lt 32; $i++) { $Ct32[$i] = 0x43 }
    $TrustedAdminPubB64 = [ClaudeGuardTestCrypto.Ed25519TestSigner]::DerivePublicKeyB64($SeedTrusted)
    $ValidTeamkeyJson = [ClaudeGuardTestCrypto.Ed25519TestSigner]::SignTeamkeyJson($SeedTrusted, $Nonce12, $Ct32)
    $WrongTeamkeyJson = [ClaudeGuardTestCrypto.Ed25519TestSigner]::SignTeamkeyJson($SeedWrong, $Nonce12, $Ct32)
    $Hex24A = "0123456789abcdef01234567"
    $Hex24B = "fedcba987654321001234567"

    $PinnedStageWin = $null
    if (-not [string]::IsNullOrWhiteSpace($env:RUNNER_TEMP)) {
        $candStage = Join-Path $env:RUNNER_TEMP "cg-pinned-assets"
        if ((Test-Path -LiteralPath (Join-Path $candStage "mihomo.exe") -PathType Leaf) -and
            (Test-Path -LiteralPath (Join-Path $candStage "geoip.metadb") -PathType Leaf) -and
            (Test-Path -LiteralPath (Join-Path $candStage "geosite.dat") -PathType Leaf)) {
            $PinnedStageWin = $candStage
        }
    }

    function New-RealMihomoCacheDbFile {
        param([Parameter(Mandatory = $true)][string]$DestPath)
        if ($null -eq $PinnedStageWin) {
            [System.IO.File]::WriteAllText($DestPath, "bbolt-fallback", [System.Text.Encoding]::ASCII)
            return
        }
        $mDir = Join-Path $Sandbox ("mihomo-gen-" + [Guid]::NewGuid().ToString("N").Substring(0, 8))
        New-Item -ItemType Directory -Path $mDir -Force | Out-Null
        [System.IO.File]::Copy((Join-Path $PinnedStageWin "geoip.metadb"), (Join-Path $mDir "geoip.metadb"), $true)
        [System.IO.File]::Copy((Join-Path $PinnedStageWin "geosite.dat"), (Join-Path $mDir "geosite.dat"), $true)
        $cfgYaml = @"
mixed-port: 0
external-controller: 127.0.0.1:0
profile:
  store-selected: true
  store-fake-ip: true
proxies:
  - name: direct-out
    type: direct
proxy-groups:
  - name: PROXY
    type: select
    proxies:
      - direct-out
rules:
  - MATCH,PROXY
"@
        [System.IO.File]::WriteAllText((Join-Path $mDir "config.yaml"), $cfgYaml, [System.Text.Encoding]::ASCII)
        $proc = Start-Process -FilePath (Join-Path $PinnedStageWin "mihomo.exe") -ArgumentList @("-d", $mDir, "-f", (Join-Path $mDir "config.yaml")) -WindowStyle Hidden -PassThru
        try {
            $cacheOut = Join-Path $mDir "cache.db"
            for ($w = 0; $w -lt 25; $w++) {
                if ((Test-Path -LiteralPath $cacheOut -PathType Leaf) -and ((Get-Item -LiteralPath $cacheOut).Length -gt 0)) {
                    break
                }
                Start-Sleep -Milliseconds 200
            }
        } finally {
            if ($null -ne $proc -and -not $proc.HasExited) {
                Stop-Process -Id $proc.Id -Force -ErrorAction SilentlyContinue
                $proc.WaitForExit(3000) | Out-Null
            }
        }
        $genDb = Join-Path $mDir "cache.db"
        if (-not (Test-Path -LiteralPath $genDb -PathType Leaf) -or ((Get-Item -LiteralPath $genDb).Length -eq 0)) {
            throw "Real mihomo.exe failed to materialize cache.db"
        }
        [System.IO.File]::Copy($genDb, $DestPath, $true)
        Remove-Item -LiteralPath $mDir -Recurse -Force -ErrorAction SilentlyContinue
    }

    Write-Output "== 2. File.Replace, exact marker bytes, real cache.db / 24-hex temps, and zero-execution legacy proof =="
    $MarkedRoot = Join-Path (Join-Path $Sandbox "SecondInstall") "ClaudeGuard"
    Write-Output "  StateDir: $MarkedRoot"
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
    # Marked install/uninstall MUST permit real mihomo cache.db & ALL exact 24-hex temp files!
    $mCache = Join-Path $MarkedRoot "data\cache.db"
    $mYamlTmp = Join-Path $MarkedRoot "data\runtime.yaml.tmp.$Hex24A"
    $mDataProtTmp = Join-Path $MarkedRoot "data\.claude-guard-protected.tmp.$Hex24B"
    $mHsTmp = Join-Path $MarkedRoot ".cg-hs-token.$Hex24A"
    $mRootProtTmp = Join-Path $MarkedRoot ".claude-guard-protected.tmp.$Hex24B"
    $mMrkTmp = Join-Path $MarkedRoot ".cg-root-marker.$Hex24A"
    New-RealMihomoCacheDbFile -DestPath $mCache; Set-ExactProtectedFileAcl -Path $mCache
    [System.IO.File]::WriteAllText($mYamlTmp, "tmp", [System.Text.Encoding]::ASCII); Set-ExactProtectedFileAcl -Path $mYamlTmp
    [System.IO.File]::WriteAllText($mDataProtTmp, "tmp", [System.Text.Encoding]::ASCII); Set-ExactProtectedFileAcl -Path $mDataProtTmp
    [System.IO.File]::WriteAllText($mHsTmp, "tok", [System.Text.Encoding]::ASCII); Set-ExactProtectedFileAcl -Path $mHsTmp
    [System.IO.File]::WriteAllText($mRootProtTmp, "tmp", [System.Text.Encoding]::ASCII); Set-ExactProtectedFileAcl -Path $mRootProtTmp
    [System.IO.File]::WriteAllText($mMrkTmp, "mrk", [System.Text.Encoding]::ASCII); Set-ExactProtectedFileAcl -Path $mMrkTmp
    [void](Assert-ProductDirectoryIdentity -TargetPath $MarkedRoot -OfficialDefaultPath $OfficialSimRoot -Label "StateDir" -RequireExistingOwnershipProof)
    [void](Assert-StateRootIdentityBeforeDelete -TargetPath $MarkedRoot -OfficialDefaultPath $OfficialSimRoot)

    # Only alter an empty fixture tree. The named parent must be the rejection site.
    $aclParent = Join-Path $Sandbox "AclNegative"
    $aclTarget = Join-Path $aclParent "ClaudeGuard"
    Ensure-HardenedDirectory -Path $aclParent -Mode "AdminOnly"
    Ensure-HardenedDirectory -Path $aclTarget -Mode "StateRoot"
    Assert-TrustedTargetFromAncestors -TargetPath $aclTarget -Label "StateDir"
    $originalAcl = Get-Acl -LiteralPath $aclParent
    $looseAcl = Get-Acl -LiteralPath $aclParent
    $sid = [System.Security.Principal.SecurityIdentifier]::new("S-1-5-11")
    $looseAcl.AddAccessRule([System.Security.AccessControl.FileSystemAccessRule]::new($sid, "Modify", "Allow"))
    try {
        Set-Acl -LiteralPath $aclParent -AclObject $looseAcl
        $expected = [regex]::Escape("Security boundary violation (StateDir ancestor): '$aclParent' grants unsafe right")
        Assert-ThrowsContaining "StateDir rejects Modify on its fixture-owned parent" {
            Assert-TrustedTargetFromAncestors -TargetPath $aclTarget -Label "StateDir"
        } ($expected + ".*S-1-5-11")
    } finally {
        Set-Acl -LiteralPath $aclParent -AclObject $originalAcl
    }
    Assert-TrustedTargetFromAncestors -TargetPath $aclTarget -Label "StateDir"

    # Non-24-hex temp names MUST be rejected even in marked roots!
    foreach ($badRel in @(
        "data\runtime.yaml.tmp.12345",
        "data\runtime.yaml.tmp.1111111111ABCDEF11111111",
        "data\runtime.yaml.tmp.0123456789abcdef0123456z",
        ".cg-hs-token.short",
        ".claude-guard-protected.tmp.42",
        ".cg-root-marker.bad"
    )) {
        $badPath = Join-Path $MarkedRoot $badRel
        [System.IO.File]::WriteAllText($badPath, "bad", [System.Text.Encoding]::ASCII); Set-ExactProtectedFileAcl -Path $badPath
        Assert-ThrowsContaining "installer rejects non-24-hex temp file '$badRel'" {
            Assert-ProductDirectoryIdentity -TargetPath $MarkedRoot -OfficialDefaultPath $OfficialSimRoot -Label "StateDir" -RequireExistingOwnershipProof
        } "mixed or unexpected|lacks verified"
        Assert-ThrowsContaining "uninstaller rejects non-24-hex temp file '$badRel'" {
            Assert-StateRootIdentityBeforeDelete -TargetPath $MarkedRoot -OfficialDefaultPath $OfficialSimRoot
        } "mixed or unexpected"
        [System.IO.File]::Delete($badPath)
    }

    # Corrupt marker (CRLF instead of LF) MUST fail!
    [System.IO.File]::WriteAllText($markerFile, "claude-guard-product-root-v1`r`n", (New-Object System.Text.UTF8Encoding($false)))
    Set-ExactProtectedFileAcl -Path $markerFile
    Assert-ThrowsContaining "rejects CRLF marker content without .Trim()" {
        Assert-ProductDirectoryIdentity -TargetPath $MarkedRoot -OfficialDefaultPath $OfficialSimRoot -Label "StateDir" -RequireExistingOwnershipProof
    } "invalid Claude Guard product marker"
    Remove-DirectoryTreeNoReparse -DirPath (Split-Path -Parent $MarkedRoot)

    # Unmarked directory with plain data\runtime.yaml + real cache.db + 24-hex temps ALONE (no verified PE binary / proof)
    # MUST fail WITHOUT altering runtime.yaml!
    Ensure-HardenedDirectory -Path $OfficialSimRoot -Mode "StateRoot"
    Ensure-HardenedDirectory -Path (Join-Path $OfficialSimRoot "data") -Mode "AdminOnly"
    $plainYaml = Join-Path $OfficialSimRoot "data\runtime.yaml"
    $plainCache = Join-Path $OfficialSimRoot "data\cache.db"
    $plainTmp = Join-Path $OfficialSimRoot "data\runtime.yaml.tmp.$Hex24A"
    [System.IO.File]::WriteAllText($plainYaml, "mixed-port: 7890`n", [System.Text.Encoding]::ASCII); Set-ExactProtectedFileAcl -Path $plainYaml
    New-RealMihomoCacheDbFile -DestPath $plainCache; Set-ExactProtectedFileAcl -Path $plainCache
    [System.IO.File]::WriteAllText($plainTmp, "tmp", [System.Text.Encoding]::ASCII); Set-ExactProtectedFileAcl -Path $plainTmp
    Assert-ThrowsContaining "rejects plain data\runtime.yaml + real cache.db without independent proof" {
        Assert-ProductDirectoryIdentity -TargetPath $OfficialSimRoot -OfficialDefaultPath $OfficialSimRoot -Label "StateDir" -RequireExistingOwnershipProof
    } "lacks verified .claude-guard-product-root"
    Assert-ThrowsContaining "uninstaller rejects plain data\runtime.yaml without deleting" {
        Assert-StateRootIdentityBeforeDelete -TargetPath $OfficialSimRoot -OfficialDefaultPath $OfficialSimRoot
    } "lacking valid \.claude-guard-product-root"
    if ([System.IO.File]::ReadAllText($plainYaml) -ne "mixed-port: 7890`n") {
        throw "Rejected plain runtime.yaml directory mutated file contents!"
    }

    # Text stub claude-guard-service.exe + signed teamkey.bin MUST fail without mutating anything!
    Ensure-HardenedDirectory -Path (Join-Path $OfficialSimRoot "bin") -Mode "UsersRx"
    $mixedSvc = Join-Path $OfficialSimRoot "bin\claude-guard-service.exe"
    $mixedTk = Join-Path $OfficialSimRoot "teamkey.bin"
    $mixedUnrelated = Join-Path $OfficialSimRoot "unrelated.txt"
    $ExpectedAdminPubkeyB64 = $TrustedAdminPubB64
    [System.IO.File]::WriteAllText($mixedSvc, "stub", [System.Text.Encoding]::ASCII); Set-ExactProtectedFileAcl -Path $mixedSvc -AllowUsersReadExecute
    [System.IO.File]::WriteAllText($mixedTk, $ValidTeamkeyJson, [System.Text.Encoding]::ASCII); Set-ExactProtectedFileAcl -Path $mixedTk
    Assert-ThrowsContaining "rejects plain text stub at bin\claude-guard-service.exe" {
        Assert-ProductDirectoryIdentity -TargetPath $OfficialSimRoot -OfficialDefaultPath $OfficialSimRoot -Label "StateDir" -RequireExistingOwnershipProof
    } "lacks verified .claude-guard-product-root"

    # Canary PE + WRONG-key teamkey.bin MUST FAIL AND NEVER execute canary PE!
    [System.IO.File]::Copy($RealPeSvc, $mixedSvc, $true); Set-ExactProtectedFileAcl -Path $mixedSvc -AllowUsersReadExecute
    [System.IO.File]::WriteAllText($mixedTk, $WrongTeamkeyJson, [System.Text.Encoding]::ASCII); Set-ExactProtectedFileAcl -Path $mixedTk
    Assert-ThrowsContaining "rejects canary PE + wrong-key teamkey.bin (never executes canary)" {
        Assert-ProductDirectoryIdentity -TargetPath $OfficialSimRoot -OfficialDefaultPath $OfficialSimRoot -Label "StateDir" -RequireExistingOwnershipProof
    } "lacks verified .claude-guard-product-root"
    if (Test-Path -LiteralPath $CanaryExecutedMarker) { throw "Canary PE executed during wrong-key check!" }

    # Canary PE + REAL Ed25519 teamkey signed for trusted key + real cache.db + 24-hex temps -> PASSES WITHOUT EXECUTING CANARY,
    # unless an unrelated sibling file is also present!
    [System.IO.File]::WriteAllText($mixedTk, $ValidTeamkeyJson, [System.Text.Encoding]::ASCII); Set-ExactProtectedFileAcl -Path $mixedTk
    [void](Assert-ProductDirectoryIdentity -TargetPath $OfficialSimRoot -OfficialDefaultPath $OfficialSimRoot -Label "StateDir" -RequireExistingOwnershipProof)
    [void](Assert-StateRootIdentityBeforeDelete -TargetPath $OfficialSimRoot -OfficialDefaultPath $OfficialSimRoot)
    if (Test-Path -LiteralPath $CanaryExecutedMarker) { throw "Canary PE executed during verified Ed25519 check!" }

    # Also test pinned official assets SHA-256 verification on Windows CI when staged!
    if ($null -ne $PinnedStageWin) {
        [System.IO.File]::Delete($mixedTk)
        $mExe = Join-Path $OfficialSimRoot "bin\mihomo.exe"
        $gIp = Join-Path $OfficialSimRoot "data\geoip.metadb"
        $gSite = Join-Path $OfficialSimRoot "data\geosite.dat"
        [System.IO.File]::Copy((Join-Path $PinnedStageWin "mihomo.exe"), $mExe, $true); Set-ExactProtectedFileAcl -Path $mExe -AllowUsersReadExecute
        [System.IO.File]::Copy((Join-Path $PinnedStageWin "geoip.metadb"), $gIp, $true); Set-ExactProtectedFileAcl -Path $gIp
        [System.IO.File]::Copy((Join-Path $PinnedStageWin "geosite.dat"), $gSite, $true); Set-ExactProtectedFileAcl -Path $gSite
        [void](Assert-ProductDirectoryIdentity -TargetPath $OfficialSimRoot -OfficialDefaultPath $OfficialSimRoot -Label "StateDir" -RequireExistingOwnershipProof)
        [void](Assert-StateRootIdentityBeforeDelete -TargetPath $OfficialSimRoot -OfficialDefaultPath $OfficialSimRoot)
        if (Test-Path -LiteralPath $CanaryExecutedMarker) { throw "Canary PE executed during pinned assets check!" }
        [System.IO.File]::WriteAllText($mixedTk, $ValidTeamkeyJson, [System.Text.Encoding]::ASCII); Set-ExactProtectedFileAcl -Path $mixedTk
        [System.IO.File]::Delete($mExe); [System.IO.File]::Delete($gIp); [System.IO.File]::Delete($gSite)
    }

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
    Write-Output "  PASS: File.Replace, real cache.db/24-hex temp handling, zero-execution Ed25519 + pinned-asset proof, and mixed/unmarked rejection passed"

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
    $mTmp = Join-Path $MarkedFailRoot "data\runtime.yaml.tmp.$Hex24A"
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
    if ($null -eq $reloadedMarkedState -or @($reloadedMarkedState.owned_tun_routes).Count -ne 1) {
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
    $lTmp = Join-Path $OfficialSimRoot "data\runtime.yaml.tmp.$Hex24B"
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
    if ($null -eq $reloadedLegacyState -or @($reloadedLegacyState.owned_tun_routes).Count -ne 1) {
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

    # Scenario 3C: Unmarked legacy install WITHOUT teamkey.bin OR pinned assets — proven ONLY via
    # static PE service.exe + SCM service registration — MUST NOT delete SCM entry BEFORE
    # Invoke-WindowsNetworkOwnershipCleanup succeeds, preserving SCM proof across failure -> disk retry!
    Ensure-HardenedDirectory -Path $OfficialSimRoot -Mode "StateRoot"
    Ensure-HardenedDirectory -Path (Join-Path $OfficialSimRoot "bin") -Mode "UsersRx"
    Ensure-HardenedDirectory -Path (Join-Path $OfficialSimRoot "data") -Mode "AdminOnly"
    Ensure-HardenedDirectory -Path (Join-Path $OfficialSimRoot "scripts") -Mode "AdminOnly"
    $lSvc2 = Join-Path $OfficialSimRoot "bin\claude-guard-service.exe"
    $lNet2 = Join-Path $OfficialSimRoot "data\managed-network-state.json"
    $lCache2 = Join-Path $OfficialSimRoot "data\cache.db"
    $lTmp2 = Join-Path $OfficialSimRoot "data\runtime.yaml.tmp.$Hex24A"
    $lHsTmp2 = Join-Path $OfficialSimRoot ".cg-hs-token.$Hex24B"
    $lRetry2 = Join-Path $OfficialSimRoot "scripts\uninstall-cleanup.ps1"
    [System.IO.File]::Copy($RealPeSvc, $lSvc2, $true); Set-ExactProtectedFileAcl -Path $lSvc2 -AllowUsersReadExecute
    [System.IO.File]::WriteAllText($lNet2, $RouteJson, (New-Object System.Text.UTF8Encoding($false))); Set-ExactProtectedFileAcl -Path $lNet2
    New-RealMihomoCacheDbFile -DestPath $lCache2; Set-ExactProtectedFileAcl -Path $lCache2
    [System.IO.File]::WriteAllText($lTmp2, "tmp", [System.Text.Encoding]::ASCII); Set-ExactProtectedFileAcl -Path $lTmp2
    [System.IO.File]::WriteAllText($lHsTmp2, "tok", [System.Text.Encoding]::ASCII); Set-ExactProtectedFileAcl -Path $lHsTmp2
    [System.IO.File]::WriteAllText($lRetry2, "# retry stub", [System.Text.Encoding]::ASCII); Set-ExactProtectedFileAcl -Path $lRetry2

    $script:ScmExists = $true
    $script:ScmState = "Running"
    $script:ScmDeleteCount = 0
    $origInvokeScExe = (Get-Item -Path Function:\Invoke-ScExe -ErrorAction Stop).ScriptBlock
    $installScmBinding = ${function:Test-WindowsServiceScmBoundToRoot}
    $uninstallScmBinding = [scriptblock]::Create((Get-ExtractedScriptFunctionsCode -ScriptPath $UninstallScript -Names @("Test-WindowsServiceScmBoundToRoot")))
    try {
        # The two scripts now use different SCM read paths. Exercise the uninstall binding for the uninstall cases.
        . $uninstallScmBinding
        function Get-CimInstance {
            param([string]$ClassName, [string]$Filter, $ErrorAction)
            if ($ClassName -eq "Win32_Service") {
                if (-not $script:ScmExists) { return $null }
                return [PSCustomObject]@{
                    Name = "ClaudeGuardService"
                    PathName = "`"$lSvc2`" --handshake-token-file `"$OfficialSimRoot\ipc-handshake.token`""
                    State = $script:ScmState
                    ProcessId = 0
                }
            }
            if ($ClassName -eq "Win32_Process") {
                return @()
            }
            return @()
        }
        function Invoke-ScExe {
            param([Parameter(Mandatory = $true)][string[]]$Arguments)
            $sub = $Arguments[0].ToLowerInvariant()
            if ($sub -eq "qc") {
                if ($script:ScmExists) { return 0 }
                return 1060
            }
            if ($sub -eq "stop") {
                if (-not $script:ScmExists) { return 1060 }
                $script:ScmState = "Stopped"
                return 0
            }
            if ($sub -eq "delete") {
                $script:ScmDeleteCount++
                $script:ScmExists = $false
                return 0
            }
            return 1
        }

        $script:SimulateRouteFailure = $true
        Assert-ThrowsContaining "unmarked SCM+PE legacy uninstall preserves SCM entry when network cleanup fails" {
            Invoke-WindowsUninstallTransaction -StateDirPath $OfficialSimRoot -OfficialDefaultStatePath $OfficialSimRoot -SkipFlushDns
        } "Route ownership cleanup failed"

        if ($script:ScmDeleteCount -ne 0 -or (-not $script:ScmExists)) {
            throw "FAIL: sc.exe delete ran prematurely before Invoke-WindowsNetworkOwnershipCleanup succeeded! (deleteCount=$($script:ScmDeleteCount), exists=$($script:ScmExists))"
        }
        if ($script:ScmState -ne "Stopped") {
            throw "Service should have been stopped cleanly before route cleanup"
        }
        if (-not (Test-Path -LiteralPath $lSvc2 -PathType Leaf) -or -not (Test-Path -LiteralPath $lNet2 -PathType Leaf) -or -not (Test-Path -LiteralPath $lRetry2 -PathType Leaf)) {
            throw "SCM+PE legacy proof or marker lost after network cleanup failure!"
        }
        # Because SCM binding remained intact without teamkey.bin, retry gate STILL passes!
        [void](Assert-StateRootIdentityBeforeDelete -TargetPath $OfficialSimRoot -OfficialDefaultPath $OfficialSimRoot)
        & {
            ${function:local:Test-WindowsServiceScmBoundToRoot} = $installScmBinding
            function Snapshot-ExistingScmServiceState {
                param([string]$Name)
                $service = Get-CimInstance Win32_Service -Filter "Name='$Name'" -ErrorAction Stop
                return @{ Exists = ($null -ne $service); ImagePath = $service.PathName }
            }
            [void](Assert-ProductDirectoryIdentity -TargetPath $OfficialSimRoot -OfficialDefaultPath $OfficialSimRoot -Label "StateDir" -RequireExistingOwnershipProof)
        }

        # Clear network fault -> reload transaction strictly from persisted disk & SCM binding -> deletes SCM strictly AFTER route cleanup!
        $script:SimulateRouteFailure = $false
        $script:RemovedRoutes.Clear()
        Invoke-WindowsUninstallTransaction -StateDirPath $OfficialSimRoot -OfficialDefaultStatePath $OfficialSimRoot -SkipFlushDns

        if ($script:ScmDeleteCount -ne 1 -or $script:ScmExists) {
            throw "FAIL: SCM service was not deleted cleanly AFTER network cleanup succeeded (deleteCount=$($script:ScmDeleteCount), exists=$($script:ScmExists))"
        }
        if ($script:RemovedRoutes.Count -ne 1 -or $script:RemovedRoutes[0] -ne "99|0.0.0.0/1|198.18.0.1") {
            throw "SCM+PE legacy retry did not remove expected route (got $($script:RemovedRoutes -join ','))"
        }
        if (Test-Path -LiteralPath $OfficialSimRoot) {
            throw "SCM+PE legacy root still exists after full retry transaction completion"
        }
        if (Test-Path -LiteralPath $CanaryExecutedMarker) {
            throw "Canary PE executed during SCM+PE uninstall transaction!"
        }
        Write-Output "  PASS: Unmarked SCM+PE legacy install (without teamkey.bin) kept SCM intact across network failure and completed full retry + post-cleanup SCM delete"

        # Scenario 3D: Marked install where SCM deletion fails (exit 1072) AFTER network & volatile cleanup:
        # volatile files pruned, WHILE .claude-guard-product-root, teamkey.bin, service.exe, retry script, & SCM
        # MUST all remain intact so second retry after 1072 clears succeeds completely!
        Ensure-HardenedDirectory -Path $OfficialSimRoot -Mode "StateRoot"
        Ensure-HardenedDirectory -Path (Join-Path $OfficialSimRoot "bin") -Mode "UsersRx"
        Ensure-HardenedDirectory -Path (Join-Path $OfficialSimRoot "data") -Mode "AdminOnly"
        Ensure-HardenedDirectory -Path (Join-Path $OfficialSimRoot "scripts") -Mode "AdminOnly"
        Write-ProductRootMarkerAtomic -StateDir $OfficialSimRoot
        $dSvc = Join-Path $OfficialSimRoot "bin\claude-guard-service.exe"
        $dTk = Join-Path $OfficialSimRoot "teamkey.bin"
        $dYaml = Join-Path $OfficialSimRoot "data\runtime.yaml"
        $dRetry = Join-Path $OfficialSimRoot "scripts\uninstall-cleanup.ps1"
        [System.IO.File]::Copy($RealPeSvc, $dSvc, $true); Set-ExactProtectedFileAcl -Path $dSvc -AllowUsersReadExecute
        [System.IO.File]::WriteAllText($dTk, $ValidTeamkeyJson, [System.Text.Encoding]::ASCII); Set-ExactProtectedFileAcl -Path $dTk
        [System.IO.File]::WriteAllText($dYaml, "mixed-port: 0`n", [System.Text.Encoding]::ASCII); Set-ExactProtectedFileAcl -Path $dYaml
        [System.IO.File]::WriteAllText($dRetry, "# retry stub", [System.Text.Encoding]::ASCII); Set-ExactProtectedFileAcl -Path $dRetry
        $script:ScmExists = $true
        $script:ScmState = "Stopped"
        $script:SimulateScmDelete1072 = $true
        function Invoke-ScExe {
            param([Parameter(Mandatory = $true)][string[]]$Arguments)
            $sub = $Arguments[0].ToLowerInvariant()
            if ($sub -eq "qc") {
                if ($script:SimulateScmDelete1072) { return 0 }
                if ($script:ScmExists) { return 0 }
                return 1060
            }
            if ($sub -eq "stop") { return 0 }
            if ($sub -eq "delete") {
                if ($script:SimulateScmDelete1072) { return 1072 }
                $script:ScmDeleteCount++
                $script:ScmExists = $false
                return 0
            }
            return 1
        }
        Assert-ThrowsContaining "uninstall fails cleanly when sc.exe delete hits 1072 without prematurely removing proof" {
            Invoke-WindowsUninstallTransaction -StateDirPath $OfficialSimRoot -OfficialDefaultStatePath $OfficialSimRoot -SkipFlushDns
        } "1072"
        if (Test-Path -LiteralPath $dYaml) { throw "Volatile runtime.yaml should have been cleaned before SCM delete" }
        if (-not (Test-Path -LiteralPath (Join-Path $OfficialSimRoot ".claude-guard-product-root") -PathType Leaf) -or
            -not (Test-Path -LiteralPath $dSvc -PathType Leaf) -or
            -not (Test-Path -LiteralPath $dTk -PathType Leaf) -or
            -not (Test-Path -LiteralPath $dRetry -PathType Leaf)) {
            throw "FAIL: ownership proof (.claude-guard-product-root / teamkey / service.exe / retry script) was deleted before final step!"
        }
        [void](Assert-StateRootIdentityBeforeDelete -TargetPath $OfficialSimRoot -OfficialDefaultPath $OfficialSimRoot)
        [void](Assert-ProductDirectoryIdentity -TargetPath $OfficialSimRoot -OfficialDefaultPath $OfficialSimRoot -Label "StateDir" -RequireExistingOwnershipProof)
        $script:SimulateScmDelete1072 = $false
        Invoke-WindowsUninstallTransaction -StateDirPath $OfficialSimRoot -OfficialDefaultStatePath $OfficialSimRoot -SkipFlushDns
        if (Test-Path -LiteralPath $OfficialSimRoot) { throw "StateRoot remained after retry cleanup" }
        Write-Output "  PASS: Windows uninstall kept ownership proof until very last step across post-network 1072 failure & completed on retry"

        # Scenario 3E (R8 Item 6): Unmarked SCM+PE-only legacy tree (no marker, no teamkey.bin, no pinned assets)
        # where SCM deletion SUCCEEDS and a late failure happens inside Remove-StateDirOwnershipProofLast
        # (locked service.exe after geoip.metadb/uninstall-cleanup.ps1 removed):
        # solidified `.claude-guard-product-root` MUST exist & survive until ALL children/subdirs are gone!
        Ensure-HardenedDirectory -Path $OfficialSimRoot -Mode "StateRoot"
        Ensure-HardenedDirectory -Path (Join-Path $OfficialSimRoot "bin") -Mode "UsersRx"
        Ensure-HardenedDirectory -Path (Join-Path $OfficialSimRoot "data") -Mode "AdminOnly"
        Ensure-HardenedDirectory -Path (Join-Path $OfficialSimRoot "scripts") -Mode "AdminOnly"
        $eSvc = Join-Path $OfficialSimRoot "bin\claude-guard-service.exe"
        $eMihomo = Join-Path $OfficialSimRoot "bin\mihomo.exe"
        $eGeo = Join-Path $OfficialSimRoot "data\geoip.metadb"
        $eRetry = Join-Path $OfficialSimRoot "scripts\uninstall-cleanup.ps1"
        [System.IO.File]::Copy($RealPeSvc, $eSvc, $true); Set-ExactProtectedFileAcl -Path $eSvc -AllowUsersReadExecute
        [System.IO.File]::Copy($RealPeSvc, $eMihomo, $true); Set-ExactProtectedFileAcl -Path $eMihomo -AllowUsersReadExecute
        [System.IO.File]::WriteAllText($eGeo, "geo", [System.Text.Encoding]::ASCII); Set-ExactProtectedFileAcl -Path $eGeo
        [System.IO.File]::WriteAllText($eRetry, "# retry stub", [System.Text.Encoding]::ASCII); Set-ExactProtectedFileAcl -Path $eRetry
        if (Test-Path -LiteralPath (Join-Path $OfficialSimRoot ".claude-guard-product-root")) {
            throw "Unexpected initial marker in Scenario 3E"
        }
        $script:ScmExists = $true
        $script:ScmState = "Stopped"
        $script:ScmDeleteCount = 0
        $lockStream = [System.IO.File]::Open($eSvc, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, [System.IO.FileShare]::ReadWrite)
        try {
            Assert-ThrowsContaining "unmarked SCM+PE late final-phase delete fails cleanly after SCM delete while keeping solidified marker" {
                Invoke-WindowsUninstallTransaction -StateDirPath $OfficialSimRoot -OfficialDefaultStatePath $OfficialSimRoot -SkipFlushDns
            } "."
        } finally {
            $lockStream.Dispose()
        }
        if ($script:ScmExists -or $script:ScmDeleteCount -ne 1) {
            throw "Scenario 3E expected sc.exe delete to have completed before final file lock failure!"
        }
        if (Test-Path -LiteralPath $eGeo) {
            throw "Scenario 3E expected geoip.metadb to have been removed before locked service.exe!"
        }
        if (-not (Test-Path -LiteralPath (Join-Path $OfficialSimRoot ".claude-guard-product-root") -PathType Leaf)) {
            throw "FAIL (Scenario 3E): solidified .claude-guard-product-root missing after SCM delete + late file failure!"
        }
        # Retry & upgrade gates MUST still accept the partial directory even with SCM gone!
        [void](Assert-StateRootIdentityBeforeDelete -TargetPath $OfficialSimRoot -OfficialDefaultPath $OfficialSimRoot)
        [void](Assert-ProductDirectoryIdentity -TargetPath $OfficialSimRoot -OfficialDefaultPath $OfficialSimRoot -Label "StateDir" -RequireExistingOwnershipProof)
        Invoke-WindowsUninstallTransaction -StateDirPath $OfficialSimRoot -OfficialDefaultStatePath $OfficialSimRoot -SkipFlushDns
        if (Test-Path -LiteralPath $OfficialSimRoot) {
            throw "Scenario 3E root remained after unlocking & retrying uninstall"
        }
        Write-Output "  PASS: Unmarked SCM+PE-only uninstall solidified durable marker & survived post-SCM final-phase failure"
    } finally {
        ${function:Test-WindowsServiceScmBoundToRoot} = $installScmBinding
        Set-Item -Path Function:\Invoke-ScExe -Value $origInvokeScExe
        if (Test-Path -LiteralPath Function:\Get-CimInstance) {
            Remove-Item -Path Function:\Get-CimInstance -ErrorAction SilentlyContinue
        }
    }

    Write-Output "== 4. Trusted .bak-<GUID> install transaction journal recovery & unrecorded .bak-* rejection =="
    $BakStateRoot = Join-Path (Join-Path $Sandbox "BakRecoveryState") "ClaudeGuard"
    $BakInstallRoot = Join-Path (Join-Path $Sandbox "BakRecoveryApp") "ClaudeGuard"
    Ensure-HardenedDirectory -Path (Split-Path -Parent $BakStateRoot) -Mode "AdminOnly"
    Ensure-HardenedDirectory -Path (Split-Path -Parent $BakInstallRoot) -Mode "AdminOnly"
    Ensure-HardenedDirectory -Path $BakStateRoot -Mode "StateRoot"
    Ensure-HardenedDirectory -Path (Join-Path $BakStateRoot "bin") -Mode "UsersRx"
    Ensure-HardenedDirectory -Path (Join-Path $BakStateRoot "data") -Mode "AdminOnly"
    Ensure-HardenedDirectory -Path (Join-Path $BakStateRoot "scripts") -Mode "AdminOnly"
    Ensure-HardenedDirectory -Path $BakInstallRoot -Mode "UsersRx"
    Write-ProductRootMarkerAtomic -StateDir $BakStateRoot
    $bSvc = Join-Path $BakStateRoot "bin\claude-guard-service.exe"
    $bUi = Join-Path $BakInstallRoot "claude-guard-ui.exe"
    $bStagedNew = Join-Path $Sandbox "staged-svc-v2.exe"
    $bStagedUi = Join-Path $Sandbox "staged-ui-v2.exe"
    [System.IO.File]::Copy($RealPeSvc, $bSvc, $true); Set-ExactProtectedFileAcl -Path $bSvc -AllowUsersReadExecute
    [System.IO.File]::WriteAllText($bUi, "old-ui", [System.Text.Encoding]::ASCII); Set-ExactProtectedFileAcl -Path $bUi -AllowUsersReadExecute
    [System.IO.File]::WriteAllText($bStagedNew, "new-svc-bytes", [System.Text.Encoding]::ASCII)
    [System.IO.File]::WriteAllText($bStagedUi, "new-ui-bytes", [System.Text.Encoding]::ASCII)

    # R8 P1 #2: Missing install-backups.json MUST return Valid=$true, Exists=$false, Entries.Count=0 (NEVER $null!),
    # allowing fresh install & upgrade gates to pass while corrupt/malformed journal returns Valid=$false and rejects!
    $missingRes = Get-TrustedRecordedBackupEntries -RootDir $BakStateRoot -InstallDirPath $BakInstallRoot
    if ($null -eq $missingRes -or (-not $missingRes.Valid) -or $missingRes.Exists -or @($missingRes.Entries).Count -ne 0) {
        throw "FAIL (R8 #2): missing install-backups.json did not return Valid=true, Exists=false, Entries.Count=0"
    }
    [void](Assert-ProductDirectoryIdentity -TargetPath $BakStateRoot -OfficialDefaultPath $OfficialSimRoot -Label "StateDir" -RequireExistingOwnershipProof)
    [void](Assert-StateRootIdentityBeforeDelete -TargetPath $BakStateRoot -OfficialDefaultPath $OfficialSimRoot)

    $corruptJrn = Join-Path (Join-Path $BakStateRoot "data") "install-backups.json"
    [System.IO.File]::WriteAllText($corruptJrn, "{corrupt-json", [System.Text.Encoding]::ASCII); Set-ExactProtectedFileAcl -Path $corruptJrn
    $badRes = Get-TrustedRecordedBackupEntries -RootDir $BakStateRoot -InstallDirPath $BakInstallRoot
    if ($null -eq $badRes -or $badRes.Valid) {
        throw "FAIL (R8 #2): corrupt install-backups.json was marked Valid=true!"
    }
    Assert-ThrowsContaining "rejects corrupt install-backups.json in Assert-ProductDirectoryIdentity" {
        Assert-ProductDirectoryIdentity -TargetPath $BakStateRoot -OfficialDefaultPath $OfficialSimRoot -Label "StateDir" -RequireExistingOwnershipProof
    } "mixed or unexpected"
    Assert-ThrowsContaining "rejects corrupt install-backups.json in Assert-StateRootIdentityBeforeDelete" {
        Assert-StateRootIdentityBeforeDelete -TargetPath $BakStateRoot -OfficialDefaultPath $OfficialSimRoot
    } "mixed or unexpected"
    Assert-ThrowsContaining "Recover-InterruptedInstallBackups rejects corrupt install-backups.json" {
        Recover-InterruptedInstallBackups -StateDirPath $BakStateRoot -InstallDirPath $BakInstallRoot
    } "unreadable or untrusted"
    [System.IO.File]::Delete($corruptJrn)
    Write-Output "  PASS (R8 #2): missing journal vs corrupt journal distinction verified"

    # Unrecorded `.bak-<32hex>` MUST be rejected & NEVER treated as ownership proof!
    $fakeUnrecordedBak = Join-Path (Join-Path $BakStateRoot "bin") ".bak-0123456789abcdef0123456789abcdef"
    [System.IO.File]::WriteAllText($fakeUnrecordedBak, "rogue-bak", [System.Text.Encoding]::ASCII); Set-ExactProtectedFileAcl -Path $fakeUnrecordedBak
    Assert-ThrowsContaining "rejects unrecorded .bak-<GUID> in marked root" {
        Assert-ProductDirectoryIdentity -TargetPath $BakStateRoot -OfficialDefaultPath $OfficialSimRoot -Label "StateDir" -RequireExistingOwnershipProof
    } "mixed or unexpected"
    Assert-ThrowsContaining "uninstaller rejects unrecorded .bak-<GUID> in marked root" {
        Assert-StateRootIdentityBeforeDelete -TargetPath $BakStateRoot -OfficialDefaultPath $OfficialSimRoot
    } "mixed or unexpected"
    [System.IO.File]::Delete($fakeUnrecordedBak)

    # Unmarked legacy root with journal + .bak-<32hex> ALONE (no SCM/teamkey/pinned assets) MUST NEVER qualify!
    $UnmarkedBakRoot = Join-Path $Sandbox "UnmarkedBakRoot\ClaudeGuard"
    Ensure-HardenedDirectory -Path (Split-Path -Parent $UnmarkedBakRoot) -Mode "AdminOnly"
    Ensure-HardenedDirectory -Path $UnmarkedBakRoot -Mode "StateRoot"
    Ensure-HardenedDirectory -Path (Join-Path $UnmarkedBakRoot "bin") -Mode "UsersRx"
    Ensure-HardenedDirectory -Path (Join-Path $UnmarkedBakRoot "data") -Mode "AdminOnly"
    $uSvc = Join-Path $UnmarkedBakRoot "bin\claude-guard-service.exe"
    $uBak = Join-Path $UnmarkedBakRoot "bin\.bak-0123456789abcdef0123456789abcdef"
    $uJrn = Join-Path $UnmarkedBakRoot "data\install-backups.json"
    [System.IO.File]::Copy($RealPeSvc, $uSvc, $true); Set-ExactProtectedFileAcl -Path $uSvc -AllowUsersReadExecute
    [System.IO.File]::WriteAllText($uBak, "bak", [System.Text.Encoding]::ASCII); Set-ExactProtectedFileAcl -Path $uBak
    [System.IO.File]::WriteAllText($uJrn, "{`"v`":1,`"backups`":[{`"dest`":`"$($uSvc.Replace('\','\\'))`",`"backup`":`"$($uBak.Replace('\','\\'))`",`"rx`":true,`"had_existing`":true}]}`n", (New-Object System.Text.UTF8Encoding($false))); Set-ExactProtectedFileAcl -Path $uJrn
    if (Test-WindowsLegacyRootLooksGenuine -RootDir $UnmarkedBakRoot) {
        throw "FAIL: install-backups.json + .bak-<GUID> must NEVER grant unmarked ownership proof!"
    }
    Remove-DirectoryTreeNoReparse -DirPath (Split-Path -Parent $UnmarkedBakRoot)

    # Recorded backups created via Publish-VerifiedFileAtomic + journal MUST pass identity gates AND recover cleanly!
    $script:PublishedRollbackLog = [System.Collections.ArrayList]::new()
    $script:InstallBackupJournalPath = Join-Path (Join-Path $BakStateRoot "data") "install-backups.json"
    Publish-VerifiedFileAtomic -SourcePath $bStagedNew -DestinationPath $bSvc -BackupJournalPath $script:InstallBackupJournalPath -AllowUsersReadExecute
    Publish-VerifiedFileAtomic -SourcePath $bStagedUi -DestinationPath $bUi -BackupJournalPath $script:InstallBackupJournalPath -AllowUsersReadExecute
    $baksInBin = @(Get-ChildItem -LiteralPath (Join-Path $BakStateRoot "bin") -Filter ".bak-*" -Force)
    $baksInApp = @(Get-ChildItem -LiteralPath $BakInstallRoot -Filter ".bak-*" -Force)
    if ($baksInBin.Count -ne 1 -or $baksInApp.Count -ne 1 -or (-not (Test-Path -LiteralPath $script:InstallBackupJournalPath -PathType Leaf))) {
        throw "Expected 1 bin .bak, 1 install-dir .bak, and install-backups.json after Publish-VerifiedFileAtomic"
    }
    [void](Assert-ProductDirectoryIdentity -TargetPath $BakStateRoot -OfficialDefaultPath $OfficialSimRoot -Label "StateDir" -RequireExistingOwnershipProof)
    [void](Assert-StateRootIdentityBeforeDelete -TargetPath $BakStateRoot -OfficialDefaultPath $OfficialSimRoot)

    # Simulate partial loss of live target `bSvc` before recovery -> Recover-InterruptedInstallBackups restores from `.bak-<GUID>`!
    [System.IO.File]::Delete($bSvc)
    Recover-InterruptedInstallBackups -StateDirPath $BakStateRoot -InstallDirPath $BakInstallRoot
    if (-not (Test-WindowsNativePeBinary -Path $bSvc)) {
        throw "Recover-InterruptedInstallBackups failed restoring missing service binary from recorded backup!"
    }
    if (@(Get-ChildItem -LiteralPath (Join-Path $BakStateRoot "bin") -Filter ".bak-*" -Force).Count -ne 0 -or
        @(Get-ChildItem -LiteralPath $BakInstallRoot -Filter ".bak-*" -Force).Count -ne 0 -or
        (Test-Path -LiteralPath $script:InstallBackupJournalPath)) {
        throw "Leftover .bak-<GUID> or install-backups.json remained after Recover-InterruptedInstallBackups!"
    }

    # Verify Remove-StateDirVolatileArtifacts cleans committed journaled backups + install-backups.json cleanly during uninstall!
    $script:PublishedRollbackLog = [System.Collections.ArrayList]::new()
    Publish-VerifiedFileAtomic -SourcePath $bStagedNew -DestinationPath $bSvc -BackupJournalPath $script:InstallBackupJournalPath -AllowUsersReadExecute
    Remove-StateDirVolatileArtifacts -StateDirPath $BakStateRoot -InstallDirPath $BakInstallRoot
    if (@(Get-ChildItem -LiteralPath (Join-Path $BakStateRoot "bin") -Filter ".bak-*" -Force).Count -ne 0 -or
        (Test-Path -LiteralPath $script:InstallBackupJournalPath)) {
        throw "Remove-StateDirVolatileArtifacts failed cleaning recorded backup + journal"
    }
    if (-not (Test-Path -LiteralPath (Join-Path $BakStateRoot ".claude-guard-product-root") -PathType Leaf)) {
        throw "Remove-StateDirVolatileArtifacts must keep .claude-guard-product-root until final step"
    }

    # R8 P1 #3: Failure during Recover-InterruptedInstallBackups MUST preserve PRIOR install-backups.json + .bak-<GUID>
    # instead of outer Invoke-InstallFailureRollback calling Clear-PublishBackups with an empty current rollback log!
    [System.IO.File]::Copy($RealPeSvc, $bSvc, $true); Set-ExactProtectedFileAcl -Path $bSvc -AllowUsersReadExecute
    [System.IO.File]::WriteAllText($bUi, "old-ui", [System.Text.Encoding]::ASCII); Set-ExactProtectedFileAcl -Path $bUi -AllowUsersReadExecute
    $priorBak = Join-Path (Join-Path $BakStateRoot "bin") ".bak-fedcba9876543210fedcba9876543210"
    [System.IO.File]::Copy($RealPeSvc, $priorBak, $true); Set-ExactProtectedFileAcl -Path $priorBak
    [System.IO.File]::WriteAllText(
        $script:InstallBackupJournalPath,
        "{`"v`":1,`"backups`":[{`"dest`":`"$($bSvc.Replace('\','\\'))`",`"backup`":`"$($priorBak.Replace('\','\\'))`",`"rx`":true,`"had_existing`":true,`"state`":`"applied`"}]}`n",
        (New-Object System.Text.UTF8Encoding($false))
    )
    Set-ExactProtectedFileAcl -Path $script:InstallBackupJournalPath
    $script:PublishedRollbackLog = [System.Collections.ArrayList]::new()
    $script:CurrentRunModifiedBackupJournal = $false

    $prevSnap = [PSCustomObject]@{ Exists = $true; WasRunning = $true; BinaryPathName = "`"$bSvc`""; DisplayName = "Claude Guard"; Description = "desc"; StartMode = "Auto"; StartName = "LocalSystem" }
    $script:MockRestartCalls = 0
    $savedScmFuncs = @{}
    foreach ($fnName in @("Stop-ExistingServiceAndConfirmExit", "Stop-ExactTargetProcesses", "Restart-ServiceAndConfirmRunning", "Restore-PreviousScmServiceState")) {
        $fnItem = Get-Item -LiteralPath "Function:\$fnName" -ErrorAction SilentlyContinue
        if ($null -ne $fnItem) {
            $savedScmFuncs[$fnName] = $fnItem.ScriptBlock
        }
    }
    function Stop-ExistingServiceAndConfirmExit { param([string]$Name) return $true }
    function Stop-ExactTargetProcesses { param([string[]]$TargetExePaths) }
    function Restart-ServiceAndConfirmRunning { param([string]$Name) $script:MockRestartCalls++ }
    function Restore-PreviousScmServiceState { param([string]$Name, $Snapshot, [bool]$AllowRestartPrevious = $false) if ($AllowRestartPrevious) { $script:MockRestartCalls++ } }
    try {
        [System.IO.File]::Delete($bSvc)
        $lockPriorBak = [System.IO.File]::Open($priorBak, [System.IO.FileMode]::Open, [System.IO.FileAccess]::ReadWrite, [System.IO.FileShare]::None)
        $recovErr = $null
        try {
            Recover-InterruptedInstallBackups -StateDirPath $BakStateRoot -InstallDirPath $BakInstallRoot
        } catch {
            $recovErr = $_
        } finally {
            $lockPriorBak.Dispose()
        }
        if ($null -eq $recovErr) { throw "Expected locked prior .bak deletion to fail during recovery" }
        Assert-ThrowsContaining "Invoke-InstallFailureRollback rethrows early recovery error cleanly" {
            Invoke-InstallFailureRollback `
                -InstallError $recovErr `
                -SvcName $ServiceName `
                -TargetExePaths @($bSvc, $bUi) `
                -PreviousScmSnapshot $prevSnap `
                -ServiceStopAttempted $true `
                -FilesPublished $false `
                -ScmReconfigured $false `
                -BackupJournalPath $script:InstallBackupJournalPath
        } "."
        if (-not (Test-Path -LiteralPath $priorBak -PathType Leaf) -or (-not (Test-Path -LiteralPath $script:InstallBackupJournalPath -PathType Leaf))) {
            throw "FAIL (R8 #3): outer catch deleted prior install-backups.json or left orphan .bak-<GUID>!"
        }
        if (-not (Test-WindowsKnownSupportTreeEntries -RootDir $BakStateRoot)) {
            throw "FAIL (R8 #3): retained prior .bak + journal must remain valid in known tree!"
        }
        if ($script:MockRestartCalls -ne 1) {
            throw "FAIL (R8 #3): untouched pre-upgrade service should have restarted ($($script:MockRestartCalls))"
        }
        Recover-InterruptedInstallBackups -StateDirPath $BakStateRoot -InstallDirPath $BakInstallRoot
        if (-not (Test-WindowsNativePeBinary -Path $bSvc) -or (Test-Path -LiteralPath $priorBak) -or (Test-Path -LiteralPath $script:InstallBackupJournalPath)) {
            throw "FAIL (R8 #3): retry Recover-InterruptedInstallBackups failed restoring or cleaning!"
        }

        # R8 P1 #4A: Failure BEFORE real File.Replace ("prepared" state, no .bak created) MUST NOT treat missing .bak
        # as rollback failure — MUST leave original target intact AND restart previously Running service!
        $script:PublishedRollbackLog = [System.Collections.ArrayList]::new()
        $script:CurrentRunModifiedBackupJournal = $false
        $script:MockRestartCalls = 0
        $origUiText = [System.IO.File]::ReadAllText($bUi)
        $prepBak = Join-Path $BakInstallRoot (".bak-" + [Guid]::NewGuid().ToString("N"))
        [void]$script:PublishedRollbackLog.Add(@{ Dest = $bUi; Backup = $prepBak; HadExisting = $true; State = "prepared"; Rx = $true; Restored = $false })
        Save-InstallBackupJournalAtomic -JournalPath $script:InstallBackupJournalPath
        Assert-ThrowsContaining "WAL prepared rollback succeeds & rethrows original install error" {
            Invoke-InstallFailureRollback `
                -InstallError "Simulated Save/Replace pre-replace error" `
                -SvcName $ServiceName `
                -TargetExePaths @($bSvc, $bUi) `
                -PreviousScmSnapshot $prevSnap `
                -ServiceStopAttempted $true `
                -FilesPublished $true `
                -ScmReconfigured $false `
                -BackupJournalPath $script:InstallBackupJournalPath
        } "pre-replace error"
        if ([System.IO.File]::ReadAllText($bUi) -ne $origUiText -or $script:MockRestartCalls -ne 1 -or (Test-Path -LiteralPath $script:InstallBackupJournalPath)) {
            throw "FAIL (R8 #4A): prepared-only failure blocked service restart ($($script:MockRestartCalls)) or left journal!"
        }

        # R8 P1 #4B: Failure AFTER real File.Replace on #1 ("applied") + pre-replace on #2 ("prepared") MUST restore #1
        # from `.bak-<GUID>`, keep #2 untouched, AND restart previously Running service cleanly!
        $script:PublishedRollbackLog = [System.Collections.ArrayList]::new()
        $script:CurrentRunModifiedBackupJournal = $false
        $script:MockRestartCalls = 0
        Publish-VerifiedFileAtomic -SourcePath $bStagedNew -DestinationPath $bSvc -BackupJournalPath $script:InstallBackupJournalPath -AllowUsersReadExecute
        if ([System.IO.File]::ReadAllText($bSvc) -ne "new-svc-bytes") { throw "Expected applied replacement on bSvc" }
        $prepBak2 = Join-Path $BakInstallRoot (".bak-" + [Guid]::NewGuid().ToString("N"))
        [void]$script:PublishedRollbackLog.Add(@{ Dest = $bUi; Backup = $prepBak2; HadExisting = $true; State = "prepared"; Rx = $true; Restored = $false })
        Save-InstallBackupJournalAtomic -JournalPath $script:InstallBackupJournalPath
        Assert-ThrowsContaining "WAL applied+prepared rollback succeeds cleanly" {
            Invoke-InstallFailureRollback `
                -InstallError "Simulated failure before second File.Replace" `
                -SvcName $ServiceName `
                -TargetExePaths @($bSvc, $bUi) `
                -PreviousScmSnapshot $prevSnap `
                -ServiceStopAttempted $true `
                -FilesPublished $true `
                -ScmReconfigured $false `
                -BackupJournalPath $script:InstallBackupJournalPath
        } "before second File.Replace"
        if (-not (Test-WindowsNativePeBinary -Path $bSvc) -or [System.IO.File]::ReadAllText($bUi) -ne $origUiText -or $script:MockRestartCalls -ne 1) {
            throw "FAIL (R8 #4B): applied+prepared rollback did not restore PE + preserve UI + restart service ($($script:MockRestartCalls))"
        }
        if (@(Get-ChildItem -LiteralPath (Join-Path $BakStateRoot "bin") -Filter ".bak-*" -Force).Count -ne 0 -or (Test-Path -LiteralPath $script:InstallBackupJournalPath)) {
            throw "FAIL (R8 #4B): applied+prepared rollback left orphaned backups/journal!"
        }

        # Negative R8 #4C: Applied item whose `.bak` was genuinely lost MUST refuse restarting potentially corrupt service!
        $script:PublishedRollbackLog = [System.Collections.ArrayList]::new()
        $script:CurrentRunModifiedBackupJournal = $false
        $script:MockRestartCalls = 0
        [void]$script:PublishedRollbackLog.Add(@{ Dest = $bSvc; Backup = (Join-Path (Join-Path $BakStateRoot "bin") ".bak-missing000000000000000000000000"); HadExisting = $true; State = "applied"; Rx = $true; Restored = $false })
        Assert-ThrowsContaining "applied missing backup MUST fail closed and refuse service restart" {
            Invoke-InstallFailureRollback `
                -InstallError "Simulated later error" `
                -SvcName $ServiceName `
                -TargetExePaths @($bSvc, $bUi) `
                -PreviousScmSnapshot $prevSnap `
                -ServiceStopAttempted $true `
                -FilesPublished $true `
                -ScmReconfigured $false `
                -BackupJournalPath $script:InstallBackupJournalPath
        } "File rollback failures"
        if ($script:MockRestartCalls -ne 0) {
            throw "FAIL (R8 #4C): service was restarted despite applied backup rollback failure!"
        }
        Write-Output "  PASS (R8 #3 & #4): Prior journal preservation, WAL prepared vs applied rollback, and service recovery verified"
    } finally {
        foreach ($fnName in @("Stop-ExistingServiceAndConfirmExit", "Stop-ExactTargetProcesses", "Restart-ServiceAndConfirmRunning", "Restore-PreviousScmServiceState")) {
            if ($savedScmFuncs.ContainsKey($fnName)) {
                Set-Item -LiteralPath "Function:\$fnName" -Value $savedScmFuncs[$fnName] -ErrorAction SilentlyContinue
            } elseif (Test-Path -LiteralPath "Function:\$fnName") {
                Remove-Item -LiteralPath "Function:\$fnName" -ErrorAction SilentlyContinue
            }
        }
    }

    # R9 P1 #2 & P2 #3: Uninstall StrictMode journal iteration, unrecorded .tmp/.rbk rejection,
    # and whole-transaction reverse-order Recover-InterruptedInstallBackups across prepared+applied entries!
    $R9Root = Join-Path (Join-Path $Sandbox "R9RecoveryState") "ClaudeGuard"
    $R9AppRoot = Join-Path (Join-Path $Sandbox "R9RecoveryApp") "ClaudeGuard"
    Ensure-HardenedDirectory -Path (Split-Path -Parent $R9Root) -Mode "AdminOnly"
    Ensure-HardenedDirectory -Path (Split-Path -Parent $R9AppRoot) -Mode "AdminOnly"
    Ensure-HardenedDirectory -Path $R9Root -Mode "StateRoot"
    Ensure-HardenedDirectory -Path (Join-Path $R9Root "bin") -Mode "UsersRx"
    Ensure-HardenedDirectory -Path (Join-Path $R9Root "data") -Mode "AdminOnly"
    Ensure-HardenedDirectory -Path (Join-Path $R9Root "scripts") -Mode "AdminOnly"
    Ensure-HardenedDirectory -Path $R9AppRoot -Mode "UsersRx"
    Write-ProductRootMarkerAtomic -StateDir $R9Root

    $r9Svc = Join-Path $R9Root "bin\claude-guard-service.exe"
    $r9Geoip = Join-Path $R9Root "data\geoip.metadb"
    $r9Ui = Join-Path $R9AppRoot "claude-guard-ui.exe"
    $r9Runtime = Join-Path $R9Root "data\runtime.yaml"
    $r9OwnedNet = Join-Path $R9Root "data\managed-network-state.json"
    $r9Retry = Join-Path $R9Root "scripts\uninstall-cleanup.ps1"
    [System.IO.File]::Copy($RealPeSvc, $r9Svc, $true); Set-ExactProtectedFileAcl -Path $r9Svc -AllowUsersReadExecute
    [System.IO.File]::WriteAllText($r9Ui, "orig-ui", [System.Text.Encoding]::ASCII); Set-ExactProtectedFileAcl -Path $r9Ui -AllowUsersReadExecute
    [System.IO.File]::WriteAllText($r9Runtime, "mixed-port: 0`n", [System.Text.Encoding]::ASCII); Set-ExactProtectedFileAcl -Path $r9Runtime
    [System.IO.File]::WriteAllText($r9OwnedNet, "{}`n", [System.Text.Encoding]::ASCII); Set-ExactProtectedFileAcl -Path $r9OwnedNet
    [System.IO.File]::WriteAllText($r9Retry, "# retry`n", [System.Text.Encoding]::ASCII); Set-ExactProtectedFileAcl -Path $r9Retry

    # R9 #2A: Normal install WITHOUT install-backups.json MUST NOT throw in StrictMode during
    # Remove-StateDirVolatileArtifacts or Invoke-WindowsNetworkOwnershipCleanup catch block!
    Assert-ThrowsContaining "R9 #2A: Invoke-WindowsNetworkOwnershipCleanup catch succeeds without install-backups.json in StrictMode" {
        Invoke-WindowsNetworkOwnershipCleanup `
            -OwnershipState ([PSCustomObject]@{}) `
            -StateDirPath $R9Root `
            -BinDirPath (Join-Path $R9Root "bin") `
            -DataDirPath (Join-Path $R9Root "data") `
            -OwnershipMarkerFilePath $r9OwnedNet `
            -RetryScriptFilePath $r9Retry `
            -ProductMarkerFilePath (Join-Path $R9Root ".claude-guard-product-root")
    } "Route ownership cleanup failed; retained"
    Remove-StateDirVolatileArtifacts -StateDirPath $R9Root -InstallDirPath $R9AppRoot
    if (-not (Test-Path -LiteralPath (Join-Path $R9Root ".claude-guard-product-root") -PathType Leaf) -or (Test-Path -LiteralPath $r9Runtime)) {
        throw "FAIL (R9 #2A): Remove-StateDirVolatileArtifacts failed pruning runtime.yaml without install-backups.json!"
    }

    # R9 #3A: Unrecorded `.tmp-<32hex>` or `.rbk-<32hex>` in bin/data/scripts MUST be rejected (never prefix-only allowlist)!
    $rogueTmp = Join-Path (Join-Path $R9Root "bin") ".tmp-0123456789abcdef0123456789abcdef"
    $rogueRbk = Join-Path (Join-Path $R9Root "data") ".rbk-0123456789abcdef0123456789abcdef"
    [System.IO.File]::WriteAllText($rogueTmp, "rogue", [System.Text.Encoding]::ASCII); Set-ExactProtectedFileAcl -Path $rogueTmp
    Assert-ThrowsContaining "R9 #3A: unrecorded .tmp-<32hex> in bin rejected" {
        Assert-ProductDirectoryIdentity -TargetPath $R9Root -OfficialDefaultPath $OfficialSimRoot -Label "StateDir" -RequireExistingOwnershipProof
    } "mixed or unexpected"
    [System.IO.File]::Delete($rogueTmp)
    [System.IO.File]::WriteAllText($rogueRbk, "rogue", [System.Text.Encoding]::ASCII); Set-ExactProtectedFileAcl -Path $rogueRbk
    Assert-ThrowsContaining "R9 #3A: unrecorded .rbk-<32hex> in data rejected" {
        Assert-StateRootIdentityBeforeDelete -TargetPath $R9Root -OfficialDefaultPath $OfficialSimRoot
    } "mixed or unexpected"
    [System.IO.File]::Delete($rogueRbk)

    # R9 #3B: Mixed cross-process crash journal (applied HadExisting=$true + applied HadExisting=$false + prepared)
    # MUST pass Test-WindowsKnownSupportTreeEntries when temp_paths/backups are journaled, and Recover-InterruptedInstallBackups
    # MUST roll back in reverse order strictly by State (prepared preserves untouched Dest; applied restores Backup / removes new Dest; all temps & journal cleaned)!
    $bak0 = Join-Path (Join-Path $R9Root "bin") ".bak-11111111111111111111111111111111"
    $tmp0 = Join-Path (Join-Path $R9Root "bin") ".tmp-11111111111111111111111111111111"
    $tmp1 = Join-Path (Join-Path $R9Root "data") ".tmp-22222222222222222222222222222222"
    $bak2Unused = Join-Path $R9AppRoot ".bak-33333333333333333333333333333333"
    $tmp2 = Join-Path $R9AppRoot ".tmp-33333333333333333333333333333333"
    $rbk2 = Join-Path $R9AppRoot ".rbk-33333333333333333333333333333333"
    $r9Journal = Join-Path (Join-Path $R9Root "data") "install-backups.json"

    [System.IO.File]::Copy($RealPeSvc, $bak0, $true); Set-ExactProtectedFileAcl -Path $bak0
    [System.IO.File]::WriteAllText($r9Svc, "crashed-new-svc", [System.Text.Encoding]::ASCII); Set-ExactProtectedFileAcl -Path $r9Svc -AllowUsersReadExecute
    [System.IO.File]::WriteAllText($tmp0, "tmp0", [System.Text.Encoding]::ASCII); Set-ExactProtectedFileAcl -Path $tmp0
    [System.IO.File]::WriteAllText($r9Geoip, "newly-created-geoip", [System.Text.Encoding]::ASCII); Set-ExactProtectedFileAcl -Path $r9Geoip
    # R12 P2: An `applied` new file means its `.tmp-<GUID>` was consumed by the Move; ownership is proven by VolumeSerial+FileIndex+staged_sha256.
    $r9GeoipId = Get-FileIdentityAndSha256 -Path $r9Geoip -ComputeSha256
    $r9GeoipSha = $r9GeoipId.Sha256Hex
    [System.IO.File]::WriteAllText($tmp2, "tmp2", [System.Text.Encoding]::ASCII); Set-ExactProtectedFileAcl -Path $tmp2
    [System.IO.File]::WriteAllText($rbk2, "rbk2", [System.Text.Encoding]::ASCII); Set-ExactProtectedFileAcl -Path $rbk2

    $crashEntries = @(
        @{ Dest = $r9Svc; Backup = $bak0; TempPaths = @($tmp0); Rx = $true; HadExisting = $true; State = "applied" },
        @{ Dest = $r9Geoip; Backup = $null; TempPaths = @($tmp1); Rx = $false; HadExisting = $false; State = "applied"; StagedSha256 = $r9GeoipSha; StagedVolumeSerial = $r9GeoipId.VolumeSerialNumber; StagedFileIndexHigh = $r9GeoipId.FileIndexHigh; StagedFileIndexLow = $r9GeoipId.FileIndexLow },
        @{ Dest = $r9Ui; Backup = $bak2Unused; TempPaths = @($tmp2, $rbk2); Rx = $true; HadExisting = $true; State = "prepared" }
    )
    Write-InstallBackupJournalPayloadAtomic -JournalPath $r9Journal -Entries $crashEntries
    [void](Assert-ProductDirectoryIdentity -TargetPath $R9Root -OfficialDefaultPath $OfficialSimRoot -Label "StateDir" -RequireExistingOwnershipProof)
    [void](Assert-StateRootIdentityBeforeDelete -TargetPath $R9Root -OfficialDefaultPath $OfficialSimRoot)

    # Also prove Invoke-WindowsNetworkOwnershipCleanup catch retains recorded Backup & TempPaths cleanly in StrictMode!
    [System.IO.File]::WriteAllText($r9OwnedNet, "{}`n", [System.Text.Encoding]::ASCII); Set-ExactProtectedFileAcl -Path $r9OwnedNet
    Assert-ThrowsContaining "R9 #2B: Invoke-WindowsNetworkOwnershipCleanup catch retains journaled backups and temps" {
        Invoke-WindowsNetworkOwnershipCleanup `
            -OwnershipState ([PSCustomObject]@{}) `
            -StateDirPath $R9Root `
            -BinDirPath (Join-Path $R9Root "bin") `
            -DataDirPath (Join-Path $R9Root "data") `
            -OwnershipMarkerFilePath $r9OwnedNet `
            -RetryScriptFilePath $r9Retry `
            -ProductMarkerFilePath (Join-Path $R9Root ".claude-guard-product-root")
    } "Route ownership cleanup failed; retained"
    if (-not (Test-Path -LiteralPath $bak0 -PathType Leaf) -or (-not (Test-Path -LiteralPath $tmp0 -PathType Leaf)) -or (-not (Test-Path -LiteralPath $r9Journal -PathType Leaf))) {
        throw "FAIL (R9 #2B): Invoke-WindowsNetworkOwnershipCleanup catch dropped recorded Backup or TempPaths!"
    }

    Recover-InterruptedInstallBackups -StateDirPath $R9Root -InstallDirPath $R9AppRoot
    if (-not (Test-WindowsNativePeBinary -Path $r9Svc)) {
        throw "FAIL (R9 #3B): Recover-InterruptedInstallBackups did not restore applied HadExisting=true target!"
    }
    if (Test-Path -LiteralPath $r9Geoip) {
        throw "FAIL (R9 #3B): Recover-InterruptedInstallBackups did not delete applied HadExisting=false new target!"
    }
    if ([System.IO.File]::ReadAllText($r9Ui) -ne "orig-ui") {
        throw "FAIL (R9 #3B): Recover-InterruptedInstallBackups corrupted untouched prepared target!"
    }
    foreach ($shouldBeGone in @($bak0, $tmp0, $tmp1, $tmp2, $rbk2, $r9Journal)) {
        if (Test-Path -LiteralPath $shouldBeGone) {
            throw "FAIL (R9 #3B): Recover-InterruptedInstallBackups left artifact '$shouldBeGone'!"
        }
    }

    Remove-DirectoryTreeNoReparse -DirPath (Split-Path -Parent $R9Root)
    Remove-DirectoryTreeNoReparse -DirPath (Split-Path -Parent $R9AppRoot)
    Write-Output "  PASS (R9 #2 & #3): Uninstall StrictMode journal handling, temp registration, and state-aware rollback verified"

    Write-Output "== 5. R10 #5: Invalid install-backups.json during network cleanup failure aborts directory pruning cleanly =="
    $R10NetRoot = Join-Path (Join-Path $Sandbox "R10NetCorruptJournal") "ClaudeGuard"
    $R10NetAppRoot = Join-Path (Join-Path $Sandbox "R10NetCorruptApp") "ClaudeGuard"
    Ensure-HardenedDirectory -Path (Split-Path -Parent $R10NetRoot) -Mode "AdminOnly"
    Ensure-HardenedDirectory -Path (Split-Path -Parent $R10NetAppRoot) -Mode "AdminOnly"
    Ensure-HardenedDirectory -Path $R10NetRoot -Mode "StateRoot"
    Ensure-HardenedDirectory -Path (Join-Path $R10NetRoot "bin") -Mode "UsersRx"
    Ensure-HardenedDirectory -Path (Join-Path $R10NetRoot "data") -Mode "AdminOnly"
    Ensure-HardenedDirectory -Path (Join-Path $R10NetRoot "logs") -Mode "AdminOnly"
    Ensure-HardenedDirectory -Path (Join-Path $R10NetRoot "scripts") -Mode "AdminOnly"
    Ensure-HardenedDirectory -Path $R10NetAppRoot -Mode "UsersRx"
    Write-ProductRootMarkerAtomic -StateDir $R10NetRoot

    $n5Svc = Join-Path $R10NetRoot "bin\claude-guard-service.exe"
    $n5Bak = Join-Path (Join-Path $R10NetRoot "bin") ".bak-44444444444444444444444444444444"
    $n5Cache = Join-Path $R10NetRoot "data\cache.db"
    $n5Log = Join-Path $R10NetRoot "logs\service.log"
    $n5Net = Join-Path $R10NetRoot "data\managed-network-state.json"
    $n5Retry = Join-Path $R10NetRoot "scripts\uninstall-cleanup.ps1"
    $n5Journal = Join-Path $R10NetRoot "data\install-backups.json"
    [System.IO.File]::Copy($RealPeSvc, $n5Svc, $true); Set-ExactProtectedFileAcl -Path $n5Svc -AllowUsersReadExecute
    [System.IO.File]::Copy($RealPeSvc, $n5Bak, $true); Set-ExactProtectedFileAcl -Path $n5Bak
    [System.IO.File]::WriteAllText($n5Cache, "cache-bytes", [System.Text.Encoding]::ASCII); Set-ExactProtectedFileAcl -Path $n5Cache
    [System.IO.File]::WriteAllText($n5Log, "log-line-keep", [System.Text.Encoding]::ASCII); Set-ExactProtectedFileAcl -Path $n5Log
    [System.IO.File]::WriteAllText($n5Net, $RouteJson, (New-Object System.Text.UTF8Encoding($false))); Set-ExactProtectedFileAcl -Path $n5Net
    [System.IO.File]::WriteAllText($n5Retry, "# retry`n", [System.Text.Encoding]::ASCII); Set-ExactProtectedFileAcl -Path $n5Retry
    [System.IO.File]::WriteAllText($n5Journal, "{`"v`":1,`"backups`":[corrupt-json", [System.Text.Encoding]::ASCII); Set-ExactProtectedFileAcl -Path $n5Journal

    $script:SimulateRouteFailure = $true
    $n5State = Read-TrustedOwnershipMarker -MarkerPath $n5Net
    Assert-ThrowsContaining "R10 #5: invalid install-backups.json during route cleanup failure preserves full tree and surfaces both diagnostics" {
        Invoke-WindowsNetworkOwnershipCleanup `
            -OwnershipState $n5State `
            -StateDirPath $R10NetRoot `
            -BinDirPath (Join-Path $R10NetRoot "bin") `
            -DataDirPath (Join-Path $R10NetRoot "data") `
            -OwnershipMarkerFilePath $n5Net `
            -RetryScriptFilePath $n5Retry `
            -ProductMarkerFilePath (Join-Path $R10NetRoot ".claude-guard-product-root")
    } "Route ownership cleanup failed[\s\S]*Simulated Get-NetRoute failure[\s\S]*invalid or unreadable[\s\S]*full directory tree was preserved"
    $script:SimulateRouteFailure = $false
    foreach ($mustRemain in @($n5Svc, $n5Bak, $n5Cache, $n5Log, $n5Net, $n5Retry, $n5Journal, (Join-Path $R10NetRoot ".claude-guard-product-root"))) {
        if (-not (Test-Path -LiteralPath $mustRemain -PathType Leaf)) {
            throw "FAIL (R10 #5): Directory pruning deleted '$mustRemain' despite invalid install-backups.json!"
        }
    }
    Remove-DirectoryTreeNoReparse -DirPath (Split-Path -Parent $R10NetRoot)
    Remove-DirectoryTreeNoReparse -DirPath (Split-Path -Parent $R10NetAppRoot)
    Write-Output "  PASS (R10 #5): Invalid install-backups.json aborted cleanup and preserved full directory tree + both error diagnostics"

    Write-Output "== 6. R10 #6: True cross-process fault-injection recovery tests (Windows 1, 2, 3) =="
    $ChildPsExe = (Get-Process -Id $PID).Path
    $ChildScriptsDir = Join-Path $Sandbox "child-scripts"
    Ensure-HardenedDirectory -Path $ChildScriptsDir -Mode "AdminOnly"
    $ChildBootstrapPath = Join-Path $ChildScriptsDir "bootstrap.ps1"
    $childBootstrapCode = @'
$ErrorActionPreference = "Stop"
Set-StrictMode -Version Latest
function Initialize-InstallChildHelpers {
    param([Parameter(Mandatory = $true)][string]$InstallScriptPath)
    $parseErrors = $null
    $ast = [System.Management.Automation.Language.Parser]::ParseFile($InstallScriptPath, [ref]$null, [ref]$parseErrors)
    if ($parseErrors -and @($parseErrors).Count -gt 0) {
        throw "Failed parsing ${InstallScriptPath}: $($parseErrors[0].Message)"
    }
    $defs = $ast.FindAll({ param($node) $node -is [System.Management.Automation.Language.FunctionDefinitionAst] }, $true)
    $byName = @{}
    foreach ($d in $defs) { $byName[$d.Name] = $d.Extent.Text }
    $names = @(
        "Test-IsReparsePoint",
        "Assert-PathDaclSafe",
        "Assert-ExactProtectedAclSet",
        "Assert-SubtreeTrustedTopDown",
        "Assert-TrustedTargetFromAncestors",
        "Build-WhitelistDirectoryRules",
        "Set-ExactProtectedDirectoryAcl",
        "Ensure-HardenedDirectory",
        "Set-ExactProtectedFileAcl",
        "Test-ExactProductRootMarkerBytes",
        "Get-LocalDriveInspection",
        "Resolve-ValidatedLocalAbsolutePath",
        "Test-WindowsNativePeBinary",
        "Test-IsHex24TempName",
        "Get-TrustedAdminPubkeyB64",
        "Get-WindowsServiceExecutablePath",
        "Test-WindowsServiceScmBoundToRoot",
        "ConvertTo-CanonicalServiceExecutablePath",
        "Assert-ExistingServiceBoundToRequestedStateDir",
        "Test-WindowsPinnedOfficialAssets",
        "Test-SignedTeamkeyEnvelopeFile",
        "Test-IsBakGuidName",
        "Test-IsPublishTempGuidName",
        "ConvertTo-ScmStartTypeFromValue",
        "ConvertTo-ScmStartValueFromType",
        "Get-SnapshotPropOrKey",
        "ConvertTo-NormalizedScmSnapshot",
        "ConvertTo-ValidJournalScmSnapshot",
        "Initialize-FileIdentityGuardType",
        "Get-DirectoryVolumeSerial",
        "Get-DirectoryIdentity",
        "Get-FileIdentityAndSha256",
        "Get-FileSha256Hex",
        "ConvertTo-OptionalUInt32",
        "Get-TrustedRecordedBackupEntries",
        "Get-InstallJournalRecoveryDisposition",
        "Test-WindowsKnownSupportTreeEntries",
        "Test-WindowsLegacyRootLooksGenuine",
        "Assert-ProductDirectoryIdentity",
        "Write-ProductRootMarkerAtomic",
        "Test-NullableStringsEqualExact",
        "Test-NullableIntsEqualExact",
        "Assert-JournalScmSnapshotMatchesExpected",
        "Assert-JournalScmSnapshotReadback",
        "Write-InstallBackupJournalPayloadAtomic",
        "Save-InstallScmSnapshotAtomic",
        "Save-InstallBackupJournalAtomic",
        "Recover-InterruptedInstallBackups",
        "Publish-VerifiedFileAtomic",
        "Remove-VerifiedOwnedNewDestination",
        "Confirm-RollbackJournalNonTerminal",
        "Invoke-PublishRollback",
        "Save-PublishTerminalState",
        "Clear-PublishBackups",
        "Invoke-InstallFailureRollback",
        "Assert-ScmServiceNotMarkedForDeletion",
        "Get-ScmRegistryConfiguration",
        "Get-ScmBinaryPathNameFromQc",
        "Snapshot-ExistingScmServiceState",
        "Restore-PreviousScmServiceState",
        "Invoke-UnifiedScmRecovery",
        "Restart-ServiceAndConfirmRunning",
        "Stop-ExistingServiceAndConfirmExit",
        "Stop-ExactTargetProcesses",
        "Assert-FileSha256"
    )
    $chunks = New-Object System.Collections.Generic.List[string]
    foreach ($n in $names) {
        if (-not $byName.ContainsKey($n)) { throw "Missing function '$n' in '$InstallScriptPath'" }
        $chunks.Add($byName[$n])
    }
    return ($chunks -join "`r`n")
}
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
$ExpectedAdminPubkeyB64 = ""
'@
    [System.IO.File]::WriteAllText($ChildBootstrapPath, $childBootstrapCode, (New-Object System.Text.UTF8Encoding($false)))
    Set-ExactProtectedFileAcl -Path $ChildBootstrapPath

    function Invoke-IsolatedChildScript {
        param(
            [Parameter(Mandatory = $true)][string]$ScriptPath,
            [Parameter(Mandatory = $true)][string[]]$Arguments
        )
        $oldEap = $ErrorActionPreference
        $ErrorActionPreference = "Continue"
        try {
            $rawOut = (& $ChildPsExe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File $ScriptPath @Arguments 2>&1 | Out-String)
            $exitCode = [int]$LASTEXITCODE
        } finally {
            $ErrorActionPreference = $oldEap
            # Expected-failure children must not leak a non-zero $LASTEXITCODE into the CI shell wrapper (`exit $LASTEXITCODE`).
            $global:LASTEXITCODE = 0
        }
        return [PSCustomObject]@{ ExitCode = $exitCode; Output = $rawOut }
    }

    $ChildRecoverScript = Join-Path $ChildScriptsDir "recover-only.ps1"
    $childRecoverCode = @'
param(
    [Parameter(Mandatory = $true)][string]$BootstrapPath,
    [Parameter(Mandatory = $true)][string]$InstallScript,
    [Parameter(Mandatory = $true)][string]$StateDir,
    [Parameter(Mandatory = $true)][string]$InstallDir,
    [string]$ScmFile = "",
    [ValidateSet("none", "fail-scm-delete", "fail-scm-config", "fail-scm-verify", "fail-scm-start", "crash-during-scm-before-journal-delete", "crash-after-scm-before-journal-delete")][string]$FaultMode = "none"
)
. $BootstrapPath
. ([scriptblock]::Create((Initialize-InstallChildHelpers -InstallScriptPath $InstallScript)))
$script:PublishedRollbackLog = [System.Collections.ArrayList]::new()
$script:InstallBackupJournalPath = Join-Path (Join-Path $StateDir "data") "install-backups.json"
$script:CurrentRunModifiedBackupJournal = $false
$script:RecoveryMutatedDestination = $false
$script:RecoveryIncomplete = $false
$script:InstallScmSnapshot = $null
$script:RecoveryExpectedServiceExePath = ""

if (-not [string]::IsNullOrWhiteSpace($ScmFile)) {
    $script:MockScmPath = $ScmFile
    $script:RecoverFaultMode = $FaultMode
    function Read-MockScm { return (Get-Content -LiteralPath $script:MockScmPath -Raw -Encoding UTF8 | ConvertFrom-Json) }
    function Write-MockScm {
        param($Obj)
        [System.IO.File]::WriteAllText($script:MockScmPath, (($Obj | ConvertTo-Json -Compress -Depth 6) + "`n"), (New-Object System.Text.UTF8Encoding($false)))
    }
    function Ensure-MockScmProp {
        param($Obj, [string]$Name, $Value)
        if ($null -eq $Obj.PSObject.Properties[$Name]) {
            $Obj | Add-Member -MemberType NoteProperty -Name $Name -Value $Value
        } else {
            $Obj.$Name = $Value
        }
    }
    function Stop-ExistingServiceAndConfirmExit {
        param([Parameter(Mandatory = $true)][string]$Name)
        $s = Read-MockScm
        if (-not [bool]$s.Exists) { return $false }
        if ([string]$s.State -ne "Stopped") {
            $s.State = "Stopped"
            $s.StopCalls = [int]$s.StopCalls + 1
            Write-MockScm -Obj $s
        }
        return $true
    }
    function Stop-ExactTargetProcesses { param([string[]]$TargetExePaths) }
    function Restart-ServiceAndConfirmRunning {
        param([Parameter(Mandatory = $true)][string]$Name)
        if ($script:RecoverFaultMode -eq "fail-scm-start") {
            throw "INJECTED_RECOVERY_SCM_START_FAULT"
        }
        $s = Read-MockScm
        if (-not [bool]$s.Exists) {
            throw "Cannot restart missing service '$Name'"
        }
        if ([string]$s.State -ne "Running") {
            $s.State = "Running"
            $s.RestartCalls = [int]$s.RestartCalls + 1
            Write-MockScm -Obj $s
        }
    }
    function Restore-PreviousScmServiceState {
        param(
            [Parameter(Mandatory = $true)][string]$Name,
            [Parameter(Mandatory = $true)]$Snapshot,
            [switch]$AllowRestartPrevious
        )
        $journalPresentAtRestore = Test-Path -LiteralPath $script:InstallBackupJournalPath -PathType Leaf
        $s = Read-MockScm
        Ensure-MockScmProp -Obj $s -Name "JournalExistedDuringRestore" -Value $journalPresentAtRestore
        Write-MockScm -Obj $s
        if (-not $journalPresentAtRestore) {
            throw "TRANSACTION_GATE_VIOLATION: install-backups.json deleted BEFORE SCM restore"
        }

        $normSnap = ConvertTo-NormalizedScmSnapshot -Snapshot $Snapshot -DefaultServiceName $Name
        if (-not $normSnap.Exists) {
            if ($script:RecoverFaultMode -eq "fail-scm-delete") {
                throw "INJECTED_RECOVERY_SCM_DELETE_FAULT"
            }
            $s = Read-MockScm
            if ([bool]$s.Exists) {
                [void](Stop-ExistingServiceAndConfirmExit -Name $Name)
                $s = Read-MockScm
                $s.Exists = $false
                $s.WasRunning = $false
                $s.State = "Absent"
                if ($null -ne $s.PSObject.Properties['ConfigVersion']) { $s.ConfigVersion = "none" }
                if ($null -ne $s.PSObject.Properties['ImagePath']) { $s.ImagePath = $null }
                if ($null -ne $s.PSObject.Properties['StartType']) { $s.StartType = $null }
                if ($null -ne $s.PSObject.Properties['ObjectName']) { $s.ObjectName = $null }
                if ($null -ne $s.PSObject.Properties['DisplayName']) { $s.DisplayName = $null }
                if ($null -ne $s.PSObject.Properties['HasDescription']) { $s.HasDescription = $false }
                if ($null -ne $s.PSObject.Properties['Description']) { $s.Description = $null }
                if ($null -ne $s.PSObject.Properties['FailureActionsB64']) { $s.FailureActionsB64 = $null }
                if ($null -ne $s.PSObject.Properties['FailureFlag']) { $s.FailureFlag = $null }
                $delCount = if ($null -ne $s.PSObject.Properties['DeleteCalls']) { [int]$s.DeleteCalls + 1 } else { 1 }
                Ensure-MockScmProp -Obj $s -Name "DeleteCalls" -Value $delCount
                Write-MockScm -Obj $s
            }
            if ($script:RecoverFaultMode -in @("crash-during-scm-before-journal-delete", "crash-after-scm-before-journal-delete")) {
                [Console]::Out.WriteLine("CRASHED_BEFORE_JOURNAL_DELETE_FRESH")
                [Environment]::Exit(52)
            }
            return
        }

        if ($script:RecoverFaultMode -eq "fail-scm-config") {
            throw "INJECTED_RECOVERY_SCM_CONFIG_FAULT"
        }
        $s = Read-MockScm
        $curImg = if ($null -ne $s.PSObject.Properties['ImagePath']) { [string]$s.ImagePath } else { "" }
        $curSt = if ($null -ne $s.PSObject.Properties['StartType']) { [string]$s.StartType } else { "" }
        $curObj = if ($null -ne $s.PSObject.Properties['ObjectName']) { [string]$s.ObjectName } else { "" }
        $curDisp = if ($null -ne $s.PSObject.Properties['DisplayName']) { [string]$s.DisplayName } else { "" }
        $curHd = if ($null -ne $s.PSObject.Properties['HasDescription']) { [bool]$s.HasDescription } else { $false }
        $curDesc = if ($null -ne $s.PSObject.Properties['Description'] -and $null -ne $s.Description) { [string]$s.Description } else { "" }
        $curFa = if ($null -ne $s.PSObject.Properties['FailureActionsB64'] -and $null -ne $s.FailureActionsB64) { [string]$s.FailureActionsB64 } else { "" }
        $curFf = if ($null -ne $s.PSObject.Properties['FailureFlag']) { $s.FailureFlag } else { $null }

        $targetDesc = if ($normSnap.HasDescription -and $null -ne $normSnap.Description) { [string]$normSnap.Description } else { "" }
        $targetFa = if ($null -ne $normSnap.FailureActionsB64) { [string]$normSnap.FailureActionsB64 } else { "" }
        $alreadyMatches = ([bool]$s.Exists) -and
            ($curImg -eq [string]$normSnap.ImagePath) -and
            ($curSt -eq [string]$normSnap.StartType) -and
            ($curObj -eq [string]$normSnap.ObjectName) -and
            ($curDisp -eq [string]$normSnap.DisplayName) -and
            ($curHd -eq [bool]$normSnap.HasDescription) -and
            ($curDesc -eq $targetDesc) -and
            ($curFa -eq $targetFa) -and
            (Test-NullableIntsEqualExact $curFf $normSnap.FailureFlag)

        if (-not $alreadyMatches) {
            if ([string]$s.State -ne "Stopped") {
                [void](Stop-ExistingServiceAndConfirmExit -Name $Name)
                $s = Read-MockScm
            }
            $s.Exists = $true
            Ensure-MockScmProp -Obj $s -Name "ImagePath" -Value $normSnap.ImagePath
            Ensure-MockScmProp -Obj $s -Name "StartType" -Value $normSnap.StartType
            Ensure-MockScmProp -Obj $s -Name "ObjectName" -Value $normSnap.ObjectName
            Ensure-MockScmProp -Obj $s -Name "DisplayName" -Value $normSnap.DisplayName
            Ensure-MockScmProp -Obj $s -Name "HasDescription" -Value ([bool]$normSnap.HasDescription)
            Ensure-MockScmProp -Obj $s -Name "Description" -Value $normSnap.Description
            Ensure-MockScmProp -Obj $s -Name "FailureActionsB64" -Value $normSnap.FailureActionsB64
            Ensure-MockScmProp -Obj $s -Name "FailureFlag" -Value $normSnap.FailureFlag
            Ensure-MockScmProp -Obj $s -Name "ConfigVersion" -Value "v1"
            $resCount = if ($null -ne $s.PSObject.Properties['RestoreCalls']) { [int]$s.RestoreCalls + 1 } else { 1 }
            Ensure-MockScmProp -Obj $s -Name "RestoreCalls" -Value $resCount
            Write-MockScm -Obj $s
        }

        $sCheck = Read-MockScm
        $restoredImg = [string]$sCheck.ImagePath
        $restoredExe = Get-WindowsServiceExecutablePath -PathName $restoredImg
        if ([string]::IsNullOrWhiteSpace($restoredExe) -or (Test-IsReparsePoint -Path $restoredExe) -or (-not (Test-Path -LiteralPath $restoredExe -PathType Leaf))) {
            throw "SCM rollback verification failed: restored ImagePath exe '$restoredExe' missing on disk"
        }
        if (-not [string]::IsNullOrWhiteSpace($script:RecoveryExpectedServiceExePath)) {
            $normRestExe = [System.IO.Path]::GetFullPath($restoredExe).TrimEnd('\')
            $normExpExe = [System.IO.Path]::GetFullPath($script:RecoveryExpectedServiceExePath).TrimEnd('\')
            if (-not [string]::Equals($normRestExe, $normExpExe, [System.StringComparison]::OrdinalIgnoreCase)) {
                throw "SCM rollback verification failed: restored ImagePath exe '$normRestExe' != '$normExpExe'"
            }
        }
        if ($script:RecoverFaultMode -eq "fail-scm-verify") {
            throw "INJECTED_RECOVERY_SCM_VERIFY_FAULT"
        }
        if ($script:RecoverFaultMode -eq "crash-during-scm-before-journal-delete") {
            [Console]::Out.WriteLine("CRASHED_DURING_SCM_BEFORE_START_AND_JOURNAL_DELETE")
            [Environment]::Exit(51)
        }

        if ($AllowRestartPrevious -and $normSnap.WasRunning) {
            Restart-ServiceAndConfirmRunning -Name $Name
        } else {
            $sStopCheck = Read-MockScm
            if ([string]$sStopCheck.State -ne "Stopped") {
                [void](Stop-ExistingServiceAndConfirmExit -Name $Name)
            }
        }
        if ($script:RecoverFaultMode -eq "crash-after-scm-before-journal-delete") {
            [Console]::Out.WriteLine("CRASHED_AFTER_SCM_CONVERGED_BEFORE_JOURNAL_DELETE")
            [Environment]::Exit(53)
        }
    }
}

Recover-InterruptedInstallBackups -StateDirPath $StateDir -InstallDirPath $InstallDir
'@
    [System.IO.File]::WriteAllText($ChildRecoverScript, $childRecoverCode, (New-Object System.Text.UTF8Encoding($false)))
    Set-ExactProtectedFileAcl -Path $ChildRecoverScript

    # --- R10 #6 Window 1: Post-commit interruption after deleting 1st .bak-* MUST keep all v2 files & clean leftover .bak-* ---
    $W1State = Join-Path (Join-Path $Sandbox "R10W1State") "ClaudeGuard"
    $W1App = Join-Path (Join-Path $Sandbox "R10W1App") "ClaudeGuard"
    $W1Stage = Join-Path $Sandbox "R10W1Stage"
    Ensure-HardenedDirectory -Path (Split-Path -Parent $W1State) -Mode "AdminOnly"
    Ensure-HardenedDirectory -Path (Split-Path -Parent $W1App) -Mode "AdminOnly"
    Ensure-HardenedDirectory -Path $W1Stage -Mode "AdminOnly"
    Ensure-HardenedDirectory -Path $W1State -Mode "StateRoot"
    Ensure-HardenedDirectory -Path (Join-Path $W1State "bin") -Mode "UsersRx"
    Ensure-HardenedDirectory -Path (Join-Path $W1State "data") -Mode "AdminOnly"
    Ensure-HardenedDirectory -Path (Join-Path $W1State "scripts") -Mode "AdminOnly"
    Ensure-HardenedDirectory -Path $W1App -Mode "UsersRx"
    Write-ProductRootMarkerAtomic -StateDir $W1State

    $w1Svc = Join-Path $W1State "bin\claude-guard-service.exe"
    $w1Mihomo = Join-Path $W1State "bin\mihomo.exe"
    $w1Ui = Join-Path $W1App "claude-guard-ui.exe"
    $w1SvcStaged = Join-Path $W1Stage "svc-v2.exe"
    $w1MihStaged = Join-Path $W1Stage "mihomo-v2.exe"
    $w1UiStaged = Join-Path $W1Stage "ui-v2.exe"
    [System.IO.File]::Copy($RealPeSvc, $w1Svc, $true); Set-ExactProtectedFileAcl -Path $w1Svc -AllowUsersReadExecute
    [System.IO.File]::WriteAllText($w1Mihomo, "w1-v1-mihomo", [System.Text.Encoding]::ASCII); Set-ExactProtectedFileAcl -Path $w1Mihomo -AllowUsersReadExecute
    [System.IO.File]::WriteAllText($w1Ui, "w1-v1-ui", [System.Text.Encoding]::ASCII); Set-ExactProtectedFileAcl -Path $w1Ui -AllowUsersReadExecute
    [System.IO.File]::WriteAllText($w1SvcStaged, "w1-v2-svc-committed", [System.Text.Encoding]::ASCII); Set-ExactProtectedFileAcl -Path $w1SvcStaged
    [System.IO.File]::WriteAllText($w1MihStaged, "w1-v2-mihomo-committed", [System.Text.Encoding]::ASCII); Set-ExactProtectedFileAcl -Path $w1MihStaged
    [System.IO.File]::WriteAllText($w1UiStaged, "w1-v2-ui-committed", [System.Text.Encoding]::ASCII); Set-ExactProtectedFileAcl -Path $w1UiStaged
    $w1SvcV2Sha = Get-FileSha256Hex -Path $w1SvcStaged
    $w1MihV2Sha = Get-FileSha256Hex -Path $w1MihStaged
    $w1UiV2Sha = Get-FileSha256Hex -Path $w1UiStaged

    $W1CrashScript = Join-Path $ChildScriptsDir "w1-commit-crash.ps1"
    $w1CrashCode = @'
param(
    [Parameter(Mandatory = $true)][string]$BootstrapPath,
    [Parameter(Mandatory = $true)][string]$InstallScript,
    [Parameter(Mandatory = $true)][string]$StateDir,
    [Parameter(Mandatory = $true)][string]$JournalPath,
    [Parameter(Mandatory = $true)][string]$SrcSvc,
    [Parameter(Mandatory = $true)][string]$DstSvc,
    [Parameter(Mandatory = $true)][string]$SrcMih,
    [Parameter(Mandatory = $true)][string]$DstMih,
    [Parameter(Mandatory = $true)][string]$SrcUi,
    [Parameter(Mandatory = $true)][string]$DstUi
)
. $BootstrapPath
. ([scriptblock]::Create((Initialize-InstallChildHelpers -InstallScriptPath $InstallScript)))
$script:PublishedRollbackLog = [System.Collections.ArrayList]::new()
$script:InstallBackupJournalPath = $JournalPath
$script:CurrentRunModifiedBackupJournal = $false
$script:RecoveryMutatedDestination = $false
$script:RecoveryIncomplete = $false
Publish-VerifiedFileAtomic -SourcePath $SrcSvc -DestinationPath $DstSvc -AllowUsersReadExecute
Publish-VerifiedFileAtomic -SourcePath $SrcMih -DestinationPath $DstMih -AllowUsersReadExecute
Publish-VerifiedFileAtomic -SourcePath $SrcUi -DestinationPath $DstUi -AllowUsersReadExecute

$script:BakDeletes = 0
function Remove-Item {
    [CmdletBinding(SupportsShouldProcess = $true)]
    param(
        [Parameter(Position = 0, ValueFromPipeline = $true)][string[]]$Path,
        [string[]]$LiteralPath,
        [switch]$Force
    )
    $isBakDelete = $false
    if ($PSBoundParameters.ContainsKey('LiteralPath')) {
        foreach ($lp in @($LiteralPath)) {
            if ([System.IO.Path]::GetFileName([string]$lp) -like '.bak-*') {
                $isBakDelete = $true
            }
        }
    }
    if ($isBakDelete) {
        foreach ($lp in @($LiteralPath)) {
            if (Test-Path -LiteralPath ([string]$lp) -PathType Leaf) {
                [System.IO.File]::Delete([string]$lp)
            }
        }
        $script:BakDeletes++
        if ($script:BakDeletes -eq 1) {
            [Environment]::Exit(42)
        }
        return
    }
    Microsoft.PowerShell.Management\Remove-Item @PSBoundParameters
}

Clear-PublishBackups -TerminalState "committed"
'@
    [System.IO.File]::WriteAllText($W1CrashScript, $w1CrashCode, (New-Object System.Text.UTF8Encoding($false)))
    Set-ExactProtectedFileAcl -Path $W1CrashScript

    $w1JournalPath = Join-Path (Join-Path $W1State "data") "install-backups.json"
    $w1Res1 = Invoke-IsolatedChildScript -ScriptPath $W1CrashScript -Arguments @(
        "-BootstrapPath", $ChildBootstrapPath,
        "-InstallScript", $InstallScript,
        "-StateDir", $W1State,
        "-JournalPath", $w1JournalPath,
        "-SrcSvc", $w1SvcStaged, "-DstSvc", $w1Svc,
        "-SrcMih", $w1MihStaged, "-DstMih", $w1Mihomo,
        "-SrcUi", $w1UiStaged, "-DstUi", $w1Ui
    )
    if ($w1Res1.ExitCode -ne 42) {
        throw "FAIL (R10 #6 W1): Child Process 1 did not exit cleanly at fault point (rc=$($w1Res1.ExitCode)): $($w1Res1.Output)"
    }
    $w1LeftoverBaks = @(@(Get-ChildItem -LiteralPath (Join-Path $W1State "bin") -Filter ".bak-*" -Force) + @(Get-ChildItem -LiteralPath $W1App -Filter ".bak-*" -Force))
    if ($w1LeftoverBaks.Count -ne 2 -or (-not (Test-Path -LiteralPath $w1JournalPath -PathType Leaf))) {
        throw "FAIL (R10 #6 W1): Expected 2 leftover .bak-* + committed journal after crash after 1st .bak deletion, found $($w1LeftoverBaks.Count)"
    }
    $w1Doc = Get-Content -LiteralPath $w1JournalPath -Raw | ConvertFrom-Json
    if ([string]$w1Doc.recovery_state -ne "settled" -or @($w1Doc.backups | Where-Object { [string]$_.state -eq "committed" }).Count -ne 3) {
        throw "FAIL (R10 #6 W1): Expected 3 committed entries + recovery_state=settled in journal before backup deletion"
    }

    $w1Res2 = Invoke-IsolatedChildScript -ScriptPath $ChildRecoverScript -Arguments @(
        "-BootstrapPath", $ChildBootstrapPath,
        "-InstallScript", $InstallScript,
        "-StateDir", $W1State,
        "-InstallDir", $W1App
    )
    if ($w1Res2.ExitCode -ne 0) {
        throw "FAIL (R10 #6 W1): Child Process 2 recovery failed (rc=$($w1Res2.ExitCode)): $($w1Res2.Output)"
    }
    if ((Get-FileSha256Hex -Path $w1Svc) -ne $w1SvcV2Sha -or (Get-FileSha256Hex -Path $w1Mihomo) -ne $w1MihV2Sha -or (Get-FileSha256Hex -Path $w1Ui) -ne $w1UiV2Sha) {
        throw "FAIL (R10 #6 W1): Recovery rolled back committed v2 files!"
    }
    if (@(Get-ChildItem -LiteralPath (Join-Path $W1State "bin") -Filter ".bak-*" -Force).Count -ne 0 -or
        @(Get-ChildItem -LiteralPath $W1App -Filter ".bak-*" -Force).Count -ne 0 -or
        (Test-Path -LiteralPath $w1JournalPath)) {
        throw "FAIL (R10 #6 W1): Recovery left leftover .bak-* or install-backups.json after committed cleanup!"
    }
    Remove-DirectoryTreeNoReparse -DirPath (Split-Path -Parent $W1State)
    Remove-DirectoryTreeNoReparse -DirPath (Split-Path -Parent $W1App)
    Remove-DirectoryTreeNoReparse -DirPath $W1Stage
    Write-Output "  PASS (R10 #6 Window 1): Committed state persisted pre-delete; fresh process preserved all v2 files and purged leftover backups"

    # --- R10 #6 Window 2: Partial reverse-restore failure across processes MUST keep SCM stopped until full recovery ---
    $W2State = Join-Path (Join-Path $Sandbox "R10W2State") "ClaudeGuard"
    $W2App = Join-Path (Join-Path $Sandbox "R10W2App") "ClaudeGuard"
    Ensure-HardenedDirectory -Path (Split-Path -Parent $W2State) -Mode "AdminOnly"
    Ensure-HardenedDirectory -Path (Split-Path -Parent $W2App) -Mode "AdminOnly"
    Ensure-HardenedDirectory -Path $W2State -Mode "StateRoot"
    Ensure-HardenedDirectory -Path (Join-Path $W2State "bin") -Mode "UsersRx"
    Ensure-HardenedDirectory -Path (Join-Path $W2State "data") -Mode "AdminOnly"
    Ensure-HardenedDirectory -Path (Join-Path $W2State "scripts") -Mode "AdminOnly"
    Ensure-HardenedDirectory -Path $W2App -Mode "UsersRx"
    Write-ProductRootMarkerAtomic -StateDir $W2State

    $w2Svc = Join-Path $W2State "bin\claude-guard-service.exe"
    $w2Ui = Join-Path $W2App "claude-guard-ui.exe"
    $w2Bak0 = Join-Path (Join-Path $W2State "bin") ".bak-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
    $w2Bak1 = Join-Path $W2App ".bak-bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
    $w2Journal = Join-Path (Join-Path $W2State "data") "install-backups.json"
    $w2ScmFile = Join-Path $Sandbox "w2-mock-scm.json"

    [System.IO.File]::Copy($RealPeSvc, $w2Bak0, $true); Set-ExactProtectedFileAcl -Path $w2Bak0
    [System.IO.File]::WriteAllText($w2Svc, "w2-v2-svc-incomplete", [System.Text.Encoding]::ASCII); Set-ExactProtectedFileAcl -Path $w2Svc -AllowUsersReadExecute
    [System.IO.File]::WriteAllText($w2Bak1, "w2-v1-ui-binary", [System.Text.Encoding]::ASCII); Set-ExactProtectedFileAcl -Path $w2Bak1
    [System.IO.File]::WriteAllText($w2Ui, "w2-v2-ui-incomplete", [System.Text.Encoding]::ASCII); Set-ExactProtectedFileAcl -Path $w2Ui -AllowUsersReadExecute
    $w2SvcV1Sha = Get-FileSha256Hex -Path $w2Bak0
    $w2SvcV2Sha = Get-FileSha256Hex -Path $w2Svc
    $w2UiV1Sha = Get-FileSha256Hex -Path $w2Bak1

    Write-InstallBackupJournalPayloadAtomic -JournalPath $w2Journal -RecoveryState "none" -Entries @(
        @{ Dest = $w2Svc; Backup = $w2Bak0; TempPaths = @(); Rx = $true; HadExisting = $true; State = "applied" },
        @{ Dest = $w2Ui; Backup = $w2Bak1; TempPaths = @(); Rx = $true; HadExisting = $true; State = "applied" }
    )
    $initScmJson = ([PSCustomObject]@{ Exists = $true; WasRunning = $true; State = "Running"; StopCalls = 0; RestartCalls = 0 } | ConvertTo-Json -Compress) + "`n"
    [System.IO.File]::WriteAllText($w2ScmFile, $initScmJson, (New-Object System.Text.UTF8Encoding($false)))
    Set-ExactProtectedFileAcl -Path $w2ScmFile

    $W2StepScript = Join-Path $ChildScriptsDir "w2-recover-step.ps1"
    $w2StepCode = @'
param(
    [Parameter(Mandatory = $true)][string]$BootstrapPath,
    [Parameter(Mandatory = $true)][string]$InstallScript,
    [Parameter(Mandatory = $true)][string]$StateDir,
    [Parameter(Mandatory = $true)][string]$InstallDir,
    [Parameter(Mandatory = $true)][string]$ScmFile,
    [int]$RestartAfterCleanRecovery = 0
)
. $BootstrapPath
. ([scriptblock]::Create((Initialize-InstallChildHelpers -InstallScriptPath $InstallScript)))

$script:MockScmPath = $ScmFile
function Read-MockScm { return (Get-Content -LiteralPath $script:MockScmPath -Raw -Encoding UTF8 | ConvertFrom-Json) }
function Write-MockScm {
    param($Obj)
    [System.IO.File]::WriteAllText($script:MockScmPath, (($Obj | ConvertTo-Json -Compress) + "`n"), (New-Object System.Text.UTF8Encoding($false)))
}
function Stop-ExistingServiceAndConfirmExit {
    param([Parameter(Mandatory = $true)][string]$Name)
    $s = Read-MockScm
    $s.State = "Stopped"
    $s.StopCalls = [int]$s.StopCalls + 1
    Write-MockScm -Obj $s
    return $true
}
function Stop-ExactTargetProcesses { param([string[]]$TargetExePaths) }
function Restart-ServiceAndConfirmRunning {
    param([Parameter(Mandatory = $true)][string]$Name)
    $s = Read-MockScm
    $s.State = "Running"
    $s.RestartCalls = [int]$s.RestartCalls + 1
    Write-MockScm -Obj $s
}
function Restore-PreviousScmServiceState {
    param([Parameter(Mandatory = $true)][string]$Name, $Snapshot, [bool]$AllowRestartPrevious = $false)
    if ($AllowRestartPrevious -and $Snapshot.Exists -and $Snapshot.WasRunning) {
        Restart-ServiceAndConfirmRunning -Name $Name
    }
}

$svcPath = Join-Path (Join-Path $StateDir "bin") "claude-guard-service.exe"
$uiPath = Join-Path $InstallDir "claude-guard-ui.exe"
$script:PublishedRollbackLog = [System.Collections.ArrayList]::new()
$script:InstallBackupJournalPath = Join-Path (Join-Path $StateDir "data") "install-backups.json"
$script:CurrentRunModifiedBackupJournal = $false
$script:RecoveryMutatedDestination = $false
$script:RecoveryIncomplete = $false

$snapNow = Read-MockScm
$previousScmSnapshot = [PSCustomObject]@{
    Exists         = [bool]$snapNow.Exists
    WasRunning     = [bool]$snapNow.WasRunning
    BinaryPathName = "`"$svcPath`""
    DisplayName    = "Claude Guard"
    Description    = "desc"
    StartMode      = "Auto"
    StartName      = "LocalSystem"
}
$ServiceStopAttempted = $false
$FilesPublished = $false
$ScmReconfigured = $false
try {
    if ($previousScmSnapshot.Exists) {
        $ServiceStopAttempted = $true
        [void](Stop-ExistingServiceAndConfirmExit -Name $ServiceName)
    }
    Recover-InterruptedInstallBackups -StateDirPath $StateDir -InstallDirPath $InstallDir
    if ($RestartAfterCleanRecovery -eq 1 -and $previousScmSnapshot.Exists -and $previousScmSnapshot.WasRunning) {
        Restart-ServiceAndConfirmRunning -Name $ServiceName
    }
} catch {
    try {
        Invoke-InstallFailureRollback `
            -InstallError $_ `
            -SvcName $ServiceName `
            -TargetExePaths @($svcPath, $uiPath) `
            -PreviousScmSnapshot $previousScmSnapshot `
            -ServiceStopAttempted $ServiceStopAttempted `
            -FilesPublished $FilesPublished `
            -ScmReconfigured $ScmReconfigured `
            -RecoveryIncomplete ([bool]$script:RecoveryIncomplete) `
            -BackupJournalPath $script:InstallBackupJournalPath
    } catch {
        [Console]::Error.WriteLine([string]$_)
        [Environment]::Exit(1)
    }
}
'@
    [System.IO.File]::WriteAllText($W2StepScript, $w2StepCode, (New-Object System.Text.UTF8Encoding($false)))
    Set-ExactProtectedFileAcl -Path $W2StepScript

    $lockW2Bak0 = [System.IO.File]::Open($w2Bak0, [System.IO.FileMode]::Open, [System.IO.FileAccess]::ReadWrite, [System.IO.FileShare]::None)
    try {
        $w2Res1 = Invoke-IsolatedChildScript -ScriptPath $W2StepScript -Arguments @(
            "-BootstrapPath", $ChildBootstrapPath,
            "-InstallScript", $InstallScript,
            "-StateDir", $W2State,
            "-InstallDir", $W2App,
            "-ScmFile", $w2ScmFile
        )
        if ($w2Res1.ExitCode -eq 0 -or ($w2Res1.Output -notmatch "Refusing to restart pre-upgrade service")) {
            throw "FAIL (R10 #6 W2 step 1): Expected non-zero failure refusing old service restart (rc=$($w2Res1.ExitCode)): $($w2Res1.Output)"
        }
        if ((Get-FileSha256Hex -Path $w2Ui) -ne $w2UiV1Sha -or (Get-FileSha256Hex -Path $w2Svc) -ne $w2SvcV2Sha) {
            throw "FAIL (R10 #6 W2 step 1): Expected UI restored to v1 while locked SVC stayed v2"
        }
        $scm1 = Get-Content -LiteralPath $w2ScmFile -Raw | ConvertFrom-Json
        if ([string]$scm1.State -ne "Stopped" -or [int]$scm1.RestartCalls -ne 0) {
            throw "FAIL (R10 #6 W2 step 1): Service restarted despite partial restore split! State=$($scm1.State), RestartCalls=$($scm1.RestartCalls)"
        }
        $w2J1 = Get-Content -LiteralPath $w2Journal -Raw | ConvertFrom-Json
        $w2J1Backups = @($w2J1.backups)
        if ([string]$w2J1.recovery_state -ne "incomplete" -or $w2J1Backups.Count -ne 2 -or [string]$w2J1Backups[0].state -ne "applied" -or [string]$w2J1Backups[1].state -ne "rolled_back") {
            throw "FAIL (R10 #6 W2 step 1): Expected recovery_state=incomplete, entry0=applied, entry1=rolled_back"
        }

        # Retry in a SECOND fresh process while lock still held -> MUST still refuse restart via recovery_state=incomplete!
        $w2Res2 = Invoke-IsolatedChildScript -ScriptPath $W2StepScript -Arguments @(
            "-BootstrapPath", $ChildBootstrapPath,
            "-InstallScript", $InstallScript,
            "-StateDir", $W2State,
            "-InstallDir", $W2App,
            "-ScmFile", $w2ScmFile
        )
        if ($w2Res2.ExitCode -eq 0 -or ($w2Res2.Output -notmatch "Refusing to restart pre-upgrade service")) {
            throw "FAIL (R10 #6 W2 step 2): Retry while blocked failed to refuse restart (rc=$($w2Res2.ExitCode)): $($w2Res2.Output)"
        }
        $scm2 = Get-Content -LiteralPath $w2ScmFile -Raw | ConvertFrom-Json
        if ([string]$scm2.State -ne "Stopped" -or [int]$scm2.RestartCalls -ne 0) {
            throw "FAIL (R10 #6 W2 step 2): Retry while incomplete restarted split service! State=$($scm2.State), RestartCalls=$($scm2.RestartCalls)"
        }
    } finally {
        $lockW2Bak0.Dispose()
    }

    # Release lock -> Process 3 completes recovery, verifies both files == v1, then safely starts consistent service!
    $w2Res3 = Invoke-IsolatedChildScript -ScriptPath $W2StepScript -Arguments @(
        "-BootstrapPath", $ChildBootstrapPath,
        "-InstallScript", $InstallScript,
        "-StateDir", $W2State,
        "-InstallDir", $W2App,
        "-ScmFile", $w2ScmFile,
        "-RestartAfterCleanRecovery", "1"
    )
    if ($w2Res3.ExitCode -ne 0) {
        throw "FAIL (R10 #6 W2 step 3): Clean retry failed (rc=$($w2Res3.ExitCode)): $($w2Res3.Output)"
    }
    if (-not (Test-WindowsNativePeBinary -Path $w2Svc) -or (Get-FileSha256Hex -Path $w2Svc) -ne $w2SvcV1Sha -or (Get-FileSha256Hex -Path $w2Ui) -ne $w2UiV1Sha) {
        throw "FAIL (R10 #6 W2 step 3): Completed recovery failed restoring BOTH files to exact v1!"
    }
    $scm3 = Get-Content -LiteralPath $w2ScmFile -Raw | ConvertFrom-Json
    if ([string]$scm3.State -ne "Running" -or [int]$scm3.RestartCalls -ne 1) {
        throw "FAIL (R10 #6 W2 step 3): Service did not reach Running once full consistency verified! State=$($scm3.State), RestartCalls=$($scm3.RestartCalls)"
    }
    if (@(Get-ChildItem -LiteralPath (Join-Path $W2State "bin") -Filter ".bak-*" -Force).Count -ne 0 -or
        @(Get-ChildItem -LiteralPath $W2App -Filter ".bak-*" -Force).Count -ne 0 -or
        (Test-Path -LiteralPath $w2Journal)) {
        throw "FAIL (R10 #6 W2 step 3): Leftover .bak-* or install-backups.json after completed recovery!"
    }
    Remove-DirectoryTreeNoReparse -DirPath (Split-Path -Parent $W2State)
    Remove-DirectoryTreeNoReparse -DirPath (Split-Path -Parent $W2App)
    Write-Output "  PASS (R10 #6 Window 2): Partial restore persisted incomplete, refused split-service restart across retries, then completed safely"

    # --- R10 #6 Window 3: Crash AFTER Move(.tmp -> new Dest) BEFORE applied persisted -> staged_sha256 rollback ---
    $W3State = Join-Path (Join-Path $Sandbox "R10W3State") "ClaudeGuard"
    $W3App = Join-Path (Join-Path $Sandbox "R10W3App") "ClaudeGuard"
    $W3Stage = Join-Path $Sandbox "R10W3Stage"
    Ensure-HardenedDirectory -Path (Split-Path -Parent $W3State) -Mode "AdminOnly"
    Ensure-HardenedDirectory -Path (Split-Path -Parent $W3App) -Mode "AdminOnly"
    Ensure-HardenedDirectory -Path $W3Stage -Mode "AdminOnly"
    Ensure-HardenedDirectory -Path $W3State -Mode "StateRoot"
    Ensure-HardenedDirectory -Path (Join-Path $W3State "bin") -Mode "UsersRx"
    Ensure-HardenedDirectory -Path (Join-Path $W3State "data") -Mode "AdminOnly"
    Ensure-HardenedDirectory -Path (Join-Path $W3State "scripts") -Mode "AdminOnly"
    Ensure-HardenedDirectory -Path $W3App -Mode "UsersRx"
    Write-ProductRootMarkerAtomic -StateDir $W3State

    $w3Svc = Join-Path $W3State "bin\claude-guard-service.exe"
    $w3NewGeoip = Join-Path $W3State "data\geoip.metadb"
    $w3SvcV2Stage = Join-Path $W3Stage "svc-v2.exe"
    $w3GeoipStage = Join-Path $W3Stage "geoip-v2.dat"
    [System.IO.File]::Copy($RealPeSvc, $w3Svc, $true); Set-ExactProtectedFileAcl -Path $w3Svc -AllowUsersReadExecute
    $w3SvcV1Sha = Get-FileSha256Hex -Path $w3Svc
    [System.IO.File]::WriteAllText($w3SvcV2Stage, "w3-v2-svc-bytes", [System.Text.Encoding]::ASCII); Set-ExactProtectedFileAcl -Path $w3SvcV2Stage
    [System.IO.File]::WriteAllText($w3GeoipStage, "w3-v2-new-geoip-bytes", [System.Text.Encoding]::ASCII); Set-ExactProtectedFileAcl -Path $w3GeoipStage
    $w3GeoipSha = Get-FileSha256Hex -Path $w3GeoipStage

    # Negative check first: mismatched SHA-256 on prepared HadExisting=false target MUST refuse deletion and preserve file!
    $W3MisState = Join-Path (Join-Path $Sandbox "R10W3MisState") "ClaudeGuard"
    $W3MisApp = Join-Path (Join-Path $Sandbox "R10W3MisApp") "ClaudeGuard"
    Ensure-HardenedDirectory -Path (Split-Path -Parent $W3MisState) -Mode "AdminOnly"
    Ensure-HardenedDirectory -Path (Split-Path -Parent $W3MisApp) -Mode "AdminOnly"
    Ensure-HardenedDirectory -Path $W3MisState -Mode "StateRoot"
    Ensure-HardenedDirectory -Path (Join-Path $W3MisState "bin") -Mode "UsersRx"
    Ensure-HardenedDirectory -Path (Join-Path $W3MisState "data") -Mode "AdminOnly"
    Ensure-HardenedDirectory -Path $W3MisApp -Mode "UsersRx"
    Write-ProductRootMarkerAtomic -StateDir $W3MisState
    $w3MisGeoip = Join-Path $W3MisState "data\geoip.metadb"
    $w3MisJournal = Join-Path (Join-Path $W3MisState "data") "install-backups.json"
    [System.IO.File]::WriteAllText($w3MisGeoip, "unrelated-existing-geoip-keep", [System.Text.Encoding]::ASCII); Set-ExactProtectedFileAcl -Path $w3MisGeoip
    $w3MisId = Get-FileIdentityAndSha256 -Path $w3MisGeoip
    Write-InstallBackupJournalPayloadAtomic -JournalPath $w3MisJournal -RecoveryState "none" -Entries @(
        @{ Dest = $w3MisGeoip; Backup = $null; TempPaths = @(); Rx = $false; HadExisting = $false; State = "prepared"; StagedSha256 = $w3GeoipSha; StagedVolumeSerial = $w3MisId.VolumeSerialNumber; StagedFileIndexHigh = $w3MisId.FileIndexHigh; StagedFileIndexLow = $w3MisId.FileIndexLow }
    )
    $w3MisRes = Invoke-IsolatedChildScript -ScriptPath $ChildRecoverScript -Arguments @(
        "-BootstrapPath", $ChildBootstrapPath,
        "-InstallScript", $InstallScript,
        "-StateDir", $W3MisState,
        "-InstallDir", $W3MisApp
    )
    if ($w3MisRes.ExitCode -eq 0 -or ($w3MisRes.Output -notmatch "does not match recorded staged_sha256") -or ([System.IO.File]::ReadAllText($w3MisGeoip) -ne "unrelated-existing-geoip-keep")) {
        throw "FAIL (R10 #6 W3 mismatch guard): Recovery failed to protect unrelated prepared file! rc=$($w3MisRes.ExitCode) out=$($w3MisRes.Output)"
    }
    Remove-DirectoryTreeNoReparse -DirPath (Split-Path -Parent $W3MisState)
    Remove-DirectoryTreeNoReparse -DirPath (Split-Path -Parent $W3MisApp)

    $W3MoveCrashScript = Join-Path $ChildScriptsDir "w3-move-crash.ps1"
    $w3MoveCrashCode = @'
param(
    [Parameter(Mandatory = $true)][string]$BootstrapPath,
    [Parameter(Mandatory = $true)][string]$InstallScript,
    [Parameter(Mandatory = $true)][string]$JournalPath,
    [Parameter(Mandatory = $true)][string]$SrcSvc,
    [Parameter(Mandatory = $true)][string]$DstSvc,
    [Parameter(Mandatory = $true)][string]$SrcNew,
    [Parameter(Mandatory = $true)][string]$DstNew
)
. $BootstrapPath
. ([scriptblock]::Create((Initialize-InstallChildHelpers -InstallScriptPath $InstallScript)))
$script:PublishedRollbackLog = [System.Collections.ArrayList]::new()
$script:InstallBackupJournalPath = $JournalPath
$script:CurrentRunModifiedBackupJournal = $false
$script:RecoveryMutatedDestination = $false
$script:RecoveryIncomplete = $false
Publish-VerifiedFileAtomic -SourcePath $SrcSvc -DestinationPath $DstSvc -AllowUsersReadExecute

$script:TargetNewPath = $DstNew
function Save-InstallBackupJournalAtomic {
    param(
        [Parameter(Mandatory = $true)][string]$JournalPath,
        [ValidateSet("none", "in_progress", "rolling_back", "incomplete", "settled")][string]$RecoveryState = "none"
    )
    foreach ($entry in @($script:PublishedRollbackLog)) {
        if ($entry.Dest -eq $script:TargetNewPath -and ([string]$entry.State).ToLowerInvariant() -eq "applied" -and (Test-Path -LiteralPath $script:TargetNewPath -PathType Leaf)) {
            [Environment]::Exit(43)
        }
    }
    Write-InstallBackupJournalPayloadAtomic -JournalPath $JournalPath -Entries @($script:PublishedRollbackLog) -RecoveryState $RecoveryState -MarkOwnedByCurrentRun
}

Publish-VerifiedFileAtomic -SourcePath $SrcNew -DestinationPath $DstNew
'@
    [System.IO.File]::WriteAllText($W3MoveCrashScript, $w3MoveCrashCode, (New-Object System.Text.UTF8Encoding($false)))
    Set-ExactProtectedFileAcl -Path $W3MoveCrashScript

    $w3JournalPath = Join-Path (Join-Path $W3State "data") "install-backups.json"
    $w3Res1 = Invoke-IsolatedChildScript -ScriptPath $W3MoveCrashScript -Arguments @(
        "-BootstrapPath", $ChildBootstrapPath,
        "-InstallScript", $InstallScript,
        "-JournalPath", $w3JournalPath,
        "-SrcSvc", $w3SvcV2Stage, "-DstSvc", $w3Svc,
        "-SrcNew", $w3GeoipStage, "-DstNew", $w3NewGeoip
    )
    if ($w3Res1.ExitCode -ne 43) {
        throw "FAIL (R10 #6 W3 step 1): Child Process 1 did not exit cleanly at Move->applied window (rc=$($w3Res1.ExitCode)): $($w3Res1.Output)"
    }
    if (-not (Test-Path -LiteralPath $w3NewGeoip -PathType Leaf) -or (Get-FileSha256Hex -Path $w3NewGeoip) -ne $w3GeoipSha) {
        throw "FAIL (R10 #6 W3 step 1): Newly moved geoip file missing or hash mismatch after crash"
    }
    $w3Doc = Get-Content -LiteralPath $w3JournalPath -Raw | ConvertFrom-Json
    $w3Entries = @($w3Doc.backups)
    if ($w3Entries.Count -ne 2 -or [string]$w3Entries[1].state -ne "prepared" -or [bool]$w3Entries[1].had_existing -or [string]$w3Entries[1].staged_sha256 -ne $w3GeoipSha -or $null -eq $w3Entries[1].staged_volume_serial -or $null -eq $w3Entries[1].staged_file_index_high -or $null -eq $w3Entries[1].staged_file_index_low) {
        throw "FAIL (R10 #6 W3 step 1): Expected prepared HadExisting=false entry with staged_sha256 + volume/file-id before applied write"
    }

    $w3Res2 = Invoke-IsolatedChildScript -ScriptPath $ChildRecoverScript -Arguments @(
        "-BootstrapPath", $ChildBootstrapPath,
        "-InstallScript", $InstallScript,
        "-StateDir", $W3State,
        "-InstallDir", $W3App
    )
    if ($w3Res2.ExitCode -ne 0) {
        throw "FAIL (R10 #6 W3 step 2): Child Process 2 recovery failed (rc=$($w3Res2.ExitCode)): $($w3Res2.Output)"
    }
    if (Test-Path -LiteralPath $w3NewGeoip) {
        throw "FAIL (R10 #6 W3 step 2): Child Process 2 failed removing moved HadExisting=false file identified by staged_sha256!"
    }
    if (-not (Test-WindowsNativePeBinary -Path $w3Svc) -or (Get-FileSha256Hex -Path $w3Svc) -ne $w3SvcV1Sha) {
        throw "FAIL (R10 #6 W3 step 2): Child Process 2 failed restoring prior service binary!"
    }
    if (@(Get-ChildItem -LiteralPath (Join-Path $W3State "bin") -Filter ".bak-*" -Force).Count -ne 0 -or
        @(Get-ChildItem -LiteralPath (Join-Path $W3State "data") -Filter ".tmp-*" -Force).Count -ne 0 -or
        (Test-Path -LiteralPath $w3JournalPath)) {
        throw "FAIL (R10 #6 W3 step 2): Recovery left leftover .bak-*/.tmp-*/journal artifacts!"
    }
    Remove-DirectoryTreeNoReparse -DirPath (Split-Path -Parent $W3State)
    Remove-DirectoryTreeNoReparse -DirPath (Split-Path -Parent $W3App)
    Remove-DirectoryTreeNoReparse -DirPath $W3Stage
    Write-Output "  PASS (R10 #6 Window 3): Crash between Move and applied persistence verified staged_sha256 identity and rolled back cleanly across processes"

    Write-Output "== 7. R11 #1/#2: Commit point inside install success boundary and Move-race foreign destination preservation =="
    # --- R11 #1 static binding: production install transaction MUST end its try body with the durable commit point,
    #     roll back from its catch, and only run backup cleanup in a separate best-effort try AFTER the transaction. ---
    $r11ParseErrors = $null
    $r11Ast = [System.Management.Automation.Language.Parser]::ParseFile($InstallScript, [ref]$null, [ref]$r11ParseErrors)
    if ($r11ParseErrors -and @($r11ParseErrors).Count -gt 0) { throw "FAIL (R11 #1 static): install-service.ps1 parse error: $($r11ParseErrors[0].Message)" }
    $r11TopStmts = @($r11Ast.EndBlock.Statements)
    $r11TxIdx = -1
    for ($si = 0; $si -lt $r11TopStmts.Count; $si++) {
        $stmt = $r11TopStmts[$si]
        if ($stmt -is [System.Management.Automation.Language.TryStatementAst] -and $stmt.Body.Extent.Text -match 'sc\.exe start') { $r11TxIdx = $si; break }
    }
    if ($r11TxIdx -lt 0) { throw "FAIL (R11 #1 static): install transaction try block (containing sc.exe start) not found" }
    $r11Tx = $r11TopStmts[$r11TxIdx]
    $r11TxBody = @($r11Tx.Body.Statements)
    $r11LastTxStmt = $r11TxBody[$r11TxBody.Count - 1].Extent.Text.Trim()
    if ($r11LastTxStmt -ne 'Save-PublishTerminalState -TerminalState "committed"') {
        throw "FAIL (R11 #1 static): last statement of install transaction try body must be the durable commit point, found: $r11LastTxStmt"
    }
    if ($r11Tx.Body.Extent.Text.IndexOf('sc.exe start') -gt $r11Tx.Body.Extent.Text.LastIndexOf('Save-PublishTerminalState')) {
        throw "FAIL (R11 #1 static): commit point must come AFTER sc.exe start confirmation"
    }
    if (@($r11Tx.CatchClauses).Count -ne 1 -or $r11Tx.CatchClauses[0].Body.Extent.Text -notmatch 'Invoke-InstallFailureRollback') {
        throw "FAIL (R11 #1 static): install transaction catch must roll back via Invoke-InstallFailureRollback"
    }
    if ($r11Tx.Body.Extent.Text -match 'Clear-PublishBackups') {
        throw "FAIL (R11 #1 static): backup deletion must not run inside the install transaction body"
    }
    $r11Next = if ($r11TxIdx + 1 -lt $r11TopStmts.Count) { $r11TopStmts[$r11TxIdx + 1] } else { $null }
    if (-not ($r11Next -is [System.Management.Automation.Language.TryStatementAst]) -or $r11Next.Body.Extent.Text -notmatch 'Clear-PublishBackups' -or $r11Next.Body.Extent.Text -match 'Save-PublishTerminalState') {
        throw "FAIL (R11 #1 static): post-commit best-effort cleanup try (Clear-PublishBackups only) must directly follow the transaction"
    }
    Write-Output "  PASS (R11 #1 static): install-service.ps1 commits inside the success boundary and cleans up only after commit"

    function Read-R11Bytes { param([string]$Path) return [System.Convert]::ToBase64String([System.IO.File]::ReadAllBytes($Path)) }
    function Get-R11Leftovers {
        param([string]$StateRoot, [string]$AppRoot)
        $found = @()
        foreach ($d in @((Join-Path $StateRoot "bin"), (Join-Path $StateRoot "data"), $AppRoot)) {
            $found += @(Get-ChildItem -LiteralPath $d -Force -File | Where-Object { $_.Name -like ".bak-*" -or $_.Name -like ".tmp-*" -or $_.Name -like ".rbk-*" -or $_.Name -eq "install-backups.json" } | ForEach-Object { $_.FullName })
        }
        return @($found)
    }
    function New-R11Sandbox {
        param([Parameter(Mandatory = $true)][string]$Tag)
        $st = Join-Path (Join-Path $Sandbox "R11${Tag}State") "ClaudeGuard"
        $ap = Join-Path (Join-Path $Sandbox "R11${Tag}App") "ClaudeGuard"
        $sg = Join-Path $Sandbox "R11${Tag}Stage"
        Ensure-HardenedDirectory -Path (Split-Path -Parent $st) -Mode "AdminOnly"
        Ensure-HardenedDirectory -Path (Split-Path -Parent $ap) -Mode "AdminOnly"
        Ensure-HardenedDirectory -Path $sg -Mode "AdminOnly"
        Ensure-HardenedDirectory -Path $st -Mode "StateRoot"
        Ensure-HardenedDirectory -Path (Join-Path $st "bin") -Mode "UsersRx"
        Ensure-HardenedDirectory -Path (Join-Path $st "data") -Mode "AdminOnly"
        Ensure-HardenedDirectory -Path (Join-Path $st "scripts") -Mode "AdminOnly"
        Ensure-HardenedDirectory -Path $ap -Mode "UsersRx"
        Write-ProductRootMarkerAtomic -StateDir $st
        $o = [PSCustomObject]@{
            State   = $st
            App     = $ap
            Stage   = $sg
            Svc     = Join-Path $st "bin\claude-guard-service.exe"
            Ui      = Join-Path $ap "claude-guard-ui.exe"
            Geo     = Join-Path $st "data\geoip.metadb"
            Journal = Join-Path (Join-Path $st "data") "install-backups.json"
            Scm     = Join-Path $Sandbox "r11-$Tag-mock-scm.json"
        }
        [System.IO.File]::WriteAllText($o.Svc, "r11-$Tag-v1-svc", [System.Text.Encoding]::ASCII); Set-ExactProtectedFileAcl -Path $o.Svc -AllowUsersReadExecute
        [System.IO.File]::WriteAllText($o.Ui, "r11-$Tag-v1-ui", [System.Text.Encoding]::ASCII); Set-ExactProtectedFileAcl -Path $o.Ui -AllowUsersReadExecute
        foreach ($pair in @(@("svc-v2.exe", "r11-$Tag-v2-svc"), @("ui-v2.exe", "r11-$Tag-v2-ui"), @("geoip-v2.metadb", "r11-$Tag-v2-geoip"))) {
            $p = Join-Path $sg $pair[0]
            [System.IO.File]::WriteAllText($p, $pair[1], [System.Text.Encoding]::ASCII); Set-ExactProtectedFileAcl -Path $p
        }
        $scmJson = ([PSCustomObject]@{ Exists = $true; WasRunning = $true; State = "Running"; ConfigVersion = "v1"; StopCalls = 0; RestartCalls = 0; StartCalls = 0 } | ConvertTo-Json -Compress) + "`n"
        [System.IO.File]::WriteAllText($o.Scm, $scmJson, (New-Object System.Text.UTF8Encoding($false)))
        Set-ExactProtectedFileAcl -Path $o.Scm
        return $o
    }
    function Remove-R11Sandbox {
        param($Sb)
        Remove-DirectoryTreeNoReparse -DirPath (Split-Path -Parent $Sb.State)
        Remove-DirectoryTreeNoReparse -DirPath (Split-Path -Parent $Sb.App)
        Remove-DirectoryTreeNoReparse -DirPath $Sb.Stage
    }

    $r11MockScmCode = @'
$script:MockScmPath = $ScmFile
function Read-MockScm { return (Get-Content -LiteralPath $script:MockScmPath -Raw -Encoding UTF8 | ConvertFrom-Json) }
function Write-MockScm {
    param($Obj)
    [System.IO.File]::WriteAllText($script:MockScmPath, (($Obj | ConvertTo-Json -Compress) + "`n"), (New-Object System.Text.UTF8Encoding($false)))
}
function Ensure-MockScmProp {
    param($Obj, [string]$Name, $Value)
    if ($null -eq $Obj.PSObject.Properties[$Name]) {
        $Obj | Add-Member -MemberType NoteProperty -Name $Name -Value $Value
    } else {
        $Obj.$Name = $Value
    }
}
function Stop-ExistingServiceAndConfirmExit {
    param([Parameter(Mandatory = $true)][string]$Name)
    $s = Read-MockScm
    if (-not [bool]$s.Exists) { return $false }
    if ([string]$s.State -ne "Stopped") {
        $s.State = "Stopped"; $s.StopCalls = [int]$s.StopCalls + 1; Write-MockScm -Obj $s
    }
    return $true
}
function Stop-ExactTargetProcesses { param([string[]]$TargetExePaths) }
function Restart-ServiceAndConfirmRunning {
    param([Parameter(Mandatory = $true)][string]$Name)
    $s = Read-MockScm
    if (-not [bool]$s.Exists) { throw "Cannot restart non-existent service '$Name'" }
    if ([string]$s.State -ne "Running") {
        $s.State = "Running"; $s.RestartCalls = [int]$s.RestartCalls + 1; Write-MockScm -Obj $s
    }
}
function Restore-PreviousScmServiceState {
    param([Parameter(Mandatory = $true)][string]$Name, $Snapshot, [switch]$AllowRestartPrevious)
    $normSnap = ConvertTo-NormalizedScmSnapshot -Snapshot $Snapshot -DefaultServiceName $Name
    $s = Read-MockScm
    if (-not $normSnap.Exists) {
        if ([bool]$s.Exists) {
            [void](Stop-ExistingServiceAndConfirmExit -Name $Name)
            $s = Read-MockScm
            $s.Exists = $false
            $s.WasRunning = $false
            $s.State = "Absent"
            if ($null -ne $s.PSObject.Properties['ConfigVersion']) { $s.ConfigVersion = "none" }
            if ($null -ne $s.PSObject.Properties['ImagePath']) { $s.ImagePath = $null }
            if ($null -ne $s.PSObject.Properties['StartType']) { $s.StartType = $null }
            if ($null -ne $s.PSObject.Properties['ObjectName']) { $s.ObjectName = $null }
            if ($null -ne $s.PSObject.Properties['DisplayName']) { $s.DisplayName = $null }
            if ($null -ne $s.PSObject.Properties['HasDescription']) { $s.HasDescription = $false }
            if ($null -ne $s.PSObject.Properties['Description']) { $s.Description = $null }
            if ($null -ne $s.PSObject.Properties['FailureActionsB64']) { $s.FailureActionsB64 = $null }
            if ($null -ne $s.PSObject.Properties['FailureFlag']) { $s.FailureFlag = $null }
            $delCount = if ($null -ne $s.PSObject.Properties['DeleteCalls']) { [int]$s.DeleteCalls + 1 } else { 1 }
            Ensure-MockScmProp -Obj $s -Name "DeleteCalls" -Value $delCount
            Write-MockScm -Obj $s
        }
        return
    }
    $s.Exists = $true
    if ($null -ne $normSnap['ConfigVersion']) {
        $s.ConfigVersion = [string]$normSnap['ConfigVersion']
    } elseif ($null -ne $s.PSObject.Properties['ConfigVersion']) {
        $s.ConfigVersion = "v1"
    }
    if ($null -ne $s.PSObject.Properties['ImagePath']) { $s.ImagePath = $normSnap.ImagePath }
    if ($null -ne $s.PSObject.Properties['StartType']) { $s.StartType = $normSnap.StartType }
    if ($null -ne $s.PSObject.Properties['ObjectName']) { $s.ObjectName = $normSnap.ObjectName }
    if ($null -ne $s.PSObject.Properties['DisplayName']) { $s.DisplayName = $normSnap.DisplayName }
    if ($null -ne $s.PSObject.Properties['HasDescription']) { $s.HasDescription = [bool]$normSnap.HasDescription }
    if ($null -ne $s.PSObject.Properties['Description']) { $s.Description = $normSnap.Description }
    if ($null -ne $s.PSObject.Properties['FailureActionsB64']) { $s.FailureActionsB64 = $normSnap.FailureActionsB64 }
    if ($null -ne $s.PSObject.Properties['FailureFlag']) { $s.FailureFlag = $normSnap.FailureFlag }
    if ($null -ne $s.PSObject.Properties['RestoreCalls']) { $s.RestoreCalls = [int]$s.RestoreCalls + 1 }
    Write-MockScm -Obj $s
    if ($AllowRestartPrevious -and $normSnap.Exists -and $normSnap.WasRunning) {
        Restart-ServiceAndConfirmRunning -Name $Name
    } else {
        $sAfter = Read-MockScm
        if ([string]$sAfter.State -ne "Stopped") {
            [void](Stop-ExistingServiceAndConfirmExit -Name $Name)
        }
    }
}
function Set-MockScmConfiguredAndStarted {
    param(
        [Parameter(Mandatory = $true)][string]$Version,
        [string]$ImagePath = "",
        [string]$DisplayName = "",
        [string]$Description = "",
        [string]$StartType = "auto",
        [string]$FailureActionsB64 = "",
        $FailureFlag = $null
    )
    $s = Read-MockScm
    $s.Exists = $true
    $s.ConfigVersion = $Version
    $s.State = "Running"
    $s.StartCalls = [int]$s.StartCalls + 1
    if (-not [string]::IsNullOrWhiteSpace($ImagePath)) { Ensure-MockScmProp -Obj $s -Name "ImagePath" -Value $ImagePath }
    if (-not [string]::IsNullOrWhiteSpace($StartType)) { Ensure-MockScmProp -Obj $s -Name "StartType" -Value $StartType }
    Ensure-MockScmProp -Obj $s -Name "ObjectName" -Value "LocalSystem"
    if (-not [string]::IsNullOrWhiteSpace($DisplayName)) { Ensure-MockScmProp -Obj $s -Name "DisplayName" -Value $DisplayName }
    if (-not [string]::IsNullOrWhiteSpace($Description)) {
        Ensure-MockScmProp -Obj $s -Name "HasDescription" -Value $true
        Ensure-MockScmProp -Obj $s -Name "Description" -Value $Description
    }
    if (-not [string]::IsNullOrWhiteSpace($FailureActionsB64)) { Ensure-MockScmProp -Obj $s -Name "FailureActionsB64" -Value $FailureActionsB64 }
    if ($null -ne $FailureFlag) { Ensure-MockScmProp -Obj $s -Name "FailureFlag" -Value ([int]$FailureFlag) }
    Write-MockScm -Obj $s
}
$script:PublishedRollbackLog = [System.Collections.ArrayList]::new()
$script:InstallBackupJournalPath = Join-Path (Join-Path $StateDir "data") "install-backups.json"
$script:CurrentRunModifiedBackupJournal = $false
$script:PublishTerminalStatePersisted = $null
$script:RecoveryMutatedDestination = $false
$script:RecoveryIncomplete = $false
$script:InstallScmSnapshot = $null
$script:RecoveryExpectedServiceExePath = ""
$svcPath = Join-Path (Join-Path $StateDir "bin") "claude-guard-service.exe"
$uiPath = Join-Path $InstallDir "claude-guard-ui.exe"
$geoPath = Join-Path (Join-Path $StateDir "data") "geoip.metadb"
$snapNow = Read-MockScm
if (-not [bool]$snapNow.Exists) {
    $previousScmSnapshot = @{
        Exists            = $false
        ServiceName       = $ServiceName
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
        ConfigVersion     = [string]$snapNow.ConfigVersion
    }
} else {
    $snapImg = if ($null -ne $snapNow.PSObject.Properties['ImagePath'] -and -not [string]::IsNullOrWhiteSpace([string]$snapNow.ImagePath)) { [string]$snapNow.ImagePath } else { "`"$svcPath`"" }
    $snapSt = if ($null -ne $snapNow.PSObject.Properties['StartType'] -and -not [string]::IsNullOrWhiteSpace([string]$snapNow.StartType)) { [string]$snapNow.StartType } else { "auto" }
    $snapObj = if ($null -ne $snapNow.PSObject.Properties['ObjectName'] -and -not [string]::IsNullOrWhiteSpace([string]$snapNow.ObjectName)) { [string]$snapNow.ObjectName } else { "LocalSystem" }
    $snapDisp = if ($null -ne $snapNow.PSObject.Properties['DisplayName'] -and -not [string]::IsNullOrWhiteSpace([string]$snapNow.DisplayName)) { [string]$snapNow.DisplayName } else { "Claude Guard" }
    $snapHd = if ($null -ne $snapNow.PSObject.Properties['HasDescription']) { [bool]$snapNow.HasDescription } else { $true }
    $snapDesc = if ($snapHd) { if ($null -ne $snapNow.PSObject.Properties['Description'] -and $null -ne $snapNow.Description) { [string]$snapNow.Description } else { "desc" } } else { $null }
    $snapFaB64 = if ($null -ne $snapNow.PSObject.Properties['FailureActionsB64'] -and -not [string]::IsNullOrWhiteSpace([string]$snapNow.FailureActionsB64)) { [string]$snapNow.FailureActionsB64 } else { $null }
    $snapFf = if ($null -ne $snapNow.PSObject.Properties['FailureFlag'] -and $null -ne $snapNow.FailureFlag) { [int]$snapNow.FailureFlag } else { $null }
    $previousScmSnapshot = ConvertTo-NormalizedScmSnapshot -Snapshot ([PSCustomObject]@{
        Exists            = $true
        ServiceName       = $ServiceName
        WasRunning        = [bool]$snapNow.WasRunning
        ConfigVersion     = [string]$snapNow.ConfigVersion
        ImagePath         = $snapImg
        StartType         = $snapSt
        ObjectName        = $snapObj
        DisplayName       = $snapDisp
        HasDescription    = $snapHd
        Description       = $snapDesc
        FailureActionsB64 = $snapFaB64
        FailureFlag       = $snapFf
    }) -DefaultServiceName $ServiceName
}
'@

    # --- R11 #1 dynamic: fault injected while persisting `committed`/settled (before ANY backup deletion) ---
    $R11CommitScript = Join-Path $ChildScriptsDir "r11-commit-fault.ps1"
    $r11CommitCode = @'
param(
    [Parameter(Mandatory = $true)][string]$BootstrapPath,
    [Parameter(Mandatory = $true)][string]$InstallScript,
    [Parameter(Mandatory = $true)][string]$StateDir,
    [Parameter(Mandatory = $true)][string]$InstallDir,
    [Parameter(Mandatory = $true)][string]$ScmFile,
    [Parameter(Mandatory = $true)][string]$StageDir,
    [Parameter(Mandatory = $true)][ValidateSet("none", "throw-before-write", "throw-after-write", "crash-after-failure")][string]$FaultMode
)
. $BootstrapPath
. ([scriptblock]::Create((Initialize-InstallChildHelpers -InstallScriptPath $InstallScript)))
'@ + "`r`n" + $r11MockScmCode + "`r`n" + @'
$script:FaultMode = $FaultMode
$script:CommitFaultFired = $false
$script:FaultBinDir = Join-Path $StateDir "bin"
$script:FaultAppDir = $InstallDir
$script:OrigWriteJournal = ${function:Write-InstallBackupJournalPayloadAtomic}
function Write-InstallBackupJournalPayloadAtomic {
    param(
        [Parameter(Mandatory = $true)][string]$JournalPath,
        [AllowEmptyCollection()][array]$Entries = @(),
        [ValidateSet("none", "in_progress", "rolling_back", "incomplete", "settled")][string]$RecoveryState = "none",
        [switch]$MarkOwnedByCurrentRun,
        $ScmSnapshot = $null
    )
    $all = @(if ($null -ne $Entries) { @($Entries) } else { @() })
    $committedCount = 0
    foreach ($e in $all) {
        if ($null -eq $e) { continue }
        $st = if ($e -is [System.Collections.IDictionary]) { [string]$e['State'] } else { [string]$e.State }
        if ($st -eq "committed") { $committedCount++ }
    }
    $isCommitWrite = ($RecoveryState -eq "settled") -and ($all.Count -gt 0) -and ($committedCount -eq $all.Count)
    if ($isCommitWrite -and ($script:FaultMode -ne "none") -and (-not $script:CommitFaultFired)) {
        $script:CommitFaultFired = $true
        $baks = @(Get-ChildItem -LiteralPath $script:FaultBinDir -Filter ".bak-*" -Force).Count + @(Get-ChildItem -LiteralPath $script:FaultAppDir -Filter ".bak-*" -Force).Count
        [Console]::Out.WriteLine("BACKUPS_AT_COMMIT_FAULT=$baks")
        if ($script:FaultMode -eq "throw-after-write") {
            & $script:OrigWriteJournal @PSBoundParameters
        }
        throw "INJECTED_COMMIT_FAULT($($script:FaultMode))"
    }
    & $script:OrigWriteJournal @PSBoundParameters
}

$ServiceStopAttempted = $false
$FilesPublished = $false
$ScmReconfigured = $false
try {
    if ($previousScmSnapshot.Exists) {
        $ServiceStopAttempted = $true
        [void](Stop-ExistingServiceAndConfirmExit -Name $ServiceName)
    }
    Recover-InterruptedInstallBackups -StateDirPath $StateDir -InstallDirPath $InstallDir
    $FilesPublished = $true
    Publish-VerifiedFileAtomic -SourcePath (Join-Path $StageDir "ui-v2.exe") -DestinationPath $uiPath -AllowUsersReadExecute
    Publish-VerifiedFileAtomic -SourcePath (Join-Path $StageDir "svc-v2.exe") -DestinationPath $svcPath -AllowUsersReadExecute
    Publish-VerifiedFileAtomic -SourcePath (Join-Path $StageDir "geoip-v2.metadb") -DestinationPath $geoPath
    $ScmReconfigured = $true
    Set-MockScmConfiguredAndStarted -Version "v2"
    Save-PublishTerminalState -TerminalState "committed"
} catch {
    $txErr = $_
    if ($FaultMode -eq "crash-after-failure") {
        [Console]::Out.WriteLine("CRASHED_BEFORE_ROLLBACK: $txErr")
        [Environment]::Exit(44)
    }
    try {
        Invoke-InstallFailureRollback `
            -InstallError $txErr `
            -SvcName $ServiceName `
            -TargetExePaths @($svcPath, $uiPath) `
            -PreviousScmSnapshot $previousScmSnapshot `
            -ServiceStopAttempted $ServiceStopAttempted `
            -FilesPublished $FilesPublished `
            -ScmReconfigured $ScmReconfigured `
            -RecoveryIncomplete ([bool]$script:RecoveryIncomplete) `
            -BackupJournalPath $script:InstallBackupJournalPath
    } catch {
        [Console]::Out.WriteLine("INSTALL_FAILED: $_")
        [Environment]::Exit(1)
    }
}
try {
    Clear-PublishBackups -TerminalState "committed"
} catch {
    Write-Warning "Post-install backup cleanup warning: $_"
}
[Console]::Out.WriteLine("INSTALL_SUCCEEDED")
[Environment]::Exit(0)
'@
    [System.IO.File]::WriteAllText($R11CommitScript, $r11CommitCode, (New-Object System.Text.UTF8Encoding($false)))
    Set-ExactProtectedFileAcl -Path $R11CommitScript

    function Invoke-R11CommitChild {
        param($Sb, [string]$Mode)
        return (Invoke-IsolatedChildScript -ScriptPath $R11CommitScript -Arguments @(
            "-BootstrapPath", $ChildBootstrapPath,
            "-InstallScript", $InstallScript,
            "-StateDir", $Sb.State,
            "-InstallDir", $Sb.App,
            "-ScmFile", $Sb.Scm,
            "-StageDir", $Sb.Stage,
            "-FaultMode", $Mode
        ))
    }
    function Assert-R11ConsistentVersion {
        param($Sb, [ValidateSet("v1", "v2")][string]$Version, [string]$Label)
        $scm = Get-Content -LiteralPath $Sb.Scm -Raw | ConvertFrom-Json
        $svcTxt = [System.IO.File]::ReadAllText($Sb.Svc)
        $uiTxt = [System.IO.File]::ReadAllText($Sb.Ui)
        $geoPresent = Test-Path -LiteralPath $Sb.Geo
        $geoOk = if ($Version -eq "v1") { -not $geoPresent } else { $geoPresent -and ([System.IO.File]::ReadAllText($Sb.Geo) -like "*-v2-geoip") }
        if (($svcTxt -notlike "*-$Version-svc") -or ($uiTxt -notlike "*-$Version-ui") -or (-not $geoOk) -or ([string]$scm.ConfigVersion -ne $Version) -or ([string]$scm.State -ne "Running")) {
            throw "FAIL ($Label): expected consistent $Version files + SCM; svc='$svcTxt' ui='$uiTxt' geoPresent=$geoPresent scm=$($scm | ConvertTo-Json -Compress)"
        }
        $left = @(Get-R11Leftovers -StateRoot $Sb.State -AppRoot $Sb.App)
        if ($left.Count -ne 0) { throw "FAIL ($Label): leftover transaction artifacts: $($left -join ', ')" }
    }

    foreach ($r11Mode in @("throw-before-write", "throw-after-write")) {
        $sb = New-R11Sandbox -Tag ("C" + $r11Mode.Replace("-", ""))
        $c1 = Invoke-R11CommitChild -Sb $sb -Mode $r11Mode
        if ($c1.ExitCode -eq 0 -or $c1.Output -match "INSTALL_SUCCEEDED" -or $c1.Output -notmatch [regex]::Escape("INJECTED_COMMIT_FAULT($r11Mode)") -or $c1.Output -notmatch "INSTALL_FAILED") {
            throw "FAIL (R11 #1 $r11Mode): installer must NOT report success when committed/settled persistence fails (rc=$($c1.ExitCode)): $($c1.Output)"
        }
        if ($c1.Output -notmatch "BACKUPS_AT_COMMIT_FAULT=2") {
            throw "FAIL (R11 #1 $r11Mode): fault must hit BEFORE any backup deletion (expected 2 intact .bak-*): $($c1.Output)"
        }
        Assert-R11ConsistentVersion -Sb $sb -Version "v1" -Label "R11 #1 $r11Mode in-process rollback"
        $c2 = Invoke-IsolatedChildScript -ScriptPath $ChildRecoverScript -Arguments @("-BootstrapPath", $ChildBootstrapPath, "-InstallScript", $InstallScript, "-StateDir", $sb.State, "-InstallDir", $sb.App)
        if ($c2.ExitCode -ne 0) { throw "FAIL (R11 #1 $r11Mode): fresh-process recovery failed (rc=$($c2.ExitCode)): $($c2.Output)" }
        Assert-R11ConsistentVersion -Sb $sb -Version "v1" -Label "R11 #1 $r11Mode fresh-process recovery"
        $c3 = Invoke-R11CommitChild -Sb $sb -Mode "none"
        if ($c3.ExitCode -ne 0 -or $c3.Output -notmatch "INSTALL_SUCCEEDED") { throw "FAIL (R11 #1 $r11Mode): clean retry failed (rc=$($c3.ExitCode)): $($c3.Output)" }
        Assert-R11ConsistentVersion -Sb $sb -Version "v2" -Label "R11 #1 $r11Mode clean retry"
        $c4 = Invoke-IsolatedChildScript -ScriptPath $ChildRecoverScript -Arguments @("-BootstrapPath", $ChildBootstrapPath, "-InstallScript", $InstallScript, "-StateDir", $sb.State, "-InstallDir", $sb.App)
        if ($c4.ExitCode -ne 0) { throw "FAIL (R11 #1 $r11Mode): post-commit recovery failed (rc=$($c4.ExitCode)): $($c4.Output)" }
        Assert-R11ConsistentVersion -Sb $sb -Version "v2" -Label "R11 #1 $r11Mode post-commit recovery never withdraws published files"
        Remove-R11Sandbox -Sb $sb
        Write-Output "  PASS (R11 #1 $r11Mode): commit-write failure rolled back to consistent v1 (no false success); fresh recovery + retry stayed consistent"
    }

    $sbCrash = New-R11Sandbox -Tag "Ccrash"
    $k1 = Invoke-R11CommitChild -Sb $sbCrash -Mode "crash-after-failure"
    if ($k1.ExitCode -ne 44 -or $k1.Output -match "INSTALL_SUCCEEDED" -or $k1.Output -notmatch "INJECTED_COMMIT_FAULT" -or $k1.Output -notmatch "BACKUPS_AT_COMMIT_FAULT=2") {
        throw "FAIL (R11 #1 crash): expected crash exit 44 at commit fault (rc=$($k1.ExitCode)): $($k1.Output)"
    }
    $kDoc = Get-Content -LiteralPath $sbCrash.Journal -Raw | ConvertFrom-Json
    $kStates = @($kDoc.backups | ForEach-Object { [string]$_.state })
    if ([string]$kDoc.recovery_state -eq "settled" -or ($kStates -contains "committed") -or @($kStates | Where-Object { $_ -ne "applied" }).Count -ne 0) {
        throw "FAIL (R11 #1 crash): failed commit write must leave journal non-committed (applied) on disk: $($kDoc | ConvertTo-Json -Compress -Depth 4)"
    }
    $k2 = Invoke-R11CommitChild -Sb $sbCrash -Mode "none"
    if ($k2.ExitCode -ne 0 -or $k2.Output -notmatch "INSTALL_SUCCEEDED") { throw "FAIL (R11 #1 crash): fresh-process retry failed (rc=$($k2.ExitCode)): $($k2.Output)" }
    Assert-R11ConsistentVersion -Sb $sbCrash -Version "v2" -Label "R11 #1 crash fresh-process retry"
    Remove-R11Sandbox -Sb $sbCrash
    Write-Output "  PASS (R11 #1 crash-after-failure): uncommitted journal recovered by a fresh process and retry committed consistent v2"

    # --- R11 #2: competing writer creates a different-content destination after the hadExisting probe, before Move ---
    $R11RaceScript = Join-Path $ChildScriptsDir "r11-move-race.ps1"
    $r11RaceCode = @'
param(
    [Parameter(Mandatory = $true)][string]$BootstrapPath,
    [Parameter(Mandatory = $true)][string]$InstallScript,
    [Parameter(Mandatory = $true)][string]$StateDir,
    [Parameter(Mandatory = $true)][string]$InstallDir,
    [Parameter(Mandatory = $true)][string]$ScmFile,
    [Parameter(Mandatory = $true)][string]$StageDir,
    [Parameter(Mandatory = $true)][string]$ForeignB64,
    [Parameter(Mandatory = $true)][ValidateSet("rollback", "crash")][string]$Mode
)
. $BootstrapPath
. ([scriptblock]::Create((Initialize-InstallChildHelpers -InstallScriptPath $InstallScript)))
'@ + "`r`n" + $r11MockScmCode + "`r`n" + @'
$script:RaceDst = $geoPath
$script:RaceForeignBytes = [System.Convert]::FromBase64String($ForeignB64)
$script:RaceFired = $false
$script:OrigSetFileAcl = ${function:Set-ExactProtectedFileAcl}
function Set-ExactProtectedFileAcl {
    param([Parameter(Mandatory = $true)][string]$Path, [switch]$AllowUsersReadExecute)
    & $script:OrigSetFileAcl @PSBoundParameters
    $leaf = Split-Path -Leaf $Path
    $sameDir = [string]::Equals((Split-Path -Parent $Path), (Split-Path -Parent $script:RaceDst), [System.StringComparison]::OrdinalIgnoreCase)
    if ((-not $script:RaceFired) -and $sameDir -and ($leaf -cmatch '^\.tmp-[0-9a-f]{32}$') -and (-not (Test-Path -LiteralPath $script:RaceDst))) {
        $script:RaceFired = $true
        [System.IO.File]::WriteAllBytes($script:RaceDst, $script:RaceForeignBytes)
        [Console]::Out.WriteLine("RACE_INJECTED_FOREIGN_DEST")
    }
}

$ServiceStopAttempted = $false
$FilesPublished = $false
$ScmReconfigured = $false
try {
    if ($previousScmSnapshot.Exists) {
        $ServiceStopAttempted = $true
        [void](Stop-ExistingServiceAndConfirmExit -Name $ServiceName)
    }
    Recover-InterruptedInstallBackups -StateDirPath $StateDir -InstallDirPath $InstallDir
    $FilesPublished = $true
    Publish-VerifiedFileAtomic -SourcePath (Join-Path $StageDir "svc-v2.exe") -DestinationPath $svcPath -AllowUsersReadExecute
    Publish-VerifiedFileAtomic -SourcePath (Join-Path $StageDir "geoip-v2.metadb") -DestinationPath $geoPath
    [Console]::Out.WriteLine("UNEXPECTED_PUBLISH_SUCCESS")
    [Environment]::Exit(3)
} catch {
    $txErr = $_
    [Console]::Out.WriteLine("PUBLISH_ERROR: $txErr")
    if ($Mode -eq "crash") {
        [Environment]::Exit(45)
    }
    try {
        Invoke-InstallFailureRollback `
            -InstallError $txErr `
            -SvcName $ServiceName `
            -TargetExePaths @($svcPath, $uiPath) `
            -PreviousScmSnapshot $previousScmSnapshot `
            -ServiceStopAttempted $ServiceStopAttempted `
            -FilesPublished $FilesPublished `
            -ScmReconfigured $ScmReconfigured `
            -RecoveryIncomplete ([bool]$script:RecoveryIncomplete) `
            -BackupJournalPath $script:InstallBackupJournalPath
    } catch {
        [Console]::Out.WriteLine("INSTALL_FAILED: $_")
        [Environment]::Exit(1)
    }
}
'@
    [System.IO.File]::WriteAllText($R11RaceScript, $r11RaceCode, (New-Object System.Text.UTF8Encoding($false)))
    Set-ExactProtectedFileAcl -Path $R11RaceScript

    $r11ForeignBytes = [System.Text.Encoding]::ASCII.GetBytes("FOREIGN-competing-writer-geoip`r`n`tbytes-must-survive`n")
    $r11ForeignB64 = [System.Convert]::ToBase64String($r11ForeignBytes)
    foreach ($raceMode in @("rollback", "crash")) {
        $sbR = New-R11Sandbox -Tag ("M" + $raceMode)
        $m1 = Invoke-IsolatedChildScript -ScriptPath $R11RaceScript -Arguments @(
            "-BootstrapPath", $ChildBootstrapPath,
            "-InstallScript", $InstallScript,
            "-StateDir", $sbR.State,
            "-InstallDir", $sbR.App,
            "-ScmFile", $sbR.Scm,
            "-StageDir", $sbR.Stage,
            "-ForeignB64", $r11ForeignB64,
            "-Mode", $raceMode
        )
        $expectedRc = if ($raceMode -eq "crash") { 45 } else { 1 }
        if ($m1.ExitCode -ne $expectedRc -or $m1.Output -notmatch "RACE_INJECTED_FOREIGN_DEST" -or $m1.Output -match "UNEXPECTED_PUBLISH_SUCCESS" -or $m1.Output -notmatch "Atomic Move onto new destination") {
            throw "FAIL (R11 #2 $raceMode): expected Move failure on raced destination (rc=$($m1.ExitCode), want $expectedRc): $($m1.Output)"
        }
        if ($raceMode -eq "rollback" -and (($m1.Output -replace "\s+", " ") -notmatch "refusing to delete foreign destination")) {
            throw "FAIL (R11 #2 rollback): in-process rollback must refuse deleting the foreign destination: $($m1.Output)"
        }
        if (-not (Test-Path -LiteralPath $sbR.Geo -PathType Leaf) -or (Read-R11Bytes -Path $sbR.Geo) -ne $r11ForeignB64) {
            throw "FAIL (R11 #2 $raceMode): foreign competing destination was deleted or modified after failed Move!"
        }
        $mDoc = Get-Content -LiteralPath $sbR.Journal -Raw | ConvertFrom-Json
        $mGeo = @($mDoc.backups | Where-Object { [string]$_.dest -eq $sbR.Geo })
        if ($mGeo.Count -ne 1 -or [string]$mGeo[0].state -ne "prepared" -or [bool]$mGeo[0].had_existing) {
            throw "FAIL (R11 #2 $raceMode): failed Move must keep the new-file entry 'prepared' (never 'applied'): $($mDoc | ConvertTo-Json -Compress -Depth 4)"
        }
        if ($raceMode -eq "rollback") {
            if ([System.IO.File]::ReadAllText($sbR.Svc) -notlike "*-v1-svc") { throw "FAIL (R11 #2 rollback): applied service binary was not restored to v1" }
            $mScm = Get-Content -LiteralPath $sbR.Scm -Raw | ConvertFrom-Json
            if ([string]$mScm.State -ne "Stopped" -or [int]$mScm.RestartCalls -ne 0) {
                throw "FAIL (R11 #2 rollback): service restarted despite unresolved foreign destination: $($mScm | ConvertTo-Json -Compress)"
            }
        }
        foreach ($attempt in 1..2) {
            # Windows PowerShell 5.1 console-wraps a child's uncaught error text on stderr, so match on whitespace-normalized output.
            $m2 = Invoke-IsolatedChildScript -ScriptPath $ChildRecoverScript -Arguments @("-BootstrapPath", $ChildBootstrapPath, "-InstallScript", $InstallScript, "-StateDir", $sbR.State, "-InstallDir", $sbR.App)
            if ($m2.ExitCode -eq 0 -or (($m2.Output -replace "\s+", " ") -notmatch "refusing to delete foreign destination")) {
                throw "FAIL (R11 #2 $raceMode recovery #$attempt): fresh-process recovery must stop with explicit error instead of deleting foreign destination (rc=$($m2.ExitCode)): $($m2.Output)"
            }
            if (-not (Test-Path -LiteralPath $sbR.Geo -PathType Leaf) -or (Read-R11Bytes -Path $sbR.Geo) -ne $r11ForeignB64) {
                throw "FAIL (R11 #2 $raceMode recovery #$attempt): fresh-process recovery deleted or modified the foreign destination!"
            }
        }
        Remove-R11Sandbox -Sb $sbR
        Write-Output "  PASS (R11 #2 $raceMode): failed Move kept 'prepared'; foreign destination bytes 100% preserved through rollback and fresh-process recovery"
    }

    Write-Output "== 8. R12 #1/#2: Pre-rollback non-terminal journal fencing, fail-closed abort, same-content file-ID ownership, and single-handle deletion =="
    # --- R12 static check: pre-rollback non-terminal journal fencing & zero path-based File.Delete on HadExisting=false ---
    $r12ParseErrors = $null
    $r12Ast = [System.Management.Automation.Language.Parser]::ParseFile($InstallScript, [ref]$null, [ref]$r12ParseErrors)
    if ($r12ParseErrors -and @($r12ParseErrors).Count -gt 0) { throw "FAIL (R12 static): install-service.ps1 parse error: $($r12ParseErrors[0].Message)" }
    $r12Funcs = @{}
    foreach ($fn in $r12Ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] }, $true)) {
        $r12Funcs[$fn.Name] = $fn.Body.Extent.Text
    }
    if ($r12Funcs.ContainsKey("Assert-NewDestinationOwnedByPublish")) {
        throw "FAIL (R12 #2 static): legacy check-then-close Assert-NewDestinationOwnedByPublish must be removed"
    }
    foreach ($reqFn in @("Confirm-RollbackJournalNonTerminal", "Remove-VerifiedOwnedNewDestination", "Invoke-UnifiedScmRecovery", "Save-InstallScmSnapshotAtomic")) {
        if (-not $r12Funcs.ContainsKey($reqFn)) {
            throw "FAIL (R12 static): missing required function '$reqFn' in install-service.ps1"
        }
    }
    $failRbBody = $r12Funcs["Invoke-InstallFailureRollback"]
    if ($failRbBody.IndexOf("Confirm-RollbackJournalNonTerminal") -lt 0 -or
        $failRbBody.IndexOf("Confirm-RollbackJournalNonTerminal") -gt $failRbBody.IndexOf("Stop-ExistingServiceAndConfirmExit") -or
        $failRbBody.IndexOf("Confirm-RollbackJournalNonTerminal") -gt $failRbBody.IndexOf("Invoke-PublishRollback") -or
        $failRbBody.IndexOf("Confirm-RollbackJournalNonTerminal") -gt $failRbBody.IndexOf("Invoke-UnifiedScmRecovery")) {
        throw "FAIL (R12 #1 static): Invoke-InstallFailureRollback must confirm non-terminal journal state BEFORE SCM or file rollback"
    }
    $unifiedScmBody = $r12Funcs["Invoke-UnifiedScmRecovery"]
    if ($unifiedScmBody.IndexOf("Restore-PreviousScmServiceState") -lt 0 -or
        $unifiedScmBody.IndexOf("Restart-ServiceAndConfirmRunning") -lt 0) {
        throw "FAIL (R12 #1 static): Invoke-UnifiedScmRecovery must delegate to Restore-PreviousScmServiceState and Restart-ServiceAndConfirmRunning"
    }
    $pubRbBody = $r12Funcs["Invoke-PublishRollback"]
    if ($pubRbBody.IndexOf("Confirm-RollbackJournalNonTerminal") -lt 0 -or
        $pubRbBody.IndexOf("Confirm-RollbackJournalNonTerminal") -gt $pubRbBody.IndexOf('for ($i =')) {
        throw "FAIL (R12 #1 static): Invoke-PublishRollback must confirm non-terminal journal state before rolling back items"
    }
    foreach ($noDeleteFn in @("Invoke-PublishRollback", "Recover-InterruptedInstallBackups")) {
        if ($r12Funcs[$noDeleteFn] -match '\[System\.IO\.File\]::Delete') {
            throw "FAIL (R12 #2 static): $noDeleteFn must not perform separate path-based File::Delete"
        }
    }
    Write-Output "  PASS (R12 static): pre-rollback non-terminal fencing and single-handle deletion verified in AST"

    function New-R12Sandbox {
        param(
            [Parameter(Mandatory = $true)][string]$Tag,
            [switch]$Fresh,
            [bool]$InitialWasRunning = $true,
            [string]$InitialStartType = "auto",
            [string]$InitialDescription = ""
        )
        $st = Join-Path (Join-Path $Sandbox "R12${Tag}State") "ClaudeGuard"
        $ap = Join-Path (Join-Path $Sandbox "R12${Tag}App") "ClaudeGuard"
        $sg = Join-Path $Sandbox "R12${Tag}Stage"
        Ensure-HardenedDirectory -Path (Split-Path -Parent $st) -Mode "AdminOnly"
        Ensure-HardenedDirectory -Path (Split-Path -Parent $ap) -Mode "AdminOnly"
        Ensure-HardenedDirectory -Path $sg -Mode "AdminOnly"
        Ensure-HardenedDirectory -Path $st -Mode "StateRoot"
        Ensure-HardenedDirectory -Path (Join-Path $st "bin") -Mode "UsersRx"
        Ensure-HardenedDirectory -Path (Join-Path $st "data") -Mode "AdminOnly"
        Ensure-HardenedDirectory -Path (Join-Path $st "scripts") -Mode "AdminOnly"
        Ensure-HardenedDirectory -Path $ap -Mode "UsersRx"
        Write-ProductRootMarkerAtomic -StateDir $st
        $svcPath = Join-Path $st "bin\claude-guard-service.exe"
        $mihPath = Join-Path $st "bin\mihomo.exe"
        $uiPath = Join-Path $ap "claude-guard-ui.exe"
        $dataPath = Join-Path $st "data"
        if (-not $Fresh) {
            [System.IO.File]::WriteAllText($svcPath, "r12-$Tag-v1-svc", [System.Text.Encoding]::ASCII); Set-ExactProtectedFileAcl -Path $svcPath -AllowUsersReadExecute
            [System.IO.File]::WriteAllText($mihPath, "r12-$Tag-v1-mihomo", [System.Text.Encoding]::ASCII); Set-ExactProtectedFileAcl -Path $mihPath -AllowUsersReadExecute
            [System.IO.File]::WriteAllText($uiPath, "r12-$Tag-v1-ui", [System.Text.Encoding]::ASCII); Set-ExactProtectedFileAcl -Path $uiPath -AllowUsersReadExecute
        }
        foreach ($pair in @(
            @("ui-v2.exe", "r12-$Tag-v2-ui"),
            @("svc-v2.exe", "r12-$Tag-v2-svc"),
            @("mihomo-v2.exe", "r12-$Tag-v2-mihomo"),
            @("geoip-v2.metadb", "r12-$Tag-v2-geoip-shared-bytes"),
            @("uninstall-v2.ps1", "# r12-$Tag-v2-uninstall-script`n")
        )) {
            $p = Join-Path $sg $pair[0]
            [System.IO.File]::WriteAllText($p, $pair[1], [System.Text.Encoding]::ASCII); Set-ExactProtectedFileAcl -Path $p
        }
        $v2MihSha = Get-FileSha256Hex -Path (Join-Path $sg "mihomo-v2.exe")
        $v2GeoSha = Get-FileSha256Hex -Path (Join-Path $sg "geoip-v2.metadb")
        $v2ImagePath = "`"$svcPath`" --service --endpoint \\.\pipe\claude-guard --mihomo-bin `"$mihPath`" --mihomo-sha256 $v2MihSha --product-root `"$st`" --data-dir `"$dataPath`" --geoip-sha256 $v2GeoSha --allow-peer-exe `"$uiPath`""
        $v1ImagePath = $null
        $v1DisplayName = $null
        $v1Description = $null
        $v1FailB64 = $null
        $v1FailFlag = $null
        if (-not $Fresh) {
            $v1MihSha = Get-FileSha256Hex -Path $mihPath
            $v1GeoSha = "1" * 64
            $v1ImagePath = "`"$svcPath`" --service --endpoint \\.\pipe\claude-guard --mihomo-bin `"$mihPath`" --mihomo-sha256 $v1MihSha --product-root `"$st`" --data-dir `"$dataPath`" --geoip-sha256 $v1GeoSha --allow-peer-exe `"$uiPath`""
            $v1DisplayName = "Claude Guard Service v1"
            $v1Description = if (-not [string]::IsNullOrWhiteSpace($InitialDescription)) { $InitialDescription } else { "Claude Guard v1 service ($Tag)" }
            $v1FailB64 = [Convert]::ToBase64String([byte[]](1, 0, 2, 0, 3, 4))
            $v1FailFlag = 1
        }
        $o = [PSCustomObject]@{
            State               = $st
            App                 = $ap
            Stage               = $sg
            Svc                 = $svcPath
            Mihomo              = $mihPath
            Ui                  = $uiPath
            Geo                 = Join-Path $dataPath "geoip.metadb"
            Uninstall           = Join-Path $st "scripts\uninstall-cleanup.ps1"
            Journal             = Join-Path $dataPath "install-backups.json"
            Scm                 = Join-Path $Sandbox "r12-$Tag-mock-scm.json"
            V1ImagePath         = $v1ImagePath
            V2ImagePath         = $v2ImagePath
            V1StartType         = if ($Fresh) { $null } else { $InitialStartType }
            V1ObjectName        = if ($Fresh) { $null } else { "LocalSystem" }
            V1DisplayName       = $v1DisplayName
            V1Description       = $v1Description
            V1FailureActionsB64 = $v1FailB64
            V1FailureFlag       = $v1FailFlag
            V1WasRunning        = if ($Fresh) { $false } else { $InitialWasRunning }
        }
        $scmObj = if ($Fresh) {
            [PSCustomObject]@{
                Exists                     = $false
                ServiceName                = "ClaudeGuardService"
                WasRunning                 = $false
                State                      = "Absent"
                ConfigVersion              = "none"
                ImagePath                  = $null
                StartType                  = $null
                ObjectName                 = $null
                DisplayName                = $null
                HasDescription             = $false
                Description                = $null
                FailureActionsB64          = $null
                FailureFlag                = $null
                StopCalls                  = 0
                RestartCalls               = 0
                StartCalls                 = 0
                DeleteCalls                = 0
                RestoreCalls               = 0
                JournalExistedDuringRestore = $null
            }
        } else {
            [PSCustomObject]@{
                Exists                     = $true
                ServiceName                = "ClaudeGuardService"
                WasRunning                 = $InitialWasRunning
                State                      = if ($InitialWasRunning) { "Running" } else { "Stopped" }
                ConfigVersion              = "v1"
                ImagePath                  = $v1ImagePath
                StartType                  = $InitialStartType
                ObjectName                 = "LocalSystem"
                DisplayName                = $v1DisplayName
                HasDescription             = $true
                Description                = $v1Description
                FailureActionsB64          = $v1FailB64
                FailureFlag                = $v1FailFlag
                StopCalls                  = 0
                RestartCalls               = 0
                StartCalls                 = 0
                DeleteCalls                = 0
                RestoreCalls               = 0
                JournalExistedDuringRestore = $null
            }
        }
        [System.IO.File]::WriteAllText($o.Scm, (($scmObj | ConvertTo-Json -Compress -Depth 6) + "`n"), (New-Object System.Text.UTF8Encoding($false)))
        Set-ExactProtectedFileAcl -Path $o.Scm
        return $o
    }
    function Remove-R12Sandbox {
        param($Sb)
        Remove-DirectoryTreeNoReparse -DirPath (Split-Path -Parent $Sb.State)
        Remove-DirectoryTreeNoReparse -DirPath (Split-Path -Parent $Sb.App)
        Remove-DirectoryTreeNoReparse -DirPath $Sb.Stage
    }
    function Get-R12Leftovers {
        param([string]$StateRoot, [string]$AppRoot)
        $found = @()
        foreach ($d in @((Join-Path $StateRoot "bin"), (Join-Path $StateRoot "data"), (Join-Path $StateRoot "scripts"), $AppRoot)) {
            $found += @(Get-ChildItem -LiteralPath $d -Force -File | Where-Object { $_.Name -like ".bak-*" -or $_.Name -like ".tmp-*" -or $_.Name -like ".rbk-*" -or $_.Name -eq "install-backups.json" } | ForEach-Object { $_.FullName })
        }
        return @($found)
    }

    # --- R12 #1 Test A & B: Post-commit ACL failure -> non-terminal persistence before rollback -> crash after 1st delete -> recovery; plus fail-closed when non-terminal write/readback fails ---
    $R12P1Script = Join-Path $ChildScriptsDir "r12-p1-rollback-fencing.ps1"
    $r12P1Code = @'
param(
    [Parameter(Mandatory = $true)][string]$BootstrapPath,
    [Parameter(Mandatory = $true)][string]$InstallScript,
    [Parameter(Mandatory = $true)][string]$StateDir,
    [Parameter(Mandatory = $true)][string]$InstallDir,
    [Parameter(Mandatory = $true)][string]$ScmFile,
    [Parameter(Mandatory = $true)][string]$StageDir,
    [Parameter(Mandatory = $true)][ValidateSet("crash-after-first-delete", "crash-after-scm-reconfig", "fail-nonterminal-write", "fail-nonterminal-readback", "direct-publish-rollback-fail")][string]$Mode
)
. $BootstrapPath
. ([scriptblock]::Create((Initialize-InstallChildHelpers -InstallScriptPath $InstallScript)))
'@ + "`r`n" + $r11MockScmCode + "`r`n" + @'
$mihomoPath = Join-Path (Join-Path $StateDir "bin") "mihomo.exe"
$uninstallPath = Join-Path (Join-Path $StateDir "scripts") "uninstall-cleanup.ps1"
$script:R12Mode = $Mode
$script:TargetUninstallPath = $uninstallPath
$script:CommitAclFaultArmed = $false
$script:CommitAclFaultFired = $false
$script:OrigWriteJournal = ${function:Write-InstallBackupJournalPayloadAtomic}
$script:OrigSetFileAcl = ${function:Set-ExactProtectedFileAcl}
$script:OrigRemoveVerifiedOwned = ${function:Remove-VerifiedOwnedNewDestination}

function Write-InstallBackupJournalPayloadAtomic {
    param(
        [Parameter(Mandatory = $true)][string]$JournalPath,
        [AllowEmptyCollection()][array]$Entries = @(),
        [ValidateSet("none", "in_progress", "rolling_back", "incomplete", "settled")][string]$RecoveryState = "none",
        [switch]$MarkOwnedByCurrentRun,
        $ScmSnapshot = $null
    )
    $all = @(if ($null -ne $Entries) { @($Entries) } else { @() })
    $committedCount = 0
    foreach ($e in $all) {
        if ($null -eq $e) { continue }
        $st = if ($e -is [System.Collections.IDictionary]) { [string]$e['State'] } else { [string]$e.State }
        if ($st -eq "committed") { $committedCount++ }
    }
    if ($RecoveryState -eq "settled" -and $all.Count -gt 0 -and $committedCount -eq $all.Count -and (-not $script:CommitAclFaultFired)) {
        $script:CommitAclFaultArmed = $true
    }
    if ($RecoveryState -eq "rolling_back" -and $script:CommitAclFaultFired) {
        if ($script:R12Mode -in @("fail-nonterminal-write", "direct-publish-rollback-fail")) {
            throw "INJECTED_NONTERMINAL_WRITE_FAULT"
        }
        if ($script:R12Mode -eq "fail-nonterminal-readback") {
            & $script:OrigWriteJournal @PSBoundParameters
            $stalePayload = '{"v":1,"recovery_state":"settled","backups":[{"dest":"' + ($JournalPath.Replace('\', '\\')) + '","backup":null,"temp_paths":[],"rx":false,"had_existing":false,"state":"committed","staged_sha256":null}]}' + "`n"
            [System.IO.File]::WriteAllText($JournalPath, $stalePayload, (New-Object System.Text.UTF8Encoding($false)))
            return
        }
    }
    & $script:OrigWriteJournal @PSBoundParameters
}

function Set-ExactProtectedFileAcl {
    param([Parameter(Mandatory = $true)][string]$Path, [switch]$AllowUsersReadExecute)
    if ($script:CommitAclFaultArmed -and (-not $script:CommitAclFaultFired) -and ($Path -eq $script:InstallBackupJournalPath)) {
        $script:CommitAclFaultFired = $true
        $script:CommitAclFaultArmed = $false
        $onDisk = Get-Content -LiteralPath $Path -Raw | ConvertFrom-Json
        [Console]::Out.WriteLine("DISK_STATE_AT_COMMIT_ACL_FAULT=" + [string]$onDisk.recovery_state)
        throw "INJECTED_POST_COMMIT_ACL_FAILURE"
    }
    & $script:OrigSetFileAcl @PSBoundParameters
}

function Remove-VerifiedOwnedNewDestination {
    param(
        [Parameter(Mandatory = $true)][string]$DestinationPath,
        [string]$StagedSha256 = "",
        [AllowEmptyCollection()][array]$TempPaths = @(),
        [bool]$MoveFailed = $false,
        $StagedVolumeSerial = $null,
        $StagedFileIndexHigh = $null,
        $StagedFileIndexLow = $null
    )
    $delRes = & $script:OrigRemoveVerifiedOwned @PSBoundParameters
    if (($script:R12Mode -eq "crash-after-first-delete") -and ($DestinationPath -eq $script:TargetUninstallPath)) {
        $gone = -not (Test-Path -LiteralPath $script:TargetUninstallPath)
        $jDoc = Get-Content -LiteralPath $script:InstallBackupJournalPath -Raw | ConvertFrom-Json
        $hasComm = @($jDoc.backups | Where-Object { [string]$_.state -eq "committed" }).Count
        [Console]::Out.WriteLine("CRASHED_AFTER_FIRST_ROLLBACK_DELETE uninst_gone=$gone rec_state=$($jDoc.recovery_state) committed_entries=$hasComm")
        [Environment]::Exit(46)
    }
    return $delRes
}

$v2MihSha = Get-FileSha256Hex -Path (Join-Path $StageDir "mihomo-v2.exe")
$v2GeoSha = Get-FileSha256Hex -Path (Join-Path $StageDir "geoip-v2.metadb")
$v2ImgPath = "`"$svcPath`" --service --endpoint \\.\pipe\claude-guard --mihomo-bin `"$mihomoPath`" --mihomo-sha256 $v2MihSha --product-root `"$StateDir`" --data-dir `"$(Join-Path $StateDir 'data')`" --geoip-sha256 $v2GeoSha --allow-peer-exe `"$uiPath`""
$v2FaB64 = [Convert]::ToBase64String([byte[]](9, 8, 7, 6))

$ServiceStopAttempted = $false
$FilesPublished = $false
$ScmReconfigured = $false
try {
    $script:InstallScmSnapshot = $previousScmSnapshot
    Save-InstallScmSnapshotAtomic -JournalPath $script:InstallBackupJournalPath -ScmSnapshot $previousScmSnapshot -RecoveryState "in_progress"
    if ($previousScmSnapshot.Exists) {
        $ServiceStopAttempted = $true
        [void](Stop-ExistingServiceAndConfirmExit -Name $ServiceName)
    }
    $FilesPublished = $true
    Publish-VerifiedFileAtomic -SourcePath (Join-Path $StageDir "ui-v2.exe") -DestinationPath $uiPath -AllowUsersReadExecute
    Publish-VerifiedFileAtomic -SourcePath (Join-Path $StageDir "svc-v2.exe") -DestinationPath $svcPath -AllowUsersReadExecute
    Publish-VerifiedFileAtomic -SourcePath (Join-Path $StageDir "mihomo-v2.exe") -DestinationPath $mihomoPath -AllowUsersReadExecute
    Publish-VerifiedFileAtomic -SourcePath (Join-Path $StageDir "uninstall-v2.ps1") -DestinationPath $uninstallPath
    $ScmReconfigured = $true
    Set-MockScmConfiguredAndStarted -Version "v2" -ImagePath $v2ImgPath -DisplayName "Claude Guard Service v2" -Description "Claude Guard v2 service" -StartType "auto" -FailureActionsB64 $v2FaB64 -FailureFlag 1
    if ($script:R12Mode -eq "crash-after-scm-reconfig") {
        [Console]::Out.WriteLine("CRASHED_AFTER_SCM_RECONFIG")
        [Environment]::Exit(50)
    }
    Save-PublishTerminalState -TerminalState "committed"
} catch {
    $txErr = $_
    if ($script:R12Mode -eq "direct-publish-rollback-fail") {
        try {
            [void](Invoke-PublishRollback -BackupJournalPath $script:InstallBackupJournalPath)
            [Console]::Out.WriteLine("UNEXPECTED_DIRECT_ROLLBACK_PASS")
            [Environment]::Exit(3)
        } catch {
            [Console]::Out.WriteLine("DIRECT_ROLLBACK_FAILED: $_")
            [Environment]::Exit(1)
        }
    }
    try {
        Invoke-InstallFailureRollback `
            -InstallError $txErr `
            -SvcName $ServiceName `
            -TargetExePaths @($svcPath, $uiPath, $mihomoPath) `
            -PreviousScmSnapshot $previousScmSnapshot `
            -ServiceStopAttempted $ServiceStopAttempted `
            -FilesPublished $FilesPublished `
            -ScmReconfigured $ScmReconfigured `
            -RecoveryIncomplete ([bool]$script:RecoveryIncomplete) `
            -BackupJournalPath $script:InstallBackupJournalPath
    } catch {
        [Console]::Out.WriteLine("INSTALL_FAILED: $_`nTX_ERR: $txErr ($($txErr.InvocationInfo.PositionMessage))`nTX_STACK: $($txErr.ScriptStackTrace)`nRB_POS: $($_.InvocationInfo.PositionMessage)`nRB_STACK: $($_.ScriptStackTrace)")
        [Environment]::Exit(1)
    }
}
[Console]::Out.WriteLine("UNEXPECTED_INSTALL_SUCCEEDED")
[Environment]::Exit(0)
'@
    [System.IO.File]::WriteAllText($R12P1Script, $r12P1Code, (New-Object System.Text.UTF8Encoding($false)))
    Set-ExactProtectedFileAcl -Path $R12P1Script

    foreach ($p1Flavor in @("upgrade", "fresh")) {
        $sbP1 = New-R12Sandbox -Tag ("P1Crash_" + $p1Flavor) -Fresh:($p1Flavor -eq "fresh")
        $p1Res1 = Invoke-IsolatedChildScript -ScriptPath $R12P1Script -Arguments @(
            "-BootstrapPath", $ChildBootstrapPath,
            "-InstallScript", $InstallScript,
            "-StateDir", $sbP1.State,
            "-InstallDir", $sbP1.App,
            "-ScmFile", $sbP1.Scm,
            "-StageDir", $sbP1.Stage,
            "-Mode", "crash-after-first-delete"
        )
        if ($p1Res1.ExitCode -ne 46 -or
            ($p1Res1.Output -notmatch "DISK_STATE_AT_COMMIT_ACL_FAULT=settled") -or
            ($p1Res1.Output -notmatch "CRASHED_AFTER_FIRST_ROLLBACK_DELETE uninst_gone=True rec_state=rolling_back committed_entries=0")) {
            throw "FAIL (R12 #1 $p1Flavor step 1): expected rolling_back pre-rollback fencing + exit 46 after 1st delete (rc=$($p1Res1.ExitCode)): $($p1Res1.Output)"
        }
        if (Test-Path -LiteralPath $sbP1.Uninstall) {
            throw "FAIL (R12 #1 $p1Flavor step 1): uninstall-cleanup.ps1 should have been deleted before crash"
        }
        $p1Doc = Get-Content -LiteralPath $sbP1.Journal -Raw | ConvertFrom-Json
        if ([string]$p1Doc.recovery_state -ne "rolling_back" -or @($p1Doc.backups | Where-Object { [string]$_.state -eq "committed" }).Count -ne 0 -or $null -eq $p1Doc.PSObject.Properties['scm_snapshot'] -or $null -eq $p1Doc.scm_snapshot) {
            throw "FAIL (R12 #1 $p1Flavor step 1): disk journal must stay non-terminal rolling_back with 0 committed entries and non-null scm_snapshot: $($p1Doc | ConvertTo-Json -Compress -Depth 6)"
        }
        if ($p1Flavor -eq "upgrade") {
            if (-not [bool]$p1Doc.scm_snapshot.existed -or -not [bool]$p1Doc.scm_snapshot.was_running -or ([string]$p1Doc.scm_snapshot.binary_path_name -ne $sbP1.V1ImagePath)) {
                throw "FAIL (R12 #1 upgrade step 1): persisted scm_snapshot did not preserve exact v1 SCM state!"
            }
        } else {
            if ([bool]$p1Doc.scm_snapshot.existed -or [bool]$p1Doc.scm_snapshot.was_running -or $null -ne $p1Doc.scm_snapshot.binary_path_name) {
                throw "FAIL (R12 #1 fresh step 1): persisted scm_snapshot did not record existed=false cleanly!"
            }
        }

        $p1Res2 = Invoke-IsolatedChildScript -ScriptPath $ChildRecoverScript -Arguments @(
            "-BootstrapPath", $ChildBootstrapPath,
            "-InstallScript", $InstallScript,
            "-StateDir", $sbP1.State,
            "-InstallDir", $sbP1.App,
            "-ScmFile", $sbP1.Scm
        )
        if ($p1Res2.ExitCode -ne 0) {
            throw "FAIL (R12 #1 $p1Flavor step 2): fresh-process recovery failed (rc=$($p1Res2.ExitCode)): $($p1Res2.Output)"
        }
        $p1ScmAfter = Get-Content -LiteralPath $sbP1.Scm -Raw | ConvertFrom-Json
        if (-not [bool]$p1ScmAfter.JournalExistedDuringRestore) {
            throw "FAIL (R12 #1 $p1Flavor step 2): transaction journal was deleted BEFORE SCM restore completed!"
        }
        if ($p1Flavor -eq "upgrade") {
            if (([System.IO.File]::ReadAllText($sbP1.Ui) -ne "r12-P1Crash_upgrade-v1-ui") -or
                ([System.IO.File]::ReadAllText($sbP1.Svc) -ne "r12-P1Crash_upgrade-v1-svc") -or
                ([System.IO.File]::ReadAllText($sbP1.Mihomo) -ne "r12-P1Crash_upgrade-v1-mihomo") -or
                (Test-Path -LiteralPath $sbP1.Uninstall)) {
                throw "FAIL (R12 #1 upgrade step 2): recovery skipped rolling back or left inconsistent files after rolling_back crash!"
            }
            if (-not [bool]$p1ScmAfter.Exists -or
                ([string]$p1ScmAfter.State -ne "Running") -or
                ([string]$p1ScmAfter.ImagePath -ne $sbP1.V1ImagePath) -or
                ([string]$p1ScmAfter.StartType -ne $sbP1.V1StartType) -or
                ([string]$p1ScmAfter.DisplayName -ne $sbP1.V1DisplayName) -or
                ([string]$p1ScmAfter.Description -ne $sbP1.V1Description) -or
                ([string]$p1ScmAfter.FailureActionsB64 -ne $sbP1.V1FailureActionsB64) -or
                ([int]$p1ScmAfter.FailureFlag -ne [int]$sbP1.V1FailureFlag) -or
                ([int]$p1ScmAfter.RestoreCalls -lt 1) -or
                ([int]$p1ScmAfter.RestartCalls -lt 1)) {
                throw "FAIL (R12 #1 upgrade step 2): cross-process recovery failed restoring exact v1 SCM config/ImagePath/Running state: $($p1ScmAfter | ConvertTo-Json -Compress)"
            }
        } else {
            foreach ($freshF in @($sbP1.Ui, $sbP1.Svc, $sbP1.Mihomo, $sbP1.Uninstall)) {
                if (Test-Path -LiteralPath $freshF) {
                    throw "FAIL (R12 #1 fresh step 2): recovery skipped deleting fresh-install file '$freshF' after rolling_back crash!"
                }
            }
            if ([bool]$p1ScmAfter.Exists -or ([string]$p1ScmAfter.State -ne "Absent") -or ($null -ne $p1ScmAfter.ImagePath) -or ([int]$p1ScmAfter.DeleteCalls -lt 1)) {
                throw "FAIL (R12 #1 fresh step 2): cross-process recovery left lingering SCM registration/ImagePath after fresh crash: $($p1ScmAfter | ConvertTo-Json -Compress)"
            }
        }
        $p1Left = @(Get-R12Leftovers -StateRoot $sbP1.State -AppRoot $sbP1.App)
        if ($p1Left.Count -ne 0) {
            throw "FAIL (R12 #1 $p1Flavor step 2): leftover journal/backup artifacts after recovery: $($p1Left -join ', ')"
        }
        $p1Res3 = Invoke-IsolatedChildScript -ScriptPath $ChildRecoverScript -Arguments @("-BootstrapPath", $ChildBootstrapPath, "-InstallScript", $InstallScript, "-StateDir", $sbP1.State, "-InstallDir", $sbP1.App, "-ScmFile", $sbP1.Scm)
        if ($p1Res3.ExitCode -ne 0) {
            throw "FAIL (R12 #1 $p1Flavor step 3): repeat recovery failed (rc=$($p1Res3.ExitCode))"
        }
        Remove-R12Sandbox -Sb $sbP1
        Write-Output "  PASS (R12 #1 $p1Flavor crash): rolling_back fenced committed/settled before 1st rollback delete; cross-process recovery restored files + SCM consistently"
    }

    foreach ($fcMode in @("fail-nonterminal-write", "fail-nonterminal-readback", "direct-publish-rollback-fail")) {
        $sbFc = New-R12Sandbox -Tag ("P1FailClosed_" + $fcMode.Replace("-", ""))
        $fcRes = Invoke-IsolatedChildScript -ScriptPath $R12P1Script -Arguments @(
            "-BootstrapPath", $ChildBootstrapPath,
            "-InstallScript", $InstallScript,
            "-StateDir", $sbFc.State,
            "-InstallDir", $sbFc.App,
            "-ScmFile", $sbFc.Scm,
            "-StageDir", $sbFc.Stage,
            "-Mode", $fcMode
        )
        $fcNorm = ($fcRes.Output -replace "\s+", " ")
        if ($fcRes.ExitCode -ne 1 -or ($fcNorm -notmatch "DISK_STATE_AT_COMMIT_ACL_FAULT=settled")) {
            throw "FAIL (R12 #1 $fcMode): expected fail-closed abort exit=1 after commit ACL fault (rc=$($fcRes.ExitCode)): $($fcRes.Output)"
        }
        if ($fcMode -eq "direct-publish-rollback-fail") {
            if ($fcNorm -notmatch "DIRECT_ROLLBACK_FAILED") {
                throw "FAIL (R12 #1 $fcMode): expected DIRECT_ROLLBACK_FAILED: $($fcRes.Output)"
            }
        } else {
            if ($fcNorm -notmatch "Rollback aborted \(fail-closed\) before touching files, SCM, or backups") {
                throw "FAIL (R12 #1 $fcMode): expected explicit fail-closed rollback abort diagnostic: $($fcRes.Output)"
            }
        }
        # Must NOT have deleted uninstall-cleanup.ps1, restored any v2 file, deleted any `.bak-*`, or touched SCM during rollback!
        if (-not (Test-Path -LiteralPath $sbFc.Uninstall -PathType Leaf) -or
            ([System.IO.File]::ReadAllText($sbFc.Ui) -notlike "*-v2-ui") -or
            ([System.IO.File]::ReadAllText($sbFc.Svc) -notlike "*-v2-svc") -or
            ([System.IO.File]::ReadAllText($sbFc.Mihomo) -notlike "*-v2-mihomo")) {
            throw "FAIL (R12 #1 $fcMode): rollback modified/deleted target files despite non-terminal persistence failure!"
        }
        $fcBaks = @(@(Get-ChildItem -LiteralPath (Join-Path $sbFc.State "bin") -Filter ".bak-*" -Force) + @(Get-ChildItem -LiteralPath $sbFc.App -Filter ".bak-*" -Force))
        if ($fcBaks.Count -ne 3 -or (-not (Test-Path -LiteralPath $sbFc.Journal -PathType Leaf))) {
            throw "FAIL (R12 #1 $fcMode): rollback deleted backups or journal despite non-terminal persistence failure (baks=$($fcBaks.Count))"
        }
        $fcScm = Get-Content -LiteralPath $sbFc.Scm -Raw | ConvertFrom-Json
        if ([int]$fcScm.StopCalls -ne 1 -or [int]$fcScm.RestartCalls -ne 0 -or [string]$fcScm.ConfigVersion -ne "v2" -or [string]$fcScm.State -ne "Running") {
            throw "FAIL (R12 #1 $fcMode): rollback mutated SCM state despite non-terminal persistence failure: $($fcScm | ConvertTo-Json -Compress)"
        }
        Remove-R12Sandbox -Sb $sbFc
        Write-Output "  PASS (R12 #1 $fcMode): fail-closed abort preserved all target files, backups, and SCM untouched"
    }

    # --- R12 #2 Test A: Crash between WAL pre-write and Copy (no file ID in WAL) + competing identical-SHA256 file ---
    $R12PreCopyCrashScript = Join-Path $ChildScriptsDir "r12-p2-precopy-crash.ps1"
    $r12PreCopyCode = @'
param(
    [Parameter(Mandatory = $true)][string]$BootstrapPath,
    [Parameter(Mandatory = $true)][string]$InstallScript,
    [Parameter(Mandatory = $true)][string]$StateDir,
    [Parameter(Mandatory = $true)][string]$InstallDir,
    [Parameter(Mandatory = $true)][string]$ScmFile,
    [Parameter(Mandatory = $true)][string]$StageDir
)
. $BootstrapPath
. ([scriptblock]::Create((Initialize-InstallChildHelpers -InstallScriptPath $InstallScript)))
'@ + "`r`n" + $r11MockScmCode + "`r`n" + @'
$script:TargetGeo = $geoPath
function Save-InstallBackupJournalAtomic {
    param(
        [Parameter(Mandatory = $true)][string]$JournalPath,
        [ValidateSet("none", "in_progress", "rolling_back", "incomplete", "settled")][string]$RecoveryState = "none"
    )
    Write-InstallBackupJournalPayloadAtomic -JournalPath $JournalPath -Entries @($script:PublishedRollbackLog) -RecoveryState $RecoveryState -MarkOwnedByCurrentRun
    foreach ($entry in @($script:PublishedRollbackLog)) {
        if ($entry.Dest -eq $script:TargetGeo -and ([string]$entry.State).ToLowerInvariant() -eq "prepared" -and $null -eq $entry.StagedVolumeSerial) {
            [Console]::Out.WriteLine("CRASHED_WAL_PREWRITE_BEFORE_COPY")
            [Environment]::Exit(47)
        }
    }
}
Publish-VerifiedFileAtomic -SourcePath (Join-Path $StageDir "svc-v2.exe") -DestinationPath $svcPath -AllowUsersReadExecute
Publish-VerifiedFileAtomic -SourcePath (Join-Path $StageDir "geoip-v2.metadb") -DestinationPath $geoPath
'@
    [System.IO.File]::WriteAllText($R12PreCopyCrashScript, $r12PreCopyCode, (New-Object System.Text.UTF8Encoding($false)))
    Set-ExactProtectedFileAcl -Path $R12PreCopyCrashScript

    $sbPreCopy = New-R12Sandbox -Tag "P2PreCopy"
    $pcRes1 = Invoke-IsolatedChildScript -ScriptPath $R12PreCopyCrashScript -Arguments @(
        "-BootstrapPath", $ChildBootstrapPath,
        "-InstallScript", $InstallScript,
        "-StateDir", $sbPreCopy.State,
        "-InstallDir", $sbPreCopy.App,
        "-ScmFile", $sbPreCopy.Scm,
        "-StageDir", $sbPreCopy.Stage
    )
    if ($pcRes1.ExitCode -ne 47 -or ($pcRes1.Output -notmatch "CRASHED_WAL_PREWRITE_BEFORE_COPY")) {
        throw "FAIL (R12 #2 Scenario A step 1): expected crash exit 47 between WAL pre-write and Copy (rc=$($pcRes1.ExitCode)): $($pcRes1.Output)"
    }
    if (@(Get-ChildItem -LiteralPath (Join-Path $sbPreCopy.State "data") -Filter ".tmp-*" -Force).Count -ne 0) {
        throw "FAIL (R12 #2 Scenario A step 1): unexpected .tmp-* file exists before Copy"
    }
    $pcDoc = Get-Content -LiteralPath $sbPreCopy.Journal -Raw | ConvertFrom-Json
    $pcGeoEntry = @($pcDoc.backups | Where-Object { [string]$_.dest -eq $sbPreCopy.Geo })
    if ($pcGeoEntry.Count -ne 1 -or $null -ne $pcGeoEntry[0].staged_volume_serial -or $null -ne $pcGeoEntry[0].staged_file_index_high -or $null -ne $pcGeoEntry[0].staged_file_index_low) {
        throw "FAIL (R12 #2 Scenario A step 1): pre-Copy WAL must NOT hold file-ID identity evidence!"
    }
    # Competing legitimate writer publishes the EXACT SAME SHA-256 bytes at $sbPreCopy.Geo!
    $geoV2Stage = Join-Path $sbPreCopy.Stage "geoip-v2.metadb"
    $geoV2B64 = Read-R11Bytes -Path $geoV2Stage
    [System.IO.File]::Copy($geoV2Stage, $sbPreCopy.Geo, $true)
    Set-ExactProtectedFileAcl -Path $sbPreCopy.Geo

    foreach ($attempt in 1..2) {
        $pcRes2 = Invoke-IsolatedChildScript -ScriptPath $ChildRecoverScript -Arguments @("-BootstrapPath", $ChildBootstrapPath, "-InstallScript", $InstallScript, "-StateDir", $sbPreCopy.State, "-InstallDir", $sbPreCopy.App)
        $pcOut2 = ($pcRes2.Output -replace "\s+", " ")
        if ($pcRes2.ExitCode -eq 0 -or ($pcOut2 -notmatch "lacks staged_volume_serial/staged_file_index identity evidence.*refusing to delete foreign destination file")) {
            throw "FAIL (R12 #2 Scenario A recovery #$attempt): recovery must refuse deleting same-SHA256 foreign file when WAL lacks file-ID (rc=$($pcRes2.ExitCode)): $($pcRes2.Output)"
        }
        if (-not (Test-Path -LiteralPath $sbPreCopy.Geo -PathType Leaf) -or (Read-R11Bytes -Path $sbPreCopy.Geo) -ne $geoV2B64) {
            throw "FAIL (R12 #2 Scenario A recovery #$attempt): recovery deleted or modified external same-SHA256 destination!"
        }
    }
    Remove-R12Sandbox -Sb $sbPreCopy
    Write-Output "  PASS (R12 #2 Scenario A): pre-Copy crash with identical-SHA256 external file refused deletion (no WAL file-ID) and preserved bytes 100%"

    # --- R12 #2 Test B: Same SHA-256 content but DIFFERENT File ID across cross-process recovery (prepared + applied) and in-process rollback ---
    $R12PostMoveScript = Join-Path $ChildScriptsDir "r12-p2-postmove.ps1"
    $r12PostMoveCode = @'
param(
    [Parameter(Mandatory = $true)][string]$BootstrapPath,
    [Parameter(Mandatory = $true)][string]$InstallScript,
    [Parameter(Mandatory = $true)][string]$StateDir,
    [Parameter(Mandatory = $true)][string]$InstallDir,
    [Parameter(Mandatory = $true)][string]$ScmFile,
    [Parameter(Mandatory = $true)][string]$StageDir,
    [Parameter(Mandatory = $true)][ValidateSet("crash-applied", "inproc-replaced-same-sha", "inproc-readonly-ok", "crash-readonly-ok")][string]$Mode
)
. $BootstrapPath
. ([scriptblock]::Create((Initialize-InstallChildHelpers -InstallScriptPath $InstallScript)))
'@ + "`r`n" + $r11MockScmCode + "`r`n" + @'
$ServiceStopAttempted = $false
$FilesPublished = $false
$ScmReconfigured = $false
try {
    if ($previousScmSnapshot.Exists) {
        $ServiceStopAttempted = $true
        [void](Stop-ExistingServiceAndConfirmExit -Name $ServiceName)
    }
    Recover-InterruptedInstallBackups -StateDirPath $StateDir -InstallDirPath $InstallDir
    $FilesPublished = $true
    Publish-VerifiedFileAtomic -SourcePath (Join-Path $StageDir "svc-v2.exe") -DestinationPath $svcPath -AllowUsersReadExecute
    Publish-VerifiedFileAtomic -SourcePath (Join-Path $StageDir "geoip-v2.metadb") -DestinationPath $geoPath

    if ($Mode -eq "crash-applied") {
        [Console]::Out.WriteLine("CRASHED_AFTER_APPLIED")
        [Environment]::Exit(48)
    }
    if ($Mode -eq "crash-readonly-ok") {
        [System.IO.File]::SetAttributes($geoPath, [System.IO.FileAttributes]::ReadOnly)
        [Console]::Out.WriteLine("CRASHED_AFTER_READONLY_APPLIED")
        [Environment]::Exit(49)
    }
    if ($Mode -eq "inproc-replaced-same-sha") {
        $origId = Get-FileIdentityAndSha256 -Path $geoPath -ComputeSha256
        $extTmp = Join-Path (Split-Path -Parent $geoPath) ("ext-same-sha-" + [Guid]::NewGuid().ToString("N"))
        [System.IO.File]::Copy((Join-Path $StageDir "geoip-v2.metadb"), $extTmp, $true)
        [System.IO.File]::Replace($extTmp, $geoPath, [System.Management.Automation.Language.NullString]::Value, $true)
        Set-ExactProtectedFileAcl -Path $geoPath
        $newId = Get-FileIdentityAndSha256 -Path $geoPath -ComputeSha256
        if ($newId.Sha256Hex -ne $origId.Sha256Hex -or ($newId.VolumeSerialNumber -eq $origId.VolumeSerialNumber -and $newId.FileIndexHigh -eq $origId.FileIndexHigh -and $newId.FileIndexLow -eq $origId.FileIndexLow)) {
            throw "Test setup failed to produce distinct FileIndex with identical SHA-256"
        }
        throw "INJECTED_LATE_ERROR_AFTER_EXT_REPLACE"
    }
    if ($Mode -eq "inproc-readonly-ok") {
        [System.IO.File]::SetAttributes($geoPath, [System.IO.FileAttributes]::ReadOnly)
        throw "INJECTED_LATE_ERROR_AFTER_READONLY"
    }
} catch {
    $txErr = $_
    try {
        Invoke-InstallFailureRollback `
            -InstallError $txErr `
            -SvcName $ServiceName `
            -TargetExePaths @($svcPath, $uiPath) `
            -PreviousScmSnapshot $previousScmSnapshot `
            -ServiceStopAttempted $ServiceStopAttempted `
            -FilesPublished $FilesPublished `
            -ScmReconfigured $ScmReconfigured `
            -RecoveryIncomplete ([bool]$script:RecoveryIncomplete) `
            -BackupJournalPath $script:InstallBackupJournalPath
    } catch {
        [Console]::Out.WriteLine("INSTALL_FAILED: $_")
        [Environment]::Exit(1)
    }
}
'@
    [System.IO.File]::WriteAllText($R12PostMoveScript, $r12PostMoveCode, (New-Object System.Text.UTF8Encoding($false)))
    Set-ExactProtectedFileAcl -Path $R12PostMoveScript

    # Scenario B1a: Cross-process recovery in `prepared` state (crash between Move and applied write) with same SHA-256 but different FileIndex
    $sbB1Prep = New-R12Sandbox -Tag "P2B1Prep"
    $b1p1 = Invoke-IsolatedChildScript -ScriptPath $W3MoveCrashScript -Arguments @(
        "-BootstrapPath", $ChildBootstrapPath,
        "-InstallScript", $InstallScript,
        "-JournalPath", $sbB1Prep.Journal,
        "-SrcSvc", (Join-Path $sbB1Prep.Stage "svc-v2.exe"), "-DstSvc", $sbB1Prep.Svc,
        "-SrcNew", (Join-Path $sbB1Prep.Stage "geoip-v2.metadb"), "-DstNew", $sbB1Prep.Geo
    )
    if ($b1p1.ExitCode -ne 43) { throw "FAIL (R12 #2 B1-prepared step 1): rc=$($b1p1.ExitCode): $($b1p1.Output)" }
    $origB1PrepId = Get-FileIdentityAndSha256 -Path $sbB1Prep.Geo -ComputeSha256
    $b1PrepExt = Join-Path $Sandbox ("b1prep-ext-" + [Guid]::NewGuid().ToString("N"))
    [System.IO.File]::Copy((Join-Path $sbB1Prep.Stage "geoip-v2.metadb"), $b1PrepExt, $true)
    # Create replacement inside same directory first so Move/Replace guarantees a brand-new FileIndex on NTFS.
    $b1PrepSameDirTmp = Join-Path (Join-Path $sbB1Prep.State "data") ("ext-same-" + [Guid]::NewGuid().ToString("N"))
    [System.IO.File]::Move($b1PrepExt, $b1PrepSameDirTmp)
    [System.IO.File]::Replace($b1PrepSameDirTmp, $sbB1Prep.Geo, [System.Management.Automation.Language.NullString]::Value, $true)
    Set-ExactProtectedFileAcl -Path $sbB1Prep.Geo
    $newB1PrepId = Get-FileIdentityAndSha256 -Path $sbB1Prep.Geo -ComputeSha256
    if ($newB1PrepId.Sha256Hex -ne $origB1PrepId.Sha256Hex -or ($newB1PrepId.VolumeSerialNumber -eq $origB1PrepId.VolumeSerialNumber -and $newB1PrepId.FileIndexHigh -eq $origB1PrepId.FileIndexHigh -and $newB1PrepId.FileIndexLow -eq $origB1PrepId.FileIndexLow)) {
        throw "FAIL (R12 #2 B1-prepared setup): expected identical SHA-256 and distinct FileIndex"
    }
    $b1PrepExpectB64 = Read-R11Bytes -Path (Join-Path $sbB1Prep.Stage "geoip-v2.metadb")
    $b1p2 = Invoke-IsolatedChildScript -ScriptPath $ChildRecoverScript -Arguments @("-BootstrapPath", $ChildBootstrapPath, "-InstallScript", $InstallScript, "-StateDir", $sbB1Prep.State, "-InstallDir", $sbB1Prep.App)
    if ($b1p2.ExitCode -eq 0 -or (($b1p2.Output -replace "\s+", " ") -notmatch "volume/file-id mismatch.*refusing to delete foreign destination file")) {
        throw "FAIL (R12 #2 B1-prepared recovery): expected file-ID mismatch refusal (rc=$($b1p2.ExitCode)): $($b1p2.Output)"
    }
    if (-not (Test-Path -LiteralPath $sbB1Prep.Geo -PathType Leaf) -or (Read-R11Bytes -Path $sbB1Prep.Geo) -ne $b1PrepExpectB64) {
        throw "FAIL (R12 #2 B1-prepared recovery): external same-SHA256 file was deleted or modified!"
    }
    Remove-R12Sandbox -Sb $sbB1Prep

    # Scenario B1b: Cross-process recovery in `applied` state with same SHA-256 but different FileIndex
    $sbB1App = New-R12Sandbox -Tag "P2B1App"
    $b1a1 = Invoke-IsolatedChildScript -ScriptPath $R12PostMoveScript -Arguments @(
        "-BootstrapPath", $ChildBootstrapPath, "-InstallScript", $InstallScript,
        "-StateDir", $sbB1App.State, "-InstallDir", $sbB1App.App, "-ScmFile", $sbB1App.Scm, "-StageDir", $sbB1App.Stage,
        "-Mode", "crash-applied"
    )
    if ($b1a1.ExitCode -ne 48 -or ($b1a1.Output -notmatch "CRASHED_AFTER_APPLIED")) { throw "FAIL (R12 #2 B1-applied step 1): rc=$($b1a1.ExitCode): $($b1a1.Output)" }
    $origB1AppId = Get-FileIdentityAndSha256 -Path $sbB1App.Geo -ComputeSha256
    $b1AppTmp = Join-Path (Join-Path $sbB1App.State "data") ("ext-same-" + [Guid]::NewGuid().ToString("N"))
    [System.IO.File]::Copy((Join-Path $sbB1App.Stage "geoip-v2.metadb"), $b1AppTmp, $true)
    [System.IO.File]::Replace($b1AppTmp, $sbB1App.Geo, [System.Management.Automation.Language.NullString]::Value, $true)
    Set-ExactProtectedFileAcl -Path $sbB1App.Geo
    $newB1AppId = Get-FileIdentityAndSha256 -Path $sbB1App.Geo -ComputeSha256
    if ($newB1AppId.Sha256Hex -ne $origB1AppId.Sha256Hex -or ($newB1AppId.VolumeSerialNumber -eq $origB1AppId.VolumeSerialNumber -and $newB1AppId.FileIndexHigh -eq $origB1AppId.FileIndexHigh -and $newB1AppId.FileIndexLow -eq $origB1AppId.FileIndexLow)) {
        throw "FAIL (R12 #2 B1-applied setup): expected identical SHA-256 and distinct FileIndex"
    }
    $b1AppExpectB64 = Read-R11Bytes -Path (Join-Path $sbB1App.Stage "geoip-v2.metadb")
    $b1a2 = Invoke-IsolatedChildScript -ScriptPath $ChildRecoverScript -Arguments @("-BootstrapPath", $ChildBootstrapPath, "-InstallScript", $InstallScript, "-StateDir", $sbB1App.State, "-InstallDir", $sbB1App.App)
    if ($b1a2.ExitCode -eq 0 -or (($b1a2.Output -replace "\s+", " ") -notmatch "volume/file-id mismatch.*refusing to delete foreign destination file")) {
        throw "FAIL (R12 #2 B1-applied recovery): expected file-ID mismatch refusal (rc=$($b1a2.ExitCode)): $($b1a2.Output)"
    }
    if (-not (Test-Path -LiteralPath $sbB1App.Geo -PathType Leaf) -or (Read-R11Bytes -Path $sbB1App.Geo) -ne $b1AppExpectB64) {
        throw "FAIL (R12 #2 B1-applied recovery): external same-SHA256 file was deleted or modified!"
    }
    Remove-R12Sandbox -Sb $sbB1App

    # Scenario B2a: In-process rollback when Move-race destination has IDENTICAL SHA-256 bytes!
    $sbB2Race = New-R11Sandbox -Tag "R12SameShaRace"
    $sameShaB64 = Read-R11Bytes -Path (Join-Path $sbB2Race.Stage "geoip-v2.metadb")
    $b2r1 = Invoke-IsolatedChildScript -ScriptPath $R11RaceScript -Arguments @(
        "-BootstrapPath", $ChildBootstrapPath, "-InstallScript", $InstallScript,
        "-StateDir", $sbB2Race.State, "-InstallDir", $sbB2Race.App, "-ScmFile", $sbB2Race.Scm, "-StageDir", $sbB2Race.Stage,
        "-ForeignB64", $sameShaB64, "-Mode", "rollback"
    )
    if ($b2r1.ExitCode -ne 1 -or (($b2r1.Output -replace "\s+", " ") -notmatch "refusing to delete foreign destination")) {
        throw "FAIL (R12 #2 B2-race): expected refusal on same-SHA256 Move race (rc=$($b2r1.ExitCode)): $($b2r1.Output)"
    }
    if (-not (Test-Path -LiteralPath $sbB2Race.Geo -PathType Leaf) -or (Read-R11Bytes -Path $sbB2Race.Geo) -ne $sameShaB64) {
        throw "FAIL (R12 #2 B2-race): same-SHA256 raced destination was deleted or modified!"
    }
    $b2r2 = Invoke-IsolatedChildScript -ScriptPath $ChildRecoverScript -Arguments @("-BootstrapPath", $ChildBootstrapPath, "-InstallScript", $InstallScript, "-StateDir", $sbB2Race.State, "-InstallDir", $sbB2Race.App)
    if ($b2r2.ExitCode -eq 0 -or -not (Test-Path -LiteralPath $sbB2Race.Geo -PathType Leaf) -or (Read-R11Bytes -Path $sbB2Race.Geo) -ne $sameShaB64) {
        throw "FAIL (R12 #2 B2-race recovery): recovery deleted same-SHA256 raced destination!"
    }
    Remove-R11Sandbox -Sb $sbB2Race

    # Scenario B2b: In-process rollback when post-Move target was externally replaced with IDENTICAL SHA-256 + new FileIndex
    $sbB2Inproc = New-R12Sandbox -Tag "P2B2Inproc"
    $b2iExpectB64 = Read-R11Bytes -Path (Join-Path $sbB2Inproc.Stage "geoip-v2.metadb")
    $b2iRes = Invoke-IsolatedChildScript -ScriptPath $R12PostMoveScript -Arguments @(
        "-BootstrapPath", $ChildBootstrapPath, "-InstallScript", $InstallScript,
        "-StateDir", $sbB2Inproc.State, "-InstallDir", $sbB2Inproc.App, "-ScmFile", $sbB2Inproc.Scm, "-StageDir", $sbB2Inproc.Stage,
        "-Mode", "inproc-replaced-same-sha"
    )
    if ($b2iRes.ExitCode -ne 1 -or (($b2iRes.Output -replace "\s+", " ") -notmatch "volume/file-id mismatch.*refusing to delete foreign destination file")) {
        throw "FAIL (R12 #2 B2-inproc): expected file-ID mismatch refusal during in-process rollback (rc=$($b2iRes.ExitCode)): $($b2iRes.Output)"
    }
    if (-not (Test-Path -LiteralPath $sbB2Inproc.Geo -PathType Leaf) -or (Read-R11Bytes -Path $sbB2Inproc.Geo) -ne $b2iExpectB64) {
        throw "FAIL (R12 #2 B2-inproc): in-process rollback deleted or modified same-SHA256 foreign file!"
    }
    if ([System.IO.File]::ReadAllText($sbB2Inproc.Svc) -ne "r12-P2B2Inproc-v1-svc") {
        throw "FAIL (R12 #2 B2-inproc): service binary was not restored to v1 during in-process rollback!"
    }
    $b2iScm = Get-Content -LiteralPath $sbB2Inproc.Scm -Raw | ConvertFrom-Json
    if ([string]$b2iScm.State -ne "Stopped" -or [int]$b2iScm.RestartCalls -ne 0) {
        throw "FAIL (R12 #2 B2-inproc): service restarted despite unresolved foreign file-ID refusal!"
    }
    Remove-R12Sandbox -Sb $sbB2Inproc
    Write-Output "  PASS (R12 #2 Scenario B): same-SHA256 different-FileIndex preserved across prepared/applied recovery and in-process rollback"

    # --- R12 #2 Test C: Positive single-handle FileDispositionInfo delete (with ReadOnly cleared via FileBasicInfo), zero handle leak, and directory rejection ---
    $sbC1 = New-R12Sandbox -Tag "P2PosInprocRo"
    $c1Res = Invoke-IsolatedChildScript -ScriptPath $R12PostMoveScript -Arguments @(
        "-BootstrapPath", $ChildBootstrapPath, "-InstallScript", $InstallScript,
        "-StateDir", $sbC1.State, "-InstallDir", $sbC1.App, "-ScmFile", $sbC1.Scm, "-StageDir", $sbC1.Stage,
        "-Mode", "inproc-readonly-ok"
    )
    if ($c1Res.ExitCode -ne 1 -or ($c1Res.Output -notmatch "INJECTED_LATE_ERROR_AFTER_READONLY") -or ($c1Res.Output -match "File rollback failures")) {
        throw "FAIL (R12 #2 C1 in-process ReadOnly delete): expected clean rollback rethrowing original error (rc=$($c1Res.ExitCode)): $($c1Res.Output)"
    }
    if (Test-Path -LiteralPath $sbC1.Geo) {
        throw "FAIL (R12 #2 C1): single-handle FileDispositionInfo failed deleting ReadOnly owned file!"
    }
    if ([System.IO.File]::ReadAllText($sbC1.Svc) -ne "r12-P2PosInprocRo-v1-svc") {
        throw "FAIL (R12 #2 C1): svc was not restored to v1!"
    }
    $c1Scm = Get-Content -LiteralPath $sbC1.Scm -Raw | ConvertFrom-Json
    if ([string]$c1Scm.State -ne "Running" -or [int]$c1Scm.RestartCalls -ne 1) {
        throw "FAIL (R12 #2 C1): service did not restart after clean single-handle rollback!"
    }
    $c1Left = @(Get-R12Leftovers -StateRoot $sbC1.State -AppRoot $sbC1.App)
    if ($c1Left.Count -ne 0) {
        throw "FAIL (R12 #2 C1): leftover artifacts: $($c1Left -join ', ')"
    }
    # Immediate recreate at same path proves zero leaked Win32 handle / DELETE_PENDING residue!
    [System.IO.File]::WriteAllText($sbC1.Geo, "recreated-after-delete", [System.Text.Encoding]::ASCII)
    [System.IO.File]::Delete($sbC1.Geo)
    Remove-R12Sandbox -Sb $sbC1

    $sbC2 = New-R12Sandbox -Tag "P2PosRecovRo"
    $c2Crash = Invoke-IsolatedChildScript -ScriptPath $R12PostMoveScript -Arguments @(
        "-BootstrapPath", $ChildBootstrapPath, "-InstallScript", $InstallScript,
        "-StateDir", $sbC2.State, "-InstallDir", $sbC2.App, "-ScmFile", $sbC2.Scm, "-StageDir", $sbC2.Stage,
        "-Mode", "crash-readonly-ok"
    )
    if ($c2Crash.ExitCode -ne 49 -or ($c2Crash.Output -notmatch "CRASHED_AFTER_READONLY_APPLIED")) {
        throw "FAIL (R12 #2 C2 step 1): rc=$($c2Crash.ExitCode): $($c2Crash.Output)"
    }
    $c2Rec = Invoke-IsolatedChildScript -ScriptPath $ChildRecoverScript -Arguments @("-BootstrapPath", $ChildBootstrapPath, "-InstallScript", $InstallScript, "-StateDir", $sbC2.State, "-InstallDir", $sbC2.App)
    if ($c2Rec.ExitCode -ne 0) {
        throw "FAIL (R12 #2 C2 step 2): cross-process ReadOnly single-handle delete failed (rc=$($c2Rec.ExitCode)): $($c2Rec.Output)"
    }
    if (Test-Path -LiteralPath $sbC2.Geo) {
        throw "FAIL (R12 #2 C2): cross-process recovery left ReadOnly owned file behind!"
    }
    if ([System.IO.File]::ReadAllText($sbC2.Svc) -ne "r12-P2PosRecovRo-v1-svc") {
        throw "FAIL (R12 #2 C2): cross-process recovery failed restoring svc to v1!"
    }
    $c2Left = @(Get-R12Leftovers -StateRoot $sbC2.State -AppRoot $sbC2.App)
    if ($c2Left.Count -ne 0) {
        throw "FAIL (R12 #2 C2): leftover artifacts after cross-process recovery: $($c2Left -join ', ')"
    }
    [System.IO.File]::WriteAllText($sbC2.Geo, "recreated-after-recov-delete", [System.Text.Encoding]::ASCII)
    [System.IO.File]::Delete($sbC2.Geo)
    Remove-R12Sandbox -Sb $sbC2

    # Directory & reparse-point junction rejection inside single-handle Remove-VerifiedOwnedNewDestination
    $sbC3 = New-R12Sandbox -Tag "P2DirGuard"
    Ensure-HardenedDirectory -Path $sbC3.Geo -Mode "AdminOnly"
    Assert-ThrowsContaining "R12 #2 C3a: single-handle delete rejects directory target without deleting it" {
        Remove-VerifiedOwnedNewDestination -DestinationPath $sbC3.Geo -StagedSha256 ("a" * 64) -TempPaths @() -StagedVolumeSerial 1 -StagedFileIndexHigh 0 -StagedFileIndexLow 1
    } "refusing directory"
    if (-not (Test-Path -LiteralPath $sbC3.Geo -PathType Container)) {
        throw "FAIL (R12 #2 C3a): directory target was deleted!"
    }
    [System.IO.Directory]::Delete($sbC3.Geo)
    $jTargetDir = Join-Path $Sandbox "r12-junction-target"
    Ensure-HardenedDirectory -Path $jTargetDir -Mode "AdminOnly"
    $jTargetFile = Join-Path $jTargetDir "keep.txt"
    [System.IO.File]::WriteAllText($jTargetFile, "junction-target-must-survive", [System.Text.Encoding]::ASCII)
    & cmd.exe /c "mklink /J `"$($sbC3.Geo)`" `"$jTargetDir`"" | Out-Null
    $mkRc = $LASTEXITCODE
    $global:LASTEXITCODE = 0
    if ($mkRc -ne 0) { throw "FAIL (R12 #2 C3b setup): mklink /J failed with exit $mkRc" }
    Assert-ThrowsContaining "R12 #2 C3b: single-handle delete rejects NTFS junction reparse point without following or deleting target" {
        Remove-VerifiedOwnedNewDestination -DestinationPath $sbC3.Geo -StagedSha256 ("a" * 64) -TempPaths @() -StagedVolumeSerial 1 -StagedFileIndexHigh 0 -StagedFileIndexLow 1
    } "reparse point"
    if (-not (Test-Path -LiteralPath $jTargetFile -PathType Leaf) -or ([System.IO.File]::ReadAllText($jTargetFile) -ne "junction-target-must-survive")) {
        throw "FAIL (R12 #2 C3b): junction target file was deleted or modified!"
    }
    [System.IO.Directory]::Delete($sbC3.Geo)
    Remove-DirectoryTreeNoReparse -DirPath $jTargetDir
    Remove-R12Sandbox -Sb $sbC3
    Write-Output "  PASS (R12 #2 Scenario C): single-handle FileBasicInfo + FileDispositionInfo deletion, 0 handle leaks, and directory/junction safety verified"
    Write-Output "  PASS (R12 #1/#2): All Windows R12 transactional rollback fencing and file-ID single-handle ownership regressions passed"

    Write-Output "== 9. R13: Persistent SCM snapshot, journal deletion gate, idempotent SCM recovery, Stopped-state preservation, and AST checks =="
    # --- R13 Static AST verification ---
    $r13ParseErrors = $null
    $r13Ast = [System.Management.Automation.Language.Parser]::ParseFile($InstallScript, [ref]$null, [ref]$r13ParseErrors)
    if ($r13ParseErrors -and @($r13ParseErrors).Count -gt 0) { throw "FAIL (R13 static): install-service.ps1 parse error: $($r13ParseErrors[0].Message)" }
    $r13Funcs = @{}
    foreach ($fn in $r13Ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] }, $true)) {
        $r13Funcs[$fn.Name] = $fn.Body.Extent.Text
    }
    $r13TopStmts = @($r13Ast.EndBlock.Statements)
    $r13TxStmt = $null
    foreach ($st in $r13TopStmts) {
        if ($st -is [System.Management.Automation.Language.TryStatementAst] -and $st.Body.Extent.Text -match 'sc\.exe start') {
            $r13TxStmt = $st
            break
        }
    }
    if ($null -eq $r13TxStmt) { throw "FAIL (R13 static): install transaction try statement not found" }
    $txText = $r13TxStmt.Body.Extent.Text
    $saveSnapIdx = $txText.IndexOf("Save-InstallScmSnapshotAtomic")
    $pubIdx = $txText.IndexOf("Publish-VerifiedFileAtomic")
    $newSvcIdx = $txText.IndexOf("New-Service")
    $scCfgIdx = $txText.IndexOf("sc.exe config")
    if ($saveSnapIdx -lt 0 -or $saveSnapIdx -gt $pubIdx -or $saveSnapIdx -gt $newSvcIdx -or $saveSnapIdx -gt $scCfgIdx) {
        throw "FAIL (R13 static): Save-InstallScmSnapshotAtomic must run inside install transaction BEFORE Publish-VerifiedFileAtomic/New-Service/sc.exe config"
    }
    $priorIfAst = $null
    foreach ($innerSt in @($r13TxStmt.Body.Statements)) {
        if ($innerSt -is [System.Management.Automation.Language.IfStatementAst] -and $innerSt.Extent.Text -match 'priorJournalCheck\.Exists') {
            $priorIfAst = $innerSt
            break
        }
    }
    if ($null -eq $priorIfAst -or @($priorIfAst.Clauses).Count -lt 1 -or $null -eq $priorIfAst.ElseClause) {
        throw "FAIL (R13 static): missing priorJournalCheck if/else branch in install transaction"
    }
    # R14 P1: Check EVERY stop call (not only the last one) with real AST offsets. In the journal branch, any
    # Stop-ExistingServiceAndConfirmExit / Stop-ExactTargetProcesses that runs before the new transaction's snapshot is
    # persisted MUST sit inside an `if ($priorJournalDisposition -eq "Recover")` clause, so `committed`/`settled`
    # cleanup-only journals never stop the running service before the new snapshot samples WasRunning.
    function Get-R14CommandAsts {
        param([Parameter(Mandatory = $true)]$Root, [Parameter(Mandatory = $true)][string[]]$Names)
        $nameSet = @($Names)
        $pred = {
            param($n)
            ($n -is [System.Management.Automation.Language.CommandAst]) -and ($nameSet -contains [string]$n.GetCommandName())
        }.GetNewClosure()
        return @($Root.FindAll($pred, $true))
    }
    function Test-R14AstGatedBy {
        param([Parameter(Mandatory = $true)]$Node, [Parameter(Mandatory = $true)]$Boundary, [Parameter(Mandatory = $true)][string]$ConditionPattern)
        $prev = $Node
        $cur = $Node.Parent
        while ($null -ne $cur -and -not [object]::ReferenceEquals($cur, $Boundary)) {
            if ($cur -is [System.Management.Automation.Language.IfStatementAst]) {
                foreach ($clause in @($cur.Clauses)) {
                    if ([object]::ReferenceEquals($clause.Item2, $prev) -and ($clause.Item1.Extent.Text -match $ConditionPattern)) {
                        return $true
                    }
                }
            }
            $prev = $cur
            $cur = $cur.Parent
        }
        return $false
    }
    $r14StopNames = @("Stop-ExistingServiceAndConfirmExit", "Stop-ExactTargetProcesses")
    $journalBranchAst = $priorIfAst.Clauses[0].Item2
    $cleanBranchAst = $priorIfAst.ElseClause
    $jbSaves = @(Get-R14CommandAsts -Root $journalBranchAst -Names @("Save-InstallScmSnapshotAtomic"))
    $jbRecovers = @(Get-R14CommandAsts -Root $journalBranchAst -Names @("Recover-InterruptedInstallBackups"))
    $jbSnaps = @(Get-R14CommandAsts -Root $journalBranchAst -Names @("Snapshot-ExistingScmServiceState"))
    $jbGuards = @(Get-R14CommandAsts -Root $journalBranchAst -Names @("Assert-ExistingServiceBoundToRequestedStateDir"))
    $jbStops = @(Get-R14CommandAsts -Root $journalBranchAst -Names $r14StopNames)
    if ($jbSaves.Count -ne 1 -or $jbRecovers.Count -ne 1 -or $jbSnaps.Count -lt 1 -or $jbGuards.Count -lt 1) {
        throw "FAIL (R14 P1 static): journal branch must contain exactly one Recover-InterruptedInstallBackups, one Save-InstallScmSnapshotAtomic, a re-snapshot, and the cross-root guard"
    }
    $jbSaveOff = $jbSaves[0].Extent.StartOffset
    $jbRecOff = $jbRecovers[0].Extent.StartOffset
    if ($jbRecOff -gt $jbSaveOff) {
        throw "FAIL (R13 static): retry branch must persist new Save-InstallScmSnapshotAtomic AFTER Recover-InterruptedInstallBackups"
    }
    if (@($jbSnaps | Where-Object { $_.Extent.StartOffset -gt $jbRecOff -and $_.Extent.StartOffset -lt $jbSaveOff }).Count -lt 1 -or
        @($jbGuards | Where-Object { $_.Extent.StartOffset -gt $jbRecOff -and $_.Extent.StartOffset -lt $jbSaveOff }).Count -lt 1) {
        throw "FAIL (R14 P1 static): journal branch must re-snapshot SCM and re-check the cross-root guard AFTER recovery and BEFORE persisting the new snapshot"
    }
    $jbGatedPreStops = 0
    $jbPostStops = 0
    foreach ($stopCmd in $jbStops) {
        $stopOff = $stopCmd.Extent.StartOffset
        if ($stopOff -gt $jbSaveOff) { $jbPostStops++; continue }
        if ($stopOff -gt $jbRecOff) {
            throw "FAIL (R14 P1 static): '$($stopCmd.GetCommandName())' (offset $stopOff) runs between Recover-InterruptedInstallBackups and the new Save-InstallScmSnapshotAtomic"
        }
        if (-not (Test-R14AstGatedBy -Node $stopCmd -Boundary $journalBranchAst -ConditionPattern '^\$priorJournalDisposition\s+-eq\s+"Recover"$')) {
            throw "FAIL (R14 P1 static): '$($stopCmd.GetCommandName())' (offset $stopOff) runs before recovery/new snapshot WITHOUT the Recover-disposition gate; committed/settled cleanup would stop the running service first"
        }
        $jbGatedPreStops++
    }
    if ($jbGatedPreStops -lt 2 -or $jbPostStops -lt 2) {
        throw "FAIL (R14 P1 static): expected Recover-gated pre-recovery stops ($jbGatedPreStops) and post-snapshot stops ($jbPostStops) of both service and target processes"
    }
    $cbSaves = @(Get-R14CommandAsts -Root $cleanBranchAst -Names @("Save-InstallScmSnapshotAtomic"))
    $cbStops = @(Get-R14CommandAsts -Root $cleanBranchAst -Names $r14StopNames)
    if ($cbSaves.Count -ne 1 -or $cbStops.Count -lt 2 -or @($cbStops | Where-Object { $_.Extent.StartOffset -lt $cbSaves[0].Extent.StartOffset }).Count -ne 0) {
        throw "FAIL (R13 static): clean branch must persist Save-InstallScmSnapshotAtomic BEFORE every Stop-ExistingServiceAndConfirmExit / Stop-ExactTargetProcesses"
    }
    $txDispositionSeen = $false
    foreach ($innerSt in @($r13TxStmt.Body.Statements)) {
        if ([object]::ReferenceEquals($innerSt, $priorIfAst)) { break }
        if (@(Get-R14CommandAsts -Root $innerSt -Names $r14StopNames).Count -ne 0) {
            throw "FAIL (R14 P1 static): install transaction stops the service/processes before classifying the prior journal"
        }
        if (@(Get-R14CommandAsts -Root $innerSt -Names @("Get-InstallJournalRecoveryDisposition")).Count -gt 0) { $txDispositionSeen = $true }
    }
    if (-not $txDispositionSeen) {
        throw "FAIL (R14 P1 static): install transaction must classify the prior journal with Get-InstallJournalRecoveryDisposition BEFORE any stop"
    }
    foreach ($fnKeepSnap in @("Save-InstallBackupJournalAtomic", "Confirm-RollbackJournalNonTerminal", "Save-PublishTerminalState", "Save-InstallScmSnapshotAtomic", "Recover-InterruptedInstallBackups")) {
        if ($r13Funcs[$fnKeepSnap] -notmatch '-ScmSnapshot') {
            throw "FAIL (R13 static): $fnKeepSnap must pass -ScmSnapshot to Write-InstallBackupJournalPayloadAtomic"
        }
    }
    foreach ($fnReadback in @("Save-InstallScmSnapshotAtomic", "Confirm-RollbackJournalNonTerminal", "Save-PublishTerminalState")) {
        if ($r13Funcs[$fnReadback] -notmatch 'Assert-JournalScmSnapshot') {
            throw "FAIL (R13 static): $fnReadback must verify scm_snapshot on read-back"
        }
    }
    $recovBody = $r13Funcs["Recover-InterruptedInstallBackups"]
    $recScmIdx = $recovBody.IndexOf("Invoke-UnifiedScmRecovery")
    $recDelJournalIdx = $recovBody.IndexOf('Remove-Item -LiteralPath $journalPath')
    $recDelBakIdx = $recovBody.IndexOf('Remove-Item -LiteralPath $bak')
    if ($recScmIdx -lt 0 -or $recDelJournalIdx -lt 0 -or $recScmIdx -gt $recDelJournalIdx -or ($recDelBakIdx -ge 0 -and $recScmIdx -gt $recDelBakIdx)) {
        throw "FAIL (R13 static): Recover-InterruptedInstallBackups must finish Invoke-UnifiedScmRecovery BEFORE deleting backups or journal"
    }
    if ($recovBody -notmatch 'RecoveryState "incomplete".*-ScmSnapshot \$journalScmSnapshot' -or $recovBody -notmatch '\$scmRecoveryEntered') {
        throw "FAIL (R13 static): Recover-InterruptedInstallBackups catch must preserve scm_snapshot with recovery_state=incomplete when SCM recovery fails"
    }
    $failRbBody2 = $r13Funcs["Invoke-InstallFailureRollback"]
    if ($failRbBody2 -notmatch '\$fileRollbackFailures\.Count -eq 0.*-not \$isRecoveryIncomplete' -or
        $failRbBody2 -notmatch '\$null -eq \$scmRollbackError.*\$fileRollbackFailures\.Count -eq 0') {
        throw "FAIL (R13 static): Invoke-InstallFailureRollback must gate SCM recovery on complete file rollback and gate Clear-PublishBackups on complete SCM recovery"
    }

    $uninstErrors = $null
    $uninstAst = [System.Management.Automation.Language.Parser]::ParseFile($UninstallScript, [ref]$null, [ref]$uninstErrors)
    if ($uninstErrors -and @($uninstErrors).Count -gt 0) { throw "FAIL (R13 static): uninstall-cleanup.ps1 parse error: $($uninstErrors[0].Message)" }
    $uninstFuncs = @{}
    foreach ($fn in $uninstAst.FindAll({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] }, $true)) {
        $uninstFuncs[$fn.Name] = $fn.Body.Extent.Text
    }
    if (-not $uninstFuncs.ContainsKey("ConvertTo-ValidJournalScmSnapshot") -or $uninstFuncs["Get-TrustedRecordedBackupEntries"] -notmatch 'ConvertTo-ValidJournalScmSnapshot') {
        throw "FAIL (R13 static): uninstall-cleanup.ps1 Get-TrustedRecordedBackupEntries must validate scm_snapshot via ConvertTo-ValidJournalScmSnapshot"
    }
    Write-Output "  PASS (R13 static): pre-SCM snapshot persistence, full-path passthrough, recovery gate, and uninstall validator verified in AST"

    # --- R13 #1: Direct Save-InstallScmSnapshotAtomic readback & real Restore-PreviousScmServiceState Exists=$false 1060 idempotency ---
    $sbDirect = New-R12Sandbox -Tag "R13Direct"
    $directJournal = $sbDirect.Journal
    $script:PublishedRollbackLog = [System.Collections.ArrayList]::new()
    $script:InstallScmSnapshot = $null
    $script:CurrentRunModifiedBackupJournal = $false
    $script:PublishTerminalStatePersisted = $null
    $directSnapTrue = @{
        Exists            = $true
        ServiceName       = $ServiceName
        WasRunning        = $true
        ImagePath         = $sbDirect.V1ImagePath
        StartValue        = 2
        StartType         = "auto"
        ObjectName        = "LocalSystem"
        DisplayName       = $sbDirect.V1DisplayName
        HasDescription    = $true
        Description       = $sbDirect.V1Description
        FailureActionsB64 = $sbDirect.V1FailureActionsB64
        FailureFlag       = $sbDirect.V1FailureFlag
        Sddl              = $null
    }
    Save-InstallScmSnapshotAtomic -JournalPath $directJournal -ScmSnapshot $directSnapTrue -RecoveryState "in_progress"
    $directRaw = Get-Content -LiteralPath $directJournal -Raw
    $directRead = Get-TrustedRecordedBackupEntries -RootDir $sbDirect.State -InstallDirPath $sbDirect.App
    if (-not $directRead.Valid -or -not $directRead.Exists -or $null -eq $directRead.ScmSnapshot -or (-not $directRead.ScmSnapshot.Exists) -or ($directRead.ScmSnapshot.BinaryPathName -ne $sbDirect.V1ImagePath)) {
        $directDoc = $directRaw | ConvertFrom-Json
        $directSnapTest = ConvertTo-ValidJournalScmSnapshot -ScmSnapshotRaw $directDoc.scm_snapshot
        throw "FAIL (R13 #1 direct): Save-InstallScmSnapshotAtomic did not persist and read back valid scm_snapshot. Valid=$($directRead.Valid) Exists=$($directRead.Exists) Rec=$($directRead.RecoveryState) SnapNull=$($null -eq $directRead.ScmSnapshot) DirectSnapNull=$($null -eq $directSnapTest) ExpectedImg=$($sbDirect.V1ImagePath) Raw=$directRaw"
    }
    $script:PublishedRollbackLog = [System.Collections.ArrayList]::new()
    $script:InstallScmSnapshot = $null
    $script:CurrentRunModifiedBackupJournal = $false
    $script:PublishTerminalStatePersisted = $null
    Remove-Item -LiteralPath $directJournal -Force
    $nonExistentTestSvc = "ClaudeGuardNonExistentTestSvc_" + [Guid]::NewGuid().ToString("N").Substring(0, 8)
    Restore-PreviousScmServiceState -Name $nonExistentTestSvc -Snapshot @{ Exists = $false; ServiceName = $nonExistentTestSvc }
    if ($global:LASTEXITCODE -ne 0) {
        throw "FAIL (R13 #1 direct): real Restore-PreviousScmServiceState Exists=false on 1060 leaked LASTEXITCODE=$global:LASTEXITCODE"
    }
    Remove-R12Sandbox -Sb $sbDirect

    # --- R13 #2: Synchronized scm_snapshot validation negatives across BOTH install-service.ps1 and uninstall-cleanup.ps1 ---
    $R13UninstProbeScript = Join-Path $ChildScriptsDir "r13-uninstall-journal-check.ps1"
    $r13UninstCode = @'
param(
    [Parameter(Mandatory = $true)][string]$BootstrapPath,
    [Parameter(Mandatory = $true)][string]$UninstallScript,
    [Parameter(Mandatory = $true)][string]$StateDir,
    [Parameter(Mandatory = $true)][string]$InstallDir
)
. $BootstrapPath
$uParseErrs = $null
$uAst = [System.Management.Automation.Language.Parser]::ParseFile($UninstallScript, [ref]$null, [ref]$uParseErrs)
if ($uParseErrs -and @($uParseErrs).Count -gt 0) { throw "Failed parsing ${UninstallScript}: $($uParseErrs[0].Message)" }
$uByName = @{}
foreach ($d in $uAst.FindAll({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] }, $true)) {
    $uByName[$d.Name] = $d.Extent.Text
}
$uNames = @(
    "Test-IsReparsePoint",
    "Assert-PathDaclSafe",
    "Get-WindowsServiceExecutablePath",
    "Test-IsBakGuidName",
    "Test-IsPublishTempGuidName",
    "ConvertTo-OptionalUInt32",
    "ConvertTo-ScmStartTypeFromValue",
    "ConvertTo-ScmStartValueFromType",
    "Get-SnapshotPropOrKey",
    "ConvertTo-NormalizedScmSnapshot",
    "ConvertTo-ValidJournalScmSnapshot",
    "Get-TrustedRecordedBackupEntries"
)
$uChunks = New-Object System.Collections.Generic.List[string]
foreach ($un in $uNames) {
    if (-not $uByName.ContainsKey($un)) { throw "Missing function '$un' in '$UninstallScript'" }
    $uChunks.Add($uByName[$un])
}
. ([scriptblock]::Create(($uChunks -join "`r`n")))
$res = Get-TrustedRecordedBackupEntries -RootDir $StateDir -InstallDirPath $InstallDir -AllowAnyClaudeGuardInstallDir
[Console]::Out.WriteLine("UNINST_VALID=$($res.Valid) REC=$($res.RecoveryState)")
if ($res.Valid) { [Environment]::Exit(0) } else { [Environment]::Exit(2) }
'@
    [System.IO.File]::WriteAllText($R13UninstProbeScript, $r13UninstCode, (New-Object System.Text.UTF8Encoding($false)))
    Set-ExactProtectedFileAcl -Path $R13UninstProbeScript

    $sbVal = New-R12Sandbox -Tag "R13ValNeg"
    $validSvcExeEsc = $sbVal.Svc.Replace('\', '\\')
    $badScmPayloads = @(
        @{ Name = "string scm_snapshot"; Json = '{"v":1,"recovery_state":"in_progress","scm_snapshot":"invalid","backups":[]}' },
        @{ Name = "unknown scm_snapshot key"; Json = '{"v":1,"recovery_state":"in_progress","scm_snapshot":{"existed":false,"service_name":"ClaudeGuardService","was_running":false,"has_description":false,"extra_key":1},"backups":[]}' },
        @{ Name = "existed=true empty binary_path_name"; Json = '{"v":1,"recovery_state":"in_progress","scm_snapshot":{"existed":true,"service_name":"ClaudeGuardService","was_running":true,"binary_path_name":"","start_type":"auto","object_name":"LocalSystem","display_name":"Claude Guard","has_description":false,"description":null},"backups":[]}' },
        @{ Name = "existed=true traversal in binary_path_name"; Json = '{"v":1,"recovery_state":"in_progress","scm_snapshot":{"existed":true,"service_name":"ClaudeGuardService","was_running":true,"binary_path_name":"\"C:\\ProgramData\\..\\ClaudeGuard\\bin\\claude-guard-service.exe\"","start_type":"auto","object_name":"LocalSystem","display_name":"Claude Guard","has_description":false,"description":null},"backups":[]}' },
        @{ Name = "existed=true UNC binary_path_name"; Json = '{"v":1,"recovery_state":"in_progress","scm_snapshot":{"existed":true,"service_name":"ClaudeGuardService","was_running":true,"binary_path_name":"\\\\attacker\\share\\svc.exe","start_type":"auto","object_name":"LocalSystem","display_name":"Claude Guard","has_description":false,"description":null},"backups":[]}' },
        @{ Name = "existed=true invalid start_type"; Json = ('{"v":1,"recovery_state":"in_progress","scm_snapshot":{"existed":true,"service_name":"ClaudeGuardService","was_running":true,"binary_path_name":"\"' + $validSvcExeEsc + '\"","start_type":"bogus","object_name":"LocalSystem","display_name":"Claude Guard","has_description":false,"description":null},"backups":[]}') },
        @{ Name = "existed=true mismatched start_value"; Json = ('{"v":1,"recovery_state":"in_progress","scm_snapshot":{"existed":true,"service_name":"ClaudeGuardService","was_running":true,"binary_path_name":"\"' + $validSvcExeEsc + '\"","start_type":"auto","start_value":3,"object_name":"LocalSystem","display_name":"Claude Guard","has_description":false,"description":null},"backups":[]}') },
        @{ Name = "existed=true whitespace-padded failure_actions_b64"; Json = ('{"v":1,"recovery_state":"in_progress","scm_snapshot":{"existed":true,"service_name":"ClaudeGuardService","was_running":true,"binary_path_name":"\"' + $validSvcExeEsc + '\"","start_type":"auto","object_name":"LocalSystem","display_name":"Claude Guard","has_description":false,"description":null,"failure_actions_b64":" AQIDBA=="},"backups":[]}') },
        @{ Name = "existed=false forged was_running=true"; Json = '{"v":1,"recovery_state":"in_progress","scm_snapshot":{"existed":false,"service_name":"ClaudeGuardService","was_running":true,"binary_path_name":null,"start_type":null,"object_name":null,"display_name":null,"has_description":false,"description":null},"backups":[]}' },
        @{ Name = "existed=false forged binary_path_name"; Json = ('{"v":1,"recovery_state":"in_progress","scm_snapshot":{"existed":false,"service_name":"ClaudeGuardService","was_running":false,"binary_path_name":"\"' + $validSvcExeEsc + '\"","start_type":null,"object_name":null,"display_name":null,"has_description":false,"description":null},"backups":[]}') },
        @{ Name = "wrong service_name"; Json = '{"v":1,"recovery_state":"in_progress","scm_snapshot":{"existed":false,"service_name":"WinDefend","was_running":false,"has_description":false},"backups":[]}' }
    )
    foreach ($neg in $badScmPayloads) {
        [System.IO.File]::WriteAllText($sbVal.Journal, ($neg.Json + "`n"), (New-Object System.Text.UTF8Encoding($false)))
        Set-ExactProtectedFileAcl -Path $sbVal.Journal
        $instRes = Get-TrustedRecordedBackupEntries -RootDir $sbVal.State -InstallDirPath $sbVal.App
        if ($instRes.Valid) {
            throw "FAIL (R13 #2 install validator): accepted invalid scm_snapshot case '$($neg.Name)'!"
        }
        Assert-ThrowsContaining "R13 #2 Recover-InterruptedInstallBackups rejects '$($neg.Name)'" {
            Recover-InterruptedInstallBackups -StateDirPath $sbVal.State -InstallDirPath $sbVal.App
        } "unreadable or untrusted install backup journal"
        $uninstCheck = Invoke-IsolatedChildScript -ScriptPath $R13UninstProbeScript -Arguments @(
            "-BootstrapPath", $ChildBootstrapPath,
            "-UninstallScript", $UninstallScript,
            "-StateDir", $sbVal.State,
            "-InstallDir", $sbVal.App
        )
        if ($uninstCheck.ExitCode -ne 2 -or ($uninstCheck.Output -notmatch "UNINST_VALID=False")) {
            throw "FAIL (R13 #2 uninstall validator): accepted invalid scm_snapshot case '$($neg.Name)': $($uninstCheck.Output)"
        }
    }
    foreach ($pos in @(
        @{ Name = "valid existed=false"; Json = '{"v":1,"recovery_state":"in_progress","scm_snapshot":{"existed":false,"service_name":"ClaudeGuardService","was_running":false,"binary_path_name":null,"start_type":null,"start_value":null,"object_name":null,"display_name":null,"has_description":false,"description":null,"failure_actions_b64":null,"failure_flag":null,"sddl":null},"backups":[]}' },
        @{ Name = "valid existed=true"; Json = ('{"v":1,"recovery_state":"in_progress","scm_snapshot":{"existed":true,"service_name":"ClaudeGuardService","was_running":false,"binary_path_name":"\"' + $validSvcExeEsc + '\" --service","start_type":"demand","start_value":3,"object_name":"LocalSystem","display_name":"Claude Guard","has_description":false,"description":null,"failure_actions_b64":null,"failure_flag":0,"sddl":null},"backups":[]}') }
    )) {
        [System.IO.File]::WriteAllText($sbVal.Journal, ($pos.Json + "`n"), (New-Object System.Text.UTF8Encoding($false)))
        Set-ExactProtectedFileAcl -Path $sbVal.Journal
        $instPos = Get-TrustedRecordedBackupEntries -RootDir $sbVal.State -InstallDirPath $sbVal.App
        if (-not $instPos.Valid -or $null -eq $instPos.ScmSnapshot) {
            throw "FAIL (R13 #2 install validator): rejected valid scm_snapshot case '$($pos.Name)'!"
        }
        $uninstPos = Invoke-IsolatedChildScript -ScriptPath $R13UninstProbeScript -Arguments @(
            "-BootstrapPath", $ChildBootstrapPath,
            "-UninstallScript", $UninstallScript,
            "-StateDir", $sbVal.State,
            "-InstallDir", $sbVal.App
        )
        if ($uninstPos.ExitCode -ne 0 -or ($uninstPos.Output -notmatch "UNINST_VALID=True")) {
            throw "FAIL (R13 #2 uninstall validator): rejected valid scm_snapshot case '$($pos.Name)': $($uninstPos.Output)"
        }
    }
    Remove-R12Sandbox -Sb $sbVal
    Write-Output "  PASS (R13 #1 & #2): Direct snapshot roundtrip, real 1060 idempotency, and synchronized invalid scm_snapshot fail-closed checks passed"

    # --- R13 #3: SCM recovery failure / crash retains journal + scm_snapshot and converges idempotently across retries (fresh + upgrade) ---
    # 3A: Fresh install interrupted -> fail-scm-delete preserves journal -> crash-after-scm-before-journal-delete preserves journal -> clean retry converges & removes journal -> 3rd retry is no-op
    $sbR13Fresh = New-R12Sandbox -Tag "R13FreshRetry" -Fresh
    $rf1 = Invoke-IsolatedChildScript -ScriptPath $R12P1Script -Arguments @(
        "-BootstrapPath", $ChildBootstrapPath, "-InstallScript", $InstallScript,
        "-StateDir", $sbR13Fresh.State, "-InstallDir", $sbR13Fresh.App, "-ScmFile", $sbR13Fresh.Scm, "-StageDir", $sbR13Fresh.Stage,
        "-Mode", "crash-after-first-delete"
    )
    if ($rf1.ExitCode -ne 46) { throw "FAIL (R13 #3A step 1): expected exit 46 (rc=$($rf1.ExitCode)): $($rf1.Output)" }

    $rf2 = Invoke-IsolatedChildScript -ScriptPath $ChildRecoverScript -Arguments @(
        "-BootstrapPath", $ChildBootstrapPath, "-InstallScript", $InstallScript,
        "-StateDir", $sbR13Fresh.State, "-InstallDir", $sbR13Fresh.App, "-ScmFile", $sbR13Fresh.Scm,
        "-FaultMode", "fail-scm-delete"
    )
    if ($rf2.ExitCode -eq 0 -or (($rf2.Output -replace "\s+", " ") -notmatch "INJECTED_RECOVERY_SCM_DELETE_FAULT")) {
        throw "FAIL (R13 #3A step 2): expected fail-scm-delete non-zero failure (rc=$($rf2.ExitCode)): $($rf2.Output)"
    }
    foreach ($freshF in @($sbR13Fresh.Ui, $sbR13Fresh.Svc, $sbR13Fresh.Mihomo, $sbR13Fresh.Uninstall)) {
        if (Test-Path -LiteralPath $freshF) { throw "FAIL (R13 #3A step 2): fresh file '$freshF' was not deleted before SCM delete fault!" }
    }
    if (-not (Test-Path -LiteralPath $sbR13Fresh.Journal -PathType Leaf)) {
        throw "FAIL (R13 #3A step 2): transaction journal MUST remain on disk when SCM delete fails!"
    }
    $rf2Doc = Get-Content -LiteralPath $sbR13Fresh.Journal -Raw | ConvertFrom-Json
    if ([string]$rf2Doc.recovery_state -ne "incomplete" -or
        @($rf2Doc.backups | Where-Object { [string]$_.state -ne "rolled_back" }).Count -ne 0 -or
        $null -eq $rf2Doc.scm_snapshot -or [bool]$rf2Doc.scm_snapshot.existed) {
        throw "FAIL (R13 #3A step 2): expected incomplete journal with rolled_back entries and intact existed=false scm_snapshot: $($rf2Doc | ConvertTo-Json -Compress -Depth 6)"
    }
    if (-not (Test-WindowsKnownSupportTreeEntries -RootDir $sbR13Fresh.State)) {
        throw "FAIL (R13 #3A step 2): state dir with incomplete recovery journal failed known support tree validation!"
    }

    $rf3 = Invoke-IsolatedChildScript -ScriptPath $ChildRecoverScript -Arguments @(
        "-BootstrapPath", $ChildBootstrapPath, "-InstallScript", $InstallScript,
        "-StateDir", $sbR13Fresh.State, "-InstallDir", $sbR13Fresh.App, "-ScmFile", $sbR13Fresh.Scm,
        "-FaultMode", "crash-after-scm-before-journal-delete"
    )
    if ($rf3.ExitCode -ne 52 -or ($rf3.Output -notmatch "CRASHED_BEFORE_JOURNAL_DELETE_FRESH")) {
        throw "FAIL (R13 #3A step 3): expected crash exit 52 before journal delete (rc=$($rf3.ExitCode)): $($rf3.Output)"
    }
    $rf3Scm = Get-Content -LiteralPath $sbR13Fresh.Scm -Raw | ConvertFrom-Json
    if ([bool]$rf3Scm.Exists -or ([string]$rf3Scm.State -ne "Absent") -or (-not (Test-Path -LiteralPath $sbR13Fresh.Journal -PathType Leaf))) {
        throw "FAIL (R13 #3A step 3): expected SCM deleted and journal still present until post-SCM cleanup!"
    }

    $rf4 = Invoke-IsolatedChildScript -ScriptPath $ChildRecoverScript -Arguments @(
        "-BootstrapPath", $ChildBootstrapPath, "-InstallScript", $InstallScript,
        "-StateDir", $sbR13Fresh.State, "-InstallDir", $sbR13Fresh.App, "-ScmFile", $sbR13Fresh.Scm
    )
    if ($rf4.ExitCode -ne 0) { throw "FAIL (R13 #3A step 4): clean retry after fresh SCM delete failed (rc=$($rf4.ExitCode)): $($rf4.Output)" }
    $rf4Scm = Get-Content -LiteralPath $sbR13Fresh.Scm -Raw | ConvertFrom-Json
    if ([bool]$rf4Scm.Exists -or ($null -ne $rf4Scm.ImagePath) -or (@(Get-R12Leftovers -StateRoot $sbR13Fresh.State -AppRoot $sbR13Fresh.App).Count -ne 0)) {
        throw "FAIL (R13 #3A step 4): fresh recovery retry left SCM registration or journal leftovers!"
    }
    $rf5 = Invoke-IsolatedChildScript -ScriptPath $ChildRecoverScript -Arguments @(
        "-BootstrapPath", $ChildBootstrapPath, "-InstallScript", $InstallScript,
        "-StateDir", $sbR13Fresh.State, "-InstallDir", $sbR13Fresh.App, "-ScmFile", $sbR13Fresh.Scm
    )
    if ($rf5.ExitCode -ne 0) { throw "FAIL (R13 #3A step 5): 3rd idempotent no-op recovery failed (rc=$($rf5.ExitCode))" }
    Remove-R12Sandbox -Sb $sbR13Fresh
    Write-Output "  PASS (R13 #3A fresh retry): SCM delete fault/crash preserved journal+scm_snapshot; retries converged to Absent and removed journal"

    # 3B: Upgrade interrupted -> fail-scm-config -> fail-scm-start -> crash-after-scm-before-journal-delete -> clean retry (no bounce) -> 3rd no-op
    $sbR13Upg = New-R12Sandbox -Tag "R13UpgRetry"
    $ru1 = Invoke-IsolatedChildScript -ScriptPath $R12P1Script -Arguments @(
        "-BootstrapPath", $ChildBootstrapPath, "-InstallScript", $InstallScript,
        "-StateDir", $sbR13Upg.State, "-InstallDir", $sbR13Upg.App, "-ScmFile", $sbR13Upg.Scm, "-StageDir", $sbR13Upg.Stage,
        "-Mode", "crash-after-scm-reconfig"
    )
    if ($ru1.ExitCode -ne 50 -or ($ru1.Output -notmatch "CRASHED_AFTER_SCM_RECONFIG")) {
        throw "FAIL (R13 #3B step 1): expected crash exit 50 after v2 SCM reconfig (rc=$($ru1.ExitCode)): $($ru1.Output)"
    }

    $ru2 = Invoke-IsolatedChildScript -ScriptPath $ChildRecoverScript -Arguments @(
        "-BootstrapPath", $ChildBootstrapPath, "-InstallScript", $InstallScript,
        "-StateDir", $sbR13Upg.State, "-InstallDir", $sbR13Upg.App, "-ScmFile", $sbR13Upg.Scm,
        "-FaultMode", "fail-scm-config"
    )
    if ($ru2.ExitCode -eq 0 -or (($ru2.Output -replace "\s+", " ") -notmatch "INJECTED_RECOVERY_SCM_CONFIG_FAULT")) {
        throw "FAIL (R13 #3B step 2): expected fail-scm-config error (rc=$($ru2.ExitCode)): $($ru2.Output)"
    }
    if (([System.IO.File]::ReadAllText($sbR13Upg.Svc) -ne "r12-R13UpgRetry-v1-svc") -or
        ([System.IO.File]::ReadAllText($sbR13Upg.Ui) -ne "r12-R13UpgRetry-v1-ui") -or
        (Test-Path -LiteralPath $sbR13Upg.Uninstall) -or
        (-not (Test-Path -LiteralPath $sbR13Upg.Journal -PathType Leaf))) {
        throw "FAIL (R13 #3B step 2): files must be v1 and journal MUST remain on disk after SCM config fault!"
    }
    $ru2Doc = Get-Content -LiteralPath $sbR13Upg.Journal -Raw | ConvertFrom-Json
    if ([string]$ru2Doc.recovery_state -ne "incomplete" -or
        @($ru2Doc.backups | Where-Object { [string]$_.state -ne "rolled_back" }).Count -ne 0 -or
        ([string]$ru2Doc.scm_snapshot.binary_path_name -ne $sbR13Upg.V1ImagePath)) {
        throw "FAIL (R13 #3B step 2): journal must preserve incomplete + rolled_back + full v1 scm_snapshot!"
    }
    $ru2Baks = @(@(Get-ChildItem -LiteralPath (Join-Path $sbR13Upg.State "bin") -Filter ".bak-*" -Force) + @(Get-ChildItem -LiteralPath $sbR13Upg.App -Filter ".bak-*" -Force))
    if ($ru2Baks.Count -ne 3 -or (-not (Test-WindowsKnownSupportTreeEntries -RootDir $sbR13Upg.State))) {
        throw "FAIL (R13 #3B step 2): backups/journal must stay preserved and valid in support tree until SCM recovery succeeds!"
    }

    $ru3 = Invoke-IsolatedChildScript -ScriptPath $ChildRecoverScript -Arguments @(
        "-BootstrapPath", $ChildBootstrapPath, "-InstallScript", $InstallScript,
        "-StateDir", $sbR13Upg.State, "-InstallDir", $sbR13Upg.App, "-ScmFile", $sbR13Upg.Scm,
        "-FaultMode", "fail-scm-start"
    )
    if ($ru3.ExitCode -eq 0 -or (($ru3.Output -replace "\s+", " ") -notmatch "INJECTED_RECOVERY_SCM_START_FAULT")) {
        throw "FAIL (R13 #3B step 3): expected fail-scm-start error (rc=$($ru3.ExitCode)): $($ru3.Output)"
    }
    $ru3Scm = Get-Content -LiteralPath $sbR13Upg.Scm -Raw | ConvertFrom-Json
    if (([string]$ru3Scm.ImagePath -ne $sbR13Upg.V1ImagePath) -or ([string]$ru3Scm.State -ne "Stopped") -or (-not (Test-Path -LiteralPath $sbR13Upg.Journal -PathType Leaf))) {
        throw "FAIL (R13 #3B step 3): expected v1 config restored, State=Stopped, and journal STILL retained on start fault!"
    }

    $ru4 = Invoke-IsolatedChildScript -ScriptPath $ChildRecoverScript -Arguments @(
        "-BootstrapPath", $ChildBootstrapPath, "-InstallScript", $InstallScript,
        "-StateDir", $sbR13Upg.State, "-InstallDir", $sbR13Upg.App, "-ScmFile", $sbR13Upg.Scm,
        "-FaultMode", "crash-after-scm-before-journal-delete"
    )
    if ($ru4.ExitCode -ne 53 -or ($ru4.Output -notmatch "CRASHED_AFTER_SCM_CONVERGED_BEFORE_JOURNAL_DELETE")) {
        throw "FAIL (R13 #3B step 4): expected crash exit 53 after SCM convergence before journal delete (rc=$($ru4.ExitCode)): $($ru4.Output)"
    }
    $ru4Scm = Get-Content -LiteralPath $sbR13Upg.Scm -Raw | ConvertFrom-Json
    if (([string]$ru4Scm.State -ne "Running") -or ([int]$ru4Scm.RestartCalls -ne 1) -or (-not (Test-Path -LiteralPath $sbR13Upg.Journal -PathType Leaf))) {
        throw "FAIL (R13 #3B step 4): expected service Running (RestartCalls=1) and journal still retained prior to cleanup!"
    }

    $ru5 = Invoke-IsolatedChildScript -ScriptPath $ChildRecoverScript -Arguments @(
        "-BootstrapPath", $ChildBootstrapPath, "-InstallScript", $InstallScript,
        "-StateDir", $sbR13Upg.State, "-InstallDir", $sbR13Upg.App, "-ScmFile", $sbR13Upg.Scm
    )
    if ($ru5.ExitCode -ne 0) { throw "FAIL (R13 #3B step 5): clean retry failed (rc=$($ru5.ExitCode)): $($ru5.Output)" }
    $ru5Scm = Get-Content -LiteralPath $sbR13Upg.Scm -Raw | ConvertFrom-Json
    if (([string]$ru5Scm.ImagePath -ne $sbR13Upg.V1ImagePath) -or
        ([string]$ru5Scm.State -ne "Running") -or
        ([int]$ru5Scm.RestartCalls -ne 1) -or
        (@(Get-R12Leftovers -StateRoot $sbR13Upg.State -AppRoot $sbR13Upg.App).Count -ne 0)) {
        throw "FAIL (R13 #3B step 5): retry after already-converged SCM should converge cleanly without bounce and clean journal/backups: $($ru5Scm | ConvertTo-Json -Compress)"
    }

    $ru6 = Invoke-IsolatedChildScript -ScriptPath $ChildRecoverScript -Arguments @(
        "-BootstrapPath", $ChildBootstrapPath, "-InstallScript", $InstallScript,
        "-StateDir", $sbR13Upg.State, "-InstallDir", $sbR13Upg.App, "-ScmFile", $sbR13Upg.Scm
    )
    if ($ru6.ExitCode -ne 0) { throw "FAIL (R13 #3B step 6): 3rd idempotent no-op recovery failed (rc=$($ru6.ExitCode))" }
    $ru6Scm = Get-Content -LiteralPath $sbR13Upg.Scm -Raw | ConvertFrom-Json
    if (([string]$ru6Scm.State -ne "Running") -or ([int]$ru6Scm.RestartCalls -ne 1) -or ([string]$ru6Scm.ImagePath -ne $sbR13Upg.V1ImagePath)) {
        throw "FAIL (R13 #3B step 6): pure no-op retry mutated SCM or service!"
    }
    Remove-R12Sandbox -Sb $sbR13Upg
    Write-Output "  PASS (R13 #3B upgrade retry): config/start faults and pre-delete crashes preserved journal; retries converged idempotently to v1+Running"

    # --- R13 #4: Upgrade where pre-upgrade service was Stopped (was_running=$false, start_type=demand) MUST NOT be started on recovery ---
    $sbStopped = New-R12Sandbox -Tag "R13StoppedUpg" -InitialWasRunning $false -InitialStartType "demand" -InitialDescription "Claude Guard v1 stopped service"
    $rs1 = Invoke-IsolatedChildScript -ScriptPath $R12P1Script -Arguments @(
        "-BootstrapPath", $ChildBootstrapPath, "-InstallScript", $InstallScript,
        "-StateDir", $sbStopped.State, "-InstallDir", $sbStopped.App, "-ScmFile", $sbStopped.Scm, "-StageDir", $sbStopped.Stage,
        "-Mode", "crash-after-scm-reconfig"
    )
    if ($rs1.ExitCode -ne 50) { throw "FAIL (R13 #4 step 1): expected crash exit 50 (rc=$($rs1.ExitCode)): $($rs1.Output)" }
    $rs1Doc = Get-Content -LiteralPath $sbStopped.Journal -Raw | ConvertFrom-Json
    if ([bool]$rs1Doc.scm_snapshot.was_running -or ([string]$rs1Doc.scm_snapshot.start_type -ne "demand")) {
        throw "FAIL (R13 #4 step 1): scm_snapshot did not record was_running=false and start_type=demand!"
    }
    $rs1ScmPre = Get-Content -LiteralPath $sbStopped.Scm -Raw | ConvertFrom-Json
    if ([string]$rs1ScmPre.State -ne "Running" -or ([string]$rs1ScmPre.StartType -ne "auto")) {
        throw "FAIL (R13 #4 step 1): expected dirty v2 SCM state Running/auto before recovery!"
    }

    $rs2 = Invoke-IsolatedChildScript -ScriptPath $ChildRecoverScript -Arguments @(
        "-BootstrapPath", $ChildBootstrapPath, "-InstallScript", $InstallScript,
        "-StateDir", $sbStopped.State, "-InstallDir", $sbStopped.App, "-ScmFile", $sbStopped.Scm
    )
    if ($rs2.ExitCode -ne 0) { throw "FAIL (R13 #4 step 2): stopped-service recovery failed (rc=$($rs2.ExitCode)): $($rs2.Output)" }
    if (([System.IO.File]::ReadAllText($sbStopped.Svc) -ne "r12-R13StoppedUpg-v1-svc") -or
        ([System.IO.File]::ReadAllText($sbStopped.Ui) -ne "r12-R13StoppedUpg-v1-ui") -or
        (Test-Path -LiteralPath $sbStopped.Uninstall)) {
        throw "FAIL (R13 #4 step 2): files not restored to v1!"
    }
    $rs2Scm = Get-Content -LiteralPath $sbStopped.Scm -Raw | ConvertFrom-Json
    if (([string]$rs2Scm.ImagePath -ne $sbStopped.V1ImagePath) -or
        ([string]$rs2Scm.StartType -ne "demand") -or
        ([string]$rs2Scm.Description -ne "Claude Guard v1 stopped service") -or
        ([string]$rs2Scm.State -ne "Stopped") -or
        ([int]$rs2Scm.RestartCalls -ne 0) -or
        (@(Get-R12Leftovers -StateRoot $sbStopped.State -AppRoot $sbStopped.App).Count -ne 0)) {
        throw "FAIL (R13 #4 step 2): stopped-service recovery started service or failed restoring v1 demand config: $($rs2Scm | ConvertTo-Json -Compress)"
    }
    $rs3 = Invoke-IsolatedChildScript -ScriptPath $ChildRecoverScript -Arguments @(
        "-BootstrapPath", $ChildBootstrapPath, "-InstallScript", $InstallScript,
        "-StateDir", $sbStopped.State, "-InstallDir", $sbStopped.App, "-ScmFile", $sbStopped.Scm
    )
    if ($rs3.ExitCode -ne 0) { throw "FAIL (R13 #4 step 3): repeat stopped-service recovery failed (rc=$($rs3.ExitCode))" }
    $rs3Scm = Get-Content -LiteralPath $sbStopped.Scm -Raw | ConvertFrom-Json
    if ([string]$rs3Scm.State -ne "Stopped" -or [int]$rs3Scm.RestartCalls -ne 0) {
        throw "FAIL (R13 #4 step 3): repeat recovery started originally stopped service!"
    }
    Remove-R12Sandbox -Sb $sbStopped
    Write-Output "  PASS (R13 #4): Upgrade with was_running=false restored v1 ImagePath + demand config and stayed Stopped (0 restarts)"

    Write-Output "== 10. R14: committed/settled cleanup never pre-stops, cross-root -StateDir fail-closed guard, UTF-8 journal/snapshot reads, and AST checks =="
    # --- R14 static AST verification (P1 gating inside recovery, P2 guard placement, P3 explicit UTF-8 everywhere) ---
    $r14ParseErrors = $null
    $r14Ast = [System.Management.Automation.Language.Parser]::ParseFile($InstallScript, [ref]$null, [ref]$r14ParseErrors)
    if ($r14ParseErrors -and @($r14ParseErrors).Count -gt 0) { throw "FAIL (R14 static): install-service.ps1 parse error: $($r14ParseErrors[0].Message)" }
    $r14FuncAsts = @{}
    foreach ($fn in $r14Ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] }, $true)) {
        $r14FuncAsts[$fn.Name] = $fn
    }
    foreach ($r14Req in @("Get-InstallJournalRecoveryDisposition", "ConvertTo-CanonicalServiceExecutablePath", "Assert-ExistingServiceBoundToRequestedStateDir", "Recover-InterruptedInstallBackups")) {
        if (-not $r14FuncAsts.ContainsKey($r14Req)) { throw "FAIL (R14 static): install-service.ps1 is missing function '$r14Req'" }
    }
    $r14RecFn = $r14FuncAsts["Recover-InterruptedInstallBackups"]
    if (@(Get-R14CommandAsts -Root $r14RecFn -Names @("Get-InstallJournalRecoveryDisposition")).Count -lt 1) {
        throw "FAIL (R14 P1 static): Recover-InterruptedInstallBackups must classify the journal with the shared Get-InstallJournalRecoveryDisposition"
    }
    $r14RecMutations = @(Get-R14CommandAsts -Root $r14RecFn -Names @("Stop-ExistingServiceAndConfirmExit", "Invoke-UnifiedScmRecovery"))
    $r14RecSettledWrites = @(@(Get-R14CommandAsts -Root $r14RecFn -Names @("Write-InstallBackupJournalPayloadAtomic")) | Where-Object { $_.Extent.Text -match '-RecoveryState\s+"settled"' })
    if ($r14RecMutations.Count -lt 2 -or $r14RecSettledWrites.Count -lt 1) {
        throw "FAIL (R14 P1 static): expected service stop + Invoke-UnifiedScmRecovery + settled write inside Recover-InterruptedInstallBackups"
    }
    foreach ($r14Gated in @($r14RecMutations + $r14RecSettledWrites)) {
        if (-not (Test-R14AstGatedBy -Node $r14Gated -Boundary $r14RecFn -ConditionPattern '^\(.+\)\s+-and\s+\(-not\s+\$journalCleanupOnly\)$|^\(-not\s+\$journalCleanupOnly\)\s+-and\s+\(.+\)(?:\s+-and\s+\$hasPending)?$|^\$hasAnyBak\s+-and\s+\(-not\s+\$journalCleanupOnly\)$')) {
            throw "FAIL (R14 P1 static): '$($r14Gated.GetCommandName())' at install-service.ps1:$($r14Gated.Extent.StartLineNumber) must be gated by (-not `$journalCleanupOnly) so committed/settled cleanup never stops the service or touches SCM"
        }
    }

    $r14Top = @($r14Ast.EndBlock.Statements)
    $r14SnapIdx = -1
    $r14GuardIdx = -1
    $r14TxIdx = -1
    for ($ti = 0; $ti -lt $r14Top.Count; $ti++) {
        $tst = $r14Top[$ti]
        if ($tst -is [System.Management.Automation.Language.FunctionDefinitionAst]) { continue }
        if ($r14SnapIdx -lt 0 -and $tst.Extent.Text -match '^\$previousScmSnapshot\s*=\s*Snapshot-ExistingScmServiceState') { $r14SnapIdx = $ti }
        if ($r14GuardIdx -lt 0 -and ($tst -isnot [System.Management.Automation.Language.TryStatementAst]) -and @(Get-R14CommandAsts -Root $tst -Names @("Assert-ExistingServiceBoundToRequestedStateDir")).Count -gt 0) { $r14GuardIdx = $ti }
        if ($r14TxIdx -lt 0 -and ($tst -is [System.Management.Automation.Language.TryStatementAst]) -and $tst.Body.Extent.Text -match 'sc\.exe start') { $r14TxIdx = $ti }
    }
    if (-not ($r14SnapIdx -ge 0 -and $r14SnapIdx -lt $r14GuardIdx -and $r14GuardIdx -lt $r14TxIdx)) {
        throw "FAIL (R14 P2 static): cross-root guard must run at top level after the read-only SCM snapshot and BEFORE the install transaction (snap=$r14SnapIdx guard=$r14GuardIdx tx=$r14TxIdx)"
    }
    $r14MutatingNames = @("Stop-ExistingServiceAndConfirmExit", "Stop-ExactTargetProcesses", "Ensure-HardenedDirectory", "Write-ProductRootMarkerAtomic",
        "Publish-VerifiedFileAtomic", "Save-InstallScmSnapshotAtomic", "Save-InstallBackupJournalAtomic", "Write-InstallBackupJournalPayloadAtomic",
        "Recover-InterruptedInstallBackups", "Invoke-InstallFailureRollback", "Clear-PublishBackups", "New-Service", "Set-ItemProperty", "Remove-ItemProperty",
        "Remove-Item", "New-Item", "Copy-Item", "Move-Item", "Set-Acl", "Set-Content", "sc.exe")
    for ($ti = 0; $ti -lt $r14GuardIdx; $ti++) {
        $tst = $r14Top[$ti]
        if ($tst -is [System.Management.Automation.Language.FunctionDefinitionAst]) { continue }
        $r14Bad = @(Get-R14CommandAsts -Root $tst -Names $r14MutatingNames)
        if ($r14Bad.Count -gt 0) {
            throw "FAIL (R14 P2 static): '$($r14Bad[0].GetCommandName())' at install-service.ps1:$($r14Bad[0].Extent.StartLineNumber) mutates state BEFORE the cross-root -StateDir guard"
        }
    }

    function Test-R14CommandHasUtf8Encoding {
        param([Parameter(Mandatory = $true)]$Cmd)
        $els = @($Cmd.CommandElements)
        for ($ei = 0; $ei -lt $els.Count; $ei++) {
            $el = $els[$ei]
            if ($el -is [System.Management.Automation.Language.CommandParameterAst] -and $el.ParameterName -ieq "Encoding") {
                $encArg = $el.Argument
                if ($null -eq $encArg -and ($ei + 1) -lt $els.Count) { $encArg = $els[$ei + 1] }
                if ($null -ne $encArg -and ($encArg -is [System.Management.Automation.Language.StringConstantExpressionAst]) -and ([string]$encArg.Value -ieq "UTF8")) {
                    return $true
                }
            }
        }
        return $false
    }
    $r14ReadNames = @("Get-Content", "gc", "cat", "type")
    # Self-test: the checker must reject an encoding-less read and accept an explicit -Encoding UTF8 read.
    $r14ProbeBad = @(Get-R14CommandAsts -Root ([System.Management.Automation.Language.Parser]::ParseInput('Get-Content -LiteralPath $p -Raw | ConvertFrom-Json', [ref]$null, [ref]$null)) -Names $r14ReadNames)
    $r14ProbeGood = @(Get-R14CommandAsts -Root ([System.Management.Automation.Language.Parser]::ParseInput('Get-Content -LiteralPath $p -Raw -Encoding UTF8 | ConvertFrom-Json', [ref]$null, [ref]$null)) -Names $r14ReadNames)
    if ($r14ProbeBad.Count -ne 1 -or (Test-R14CommandHasUtf8Encoding -Cmd $r14ProbeBad[0]) -or $r14ProbeGood.Count -ne 1 -or -not (Test-R14CommandHasUtf8Encoding -Cmd $r14ProbeGood[0])) {
        throw "FAIL (R14 P3 static): -Encoding UTF8 AST checker self-test failed"
    }
    $r14JournalReaders = @("Get-TrustedRecordedBackupEntries", "Assert-JournalScmSnapshotReadback", "Confirm-RollbackJournalNonTerminal", "Save-PublishTerminalState")
    foreach ($r14Script in @(@{ Path = $InstallScript; MinReads = 4 }, @{ Path = $UninstallScript; MinReads = 1 })) {
        $r14SErr = $null
        $r14SAst = [System.Management.Automation.Language.Parser]::ParseFile($r14Script.Path, [ref]$null, [ref]$r14SErr)
        if ($r14SErr -and @($r14SErr).Count -gt 0) { throw "FAIL (R14 P3 static): parse error in $($r14Script.Path): $($r14SErr[0].Message)" }
        $r14Leaf = Split-Path -Leaf $r14Script.Path
        $r14ReadCount = 0
        foreach ($r14Io in @(Get-R14CommandAsts -Root $r14SAst -Names $r14ReadNames)) {
            $parent = $r14Io.Parent
            while ($null -ne $parent -and $parent -isnot [System.Management.Automation.Language.FunctionDefinitionAst]) {
                $parent = $parent.Parent
            }
            $knownReader = ($null -ne $parent -and $parent.Name -in $r14JournalReaders)
            if (-not $knownReader -and $r14Io.Extent.Text -notmatch 'install-backups\.json|\$[\w:]*journal\w*') { continue }
            $r14ReadCount++
            if (-not (Test-R14CommandHasUtf8Encoding -Cmd $r14Io)) {
                throw "FAIL (R14 P3 static): '$($r14Io.GetCommandName())' at ${r14Leaf}:$($r14Io.Extent.StartLineNumber) lacks explicit -Encoding UTF8 (PowerShell 5.1 would fall back to the ANSI code page)"
            }
        }
        if ($r14ReadCount -lt $r14Script.MinReads) {
            throw "FAIL (R14 P3 static): expected at least $($r14Script.MinReads) Get-Content journal/JSON reads in $r14Leaf, found $r14ReadCount (checker would be vacuous)"
        }
    }
    Write-Output "  PASS (R14 static): every stop is Recover-gated or after the new snapshot, recovery never stops/recovers SCM for cleanup-only journals, cross-root guard precedes all mutations, and all journal readers use explicit UTF-8"

    # R15 static: no registry provider property reads (including implicit reads of all values) in the installer.
    $r15ProviderReads = @(Get-R14CommandAsts -Root $r13Ast -Names @("Get-ItemProperty", "Get-ItemPropertyValue", "gp", "gpv", "Microsoft.PowerShell.Management\Get-ItemProperty", "Microsoft.PowerShell.Management\Get-ItemPropertyValue"))
    $r15ImageReads = @($r13Ast.FindAll({
        param($n)
        $n -is [System.Management.Automation.Language.InvokeMemberExpressionAst] -and $n.Member.Value -eq "GetValue" -and
            @($n.Arguments).Count -gt 0 -and $n.Arguments[0].Extent.Text -eq '"ImagePath"'
    }, $true))
    if ($r15ProviderReads.Count -ne 0 -or $r15ImageReads.Count -ne 1 -or @($r15ImageReads[0].Arguments).Count -ne 3 -or
        $r15ImageReads[0].Arguments[2].Extent.Text -cne '[Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames') {
        throw "FAIL (R15 static): the sole RegistryKey.GetValue ImagePath read must explicitly use DoNotExpandEnvironmentNames without registry provider property reads"
    }
    Write-Output "  PASS (R15 static): installer ImagePath RegistryKey.GetValue uses DoNotExpandEnvironmentNames and no registry provider property reads"

    $r16GuardName = "Assert-ExistingServiceBoundToRequestedStateDir"
    $r16GuardAst = $r14FuncAsts[$r16GuardName]
    $r16RestoreAst = $r14FuncAsts["Restore-PreviousScmServiceState"]
    $r16UnifiedAst = $r14FuncAsts["Invoke-UnifiedScmRecovery"]
    $r16RestoreGuards = @(Get-R14CommandAsts -Root $r16RestoreAst -Names @($r16GuardName))
    $r16Restarts = @(Get-R14CommandAsts -Root $r16RestoreAst -Names @("Restart-ServiceAndConfirmRunning"))
    if ($r14GuardIdx -lt 0 -or $r16RestoreGuards.Count -ne 1 -or $r16Restarts.Count -ne 1 -or
        $r16RestoreGuards[0].Extent.StartOffset -ge $r16Restarts[0].Extent.StartOffset -or
        @(Get-R14CommandAsts -Root $r16UnifiedAst -Names @("Restore-PreviousScmServiceState")).Count -ne 1) {
        throw "FAIL (R16 static): install and restored SCM must use the same service executable guard before stop/restart"
    }
    $r16SegmentChecks = @($r16GuardAst.FindAll({
        param($n)
        $n -is [System.Management.Automation.Language.InvokeMemberExpressionAst] -and $n.Member.Value -eq "Equals" -and
            @($n.Arguments).Count -eq 3 -and $n.Arguments[2].Extent.Text -ceq '[System.StringComparison]::Ordinal' -and
            (($n.Arguments[0].Extent.Text -ceq '$binSegment' -and $n.Arguments[1].Extent.Text -ceq '"bin"') -or
             ($n.Arguments[0].Extent.Text -ceq '$exeSegment' -and $n.Arguments[1].Extent.Text -ceq '"claude-guard-service.exe"'))
    }, $true))
    $r16FoldedRecoveryChecks = @($r16RestoreAst.FindAll({
        param($n)
        $n -is [System.Management.Automation.Language.InvokeMemberExpressionAst] -and
            $n.Extent.Text -match 'OrdinalIgnoreCase' -and $n.Extent.Text -match 'Exe|Img|ImagePath'
    }, $true))
    if ($r16SegmentChecks.Count -ne 2 -or $r16FoldedRecoveryChecks.Count -ne 0) {
        throw "FAIL (R16 static): both fixed relative segments require Ordinal equality and recovery must have no independent case-insensitive executable path match"
    }
    Write-Output "  PASS (R16 static): pre-stop install and post-restore SCM share the executable guard, with Ordinal equality for both fixed segments"

    # --- R14 shared child: drives the REAL install entry statements (from `$StateDir = Assert-ProductDirectoryIdentity ...` through
    #     `exit 0`, extracted verbatim from install-service.ps1's AST) with mocked SCM/process boundaries and real file/journal I/O. ---
    $R14EntryScript = Join-Path $ChildScriptsDir "r14-real-install-entry.ps1"
    $r14EntryCode = @'
param(
    [Parameter(Mandatory = $true)][string]$BootstrapPath,
    [Parameter(Mandatory = $true)][string]$InstallScript,
    [Parameter(Mandatory = $true)][string]$StateDir,
    [Parameter(Mandatory = $true)][string]$InstallDir,
    [Parameter(Mandatory = $true)][string]$ScmFile,
    [Parameter(Mandatory = $true)][string]$StageDir,
    [Parameter(Mandatory = $true)][ValidateSet("none", "fail-second-publish", "crash-after-last-publish", "fail-start", "recover-only")][string]$FaultMode,
    [string]$RegistrySubKey = "",
    [string]$EnvironmentRoot = "",
    [ValidateSet("native", "different", "missing")][string]$IdentityMode = "native",
    [switch]$SkipSupportTreeCheck
)
. $BootstrapPath
. ([scriptblock]::Create((Initialize-InstallChildHelpers -InstallScriptPath $InstallScript)))

$script:MockScmPath = $ScmFile
$script:R14FaultMode = $FaultMode
$script:R14WatchDirs = @((Join-Path $StateDir "bin"), $InstallDir)
$script:R14JournalPath = Join-Path (Join-Path $StateDir "data") "install-backups.json"
function Read-MockScm { return (Get-Content -LiteralPath $script:MockScmPath -Raw -Encoding UTF8 | ConvertFrom-Json) }
function Write-MockScm {
    param($Obj)
    [System.IO.File]::WriteAllText($script:MockScmPath, (($Obj | ConvertTo-Json -Compress -Depth 6) + "`n"), (New-Object System.Text.UTF8Encoding($false)))
}
if ($SkipSupportTreeCheck) {
    # Isolate the SCM gate from the earlier product-tree rejection for the native collision fixtures.
    function Test-WindowsKnownSupportTreeEntries { param([string]$RootDir) return $true }
    [Console]::Out.WriteLine("R16_SUPPORT_TREE_CHECK_BYPASSED_FOR_SCM_GATE_TEST")
}
$useProductionRestore = $FaultMode -in @("fail-start", "recover-only")
$initialImagePath = [string](Read-MockScm).ImagePath
$script:R16RegistryReads = 0
if ($useProductionRestore) {
    function Get-ScmRegistryConfiguration {
        param([string]$Name)
        if ($Name -cne $ServiceName) { throw "R14_UNEXPECTED_REAL_SCM_CALL: registry read for '$Name'" }
        $s = Read-MockScm
        $script:R16RegistryReads++
        [Console]::Out.WriteLine("R16_SCM_REGISTRY_READ=$script:R16RegistryReads")
        return @{
            ImagePath = [string]$s.ImagePath
            ImagePathValueKind = [Microsoft.Win32.RegistryValueKind]::String
            Start = ConvertTo-ScmStartValueFromType -StartType ([string]$s.StartType)
            ObjectName = [string]$s.ObjectName
            Description = $s.Description
            FailureActions = [Convert]::FromBase64String([string]$s.FailureActionsB64)
            FailureActionsOnNonCrashFailures = $s.FailureFlag
        }
    }
}
$script:R15NativeDirectoryIdentity = ${function:Get-DirectoryIdentity}
$script:R15RequestedRoot = [System.IO.Path]::GetFullPath($StateDir).TrimEnd('\', '/')
function Get-DirectoryIdentity {
    param([Parameter(Mandatory = $true)][string]$DirPath)
    if ($DirPath -ceq $script:R15RequestedRoot -and $IdentityMode -eq "missing") {
        throw "R15_INJECTED_REQUESTED_DIRECTORY_NOT_FOUND"
    }
    $identity = & $script:R15NativeDirectoryIdentity -DirPath $DirPath
    if ($DirPath -ceq $script:R15RequestedRoot -and $IdentityMode -eq "different") {
        $identity.FileIndexLow = $identity.FileIndexLow -bxor [uint32]1
    }
    [Console]::Out.WriteLine("R15_DIRECTORY_IDENTITY=$($identity.VolumeSerialNumber):$($identity.FileIndexHigh):$($identity.FileIndexLow)")
    return $identity
}

if ($RegistrySubKey) {
    $script:R15ProductionSnapshot = ${function:Snapshot-ExistingScmServiceState}
    $script:R15ProductionRegistryRead = ${function:Get-ScmRegistryConfiguration}
    function Get-ScmRegistryConfiguration {
        param([string]$Name)
        return (& $script:R15ProductionRegistryRead -Name $Name -RegistryRoot ([Microsoft.Win32.Registry]::CurrentUser) -SubKeyPath $RegistrySubKey)
    }
    if ($EnvironmentRoot) {
        $env:CG_TEST_ROOT = $EnvironmentRoot
        $providerPath = (Get-ItemProperty -LiteralPath "HKCU:\$RegistrySubKey" -Name "ImagePath").ImagePath
        $expectedExpanded = (Read-MockScm).ImagePath.Replace('%CG_TEST_ROOT%', $EnvironmentRoot)
        if ($providerPath -cne $expectedExpanded -or $providerPath -ceq (Read-MockScm).ImagePath) {
            throw "FAIL (R15 child): provider did not expand the fixture ImagePath to the requested root"
        }
        [Console]::Out.WriteLine("R15_PROVIDER_EXPANDED_TO_REQUESTED_ROOT")
    }
    $rawProps = Get-ScmRegistryConfiguration -Name $ServiceName
    if ($null -ne $rawProps.ImagePath) {
        if ($rawProps.ImagePath -cne (Read-MockScm).ImagePath -or $rawProps.ImagePathValueKind -ne [Microsoft.Win32.RegistryValueKind]::ExpandString) {
            throw "FAIL (R15 child): registry path or kind did not match the raw REG_EXPAND_SZ fixture"
        }
        [Console]::Out.WriteLine("R15_REGISTRY_RAW_EXPANDSTRING_MATCHED")
    }
    function Assert-ScmServiceNotMarkedForDeletion {
        param([string]$Name)
        if ($Name -cne $ServiceName) { throw "R14_UNEXPECTED_REAL_SCM_CALL: SCM query for '$Name'" }
        return $true
    }
}
function Get-R14DiskTag {
    $jTag = "absent"
    $wrTag = "none"
    if (Test-Path -LiteralPath $script:R14JournalPath -PathType Leaf) {
        $j = Get-Content -LiteralPath $script:R14JournalPath -Raw -Encoding UTF8 | ConvertFrom-Json
        $jTag = [string]$j.recovery_state
        if ($null -ne $j.PSObject.Properties['scm_snapshot'] -and $null -ne $j.scm_snapshot) {
            $wrTag = [string]([bool]$j.scm_snapshot.was_running)
        }
    }
    $bakCount = 0
    foreach ($d in @($script:R14WatchDirs)) {
        if (Test-Path -LiteralPath $d -PathType Container) {
            $bakCount += @(Get-ChildItem -LiteralPath $d -Filter ".bak-*" -Force -File).Count
        }
    }
    return "journal=$jTag;was_running=$wrTag;baks=$bakCount"
}
function Stop-ExistingServiceAndConfirmExit {
    param([Parameter(Mandatory = $true)][string]$Name)
    $tag = Get-R14DiskTag
    $s = Read-MockScm
    if (-not [bool]$s.Exists) { return $false }
    $s.StopEvents = @(@(@($s.StopEvents) | Where-Object { $null -ne $_ }) + @("svc=$([string]$s.State);$tag"))
    if ([string]$s.State -ne "Stopped") {
        $s.State = "Stopped"
        $s.StopCalls = [int]$s.StopCalls + 1
    }
    Write-MockScm -Obj $s
    return $true
}
function Stop-ExactTargetProcesses {
    param([string[]]$TargetExePaths)
    $s = Read-MockScm
    $s.ProcessStopEvents = @(@($s.ProcessStopEvents) + @(Get-R14DiskTag))
    Write-MockScm -Obj $s
}
function Restart-ServiceAndConfirmRunning {
    param([Parameter(Mandatory = $true)][string]$Name)
    $s = Read-MockScm
    if (-not [bool]$s.Exists) { throw "Cannot restart missing service '$Name'" }
    if ([string]$s.State -ne "Running") {
        $s.State = "Running"
        $s.RestartCalls = [int]$s.RestartCalls + 1
        Write-MockScm -Obj $s
    }
}
$productionRestore = ${function:Restore-PreviousScmServiceState}
function Restore-PreviousScmServiceState {
    param([Parameter(Mandatory = $true)][string]$Name, [Parameter(Mandatory = $true)]$Snapshot, [switch]$AllowRestartPrevious)
    if ($useProductionRestore) {
        & $productionRestore @PSBoundParameters
        return
    }
    $normSnap = ConvertTo-NormalizedScmSnapshot -Snapshot $Snapshot -DefaultServiceName $Name
    $s = Read-MockScm
    $s.RestoreCalls = [int]$s.RestoreCalls + 1
    if ($normSnap.Exists) {
        $s.Exists = $true
        $s.ImagePath = $normSnap.ImagePath
        $s.StartType = $normSnap.StartType
        $s.ObjectName = $normSnap.ObjectName
        $s.DisplayName = $normSnap.DisplayName
        $s.HasDescription = [bool]$normSnap.HasDescription
        $s.Description = $normSnap.Description
        $s.ConfigVersion = "v1"
    }
    Write-MockScm -Obj $s
    if ($AllowRestartPrevious -and $normSnap.Exists -and $normSnap.WasRunning) {
        Restart-ServiceAndConfirmRunning -Name $Name
    }
}
function Snapshot-ExistingScmServiceState {
    param([Parameter(Mandatory = $true)][string]$Name)
    $s = Read-MockScm
    $s.SnapshotCalls = [int]$s.SnapshotCalls + 1
    Write-MockScm -Obj $s
    if ($RegistrySubKey) { return (& $script:R15ProductionSnapshot -Name $Name) }
    if (-not [bool]$s.Exists) {
        return @{ Exists = $false; ServiceName = $Name; WasRunning = $false; ImagePath = $null; BinaryPathName = $null; StartValue = $null; StartType = $null; ObjectName = $null; DisplayName = $null; HasDescription = $false; Description = $null; FailureActions = $null; FailureActionsB64 = $null; FailureFlag = $null; Sddl = $null }
    }
    [byte[]]$faBytes = $null
    $faB64 = $null
    if (-not [string]::IsNullOrWhiteSpace([string]$s.FailureActionsB64)) {
        $faB64 = [string]$s.FailureActionsB64
        $faBytes = [Convert]::FromBase64String($faB64)
    }
    $ffVal = if ($null -ne $s.FailureFlag) { [int]$s.FailureFlag } else { $null }
    $descVal = if ([bool]$s.HasDescription) { [string]$s.Description } else { $null }
    return @{
        Exists            = $true
        ServiceName       = $Name
        WasRunning        = ([string]$s.State -eq "Running")
        ImagePath         = [string]$s.ImagePath
        BinaryPathName    = [string]$s.ImagePath
        StartValue        = (ConvertTo-ScmStartValueFromType -StartType ([string]$s.StartType))
        StartType         = [string]$s.StartType
        ObjectName        = [string]$s.ObjectName
        DisplayName       = [string]$s.DisplayName
        HasDescription    = [bool]$s.HasDescription
        Description       = $descVal
        FailureActions    = $faBytes
        FailureActionsB64 = $faB64
        FailureFlag       = $ffVal
        Sddl              = $null
    }
}
function New-Service { throw "R14_UNEXPECTED_REAL_SCM_CALL: New-Service" }
function Set-ItemProperty {
    param([string]$LiteralPath, [string]$Name, $Value, [string]$ErrorAction)
    if (($FaultMode -ne "none" -and -not $useProductionRestore) -or $LiteralPath -ne "HKLM:\SYSTEM\CurrentControlSet\Services\$ServiceName") {
        throw "R14_UNEXPECTED_REAL_SCM_CALL: Set-ItemProperty"
    }
    $s = Read-MockScm
    switch ($Name) {
        "ImagePath" {
            $s.ImagePath = [string]$Value
            if ($FaultMode -eq "fail-start" -and $Value -ceq $initialImagePath) { $s.ConfigVersion = "v1" }
        }
        "FailureActions" { $s.FailureActionsB64 = [Convert]::ToBase64String($Value) }
        "FailureActionsOnNonCrashFailures" { $s.FailureFlag = [int]$Value }
        default { throw "R14_UNEXPECTED_REAL_SCM_CALL: Set-ItemProperty $Name" }
    }
    Write-MockScm -Obj $s
}
function sc.exe {
    param([string]$Operation, [string]$Name)
    if ($RegistrySubKey -and $Operation -eq "qc" -and $Name -ceq $ServiceName) {
        [Console]::Out.WriteLine("R15_SCM_QC_FALLBACK_USED")
        $global:LASTEXITCODE = 0
        return "        BINARY_PATH_NAME   : $((Read-MockScm).ImagePath)"
    }
    if (($FaultMode -ne "none" -and -not $useProductionRestore) -or $Name -ne $ServiceName) {
        throw "R14_UNEXPECTED_REAL_SCM_CALL: sc.exe $Operation"
    }
    $s = Read-MockScm
    switch ($Operation) {
        "qc" {
            $global:LASTEXITCODE = if ($s.Exists) { 0 } else { 1060 }
            return
        }
        "config" {
            $s.ConfigVersion = "v2"
            $s.ConfigCalls++
            if ($useProductionRestore) { $s.DisplayName = [string]$args[5] }
        }
        "description" { $s.Description = [string]$args[0] }
        "failure" {}
        "failureflag" { $s.FailureFlag = [int]$args[0] }
        "start" {
            if ($FaultMode -eq "fail-start") {
                [Console]::Out.WriteLine("INJECTED_R16_START_FAILURE")
                $global:LASTEXITCODE = 5
                return
            }
            $s.State = "Running"
            $s.StartCalls++
        }
        default { throw "R14_UNEXPECTED_REAL_SCM_CALL: sc.exe $Operation" }
    }
    Write-MockScm -Obj $s
    $global:LASTEXITCODE = 0
}
function Get-CimInstance {
    param([string]$ClassName, [string]$Filter, [string]$ErrorAction)
    if (($FaultMode -ne "none" -and -not $RegistrySubKey -and -not $useProductionRestore) -or $ClassName -ne "Win32_Service" -or $Filter -ne "Name='$ServiceName'") {
        throw "R14_UNEXPECTED_REAL_SCM_CALL: Get-CimInstance"
    }
    return (Read-MockScm)
}

if ($FaultMode -eq "recover-only") {
    try {
        Recover-InterruptedInstallBackups -StateDirPath $StateDir -InstallDirPath $InstallDir
        [Console]::Out.WriteLine("R16_CROSS_PROCESS_RECOVERY_COMPLETED")
        [Environment]::Exit(0)
    } catch {
        [Console]::Out.WriteLine("R16_CROSS_PROCESS_RECOVERY_FAILED: " + $_.Exception.Message)
        [Environment]::Exit(1)
    }
}

$script:R14OrigPublish = ${function:Publish-VerifiedFileAtomic}
$script:R14PublishCount = 0
function Publish-VerifiedFileAtomic {
    param(
        [Parameter(Mandatory = $true)][string]$SourcePath,
        [Parameter(Mandatory = $true)][string]$DestinationPath,
        [string]$BackupJournalPath = "",
        [switch]$AllowUsersReadExecute
    )
    $script:R14PublishCount++
    & $script:R14OrigPublish @PSBoundParameters
    if ($script:R14FaultMode -eq "fail-second-publish" -and $script:R14PublishCount -eq 2) {
        throw "INJECTED_R14_SECOND_PUBLISH_FAULT"
    }
    if ($script:R14FaultMode -eq "crash-after-last-publish" -and $script:R14PublishCount -eq 7) {
        $s = Read-MockScm
        $s.ConfigVersion = "v2"
        $s.ImagePath = [string]$s.R14V2ImagePath
        $s.DisplayName = "Claude Guard Service"
        $s.HasDescription = $true
        $s.Description = "R14 v2 ascii description"
        $s.StartType = "auto"
        $s.State = "Running"
        $s.StartCalls = [int]$s.StartCalls + 1
        Write-MockScm -Obj $s
        [Console]::Out.WriteLine("R14_CRASHED_AFTER_LAST_PUBLISH")
        [Environment]::Exit(47)
    }
}

$DisplayName = "Claude Guard Service"
$Description = "Privileged TUN and Fail-Closed routing daemon for Claude Guard (R14 real-entry test)."
$SkipStart = $false
$StagedUiExe = Join-Path $StageDir "ui-v2.exe"
$StagedServiceExe = Join-Path $StageDir "svc-v2.exe"
$StagedMihomoExe = Join-Path $StageDir "mihomo-v2.exe"
$StagedGeoip = Join-Path $StageDir "geoip-v2.metadb"
$StagedGeosite = Join-Path $StageDir "geosite-v2.dat"
$StagedManifest = Join-Path $StageDir "manifest-v2.json"
$StagedUninstallScript = Join-Path $StageDir "uninstall-v2.ps1"
$StagedServiceSha256 = Get-FileSha256Hex -Path $StagedServiceExe
$MihomoSha256 = Get-FileSha256Hex -Path $StagedMihomoExe
$GeoipSha256 = Get-FileSha256Hex -Path $StagedGeoip
$GeositeSha256 = Get-FileSha256Hex -Path $StagedGeosite

$entryParseErrors = $null
$entryAst = [System.Management.Automation.Language.Parser]::ParseFile($InstallScript, [ref]$null, [ref]$entryParseErrors)
if ($entryParseErrors -and @($entryParseErrors).Count -gt 0) {
    [Console]::Out.WriteLine("R14_ENTRY_PARSE_ERROR")
    [Environment]::Exit(90)
}
$entryStmts = @($entryAst.EndBlock.Statements)
$entryStart = -1
for ($i = 0; $i -lt $entryStmts.Count; $i++) {
    if (($entryStmts[$i] -isnot [System.Management.Automation.Language.FunctionDefinitionAst]) -and ($entryStmts[$i].Extent.Text -match '^\$StateDir\s*=\s*Assert-ProductDirectoryIdentity')) {
        $entryStart = $i
        break
    }
}
if ($entryStart -lt 0) {
    [Console]::Out.WriteLine("R14_ENTRY_ANCHOR_NOT_FOUND")
    [Environment]::Exit(90)
}
$entryChunks = New-Object System.Collections.Generic.List[string]
for ($i = $entryStart; $i -lt $entryStmts.Count; $i++) {
    $entryChunks.Add($entryStmts[$i].Extent.Text)
}
[Console]::Out.WriteLine("R14_REAL_ENTRY_STATEMENTS=$($entryChunks.Count)")
try {
    . ([scriptblock]::Create(($entryChunks -join "`r`n")))
    [Console]::Out.WriteLine("R14_ENTRY_RETURNED_WITHOUT_EXIT")
    [Environment]::Exit(91)
} catch {
    [Console]::Out.WriteLine("R14_INSTALL_FAILED: " + $_.Exception.Message)
    [Environment]::Exit(1)
}
'@
    [System.IO.File]::WriteAllText($R14EntryScript, $r14EntryCode, (New-Object System.Text.UTF8Encoding($false)))
    Set-ExactProtectedFileAcl -Path $R14EntryScript

    function Invoke-R14Entry {
        param(
            [Parameter(Mandatory = $true)]$Sb, [Parameter(Mandatory = $true)][string]$StateDirArg,
            [Parameter(Mandatory = $true)][string]$InstallDirArg, [Parameter(Mandatory = $true)][string]$Mode,
            [string]$RegistrySubKey = "", [string]$EnvironmentRoot = "", [string]$IdentityMode = "native", [switch]$SkipSupportTreeCheck
        )
        $entryArgs = @(
            "-BootstrapPath", $ChildBootstrapPath,
            "-InstallScript", $InstallScript,
            "-StateDir", $StateDirArg,
            "-InstallDir", $InstallDirArg,
            "-ScmFile", $Sb.Scm,
            "-StageDir", $Sb.Stage,
            "-FaultMode", $Mode,
            "-IdentityMode", $IdentityMode
        )
        if ($RegistrySubKey) { $entryArgs += @("-RegistrySubKey", $RegistrySubKey) }
        if ($EnvironmentRoot) { $entryArgs += @("-EnvironmentRoot", $EnvironmentRoot) }
        if ($SkipSupportTreeCheck) { $entryArgs += @("-SkipSupportTreeCheck") }
        $res = Invoke-IsolatedChildScript -ScriptPath $R14EntryScript -Arguments $entryArgs
        $res | Add-Member -NotePropertyName Norm -NotePropertyValue ($res.Output -replace "\s+", " ")
        return $res
    }
    function Read-R14Scm {
        param([Parameter(Mandatory = $true)]$Sb)
        return (Get-Content -LiteralPath $Sb.Scm -Raw -Encoding UTF8 | ConvertFrom-Json)
    }
    function Get-R14StopEvents {
        param([Parameter(Mandatory = $true)]$Scm)
        return @(@($Scm.StopEvents) | Where-Object { $null -ne $_ } | ForEach-Object { [string]$_ })
    }
    function New-R14Sandbox {
        param([Parameter(Mandatory = $true)][string]$Tag, [string]$V1DisplayName = "", [string]$V1Description = "")
        $sb = New-R12Sandbox -Tag $Tag
        foreach ($pair in @(@("geosite-v2.dat", "r14-$Tag-v2-geosite"), @("manifest-v2.json", "{`"r14`":`"$Tag-v2-manifest`"}`n"))) {
            $p = Join-Path $sb.Stage $pair[0]
            [System.IO.File]::WriteAllText($p, $pair[1], [System.Text.Encoding]::ASCII)
            Set-ExactProtectedFileAcl -Path $p
        }
        $disp = if (-not [string]::IsNullOrEmpty($V1DisplayName)) { $V1DisplayName } else { $sb.V1DisplayName }
        $desc = if (-not [string]::IsNullOrEmpty($V1Description)) { $V1Description } else { $sb.V1Description }
        $scmObj = [PSCustomObject]@{
            Exists                      = $true
            ServiceName                 = "ClaudeGuardService"
            WasRunning                  = $true
            State                       = "Running"
            ConfigVersion               = "v1"
            ImagePath                   = $sb.V1ImagePath
            StartType                   = "auto"
            ObjectName                  = "LocalSystem"
            DisplayName                 = $disp
            HasDescription              = $true
            Description                 = $desc
            FailureActionsB64           = $sb.V1FailureActionsB64
            FailureFlag                 = $sb.V1FailureFlag
            StopCalls                   = 0
            RestartCalls                = 0
            StartCalls                  = 0
            DeleteCalls                 = 0
            RestoreCalls                = 0
            ConfigCalls                 = 0
            SnapshotCalls               = 0
            JournalExistedDuringRestore = $null
            StopEvents                  = @()
            ProcessStopEvents           = @()
            R14V2ImagePath              = $sb.V2ImagePath
        }
        [System.IO.File]::WriteAllText($sb.Scm, (($scmObj | ConvertTo-Json -Compress -Depth 6) + "`n"), (New-Object System.Text.UTF8Encoding($false)))
        Set-ExactProtectedFileAcl -Path $sb.Scm
        $sb | Add-Member -NotePropertyName R14DisplayName -NotePropertyValue $disp
        $sb | Add-Member -NotePropertyName R14Description -NotePropertyValue $desc
        return $sb
    }
    function Assert-R14V1Files {
        param([Parameter(Mandatory = $true)]$Sb, [Parameter(Mandatory = $true)][string]$Tag, [Parameter(Mandatory = $true)][string]$Label)
        if (([System.IO.File]::ReadAllText($Sb.Svc) -ne "r12-$Tag-v1-svc") -or
            ([System.IO.File]::ReadAllText($Sb.Mihomo) -ne "r12-$Tag-v1-mihomo") -or
            ([System.IO.File]::ReadAllText($Sb.Ui) -ne "r12-$Tag-v1-ui")) {
            throw "FAIL ($Label): v1 service/mihomo/ui bytes were not preserved/restored"
        }
        foreach ($newOnly in @($Sb.Geo, $Sb.Uninstall, (Join-Path $Sb.State "data\geosite.dat"), (Join-Path $Sb.State "assets-manifest.json"))) {
            if (Test-Path -LiteralPath $newOnly) { throw "FAIL ($Label): v2-only file '$newOnly' survived rollback/recovery" }
        }
        $left = @(Get-R12Leftovers -StateRoot $Sb.State -AppRoot $Sb.App)
        if ($left.Count -ne 0) { throw "FAIL ($Label): leftover transaction artifacts: $($left -join ', ')" }
    }
    function New-R14LeftoverJournal {
        param([Parameter(Mandatory = $true)]$Sb, [Parameter(Mandatory = $true)][ValidateSet("committed", "rolled_back")][string]$EntryState)
        $entries = New-Object System.Collections.ArrayList
        $leftovers = New-Object System.Collections.ArrayList
        foreach ($dst in @($Sb.Svc, $Sb.Mihomo, $Sb.Ui)) {
            $dir = Split-Path -Parent $dst
            $bak = Join-Path $dir (".bak-" + [Guid]::NewGuid().ToString("N"))
            [System.IO.File]::WriteAllText($bak, "r14-leftover-old-" + (Split-Path -Leaf $dst), [System.Text.Encoding]::ASCII)
            Set-ExactProtectedFileAcl -Path $bak -AllowUsersReadExecute
            [void]$leftovers.Add($bak)
            $temps = @()
            if ($dst -eq $Sb.Svc) {
                $tmp = Join-Path $dir (".tmp-" + [Guid]::NewGuid().ToString("N"))
                [System.IO.File]::WriteAllText($tmp, "r14-leftover-tmp", [System.Text.Encoding]::ASCII)
                Set-ExactProtectedFileAcl -Path $tmp -AllowUsersReadExecute
                [void]$leftovers.Add($tmp)
                $temps = @($tmp)
            }
            [void]$entries.Add(@{ Dest = $dst; Backup = $bak; TempPaths = $temps; Rx = $true; HadExisting = $true; State = $EntryState; StagedSha256 = (Get-FileSha256Hex -Path $dst) })
        }
        $staleSnap = @{
            Exists            = $true
            ServiceName       = $ServiceName
            WasRunning        = $true
            ImagePath         = $Sb.V1ImagePath
            StartValue        = 2
            StartType         = "auto"
            ObjectName        = "LocalSystem"
            DisplayName       = "Claude Guard Service R14 stale leftover"
            HasDescription    = $true
            Description       = "R14 stale leftover snapshot (must never be re-applied)"
            FailureActionsB64 = $null
            FailureFlag       = $null
            Sddl              = $null
        }
        Write-InstallBackupJournalPayloadAtomic -JournalPath $Sb.Journal -Entries @($entries.ToArray()) -RecoveryState "settled" -ScmSnapshot $staleSnap
        return @($leftovers.ToArray())
    }

    # --- R14 P1 unit: shared journal disposition classification ---
    foreach ($dispCase in @(
        @{ Rec = "settled"; States = @("committed", "committed"); Expect = "CleanupOnly" },
        @{ Rec = "settled"; States = @("rolled_back"); Expect = "CleanupOnly" },
        @{ Rec = "settled"; States = @(); Expect = "CleanupOnly" },
        @{ Rec = "none"; States = @("committed"); Expect = "CleanupOnly" },
        @{ Rec = "settled"; States = @("applied"); Expect = "Recover" },
        @{ Rec = "none"; States = @("prepared", "committed"); Expect = "Recover" },
        @{ Rec = "in_progress"; States = @("applied"); Expect = "Recover" },
        @{ Rec = "rolling_back"; States = @("rolled_back"); Expect = "Recover" },
        @{ Rec = "incomplete"; States = @("rolled_back"); Expect = "Recover" }
    )) {
        $dispEntries = @(@($dispCase.States) | ForEach-Object { [PSCustomObject]@{ State = $_ } })
        $dispGot = Get-InstallJournalRecoveryDisposition -JournalCheck ([PSCustomObject]@{ Valid = $true; Exists = $true; RecoveryState = $dispCase.Rec; ScmSnapshot = $null; Entries = $dispEntries })
        if ($dispGot -ne $dispCase.Expect) {
            throw "FAIL (R14 P1 unit): disposition($($dispCase.Rec) [$(@($dispCase.States) -join ',')]) = '$dispGot', expected '$($dispCase.Expect)'"
        }
        Write-Output "  PASS: journal $($dispCase.Rec) [$($dispCase.States -join ',')] => $dispGot"
    }
    if ((Get-InstallJournalRecoveryDisposition -JournalCheck ([PSCustomObject]@{ Valid = $true; Exists = $false; RecoveryState = "none"; ScmSnapshot = $null; Entries = @() })) -ne "None") {
        throw "FAIL (R14 P1 unit): absent journal must classify as None"
    }
    Assert-ThrowsContaining "R14 P1 unit: invalid journal cannot be classified" {
        Get-InstallJournalRecoveryDisposition -JournalCheck ([PSCustomObject]@{ Valid = $false; Exists = $true; RecoveryState = "invalid"; ScmSnapshot = $null; Entries = @() })
    } "untrusted install backup journal"

    # --- R14 P1 dynamic: Running v1 + leftover committed/settled (and settled/rolled_back) journal + .bak-* -> real install entry ->
    #     2nd publish fails -> leftovers pruned WITHOUT pre-stop, new snapshot persisted WasRunning=True, rollback brings v1 back to Running ---
    foreach ($p1Variant in @("committed", "rolled_back")) {
        $p1Tag = if ($p1Variant -eq "committed") { "R14P1Committed" } else { "R14P1RolledBack" }
        $sbP1 = New-R14Sandbox -Tag $p1Tag
        $p1Leftovers = @(New-R14LeftoverJournal -Sb $sbP1 -EntryState $p1Variant)
        $p1Check = Get-TrustedRecordedBackupEntries -RootDir $sbP1.State -InstallDirPath $sbP1.App
        if (-not $p1Check.Valid -or -not $p1Check.Exists -or ([string]$p1Check.RecoveryState -ne "settled") -or ((Get-InstallJournalRecoveryDisposition -JournalCheck $p1Check) -ne "CleanupOnly")) {
            throw "FAIL (R14 P1 $p1Variant setup): leftover journal must be a valid settled CleanupOnly journal (Valid=$($p1Check.Valid) Rec=$($p1Check.RecoveryState))"
        }
        $p1 = Invoke-R14Entry -Sb $sbP1 -StateDirArg $sbP1.State -InstallDirArg $sbP1.App -Mode "fail-second-publish"
        if ($p1.ExitCode -ne 1 -or $p1.Norm -notmatch "R14_REAL_ENTRY_STATEMENTS=" -or $p1.Norm -notmatch "R14_INSTALL_FAILED: INJECTED_R14_SECOND_PUBLISH_FAULT" -or $p1.Norm -match "R14_UNEXPECTED_REAL_SCM_CALL") {
            throw "FAIL (R14 P1 $p1Variant): real install entry must fail exactly at the injected 2nd publish (rc=$($p1.ExitCode)): $($p1.Output)"
        }
        $p1Scm = Read-R14Scm -Sb $sbP1
        $p1Events = @(Get-R14StopEvents -Scm $p1Scm)
        if ($p1Events.Count -lt 1 -or $p1Events[0] -ne "svc=Running;journal=in_progress;was_running=True;baks=0") {
            throw "FAIL (R14 P1 $p1Variant): the FIRST service stop must happen only after leftover cleanup and after the new in_progress snapshot persisted was_running=True; stop events: $($p1Events -join ' | ')"
        }
        if (@($p1Events | Where-Object { $_ -match 'journal=settled' -or $_ -match 'was_running=False' }).Count -ne 0) {
            throw "FAIL (R14 P1 $p1Variant): service was stopped while the committed/settled journal was still being cleaned up (or WasRunning=False was sampled): $($p1Events -join ' | ')"
        }
        if ($p1Scm.SnapshotCalls -ne 2 -or @($p1Scm.ProcessStopEvents).Count -eq 0 -or
            $p1Scm.ProcessStopEvents[0] -ne "journal=in_progress;was_running=True;baks=0") {
            throw "FAIL (R14 P1 $p1Variant): the first target process stop must also follow cleanup and the new snapshot"
        }
        if (([string]$p1Scm.State -ne "Running") -or -not ([int]$p1Scm.RestartCalls -eq 1) -or ([int]$p1Scm.StopCalls -ne 1) -or ([int]$p1Scm.RestoreCalls -ne 0) -or
            ([string]$p1Scm.ImagePath -ne $sbP1.V1ImagePath) -or ([string]$p1Scm.DisplayName -cne $sbP1.R14DisplayName) -or ([string]$p1Scm.ConfigVersion -ne "v1")) {
            throw "FAIL (R14 P1 $p1Variant): rollback must bring the original v1 service back to Running (RestartCalls=1) without re-applying the stale leftover SCM snapshot: $($p1Scm | ConvertTo-Json -Compress -Depth 6)"
        }
        foreach ($lp in $p1Leftovers) {
            if (Test-Path -LiteralPath $lp) { throw "FAIL (R14 P1 $p1Variant): leftover artifact '$lp' from the committed/settled journal was not pruned" }
        }
        Assert-R14V1Files -Sb $sbP1 -Tag $p1Tag -Label "R14 P1 $p1Variant"
        Remove-R12Sandbox -Sb $sbP1
        Write-Output "  PASS (R14 P1 settled/$p1Variant): leftover cleanup ran with the service still Running; new snapshot persisted was_running=True; 2nd-publish failure rolled v1 back and restarted it (RestartCalls=$([int]$p1Scm.RestartCalls), State=Running)"
    }

    # Corrupt / untrusted journal: fail closed BEFORE any stop.
    $sbBad = New-R14Sandbox -Tag "R14P1Corrupt"
    [System.IO.File]::WriteAllText($sbBad.Journal, "{ corrupt-r14-journal", (New-Object System.Text.UTF8Encoding($false)))
    Set-ExactProtectedFileAcl -Path $sbBad.Journal
    $badBefore = Get-FileSha256Hex -Path $sbBad.Journal
    $pBad = Invoke-R14Entry -Sb $sbBad -StateDirArg $sbBad.State -InstallDirArg $sbBad.App -Mode "fail-second-publish"
    $badScm = Read-R14Scm -Sb $sbBad
    if ($pBad.ExitCode -ne 1 -or $pBad.Norm -notmatch "mixed or unexpected non-product files|unreadable or untrusted install backup journal" -or
        ([string]$badScm.State -ne "Running") -or ([int]$badScm.StopCalls -ne 0) -or (@(Get-R14StopEvents -Scm $badScm).Count -ne 0) -or ([int]$badScm.RestartCalls -ne 0) -or
        ((Get-FileSha256Hex -Path $sbBad.Journal) -ne $badBefore)) {
        throw "FAIL (R14 P1 corrupt): corrupt journal must fail closed without stopping the service or touching the journal (rc=$($pBad.ExitCode)): $($pBad.Output) scm=$($badScm | ConvertTo-Json -Compress -Depth 6)"
    }
    Remove-R12Sandbox -Sb $sbBad
    Write-Output "  PASS (R14 P1 corrupt journal): fail-closed with 0 stops, service still Running, journal bytes untouched"

    # --- R14 P2 unit: cross-root guard canonicalization (quotes, case, trailing backslash) and fail-closed negatives ---
    $gRootA = "C:\R14Guard\StateA\ClaudeGuard"
    $gSvcA = "$gRootA\bin\claude-guard-service.exe"
    $gImgA = "`"$gSvcA`" --service --endpoint \\.\pipe\claude-guard --product-root `"$gRootA`""
    foreach ($gPos in @(
        @{ Name = "absent service"; Snap = @{ Exists = $false; ServiceName = $ServiceName }; Req = "C:\R14Guard\StateB\ClaudeGuard\bin\claude-guard-service.exe" },
        @{ Name = "exact quoted ImagePath"; Snap = @{ Exists = $true; ImagePath = $gImgA; BinaryPathName = $gImgA }; Req = $gSvcA },
        @{ Name = "trailing-backslash StateDir"; Snap = @{ Exists = $true; ImagePath = $gImgA; BinaryPathName = $gImgA }; Req = (Join-Path "$gRootA\" "bin\claude-guard-service.exe") },
        @{ Name = "quoted requested path"; Snap = @{ Exists = $true; ImagePath = $gImgA; BinaryPathName = $gImgA }; Req = "`"$gSvcA`"" },
        @{ Name = "unquoted ImagePath"; Snap = [PSCustomObject]@{ Exists = $true; BinaryPathName = "$gSvcA --service" }; Req = $gSvcA }
    )) {
        try {
            Assert-ExistingServiceBoundToRequestedStateDir -ScmSnapshot $gPos.Snap -RequestedServiceExePath $gPos.Req -Label $ServiceName
        } catch {
            throw "FAIL (R14 P2 unit): legitimate same-root case '$($gPos.Name)' was rejected: $_"
        }
    }
    foreach ($gNeg in @(
        @{ Name = "root A -> root B"; Snap = @{ Exists = $true; ImagePath = $gImgA }; Req = "C:\R14Guard\StateB\ClaudeGuard\bin\claude-guard-service.exe"; Pattern = "cross-root -StateDir change" },
        @{ Name = "UNC ImagePath"; Snap = @{ Exists = $true; ImagePath = "`"\\attacker\share\ClaudeGuard\bin\claude-guard-service.exe`" --service" }; Req = $gSvcA; Pattern = "canonical local service executable" },
        @{ Name = "relative ImagePath"; Snap = @{ Exists = $true; ImagePath = "bin\claude-guard-service.exe --service" }; Req = $gSvcA; Pattern = "canonical local service executable" },
        @{ Name = "device-prefixed ImagePath"; Snap = @{ Exists = $true; ImagePath = "\??\$gSvcA" }; Req = $gSvcA; Pattern = "canonical local service executable" },
        @{ Name = "traversal ImagePath"; Snap = @{ Exists = $true; ImagePath = "`"C:\R14Guard\StateB\..\StateA\ClaudeGuard\bin\claude-guard-service.exe`"" }; Req = $gSvcA; Pattern = "canonical local service executable" },
        @{ Name = "empty ImagePath"; Snap = @{ Exists = $true; ImagePath = "" }; Req = $gSvcA; Pattern = "canonical local service executable" },
        @{ Name = "non-boolean Exists"; Snap = @{ Exists = "yes"; ImagePath = $gImgA }; Req = $gSvcA; Pattern = "boolean Exists" }
    )) {
        $gSnapCopy = $gNeg.Snap
        $gReqCopy = $gNeg.Req
        Assert-ThrowsContaining "R14 P2 unit: $($gNeg.Name)" {
            Assert-ExistingServiceBoundToRequestedStateDir -ScmSnapshot $gSnapCopy -RequestedServiceExePath $gReqCopy -Label $ServiceName
        } $gNeg.Pattern
    }

    # --- R14 P2 dynamic: v1 Running under valid root A, real install entry with another valid root -StateDir B -> fail closed, zero mutation ---
    $sbXA = New-R14Sandbox -Tag "R14XRootA"
    $xbState = Join-Path (Join-Path $Sandbox "R14XRootBState") "ClaudeGuard"
    $xbApp = Join-Path (Join-Path $Sandbox "R14XRootBApp") "ClaudeGuard"
    Ensure-HardenedDirectory -Path (Split-Path -Parent $xbState) -Mode "AdminOnly"
    Ensure-HardenedDirectory -Path (Split-Path -Parent $xbApp) -Mode "AdminOnly"
    Ensure-HardenedDirectory -Path $xbState -Mode "StateRoot"
    Ensure-HardenedDirectory -Path (Join-Path $xbState "bin") -Mode "UsersRx"
    Ensure-HardenedDirectory -Path (Join-Path $xbState "data") -Mode "AdminOnly"
    Ensure-HardenedDirectory -Path $xbApp -Mode "UsersRx"
    Write-ProductRootMarkerAtomic -StateDir $xbState
    function Get-R14TreeHashes {
        param([Parameter(Mandatory = $true)][string[]]$Roots)
        $map = [System.Collections.Generic.Dictionary[string,string]]::new([System.StringComparer]::Ordinal)
        foreach ($r in $Roots) {
            if (-not (Test-Path -LiteralPath $r)) { continue }
            $map[$r + "\"] = "<dir>"
            foreach ($f in @(Get-ChildItem -LiteralPath $r -Recurse -Force -File)) { $map[$f.FullName] = Get-FileSha256Hex -Path $f.FullName }
            foreach ($dd in @(Get-ChildItem -LiteralPath $r -Recurse -Force -Directory)) { $map[$dd.FullName + "\"] = "<dir>" }
        }
        return $map
    }
    function Assert-R14SameTree {
        param([Parameter(Mandatory = $true)]$Before, [Parameter(Mandatory = $true)]$After, [Parameter(Mandatory = $true)][string]$Label)
        if ($Before.Count -ne $After.Count) { throw "FAIL ($Label): tree entry count changed" }
        foreach ($k in $Before.Keys) {
            if (-not $After.ContainsKey($k) -or $Before[$k] -cne $After[$k]) { throw "FAIL ($Label): '$k' was removed, renamed, or changed" }
        }
    }
    $xaBefore = Get-R14TreeHashes -Roots @($sbXA.State, $sbXA.App)
    $xbBefore = Get-R14TreeHashes -Roots @($xbState, $xbApp)
    $px = Invoke-R14Entry -Sb $sbXA -StateDirArg $xbState -InstallDirArg $xbApp -Mode "fail-second-publish"
    $pxScm = Read-R14Scm -Sb $sbXA
    if ($px.ExitCode -ne 1 -or $px.Norm -notmatch "Refusing cross-root -StateDir change" -or $px.Norm -match "INJECTED_R14_SECOND_PUBLISH_FAULT" -or $px.Norm -match "R14_UNEXPECTED_REAL_SCM_CALL") {
        throw "FAIL (R14 P2 A->B): real install entry must fail closed on the cross-root guard (rc=$($px.ExitCode)): $($px.Output)"
    }
    if (([string]$pxScm.State -ne "Running") -or ([string]$pxScm.ImagePath -ne $sbXA.V1ImagePath) -or ([string]$pxScm.ConfigVersion -ne "v1") -or
        ([int]$pxScm.StopCalls -ne 0) -or (@(Get-R14StopEvents -Scm $pxScm).Count -ne 0) -or ([int]$pxScm.RestoreCalls -ne 0) -or ([int]$pxScm.DeleteCalls -ne 0) -or
        ([int]$pxScm.StartCalls -ne 0) -or ([int]$pxScm.RestartCalls -ne 0) -or ([int]$pxScm.SnapshotCalls -ne 1) -or
        ([int]$pxScm.ConfigCalls -ne 0) -or @($pxScm.ProcessStopEvents).Count -ne 0) {
        throw "FAIL (R14 P2 A->B): old service must stay Running with untouched ImagePath and Stop/Config/Delete = 0: $($pxScm | ConvertTo-Json -Compress -Depth 6)"
    }
    Assert-R14SameTree -Before $xaBefore -After (Get-R14TreeHashes -Roots @($sbXA.State, $sbXA.App)) -Label "R14 P2 A->B root A untouched"
    Assert-R14SameTree -Before $xbBefore -After (Get-R14TreeHashes -Roots @($xbState, $xbApp)) -Label "R14 P2 A->B root B untouched"
    if ((Test-Path -LiteralPath (Join-Path $xbState "data\install-backups.json")) -or (Test-Path -LiteralPath (Join-Path $xbState "bin\claude-guard-service.exe"))) {
        throw "FAIL (R14 P2 A->B): root B received a journal or service binary"
    }
    Remove-R12Sandbox -Sb $sbXA
    Remove-DirectoryTreeNoReparse -DirPath (Split-Path -Parent $xbState)
    Remove-DirectoryTreeNoReparse -DirPath (Split-Path -Parent $xbApp)
    Write-Output "  PASS (R14 P2 A->B): cross-root -StateDir rejected before any stop/SCM/file/journal mutation; A Running + bytes unchanged, B untouched"

    # Same root with a different case and a trailing slash must commit and start v2.
    $sbCase = New-R14Sandbox -Tag "R14CaseRoot"
    $caseStateArg = (Join-Path (Split-Path -Parent $sbCase.State) "claudeguard") + '\'
    $pc = Invoke-R14Entry -Sb $sbCase -StateDirArg $caseStateArg -InstallDirArg $sbCase.App -Mode "none"
    $pcScm = Read-R14Scm -Sb $sbCase
    $pcEvents = @(Get-R14StopEvents -Scm $pcScm)
    $pcIds = @([regex]::Matches($pc.Output, 'R15_DIRECTORY_IDENTITY=(\d+:\d+:\d+)'))
    if ($pc.ExitCode -ne 0 -or $pc.Norm -notmatch "R14_REAL_ENTRY_STATEMENTS=" -or
        $pcIds.Count -ne 2 -or $pcIds[0].Groups[1].Value -cne $pcIds[1].Groups[1].Value -or
        $pcScm.State -ne "Running" -or $pcScm.ConfigVersion -ne "v2" -or $pcScm.ConfigCalls -ne 1 -or $pcScm.StartCalls -ne 1 -or
        $pcEvents.Count -ne 1 -or $pcEvents[0] -ne "svc=Running;journal=in_progress;was_running=True;baks=0" -or
        (Get-WindowsServiceExecutablePath -PathName $pcScm.ImagePath) -ine $sbCase.Svc) {
        throw "FAIL (R14 P2 same-root): case and trailing-slash equivalent StateDir must commit and start v2 (rc=$($pc.ExitCode)): $($pc.Output) scm=$($pcScm | ConvertTo-Json -Compress -Depth 6)"
    }
    foreach ($pair in @(
        @("svc-v2.exe", $sbCase.Svc), @("mihomo-v2.exe", $sbCase.Mihomo), @("ui-v2.exe", $sbCase.Ui),
        @("geoip-v2.metadb", $sbCase.Geo), @("uninstall-v2.ps1", $sbCase.Uninstall),
        @("geosite-v2.dat", (Join-Path $sbCase.State "data\geosite.dat")),
        @("manifest-v2.json", (Join-Path $sbCase.State "assets-manifest.json"))
    )) {
        if ((Get-FileSha256Hex -Path $pair[1]) -ne (Get-FileSha256Hex -Path (Join-Path $sbCase.Stage $pair[0]))) {
            throw "FAIL (R14 P2 same-root): '$($pair[1])' does not contain the published v2 bytes"
        }
    }
    if (@(Get-R12Leftovers -StateRoot $sbCase.State -AppRoot $sbCase.App).Count -ne 0) {
        throw "FAIL (R14 P2 same-root): successful upgrade left a journal or backup"
    }
    Remove-R12Sandbox -Sb $sbCase
    Write-Output "  PASS (R14 P2 same-root): matching native volume and directory FileIndex ($($pcIds[0].Groups[1].Value)) verified the case-only root, trailing-backslash StateDir committed all seven v2 files and started v2"

    function Set-R15MockImagePath {
        param($Sb, [string]$ImagePath)
        $scm = Read-R14Scm -Sb $Sb
        $scm.ImagePath = $ImagePath
        [System.IO.File]::WriteAllText($Sb.Scm, (($scm | ConvertTo-Json -Compress -Depth 6) + "`n"), (New-Object System.Text.UTF8Encoding($false)))
    }
    function Assert-R15RejectedWithoutMutation {
        param(
            $Sb, [string]$RequestedState, [string]$RequestedApp, [string]$Label, [string]$ExpectedError,
            [string[]]$Evidence = @(), [string]$RegistrySubKey = "", [string]$EnvironmentRoot = "", [string]$IdentityMode = "native",
            [switch]$ExpectTreeReject, [switch]$SkipSupportTreeCheck
        )
        $oldRoots = @($Sb.State, $Sb.App)
        $requestedRoots = @($RequestedState, $RequestedApp)
        $oldTree = Get-R14TreeHashes -Roots $oldRoots
        $requestedTree = Get-R14TreeHashes -Roots $requestedRoots
        $scmBefore = Read-R14Scm -Sb $Sb
        $result = Invoke-R14Entry -Sb $Sb -StateDirArg $RequestedState -InstallDirArg $RequestedApp -Mode "fail-second-publish" `
            -RegistrySubKey $RegistrySubKey -EnvironmentRoot $EnvironmentRoot -IdentityMode $IdentityMode -SkipSupportTreeCheck:$SkipSupportTreeCheck
        if ($result.ExitCode -ne 1 -or $result.Norm -notmatch "R14_REAL_ENTRY_STATEMENTS=" -or
            $result.Norm -notmatch "R14_INSTALL_FAILED: $ExpectedError" -or
            $result.Norm -match "INJECTED_R14_SECOND_PUBLISH_FAULT|R14_UNEXPECTED_REAL_SCM_CALL") {
            throw "FAIL ($Label): install did not reject at the expected gate (rc=$($result.ExitCode)): $($result.Output)"
        }
        foreach ($marker in $Evidence) {
            if ($result.Norm -notmatch $marker) { throw "FAIL ($Label): missing '$marker': $($result.Output)" }
        }
        $scmAfter = Read-R14Scm -Sb $Sb
        $expectedSnapshots = $scmBefore.SnapshotCalls + [int](-not $ExpectTreeReject)
        if ($scmAfter.SnapshotCalls -ne $expectedSnapshots -or $scmAfter.State -cne "Running" -or
            $scmAfter.StopCalls -ne 0 -or $scmAfter.ConfigCalls -ne 0 -or $scmAfter.DeleteCalls -ne 0 -or
            @(Get-R14StopEvents -Scm $scmAfter).Count -ne 0 -or @($scmAfter.ProcessStopEvents).Count -ne 0) {
            throw "FAIL ($Label): expected snapshot count $expectedSnapshots and no stops/config/deletes: $($scmAfter | ConvertTo-Json -Compress -Depth 6)"
        }
        $scmAfter.SnapshotCalls = $scmBefore.SnapshotCalls
        if (($scmAfter | ConvertTo-Json -Compress -Depth 6) -cne ($scmBefore | ConvertTo-Json -Compress -Depth 6)) {
            throw "FAIL ($Label): the mock SCM configuration or additional call counters changed"
        }
        Assert-R14SameTree -Before $oldTree -After (Get-R14TreeHashes -Roots $oldRoots) -Label "$Label original trees"
        Assert-R14SameTree -Before $requestedTree -After (Get-R14TreeHashes -Roots $requestedRoots) -Label "$Label requested trees"
        Write-Output "  PASS ($Label): install rejected at the guard, Stop/Config/Delete=0, SCM configuration, directory entries and file bytes unchanged"
    }

    $sbRegistryA = New-R14Sandbox -Tag "R15RegistryA"
    $sbRegistryB = New-R14Sandbox -Tag "R15RegistryB"
    foreach ($sbRegistry in @($sbRegistryA, $sbRegistryB)) {
        $logDir = Join-Path $sbRegistry.State "logs"
        Ensure-HardenedDirectory -Path $logDir -Mode "AdminOnly"
        $logFile = Join-Path $logDir "r15.log"
        [System.IO.File]::WriteAllText($logFile, $sbRegistry.State, [System.Text.Encoding]::UTF8)
        Set-ExactProtectedFileAcl -Path $logFile
    }
    [void](New-R14LeftoverJournal -Sb $sbRegistryB -EntryState "committed")
    $registrySubKey = "Software\ClaudeGuardR15Test-" + [Guid]::NewGuid().ToString("N")
    $hkcu = [Microsoft.Win32.Registry]::CurrentUser
    $fixtureKey = $null
    try {
        $fixtureKey = $hkcu.CreateSubKey($registrySubKey)
        $fixtureKey.SetValue("ObjectName", "LocalSystem", [Microsoft.Win32.RegistryValueKind]::String)
        $expandKind = [Microsoft.Win32.RegistryValueKind]::ExpandString
        $expandImage = '"%CG_TEST_ROOT%\bin\claude-guard-service.exe" --config "%CG_TEST_ROOT%\data\runtime.yaml"'
        $fixtureKey.SetValue("ImagePath", $expandImage, $expandKind)
        Set-R15MockImagePath -Sb $sbRegistryA -ImagePath $expandImage
        Assert-R15RejectedWithoutMutation -Sb $sbRegistryA -RequestedState $sbRegistryB.State -RequestedApp $sbRegistryB.App `
            -RegistrySubKey $registrySubKey -EnvironmentRoot $sbRegistryB.State -Label "R15 REG_EXPAND_SZ environment mismatch" `
            -ExpectedError '.*ImagePath contains an expandable environment reference' `
            -Evidence @('R15_PROVIDER_EXPANDED_TO_REQUESTED_ROOT', 'R15_REGISTRY_RAW_EXPANDSTRING_MATCHED')
        Write-Output "  PASS (R15 registry discrimination): HKCU provider expanded to requested root B, the production RegistryKey reader preserved the exact raw value and kind, and the A/B logs and B journal were included in the tree comparison"

        $fixtureKey.DeleteValue("ImagePath")
        Set-R15MockImagePath -Sb $sbRegistryA -ImagePath ('"{0}" --config "%CG_TEST_ROOT%\data\runtime.yaml"' -f $sbRegistryA.Svc)
        Assert-R15RejectedWithoutMutation -Sb $sbRegistryA -RequestedState $sbRegistryA.State -RequestedApp $sbRegistryA.App `
            -RegistrySubKey $registrySubKey -Label "R15 sc.exe qc expansion in arguments" `
            -ExpectedError '.*ImagePath contains an expandable environment reference' -Evidence @('R15_SCM_QC_FALLBACK_USED')

        $literalImage = '"{0}"' -f $sbRegistryA.Svc
        $fixtureKey.SetValue("ImagePath", $literalImage, $expandKind)
        Set-R15MockImagePath -Sb $sbRegistryA -ImagePath $literalImage
        $literalResult = Invoke-R14Entry -Sb $sbRegistryA -StateDirArg $sbRegistryA.State -InstallDirArg $sbRegistryA.App -Mode "none" -RegistrySubKey $registrySubKey
        $literalScm = Read-R14Scm -Sb $sbRegistryA
        if ($literalResult.ExitCode -ne 0 -or $literalResult.Norm -notmatch 'R15_REGISTRY_RAW_EXPANDSTRING_MATCHED' -or
            $literalResult.Norm -notmatch 'R14_REAL_ENTRY_STATEMENTS=' -or $literalResult.Norm -match 'R15_SCM_QC_FALLBACK_USED' -or
            $literalScm.ConfigVersion -cne "v2" -or $literalScm.State -cne "Running" -or $literalScm.ConfigCalls -ne 1 -or $literalScm.StartCalls -ne 1) {
            throw "FAIL (R15 literal REG_EXPAND_SZ): same-root install did not configure and start v2: $($literalResult.Output)"
        }
        Write-Output "  PASS (R15 literal REG_EXPAND_SZ): same-root upgrade read the literal HKCU value and kind, configured v2 once and started it once"
    } finally {
        if ($null -ne $fixtureKey) { $fixtureKey.Dispose() }
        $hkcu.DeleteSubKeyTree($registrySubKey, $false)
    }
    Remove-R12Sandbox -Sb $sbRegistryA
    Remove-R12Sandbox -Sb $sbRegistryB

    $sbR15Paths = New-R14Sandbox -Tag "R15Paths"
    $r15LowerRoot = Join-Path (Split-Path -Parent $sbR15Paths.State) "claudeguard"
    Assert-R15RejectedWithoutMutation -Sb $sbR15Paths -RequestedState $r15LowerRoot -RequestedApp $sbR15Paths.App `
        -Label "R15 injected different directory FileIndex" -ExpectedError '.*Case-only StateDir paths have different directory identities' `
        -IdentityMode "different"
    Assert-R15RejectedWithoutMutation -Sb $sbR15Paths -RequestedState $r15LowerRoot -RequestedApp $sbR15Paths.App `
        -Label "R15 injected missing requested directory" -ExpectedError '.*Could not verify case-only StateDir directory identity: R15_INJECTED_REQUESTED_DIRECTORY_NOT_FOUND' `
        -IdentityMode "missing"
    foreach ($separator in @('\', '/')) {
        foreach ($quoted in @($true, $false)) {
            $exeWithSeparator = "$($sbR15Paths.Svc)$separator"
            $badImage = if ($quoted) { '"{0}" --service' -f $exeWithSeparator } else { "$exeWithSeparator --service" }
            Set-R15MockImagePath -Sb $sbR15Paths -ImagePath $badImage
            Assert-R15RejectedWithoutMutation -Sb $sbR15Paths -RequestedState $sbR15Paths.State -RequestedApp $sbR15Paths.App `
                -Label "R15 executable trailing separator '$separator' quoted=$quoted" -ExpectedError '.*ImagePath .* does not name a canonical local service executable'
        }
    }
    Remove-R12Sandbox -Sb $sbR15Paths

    function Enable-CaseSensitiveTestDirectory {
        param([string]$Path)
        $fsutilEap = $ErrorActionPreference
        try {
            $ErrorActionPreference = "Continue"
            $fsutilOutput = (& fsutil.exe file setCaseSensitiveInfo $Path enable 2>&1 | Out-String).Trim()
            $fsutilExit = $LASTEXITCODE
        } finally {
            $ErrorActionPreference = $fsutilEap
            $global:LASTEXITCODE = 0
        }
        return [PSCustomObject]@{ ExitCode = $fsutilExit; Output = $fsutilOutput }
    }
    function Assert-R16RecoveryRejected {
        param($Sb, [string]$RequestedState, [string]$ImagePath, [string]$Label, [string]$ExpectedError, [string]$IdentityMode = "native")
        $scm = Read-R14Scm -Sb $Sb
        $scm.ImagePath = $ImagePath
        $scm.State = "Stopped"
        [System.IO.File]::WriteAllText($Sb.Scm, (($scm | ConvertTo-Json -Compress -Depth 6) + "`n"), (New-Object System.Text.UTF8Encoding($false)))
        # WasRunning remains true in the recorded snapshot. The persisted journal models a prior process which stopped v1.
        Write-InstallBackupJournalPayloadAtomic -JournalPath $Sb.Journal -Entries @() -ScmSnapshot $scm -RecoveryState "in_progress"
        $result = Invoke-R14Entry -Sb $Sb -StateDirArg $RequestedState -InstallDirArg $Sb.App -Mode "recover-only" -IdentityMode $IdentityMode
        $after = Read-R14Scm -Sb $Sb
        $journal = Get-TrustedRecordedBackupEntries -RootDir $RequestedState -InstallDirPath $Sb.App
        if ($result.ExitCode -ne 1 -or $result.Norm -notmatch 'R16_SCM_REGISTRY_READ=2' -or
            $result.Norm -notmatch "R16_CROSS_PROCESS_RECOVERY_FAILED: .*$ExpectedError" -or
            $after.RestartCalls -ne 0 -or $after.State -cne "Stopped" -or $after.ImagePath -cne $ImagePath -or
            -not $journal.Valid -or -not $journal.Exists -or $journal.RecoveryState -cne "incomplete" -or
            $journal.ScmSnapshot.ImagePath -cne $ImagePath) {
            throw "FAIL ($Label): restored SCM verification must reject restart and retain the incomplete journal: $($result.Output)"
        }
        Write-Output "  PASS ($Label): post-restore SCM verification rejected, RestartCalls=0, service Stopped, incomplete journal retained"
    }

    $r16SegmentError = '.*ImagePath must use the exact relative path'
    $r16TreeError = '.*mixed or unexpected non-product files'
    $sbR16Strings = New-R14Sandbox -Tag "R16Strings"
    foreach ($subpath in @('BIN\claude-guard-service.exe', 'bin\Claude-Guard-Service.exe')) {
        $image = $sbR16Strings.V1ImagePath.Replace($sbR16Strings.Svc, (Join-Path $sbR16Strings.State $subpath))
        Set-R15MockImagePath -Sb $sbR16Strings -ImagePath $image
        Assert-R15RejectedWithoutMutation -Sb $sbR16Strings -RequestedState $sbR16Strings.State -RequestedApp $sbR16Strings.App `
            -Label "R16 pre-stop string-only $subpath" -ExpectedError $r16SegmentError
    }
    Set-R15MockImagePath -Sb $sbR16Strings -ImagePath $sbR16Strings.V1ImagePath
    $misCasedData = Join-Path $sbR16Strings.State "data\Runtime.yaml"
    [System.IO.File]::WriteAllText($misCasedData, "r16-miscased-reserved-file", [System.Text.Encoding]::ASCII)
    Set-ExactProtectedFileAcl -Path $misCasedData
    Assert-R15RejectedWithoutMutation -Sb $sbR16Strings -RequestedState $sbR16Strings.State -RequestedApp $sbR16Strings.App `
        -Label "R16 tree single mis-cased reserved file" -ExpectedError $r16TreeError -ExpectTreeReject
    foreach ($subpath in @('BIN\claude-guard-service.exe', 'bin\Claude-Guard-Service.exe')) {
        $image = $sbR16Strings.V1ImagePath.Replace($sbR16Strings.Svc, (Join-Path $sbR16Strings.State $subpath))
        Assert-R16RecoveryRejected -Sb $sbR16Strings -RequestedState $sbR16Strings.State -ImagePath $image `
            -Label "R16 recovery string-only $subpath" -ExpectedError $r16SegmentError
    }
    $r16StringLowerRoot = Join-Path (Split-Path -Parent $sbR16Strings.State) "claudeguard"
    Assert-R16RecoveryRejected -Sb $sbR16Strings -RequestedState $r16StringLowerRoot -ImagePath $sbR16Strings.V1ImagePath `
        -Label "R16 recovery injected different root FileIndex" -ExpectedError 'Case-only StateDir paths have different directory identities' -IdentityMode "different"
    Remove-R12Sandbox -Sb $sbR16Strings

    foreach ($variant in @("BinDirectory", "ExeFile")) {
        $tag = "R16Native$variant"
        $nativeState = Join-Path (Join-Path $Sandbox "R12${tag}State") "ClaudeGuard"
        $caseDir = if ($variant -eq "BinDirectory") { $nativeState } else { Join-Path $nativeState "bin" }
        [void][System.IO.Directory]::CreateDirectory($caseDir)
        try {
            $caseResult = Enable-CaseSensitiveTestDirectory -Path $caseDir
            if ($caseResult.ExitCode -ne 0) {
                if ($env:GITHUB_ACTIONS -eq "true") { throw "FAIL (R16 native $variant): fsutil exit=$($caseResult.ExitCode), $($caseResult.Output)" }
                Write-Output "  SKIP (R16 native $variant): fsutil exit=$($caseResult.ExitCode), $($caseResult.Output)"
                continue
            }
            $sbR16Native = New-R14Sandbox -Tag $tag
            if ($variant -eq "BinDirectory") {
                $oldBin = Join-Path $nativeState "bin"
                $altBin = Join-Path $nativeState "BIN"
                Ensure-HardenedDirectory -Path $altBin -Mode "UsersRx"
                $altPath = Join-Path $altBin "claude-guard-service.exe"
                $oldId = Get-DirectoryIdentity -DirPath $oldBin
                $caseId = Get-DirectoryIdentity -DirPath $altBin
            } else {
                $altPath = Join-Path $caseDir "Claude-Guard-Service.exe"
            }
            [System.IO.File]::WriteAllText($altPath, "r16-distinct-$variant", [System.Text.Encoding]::ASCII)
            Set-ExactProtectedFileAcl -Path $altPath -AllowUsersReadExecute
            if ($variant -eq "ExeFile") {
                $oldId = Get-FileIdentityAndSha256 -Path $sbR16Native.Svc
                $caseId = Get-FileIdentityAndSha256 -Path $altPath
            }
            if ($oldId.VolumeSerialNumber -ne $caseId.VolumeSerialNumber -or
                ($oldId.FileIndexHigh -eq $caseId.FileIndexHigh -and $oldId.FileIndexLow -eq $caseId.FileIndexLow)) {
                throw "FAIL (R16 native $variant): expected a case-sensitive pair with different FileIndex values on the same volume"
            }
            Write-Output "  PASS (R16 native $variant FileIndex): volume $($oldId.VolumeSerialNumber), distinct $($oldId.FileIndexHigh):$($oldId.FileIndexLow) and $($caseId.FileIndexHigh):$($caseId.FileIndexLow)"

            Assert-R15RejectedWithoutMutation -Sb $sbR16Native -RequestedState $nativeState -RequestedApp $sbR16Native.App `
                -Label "R16 native $variant product tree with lowercase SCM" -ExpectedError $r16TreeError -ExpectTreeReject
            $altImage = $sbR16Native.V1ImagePath.Replace($sbR16Native.Svc, $altPath)
            Set-R15MockImagePath -Sb $sbR16Native -ImagePath $altImage
            Assert-R15RejectedWithoutMutation -Sb $sbR16Native -RequestedState $nativeState -RequestedApp $sbR16Native.App `
                -Label "R16 native $variant pre-stop SCM gate" -ExpectedError $r16SegmentError -SkipSupportTreeCheck `
                -Evidence @('R16_SUPPORT_TREE_CHECK_BYPASSED_FOR_SCM_GATE_TEST')
            Assert-R16RecoveryRejected -Sb $sbR16Native -RequestedState $nativeState -ImagePath $altImage `
                -Label "R16 native $variant recovery" -ExpectedError $r16SegmentError
            if ($variant -eq "ExeFile") {
                [System.IO.File]::Delete($altPath)
                Remove-Item -LiteralPath $sbR16Native.Journal -Force
                $logs = Join-Path $nativeState "logs"
                Ensure-HardenedDirectory -Path $logs -Mode "AdminOnly"
                $logsCaseResult = Enable-CaseSensitiveTestDirectory -Path $logs
                if ($logsCaseResult.ExitCode -ne 0) { throw "FAIL (R16 native log collision): fsutil exit=$($logsCaseResult.ExitCode), $($logsCaseResult.Output)" }
                foreach ($logName in @("case.log", "CASE.log")) {
                    $logPath = Join-Path $logs $logName
                    [System.IO.File]::WriteAllText($logPath, $logName, [System.Text.Encoding]::ASCII)
                    Set-ExactProtectedFileAcl -Path $logPath
                    if ($logName -ceq "case.log" -and -not (Test-WindowsKnownSupportTreeEntries -RootDir $nativeState)) {
                        throw "FAIL (R16 native log collision): single log must be accepted before creating its case-folded sibling"
                    }
                }
                if (@(Get-ChildItem -LiteralPath $logs -File -Force).Count -ne 2 -or (Test-WindowsKnownSupportTreeEntries -RootDir $nativeState)) {
                    throw "FAIL (R16 native log collision): two individually permitted log names must be rejected as case-folded siblings"
                }
                Write-Output "  PASS (R16 native log collision): individually permitted case.log and CASE.log rejected as case-folded siblings"
            }
            Remove-R12Sandbox -Sb $sbR16Native
        } finally {
            Remove-DirectoryTreeNoReparse -DirPath (Split-Path -Parent $nativeState)
        }
    }

    $caseParent = Join-Path $Sandbox "R12R15NativeIdState"
    Ensure-HardenedDirectory -Path $caseParent -Mode "AdminOnly"
    try {
        $caseResult = Enable-CaseSensitiveTestDirectory -Path $caseParent
        if ($caseResult.ExitCode -ne 0) {
            if ($env:GITHUB_ACTIONS -eq "true") { throw "FAIL (R16 native recovery root pair): fsutil exit=$($caseResult.ExitCode), $($caseResult.Output)" }
            Write-Output "  SKIP (R15/R16 native case-sensitive directory pair): fsutil exit=$($caseResult.ExitCode), $($caseResult.Output)"
        } else {
            $sbNative = New-R14Sandbox -Tag "R15NativeId"
            $nativeRequested = Join-Path $caseParent "claudeguard"
            if ([System.IO.Directory]::Exists($nativeRequested)) { throw "FAIL (R15 native): lowercase directory must start absent" }
            Assert-R15RejectedWithoutMutation -Sb $sbNative -RequestedState $nativeRequested -RequestedApp $sbNative.App `
                -Label "R15 native case-sensitive requested directory absent" -ExpectedError '.*Could not verify case-only StateDir directory identity: .*CreateFileW failed'
            if ([System.IO.Directory]::Exists($nativeRequested)) { throw "FAIL (R15 native): rejection created the requested directory" }

            Ensure-HardenedDirectory -Path $nativeRequested -Mode "StateRoot"
            Write-ProductRootMarkerAtomic -StateDir $nativeRequested
            $oldId = Get-DirectoryIdentity -DirPath $sbNative.State
            $newId = Get-DirectoryIdentity -DirPath $nativeRequested
            if ($oldId.VolumeSerialNumber -ne $newId.VolumeSerialNumber -or
                ($oldId.FileIndexHigh -eq $newId.FileIndexHigh -and $oldId.FileIndexLow -eq $newId.FileIndexLow)) {
                throw "FAIL (R15 native): fsutil fixture must have two different FileIndex values on the same volume"
            }
            Assert-R15RejectedWithoutMutation -Sb $sbNative -RequestedState $nativeRequested -RequestedApp $sbNative.App `
                -Label "R15 native case-sensitive different directory FileIndex" -ExpectedError '.*Case-only StateDir paths have different directory identities'
            Write-Output "  PASS (R15 fsutil native evidence): same volume $($oldId.VolumeSerialNumber), distinct FileIndex $($oldId.FileIndexHigh):$($oldId.FileIndexLow) and $($newId.FileIndexHigh):$($newId.FileIndexLow)"
            $nativeAltBin = Join-Path $nativeRequested "bin"
            Ensure-HardenedDirectory -Path $nativeAltBin -Mode "UsersRx"
            $nativeAltExe = Join-Path $nativeAltBin "claude-guard-service.exe"
            [System.IO.File]::WriteAllText($nativeAltExe, "r16-different-root-service", [System.Text.Encoding]::ASCII)
            Set-ExactProtectedFileAcl -Path $nativeAltExe -AllowUsersReadExecute
            $nativeAltImage = $sbNative.V1ImagePath.Replace($sbNative.Svc, $nativeAltExe)
            Assert-R16RecoveryRejected -Sb $sbNative -RequestedState $sbNative.State -ImagePath $nativeAltImage `
                -Label "R16 native recovery different root FileIndex" -ExpectedError 'Case-only StateDir paths have different directory identities'
            Remove-R12Sandbox -Sb $sbNative
        }
    } finally {
        Remove-DirectoryTreeNoReparse -DirPath $caseParent
    }

    foreach ($mode in @("fail-start", "recover-only")) {
        $tag = "R16CaseRoot-$mode"
        $sbR16Case = New-R14Sandbox -Tag $tag
        $lowerRoot = (Join-Path (Split-Path -Parent $sbR16Case.State) "claudeguard") + '\'
        if ($mode -eq "recover-only") {
            $crash = Invoke-R14Entry -Sb $sbR16Case -StateDirArg $sbR16Case.State -InstallDirArg $sbR16Case.App -Mode "crash-after-last-publish"
            if ($crash.ExitCode -ne 47 -or $crash.Norm -notmatch 'R14_CRASHED_AFTER_LAST_PUBLISH' -or -not (Test-Path -LiteralPath $sbR16Case.Journal -PathType Leaf)) {
                throw "FAIL (R16 case-equivalent cross-process recovery setup): previous process did not leave an interrupted upgrade: $($crash.Output)"
            }
        }
        $result = Invoke-R14Entry -Sb $sbR16Case -StateDirArg $lowerRoot -InstallDirArg $sbR16Case.App -Mode $mode
        if ($mode -eq "fail-start") {
            $expectedExit = 1
            $expectedOutput = 'INJECTED_R16_START_FAILURE.*R14_INSTALL_FAILED: sc\.exe start .* failed with exit code 5'
            $expectedIdentityReads = 4
        } else {
            $expectedExit = 0
            $expectedOutput = 'R16_CROSS_PROCESS_RECOVERY_COMPLETED'
            $expectedIdentityReads = 2
        }
        $after = Read-R14Scm -Sb $sbR16Case
        $identities = @([regex]::Matches($result.Output, 'R15_DIRECTORY_IDENTITY=(\d+:\d+:\d+)') | ForEach-Object { $_.Groups[1].Value })
        if ($result.ExitCode -ne $expectedExit -or $result.Norm -notmatch $expectedOutput -or
            $result.Norm -notmatch 'R16_SCM_REGISTRY_READ=2' -or $identities.Count -ne $expectedIdentityReads -or
            @($identities | Select-Object -Unique).Count -ne 1 -or $after.RestartCalls -ne 1 -or
            $after.State -cne "Running" -or $after.ImagePath -cne $sbR16Case.V1ImagePath) {
            throw "FAIL (R16 case-equivalent $mode): expected the restored SCM path to pass native identity verification and restart v1: $($result.Output)"
        }
        Assert-R14V1Files -Sb $sbR16Case -Tag $tag -Label "R16 case-equivalent $mode"
        Remove-R12Sandbox -Sb $sbR16Case
        Write-Output "  PASS (R16 case-equivalent $mode): verified matching volume/FileIndex ($($identities[0])), restored v1 files and ImagePath, RestartCalls=1, service Running, journal removed"
    }

    # --- R14 P3: non-ASCII DisplayName/Description survive journal write -> read-back -> install/uninstall validators -> cross-process recovery ---
    $zhDisplay = "Claude Guard 守护服务（中文测试）"
    $zhDesc = "防泄漏守护服务 — 中文描述验证"
    $utf8Strict = New-Object System.Text.UTF8Encoding($false, $true)
    function Test-R14ByteSequence {
        param([Parameter(Mandatory = $true)][byte[]]$Haystack, [Parameter(Mandatory = $true)][byte[]]$Needle)
        for ($hi = 0; $hi -le ($Haystack.Length - $Needle.Length); $hi++) {
            $match = $true
            for ($ni = 0; $ni -lt $Needle.Length; $ni++) {
                if ($Haystack[$hi + $ni] -ne $Needle[$ni]) { $match = $false; break }
            }
            if ($match) { return $true }
        }
        return $false
    }
    function Assert-R14Utf8JournalBytes {
        param([Parameter(Mandatory = $true)][string]$Path, [Parameter(Mandatory = $true)][string]$Label)
        $jb = [System.IO.File]::ReadAllBytes($Path)
        if ($jb.Length -ge 3 -and $jb[0] -eq 0xEF -and $jb[1] -eq 0xBB -and $jb[2] -eq 0xBF) { throw "FAIL ($Label): journal must be UTF-8 WITHOUT BOM" }
        $jText = $utf8Strict.GetString($jb)
        foreach ($zh in @($zhDisplay, $zhDesc)) {
            if (-not (Test-R14ByteSequence -Haystack $jb -Needle $utf8Strict.GetBytes($zh)) -or -not $jText.Contains($zh)) {
                throw "FAIL ($Label): journal bytes lack the raw UTF-8 sequence for '$zh'"
            }
            foreach ($cp in @(1252, 936)) {
                $mis = [System.Text.Encoding]::GetEncoding($cp).GetString($jb)
                if ($mis.Contains($zh)) { throw "FAIL ($Label): code page $cp decoding unexpectedly reproduced '$zh' (test would not discriminate)" }
            }
        }
        return $jText
    }

    # P3 #1/#2: direct Save-InstallScmSnapshotAtomic read-back + install/uninstall Get-TrustedRecordedBackupEntries.
    $sbZd = New-R14Sandbox -Tag "R14Utf8Direct" -V1DisplayName $zhDisplay -V1Description $zhDesc
    $script:PublishedRollbackLog = [System.Collections.ArrayList]::new()
    $script:InstallScmSnapshot = $null
    $script:CurrentRunModifiedBackupJournal = $false
    $script:PublishTerminalStatePersisted = $null
    $zhSnap = @{
        Exists            = $true
        ServiceName       = $ServiceName
        WasRunning        = $true
        ImagePath         = $sbZd.V1ImagePath
        StartValue        = 2
        StartType         = "auto"
        ObjectName        = "LocalSystem"
        DisplayName       = $zhDisplay
        HasDescription    = $true
        Description       = $zhDesc
        FailureActionsB64 = $sbZd.V1FailureActionsB64
        FailureFlag       = $sbZd.V1FailureFlag
        Sddl              = $null
    }
    try {
        Save-InstallScmSnapshotAtomic -JournalPath $sbZd.Journal -ScmSnapshot $zhSnap -RecoveryState "in_progress"
    } catch {
        throw "FAIL (R14 P3 #1): Save-InstallScmSnapshotAtomic write + read-back rejected a non-ASCII snapshot (ANSI decoding?): $_"
    }
    [void](Assert-R14Utf8JournalBytes -Path $sbZd.Journal -Label "R14 P3 #1 direct")
    if ($PSVersionTable.PSVersion.Major -le 5 -and [System.Text.Encoding]::Default.CodePage -ne 65001) {
        # Pre-fix behavior proof: an encoding-less Get-Content falls back to the ANSI code page and garbles the snapshot.
        $ansiRead = Get-Content -LiteralPath $sbZd.Journal -Raw
        if ($ansiRead.Contains($zhDisplay)) { throw "FAIL (R14 P3 #1): ANSI-default Get-Content unexpectedly decoded UTF-8 correctly; discrimination proof invalid" }
        Write-Output "  INFO (R14 P3): ANSI code page $([System.Text.Encoding]::Default.CodePage) garbles the journal without -Encoding UTF8 (pre-fix failure mode reproduced)"
    }
    $zdRead = Get-TrustedRecordedBackupEntries -RootDir $sbZd.State -InstallDirPath $sbZd.App
    if (-not $zdRead.Valid -or $null -eq $zdRead.ScmSnapshot -or ([string]$zdRead.ScmSnapshot.DisplayName -cne $zhDisplay) -or ([string]$zdRead.ScmSnapshot.Description -cne $zhDesc)) {
        throw "FAIL (R14 P3 #2 install validator): non-ASCII DisplayName/Description not restored exactly (Valid=$($zdRead.Valid))"
    }
    $R14UninstUtf8Script = Join-Path $ChildScriptsDir "r14-uninstall-utf8-check.ps1"
    $r14UninstUtf8Code = @'
param(
    [Parameter(Mandatory = $true)][string]$BootstrapPath,
    [Parameter(Mandatory = $true)][string]$UninstallScript,
    [Parameter(Mandatory = $true)][string]$StateDir,
    [Parameter(Mandatory = $true)][string]$InstallDir,
    [Parameter(Mandatory = $true)][string]$ExpectedDisplayNameB64,
    [Parameter(Mandatory = $true)][string]$ExpectedDescriptionB64
)
. $BootstrapPath
$uParseErrs = $null
$uAst = [System.Management.Automation.Language.Parser]::ParseFile($UninstallScript, [ref]$null, [ref]$uParseErrs)
if ($uParseErrs -and @($uParseErrs).Count -gt 0) { throw "Failed parsing ${UninstallScript}: $($uParseErrs[0].Message)" }
$uByName = @{}
foreach ($d in $uAst.FindAll({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] }, $true)) {
    $uByName[$d.Name] = $d.Extent.Text
}
$uNames = @(
    "Test-IsReparsePoint",
    "Assert-PathDaclSafe",
    "Get-WindowsServiceExecutablePath",
    "Test-IsBakGuidName",
    "Test-IsPublishTempGuidName",
    "ConvertTo-OptionalUInt32",
    "ConvertTo-ScmStartTypeFromValue",
    "ConvertTo-ScmStartValueFromType",
    "Get-SnapshotPropOrKey",
    "ConvertTo-NormalizedScmSnapshot",
    "ConvertTo-ValidJournalScmSnapshot",
    "Get-TrustedRecordedBackupEntries"
)
$uChunks = New-Object System.Collections.Generic.List[string]
foreach ($un in $uNames) {
    if (-not $uByName.ContainsKey($un)) { throw "Missing function '$un' in '$UninstallScript'" }
    $uChunks.Add($uByName[$un])
}
. ([scriptblock]::Create(($uChunks -join "`r`n")))
$res = Get-TrustedRecordedBackupEntries -RootDir $StateDir -InstallDirPath $InstallDir -AllowAnyClaudeGuardInstallDir
$expDn = [System.Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($ExpectedDisplayNameB64))
$expDs = [System.Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($ExpectedDescriptionB64))
$snap = if ($res.Valid) { $res.ScmSnapshot } else { $null }
$dnOk = ($null -ne $snap) -and ([string]$snap.DisplayName -ceq $expDn)
$dsOk = ($null -ne $snap) -and ([string]$snap.Description -ceq $expDs)
[Console]::Out.WriteLine("UNINST_VALID=$($res.Valid) DN_MATCH=$dnOk DESC_MATCH=$dsOk")
if ($dnOk -and $dsOk) { [Environment]::Exit(0) } else { [Environment]::Exit(3) }
'@
    [System.IO.File]::WriteAllText($R14UninstUtf8Script, $r14UninstUtf8Code, (New-Object System.Text.UTF8Encoding($false)))
    Set-ExactProtectedFileAcl -Path $R14UninstUtf8Script
    $zdUninst = Invoke-IsolatedChildScript -ScriptPath $R14UninstUtf8Script -Arguments @(
        "-BootstrapPath", $ChildBootstrapPath,
        "-UninstallScript", $UninstallScript,
        "-StateDir", $sbZd.State,
        "-InstallDir", $sbZd.App,
        "-ExpectedDisplayNameB64", [Convert]::ToBase64String([System.Text.Encoding]::UTF8.GetBytes($zhDisplay)),
        "-ExpectedDescriptionB64", [Convert]::ToBase64String([System.Text.Encoding]::UTF8.GetBytes($zhDesc))
    )
    if ($zdUninst.ExitCode -ne 0 -or ($zdUninst.Output -notmatch "UNINST_VALID=True DN_MATCH=True DESC_MATCH=True")) {
        throw "FAIL (R14 P3 #2 uninstall validator): uninstall-cleanup.ps1 did not restore non-ASCII DisplayName/Description exactly (rc=$($zdUninst.ExitCode)): $($zdUninst.Output)"
    }
    $script:PublishedRollbackLog = [System.Collections.ArrayList]::new()
    $script:InstallScmSnapshot = $null
    $script:CurrentRunModifiedBackupJournal = $false
    $script:PublishTerminalStatePersisted = $null
    Remove-Item -LiteralPath $sbZd.Journal -Force
    Remove-R12Sandbox -Sb $sbZd
    Write-Output "  PASS (R14 P3 #1/#2): BOM-less UTF-8 journal bytes verified (CP1252/CP936 decoding mismatches); read-back + install/uninstall validators restored Chinese DisplayName/Description exactly"

    # P3 #3: real install entry crashes mid-upgrade (after all 7 publishes, SCM already reconfigured to v2) -> fresh-process recovery restores
    #        the Chinese DisplayName/Description into the mock SCM verbatim.
    $sbZc = New-R14Sandbox -Tag "R14Utf8Crash" -V1DisplayName $zhDisplay -V1Description $zhDesc
    $zc1 = Invoke-R14Entry -Sb $sbZc -StateDirArg $sbZc.State -InstallDirArg $sbZc.App -Mode "crash-after-last-publish"
    if ($zc1.ExitCode -ne 47 -or $zc1.Output -notmatch "R14_CRASHED_AFTER_LAST_PUBLISH") {
        throw "FAIL (R14 P3 #3 step 1): expected real entry to persist the non-ASCII snapshot and crash after the 7th publish (rc=$($zc1.ExitCode)): $($zc1.Output)"
    }
    $zcText = Assert-R14Utf8JournalBytes -Path $sbZc.Journal -Label "R14 P3 #3 crashed journal"
    $zcDoc = $zcText | ConvertFrom-Json
    if (([string]$zcDoc.recovery_state -notin @("none", "in_progress")) -or @($zcDoc.backups | Where-Object { [string]$_.state -ne "applied" }).Count -ne 0 -or ([string]$zcDoc.scm_snapshot.display_name -cne $zhDisplay) -or ([string]$zcDoc.scm_snapshot.description -cne $zhDesc) -or
        -not [bool]$zcDoc.scm_snapshot.was_running -or @($zcDoc.backups).Count -ne 7) {
        throw "FAIL (R14 P3 #3 step 1): crashed journal must hold a non-terminal state + 7 applied entries + exact Chinese scm_snapshot (recovery_state='$($zcDoc.recovery_state)')"
    }
    $zcPre = Read-R14Scm -Sb $sbZc
    if ([string]$zcPre.ConfigVersion -ne "v2" -or ([string]$zcPre.DisplayName -ne "Claude Guard Service")) {
        throw "FAIL (R14 P3 #3 step 1): expected dirty v2 SCM before recovery"
    }
    $zc2 = Invoke-IsolatedChildScript -ScriptPath $ChildRecoverScript -Arguments @(
        "-BootstrapPath", $ChildBootstrapPath, "-InstallScript", $InstallScript,
        "-StateDir", $sbZc.State, "-InstallDir", $sbZc.App, "-ScmFile", $sbZc.Scm
    )
    if ($zc2.ExitCode -ne 0) { throw "FAIL (R14 P3 #3 step 2): cross-process Recover-InterruptedInstallBackups failed (rc=$($zc2.ExitCode)): $($zc2.Output)" }
    $zcPost = Read-R14Scm -Sb $sbZc
    if (([string]$zcPost.DisplayName -cne $zhDisplay) -or ([string]$zcPost.Description -cne $zhDesc) -or ([string]$zcPost.ImagePath -ne $sbZc.V1ImagePath) -or
        ([string]$zcPost.ConfigVersion -ne "v1") -or ([string]$zcPost.State -ne "Running") -or ([int]$zcPost.RestartCalls -lt 1)) {
        throw "FAIL (R14 P3 #3 step 2): recovered SCM must equal the original Chinese DisplayName/Description, v1 ImagePath, and Running: $($zcPost | ConvertTo-Json -Compress -Depth 6)"
    }
    Assert-R14V1Files -Sb $sbZc -Tag "R14Utf8Crash" -Label "R14 P3 #3 recovery"
    Remove-R12Sandbox -Sb $sbZc
    Write-Output "  PASS (R14 P3 #3): cross-process crash recovery restored the Chinese DisplayName/Description verbatim, v1 files, and Running"

    Remove-DirectoryTreeNoReparse -DirPath (Split-Path -Parent $BakStateRoot)
    Remove-DirectoryTreeNoReparse -DirPath (Split-Path -Parent $BakInstallRoot)
    Write-Output "  PASS: Install backup journal enabled crash/rollback recovery, prevented unrecorded .bak forgery, and kept ownership until final cleanup"
} finally {
    if (Test-Path -LiteralPath $Sandbox) {
        Remove-Item -LiteralPath $Sandbox -Recurse -Force -ErrorAction SilentlyContinue
    }
}

Write-Output "ALL_WINDOWS_PKG_LIFECYCLE_TESTS_PASSED"
exit 0
