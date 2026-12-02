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
    "Test-WindowsPinnedOfficialAssets",
    "Test-SignedTeamkeyEnvelopeFile",
    "Test-IsBakGuidName",
    "Test-IsPublishTempGuidName",
    "Get-TrustedRecordedBackupEntries",
    "Test-WindowsKnownSupportTreeEntries",
    "Test-WindowsLegacyRootLooksGenuine",
    "Assert-ProductDirectoryIdentity",
    "Write-ProductRootMarkerAtomic",
    "Write-InstallBackupJournalPayloadAtomic",
    "Save-InstallBackupJournalAtomic",
    "Recover-InterruptedInstallBackups",
    "Publish-VerifiedFileAtomic",
    "Invoke-PublishRollback",
    "Clear-PublishBackups",
    "Invoke-InstallFailureRollback"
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

    # Build a canary PE binary embedding static strings + `--print-build-info` that writes `$CanaryExecutedMarker`
    # if EVER executed. Proves install/uninstall ownership checks NEVER execute unverified candidate binaries!
    $CanaryExecutedMarker = Join-Path $Sandbox "canary-executed.flag"
    $CanaryFlagEscaped = $CanaryExecutedMarker.Replace("\", "\\")
    $RealPeSvc = Join-Path $Sandbox "canary-claude-guard-service.exe"
    $svcCode = @"
using System;
using System.IO;
public static class release_trust_root {}
public static class builtin_pubkey_b64 {}
public static class CanaryServiceMain {
    public static int Main(string[] args) {
        File.WriteAllText("$CanaryFlagEscaped", "EXECUTED");
        if (args.Length > 0 && args[0] == "--print-build-info") {
            Console.WriteLine("{\"target_os\":\"windows\",\"trust_root_mode\":\"dev\",\"release_trust_root\":false,\"pubkey_sha256\":\"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\",\"builtin_pubkey_b64\":\"WJg/J6r1cM2K8vG3N4w6T1u7y0b3c5d7e9f1a3b5c78=\"}");
            return 0;
        }
        return 0;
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
    try {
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
        [void](Assert-ProductDirectoryIdentity -TargetPath $OfficialSimRoot -OfficialDefaultPath $OfficialSimRoot -Label "StateDir" -RequireExistingOwnershipProof)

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
    if ($null -eq $missingRes -or (-not $missingRes.Valid) -or $missingRes.Exists -or $missingRes.Entries.Count -ne 0) {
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
    if ((Get-ChildItem -LiteralPath (Join-Path $BakStateRoot "bin") -Filter ".bak-*" -Force).Count -ne 0 -or
        (Get-ChildItem -LiteralPath $BakInstallRoot -Filter ".bak-*" -Force).Count -ne 0 -or
        (Test-Path -LiteralPath $script:InstallBackupJournalPath)) {
        throw "Leftover .bak-<GUID> or install-backups.json remained after Recover-InterruptedInstallBackups!"
    }

    # Verify Remove-StateDirVolatileArtifacts cleans committed journaled backups + install-backups.json cleanly during uninstall!
    $script:PublishedRollbackLog = [System.Collections.ArrayList]::new()
    Publish-VerifiedFileAtomic -SourcePath $bStagedNew -DestinationPath $bSvc -BackupJournalPath $script:InstallBackupJournalPath -AllowUsersReadExecute
    Remove-StateDirVolatileArtifacts -StateDirPath $BakStateRoot -InstallDirPath $BakInstallRoot
    if ((Get-ChildItem -LiteralPath (Join-Path $BakStateRoot "bin") -Filter ".bak-*" -Force).Count -ne 0 -or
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
        if ((Get-ChildItem -LiteralPath (Join-Path $BakStateRoot "bin") -Filter ".bak-*" -Force).Count -ne 0 -or (Test-Path -LiteralPath $script:InstallBackupJournalPath)) {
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
            if (Test-Path -LiteralPath "Function:\$fnName") {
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
    [System.IO.File]::WriteAllText($tmp1, "tmp1", [System.Text.Encoding]::ASCII); Set-ExactProtectedFileAcl -Path $tmp1
    [System.IO.File]::WriteAllText($tmp2, "tmp2", [System.Text.Encoding]::ASCII); Set-ExactProtectedFileAcl -Path $tmp2
    [System.IO.File]::WriteAllText($rbk2, "rbk2", [System.Text.Encoding]::ASCII); Set-ExactProtectedFileAcl -Path $rbk2

    $crashEntries = @(
        @{ Dest = $r9Svc; Backup = $bak0; TempPaths = @($tmp0); Rx = $true; HadExisting = $true; State = "applied" },
        @{ Dest = $r9Geoip; Backup = $null; TempPaths = @($tmp1); Rx = $false; HadExisting = $false; State = "applied" },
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

    Remove-DirectoryTreeNoReparse -DirPath (Split-Path -Parent $BakStateRoot)
    Remove-DirectoryTreeNoReparse -DirPath (Split-Path -Parent $BakInstallRoot)
    Write-Output "  PASS: Install backup journal enabled crash/rollback recovery, prevented unrecorded .bak forgery, and kept ownership until final cleanup"
} finally {
    if (Test-Path -LiteralPath $Sandbox) {
        Remove-Item -LiteralPath $Sandbox -Recurse -Force -ErrorAction SilentlyContinue
    }
}

Write-Output "ALL_WINDOWS_PKG_LIFECYCLE_TESTS_PASSED"
