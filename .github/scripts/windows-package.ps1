param([ValidateSet("Parse", "Build")][string]$Mode)
$ErrorActionPreference = "Stop"
if ($Mode -eq "Parse") {
    $files = @(Get-ChildItem -File packaging/windows/*.ps1)
    if ($files.Count -ne 4) { throw "Unexpected packaging script count" }
    foreach ($file in $files) {
        $errors = $null
        [void][System.Management.Automation.Language.Parser]::ParseFile($file.FullName, [ref]$null, [ref]$errors)
        if ($errors.Count) { throw "Syntax errors in $($file.Name)" }
        Write-Output "$($file.Name) parse_exit=0"
    }
    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    if ($id.IsSystem) { throw "LocalSystem is outside this probe" }
    $principal = [Security.Principal.WindowsPrincipal]::new($id)
    $admin = $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
    Write-Output "Runner default identity LocalSystem=False administrative_token=$admin"
    exit 0
}

function Find-MakeNsis {
    $command = Get-Command makensis.exe -ErrorAction SilentlyContinue
    if ($command) { return $command.Source }
    $dirs = @(${env:ProgramFiles(x86)}, $env:ProgramFiles, $env:ChocolateyInstall)
    $nsis = $dirs | Where-Object { $_ } | ForEach-Object {
        Join-Path $_ "NSIS/makensis.exe"
        Join-Path $_ "bin/makensis.exe"
    } | Where-Object { Test-Path $_ -PathType Leaf } | Select-Object -First 1
    if ($nsis) { return $nsis }
    $localTools = @(
        "$env:LOCALAPPDATA\tauri\NSIS",
        "$env:LOCALAPPDATA\electron-builder\Cache\nsis",
        "$env:ProgramFiles\WinGet\Packages\NSIS*",
        "$env:ChocolateyInstall\lib\nsis*",
        "$env:RUNNER_TOOL_CACHE\nsis*",
        "$env:SystemDrive\msys64\mingw64\bin",
        "$env:SystemDrive\msys64\ucrt64\bin"
    )
    Get-ChildItem -Path $localTools -Filter makensis.exe -File -Recurse -ErrorAction SilentlyContinue |
        Select-Object -First 1 -ExpandProperty FullName
}

$source = "runner"
$nsis = Find-MakeNsis
if (!$nsis -and (Get-Command choco.exe -ErrorAction SilentlyContinue)) {
    $source = "Chocolatey-community"
    & choco.exe install nsis --version=3.11.0 -y --no-progress --source=https://community.chocolatey.org/api/v2/ | Out-Null
    $installCode = $LASTEXITCODE
    Write-Output "NSIS install source=$source package=nsis requested=3.11.0 exit=$installCode"
    if ($installCode -eq 0) { $nsis = Find-MakeNsis }
}
if (!$nsis) {
    $source = "NSIS-SourceForge-portable"
    $archive = Join-Path $env:RUNNER_TEMP "nsis-3.11.zip"
    $uri = "https://downloads.sourceforge.net/project/nsis/NSIS%203/3.11/nsis-3.11.zip"
    Invoke-WebRequest -Uri $uri -OutFile $archive
    $hash = (Get-FileHash -Algorithm SHA256 -LiteralPath $archive).Hash.ToLowerInvariant()
    if ($hash -ne "c7d27f780ddb6cffb4730138cd1591e841f4b7edb155856901cdf5f214394fa1") {
        throw "NSIS portable tool archive digest mismatch"
    }
    $tools = Join-Path $env:RUNNER_TEMP "nsis-portable"
    Expand-Archive -LiteralPath $archive -DestinationPath $tools
    $env:NSISDIR = Join-Path $tools "nsis-3.11"
    $nsis = (Get-Item -LiteralPath (Join-Path $env:NSISDIR "Bin/makensis.exe")).FullName
    Write-Output "NSIS install source=$source package=nsis requested=3.11 exit=0 sha256=$hash"
}

$version = & $nsis /VERSION
if ($LASTEXITCODE -ne 0) { throw "makensis version check exit=$LASTEXITCODE" }
Write-Output "NSIS compiler source=$source version=$version version_exit=0"
[void](New-Item -ItemType Directory -Force dist/windows)
$debugDir = "target/$env:CARGO_BUILD_TARGET/debug"
$inputs = Get-Content (Join-Path $env:RUNNER_TEMP "cg-build-inputs.json") -Raw | ConvertFrom-Json
$pubBytes = [Convert]::FromBase64String($inputs.CLAUDE_GUARD_ADMIN_PUBKEY_B64)
$expected = [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($pubBytes)).ToLowerInvariant()
& ./packaging/windows/build-installer.ps1 -StageDir (Join-Path $env:RUNNER_TEMP "cg-pinned-assets") -MakeNsisExe $nsis -ServiceBin "$debugDir/claude-guard-service.exe" -UiBin "$debugDir/claude-guard-ui.exe" -ExpectedPubkeySha256 $expected
if ($LASTEXITCODE -ne 0) { throw "NSIS build exit=$LASTEXITCODE" }
$file = Get-Item -LiteralPath "dist/windows/ClaudeGuard-0.1.0-windows-x64-setup.exe"
if (!$file.Length) { throw "Empty unsigned installer" }
$sha = (Get-FileHash -LiteralPath $file.FullName -Algorithm SHA256).Hash.ToLowerInvariant()
$signature = (Get-AuthenticodeSignature -LiteralPath $file.FullName).Status
Write-Output "Unsigned installer build_exit=0 bytes=$($file.Length) sha256=$sha signature=$signature"
if ($signature -ne "NotSigned") { throw "Unexpected installer signature status" }
