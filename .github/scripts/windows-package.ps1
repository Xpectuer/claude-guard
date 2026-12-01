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

$nsis = (Get-Command makensis.exe -ErrorAction SilentlyContinue).Source
if (!$nsis) {
    $dirs = @(${env:ProgramFiles(x86)}, $env:ProgramFiles, $env:ChocolateyInstall)
    $nsis = $dirs | Where-Object { $_ } | ForEach-Object {
        Join-Path $_ "NSIS/makensis.exe"
        Join-Path $_ "bin/makensis.exe"
    } | Where-Object { Test-Path $_ -PathType Leaf } | Select-Object -First 1
}
if (!$nsis) {
    $localTools = @(
        "$env:LOCALAPPDATA\tauri\NSIS",
        "$env:LOCALAPPDATA\electron-builder\Cache\nsis",
        "$env:ProgramFiles\WinGet\Packages\NSIS*",
        "$env:ChocolateyInstall\lib\nsis*",
        "$env:RUNNER_TOOL_CACHE\nsis*",
        "$env:SystemDrive\msys64\mingw64\bin",
        "$env:SystemDrive\msys64\ucrt64\bin"
    )
    $nsis = Get-ChildItem -Path $localTools -Filter makensis.exe -File -Recurse -ErrorAction SilentlyContinue |
        Select-Object -First 1 -ExpandProperty FullName
}
if (!$nsis) { throw "No local makensis in PATH, Program Files, WinGet, MSYS2 or tool caches; no approved portable archive supplied" }

& $nsis /VERSION
if ($LASTEXITCODE -ne 0) { throw "makensis version check exit=$LASTEXITCODE" }
[void](New-Item -ItemType Directory -Force dist/windows)
$debugDir = "target/$env:CARGO_BUILD_TARGET/debug"
$inputs = Get-Content (Join-Path $env:RUNNER_TEMP "cg-build-inputs.json") -Raw | ConvertFrom-Json
$pubBytes = [Convert]::FromBase64String($inputs.CLAUDE_GUARD_ADMIN_PUBKEY_B64)
$expected = [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($pubBytes)).ToLowerInvariant()
& ./packaging/windows/build-installer.ps1 -StageDir (Join-Path $env:RUNNER_TEMP "cg-pinned-assets") -MakeNsisExe $nsis -ServiceBin "$debugDir/claude-guard-service.exe" -UiBin "$debugDir/claude-guard-ui.exe" -ExpectedPubkeySha256 $expected
if ($LASTEXITCODE -ne 0) { throw "NSIS build exit=$LASTEXITCODE" }
$file = Get-Item -LiteralPath "dist/windows/ClaudeGuard-0.1.0-windows-x64-setup.exe"
if (!$file.Length) { throw "Empty unsigned installer" }
Write-Output "Unsigned installer build_exit=0 bytes=$($file.Length)"
