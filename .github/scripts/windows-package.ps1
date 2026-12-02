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

# Probe the same !system launch as the product and a native 64-bit control.
# Keep both the benign test input and the empty NSIS output off the product tree.
$probe = (New-Item -ItemType Directory -Path (Join-Path $env:RUNNER_TEMP ([guid]::NewGuid().ToString('N')))).FullName
$savedModulePath = $env:PSModulePath
try {
    [IO.File]::WriteAllText("$probe/sample.txt", 'abc')
    @'
param($Phase, $Route)
$ErrorActionPreference = 'Stop'
$winPS = 'WindowsPowerShell\v1.0'
$windows = [Environment]::GetFolderPath('Windows')
$bits = [IntPtr]::Size * 8
$hostViews = @('System32')
if ($bits -eq 32) { $hostViews += 'SysWOW64' }
$hosts = foreach ($view in $hostViews) { "$windows\$view\$winPS" }
if ($hosts -notcontains $PSHOME -or $PSVersionTable.PSEdition -ne 'Desktop' -or
    $PSVersionTable.PSVersion.ToString(2) -ne '5.1' -or ($Route -eq 'native64' -and $bits -ne 64)) {
    throw 'Unexpected Windows PowerShell probe host'
}
$utility = 'Microsoft.PowerShell.Utility'
$homeView = [IO.Directory]::GetParent($PSHOME).Parent.Name
$roots = $env:PSModulePath -split ';'
$hasHome = $roots -contains "$PSHOME\Modules"
$hasCore = [bool]($roots -match '\\PowerShell\\7[^\\]*\\Modules\\?$')
$cmd = Get-Command Get-FileHash -ErrorAction SilentlyContinue
# Windows PowerShell can report PSHOME as the ModuleBase of a built-in
# function. Verify the original resolution against the OS manifest's export.
$moduleView = 'none'
foreach ($view in $hostViews) {
    $engine = "$windows\$view\$winPS"
    if ($cmd.Module.ModuleBase -in @($engine, "$engine\Modules\$utility")) { $moduleView = $view }
}
$inbox = $false
if ($cmd.CommandType -eq 'Function' -and $cmd.ModuleName -eq $utility -and $moduleView -ne 'none') {
    $definition = $cmd.Definition
    $manifest = "$PSHOME\Modules\$utility\$utility.psd1"
    $reference = Import-Module -Name $manifest -Force -PassThru -ErrorAction Stop
    $export = $reference.ExportedCommands['Get-FileHash']
    $inbox = $reference.Name -eq $utility -and $export.CommandType -eq 'Function' -and
        $definition -and $definition -ceq $export.Definition
}
$verified = $false
if ($inbox) {
    try {
        $hash = (& $cmd -Algorithm SHA256 -LiteralPath "$PSScriptRoot\sample.txt").Hash
        $verified = $hash -eq 'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad'
    } catch { $verified = $false }
}
$result = "module_probe phase=$Phase route=$Route desktop=5.1 bits=$bits host_view=$homeView home_root=$hasHome core_root=$hasCore found=$($null -ne $cmd) module_view=$moduleView inbox_utility=$inbox sample_ok=$verified"
[IO.File]::AppendAllText("$PSScriptRoot\$Phase.log", $result + [Environment]::NewLine)
if ($Phase -eq 'default' -and (!$verified -or $hasCore)) { exit 1 }
exit 0
'@ | Set-Content -Encoding ascii -LiteralPath "$probe/probe.ps1"
    @'
!define ARGS '-NoProfile -NonInteractive -ExecutionPolicy Bypass -File probe.ps1 ${PHASE}'
!system 'powershell.exe ${ARGS} product' = 0
!if /FileExists "$%SystemRoot%\Sysnative\WindowsPowerShell\v1.0\powershell.exe"
  !define NATIVE64 "$%SystemRoot%\Sysnative"
!else
  !define NATIVE64 "$%SystemRoot%\System32"
!endif
!system '"${NATIVE64}\WindowsPowerShell\v1.0\powershell.exe" ${ARGS} native64' = 0
Name probe
OutFile probe.exe
RequestExecutionLevel user
Section
SectionEnd
'@ | Set-Content -Encoding ascii -LiteralPath "$probe/probe.nsi"
    Write-Output "module_probe parent=$($PSVersionTable.PSEdition) version=$($PSVersionTable.PSVersion) bits=$([IntPtr]::Size * 8)"
    foreach ($phase in 'inherited', 'default') {
        if ($phase -eq 'default') {
            # Let Windows PowerShell reconstruct its own module roots at startup.
            Remove-Item -LiteralPath Env:PSModulePath -ErrorAction SilentlyContinue
            if ($null -ne $env:PSModulePath) { throw "Could not remove process PSModulePath" }
        }
        & $nsis /V2 "/DPHASE=$phase" "$probe/probe.nsi"
        $probeExit = $LASTEXITCODE
        if (Test-Path -LiteralPath "$probe/$phase.log") { Get-Content -LiteralPath "$probe/$phase.log" }
        if ($probeExit -ne 0) { throw "NSIS module probe phase=$phase exit=$probeExit" }
    }
    & ./packaging/windows/build-installer.ps1 -StageDir (Join-Path $env:RUNNER_TEMP "cg-pinned-assets") -MakeNsisExe $nsis -ServiceBin "$debugDir/claude-guard-service.exe" -UiBin "$debugDir/claude-guard-ui.exe" -ExpectedPubkeySha256 $expected
    if ($LASTEXITCODE -ne 0) { throw "NSIS build exit=$LASTEXITCODE" }
} finally {
    $env:PSModulePath = $savedModulePath
    Remove-Item -Recurse -Force -LiteralPath $probe
}
$file = Get-Item -LiteralPath "dist/windows/ClaudeGuard-0.1.0-windows-x64-setup.exe"
if (!$file.Length) { throw "Empty unsigned installer" }
$sha = (Get-FileHash -LiteralPath $file.FullName -Algorithm SHA256).Hash.ToLowerInvariant()
$signature = (Get-AuthenticodeSignature -LiteralPath $file.FullName).Status
Write-Output "Unsigned installer build_exit=0 bytes=$($file.Length) sha256=$sha signature=$signature"
if ($signature -ne "NotSigned") { throw "Unexpected installer signature status" }
