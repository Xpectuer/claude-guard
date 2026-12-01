; Claude Guard Windows x64 NSIS Installer Script
; Aligns with SPEC.md Section 8.2, Item #7 Decisions #3/#4, and Review R1 Hardening (P0-01, P1-05, P1-07):
; - Creates a fresh cryptographic-GUID admin-exclusive staging dir (D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA))
;   and verifies owner/DACL/no-reparse-point BEFORE unpacking or running any payload/script.
; - Never unpacks or executes directly in unverified %ProgramData%\ClaudeGuard.
; - Enforces release-trust-root verification of claude-guard-service.exe unless ALLOW_DEV_SERVICE=1.

Unicode True
!include "MUI2.nsh"
!include "x64.nsh"

!ifndef VERSION
  !define VERSION "0.1.0"
!endif
!ifndef STAGE_DIR
  !define STAGE_DIR "..\..\dist\stage-windows"
!endif
!ifndef SERVICE_BIN
  !define SERVICE_BIN "..\..\target\x86_64-pc-windows-msvc\release\claude-guard-service.exe"
!endif
!ifndef UI_BIN
  !define UI_BIN "..\..\apps\desktop\src-tauri\target\x86_64-pc-windows-msvc\release\claude-guard-ui.exe"
!endif
!ifndef ALLOW_DEV_SERVICE
  !define ALLOW_DEV_SERVICE "0"
!endif
!ifndef EXPECTED_PUBKEY_SHA256
  !define EXPECTED_PUBKEY_SHA256 ""
!endif

Name "Claude Guard"
!if "${ALLOW_DEV_SERVICE}" == "1"
  OutFile "..\..\dist\windows\ClaudeGuard-${VERSION}-windows-x64-dev-setup.exe"
!else
  OutFile "..\..\dist\windows\ClaudeGuard-${VERSION}-windows-x64-setup.exe"
!endif
InstallDir "$PROGRAMFILES64\ClaudeGuard"
InstallDirRegKey HKLM "Software\ClaudeGuard" "InstallDir"
RequestExecutionLevel admin
SetCompressor /SOLID lzma

!define UNINSTALL_REG_KEY "Software\Microsoft\Windows\CurrentVersion\Uninstall\ClaudeGuard"

Var AdminStageRoot

!insertmacro MUI_PAGE_WELCOME
!insertmacro MUI_PAGE_DIRECTORY
!insertmacro MUI_PAGE_INSTFILES
!insertmacro MUI_PAGE_FINISH

!insertmacro MUI_UNPAGE_CONFIRM
!insertmacro MUI_UNPAGE_INSTFILES

!insertmacro MUI_LANGUAGE "English"
!insertmacro MUI_LANGUAGE "SimpChinese"

!macro CreateAdminExclusiveStageDir OutVar Prefix
  System::Call 'ole32::CoCreateGuid(g .r1) i .r2'
  ${If} $2 != 0
    MessageBox MB_OK|MB_ICONSTOP "Failed generating cryptographic staging identifier."
    Abort
  ${EndIf}
  StrCpy ${OutVar} "$WINDIR\Temp\${Prefix}-$1"
  System::Call 'kernel32::SetEnvironmentVariableW(w "CG_STAGE_PATH", w "${OutVar}") i .r3'
  ${If} $3 == 0
    MessageBox MB_OK|MB_ICONSTOP "Failed binding staging path environment variable."
    Abort
  ${EndIf}
  nsExec::ExecToLog "powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -Command $\"$$ErrorActionPreference='Stop'; $$p=$$env:CG_STAGE_PATH; $$parent=Split-Path -Parent $$p; $$root=[System.IO.Path]::GetPathRoot($$p).TrimEnd('\'); $$cur=$$root; foreach($$seg in ($$parent.Substring($$root.Length)).Split('\',[System.StringSplitOptions]::RemoveEmptyEntries)){ $$cur=($$cur+'\'+$$seg); if((Get-Item -LiteralPath $$cur -Force).Attributes -band [System.IO.FileAttributes]::ReparsePoint){ throw ('Unsafe reparse point at '+$$cur) } }; if(Test-Path -LiteralPath $$p){ throw ('Staging path already exists: '+$$p) }; $$sec=New-Object System.Security.AccessControl.DirectorySecurity; $$sy=New-Object System.Security.Principal.SecurityIdentifier('S-1-5-18'); $$ba=New-Object System.Security.Principal.SecurityIdentifier('S-1-5-32-544'); $$sec.SetOwner($$ba); $$sec.SetAccessRuleProtection($$true,$$false); $$inh=[System.Security.AccessControl.InheritanceFlags]::ContainerInherit -bor [System.Security.AccessControl.InheritanceFlags]::ObjectInherit; $$prop=[System.Security.AccessControl.PropagationFlags]::None; $$full=[System.Security.AccessControl.FileSystemRights]::FullControl; $$sec.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule($$sy,$$full,$$inh,$$prop,[System.Security.AccessControl.AccessControlType]::Allow))); $$sec.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule($$ba,$$full,$$inh,$$prop,[System.Security.AccessControl.AccessControlType]::Allow))); [void][System.IO.Directory]::CreateDirectory($$p,$$sec); if((Get-Item -LiteralPath $$p -Force).Attributes -band [System.IO.FileAttributes]::ReparsePoint){ throw ('Staging dir is reparse point: '+$$p) }; $$acl=Get-Acl -LiteralPath $$p; if(-not $$acl.AreAccessRulesProtected){ throw 'Staging DACL protection not active' }; $$own=$$acl.GetOwner([System.Security.Principal.SecurityIdentifier]).Value; if($$own -notin @($$sy.Value,$$ba.Value)){ throw ('Unexpected staging owner: '+$$own) }$\""
  Pop $0
  System::Call 'kernel32::SetEnvironmentVariableW(w "CG_STAGE_PATH", n)'
  ${If} $0 != 0
    MessageBox MB_OK|MB_ICONSTOP "Failed creating hardened admin-only staging directory (exit $0). Installation aborted."
    Abort
  ${EndIf}
!macroend

Function .onInit
  ${IfNot} ${RunningX64}
    MessageBox MB_OK|MB_ICONSTOP "Claude Guard requires 64-bit Windows (x64)."
    Abort
  ${EndIf}
FunctionEnd

Section "Install" SecMain
  SetShellVarContext all

  ; 1. P0-01: Allocate & lock admin-only staging dir D:P(SY,BA) BEFORE unpacking ANY payload!
  !insertmacro CreateAdminExclusiveStageDir $AdminStageRoot "ClaudeGuard-Install"

  CreateDirectory "$AdminStageRoot\ui"
  CreateDirectory "$AdminStageRoot\bin"
  CreateDirectory "$AdminStageRoot\data"
  CreateDirectory "$AdminStageRoot\scripts"

  SetOutPath "$AdminStageRoot"
  File "..\assets-manifest.json"

  SetOutPath "$AdminStageRoot\ui"
  File "/oname=claude-guard-ui.exe" "${UI_BIN}"

  SetOutPath "$AdminStageRoot\bin"
  File "/oname=claude-guard-service.exe" "${SERVICE_BIN}"
  File "/oname=mihomo.exe" "${STAGE_DIR}\mihomo-windows-amd64.exe"

  SetOutPath "$AdminStageRoot\data"
  File "/oname=geoip.metadb" "${STAGE_DIR}\geoip.metadb"
  File "/oname=geosite.dat" "${STAGE_DIR}\geosite.dat"

  SetOutPath "$AdminStageRoot\scripts"
  File "install-service.ps1"
  File "uninstall-cleanup.ps1"

  ; 2. Run PowerShell installer strictly from locked $AdminStageRoot:
  ;    - verifies manifest + release-trust-root --print-build-info
  ;    - validates ancestors/targets (no reparse points, trusted owners, no non-admin write ACEs)
  ;    - stops prior service & confirms process exit (MARKED_FOR_DELETE check)
  ;    - hardens target directories with SetAccessRuleProtection($true,$false) BEFORE publishing files
  ;    - publishes files atomically, verifies destination hashes, and registers/starts service
  !if "${ALLOW_DEV_SERVICE}" == "1"
    !if "${EXPECTED_PUBKEY_SHA256}" != ""
      nsExec::ExecToLog 'powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "$AdminStageRoot\scripts\install-service.ps1" -StageDir "$AdminStageRoot" -InstallDir "$INSTDIR" -StateDir "$COMMONPROGRAMDATA\ClaudeGuard" -AllowDevService -ExpectedPubkeySha256 "${EXPECTED_PUBKEY_SHA256}"'
    !else
      nsExec::ExecToLog 'powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "$AdminStageRoot\scripts\install-service.ps1" -StageDir "$AdminStageRoot" -InstallDir "$INSTDIR" -StateDir "$COMMONPROGRAMDATA\ClaudeGuard" -AllowDevService'
    !endif
  !else
    !if "${EXPECTED_PUBKEY_SHA256}" != ""
      nsExec::ExecToLog 'powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "$AdminStageRoot\scripts\install-service.ps1" -StageDir "$AdminStageRoot" -InstallDir "$INSTDIR" -StateDir "$COMMONPROGRAMDATA\ClaudeGuard" -ExpectedPubkeySha256 "${EXPECTED_PUBKEY_SHA256}"'
    !else
      nsExec::ExecToLog 'powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "$AdminStageRoot\scripts\install-service.ps1" -StageDir "$AdminStageRoot" -InstallDir "$INSTDIR" -StateDir "$COMMONPROGRAMDATA\ClaudeGuard"'
    !endif
  !endif
  Pop $0

  SetOutPath "$WINDIR\Temp"
  RMDir /r "$AdminStageRoot"

  ${If} $0 != 0
    MessageBox MB_OK|MB_ICONSTOP "Failed configuring ClaudeGuardService securely (exit code $0). Installation aborted."
    Abort
  ${EndIf}

  ; 3. Write hardened Uninstaller inside already-hardened $INSTDIR and register shortcuts/ARP.
  WriteUninstaller "$INSTDIR\Uninstall.exe"
  nsExec::ExecToLog 'icacls.exe "$INSTDIR\Uninstall.exe" /inheritance:r /grant:r "*S-1-5-18:F" "*S-1-5-32-544:F" "*S-1-5-32-545:RX" /setowner "*S-1-5-32-544"'
  Pop $0
  ${If} $0 != 0
    MessageBox MB_OK|MB_ICONSTOP "Failed locking Uninstall.exe permissions (exit code $0). Installation aborted."
    Abort
  ${EndIf}

  CreateDirectory "$SMPROGRAMS\Claude Guard"
  CreateShortcut "$SMPROGRAMS\Claude Guard\Claude Guard.lnk" "$INSTDIR\claude-guard-ui.exe"
  CreateShortcut "$SMPROGRAMS\Claude Guard\Uninstall Claude Guard.lnk" "$INSTDIR\Uninstall.exe"
  CreateShortcut "$DESKTOP\Claude Guard.lnk" "$INSTDIR\claude-guard-ui.exe"

  WriteRegStr HKLM "Software\ClaudeGuard" "InstallDir" "$INSTDIR"
  WriteRegStr HKLM "${UNINSTALL_REG_KEY}" "DisplayName" "Claude Guard"
  WriteRegStr HKLM "${UNINSTALL_REG_KEY}" "DisplayVersion" "${VERSION}"
  WriteRegStr HKLM "${UNINSTALL_REG_KEY}" "Publisher" "Claude Guard Team"
  WriteRegStr HKLM "${UNINSTALL_REG_KEY}" "UninstallString" "$\"$INSTDIR\Uninstall.exe$\""
  WriteRegStr HKLM "${UNINSTALL_REG_KEY}" "QuietUninstallString" "$\"$INSTDIR\Uninstall.exe$\" /S"
  WriteRegDWORD HKLM "${UNINSTALL_REG_KEY}" "NoModify" 1
  WriteRegDWORD HKLM "${UNINSTALL_REG_KEY}" "NoRepair" 1
SectionEnd

Section "Uninstall"
  SetShellVarContext all

  ; 1. P0-01: Run uninstall script strictly from a fresh admin-only staging directory rather than
  ;    executing unverified scripts from %ProgramData%\ClaudeGuard.
  !insertmacro CreateAdminExclusiveStageDir $AdminStageRoot "ClaudeGuard-Uninstall"

  SetOutPath "$AdminStageRoot"
  File "uninstall-cleanup.ps1"

  nsExec::ExecToLog 'powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "$AdminStageRoot\uninstall-cleanup.ps1" -StateDir "$COMMONPROGRAMDATA\ClaudeGuard" -InstallDir "$INSTDIR"'
  Pop $0

  SetOutPath "$WINDIR\Temp"
  RMDir /r "$AdminStageRoot"

  ${If} $0 != 0
    MessageBox MB_OK|MB_ICONSTOP "Claude Guard service cleanup did not complete safely (exit code $0). Uninstall stopped so you can retry or reboot first."
    Abort
  ${EndIf}

  Delete "$DESKTOP\Claude Guard.lnk"
  Delete "$SMPROGRAMS\Claude Guard\Claude Guard.lnk"
  Delete "$SMPROGRAMS\Claude Guard\Uninstall Claude Guard.lnk"
  RMDir "$SMPROGRAMS\Claude Guard"

  Delete "$INSTDIR\claude-guard-ui.exe"
  Delete "$INSTDIR\Uninstall.exe"
  RMDir "$INSTDIR"

  DeleteRegKey HKLM "Software\ClaudeGuard"
  DeleteRegKey HKLM "${UNINSTALL_REG_KEY}"
SectionEnd
