; Claude Guard Windows x64 NSIS Installer Script
; Aligns with SPEC.md Section 8.2 and Item #7 Decisions #3/#4:
; - Installs claude-guard-ui.exe under $PROGRAMFILES64\ClaudeGuard
; - Installs claude-guard-service.exe, mihomo.exe (embedded go:embed Wintun; no external wintun.dll),
;   geoip.metadb, geosite.dat, and assets-manifest.json under $COMMONPROGRAMDATA\ClaudeGuard
; - Hardens %ProgramData%\ClaudeGuard ACLs via icacls and registers ClaudeGuardService (LocalSystem, --service)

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

Name "Claude Guard"
OutFile "..\..\dist\windows\ClaudeGuard-${VERSION}-windows-x64-setup.exe"
InstallDir "$PROGRAMFILES64\ClaudeGuard"
InstallDirRegKey HKLM "Software\ClaudeGuard" "InstallDir"
RequestExecutionLevel admin
SetCompressor /SOLID lzma

!define UNINSTALL_REG_KEY "Software\Microsoft\Windows\CurrentVersion\Uninstall\ClaudeGuard"

!insertmacro MUI_PAGE_WELCOME
!insertmacro MUI_PAGE_DIRECTORY
!insertmacro MUI_PAGE_INSTFILES
!insertmacro MUI_PAGE_FINISH

!insertmacro MUI_UNPAGE_CONFIRM
!insertmacro MUI_UNPAGE_INSTFILES

!insertmacro MUI_LANGUAGE "English"
!insertmacro MUI_LANGUAGE "SimpChinese"

Function .onInit
  ${IfNot} ${RunningX64}
    MessageBox MB_OK|MB_ICONSTOP "Claude Guard requires 64-bit Windows (x64)."
    Abort
  ${EndIf}
FunctionEnd

Section "Install" SecMain
  SetShellVarContext all

  ; 1. Install Desktop UI to %ProgramFiles%\ClaudeGuard
  SetOutPath "$INSTDIR"
  File "/oname=claude-guard-ui.exe" "${UI_BIN}"

  ; 2. Install privileged daemon + mihomo.exe (embedded Wintun) + offline Geo DBs into %ProgramData%\ClaudeGuard
  CreateDirectory "$COMMONPROGRAMDATA\ClaudeGuard"
  CreateDirectory "$COMMONPROGRAMDATA\ClaudeGuard\bin"
  CreateDirectory "$COMMONPROGRAMDATA\ClaudeGuard\data"
  CreateDirectory "$COMMONPROGRAMDATA\ClaudeGuard\logs"
  CreateDirectory "$COMMONPROGRAMDATA\ClaudeGuard\scripts"

  SetOutPath "$COMMONPROGRAMDATA\ClaudeGuard"
  File "..\assets-manifest.json"

  SetOutPath "$COMMONPROGRAMDATA\ClaudeGuard\bin"
  File "/oname=claude-guard-service.exe" "${SERVICE_BIN}"
  File "/oname=mihomo.exe" "${STAGE_DIR}\mihomo-windows-amd64.exe"

  SetOutPath "$COMMONPROGRAMDATA\ClaudeGuard\data"
  File "/oname=geoip.metadb" "${STAGE_DIR}\geoip.metadb"
  File "/oname=geosite.dat" "${STAGE_DIR}\geosite.dat"

  SetOutPath "$COMMONPROGRAMDATA\ClaudeGuard\scripts"
  File "install-service.ps1"
  File "uninstall-cleanup.ps1"

  ; 3. Tighten ACLs, verify SHA-256 digests, register & start ClaudeGuardService
  nsExec::ExecToLog 'powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "$COMMONPROGRAMDATA\ClaudeGuard\scripts\install-service.ps1" -InstallDir "$INSTDIR" -StateDir "$COMMONPROGRAMDATA\ClaudeGuard"'
  Pop $0
  ${If} $0 != 0
    MessageBox MB_OK|MB_ICONSTOP "Failed configuring ClaudeGuardService (exit code $0). Installation aborted."
    Abort
  ${EndIf}

  ; 4. Shortcuts & Add/Remove Programs registration
  CreateDirectory "$SMPROGRAMS\Claude Guard"
  CreateShortcut "$SMPROGRAMS\Claude Guard\Claude Guard.lnk" "$INSTDIR\claude-guard-ui.exe"
  CreateShortcut "$SMPROGRAMS\Claude Guard\Uninstall Claude Guard.lnk" "$INSTDIR\Uninstall.exe"
  CreateShortcut "$DESKTOP\Claude Guard.lnk" "$INSTDIR\claude-guard-ui.exe"

  WriteUninstaller "$INSTDIR\Uninstall.exe"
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

  ; Stop running desktop UI if open
  nsExec::ExecToLog 'taskkill /F /IM claude-guard-ui.exe'
  Pop $0

  ; Stop/delete ClaudeGuardService, terminate mihomo.exe, clean Wintun routes, remove %ProgramData%\ClaudeGuard, flush DNS
  nsExec::ExecToLog 'powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "$COMMONPROGRAMDATA\ClaudeGuard\scripts\uninstall-cleanup.ps1" -StateDir "$COMMONPROGRAMDATA\ClaudeGuard"'
  Pop $0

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
