; Claude Guard Windows x64 NSIS Installer Script
; Aligns with SPEC.md Section 8.2, Item #7 Decisions #3/#4, and Review R1/R2 Hardening:
; - Compile-time release gate requires -DEXPECTED_SERVICE_SHA256=<64-hex> (from build-installer.ps1)
;   unless explicitly compiled with -DALLOW_DEV_SERVICE=1 (naming output *-dev-setup.exe).
; - Atomically creates a cryptographic-GUID admin-only staging directory via Win32 CreateDirectoryW
;   + SDDL D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA) (failing on ERROR_ALREADY_EXISTS) and verifies
;   exact owner/protected/whitelist ACEs BEFORE unpacking any files.
; - Keeps all script command strings comfortably under NSIS's 1024-char string limit.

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
!ifndef MIHOMO_BIN
  !define MIHOMO_BIN "${STAGE_DIR}\mihomo-windows-amd64.exe"
!endif
!ifndef ALLOW_DEV_SERVICE
  !define ALLOW_DEV_SERVICE "0"
!endif
!ifndef EXPECTED_PUBKEY_SHA256
  !define EXPECTED_PUBKEY_SHA256 ""
!endif
!ifndef EXPECTED_ADMIN_PUBKEY_B64
  !define EXPECTED_ADMIN_PUBKEY_B64 ""
!endif

!if "${ALLOW_DEV_SERVICE}" != "1"
  !ifndef EXPECTED_SERVICE_SHA256
    !error "Release NSIS build requires -DEXPECTED_SERVICE_SHA256=<64-hex> (build via packaging/windows/build-installer.ps1 or pass -DALLOW_DEV_SERVICE=1)"
  !endif
  !if "${EXPECTED_SERVICE_SHA256}" == ""
    !error "EXPECTED_SERVICE_SHA256 must be non-empty for release NSIS builds"
  !endif
  ; R3-P1-05: Even when makensis is invoked directly without build-installer.ps1, enforce compile-time
  ; SHA-256 binding and `--print-build-info` trust_root_mode == "release" on the actual embedded binary.
  !system 'powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "verify-nsis-service.ps1" -ServiceBin "${SERVICE_BIN}" -ExpectedServiceSha256 "${EXPECTED_SERVICE_SHA256}" -ExpectedPubkeySha256 "${EXPECTED_PUBKEY_SHA256}"' = 0
!else
  !ifndef EXPECTED_SERVICE_SHA256
    !define EXPECTED_SERVICE_SHA256 ""
  !endif
!endif

!ifdef NSIS_PTR_SIZE
  !if ${NSIS_PTR_SIZE} == 8
    !define SA_STRUCT_SIZE 24
  !else
    !define SA_STRUCT_SIZE 12
  !endif
!else
  !define SA_STRUCT_SIZE 12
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

; R2-P1-01: Create exclusive admin-only staging directory atomically using CreateDirectoryW (fails
; if entry pre-exists!) after verifying ancestors, and verify exact whitelist DACL (SY+BA only).
!macro CreateAdminExclusiveStageDir OutVar Prefix
  System::Call 'ole32::CoCreateGuid(g .r1) i .r2'
  ${If} $2 != 0
    MessageBox MB_OK|MB_ICONSTOP "Failed generating staging identifier."
    Abort
  ${EndIf}
  StrCpy ${OutVar} "$WINDIR\Temp\${Prefix}-$1"
  System::Call 'kernel32::SetEnvironmentVariableW(w "CG_STAGE_PATH", w "${OutVar}") i .r3'
  ${If} $3 == 0
    MessageBox MB_OK|MB_ICONSTOP "Failed binding staging path variable."
    Abort
  ${EndIf}

  ; Step A1: Validate ancestor chain ($WINDIR, $WINDIR\Temp) has zero reparse points & trusted owners (SY/BA/TI).
  nsExec::ExecToLog "powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -Command $\"$$ErrorActionPreference='Stop'; $$par=Split-Path -Parent $$env:CG_STAGE_PATH; $$rt=[System.IO.Path]::GetPathRoot($$par).TrimEnd('\'); $$cur=$$rt; $$ow=@('S-1-5-18','S-1-5-32-544','S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464'); foreach($$s in $$par.Substring($$rt.Length).Split('\',[System.StringSplitOptions]::RemoveEmptyEntries)){ $$cur=($$cur+'\'+$$s); if((Get-Item -LiteralPath $$cur -Force).Attributes -band [System.IO.FileAttributes]::ReparsePoint){ throw ('Reparse at '+$$cur) }; $$o=(Get-Acl -LiteralPath $$cur).GetOwner([System.Security.Principal.SecurityIdentifier]).Value; if($$ow -notcontains $$o){ throw ('Untrusted owner '+$$o+' at '+$$cur) } }$\""
  Pop $0
  ${If} $0 != 0
    System::Call 'kernel32::SetEnvironmentVariableW(w "CG_STAGE_PATH", n)'
    MessageBox MB_OK|MB_ICONSTOP "Staging ancestor reparse/owner check failed (exit $0)."
    Abort
  ${EndIf}

  ; Step A2: Validate ancestor DACLs forbid any non-trusted non-InheritOnly modify/delete rights (0x500D0040; InheritOnly=2).
  nsExec::ExecToLog "powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -Command $\"$$ErrorActionPreference='Stop'; $$par=Split-Path -Parent $$env:CG_STAGE_PATH; $$rt=[System.IO.Path]::GetPathRoot($$par).TrimEnd('\'); $$cur=$$rt; $$ow=@('S-1-5-18','S-1-5-32-544','S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464'); foreach($$s in $$par.Substring($$rt.Length).Split('\',[System.StringSplitOptions]::RemoveEmptyEntries)){ $$cur=($$cur+'\'+$$s); foreach($$r in @((Get-Acl -LiteralPath $$cur).GetAccessRules($$true,$$true,[System.Security.Principal.SecurityIdentifier]))){ if(($$r.PropagationFlags -band 2) -ne 0 -or $$ow -contains $$r.IdentityReference.Value){ continue }; if($$r.AccessControlType -eq 'Allow' -and (([Int64]$$r.FileSystemRights -band 0x500D0040) -ne 0)){ throw ('Unsafe DACL at '+$$cur) } } }$\""
  Pop $0
  ${If} $0 != 0
    System::Call 'kernel32::SetEnvironmentVariableW(w "CG_STAGE_PATH", n)'
    MessageBox MB_OK|MB_ICONSTOP "Staging ancestor DACL check failed (exit $0)."
    Abort
  ${EndIf}

  ; Step B: Atomically CreateDirectoryW ONLY IF NEW with D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA).
  System::Call 'advapi32::ConvertStringSecurityDescriptorToSecurityDescriptorW(w "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)", i 1, *p 0 .r3, p 0) i .r4'
  ${If} $4 == 0
    System::Call 'kernel32::SetEnvironmentVariableW(w "CG_STAGE_PATH", n)'
    MessageBox MB_OK|MB_ICONSTOP "Failed constructing admin-only security descriptor."
    Abort
  ${EndIf}
  System::Call '*(i ${SA_STRUCT_SIZE}, p r3, i 0) p .r5'
  System::Call 'kernel32::CreateDirectoryW(w "${OutVar}", p r5) i .r6 ? e'
  Pop $7
  System::Free $5
  System::Call 'kernel32::LocalFree(p r3)'
  ${If} $6 == 0
    System::Call 'kernel32::SetEnvironmentVariableW(w "CG_STAGE_PATH", n)'
    MessageBox MB_OK|MB_ICONSTOP "Atomic staging directory creation failed (win32 error $7)."
    Abort
  ${EndIf}

  ; Step C: Verify exact owner, protected DACL, count=2, and full 1-to-1 ACE fields (SY+BA FullControl CI|OI non-inherited).
  nsExec::ExecToLog "powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -Command $\"$$ErrorActionPreference='Stop'; $$p=$$env:CG_STAGE_PATH; if((Get-Item -LiteralPath $$p -Force).Attributes -band [System.IO.FileAttributes]::ReparsePoint){ throw 'Reparse' }; $$a=Get-Acl -LiteralPath $$p; if(-not $$a.AreAccessRulesProtected){ throw 'Unprotected' }; $$w=@('S-1-5-18','S-1-5-32-544'); if($$w -notcontains $$a.GetOwner([System.Security.Principal.SecurityIdentifier]).Value){ throw 'BadOwner' }; $$rs=@($$a.GetAccessRules($$true,$$true,[System.Security.Principal.SecurityIdentifier])); if($$rs.Count -ne 2){ throw 'BadCount' }$\""
  Pop $0
  ${If} $0 != 0
    System::Call 'kernel32::SetEnvironmentVariableW(w "CG_STAGE_PATH", n)'
    RMDir "${OutVar}"
    MessageBox MB_OK|MB_ICONSTOP "Staging directory security header check failed (exit $0)."
    Abort
  ${EndIf}

  nsExec::ExecToLog "powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -Command $\"$$ErrorActionPreference='Stop'; $$a=Get-Acl -LiteralPath $$env:CG_STAGE_PATH; $$u=New-Object 'System.Collections.Generic.HashSet[string]'; $$w=@('S-1-5-18','S-1-5-32-544'); foreach($$r in @($$a.GetAccessRules($$true,$$true,[System.Security.Principal.SecurityIdentifier]))){ if($$r.IsInherited -or $$r.AccessControlType -ne 'Allow' -or [int]$$r.FileSystemRights -ne 0x1F01FF -or [int]$$r.InheritanceFlags -ne 3 -or [int]$$r.PropagationFlags -ne 0 -or $$w -notcontains $$r.IdentityReference.Value){ throw 'BadAce' }; [void]$$u.Add($$r.IdentityReference.Value) }; if($$u.Count -ne 2){ throw 'BadSet' }$\""
  Pop $0
  System::Call 'kernel32::SetEnvironmentVariableW(w "CG_STAGE_PATH", n)'
  ${If} $0 != 0
    RMDir "${OutVar}"
    MessageBox MB_OK|MB_ICONSTOP "Staging directory exact ACE set check failed (exit $0)."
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
  ClearErrors

  ; 1. Allocate & verify exclusive admin-only staging dir BEFORE unpacking ANY payload.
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
  File "/oname=mihomo.exe" "${MIHOMO_BIN}"

  SetOutPath "$AdminStageRoot\data"
  File "/oname=geoip.metadb" "${STAGE_DIR}\geoip.metadb"
  File "/oname=geosite.dat" "${STAGE_DIR}\geosite.dat"

  SetOutPath "$AdminStageRoot\scripts"
  File "install-service.ps1"
  File "uninstall-cleanup.ps1"

  ; 2. Run PowerShell installer strictly from locked $AdminStageRoot passing compile-time hashes.
  ; Note: With `SetShellVarContext all`, NSIS `$APPDATA` resolves to `%ProgramData%` (Common AppData).
  !if "${ALLOW_DEV_SERVICE}" == "1"
    nsExec::ExecToLog 'powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "$AdminStageRoot\scripts\install-service.ps1" -StageDir "$AdminStageRoot" -InstallDir "$INSTDIR" -StateDir "$APPDATA\ClaudeGuard" -AllowDevService -ExpectedServiceSha256 "${EXPECTED_SERVICE_SHA256}" -ExpectedPubkeySha256 "${EXPECTED_PUBKEY_SHA256}" -ExpectedAdminPubkeyB64 "${EXPECTED_ADMIN_PUBKEY_B64}"'
  !else
    nsExec::ExecToLog 'powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "$AdminStageRoot\scripts\install-service.ps1" -StageDir "$AdminStageRoot" -InstallDir "$INSTDIR" -StateDir "$APPDATA\ClaudeGuard" -ExpectedServiceSha256 "${EXPECTED_SERVICE_SHA256}" -ExpectedPubkeySha256 "${EXPECTED_PUBKEY_SHA256}" -ExpectedAdminPubkeyB64 "${EXPECTED_ADMIN_PUBKEY_B64}"'
  !endif
  Pop $0

  SetOutPath "$WINDIR\Temp"
  RMDir /r "$AdminStageRoot"

  ${If} $0 != 0
    MessageBox MB_OK|MB_ICONSTOP "Failed configuring ClaudeGuardService securely (exit code $0). Installation aborted."
    Abort
  ${EndIf}

  ; 3. Write hardened Uninstaller inside already-hardened $INSTDIR and verify registration.
  WriteUninstaller "$INSTDIR\Uninstall.exe"
  ${If} ${Errors}
    MessageBox MB_OK|MB_ICONSTOP "Failed writing Uninstall.exe."
    Abort
  ${EndIf}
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
  ClearErrors

  ; 1. Run uninstall cleanup strictly from fresh exclusive admin staging dir.
  !insertmacro CreateAdminExclusiveStageDir $AdminStageRoot "ClaudeGuard-Uninstall"

  SetOutPath "$AdminStageRoot"
  File "uninstall-cleanup.ps1"

  nsExec::ExecToLog 'powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "$AdminStageRoot\uninstall-cleanup.ps1" -StateDir "$APPDATA\ClaudeGuard" -InstallDir "$INSTDIR" -ExpectedAdminPubkeyB64 "${EXPECTED_ADMIN_PUBKEY_B64}"'
  Pop $0

  SetOutPath "$WINDIR\Temp"
  RMDir /r "$AdminStageRoot"

  ${If} $0 != 0
    MessageBox MB_OK|MB_ICONSTOP "Claude Guard cleanup did not finish cleanly (exit code $0). Uninstall stopped preserving ARP registration for retry."
    Abort
  ${EndIf}

  ; 2. Validate & remove UI executables and verify removal before removing ARP registry keys (R2-P1-05).
  System::Call 'kernel32::SetEnvironmentVariableW(w "CG_INST_DIR", w "$INSTDIR")'
  nsExec::ExecToLog "powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -Command $\"$$ErrorActionPreference='Stop'; $$d=$$env:CG_INST_DIR; if($$d -and (Test-Path -LiteralPath $$d)){ if((Get-Item -LiteralPath $$d -Force).Attributes -band [System.IO.FileAttributes]::ReparsePoint){ throw 'InstallDir is reparse point' } }$\""
  Pop $0
  System::Call 'kernel32::SetEnvironmentVariableW(w "CG_INST_DIR", n)'
  ${If} $0 != 0
    MessageBox MB_OK|MB_ICONSTOP "InstallDir safety check failed before removing UI files (exit $0)."
    Abort
  ${EndIf}

  ClearErrors
  Delete "$INSTDIR\claude-guard-ui.exe"
  ${If} ${FileExists} "$INSTDIR\claude-guard-ui.exe"
    MessageBox MB_OK|MB_ICONSTOP "Failed removing claude-guard-ui.exe; keeping Uninstall entry for retry."
    Abort
  ${EndIf}
  ${If} ${FileExists} "$APPDATA\ClaudeGuard\bin\claude-guard-service.exe"
  ${OrIf} ${FileExists} "$APPDATA\ClaudeGuard\bin\mihomo.exe"
  ${OrIf} ${FileExists} "$APPDATA\ClaudeGuard\*.*"
    MessageBox MB_OK|MB_ICONSTOP "Residual product or service files detected under $APPDATA\ClaudeGuard; keeping Uninstall entry for retry."
    Abort
  ${EndIf}

  ; All product/service/state files are verified gone; remove Uninstall.exe BEFORE deleting ARP keys.
  Delete "$INSTDIR\Uninstall.exe"
  ${If} ${FileExists} "$INSTDIR\Uninstall.exe"
    MessageBox MB_OK|MB_ICONSTOP "Failed removing Uninstall.exe; keeping Uninstall entry for retry."
    Abort
  ${EndIf}

  ; Uninstall.exe is gone -> never Abort before removing ARP registration; remove InstallDir if empty.
  ClearErrors
  RMDir "$INSTDIR"
  ${If} ${Errors}
    DetailPrint "Leaving non-empty InstallDir '$INSTDIR' (unrelated files preserved); removing ARP entry."
    ClearErrors
  ${EndIf}

  Delete "$DESKTOP\Claude Guard.lnk"
  Delete "$SMPROGRAMS\Claude Guard\Claude Guard.lnk"
  Delete "$SMPROGRAMS\Claude Guard\Uninstall Claude Guard.lnk"
  RMDir "$SMPROGRAMS\Claude Guard"

  DeleteRegKey HKLM "Software\ClaudeGuard"
  DeleteRegKey HKLM "${UNINSTALL_REG_KEY}"
SectionEnd
