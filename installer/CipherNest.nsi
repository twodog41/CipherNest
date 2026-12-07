Unicode True
!include "MUI2.nsh"

!define APP_NAME "CipherNest"
!define APP_VERSION "2026.10.22-1"

Name "${APP_NAME}"
OutFile "..\CipherNest-Setup.exe"
InstallDir "$LOCALAPPDATA\Programs\${APP_NAME}"
InstallDirRegKey HKCU "Software\${APP_NAME}" "InstallDir"
RequestExecutionLevel user
SetCompressor /SOLID lzma
BrandingText "CipherNest · 完全离线密码保险库"
VIProductVersion "2026.10.22.1"
VIAddVersionKey /LANG=2052 "ProductName" "${APP_NAME}"
VIAddVersionKey /LANG=2052 "FileDescription" "CipherNest 安装程序"
VIAddVersionKey /LANG=2052 "FileVersion" "${APP_VERSION}"
VIAddVersionKey /LANG=2052 "LegalCopyright" "Copyright © 2026 CipherNest contributors"

!define MUI_ABORTWARNING
!define MUI_FINISHPAGE_RUN "$INSTDIR\CipherNest.exe"
!define MUI_FINISHPAGE_RUN_TEXT "启动 CipherNest"
!insertmacro MUI_PAGE_WELCOME
!insertmacro MUI_PAGE_DIRECTORY
!insertmacro MUI_PAGE_INSTFILES
!insertmacro MUI_PAGE_FINISH
!insertmacro MUI_UNPAGE_CONFIRM
!insertmacro MUI_UNPAGE_INSTFILES
!insertmacro MUI_LANGUAGE "SimpChinese"

Section "安装 CipherNest" SEC_MAIN
  SetShellVarContext current
  SetOutPath "$INSTDIR"
  File /oname=CipherNest.exe "..\target\release\CipherNest.exe"
  WriteUninstaller "$INSTDIR\Uninstall.exe"

  CreateDirectory "$SMPROGRAMS\CipherNest"
  CreateShortcut "$SMPROGRAMS\CipherNest\CipherNest.lnk" "$INSTDIR\CipherNest.exe" "" "$INSTDIR\CipherNest.exe" 0
  CreateShortcut "$SMPROGRAMS\CipherNest\卸载 CipherNest.lnk" "$INSTDIR\Uninstall.exe"
  CreateShortcut "$DESKTOP\CipherNest.lnk" "$INSTDIR\CipherNest.exe" "" "$INSTDIR\CipherNest.exe" 0

  WriteRegStr HKCU "Software\${APP_NAME}" "InstallDir" "$INSTDIR"
  WriteRegStr HKCU "Software\Microsoft\Windows\CurrentVersion\Uninstall\${APP_NAME}" "DisplayName" "${APP_NAME}"
  WriteRegStr HKCU "Software\Microsoft\Windows\CurrentVersion\Uninstall\${APP_NAME}" "DisplayVersion" "${APP_VERSION}"
  WriteRegStr HKCU "Software\Microsoft\Windows\CurrentVersion\Uninstall\${APP_NAME}" "DisplayIcon" "$INSTDIR\CipherNest.exe"
  WriteRegStr HKCU "Software\Microsoft\Windows\CurrentVersion\Uninstall\${APP_NAME}" "UninstallString" "$\"$INSTDIR\Uninstall.exe$\""
  WriteRegDWORD HKCU "Software\Microsoft\Windows\CurrentVersion\Uninstall\${APP_NAME}" "NoModify" 1
  WriteRegDWORD HKCU "Software\Microsoft\Windows\CurrentVersion\Uninstall\${APP_NAME}" "NoRepair" 1
SectionEnd

Section "Uninstall"
  SetShellVarContext current
  Delete "$DESKTOP\CipherNest.lnk"
  Delete "$SMPROGRAMS\CipherNest\CipherNest.lnk"
  Delete "$SMPROGRAMS\CipherNest\卸载 CipherNest.lnk"
  RMDir "$SMPROGRAMS\CipherNest"
  Delete "$INSTDIR\CipherNest.exe"
  Delete "$INSTDIR\Uninstall.exe"
  RMDir "$INSTDIR"
  DeleteRegKey HKCU "Software\Microsoft\Windows\CurrentVersion\Uninstall\${APP_NAME}"
  DeleteRegKey HKCU "Software\${APP_NAME}"
  IfSilent +2
  MessageBox MB_OK "CipherNest 已卸载。您的本地密码库数据仍保留在：$LOCALAPPDATA\CipherNest"
SectionEnd
