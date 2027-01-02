; 64-bit Windows (x86_64/arm64) NSIS installer template expecting prebuilt .exe binaries.
!include "MUI2.nsh"

!ifndef VERSION
  !define VERSION "0.6.0-rc.2"
!endif
!ifndef ARCH
  !define ARCH "x86_64"
!endif
!ifndef BIN_DIR
  !define BIN_DIR "..\..\target\release"
!endif
!ifndef REPO_ROOT
  !define REPO_ROOT "..\.."
!endif
!ifndef OUT_FILE
  !define OUT_FILE "Hand-of-Zeus-${VERSION}-windows-${ARCH}-setup.exe"
!endif

!define APP_NAME "Hand of Zeus (HoZ)"
!define APP_SHORT "Hand of Zeus"
!define APP_MOTTO "Written in shadow; read in the light."
!define APP_URL "https://github.com/bnelabs/hand-of-zeus"
!define UNINST_KEY "Software\Microsoft\Windows\CurrentVersion\Uninstall\HandOfZeus"

Name "${APP_NAME}"
OutFile "${OUT_FILE}"
InstallDir "$PROGRAMFILES64\${APP_SHORT}"
InstallDirRegKey HKLM "${UNINST_KEY}" "InstallLocation"
RequestExecutionLevel admin
Unicode True
SetCompressor /SOLID lzma

!define MUI_ICON "${REPO_ROOT}\assets\hand-of-zeus.ico"
!define MUI_UNICON "${REPO_ROOT}\assets\hand-of-zeus.ico"
!define MUI_HEADERIMAGE
!define MUI_HEADERIMAGE_RIGHT
!define MUI_HEADERIMAGE_BITMAP "${REPO_ROOT}\packaging\windows\header.bmp"
!define MUI_ABORTWARNING

!insertmacro MUI_PAGE_WELCOME
!insertmacro MUI_PAGE_LICENSE "${REPO_ROOT}\LICENSE"
!insertmacro MUI_PAGE_DIRECTORY
!insertmacro MUI_PAGE_INSTFILES
!define MUI_FINISHPAGE_RUN
!define MUI_FINISHPAGE_RUN_FUNCTION LaunchZeusUnprivileged
!define MUI_FINISHPAGE_RUN_TEXT "Launch ${APP_NAME}"
!insertmacro MUI_PAGE_FINISH

!insertmacro MUI_UNPAGE_CONFIRM
!insertmacro MUI_UNPAGE_INSTFILES

!insertmacro MUI_LANGUAGE "English"

Function LaunchZeusUnprivileged
  Exec '"$WINDIR\explorer.exe" "$INSTDIR\zeus.exe"'
FunctionEnd

Section "Hand of Zeus Core" SecCore
  SetRegView 64
  SetOutPath "$INSTDIR"

  File "${BIN_DIR}\zeus.exe"
  File "${BIN_DIR}\zeus-headless.exe"
  File "${BIN_DIR}\zeus-stub.exe"
  File "${BIN_DIR}\zeus-sync.exe"
  File "${REPO_ROOT}\assets\hand-of-zeus.ico"
  File "${REPO_ROOT}\LICENSE"
  File "${REPO_ROOT}\CREDITS.md"
  File "${REPO_ROOT}\README.md"

  WriteUninstaller "$INSTDIR\Uninstall.exe"

  ; Start Menu & Desktop shortcuts
  CreateDirectory "$SMPROGRAMS\${APP_SHORT}"
  CreateShortcut "$SMPROGRAMS\${APP_SHORT}\${APP_NAME}.lnk" "$INSTDIR\zeus.exe" "" "$INSTDIR\hand-of-zeus.ico" 0
  CreateShortcut "$SMPROGRAMS\${APP_SHORT}\Uninstall ${APP_SHORT}.lnk" "$INSTDIR\Uninstall.exe" "" "$INSTDIR\hand-of-zeus.ico" 0
  CreateShortcut "$DESKTOP\${APP_NAME}.lnk" "$INSTDIR\zeus.exe" "" "$INSTDIR\hand-of-zeus.ico" 0

  ; App Paths registration (enables launching `zeus` from Win+R)
  WriteRegStr HKLM "Software\Microsoft\Windows\CurrentVersion\App Paths\zeus.exe" "" "$INSTDIR\zeus.exe"
  WriteRegStr HKLM "Software\Microsoft\Windows\CurrentVersion\App Paths\zeus.exe" "Path" "$INSTDIR"
  WriteRegStr HKLM "Software\Microsoft\Windows\CurrentVersion\App Paths\zeus-headless.exe" "" "$INSTDIR\zeus-headless.exe"
  WriteRegStr HKLM "Software\Microsoft\Windows\CurrentVersion\App Paths\zeus-headless.exe" "Path" "$INSTDIR"

  ; Add/Remove Programs metadata
  WriteRegStr HKLM "${UNINST_KEY}" "DisplayName" "${APP_NAME}"
  WriteRegStr HKLM "${UNINST_KEY}" "DisplayVersion" "${VERSION}"
  WriteRegStr HKLM "${UNINST_KEY}" "Publisher" "Hand of Zeus"
  WriteRegStr HKLM "${UNINST_KEY}" "URLInfoAbout" "${APP_URL}"
  WriteRegStr HKLM "${UNINST_KEY}" "Comments" "${APP_MOTTO}"
  WriteRegStr HKLM "${UNINST_KEY}" "DisplayIcon" "$INSTDIR\hand-of-zeus.ico"
  WriteRegStr HKLM "${UNINST_KEY}" "InstallLocation" "$INSTDIR"
  WriteRegStr HKLM "${UNINST_KEY}" "UninstallString" '"$INSTDIR\Uninstall.exe"'
  WriteRegDWORD HKLM "${UNINST_KEY}" "NoModify" 1
  WriteRegDWORD HKLM "${UNINST_KEY}" "NoRepair" 1
SectionEnd

Section "Uninstall"
  SetRegView 64

  Delete "$DESKTOP\${APP_NAME}.lnk"
  Delete "$SMPROGRAMS\${APP_SHORT}\${APP_NAME}.lnk"
  Delete "$SMPROGRAMS\${APP_SHORT}\Uninstall ${APP_SHORT}.lnk"
  RMDir "$SMPROGRAMS\${APP_SHORT}"

  Delete "$INSTDIR\zeus.exe"
  Delete "$INSTDIR\zeus-headless.exe"
  Delete "$INSTDIR\zeus-stub.exe"
  Delete "$INSTDIR\zeus-sync.exe"
  Delete "$INSTDIR\hand-of-zeus.ico"
  Delete "$INSTDIR\LICENSE"
  Delete "$INSTDIR\CREDITS.md"
  Delete "$INSTDIR\README.md"
  Delete "$INSTDIR\Uninstall.exe"
  RMDir "$INSTDIR"

  DeleteRegKey HKLM "Software\Microsoft\Windows\CurrentVersion\App Paths\zeus.exe"
  DeleteRegKey HKLM "Software\Microsoft\Windows\CurrentVersion\App Paths\zeus-headless.exe"
  DeleteRegKey HKLM "${UNINST_KEY}"
SectionEnd
