; Tauri defaults x64 apps to Program Files. Change only fresh-install defaults,
; preserving existing installation locations and explicit /D= overrides.
!define MUI_CUSTOMFUNCTION_GUIINIT CloakLinkDefaultDirectory

Function CloakLinkDefaultDirectory
  Push $0
  ; Hooks are included before Tauri defines PRODUCTNAME and MANUPRODUCTKEY.
  ReadRegStr $0 SHCTX "Software\cloaklink\CloakLink" ""
  ${If} $0 == ""
  ${AndIf} $INSTDIR == "$PROGRAMFILES64\CloakLink"
    ClearErrors
    ${GetOptions} $CMDLINE "/D=" $0
    ${If} ${Errors}
      StrCpy $INSTDIR "$PROGRAMFILES32\CloakLink"
    ${EndIf}
  ${EndIf}
  Pop $0
FunctionEnd

; Silent installers do not run .onGUIInit.
!macro NSIS_HOOK_PREINSTALL
  ${If} ${Silent}
    Call CloakLinkDefaultDirectory
    SetOutPath $INSTDIR
  ${EndIf}
!macroend
