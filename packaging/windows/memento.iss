; Private local app. No services, credentials, firewall, PATH or scheduled tasks.
#ifndef PayloadRoot
  #error PayloadRoot is required.
#endif
#ifndef OutputRoot
  #error OutputRoot is required.
#endif
#ifndef BuildTag
  #error BuildTag is required.
#endif
#ifndef AppVersion
  #error AppVersion is required.
#endif
#ifdef RequireRuntimeTerms
  #if RequireRuntimeTerms != "1"
    #error RequireRuntimeTerms must be 1 when defined.
  #endif
#endif

[Setup]
AppId={{90D1D932-C53C-44A6-8FBF-B0E11943C74B}
AppName=Memento Vivere Local Preview
AppVersion={#AppVersion}
AppPublisher=Memento Vivere project
DefaultDirName={localappdata}\Programs\Memento Vivere Local Preview
DefaultGroupName=Memento Vivere
PrivilegesRequired=lowest
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
DisableDirPage=no
DisableProgramGroupPage=yes
UsePreviousAppDir=yes
Uninstallable=yes
UninstallDisplayName=Memento Vivere Local Preview
UninstallDisplayIcon={app}\releases\{#BuildTag}\runtime\python.exe
CloseApplications=no
RestartApplications=no
OutputDir={#OutputRoot}
OutputBaseFilename=Memento-Vivere-Local-{#AppVersion}-Windows-x64-Setup
Compression=lzma2
SolidCompression=yes
WizardStyle=modern
#ifdef RequireRuntimeTerms
LicenseFile={#PayloadRoot}\app\packaging\windows\WINDOWS_DISTRIBUTION_TERMS.txt
#else
LicenseFile={#PayloadRoot}\app\LICENSE
#endif
InfoBeforeFile={#PayloadRoot}\app\packaging\windows\INSTALL_NOTES.txt

[Tasks]
Name: "desktopicon"; Description: "Create a desktop shortcut"; GroupDescription: "Shortcuts:"; Flags: unchecked

[Files]
Source: "{#PayloadRoot}\*"; DestDir: "{app}\releases\{#BuildTag}"; Flags: ignoreversion recursesubdirs createallsubdirs

[Icons]
Name: "{autoprograms}\Memento Vivere Local Preview"; Filename: "{app}\releases\{#BuildTag}\runtime\pythonw.exe"; Parameters: "-I -B ""{app}\releases\{#BuildTag}\app\packaging\windows\desktop_app.py"""; WorkingDir: "{app}\releases\{#BuildTag}\app"; Comment: "Open the private local guidance editor"
Name: "{autodesktop}\Memento Vivere Local Preview"; Filename: "{app}\releases\{#BuildTag}\runtime\pythonw.exe"; Parameters: "-I -B ""{app}\releases\{#BuildTag}\app\packaging\windows\desktop_app.py"""; WorkingDir: "{app}\releases\{#BuildTag}\app"; Tasks: desktopicon
Name: "{autoprograms}\Memento Vivere guide"; Filename: "{app}\releases\{#BuildTag}\app\packaging\windows\INSTALL_NOTES.txt"

[Run]
Filename: "{app}\releases\{#BuildTag}\runtime\pythonw.exe"; Parameters: "-I -B ""{app}\releases\{#BuildTag}\app\packaging\windows\desktop_app.py"""; WorkingDir: "{app}\releases\{#BuildTag}\app"; Description: "Open Memento Vivere Local Preview"; Flags: nowait postinstall skipifsilent unchecked

; Deliberately no UninstallDelete section. Trial data lives outside {app} and is retained.

#ifdef RequireRuntimeTerms
[Code]
function InitializeSetup: Boolean;
begin
  Result := not WizardSilent;
  if not Result then
    Log('Interactive review and acceptance of bundled runtime conditions is required.');
end;
#endif
