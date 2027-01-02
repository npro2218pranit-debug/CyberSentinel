; CyberSentinel installer (Inno Setup)
; Installs into %LOCALAPPDATA%\Programs\CyberSentinel - no admin rights needed,
; like a normal user app. Adds a Start Menu entry, optional desktop shortcut and
; an uninstaller in Settings -> Apps.

#define MyAppName "CyberSentinel"
#define MyAppVersion "2.0"
#define MyAppPublisher "Team Sentinel Squads - Sagar Public School"
#define MyAppExeName "CyberSentinel.exe"

[Setup]
AppId={{7C2E9B14-4F0A-4B63-9D5E-1A8B3C6D2E77}
AppName={#MyAppName}
AppVersion={#MyAppVersion}
AppPublisher={#MyAppPublisher}
DefaultDirName={localappdata}\Programs\{#MyAppName}
DefaultGroupName={#MyAppName}
PrivilegesRequired=lowest
DisableProgramGroupPage=yes
OutputBaseFilename=CyberSentinel-Setup-2.0
Compression=lzma2
SolidCompression=yes
WizardStyle=modern
SetupIconFile=desktop\icon.ico
UninstallDisplayIcon={app}\{#MyAppExeName}

[Languages]
Name: "english"; MessagesFile: "compiler:Default.isl"

[Tasks]
Name: "desktopicon"; Description: "Create a desktop shortcut"; GroupDescription: "Additional icons:"; Flags: unchecked

[Files]
Source: "dist\CyberSentinel\*"; DestDir: "{app}"; Flags: ignoreversion recursesubdirs createallsubdirs
Source: "README.md"; DestDir: "{app}\docs"; Flags: ignoreversion
Source: "SECURITY.md"; DestDir: "{app}\docs"; Flags: ignoreversion
Source: "docs\*"; DestDir: "{app}\docs"; Flags: ignoreversion recursesubdirs createallsubdirs
Source: ".github\workflows\*.yml"; DestDir: "{app}\docs\github-workflows"; Flags: ignoreversion
Source: "installer.iss"; DestDir: "{app}\docs"; Flags: ignoreversion

[Icons]
Name: "{group}\{#MyAppName}"; Filename: "{app}\{#MyAppExeName}"
Name: "{group}\Uninstall {#MyAppName}"; Filename: "{uninstallexe}"
Name: "{autodesktop}\{#MyAppName}"; Filename: "{app}\{#MyAppExeName}"; Tasks: desktopicon

[Run]
Filename: "{app}\{#MyAppExeName}"; Description: "Start CyberSentinel"; Flags: nowait postinstall skipifsilent
