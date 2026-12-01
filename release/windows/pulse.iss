#define AppName "Pulse Private Preview"
[Setup]
AppId={{34C06B57-6573-4A12-8454-37C8413D1B97}
AppName={#AppName}
AppVersion=0.9.0-alpha.1
DefaultDirName={localappdata}\Programs\PulsePreview
DefaultGroupName={#AppName}
PrivilegesRequired=lowest
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
OutputDir=..\..\dist\installer
#ifdef SignedBuild
OutputBaseFilename=Pulse-Preview-Setup-x64
SignTool=pulse
SignedUninstaller=yes
#else
OutputBaseFilename=Pulse-Preview-Setup-x64-UNSIGNED
SignedUninstaller=no
#endif
Compression=lzma2
SolidCompression=yes
DisableProgramGroupPage=yes
UninstallDisplayIcon={app}\desktop\PulseDesktop.exe
CloseApplications=yes
RestartApplications=no
[Files]
Source: "..\..\dist\PulseDesktop\*"; DestDir: "{app}\desktop"; Flags: ignoreversion recursesubdirs createallsubdirs
Source: "..\..\dist\PulsePilot\*"; DestDir: "{app}\pilot"; Flags: ignoreversion recursesubdirs createallsubdirs
[Icons]
Name: "{group}\Pulse Diagnostics"; Filename: "{app}\desktop\PulseDesktop.exe"; WorkingDir: "{app}\desktop"
Name: "{group}\Uninstall Pulse Preview"; Filename: "{uninstallexe}"
