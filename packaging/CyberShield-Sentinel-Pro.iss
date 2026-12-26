; Inno Setup script for CyberShield Sentinel Pro v1.3.0-RC3
; Organization: Centorion Consultancies
; Note: Unsigned build unless SignTool is configured externally.

#define MyAppName "CyberShield Sentinel Pro"
#define MyAppVersion "1.3.0-RC3"
#define MyAppPublisher "Centorion Consultancies"
#define MyAppExeName "CyberShield-Sentinel-Pro.exe"

[Setup]
AppId={{8F6D31D2-4A93-4F2B-9E71-90F5D8C1C301}
AppName={#MyAppName}
AppVersion={#MyAppVersion}
AppPublisher={#MyAppPublisher}
DefaultDirName={autopf}\CentorionConsultancies\CyberShieldSentinelPro
DefaultGroupName={#MyAppName}
OutputDir=..\release\1.3.0-RC3\Windows\Installer
OutputBaseFilename=CyberShield-Sentinel-Pro-1.3.0-RC3-Setup-x64
Compression=lzma2
SolidCompression=yes
ArchitecturesInstallIn64BitMode=x64compatible
UninstallDisplayIcon={app}\{#MyAppExeName}

[Tasks]
Name: "desktopicon"; Description: "Create a &desktop shortcut"; GroupDescription: "Additional shortcuts:"
Name: "installagent"; Description: "Register optional background endpoint agent service (read-only)"; GroupDescription: "Monitoring options:"; Flags: unchecked

[Files]
Source: "..\release\1.3.0-RC3\Windows\Standalone\CyberShield-Sentinel-Pro-1.3.0-RC3\*"; DestDir: "{app}"; Flags: ignoreversion recursesubdirs createallsubdirs

[Icons]
Name: "{group}\{#MyAppName}"; Filename: "{app}\{#MyAppExeName}"
Name: "{autodesktop}\{#MyAppName}"; Filename: "{app}\{#MyAppExeName}"; Tasks: desktopicon

[Run]
Filename: "{app}\{#MyAppExeName}"; Description: "Launch {#MyAppName}"; Flags: nowait postinstall skipifsilent

[UninstallDelete]
; Preserve user databases, baselines, evidence vault, and reports by default!
Type: files; Name: "{app}\*.log"
