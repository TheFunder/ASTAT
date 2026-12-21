#define MyAppName "ASTAT"
#define MyAppVersion "5.0.0"
#define MyAppPublisher "TheFunder"
#define MyAppURL "https://github.com/TheFunder/ASTAT"
#define MyAppExeName "RemontyashConnect.exe"
#define MyHelperExeName "astat-helper.exe"
#define MyHelperServiceName "ASTATHelper"

[Setup]
AppId={{8D6B4A31-9C2F-4E7A-A142-F921A0E4C102}
AppName={#MyAppName}
AppVersion={#MyAppVersion}
AppPublisher={#MyAppPublisher}
AppPublisherURL={#MyAppURL}
AppSupportURL={#MyAppURL}
AppUpdatesURL={#MyAppURL}/releases
DefaultDirName={autopf}\Remontyash Relay
DisableDirPage=no
DefaultGroupName={#MyAppName}
DisableProgramGroupPage=no
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
PrivilegesRequired=admin
OutputDir=..\dist
OutputBaseFilename=ASTAT-{#MyAppVersion}-Setup-windows-x64
SetupIconFile=..\assets\app_icon.ico
UninstallDisplayIcon={app}\{#MyAppExeName}
Compression=lzma2/max
SolidCompression=yes
WizardStyle=modern
CloseApplications=force
VersionInfoVersion={#MyAppVersion}.0
VersionInfoCompany={#MyAppPublisher}
VersionInfoProductName={#MyAppName}

[Languages]
Name: "russian"; MessagesFile: "compiler:Languages\Russian.isl"
Name: "english"; MessagesFile: "compiler:Default.isl"

[Tasks]
Name: "desktopicon"; Description: "{cm:CreateDesktopIcon}"; GroupDescription: "{cm:AdditionalIcons}"
Name: "startmenuicon"; Description: "Создать ярлык в меню «Пуск»"; GroupDescription: "{cm:AdditionalIcons}"
Name: "autostart"; Description: "Запускать {#MyAppName} автоматически при входе в систему"; GroupDescription: "Автозапуск:"; Flags: unchecked

[Files]
Source: "..\dist\stage\*"; DestDir: "{app}"; Flags: ignoreversion recursesubdirs createallsubdirs

[Icons]
Name: "{group}\{#MyAppName}"; Filename: "{app}\{#MyAppExeName}"; IconFilename: "{app}\{#MyAppExeName}"; Tasks: startmenuicon
Name: "{autodesktop}\{#MyAppName}"; Filename: "{app}\{#MyAppExeName}"; IconFilename: "{app}\{#MyAppExeName}"; Tasks: desktopicon

[Run]
Filename: "{app}\{#MyHelperExeName}"; Parameters: "--install-service"; Flags: runhidden waituntilterminated skipifdoesntexist; Check: FileExists(ExpandConstant('{app}\{#MyHelperExeName}'))
Filename: "{sys}\schtasks.exe"; Parameters: "/Create /TN ""ASTATAutostart"" /TR ""\""{app}\{#MyAppExeName}\"" --autostart"" /SC ONLOGON /RL HIGHEST /F"; Flags: runhidden waituntilterminated; Tasks: autostart
Filename: "{app}\{#MyAppExeName}"; Description: "{cm:LaunchProgram,{#StringChange(MyAppName, '&', '&&')}}"; Flags: nowait postinstall shellexec

[UninstallRun]
Filename: "{sys}\schtasks.exe"; Parameters: "/Delete /TN ""ASTATAutostart"" /F"; Flags: runhidden waituntilterminated; RunOnceId: "RemoveAutostart"
Filename: "{sys}\sc.exe"; Parameters: "stop {#MyHelperServiceName}"; Flags: runhidden waituntilterminated; RunOnceId: "StopHelper"
Filename: "{app}\{#MyHelperExeName}"; Parameters: "--uninstall-service"; Flags: runhidden waituntilterminated skipifdoesntexist; RunOnceId: "UninstallHelper"

[Code]
function PrepareToInstall(var NeedsRestart: Boolean): String;
var
  ResultCode: Integer;
begin
  Exec(ExpandConstant('{sys}\sc.exe'), 'stop {#MyHelperServiceName}', '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
  Result := '';
end;

[UninstallDelete]
Type: filesandordirs; Name: "{app}\core"
Type: filesandordirs; Name: "{app}\zapret"
Type: filesandordirs; Name: "{app}\assets"
Type: filesandordirs; Name: "{app}\licenses"
