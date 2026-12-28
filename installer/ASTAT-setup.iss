#define MyAppName "ASTAT"
#define MyAppVersion "6.2.3"
#define MyAppPublisher "TheFunder"
#define MyAppURL "https://github.com/TheFunder/ASTAT"
#define MyAppExeName "ASTAT.exe"
#define OldAppExeName "RemontyashConnect.exe"
#define OldHelperExeName "astat-helper.exe"
#define OldHelperServiceName "ASTATHelper"

[Setup]
; Same AppId & DefaultDirName as ASTAT v5.x/v6.x so this installer cleanly replaces previous versions in-place
AppId={{8D6B4A31-9C2F-4E7A-A142-F921A0E4C102}
AppName={#MyAppName}
AppVersion={#MyAppVersion}
AppPublisher={#MyAppPublisher}
AppPublisherURL={#MyAppURL}
AppSupportURL={#MyAppURL}
AppUpdatesURL={#MyAppURL}/releases
DefaultDirName={autopf}\Remontyash Relay
UsePreviousAppDir=no
DisableDirPage=yes
DefaultGroupName={#MyAppName}
DisableProgramGroupPage=no
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
MinVersion=10.0
PrivilegesRequired=admin
OutputDir=..\dist
OutputBaseFilename=ASTAT-{#MyAppVersion}-Setup-windows-x64
SetupIconFile=..\assets\app_icon.ico
UninstallDisplayIcon={app}\{#MyAppExeName}
Compression=lzma2/max
SolidCompression=yes
WizardStyle=modern
CloseApplications=force
RestartApplications=no
VersionInfoVersion={#MyAppVersion}.0
VersionInfoCompany={#MyAppPublisher}
VersionInfoProductName={#MyAppName}
UninstallDisplayName={#MyAppName} {#MyAppVersion}

[Languages]
Name: "russian"; MessagesFile: "compiler:Languages\Russian.isl"
Name: "english"; MessagesFile: "compiler:Default.isl"

[Tasks]
Name: "desktopicon"; Description: "{cm:CreateDesktopIcon}"; GroupDescription: "{cm:AdditionalIcons}"
Name: "startmenuicon"; Description: "Создать ярлык в меню «Пуск»"; GroupDescription: "{cm:AdditionalIcons}"
Name: "autostart"; Description: "Запускать {#MyAppName} автоматически при входе в систему"; GroupDescription: "Автозапуск:"; Flags: unchecked

; Completely remove old v5.x/v6.x binaries, scripts & folders from {app} (user configs in %APPDATA% are preserved)
[InstallDelete]
Type: files; Name: "{app}\{#OldAppExeName}"
Type: files; Name: "{app}\{#OldHelperExeName}"
Type: files; Name: "{app}\wintun.dll"
Type: files; Name: "{app}\ASTAT-Liquid-PoC.exe"
Type: files; Name: "{app}\zapret\service.bat"
Type: files; Name: "{app}\zapret\utils\check_updates.enabled"
Type: files; Name: "{app}\zapret\utils\test zapret.ps1"
Type: filesandordirs; Name: "{app}\app"
Type: filesandordirs; Name: "{app}\runtime"
Type: filesandordirs; Name: "{app}\core"
Type: filesandordirs; Name: "{app}\zapret"
Type: filesandordirs; Name: "{app}\assets"
Type: filesandordirs; Name: "{app}\licenses"
Type: files; Name: "{autodesktop}\ASTAT-Liquid-PoC.lnk"
Type: files; Name: "{group}\ASTAT-Liquid-PoC.lnk"

[Files]
; Defense-in-depth exclusion of Zapret helper/auto-update scripts in addition to Gradle stageBundledAssets
Source: "..\build\compose\binaries\main\app\ASTAT\*"; DestDir: "{app}"; Excludes: "zapret\service.bat,zapret\utils\check_updates.enabled,zapret\utils\test zapret.ps1"; Flags: ignoreversion recursesubdirs createallsubdirs

[Registry]
; Fallback compatibility flag so direct double-clicks on ASTAT.exe always request elevation
Root: HKLM; Subkey: "SOFTWARE\Microsoft\Windows NT\CurrentVersion\AppCompatFlags\Layers"; ValueType: string; ValueName: "{app}\{#MyAppExeName}"; ValueData: "~ RUNASADMIN"; Flags: uninsdeletevalue

[Icons]
; Use Microsoft signed GUI-subsystem conhost.exe --headless to launch schtasks without flashing a cmd window
Name: "{group}\{#MyAppName}"; Filename: "{sys}\conhost.exe"; Parameters: "--headless {sys}\schtasks.exe /Run /TN ""ASTATElevated"""; WorkingDir: "{app}"; IconFilename: "{app}\{#MyAppExeName}"; Tasks: startmenuicon
Name: "{autodesktop}\{#MyAppName}"; Filename: "{sys}\conhost.exe"; Parameters: "--headless {sys}\schtasks.exe /Run /TN ""ASTATElevated"""; WorkingDir: "{app}"; IconFilename: "{app}\{#MyAppExeName}"; Tasks: desktopicon

[Run]
Filename: "{app}\{#MyAppExeName}"; WorkingDir: "{app}"; Description: "{cm:LaunchProgram,{#StringChange(MyAppName, '&', '&&')}}"; Flags: nowait postinstall shellexec

[UninstallRun]
Filename: "{sys}\schtasks.exe"; Parameters: "/Delete /TN ""ASTATElevated"" /F"; Flags: runhidden waituntilterminated; RunOnceId: "RemoveElevated"
Filename: "{sys}\schtasks.exe"; Parameters: "/Delete /TN ""ASTATAutostart"" /F"; Flags: runhidden waituntilterminated; RunOnceId: "RemoveAutostart"
Filename: "{sys}\taskkill.exe"; Parameters: "/F /IM {#MyAppExeName}"; Flags: runhidden waituntilterminated; RunOnceId: "KillApp"
Filename: "{sys}\taskkill.exe"; Parameters: "/F /IM citrus.exe"; Flags: runhidden waituntilterminated; RunOnceId: "KillCitrus"
Filename: "{sys}\taskkill.exe"; Parameters: "/F /IM vkturn-client.exe"; Flags: runhidden waituntilterminated; RunOnceId: "KillVkTurn"
Filename: "{sys}\taskkill.exe"; Parameters: "/F /IM winws2.exe"; Flags: runhidden waituntilterminated; RunOnceId: "KillZapret"
Filename: "{sys}\taskkill.exe"; Parameters: "/F /IM winws.exe"; Flags: runhidden waituntilterminated; RunOnceId: "KillZapretLegacy"
Filename: "{sys}\sc.exe"; Parameters: "stop WinDivert"; Flags: runhidden waituntilterminated; RunOnceId: "StopWinDivert"
Filename: "{sys}\sc.exe"; Parameters: "delete WinDivert"; Flags: runhidden waituntilterminated; RunOnceId: "DeleteWinDivert"
Filename: "{sys}\sc.exe"; Parameters: "stop WinDivert14"; Flags: runhidden waituntilterminated; RunOnceId: "StopWinDivert14"
Filename: "{sys}\sc.exe"; Parameters: "delete WinDivert14"; Flags: runhidden waituntilterminated; RunOnceId: "DeleteWinDivert14"

[UninstallDelete]
Type: filesandordirs; Name: "{app}\app"
Type: filesandordirs; Name: "{app}\runtime"
Type: filesandordirs; Name: "{app}\core"
Type: filesandordirs; Name: "{app}\zapret"

[Code]
function XmlEscape(const S: String): String;
begin
  Result := S;
  StringChangeEx(Result, '&', '&amp;', True);
  StringChangeEx(Result, '<', '&lt;', True);
  StringChangeEx(Result, '>', '&gt;', True);
  StringChangeEx(Result, '"', '&quot;', True);
  StringChangeEx(Result, '''', '&apos;', True);
end;

function StartsWithCI(const S, Prefix: String): Boolean;
begin
  Result := (Length(S) >= Length(Prefix)) and (CompareText(Copy(S, 1, Length(Prefix)), Prefix) = 0);
end;

function HasInvalidPathChars(const S: String): Boolean;
var
  I: Integer;
begin
  Result := False;
  for I := 1 to Length(S) do
  begin
    if (Ord(S[I]) < 32) or (Ord(S[I]) = 127) then
    begin
      Result := True;
      Exit;
    end;
  end;
  Result := Pos('..', S) > 0;
end;

function IsSafeProgramFilesDir(const RawDir: String): Boolean;
var
  NormDir, PfAuto, Pf64: String;
begin
  Result := False;
  NormDir := RemoveBackslashUnlessRoot(ExpandConstant(RawDir));
  if (NormDir = '') or HasInvalidPathChars(NormDir) then
    Exit;
  PfAuto := AddBackslash(ExpandConstant('{autopf}'));
  Pf64 := AddBackslash(ExpandConstant('{commonpf64}'));
  // Require a dedicated subdirectory strictly under Program Files (blocks /DIR=C:\ASTAT or /DIR=%LOCALAPPDATA%\...)
  if (StartsWithCI(NormDir, PfAuto) and (Length(NormDir) > Length(PfAuto))) or
     (StartsWithCI(NormDir, Pf64) and (Length(NormDir) > Length(Pf64))) then
    Result := True;
end;

function BuildTaskXml(const UserId, ExePath, WorkDir: String; const AtLogOn: Boolean): String;
var
  EscUser, EscExe, EscDir, TriggersXml, ArgsXml: String;
begin
  EscUser := XmlEscape(UserId);
  EscExe := XmlEscape(ExePath);
  EscDir := XmlEscape(WorkDir);
  if AtLogOn then
  begin
    TriggersXml :=
      '  <Triggers>'#13#10 +
      '    <LogonTrigger>'#13#10 +
      '      <Enabled>true</Enabled>'#13#10 +
      '      <UserId>' + EscUser + '</UserId>'#13#10 +
      '    </LogonTrigger>'#13#10 +
      '  </Triggers>'#13#10;
    ArgsXml := '      <Arguments>--minimized</Arguments>'#13#10;
  end
  else
  begin
    TriggersXml := '  <Triggers />'#13#10;
    ArgsXml := '';
  end;

  Result :=
    '<?xml version="1.0" encoding="UTF-16"?>'#13#10 +
    '<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">'#13#10 +
    '  <RegistrationInfo>'#13#10 +
    '    <Author>{#MyAppPublisher}</Author>'#13#10 +
    '    <Description>{#MyAppName} {#MyAppVersion}</Description>'#13#10 +
    '  </RegistrationInfo>'#13#10 +
    TriggersXml +
    '  <Principals>'#13#10 +
    '    <Principal id="Author">'#13#10 +
    '      <UserId>' + EscUser + '</UserId>'#13#10 +
    '      <LogonType>InteractiveToken</LogonType>'#13#10 +
    '      <RunLevel>HighestAvailable</RunLevel>'#13#10 +
    '    </Principal>'#13#10 +
    '  </Principals>'#13#10 +
    '  <Settings>'#13#10 +
    '    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>'#13#10 +
    '    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>'#13#10 +
    '    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>'#13#10 +
    '    <AllowHardTerminate>true</AllowHardTerminate>'#13#10 +
    '    <StartWhenAvailable>false</StartWhenAvailable>'#13#10 +
    '    <RunOnlyIfNetworkAvailable>false</RunOnlyIfNetworkAvailable>'#13#10 +
    '    <AllowStartOnDemand>true</AllowStartOnDemand>'#13#10 +
    '    <Enabled>true</Enabled>'#13#10 +
    '    <Hidden>false</Hidden>'#13#10 +
    '    <ExecutionTimeLimit>PT0S</ExecutionTimeLimit>'#13#10 +
    '  </Settings>'#13#10 +
    '  <Actions Context="Author">'#13#10 +
    '    <Exec>'#13#10 +
    '      <Command>' + EscExe + '</Command>'#13#10 +
    ArgsXml +
    '      <WorkingDirectory>' + EscDir + '</WorkingDirectory>'#13#10 +
    '    </Exec>'#13#10 +
    '  </Actions>'#13#10 +
    '</Task>'#13#10;
end;

function ToUtf16LeWithBom(const S: String): AnsiString;
var
  I, Len, Code: Integer;
begin
  Len := Length(S);
  SetLength(Result, 2 + Len * 2);
  Result[1] := Chr($FF);
  Result[2] := Chr($FE);
  for I := 1 to Len do
  begin
    Code := Ord(S[I]);
    Result[2 + I * 2 - 1] := Chr(Code and $FF);
    Result[2 + I * 2] := Chr((Code shr 8) and $FF);
  end;
end;

function RegisterTaskFromXml(const TaskName, UserId, ExePath, WorkDir: String; const AtLogOn: Boolean; out ExitCode: Integer): Boolean;
var
  XmlPath, XmlText: String;
begin
  Result := False;
  ExitCode := -1;
  XmlPath := ExpandConstant('{tmp}\') + TaskName + '.xml';
  XmlText := BuildTaskXml(UserId, ExePath, WorkDir, AtLogOn);
  if not SaveStringToFile(XmlPath, ToUtf16LeWithBom(XmlText), False) then
    Exit;
  try
    if Exec(ExpandConstant('{sys}\schtasks.exe'),
      '/Create /TN "' + TaskName + '" /XML "' + XmlPath + '" /F',
      '', SW_HIDE, ewWaitUntilTerminated, ExitCode) then
      Result := (ExitCode = 0);
  finally
    DeleteFile(XmlPath);
  end;
end;

function PrepareToInstall(var NeedsRestart: Boolean): String;
var
  ResultCode: Integer;
  AppDir: String;
begin
  AppDir := ExpandConstant('{app}');
  if not IsSafeProgramFilesDir(AppDir) then
  begin
    Result := 'В целях безопасности {#MyAppName} должен устанавливаться только в подкаталог Program Files (' +
      ExpandConstant('{autopf}') + '\...). Выбранный путь отклонен: ' + AppDir;
    Exit;
  end;

  // Stop previous helper service, processes, and remove stale v5.x autostart/elevated tasks before replacing files.
  // Never execute legacy {app}\astat-helper.exe during upgrade (H-03).
  Exec(ExpandConstant('{sys}\sc.exe'), 'stop {#OldHelperServiceName}', '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
  Exec(ExpandConstant('{sys}\sc.exe'), 'delete {#OldHelperServiceName}', '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
  RegDeleteKeyIncludingSubkeys(HKEY_LOCAL_MACHINE, 'SOFTWARE\ASTAT\Helper');

  Exec(ExpandConstant('{sys}\taskkill.exe'), '/F /IM {#OldAppExeName}', '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
  Exec(ExpandConstant('{sys}\taskkill.exe'), '/F /IM {#MyAppExeName}', '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
  Exec(ExpandConstant('{sys}\taskkill.exe'), '/F /IM ASTAT-Liquid-PoC.exe', '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
  Exec(ExpandConstant('{sys}\taskkill.exe'), '/F /IM citrus.exe', '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
  Exec(ExpandConstant('{sys}\taskkill.exe'), '/F /IM vkturn-client.exe', '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
  Exec(ExpandConstant('{sys}\taskkill.exe'), '/F /IM winws2.exe', '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
  Exec(ExpandConstant('{sys}\taskkill.exe'), '/F /IM winws.exe', '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
  Exec(ExpandConstant('{sys}\sc.exe'), 'stop WinDivert', '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
  Exec(ExpandConstant('{sys}\sc.exe'), 'delete WinDivert', '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
  Exec(ExpandConstant('{sys}\sc.exe'), 'stop WinDivert14', '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
  Exec(ExpandConstant('{sys}\sc.exe'), 'delete WinDivert14', '', SW_HIDE, ewWaitUntilTerminated, ResultCode);

  Exec(ExpandConstant('{sys}\schtasks.exe'), '/Delete /TN "ASTATElevated" /F', '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
  Exec(ExpandConstant('{sys}\schtasks.exe'), '/Delete /TN "ASTATAutostart" /F', '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
  Sleep(400);
  Result := '';
end;

procedure HardenInstallAcl(const AppDir: String);
var
  ResultCode: Integer;
  IcaclsExe: String;
begin
  IcaclsExe := ExpandConstant('{sys}\icacls.exe');
  // SYSTEM (F), Administrators (F), Users (RX) — zero write access for non-admin accounts/processes (C-01)
  if Exec(IcaclsExe,
      '"' + AppDir + '" /inheritance:r /grant:r "*S-1-5-18:(OI)(CI)(F)" "*S-1-5-32-544:(OI)(CI)(F)" "*S-1-5-32-545:(OI)(CI)(RX)" /Q',
      '', SW_HIDE, ewWaitUntilTerminated, ResultCode) and (ResultCode = 0) then
  begin
    Exec(IcaclsExe, '"' + AppDir + '\*" /reset /T /C /Q', '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
  end
  else
  begin
    MsgBox('Предупреждение: не удалось ужесточить права доступа (ACL) на каталог установки ' + AppDir +
      ' (код ' + IntToStr(ResultCode) + ').', mbError, MB_OK);
  end;
end;

procedure CurStepChanged(CurStep: TSetupStep);
var
  AppDir, ExePath, UserDomain, UserName, UserId: String;
  TaskExitCode: Integer;
begin
  if CurStep = ssPostInstall then
  begin
    AppDir := RemoveBackslashUnlessRoot(ExpandConstant('{app}'));
    ExePath := AppDir + '\{#MyAppExeName}';
    HardenInstallAcl(AppDir);

    UserDomain := GetEnv('USERDOMAIN');
    UserName := GetEnv('USERNAME');
    if UserDomain <> '' then
      UserId := UserDomain + '\' + UserName
    else
      UserId := UserName;

    // Register tasks via schtasks.exe /Create /XML (UTF-16LE with BOM) with strict XML escaping — zero PowerShell (H-01)
    if not RegisterTaskFromXml('ASTATElevated', UserId, ExePath, AppDir, False, TaskExitCode) then
      MsgBox('Предупреждение: не удалось создать задачу ASTATElevated (код ' + IntToStr(TaskExitCode) + ').', mbError, MB_OK);

    if WizardIsTaskSelected('autostart') then
    begin
      if not RegisterTaskFromXml('ASTATAutostart', UserId, ExePath, AppDir, True, TaskExitCode) then
        MsgBox('Предупреждение: не удалось создать задачу ASTATAutostart (код ' + IntToStr(TaskExitCode) + ').', mbError, MB_OK);
    end;
  end;
end;
