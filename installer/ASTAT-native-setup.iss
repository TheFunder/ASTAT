#define MyAppName "ASTAT"
#define MyAppVersion "7.0.1"
#define MyAppPublisher "TheFunder"
#define MyAppURL "https://github.com/TheFunder/ASTAT"
#define MyAppExeName "ASTAT.exe"
#define NativeBinName "astat-windows-native.exe"
#define ServiceExeName "astat_service.exe"
#define ServiceName "ASTATService"
#define OldAppExeName "RemontyashConnect.exe"
#define OldHelperExeName "astat-helper.exe"
#define OldHelperServiceName "ASTATHelper"
#define LegacyDirName "Remontyash Relay"
#define PocAppDir "..\..\astat-liquid-poc\build\compose\binaries\main\app\ASTAT"

[Setup]
; Intentionally share the exact same AppId/DefaultDirName/ServiceName as v5.x/v6.3.1/v7.0.0
; Compose & Native editions so in-place upgrades replace previous versions cleanly
; (only one ASTATService / ASTAT install may exist on a machine at a time).
AppId={{8D6B4A31-9C2F-4E7A-A142-F921A0E4C102}
AppName={#MyAppName}
AppVersion={#MyAppVersion}
AppPublisher={#MyAppPublisher}
AppPublisherURL={#MyAppURL}
AppSupportURL={#MyAppURL}
AppUpdatesURL={#MyAppURL}/releases
DefaultDirName={autopf}\ASTAT
UsePreviousAppDir=no
DisableDirPage=yes
DefaultGroupName={#MyAppName}
DisableProgramGroupPage=no
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
MinVersion=10.0
PrivilegesRequired=admin
OutputDir=..\dist
OutputBaseFilename=ASTAT-{#MyAppVersion}-Native-Setup-windows-x64
SetupIconFile=..\assets\icons\app_icon.ico
UninstallDisplayIcon={app}\app_icon.ico
Compression=lzma2/max
; Non-solid compression lowers AV false positives (same approach as Compose installer)
SolidCompression=no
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

; Remove stale binaries/folders from {app} (user data in %APPDATA% is preserved!)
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
; Native Rust GUI executable staged directly as {app}\ASTAT.exe (no JVM, no conhost, no RUNASADMIN)
Source: "..\target\release\{#NativeBinName}"; DestDir: "{app}"; DestName: "{#MyAppExeName}"; Flags: ignoreversion
Source: "..\assets\icons\app_icon.ico"; DestDir: "{app}"; Flags: ignoreversion
; Reuse verified pre-built core/ helpers & drivers from astat-liquid-poc (read-only source)
Source: "{#PocAppDir}\core\*"; DestDir: "{app}\core"; Flags: ignoreversion recursesubdirs createallsubdirs
; Defense-in-depth exclusion of Zapret helper/auto-update scripts
Source: "{#PocAppDir}\zapret\*"; DestDir: "{app}\zapret"; Excludes: "service.bat,utils\check_updates.enabled,utils\test zapret.ps1"; Flags: ignoreversion recursesubdirs createallsubdirs

[Registry]
; Remove any legacy elevation compatibility layers so ASTAT.exe launches normally as standard user
Root: HKLM64; Subkey: "SOFTWARE\Microsoft\Windows NT\CurrentVersion\AppCompatFlags\Layers"; ValueName: "{app}\{#MyAppExeName}"; Flags: deletevalue
Root: HKLM32; Subkey: "SOFTWARE\Microsoft\Windows NT\CurrentVersion\AppCompatFlags\Layers"; ValueName: "{app}\{#MyAppExeName}"; Flags: deletevalue
Root: HKCU; Subkey: "SOFTWARE\Microsoft\Windows NT\CurrentVersion\AppCompatFlags\Layers"; ValueName: "{app}\{#MyAppExeName}"; Flags: deletevalue
Root: HKLM64; Subkey: "SOFTWARE\Microsoft\Windows NT\CurrentVersion\AppCompatFlags\Layers"; ValueName: "{autopf}\{#LegacyDirName}\{#MyAppExeName}"; Flags: deletevalue
Root: HKLM32; Subkey: "SOFTWARE\Microsoft\Windows NT\CurrentVersion\AppCompatFlags\Layers"; ValueName: "{autopf}\{#LegacyDirName}\{#MyAppExeName}"; Flags: deletevalue
Root: HKCU; Subkey: "SOFTWARE\Microsoft\Windows NT\CurrentVersion\AppCompatFlags\Layers"; ValueName: "{autopf}\{#LegacyDirName}\{#MyAppExeName}"; Flags: deletevalue
; Standard per-user autostart via HKCU Run (no Admin / no scheduled task required)
Root: HKCU; Subkey: "Software\Microsoft\Windows\CurrentVersion\Run"; ValueType: string; ValueName: "{#MyAppName}"; ValueData: """{app}\{#MyAppExeName}"" --minimized"; Tasks: autostart; Flags: uninsdeletevalue

[Icons]
; Direct shortcuts to {app}\ASTAT.exe (unprivileged GUI talks to ASTATService via Named Pipe)
Name: "{group}\{#MyAppName}"; Filename: "{app}\{#MyAppExeName}"; WorkingDir: "{app}"; IconFilename: "{app}\app_icon.ico"; Tasks: startmenuicon
Name: "{autodesktop}\{#MyAppName}"; Filename: "{app}\{#MyAppExeName}"; WorkingDir: "{app}"; IconFilename: "{app}\app_icon.ico"; Tasks: desktopicon

[Run]
Filename: "{app}\{#MyAppExeName}"; WorkingDir: "{app}"; Description: "{cm:LaunchProgram,{#StringChange(MyAppName, '&', '&&')}}"; Flags: nowait postinstall shellexec runasoriginaluser

[UninstallRun]
; Clean up any leftover legacy scheduled tasks from v6.x
; (KS disengage, waiting for ASTATService SERVICE_STOPPED before delete, and scoped
;  process/WinDivert cleanup are executed in CurUninstallStepChanged(usUninstall).)
Filename: "{sys}\schtasks.exe"; Parameters: "/Delete /TN ""ASTATElevated"" /F"; Flags: runhidden waituntilterminated; RunOnceId: "RemoveElevated"
Filename: "{sys}\schtasks.exe"; Parameters: "/Delete /TN ""ASTATAutostart"" /F"; Flags: runhidden waituntilterminated; RunOnceId: "RemoveAutostart"

[UninstallDelete]
Type: filesandordirs; Name: "{app}\app"
Type: filesandordirs; Name: "{app}\runtime"
Type: filesandordirs; Name: "{app}\core"
Type: filesandordirs; Name: "{app}\zapret"

[Code]
type
  TServiceStatus = record
    dwServiceType: DWORD;
    dwCurrentState: DWORD;
    dwControlsAccepted: DWORD;
    dwWin32ExitCode: DWORD;
    dwServiceSpecificExitCode: DWORD;
    dwCheckPoint: DWORD;
    dwWaitHint: DWORD;
  end;

const
  SC_MANAGER_CONNECT = $0001;
  SERVICE_QUERY_STATUS = $0004;
  SERVICE_STOPPED = 1;
  PROCESS_QUERY_LIMITED_INFORMATION = $1000;
  TOKEN_QUERY = $0008;
  TokenUserInfoClass = 1;
  WRITE_DAC = $00040000;
  KEY_WOW64_64KEY = $0100;
  DACL_SECURITY_INFORMATION = $00000004;
  PROTECTED_DACL_SECURITY_INFORMATION = $80000000;
  SDDL_REVISION_1 = 1;
  HKEY_LOCAL_MACHINE_VAL = $80000002;

function OpenSCManagerW(lpMachineName: DWORD; lpDatabaseName: String; dwDesiredAccess: DWORD): THandle;
  external 'OpenSCManagerW@advapi32.dll stdcall';
function OpenServiceW(hSCManager: THandle; lpServiceName: String; dwDesiredAccess: DWORD): THandle;
  external 'OpenServiceW@advapi32.dll stdcall';
function QueryServiceStatus(hService: THandle; var lpServiceStatus: TServiceStatus): BOOL;
  external 'QueryServiceStatus@advapi32.dll stdcall';
function CloseServiceHandle(hSCObject: THandle): BOOL;
  external 'CloseServiceHandle@advapi32.dll stdcall';

function GetShellWindow(): THandle;
  external 'GetShellWindow@user32.dll stdcall';
function GetWindowThreadProcessId(hWnd: THandle; var lpdwProcessId: DWORD): DWORD;
  external 'GetWindowThreadProcessId@user32.dll stdcall';
function OpenProcess(dwDesiredAccess: DWORD; bInheritHandle: BOOL; dwProcessId: DWORD): THandle;
  external 'OpenProcess@kernel32.dll stdcall';
function GetCurrentProcess(): THandle;
  external 'GetCurrentProcess@kernel32.dll stdcall';
function CloseHandle(hObject: THandle): BOOL;
  external 'CloseHandle@kernel32.dll stdcall';
function OpenProcessToken(ProcessHandle: THandle; DesiredAccess: DWORD; var TokenHandle: THandle): BOOL;
  external 'OpenProcessToken@advapi32.dll stdcall';
function GetTokenInformationBuf(TokenHandle: THandle; TokenInformationClass: DWORD; var TokenInformation: DWORD; TokenInformationLength: DWORD; var ReturnLength: DWORD): BOOL;
  external 'GetTokenInformation@advapi32.dll stdcall';
function ConvertSidToStringSidW(Sid: DWORD; var StringSid: DWORD): BOOL;
  external 'ConvertSidToStringSidW@advapi32.dll stdcall';
function lstrcpynW(lpString1: String; lpString2: DWORD; iMaxLength: Integer): DWORD;
  external 'lstrcpynW@kernel32.dll stdcall';
function LocalFree(hMem: DWORD): DWORD;
  external 'LocalFree@kernel32.dll stdcall';
function ConvertStringSecurityDescriptorToSecurityDescriptorW(StringSecurityDescriptor: String; StringSDRevision: DWORD; var SecurityDescriptor: DWORD; SecurityDescriptorSize: DWORD): BOOL;
  external 'ConvertStringSecurityDescriptorToSecurityDescriptorW@advapi32.dll stdcall';
function RegOpenKeyExW(hKey: DWORD; lpSubKey: String; ulOptions: DWORD; samDesired: DWORD; var phkResult: THandle): Longint;
  external 'RegOpenKeyExW@advapi32.dll stdcall';
function RegSetKeySecurity(hKey: THandle; SecurityInformation: DWORD; pSecurityDescriptor: DWORD): Longint;
  external 'RegSetKeySecurity@advapi32.dll stdcall';
function RegCloseKey(hKey: THandle): Longint;
  external 'RegCloseKey@advapi32.dll stdcall';

function ResolveTokenUserSid(hToken: THandle): String;
var
  Buf: array[0..63] of DWORD;
  RetLen, SidPtr, StrPtr: DWORD;
  NullPos: Integer;
  OutBuf: String;
begin
  Result := '';
  RetLen := 0;
  if not GetTokenInformationBuf(hToken, TokenUserInfoClass, Buf[0], 256, RetLen) then
    Exit;
  // On 32-bit Inno Setup stub, TOKEN_USER.User.Sid pointer sits at offset 0 (4-byte aligned DWORD)
  SidPtr := Buf[0];
  if SidPtr = 0 then
    Exit;
  StrPtr := 0;
  if ConvertSidToStringSidW(SidPtr, StrPtr) then
  begin
    if StrPtr <> 0 then
    begin
      try
        SetLength(OutBuf, 128);
        if lstrcpynW(OutBuf, StrPtr, 128) <> 0 then
        begin
          NullPos := Pos(#0, OutBuf);
          if NullPos > 0 then
            Result := Trim(Copy(OutBuf, 1, NullPos - 1))
          else
            Result := Trim(OutBuf);
        end;
      finally
        LocalFree(StrPtr);
      end;
    end;
  end;
end;

function ResolveInteractiveUserSid(): String;
var
  ShellWnd, hProc, hToken: THandle;
  ShellPid: DWORD;
begin
  Result := '';
  // Prefer interactive shell (explorer.exe) token SID so UAC over-the-shoulder grants the right user
  ShellWnd := GetShellWindow();
  if ShellWnd <> 0 then
  begin
    ShellPid := 0;
    GetWindowThreadProcessId(ShellWnd, ShellPid);
    if ShellPid <> 0 then
    begin
      hProc := OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, ShellPid);
      if hProc <> 0 then
      begin
        try
          hToken := 0;
          if OpenProcessToken(hProc, TOKEN_QUERY, hToken) then
          begin
            try
              Result := ResolveTokenUserSid(hToken);
            finally
              CloseHandle(hToken);
            end;
          end;
        finally
          CloseHandle(hProc);
        end;
      end;
    end;
  end;

  // Fallback: current installer process token SID
  if Result = '' then
  begin
    hToken := 0;
    if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, hToken) then
    begin
      try
        Result := ResolveTokenUserSid(hToken);
      finally
        CloseHandle(hToken);
      end;
    end;
  end;
end;

function IsValidAccountSid(const Sid: String): Boolean;
begin
  Result := (Copy(Sid, 1, 9) = 'S-1-5-21-') or (Copy(Sid, 1, 9) = 'S-1-12-1-');
end;

function IsServiceStoppedOrMissing(const SvcName: String): Boolean;
var
  hScm, hSvc: THandle;
  Status: TServiceStatus;
begin
  Result := True;
  hScm := OpenSCManagerW(0, 'ServicesActive', SC_MANAGER_CONNECT);
  if hScm = 0 then
    Exit;
  try
    hSvc := OpenServiceW(hScm, SvcName, SERVICE_QUERY_STATUS);
    if hSvc = 0 then
      Exit;
    try
      if QueryServiceStatus(hSvc, Status) then
        Result := (Status.dwCurrentState = SERVICE_STOPPED);
    finally
      CloseServiceHandle(hSvc);
    end;
  finally
    CloseServiceHandle(hScm);
  end;
end;

procedure WaitForServiceStopped(const SvcName: String; const MaxWaitMs: Integer);
var
  Elapsed: Integer;
begin
  Elapsed := 0;
  while (Elapsed < MaxWaitMs) and (not IsServiceStoppedOrMissing(SvcName)) do
  begin
    Sleep(150);
    Elapsed := Elapsed + 150;
  end;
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
  if (StartsWithCI(NormDir, PfAuto) and (Length(NormDir) > Length(PfAuto))) or
     (StartsWithCI(NormDir, Pf64) and (Length(NormDir) > Length(Pf64))) then
    Result := True;
end;

function PsEscape(const S: String): String;
begin
  Result := S;
  StringChangeEx(Result, '''', '''''', True);
end;

procedure KillProcessesUnderDir(const BaseDir: String);
var
  DirNorm, PsCmd: String;
  ResultCode: Integer;
begin
  DirNorm := AddBackslash(RemoveBackslashUnlessRoot(BaseDir));
  PsCmd := '-NoProfile -NonInteractive -ExecutionPolicy Bypass -Command ' +
    '"$d=''' + PsEscape(DirNorm) + '''; ' +
    'Get-CimInstance Win32_Process | Where-Object { $_.ExecutablePath -and $_.ExecutablePath.StartsWith($d, [System.StringComparison]::OrdinalIgnoreCase) } | ' +
    'ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }"';
  Exec(ExpandConstant('{sys}\WindowsPowerShell\v1.0\powershell.exe'), PsCmd, '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
end;

procedure StopDeleteWinDivertIfOwned(const BaseDir: String);
var
  DirNorm, PsCmd: String;
  ResultCode: Integer;
begin
  DirNorm := AddBackslash(RemoveBackslashUnlessRoot(BaseDir));
  PsCmd := '-NoProfile -NonInteractive -ExecutionPolicy Bypass -Command ' +
    '"$d=''' + PsEscape(DirNorm) + '''; ' +
    'foreach ($n in ''WinDivert'',''WinDivert14'') { ' +
    '$s = Get-CimInstance Win32_SystemDriver -Filter (''Name='''''' + $n + '''''''') -ErrorAction SilentlyContinue; ' +
    'if ($s -and $s.PathName) { ' +
    '$p = $s.PathName.Trim(''"''); if ($p.StartsWith(''\??\'')) { $p = $p.Substring(4) }; ' +
    'if ($p.StartsWith($d, [System.StringComparison]::OrdinalIgnoreCase)) { ' +
    'sc.exe stop $n | Out-Null; sc.exe delete $n | Out-Null } } }"';
  Exec(ExpandConstant('{sys}\WindowsPowerShell\v1.0\powershell.exe'), PsCmd, '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
end;

procedure DisengageKillSwitchBeforeStop(const AppDir: String);
var
  SvcExe, AppExe: String;
  ResultCode: Integer;
begin
  SvcExe := AppDir + '\core\{#ServiceExeName}';
  AppExe := AppDir + '\{#MyAppExeName}';
  if FileExists(SvcExe) then
    Exec(SvcExe, '--disengage-ks', '', SW_HIDE, ewWaitUntilTerminated, ResultCode)
  else if FileExists(AppExe) then
    Exec(AppExe, '--disengage-ks', '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
end;

function PrepareToInstall(var NeedsRestart: Boolean): String;
var
  ResultCode: Integer;
  AppDir, LegacyDir: String;
begin
  AppDir := RemoveBackslashUnlessRoot(ExpandConstant('{app}'));
  if not IsSafeProgramFilesDir(AppDir) then
  begin
    Result := 'В целях безопасности {#MyAppName} должен устанавливаться только в подкаталог Program Files (' +
      ExpandConstant('{autopf}') + '\...). Выбранный путь отклонен: ' + AppDir;
    Exit;
  end;

  // 1. Disengage WFP Kill Switch FIRST before stopping/killing ASTATService or citrus.exe
  DisengageKillSwitchBeforeStop(AppDir);

  // 2. Stop existing ASTATService (wait for SERVICE_STOPPED) and legacy helper service
  Exec(ExpandConstant('{sys}\sc.exe'), 'stop {#ServiceName}', '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
  WaitForServiceStopped('{#ServiceName}', 5000);
  Exec(ExpandConstant('{sys}\sc.exe'), 'stop {#OldHelperServiceName}', '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
  WaitForServiceStopped('{#OldHelperServiceName}', 3000);
  Exec(ExpandConstant('{sys}\sc.exe'), 'delete {#OldHelperServiceName}', '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
  RegDeleteKeyIncludingSubkeys(HKEY_LOCAL_MACHINE_64, 'SOFTWARE\ASTAT\Helper');

  // 3. Kill ONLY processes residing under {app}\ (never kill standalone Zapret/other VPN tools)
  KillProcessesUnderDir(AppDir);

  // 4. Stop & remove WinDivert drivers ONLY if their ImagePath points inside {app}\
  StopDeleteWinDivertIfOwned(AppDir);

  // Remove legacy v6.3.1 scheduled tasks
  Exec(ExpandConstant('{sys}\schtasks.exe'), '/Delete /TN "ASTATElevated" /F', '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
  Exec(ExpandConstant('{sys}\schtasks.exe'), '/Delete /TN "ASTATAutostart" /F', '', SW_HIDE, ewWaitUntilTerminated, ResultCode);

  // Safely remove old Program Files\Remontyash Relay directory (user %APPDATA% is untouched)
  LegacyDir := RemoveBackslashUnlessRoot(ExpandConstant('{autopf}\{#LegacyDirName}'));
  if DirExists(LegacyDir) and (CompareText(LegacyDir, AppDir) <> 0) and IsSafeProgramFilesDir(LegacyDir) then
  begin
    KillProcessesUnderDir(LegacyDir);
    StopDeleteWinDivertIfOwned(LegacyDir);
    DelTree(LegacyDir, True, True, True);
  end;

  Result := '';
end;

function HardenInstallAcl(const AppDir: String): Boolean;
var
  ResultCode: Integer;
  IcaclsExe: String;
begin
  Result := False;
  IcaclsExe := ExpandConstant('{sys}\icacls.exe');
  // SYSTEM (F), Administrators (F), Users (RX) — zero write access for non-admin accounts
  if not Exec(IcaclsExe,
      '"' + AppDir + '" /inheritance:r /grant:r "*S-1-5-18:(OI)(CI)(F)" "*S-1-5-32-544:(OI)(CI)(F)" "*S-1-5-32-545:(OI)(CI)(RX)" /Q',
      '', SW_HIDE, ewWaitUntilTerminated, ResultCode) or (ResultCode <> 0) then
  begin
    MsgBox('Критическая ошибка: не удалось ужесточить права доступа (ACL) на каталог установки ' + AppDir +
      ' (код ' + IntToStr(ResultCode) + '). Служба {#ServiceName} не будет запущена.', mbCriticalError, MB_OK);
    Exit;
  end;
  if not Exec(IcaclsExe, '"' + AppDir + '\*" /reset /T /C /Q', '', SW_HIDE, ewWaitUntilTerminated, ResultCode) or (ResultCode <> 0) then
  begin
    MsgBox('Критическая ошибка: не удалось сбросить наследуемые права доступа (ACL) внутри ' + AppDir +
      ' (код ' + IntToStr(ResultCode) + '). Служба {#ServiceName} не будет запущена.', mbCriticalError, MB_OK);
    Exit;
  end;
  Result := True;
end;

function ResolveShellUserSidOnly(): String;
var
  ShellWnd, hProc, hToken: THandle;
  ShellPid: DWORD;
begin
  Result := '';
  ShellWnd := GetShellWindow();
  if ShellWnd <> 0 then
  begin
    ShellPid := 0;
    GetWindowThreadProcessId(ShellWnd, ShellPid);
    if ShellPid <> 0 then
    begin
      hProc := OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, ShellPid);
      if hProc <> 0 then
      begin
        try
          hToken := 0;
          if OpenProcessToken(hProc, TOKEN_QUERY, hToken) then
          begin
            try
              Result := ResolveTokenUserSid(hToken);
            finally
              CloseHandle(hToken);
            end;
          end;
        finally
          CloseHandle(hProc);
        end;
      end;
    end;
  end;
end;

function StoreAllowedSidAndHardenRegKey(): Boolean;
var
  UserSid, ExistingSid: String;
  hKey, hToken: THandle;
  pSD: DWORD;
  rc: Longint;
begin
  Result := False;
  // Prefer interactive shell (explorer.exe) token SID so UAC over-the-shoulder grants the right user
  UserSid := ResolveShellUserSidOnly();
  if IsValidAccountSid(UserSid) then
  begin
    RegWriteStringValue(HKEY_LOCAL_MACHINE_64, 'SOFTWARE\ASTAT', 'AllowedSid', UserSid);
  end
  else
  begin
    // Unattended / no-explorer.exe upgrade: preserve existing valid AllowedSid if present
    ExistingSid := '';
    if RegQueryStringValue(HKEY_LOCAL_MACHINE_64, 'SOFTWARE\ASTAT', 'AllowedSid', ExistingSid) and
       IsValidAccountSid(Trim(ExistingSid)) then
    begin
      // Keep existing AllowedSid untouched
    end
    else
    begin
      // Fallback: current installer process token SID (only if valid user account SID)
      UserSid := '';
      hToken := 0;
      if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, hToken) then
      begin
        try
          UserSid := ResolveTokenUserSid(hToken);
        finally
          CloseHandle(hToken);
        end;
      end;
      if IsValidAccountSid(UserSid) then
        RegWriteStringValue(HKEY_LOCAL_MACHINE_64, 'SOFTWARE\ASTAT', 'AllowedSid', UserSid)
      else
        // Fail-closed: delete any stale invalid value so ASTATService accepts SYSTEM + Admins only
        RegDeleteValue(HKEY_LOCAL_MACHINE_64, 'SOFTWARE\ASTAT', 'AllowedSid');
    end;
  end;

  // Harden HKLM64\SOFTWARE\ASTAT DACL directly via SDDL:
  // SYSTEM (GA), Administrators (GA), BUILTIN\Users (GR) — zero write for non-admins!
  hKey := 0;
  rc := RegOpenKeyExW(HKEY_LOCAL_MACHINE_VAL, 'SOFTWARE\ASTAT', 0, WRITE_DAC or KEY_WOW64_64KEY, hKey);
  if rc <> 0 then
  begin
    MsgBox('Критическая ошибка: не удалось открыть HKLM\SOFTWARE\ASTAT для настройки ACL (код ' + IntToStr(rc) + ').', mbCriticalError, MB_OK);
    Exit;
  end;
  try
    pSD := 0;
    if not ConvertStringSecurityDescriptorToSecurityDescriptorW(
      'D:P(A;OICI;GA;;;SY)(A;OICI;GA;;;BA)(A;OICI;GR;;;BU)',
      SDDL_REVISION_1, pSD, 0) then
    begin
      MsgBox('Критическая ошибка: не удалось создать защищённый SDDL для HKLM\SOFTWARE\ASTAT.', mbCriticalError, MB_OK);
      Exit;
    end;
    try
      rc := RegSetKeySecurity(hKey, DACL_SECURITY_INFORMATION or PROTECTED_DACL_SECURITY_INFORMATION, pSD);
      if rc <> 0 then
      begin
        MsgBox('Критическая ошибка: не удалось задать защищённый ACL на HKLM\SOFTWARE\ASTAT (код ' + IntToStr(rc) + ').', mbCriticalError, MB_OK);
        Exit;
      end;
      Result := True;
    finally
      LocalFree(pSD);
    end;
  finally
    RegCloseKey(hKey);
  end;
end;

procedure InstallAndStartService(const AppDir: String);
var
  ScExe, SvcExe, BinPath: String;
  ResultCode: Integer;
begin
  ScExe := ExpandConstant('{sys}\sc.exe');
  SvcExe := AppDir + '\core\{#ServiceExeName}';
  if not FileExists(SvcExe) then
  begin
    MsgBox('Предупреждение: служба {#ServiceName} не найдена (' + SvcExe + '). Работа в режиме без прав администратора будет недоступна.', mbError, MB_OK);
    Exit;
  end;

  // Recreate cleanly so upgrades always update binPath & account config
  Exec(ScExe, 'stop {#ServiceName}', '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
  WaitForServiceStopped('{#ServiceName}', 5000);
  Exec(ScExe, 'delete {#ServiceName}', '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
  Sleep(250);

  BinPath := '\"' + SvcExe + '\"';
  if not Exec(ScExe,
    'create {#ServiceName} binPath= "' + BinPath + '" start= auto obj= LocalSystem DisplayName= "ASTAT Service"',
    '', SW_HIDE, ewWaitUntilTerminated, ResultCode) or (ResultCode <> 0) then
  begin
    MsgBox('Предупреждение: не удалось зарегистрировать службу {#ServiceName} (код ' + IntToStr(ResultCode) + ').', mbError, MB_OK);
    Exit;
  end;

  Exec(ScExe, 'description {#ServiceName} "ASTAT v{#MyAppVersion} privileged VPN and Kill Switch helper service"', '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
  Exec(ScExe, 'failure {#ServiceName} reset= 86400 actions= restart/5000/restart/10000/restart/30000', '', SW_HIDE, ewWaitUntilTerminated, ResultCode);

  if not Exec(ScExe, 'start {#ServiceName}', '', SW_HIDE, ewWaitUntilTerminated, ResultCode) or (ResultCode <> 0) then
  begin
    MsgBox('Предупреждение: служба {#ServiceName} зарегистрирована, но не запустилась (код ' + IntToStr(ResultCode) + '). Попробуйте перезагрузить ПК.', mbError, MB_OK);
  end;
end;

procedure CurStepChanged(CurStep: TSetupStep);
var
  AppDir: String;
  ResultCode: Integer;
begin
  if CurStep = ssPostInstall then
  begin
    AppDir := RemoveBackslashUnlessRoot(ExpandConstant('{app}'));
    if not HardenInstallAcl(AppDir) then
    begin
      // Fail-closed: never leave or start a LocalSystem service under unhardened ACLs
      Exec(ExpandConstant('{sys}\sc.exe'), 'stop {#ServiceName}', '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
      WaitForServiceStopped('{#ServiceName}', 5000);
      Exec(ExpandConstant('{sys}\sc.exe'), 'delete {#ServiceName}', '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
      Exit;
    end;
    if not StoreAllowedSidAndHardenRegKey() then
    begin
      Exec(ExpandConstant('{sys}\sc.exe'), 'stop {#ServiceName}', '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
      WaitForServiceStopped('{#ServiceName}', 5000);
      Exec(ExpandConstant('{sys}\sc.exe'), 'delete {#ServiceName}', '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
      Exit;
    end;
    InstallAndStartService(AppDir);
  end;
end;

procedure CurUninstallStepChanged(CurUninstallStep: TUninstallStep);
var
  AppDir, ScExe: String;
  ResultCode: Integer;
begin
  if CurUninstallStep = usUninstall then
  begin
    AppDir := RemoveBackslashUnlessRoot(ExpandConstant('{app}'));
    ScExe := ExpandConstant('{sys}\sc.exe');
    // 1. Disengage WFP Kill Switch FIRST
    DisengageKillSwitchBeforeStop(AppDir);
    // 2. Stop ASTATService and WAIT for SERVICE_STOPPED before deleting
    Exec(ScExe, 'stop {#ServiceName}', '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
    WaitForServiceStopped('{#ServiceName}', 5000);
    Exec(ScExe, 'delete {#ServiceName}', '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
    // 3. Kill ONLY processes residing under {app}\
    KillProcessesUnderDir(AppDir);
    // 4. Remove WinDivert drivers ONLY if owned by {app}\
    StopDeleteWinDivertIfOwned(AppDir);
  end
  else if CurUninstallStep = usPostUninstall then
  begin
    RegDeleteValue(HKEY_LOCAL_MACHINE_64, 'SOFTWARE\ASTAT', 'AllowedSid');
    RegDeleteKeyIfEmpty(HKEY_LOCAL_MACHINE_64, 'SOFTWARE\ASTAT');
  end;
end;
