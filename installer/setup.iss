; Установщик System Kill Switch для Windows: один файл, x64 и ARM64.
; Собирает scripts/build-windows-installer.ps1, проверяет scripts/test-windows-installer.ps1.
#ifndef AppVersion
  #error AppVersion is required
#endif

[Setup]
AppId=SystemKillSwitch
AppName=System Kill Switch
AppVersion={#AppVersion}
AppVerName=System Kill Switch {#AppVersion}
AppPublisher=System Kill Switch
AppPublisherURL=https://github.com/trustovyi/system-kill-switch
VersionInfoVersion={#AppVersion}.0
DefaultDirName={autopf}\System Kill Switch
UsePreviousAppDir=no
DisableDirPage=yes
DisableProgramGroupPage=yes
PrivilegesRequired=admin
MinVersion=10.0
ArchitecturesAllowed=x64compatible arm64
ArchitecturesInstallIn64BitMode=x64compatible arm64
SetupIconFile=..\gui\icon.ico
UninstallDisplayIcon={app}\systemkillswitch-app.exe
UninstallDisplayName=System Kill Switch
OutputDir={#OutDir}
OutputBaseFilename=System-Kill-Switch-Setup
Compression=lzma2/max
SolidCompression=yes
WizardStyle=modern
ShowLanguageDialog=no
; Окно и службу закрывает раздел [Code]: защита при этом не снимается.
CloseApplications=no
RestartApplications=no
SetupLogging=yes
UninstallLogging=yes

[Languages]
Name: "ru"; MessagesFile: "compiler:Languages\Russian.isl"

[Messages]
ru.ConfirmUninstall=Удалить %1?%n%nЗащита выключится, интернет будет работать и без VPN.

[InstallDelete]
Type: filesandordirs; Name: "{app}\.stage-*"

[Files]
; Без ignoreversion: версию новее, которую поставило автообновление, старый установщик не откатывает.
Source: "{#X64Dir}\systemkillswitch.exe"; DestDir: "{app}"; Check: not IsArm64; Flags: replacesameversion
Source: "{#X64Dir}\systemkillswitch-app.exe"; DestDir: "{app}"; Check: not IsArm64; Flags: replacesameversion
Source: "{#Arm64Dir}\systemkillswitch.exe"; DestDir: "{app}"; Check: IsArm64; Flags: replacesameversion
Source: "{#Arm64Dir}\systemkillswitch-app.exe"; DestDir: "{app}"; Check: IsArm64; Flags: replacesameversion

[Icons]
Name: "{autoprograms}\System Kill Switch"; Filename: "{app}\systemkillswitch-app.exe"; WorkingDir: "{app}"
Name: "{autodesktop}\System Kill Switch"; Filename: "{app}\systemkillswitch-app.exe"; WorkingDir: "{app}"

[Run]
Filename: "{app}\systemkillswitch-app.exe"; Description: "Запустить System Kill Switch"; Flags: postinstall nowait skipifsilent runasoriginaluser

[UninstallDelete]
Type: filesandordirs; Name: "{app}"

[Code]
const
  RefreshTask = 'System Kill Switch Refresh';
  LegacyTask = 'VPNLock Refresh';
  CleanupTask = 'System Kill Switch Cleanup';
  Groups = '''SystemKillSwitch'',''VPNLock''';
  RulesKey = 'SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\FirewallRules';

var
  ServicePaused, ServiceFailed: Boolean;

function Run(const FileName, Params: String): Integer;
begin
  if not Exec(FileName, Params, '', SW_HIDE, ewWaitUntilTerminated, Result) then
    Result := -1;
  Log(Format('%s: %d', [ExtractFileName(FileName), Result]));
end;

function Tasks(const Params: String): Integer;
begin
  Result := Run(ExpandConstant('{sys}\schtasks.exe'), Params);
end;

function PowerShell(const Script: String): Integer;
begin
  Result := Run(ExpandConstant('{sys}\WindowsPowerShell\v1.0\powershell.exe'),
    '-NoProfile -NonInteractive -ExecutionPolicy Bypass -Command "' + Script + '"');
end;

procedure DeleteTask(const Name: String);
begin
  Tasks('/End /TN "' + Name + '"');
  Tasks('/Delete /F /TN "' + Name + '"');
end;

function CoreRunning: Boolean;
begin
  Result := Run(ExpandConstant('{cmd}'),
    '/C tasklist /FI "IMAGENAME eq systemkillswitch.exe" | find /I "systemkillswitch.exe"') = 0;
end;

procedure KillCore;
begin
  // /T: вместе с PowerShell, который в этот момент может записывать правила.
  Run(ExpandConstant('{sys}\taskkill.exe'), '/F /T /IM systemkillswitch.exe');
end;

procedure KillWindow;
begin
  // Без /T: браузер, открытый из окна, считается его дочерним процессом, а установщик мог запустить браузер.
  Run(ExpandConstant('{sys}\taskkill.exe'), '/F /IM systemkillswitch-app.exe');
end;

// ---------- Установка ----------

function PrepareToInstall(var NeedsRestart: Boolean): String;
var
  I: Integer;
begin
  Result := '';
  // Остаток прерванного удаления снял бы правила у заново установленной программы.
  DeleteTask(CleanupTask);
  if Tasks('/Query /TN "' + RefreshTask + '"') = 0 then
    ServicePaused := Tasks('/Change /TN "' + RefreshTask + '" /DISABLE') = 0;
  // Дать текущей проверке закончить. Правила фаервола остаются на месте всё время установки.
  I := 0;
  while (I < 30) and CoreRunning do
  begin
    Sleep(1000);
    I := I + 1;
  end;
  if I = 30 then
    KillCore;
  KillWindow;
  Sleep(500);
end;

procedure CurStepChanged(CurStep: TSetupStep);
begin
  if CurStep <> ssPostInstall then
    exit;
  // Регистрирует службу (задание SYSTEM каждую минуту) и убирает службу прежней версии.
  if Run(ExpandConstant('{app}\systemkillswitch.exe'), 'setup-updates') = 0 then
  begin
    ServicePaused := False;
    Tasks('/Run /TN "' + RefreshTask + '"');
  end
  else
  begin
    ServiceFailed := True;
    SuppressibleMsgBox('Не удалось запустить службу System Kill Switch. Запустите установщик ещё раз.', mbError, MB_OK, IDOK);
  end;
end;

procedure DeinitializeSetup;
begin
  if ServicePaused then
    Tasks('/Change /TN "' + RefreshTask + '" /ENABLE');
end;

function GetCustomSetupExitCode: Integer;
begin
  Result := 0;
  if ServiceFailed then
    Result := 10;
end;

// ---------- Удаление ----------
// Ни один шаг не запускает файлы программы: удаление работает, даже если они испорчены или пропали.

// Правила читаются прямо из реестра брандмауэра, без внешних программ.
function OurRules(Names: TStrings): Integer;
var
  Values: TArrayOfString;
  I, P: Integer;
  S, Name: String;
begin
  Result := 0;
  if not RegGetValueNames(HKLM, RulesKey, Values) then
    exit;
  for I := 0 to GetArrayLength(Values) - 1 do
  begin
    if not RegQueryStringValue(HKLM, RulesKey, Values[I], S) then
      continue;
    if (Pos('|EmbedCtxt=SystemKillSwitch|', S) = 0) and (Pos('|EmbedCtxt=VPNLock|', S) = 0) then
      continue;
    Result := Result + 1;
    P := Pos('|Name=', S);
    if P > 0 then
    begin
      Name := Copy(S, P + 6, 300);
      Names.Add(Copy(Name, 1, Pos('|', Name) - 1));
    end;
  end;
end;

function RulesLeft: Integer;
var
  Names: TStringList;
begin
  Names := TStringList.Create;
  try
    Result := OurRules(Names);
  finally
    Names.Free;
  end;
end;

function RemoveRules: Boolean;
var
  Names: TStringList;
  Attempt, I: Integer;
begin
  Result := False;
  for Attempt := 1 to 5 do
  begin
    PowerShell('Get-NetFirewallRule -Group ' + Groups + ' -ErrorAction SilentlyContinue | Remove-NetFirewallRule');
    Names := TStringList.Create;
    try
      // PowerShell не сработал: тот же результат через netsh.
      if OurRules(Names) > 0 then
        for I := 0 to Names.Count - 1 do
          Run(ExpandConstant('{sys}\netsh.exe'), 'advfirewall firewall delete rule name="' + Names[I] + '" dir=out');
    finally
      Names.Free;
    end;
    if RulesLeft = 0 then
    begin
      Result := True;
      exit;
    end;
    Sleep(1000);
  end;
end;

// Страховка на случай, если удаление прервут или выключат компьютер: задание Windows каждую минуту,
// в том числе после перезагрузки, снимает правила и удаляет само себя.
procedure ScheduleCleanup;
var
  Script, FileName: String;
begin
  Script :=
    'schtasks.exe /Delete /F /TN ''' + RefreshTask + '''; schtasks.exe /Delete /F /TN ''' + LegacyTask + '''; ' +
    'Get-NetFirewallRule -Group ' + Groups + ' -ErrorAction SilentlyContinue | Remove-NetFirewallRule; ' +
    'if (-not (Get-NetFirewallRule -Group ' + Groups + ' -ErrorAction SilentlyContinue)) { ' +
    'foreach ($f in ''config.json'',''status.json'') { Remove-Item -LiteralPath ($env:ProgramData + ''\System Kill Switch\'' + $f) -Force -ErrorAction SilentlyContinue }; ' +
    'schtasks.exe /Delete /F /TN ''' + CleanupTask + ''' }';
  FileName := ExpandConstant('{tmp}\cleanup.xml');
  SaveStringToFile(FileName,
    '<?xml version="1.0"?>' +
    '<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task"><Triggers>' +
    '<BootTrigger><Repetition><Interval>PT1M</Interval></Repetition><Enabled>true</Enabled></BootTrigger>' +
    '<TimeTrigger><Repetition><Interval>PT1M</Interval></Repetition><StartBoundary>2026-01-01T00:00:00</StartBoundary><Enabled>true</Enabled></TimeTrigger>' +
    '</Triggers><Principals><Principal id="Author"><UserId>S-1-5-18</UserId><RunLevel>HighestAvailable</RunLevel></Principal></Principals>' +
    '<Settings><MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy><DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>' +
    '<StopIfGoingOnBatteries>false</StopIfGoingOnBatteries><StartWhenAvailable>true</StartWhenAvailable><Enabled>true</Enabled></Settings>' +
    '<Actions Context="Author"><Exec><Command>powershell.exe</Command><Arguments>-NoProfile -NonInteractive -ExecutionPolicy Bypass -Command "' +
    Script + '"</Arguments></Exec></Actions></Task>', False);
  Tasks('/Create /F /TN "' + CleanupTask + '" /XML "' + FileName + '"');
end;

procedure CurUninstallStepChanged(CurUninstallStep: TUninstallStep);
begin
  if CurUninstallStep = usUninstall then
  begin
    // Порядок важен: страховка, служба (иначе вернёт правила), правила и только потом файлы.
    ScheduleCleanup;
    DeleteTask(RefreshTask);
    DeleteTask(LegacyTask);
    KillCore;
    KillWindow;
    if not RemoveRules then
    begin
      SuppressibleMsgBox('Не удалось снять правила брандмауэра, поэтому программа не удалена. ' +
        'Windows повторит попытку в течение минуты. Затем запустите удаление ещё раз.', mbError, MB_OK, IDOK);
      Abort;
    end;
    Sleep(500);
  end;
  if CurUninstallStep = usPostUninstall then
  begin
    DelTree(ExpandConstant('{commonappdata}\System Kill Switch'), True, True, True);
    if (RulesLeft = 0) or RemoveRules then
      DeleteTask(CleanupTask);
  end;
end;
