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
VersionInfoCompany=System Kill Switch
VersionInfoDescription=System Kill Switch Setup
VersionInfoProductName=System Kill Switch
VersionInfoProductVersion={#AppVersion}
VersionInfoCopyright=github.com/trustovyi/system-kill-switch
VersionInfoOriginalFileName=System-Kill-Switch-Setup.exe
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
Compression=none
SolidCompression=no
WizardStyle=modern
ShowLanguageDialog=no
; Окно и службу перезапускает раздел [Code]: защита при этом не прерывается.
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
Source: "internet-back.cmd"; DestDir: "{app}"; Flags: ignoreversion

[Icons]
Name: "{autoprograms}\System Kill Switch"; Filename: "{app}\systemkillswitch-app.exe"; WorkingDir: "{app}"
Name: "{autoprograms}\Вернуть интернет (System Kill Switch)"; Filename: "{app}\internet-back.cmd"; WorkingDir: "{app}"; IconFilename: "{app}\systemkillswitch-app.exe"
Name: "{autodesktop}\System Kill Switch"; Filename: "{app}\systemkillswitch-app.exe"; WorkingDir: "{app}"

[Run]
Filename: "{app}\systemkillswitch-app.exe"; Description: "Запустить System Kill Switch"; Flags: postinstall nowait skipifsilent runasoriginaluser

[UninstallDelete]
Type: filesandordirs; Name: "{app}"

[Code]
const
  Service = 'SystemKillSwitch';
  OldTask = 'System Kill Switch Refresh';
  LegacyTask = 'VPNLock Refresh';
  CleanupTask = 'System Kill Switch Cleanup';
  RulesKey = 'SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\FirewallRules';
  ServiceKey = 'SYSTEM\CurrentControlSet\Services\SystemKillSwitch';

var
  Moved: TStringList;
  Finished, ServiceFailed, TaskPaused: Boolean;

function Run(const FileName, Params: String): Integer;
begin
  if not Exec(ExpandConstant('{sys}\') + FileName, Params, '', SW_HIDE, ewWaitUntilTerminated, Result) then
    Result := -1;
  Log(Format('%s: %d', [FileName, Result]));
end;

function Updating: Boolean;
var
  I: Integer;
begin
  Result := False;
  for I := 1 to ParamCount do
    if CompareText(ParamStr(I), '/UPDATE') = 0 then
      Result := True;
end;

// Задания прежних версий. Если задания нет, ничего не запускается.
procedure DeleteTask(const Name: String);
begin
  if not FileExists(ExpandConstant('{sys}\Tasks\') + Name) then
    exit;
  Run('schtasks.exe', '/End /TN "' + Name + '"');
  Run('schtasks.exe', '/Delete /F /TN "' + Name + '"');
end;

function ServiceExists: Boolean;
begin
  Result := RegKeyExists(HKLM, ServiceKey);
end;

procedure KillWindow;
begin
  Run('taskkill.exe', '/F /IM systemkillswitch-app.exe');
end;

procedure StopService;
var
  I: Integer;
begin
  if not ServiceExists then
    exit;
  // net ждёт, пока служба остановится.
  Run('net.exe', 'stop ' + Service);
  for I := 1 to 20 do
  begin
    if Run('cmd.exe', '/C sc.exe query ' + Service + ' | find "STOPPED"') = 0 then
      exit;
    Sleep(250);
  end;
  Run('taskkill.exe', '/F /IM systemkillswitch.exe');
end;

// ---------- Установка ----------

// Работающий файл нельзя заменить, но можно переименовать: программа и защита продолжают работать.
procedure MoveAside(const Name: String);
var
  FileName: String;
  Old, New: Int64;
begin
  FileName := ExpandConstant('{app}\') + Name;
  DeleteFile(FileName + '.old');
  if not FileExists(FileName) then
    exit;
  // Версию новее, которую поставило автообновление, старый установщик не трогает.
  if GetPackedVersion(FileName, Old) and StrToVersion('{#AppVersion}.0', New) and (ComparePackedVersion(Old, New) > 0) then
    exit;
  if FileExists(FileName + '.old') then
    RenameFile(FileName + '.old', FileName + '.' + GetDateTimeString('hhnnss', #0, #0) + '.old');
  if RenameFile(FileName, FileName + '.old') then
    Moved.Add(FileName);
end;

function PrepareToInstall(var NeedsRestart: Boolean): String;
var
  I: Integer;
begin
  Result := '';
  DeleteTask(CleanupTask);
  // Версии до 1.0.5 работали заданием каждую минуту. Правила остаются, пока новая служба не поставит свои.
  if FileExists(ExpandConstant('{sys}\Tasks\') + OldTask) then
  begin
    TaskPaused := Run('schtasks.exe', '/Change /TN "' + OldTask + '" /DISABLE') = 0;
    for I := 1 to 30 do
    begin
      if Run('cmd.exe', '/C tasklist.exe /FI "IMAGENAME eq systemkillswitch.exe" | find.exe /I "systemkillswitch.exe"') <> 0 then
        break;
      Sleep(1000);
    end;
  end;
  if not Updating then
  begin
    KillWindow;
    Sleep(500);
  end;
  Moved := TStringList.Create;
  MoveAside('systemkillswitch.exe');
  MoveAside('systemkillswitch-app.exe');
end;

// Служба добавляется один раз, здесь. Программа её не создаёт и не меняет.
function AddService: Boolean;
begin
  if not ServiceExists then
  begin
    Run('sc.exe', 'create ' + Service + ' binPath= "\"' + ExpandConstant('{app}\systemkillswitch.exe') + '\" service"' +
      ' start= auto depend= BFE DisplayName= "System Kill Switch"');
    Run('sc.exe', 'description ' + Service + ' "Не выпускает интернет мимо VPN, когда защита включена. Остановите службу, чтобы вернуть обычный интернет."');
    Run('sc.exe', 'failure ' + Service + ' reset= 3600 actions= restart/1000/restart/5000/restart/30000');
  end
  else
    Run('sc.exe', 'config ' + Service + ' start= auto');
  Result := ServiceExists;
end;

procedure CurStepChanged(CurStep: TSetupStep);
var
  Ready: String;
  I, Code: Integer;
begin
  if CurStep <> ssPostInstall then
    exit;
  Finished := True;
  if ServiceExists then
  begin
    // Пока служба перезапускается, правила держит временный процесс новой версии.
    Ready := ExpandConstant('{tmp}\ready');
    if Exec(ExpandConstant('{app}\systemkillswitch.exe'), 'bridge "' + Ready + '"', '', SW_HIDE, ewNoWait, Code) then
      for I := 1 to 100 do
      begin
        if FileExists(Ready) then
          break;
        Sleep(100);
      end;
    StopService;
  end;
  if AddService then
    Run('net.exe', 'start ' + Service);
  ServiceFailed := Run('cmd.exe', '/C sc.exe query ' + Service + ' | find "RUNNING"') <> 0;
  // Задание прежней версии больше не нужно. Её правила служба сняла сама, когда поставила свои.
  DeleteTask(OldTask);
  if ServiceFailed then
    SuppressibleMsgBox('Не удалось запустить службу System Kill Switch. Запустите установщик ещё раз.', mbError, MB_OK, IDOK);
end;

procedure DeinitializeSetup;
var
  I: Integer;
begin
  if (Moved = nil) or Finished then
    exit;
  if TaskPaused then
    Run('schtasks.exe', '/Change /TN "' + OldTask + '" /ENABLE');
  // Установку прервали: прежние файлы на место.
  for I := 0 to Moved.Count - 1 do
    if not FileExists(Moved[I]) then
      RenameFile(Moved[I] + '.old', Moved[I]);
end;

function GetCustomSetupExitCode: Integer;
begin
  Result := 0;
  if ServiceFailed then
    Result := 10;
end;

// ---------- Удаление ----------
// Ни один шаг не запускает файлы программы: удаление работает, даже если они испорчены или пропали.
// Правила живут только вместе со службой: служба остановлена, и Windows сама их убрала.

// Правила версий до 1.0.5 лежат в брандмауэре Windows.
function OldRules(Names: TStrings): Integer;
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

procedure RemoveOldRules;
var
  Names: TStringList;
  I: Integer;
begin
  Names := TStringList.Create;
  try
    if OldRules(Names) > 0 then
      for I := 0 to Names.Count - 1 do
        Run('netsh.exe', 'advfirewall firewall delete rule name="' + Names[I] + '" dir=out');
  finally
    Names.Free;
  end;
end;

procedure CurUninstallStepChanged(CurUninstallStep: TUninstallStep);
begin
  if CurUninstallStep = usUninstall then
  begin
    // Сначала служба: прерванное удаление оставит компьютер с обычным интернетом.
    if ServiceExists then
      Run('sc.exe', 'config ' + Service + ' start= disabled');
    StopService;
    if ServiceExists then
      Run('sc.exe', 'delete ' + Service);
    DeleteTask(OldTask);
    DeleteTask(LegacyTask);
    DeleteTask(CleanupTask);
    // /T: версии до 1.0.5 ставят правила через PowerShell и могли делать это как раз сейчас.
    Run('taskkill.exe', '/F /T /IM systemkillswitch.exe');
    KillWindow;
    RemoveOldRules;
    Sleep(500);
  end;
  if CurUninstallStep = usPostUninstall then
    DelTree(ExpandConstant('{commonappdata}\System Kill Switch'), True, True, True);
end;
