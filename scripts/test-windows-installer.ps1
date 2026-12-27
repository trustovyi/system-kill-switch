# Настоящая установка, обновление и удаление на отдельном компьютере CI. На своём компьютере не запускать:
# сценарий ставит и удаляет программу и меняет брандмауэр. Закрывает только 192.0.2.0/24 (адреса для примеров).
param([Parameter(Mandatory)][string]$Setup, [Parameter(Mandatory)][string]$OldZip, [Parameter(Mandatory)][string]$OldVersion,
      [Parameter(Mandatory)][string]$NewVersion, [Parameter(Mandatory)][string]$NextZip, [Parameter(Mandatory)][string]$NextVersion,
      [Parameter(Mandatory)][ValidateSet('x64', 'arm64')][string]$Arch)
$ErrorActionPreference = 'Stop'
if ($env:GITHUB_ACTIONS -ne 'true') { throw 'CI only' }
$app = "$env:ProgramFiles\System Kill Switch"
$core = "$app\systemkillswitch.exe"
$data = "$env:ProgramData\System Kill Switch"
$user = "$env:AppData\system-kill-switch"
$entry = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\SystemKillSwitch_is1'
$rulesKey = 'HKLM:\SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\FirewallRules'
$task = 'System Kill Switch Refresh'
$cleanup = 'System Kill Switch Cleanup'
$startLnk = "$env:ProgramData\Microsoft\Windows\Start Menu\Programs\System Kill Switch.lnk"
$deskLnk = "$env:PUBLIC\Desktop\System Kill Switch.lnk"
$logs = New-Item -ItemType Directory -Force (Join-Path $PWD 'installer-logs')
$script:run = 0

function Check([bool]$ok, [string]$what) { if ($ok) { Write-Host "  ok: $what" } else { throw "FAILED: $what" } }
function Step([string]$name) { Write-Host "`n== $name ($(Get-Date -Format HH:mm:ss))" }
function Wait-For([scriptblock]$cond, [int]$seconds, [string]$what) {
  $end = (Get-Date).AddSeconds($seconds)
  while (-not (& $cond)) { if ((Get-Date) -gt $end) { throw "TIMEOUT: $what" }; Start-Sleep -Milliseconds 500 }
  Write-Host "  ok: $what"
}
function Rules { @(Get-NetFirewallRule -Group 'SystemKillSwitch', 'VPNLock' -ErrorAction SilentlyContinue).Count }
function HasTask([string]$name) { $null -ne (Get-ScheduledTask -TaskName $name -ErrorAction SilentlyContinue) }
# Заблокированное брандмауэром соединение отклоняется сразу с AccessDenied, без правил оно просто не отвечает.
function Blocked {
  $s = [Net.Sockets.Socket]::new('InterNetwork', 'Stream', 'Tcp')
  try { $s.Blocking = $false; try { $s.Connect('192.0.2.1', 443) } catch [Net.Sockets.SocketException] { if ($_.Exception.SocketErrorCode -eq 'AccessDenied') { return $true } }
    $e = [Collections.ArrayList]@($s); [Net.Sockets.Socket]::Select($null, $null, $e, 2000000)
    return ($e.Count -gt 0) -and ([int]$s.GetSocketOption('Socket', 'Error') -eq 10013)
  } finally { $s.Dispose() }
}
function Online { (Invoke-WebRequest -UseBasicParsing -TimeoutSec 20 'https://github.com/robots.txt').StatusCode -eq 200 }
function Install([string[]]$extra = @()) {
  $script:run++
  $p = Start-Process $Setup -Wait -PassThru -ArgumentList (@('/VERYSILENT', '/SUPPRESSMSGBOXES', '/NORESTART', "/LOG=`"$logs\setup-$script:run.log`"") + $extra)
  Check ($p.ExitCode -eq 0) "тихая установка, код $($p.ExitCode)"
}
function Uninstaller { ((Get-ItemProperty $entry).UninstallString -split '"')[1] }
function Uninstall {
  $script:run++
  Start-Process (Uninstaller) -Wait -ArgumentList '/VERYSILENT', '/SUPPRESSMSGBOXES', '/NORESTART', "/LOG=`"$logs\uninstall-$script:run.log`""
  Wait-For { -not (Test-Path $entry) -and -not (Get-Process -Name '_unins*', '_iu*' -ErrorAction SilentlyContinue) } 90 'запись в «Приложениях» исчезла'
}
function Check-Service([string]$version) {
  $t = Get-ScheduledTask -TaskName $task
  Check ($t.State -ne 'Disabled' -and $t.Principal.UserId -match 'SYSTEM|S-1-5-18') 'служба включена, работает от SYSTEM'
  Check ($t.Actions[0].Execute.Trim('"') -eq $core -and $t.Actions[0].Arguments -eq 'scheduled') 'служба запускает файл из Program Files'
  Check (-not $t.Settings.DisallowStartIfOnBatteries -and -not $t.Settings.StopIfGoingOnBatteries) 'служба работает и от батареи'
  $since = [DateTimeOffset]::UtcNow.ToUnixTimeSeconds()
  Wait-For { try { $s = Get-Content "$data\status.json" -Raw | ConvertFrom-Json; $s.version -eq $version -and $s.checked_at -ge $since } catch { $false } } 100 "служба сама запустилась и записала состояние, версия $version"
  Wait-For { (Get-ScheduledTaskInfo -TaskName $task).LastTaskResult -eq 0 } 60 'служба завершилась без ошибки'
}
function Check-Installed([string]$version) {
  Check ((& $core --version) -eq $version) "установлена версия $version"
  $pe = [IO.File]::ReadAllBytes($core); $m = [BitConverter]::ToUInt16($pe, [BitConverter]::ToInt32($pe, 0x3C) + 4)
  Check ($m -eq $(if ($Arch -eq 'arm64') { 0xAA64 } else { 0x8664 })) "файлы для $Arch"
  Check (Test-Path "$app\systemkillswitch-app.exe") 'окно на месте'
  Check ((Get-ItemProperty $entry).DisplayVersion -eq $version) "в «Приложениях» версия $version"
  $ws = New-Object -ComObject WScript.Shell
  foreach ($l in $startLnk, $deskLnk) { Check ((Test-Path $l) -and $ws.CreateShortcut($l).TargetPath -eq "$app\systemkillswitch-app.exe") "ярлык $(Split-Path (Split-Path $l) -Leaf)" }
  Check (@(Get-ScheduledTask | Where-Object TaskName -match 'System Kill Switch|VPNLock').Count -eq 1) 'служба одна'
}
function Check-Gone {
  Check ((Rules) -eq 0) 'правил брандмауэра не осталось'
  Check (@((Get-Item $rulesKey).GetValueNames() | Where-Object { (Get-ItemPropertyValue $rulesKey $_) -match 'EmbedCtxt=(SystemKillSwitch|VPNLock)\|' }).Count -eq 0) 'в реестре брандмауэра правил нет'
  Check (-not (HasTask $task)) 'службы нет'
  Check (-not (HasTask $cleanup)) 'страховочного задания нет'
  Check (-not (Get-Process -Name 'systemkillswitch*' -ErrorAction SilentlyContinue)) 'процессов нет'
  foreach ($p in $app, $data, $startLnk, $deskLnk) { Check (-not (Test-Path $p)) "удалено: $p" }
  Check (-not (Blocked)) 'адрес, закрытый защитой, больше не блокируется'
  Check (Online) 'интернет работает'
}
function Turn-On([string]$exe) {
  & $exe on --server $allow | Out-Host
  Check ($LASTEXITCODE -eq 0) 'защита включена настоящими правилами'
  Check ((Rules) -gt 0 -and (Blocked)) "правил $(Rules), закрытый адрес блокируется"
  Check (Online) 'разрешённые адреса открываются'
}
# Следит, что в реестре брандмауэра ни на миг не стало ноль наших правил.
function Start-Watch {
  $stop = Join-Path $logs 'stop'; Remove-Item $stop -ErrorAction SilentlyContinue
  $job = Start-Job -ArgumentList $rulesKey, $stop {
    param($key, $stop) $min = 999; $n = 0
    while (-not (Test-Path $stop)) {
      $k = Get-Item $key; $c = 0
      foreach ($v in $k.GetValueNames()) { if ("$($k.GetValue($v))".Contains('|EmbedCtxt=SystemKillSwitch|')) { $c++ } }
      if ($c -lt $min) { $min = $c }; $n++; Start-Sleep -Milliseconds 20
    }
    "$min $n"
  }
  while ($job.State -eq 'NotStarted') { Start-Sleep -Milliseconds 100 }
  Start-Sleep 2
  $job
}
function Stop-Watch($job) {
  New-Item (Join-Path $logs 'stop') -Force | Out-Null
  $min, $n = (Receive-Job $job -Wait -AutoRemoveJob) -split ' '
  Check ([int]$n -gt 10 -and [int]$min -gt 0) "защита не прерывалась: замеров $n, меньше $min правил не было"
}

# Всё, кроме 192.0.2.0/24: иначе защита отрежет сам компьютер CI.
$target = 0xC0000200L; $list = @()
for ($bits = 1; $bits -le 24; $bits++) { $size = 1L -shl (32 - $bits); $net = ($target -bxor $size); $net -= $net % $size
  $list += (@(24, 16, 8, 0 | ForEach-Object { ($net -shr $_) -band 255 }) -join '.') + "/$bits" }
$allow = $list -join ','
New-Item -ItemType Directory -Force $user | Out-Null
Set-Content "$user\probe.txt" 'user settings'

Step '1. Чистая установка'
Install
Check-Installed $NewVersion
Check-Service $NewVersion
Check ((Rules) -eq 0) 'сама установка защиту не включает'
Turn-On $core

Step '2. Обновление установленной версии при включённой защите'
$w = Start-Watch
$env:SKS_INSTALLED_UPDATE = $NextZip; $env:SKS_NEXT_VERSION = $NextVersion; $env:CGO_ENABLED = '0'
go test -v -count=1 -run '^TestInstalledUpdate$' . | Out-Host
Check ($LASTEXITCODE -eq 0) 'обновление прошло'
Check-Installed $NextVersion
Check-Service $NextVersion
Stop-Watch $w
Step '2б. Старый установщик не откатывает обновлённую версию'
Install
Check-Installed $NextVersion

Step '3. Удаление при включённой защите и открытом окне'
Start-Process "$app\systemkillswitch-app.exe"; Start-Sleep 2
Uninstall
Check-Gone
Check ((Get-Content "$user\probe.txt") -eq 'user settings') 'личные настройки не тронуты'

Step "4. Установка поверх $OldVersion из архива"
# У машин Azure есть вторая сторона сетевой карты без TCP/IP. Старая версия на ней не включалась, новой она не мешает.
Get-NetAdapter -Physical | Where-Object { -not (Get-NetIPInterface -InterfaceIndex $_.ifIndex -ErrorAction SilentlyContinue) } | ForEach-Object { Write-Host "убираю $($_.Name)"; pnputil.exe /remove-device $_.PnPDeviceID | Out-Host }
Start-Sleep 3
$dl = "$env:USERPROFILE\Downloads\sks-old"; Expand-Archive $OldZip $dl
Turn-On "$dl\System Kill Switch\systemkillswitch.exe"
Check ((& $core --version) -eq $OldVersion) "$OldVersion перенеслась в Program Files сама"
Copy-Item $core "$data\systemkillswitch.exe" # так служба лежала у самых старых копий
Start-Process "$app\systemkillswitch-app.exe"; Start-Sleep 2
$before = Get-Content "$data\config.json" -Raw | ConvertFrom-Json
$w = Start-Watch
Install
Check-Installed $NewVersion
Check-Service $NewVersion
Stop-Watch $w
$after = Get-Content "$data\config.json" -Raw | ConvertFrom-Json
Check ($after.enabled -and ($after.servers -join ',') -eq ($before.servers -join ',') -and $after.allow_lan -eq $before.allow_lan) 'настройки и включённая защита сохранились'
Check (-not (Test-Path "$data\systemkillswitch.exe")) 'старой копии службы нет'
Remove-Item "$data\refresh.try" -ErrorAction SilentlyContinue # не ждать пять минут после прошлой попытки
Wait-For { @((Get-Item $rulesKey).GetValueNames() | Where-Object { (Get-ItemPropertyValue $rulesKey $_) -match '\|IFType=Wireless\|.*EmbedCtxt=SystemKillSwitch\|' }).Count -gt 0 } 150 'служба заменила старые правила по именам адаптеров на новые'
Wait-For { $s = Get-Content "$data\status.json" -Raw | ConvertFrom-Json; $s.active -and -not @($s.checks | Where-Object { -not $_.ok }).Count } 100 'все проверки правил пройдены'
Check (Blocked) 'защита работает'
Check ((Get-Content "$user\probe.txt") -eq 'user settings') 'ключ и личные настройки не тронуты'

Step '5. Удаление испорченной программы'
Get-Process -Name 'systemkillswitch*' -ErrorAction SilentlyContinue | Stop-Process -Force; Start-Sleep 1
Disable-ScheduledTask -TaskName $task | Out-Null
Set-Content $core 'broken'; Remove-Item "$app\systemkillswitch-app.exe" -Force
Check ((Rules) -gt 0) 'правила ещё стоят'
Uninstall
Check-Gone

Step '6. Прерванное удаление'
Install
Turn-On $core
Start-Process (Uninstaller) -ArgumentList '/VERYSILENT', '/SUPPRESSMSGBOXES', '/NORESTART'
$end = (Get-Date).AddSeconds(60)
while (-not (Test-Path "$env:SystemRoot\System32\Tasks\$cleanup")) { if ((Get-Date) -gt $end) { throw 'TIMEOUT: страховочное задание' } }
Get-Process -Name 'unins*', '_unins*', '_iu*' -ErrorAction SilentlyContinue | Stop-Process -Force
Check (Test-Path $entry) 'удаление прервано на середине'
Write-Host "  правил сразу после прерывания: $(Rules)"
Wait-For { (Rules) -eq 0 -and -not (HasTask $cleanup) } 150 'Windows сама сняла правила и убрала страховочное задание'
Check (-not (HasTask $task)) 'служба не вернёт правила'
Check (-not (Blocked)) 'интернет не закрыт'
Install
Check-Installed $NewVersion
Check ((Rules) -eq 0) 'после повторной установки защита не включается сама'
Turn-On $core
Uninstall
Check-Gone
Write-Host "`nВсе сценарии прошли."
