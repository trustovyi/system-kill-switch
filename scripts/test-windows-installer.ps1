# Настоящая установка, обновление и удаление на отдельном компьютере CI. На своём компьютере не запускать.
param([Parameter(Mandatory)][string]$Setup, [Parameter(Mandatory)][string]$Version, [Parameter(Mandatory)][string]$NextSetup,
      [Parameter(Mandatory)][string]$NextVersion, [Parameter(Mandatory)][string]$OldZip, [Parameter(Mandatory)][string]$OldVersion)
. $PSScriptRoot/windows-common.ps1
$user = "$env:AppData\system-kill-switch"
New-Item -ItemType Directory -Force $user | Out-Null; Set-Content "$user\probe.txt" 'user settings'

Step '1. Чистая установка'
Install $Setup; Check-Installed $Version
$ws = New-Object -ComObject WScript.Shell
foreach ($l in $startLnk, $deskLnk) { Check ((Test-Path $l) -and $ws.CreateShortcut($l).TargetPath -eq $window) "ярлык $(Split-Path (Split-Path $l) -Leaf)" }
Check (Test-Path $backLnk) 'ярлык «Вернуть интернет»'
Check (-not (Blocked)) 'сама установка защиту не включает'
Turn-On; Turn-Off; Turn-On
Check ((OldRules) -eq 0) 'в брандмауэре Windows правил программы нет'

Step '2. Обновление при включённой защите и открытом окне'
Add-Graphics; Start-Process $window; Start-Sleep 6; Shot 'window-on'; $old = (Get-Process 'systemkillswitch-app').Id
$created = (Get-Item "HKLM:\SYSTEM\CurrentControlSet\Services\$service").GetValue('ImagePath')
$w = Start-Watch
Update $NextSetup $NextVersion
Stop-Watch $w
Check-Installed $NextVersion
Check ((Get-Item "HKLM:\SYSTEM\CurrentControlSet\Services\$service").GetValue('ImagePath') -eq $created) 'служба осталась та же'
if ($canShow) { Wait-For { $p = Get-Process 'systemkillswitch-app' -ErrorAction SilentlyContinue; $p -and $p.Id -notcontains $old } 40 'окно само открылось заново'; Start-Sleep 5; Shot 'window-updated' }
Step '2б. Старый установщик не откатывает новую версию'
Install $Setup; Check ((& $core --version) -eq $NextVersion) 'версия прежняя'; Check (Blocked) 'защита работает'

Step '3. Процесс службы убит: защита возвращается сама'
Stop-Process -Name systemkillswitch -Force; Wait-For { (Running) -and (Blocked) } 15 'защита вернулась'

Step '4. Антивирус убил и удалил программу при включённой защите'
Check (Blocked) 'защита включена'
$end = (Get-Date).AddSeconds(20)
while (Test-Path $core) { Stop-Process -Name systemkillswitch -Force -ErrorAction SilentlyContinue; Remove-Item $core -Force -ErrorAction SilentlyContinue; if ((Get-Date) -gt $end) { throw 'файл не удалился' } }
$t = Get-Date; Wait-For { -not (Blocked) } 10 'интернет вернулся сам'; Write-Host "  за $([int]((Get-Date) - $t).TotalMilliseconds) мс, нашего файла нет"
Start-Sleep 40; Check (-not (Blocked) -and (Online) -and -not (Test-Path $core)) 'через 40 секунд интернет открыт'; Shot 'window-removed'
Install $Setup; Check-Installed $Version
Wait-For { Blocked } 10 'после повторной установки защита вернулась с прежними настройками'

Step '5. Файл «Вернуть интернет»'
$back = "$app\internet-back.cmd"
& cmd.exe /c "`"$back`" /quiet" | Out-Host
Check ($LASTEXITCODE -eq 0 -and -not (Blocked) -and (Online) -and -not (Running)) 'интернет вернулся'
Start-Service $service; Start-Sleep 3 # так Windows запустит службу после перезагрузки
Check ((Running) -and -not (Blocked) -and -not (Get-Content "$data\config.json" -Raw | ConvertFrom-Json).enabled) 'после запуска службы защита остаётся выключенной'
Turn-On
net.exe stop $service | Out-Host; Check (-not (Blocked)) 'команда net stop SystemKillSwitch тоже возвращает интернет'
Turn-On

Step '6. Удаление при включённой защите и открытом окне'
Start-Process $window -ErrorAction SilentlyContinue; Start-Sleep 2
Uninstall; Check-Gone
Check ((Get-Content "$user\probe.txt") -eq 'user settings') 'личные настройки не тронуты'

Step "7. Установка поверх $OldVersion из архива"
# У машин Azure есть вторая сторона сетевой карты без TCP/IP. Старая версия на ней не включалась.
Get-NetAdapter -Physical | Where-Object { -not (Get-NetIPInterface -InterfaceIndex $_.ifIndex -ErrorAction SilentlyContinue) } | ForEach-Object { pnputil.exe /remove-device $_.PnPDeviceID | Out-Host }
Start-Sleep 3
$dl = "$env:USERPROFILE\Downloads\sks-old"; Expand-Archive $OldZip $dl
Turn-On "$dl\System Kill Switch\systemkillswitch.exe"
Check ((OldRules) -gt 0 -and (OldTasks) -eq 1) "$OldVersion работает: правил $(OldRules)"
$before = Get-Content "$data\config.json" -Raw | ConvertFrom-Json
$w = Start-Watch
Install $Setup; Check-Installed $Version
Stop-Watch $w
Check ((OldRules) -eq 0) 'правила старой версии сняты'
$after = Get-Content "$data\config.json" -Raw | ConvertFrom-Json
Check ($after.enabled -and ($after.servers -join ',') -eq ($before.servers -join ',') -and $after.allow_lan -eq $before.allow_lan) 'настройки и включённая защита сохранились'
Wait-For { $s = State; $s.active -and -not @($s.checks | Where-Object { -not $_.ok }).Count } 60 'все проверки правил пройдены'

Step '8. Прерванное удаление'
$p = Start-Setup (Uninstaller) 'uninstall-broken'
Wait-For { -not (Running) } 60 'служба остановлена'
Get-Process -Name 'unins*', '_unins*', '_iu*' -ErrorAction SilentlyContinue | Stop-Process -Force
Start-Sleep 5; Check (-not (Blocked) -and (Online)) 'удаление прервано, интернет работает'
Install $Setup; Check-Installed $Version

Step '9. Удаление испорченной программы'
Turn-On
Stop-Service $service; Set-Content $core 'broken'; Remove-Item $window -Force -ErrorAction SilentlyContinue
Uninstall; Check-Gone

Step "10. «Вернуть интернет» после $OldVersion без её удаления"
Turn-On "$dl\System Kill Switch\systemkillswitch.exe"
& cmd.exe /c "`"$PSScriptRoot\..\installer\internet-back.cmd`" /quiet" | Out-Host
Check ($LASTEXITCODE -eq 0 -and (OldRules) -eq 0 -and (OldTasks) -eq 0 -and -not (Blocked)) 'правила и задание старой версии сняты'
Write-Host "`nВсе сценарии прошли."
