# Приёмка с включённым Защитником на чистом компьютере CI: файл с пометкой «из интернета», весь путь человека.
param([Parameter(Mandatory)][string]$Setup, [Parameter(Mandatory)][string]$Version, [Parameter(Mandatory)][string]$NextSetup, [Parameter(Mandatory)][string]$NextVersion)
. $PSScriptRoot/windows-common.ps1
function Defender { for ($i = 0; ; $i++) { try { return Get-MpComputerStatus } catch { if ($i -gt 30) { throw }; Start-Sleep 2 } } }
function Again([scriptblock]$do) { for ($i = 0; ; $i++) { try { return & $do } catch { if ($i -gt 20) { throw }; Start-Sleep 3 } } }
function Found { @(Get-MpThreatDetection -ErrorAction SilentlyContinue) + @(Get-WinEvent -FilterHashtable @{ LogName = 'Microsoft-Windows-Windows Defender/Operational'; Id = 1006, 1007, 1015, 1116, 1117; StartTime = $script:since } -ErrorAction SilentlyContinue) }
function Clean([string]$after) {
  Start-Sleep 5
  $f = Found
  if ($f.Count) { $f | Format-List * | Out-String -Width 200 | Write-Host; Write-Host "RESULT DETECTED after $after"; throw "Защитник сработал: $after" }
  Check ((Test-Path $core) -and (Test-Path $window) -and (Get-Service $service)) "без срабатываний: $after"
}
Step "Включаю Защитник: $((Get-CimInstance Win32_OperatingSystem).Caption)"
Set-Service WinDefend -StartupType Automatic -ErrorAction SilentlyContinue; Start-Service WinDefend -ErrorAction SilentlyContinue
$pref = Again { Get-MpPreference }
foreach ($p in $pref.ExclusionPath) { if ($p) { Remove-MpPreference -ExclusionPath $p } }
Again { Set-MpPreference -DisableRealtimeMonitoring $false -DisableIOAVProtection $false -DisableBehaviorMonitoring $false -DisableBlockAtFirstSeen $false -DisableScriptScanning $false -MAPSReporting Advanced -SubmitSamplesConsent SendAllSamples -ErrorAction Stop }
# Машины GitHub с Windows 11 зависают и без нашей программы: Защитник принимает за вирус их собственный provjobd.exe.
# Исключён только этот файл самой машины. Для System Kill Switch исключений нет, ниже это проверяется.
Again { Add-MpPreference -ExclusionPath "$env:TEMP\provjobd*", "$env:LOCALAPPDATA\Temp\provjobd*" -ErrorAction Stop }
$ex = Get-MpPreference; $all = @($ex.ExclusionPath) + @($ex.ExclusionProcess) + @($ex.ExclusionExtension) | Where-Object { $_ }
Write-Host "  исключения Защитника: $($all -join '; ')"
if ($all | Where-Object { $_ -notmatch 'provjobd' }) { throw 'лишние исключения Защитника' }
try { Update-MpSignature -ErrorAction Stop } catch { Write-Host "  сигнатуры: $_" }
Wait-For { $d = Defender; $d.RealTimeProtectionEnabled -and $d.BehaviorMonitorEnabled -and $d.IoavProtectionEnabled } 120 'защита в реальном времени и слежение за поведением включены'
$d = Defender; Write-Host "  движок $($d.AMEngineVersion), сигнатуры $($d.AntivirusSignatureVersion)"
# Проверка самого Защитника: безвредный тестовый файл он обязан убрать.
$script:since = Get-Date
$eicar = "$env:TEMP\eicar.com"
try { [IO.File]::WriteAllText($eicar, 'X5O!P%@AP[4\PZX54(P^)7CC)7}$' + 'EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*') } catch { }
Wait-For { try { [void][IO.File]::ReadAllText($eicar) } catch { }; (Found).Count -gt 0 } 90 'тестовый файл Защитник заметил'
Remove-MpThreat -ErrorAction SilentlyContinue; Start-Sleep 5
$known = @(Get-MpThreatDetection -ErrorAction SilentlyContinue).DetectionID
function Found { @(Get-MpThreatDetection -ErrorAction SilentlyContinue | Where-Object { $_.DetectionID -notin $known -and $_.ThreatID -ne 2147519003 -and "$($_.Resources) $($_.ProcessName)" -notmatch $own }) + @(Get-WinEvent -FilterHashtable @{ LogName = 'Microsoft-Windows-Windows Defender/Operational'; Id = 1006, 1007, 1015, 1116, 1117; StartTime = $script:since } -ErrorAction SilentlyContinue | Where-Object Message -notmatch "EICAR|$own") }

# Служебная программа самой машины GitHub лежит во временной папке ещё до установки. Считаем всё, кроме неё.
$own = 'provjobd\.exe'
Write-Host "  служебные файлы машины до установки: $(@(Get-ChildItem $env:TEMP -Filter 'provjobd*' -ErrorAction SilentlyContinue).Name -join ', ')"

$dl = New-Item -ItemType Directory -Force "$env:USERPROFILE\Downloads"
$file = "$dl\System-Kill-Switch-Setup.exe"; Copy-Item $Setup $file
Set-Content -Path $file -Stream Zone.Identifier -Value "[ZoneTransfer]`r`nZoneId=3`r`nHostUrl=https://github.com/"
$scan = Start-MpScan -ScanType CustomScan -ScanPath $file -AsJob; Wait-Job $scan -Timeout 90 | Out-Null

Step 'Установка'; Install $file; Check-Installed $Version; Clean 'установка'
Step 'Включить'; Turn-On; Start-Process $window; Clean 'включение'
Step 'Выключить'; Turn-Off; Clean 'выключение'
Step 'Включить снова и обновить'; Turn-On; $w = Start-Watch; Update $NextSetup $NextVersion; Stop-Watch $w; Check-Installed $NextVersion; Clean 'обновление'
Step 'Служба запускается заново, как после перезагрузки'
Restart-Service $service; Wait-For { Blocked } 15 'защита вернулась'; Clean 'перезапуск службы'
Step 'Вернуть интернет'; & cmd.exe /c "`"$app\internet-back.cmd`" /quiet" | Out-Host; Check (-not (Blocked)) 'интернет вернулся'; Clean 'возврат интернета'
Step 'Включить и подождать'; Turn-On; Start-Sleep 60; Clean 'минута работы'
Uninstall; Check-Gone
$f = Found; if ($f.Count) { $f | Format-List * | Out-String | Write-Host; Write-Host 'RESULT DETECTED after uninstall'; throw 'Защитник сработал после удаления' }
$n = @(Get-MpThreatDetection -ErrorAction SilentlyContinue | Where-Object { "$($_.Resources)" -match $own }).Count; if ($n) { Write-Host "RESULT NOTE: срабатываний на служебную программу машины GitHub: $n" }
Write-Host "RESULT CLEAN $((Get-CimInstance Win32_OperatingSystem).Caption)"
