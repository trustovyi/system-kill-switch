# Настоящая защита при разных наборах сетевых адаптеров. Только на отдельном компьютере CI.
# Закрывает адреса для примеров и 1.1.1.1, остальное разрешено: иначе защита отрежет сам компьютер CI.
param([Parameter(Mandatory)][string]$Core)
. $PSScriptRoot/adapters.ps1
$data = "$env:ProgramData\System Kill Switch"
$task = 'System Kill Switch Refresh'
$main = '203.0.113.1'; $loop = '192.0.2.1'; $tun = '198.51.100.1'; $late = '198.18.5.1'; $tap = '198.19.5.1'
function Check([bool]$ok, [string]$what) { if ($ok) { Write-Host "  ok: $what" } else { Show; throw "FAILED: $what" } }
function Step([string]$name) { Write-Host "`n== $name ($(Get-Date -Format HH:mm:ss))" }
function Show { Get-NetAdapter -IncludeHidden | Where-Object { $_.HardwareInterface -or $_.Name -match 'test|Ethernet' } | Format-Table Name, Status, ifIndex, InterfaceType, HardwareInterface, ComponentID, InterfaceDescription -AutoSize | Out-String -Width 200 | Write-Host }
function Closed([string]$ip, [string]$what) { $r = Try-Connect $ip; Check ($r -eq 'blocked') "закрыто: $what ($r)" }
function Opened([string]$ip, [string]$what) { $r = Try-Connect $ip; Check ($r -like 'open*') "проходит: $what ($r)" }
function State { Get-Content "$data\status.json" -Raw -Encoding utf8 | ConvertFrom-Json }
function Wait-For([scriptblock]$cond, [int]$seconds, [string]$what) {
  $end = (Get-Date).AddSeconds($seconds)
  while (-not (& $cond)) { if ((Get-Date) -gt $end) { throw "TIMEOUT: $what" }; Start-Sleep 1 }
  Write-Host "  ok: $what"
}
function Rules { @(Get-NetFirewallRule -Group 'SystemKillSwitch' -ErrorAction SilentlyContinue).Count }
function Turn-On { & $Core on --server $allow | Out-Host; Check ($LASTEXITCODE -eq 0) 'защита включилась'
  # Дальше служба выключена: закрывать должны сами правила, а не их обновление раз в минуту.
  Disable-ScheduledTask -TaskName $task -ErrorAction SilentlyContinue | Out-Null
  $s = State; Check ($s.enabled -and $s.active -and -not $s.reason -and -not @($s.checks | Where-Object { -not $_.ok -and $_.name -notlike 'Включится*' }).Count) 'все проверки правил пройдены' }
# Всё, кроме закрытых адресов.
$allow = @(,@(0L, 0))
foreach ($c in @(0xC0000200L, 24), @(0xC6336400L, 24), @(0xCB007100L, 24), @(0xC6120000L, 15), @(0x01010101L, 32)) {
  $next = @()
  foreach ($p in $allow) {
    $size = 1L -shl (32 - $p[1])
    if ($c[0] -lt $p[0] -or $c[0] -ge $p[0] + $size) { $next += ,$p; continue }
    for ($b = $p[1] + 1; $b -le $c[1]; $b++) { $s = 1L -shl (32 - $b); $n = ($c[0] - $c[0] % $s) -bxor $s; $next += ,@($n, $b) }
  }
  $allow = $next
}
$allow = ($allow | ForEach-Object { $n = $_[0]; (@(24, 16, 8, 0 | ForEach-Object { ($n -shr $_) -band 255 }) -join '.') + "/$($_[1])" }) -join ','

Step 'Адаптеры: рабочий, VPN Wintun, старый VPN TAP, выключенный, без TCP/IP'
New-Loopback 'test-loop'; New-Loopback 'test-bare'; New-Wintun 'test-tun'; New-Tap 'test-tap'
Set-Path 'test-loop' '10.77.0.2' '192.0.2.0/24'; Set-Path 'test-tun' '10.78.0.2' '198.51.100.0/24'; Set-Path 'test-tap' '10.79.0.2' '198.19.0.0/16'
foreach ($c in 'ms_tcpip', 'ms_tcpip6') { Set-NetAdapterBinding -Name 'test-bare' -ComponentID $c -Enabled $false }
foreach ($p in $main, $loop, $tun, $tap) { Opened $p "до защиты $p" }
Disable-NetAdapter 'test-loop' -Confirm:$false; Start-Sleep 2; Show

Step 'Открытые соединения, которые были до защиты'
$tcp = [Net.Sockets.TcpClient]::new('1.1.1.1', 80); $st = $tcp.GetStream(); $st.ReadTimeout = 4000
$udp = [Net.Sockets.UdpClient]::new('1.1.1.1', 53); $udp.Client.ReceiveTimeout = 4000
$q = [byte[]](0x12, 0x34, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 7) + [Text.Encoding]::ASCII.GetBytes('example') + [byte[]](3) + [Text.Encoding]::ASCII.GetBytes('com') + [byte[]](0, 0, 1, 0, 1)
function Tcp-Alive { $b = [Text.Encoding]::ASCII.GetBytes("GET / HTTP/1.1`r`nHost: one.one.one.one`r`nConnection: keep-alive`r`n`r`n"); try { $st.Write($b, 0, $b.Length); $st.Read([byte[]]::new(65536), 0, 65536) -gt 0 } catch { $false } }
function Udp-Alive { $ep = [Net.IPEndPoint]::new([Net.IPAddress]::Any, 0); try { [void]$udp.Send($q, $q.Length); $udp.Receive([ref]$ep).Length -gt 0 } catch { $false } }
Check ((Tcp-Alive) -and (Udp-Alive)) 'TCP и UDP отвечают'
Turn-On
Check (-not (Tcp-Alive)) 'старое TCP оборвано'
Check (-not (Udp-Alive)) 'старое UDP (так работает QUIC) оборвано'

Step 'Защита с выключенным адаптером и адаптером без TCP/IP'
Closed $main 'основная сеть'; Opened $tun 'VPN Wintun'; Opened $tap 'VPN TAP'
Step 'Адаптер включили после защиты'
Enable-NetAdapter 'test-loop'; Start-Sleep 2; Set-Path 'test-loop' '10.77.0.2' '192.0.2.0/24'; Closed $loop 'включённый позже адаптер'
Step 'Адаптеру вернули TCP/IP после защиты'
foreach ($c in 'ms_tcpip', 'ms_tcpip6') { Set-NetAdapterBinding -Name 'test-bare' -ComponentID $c -Enabled $true }
Start-Sleep 2; Set-Path 'test-bare' '10.80.0.2' '198.18.0.0/16'; Closed $late 'адаптер, который получил TCP/IP позже'
Step 'Новый адаптер появился после защиты'
Remove-NetRoute -InterfaceAlias 'test-loop' -DestinationPrefix '192.0.2.0/24' -Confirm:$false
New-Loopback 'test-new'; Set-Path 'test-new' '10.81.0.2' '192.0.2.0/24'; Closed $loop 'новый адаптер'
Step 'Старый VPN получил другой адрес'
Remove-NetIPAddress -InterfaceAlias 'test-tap' -AddressFamily IPv4 -Confirm:$false; Set-Path 'test-tap' '10.79.0.9' '198.19.0.0/16'
Closed $tap 'до обновления правил закрыт и он'
New-NetRoute -InterfaceAlias 'test-tap' -DestinationPrefix '0.0.0.0/0' -NextHop '0.0.0.0' -RouteMetric 9000 -PolicyStore ActiveStore | Out-Null
& $Core status | Out-Null; Check ((State).closed_vpn -eq 'test-tap') 'окно назовёт закрытый VPN'
Remove-Item "$data\refresh.try" -ErrorAction SilentlyContinue; & $Core scheduled | Out-Host
Check (-not (State).closed_vpn) 'закрытых VPN нет'; Opened $tap 'служба увидела новый адрес'; Closed $loop 'остальное закрыто'

Step 'Правила пропали: служба возвращает их сама'
Enable-ScheduledTask -TaskName $task -ErrorAction SilentlyContinue | Out-Null
Get-NetFirewallRule -Group 'SystemKillSwitch' | Remove-NetFirewallRule
Remove-Item "$data\refresh.try" -ErrorAction SilentlyContinue; & $Core scheduled | Out-Host
Check ((Rules) -gt 0) 'правила вернулись'; Closed $main 'основная сеть'

Step 'Выключает человек'
& $Core off | Out-Host; Check ($LASTEXITCODE -eq 0 -and (Rules) -eq 0) 'правил нет'; Opened $main 'основная сеть'
Get-Content "$data\events.log" -Encoding utf8 | Out-Host

Step 'Брандмауэр выключен: отказ с причиной'
Set-NetFirewallProfile -Profile Public -Enabled False
try { & $Core on --server $allow 2>&1 | Out-Host; $code = $LASTEXITCODE } finally { Set-NetFirewallProfile -Profile Public -Enabled True }
$s = State; Check ($code -ne 0 -and -not $s.active -and -not $s.enabled -and $s.reason -eq 'firewall_off') "код $code, причина $($s.reason)"
Turn-On; Closed $main 'после включения брандмауэра'
& $Core off | Out-Host
Write-Host "`nВсе сценарии прошли."
