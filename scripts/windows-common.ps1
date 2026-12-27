# Общее для проверок установщика на отдельном компьютере CI. Закрывается только 192.0.2.0/24 (адреса для примеров).
$ErrorActionPreference = 'Stop'
if ($env:GITHUB_ACTIONS -ne 'true') { throw 'CI only' }
$app = "$env:ProgramFiles\System Kill Switch"; $core = "$app\systemkillswitch.exe"; $window = "$app\systemkillswitch-app.exe"
$data = "$env:ProgramData\System Kill Switch"; $service = 'SystemKillSwitch'
$entry = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\SystemKillSwitch_is1'
$rulesKey = 'HKLM:\SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\FirewallRules'
$startLnk = "$env:ProgramData\Microsoft\Windows\Start Menu\Programs\System Kill Switch.lnk"
$backLnk = "$env:ProgramData\Microsoft\Windows\Start Menu\Programs\Вернуть интернет (System Kill Switch).lnk"
$deskLnk = "$env:PUBLIC\Desktop\System Kill Switch.lnk"
$logs = New-Item -ItemType Directory -Force (Join-Path $PWD 'installer-logs')
$script:run = 0

function Check([bool]$ok, [string]$what) { if ($ok) { Write-Host "  ok: $what" } else { throw "FAILED: $what" } }
function Step([string]$name) { Write-Host "`n== $name ($(Get-Date -Format HH:mm:ss))" }
function Wait-For([scriptblock]$cond, [int]$seconds, [string]$what) {
  $end = (Get-Date).AddSeconds($seconds)
  while (-not (& $cond)) { if ((Get-Date) -gt $end) { throw "TIMEOUT: $what" }; Start-Sleep -Milliseconds 300 }
  Write-Host "  ok: $what"
}
# Закрытое соединение Windows отклоняет сразу с AccessDenied, открытое просто не отвечает.
function Blocked([int]$wait = 1000) {
  $s = [Net.Sockets.Socket]::new('InterNetwork', 'Stream', 'Tcp')
  try { $s.Blocking = $false; try { $s.Connect('192.0.2.1', 443) } catch [Net.Sockets.SocketException] { if ($_.Exception.SocketErrorCode -eq 'AccessDenied') { return $true } }
    $e = [Collections.ArrayList]@($s); [Net.Sockets.Socket]::Select($null, $null, $e, $wait * 1000)
    return ($e.Count -gt 0) -and ([int]$s.GetSocketOption('Socket', 'Error') -eq 10013)
  } finally { $s.Dispose() }
}
function Online { (Invoke-WebRequest -UseBasicParsing -TimeoutSec 20 'https://github.com/robots.txt').StatusCode -eq 200 }
function State { Get-Content "$data\status.json" -Raw -Encoding utf8 | ConvertFrom-Json }
function Running { (Get-Service $service -ErrorAction SilentlyContinue).Status -eq 'Running' }
function OldRules { @((Get-Item $rulesKey).GetValueNames() | Where-Object { (Get-ItemPropertyValue $rulesKey $_) -match 'EmbedCtxt=(SystemKillSwitch|VPNLock)\|' }).Count }
function OldTasks { @(Get-ScheduledTask | Where-Object TaskName -match 'System Kill Switch|VPNLock').Count }
# UseShellExecute=false: иначе пометка «из интернета» открывает окно, которое некому нажать.
function Start-Setup([string]$file, [string]$log, [string]$more = '') {
  $i = [Diagnostics.ProcessStartInfo]::new($file, "/VERYSILENT /SUPPRESSMSGBOXES /NORESTART /LOG=`"$logs\$log.log`" $more"); $i.UseShellExecute = $false
  [Diagnostics.Process]::Start($i)
}
function Install([string]$file) {
  $script:run++
  $p = Start-Setup $file "setup-$script:run"
  if (-not $p.WaitForExit(120000)) { throw 'TIMEOUT: установщик' }
  Check ($p.ExitCode -eq 0) "тихая установка, код $($p.ExitCode)"
}
function Uninstaller { ((Get-ItemProperty $entry).UninstallString -split '"')[1] }
function Uninstall {
  $script:run++
  Start-Setup (Uninstaller) "uninstall-$script:run" | Out-Null
  Wait-For { -not (Test-Path $entry) -and -not (Get-Process -Name '_unins*', '_iu*' -ErrorAction SilentlyContinue) } 90 'запись в «Приложениях» исчезла'
}
function Check-Installed([string]$version) {
  Check ((& $core --version) -eq $version) "установлена версия $version"
  Check (Test-Path $window) 'окно на месте'
  Check ((Get-ItemProperty $entry).DisplayVersion -eq $version) "в «Приложениях» версия $version"
  $c = Get-CimInstance Win32_Service -Filter "Name='$service'"
  Check ($c.State -eq 'Running' -and $c.StartMode -eq 'Auto' -and $c.StartName -eq 'LocalSystem') 'служба работает и запускается вместе с Windows'
  Check ($c.PathName -eq "`"$core`" service") 'служба запускает файл из Program Files'
  Wait-For { try { (State).version -eq $version } catch { $false } } 30 'служба записала состояние'
  Check ((OldTasks) -eq 0) 'заданий в планировщике нет'
}
function Check-Gone {
  Check ((OldRules) -eq 0 -and (OldTasks) -eq 0) 'правил и заданий не осталось'
  Check (-not (Get-Service $service -ErrorAction SilentlyContinue)) 'службы нет'
  Check (-not (Get-Process -Name 'systemkillswitch*' -ErrorAction SilentlyContinue)) 'процессов нет'
  foreach ($p in $app, $data, $startLnk, $backLnk, $deskLnk) { Check (-not (Test-Path $p)) "удалено: $p" }
  Check (-not (Blocked)) 'интернет не закрыт'
  Check (Online) 'интернет работает'
}
function Turn-On([string]$exe = $core) {
  & $exe on --server $allow | Out-Host
  Check ($LASTEXITCODE -eq 0) 'защита включилась'
  Check (Blocked) 'закрытый адрес не открывается'
  Check (Online) 'разрешённые адреса открываются'
}
function Turn-Off { & $core off | Out-Host; Check ($LASTEXITCODE -eq 0 -and -not (Blocked)) 'защита выключилась, интернет обычный' }
# Всё время, пока идёт обновление, пробует закрытый адрес.
function Start-Watch {
  $stop = Join-Path $logs 'stop'; Remove-Item $stop -ErrorAction SilentlyContinue
  $job = Start-ThreadJob -ArgumentList ${function:Blocked}.ToString(), $stop {
    param($body, $stop) $blocked = [scriptblock]::Create($body); $open = 0; $n = 0
    while (-not (Test-Path $stop)) { if (-not (& $blocked 200)) { $open++ }; $n++; Start-Sleep -Milliseconds 10 }
    "$open $n"
  }
  Start-Sleep 1; $job
}
function Stop-Watch($job) {
  New-Item (Join-Path $logs 'stop') -Force | Out-Null
  Wait-Job $job -Timeout 30 | Out-Null
  $open, $n = (Receive-Job $job) -split ' '
  Remove-Job $job -Force -ErrorAction SilentlyContinue
  Check ([int]$n -gt 50 -and [int]$open -eq 0) "защита не прерывалась: проб $n, открыто $open"
}
# Служба сама запускает проверенный установщик новой версии, как при автообновлении.
function Update([string]$file, [string]$version) {
  Copy-Item $file "$data\test-setup.exe"
  & $core test-update $version | Out-Host
  Check ($LASTEXITCODE -eq 0) 'служба начала обновление'
  Wait-For { (Test-Path $core) -and (& $core --version) -eq $version -and (Running) -and (State).version -eq $version } 90 "обновилось до $version"
  Wait-For { -not (Get-Process 'System-Kill-Switch-Setup*' -ErrorAction SilentlyContinue) } 60 'установщик закончил'
  Check ((Get-Content "$data\update.json" -Raw | ConvertFrom-Json).Installed -eq $version) 'окно узнает о новой версии'
  Remove-Item "$data\test-setup.exe"
}
# На машинах GitHub нет видеодрайвера: на x64 окно рисует программный Mesa, на ARM64 оно не открывается.
$canShow = [Runtime.InteropServices.RuntimeInformation]::OSArchitecture -eq 'X64'
function Add-Graphics {
  if (-not $canShow) { return }
  $f = "$env:RUNNER_TEMP\mesa.7z"
  if (-not (Test-Path $f)) { Invoke-WebRequest 'https://github.com/pal1000/mesa-dist-win/releases/download/26.3.3/mesa3d-26.3.3-release-msvc.7z' -OutFile $f }
  if ((Get-FileHash $f).Hash -ne '13e1eac06eae95235d9fc539479e76249aae620073db2a9f3724c25a4d92f48c') { throw 'mesa hash mismatch' }
  7z e $f "-o$app" -y x64/opengl32.dll x64/libgallium_wgl.dll | Out-Null
  $env:GALLIUM_DRIVER = 'llvmpipe' # без видеокарты Mesa сама выбирает Direct3D и падает
  Check (Test-Path "$app\opengl32.dll") 'программный видеодрайвер рядом с окном'
}
function Shot([string]$name) {
  Add-Type -AssemblyName System.Drawing, System.Windows.Forms
  $b = [Windows.Forms.SystemInformation]::VirtualScreen; $i = [Drawing.Bitmap]::new($b.Width, $b.Height)
  [Drawing.Graphics]::FromImage($i).CopyFromScreen($b.Location, [Drawing.Point]::Empty, $b.Size); $i.Save("$logs\$name.png")
}
# Всё, кроме 192.0.2.0/24: иначе защита отрежет сам компьютер CI.
$target = 0xC0000200L; $list = @()
for ($bits = 1; $bits -le 24; $bits++) { $size = 1L -shl (32 - $bits); $net = ($target -bxor $size); $net -= $net % $size
  $list += (@(24, 16, 8, 0 | ForEach-Object { ($net -shr $_) -band 255 }) -join '.') + "/$bits" }
$allow = $list -join ','
