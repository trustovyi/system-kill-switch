# Сетевые адаптеры для проверок в CI: виртуальный Ethernet (Microsoft KM-TEST), Wintun и TAP от OpenVPN.
$ErrorActionPreference = 'Stop'
if ($env:GITHUB_ACTIONS -ne 'true') { throw 'CI only' }
Add-Type -TypeDefinition @'
using System; using System.ComponentModel; using System.Runtime.InteropServices; using System.Text;
public static class Dev {
  [StructLayout(LayoutKind.Sequential)] struct Info { public int Size; public Guid Class; public int Inst; public IntPtr R; }
  [DllImport("setupapi.dll", SetLastError=true, CharSet=CharSet.Unicode)] static extern IntPtr SetupDiCreateDeviceInfoList(ref Guid c, IntPtr h);
  [DllImport("setupapi.dll", SetLastError=true, CharSet=CharSet.Unicode)] static extern bool SetupDiCreateDeviceInfoW(IntPtr s, string n, ref Guid c, string d, IntPtr h, int f, ref Info i);
  [DllImport("setupapi.dll", SetLastError=true, CharSet=CharSet.Unicode)] static extern bool SetupDiSetDeviceRegistryPropertyW(IntPtr s, ref Info i, int p, byte[] b, int n);
  [DllImport("setupapi.dll", SetLastError=true)] static extern bool SetupDiCallClassInstaller(int f, IntPtr s, ref Info i);
  [DllImport("newdev.dll", SetLastError=true, CharSet=CharSet.Unicode)] static extern bool UpdateDriverForPlugAndPlayDevicesW(IntPtr h, string id, string inf, int f, out bool reboot);
  static void Ok(bool b) { if (!b) throw new Win32Exception(Marshal.GetLastWin32Error()); }
  public static void AddLoopback() {
    var net = new Guid("4d36e972-e325-11ce-bfc1-08002be10318");
    var set = SetupDiCreateDeviceInfoList(ref net, IntPtr.Zero);
    var i = new Info(); i.Size = Marshal.SizeOf(typeof(Info));
    Ok(SetupDiCreateDeviceInfoW(set, "Net", ref net, null, IntPtr.Zero, 1, ref i));
    var id = Encoding.Unicode.GetBytes("*msloop\0\0");
    Ok(SetupDiSetDeviceRegistryPropertyW(set, ref i, 1, id, id.Length));
    Ok(SetupDiCallClassInstaller(0x19, set, ref i));
    bool r; Ok(UpdateDriverForPlugAndPlayDevicesW(IntPtr.Zero, "*msloop", Environment.GetFolderPath(Environment.SpecialFolder.Windows) + @"\INF\netloop.inf", 1, out r));
  }
}
public static class Tap {
  [DllImport("kernel32.dll", SetLastError=true, CharSet=CharSet.Unicode)] static extern IntPtr CreateFileW(string n, uint a, uint s, IntPtr p, uint c, uint f, IntPtr t);
  [DllImport("kernel32.dll", SetLastError=true)] static extern bool DeviceIoControl(IntPtr h, uint c, byte[] i, int n, byte[] o, int m, out int got, IntPtr ov);
  // Как OpenVPN: пока устройство открыто и «кабель вставлен», адаптер работает.
  public static void Plug(string guid) {
    var h = CreateFileW(@"\\.\Global\" + guid + ".tap", 0xC0000000, 0, IntPtr.Zero, 3, 4, IntPtr.Zero);
    if (h == new IntPtr(-1)) throw new Win32Exception(Marshal.GetLastWin32Error());
    int got; if (!DeviceIoControl(h, 0x220018, new byte[] {1,0,0,0}, 4, new byte[4], 4, out got, IntPtr.Zero)) throw new Win32Exception(Marshal.GetLastWin32Error());
  }
}
public static class Wintun {
  [DllImport("wintun.dll", SetLastError=true, CharSet=CharSet.Unicode)] static extern IntPtr WintunCreateAdapter(string n, string t, ref Guid g);
  [DllImport("wintun.dll", SetLastError=true)] static extern IntPtr WintunStartSession(IntPtr a, uint cap);
  public static void Create(string name) { var g = Guid.NewGuid(); var a = WintunCreateAdapter(name, "Test", ref g); if (a == IntPtr.Zero) throw new Win32Exception(Marshal.GetLastWin32Error());
    if (WintunStartSession(a, 0x400000) == IntPtr.Zero) throw new Win32Exception(Marshal.GetLastWin32Error()); }
}
'@
function New-Loopback([string]$name) {
  $was = @(Get-NetAdapter -IncludeHidden).InterfaceGuid
  [Dev]::AddLoopback()
  $a = $null; for ($i = 0; $i -lt 40 -and -not $a; $i++) { Start-Sleep -Milliseconds 500; $a = Get-NetAdapter | Where-Object { $_.InterfaceGuid -notin $was -and $_.InterfaceDescription -match 'KM-TEST' } | Select-Object -First 1 }
  if (-not $a) { throw 'loopback adapter did not appear' }
  Rename-NetAdapter -Name $a.Name -NewName $name; Start-Sleep 1
}
function New-Wintun([string]$name) {
  $dir = Join-Path $env:RUNNER_TEMP 'wintun'
  if (-not (Test-Path $dir)) {
    Invoke-WebRequest 'https://www.wintun.net/builds/wintun-0.14.1.zip' -OutFile "$dir.zip"
    if ((Get-FileHash "$dir.zip").Hash -ne '07C256185D6EE3652E09FA55C0B673E2624B565E02C4B9091C79CA7D2F24EF51') { throw 'wintun hash mismatch' }
    Expand-Archive "$dir.zip" $dir
    $arch = if ([Runtime.InteropServices.RuntimeInformation]::ProcessArchitecture -eq 'Arm64') { 'arm64' } else { 'amd64' }
    [Runtime.InteropServices.NativeLibrary]::Load("$dir\wintun\bin\$arch\wintun.dll") | Out-Null
  }
  [Wintun]::Create($name); Start-Sleep 2
}
# 9.23 — последний драйвер, который называет себя Ethernet: такие стоят со старыми VPN.
function New-Tap([string]$name) {
  $exe = Join-Path $env:RUNNER_TEMP 'tap.exe'
  Invoke-WebRequest 'https://build.openvpn.net/downloads/releases/tap-windows-9.23.3-I601-Win10.exe' -OutFile $exe
  if ((Get-FileHash $exe).Hash -ne '3EAC6C53461448564B9197854210006007DD1FFF5CC140842E85B8741117D136') { throw 'tap hash mismatch' }
  $was = @(Get-NetAdapter -IncludeHidden).InterfaceGuid
  $p = Start-Process $exe -ArgumentList '/S' -PassThru; if (-not $p.WaitForExit(60000)) { throw 'TAP installer waits' }
  $a = $null; for ($i = 0; $i -lt 40 -and -not $a; $i++) { Start-Sleep -Milliseconds 500; $a = Get-NetAdapter -IncludeHidden | Where-Object { $_.InterfaceGuid -notin $was -and $_.ComponentID -match 'tap' } | Select-Object -First 1 }
  if (-not $a) { throw 'TAP adapter did not appear' }
  Rename-NetAdapter -Name $a.Name -NewName $name; [Tap]::Plug($a.InterfaceGuid); Start-Sleep 2
}
$script:from = @{}
# Адрес и маршрут: соединения к $prefix уходят через этот адаптер, и это проверено.
function Set-Path([string]$name, [string]$ip, [string]$prefix) {
  $i = (Get-NetAdapter -Name $name).ifIndex
  Set-NetIPInterface -InterfaceIndex $i -AddressFamily IPv4 -Dhcp Disabled -DadTransmits 0 -InterfaceMetric 1
  Get-NetIPAddress -InterfaceIndex $i -AddressFamily IPv4 -ErrorAction SilentlyContinue | Where-Object IPAddress -ne $ip | Remove-NetIPAddress -Confirm:$false -ErrorAction SilentlyContinue
  if (-not (Get-NetIPAddress -InterfaceIndex $i -IPAddress $ip -ErrorAction SilentlyContinue)) { New-NetIPAddress -InterfaceIndex $i -IPAddress $ip -PrefixLength 24 | Out-Null }
  if (-not (Get-NetRoute -InterfaceIndex $i -DestinationPrefix $prefix -ErrorAction SilentlyContinue)) { New-NetRoute -InterfaceIndex $i -DestinationPrefix $prefix -NextHop '0.0.0.0' -PolicyStore ActiveStore | Out-Null }
  $script:from[($prefix -replace $(if ($prefix -match '/24$') { '\.0/24$' } else { '\.0\.0/\d+$' })) + '.'] = $ip
  $to = $prefix -replace '\.0/.*', '.1'
  for ($n = 0; $n -lt 30; $n++) { $r = Find-NetRoute -RemoteIPAddress $to -ErrorAction SilentlyContinue; if ($r -and $r[0].InterfaceIndex -eq $i -and $r[0].IPAddress -eq $ip) { return }; Start-Sleep -Milliseconds 500 }
  Get-NetIPAddress -InterfaceIndex $i | Format-Table IPAddress, AddressState | Out-Host
  throw "$to does not go through $name"
}
# Соединение привязано к адресу адаптера: на том конце никого нет, и без привязки Windows после
# первой неудачи сама уводит соединение на другой адаптер.
# blocked: брандмауэр отказал сразу. open: пакеты ушли в адаптер, ответа нет или он другой.
function Try-Connect([string]$ip) {
  $s = [Net.Sockets.Socket]::new('InterNetwork', 'Stream', 'Tcp')
  try {
    foreach ($k in $script:from.Keys) { if ($ip.StartsWith($k)) { $s.Bind([Net.IPEndPoint]::new([Net.IPAddress]::Parse($script:from[$k]), 0)) } }
    $t = $s.ConnectAsync($ip, 443)
    try { $done = $t.Wait(2500) } catch { $e = $_.Exception; while ($e.InnerException) { $e = $e.InnerException }; if ($e.SocketErrorCode -eq 'AccessDenied') { return 'blocked' }; return "open ($($e.SocketErrorCode))" }
    if ($done) { 'open (connected)' } else { 'open (timeout)' }
  } finally { $s.Dispose() }
}
