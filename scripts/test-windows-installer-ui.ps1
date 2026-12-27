# Проходит установщик и удаление кнопками, как человек, и снимает каждый экран. Только на компьютере CI.
param([Parameter(Mandatory)][string]$Setup)
$ErrorActionPreference = 'Stop'
if ($env:GITHUB_ACTIONS -ne 'true') { throw 'CI only' }
Add-Type -AssemblyName System.Drawing, System.Windows.Forms
Add-Type -TypeDefinition @'
using System; using System.Collections.Generic; using System.Runtime.InteropServices; using System.Text;
public class Win { public IntPtr H; public string Text, Class; public bool On; public uint Pid; }
public static class Ui {
  delegate bool Cb(IntPtr h, IntPtr p);
  [DllImport("user32.dll")] static extern bool EnumWindows(Cb c, IntPtr p);
  [DllImport("user32.dll")] static extern bool EnumChildWindows(IntPtr h, Cb c, IntPtr p);
  [DllImport("user32.dll")] static extern bool IsWindowVisible(IntPtr h);
  [DllImport("user32.dll")] static extern bool IsWindowEnabled(IntPtr h);
  [DllImport("user32.dll")] static extern uint GetWindowThreadProcessId(IntPtr h, out uint p);
  [DllImport("user32.dll", CharSet=CharSet.Unicode)] static extern int GetClassNameW(IntPtr h, StringBuilder s, int n);
  [DllImport("user32.dll", CharSet=CharSet.Unicode)] static extern IntPtr SendMessageW(IntPtr h, int m, IntPtr w, StringBuilder l);
  [DllImport("user32.dll")] static extern bool PostMessageW(IntPtr h, int m, IntPtr w, IntPtr l);
  [DllImport("user32.dll")] public static extern bool SetForegroundWindow(IntPtr h);
  static Win Of(IntPtr h) { var c = new StringBuilder(200); GetClassNameW(h, c, 200); var t = new StringBuilder(2000); SendMessageW(h, 0xD, (IntPtr)2000, t); uint p; GetWindowThreadProcessId(h, out p);
    return new Win { H = h, Text = t.ToString(), Class = c.ToString(), On = IsWindowEnabled(h), Pid = p }; }
  public static List<Win> Top() { var l = new List<Win>(); EnumWindows((h, p) => { if (IsWindowVisible(h)) l.Add(Of(h)); return true; }, IntPtr.Zero); return l; }
  public static List<Win> Kids(IntPtr w) { var l = new List<Win>(); EnumChildWindows(w, (h, p) => { if (IsWindowVisible(h)) l.Add(Of(h)); return true; }, IntPtr.Zero); return l; }
  public static void Click(IntPtr h) { PostMessageW(h, 0xF5, IntPtr.Zero, IntPtr.Zero); }
}
'@
$shots = New-Item -ItemType Directory -Force (Join-Path $PWD 'screens')
$script:n = 0
function Shot([string]$name) {
  $script:n++; $b = [Windows.Forms.SystemInformation]::VirtualScreen
  $i = [Drawing.Bitmap]::new($b.Width, $b.Height); $g = [Drawing.Graphics]::FromImage($i); $g.CopyFromScreen($b.X, $b.Y, 0, 0, $b.Size)
  $i.Save("$shots\{0:00}-$name.png" -f $script:n); $g.Dispose(); $i.Dispose()
}
function Ours { $ids = @(Get-Process -Name 'System-Kill-Switch-Setup*', 'unins*', '_unins*', '_iu*' -ErrorAction SilentlyContinue).Id; [Ui]::Top() | Where-Object { $_.Pid -in $ids -and $_.Class -in 'TWizardForm', '#32770', 'TUninstallProgressForm', 'TMsgBoxForm', 'TTaskDialogForm', 'TSelectLanguageForm' } }
function Drive([string]$what, [scriptblock]$done, [int]$seconds) {
  $end = (Get-Date).AddSeconds($seconds); $last = ''
  while (-not (& $done)) {
    if ((Get-Date) -gt $end) { Shot "$what-timeout"; throw "TIMEOUT: $what" }
    foreach ($w in @(Ours)) {
      $kids = [Ui]::Kids($w.H); $text = (@($kids | Where-Object Text | ForEach-Object { $_.Text -replace '\s+', ' ' }) -join ' | ')
      if ($text -eq $last) { continue }
      $last = $text; [void][Ui]::SetForegroundWindow($w.H); Start-Sleep -Milliseconds 700
      Write-Host "[$($w.Text)] $text"; Shot $what
      $b = $kids | Where-Object { $_.On -and $_.Class -match 'Button' -and $_.Text -match '^&?(Далее|Установить|Завершить|Да|Yes|ОК|OK)\b' } | Select-Object -First 1
      if ($b) { Write-Host "  нажимаю «$($b.Text)»"; [Ui]::Click($b.H) }
    }
    Start-Sleep -Milliseconds 300
  }
}
$app = "$env:ProgramFiles\System Kill Switch"
$entry = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\SystemKillSwitch_is1'
Get-Process | Where-Object { $_.MainWindowHandle -ne 0 } | Format-Table ProcessName, MainWindowTitle | Out-Host
Start-Process $Setup
Drive 'setup' { (Test-Path $entry) -and -not (Get-Process -Name 'System-Kill-Switch-Setup*' -ErrorAction SilentlyContinue) } 120
Start-Sleep 6; Shot 'after-setup'
[Ui]::Top() | Where-Object Text | ForEach-Object { Write-Host "окно: [$($_.Text)] $($_.Class)" }
if (-not (Get-Process -Name 'systemkillswitch-app' -ErrorAction SilentlyContinue)) { throw 'FAILED: программа после «Завершить» не открылась' }
Write-Host '  ok: программа открылась после «Завершить»'
Start-Process (((Get-ItemProperty $entry).UninstallString -split '"')[1])
Drive 'uninstall' { -not (Test-Path $entry) -and -not (Get-Process -Name 'unins*', '_unins*', '_iu*' -ErrorAction SilentlyContinue) } 120
Shot 'after-uninstall'
if (Test-Path $app) { throw 'FAILED: папка программы осталась' }
Write-Host '  ok: программа удалена кнопками'
