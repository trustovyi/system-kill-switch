# Собирает System-Kill-Switch-Setup.exe из двух готовых ZIP. Inno Setup закреплён по SHA-256.
param([Parameter(Mandatory)][string]$Version, [Parameter(Mandatory)][string]$X64Zip,
      [Parameter(Mandatory)][string]$Arm64Zip, [Parameter(Mandatory)][string]$OutDir)
$ErrorActionPreference = 'Stop'
$root = Split-Path $PSScriptRoot
$work = Join-Path ([IO.Path]::GetTempPath()) ("sks-setup-" + [guid]::NewGuid().ToString('n'))
New-Item -ItemType Directory -Force $work, $OutDir | Out-Null
$inno = Join-Path $work 'inno.exe'
Invoke-WebRequest -Uri 'https://github.com/jrsoftware/issrc/releases/download/is-6_7_4/innosetup-6.7.4.exe' -OutFile $inno
if ((Get-FileHash $inno -Algorithm SHA256).Hash -ne 'a549929319f9120716677c685535ca4671e4b937b5fdc87e2585f32d8eb30e8c') { throw 'Inno Setup hash mismatch' }
$p = Start-Process $inno -Wait -PassThru -ArgumentList '/VERYSILENT', '/SUPPRESSMSGBOXES', '/NORESTART', '/CURRENTUSER', "/DIR=`"$work\inno`""
if ($p.ExitCode) { throw "Inno Setup install: $($p.ExitCode)" }
Expand-Archive $X64Zip "$work\x64"
Expand-Archive $Arm64Zip "$work\arm64"
$OutDir = (Resolve-Path $OutDir).Path
& "$work\inno\ISCC.exe" /Qp "/DAppVersion=$Version" "/DX64Dir=$work\x64\System Kill Switch" "/DArm64Dir=$work\arm64\System Kill Switch" "/DOutDir=$OutDir" "$root\installer\setup.iss"
if ($LASTEXITCODE) { throw 'ISCC failed' }
Get-FileHash "$OutDir\System-Kill-Switch-Setup.exe" -Algorithm SHA256 | Format-List
