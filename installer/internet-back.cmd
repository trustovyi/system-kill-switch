@echo off
chcp 65001 >nul
title Вернуть интернет
"%SystemRoot%\System32\net.exe" session >nul 2>&1
if errorlevel 1 (
  echo.
  echo  Нужны права администратора.
  echo  Закройте это окно, нажмите на файл правой кнопкой мыши
  echo  и выберите «Запуск от имени администратора».
  echo.
  if not "%~1"=="/quiet" pause
  exit /b 1
)
set "D=%ProgramData%\System Kill Switch"
rem Защита останется выключенной и после перезагрузки. Включить её снова можно в окне программы.
if exist "%D%\service\" type nul > "%D%\service\off"
"%SystemRoot%\System32\net.exe" stop SystemKillSwitch >nul 2>&1
rem Правила и задания версий до 1.0.5.
for %%T in ("System Kill Switch Refresh" "VPNLock Refresh") do if exist "%SystemRoot%\System32\Tasks\%%~T" "%SystemRoot%\System32\schtasks.exe" /Delete /F /TN %%T >nul 2>&1
rem Старая версия могла как раз сейчас ставить правила.
"%SystemRoot%\System32\taskkill.exe" /F /T /IM systemkillswitch.exe >nul 2>&1
"%SystemRoot%\System32\reg.exe" query "HKLM\SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\FirewallRules" 2>nul | "%SystemRoot%\System32\findstr.exe" "EmbedCtxt=SystemKillSwitch| EmbedCtxt=VPNLock|" >nul
if not errorlevel 1 for %%P in ("System Kill Switch" "VPNLock") do for %%F in (IPv4 IPv6) do for /L %%N in (1,1,20) do "%SystemRoot%\System32\netsh.exe" advfirewall firewall delete rule name="%%~P: block %%F outside VPN #%%N" dir=out >nul 2>&1
"%SystemRoot%\System32\sc.exe" query SystemKillSwitch 2>nul | "%SystemRoot%\System32\find.exe" "RUNNING" >nul
if not errorlevel 1 (
  echo.
  echo  Не получилось остановить защиту. Перезагрузите компьютер и запустите файл ещё раз.
  echo.
  if not "%~1"=="/quiet" pause
  exit /b 2
)
echo.
echo  Готово: защита выключена, интернет работает как обычно.
echo.
if not "%~1"=="/quiet" pause
exit /b 0
