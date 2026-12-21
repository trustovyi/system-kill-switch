#!/bin/bash
# Установка окна System Kill Switch в /opt/system-kill-switch и ярлыка в меню приложений
set -e
cd "$(dirname "$0")"
sudo mkdir -p /opt/system-kill-switch
sudo cp systemkillswitch systemkillswitch-app Icon.png /opt/system-kill-switch/
sudo chmod 755 /opt/system-kill-switch/systemkillswitch /opt/system-kill-switch/systemkillswitch-app
sudo cp system-kill-switch.desktop /usr/share/applications/system-kill-switch.desktop
echo "Готово: System Kill Switch появился в меню приложений."
