#!/bin/bash
# Настоящие правила pf на отдельном Mac в CI: старые соединения рвутся, правила возвращаются после загрузки.
# Закрывает 1.1.1.1, 1.0.0.1 и адреса для примеров, остальное разрешено.
set -euo pipefail
[ "${GITHUB_ACTIONS:-}" = true ] || { echo 'CI only' >&2; exit 1; }
core=$1; dir="/Library/Application Support/system-kill-switch"; anchor=com.apple/systemkillswitch
allow=$(python3 -c "
import ipaddress as i
n=[i.ip_network('0.0.0.0/0')]
for c in map(i.ip_network,('192.0.2.0/24','1.1.1.1/32','1.0.0.1/32')): n=[x for a in n for x in (a.address_exclude(c) if c.subnet_of(a) else [a])]
print(','.join(map(str,n)))")
ok() { echo "  ok: $1"; }; fail() { echo "FAILED: $1"; exit 1; }
active() { sudo pfctl -s info 2>/dev/null | grep -q 'Status: Enabled' && sudo pfctl -a $anchor -sr 2>/dev/null | grep -q '^block'; }
closed() { ! curl -s -m 4 -o /dev/null http://1.1.1.1/; }
# Сторож: проверка зависла или сеть пропала. Возвращает сеть, чтобы журнал дошёл.
sudo -v; me=$$
( sleep 150; echo 'СТОРОЖ: время вышло'; ifconfig -a | grep -E '^en|inet |status'; netstat -rn -f inet | head -6; tail -5 /tmp/web.log
  sudo pfctl -d; for i in $(ifconfig -l | tr ' ' '\n' | grep '^en'); do sudo ifconfig $i up; done; sudo pkill -9 -f systemkillswitch; kill -9 $me ) & dog=$!
trap 'kill $dog 2>/dev/null; pkill -f /tmp/web || true' EXIT
net() { echo "  сеть $1: $(ifconfig -l | tr ' ' '\n' | grep '^en' | while read i; do printf '%s=%s ' $i "$(ipconfig getifaddr $i || echo -)"; done) шлюз $(route -n get default 2>/dev/null | awk '/gateway/{print $2}')"; }
swiftc -O scripts/webkit-flow.swift -o /tmp/web
sudo pfctl -d 2>/dev/null || true
echo '== Старые соединения'
/tmp/web > /tmp/web.log 2>&1 & web=$!
python3 - <<'P' & old=$!
import socket,sys,time,os
q=b'\x12\x34\x01\0\0\x01\0\0\0\0\0\0\x07example\x03com\0\0\x01\0\x01'
t=socket.create_connection(('1.1.1.1',80),5); t.settimeout(3); u=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); u.connect(('1.1.1.1',53)); u.settimeout(3)
def ask(s,m):
    try: s.sendall(m); return len(s.recv(65536))>0
    except OSError: return False
http=b'GET / HTTP/1.1\r\nHost: one.one.one.one\r\n\r\n'
assert ask(t,http) and ask(u,q); open('/tmp/ready','w')
while not os.path.exists('/tmp/on'): time.sleep(.2)
a,b=ask(t,http),ask(u,q); print('  старое TCP живо:',a,', старое UDP живо:',b); sys.exit(a or b)
P
sleep 9; [ -e /tmp/ready ] || fail 'нет соединений до защиты'
grep -q 'ok http=' /tmp/web.log || { cat /tmp/web.log; fail 'страница WebKit не открылась'; }
proto=$(grep 'ok http=' /tmp/web.log | tail -1 | sed 's/.*http=//'); echo "  страница WebKit открыта по $proto"
net до; sudo "$core" on --server "$allow"; on=$(date +%s); touch /tmp/on; net 'сразу после'
wait $old || fail 'старое соединение живо'; ok 'старые TCP и UDP оборваны'
sleep 4; kill $web; tail -8 /tmp/web.log
awk -v on=$on '$1 > on + 1 && /ok/ {bad=1} END {exit bad}' /tmp/web.log || fail 'страница WebKit отвечает и после включения'; ok "страница WebKit (Safari), $proto, оборвана"
active && closed || fail 'правил нет'; ok 'правила стоят'
for i in $(seq 15); do curl -fsS -m 4 -o /dev/null https://github.com/robots.txt 2>/dev/null && break; [ $i = 15 ] && fail 'сеть не вернулась'; sleep 1; done; ok 'сеть после включения есть, разрешённое открывается'
echo '== Как после загрузки: pf выключен, правил нет, метка старая'
sudo launchctl list | grep -i system-kill-switch || true
sudo pfctl -a $anchor -F all 2>/dev/null; sudo pfctl -d 2>/dev/null || true; sudo touch -t 202601010000 "$dir/pf.token"
active && fail 'правила не сняты'; closed && fail 'проверка не видит открытую сеть'
net 'перед возвратом правил'; sudo "$core" refresh; active && closed || fail 'правила не вернулись'; ok 'правила вернулись'
echo '== Выключает человек'
sudo "$core" off; active && fail 'правила остались'; ok 'выключено'; sudo cat "$dir/events.log"
echo 'Все сценарии прошли.'
