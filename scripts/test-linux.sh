#!/bin/bash
# Настоящие правила nftables на отдельном компьютере CI: старые соединения рвутся, новый адаптер закрыт.
# Закрывает 1.1.1.1 и адреса для примеров, остальное разрешено.
set -euo pipefail
[ "${GITHUB_ACTIONS:-}" = true ] || { echo 'CI only' >&2; exit 1; }
core=$1
allow=$(python3 -c "
import ipaddress as i
n=[i.ip_network('0.0.0.0/0')]
for c in map(i.ip_network,('192.0.2.0/24','1.1.1.1/32')): n=[x for a in n for x in (a.address_exclude(c) if c.subnet_of(a) else [a])]
print(','.join(map(str,n)))")
cat > /tmp/old.py <<'P'
import socket,sys,time
q=b'\x12\x34\x01\0\0\x01\0\0\0\0\0\0\x07example\x03com\0\0\x01\0\x01'
t=socket.create_connection(('1.1.1.1',80),5); t.settimeout(3); u=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); u.connect(('1.1.1.1',53)); u.settimeout(3)
def tcp():
    try: t.sendall(b'GET / HTTP/1.1\r\nHost: one.one.one.one\r\n\r\n'); return len(t.recv(65536))>0
    except OSError: return False
def udp():
    try: u.send(q); return len(u.recv(999))>0
    except OSError: return False
assert tcp() and udp(), 'нет ответа до защиты'
open('/tmp/ready','w'); 
while True:
    try: open('/tmp/on'); break
    except FileNotFoundError: time.sleep(.2)
a,b=tcp(),udp(); print('старое TCP живо:',a,'старое UDP живо:',b); sys.exit(a or b)
P
python3 /tmp/old.py & old=$!
while [ ! -e /tmp/ready ]; do sleep .2; kill -0 $old; done
sudo "$core" on --server "$allow"; touch /tmp/on; wait $old
closed() { python3 -c "
import socket,errno,sys
s=socket.socket(); s.settimeout(3)
try: s.connect(('$1',443)); r='connected'
except OSError as e: r=errno.errorcode.get(e.errno,'timeout')
print('$1',r); sys.exit(r not in('EHOSTUNREACH','ECONNREFUSED','EACCES','EPERM','ENETUNREACH'))"; }
closed 1.1.1.1
sudo ip link add late0 type dummy; sudo ip addr add 10.77.0.2/24 dev late0; sudo ip link set late0 up; sudo ip route add 192.0.2.0/24 dev late0
closed 192.0.2.1
curl -fsS -m 15 -o /dev/null https://github.com/robots.txt; echo 'разрешённое открывается'
sudo "$core" off; echo 'Все сценарии прошли.'
