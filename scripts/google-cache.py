#!/usr/bin/env python3
"""Collects Google video servers (Google Global Cache) inside Russian providers into google-cache.txt.

Names look like r1---sn-<code>.googlevideo.com, the code is "provider-airport+number" with letters shifted.
Only DNS questions to public resolvers, nothing is sent to the servers themselves. Takes about a minute.
Run before a release:  python3 -I scripts/google-cache.py google-cache.txt
Networks already in the file stay: a node that did not answer today is still Google's.
"""
import asyncio, ipaddress, random, struct, sys

ISPS = '''rostelecom comstar vimpelcom megafon ertelecom transtelecom ktelecom netbynet novotelecom obit rascom redcom rinet
sibset skynet tomtel westcall insys podryad vladlink mts tele2 ttk mgts akado tattelecom ufanet miranda convex planeta
orionnet multinet filanco motiv infolink sevenred interzet sumtel'''.split()
CITIES = '''aba aer arh asf bax bka bqs btk bzk cee cek csy cym dme dyr ego eie ekb esl gdx gdz goj grv hta iar igt ijk ikt ist
iwa izj jok kej kgd kgp khv kja klf krr kro ksz kuf kvk kvx kxk kzn led lnx lpk mcx mjz mmk mow mqf mrv nal nbc nfg ngk
njc nju nnm noj nsk nux nym nyr ogz oms omv osw ovb ovs ped pee pes pez pkc pkv psk rat rgk rov rtw ryb rzn scw sgc sip
skx stw svo svx swt tbw tja tjm tof tyd ufa uik uky ulk ulv uly urj urs usk uua uud uus vgd vko vkt vlu vog voz vus vvo
yks zia zix'''.split()
SERVERS = ('8.8.8.8', '8.8.4.4')
ABC = '0123456789abcdefghijklmnopqrstuvwxyz'
CODE = {ABC[(35 - 5 * i) % 36]: c for i, c in enumerate(ABC)}


def host(provider, city, number):
    return 'r1---sn-%s.googlevideo.com' % ''.join(CODE.get(c, c) for c in f'{provider}-{city}{number}')


class Client(asyncio.DatagramProtocol):
    def __init__(self):
        self.waiting = {}

    def datagram_received(self, data, _):
        answer = self.waiting.pop(data[:2], None)
        if answer and not answer.done():
            answer.set_result(data)


def addresses(data, kind):
    count, at = struct.unpack('>H', data[6:8])[0], 12
    while data[at]:
        at += data[at] + 1
    at += 5
    for _ in range(count):
        while data[at] and not data[at] & 0xC0:
            at += data[at] + 1
        at += 2 if data[at] else 1
        got, _, _, size = struct.unpack('>HHIH', data[at:at + 10])
        at += 10
        if got == kind:
            yield ipaddress.ip_address(data[at:at + size])
        at += size


async def ask(names, kind, rate=700):
    loop = asyncio.get_running_loop()
    ends = [await loop.create_datagram_endpoint(Client, remote_addr=(s, 53)) for s in SERVERS]
    found, silent = {}, 0

    async def one(name, turn):
        nonlocal silent
        question = b''.join(bytes([len(p)]) + p.encode() for p in name.split('.')) + b'\0' + struct.pack('>HH', kind, 1)
        for attempt in range(4):
            transport, client = ends[(turn + attempt) % len(ends)]
            key = random.randbytes(2)
            while key in client.waiting:
                key = random.randbytes(2)
            client.waiting[key] = answer = loop.create_future()
            transport.sendto(key + struct.pack('>HHHHH', 0x100, 1, 0, 0, 0) + question)
            try:
                found[name] = list(addresses(await asyncio.wait_for(answer, 2.5), kind))
                return
            except asyncio.TimeoutError:
                client.waiting.pop(key, None)
        silent += 1

    tasks = []
    for turn, name in enumerate(names):
        tasks.append(asyncio.create_task(one(name, turn)))
        if turn % 20 == 19:
            await asyncio.sleep(20 / rate)
    await asyncio.gather(*tasks)
    if silent > len(names) // 100:
        sys.exit(f'{silent} of {len(names)} questions without an answer, the file is not changed')
    return {name: ips for name, ips in found.items() if ips}


async def main(path):
    first = await ask([host(p, c, n) for p in ISPS for c in CITIES for n in range(1, 11)], 1)
    second = await ask(list(first), 28)
    if len(first) < 150:
        sys.exit(f'only {len(first)} nodes, the file is not changed')
    try:
        old = {ipaddress.ip_network(line) for line in open(path).read().split()}
    except FileNotFoundError:
        old = set()
    new = {ipaddress.ip_network((ip, 27 if ip.version == 4 else 64), strict=False)
           for ips in [*first.values(), *second.values()] for ip in ips}
    with open(path, 'w') as out:
        out.writelines(f'{n}\n' for n in sorted(old | new, key=lambda n: (n.version, n)))
    print(f'nodes {len(first)}, networks {len(old | new)}, new {len(new - old)}, silent now {len(old - new)}')


asyncio.run(main(sys.argv[1]))
