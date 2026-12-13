"""Isolated client checks for wireguard-managed.py. No external routes or persistent keys."""
import base64
import json
import os
from pathlib import Path
import select
import socket
import subprocess as sp
import threading
import time

OPTIONS = dict(jc=1, jmin=10, jmax=20, s1=8, s2=12, h1='101', h2='102', h3='103', h4='104')
SERVER = ('10.50.0.1', 51822)
TAP = ('10.50.0.1', 51823)


class Tap:
    """Forward encrypted datagrams verbatim apart from deliberate test faults."""
    def __init__(self, stack, faults=True):
        self.faults = faults
        self.sock = stack.enter_context(socket.socket(type=socket.SOCK_DGRAM))
        self.sock.bind(TAP)
        self.offline = threading.Event()
        self.dropped = threading.Event()
        self.stop = threading.Event()
        self.init = self.response = self.junk = self.samples = 0
        thread = threading.Thread(target=self.run, daemon=True)
        thread.start()
        stack.callback(thread.join, 1)
        stack.callback(self.stop.set)

    def run(self):
        client = None
        while not self.stop.is_set():
            if not select.select([self.sock], [], [], .1)[0]:
                continue
            data, addr = self.sock.recvfrom(65535)
            if self.offline.is_set():
                if addr != SERVER and len(data) > 64:
                    self.dropped.set()
                continue
            if addr == SERVER:
                if len(data) == 104 and int.from_bytes(data[12:16], 'little') == 102:
                    self.response += 1
                    if self.faults and self.response == 1:
                        continue
                self.sock.sendto(data, client)
                continue
            client = addr
            if 10 <= len(data) <= 20:
                self.junk += 1
            if len(data) == 156 and int.from_bytes(data[8:12], 'little') == 101:
                self.init += 1
                if self.faults:
                    self.sock.sendto(data[:120] + bytes(36), SERVER)
                    self.sock.sendto(data[8:], SERVER)
                    self.sock.sendto(data[:-1], SERVER)
                    self.sock.sendto(data, (SERVER[0], 51821))
            self.sock.sendto(data, SERVER)
            if len(data) > 64 and data[:4] == (104).to_bytes(4, 'little') and self.samples < 4:
                if self.faults:
                    self.sock.sendto(data, SERVER)
                    self.sock.sendto(data[:-1] + bytes([data[-1] ^ 1]), SERVER)
                self.samples += 1


def start(stack, args, config=None):
    process = stack.enter_context(sp.Popen(args, stdin=sp.PIPE, stdout=sp.DEVNULL, stderr=sp.DEVNULL))
    stack.callback(process.terminate)
    if config:
        process.stdin.write(json.dumps(config).encode())
    process.stdin.close()
    time.sleep(.4)
    assert process.poll() is None, 'client startup failed'


def mihomo(stack, work, key, endpoint, device):
    home = Path(os.environ['MIHOMO_HOME'])
    for name in ('geoip.metadb', 'geosite.dat'):
        (work / name).symlink_to(home / name)
    proxy = {'type': 'wireguard', 'name': 'exit', 'server': TAP[0], 'port': TAP[1],
             'ip': device['ipv4'], 'private-key': key.decode().strip(), 'public-key': endpoint,
             'udp': True, 'mtu': 1380, 'allowed-ips': ['0.0.0.0/0', '::/0'], 'persistent-keepalive': 25,
             'amnezia-wg-option': OPTIONS}
    start(stack, [home / 'mihomo', '-d', work, '-f', '/dev/stdin'],
          {'socks-port': 18080, 'proxies': [proxy], 'rules': ['MATCH,exit']})


def amnezia(stack, key, endpoint, device, run, *, options=OPTIONS, server=f'{TAP[0]}:{TAP[1]}',
            allowed=('0.0.0.0/0',), mtu=1380, keepalive=0):
    start(stack, [os.environ['AWG_GO'], '-f', 'awg0'])
    lines = ['set=1', 'private_key=' + base64.b64decode(key).hex()]
    lines.extend(f'{k}={v}' for k, v in options.items())
    lines.extend(['public_key=' + base64.b64decode(endpoint).hex(), f'endpoint={server}',
                  f'persistent_keepalive_interval={keepalive}', *(f'allowed_ip={net}' for net in allowed), '', ''])
    with socket.socket(socket.AF_UNIX) as control:
        control.settimeout(3)
        control.connect('/var/run/amneziawg/awg0.sock')
        control.sendall('\n'.join(lines).encode())
        assert control.recv(256).strip() == b'errno=0'
    run(f"ip addr add {device['ipv4']}/32 dev awg0")
    run(f'ip link set awg0 mtu {mtu} up')
    run('ip route add 11.22.33.2/32 dev awg0')


def socks_exchange(pool, fixture, listener, source, tap=None, offline=False, udp_first=False):
    listener.settimeout(14)
    if not offline:
        future = pool.submit(fixture['echo'], listener, source)
    ip, port = listener.getsockname()
    dest = b'\x01' + socket.inet_aton(ip) + port.to_bytes(2, 'big')
    with socket.create_connection(('127.0.0.1', 18080), timeout=13) as c, c.makefile('rb') as stream:
        c.sendall(b'\x05\x01\x00')
        assert stream.read(2) == b'\x05\x00'
        udp = listener.type == socket.SOCK_DGRAM
        c.sendall(b'\x05\x03\x00\x01' + bytes(6) if udp else b'\x05\x01\x00' + dest)
        reply = stream.read(10)
        assert reply[:4] == b'\x05\x00\x00\x01'
        data = os.urandom(1231 if udp else 131073)
        if udp:
            with socket.socket(type=socket.SOCK_DGRAM) as sock:
                sock.settimeout(13)
                local = ('127.0.0.1', int.from_bytes(reply[-2:], 'big'))
                sock.sendto(bytes(3) + dest + data, local)
                # Keepalive may start a handshake even if mihomo loses the first
                # local UDP request. Never repeat an observed payload datagram.
                if udp_first and not select.select([sock], [], [], 2)[0]:
                    assert not future.done()
                    print('local UDP retry; no delivery within 2 seconds', flush=True)
                    sock.sendto(bytes(3) + dest + data, local)
                if tap is not None and not offline and not tap.samples:
                    deadline = time.monotonic() + (7 if tap.faults else 2)
                    while not tap.samples and time.monotonic() < deadline:
                        time.sleep(.01)
                    if not tap.samples:
                        assert not future.done()
                        print('local UDP retry; no encrypted payload; init/reply', tap.init, tap.response, flush=True)
                        sock.sendto(bytes(3) + dest + data, local)
                if offline:
                    assert not select.select([listener], [], [], 1)[0]
                    return
                assert sock.recv(2048) == bytes(3) + dest + data[::-1]
        else:
            c.sendall(data)
            assert stream.read(len(data)) == data
            c.shutdown(socket.SHUT_WR)
    assert future.result(timeout=6) == len(data)


def cold_tcp(listener, tap):
    ip, port = listener.getsockname()
    before = time.monotonic()
    with socket.create_connection(('127.0.0.1', 18080), timeout=12) as c, c.makefile('rb') as stream:
        c.sendall(b'\x05\x01\x00')
        assert stream.read(2) == b'\x05\x00'
        c.sendall(b'\x05\x01\x00\x01' + socket.inet_aton(ip) + port.to_bytes(2, 'big'))
        try:
            reply = stream.read(10)
            if reply[:2] == b'\x05\x00':
                c.sendall(b'first')
                assert not stream.read(1)
        except ConnectionResetError:
            pass
    assert tap.response and not select.select([listener], [], [], 0)[0]
    print('first TCP failed after', time.monotonic() - before, flush=True)


def verify(stack, mode, client, outer, run, enter, work, key, endpoint, device, listeners, pool, fixture):
    os.setns(outer.fileno(), os.CLONE_NEWNET)
    tap = Tap(stack, faults=mode != 'mihomo-clean')
    enter(client)
    run('ip link set lo up')
    run('ip addr add 10.50.0.2/30 dev client0')
    run('ip link set client0 up')
    # No fallback through the standard tunnel during the AWG checks.
    run('ip link set wg0 down')
    cold = mode == 'mihomo-cold'
    if cold or not tap.faults:
        mode = 'mihomo'
    if mode == 'mihomo':
        mihomo(stack, work, key, endpoint, device)
        if cold:
            cold_tcp(listeners[1][0], tap)
    else:
        amnezia(stack, key, endpoint, device, run)
    for iteration in range(2):
        start_time = time.monotonic()
        for listener, source in (listeners[:2][::-1] if cold else listeners[:2]):
            if mode == 'mihomo':
                socks_exchange(pool, fixture, listener, source, tap)
            else:
                fixture['exchange'](pool, listener, source, handshake=True)
        print(mode, iteration, 'seconds', time.monotonic() - start_time, 'init/reply/junk/data samples',
              tap.init, tap.response, tap.junk, tap.samples, flush=True)
        expected = 2 if tap.faults else 1
        assert tap.init >= expected and tap.response >= expected and tap.junk and tap.samples
        assert not select.select([listeners[0][0]], [], [], .3)[0]
        if not iteration:
            tap.offline.set()
            if mode == 'mihomo':
                socks_exchange(pool, fixture, *listeners[0], tap, offline=True)
            else:
                with socket.socket(type=socket.SOCK_DGRAM) as sock:
                    sock.sendto(os.urandom(100), listeners[0][0].getsockname())
                    assert not select.select([listeners[0][0]], [], [], 1)[0]
            assert tap.dropped.is_set()
            assert not select.select([listeners[0][0]], [], [], 29)[0]
            tap.offline.clear()
