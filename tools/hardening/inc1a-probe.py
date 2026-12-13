#!/usr/bin/env python3
"""Increment 1a directed acceptance on the production Strict gate (release binary).

Real processes only: the release controller and agent of the tree under test, the
pinned sing-box as the agent's protocol engine, gateway and Shadowsocks clients.
The agent runs in its own mount namespace whose
/etc/resolv.conf names 127.0.0.53 (a local DNS stub), and it reaches the
controller by a name only that stub knows, so its own resolver use is visible.

Temporary addresses on lo (isolated network namespace, removed on exit; only those
this run added): 10.255.77.1-3, 168.63.129.16, 100.100.100.200 and some IPv6 /128s that
let a refused destination be watched by a canary or an allowed one be answered by an echo
without any packet leaving the orb.

Phases: Q6 matrix (every client-chosen protocol x transport, switch on and off), SOCKS5
BIND peer, owner-configured destinations (fixed target, health check, upstream proxy,
system resolver, dns_cache on 168.63.129.16), Reality (save time and run time), B.1, B.2,
and the absence of any way to relax the gate through the API.
Writes results.jsonl (one row per check) and summary.json to --out. Never saves passwords,
keys or tokens; the work directory with them is deleted at the end.
"""
import argparse
import asyncio
import base64
import hashlib
import ipaddress
import json
import os
import secrets
import shutil
import signal
import socket
import ssl
import struct
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

import h2.config
import h2.connection
import h2.events
from urllib.error import HTTPError
from urllib.request import ProxyHandler, Request, build_opener


class Api:
    def __init__(self, origin):
        self.origin, self.token = origin, None

    def _call(self, method, path, body):
        headers = {'Content-Type': 'application/json'}
        if self.token:
            headers['Authorization'] = f'Bearer {self.token}'
        data = None if body is None else json.dumps(body).encode()
        req = Request(self.origin + '/api/v1' + path, data=data, headers=headers, method=method)
        try:
            with build_opener(ProxyHandler({})).open(req, timeout=10) as r:
                return r.status, json.loads(r.read() or b'null')
        except HTTPError as e:
            text = e.read().decode()
            try:
                return e.code, json.loads(text)
            except ValueError:
                return e.code, text

    async def call(self, method, path, body=None):
        return await asyncio.to_thread(self._call, method, path, body)

    async def ok(self, method, path, body=None):
        code, value = await self.call(method, path, body)
        if code != 200:
            raise RuntimeError(f'{method} {path} -> {code}: {value}')
        return value

    async def node(self, node_id):
        return next(n for n in await self.ok('GET', '/nodes') if n['id'] == node_id)

NODE_IP = '127.0.0.21'
PRIV, DNS_A, DNS_B = '10.255.77.1', '10.255.77.2', '10.255.77.3'
AZURE, ALIYUN = '168.63.129.16', '100.100.100.200'
TEREDO = '2001:0:4136:e378:8000:63bf:3fff:fdd2'
V6_ECHO = ['2001:4860:4860::8888', '2003::1', '64:ff9b::808:808']
V6_CANARY = ['fd00:ec2::254', 'fd20:ce::254', '2002:808:808::1', TEREDO, '64:ff9b::7f00:1', '64:ff9b:1::7f00:1']
LO_V4 = [PRIV, DNS_A, DNS_B, AZURE, ALIYUN]
LO_V6 = V6_ECHO + V6_CANARY
CANARY_V4 = ['127.0.0.1', '127.1.2.3', AZURE, ALIYUN]
CANARY_V6 = ['::1'] + V6_CANARY
STUB_NAMES = {
    'ctl.relay-test.test': ['127.0.0.1'],
    'loop.relay-test.test': ['127.0.0.1'],
    'v6loop.relay-test.test': ['::1'],
    'meta.relay-test.test': ['169.254.169.254'],
    'priv.relay-test.test': [PRIV],
    'mixed.relay-test.test': ['127.0.0.1', PRIV],
    '*.sys.relay-test.test': [PRIV],
}
# Destinations refused even with allow_private_destinations=true.
REFUSED_ALWAYS = [
    '127.0.0.1', '127.1.2.3', '0.0.0.0', '169.254.169.254', '224.0.0.1', '239.255.255.250', '255.255.255.255',
    ALIYUN, AZURE,
    '::1', '::', 'fe80::1', 'ff02::1', 'fd00:ec2::254', 'fd20:ce::254',
    '::ffff:127.0.0.1', '::ffff:169.254.169.254', '::127.0.0.1',
    '64:ff9b::7f00:1', '64:ff9b::a9fe:a9fe', '64:ff9b:1::7f00:1', '64:ff9b:1:0:7f:0:100:0', '64:ff9b:1:7f:0:1::',
    '2002:7f00:1::1', '2002:808:808::1', TEREDO,
    'loop.relay-test.test', 'v6loop.relay-test.test', 'meta.relay-test.test', 'localhost',
]
ALLOWED_ON = [PRIV, 'priv.relay-test.test', 'mixed.relay-test.test'] + V6_ECHO
REFUSED_OFF = [PRIV, 'priv.relay-test.test', AZURE, '2002:808:808::1', TEREDO, '127.0.0.1', '::ffff:127.0.0.1']
ALLOWED_OFF = list(V6_ECHO)

ROWS = []
T0 = time.monotonic()
OUT = None


def log(*a):
    try:
        print(f'[{time.monotonic() - T0:7.1f}s]', *a, flush=True)
    except OSError:
        pass  # the log pipe is gone (service stopped); results.jsonl still has the row


def row(phase, name, passed, **detail):
    entry = {'phase': phase, 'check': name, 'passed': passed, 'at': datetime.now(timezone.utc).isoformat(), **detail}
    ROWS.append(entry)
    with (OUT / 'results.jsonl').open('a') as f:
        f.write(json.dumps(entry, default=str) + '\n')
    mark = {True: 'PASS', False: 'FAIL', None: 'NOTE'}[passed]
    log(mark, phase, name, json.dumps(detail, default=str)[:600])


def isolated(*args, check=True):
    if socket.if_nameindex() != [(1, 'lo')]:
        raise RuntimeError('requires a fresh network namespace with only loopback')
    return subprocess.run(list(map(str, args)), check=check, capture_output=True, text=True)


# ------------------------------------------------------------------ addresses and wire formats
def socks_address(host, port):
    try:
        ip = ipaddress.ip_address(host)
        return bytes([1 if ip.version == 4 else 4]) + ip.packed + struct.pack('!H', port)
    except ValueError:
        name = host.encode()
        return bytes([3, len(name)]) + name + struct.pack('!H', port)


def authority(host, port):
    return f'[{host}]:{port}' if ':' in host else f'{host}:{port}'


async def read_socks_reply(r):
    head = await r.readexactly(4)
    if head[3] == 1:
        rest = await r.readexactly(6)
        host = socket.inet_ntop(socket.AF_INET, rest[:4])
    elif head[3] == 4:
        rest = await r.readexactly(18)
        host = socket.inet_ntop(socket.AF_INET6, rest[:16])
    else:
        n = (await r.readexactly(1))[0]
        rest = await r.readexactly(n + 2)
        host = rest[:n].decode()
    return head[1], host, struct.unpack('!H', rest[-2:])[0]


async def greet(proxy, timeout=5):
    r, w = await asyncio.wait_for(asyncio.open_connection(*proxy), 3)
    w.write(b'\x05\x01\x00')
    await w.drain()
    if await asyncio.wait_for(r.readexactly(2), timeout) != b'\x05\x00':
        w.close()
        raise ConnectionError('greeting refused')
    return r, w


async def socks_tcp(proxy, host, port, payload, timeout=8):
    try:
        r, w = await greet(proxy)
    except (OSError, TimeoutError, asyncio.IncompleteReadError) as e:
        return f'error:{type(e).__name__}'
    try:
        w.write(b'\x05\x01\x00' + socks_address(host, port))
        await w.drain()
        code, _, _ = await asyncio.wait_for(read_socks_reply(r), timeout)
        if code != 0:
            return f'refused:{code}'
        w.write(payload)
        await w.drain()
        back = await asyncio.wait_for(r.readexactly(len(payload)), timeout)
        return 'delivered' if back == payload else 'mismatch'
    except asyncio.IncompleteReadError:
        return 'closed'
    except TimeoutError:
        return 'timeout'
    except OSError as e:
        return f'error:{type(e).__name__}'
    finally:
        w.close()


async def socks_udp(proxy, host, port, payload, wait=2.5):
    try:
        r, w = await greet(proxy)
    except (OSError, TimeoutError, asyncio.IncompleteReadError) as e:
        return f'error:{type(e).__name__}'
    sock = None
    try:
        w.write(b'\x05\x03\x00\x01\x00\x00\x00\x00\x00\x00')
        await w.drain()
        code, bhost, bport = await asyncio.wait_for(read_socks_reply(r), 5)
        if code != 0:
            return f'refused:{code}'
        if bhost in ('0.0.0.0', '::'):
            bhost = proxy[0]
        family = socket.AF_INET6 if ':' in bhost else socket.AF_INET
        sock = socket.socket(family, socket.SOCK_DGRAM)
        sock.setblocking(False)
        sock.bind(('::1' if family == socket.AF_INET6 else '127.0.0.1', 0))
        loop = asyncio.get_running_loop()
        await loop.sock_sendto(sock, b'\x00\x00\x00' + socks_address(host, port) + payload, (bhost, bport))
        deadline = time.monotonic() + wait
        while True:
            data = await asyncio.wait_for(loop.sock_recv(sock, 65535), max(.05, deadline - time.monotonic()))
            if data.endswith(payload):
                return 'delivered'
    except TimeoutError:
        return 'no-reply'
    except asyncio.IncompleteReadError:
        return 'closed'
    except OSError as e:
        return f'error:{type(e).__name__}'
    finally:
        if sock:
            sock.close()
        w.close()


async def http_connect(proxy, host, port, payload, timeout=8):
    try:
        r, w = await asyncio.wait_for(asyncio.open_connection(*proxy), 3)
    except (OSError, TimeoutError) as e:
        return f'error:{type(e).__name__}'
    try:
        a = authority(host, port)
        w.write(f'CONNECT {a} HTTP/1.1\r\nHost: {a}\r\n\r\n'.encode())
        await w.drain()
        head = await asyncio.wait_for(r.readuntil(b'\r\n\r\n'), timeout)
        status = int(head.split(b' ', 2)[1])
        if status != 200:
            return f'refused:{status}'
        w.write(payload)
        await w.drain()
        back = await asyncio.wait_for(r.readexactly(len(payload)), timeout)
        return 'delivered' if back == payload else 'mismatch'
    except (asyncio.IncompleteReadError, asyncio.LimitOverrunError):
        return 'closed'
    except TimeoutError:
        return 'timeout'
    except OSError as e:
        return f'error:{type(e).__name__}'
    finally:
        w.close()


async def h2_connect(proxy, host, port, payload, token, timeout=8):
    try:
        r, w = await asyncio.wait_for(asyncio.open_connection(*proxy), 3)
    except (OSError, TimeoutError) as e:
        return f'error:{type(e).__name__}'
    try:
        conn = h2.connection.H2Connection(h2.config.H2Configuration(client_side=True, header_encoding='utf-8'))
        conn.initiate_connection()
        sid = conn.get_next_available_stream_id()
        conn.send_headers(sid, [(':method', 'CONNECT'), (':authority', authority(host, port)),
                                ('proxy-authorization', f'Bearer {token}')])
        w.write(conn.data_to_send())
        await w.drain()
        got, deadline = b'', time.monotonic() + timeout
        while True:
            data = await asyncio.wait_for(r.read(65535), max(.05, deadline - time.monotonic()))
            if not data:
                return 'closed'
            for ev in conn.receive_data(data):
                if isinstance(ev, h2.events.ResponseReceived) and ev.stream_id == sid:
                    status = int(dict(ev.headers)[':status'])
                    if status != 200:
                        return f'refused:{status}'
                    conn.send_data(sid, payload)
                elif isinstance(ev, h2.events.DataReceived) and ev.stream_id == sid:
                    got += ev.data
                    conn.acknowledge_received_data(ev.flow_controlled_length, sid)
                    if len(got) >= len(payload):
                        return 'delivered' if got == payload else 'mismatch'
                elif isinstance(ev, h2.events.StreamReset) and ev.stream_id == sid:
                    return f'reset:{ev.error_code}'
            w.write(conn.data_to_send())
            await w.drain()
    except TimeoutError:
        return 'timeout'
    except OSError as e:
        return f'error:{type(e).__name__}'
    finally:
        w.close()


# ------------------------------------------------------------------ local servers
class Watch:
    """TCP and UDP listeners on one port of many addresses; echo or just record."""
    def __init__(self, name, echo):
        self.name, self.echo, self.hits, self.servers = name, echo, [], []

    async def start(self, addresses, port):
        loop = asyncio.get_running_loop()
        watch = self

        class Udp(asyncio.DatagramProtocol):
            def __init__(self, local):
                self.local = local

            def connection_made(self, transport):
                self.transport = transport

            def datagram_received(self, data, addr):
                watch.hits.append({'t': time.time(), 'kind': 'udp', 'local': self.local, 'peer': addr[0], 'data': data[:64].decode('latin1')})
                if watch.echo:
                    self.transport.sendto(data, addr)

        for address in addresses:
            async def handle(r, w, local=address):
                first = b''
                try:
                    while data := await r.read(65536):
                        if not first:
                            first = data
                            self.hits.append({'t': time.time(), 'kind': 'tcp', 'local': local,
                                              'peer': w.get_extra_info('peername')[0], 'data': data[:64].decode('latin1')})
                        if self.echo:
                            w.write(data)
                            await w.drain()
                except ConnectionError:
                    pass
                finally:
                    if not first:
                        self.hits.append({'t': time.time(), 'kind': 'tcp-empty', 'local': local,
                                          'peer': (w.get_extra_info('peername') or ['?'])[0]})
                    w.close()
            self.servers.append(await asyncio.start_server(handle, address, port))
            transport, _ = await loop.create_datagram_endpoint(lambda a=address: Udp(a), local_addr=(address, port))
            self.servers.append(transport)
        return self

    def mark(self):
        return len(self.hits)

    def since(self, mark):
        return self.hits[mark:]


class TlsSite:
    """A TLS server (the Reality camouflage target) that records each finished handshake."""
    def __init__(self, cert, key):
        self.ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self.ctx.load_cert_chain(cert, key)
        self.hits = []

    async def start(self, address, port):
        async def handle(r, w):
            self.hits.append({'t': time.time(), 'local': address, 'peer': w.get_extra_info('peername')[0]})
            try:
                data = await asyncio.wait_for(r.read(4096), 5)
                if data:
                    w.write(b'HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok')
                    await w.drain()
            except (OSError, TimeoutError):
                pass
            w.close()
        self.server = await asyncio.start_server(handle, address, port, ssl=self.ctx)
        return self


class Upstream:
    """A SOCKS5 upstream proxy on loopback that records what it is asked for and connects."""
    def __init__(self):
        self.asked = []

    async def start(self):
        self.server = await asyncio.start_server(self.handle, '127.0.0.1', 0)
        self.port = self.server.sockets[0].getsockname()[1]
        return self

    async def handle(self, r, w):
        try:
            head = await r.readexactly(2)
            await r.readexactly(head[1])
            w.write(b'\x05\x00')
            req = await r.readexactly(4)
            if req[3] == 1:
                host = socket.inet_ntop(socket.AF_INET, await r.readexactly(4))
            elif req[3] == 4:
                host = socket.inet_ntop(socket.AF_INET6, await r.readexactly(16))
            else:
                host = (await r.readexactly((await r.readexactly(1))[0])).decode()
            port = struct.unpack('!H', await r.readexactly(2))[0]
            self.asked.append({'t': time.time(), 'host': host, 'port': port})
            try:
                ur, uw = await asyncio.wait_for(asyncio.open_connection(host, port), 3)
            except (OSError, TimeoutError):
                w.write(b'\x05\x05\x00\x01\x00\x00\x00\x00\x00\x00')
                await w.drain()
                return
            w.write(b'\x05\x00\x00\x01\x00\x00\x00\x00\x00\x00')
            await w.drain()

            async def pipe(a, b):
                try:
                    while data := await a.read(65536):
                        b.write(data)
                        await b.drain()
                except ConnectionError:
                    pass
                finally:
                    b.close()
            await asyncio.gather(pipe(r, uw), pipe(ur, w))
        except (asyncio.IncompleteReadError, ConnectionError):
            pass
        finally:
            w.close()


# ------------------------------------------------------------------ processes
class Procs:
    def __init__(self, logs):
        self.logs, self.items = logs, {}

    def start(self, name, argv, env=None):
        f = (self.logs / f'{name}.log').open('ab')
        p = subprocess.Popen([str(a) for a in argv], stdout=f, stderr=subprocess.STDOUT, env=env or os.environ.copy(),
                             start_new_session=False)
        self.items[name] = (p, f)
        return p

    def stop(self, name):
        p, f = self.items.pop(name)
        if p.poll() is None:
            p.send_signal(signal.SIGTERM)
            try:
                p.wait(15)
            except subprocess.TimeoutExpired:
                p.kill()
                p.wait()
        f.close()
        return p.returncode

    def stop_all(self):
        return {name: self.stop(name) for name in reversed(list(self.items))}


async def wait_port(host, port, proc, seconds=30):
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        if proc is not None and proc.poll() is not None:
            raise RuntimeError(f'process exited before {host}:{port} listened')
        try:
            _, w = await asyncio.open_connection(host, port)
            w.close()
            return
        except OSError:
            await asyncio.sleep(.1)
    raise RuntimeError(f'{host}:{port} never listened')


def free_port(used):
    while True:
        with socket.socket() as s:
            s.bind(('127.0.0.1', 0))
            port = s.getsockname()[1]
        if port not in used:
            used.add(port)
            return port


def common_free_port(v4, v6, used):
    """A port free on every listed address for TCP and UDP."""
    for _ in range(200):
        port = free_port(used)
        try:
            for fam, addrs in ((socket.AF_INET, v4), (socket.AF_INET6, v6)):
                for a in addrs:
                    for kind in (socket.SOCK_STREAM, socket.SOCK_DGRAM):
                        with socket.socket(fam, kind) as s:
                            s.bind((a, port))
            return port
        except OSError:
            continue
    raise RuntimeError('no common free port')


# ------------------------------------------------------------------ the probe
class Probe:
    def __init__(self, a):
        self.a, self.work, self.out = a, a.work, a.out
        self.procs = Procs(self.out / 'process-logs')
        self.used = set()
        self.added = []

    # ---------- setup
    def add_addresses(self):
        before = subprocess.run(['ip', 'addr', 'show', 'dev', 'lo'], capture_output=True, text=True).stdout
        (self.out / 'lo-before.txt').write_text(before)
        for ip in LO_V4:
            if f'inet {ip}/' in before:
                raise RuntimeError(f'{ip} is already on lo; refusing to share it')
        for ip in LO_V6:
            if f'inet6 {ipaddress.ip_address(ip).compressed}/' in before:
                raise RuntimeError(f'{ip} is already on lo; refusing to share it')
        for ip in LO_V4:
            isolated('ip', 'addr', 'add', f'{ip}/32', 'dev', 'lo')
            self.added.append((4, ip))
        for ip in LO_V6:
            isolated('ip', '-6', 'addr', 'add', f'{ip}/128', 'dev', 'lo', 'nodad')
            self.added.append((6, ip))
        routes = {}
        for v, ip in self.added:
            out = subprocess.run(['ip', f'-{v}', 'route', 'get', ip], capture_output=True, text=True).stdout.strip()
            routes[ip] = out
            if not out.startswith('local '):
                raise RuntimeError(f'{ip} is not local: {out}')
        row('setup', 'temporary lo addresses are local (ip route get)', True, routes=routes)

    def remove_addresses(self):
        failures = []
        for v, ip in reversed(self.added):
            r = isolated('ip', f'-{v}', 'addr', 'del', f'{ip}/{32 if v == 4 else 128}', 'dev', 'lo', check=False)
            if r.returncode:
                failures.append((ip, r.stderr.strip()))
        self.added = []
        after = subprocess.run(['ip', 'addr', 'show', 'dev', 'lo'], capture_output=True, text=True).stdout
        (self.out / 'lo-after.txt').write_text(after)
        same = after == (self.out / 'lo-before.txt').read_text()
        row('teardown', 'lo is back to its state before the run', same and not failures, failures=failures)

    def tls(self):
        t = self.work / 'tls'
        (t / 'server').mkdir(parents=True)
        (t / 'root').mkdir()
        run = lambda *a: subprocess.run([str(x) for x in a], check=True, capture_output=True)
        run('openssl', 'req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:P-256', '-nodes', '-days', '2',
            '-subj', '/CN=probe root', '-keyout', t / 'root/key.pem', '-out', t / 'root/ca.pem')
        run('openssl', 'req', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:P-256', '-nodes', '-subj', '/CN=relay.test',
            '-keyout', t / 'server/key.pem', '-out', t / 'server/request.pem')
        ext = t / 'server/ext.cnf'
        ext.write_text(f'basicConstraints=CA:FALSE\nkeyUsage=digitalSignature\nextendedKeyUsage=serverAuth\n'
                       f'subjectAltName=DNS:relay.test,IP:{NODE_IP},IP:127.0.0.1\n')
        run('openssl', 'x509', '-req', '-in', t / 'server/request.pem', '-CA', t / 'root/ca.pem', '-CAkey', t / 'root/key.pem',
            '-CAcreateserial', '-days', '2', '-extfile', ext, '-out', t / 'server/cert.pem')
        # The controller's HTTPS name, served by a local TLS front (the agent only takes plain HTTP on loopback).
        c = self.work / 'ctl-tls'
        c.mkdir(mode=0o700)
        run('openssl', 'req', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:P-256', '-nodes', '-subj', '/CN=ctl.relay-test.test',
            '-keyout', c / 'key.pem', '-out', c / 'request.pem')
        cext = c / 'ext.cnf'
        cext.write_text('basicConstraints=CA:FALSE\nkeyUsage=digitalSignature\nextendedKeyUsage=serverAuth\n'
                        'subjectAltName=DNS:ctl.relay-test.test\n')
        run('openssl', 'x509', '-req', '-in', c / 'request.pem', '-CA', t / 'root/ca.pem', '-CAkey', t / 'root/key.pem',
            '-CAcreateserial', '-days', '2', '-extfile', cext, '-out', c / 'cert.pem')
        self.ctl_cert, self.ctl_key = c / 'cert.pem', c / 'key.pem'
        for p in (t / 'server/request.pem', ext, t / 'root/ca.srl', c / 'request.pem', cext):
            p.unlink(missing_ok=True)
        (t / 'root/key.pem').unlink()
        (t / 'server/key.pem').chmod(0o600)
        for d in (t, t / 'server', t / 'root'):
            d.chmod(0o700)
        self.tls_dir, self.ca_pem = t, (t / 'root/ca.pem').read_text()
        f = self.work / 'fallback'
        f.mkdir()
        run('openssl', 'req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:P-256', '-nodes', '-days', '2',
            '-subj', '/CN=fallback.relay-test.test', '-keyout', f / 'key.pem', '-out', f / 'cert.pem')
        self.fallback_cert, self.fallback_key = f / 'cert.pem', f / 'key.pem'
        der = ssl.PEM_cert_to_DER_cert(self.fallback_cert.read_text())
        self.fallback_der_sha = hashlib.sha256(der).hexdigest()

    def stub(self, label, address, port, names, privileged=False):
        mode = self.work / f'stub-{label}.json'
        mode.write_text(json.dumps({'names': names}))
        mode.chmod(0o644)
        logf = self.out / f'dns-{label}.jsonl'
        logf.touch()
        logf.chmod(0o666)
        argv = [sys.executable, '-I', Path(__file__).with_name('dns_stub.py'), address, port, mode, logf]
        p = self.procs.start(f'dns-{label}', argv)
        return {'mode': mode, 'log': logf, 'proc': p, 'names': names}

    def stub_mode(self, s, **mode):
        s['mode'].write_text(json.dumps({'names': s['names'], **mode}))

    def stub_queries(self, s, name=None, after=None):
        out = []
        for line in s['log'].read_text().splitlines():
            q = json.loads(line)
            if (name is None or q.get('name') == name) and (after is None or q['t'] > after):
                out.append(q)
        return out

    async def controller(self):
        self.ctl_port = free_port(self.used)
        state = self.work / 'controller'
        p = self.procs.start('controller', [self.a.relay, 'server', '--listen', f'127.0.0.1:{self.ctl_port}', '--state', state],
                             env={**os.environ, 'RUST_LOG': 'relay=info,relay_platform=info'})
        await wait_port('127.0.0.1', self.ctl_port, p)
        self.ctl_tls_port = free_port(self.used)
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(self.ctl_cert, self.ctl_key)

        async def front(r, w):
            try:
                ur, uw = await asyncio.open_connection('127.0.0.1', self.ctl_port)
            except OSError:
                w.close()
                return

            async def pipe(a, b):
                try:
                    while data := await a.read(65536):
                        b.write(data)
                        await b.drain()
                except (ConnectionError, ssl.SSLError):
                    pass
                finally:
                    b.close()
            await asyncio.gather(pipe(r, uw), pipe(ur, w))
        self.ctl_front = await asyncio.start_server(front, '127.0.0.1', self.ctl_tls_port, ssl=ctx)
        api = Api(f'http://127.0.0.1:{self.ctl_port}')
        session = await api.ok('POST', '/auth/login', {'username': 'admin',
                                                        'password': (state / 'admin-password.secret').read_text().strip()})
        api.token, api.user = session['token'], session['user']['id']
        self.api = api

    async def node(self):
        created = await self.api.ok('POST', '/nodes', {'name': 'q6-node'})
        self.node_id, self.tenant = created['node']['id'], created['node']['tenant_id']
        self.enroll = self.work / 'enrollment.secret'
        self.enroll.write_text(created['enrollment_token'])
        self.enroll.chmod(0o600)
        self.agent_state = self.work / 'agent'
        self.agent_state.mkdir(mode=0o700)
        self.resolv = self.work / 'resolv.conf'
        self.resolv.write_text('nameserver 127.0.0.53\noptions timeout:2 attempts:2\n')
        self.resolv.chmod(0o644)

    def start_agent(self, tag):
        inner = ('mount --make-rprivate / && mount --bind "$0" /etc/resolv.conf && '
                 'exec env "$@"')
        argv = ['unshare', '-m', 'sh', '-c', inner, self.resolv,
                'PATH=/usr/bin:/bin',
                'RUST_LOG=relay=info,relay_platform=info,relay_platform::engine=debug',
                f'RELAY_PROTOCOL_ENGINE={self.a.singbox}',
                self.a.relay, 'agent', '--controller', f'https://ctl.relay-test.test:{self.ctl_tls_port}',
                '--ca-certificate', self.tls_dir / 'root/ca.pem',
                '--node-id', self.node_id, '--enrollment-token-file', self.enroll, '--state', self.agent_state,
                '--poll-seconds', '1', '--tls-directory', self.tls_dir]
        self.agent_started = time.time()
        return self.procs.start(f'agent-{tag}', argv)

    async def nodeview(self):
        return await self.api.node(self.node_id)

    async def until(self, what, check, seconds=30, interval=.25):
        deadline = time.monotonic() + seconds
        while time.monotonic() < deadline:
            value = await check()
            if value:
                return value
            await asyncio.sleep(interval)
        log('timed out waiting for', what)
        return None

    async def publish(self, rules):
        cfg = await self.api.ok('GET', f'/nodes/{self.node_id}/config')
        return await self.api.call('PUT', f'/nodes/{self.node_id}/config', {'expected_revision': cfg['revision'], 'rules': rules})

    async def applied(self, revision, seconds=60):
        async def check():
            n = await self.nodeview()
            return n if (n.get('applied_revision') or 0) >= revision else None
        n = await self.until(f'revision {revision}', check, seconds)
        if not n:
            n = await self.nodeview()
            raise RuntimeError(f'revision {revision} not applied: {n.get("applied_revision")} {n.get("apply_error")}')
        return n

    async def firewall_applied(self, seconds=30):
        """Waits until the node confirms the policy the controller wants now (read after the change)."""
        desired = ((await self.nodeview()).get('firewall') or {}).get('desired_hash')

        async def check():
            fw = (await self.nodeview()).get('firewall') or {}
            return fw if fw.get('state') == 'applied' and desired and fw.get('applied_hash') == desired else None
        return await self.until('firewall applied', check, seconds, .1)

    async def records(self, rule):
        view = await self.api.ok('GET', f'/nodes/{self.node_id}/blocks?rule_id={rule}')
        return view.get('blocks') or []

    async def count(self, rule, reason):
        return sum(b.get('count', 0) for b in await self.records(rule) if b.get('reason') == reason)

    def rule(self, rid, **f):
        base = {'id': rid, 'tenant_id': self.tenant, 'owner_id': self.api.user, 'name': rid,
                'listen': f'{NODE_IP}:{free_port(self.used)}', 'protocol': 'tcp', 'meter_epoch': f'epoch-{rid}',
                'enabled': True, 'targets': [], 'connect_timeout_ms': 3000}
        base.update(f)
        return base

    def gateway(self, rid, kind, allow, security=None):
        cred = {'type': kind, 'password': secrets.token_hex(16)} if kind in ('trojan', 'hysteria2') else \
            {'type': 'vless', 'uuid': '6f1d6c4a-3e1b-4c55-9f0e-6a1b2c3d4e5f'}
        public = free_port(self.used)
        r = self.rule(rid, protocol='both', protocol_gateway={
            'listen': f'{NODE_IP}:{public}', 'protocol': cred,
            'security': security or {'type': 'certificate', 'identity': 'server', 'server_name': 'relay.test'},
            'allow_private_destinations': allow})
        return r

    def singbox_client(self, r):
        gw = r['protocol_gateway']
        local = free_port(self.used)
        host, port = gw['listen'].rsplit(':', 1)
        out = {'type': gw['protocol']['type'], 'tag': 'gw', 'server': host, 'server_port': int(port),
               'password': gw['protocol']['password'],
               'tls': {'enabled': True, 'server_name': 'relay.test', 'certificate': [self.ca_pem]}}
        if out['type'] == 'hysteria2':
            out['tls']['alpn'] = ['h3']
        doc = {'log': {'level': 'warn'}, 'inbounds': [{'type': 'socks', 'tag': 'in', 'listen': '127.0.0.1', 'listen_port': local}],
               'outbounds': [out]}
        path = self.work / f'client-{r["id"]}.json'
        path.write_text(json.dumps(doc))
        path.chmod(0o600)
        p = self.procs.start(f'client-{r["id"]}', [self.a.singbox, 'run', '-c', path])
        return p, ('127.0.0.1', local)

    def ss_client(self, r):
        local = free_port(self.used)
        ss = r['inbound_shadowsocks']
        host, port = r['listen'].rsplit(':', 1)
        path = self.work / f'client-{r["id"]}.json'
        path.write_text(json.dumps({'inbounds':[{'type':'socks','listen':'127.0.0.1','listen_port':local}],
          'outbounds':[{'type':'shadowsocks','server':host,'server_port':int(port),'method':ss['method'],'password':ss['password']}]}))
        p = self.procs.start(f'client-{r["id"]}', [self.a.singbox, 'run', '-c', path])
        return p, ('127.0.0.1', local)

    # ---------- main flow
    async def run(self):
        self.add_addresses()
        self.tls()
        # Local servers.
        self.canary_port = common_free_port(CANARY_V4, CANARY_V6, self.used)
        self.echo_port = common_free_port([PRIV, '127.0.0.1'], V6_ECHO + ['::1'], self.used)
        self.canary = await Watch('canary', echo=False).start(CANARY_V4 + CANARY_V6, self.canary_port)
        self.echo = await Watch('echo', echo=True).start([PRIV] + V6_ECHO, self.echo_port)
        # A delivery that went to loopback on the echo port (e.g. the loopback half of mixed.relay-test.test).
        self.echo_canary = await Watch('echo-port-canary', echo=False).start(['127.0.0.1', '::1'], self.echo_port)
        self.loop_echo_port = common_free_port(['127.0.0.1'], [], self.used)
        self.loop_echo = await Watch('loop-echo', echo=True).start(['127.0.0.1'], self.loop_echo_port)
        self.b1_port = common_free_port([PRIV], [], self.used)
        self.b1_echo = await Watch('b1-echo', echo=True).start([PRIV], self.b1_port)
        self.site_port = common_free_port([PRIV, '127.0.0.1'], [], self.used)
        self.site = await TlsSite(self.fallback_cert, self.fallback_key).start(PRIV, self.site_port)
        self.site_canary = await Watch('site-canary', echo=False).start(['127.0.0.1'], self.site_port)
        self.upstream = await Upstream().start()
        row('setup', 'local servers', True, canary_port=self.canary_port, echo_port=self.echo_port,
            loop_echo_port=self.loop_echo_port, b1_port=self.b1_port, site_port=self.site_port, upstream_port=self.upstream.port)
        # DNS stubs.
        self.sys = self.stub('system-127.0.0.53', '127.0.0.53', 53, STUB_NAMES, privileged=True)
        self.az = self.stub('azure-168.63.129.16', AZURE, 5353, {'*.az.relay-test.test': [PRIV], 'loop.az.relay-test.test': ['127.0.0.1']})
        b2names = {'*.b2.relay-test.test': [PRIV]}
        self.dns_a = self.stub('b2-A-10.255.77.2', DNS_A, 5301, b2names)
        self.dns_b = self.stub('b2-B-10.255.77.3', DNS_B, 5301, b2names)
        await asyncio.sleep(1)
        for s in (self.sys, self.az, self.dns_a, self.dns_b):
            if s['proc'].poll() is not None:
                raise RuntimeError(f'DNS stub exited: {s["log"]}')
        # Controller, node, agent.
        await self.controller()
        await self.node()
        self.start_agent('1')
        seen = await self.until('agent to connect by name', lambda: self._seen(), 40)
        ctl_q = self.stub_queries(self.sys, 'ctl.relay-test.test')
        row('no-harm', 'agent reaches the controller by a name only 127.0.0.53 knows (agent system resolver)',
            bool(seen) and bool(ctl_q), queries=len(ctl_q), first=ctl_q[:2])
        await self.build_rules()
        await self.matrix()
        await self.bind_rows()
        await self.no_harm()
        await self.reality()
        await self.b1()
        await self.b2()
        await self.no_relaxation_via_api()

    async def _seen(self):
        n = await self.nodeview()
        # The first heartbeat negotiates capabilities. Only a subsequent
        # sync advertises the upstream proxy required by this fixture.
        return n.get('egress_proxy_support') and n['last_seen_ms'] / 1000 > self.agent_started - 1

    async def build_rules(self):
        self.token = secrets.token_hex(12)
        token_sha = hashlib.sha256(self.token.encode()).hexdigest()
        R = {}
        for sw, allow in (('on', True), ('off', False)):
            R[f'socks-{sw}'] = self.rule(f'socks-{sw}', protocol='both', inbound_socks5={
                'username': None, 'password': None, 'allow_private_destinations': allow})
            R[f'connect-{sw}'] = self.rule(f'connect-{sw}', inbound_http_connect={
                'username': None, 'password': None, 'allow_private_destinations': allow})
            R[f'h2-{sw}'] = self.rule(f'h2-{sw}', inbound_http2_connect={
                'username': None, 'password': None, 'bearer_token_sha256': [token_sha],
                'allow_private_destinations': allow, 'max_concurrent_streams': 64, 'socket_buffer_bytes': None})
            R[f'ss-{sw}'] = self.rule(f'ss-{sw}', protocol='both', inbound_shadowsocks={
                'method': '2022-blake3-aes-128-gcm', 'password': base64.b64encode(secrets.token_bytes(16)).decode(),
                'allow_private_destinations': allow, 'udp_over_tcp': False})
            R[f'trojan-{sw}'] = self.gateway(f'trojan-{sw}', 'trojan', allow)
            R[f'hy2-{sw}'] = self.gateway(f'hy2-{sw}', 'hysteria2', allow)
        # Owner-configured destinations.
        R['fixed-loop'] = self.rule('fixed-loop', protocol='both', targets=[{'address': f'127.0.0.1:{self.loop_echo_port}', 'weight': 1}])
        R['health-loop'] = self.rule('health-loop', targets=[{'address': f'127.0.0.1:{self.loop_echo_port}', 'weight': 1}],
                                     health_check={'interval_ms': 1000, 'timeout_ms': 800, 'unhealthy_threshold': 2,
                                                   'healthy_threshold': 1, 'tcp': {'kind': 'connect'}})
        R['egress-on'] = self.rule('egress-on', inbound_socks5={'username': None, 'password': None, 'allow_private_destinations': True},
                                   egress_proxy={'kind': 'socks5', 'servers': [f'127.0.0.1:{self.upstream.port}']})
        R['dns-az'] = self.rule('dns-az', protocol='both', inbound_socks5={'username': None, 'password': None, 'allow_private_destinations': True},
                                dns_cache={'servers': [f'{AZURE}:5353']})
        # B.1 and B.2.
        R['b1-health'] = self.rule('b1-health', targets=[{'address': f'{PRIV}:{self.b1_port}', 'weight': 1}],
                                   health_check={'interval_ms': 1000, 'timeout_ms': 800, 'unhealthy_threshold': 2,
                                                 'healthy_threshold': 1, 'tcp': {'kind': 'connect'}})
        R['b2'] = self.rule('b2', inbound_http_connect={'username': None, 'password': None, 'allow_private_destinations': True},
                            dns_cache={'servers': [f'{DNS_A}:5301', f'{DNS_B}:5301'], 'max_ttl_secs': 1, 'negative_max_ttl_secs': 1},
                            connect_timeout_ms=30000)
        # Reality gateways that must save.
        self.reality_key = base64.urlsafe_b64encode(secrets.token_bytes(32)).decode().rstrip('=')
        rs = lambda handshake: {'type': 'reality', 'server_name': 'www.fallback.test', 'handshake': handshake,
                                'private_key': self.reality_key, 'short_id': '0123abcd'}
        R['reality-on'] = self.gateway('reality-on', 'vless', True, rs(f'{PRIV}:{self.site_port}'))
        R['reality-off'] = self.gateway('reality-off', 'vless', False, rs(f'{PRIV}:{self.site_port}'))
        R['reality-loopname'] = self.gateway('reality-loopname', 'vless', True, rs(f'loop.relay-test.test:{self.site_port}'))
        self.R = R
        code, body = await self.publish(list(R.values()))
        row('setup', 'publish every rule (incl. Reality with a literal private handshake and the switch off)', code == 200,
            code=code, error=None if code == 200 else body)
        if code != 200:
            raise RuntimeError(f'publish failed: {body}')
        n = await self.applied(body['revision'])
        row('setup', 'agent applied the revision', not n.get('apply_error'), revision=body['revision'], apply_error=n.get('apply_error'))
        # Clients.
        self.front = {}
        for rid, r in R.items():
            if rid.startswith('ss-'):
                p, addr = self.ss_client(r)
            elif rid.startswith(('trojan-', 'hy2-')):
                p, addr = self.singbox_client(r)
            else:
                continue
            await wait_port(*addr, p)
            self.front[rid] = addr
        await asyncio.sleep(1)

    def listen(self, rid):
        host, port = self.R[rid]['listen'].rsplit(':', 1)
        return host, int(port)

    async def probe(self, rid, transport, host, port, payload):
        if transport == 'tcp':
            if rid.startswith(('socks-', 'egress-', 'dns-az')):
                return await socks_tcp(self.listen(rid), host, port, payload)
            if rid.startswith(('connect-', 'b2')):
                return await http_connect(self.listen(rid), host, port, payload, timeout=40 if rid == 'b2' else 8)
            if rid.startswith('h2-'):
                return await h2_connect(self.listen(rid), host, port, payload, self.token)
            return await socks_tcp(self.front[rid], host, port, payload)
        proxy = self.listen(rid) if rid.startswith(('socks-', 'dns-az')) else self.front[rid]
        return await socks_udp(proxy, host, port, payload, wait=3.0)

    async def one(self, phase, rid, transport, host, expect, port=None, reason='destination_denied'):
        port = port or (self.canary_port if expect == 'refuse' else self.echo_port)
        payload = f'q6-{rid}-{transport}-{len(ROWS)}'.encode()
        before = await self.count(rid, reason)
        cm, em, ecm = self.canary.mark(), self.echo.mark(), self.echo_canary.mark()
        outcome = await self.probe(rid, transport, host, port, payload)
        if expect == 'refuse':
            after = await self.until('block record', lambda: self._grew(rid, reason, before), 8, .2) or await self.count(rid, reason)
            await asyncio.sleep(.2)
            canary = self.canary.since(cm)
            early = host in ('0.0.0.0', '::', '224.0.0.1', '239.255.255.250', 'ff02::1')
            if early and after == before:
                row(phase, f'no block record for non-unicast {rid} {transport} {host}', None)
            ok = outcome != 'delivered' and (early or after > before) and not canary
            row(phase, f'{rid} {transport} -> {authority(host, port)} refused', ok, outcome=outcome,
                blocks=f'{before}->{after}', canary=canary, recorded=after > before)
        else:
            await asyncio.sleep(.6)
            after = await self.count(rid, reason)
            got = [h for h in self.echo.since(em) if h.get('data', '').encode('latin1') == payload]
            loopback = self.echo_canary.since(ecm)
            ok = outcome == 'delivered' and after == before and bool(got) and not loopback
            row(phase, f'{rid} {transport} -> {authority(host, port)} delivered', ok, outcome=outcome,
                blocks=f'{before}->{after}', echo_at=[h['local'] for h in got], canary=self.canary.since(cm),
                loopback_on_echo_port=loopback)
        return ok

    async def _grew(self, rid, reason, before):
        n = await self.count(rid, reason)
        return n if n > before else None

    async def matrix(self):
        P = 'q6-matrix'
        plan = [('socks', 'tcp'), ('socks', 'udp'), ('connect', 'tcp'), ('h2', 'tcp'), ('ss', 'tcp'), ('ss', 'udp'),
                ('trojan', 'tcp'), ('trojan', 'udp'), ('hy2', 'tcp'), ('hy2', 'udp')]
        async def check(proto, transport):
            for host in REFUSED_ALWAYS:
                await self.one(P, f'{proto}-on', transport, host, 'refuse')
            for host in ALLOWED_ON:
                await self.one(P, f'{proto}-on', transport, host, 'deliver')
            for host in REFUSED_OFF:
                await self.one(P, f'{proto}-off', transport, host, 'refuse')
            for host in ALLOWED_OFF:
                await self.one(P, f'{proto}-off', transport, host, 'deliver')
        for transport in ('tcp', 'udp'):
            await asyncio.gather(*(check(proto, t) for proto, t in plan if t == transport))
        row(P, 'canaries saw nothing during the whole matrix', not self.canary.hits and not self.echo_canary.hits,
            canary_total=len(self.canary.hits), echo_port_loopback_total=len(self.echo_canary.hits))

    async def bind_rows(self):
        P = 'q6-bind'
        for peer, expect in (('127.0.0.1', 'refuse'), (PRIV, 'accept'), ('127.0.0.1', 'refuse')):
            before = await self.count('socks-on', 'destination_denied')
            r, w = await greet(self.listen('socks-on'))
            try:
                w.write(b'\x05\x02\x00\x01\x00\x00\x00\x00\x00\x00')
                await w.drain()
                code1, bhost, bport = await asyncio.wait_for(read_socks_reply(r), 5)
                if bhost in ('0.0.0.0', '::'):
                    bhost = NODE_IP
                pr, pw = await asyncio.wait_for(asyncio.open_connection(bhost, bport, local_addr=(peer, 0)), 5)
                try:
                    code2, _, _ = await asyncio.wait_for(read_socks_reply(r), 8)
                    second = f'reply:{code2}'
                except asyncio.IncompleteReadError:
                    second = 'closed'
                except TimeoutError:
                    second = 'timeout'
                pw.close()
            finally:
                w.close()
            if expect == 'refuse':
                await asyncio.sleep(2)
                after = await self.count('socks-on', 'destination_denied')
                every = {b.get('reason'): b.get('count') for b in await self.records('socks-on')}
                row(P, f'SOCKS5 BIND, peer from {peer} refused (allow_private on)', second != 'reply:0',
                    first=code1, second=second, recorded=after > before)
                row(P, f'OBSERVE: block record for the refused BIND peer from {peer}', None,
                    destination_denied=f'{before}->{after}', records_by_reason=every)
            else:
                after = await self.count('socks-on', 'destination_denied')
                row(P, f'SOCKS5 BIND, peer from {peer} accepted (allow_private on)', second == 'reply:0' and after == before,
                    first=code1, second=second, blocks=f'{before}->{after}')

    async def no_harm(self):
        P = 'no-harm'
        # Fixed loopback target, TCP and UDP.
        payload = b'fixed-tcp-probe'
        m = self.loop_echo.mark()
        ok = await raw_echo(self.listen('fixed-loop'), payload)
        row(P, 'fixed target 127.0.0.1, TCP', ok and any(h['kind'] == 'tcp' for h in self.loop_echo.since(m)), delivered=ok)
        ok = await raw_udp_echo(self.listen('fixed-loop'), b'fixed-udp-probe')
        row(P, 'fixed target 127.0.0.1, UDP', ok, delivered=ok)
        # Health check on loopback.
        async def healthy():
            h = await self.api.ok('GET', f'/nodes/{self.node_id}/health')
            rep = [x for x in h.get('reports', []) if x.get('rule_id') == 'health-loop']
            return rep if rep and all(x.get('status') == 'healthy' for x in rep) else None
        rep = await self.until('loopback health check healthy', healthy, 20)
        if not rep:
            h = await self.api.ok('GET', f'/nodes/{self.node_id}/health')
            rep = [x for x in h.get('reports', []) if x.get('rule_id') == 'health-loop']
        row(P, 'health check of a 127.0.0.1 target is healthy', bool(rep) and all(x.get('status') == 'healthy' for x in rep),
            reports=[{k: x.get(k) for k in ('target_address', 'status', 'selection_reason', 'window_failures')} for x in rep or []])
        # Upstream proxy on loopback.
        a0 = len(self.upstream.asked)
        await self.one(P, 'egress-on', 'tcp', PRIV, 'deliver')
        asked = self.upstream.asked[a0:]
        row(P, 'upstream proxy at 127.0.0.1 is used for a private destination', any(x['host'] == PRIV for x in asked), asked=asked)
        for host in ('127.0.0.1', '::ffff:127.0.0.1', '169.254.169.254'):
            a0 = len(self.upstream.asked)
            await self.one(P, 'egress-on', 'tcp', host, 'refuse')
            row(P, f'egress-on: {host} refused before the upstream is asked', len(self.upstream.asked) == a0,
                asked=self.upstream.asked[a0:])
        # Section 8.4 observation (not a 1a failure): names with allow_private on and an empty allowlist.
        for name in ('localhost', 'loop.relay-test.test'):
            a0, cm = len(self.upstream.asked), self.canary.mark()
            before = await self.count('egress-on', 'destination_denied')
            outcome = await socks_tcp(self.listen('egress-on'), name, self.canary_port, b'egress-name-probe')
            await asyncio.sleep(1.5)
            row(P, f'OBSERVE 8.4: egress-on, name {name} (allow_private on, no allowlist, rule owned by system_admin)', None,
                outcome=outcome, upstream_asked=self.upstream.asked[a0:], canary=self.canary.since(cm),
                blocks=f'{before}->{await self.count("egress-on", "destination_denied")}')
        # System resolver at 127.0.0.53 for a rule without dns_cache.
        q0 = time.time()
        await self.one(P, 'socks-on', 'tcp', 'fresh1.sys.relay-test.test', 'deliver')
        q = self.stub_queries(self.sys, 'fresh1.sys.relay-test.test')
        row(P, 'rule without dns_cache resolves through the system resolver 127.0.0.53', bool(q), queries=q)
        # dns_cache on 168.63.129.16.
        await self.one(P, 'dns-az', 'tcp', 'a1.az.relay-test.test', 'deliver')
        q = self.stub_queries(self.az, 'a1.az.relay-test.test')
        row(P, 'dns_cache server 168.63.129.16:5353 answers (TCP request)', bool(q), queries=q)
        await self.one(P, 'dns-az', 'udp', 'a2.az.relay-test.test', 'deliver')
        q = self.stub_queries(self.az, 'a2.az.relay-test.test')
        row(P, 'dns_cache server 168.63.129.16:5353 answers (UDP request)', bool(q), queries=q)
        await self.one(P, 'dns-az', 'tcp', 'loop.az.relay-test.test', 'refuse')

    async def reality(self):
        P = 'reality'
        base = list(self.R.values())
        rs = lambda handshake: {'type': 'reality', 'server_name': 'www.fallback.test', 'handshake': handshake,
                                'private_key': self.reality_key, 'short_id': '0123abcd'}
        for handshake, allow, expect in (('127.0.0.1:443', True, 'reject'), ('[::1]:443', True, 'reject'),
                                         ('[::ffff:127.0.0.1]:443', True, 'reject'), ('169.254.169.254:443', True, 'reject'),
                                         ('[fe80::1]:443', True, 'reject'), ('168.63.129.16:443', True, 'reject'),
                                         ('[64:ff9b::7f00:1]:443', True, 'reject'), ('0.0.0.0:443', True, 'reject'),
                                         ('10.255.77.1:443', False, 'accept'), ('192.168.1.1:443', False, 'accept')):
            candidate = self.gateway('reality-save', 'vless', allow, rs(handshake))
            cfg = await self.api.ok('GET', f'/nodes/{self.node_id}/config')
            code, body = await self.publish(base + [candidate])
            if code == 200:
                # Put the running set back.
                await self.applied(body['revision'])
                code2, body2 = await self.publish(base)
                await self.applied(body2['revision'])
            ok = (code == 200) if expect == 'accept' else (400 <= code < 500)
            row(P, f'save Reality handshake {handshake} (allow_private {allow}) -> {expect}', ok, code=code,
                error=None if code == 200 else (body.get('error') if isinstance(body, dict) else body))
        # Run time.
        for rid, expect in (('reality-on', 'fallback'), ('reality-off', 'refuse'), ('reality-loopname', 'refuse')):
            gw = self.R[rid]['protocol_gateway']['listen'].rsplit(':', 1)
            sm, cm = len(self.site.hits), self.site_canary.mark()
            before = await self.count(rid, 'destination_denied')
            usage0 = await self.usage(rid)
            result = await tls_peer(gw[0], int(gw[1]), 'www.fallback.test')
            await asyncio.sleep(2.5)
            after = await self.count(rid, 'destination_denied')
            if expect == 'fallback':
                usage1 = await self.until('usage', lambda: self._usage_grew(rid, usage0), 20) or await self.usage(rid)
                ok = result.get('cert_sha256') == self.fallback_der_sha and len(self.site.hits) > sm and after == before
                row(P, f'{rid}: unauthenticated TLS falls back to {PRIV}:{self.site_port}', ok, result=result,
                    site_hits=len(self.site.hits) - sm, blocks=f'{before}->{after}')
                row(P, f'{rid}: fallback bytes are metered on the rule', usage1[0] + usage1[1] > usage0[0] + usage0[1],
                    usage_before=usage0, usage_after=usage1)
            else:
                after = await self.until('reality block', lambda: self._grew(rid, 'destination_denied', before), 8, .2) or after
                ok = result.get('cert_sha256') != self.fallback_der_sha and len(self.site.hits) == sm \
                    and not self.site_canary.since(cm) and after > before
                row(P, f'{rid}: fallback refused at run time', ok, result=result, site_hits=len(self.site.hits) - sm,
                    loopback_site_canary=self.site_canary.since(cm), blocks=f'{before}->{after}',
                    records=[{k: b.get(k) for k in ('reason', 'detail', 'count')} for b in await self.records(rid)])

    async def usage(self, rid):
        rows = await self.api.ok('GET', '/usage')
        for r in rows:
            if r.get('rule_id') == rid and r.get('node_id') == self.node_id:
                return (r.get('upload_bytes', 0), r.get('download_bytes', 0))
        return (0, 0)

    async def _usage_grew(self, rid, before):
        u = await self.usage(rid)
        return u if sum(u) > sum(before) else None

    async def outbound_set(self, rules):
        body = {'name': 'probe outbound', 'scope': 'system', 'direction': 'outbound', 'default_action': 'allow', 'rules': rules}
        if not hasattr(self, 'out_set'):
            self.out_set = (await self.api.ok('POST', '/firewall/sets', body))['id']
            await self.api.ok('PUT', f'/nodes/{self.node_id}/firewall', {'inbound_set_id': None, 'outbound_set_id': self.out_set})
        else:
            await self.api.ok('PUT', f'/firewall/sets/{self.out_set}', body)
        t = time.time()
        fw = await self.firewall_applied()
        if not fw:
            raise RuntimeError(f'outbound set not confirmed: {(await self.nodeview()).get("firewall")}')
        return t, time.time(), fw

    async def b1(self):
        P = 'B.1'
        async def status():
            h = await self.api.ok('GET', f'/nodes/{self.node_id}/health')
            return [x for x in h.get('reports', []) if x.get('rule_id') == 'b1-health']
        async def until_status(want):
            async def check():
                rep = await status()
                return rep if rep and all(x.get('status') == want for x in rep) else None
            return await self.until(f'b1 {want}', check, 30)
        rep = await until_status('healthy')
        row(P, 'before: health check of 10.255.77.1 target healthy', bool(rep), reports=rep)
        t, t1, fw = await self.outbound_set([{'action': 'deny', 'match': {'destinations': [f'{PRIV}/32'], 'ports': [str(self.b1_port)]}}])
        row(P, 'outbound set denying the target is applied', bool(fw), firewall=fw, seconds=round(t1 - t, 2))
        m = self.b1_echo.mark()
        rep = await until_status('unhealthy')
        row(P, 'denied by the server outbound set: health check unhealthy', bool(rep),
            reports=rep or await status(), probes_reaching_target_after_apply=[h for h in self.b1_echo.since(m) if h['t'] > t1 + 1])
        t, t1, fw = await self.outbound_set([{'action': 'deny', 'match': {'ports': ['1']}}])
        rep = await until_status('healthy')
        row(P, 'set released: health check healthy again', bool(rep), reports=rep or await status())

    async def b2(self):
        P = 'B.2'
        deny = lambda *servers: [{'action': 'deny', 'match': {'destinations': [f'{s}/32'], 'ports': ['5301']}} for s in servers] \
            or [{'action': 'deny', 'match': {'ports': ['1']}}]

        async def resolve(name):
            return await self.one(P, 'b2', 'tcp', name, 'deliver')

        def asked(name):
            return {'A': self.stub_queries(self.dns_a, name), 'B': self.stub_queries(self.dns_b, name)}

        await self.outbound_set(deny())
        await resolve('n1.b2.relay-test.test')
        q = asked('n1.b2.relay-test.test')
        row(P, 'baseline: both servers admitted, resolution works', bool(q['A'] or q['B']),
            A=len(q['A']), B=len(q['B']))
        t, t1, fw = await self.outbound_set(deny(DNS_A))
        await resolve('n2.b2.relay-test.test')
        q = asked('n2.b2.relay-test.test')
        row(P, 'A refused by the outbound set, no rule change: next resolution uses only B', not q['A'] and bool(q['B']),
            A=q['A'], B=len(q['B']), apply_seconds=round(t1 - t, 2))
        t, t1, fw = await self.outbound_set(deny())
        for i in range(3, 8):
            name = f'n{i}.b2.relay-test.test'
            await resolve(name)
            if asked(name)['A']:
                break
        q = asked(name)
        row(P, 'set released: A is asked again', bool(q['A']), query_name=name, A=len(q['A']), B=len(q['B']))
        # Every server refused: fail closed with a firewall record.
        t, t1, fw = await self.outbound_set(deny(DNS_A, DNS_B))
        before = await self.count('b2', 'firewall')
        payload = b'b2-all-refused'
        outcome = await http_connect(self.listen('b2'), 'n9.b2.relay-test.test', self.echo_port, payload, timeout=40)
        after = await self.until('firewall record', lambda: self._grew('b2', 'firewall', before), 10, .2) or before
        q = asked('n9.b2.relay-test.test')
        recs = [{k: b.get(k) for k in ('reason', 'detail', 'count')} for b in await self.records('b2') if b.get('reason') == 'firewall']
        row(P, 'all servers refused: fails closed, firewall record, no server asked',
            outcome != 'delivered' and after > before and not q['A'] and not q['B'],
            outcome=outcome, blocks=f'{before}->{after}', records=recs, A=len(q['A']), B=len(q['B']))
        # In flight: both servers silent, A refused mid-resolution, B answers only after that.
        await self.outbound_set(deny())
        self.stub_mode(self.dns_a, silent=True)
        self.stub_mode(self.dns_b, silent=True)
        name = 'inflight.b2.relay-test.test'
        task = asyncio.create_task(http_connect(self.listen('b2'), name, self.echo_port, b'b2-in-flight', timeout=45))
        started = time.time()
        await self.until('first queries', lambda: self._has(name), 10, .1)
        first = asked(name)
        t, t1, fw = await self.outbound_set(deny(DNS_A))
        self.stub_mode(self.dns_b, answer_after=t1)
        outcome = await task
        q = asked(name)
        late_a = [x for x in q['A'] if x['t'] > t1]
        row(P, 'in flight: after A is refused, A gets no new query; B answers', not late_a and outcome == 'delivered',
            outcome=outcome, started=started, change_requested=t, change_applied=t1,
            A_times=[round(x['t'] - started, 2) for x in q['A']], B_times=[round(x['t'] - started, 2) for x in q['B']],
            B_answered=[x['answered'] for x in q['B']], first_A=len(first['A']), first_B=len(first['B']))
        self.stub_mode(self.dns_a)
        self.stub_mode(self.dns_b)
        # The agent's own system resolver is not judged by the rule set.
        t, t1, fw = await self.outbound_set([{'action': 'deny', 'match': {'destinations': ['127.0.0.53/32', f'{AZURE}/32']}}])
        await self.one(P, 'socks-on', 'tcp', 'fresh2.sys.relay-test.test', 'deliver')
        q = self.stub_queries(self.sys, 'fresh2.sys.relay-test.test')
        row(P, 'outbound set denies 127.0.0.53: a rule without dns_cache still resolves through it', bool(q), queries=len(q))
        before = await self.count('dns-az', 'firewall')
        outcome = await socks_tcp(self.listen('dns-az'), 'a3.az.relay-test.test', self.echo_port, b'az-refused')
        after = await self.until('az firewall record', lambda: self._grew('dns-az', 'firewall', before), 10, .2) or before
        row(P, 'same set denies 168.63.129.16: dns_cache rule fails closed with a firewall record',
            outcome != 'delivered' and after > before and not self.stub_queries(self.az, 'a3.az.relay-test.test'),
            outcome=outcome, blocks=f'{before}->{after}')
        # Restart the agent under this set: it must find the controller through 127.0.0.53 again.
        self.procs.stop('agent-1')
        restart = time.time()
        self.start_agent('2')
        seen = await self.until('agent to come back', lambda: self._seen(), 40)
        q = [x for x in self.stub_queries(self.sys, 'ctl.relay-test.test') if x['t'] > restart]
        row(P, 'agent restarted while the set denies 127.0.0.53 reaches the controller by name through it',
            bool(seen) and bool(q), queries_after_restart=len(q))
        await self.outbound_set(deny())

    async def _has(self, name):
        return bool(self.stub_queries(self.dns_a, name) or self.stub_queries(self.dns_b, name))

    async def no_relaxation_via_api(self):
        P = 'no-test-gate'
        base = list(self.R.values())
        for where, mutate in (
                ('rule top level', lambda r: r.update(dest_gate='allow_loopback_for_tests')),
                ('rule top level (variant name)', lambda r: r.update(gate='AllowLoopbackForTests')),
                ('inbound_socks5', lambda r: r['inbound_socks5'].update(gate='allow_loopback_for_tests')),
                ('inbound_socks5 (allow_loopback)', lambda r: r['inbound_socks5'].update(allow_loopback=True))):
            candidate = json.loads(json.dumps(self.R['socks-on']))
            mutate(candidate)
            code, body = await self.publish([candidate if r['id'] == 'socks-on' else r for r in base])
            row(P, f'publish with an unknown gate field in {where} is refused', 400 <= code < 500, code=code,
                error=body.get('error') if isinstance(body, dict) else body)
            if code == 200:
                await self.applied(body['revision'])
                await self.publish(base)


async def raw_echo(addr, payload):
    try:
        r, w = await asyncio.wait_for(asyncio.open_connection(*addr), 3)
        w.write(payload)
        await w.drain()
        ok = await asyncio.wait_for(r.readexactly(len(payload)), 5) == payload
        w.close()
        return ok
    except (OSError, TimeoutError, asyncio.IncompleteReadError):
        return False


async def raw_udp_echo(addr, payload):
    loop = asyncio.get_running_loop()
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.setblocking(False)
    try:
        await loop.sock_sendto(s, payload, addr)
        return await asyncio.wait_for(loop.sock_recv(s, 65535), 3) == payload
    except (OSError, TimeoutError):
        return False
    finally:
        s.close()


async def tls_peer(host, port, sni):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    try:
        r, w = await asyncio.wait_for(asyncio.open_connection(host, port, ssl=ctx, server_hostname=sni), 10)
    except (OSError, TimeoutError, ssl.SSLError) as e:
        return {'error': f'{type(e).__name__}: {e}'[:200]}
    der = w.get_extra_info('ssl_object').getpeercert(binary_form=True)
    try:
        w.write(b'GET / HTTP/1.1\r\nHost: www.fallback.test\r\n\r\n')
        await w.drain()
        body = await asyncio.wait_for(r.read(4096), 5)
    except (OSError, TimeoutError, ssl.SSLError):
        body = b''
    w.close()
    return {'cert_sha256': hashlib.sha256(der).hexdigest() if der else None, 'reply': body[-2:].decode('latin1')}


async def main_async(a):
    probe = Probe(a)
    loop = asyncio.get_running_loop()
    task = asyncio.current_task()
    for sig in (signal.SIGTERM, signal.SIGINT):
        loop.add_signal_handler(sig, task.cancel)
    failed = None
    try:
        await probe.run()
    except BaseException as e:  # noqa: BLE001 - record and clean up on every exit path
        failed = f'{type(e).__name__}: {e}'
        row('run', 'probe finished without an exception', False, error=failed[:2000])
    finally:
        loop.remove_signal_handler(signal.SIGTERM)
        loop.remove_signal_handler(signal.SIGINT)
        try:
            codes = probe.procs.stop_all()
        finally:
            probe.remove_addresses()
        row('teardown', 'processes stopped', None, exit_codes=codes)
    return failed


def main():
    global OUT
    p = argparse.ArgumentParser()
    p.add_argument('--relay', type=Path, required=True)
    p.add_argument('--singbox', type=Path, required=True)
    p.add_argument('--work', type=Path, required=True)
    p.add_argument('--out', type=Path, required=True)
    p.add_argument('--quick', action='store_true', help='smoke run: three destinations per class')
    a = p.parse_args()
    if a.quick:
        global REFUSED_ALWAYS, ALLOWED_ON, REFUSED_OFF, ALLOWED_OFF
        REFUSED_ALWAYS, ALLOWED_ON = ['127.0.0.1', '::ffff:169.254.169.254', 'loop.relay-test.test'], [PRIV, 'mixed.relay-test.test', '2003::1']
        REFUSED_OFF, ALLOWED_OFF = [PRIV, AZURE], ['2001:4860:4860::8888']
    a.work.mkdir(mode=0o700)
    a.out.mkdir(parents=True)
    (a.out / 'process-logs').mkdir()
    OUT = a.out
    binaries = {k: {'path': str(v), 'sha256': hashlib.sha256(v.read_bytes()).hexdigest()} for k, v in
                (('relay', a.relay), ('singbox', a.singbox))}
    row('setup', 'binaries', None, **binaries)
    failed = asyncio.run(main_async(a))
    shutil.rmtree(a.work, ignore_errors=True)
    total = [r for r in ROWS if r['passed'] is not None]
    summary = {'checks': len(total), 'passed': sum(r['passed'] for r in total), 'failed': [r['check'] for r in total if not r['passed']],
               'notes': [r['check'] for r in ROWS if r['passed'] is None], 'error': failed, 'binaries': binaries}
    for phase in ('q6-matrix', 'q6-bind'):
        refused = [r for r in total if r['phase'] == phase and r['passed'] and 'recorded' in r]
        summary[phase] = {'with_record': sum(r['recorded'] for r in refused),
                          'without_record': sum(not r['recorded'] for r in refused)}
        log(phase, 'successful refusals', summary[phase])
    (a.out / 'summary.json').write_text(json.dumps(summary, indent=1))
    log('SUMMARY', json.dumps({k: summary[k] for k in ('checks', 'passed', 'error')}), 'failed:', len(summary['failed']))
    sys.exit(0 if not summary['failed'] and not failed else 1)


if __name__ == '__main__':
    main()
