"""Actual controller, agent and kernel peer. Requires a fresh Linux network namespace."""
import os
import runpy
import secrets
import select
import signal
import socket
import sqlite3
import subprocess as sp
import sys
import tempfile
import threading
import struct
import time
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'scripts'))
import check_subscriptions as relay

fixture = runpy.run_path(str(Path(__file__).with_name('wireguard-egress.py')))
run, enter, namespace = (fixture[k] for k in ('run', 'enter', 'namespace'))


def benchmark(stack, agent, listener, outer, client, api, path, wait, mode):
    os.setns(outer.fileno(), os.CLONE_NEWNET)
    run('taskset -apc 4-7 ' + str(agent.pid))
    if mode != 'memory':
        run('tc qdisc add dev lo root netem limit 10000 delay 7ms rate 1gbit')
    print(run('ss -ulnm sport = :51821'), flush=True)
    enter(client)
    listener.settimeout(8)

    def pair():
        c = stack.enter_context(socket.socket())
        c.settimeout(8)
        c.connect(listener.getsockname())
        t, addr = listener.accept()
        stack.enter_context(t)
        assert addr[0] == '11.22.33.1'
        t.settimeout(8)
        return c, t

    def peak():
        return next(line.strip() for line in Path(f'/proc/{agent.pid}/status').read_text().splitlines()
                    if line.startswith('VmHWM:'))

    if mode == 'memory':
        pairs = [pair() for _ in range(1000)]
        for c, t in pairs[:4]:
            with t.makefile('rb') as stream:
                for _ in range(64):
                    c.sendall(bytes(65536))
                    assert stream.read(65536) == bytes(65536)
        os.setns(outer.fileno(), os.CLONE_NEWNET)
        wait(lambda: api(path)['udp']['reserved_bytes'] >= 1000 * 224 * 1024)
        print('1000 connections', api(path)['udp'], peak(), flush=True)
        enter(client)
        for _ in range(200):
            try:
                pairs.append(pair())
            except TimeoutError:
                break
        os.setns(outer.fileno(), os.CLONE_NEWNET)
        wait(lambda: api(path)['udp']['memory_refused'])
        status = api(path)['udp']
        assert status['reserved_bytes'] <= 256 << 20
        print(len(pairs), status, peak(), flush=True)
        for c, t in pairs:
            c.close()
            t.close()
        wait(lambda: not api(path)['udp']['reserved_bytes'])
        enter(client)
        c, t = pair()
        c.sendall(b'new')
        assert t.recv(3) == b'new'
        print('pool recovered')
        return

    pairs = [pair() for _ in range(int(mode[2:] if mode.startswith('up') else mode[4:]))]
    receivers = []
    def send(sock):
        block = os.urandom(131072)
        try:
            while True:
                sock.sendall(block)
        except OSError:
            return

    for c, t in pairs:
        tx, rx = (c, t) if mode.startswith('up') else (t, c)
        receivers.append(rx)
        threading.Thread(target=send, args=(tx,), daemon=True).start()

    def sample():
        cpu = sum(map(int, Path(f'/proc/{agent.pid}/stat').read_text().split()[13:15])) / os.sysconf('SC_CLK_TCK')
        rows = [x.split() for x in Path(f'/proc/{agent.pid}/net/snmp').read_text().splitlines() if x.startswith('Udp:')]
        retrans = sum(struct.unpack_from('I', c.getsockopt(socket.IPPROTO_TCP, socket.TCP_INFO, 256), 100)[0] for c, _ in pairs)
        return cpu, int(dict(zip(*rows))['RcvbufErrors']), retrans

    for seconds in (5, int(os.getenv('MEASURE_SECONDS', '60'))):
        count = 0
        cpu, drops, retrans = sample()
        start = time.monotonic()
        while time.monotonic() - start < seconds:
            ready = select.select(receivers, [], [], 8)[0]
            assert ready
            for rx in ready:
                data = rx.recv(262144)
                assert data
                count += len(data)
        elapsed = time.monotonic() - start
        end, lost, repeated = sample()
        print(mode, seconds, 'Mbps', round(count * 8 / elapsed / 1e6, 2), 'CPU%', round((end - cpu) * 100 / elapsed, 2),
              'UDP drops', lost - drops, 'client retrans', repeated - retrans, peak(), flush=True)
    os.setns(outer.fileno(), os.CLONE_NEWNET)
    print(api(path)['udp'], flush=True)


def main(stack, binary):
    if not __debug__ or os.getuid() != 0 or socket.if_nameindex() != [(1, 'lo')]:
        raise SystemExit('requires unshare -Urn with assertions')
    work = Path(stack.enter_context(tempfile.TemporaryDirectory(dir='/dev/shm')))

    def memory(text):
        fd = os.memfd_create('fixture')
        stack.callback(os.close, fd)
        os.write(fd, text.encode())
        os.lseek(fd, 0, 0)
        return Path(f'/proc/{os.getpid()}/fd/{fd}')

    target, client = namespace(stack), namespace(stack)
    outer = stack.enter_context(open('/proc/self/ns/net', 'rb'))
    run('ip link set lo up')
    mode = sys.argv[2] if len(sys.argv) == 3 else 'policy'
    awg = mode in ('mihomo', 'mihomo-cold', 'mihomo-clean', 'amneziawg-go')
    browser = mode in ('browser', 'browser-udp')
    if awg or browser:
        run(f'ip link add link0 type veth peer name client0 netns {client}')
        run('ip addr add 10.50.0.1/30 dev link0')
        run('ip link set link0 up')
    run(f'ip link add exit0 type veth peer name echo0 netns {target}')
    run('ip link set exit0 up')
    run('ip addr add 11.22.33.1/30 dev exit0')
    run('ip addr add 2600:1234::1/64 dev exit0 nodad')
    traps = []
    for address in ('127.0.0.1', '10.0.0.1', '169.254.169.254', '11.22.33.1', '11.22.34.1'):
        if address not in ('127.0.0.1', '11.22.33.1'):
            run(f'ip addr add {address}/32 dev lo')
        trap = stack.enter_context(socket.socket(socket.AF_INET, socket.SOCK_DGRAM))
        trap.bind((address, 17421))
        traps.append(trap)
    run('ip link add wg0 type wireguard')
    run(f'ip link set wg0 netns {client}')
    pw = secrets.token_hex(24)
    panel, url = relay.start(binary, work / 'server', memory(pw))
    stack.callback(relay.stop, panel)
    session = None

    def api(path, body=None, method=None):
        code, result = relay.json_request(url, '/api/v1/' + path, body, session, method)
        assert code == 200, (path, code, result.get('error'))
        return result

    login = api('auth/login', dict(username='admin', password=pw))
    session = login['token']
    created = api('nodes', dict(name='exit'))
    node = created['node']['id']
    path = 'wireguard/egresses/' + node
    if not browser:
        api('features/wireguard-egress', dict(enabled=True), 'PUT')
        api('wireguard/egresses', dict(node_id=node, settings=dict(endpoint='11.22.33.1', udp_port=51821,
            awg_port=51822 if awg else None, mtu=1380, ipv6=True, dns=['1.1.1.1'])))
    def launch(*args):
        process = sp.Popen([binary, 'agent', '--state', work / 'agent', '--node-id', node,
            '--controller', url, '--poll-seconds', '1', *args],
            env=dict(os.environ, RELAY_WIREGUARD_EGRESS='1', TOKIO_WORKER_THREADS='4'),
            stdout=sp.DEVNULL, stderr=sp.DEVNULL)
        stack.callback(relay.stop, process)
        return process

    agent = launch('--enrollment-token-file', memory(created['enrollment_token']))

    def wait(check):
        for _ in range(100):
            assert agent.poll() is None and panel.poll() is None
            result = check()
            if result:
                return result
            time.sleep(.2)
        raise RuntimeError(('condition timeout', api(path)['udp']))

    if browser:
        import exit_browser
        profiles = exit_browser.register(url, session, lambda: api(path), wait)
        return exit_browser.transfer(stack, fixture, target, client, outer, profiles, work, wait,
                                     api(path)['exit']['devices'][0]['id'], mode == 'browser-udp')
    wait(lambda: api(path)['udp'])
    owner = login['user']['id']
    policy = dict(allow_destination_ports=['17421'], max_connections=2000, rate_bytes_per_sec=250000000)
    if mode == 'budget':
        api('budgets', dict(scope='user', scope_id=owner, name='test', limit_bytes=2462, quantum_bytes=2462))
    if mode == 'quota':
        policy['quota_bytes'] = 2462
    if mode == 'rate':
        api(f'users/{owner}/rate', dict(rate_bytes_per_sec=100000), 'PUT')
    key = sp.check_output(['wg', 'genkey'])
    public = run('wg pubkey', input=key)
    device = api(path + '/devices', dict(expected_revision=1, owner_id=owner,
        public_key=public, policy=policy))['exit']['devices'][0]
    device_path = path + '/devices/' + device['id']
    api(device_path, dict(expected_revision=2, enabled=True), 'PATCH')
    endpoint = api(path, dict(expected_revision=3, enabled=True), 'PATCH')['exit']['public_key']
    wait(lambda: (api(path)['udp'] or {}).get('applied') == 4)
    db = sqlite3.connect(work / 'server' / 'controller.sqlite')
    stack.callback(db.close)

    def usage():
        return db.execute('SELECT upload_bytes,download_bytes FROM usage WHERE rule_id=?', (device['id'],)).fetchone()

    enter(target)
    run('ip link set echo0 up')
    run('ip addr add 11.22.33.2/30 dev echo0')
    run('ip addr add 2600:1234::2/64 dev echo0 nodad')
    listeners = []
    for family, dest, source in [(socket.AF_INET, '11.22.33.2', '11.22.33.1'),
                                 (socket.AF_INET6, '2600:1234::2', '2600:1234::1')]:
        for kind in (socket.SOCK_DGRAM, socket.SOCK_STREAM):
            sock = stack.enter_context(socket.socket(family, kind))
            sock.bind((dest, 17421))
            if kind == socket.SOCK_STREAM:
                sock.listen(2048)
            listeners.append((sock, source))
    denied = stack.enter_context(socket.socket(socket.AF_INET, socket.SOCK_DGRAM))
    denied.bind(('11.22.33.2', 17422))
    enter(client)
    run(f"ip addr add {device['ipv4']}/32 dev wg0")
    run(f"ip addr add {device['ipv6']}/128 dev wg0 nodad")
    run('ip link set wg0 mtu 1380 up')
    run('ip route add default dev wg0')
    run('ip -6 route add default dev wg0')
    def configure():
        run(f'wg set wg0 private-key /dev/stdin peer {endpoint} endpoint 11.22.33.1:51821 allowed-ips 0.0.0.0/0,::/0', input=key)

    def reconnect():
        enter(client)
        run(f'wg set wg0 peer {endpoint} remove')
        configure()

    def blocked(seconds=1):
        enter(client)
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
            for _ in range(seconds):
                probe.sendto(b'blocked', listeners[0][0].getsockname())
                assert not select.select([listeners[0][0]], [], [], 1)[0]
        os.setns(outer.fileno(), os.CLONE_NEWNET)

    configure()
    if mode in ('memory', 'up1', 'down1', 'up8', 'down8'):
        return benchmark(stack, agent, listeners[1][0], outer, client, api, path, wait, mode)
    pool = stack.enter_context(ThreadPoolExecutor(1))
    if awg:
        from awg_clients import verify
        fixture['exchange'](pool, *listeners[0])
        verify(stack, mode, client, outer, run, enter, work, key, endpoint, device, listeners, pool, fixture)
        os.setns(outer.fileno(), os.CLONE_NEWNET)
        expected = 1231 + 2 * (131073 + 1231)
        wait(lambda: usage() == (expected, expected))
        print('standard and AWG shared ledger', usage(), flush=True)
        api(device_path, dict(expected_revision=4, enabled=False), 'PATCH')
        wait(lambda: api(path)['udp']['applied'] is None)
        for port in (51821, 51822):
            assert not run(f'ss -Huln sport = :{port}')
        return
    if mode in ('budget', 'quota'):
        fixture['exchange'](pool, *listeners[0])
        blocked()
        wait(lambda: usage() == (1231, 1231) and api(path)['udp']['refused'])
        if mode == 'budget':
            wait(lambda: api('budgets')['budgets'][0]['consumed_bytes'] == 2462)
        print(mode, usage(), 'exhausted')
        return
    if mode == 'rate':
        fixture['exchange'](pool, *listeners[1])
        start = time.monotonic()
        for _ in range(4):
            fixture['exchange'](pool, *listeners[1])
        elapsed = time.monotonic() - start
        rate = 8 * 131073 / elapsed
        print('user rate', rate, 'B/s')
        assert 90000 < rate < 110000
        return
    for listener, source in listeners:
        fixture['exchange'](pool, listener, source)
        print(listener.getsockname()[0], listener.type.name, 'ok', flush=True)
    traps.append(denied)
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
        for trap in traps:
            probe.sendto(b'blocked', trap.getsockname())
        assert not select.select(traps, [], [], 1)[0]
    os.setns(outer.fileno(), os.CLONE_NEWNET)
    expected = 2 * (131073 + 1231)
    wait(lambda: usage() == (expected, expected))
    wait(lambda: api(path)['udp']['refused'] >= len(traps))
    print('ledger', usage(), 'status', api(path)['udp'], flush=True)
    if mode == 'rekey':
        replacement = sp.check_output(['wg', 'genkey'])
        api(device_path + '/rekey', dict(expected_revision=4, public_key=run('wg pubkey', input=replacement)))
        wait(lambda: api(path)['udp']['applied'] == 5)
        blocked()
        reconnect()
        blocked(6)
        assert usage() == (expected, expected)
        key = replacement
        reconnect()
        fixture['exchange'](pool, *listeners[0], handshake=True)
        os.setns(outer.fileno(), os.CLONE_NEWNET)
        expected += 1231
        wait(lambda: usage() == (expected, expected))
        print('old session and key denied, new key ok', usage())
        return
    if mode == 'rollback':
        port = int(url.rsplit(':', 1)[1])
        relay.free_port = lambda: port
        relay.stop(panel)
        enter(client)
        fixture['exchange'](pool, *listeners[0])
        expected += 1231
        os.setns(outer.fileno(), os.CLONE_NEWNET)
        assert usage() == (expected - 1231, expected - 1231)
        panel, url = relay.start(os.environ['OLD155'], work / 'server', memory(pw))
        stack.callback(relay.stop, panel)
        wait(lambda: not run('ss -Huln sport = :51821') and usage() == (expected, expected))
        blocked(3)
        relay.stop(panel)
        panel, url = relay.start(binary, work / 'server', memory(pw))
        stack.callback(relay.stop, panel)
        wait(lambda: (api(path)['udp'] or {}).get('applied') == 4)
        reconnect()
        fixture['exchange'](pool, *listeners[0], handshake=True)
        os.setns(outer.fileno(), os.CLONE_NEWNET)
        expected += 1231
        wait(lambda: usage() == (expected, expected))
        print('rollback closed exit, replayed pending usage once, restored', usage())
        return
    if mode == 'outage':
        run('tc qdisc add dev lo root netem loss 100%')
        blocked(30)
        run('tc qdisc del dev lo root')
        start = time.monotonic()
        enter(client)
        for listener, source in listeners:
            fixture['exchange'](pool, listener, source)
        print('network recovery seconds', time.monotonic() - start, flush=True)
        os.setns(outer.fileno(), os.CLONE_NEWNET)
        wait(lambda: usage() == (expected * 2, expected * 2))
        panel.send_signal(signal.SIGSTOP)
        try:
            time.sleep(62)
            assert not run('ss -Huln sport = :51821')
            blocked(3)
        finally:
            panel.send_signal(signal.SIGCONT)
    if mode == 'restart':
        relay.stop(agent)
        blocked()
        agent = launch()
    if mode in ('outage', 'restart'):
        start = time.monotonic()
        wait(lambda: run('ss -Huln sport = :51821'))
        enter(client)
        # The kernel can still have a session the expired worker discarded.
        # Send new requests until the kernel rekeys; never reset its peer here.
        listener, source = listeners[0]
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
            probe.settimeout(1)
            while time.monotonic() - start < 30:
                data = os.urandom(32)
                probe.sendto(data, listener.getsockname())
                if select.select([listener], [], [], .25)[0]:
                    assert fixture['echo'](listener, source) == len(data)
                    assert probe.recv(64) == data[::-1]
                    break
            else:
                raise AssertionError('no data after lease renewal')
        print(mode, 'recovery seconds', time.monotonic() - start, flush=True)
        return
    assert mode == 'policy'
    firewall = f'nodes/{node}/firewall'
    deny = api('firewall/sets', dict(name='deny', scope='system', direction='outbound', default_action='deny'))
    api(firewall, dict(outbound_set_id=deny['id']), 'PUT')
    wait(lambda: api(firewall)['state'] == 'applied' and api(path)['udp']['applied'] == 4)
    reconnect()
    blocked()
    wait(lambda: api(path)['udp']['refused'] > len(traps))
    assert usage() == (expected, expected)
    api(firewall, {}, 'PUT')
    wait(lambda: api(firewall)['state'] == 'applied' and api(path)['udp']['applied'] == 4)
    reconnect()
    fixture['exchange'](pool, *listeners[0], handshake=True)
    os.setns(outer.fileno(), os.CLONE_NEWNET)
    expected += 1231
    wait(lambda: usage() == (expected, expected))
    print('firewall deny and restore ok')
    api(device_path, dict(expected_revision=4, enabled=False), 'PATCH')
    wait(lambda: api(path)['udp']['applied'] is None)
    blocked()
    assert usage() == (expected, expected)
    print('revocation ok')


if __name__ == '__main__':
    with ExitStack() as stack:
        main(stack, sys.argv[1])
