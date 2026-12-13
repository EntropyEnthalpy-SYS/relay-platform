"""Run the test-only exit with a Linux WireGuard client and a separate echo host."""
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack
import json
import os
import select
import socket
import subprocess as sp
from time import monotonic


def run(cmd, **kw):
    return sp.check_output(cmd.split(), **kw).decode().strip()


def namespace(stack):
    keeper = stack.enter_context(sp.Popen(['unshare', '-n', 'sh', '-c', 'echo ready; cat'],
                                         stdin=sp.PIPE, stdout=sp.PIPE))
    assert keeper.stdout.readline() == b'ready\n'
    return keeper.pid


def enter(pid):
    with open(f'/proc/{pid}/ns/net', 'rb') as ns:
        os.setns(ns.fileno(), os.CLONE_NEWNET)


def echo(listener, expected):
    if listener.type == socket.SOCK_DGRAM:
        payload, addr = listener.recvfrom(2048)
        assert addr[0] == expected, addr
        listener.sendto(payload[::-1], addr)
        return len(payload)
    conn, addr = listener.accept()
    with conn:
        assert addr[0] == expected, addr
        conn.settimeout(4)
        count = 0
        while data := conn.recv(16384):
            conn.sendall(data)
            count += len(data)
        return count


def exchange(pool, listener, expected, *, handshake=False):
    # On handshake bursts BoringTun sends a cookie challenge. Linux waits
    # about five seconds to retry. Keep the data-only deadline unchanged.
    timeout = 8 if handshake else 4
    listener.settimeout(timeout + 1)
    result = pool.submit(echo, listener, expected)
    with socket.socket(listener.family, listener.type) as client:
        client.settimeout(timeout)
        client.connect(listener.getsockname())
        if listener.type == socket.SOCK_DGRAM:
            data = os.urandom(1231)
            client.send(data)
            assert client.recv(2048) == data[::-1]
        else:
            data = os.urandom(131073)
            client.sendall(data)
            with client.makefile('rb') as response:
                assert response.read(len(data)) == data
                client.shutdown(socket.SHUT_WR)
                assert response.read(1) == b''
    assert result.result() == len(data)


def main(stack):
    if not __debug__ or os.getuid() != 0 or socket.if_nameindex() != [(1, 'lo')]:
        raise SystemExit('requires unshare -Urn and Python assertions')
    build = run('cargo test --locked --offline --lib --no-run --message-format=json')
    binary, = [o['executable'] for o in map(json.loads, build.splitlines()) if o.get('executable')]
    target, client = namespace(stack), namespace(stack)
    outer = stack.enter_context(open('/proc/self/ns/net', 'rb'))
    run('ip link set lo up')
    run(f'ip link add exit0 type veth peer name echo0 netns {target}')
    run('ip link set exit0 up')
    run('ip addr add 11.22.33.1/30 dev exit0')
    run('ip addr add 2600:1234::1/64 dev exit0 nodad')
    # The UDP socket stays in the birth namespace. The client has no other route.
    run('ip link add wg0 type wireguard')
    run(f'ip link set wg0 netns {client}')
    key = sp.check_output(['wg', 'genkey'])
    public = run('wg pubkey', input=key)
    proc = stack.enter_context(sp.Popen([binary, '--ignored', '--exact', '--nocapture',
                                        'engine::wireguard_egress::kernel_peer'],
                                       env=dict(os.environ, WG_TEST_PUBLIC=public),
                                       stdout=sp.PIPE, text=True))
    stack.callback(proc.terminate)
    line = next(line for line in proc.stdout if 'READY ' in line)
    node, endpoint = line.split('READY ')[1].split()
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
                sock.listen()
            listeners.append((sock, source))
    enter(client)
    run('ip addr add 10.0.0.2/32 dev wg0')
    run('ip addr add fd00::2/128 dev wg0 nodad')
    run('ip link set wg0 mtu 1380 up')
    run('ip route add default dev wg0')
    run('ip -6 route add default dev wg0')
    run('wg set wg0 private-key /dev/stdin', input=key)
    pool = stack.enter_context(ThreadPoolExecutor(1))
    for attempt in range(11):
        if attempt:
            run(f'wg set wg0 peer {node} remove')
            assert not run('wg show wg0 peers')
        start = monotonic()
        run(f'wg set wg0 peer {node} endpoint {endpoint} allowed-ips 0.0.0.0/0,::/0')
        for index, (listener, source) in enumerate(listeners):
            exchange(pool, listener, source, handshake=index == 0)
        assert int(run('wg show wg0 latest-handshakes').split()[1]) > 0
        print(f'round={attempt} IPv4+IPv6 TCP+UDP ok elapsed_ms={(monotonic()-start)*1000:.1f}')

    # Blackhole the encrypted leg only. Do not reset either peer or its keys.
    os.setns(outer.fileno(), os.CLONE_NEWNET)
    run('tc qdisc add dev lo root netem loss 100%')
    enter(client)
    udp = [sock for sock, _ in listeners if sock.type == socket.SOCK_DGRAM]
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
        for _ in range(30):
            probe.sendto(b'offline', udp[0].getsockname())
            assert not select.select(udp, [], [], 1)[0], 'target reachable during outage'
    os.setns(outer.fileno(), os.CLONE_NEWNET)
    run('tc qdisc del dev lo root')
    start = monotonic()
    enter(client)
    for listener, source in listeners:
        exchange(pool, listener, source)
    print(f'outage_s=30 IPv4+IPv6 TCP+UDP ok recovery_ms={(monotonic()-start)*1000:.1f}')


if __name__ == '__main__':
    with ExitStack() as stack:
        main(stack)
