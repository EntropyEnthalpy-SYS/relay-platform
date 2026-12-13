#!/usr/bin/env python3
"""Bounded loopback UDP interoperability with a retained pre-fix mux binary.

The reverse-mux client makes the SOCKS5 UDP destination decision, so the
Strict self-check runs each binary as client (with --udp-socks5-allow-private
and no CIDR) against a loopback canary. It must pass for --binary, the binary
under test; the result for --old, deliberately pre-fix, is recorded only.
SOCKS5 destinations are echo targets on --private-address (on lo for the run).
"""
import argparse
import contextlib
import json
import os
from pathlib import Path
import socket
import socketserver
import subprocess
import tempfile
import threading
import time

import private_target


def free_port(kind):
    with socket.socket(socket.AF_INET, kind) as sock:
        sock.bind(('127.0.0.1', 0))
        return sock.getsockname()[1]


class Echo(socketserver.BaseRequestHandler):
    def handle(self):
        payload, sock = self.request
        sock.sendto(payload, self.client_address)


def socks5_header(target):
    return b'\0\0\0\x01' + socket.inet_aton(target[0]) + target[1].to_bytes(2, 'big')


def exchange(probe, packet, udp, deadline, processes):
    """Resends until the exact packet echoes; False after the deadline."""
    while True:
        assert all(process.poll() is None for process in processes)
        probe.sendto(packet, ('127.0.0.1', udp))
        try:
            reply, sender = probe.recvfrom(65535)
            assert sender == ('127.0.0.1', udp)
            if reply == packet:
                return True
        except TimeoutError:
            pass
        if time.monotonic() > deadline:
            return False


@contextlib.contextmanager
def mux_pair(server_binary, client_binary, client_args, token, log):
    """Runs a reverse-mux server and client; yields (udp port, processes)."""
    control, public = free_port(socket.SOCK_STREAM), free_port(socket.SOCK_STREAM)
    udp = free_port(socket.SOCK_DGRAM)
    processes = []
    try:
        server = subprocess.Popen([server_binary, 'reverse-mux-server',
            '--control-listen', f'127.0.0.1:{control}', '--public-listen', f'127.0.0.1:{public}',
            '--udp-listen', f'127.0.0.1:{udp}', '--max-controls', '1', '--token-file', token],
            stdout=log, stderr=log)
        processes.append(server)
        for _ in range(100):
            assert server.poll() is None, 'server stopped during startup'
            try:
                socket.create_connection(('127.0.0.1', control), timeout=.1).close()
                break
            except OSError:
                time.sleep(.02)
        else:
            raise AssertionError('server startup timed out')
        processes.append(subprocess.Popen([client_binary, 'reverse-mux-client', '--server', f'127.0.0.1:{control}',
                                           '--target', '127.0.0.1:9', '--token-file', token, *client_args],
                                          stdout=log, stderr=log))
        yield udp, processes
    finally:
        for process in processes:
            process.terminate()
        try:
            for process in processes:
                try:
                    process.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait()
        finally:  # a signal during the wait must not leave children running
            for process in processes:
                if process.poll() is None:
                    process.kill()


def self_check(binary, private_echo, token, log):
    """Strict self-check of one binary as the deciding reverse-mux client."""
    with private_target.LoopbackCanary() as canary, \
            mux_pair(binary, binary, ['--udp-socks5', '--udp-socks5-allow-private'], token, log) as (udp, processes), \
            socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
        probe.bind(('127.0.0.1', 0))
        probe.settimeout(.2)
        # The private control waits for the mux session, so a missing loopback
        # reply below is a refusal, not a session that is not up yet.
        control = exchange(probe, socks5_header(private_echo) + b'private control', udp,
                           time.monotonic() + 4, processes)
        refused = not exchange(probe, socks5_header(('127.0.0.1', canary.port)) + b'loopback canary', udp,
                               time.monotonic() + 1, processes)
        return private_target.verdict(f'reverse-mux SOCKS5 UDP datagram to 127.0.0.1:{canary.port}',
                                      control, refused, canary.received())


def run_pairs(new, old, fixed_target, socks5_targets, private, root, token, results, output):
    for mode in ['fixed', 'socks5']:
        for label, server_binary, client_binary in [('new_server_old_client', new, old),
                                                    ('old_server_new_client', old, new)]:
            if mode == 'socks5':
                client_args = ['--udp-socks5', '--udp-socks5-allow-private', '--udp-allow-cidr', f'{private}/32']
            else:
                client_args = ['--udp-target', f'127.0.0.1:{fixed_target[1]}']
            with (root / f'{mode}-{label}.log').open('w') as log, \
                    mux_pair(server_binary, client_binary, client_args, token, log) as (udp, processes), \
                    socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
                probe.bind(('127.0.0.1', 0))
                probe.settimeout(.2)
                for index in range(16):
                    target = socks5_targets[index % 2] if mode == 'socks5' else fixed_target
                    payload = index.to_bytes(2, 'big') + bytes(range(256)) * 4
                    packet = socks5_header(target) + payload if mode == 'socks5' else payload
                    assert exchange(probe, packet, udp, time.monotonic() + 4, processes), \
                        (label, mode, index, 'echo timeout')
            results['pairs'].append({'pair': label, 'mode': mode, 'passed': True,
                                     'verified_datagrams': 16, 'payload_bytes_per_datagram': 1026,
                                     'distinct_targets': 2 if mode == 'socks5' else 1})
            output.write_text(json.dumps(results, indent=2) + '\n')
            print(label, mode, 'passed', flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--binary', type=Path, required=True, help='binary under test; must pass the Strict self-check')
    parser.add_argument('--old', type=Path, required=True, help='retained pre-fix binary; self-check recorded only')
    parser.add_argument('--output', type=Path, required=True)
    private_target.add_argument(parser)
    args = parser.parse_args()
    new, old = args.binary.resolve(), args.old.resolve()
    results = {'new_version': subprocess.check_output([new, '--version'], text=True).strip(),
               'old_version': subprocess.check_output([old, '--version'], text=True).strip(),
               'private_address': args.private_address, 'pairs': []}
    with private_target.on_loopback(args.private_address):
        # The operator-chosen fixed target stays on loopback; client-chosen
        # SOCKS5 targets are on the private address.
        targets = [socketserver.UDPServer(('127.0.0.1', 0), Echo)]
        targets += [socketserver.UDPServer((args.private_address, 0), Echo) for _ in range(2)]
        for target in targets:
            threading.Thread(target=target.serve_forever, daemon=True).start()
        try:
            with tempfile.TemporaryDirectory(prefix='relay-udp-compat-') as directory:
                root = Path(directory)
                token = root / 'token'
                token.write_text('loopback-udp-compatibility-token')
                os.chmod(token, 0o600)
                results['self_check'] = {}
                for role, binary, required in [('binary', new, True), ('old', old, False)]:
                    with (root / f'self-check-{role}.log').open('w') as log:
                        record = self_check(binary, targets[1].server_address, token, log)
                    results['self_check'][role] = {**record, 'path': str(binary), 'required': required}
                    args.output.write_text(json.dumps(results, indent=2) + '\n')
                    print('self-check', role, 'passed' if record['passed'] else 'did not pass',
                          '' if required else '(recorded only: retained pre-fix binary)', flush=True)
                    if required:
                        private_target.require([record], binary)
                run_pairs(new, old, targets[0].server_address, [t.server_address for t in targets[1:]],
                          args.private_address, root, token, results, args.output)
        finally:
            for target in targets:
                target.shutdown()
                target.server_close()


if __name__ == '__main__':
    main()
