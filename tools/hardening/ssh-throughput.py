"""Measure existing forwards inside an isolated Linux network namespace."""

import argparse
import contextlib
import json
import os
import socket
import statistics
import subprocess
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path


HOST = '127.0.0.1'
TARGET = '10.255.77.1'
BLOCK = os.urandom(65536)


@contextlib.contextmanager
def running(command, port):
    with subprocess.Popen(command, stdout=subprocess.DEVNULL) as process:
        try:
            deadline = time.monotonic() + 10
            while process.poll() is None and time.monotonic() < deadline:
                # Check for LISTEN without opening a spare forwarding channel.
                if any(row.split()[1:2] == [f'0100007F:{port:04X}'] and row.split()[3] == '0A'
                       for row in Path('/proc/net/tcp').read_text().splitlines()[1:]):
                    yield process
                    return
                time.sleep(.02)
            raise RuntimeError(f'{command[0]} did not listen on {port}')
        finally:
            process.terminate()


def setup(root):
    for name in ('host', 'client'):
        subprocess.run(['ssh-keygen', '-q', '-t', 'ed25519', '-N', '', '-f', root / name], check=True)
    (root / 'known').write_text('[127.0.0.1]:17771 ' + (root / 'host.pub').read_text())
    config = json.loads(Path('examples/standalone.json').read_text())
    tcp = config['rules'][0]
    tcp.update(protocol='tcp', listen=f'{HOST}:17773', quota_bytes=None,
               targets=[dict(address=f'{TARGET}:17770', weight=1)])
    user = dict(login='alice', user_id='u1', enabled=True,
                authorized_keys=[(root / 'client.pub').read_text().strip()])
    ssh = dict(host_key=(root / 'host').read_text(), allow_private_destinations=True, users=[user])
    config['rules'].append(dict(tcp, id='ssh', listen=f'{HOST}:17771', targets=[], inbound_ssh=ssh))
    (root / 'config').write_text(json.dumps(config))


def transfer(server, port, channels, mib, mode):
    def send(sock):
        for _ in range(mib * 16):
            sock.sendall(BLOCK)

    def receive(sock, echo=False):
        with sock.makefile('rb') as stream:
            for _ in range(mib * 16):
                data = stream.read(len(BLOCK))
                if data != BLOCK:
                    raise RuntimeError('short or corrupt transfer')
                if echo:
                    sock.sendall(data)

    with contextlib.ExitStack() as sockets, ThreadPoolExecutor(3 * channels) as pool:
        pairs = []
        for _ in range(channels):
            client = sockets.enter_context(socket.create_connection((HOST, port), timeout=15))
            dest = sockets.enter_context(server.accept()[0])
            dest.settimeout(15)
            pairs.append((client, dest))
        start = time.monotonic()
        jobs = []
        for client, dest in pairs:
            jobs.append(pool.submit(send, dest if mode == 'down' else client))
            if mode == 'echo':
                jobs.append(pool.submit(receive, dest, True))
            jobs.append(pool.submit(receive, dest if mode == 'up' else client))
        for job in jobs:
            job.result()
        return channels * mib / (time.monotonic() - start)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('binary')
    parser.add_argument('--mib', type=int, default=256, help='per direction per channel')
    parser.add_argument('--runs', type=int, default=3)
    parser.add_argument('--channels', type=int, default=1)
    parser.add_argument('--cipher', nargs='+', choices=['tcp', 'chacha20-poly1305', 'aes256-gcm'],
                        default=['tcp', 'chacha20-poly1305', 'aes256-gcm'])
    parser.add_argument('--mode', nargs='+', choices=['up', 'down', 'echo'], default=['up', 'down', 'echo'])
    args = parser.parse_args()
    if socket.if_nameindex() != [(1, 'lo')] or not 1 <= args.channels <= 16 or min(args.mib, args.runs) < 1:
        parser.error('use an isolated loopback namespace, 1–16 channels and positive sizes and counts')
    with socket.create_server((TARGET, 17770)) as server, tempfile.TemporaryDirectory(dir='/dev/shm') as tmp:
        server.settimeout(10)
        root = Path(tmp)
        setup(root)
        command = [args.binary, 'standalone', '--config', root / 'config', '--database', root / 'db']
        with running(command, 17771) as relay:
            for cipher in args.cipher:
                port = 17773 if cipher == 'tcp' else 17772
                with contextlib.ExitStack() as stack:
                    if cipher != 'tcp':
                        stack.enter_context(running([
                            'ssh', '-N', '-F', '/dev/null', '-o', 'BatchMode=yes', '-o', 'IdentitiesOnly=yes',
                            '-o', 'ExitOnForwardFailure=yes', '-o', 'StrictHostKeyChecking=yes',
                            '-o', f'UserKnownHostsFile={root}/known', '-i', root / 'client',
                            '-c', cipher + '@openssh.com', '-p', '17771', '-L', f'{HOST}:{port}:{TARGET}:17770',
                            f'alice@{HOST}',
                        ], port))
                    for mode in args.mode:
                        rates = [transfer(server, port, args.channels, args.mib, mode) for _ in range(args.runs)]
                        status = Path(f'/proc/{relay.pid}/status').read_text().splitlines()
                        peak = next(row.split()[1] for row in status if row.startswith('VmHWM:'))
                        print(cipher, mode, f'{statistics.median(rates):.2f} MiB/s',
                              [round(rate, 2) for rate in rates], f'process peak {peak} KiB', flush=True)


if __name__ == '__main__':
    main()
