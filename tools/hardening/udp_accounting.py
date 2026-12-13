"""Reconcile one fixed-size flow across the private E -> A/B/C -> X topology."""
from multiprocessing import get_context
from pathlib import Path
import socket
from time import monotonic_ns, sleep
from types import SimpleNamespace

from udp_bench import associate, sample


def socket_drops(sock):
    inode = Path(f'/proc/self/fd/{sock.fileno()}').stat().st_ino
    rows = Path('/proc/net/udp').read_text().splitlines()[1:]
    return next(int(row.split()[-1]) for row in rows if int(row.split()[9]) == inode)


def snapshot(api, agents):
    stats = {node['name']: node['stats'] for node in api('nodes')}
    counters = {}
    for name in 'EABCX':
        node = stats[name]
        snmp = Path(f'/proc/{agents[name].pid}/net/snmp').read_text().splitlines()
        fields, values = (line.split() for line in snmp if line.startswith('Udp:'))
        entries = node['udp_aggregation_v1']['entries']
        counters[name] = dict(up=node['forwarded_upload_bytes'], down=node['forwarded_download_bytes'],
                              dropped=node['dropped_datagrams'], kernel=int(values[fields.index('RcvbufErrors')]),
                              sent=sum(s['sent'] for path in entries.values() for s in path),
                              received=sum(s['received'] for path in entries.values() for s in path))
    return counters


def measure_directions(api, agents, target, address, duplex):
    # One independent clock per direction, with the same sockets in both
    # processes. Never drive both 270 Mbps flows through one Python loop.
    ctx = get_context('spawn')
    pids = {n: SimpleNamespace(pid=p.pid) for n, p in agents.items()}
    for iteration in range(5):
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client:
            client.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4 << 20)
            client.connect(address)
            peer = associate(client, target)
            sleep(3)
            before = snapshot(api, agents)
            receivers = {'up': target, 'down': client}
            dropped = {k: socket_drops(sock) for k, sock in receivers.items()}
            counts = ctx.SimpleQueue()
            print('round', iteration + 1, flush=True)
            start = monotonic_ns() + 11_000_000_000
            workers = [ctx.Process(target=sample, args=(client, target, pids, 270, 60, 10, reverse),
                                   kwargs=dict(peer=peer, start=start, counts=counts))
                       for reverse in ([True, False] if duplex else [True])]
            for worker in workers:
                worker.start()
            for worker in workers:
                worker.join()
                assert worker.exitcode == 0, worker.exitcode
            # Both snapshots are taken at rest. Include the warmup, but not
            # the OPEN marker, when comparing to the Agent's byte counters.
            sleep(3)
            after = snapshot(api, agents)
            packets = {}
            for name, counters in after.items():
                delta = {k: v - before[name][k] for k, v in counters.items()}
                assert min(delta.values()) >= 0, 'counter reset during transfer'
                for key in ('up', 'down'):
                    # A relay can forward only part of a fragmented datagram.
                    delta[key] = delta[key] / 1200 if delta[key] % 1200 else delta[key] // 1200
                packets[name] = delta
                print(name, delta, flush=True)
            for _ in workers:
                key, sent, delivered = counts.get()
                src, dst = ('X', 'E') if key == 'down' else ('E', 'X')
                first, last = packets[src][key], packets[dst][key]
                assert first == packets[src]['sent']
                relayed = sum(packets[n][key] for n in 'ABC')
                # received counts frames, not packets. Never subtract this
                # from the transit payload totals when checking conservation.
                assert sent >= first >= relayed >= last >= delivered
                assert packets[dst]['received'] >= last
                lost = socket_drops(receivers[key]) - dropped[key]
                print('loss', key, 'before_send', sent-first, 'to_relays', first-relayed,
                      'relays_to_delivery', relayed-last, 'last_socket', last-delivered,
                      'kernel_socket_drops', lost, flush=True)
            counts.close()
