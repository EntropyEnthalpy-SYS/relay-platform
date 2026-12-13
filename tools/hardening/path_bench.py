"""Isolated first-byte and sustained upload comparison for path-routing.py."""
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack
from math import ceil
from pathlib import Path
from statistics import median
from threading import Barrier
from time import monotonic, sleep
import os
import re
import socket
import subprocess


def impair(condition, loss=0):
    for node, peer in zip('EBCY', 'BCYT'):
        # BBR can exceed 5 Gbit/s on this bridge: even 34,000 full-size
        # packets may be in flight. A smaller queue adds unintended loss.
        condition(node, peer, f'limit 120000 delay 80ms loss {loss}%')


def summary(xs):
    return [round(v, 2) for v in (min(xs), median(xs), sorted(xs)[ceil(.95*len(xs))-1], max(xs))]


def measure(root, agents, plain, smart, status, condition, exchange, nodes, wait, echo):
    start = monotonic()
    history = {}
    def ready():
        s = status() or {}
        if s.get('sampled_ms'):
            history[s['sampled_ms']] = next(iter(s['samples'].values()))
        return s.get('active')
    wait(ready, 20)
    print('cold until active s', round(monotonic()-start, 3), 'reports', list(history.values()))
    history.clear()
    def burst(addr, n, drain=0):
        barrier = Barrier(n)
        def attempt(i):
            barrier.wait(5)
            return exchange(addr, f'burst{i}'.encode())
        log = root/'E.log'
        with ExitStack() as stack, ThreadPoolExecutor(n) as workers:
            if drain:
                for _ in range(drain):
                    stack.enter_context(socket.create_connection(addr, 2))
                # Stagger the reservation wave by less than a handshake.
                sleep(.06)
            offset = log.stat().st_size
            results = list(workers.map(attempt, range(n)))
        warm = re.findall(r'warm=(true|false)', re.sub(r'\x1b\[[0-9;]*m', '', log.read_bytes()[offset:].decode()))
        warm = warm[drain:]
        times = [r[1] for r in results if r and r[0] == nodes['Y']]
        print('smart' if addr == smart else 'plain', n, 'warm', warm.count('true'), 'failed', n-len(times), 'ms min/p50/p95/max', summary(times))
        assert len(times) == n and (addr != smart or len(warm) == n), (warm,log.read_text()[-300:])
        return warm.count('true'), times
    sleep(2)
    for n in [30, 50]:
        base, hot = [], []
        for _ in range(3):
            base.extend(burst(plain, n)[1])
            hits, times = burst(smart, n)
            assert hits == n
            hot.extend(times)
            sleep(1)
        print('pooled', n, 'plain', summary(base), 'smart', summary(hot))
    burst(smart, 90)
    for _ in range(12):
        assert ready()
        sleep(1)
    assert all(history.values()) and len(history) >= 8
    print('hot successful reports', len(history), 'ms', summary([s['total_us']/1000 for s in history.values()]))
    # Drop only the old TCP tuples. New connections on the same edge still
    # work, but the first stale header must never cause payload replay.
    def ports(node, peer):
        rows = subprocess.check_output(['ip','netns','exec',node,'ss','-Hnt','state','established','dst',nodes[peer]],text=True)
        return {int(row.split()[2].rsplit(':',1)[1]) for row in rows.splitlines()}
    old = ports('E','B')
    assert len(old) >= 50
    for port in old:
        subprocess.run(f'ip netns exec E tc filter add dev eth0 parent 1: protocol ip pref 1 u32 match ip dst {nodes["B"]}/32 match ip sport {port} 0xffff action drop'.split(),check=True)
    assert not exchange(smart,b'burst-lost')
    wait(lambda: not (ports('E','B') & old), 30)
    wait(ready, 15)
    assert exchange(smart,b'burst-rebuilt')[0] == nodes['Y']
    print('silent drop: old tuples gone, fresh request succeeded')
    assert not echo.replayed.is_set()
    subprocess.run('ip netns exec E tc filter del dev eth0 parent 1: protocol ip pref 1'.split(),check=True)
    # Invalidate the next pool just before the cold headers arrive on each
    # hop. Later probes refill independently of this batch.
    def reset(node,peer):
        subprocess.run(['ip','netns','exec',node,'ss','-Knt','dst',nodes[peer]],stdout=subprocess.DEVNULL,check=True)
    for n in [30,50]:
        sleep(2)
        reset('E','B')
        with ThreadPoolExecutor(1) as worker:
            result = worker.submit(burst,smart,n)
            sleep(.18)
            reset('B','C')
            sleep(.24)
            reset('C','Y')
            assert result.result()[0] == 0
        sleep(1.5)
        # Leave 16 business sockets at the first hop.
        assert 0 < burst(smart,n,48)[0] < n
        sleep(1)
    for n in (1, 30, 50):
        for addr in [plain,smart]:
            wait(ready, 15)
            bulk(agents, addr, addr==smart, n, condition, exchange)


received = []


def receive(sock):
    index = len(received)
    received.append(0)
    sock.sendall(b'+')
    while data := sock.recv(65536):
        received[index] += len(data)
    sock.sendall(b'.')


def counters(agents):
    cpu = retries = 0
    for node in 'EBCY':
        proc = Path('/proc')/str(agents[node].pid)
        cpu += sum(map(int,(proc/'stat').read_text().split()[13:15]))
        keys, values = [s.split() for s in (proc/'net/snmp').read_text().splitlines() if s.startswith('Tcp:')]
        retries += int(values[keys.index('RetransSegs')])
    return cpu/os.sysconf('SC_CLK_TCK'), retries


def bulk(agents, addr, smart, n, condition, exchange):
    # Count delivered bytes only, after slow start, before socket drain.
    first = len(received)
    with ExitStack() as stack, ThreadPoolExecutor(n+3) as workers:
        def connect(_):
            s = stack.enter_context(socket.create_connection(addr, 7))
            s.sendall(b'bulk')
            assert s.recv(1) == b'+'
            s.settimeout(30)
            return s
        sockets = list(workers.map(connect,range(n)))
        impair(condition, 1)
        def upload(s):
            packet = bytes(65536)
            while monotonic() < end:
                s.sendall(packet)
        end = monotonic()+18
        uploads = [workers.submit(upload,s) for s in sockets]
        sleep(3)
        cpu, retries = counters(agents)
        start = monotonic()
        before = received[first:]
        shorts = []
        for _ in range(10):
            shorts.append(workers.submit(exchange,addr,b'burst-side'))
            sleep(1)
        duration = monotonic()-start
        rates = [(a-b)*8/1e6/duration for a,b in zip(received[first:],before)]
        used, count = counters(agents)
        end = monotonic()
        impair(condition)
        for f in uploads:
            f.result()
        for s in sockets:
            s.shutdown(socket.SHUT_WR)
        for s in sockets:
            assert s.recv(1) == b'.'
        times = [f.result()[1] for f in shorts if f.result()]
        print('smart' if smart else 'plain',n,'Mbps',round(sum(rates),2),'per flow',summary(rates),'CPU cores',round((used-cpu)/duration,3),'retransmits',count-retries,'shorts',len(times),summary(times) if times else [])
        assert len(rates)==n and min(rates)>0
