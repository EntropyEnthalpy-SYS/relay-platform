"""Run through path-routing.py --udp, inside the isolated bridge only."""
from pathlib import Path
from statistics import median
from time import monotonic_ns, sleep
import os
import select
import socket
import struct
import threading
from contextlib import contextmanager


def cpu(pid):
    fields = Path(f'/proc/{pid}/stat').read_text().split()
    return (int(fields[13]) + int(fields[14])) / os.sysconf('SC_CLK_TCK')


@contextmanager
def competing_tcp(host, source='E', sink='A'):
    # A socket retains the namespace in which it was created.
    def tcp(node):
        with open('/proc/self/ns/net', 'rb') as here, open('/run/netns/'+node, 'rb') as there:
            os.setns(there.fileno(), os.CLONE_NEWNET)
            try:
                return socket.socket()
            finally:
                os.setns(here.fileno(), os.CLONE_NEWNET)
    with tcp(sink) as server, tcp(source) as sender:
        server.bind((host, 0))
        server.listen()
        sender.setsockopt(socket.IPPROTO_TCP, socket.TCP_CONGESTION, b'cubic')
        sender.settimeout(15)
        sender.connect(server.getsockname())
        sender.settimeout(None)
        assert sender.getsockopt(socket.IPPROTO_TCP, socket.TCP_CONGESTION, 16).rstrip(b'\0') == b'cubic'
        reader, _ = server.accept()
        with reader:
            total = 0
            def send():
                buf = bytes(65536)
                try:
                    while True:
                        sender.sendall(buf)
                except OSError:
                    return
            def receive():
                nonlocal total
                while data := reader.recv(65536):
                    total += len(data)
            workers = [threading.Thread(target=f, daemon=True) for f in (send, receive)]
            for worker in workers:
                worker.start()
            try:
                yield lambda: total
            finally:
                sender.shutdown(socket.SHUT_RDWR)
                # A deep queue can keep the FIN behind unacknowledged data
                # longer than the join timeout. Wake the local reader too.
                reader.shutdown(socket.SHUT_RD)
                for worker in workers:
                    worker.join(2)


def associate(client, target):
    target.settimeout(2)
    marker = os.urandom(16)
    client.send(marker)
    while True:
        data, peer = target.recvfrom(65536)
        if data == marker:
            return peer


def sample(client, target, agents, rate, seconds, warm, reverse=False, tcp=None, *, peer=None, start=None,
           counts=None):
    if peer is None:
        peer = associate(client, target)
    tx, rx = (target, client) if reverse else (client, target)
    dest = peer if reverse else client.getpeername()
    padding = bytes(1184)
    step = round(9600000 / rate)
    if start is None:
        start = monotonic_ns() + warm * 10**9
    end = start + seconds * 10**9
    at = start - warm * 10**9
    seen = bytearray((end - at) // step + 1)
    seq = sent = 0
    before = None
    times = {}
    cores = None
    while True:
        now = monotonic_ns()
        if before is None and now >= start:
            if tcp:
                initial = tcp()
            before = {n: cpu(p.pid) for n, p in agents.items()}
        if now >= end and cores is None:
            if tcp:
                cubic = (tcp()-initial)*8/seconds/1e6
            cores = {n: round((cpu(p.pid)-before[n])/seconds, 3) for n, p in agents.items()}
        if now >= end + 1_000_000_000 or (now >= end and sent == len(times)):
            break
        while at <= now < end:
            tx.sendto(struct.pack('!QQ', seq, now) + padding, dest)
            seq += 1
            sent += now >= start
            at += step
        if select.select([rx], [], [], .01 if now >= end else 0)[0]:
            data, source = rx.recvfrom(65536)
            assert source == (client.getpeername() if reverse else peer), 'source changed'
            assert len(data) == 1200 and data[16:] == padding
            n, stamp = struct.unpack_from('!QQ', data)
            assert n < seq and not seen[n], 'unknown or duplicate delivery'
            seen[n] = 1
            if stamp >= start:
                times[n] = (monotonic_ns() - stamp)/1e6
    assert times, 'no data'
    delays = list(times.values())
    jitter = sorted(abs(a-b) for a,b in zip(delays,delays[1:]))
    delays.sort()
    mbps = len(times)*9600/seconds/1e6
    delivered = sum(seen)
    if counts is not None:
        counts.put(('down' if reverse else 'up', seq, delivered))
    print('down' if reverse else 'up', 'load', rate, 'goodput', round(mbps, 3),
          'missing_pct', round(100*(sent-len(times))/sent, 3), 'ms p50/95/99',
          [round(delays[int(q*len(delays))], 3) for q in (.50,.95,.99)],
          'jitter95', round(jitter[int(.95*len(jitter))], 3), 'cores', cores,
          'sent/received', sent, len(times), 'including_warmup', seq, delivered, flush=True)
    return (cubic, mbps) if tcp else mbps


def competition(nodes, condition, plain, pair, target, agents, delay):
    from udp_fair import compare
    def flood(address, external, seconds, warm):
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client:
            client.connect(address)
            return sample(client, target, agents, 100, seconds, warm, tcp=external)
    compare(nodes, condition, plain, pair, target, delay, competing_tcp, flood)


def measure(api, nodes, ids, agents, destination, condition, wait, downgrade, rollback):
    print('Isolated netem only. No public network data.')
    target = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    target.bind((destination, 0))
    target.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4 << 20)
    managed = set()
    def build(label, branches, reorder=None):
        layers = []
        for group in (branches, 'X'):
            g = api('endpoint-groups', dict(name=label+group, members=[ids[n] for n in group]))
            layers.append(dict(group_id=g['id']))
        path = 'chains/' + api('chains', dict(name=label, layers=layers))['id']
        body = dict(entry_node_id=ids['E'], name=label, protocol='udp', target='%s:%s'%target.getsockname())
        if reorder:
            opt = dict(mode='stripe', reorder_ms=reorder, optional_layers=[], skip_edges=[])
            body['udp_aggregation'] = opt
            opt['paths'] = api(path+'/plan', body)['udp_aggregation']['limits']
            if os.getenv('RELAY_UDP_CASE') == 'limits':
                for limit, up, down in zip(opt['paths'], (12,24), (24,12)):
                    limit.update(up_Bps=up*125000, down_Bps=down*125000)
            elif not os.getenv('RELAY_UDP_FAIR'):
                for limit in opt['paths']:
                    limit.update(up_Bps=11250000, down_Bps=11250000)
        plan = api(path+'/plan', body)
        body['expected_revisions'] = {u['node_id']:u['expected_revision'] for u in plan['batch']['updates']}
        if reorder:
            opt['confirmed_digest'] = plan['udp_aggregation']['digest']
        applied = api(path+'/apply', body)
        if reorder:
            managed.update(h['rule_id'] for h in applied['hops'])
        address = nodes['E'], int(applied['hops'][0]['advertise'].split(':')[1])
        status = path+'/uses/'+applied['entry_rule_id']+'/udp-paths'
        def samples():
            return api(status) or []
        if reorder:
            wait(lambda: sum(s['rtt_us'] is not None for s in samples()) == len(branches), 25)
        return address, samples

    def impair(delays, losses, rates):
        for node, delay, loss, rate in zip('ABC', delays, losses, rates):
            for a,b in [('E',node),(node,'E')]:
                condition(a,b,f'limit 512 delay {delay}ms loss {loss}% rate {rate}mbit')
    # A long-lived QUIC connection keeps its minimum RTT. Handshake at the
    # actual test delay, not the 10 ms default of the striping benchmark.
    delay = int(os.getenv('RELAY_UDP_FAIR', '5'))
    impair([delay,8,11],[0,.01,.02],[100]*3)
    plain,_ = build('ordinary','A')
    pair,pair_status = build('pair','AB',8)
    if os.getenv('RELAY_UDP_CASE') == 'refresh':
        # Each dial has its own socket. Count inode replacements rather than
        # assuming that the kernel will allocate a different port every time.
        def sockets():
            lines = Path(f'/proc/{agents["E"].pid}/net/udp').read_text().splitlines()
            return {line.split()[9] for line in lines[1:]}
        def ready():
            status = pair_status()
            assert len(status) == 2 and all(s['rtt_us'] is not None for s in status), status
            return status
        initial = sockets()
        impair([50,8],[0,0],[100,100])
        start = monotonic_ns()
        def refreshed():
            status = ready()
            assert not any(s['sent'] or s['received'] for s in status)
            return len(sockets() - initial) == 1 and max(s['rtt_us'] for s in status) > 90000
        wait(refreshed, 15)
        print('idle reauthenticated ms', (monotonic_ns()-start)/1e6)
        sleep(2)
        renewed = sockets()
        assert len(initial - renewed) == len(renewed - initial) == 1
        # Another sustained increase during cooldown must not rotate A.
        impair([120],[0],[100])
        sleep(7)
        ready()
        assert sockets() == renewed
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client:
            client.connect(pair)
            target.settimeout(2)
            client.settimeout(2)
            peers = set()
            for i in range(10):
                if i == 1:
                    impair([120,50],[0,0],[100,100])
                data = os.urandom(32)
                client.send(data)
                packet, peer = target.recvfrom(65536)
                peers.add(peer)
                assert packet == data and len(peers) == 1
                target.sendto(packet, peer)
                assert client.recv(65536) == data
                ready()
                assert sockets() == renewed
                sleep(.8)
        print('cooldown and active session preserved; no missing path samples')
        return
    if os.getenv('RELAY_UDP_CASE') == 'limits':
        def stats():
            return {n['name']:n['stats'] for n in api('nodes')}
        for reverse in [False,True]:
            start = stats()
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client:
                client.connect(pair)
                sample(client,target,agents,42,15,5,reverse)
            sleep(2)
            end = stats()
            key = 'forwarded_download_bytes' if reverse else 'forwarded_upload_bytes'
            rates = {n:round((end[n][key]-start[n][key])*8/20e6,3) for n in 'EABX'}
            print(key, rates)
            assert abs(rates['E'] - rates['X']) < .5
            for n, cap in zip('AB', (24,12) if reverse else (12,24)):
                assert cap*.94 <= rates[n] <= cap*1.01
        endpoint = f'nodes/{ids["E"]}/config'
        cfg = api(endpoint)
        api(endpoint, dict(expected_revision=cfg['revision'], rules=cfg['rules'], rate_bytes_per_sec=2500000), method='PUT')
        wait(lambda: next(n for n in api('nodes') if n['id']==ids['E'])['applied_revision'] > cfg['revision'])
        sleep(3)
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client:
            client.connect(pair)
            result = sample(client,target,agents,42,15,5)
            assert 18 <= result <= 20.2, result
        return
    if os.getenv('RELAY_UDP_FAIR'):
        condition('E','B','loss 100%')
        wait(lambda: sum(s['rtt_us'] is not None for s in pair_status()) == 1)
        sleep(4)
        if os.getenv('RELAY_UDP_SWEEP'):
            for label, addr in [('bare',plain), ('single',pair)]:
                results = []
                for rate in [80, 86, 90, 92, 96, 100, 110]:
                    sleep(5)
                    if label == 'single':
                        wait(lambda: sum(s['rtt_us'] is not None for s in pair_status()) == 1)
                    print(label, end=' ', flush=True)
                    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client:
                        client.connect(addr)
                        results.append(sample(client,target,agents,rate,20,5))
                print('highest measured',label,max(results))
            return
        if os.getenv('RELAY_UDP_CONTROL') == '1':
            pair, _ = build('second-ordinary', 'A')
        competition(nodes, condition, plain, pair, target, agents, delay)
        return
    case = os.getenv('RELAY_UDP_CASE', '')
    triple,triple_status = build('triple','ABC',25 if case in ('download25', 'duplex25') else 8)
    if case == 'rollback':
        def check_delivery(active):
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client:
                target.settimeout(2)
                for address in (plain, pair, triple):
                    payload = os.urandom(32)
                    client.sendto(payload, address)
                    if active or address == plain:
                        assert target.recv(65536) == payload
                    else:
                        assert not select.select([target], [], [], 1)[0], 'unexpected fallback'
        check_delivery(True)
        entry = f'nodes/{ids["E"]}/config'
        for stage in rollback():
            if stage == 'upgraded':
                wait(lambda: len([s for s in triple_status() if s['rtt_us']]) == 3, 30)
                wait(lambda: len([s for s in pair_status() if s['rtt_us']]) == 2, 30)
                check_delivery(True)
                print('upgraded: authenticated paths deliver again')
                continue
            sleep(4)
            found = set()
            for node in 'EABCX':
                path = f'nodes/{ids[node]}/config'
                cfg = api(path)
                for rule in cfg['rules']:
                    if rule['id'] not in managed:
                        continue
                    found.add(rule['id'])
                    assert all(t['paused'] and not t.get('paused_until_ms') for t in rule['targets'])
                    rule['targets'][0]['paused'] = False
                    result = api(path, dict(expected_revision=cfg['revision'], rules=cfg['rules']),
                                 method='PUT', expected=409)
                    assert 'managed whole path' in str(result), 'unrelated edit rejection'
                    rule['targets'][0]['paused'] = True
                assert api(path)['rules'] == cfg['rules']
            assert found == managed
            cfg = api(entry)
            ordinary, = [r for r in cfg['rules'] if r['id'] not in managed]
            if stage == 'old':
                ordinary['name'] = 'edited after rollback'
                api(entry, dict(expected_revision=cfg['revision'], rules=cfg['rules']), method='PUT')
            else:
                assert ordinary['name'] == 'edited after rollback', 'missing replayed edit'
            check_delivery(False)
            print(stage, 'protected rules', len(found), 'ordinary editable and live; managed closed')
        return
    if case in ('download', 'duplex', 'download25', 'duplex25'):
        from udp_accounting import measure_directions
        measure_directions(api, agents, target, triple, case.startswith('duplex'))
        return
    if case.startswith(('wg', 'quic')):
        from udp_stream import measure_stream
        paths = case.removeprefix('wg').removeprefix('quic')
        assert paths in ('A', 'B', 'C', 'AB', 'ABC')
        address, status = (pair, pair_status) if paths == 'AB' else (triple, triple_status)
        for other in 'ABC':
            if other not in paths:
                condition('E', other, 'loss 100%')
        wait(lambda: sum(s['rtt_us'] is not None for s in status()) == len(paths))
        measure_stream(case, address, target, status)
        return
    wide,wide_status = build('wide','ABC',25)
    quick = os.getenv('RELAY_UDP_QUICK') == '1'
    def test(label, addr, rate, reverse=False):
        sleep(5)
        print(label, end=' ', flush=True)
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client:
            client.connect(addr)
            client.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4 << 20)
            return sample(client,target,agents,rate,3 if quick else 60,2 if quick else 10,reverse)
    if case == 'failover':
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client:
            client.connect(pair)
            target.settimeout(.1)
            client.settimeout(.1)
            peers = set()
            pending = {}
            def exchange():
                payload = os.urandom(32)
                pending[payload] = monotonic_ns()
                client.send(payload)
                try:
                    while True:
                        data, source = target.recvfrom(65536)
                        peers.add(source)
                        assert len(peers) == 1, 'exit socket changed'
                        assert data in pending, 'duplicate or unknown payload'
                        sent = pending.pop(data)
                        if data == payload:
                            break
                        print('late request ms', (monotonic_ns()-sent)/1e6)
                    target.sendto(data, source)
                    return client.recv(65536) == payload
                except TimeoutError:
                    return False
            wait(exchange)
            for node in 'AB':
                for a,b in [('E',node),(node,'E')]:
                    condition(a,b,'loss 100%')
                if node == 'A':
                    begin = monotonic_ns()
                    wait(exchange, 5)
                    elapsed = (monotonic_ns()-begin)/1e6
                    print('first surviving round trip ms', elapsed)
                    assert elapsed <= 3000
            sleep(4)
            client.send(b'no fallback')
            assert not select.select([target],[],[],1)[0]
            for a,b in [('E','B'),('B','E')]:
                condition(a,b,'delay 8ms rate 100mbit')
            wait(exchange, 15)
            assert len(peers) == 1
            print('all blocked: no delivery; B recovered with same exit port')
        return
    if case:
        # Each invocation owns a separate set of network namespaces. No
        # other sample can consume capacity on the simulated bottleneck.
        addr, rate = {'bare': (plain, 100), 'pair': (pair, 180), 'triple': (triple, 270),
                      'A': (triple, 90), 'B': (triple, 90), 'C': (triple, 90)}[case]
        if case in ('A','B','C'):
            for other in 'ABC':
                if other != case:
                    condition('E',other,'loss 100%')
            wait(lambda: sum(s['rtt_us'] is not None for s in triple_status()) == 1)
        results = [test(case, addr, rate) for _ in range(5)]
        print('median/min',case,median(results),min(results))
        if case != 'bare':
            test(case+' matched',addr,63)
            test(case+' down',addr,rate,True)
        return
    values = {k:[] for k in ['bare','single','pair','triple']}
    for _ in range(1 if quick else 5):
        values['bare'].append(test('bare',plain,100))
        condition('E','B','loss 100%')
        sleep(4)
        wait(lambda: sum(s['rtt_us'] is not None for s in pair_status()) == 1)
        values['single'].append(test('single',pair,90))
        impair([5,8,11],[0,.01,.02],[100]*3)
        wait(lambda: sum(s['rtt_us'] is not None for s in triple_status()) == 3)
        for name,addr,rate in [('pair',pair,180),('triple',triple,270)]:
            values[name].append(test(name,addr,rate))
    baseline = median(values['single'])
    print('median/min', {k:(median(v), min(v)) for k,v in values.items()},
          'pair/triple ratios', [median(values[k])/baseline for k in ['pair','triple']],
          'single vs bare loss', 1-baseline/median(values['bare']))
    test('pair',pair,180,True)
    test('triple',triple,270,True)
    impair([5,8,25],[0]*3,[100]*3)
    sleep(6)
    for addr,status,count in [(triple,triple_status,2),(wide,wide_status,3)]:
        old = status()
        test('skew',addr,160 if count==2 else 265)
        sleep(2)
        delta = [s['sent']-p['sent'] for s,p in zip(status(),old)]
        print('skew sent',delta)
        assert sum(n>0 for n in delta)==count
    impair([5,25,50],[0,1,3],[100,60,30])
    sleep(6)
    test('stress',triple,85)
    impair([5,8,11],[0]*3,[100]*3)
    downgrade('C')
    wait(lambda: not next(n for n in api('nodes') if n['id']==ids['C'])['stats'].get('udp_aggregation_v1'))
    def closed(addr):
        sleep(3)
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client:
            target.settimeout(1)
            client.sendto(b'ordinary',plain)
            while target.recv(65536) != b'ordinary':
                pass
            client.sendto(b'blocked',addr)
            assert not select.select([target],[],[],1)[0], 'unexpected fallback'
    closed(triple)
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client:
        client.sendto(b'live pair',pair)
        assert target.recv(65536) == b'live pair'
    print('old Agent C: ordinary UDP and pair AB work, triple ABC closed')
    downgrade(None)
    assert len(api('chains'))==4
    found = set()
    for node in 'EABCX':
        cfg=api(f'nodes/{ids[node]}/config')
        for rule in cfg['rules']:
            if rule['id'] in managed:
                assert rule['targets'] and all(t['paused'] and not t.get('paused_until_ms') for t in rule['targets'])
                found.add(rule['id'])
    assert found == managed
    closed(pair)
    print('old panel: ordinary UDP works, aggregation closed')
