"""Run only in a fresh `unshare -Urnm` namespace. No external interfaces."""
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack
from pathlib import Path
from statistics import median
from time import monotonic, sleep
import os
import queue
import select
import socket
import socketserver
import subprocess
import sys
import tempfile
import threading

sys.path.insert(0, str(Path.cwd() / 'scripts'))
import check_subscriptions as c

nodes = {k: f'198.18.0.{i}' for i, k in enumerate('EABCXY', 10)}
gateway, destination = '198.18.0.1', '198.18.0.2'


def run(cmd):
    subprocess.run(cmd.split(), check=True)


def network():
    assert socket.if_nameindex() == [(1, 'lo')] and os.getuid() == 0
    os.unshare(os.CLONE_NEWNS)
    run('mount -t tmpfs tmpfs /run')
    run('ip link set lo up')
    run('ip link add fabric type bridge')
    for host in (gateway, destination):
        run(f'ip address add {host}/24 dev fabric')
    run('ip link set fabric up')
    for node, host in nodes.items():
        run(f'ip netns add {node}')
        run(f'ip link add v{node} type veth peer name eth0 netns {node}')
        run(f'ip link set v{node} master fabric up')
        run(f'ip -n {node} link set lo up')
        run(f'ip -n {node} addr add {host}/24 dev eth0')
        run(f'ip -n {node} link set eth0 up')
        run(f'ip netns exec {node} tc qdisc add dev eth0 root handle 1: prio bands 8 priomap ' + '0 ' * 16)


edges = {}


def condition(node, other, spec):
    tc = f'ip netns exec {node} tc '
    edge = node, other
    if edge not in edges:
        band = 2 + sum(n == node for n, _ in edges)
        edges[edge] = band
        addr = nodes.get(other, destination)
        run(tc + f'filter add dev eth0 parent 1: protocol ip pref {band} u32 match ip dst {addr}/32 flowid 1:{band}')
    band = edges[edge]
    run(tc + f'qdisc replace dev eth0 parent 1:{band} handle {band}0: netem {spec}')


class Control(socketserver.BaseRequestHandler):
    # Bridge the isolated Agent namespaces to a loopback-only test panel.
    def handle(self):
        with socket.create_connection(('127.0.0.1', self.server.server_address[1])) as upstream:
            while True:
                for incoming in select.select([upstream, self.request], [], [], 30)[0]:
                    buf = incoming.recv(65536)
                    if not buf:
                        return
                    (self.request if incoming == upstream else upstream).sendall(buf)


class Echo(socketserver.BaseRequestHandler):
    probes = queue.SimpleQueue()
    replayed = threading.Event()

    def handle(self):
        data = self.request.recv(4096)
        if data == b'burst-lost':
            self.replayed.set()
        if data == b'bulk':
            from path_bench import receive
            receive(self.request)
            return
        if not data:
            self.probes.put(self.client_address[0])
        while data:
            self.request.sendall(self.client_address[0].encode() + b':' + data)
            data = self.request.recv(4096)


class Server(socketserver.ThreadingTCPServer):
    daemon_threads = True
    request_queue_size = 128


def wait(fn, limit=12):
    start = monotonic()
    while not (result := fn()):
        if monotonic() - start > limit:
            raise TimeoutError(fn.__name__)
        sleep(.1)
    return result


def exchange(addr, payload):
    start = monotonic()
    try:
        with socket.create_connection(addr, 6 if payload.startswith(b'burst') else 1) as client:
            client.sendall(payload)
            data = client.makefile('rb').read(len(nodes['X']) + 1 + len(payload))
            if not data:
                return None
            host, actual = data.split(b':', 1)
            assert actual == payload
            return host.decode(), (monotonic()-start)*1000
    except OSError as error:
        if payload.startswith((b'bench', b'hold')):
            print('client error', payload, str(error), monotonic()-start)
        return None


def check(root, stack, binary, old, performance=False):
    network()
    if performance:
        from path_bench import impair
        # Apply loss to packets rather than large offloaded batches of TCP data.
        for node in 'EBCY':
            run(f'ip netns exec {node} ethtool -K eth0 tso off gso off gro off')
            if os.getenv('RELAY_BENCH_CUBIC') == '1':
                run(f'ip netns exec {node} sysctl -w net.ipv4.tcp_congestion_control=cubic')
        impair(condition)
    else:
        for node, other, delay in [('E','A',1), ('E','B',9), ('A','X',55), ('A','Y',55),
                                   ('A','C',40), ('C','X',50), ('C','Y',50), ('X','T',70), ('Y','T',1)]:
            condition(node, other, f'delay {delay}ms')
    seed = root/'seed'
    port = c.free_port()
    c.free_port = lambda: port
    def panel(exe):
        proc, origin = c.start(exe, root/'state', seed)
        stack.callback(c.stop, proc)
        return proc, origin
    controller, origin = panel(binary)
    control = stack.enter_context(Server((gateway, port), Control))
    echo = stack.enter_context(Server((destination, 0), Echo))
    for srv in [control, echo]:
        threading.Thread(target=srv.serve_forever, daemon=True).start()
    session = None
    def api(path, body=None):
        code, result = c.json_request(origin, '/api/v1/'+path, body, session)
        assert code == 200, (path, code, result.get('error') if isinstance(result,dict) else '')
        return result
    session = api('auth/login',dict(username='admin',password=seed.read_text().strip()))['token']
    ids, agents = {}, {}
    def launch(n, exe, enrollment=None):
        args = ['ip','netns','exec',n,str(exe),'agent','--state',root/n,'--node-id',ids[n],
                '--controller',f'http://localhost:{port}','--controller-address',f'{gateway}:{port}','--poll-seconds','1']
        if enrollment:
            args.extend(['--enrollment-token-file', enrollment])
        proc = subprocess.Popen(args, stdout=stack.enter_context((root/(n+'.log')).open('a')))
        agents[n] = proc
        stack.callback(c.stop, proc)
    for n, host in nodes.items():
        base = 10000 + int.from_bytes(os.urandom(2)) % 18000
        settings = dict(forwarding=dict(host=host, listen_ip=host, port_start=base, port_end=base+3))
        created = api('nodes',dict(name=n,settings=settings))
        ids[n] = created['node']['id']
        enrollment = root/(n+'.enroll')
        enrollment.write_text(created['enrollment_token'])
        enrollment.chmod(0o600)
        launch(n, binary, enrollment)
    def online():
        assert all(p.poll() is None for p in agents.values()), 'agent exited'
        return all(n['stats'].get('path_routing_v1') for n in api('nodes'))
    wait(online)
    def build(groups, smart):
        layers = []
        for group in groups:
            g = api('endpoint-groups', dict(name=group,members=[ids[n] for n in group]))
            layers.append(dict(group_id=g['id']))
        chain = api('chains',dict(name='Route',layers=layers))['id']
        path = f'chains/{chain}'
        body = dict(entry_node_id=ids['E'], name='Echo', protocol='tcp', target='%s:%s'%echo.server_address)
        if smart:
            body['path_routing'] = (dict(optional_layers=[],skip_edges=[]) if performance else
                                    dict(optional_layers=[2],skip_edges=[{'from':1,'to':3}]))
        preview = api(path+'/plan',body)
        body['expected_revisions'] = {u['node_id']:u['expected_revision'] for u in preview['batch']['updates']}
        if smart:
            routes = preview['path_routing']['paths']
            assert len(routes)==(1 if performance else 8)
            body['path_routing']['confirmed_paths']=[r['id'] for r in routes]
        applied = api(path+'/apply',body)
        address = nodes['E'], int(applied['hops'][0]['advertise'].split(':')[1])
        if not smart:
            return address
        names = {v:k for k,v in ids.items()}
        return address, path+'/uses/'+applied['entry_rule_id']+'/paths', {r['id']:''.join(names[n] for n in r['nodes']) for r in routes}
    if performance:
        from path_bench import measure
        plain = build('BCY',False)
        smart, path, routes = build('BCY',True)
        measure(root, agents, plain, smart, lambda: api(path), condition, exchange, nodes, wait, Echo)
        endpoint = f'nodes/{ids["B"]}/config'
        cfg = api(endpoint)
        change = dict(expected_revision=cfg['revision'], rules=cfg['rules'], rate_bytes_per_sec=262144)
        code, result = c.json_request(origin, '/api/v1/'+endpoint, change, session, method='PUT')
        assert code == 200, (code, result.get('error'))
        wait(lambda: next(n for n in api('nodes') if n['id']==ids['B'])['applied_revision'] > cfg['revision'])
        wait(lambda: (api(path) or {}).get('active'))
        with socket.create_connection(smart,12) as client:
            client.sendall(b'bulk')
            assert client.recv(1) == b'+'
            from path_bench import received
            start = monotonic()
            client.sendall(bytes(1048576))
            wait(lambda: received[-1] == 1048576)
            elapsed = monotonic()-start
            print('1 MiB at B limit 256 KiB/s', round(elapsed,2),'s')
            assert elapsed >= 2.9
        return
    smart, path, routes = build(['AB','C','XY'], True)
    plain = build(['B','Y'],False)
    def current():
        return routes.get((api(path) or {}).get('active'))
    def ready():
        status = api(path) or {}
        samples = status.get('samples', {})
        return routes.get(status.get('active')) == 'EBY' and samples.keys() == routes.keys() and all(samples.values()) and status
    try:
        status = wait(ready,40)
    except TimeoutError:
        print('agents',[(n['name'],n['applied_revision'],n.get('apply_error')) for n in api('nodes')])
        print('observations',api(path))
        raise
    samples = {routes[k]:v for k,v in status['samples'].items()}
    print('initial',current(),{k:round(v['total_us']/1000,1) for k,v in samples.items()})
    assert samples['EAY']['hops_us'][0] < samples['EBY']['hops_us'][0]
    assert samples['EBY']['total_us'] == min(v['total_us'] for v in samples.values())
    while not Echo.probes.empty(): Echo.probes.get_nowait()
    observed = [Echo.probes.get(timeout=2) for _ in range(16)]
    assert set(observed) == {nodes['X'],nodes['Y']}
    print('target received 16 empty TCP probes through both exits')
    assert exchange(smart,b'proof')[0]==nodes['Y']
    def used():
        return {row['node_id'] for row in api('usage') if row['upload_bytes']}
    wait(lambda: used()=={ids[n] for n in 'EBY'})
    print('metered only E,B,Y')
    if sys.argv[3:] == ['--monitoring']:
        route = next(k for k,v in routes.items() if v == 'EBY')
        history = f'{path}/{route}/history'
        assert not api('speed-tests')
        # Limit TCP independently of UDP loss so TCP retransmissions do not
        # hide the rate being checked. Match only the selected managed pair.
        run(f'ip netns exec E tc filter add dev eth0 parent 1: protocol ip pref 1 u32 match ip dst {nodes["B"]}/32 match ip protocol 17 0xff flowid 1:8')
        run('ip netns exec E tc qdisc add dev eth0 parent 1:8 handle 80: netem loss 25%')
        condition('E','B','delay 18ms 3ms rate 8mbit')
        job = api('speed-tests',dict(mode='server',node_id=ids['E'],peer_node_id=ids['B'],link_test=True,direction='upload',streams=1,bytes=4000000))
        def result():
            test = api('speed-tests/'+job['id'])
            assert test['state'] in ['running','finished'], test.get('error')
            return test['state']=='finished' and test['segments'][0]['results'][0]
        measured = wait(result,50)
        print('8 Mbit/s and 25% UDP loss:',measured)
        assert 5_000_000 < measured['average_bps'] < 10_000_000
        assert 55 <= measured['udp_received'] <= 95
        condition('Y','T','loss 100%')
        wait(lambda:current()=='EBX')
        wait(lambda:any(w['first_failure'] for w in api(history)['windows']),75)
        before = api(history)
        assert any(c['reason']=='failure' for c in before['changes'])
        assert any(w['pairs'] and w['differences'][1] and w['sums'][0]>w['sums'][1]>0 for w in before['windows'])
        for agent in agents.values(): c.stop(agent)
        c.stop(controller)
        controller,origin=panel(binary)
        after=api(history)
        assert all(c in after['changes'] for c in before['changes'])
        assert sum(w['attempts'] for w in after['windows']) >= sum(w['attempts'] for w in before['windows'])
        assert result()==measured
        print('after restart',after)
        return
    def checked(address, payload):
        reply = exchange(address, payload)
        if reply:
            return reply
        print('failed exchange', payload, current(), [(n['name'],n['stats']['failed_connections']) for n in api('nodes')])
        for n in nodes:
            print(n,[line for line in (root/(n+'.log')).read_text().splitlines() if 'TCP session ended' in line][-3:])
        raise AssertionError('business connection failed')
    def bench(address):
        times=[]
        for i in range(30):
            host, elapsed=checked(address,f'bench-{i}'.encode())
            assert host==nodes['Y']
            times.append(elapsed)
        return [round(median(times),2),round(sorted(times)[28],2)]
    base, measured=bench(plain),bench(smart)
    print('connect to first echo ms p50/p95',base,measured,'difference',[round(y-x,2) for x,y in zip(base,measured)])
    def fail(action, expected):
        start=monotonic()
        action()
        with ThreadPoolExecutor(12) as workers:
            pending=[]
            def attempt(i):
                reply=exchange(smart,f'change-{i}'.encode())
                return monotonic()-start if reply and reply[0]==nodes[expected] else None
            for i in range(40):
                pending.append(workers.submit(attempt,i))
                sleep(.1)
                if any(f.done() and f.result() for f in pending): break
        elapsed=min(f.result() for f in pending if f.result())
        print('first business echo via',expected,round(elapsed,3),'s')
        assert elapsed<=4
    fail(lambda:condition('Y','T','loss 100%'),'X')
    wait(lambda:current()=='EBX')
    condition('Y','T','delay 69ms 2ms')
    end=monotonic()+60
    while monotonic()<end:
        assert checked(smart,b'hold')[0]==nodes['X'] and current()=='EBX'
        sleep(.4)
    print('60s jitter: no switch')
    with socket.create_connection(smart, 2) as held, held.makefile('rb') as reader:
        def same_connection():
            held.sendall(b'keep')
            expected = nodes['X'].encode() + b':keep'
            assert reader.read(len(expected)) == expected
        same_connection()
        condition('Y','T','delay 1ms')
        wait(lambda:current()=='EBY',18)
        assert exchange(smart,b'new')[0]==nodes['Y']
        same_connection()
        print('sustained improvement: new connections via Y, existing connection still via X')
    def key(n):
        return next(row for row in api('nodes') if row['id']==ids[n])['stats']['path_routing_v1']['public_key']
    def restart(n):
        previous = key(n)
        agents[n].wait()
        launch(n,binary)
        wait(lambda:online() and key(n)!=previous)
        wait(lambda:any(v and n in routes[k] for k,v in api(path)['samples'].items()))
        print(n,'restarted with new identity and successful target probe')
    fail(lambda:agents['Y'].kill(),'X')
    wait(lambda:current()=='EBX')
    restart('Y')
    assert exchange(smart,b'recover')[0]==nodes['X']
    # A and B share the exit. Block A -> X so a Y echo proves B failed over.
    condition('A','X','loss 100%')
    condition('C','X','loss 100%')
    wait(lambda:all(not v for k,v in api(path)['samples'].items() if routes[k].startswith('EA') and routes[k].endswith('X')))
    fail(lambda:agents['B'].kill(),'Y')
    wait(lambda:current()=='EAY')
    restart('B')
    assert current()=='EAY'
    condition('X','T','loss 100%')
    condition('Y','T','loss 100%')
    wait(lambda: (status := api(path)) and not status['active'] and not any(status['samples'].values()))
    assert exchange(smart,b'no fallback') is None
    print('both targets blocked: no fallback')
    for n in 'XY': condition(n,'T','delay 1ms')
    wait(current)
    assert exchange(smart,b'restored')
    c.stop(agents['E'])
    launch('E',old)
    wait(lambda: not next(n for n in api('nodes') if n['id']==ids['E'])['stats'].get('path_routing_v1'))
    wait(lambda:exchange(plain,b'legacy entry'))
    assert not exchange(smart,b'no bare forwarding')
    print('old Agent: ordinary path works, managed path closed')
    for agent in agents.values(): c.stop(agent)
    c.stop(controller)
    controller, origin = panel(old)
    for n in nodes:
        cfg=api(f'nodes/{ids[n]}/config')
        assert all(t.get('paused') and not t.get('paused_until_ms') for t in cfg['rules'][0]['targets'])
        launch(n,old)
    wait(lambda:exchange(plain,b'rollback'))
    assert not exchange(smart,b'no downgrade')
    assert len(api('chains'))==2
    print('old panel with snapshot and old Agents: ordinary path works, managed path closed')


if __name__=='__main__':
    with tempfile.TemporaryDirectory() as work, ExitStack() as stack:
        check(Path(work),stack,*map(Path,sys.argv[1:3]),performance=sys.argv[3:]==['--performance'])
