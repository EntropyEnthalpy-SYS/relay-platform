"""Paired competition tests inside path-routing.py's private network only."""
import os
import subprocess
from time import monotonic, sleep


def run(command, data=None):
    return subprocess.check_output(command.split(), input=data)


def tunnel(port):
    # Both UDP sockets stay in the isolated bridge namespace. Only the
    # inner TCP endpoints move, so they cannot route around the relay.
    keys = [run('wg genkey') for _ in range(2)]
    public = [run('wg pubkey', key).decode().strip() for key in keys]
    for i, node in enumerate(('left', 'right')):
        run(f'ip netns add {node}')
        run(f'ip link add {node} type wireguard')
        run(f'ip link set {node} netns {node}')
        listen = port if i else 0
        run(f'ip netns exec {node} wg set {node} private-key /dev/stdin listen-port {listen} '
            f'peer {public[1-i]} allowed-ips 10.88.0.{2-i}/32', keys[i])
        run(f'ip -n {node} addr add 10.88.0.{i+1}/24 dev {node}')
        run(f'ip -n {node} link set {node} mtu 1168 up')
    return public[1]


def compare(nodes, condition, plain, pair, target, delay, tcp, flood):
    depth = int(os.environ['RELAY_UDP_BDP'])
    assert depth in (1, 4) and delay in (5, 25, 50)
    limit = 12500 * 2 * delay * depth
    # E->A is the first classified band. Propagation lives on the far
    # interface, outside the shared byte FIFO. Reverse traffic is ACKs.
    run('ip netns exec E tc qdisc replace dev eth0 parent 1:2 handle 90: '
        f'tbf rate 100mbit burst 16kb limit {limit}')
    # Also filtering by source matters: the exit's return packets reach A
    # through this bridge port too, but never cross the E->A bottleneck.
    run('tc qdisc add dev vA root handle 2: prio bands 2 priomap ' + '0 ' * 16)
    run(f'tc filter add dev vA parent 2: protocol ip u32 match ip src {nodes["E"]}/32 '
        f'match ip dst {nodes["A"]}/32 flowid 2:2')
    run(f'tc qdisc add dev vA parent 2:2 netem delay {delay}ms limit 10000')
    condition('A', 'E', f'delay {delay}ms rate 100mbit limit 10000')
    seconds, warm = 60, 10
    candidate = 'control' if os.getenv('RELAY_UDP_CONTROL') == '1' else 'aggregate'
    arms = [('ordinary', plain), (candidate, pair)]
    if os.getenv('RELAY_UDP_REVERSE') == '1':
        arms.reverse()
    failed = []
    for mode in ('flood', 'wireguard'):
        if mode == 'wireguard':
            port = target.getsockname()[1]
            target.close()
            peer = tunnel(port)
        shares = {}
        for label, address in arms:
            sleep(4)
            print(mode, label, flush=True)
            if mode == 'wireguard':
                run(f'ip netns exec left wg set left peer {peer} endpoint {address[0]}:{address[1]}')
            with tcp(nodes['A']) as external:
                if mode == 'flood':
                    outside, inside = flood(address, external, seconds, warm)
                else:
                    with tcp('10.88.0.2', 'left', 'right') as inner:
                        sleep(warm)
                        start, a, b = monotonic(), external(), inner()
                        sleep(seconds)
                        scale = 8e-6 / (monotonic() - start)
                        outside, inside = (external()-a)*scale, (inner()-b)*scale
                        endpoint = run('ip netns exec left wg show left endpoints').decode().split()[-1]
                        assert endpoint == f'{address[0]}:{address[1]}' and inside > 0
            shares[label] = 100 * outside / (outside + inside)
            print('Mbps', label, 'external', round(outside, 3), 'inner', round(inside, 3),
                  'external_pct', round(shares[label], 3), flush=True)
        delta = shares[candidate] - shares['ordinary']
        print('result', mode, delay*2, depth, 'delta_pp', round(delta, 3),
              'PASS' if delta >= -10 else 'FAIL', flush=True)
        if delta < -10:
            failed.append(mode)
    if failed:
        raise SystemExit('external TCP lost over 10 percentage points: ' + ', '.join(failed))
