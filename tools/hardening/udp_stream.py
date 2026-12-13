"""Measure one reliable stream inside one UDP association, without a competitor."""
import os
from statistics import median
import subprocess
from time import monotonic, sleep

from udp_bench import competing_tcp
from udp_fair import run, tunnel


def measure_stream(case, address, target, status):
    port = target.getsockname()[1]
    target.close()
    wireguard = case.startswith('wg')
    if wireguard:
        peer = tunnel(port)
        endpoint = f'{address[0]}:{address[1]}'
        run(f'ip netns exec left wg set left peer {peer} endpoint {endpoint}')
    results = []
    for _ in range(5):
        sleep(3)
        before = {s['path']: s['sent'] for s in status()}
        if wireguard:
            with competing_tcp('10.88.0.2', 'left', 'right') as received:
                sleep(10)
                start, initial = monotonic(), received()
                sleep(60)
                mbps = (received() - initial) * 8e-6 / (monotonic() - start)
                assert run('ip netns exec left wg show left endpoints').decode().split()[-1] == endpoint
        else:
            output = subprocess.check_output(
                [os.environ['RELAY_QUIC_TEST'], 'udp_single_quic_stream', '--ignored', '--nocapture'],
                env=dict(os.environ, RELAY_TARGET_PORT=str(port), RELAY_ENTRY_PORT=str(address[1])),
                timeout=100, text=True)
            count, = [int(line.split()[1]) for line in output.splitlines() if line.startswith('stream_bytes ')]
            mbps = count * 8e-6 / 60
        sleep(2)
        packets = [s['sent'] - before[s['path']] for s in status()]
        assert mbps > 0 and sum(packets) > 0
        print(case, 'Mbps', round(mbps, 3), 'path packets', packets, flush=True)
        results.append(mbps)
    print('median/min', case, median(results), min(results))
