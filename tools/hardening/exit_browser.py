"""Drive the embedded console. Never log or persist device profiles."""
import configparser
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack
import json
import os
from pathlib import Path
import socket
import sqlite3
import time

from awg_clients import amnezia, socks_exchange, start


def decode(cells):
    # Sampled 20-L, mask zero. Decode the byte stream independently of the
    # encoder. No error correction: the source is a lossless browser canvas.
    side = 97
    assert len(cells) == side * side
    bits = []
    columns = [i for i in reversed(range(side)) if i != 6]
    for pair in range(48):
        for y in (range(side) if pair % 2 else reversed(range(side))):
            for x in columns[2 * pair:2 * pair + 2]:
                if x == 6 or y == 6 or (x < 9 and y < 9):
                    continue
                if (x < 9 and y >= 89) or (y < 9 and x >= 89):
                    continue
                if (x < 6 and y >= 86) or (y < 6 and x >= 86):
                    continue
                if any(abs(x - a) <= 2 and abs(y - b) <= 2
                       for a in (6, 34, 62, 90) for b in (6, 34, 62, 90)
                       if (a, b) not in ((6, 6), (90, 6), (6, 90))):
                    continue
                bits.append(str(cells[y * side + x] ^ int((x + y) % 2 == 0)))
    assert len(bits) == 1085 * 8 + 3
    words = [''.join(bits[i:i+8]) for i in range(0, 861 * 8, 8)]
    stream = ''.join(''.join(words[i:856:8]) + (words[853+i] if i >= 3 else '') for i in range(8))
    assert stream[:4] == '0100'
    length = int(stream[4:20], 2)
    return bytes(int(stream[i:i+8], 2) for i in range(20, 20 + length * 8, 8)).decode()


def register(url, session, status, wait):
    from playwright.sync_api import sync_playwright
    with sync_playwright() as p:
        browser = p.chromium.launch(executable_path=os.environ.get('CHROMIUM'))
        page = browser.new_page(viewport={'width': 1280, 'height': 850})
        errors, requests = [], []
        page.on('pageerror', lambda e: errors.append(e.name))
        page.on('request', lambda r: requests.append(r.url + (r.post_data or '')))
        # Read the download Blob in memory instead of saving credentials to disk.
        page.add_init_script('''const originalClick = HTMLAnchorElement.prototype.click;
            const blobs = new Map(), create = URL.createObjectURL, revoke = URL.revokeObjectURL;
            URL.createObjectURL = blob => { const url = create(blob); blobs.set(url, blob); return url; };
            URL.revokeObjectURL = url => { blobs.delete(url); revoke(url); };
            HTMLAnchorElement.prototype.click = function() {
              if (!this.download) return originalClick.call(this);
              window.downloaded = blobs.get(this.href).text();
            };''')
        page.goto(url)
        page.evaluate('s => sessionStorage.setItem("relay-session", s)', session)
        page.reload()
        page.wait_for_selector('[data-view=features]')
        assert not page.is_visible('[data-view=exits]')
        page.click('[data-view=features]')
        page.get_by_role('button', name='开启此功能 WireGuard 互联网出口', exact=True).click()
        page.click('[data-view=exits]')

        def click(label, root='#content'):
            page.locator(root).get_by_role('button', name=label, exact=True).first.click()

        def save():
            page.locator('#dialog button[type=submit]').click()

        def shot(name):
            if 'EXIT_SHOTS' in os.environ:
                assert not page.locator('#dialog canvas,textarea[name=profile]').count()
                page.screenshot(path=Path(os.environ['EXIT_SHOTS']) / (name + '.png'), animations='disabled')

        click('＋ 新建出口')
        for field, value in [('endpoint', '11.22.33.1'), ('dns', '1.1.1.1'), ('awg_port', '51822')]:
            page.fill(f'#dialog [name={field}]', value)
        shot('exit-form')
        save()
        page.locator('#dialog').wait_for(state='hidden')
        wait(lambda: status()['key_confirmed'])
        click('刷新')
        click('＋ 设备')
        save()
        page.wait_for_selector('#dialog canvas')
        profiles = {}
        for i in range(5):
            page.select_option('#dialog select', str(i))
            click('下载配置', '#dialog')
            text = page.evaluate('window.downloaded')
            assert text == page.locator('[name=profile]').input_value() and '127.0.0.1' not in text
            if i in (0, 3):
                cells = page.eval_on_selector('#dialog canvas', '''c => {
                    const ctx = c.getContext('2d'), pitch = c.width / 105;
                    return Array.from({length: 97*97}, (_,i) => Number(ctx.getImageData(
                       (i%97+4.5)*pitch, (Math.floor(i/97)+4.5)*pitch, 1,1).data[0] < 128));
                }''')
                decoded = decode(cells)
                assert decoded == text
                text = decoded
            profiles[i] = text
        secret = profiles[0].split('PrivateKey = ')[1].splitlines()[0]
        assert len(secret) == 44 and all(secret in v for v in profiles.values())
        page.evaluate('delete window.downloaded')
        page.click('#dialog-close')
        page.locator('#dialog-body > *').first.wait_for(state='detached')
        assert page.evaluate('''s => ![document.body.innerHTML, JSON.stringify(localStorage),
            JSON.stringify(sessionStorage)].some(v => v.includes(s))''', secret)
        click('配置参数')
        assert 'PrivateKey' not in page.locator('[name=profile]').input_value()
        assert not page.locator('#dialog canvas').count()
        page.click('#dialog-close')
        click('策略')
        page.fill('[name=quota_bytes]', '12000000')
        page.fill('[name=allow_destination_ports]', '17421,53')
        shot('exit-policy')
        save()
        page.locator('#dialog').wait_for(state='hidden')
        for scope, revision in [('#content table', 4), ('#content .panel-head', 5)]:
            click('启用', scope)
            save()
            page.locator(scope).get_by_role('button', name='停用', exact=True).first.wait_for()
            assert status()['exit']['revision'] == revision
        wait(lambda: status()['udp']['applied'] == 5)
        click('刷新')
        page.get_by_text('已应用', exact=True).first.wait_for()
        shot('exit-ready')
        assert not errors and all(secret not in r for r in requests)
        browser.close()
        print('Browser: five downloads, two decoded QR codes, privacy and enablement passed', flush=True)
        return profiles


def transfer(stack, fixture, target, client, outer, profiles, work, wait, device_id, udp_first):
    run, enter = fixture['run'], fixture['enter']
    # The advertised address is on the target-facing veth. Reply from it,
    # not from the link address of the second (client-facing) veth.
    run('ip route add 10.50.0.2/32 dev link0 src 11.22.33.1')
    enter(target)
    run('ip link set echo0 up')
    run('ip addr add 11.22.33.2/30 dev echo0')
    listeners = []
    for kind in (socket.SOCK_STREAM, socket.SOCK_DGRAM):
        sock = stack.enter_context(socket.socket(type=kind))
        sock.bind(('11.22.33.2', 17421))
        if kind == socket.SOCK_STREAM:
            sock.listen()
        listeners.append(sock)
    enter(client)
    run('ip link set lo up')
    run('ip addr add 10.50.0.2/30 dev client0')
    run('ip link set client0 up')
    run('ip route add 11.22.33.1/32 via 10.50.0.1')
    # sing-box watches the default interface. All non-exit traffic must die here.
    run('ip link add sink0 type dummy')
    run('ip link set sink0 up')
    run('ip route add default dev sink0')
    home = Path(os.environ['MIHOMO_HOME'])
    for name in ('geoip.metadb', 'geosite.dat'):
        (work / name).symlink_to(home / name)
    db = sqlite3.connect(work / 'server' / 'controller.sqlite')
    stack.callback(db.close)
    pool = stack.enter_context(ThreadPoolExecutor(1))
    for i, name in enumerate(('kernel', 'mihomo', 'sing-box', 'amneziawg-go', 'mihomo-AWG')):
        text = profiles[i]
        with ExitStack() as active:
            if i in (0, 3):
                profile = configparser.ConfigParser()
                profile.read_string(text)
                local, peer = profile['Interface'], profile['Peer']
                if i == 0:
                    lines = [line for line in text.splitlines() if not line.startswith(('Address', 'DNS', 'MTU'))]
                    run('wg setconf wg0 /dev/stdin', input=('\n'.join(lines) + '\n').encode())
                    run(f"ip addr add {local['Address']} dev wg0")
                    run(f"ip link set wg0 mtu {local['MTU']} up")
                    run('ip route add 11.22.33.2/32 dev wg0')
                    active.callback(run, 'ip link set wg0 down')
                else:
                    options = {k: v for k, v in local.items() if k.startswith(('j', 'h', 's'))}
                    amnezia(active, local['PrivateKey'], peer['PublicKey'], {'ipv4': local['Address'].split('/')[0]},
                            run, options=options, server=peer['Endpoint'], allowed=peer['AllowedIPs'].split(', '),
                            mtu=local['MTU'], keepalive=peer['PersistentKeepalive'])
            elif i == 2:
                config = json.loads(text)
                config['inbounds'] = [dict(type='socks', listen='127.0.0.1', listen_port=18080)]
                config['route'] = {'final': config['endpoints'][0]['tag']}
                start(active, [os.environ['RELAY_TEST_PROTOCOL_ENGINE'], 'run', '-c', '/dev/stdin'], config)
            else:
                config = json.loads(text)
                config['socks-port'] = 18080
                config['rules'] = ['MATCH,' + config['proxies'][0]['name']]
                start(active, [home / 'mihomo', '-d', work, '-f', '/dev/stdin'], config)
            begin = time.monotonic()
            for listener in (reversed(listeners) if udp_first else listeners):
                if i in (0, 3):
                    fixture['exchange'](pool, listener, '11.22.33.1', handshake=True)
                else:
                    socks_exchange(pool, fixture, listener, '11.22.33.1', udp_first=udp_first)
            elapsed = time.monotonic() - begin
            total = (i + 1) * (131073 + 1231)
            wait(lambda: db.execute('SELECT upload_bytes,download_bytes FROM usage WHERE rule_id=?',
                                    (device_id,)).fetchone() == (total, total))
            print(name, 'TCP+UDP seconds', round(elapsed, 4), 'ledger each direction', total, flush=True)
    os.setns(outer.fileno(), os.CLONE_NEWNET)
