#!/usr/bin/env python3
"""Local subscription format and permission check.

Starts a real controller, publishes a Shadowsocks rule plus a plain TCP rule,
creates one subscription per client format, fetches the public endpoint without
a session and parses the result with independent Python parsers (PyYAML for
Clash, base64 for V2Ray). It also checks preview skip reasons and rotation.
No external network or client is used.
"""
import argparse
import base64
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request

PASSWORD = 'subscription-fixture-29x!'
opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))


def request(origin, path, body=None, token=None, method=None):
    headers = {'Content-Type': 'application/json'}
    if token:
        headers['Authorization'] = 'Bearer ' + token
    data = None if body is None else json.dumps(body).encode()
    req = urllib.request.Request(origin + path, data, headers, method=method)
    try:
        with opener.open(req, timeout=5) as response:
            raw = response.read()
            return response.status, dict(response.headers), raw
    except urllib.error.HTTPError as error:
        return error.code, dict(error.headers), error.read()


def json_request(origin, path, body=None, token=None, method=None):
    status, _, raw = request(origin, path, body, token, method)
    try:
        return status, json.loads(raw)
    except json.JSONDecodeError:
        return status, {'error': raw.decode('utf-8', 'replace')}


def free_port():
    with socket.socket() as reservation:
        reservation.bind(('127.0.0.1', 0))
        return reservation.getsockname()[1]


def start(binary, state, password):
    port = free_port()
    log = open(state.parent / 'controller.log', 'w')
    process = subprocess.Popen(
        [str(binary), 'server', '--state', str(state), '--listen', f'127.0.0.1:{port}',
         '--admin-password-file', str(password)],
        stdout=log, stderr=log,
    )
    for _ in range(120):
        if process.poll() is not None:
            raise SystemExit('controller exited; inspect controller.log')
        try:
            with socket.create_connection(('127.0.0.1', port), timeout=.1):
                return process, f'http://127.0.0.1:{port}'
        except OSError:
            time.sleep(.05)
    process.terminate()
    raise SystemExit('controller startup timed out')


def stop(process):
    process.terminate()
    try:
        process.wait(timeout=10)
    except subprocess.TimeoutExpired:
        process.kill()
        process.wait()


def ss_rule(owner):
    return {
        'id': 'ss-tokyo',
        'tenant_id': 'default',
        'owner_id': owner,
        'name': 'Tokyo',
        'listen': '0.0.0.0:8388',
        'protocol': 'both',
        'inbound_shadowsocks': {
            'method': '2022-blake3-aes-256-gcm',
            'password': 'AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=',
            'allow_private_destinations': False,
        },
        'advertise': 'edge.example.com:9000',
        'targets': [],
        'quota_bytes': None,
        'expires_at_ms': None,
        'rate_bytes_per_sec': None,
        'meter_epoch': 'fixture',
    }


def plain_rule(owner):
    return {
        'id': 'plain',
        'tenant_id': 'default',
        'owner_id': owner,
        'name': 'Plain forwarding',
        'listen': '127.0.0.1:18081',
        'protocol': 'tcp',
        'targets': [{'address': '127.0.0.1:9', 'weight': 1}],
        'quota_bytes': None,
        'expires_at_ms': None,
        'rate_bytes_per_sec': None,
        'meter_epoch': 'fixture',
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--binary', type=Path, required=True)
    parser.add_argument('--output', type=Path)
    args = parser.parse_args()
    binary = args.binary.resolve()
    with tempfile.TemporaryDirectory(prefix='subscription-check-') as directory:
        directory = Path(directory)
        password = directory / 'password'
        password.write_text(PASSWORD)
        os.chmod(password, 0o600)
        process, origin = start(binary, directory / 'state', password)
        try:
            status, login = json_request(origin, '/api/v1/auth/login', {'username': 'admin', 'password': PASSWORD})
            assert status == 200, login
            session, owner = login['token'], login['user']['id']
            status, node = json_request(origin, '/api/v1/nodes', {
                'name': 'edge', 'lease_policy': None, 'settings': {},
            }, session)
            assert status == 200, node
            node_id = node['node']['id']
            status, published = json_request(origin, f'/api/v1/nodes/{node_id}/config', {
                'expected_revision': 0, 'rules': [ss_rule(owner), plain_rule(owner)],
            }, session, method='PUT')
            assert status == 200, (status, published)

            subscriptions = {}
            for format_name in ('v2ray', 'clash', 'surge', 'shadowrocket'):
                status, created = json_request(origin, '/api/v1/subscriptions', {
                    'name': format_name, 'format': format_name,
                    'template': {'name_prefix': 'Relay ', 'node_tags': [], 'udp': True},
                    'expires_in_days': 30,
                }, session)
                assert status == 200, created
                subscriptions[format_name] = created
            # One preview exposes the incompatible plain rule.
            first = subscriptions['clash']['subscription']['id']
            status, preview = json_request(origin, f'/api/v1/subscriptions/{first}/preview', token=session)
            assert status == 200 and len(preview['entries']) == 1, preview
            assert len(preview['skipped']) == 1 and 'not a Shadowsocks' in preview['skipped'][0]['reason'], preview

            results = {}
            for format_name, created in subscriptions.items():
                status, headers, raw = request(origin, '/sub/' + created['token'])
                assert status == 200, (format_name, status, raw[:200])
                content_type = next((value for key, value in headers.items() if key.lower() == 'content-type'), None)
                results[format_name] = {'status': status, 'content_type': content_type, 'bytes': len(raw)}
                if format_name == 'v2ray':
                    lines = base64.b64decode(raw).decode().splitlines()
                    assert lines and lines[0].startswith('ss://2022-blake3-aes-256-gcm:') and 'edge.example.com:9000' in lines[0], lines
                elif format_name == 'shadowrocket':
                    text = raw.decode()
                    assert text.startswith('ss://') and '@edge.example.com:9000#' in text, text[:200]
                elif format_name == 'clash':
                    import yaml
                    config = yaml.safe_load(raw)
                    proxy = config['proxies'][0]
                    assert proxy['type'] == 'ss' and proxy['server'] == 'edge.example.com' and proxy['port'] == 9000, proxy
                    assert proxy['cipher'] == '2022-blake3-aes-256-gcm' and proxy['udp'] is True, proxy
                    # The main group offers the fastest node first, then each node.
                    assert config['proxy-groups'][0]['proxies'] == ['自动选择', proxy['name']], config['proxy-groups'][0]
                    rules = config['rules']
                    assert rules[0] == 'DOMAIN-SUFFIX,local,DIRECT' and rules[-2:] == ['GEOIP,CN,国内服务', 'MATCH,节点选择'], rules
                    assert 'IP-CIDR,192.168.0.0/16,DIRECT,no-resolve' in rules and 'DOMAIN-SUFFIX,openai.com,AI' in rules, rules
                elif format_name == 'surge':
                    text = raw.decode()
                    assert '[Proxy]' in text and 'edge.example.com, 9000' in text, text[:300]
                    assert text.startswith(f"#!MANAGED-CONFIG {origin}/sub/{created['token']} interval=86400 strict=false\n"), text[:200]
                    assert 'encrypt-method=2022-blake3-aes-256-gcm' in text and text.endswith('FINAL,节点选择,dns-failed\n'), text[-200:]

            target = subscriptions['v2ray']
            old, new = target['token'], None
            status, rotated = json_request(origin, f"/api/v1/subscriptions/{target['subscription']['id']}/rotate", {}, session)
            assert status == 200, rotated
            new = rotated['token']
            assert request(origin, '/sub/' + old)[0] == 401
            assert request(origin, '/sub/' + new)[0] == 200
            status, _ = json_request(origin, f"/api/v1/subscriptions/{target['subscription']['id']}", token=session)
            assert status == 200
            # DELETE is not supported by this helper; use urllib directly.
            req = urllib.request.Request(origin + f"/api/v1/subscriptions/{target['subscription']['id']}",
                                         headers={'Authorization': 'Bearer ' + session}, method='DELETE')
            with opener.open(req, timeout=5) as response:
                assert response.status == 200
            assert request(origin, '/sub/' + new)[0] == 401

            # Own proxies go into the pool once; a link picks them, and a
            # change in the pool reaches it on the next fetch.
            front_proxy = {'name': 'HK SS', 'type': 'shadowsocks', 'server': 'hk.example.net', 'port': 8388,
                           'method': 'aes-256-gcm', 'password': 'ss-pass'}
            status, pool = json_request(origin, '/api/v1/subscriptions/pool', {'nodes': [
                front_proxy,
                {'name': 'US home', 'type': 'socks5', 'server': '198.51.100.20', 'port': 1080,
                 'username': 'user', 'password': 'socks-pass'},
            ]}, session)
            assert status == 200 and len(pool) == 2, pool
            front, exit_proxy = pool[0]['id'], pool[1]['id']
            status, own = json_request(origin, '/api/v1/subscriptions', {
                'name': 'own', 'format': 'clash', 'expires_in_days': 30,
                'template': {'relay_entries': False, 'pool': [
                    {'id': exit_proxy, 'via': {'proxy': front}}, {'id': front, 'via': 'direct'}]},
            }, session)
            assert status == 200, own

            def own_proxies():
                import yaml
                status, _, raw = request(origin, '/sub/' + own['token'])
                assert status == 200, raw[:200]
                return {proxy['name']: proxy for proxy in yaml.safe_load(raw)['proxies']}
            proxies = own_proxies()
            assert set(proxies) == {'HK SS', 'US home'} and proxies['US home']['dialer-proxy'] == 'HK SS', proxies
            status, _ = json_request(origin, f'/api/v1/subscriptions/pool/{front}',
                                     {**front_proxy, 'server': 'hk2.example.net'}, session, method='PUT')
            assert status == 200
            assert own_proxies()['HK SS']['server'] == 'hk2.example.net'

            # A routing template of the user's own: a link that picks it
            # serves its custom rule first and its category's group.
            status, template = json_request(origin, '/api/v1/subscriptions/routing', {
                'name': 'phone', 'routing': {
                    'categories': {'private': 'direct', 'youtube': {'proxy': 'US home'}},
                    'rules': [{'type': 'domain', 'value': 'Example.ORG', 'target': 'direct'}]},
            }, session)
            assert status == 200 and template['routing']['rules'][0]['value'] == 'example.org', template
            status, routed = json_request(origin, '/api/v1/subscriptions', {
                'name': 'routed', 'format': 'clash', 'expires_in_days': 30, 'routing': template['id'],
                'template': {'relay_entries': False, 'pool': [
                    {'id': exit_proxy, 'via': {'proxy': front}}, {'id': front, 'via': 'direct'}]},
            }, session)
            assert status == 200 and routed['subscription']['routing'] == template['id'], routed
            # Shadowrocket installs and uses a Clash link as its configuration, rules included.
            assert routed['shadowrocket_config_url'] == 'shadowrocket://config/add/' + routed['url'], routed
            assert routed['config_qr_svg'].startswith('<?xml'), routed['config_qr_svg'][:80]
            import yaml
            status, _, raw = request(origin, '/sub/' + routed['token'])
            config = yaml.safe_load(raw)
            rules = config['rules']
            assert rules[0] == 'DOMAIN-SUFFIX,example.org,DIRECT' and 'DOMAIN-SUFFIX,youtube.com,YouTube' in rules, rules
            assert rules[-1] == 'MATCH,节点选择' and not any(rule.startswith('GEOIP') for rule in rules), rules
            youtube = next(group for group in config['proxy-groups'] if group['name'] == 'YouTube')
            assert youtube['proxies'][0] == 'US home', youtube
            status, catalog = json_request(origin, '/api/v1/subscriptions/routing', token=session)
            assert status == 200 and catalog['default'] == 'balanced', catalog
            uses = {item['id']: [use['name'] for use in item['used_by']] for item in catalog['templates']}
            assert uses[template['id']] == ['routed'] and 'own' in uses['balanced'], uses
            status, surge = json_request(origin, '/api/v1/subscriptions/routing/preview',
                                         {'format': 'surge', 'routing': template['routing']}, session)
            assert status == 200 and '\nDOMAIN-SUFFIX,example.org,DIRECT\n' in surge['content'], surge

            summary = {
                'binary': binary.name,
                'formats': results,
                'preview_skipped': preview['skipped'],
                'rotation': {'old_status': 401, 'new_status_before_delete': 200, 'after_delete': 401},
                'pool': {'chain': 'US home through HK SS', 'pool_change_reached_link': True},
                'routing': {'custom_rule_first': True, 'youtube_group_first': 'US home', 'default': 'balanced'},
            }
            text = json.dumps(summary, indent=2, sort_keys=True)
            print(text)
            if args.output:
                args.output.write_text(text + '\n')
        finally:
            stop(process)
    return 0


if __name__ == '__main__':
    sys.exit(main())
