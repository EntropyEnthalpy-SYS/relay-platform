from pathlib import Path
import os, secrets, sys, tempfile
sys.path.insert(0, str(Path.cwd() / 'scripts'))
import check_subscriptions as c

def check(old, new, pool):
    with tempfile.TemporaryDirectory() as home:
        root = Path(home)
        password = root / 'seed'
        port = c.free_port()
        c.free_port = lambda: port
        proxy = os.getenv('RELAY_TRUSTED_PROXIES') == '127.0.0.1'
        if proxy:
            c.opener.addheaders = [('X-Forwarded-Proto', 'https'),
                                   ('X-Forwarded-For', '192.0.2.5, 203.0.113.9')]
        for step, binary in enumerate((old, new, old)):
            process, origin = c.start(binary, root / 'state', password)
            public = origin.replace('http://', 'https://') if proxy else origin
            try:
                def api(path, body=None, method=None):
                    code, result = c.json_request(origin, '/api/v1/'+path, body, session, method)
                    assert code == 200, (step,path,code)
                    return result
                if not step:
                    session = None
                    auth = api('auth/login', {'username':'admin','password':password.read_text().strip()})
                    session = auth['token']
                    owner = auth['user']['id']
                    node = api('nodes', {'name':'edge','lease_policy':None,'settings':{}})['node']['id']
                    path = f'nodes/{node}/config'
                    api(path, {'expected_revision':0,'rules':[c.ss_rule(owner), c.plain_rule(owner)]}, 'PUT')
                    template = {'name_prefix':'Fixture ', 'node_tags':[], 'udp':True}
                    if pool:
                        nodes = api('subscriptions/pool', {'nodes':[
                            dict(name='Front', type='shadowsocks', server='front.example.net', port=8388, method='aes-256-gcm', password=secrets.token_urlsafe(16)),
                            dict(name='Exit',type='socks5',server='198.51.100.20',port=1080, username='fixture',password=secrets.token_urlsafe(16))]})
                        template = {'relay_entries':False,'pool':[{'id':nodes[1]['id'],'via':{'proxy':nodes[0]['id']}},{'id':nodes[0]['id'],'via':'direct'}]}
                    formats = ('clash','sing_box','surge','shadowrocket','v2ray')
                    links = []
                    for fmt in formats:
                        body = dict(name=fmt, format=fmt, expires_in_days=30, template=template)
                        if proxy:
                            body['allow_sources'] = ['203.0.113.9/32']
                        created = api('subscriptions', body)
                        links.append(created['token'])
                        # 0.151.0 issued a token but did not return a full URL.
                        if pool:
                            assert created['url'] == public + '/sub/' + links[-1], 'subscription URL'
                config = api(path)
                assert len(config['rules']) == 2
                snapshot = (config['revision'],[(r['id'],r['owner_id'],r['listen'],r['targets']) for r in config['rules']])
                if pool:
                    snapshot += (api('subscriptions/pool'),)
                assert len(api('subscriptions')) == 5
                bodies = {}
                for i, link in enumerate(links):
                    for ua in [None,'clash-verge/v2.5.10','Shadowrocket']:
                        code, _, raw = c.request(origin,'/sub/'+link,user_agent=ua)
                        assert code == 200 and raw, (step,i,code)
                        if i == 0:
                            assert (b'front.example.net' if pool else b'edge.example.com') in raw
                        if i == 2:
                            assert raw.startswith(f'#!MANAGED-CONFIG {public}/sub/{link} '.encode()), (step, 'surge URL')
                        bodies[formats[i], ua or 'default'] = raw
                if step == 0:
                    original, output = snapshot, bodies
                else:
                    assert snapshot == original, ('state changed',step)
                    for key, original_bytes in output.items():
                        equal = original_bytes == bodies[key]
                        print(old.parent.name, step, *key, 'identical' if equal else 'changed')
                        if step == 2 or pool:
                            assert equal, ('output changed', step, key)
                if step == 1:
                    fresh = api('subscriptions', dict(name='URL check', format='surge', template=template))
                    assert fresh['url'] == public + '/sub/' + fresh['token'], 'upgraded subscription URL'
                    api('subscriptions/' + fresh['subscription']['id'], method='DELETE')
                print(old.parent.name, ['baseline','upgrade','rollback'][step], 'OK',flush=True)
            finally:
                c.stop(process)

if __name__ == '__main__':
    new, v154, v151 = map(Path, sys.argv[1:])
    check(v154.resolve(), new.resolve(), True)
    check(v151.resolve(), new.resolve(), False)
